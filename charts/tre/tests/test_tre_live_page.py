"""live_page.py without a cluster: the three people of tests 9 to 11 and 13 of docs/tre-airlock.md, on the airlock of test_tre_live_airlock.py.

Its page is the model in fake_page.py. Here each check of live_page.py is shown to fail when the page, or what
is on record, breaks the contract in one place. verify_airlock_controller.py runs the same against the real page.
"""
import dataclasses
import datetime
import re
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import fake_page
import live_airlock
import live_check
import live_page
import test_tre_live_airlock as whole
from fake_cluster import USER
from fake_page import COOKIES, HOUR, REVIEWER, SECOND_REVIEWER
from test_tre_live_airlock import ends, in_each_pass, instead

LOOKS, VIEWS = live_page.LOOKS, live_page.VIEWS


def leaves_out(*names):
    """The page does not have these checks."""
    return lambda airlock: airlock.page.leaves_out.update(names)


def on_page(change, path=".*", who=".*", when=lambda airlock: True):
    """`change` gets the text of each page of this person that is there."""
    def apply(airlock):
        def answers(answer, name, _, asked):
            if answer.status == 200 and re.fullmatch(path, asked) and re.fullmatch(who, name) and when(airlock):
                return answer._replace(text=change(answer.text))
            return answer

        airlock.page.change = answers

    return apply


def answers(status, method, path, who=".*", location=None, but=lambda airlock: True):
    """The page answers this in place of what it should."""
    def apply(airlock):
        airlock.page.change = lambda answer, name, asked, where: (
            answer._replace(status=status, location=location) if asked == method and re.fullmatch(path, where) and re.fullmatch(who, name or "") and but(airlock) else answer)  # fmt: skip

    return apply


def tells(more, method, path, who=".*", status=404):
    """An answer with this status has more in it than it may, somewhere: `more` has the parts of it that change."""
    def apply(airlock):
        def answers(answer, name, asked, where):
            is_it = answer.status == status and asked == method and re.fullmatch(path, where) and re.fullmatch(who, name or "")
            return answer._replace(**{part: getattr(answer, part) + text for part, text in more.items()}) if is_it else answer

        airlock.page.change = answers

    return apply


def shows(what, change):
    """A part of each bundle is another one on the page than on record."""
    return lambda airlock: setattr(airlock.page, "shown", lambda name, value: change(value) if name == what else value)


def own_rule(change):
    """`change` gets the rows of one person, as the page would show them, and the runs of this person."""
    def apply(airlock):
        real = airlock.page.own

        def own(person):
            return change(airlock, real(person), [run for run in airlock.page.runs().values() if run["person"] == person])

        airlock.page.own = own

    return apply


def row(airlock, run, state=None):
    found, word = airlock.state_and_word(run)
    return SimpleNamespace(id=run["id"], received=fake_page.moment(run["received"])[:10], state=state or found, word=None if state else word)


def is_hidden(airlock, run):
    return run["received"] // HOUR >= airlock.cluster.clock // HOUR


def shows_at_once(which):
    """An export of this hour is there when `which` says so."""
    return own_rule(lambda airlock, rows, runs: sorted(
        rows + [row(airlock, run) for run in runs if is_hidden(airlock, run) and which(airlock.state_and_word(run)[0])], key=lambda each: each.id))  # fmt: skip


def failures_at_once(airlock, rows, runs):
    """The word of a failure is there before the hour is over."""
    failed = {run["id"]: row(airlock, run) for run in runs if run["state"] == "failed"}
    return [failed.get(each.id, each) for each in rows]


def decided_by_the_requester(airlock):
    """A refused decision is on record all the same."""
    real = airlock.page.request

    def request(cookie, method, path, headers, body):
        answer = real(cookie, method, path, headers, body)
        if airlock.page.logins.get(cookie) == USER and path.endswith("/reject"):
            view, export, _ = airlock.page.views[0]
            airlock.page.decisions.append(SimpleNamespace(export=export, view=view, reviewer=USER, verdict="reject", word="dates", reason="x" * 10, at=fake_page.moment(0)))
        return answer

    airlock.page.request = request


def logs_nobody_out(airlock):
    """The page goes on taking the decisions of a login that the hub does not know any more."""
    real = airlock.page.request
    known = dict(airlock.page.logins)

    def request(cookie, method, path, headers, body):
        if method == "POST":
            airlock.page.logins = dict(known)
        return real(cookie, method, path, headers, body)

    airlock.page.request = request


def another_view(is_it, nth):
    """From the nth review on, the answer to it leads to a view that was there before, of the same person: `is_it` says of which export."""
    def apply(airlock):
        foreign = live_airlock.Export("somebody else", 999, "dave")
        airlock.submit(None, foreign, live_airlock.WAITS)
        airlock.exports[foreign.marker].update(state="in review", bundle=True, received=0, over=0)
        name, real, asked = airlock.exports[foreign.marker]["id"], airlock.page.on_reviews, []
        airlock.page.views += [(str(uuid.uuid4()), name, who) for who in (REVIEWER, SECOND_REVIEWER)]
        airlock.foreign_export = name

        def on_reviews(who, export, fields):
            asked.append(export)
            before = [view for view, of, whose in airlock.page.views if whose == who and is_it(of, export, name)]
            answer = real(who, export, fields)
            return (303, f"/views/{before[0]}", "") if len(asked) >= nth and answer[0] == 303 and before else answer

        airlock.page.on_reviews = on_reviews

    return apply


def writes_only(statuses):
    """The Ingress writes down the requests with these."""
    return instead("ingress_log", lambda log, *_: "".join(line for line in log.splitlines(True) if re.fullmatch(statuses, line.split()[-1])))


def names_in_the_ingress(what, statuses):
    def apply(airlock):
        writes_only(statuses)(airlock)
        instead("ingress_log", lambda log, *_: log + "".join(f'"GET /exports/x/files/{name}"' for run in airlock.exports.values() if run["what"] == what for name in run["files"]))(airlock)

    return apply


def logs_a_cookie(name):
    def apply(airlock):
        real = getattr(airlock, name)

        def log(*args):
            airlock.asked_until_then = len(airlock.cluster.requests)
            found, more = real(*args), f"2030-01-01 10:00:00,000 INFO {live_page.COOKIE}={COOKIES['reviewer'].strip(chr(34))}"
            return [*found, more] if name == "page_log" else f"{found}{more}\n"

        setattr(airlock, name, log)

    return apply


def refused(what):
    return f"refused, and nothing of it is on record: {what}"


ID = "[0-9a-f-]{36}"
INGRESS = whole.INGRESS.partition(" (")[0]
CODE, OUTPUT = "a program with rows as constants passed the check, and the page shows its code whole, with its hash", "the page shows each output whole, with its number, its name and its hash"
REASON = "and the reviewer reads the reason on that view as it was given"
IN_CODE = "the flags are raised: a long constant, and a value that is in the code"
STATEMENTS = "the statements on the page are those of the audit volume, one for one: "
# {what is wrong: (how, the whole name of a check that fails then)}
LOGINS = {
    "the page is on another host": (lambda airlock: airlock.settings.update(domain="other.example.org"), "the page has the host that the configuration of the hub names"),
    **{f"the login of the {role} has ended": (lambda airlock, name=name: airlock.page.log_out(name), f"the {role} is logged in on the page")
       for role, name in zip(COOKIES, (USER, REVIEWER, SECOND_REVIEWER))},
    "the cookies of two are exchanged": (lambda airlock: airlock.page.logins.update({COOKIES["reviewer"].strip('"'): SECOND_REVIEWER}), "the reviewer is the person that these tests need"),
    "the first two are the same person": (lambda airlock: airlock.page.logins.update({COOKIES["requester"].strip('"'): REVIEWER}), "the requester is the person that these tests need"),
    "the reviewers are the same person": (lambda airlock: airlock.page.logins.update({COOKIES["reviewer2"].strip('"'): REVIEWER}), "the reviewer2 is the person that these tests need"),
    "the requester is a reviewer": (lambda airlock: airlock.settings["reviewers"].append(USER), "the requester is the person that these tests need"),
    "the second reviewer is none": (lambda airlock: airlock.settings["reviewers"].remove(SECOND_REVIEWER), "the reviewer2 is the person that these tests need"),
}
BROKEN = LOGINS | {
    # Test 9.
    "a view is on record for somebody else": (instead("views_of", lambda found, *_: [(view, REVIEWER) for view, _ in found]), VIEWS),
    "a view is on record for nobody": (instead("views_of", lambda *_: []), VIEWS),
    "a review leads to a view of the export of somebody else": (another_view(lambda of, export, foreign: of == foreign, 1), VIEWS),
    "a review leads to a view that was there before": (another_view(lambda of, export, foreign: of == export, 1), VIEWS),
    "the hash of the code is another one": (on_page(lambda text: re.sub(r"(<h2>Code, for .*?<p>SHA-256: <code>)[0-9a-f]", r"\1x", text, flags=re.S), f"/views/{ID}"), CODE),
    "the hash of the output is another one": (on_page(lambda text: re.sub(r"(<h2>Outputs</h2>.*?<p>SHA-256: <code>)[0-9a-f]", r"\1x", text, flags=re.S), f"/views/{ID}"), OUTPUT),
    "the name of the output is another one": (shows("files", lambda files: {f"x{name}": content for name, content in files.items()}), OUTPUT),
    "the number of the output is another one": (on_page(lambda text: text.replace("<h3>File 1</h3>", "<h3>File 2</h3>"), f"/views/{ID}"), OUTPUT),
    "the code is cut": (shows("code", lambda code: code[:-40]), CODE),
    "a line of the code is another one": (shows("code", lambda code: code.replace("the second group", "the 2nd group")), CODE),
    **{f"the flag {name} is not raised": (shows("flags", lambda found, name=name: [flag for flag in found if flag.name != name]), IN_CODE) for name in ("long constant", "value in the code")},
    "an output is another one": (shows("files", lambda files: {name: content.replace(b"340", b"341") for name, content in files.items()}), OUTPUT),
    "an output is missing": (shows("files", lambda files: {}), OUTPUT),
    "the output on record is not that of the program": (instead("outputs_on_record", lambda files, *_: {name: content + b"x,20\n" if name.startswith("rows-") else content for name, content in files.items()}),
                                                         OUTPUT),
    "another image ran": (instead("ran", lambda found, *_: (found[0], "another")), "and the image that ran"),
    # Test 10.
    "an export is there at once": (shows_at_once(lambda state: state == "in review"), LOOKS),
    "one that failed is there at once": (shows_at_once(lambda state: state == "failed"), LOOKS),
    "one that was rejected is there at once": (shows_at_once(lambda state: state == "rejected"), LOOKS),
    "the word of a failure is there at once": (own_rule(failures_at_once), LOOKS),
    "an export never comes": (own_rule(lambda airlock, rows, runs: rows[1:]), LOOKS),
    "the list has another order": (own_rule(lambda airlock, rows, runs: rows[::-1]), LOOKS),
    "the page of an export of this hour is there": (answers(200, "GET", f"/exports/{ID}", USER, but=lambda airlock: airlock.cluster.clock < HOUR), LOOKS),
    "the page of an export has another word": (on_page(lambda text: text.replace("small-count", "x"), f"/exports/{ID}"), LOOKS),
    "the page of an export has a hash": (on_page(lambda text: text.replace("<h1>", f"<h1>{'0a' * 32}"), f"/exports/{ID}"), LOOKS),
    "it has a time of day": (on_page(lambda text: text.replace("<h1>", "<h1>10:41"), f"/exports/{ID}"), LOOKS),
    "it has the name of a file": (on_page(lambda text: text.replace("<h1>", "<h1>x.csv"), f"/exports/{ID}"), LOOKS),
    "it has a size": (on_page(lambda text: text.replace("<h1>", "<h1>12 bytes"), f"/exports/{ID}"), LOOKS),
    "it has an exit status": (on_page(lambda text: text.replace("<h1>", "<h1>status 1"), f"/exports/{ID}"), LOOKS),
    "it has a value of an output": (on_page(lambda text: text.replace("<h1>", f"<h1>{live_airlock.GROUPS[1]}"), f"/exports/{ID}"), LOOKS),
    "it has the reason of a reviewer": (lambda airlock: on_page(lambda text: text.replace("<h1>", "<h1>" + "".join(done.reason for done in airlock.page.decisions)), f"/exports/{ID}")(airlock), LOOKS),
    "the list has a hash": (on_page(lambda text: text.replace("<th>State</th>", f"<th>State {'0a' * 32}</th>"), "/exports"), LOOKS),
    "only the list of the reviewer has a time": (on_page(lambda text: text.replace("<th>Why</th>", "<th>10:41</th>"), "/exports", REVIEWER), LOOKS),
    # Wherever it is in an answer, and also in one that says that there is nothing.
    **{f"{what} {where}": (tells(more, "GET", path, status=status), LOOKS) for what, path, status in (
        ("the page of an export has the name of a file", f"/exports/{ID}", 200), ("the list has it", "/exports", 200), ("the refusal of an export of this hour has it", f"/exports/{ID}", 404))
       for where, more in (("in its text", {"text": "x.csv"}), ("in an attribute", {"text": '<p title="x.csv"></p>'}), ("in a comment", {"text": "<!-- x.csv -->"}), ("in a header", {"headers": "\nX-File: x.csv"}))},
    "the refusal of an export of this hour has a value of an output": (tells({"text": live_airlock.GROUPS[0]}, "GET", f"/exports/{ID}", REVIEWER), LOOKS),
    "the refusal of an export of this hour has a hash": (tells({"text": "0a" * 32}, "GET", f"/exports/{ID}", USER), LOOKS),
    # Test 11.
    "a review by a person who is no reviewer: the refusal has the name of a file": (tells({"text": "x.csv"}, "POST", f"/reviews/{ID}", USER), refused("a review by a person who is no reviewer")),
    "the view of a reviewer, for the requester: the refusal has a value of an output": (tells({"text": live_airlock.GROUPS[0]}, "GET", f"/views/{ID}", USER), refused("the view of a reviewer, for the requester")),
    "a review by the reviewer who is the requester: the refusal has a hash": (tells({"text": "0a" * 32}, "POST", f"/reviews/{ID}", REVIEWER), refused("a review by the reviewer who is the requester")),
    "a download: the refusal has the file": (tells({"text": live_airlock.CONSTANT}, "POST", f"/exports/{ID}/files/1", USER), refused("a download")),
    "a decision by the requester: the refusal says where it is": (tells({"headers": "X-Name: x.csv"}, "POST", f"/views/{ID}/reject", USER), refused("a decision by the requester")),
    **{refused_what: (change, refused(refused_what)) for refused_what, change in {
        "a review by a person who is no reviewer": leaves_out("reviewer", "token"),
        "the view of a reviewer, for the requester": answers(200, "GET", f"/views/{ID}", USER),
        "a decision by the requester": decided_by_the_requester,
        "a review by the reviewer who is the requester": leaves_out("own export"),
        "the view of the second reviewer": leaves_out("view of another"),
        "a decision with the view of the second reviewer": leaves_out("view of another"),
        "a decision without the page's Origin": leaves_out("origin"),
        "a decision from another host of the domain": leaves_out("origin"),
        "a decision without the form token": leaves_out("fields", "token"),
        "a decision with the form token of another login": leaves_out("token"),
        "a review that a page on another host of the domain asks for": leaves_out("origin"),
        "an approval": answers(303, "POST", f"/views/{ID}/approve"),
        "a download": answers(200, "POST", f"/exports/{ID}/files/1"),
    }.items()},
    "the record has another word": (instead("decisions_of", lambda found, *_: [(*done[:3], "dates", done[4]) for done in found]), "a rejection with all of that is taken"),
    "the reviewer reads another reason": (on_page(lambda text: text.replace("two spaces", "one space"), f"/views/{ID}"), REASON),
    "a decision has no reason on the page": (on_page(lambda text: re.sub(r'(<li>reject, .*?)<ol class="text">.*?</ol>', r"\1", text, flags=re.S), f"/views/{ID}"), REASON),
    "the reason has lost its line break": (on_page(lambda text: text.replace('&amp;amp;<span class="mark">\u23ce</span></pre></li><li><pre>', "&amp;amp; "), f"/views/{ID}"), REASON),
    "a second decision is taken": (leaves_out("second decision"), "and one by the second reviewer comes too late"),
    "a login that ended leads elsewhere": (answers(302, "GET", "/exports", "", "https://tre-airlock.example.org/login"), "after the logout the page sends its cookie to the login of the hub"),
    "a decision is taken after the logout": (logs_nobody_out, "a decision after the login was revoked is refused, and it is not on record"),
    "an export stays in review": (instead("state", lambda state, *_: state | {"state": "in review"} if state and state["state"] == "rejected" and state["reason"] is None else state,
                                          lambda airlock: len(airlock.page.decisions) == 3), "every export of these tests is decided"),
    # Test 13.
    **{f"{what}: {whose}": (shows("statements", change), STATEMENTS + whose) for whose in ("the program with constants", "the probe") for what, change in {
        "the page has one statement less": lambda found: found[:-1], "it has another order": lambda found: found[::-1], "a line break is a space": lambda found: [text.replace("\n", " ") for text in found]}.items()},
}  # fmt: skip
# Test 7, with the requests that read exports.
BROKEN |= {
    **{f"a URL has the name of a file: {whose}": (names_in_the_ingress(what, writes), INGRESS) for whose, what, writes in (
        ("the program with constants", "CONSTANTS", ".*"), ("the probe", "PROBES", ".*"), ("and the log lacks the refusals", "CONSTANTS", "[23]..|None"), ("and the log lacks the views", "PROBES", "404"))},
    "the page writes down a cookie": (logs_a_cookie("page_log"), whole.NO_LOGIN.format("the page")),
    "the Ingress writes down a cookie": (logs_a_cookie("ingress_log"), whole.NO_LOGIN.format("the Ingress")),
}
# What the tests do not see when the runs end at other times. The airlock does nothing wrong then.
NOT_SEEN = {
    "nothing fails in the hour after the one in which it began": (instead("into_the_hour", lambda _: 2000.0, lambda airlock: len(airlock.exports) == 12), "and they saw that a failure of this hour shows as in progress"),
}
FROM_ELSEWHERE = {f"and they saw that {what}" for what in live_page.SITUATIONS}
CHECKS = {name for _, name in (BROKEN | NOT_SEEN).values()} | FROM_ELSEWHERE


def named(lines, kind):
    """As in test_tre_live_airlock.py, with the names of this file."""
    names = sorted(CHECKS | whole.CHECKS | whole.CHECKS_OFF | whole.THERE, key=len, reverse=True)
    return [next((name for name in names if line[5:] == name or line[5:].startswith(f"{name}: ")), line[5:]) for line in lines if line.startswith(kind)]


def name_of_stop(lines):
    """The check after which nothing more was sent."""
    return next((line.partition("because this is not so: ")[2] for line in lines if line.startswith("STOPPED")), None)


class LivePageTest(whole.Base):
    def check(self, change=lambda airlock: None, *options, cookies=COOKIES):
        status, lines, airlock = super().check(change, *options, cookies=cookies)
        self.assertFalse([line for line in lines if "PLAINTEXT" in line])
        return status, lines, airlock

    def test_a_page_that_keeps_the_contract(self):
        for options, exports, checks in ((), (10, 8), set()), (("--turn-off",), (10, 9), whole.CHECKS_OFF):
            status, lines, airlock = self.check(lambda _: None, *options)
            self.assertEqual([line for line in lines if line.startswith(("FAIL", whole.BY_HAND))], [])
            self.assertEqual(status, 0)
            self.assertEqual(sorted(named(lines, "ok   ")), sorted(CHECKS | whole.CHECKS | whole.THERE | checks))
            people = [run["person"] for run in airlock.exports.values()]
            self.assertEqual((people.count(USER), people.count(REVIEWER)), exports, "the page needs exports of its own")
            # Nothing waits for a reviewer, and each decision is that of somebody who may.
            self.assertEqual({run["state"] for run in airlock.exports.values() if airlock.state_and_word(run)[0] not in ("failed", "rejected")}, set())
            requesters = {run["id"]: run["person"] for run in airlock.exports.values()}
            self.assertTrue(all(done.reviewer not in (requesters[done.export], USER) for done in airlock.page.decisions))
            self.assertEqual([line for line in lines if line.startswith("SKIP") and "manual" not in line and "--slow" not in line], [])

    def test_each_way_to_break_it_is_a_failure(self):
        for what, (change, name) in (BROKEN | NOT_SEEN).items():
            with self.subTest(what):
                status, lines, _ = self.check(change)
                self.assertEqual(status, 1)
                self.assertIn(name, named(lines, "FAIL "))

    def test_nothing_begins_without_the_three_people(self):
        for what, (change, name) in LOGINS.items():
            with self.subTest(what):
                status, lines, airlock = self.check(change)
                self.assertEqual((status, airlock.exports, airlock.calls, airlock.page.decisions), (1, {}, [], []))
                self.assertIn(name, named(lines, "FAIL "))
                # No cookie goes to a host that is not known to be the page.
                self.assertEqual(airlock.cluster.requests == [], what == "the page is on another host")

    def test_a_decision_needs_a_view_that_is_on_record_for_it(self):
        """The page leads to a view of the same person that is about something else. Nothing is read or decided with it, whenever that happens."""
        reviews = 0
        real = fake_page.Page.on_reviews

        def counted(*args):
            nonlocal reviews
            reviews += 1
            return real(*args)

        with mock.patch.object(fake_page.Page, "on_reviews", counted):
            self.check()
        self.assertGreaterEqual(reviews, 8)
        for nth in range(1, reviews + 1):
            with self.subTest(nth):
                status, lines, airlock = self.check(another_view(lambda of, export, foreign: of == foreign, nth))
                of_foreign = {view for view, export, _ in airlock.page.views if export == airlock.foreign_export}
                self.assertEqual((status, [each for each in airlock.page.decisions if each.export == airlock.foreign_export]), (1, []))
                self.assertFalse([path for *_, path, _ in airlock.cluster.requests if path.split("/")[1:2] == ["views"] and path.split("/")[2] in of_foreign])
                # The refusals ask for reviews that no view may come of.
                if name_of_stop(lines):
                    self.assertEqual(name_of_stop(lines), VIEWS)
                    self.assertIn(VIEWS, named(lines, "FAIL "))

    def test_nothing_is_asked_after_a_login_was_written_down(self):
        for name in ("page_log", "ingress_log"):
            status, lines, airlock = self.check(logs_a_cookie(name))
            self.assertEqual((status, name_of_stop(lines)), (1, whole.NO_LOGIN.format("the page" if name == "page_log" else "the Ingress")))
            self.assertEqual(len(airlock.cluster.requests), airlock.asked_until_then)

    def test_a_log_of_the_ingress_that_lacks_requests(self):
        """It shows nothing of what it lacks, whatever else it has. That is no failure, and it does not pass."""
        for statuses, has in (("[23]..", None), ("404", "a line"), ("x", "no line"), ("302|404", "a line")):
            with self.subTest(statuses):
                status, lines, _ = self.check(writes_only(statuses))
                self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
                found = [line for line in lines if line.endswith(whole.INGRESS)]
                if has is None:
                    # The views are there, and that is what counts.
                    self.assertEqual((status, lines.count(f"ok   {INGRESS}")), (0, 1))
                    continue
                self.assertEqual((status, len(found), f"ok   {INGRESS}" in lines), (1, 2, False))
                lacks, views = re.match(r"NOT SHOWN \(no name is in it, but it lacks (\d+) of the (\d+) views", found[0]).groups()
                self.assertTrue(0 < int(lacks) <= int(views) == 8 and f"and has {has} for a path that the page does not have" in found[0], found[0])

    def test_the_folder_of_the_cookies(self):
        name = live_page.COOKIE
        for text in ("x" * 40, f"{name}={'x' * 40}\n", f'"{"x" * 40}"', f'{name}="{"x" * 40}"\n'):
            with tempfile.TemporaryDirectory() as folder:
                for role in live_page.ROLES:
                    Path(folder, role).write_text(text)
                self.assertEqual(live_page.cookies_in(Path(folder)), dict.fromkeys(live_page.ROLES, "x" * 40))
        for wrong in ({}, COOKIES | {"reviewer2": ""}, COOKIES | {"reviewer": "x" * 39}, COOKIES | {"reviewer": f"{'x' * 40}; other={'y' * 40}"}, COOKIES | {"requester": f"{'x' * 40}\r\nHost: y"}):
            status, lines, airlock = self.check(cookies=wrong)
            self.assertEqual((status, airlock.exports, airlock.cluster.requests), (1, {}, []))
            self.assertTrue([line for line in lines if line.startswith("FAIL all checks of this section ran (The state before anything is changed): could not check: Stopped: the file for the ")])

    def test_the_report_knows_what_logs_in(self):
        reports, real = [], live_check.Report.finish
        with mock.patch.object(live_check.Report, "finish", lambda report: reports.append(report) or real(report)):
            self.check()
        self.assertLessEqual({cookie.strip('"') for cookie in COOKIES.values()} | {f"PLAINTEXT-token-of-{who}" for who in (REVIEWER, SECOND_REVIEWER)}, reports[0].secrets)

    def test_when_the_operator_does_not_log_the_second_reviewer_out(self):
        with mock.patch.object(whole.Airlock, "sync", lambda *_: None):
            status, lines, airlock = self.check()
        self.assertEqual(status, 1)
        self.assertTrue([line for line in lines if "the page does not know the login of the second reviewer any more: not within 3600 seconds" in line])

    def test_the_rule_of_the_contract(self):
        """Just before, at and after a full hour. The table of the contract by hand, and not the function that the live tests use."""
        ten = datetime.datetime(2030, 1, 2, 10, tzinfo=datetime.timezone.utc).timestamp()

        def seen(state, received, ended=None, word=None, until=None):
            fact = {"id": "x", "state": state, "word": word, "received": ten + received, "failed": ended and ten + ended if state == "failed" else None,
                    "reviewed": ended and ten + ended if state != "failed" else None, "review_until": until and ten + until, "hour": ten}  # fmt: skip
            return live_page.seen(fact)

        day = "2030-01-02"
        for state in ("submitted", "running", "failed", "in review", "rejected", "expired", "void"):
            self.assertIsNone(seen(state, 0.001, 1))
            self.assertIsNotNone(seen(state, -0.001, 1))
        for state, ended, word, expected in (
            ("submitted", None, None, "in progress"), ("running", None, None, "in progress"), ("failed", 0.001, "files", "in progress"), ("failed", -0.001, "files", "failed"),
            ("in review", 0.001, None, "in progress"), ("in review", -0.001, None, "in review"), ("rejected", 0.001, "dates", "rejected"), ("void", 0.001, None, "void"),
        ):  # fmt: skip
            self.assertEqual(seen(state, -60, ended, word), (day, expected, word if expected not in ("in progress",) else None), (state, ended))
        self.assertEqual([seen("expired", -60, -30, until=until)[1] for until in (0.001, -0.001, None)], ["in review", "expired", "expired"])
        self.assertEqual(seen("rejected", -11 * HOUR, -30, "dates")[0], "2030-01-01")

    def test_the_order_of_the_list(self):
        facts = [{"id": name, "state": "failed", "word": "code", "received": day * 86400.0, "failed": day * 86400.0, "reviewed": None, "review_until": None, "hour": 9e9} for name, day in (("b", 1), ("c", 2), ("a", 1), ("d", 2))]
        self.assertEqual([row[0] for row in live_page.expected(facts)], ["c", "d", "a", "b"])


if __name__ == "__main__":
    unittest.main()
