"""live_page.py without a cluster: the three people of tests 9 to 11 and 13 of docs/tre-airlock.md, on the airlock of test_tre_live_airlock.py.

Its page is the model in fake_page.py. Here each check of live_page.py is shown to fail when the page, or what
is on record, breaks the contract in one place. verify_airlock_controller.py runs the same against the real page.
"""
import dataclasses
import datetime
import re
import tempfile
import unittest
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

LOOKS = live_page.LOOKS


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


def refused(what):
    return f"refused, and nothing of it is on record: {what}"


ID = "[0-9a-f-]{36}"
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
    "a view is on record for somebody else": (instead("views_of", lambda found, *_: [(view, REVIEWER) for view, _ in found]), "a view is on record for the person who opened it"),
    "the code is cut": (shows("code", lambda code: code[:-40]), "a program with rows as constants passed the check, and the page shows its code whole"),
    "a line of the code is another one": (shows("code", lambda code: code.replace("the second group", "the 2nd group")), "a program with rows as constants passed the check, and the page shows its code whole"),
    **{f"the flag {name} is not raised": (shows("flags", lambda found, name=name: [flag for flag in found if flag.name != name]), IN_CODE) for name in ("long constant", "value in the code")},
    "an output is another one": (shows("files", lambda files: {name: content.replace(b"340", b"341") for name, content in files.items()}), "the page shows each output whole"),
    "an output is missing": (shows("files", lambda files: {}), "the page shows each output whole"),
    "the output on record is not that of the program": (instead("outputs_on_record", lambda files, *_: {name: content + b"x,20\n" if name.startswith("rows-") else content for name, content in files.items()}),
                                                         "the page shows each output whole"),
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
    # Test 11.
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
    "a second decision is taken": (leaves_out("second decision"), "and one by the second reviewer comes too late"),
    "a login that ended leads elsewhere": (answers(302, "GET", "/exports", "", "https://tre-airlock.example.org/login"), "after the logout the page sends its cookie to the login of the hub"),
    "a decision is taken after the logout": (logs_nobody_out, "a decision after the login was revoked is refused, and it is not on record"),
    "an export stays in review": (instead("state", lambda state, *_: state | {"state": "in review"} if state and state["state"] == "rejected" and state["reason"] is None else state,
                                          lambda airlock: len(airlock.page.decisions) == 3), "every export of these tests is decided"),
    # Test 13.
    **{f"{what}: {whose}": (shows("statements", change), STATEMENTS + whose) for whose in ("the program with constants", "the probe") for what, change in {
        "the page has one statement less": lambda found: found[:-1], "it has another order": lambda found: found[::-1], "a line break is a space": lambda found: [text.replace("\n", " ") for text in found]}.items()},
}  # fmt: skip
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
