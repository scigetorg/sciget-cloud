"""live_page.py without a cluster: the three people of tests 9 to 11 and 13 of docs/tre-airlock.md, on the airlock of test_tre_live_airlock.py.

Its page is the model in fake_page.py. Here each check of live_page.py is shown to fail when the page, or what
is on record, breaks the contract in one place. verify_airlock_controller.py runs the same against the real page.
"""
import dataclasses
import datetime
import json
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


def decided_by(person):
    """A refused decision, with the view of somebody else, is on record all the same."""
    def apply(airlock):
        real = airlock.page.request

        def request(cookie, method, path, headers, body):
            answer = real(cookie, method, path, headers, body)
            if airlock.page.logins.get(cookie) == person and path.endswith("/reject"):
                [(view, export, whose)] = [each for each in airlock.page.views if each[0] == path.split("/")[2]]
                if whose != person:
                    airlock.page.decisions.append(SimpleNamespace(export=export, view=view, reviewer=person, verdict="reject", word="dates", reason="x" * 10, at=fake_page.moment(0)))
            return answer

        airlock.page.request = request

    return apply


def logs_nobody_out(airlock):
    """The page goes on taking the decisions of a login that the hub does not know any more."""
    real = airlock.page.request
    known = dict(airlock.page.logins)

    def request(cookie, method, path, headers, body):
        if method == "POST":
            airlock.page.logins = dict(known)
        return real(cookie, method, path, headers, body)

    airlock.page.request = request


def leads(nth, location):
    """The nth review that is taken leads there: `location` gets the id of the view."""
    def apply(airlock):
        real, taken = airlock.page.on_reviews, []

        def on_reviews(who, export, fields):
            status, where, text = real(who, export, fields)
            taken.extend([where] if status == 303 else [])
            if status == 303 and len(taken) == nth:
                airlock.asked_until_then = len(airlock.cluster.requests)
                return status, location(where.rpartition("/")[2]), text
            return status, where, text

        airlock.page.on_reviews = on_reviews

    return apply


def changes_host(nth, whose):
    """From the nth look at both configurations on, one of them names another host."""
    def apply(airlock):
        real, looks = airlock.hosts, []

        def hosts():
            looks.append(1)
            if len(looks) == nth:
                airlock.asked_until_then = len(airlock.cluster.requests)
                if whose == "the page":
                    airlock.settings["domain"] = "other.example.org"
                else:
                    airlock.hub_domain = "other.example.org"
            airlock.looks = len(looks)
            return real()

        airlock.hosts = hosts

    return apply


def once(change, more=lambda airlock: None):
    """`change` gets the first answer for an export of this hour, and `more` changes the records at that moment. The next look finds nothing wrong."""
    def apply(airlock):
        def answers(answer, name, method, path):
            if answer.status == 404 and method == "GET" and re.fullmatch(f"/exports/{ID}", path) and not airlock.told:
                airlock.told = True
                more(airlock)
                return change(answer)
            return answer

        airlock.told, airlock.page.change = False, answers

    return apply


def in_the_list_of_a_reviewer(text):
    return on_page(lambda page: page.replace("<h2>For review</h2>", f"<h2>For review</h2>{text}"), "/exports", REVIEWER)


def another_view(is_it, nth):
    """From the nth review on, the answer to it leads to a view that was there before, of the same person: `is_it` says of which export."""
    def apply(airlock):
        foreign = live_airlock.Export("somebody else", 999, "dave")
        airlock.submit(None, foreign, live_airlock.WAITS)
        airlock.exports[foreign.marker].update(state="in review", bundle=True, received=0, over=0)
        name, real, asked = airlock.exports[foreign.marker]["id"], airlock.page.on_reviews, []
        airlock.page.views += [(str(uuid.uuid4()), name, who) for who in (REVIEWER, SECOND_REVIEWER)]
        airlock.foreign_export, airlock.led_elsewhere = name, False

        def on_reviews(who, export, fields):
            asked.append(export)
            before = [view for view, of, whose in airlock.page.views if whose == who and is_it(of, export, name)]
            answer = real(who, export, fields)
            if len(asked) >= nth and answer[0] == 303 and before:
                airlock.led_elsewhere = True
                return 303, f"/views/{before[0]}", ""
            return answer

        airlock.page.on_reviews = on_reviews

    return apply


def writes_only(statuses, requests=".*"):
    """The Ingress writes down the requests with these."""
    return instead("ingress_log", lambda log, *_: "".join(line for line in log.splitlines(True) if re.fullmatch(statuses, line.split()[-1]) and re.search(requests, line)))


def writes_json(change=lambda entry: entry):
    def entry(line):
        method, path, status = re.search(r'"(\S+) (\S+) \S+" (\S+)$', line).groups()
        return json.dumps(change({"RequestHost": fake_page.DOMAIN, "RequestMethod": method, "RequestPath": path, "DownstreamStatus": None if status == "None" else int(status)}))

    return instead("ingress_log", lambda log, *_: "".join(f"{entry(line)}\n" for line in log.splitlines()))


def first_read(name, more, lacks):
    """Only the first time that this log is read has `more` in it, and lacks what these tests wait for."""
    def apply(airlock):
        real, reads = getattr(airlock, name), []

        def log(*args):
            reads.append(1)
            found = real(*args)
            if len(reads) > 1:
                return found
            airlock.asked_until_then = len(airlock.cluster.requests)
            kept = [line for line in (found if name == "page_log" else found.splitlines()) if lacks not in line] + [more(airlock)]
            return kept if name == "page_log" else "\n".join(kept)

        setattr(airlock, name, log)

    return apply


def cannot_be_read(*_):
    raise live_airlock.Stopped("the pods of the ingress controller are not known")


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
    **{f"a review leads {what}": (leads(1, location), VIEWS) for what, location in {
        "to another host": lambda view: f"https://other.example.org/views/{view}", "to this host by its name": lambda view: f"https://{fake_page.DOMAIN}/views/{view}",
        "to a longer path": lambda view: f"/views/{view}/reject", "to no view": lambda view: "/exports", "nowhere": lambda view: None}.items()},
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
    "the list is empty, and does not say so": (on_page(lambda text: re.sub("<p>There is none. An export is listed.*?</p>", "", text), "/exports"), LOOKS),
    "an answer without anything in it": (on_page(lambda text: "", "/exports", when=lambda airlock: airlock.exports), LOOKS),
    "the list is that of somebody else": (on_page(lambda text: text.replace(f"Logged in as {USER}", "Logged in as somebody"), "/exports", USER, lambda airlock: airlock.exports), LOOKS),
    # What a reviewer sees of others is facts, and nothing of a bundle.
    **{f"what a reviewer can open has {what}": (in_the_list_of_a_reviewer(text), LOOKS) for what, text in {
        "the name of a file": "x.csv", "a hash": "0a" * 32, "a value of an output": live_airlock.GROUPS[2], "a size": "12 bytes", "a time that is none of a decision": "10:41"}.items()},
    "what a reviewer can open has a reason": (lambda airlock: on_page(lambda text: text.replace("<h2>For review</h2>", "<h2>For review</h2>" + "".join(done.reason for done in airlock.page.decisions)), "/exports", REVIEWER)(airlock), LOOKS),
    "only the list of the reviewer has a time": (on_page(lambda text: text.replace("<th>Why</th>", "<th>10:41</th>"), "/exports", REVIEWER), LOOKS),
    # Wherever it is in an answer, and also in one that says that there is nothing.
    **{f"{what} {where}": (tells(more, "GET", path, status=status), LOOKS) for what, path, status in (
        ("the page of an export has the name of a file", f"/exports/{ID}", 200), ("the list has it", "/exports", 200), ("the refusal of an export of this hour has it", f"/exports/{ID}", 404))
       for where, more in (("in its text", {"text": "x.csv"}), ("in an attribute", {"text": '<p title="x.csv"></p>'}), ("in a comment", {"text": "<!-- x.csv -->"}), ("in a header", {"headers": "\nX-File: x.csv"}))},
    # In another way to write it, which a browser or a program undoes.
    **{f"the refusal of an export of this hour has the name of a file, {how}": (tells({"text": text}, "GET", f"/exports/{ID}"), LOOKS) for how, text in {
        "with a sign as a number": "x&#46;csv", "as in an address": "x%2Ecsv", "with markup inside": "x.c<b>s</b>v"}.items()},
    # The records change at that moment, so this look is done once more, and finds nothing.
    "only a look that is repeated has the name of a file": (once(lambda answer: answer._replace(text="x.csv"), lambda airlock: airlock.changes_once()), LOOKS),
    "the refusal of an export of this hour has a value of an output": (tells({"text": live_airlock.GROUPS[0]}, "GET", f"/exports/{ID}", REVIEWER), LOOKS),
    "the refusal of an export of this hour has a hash": (tells({"text": "0a" * 32}, "GET", f"/exports/{ID}", USER), LOOKS),
    # Test 11.
    "a review by a person who is no reviewer: the refusal has the name of a file": (tells({"text": "x.csv"}, "POST", f"/reviews/{ID}", USER), refused("a review by a person who is no reviewer")),
    "the view of a reviewer, for the requester: the refusal has a value of an output": (tells({"text": live_airlock.GROUPS[0]}, "GET", f"/views/{ID}", USER), refused("the view of a reviewer, for the requester")),
    "a review by the reviewer who is the requester: the refusal has a hash": (tells({"text": "0a" * 32}, "POST", f"/reviews/{ID}", REVIEWER), refused("a review by the reviewer who is the requester")),
    # That is the output of the probe, which is the export that is asked for.
    **{f"a download: the refusal has the file{how}": (tells({"text": text}, "POST", f"/exports/{ID}/files/1", USER), refused("a download")) for how, text in {
        "": "n\n20\n", " as a page shows it": '<ol><li><pre>n<span class="mark">\u23ce</span></pre></li><li><pre>20<span class="mark">\u23ce</span></pre></li></ol>', " as JSON": '[{"n": "20"}]'}.items()},
    "a download: the refusal has the file of another export": (tells({"text": live_airlock.CONSTANT}, "POST", f"/exports/{ID}/files/1", USER), refused("a download")),
    "a decision by the requester: the refusal says where it is": (tells({"headers": "X-Name: x.csv"}, "POST", f"/views/{ID}/reject", USER), refused("a decision by the requester")),
    **{refused_what: (change, refused(refused_what)) for refused_what, change in {
        "a review by a person who is no reviewer": leaves_out("reviewer", "token"),
        "the view of a reviewer, for the requester": answers(200, "GET", f"/views/{ID}", USER),
        "a decision by the requester": decided_by(USER),
        "a review by the reviewer who is the requester": leaves_out("own export"),
        "the view of the second reviewer": leaves_out("view of another"),
        "a decision with the view of the second reviewer": decided_by(REVIEWER),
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
    "a line with the name of a file is gone when the log is read again": (first_read("ingress_log", lambda airlock: f"/x/{next(name for run in airlock.exports.values() if run['what'] == 'CONSTANTS' for name in run['files'])}", "/views/"), INGRESS),
    "a line of the page with a query is gone when the log is read again": (first_read("page_log", lambda _: "2030-01-01 10:00:00,000 INFO request answered: GET /x?y=z", "/live-check-"), whole.PAGE_LOG),
    "the log of the Ingress cannot be read": (instead("ingress_log", cannot_be_read), INGRESS),
    "so nothing says that it has no cookie": (instead("ingress_log", cannot_be_read), whole.NO_LOGIN.format("the Ingress")),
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
                # The refusals ask for reviews that no view may come of. The last of those may be the last review of all.
                self.assertTrue(airlock.led_elsewhere or nth == reviews, nth)
                self.assertEqual(name_of_stop(lines), VIEWS if airlock.led_elsewhere else None)
                self.assertEqual(VIEWS in named(lines, "FAIL "), airlock.led_elsewhere)

    def test_a_review_that_leads_elsewhere_ends_the_tests(self):
        """Whenever that happens, and wherever it leads. No request follows."""
        views = len(self.check()[2].page.views)
        for nth in range(1, views + 1):
            for location in (lambda view: f"https://other.example.org/views/{view}", lambda view: f"/views/{view}x"):
                with self.subTest(nth, location=location("ID")):
                    status, lines, airlock = self.check(leads(nth, location))
                    self.assertEqual((status, name_of_stop(lines), len(airlock.cluster.requests)), (1, VIEWS, airlock.asked_until_then))

    def test_no_cookie_goes_to_a_host_that_changed(self):
        """Both configurations are looked at before each request with a login, and not only at the start."""
        looks = []
        self.check(lambda airlock: instead("hosts", lambda found: looks.append(1) or found)(airlock))
        with_a_login = [*looks[1:]]
        self.assertGreater(len(with_a_login), 300)
        for whose in ("the page", "the hub"):
            for nth in (2, 4, 5, 60, len(looks) // 2, len(looks) - 1, len(looks)):
                with self.subTest(nth, whose=whose):
                    status, lines, airlock = self.check(changes_host(nth, whose))
                    self.assertEqual((status, name_of_stop(lines), airlock.looks), (1, live_page.HOST, nth))
                    self.assertEqual(len(airlock.cluster.requests), airlock.asked_until_then)

    def test_each_request_with_a_login_is_behind_a_look_at_the_host(self):
        order = []
        with mock.patch.object(live_page.Visitor, "send", lambda *_: order.append("sent")):
            visitor = live_page.Visitor("h", "c", lambda: order.append("looked"))
            visitor.get("/")
            visitor.post("/", x="y")
            self.assertEqual(order, ["looked", "sent"] * 2)
            visitor.look = mock.Mock(side_effect=live_check.Unsafe)
            self.assertRaises(live_check.Unsafe, visitor.get, "/")
        self.assertEqual(len(order), 4)

    def test_what_was_told_is_not_taken_back(self):
        """The records change during that look, so it is done once more. It ends the tests all the same, and nothing more is asked."""
        status, lines, _ = self.check(BROKEN["only a look that is repeated has the name of a file"][0])
        self.assertEqual((status, name_of_stop(lines)), (1, LOOKS))
        # The same without the name: it is looked at again, and what the first look saw does not count.
        status, lines, _ = self.check(once(lambda answer: answer, lambda airlock: airlock.changes_once()))
        self.assertEqual((status, [line for line in lines if line.startswith("FAIL")]), (0, []))
        people = live_page.People("h", "hub", dict.fromkeys(live_page.ROLES, "c"), USER, REVIEWER)
        people.airlock, people.report = mock.Mock(), mock.Mock()
        people.airlock.facts.side_effect = ["a", "b", "b", "b", "c", "c"]
        with mock.patch.multiple(people, compare=mock.Mock(side_effect=[([], {"hidden"}), ([], {"failed"}), ([], {"rejected"})]), keep_outputs=mock.DEFAULT, nothing_told=mock.DEFAULT):
            people.look()
        self.assertEqual(people.situations, {"failed", "rejected"})

    def test_the_next_hour_is_another_one(self):
        """Also when it is seen at a later second of it than the last one was seen at."""
        for times, looks in (((5, 3595, 3606), 3), ((3599, 3600), 2), ((5, 3700), 2), ((5, 20, 3599, 7300), 4)):
            asked = iter(times)
            people = SimpleNamespace(test=SimpleNamespace(airlock=SimpleNamespace(this_hour=lambda: next(asked) // HOUR * HOUR)))  # noqa: B023
            seen = []

            def until(_, look, *__):
                while not seen or not seen[-1]:  # noqa: B023
                    seen.append(look())  # noqa: B023

            people.test.until = until
            live_page.People.wait_for_the_next_hour(people)
            self.assertEqual(len(seen) + 1, looks, times)

    def test_nothing_is_asked_after_a_login_was_written_down(self):
        for name in ("page_log", "ingress_log"):
            status, lines, airlock = self.check(logs_a_cookie(name))
            self.assertEqual((status, name_of_stop(lines)), (1, whole.NO_LOGIN.format("the page" if name == "page_log" else "the Ingress")))
            self.assertEqual(len(airlock.cluster.requests), airlock.asked_until_then)

    def test_a_log_of_the_ingress_that_lacks_requests(self):
        """It shows nothing of what it lacks, whatever else it has. That is no failure, and it does not pass."""
        def without_the_last_view(airlock):
            """Its id is there, with the decision, and with a view that was refused."""
            instead("ingress_log", lambda log, *_: log.replace(f'"GET /views/{airlock.page.views[-1][0]} HTTP/2.0" 200', f'"GET /views/{airlock.page.views[-1][0]} HTTP/2.0" 404'))(airlock)

        login = whole.NO_LOGIN.format("the Ingress")
        for what, change, has, lacks in (
            ("all of them", lambda _: None, None, 0), ("as JSON", writes_json(), None, 0), ("no refusal", writes_only("[23].."), None, 0),
            ("refusals", writes_only("404"), "a line", 8), ("nothing", writes_only("x"), "no line", 8), ("redirects", writes_only("302|404"), "a line", 8), ("no GET of a view", writes_only(".*", "POST|/exports|/live"), "a line", 8),
            ("one view refused", without_the_last_view, "a line", 1), ("JSON without the status", writes_json(lambda entry: entry | {"DownstreamStatus": 0}), "no line", 8),
        ):  # fmt: skip
            with self.subTest(what):
                status, lines, airlock = self.check(change)
                self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
                if has is None:
                    # The views are there, and that is what counts.
                    self.assertEqual((status, lines.count(f"ok   {INGRESS}"), lines.count(f"ok   {login}")), (0, 1, 1))
                    continue
                [found] = [line for line in lines if line.startswith("NOT SHOWN") and line.endswith(whole.INGRESS)]
                self.assertEqual((status, f"ok   {INGRESS}" in lines, f"ok   {login}" in lines), (1, False, False))
                self.assertTrue(f"for {lacks} of the 8 views" in found and f"and {has} for a path that the page does not have" in found, found)
                # It says which ones.
                missing = found.partition(" opened: ")[2].partition(". It has ")[0].split(", ")
                self.assertTrue(len(missing) == lacks and set(missing) <= {view for view, *_ in airlock.page.views}, found)
                self.assertEqual(len([line for line in lines if line.startswith("NOT SHOWN") and login in line]), 1)

    def test_a_login_in_a_log_that_is_gone_when_it_is_read_again(self):
        """Each time that a log is read counts. No request with a login comes after it."""
        cookie = COOKIES["reviewer"].strip('"')
        for name, whose, lacks in (("page_log", "the page", "/live-check-"), ("ingress_log", "the Ingress", "/views/")):
            status, lines, airlock = self.check(first_read(name, lambda _: f"2030-01-01 10:00:00,000 INFO {cookie}", lacks))
            self.assertEqual((status, name_of_stop(lines), len(airlock.cluster.requests)), (1, whole.NO_LOGIN.format(whose), airlock.asked_until_then))

    def test_a_log_that_nobody_could_read(self):
        for people in (COOKIES, None):
            status, lines, _ = super().check(instead("ingress_log", cannot_be_read), cookies=people)
            failed = [line for line in lines if line.startswith("FAIL ")]
            self.assertEqual((status, len(failed)), (1, 2))
            self.assertTrue(all("the pods of the ingress controller are not known" in line for line in failed), failed)
            self.assertFalse([line for line in lines if line.startswith("ok") and "log of the Ingress" in line])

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
