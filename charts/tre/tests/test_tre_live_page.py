"""live_page.py without a cluster: the three people of tests 1 and 9 to 13 of docs/tre-airlock.md, on the airlock of test_tre_live_airlock.py.

Its page is the model in fake_page.py. Here each check of live_page.py is shown to fail when the page, or what
is on record, breaks the contract in one place. verify_airlock_controller.py runs the same against the real page.
"""
import base64
import contextlib
import datetime
import itertools
import json
import re
import tempfile
import threading
import time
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
from test_tre_live_airlock import in_the_log, instead

LOOKS, TOLD, VIEWS = live_page.LOOKS, live_page.TOLD, live_page.VIEWS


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


def tells(more, method, path, who=".*", status=404, when=lambda airlock: True):
    """An answer with this status has more in it than it may, somewhere: `more` has the parts of it that change."""
    def apply(airlock):
        def answers(answer, name, asked, where):
            is_it = answer.status == status and asked == method and re.fullmatch(path, where) and re.fullmatch(who, name or "") and when(airlock)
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
    return SimpleNamespace(id=run["id"], received=fake_page.moment(run["received"])[:10], state=state or found, word=None if state else word, window_until=None, files=())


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


def decided_by(person, verdict="reject"):
    """A refused decision, with the view of somebody else, is on record all the same."""
    def apply(airlock):
        real = airlock.page.request

        def request(cookie, method, path, headers, body):
            answer = real(cookie, method, path, headers, body)
            if airlock.page.logins.get(cookie) == person and path.endswith(f"/{verdict}"):
                [(view, export, whose)] = [each for each in airlock.page.views if each[0] == path.split("/")[2]]
                if whose != person:
                    airlock.page.decisions.append(SimpleNamespace(export=export, view=view, reviewer=person, verdict=verdict, word="dates", reason="x" * 10, at=fake_page.moment(0)))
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


def only_during_a_change(change):
    """The page is wrong only between two looks at records that differ. In each look the next try finds nothing wrong."""
    def apply(airlock):
        page = airlock.page
        good = page.own, page.change
        change(airlock)
        bad = page.own, page.change
        airlock.changes_in_each_look()
        page.own = lambda *args: (bad if airlock.is_changing else good)[0](*args)
        page.change = lambda *args: (bad if airlock.is_changing else good)[1](*args)

    return apply


def once_after_the_logout(before=lambda airlock: None, more=lambda airlock: ""):
    """The first list that the second reviewer asks for while their login ends has a row that is not theirs, or another text, and the next ones are right."""
    def apply(airlock):
        sync, own, change, asked = airlock.sync, airlock.page.own, airlock.page.change, []

        def ends_soon(text):
            if text.startswith("Now log "):
                asked.append(None)
                before(airlock)
            else:
                sync(text)

        def rows(person):
            if person != SECOND_REVIEWER or len(asked) != 1:
                return own(person)
            asked.append(None)
            airlock.page.log_out(person)
            return own(person) if more(airlock) else [row(airlock, next(iter(airlock.page.runs().values())))]

        def answers(answer, name, method, path):
            answer = change(answer, name, method, path)
            is_it = len(asked) == 2 and name == SECOND_REVIEWER
            asked.extend([None] if is_it else [])
            return answer._replace(text=answer.text + more(airlock)) if is_it else answer

        airlock.sync, airlock.page.own, airlock.page.change = ends_soon, rows, answers

    return apply


def file_of_a_failed_run(airlock):
    return next(name for run in airlock.exports.values() if run["what"] == "LEAVES" and run["files"] for name in run["files"])


def the_records_fail_once(name="ids", nth=1):
    """At the nth question of this kind from now on. The first one for ids, and the second one for facts, come after the next answer of the page."""
    def apply(airlock):
        real, asked = getattr(airlock, name), []

        def fails(*given):
            asked.append(None)
            if len(asked) == nth:
                raise live_airlock.Stopped("the records")
            return real(*given)

        setattr(airlock, name, fails)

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
    """Only the first time that this log is read has `more` in it, in one pod, and lacks what these tests wait for."""
    def apply(airlock):
        real, reads = getattr(airlock, name), []

        def log(pod, *more_of_it):
            found = real(pod, *more_of_it)
            if pod in reads:
                return found
            reads.append(pod)
            airlock.asked_until_then = len(airlock.cluster.requests)
            return "".join(f"{line}\n" for line in [line for line in found.splitlines() if lacks not in line] + [more(airlock)] * (len(reads) == 1))

        setattr(airlock, name, log)

    return apply


def cannot_be_read(*_):
    raise live_airlock.Stopped("the pods of the ingress controller are not known")


def of_pod(nth, change):
    """What the nth pod of the Ingress says, counted from 0. `change` gets its text."""
    return lambda airlock: instead("ingress_log", lambda log, pod, _: change(log) if pod == airlock.ingress_pods()[nth] else log)(airlock)


def both(*changes):
    return lambda airlock: [change(airlock) for change in changes] and None


def names_in_the_ingress(what, statuses):
    def apply(airlock):
        writes_only(statuses)(airlock)
        instead("ingress_log", lambda log, *_: log + "".join(f'"GET /exports/x/files/{name}"' for run in airlock.exports.values() if run["what"] == what for name in run["files"]))(airlock)

    return apply


A_COOKIE = f"2030-01-01 10:00:00,000 INFO {live_page.COOKIE}={COOKIES['reviewer'].strip(chr(34))}\n"


def logs_a_cookie(name):
    def apply(airlock):
        real = getattr(airlock, name)

        def log(*args):
            airlock.asked_until_then = len(airlock.cluster.requests)
            return real(*args) + A_COOKIE

        setattr(airlock, name, log)

    return apply


def beside_the_nth_request(nth):
    """The Ingress writes the cookie down once, at the moment of this request with a login. Its log says so for as far back as it is asked."""
    def apply(airlock):
        real, requests = airlock.ingress_log, airlock.cluster.requests

        def log(pod, seconds):
            of_the_page = [at for (host, *_), at in zip(requests, requests.moments, strict=True) if host == fake_page.DOMAIN]
            is_in_it = of_the_page[nth] >= time.monotonic() - seconds
            return real(pod, seconds) + A_COOKIE * is_in_it

        airlock.ingress_log = log

    return apply


def refused(what):
    return f"refused, and nothing of it is on record: {what}"


def undelivered(what):
    return f"refused, and no delivery is on record: {what}"


def counts_of(airlock):
    """The export whose file these tests download, or None before it is there."""
    return next((run for run in airlock.exports.values() if run["what"] == "COUNTS"), None)


def is_out(airlock):
    """Its approval is on record, and its requester can see it."""
    run = counts_of(airlock)
    return bool(run and airlock.window_until(run)) and not is_hidden(airlock, run)


def is_withdrawn(airlock):
    run = counts_of(airlock)
    return bool(run) and airlock.state_and_word(run)[0] == "withdrawn"


def leaves_out_later(*names, when=is_out):
    """The page does not have these checks from the moment on when that export can be downloaded."""
    def apply(airlock):
        real = airlock.page.refuses
        airlock.page.refuses = lambda what, so: real(what, so) and not (what in names and when(airlock))

    return apply


def of_the_download(change, method="POST", more="/files/1", who=USER, when=is_out, export=counts_of):
    """`change` gets the answer of the page to this request about that export."""
    def apply(airlock):
        def answers(answer, name, asked, where):
            is_it = asked == method and name == who and when(airlock) and where == f"/exports/{export(airlock)['id']}{more}"
            return change(answer) if is_it else answer

        airlock.page.change = answers

    return apply


def another_status(status, **where):
    return of_the_download(lambda answer: answer._replace(status=status, text="", body=b"", headers=""), **where)


def with_headers(old, new):
    return of_the_download(lambda answer: answer._replace(headers=answer.headers.replace(old, new)))


def another_file(content):
    return of_the_download(lambda answer: answer._replace(text=content.decode(), body=content) if answer.status == 200 else answer)


def on_its_page(old, new, when=is_out):
    return of_the_download(lambda answer: answer._replace(text=answer.text.replace(old, new)), "GET", "", when=when)


def constants_of(airlock):
    return next(run for run in airlock.exports.values() if run["what"] == "CONSTANTS")


ID = "[0-9a-f-]{36}"
INGRESS = whole.INGRESS.partition(" (")[0]
CODE, OUTPUT = "a program with rows as constants passed the check, and the page shows its code whole, with its hash", "the page shows each output whole, with its number, its name and its hash"
REASON = "and the reviewer reads the reason on that view as it was given"
IN_CODE = "the flags are raised: a long constant, and a value that is in the code"
STATEMENTS = "the statements on the page are those of the audit volume, one for one: "
SEES, APPROVED = "the reviewer sees each file whole, with the hash of what is on record: ", "the approval is on record once, with the view, the reviewer and the reason: "
FILES, HEADERS = "the page of the export has each file with its number, name and size, and the end of the downloads", "it comes with the name on record, and no browser shows, guesses or keeps it"
AFTER_THE_WITHDRAWAL = "after a rejection of the approved export the next download fails, while the backup is suspended"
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
    "the page of an export has a hash": (on_page(lambda text: text.replace("<h1>", f"<h1>{'0a' * 32}"), f"/exports/{ID}"), TOLD),
    "it has a time of day": (on_page(lambda text: text.replace("<h1>", "<h1>10:41"), f"/exports/{ID}"), TOLD),
    "it has the name of a file": (on_page(lambda text: text.replace("<h1>", "<h1>x.csv"), f"/exports/{ID}"), TOLD),
    "it has a size": (on_page(lambda text: text.replace("<h1>", "<h1>12 bytes"), f"/exports/{ID}"), TOLD),
    "it has an exit status": (on_page(lambda text: text.replace("<h1>", "<h1>status 1"), f"/exports/{ID}"), TOLD),
    "it has a value of an output": (on_page(lambda text: text.replace("<h1>", f"<h1>{live_airlock.GROUPS[1]}"), f"/exports/{ID}"), TOLD),
    "it has the reason of a reviewer": (lambda airlock: on_page(lambda text: text.replace("<h1>", "<h1>" + "".join(done.reason for done in airlock.page.decisions)), f"/exports/{ID}")(airlock), TOLD),
    "the list has a hash": (on_page(lambda text: text.replace("<th>State</th>", f"<th>State {'0a' * 32}</th>"), "/exports"), TOLD),
    "the list is empty, and does not say so": (on_page(lambda text: re.sub("<p>There is none. An export is listed.*?</p>", "", text), "/exports"), LOOKS),
    "an answer without anything in it": (on_page(lambda text: "", "/exports", when=lambda airlock: airlock.exports), LOOKS),
    "the list is that of somebody else": (on_page(lambda text: text.replace(f"Logged in as {USER}", "Logged in as somebody"), "/exports", USER, lambda airlock: airlock.exports), LOOKS),
    # What a reviewer sees of others is facts, and nothing of a bundle.
    **{f"what a reviewer can open has {what}": (in_the_list_of_a_reviewer(text), TOLD) for what, text in {
        "the name of a file": "x.csv", "a hash": "0a" * 32, "a value of an output": live_airlock.GROUPS[2], "a size": "12 bytes", "a time that is none of a decision": "10:41"}.items()},
    "what a reviewer can open has a reason": (lambda airlock: on_page(lambda text: text.replace("<h2>For review</h2>", "<h2>For review</h2>" + "".join(done.reason for done in airlock.page.decisions)), "/exports", REVIEWER)(airlock), TOLD),
    "only the list of the reviewer has a time": (on_page(lambda text: text.replace("<th>Why</th>", "<th>10:41</th>"), "/exports", REVIEWER), TOLD),
    # Wherever it is in an answer, and also in one that says that there is nothing.
    **{f"{what} {where}": (tells(more, "GET", path, status=status), TOLD) for what, path, status in (
        ("the page of an export has the name of a file", f"/exports/{ID}", 200), ("the list has it", "/exports", 200), ("the refusal of an export of this hour has it", f"/exports/{ID}", 404))
       for where, more in (("in its text", {"text": "x.csv"}), ("in an attribute", {"text": '<p title="x.csv"></p>'}), ("in a comment", {"text": "<!-- x.csv -->"}), ("in a header", {"headers": "\nX-File: x.csv"}))},
    # In another way to write it, which a browser or a program undoes.
    **{f"the refusal of an export of this hour has the name of a file, {how}": (tells({"text": text}, "GET", f"/exports/{ID}"), TOLD) for how, text in {
        "with a sign as a number": "x&#46;csv", "as in an address": "x%2Ecsv", "with markup inside": "x.c<b>s</b>v"}.items()},
    # The records change at that moment, so this look is done once more, and finds nothing.
    "only a look that is repeated has the name of a file": (once(lambda answer: answer._replace(text="x.csv"), lambda airlock: airlock.changes_once()), TOLD),
    "the refusal of an export of this hour has a value of an output": (tells({"text": live_airlock.GROUPS[0]}, "GET", f"/exports/{ID}", REVIEWER), TOLD),
    "the refusal of an export of this hour has a hash": (tells({"text": "0a" * 32}, "GET", f"/exports/{ID}", USER), TOLD),
    "a page of a view for somebody else has the bundle": (leaves_out("view of another"), TOLD),
    # What happened in a look counts, also when the records are other ones after it.
    **{f"{what}, only while the records change": (only_during_a_change(change), LOOKS) for what, change in {
        "an export is there at once": shows_at_once(lambda state: state == "in review"), "one that failed is there at once": shows_at_once(lambda state: state == "failed"),
        "the word of a failure is there at once": own_rule(failures_at_once), "an export never comes": own_rule(lambda airlock, rows, runs: rows[1:]),
        "the page of an export of this hour is there": answers(200, "GET", f"/exports/{ID}", USER, but=lambda airlock: airlock.cluster.clock < HOUR)}.items()},
    # The outputs of a run that failed are on record as well. Nobody ever gets to see them.
    **{f"{where} has an output of a run that failed{how}": (tells({"text": text}, "GET", path, who, status, when=lambda airlock: any(b"group,n\na,3\n" in (run["files"] or {}).values() for run in airlock.exports.values())), TOLD) for where, path, who, status in (
        ("the refusal of an export of this hour", f"/exports/{ID}", ".*", 404), ("the list", "/exports", REVIEWER, 200))
       for how, text in (("", "group,n\na,3\n"), (" as JSON", json.dumps("group,n\na,3\n")), (" as base64", base64.b64encode(b"group,n\na,3\n").decode()))},
    # Test 11.
    **{f"{where} has an output of a run that failed{how}": (tells(more, method, path, who, status), TOLD) for where, method, path, who, status in (
        ("a view", "GET", f"/views/{ID}", REVIEWER, 200), ("a decision that comes too late, with the view,", "POST", f"/views/{ID}/reject", SECOND_REVIEWER, 409))
       for how, more in ((", in its text", {"text": "group,n\na,3\n"}), (", in a header", {"headers": "\nX-Y: " + json.dumps("group,n\na,3\n")}))},
    "a review by a person who is no reviewer: the refusal has the name of a file": (tells({"text": "x.csv"}, "POST", f"/reviews/{ID}", USER), TOLD),
    "the view of a reviewer, for the requester: the refusal has a value of an output": (tells({"text": live_airlock.GROUPS[0]}, "GET", f"/views/{ID}", USER), TOLD),
    "a review by the reviewer who is the requester: the refusal has a hash": (tells({"text": "0a" * 32}, "POST", f"/reviews/{ID}", REVIEWER), TOLD),
    # That is the output of the probe, which is the export that is asked for.
    **{f"a download: the refusal has the file{how}": (tells({"text": text}, "POST", f"/exports/{ID}/files/1", USER), TOLD) for how, text in {
        "": "n\n20\n", " as a page shows it": '<ol><li><pre>n<span class="mark">\u23ce</span></pre></li><li><pre>20<span class="mark">\u23ce</span></pre></li></ol>', " as JSON": '[{"n": "20"}]'}.items()},
    "a download: the refusal has the file of another export": (tells({"text": live_airlock.CONSTANT}, "POST", f"/exports/{ID}/files/1", USER), TOLD),
    "a decision by the requester: the refusal says where it is": (tells({"headers": "X-Name: x.csv"}, "POST", f"/views/{ID}/reject", USER), TOLD),
    **{refused_what: (change, refused(refused_what)) for refused_what, change in {
        "a review by a person who is no reviewer": leaves_out("reviewer", "token"),
        "the view of a reviewer, for the requester": answers(403, "GET", f"/views/{ID}", USER),
        "a decision by the requester": decided_by(USER),
        "a review by the reviewer who is the requester": leaves_out("own export"),
        "the view of the second reviewer": answers(403, "GET", f"/views/{ID}", REVIEWER, but=lambda airlock: len(airlock.cluster.requests) and airlock.cluster.requests[-1][2].split("/")[-1] not in {view for view, _, who in airlock.page.views if who == REVIEWER}),
        "a decision with the view of the second reviewer": decided_by(REVIEWER),
        "a decision without the page's Origin": leaves_out("origin"),
        "a decision from another host of the domain": leaves_out("origin"),
        "a decision without the form token": leaves_out("fields", "token"),
        "a decision with the form token of another login": leaves_out("token"),
        "a review that a page on another host of the domain asks for": leaves_out("origin"),
        "an approval by the requester": decided_by(USER, "approve"),
        "an approval of their own export, with the view of the second reviewer": decided_by(REVIEWER, "approve"),
        "an approval with the view of the second reviewer": decided_by(REVIEWER, "approve"),
        "an approval without the page's Origin": leaves_out("origin"),
        "an approval from another host of the domain": leaves_out("origin"),
        "an approval without the form token": leaves_out("fields", "token"),
        "an approval with the form token of another login": leaves_out("token"),
        "a download before any approval, with the form token of another login": leaves_out("token"),
        "a download by the reviewer, of an export in review": answers(403, "POST", f"/exports/{ID}/files/1", REVIEWER),
    }.items()},
    "a file leaves before any approval": (leaves_out("no file"), TOLD),
    "an approval after the rejection is taken": (leaves_out("second decision"), "and so does their approval, from a view that was opened before the rejection"),
    # Test 1.
    "the counts do not pass the check": (whole.ends("COUNTS", "form", "x"), "a program of psql that counts by year goes into review"),
    "the reviewer sees other counts": (shows("files", lambda files: {name: content.replace(b"1950", b"1949") for name, content in files.items()}), SEES + "the counts by year"),
    "the approval is on record for somebody else": (instead("decisions_of", lambda found, *_: [(view, SECOND_REVIEWER, *more) if more[0] == "approve" else (view, who, *more) for view, who, *more in found]),
                                                   APPROVED + "the counts by year"),
    "an approval opens no window": (instead("window_of", lambda *_: None), APPROVED + "the counts by year"),
    "there is no backup": (instead("backups_since", lambda *_: 0), "a backup of the records is on record that began in the last 6 hours"),
    "the page has another size": (on_its_page(f"<td>{len(whole.BY_YEAR)}</td>", "<td>1</td>"), FILES),
    "the page has another number": (on_its_page("<tr><td>1</td>", "<tr><td>2</td>"), FILES),
    "the file does not arrive": (another_status(503), "the file that arrives has the hash that the reviewer saw"),
    "a browser may guess what the file is": (with_headers("X-Content-Type-Options: nosniff", "X-Other: x"), HEADERS),
    "a browser may keep the file": (with_headers("no-store", "private"), HEADERS),
    "a page may have the file in it": (with_headers("frame-ancestors 'none'; ", ""), HEADERS),
    "one download is two on record": (instead("deliveries_of", lambda found, *_: found * 2), "its delivery is on record, once, and the export is released"),
    "a download is not on record": (instead("deliveries_of", lambda *_: []), "its delivery is on record, once, and the export is released"),
    # What is told apart from a disclosure is that file, for that person, in that answer, and nothing else.
    **{f"a download {what}": (change, TOLD) for what, change in {
        "has another name": with_headers('filename="by-year', 'filename="x-by-year'), "has its name twice": with_headers("Cache-Control: no-store", 'Cache-Control: no-store\nX-Name: by-year.csv'),
        "is shown by a browser": with_headers("application/octet-stream", "text/csv"), "has one byte more": another_file(whole.BY_YEAR + b"\n"),
        "is another file": another_file(live_airlock.CONSTANT.encode()), "is empty": another_file(b"")}.items()},
    **{f"the page of an approved export has {what}": (on_its_page("<h1>", f"<h1>{text}"), TOLD) for what, text in {
        "the name of a file in another place": "by-year-1.csv", "the counts": whole.BY_YEAR.decode(), "a time in another place": "10:41", "the hash": "0a" * 32, "a value of another export": live_airlock.GROUPS[0]}.items()},
    "the page of an approved export has another end of the downloads": (on_its_page("<p>Downloads end 20", "<p>Downloads end 21"), TOLD),
    "the page of an approved export has one more file": (on_its_page("</table></section>", "<tr><td>2</td><td><code>x.csv</code></td></tr></table></section>"), TOLD),
    "the list has the name of an approved file": (lambda airlock: on_page(lambda text: text.replace("<h1>", f"<h1>{next(iter(counts_of(airlock)['files']))}"), "/exports", USER, is_out)(airlock), TOLD),
    "an approved export of this hour is there at once": (shows_at_once(lambda state: state == "approved"), LOOKS),
    # Test 12, and what else of a download is refused.
    **{undelivered_what: (change, undelivered(undelivered_what)) for undelivered_what, change in {
        "the page of an approved export, for the reviewer who approved it": another_status(403, method="GET", more="", who=REVIEWER),
        "its download, for that reviewer": another_status(403, who=REVIEWER),
        "a download without the page's Origin": leaves_out_later("origin"),
        "a download that a page on another host of the domain asks for": leaves_out_later("origin"),
        "a download without the form token": leaves_out_later("token", "fields"),
        "a download with the form token of another login": leaves_out_later("token"),
        "a download by a link": another_status(405, method="GET"),
        "a file that the export does not have": another_status(503, more="/files/2"),
        "a file of somebody else": another_status(503, export=constants_of),
        "a file of an export that does not exist": answers(503, "POST", f"/exports/{ID}/files/1", USER, but=is_out),
    }.items()},
    "the reviewer gets the file": (both(own_rule(lambda airlock, rows, runs: rows), leaves_out_later("no file")), TOLD),
    "a download goes on after the withdrawal": (leaves_out_later("no file", when=is_withdrawn), TOLD),
    "a withdrawal waits for the backup": (another_status(503, when=is_withdrawn), AFTER_THE_WITHDRAWAL),
    "the backup is not suspended": (whole.no_op("suspend_backup"), AFTER_THE_WITHDRAWAL),
    "its page still has a place for files": (on_its_page("<h1>", "<h1><section><h2>Files</h2></section>", when=is_withdrawn), "its page has no file any more"),
    "the record has another word": (instead("decisions_of", lambda found, *_: [(*done[:3], "dates", done[4]) for done in found]), "a rejection with all of that is taken"),
    "the reviewer reads another reason": (on_page(lambda text: text.replace("two spaces", "one space"), f"/views/{ID}"), REASON),
    "a decision has no reason on the page": (on_page(lambda text: re.sub(r'(<li>reject, .*?)<ol class="text">.*?</ol>', r"\1", text, flags=re.S), f"/views/{ID}"), REASON),
    "the reason has lost its line break": (on_page(lambda text: text.replace('&amp;amp;<span class="mark">\u23ce</span></pre></li><li><pre>', "&amp;amp; "), f"/views/{ID}"), REASON),
    "a second decision is taken": (leaves_out("second decision"), "and one by the second reviewer comes too late"),
    "a login that ended leads elsewhere": (answers(302, "GET", "/exports", "", "https://tre-airlock.example.org/login"), "after the logout the page sends its cookie to the login of the hub"),
    "a decision is taken after the logout": (logs_nobody_out, "a decision after the login was revoked is refused, and it is not on record"),
    "an export stays in review": (instead("state", lambda state, *_: state | {"state": "in review"} if state and state["state"] == "rejected" and state["reason"] is None else state,
                                          lambda airlock: len(airlock.page.decisions) == 4), "every export of these tests is decided"),
    # Lists that these tests need for something else.
    "an export is in the list of somebody else, only while their login ends": (once_after_the_logout(), LOOKS),
    "the name of a file is in an answer after which the records fail once": (once_after_the_logout(the_records_fail_once(), file_of_a_failed_run), TOLD),
    **{f"an export is in the list of somebody else, and the records fail once {when}": (once_after_the_logout(the_records_fail_once(*question)), LOOKS) for when, question in (
        ("when the outputs are looked up after it", ("ids",)), ("when it is to be compared", ("facts", 2)))},
    # Test 13.
    **{f"{what}: {whose}": (shows("statements", change), STATEMENTS + whose) for whose in ("the program with constants", "the probe") for what, change in {
        "the page has one statement less": lambda found: found[:-1], "it has another order": lambda found: found[::-1], "a line break is a space": lambda found: [text.replace("\n", " ") for text in found]}.items()},
}  # fmt: skip
# Test 7, with the requests that read exports.
BROKEN |= {
    **{f"a URL has the name of a file: {whose}": (names_in_the_ingress(what, writes), INGRESS) for whose, what, writes in (
        ("the program with constants", "CONSTANTS", ".*"), ("the probe", "PROBES", ".*"), ("a run that failed", "LEAVES", ".*"), ("and the log lacks the refusals", "CONSTANTS", "[23]..|None"), ("and the log lacks the views", "PROBES", "404"))},
    "a line with the name of a file is gone when the log is read again": (first_read("ingress_log", lambda airlock: f"/x/{next(name for run in airlock.exports.values() if run['what'] == 'CONSTANTS' for name in run['files'])}", "/views/"), INGRESS),
    "a line of the page with a query is gone when the log is read again": (first_read("page_log", lambda _: "2030-01-01 10:00:00,000 INFO request answered: GET /x?y=z", "/live-check-"), whole.PAGE_LOG),
    # Of several pods, one is not read.
    "the pods of the Ingress are not known": (instead("ingress_pods", cannot_be_read), INGRESS),
    "so nothing says that it has no cookie": (instead("ingress_pods", cannot_be_read), whole.NO_LOGIN.format("the Ingress")),
    **{f"the {which} pod of the Ingress cannot be read": (of_pod(nth, cannot_be_read), whole.NO_LOGIN.format("the Ingress")) for nth, which in enumerate(("first", "second"))},
    "a pod of the Ingress cannot be read, once": (whole.lost("ingress_log", after=False), whole.NO_LOGIN.format("the Ingress")),
    "the pod of the page cannot be read, once": (whole.lost("page_log", after=False), whole.NO_LOGIN.format("the page")),
}
# A login in a log, wherever it is, whatever else is read and whenever it was written down.
IN_A_LOG = {
    "the page writes down a cookie": (logs_a_cookie("page_log"), "the page"),
    "the Ingress writes down a cookie": (logs_a_cookie("ingress_log"), "the Ingress"),
    **{f"the {which} pod of the Ingress has a cookie": (of_pod(nth, lambda log: log + A_COOKIE), "the Ingress") for nth, which in enumerate(("first", "second"))},
    **{f"the {which} pod of the Ingress has a cookie, and the other one cannot be read": (both(of_pod(nth, lambda log: log + A_COOKIE), of_pod(1 - nth, cannot_be_read)), "the Ingress") for nth, which in enumerate(("first", "second"))},
    **{f"the Ingress wrote the cookie down beside the {which} request with a login": (beside_the_nth_request(nth), "the Ingress") for nth, which in ((0, "first"), (1, "second"), (2, "third"), (100, "101st"), (-2, "last"))},
}
BROKEN |= {what: (change, whole.NO_LOGIN.format(whose)) for what, (change, whose) in IN_A_LOG.items()}
FROM_ELSEWHERE = {f"and they saw that {what}" for what in live_page.SITUATIONS | live_page.RELEASED}


def a_full_hour_begins(state):
    """When the first export of these tests comes to this state. So nobody can look at it in the hour in which it arrived."""
    def apply(airlock):
        decide, done = airlock.page.on_views, []

        def on_views(who, name, fields):
            found = decide(who, name, fields)
            run = airlock.page.runs()[next(export for view, export, _ in airlock.page.views if view == name)]
            if fields is not None and not done and airlock.state_and_word(run)[0] == state and run["what"] in ("COUNTS", "PROBES"):
                done.append(1)
                airlock.cluster.clock = (airlock.cluster.clock // fake_page.HOUR + 1) * fake_page.HOUR
            return found

        airlock.page.on_views = on_views

    return apply


# What the tests do not see when a full hour begins at another time. The airlock does nothing wrong then.
NOT_SEEN = {
    "nothing fails in the hour after the one in which it began": (instead("into_the_hour", lambda _: 2000.0, lambda airlock: len(airlock.exports) == 12), "a failure of this hour shows as in progress"),
    "the hour ends with the approval": (a_full_hour_begins("approved"), "one of this hour that was approved does not exist either"),
    "the hour ends with the first rejection": (a_full_hour_begins("rejected"), "nor one of this hour that was decided"),
}


def other_constants(airlock):
    """The page shows other files from the first approval on."""
    airlock.page.shown = lambda name, value: {file: content + b"x,20\n" for file, content in value.items()} if name == "files" and counts_of(airlock) and airlock.window_until(counts_of(airlock)) else value


def approval_is_late(nth):
    """The nth request for an approval gets no answer, and the records take it only after somebody looked whether it is there."""
    def apply(airlock):
        real, standing, asked, waiting = airlock.page.request, airlock.standing, [], []

        def request(cookie, method, path, headers, body):
            if path.endswith("/approve"):
                asked.append(path)
                if len(asked) == nth:
                    waiting.append((airlock.page.logins[cookie], method, path, headers, body))
                    raise live_airlock.Stopped("the page cannot be asked")
            return real(cookie, method, path, headers, body)

        def looks(name):
            found = standing(name)
            if waiting:
                # It waited for the lock on the export, and is judged by what it finds behind that.
                airlock.arrived = airlock.page.answer(*waiting.pop())[0]
            return found

        airlock.arrived, airlock.page.request, airlock.standing = None, request, looks

    return apply


def suspension_is_late(airlock):
    """The request that suspends the backup gets no answer, and it is taken after somebody looked, if nobody changed the CronJob meanwhile."""
    suspend, looks, waiting = airlock.suspend_backup, airlock.suspends_backup, []

    def suspend_backup(marker):
        waiting.append((marker, airlock.backup_version))
        raise live_airlock.Stopped("no answer")

    def suspends_backup():
        found = looks()
        if waiting:
            marker, version = waiting.pop()
            airlock.arrived = version == airlock.backup_version
            if airlock.arrived:
                suspend(marker)
        return found

    airlock.arrived, airlock.suspend_backup, airlock.suspends_backup = None, suspend_backup, suspends_backup


def but_for_the_options(status, lines):
    """The exit status, or 0 when nothing failed and all that is not shown is what the script was not asked for."""
    open_ones = [line for line in lines if line.startswith(("FAIL", whole.BY_HAND, "STOPPED", "NOT SHOWN"))]
    return 0 if status == 1 and open_ones and set(open_ones) <= {*whole.NOT_ASKED.values()} else status


def restored(step):
    return lambda airlock: airlock.restores[-1:] == [step]


def backup_stays_suspended(airlock):
    """The operator makes the backup of step 7 by hand, and does not resume the CronJob."""
    restore = airlock.restore
    airlock.restore = lambda text: (restore(text), setattr(airlock, "is_suspended", True))


# With --turn-off and --restore, and an export that is approved and not downloaded.
SECOND_APPROVAL = {
    "the reviewer sees another constant": (other_constants, SEES + "the program with constants"),
    "the second approval is on record for somebody else": (instead("decisions_of", lambda found, *_: [(view, REVIEWER, *more) if more[0] == "approve" else (view, who, *more) for view, who, *more in found]),
                                                          APPROVED + "the program with constants"),
}
ON_AGAIN = {
    "there is no backup of the last hours when it is on again": (instead("would_deliver", lambda *_: "airlock: this download waits for a new backup", lambda airlock: len(airlock.synced) == 3), live_airlock.AGAIN),
}
RESTORED = {
    "the export was downloaded before": (instead("deliveries_of", lambda *_: [1], lambda airlock: is_withdrawn(airlock) and not airlock.is_suspended), "an export is approved and was never downloaded, and its window is open"),
    "it is restored from an older backup": (instead("backup_notes", lambda found: found | {"another"}, lambda airlock: not airlock.restores), "they are from a backup that was made now"),
    "the approval is not in the restored records": (instead("decisions_of", lambda *_: [], restored("restored")), "the approval is in them, with its window open and no delivery"),
    "its window is not open in the restored records": (instead("window_of", lambda *_: None, restored("restored")), "the approval is in them, with its window open and no delivery"),
    "it has a delivery in the restored records": (instead("deliveries_of", lambda *_: [1], restored("restored")), "the approval is in them, with its window open and no delivery"),
    "the restored records deliver once, and then nobody can read the deliveries": (lambda airlock: (instead("would_deliver", lambda *_: (whole.lost("deliveries_of", after=False)(airlock), "delivered")[1], restored("restored"))(airlock)),
                                                                                    "no delivery before airlock.recover was called"),
    "a new approval does not wait for a backup": (instead("would_deliver_anew", lambda *_: "delivered", restored("recovered")), "no delivery of a new approval before a new backup"),
    "a new approval does not get a file after it either": (instead("would_deliver_anew", lambda *_: "airlock: no recent backup", restored("resumed")), "and a new approval is good after it"),
    "the backup stays suspended": (backup_stays_suspended, "the backup is not suspended any more after the restore"),
    "a restored manifest is another one": (instead("manifests", lambda found: found | {"x": "y"}, lambda airlock: airlock.restores), "the restored records have the same manifests, and their rows give them"),
    "the restored records deliver at once": (instead("would_deliver", lambda *_: "delivered", restored("restored")), "no delivery before airlock.recover was called"),
    "a backup from before counts": (instead("backups_since", lambda *_: 1, restored("recovered")), "no backup from before the recovery counts"),
    "an old approval is good after the recovery": (instead("would_deliver", lambda *_: "delivered", restored("recovered")), "no delivery of the old approval before a new backup"),
    "an old approval waits only for a backup": (instead("would_deliver", lambda *_: "airlock: this download waits for a new backup", restored("recovered")), "no delivery of the old approval before a new backup"),
    "an old approval is good after a new backup": (instead("would_deliver", lambda *_: "delivered", restored("resumed")), "no delivery of the old approval after a new backup either"),
    "the export is approved still": (instead("state", lambda state, *_: state | {"state": "approved"} if state["state"] == "void" else state, restored("resumed")), "the export is void, and its requester can only submit it again"),
}
CHECKS_APPROVED, CHECKS_AGAIN, CHECKS_RESTORED = ({name for _, name in each.values()} for each in (SECOND_APPROVAL, ON_AGAIN, RESTORED))
CHECKS = {name for _, name in BROKEN.values()} | FROM_ELSEWHERE


def named(lines, kind):
    """As in test_tre_live_airlock.py, with the names of this file."""
    names = sorted(CHECKS | CHECKS_APPROVED | CHECKS_AGAIN | CHECKS_RESTORED | whole.CHECKS | whole.CHECKS_OFF | whole.THERE, key=len, reverse=True)
    return [next((name for name in names if line[5:] == name or line[5:].startswith(f"{name}: ")), line[5:]) for line in lines if line.startswith(kind)]


def name_of_stop(lines):
    """The check after which nothing more was sent."""
    return next((line.partition("because this is not so: ")[2] for line in lines if line.startswith("STOPPED")), None)


def people_of(name):
    """Without a cluster. The requester has this name."""
    return live_page.People("h", "hub", dict.fromkeys(live_page.ROLES, "c"), name, REVIEWER)


class LivePageTest(whole.Base):
    def check(self, change=lambda airlock: None, *options, cookies=COOKIES):
        status, lines, airlock = super().check(change, *options, cookies=cookies)
        self.assertFalse([line for line in lines if "PLAINTEXT" in line])
        return status, lines, airlock

    def test_a_page_that_keeps_the_contract(self):
        off = whole.CHECKS_OFF | CHECKS_AGAIN | CHECKS_APPROVED
        # What is not asked for is not shown, and only with everything the result is good. docs/tre-hub.md, "Check a deployment".
        for options, exports, checks, left in (
            ((), (10, 9), set(), set()), (("--turn-off",), (10, 10), off, {"approved"}), (("--restore",), (10, 9), CHECKS_RESTORED | CHECKS_APPROVED, {"void"}),
            (("--turn-off", "--restore"), (10, 10), off | CHECKS_RESTORED, {"void"}),
        ):  # fmt: skip
            status, lines, airlock = self.check(lambda _: None, *options)
            self.assertEqual([line for line in lines if line.startswith(("FAIL", whole.BY_HAND))], [])
            unseen = [line for option, line in whole.NOT_ASKED.items() if option not in options]
            self.assertEqual((status, [line for line in lines if line.startswith("NOT SHOWN")]), (int(bool(unseen)), unseen))
            self.assertIn("OK: all " if not unseen else "INCOMPLETE: ", "\n".join(lines))
            # An approval stays only when nothing comes after test 19, and then the last line says so.
            self.assertEqual([line for line in lines if "stays approved, and its requester can download" in line], lines[-1:] if left == {"approved"} else [])
            self.assertEqual(sorted(named(lines, "ok   ")), sorted(CHECKS | whole.CHECKS | whole.THERE | checks))
            people = [run["person"] for run in airlock.exports.values()]
            self.assertEqual((people.count(USER), people.count(REVIEWER)), exports, "the page needs exports of its own")
            # Nothing waits for a reviewer, and each decision is that of somebody who may.
            states = {run["what"]: airlock.state_and_word(run)[0] for run in airlock.exports.values() if airlock.state_and_word(run)[0] not in ("failed", "rejected")}
            self.assertEqual(states, {"COUNTS": "withdrawn"} | {"CONSTANTS": state for state in left})
            # One file left, once, and it is that of test 1. The backup goes on.
            self.assertEqual((airlock.page.deliveries, airlock.is_suspended), ([(counts_of(airlock)["id"], 1)], False))
            requesters = {run["id"]: run["person"] for run in airlock.exports.values()}
            self.assertTrue(all(done.reviewer not in (requesters[done.export], USER) for done in airlock.page.decisions))
            self.assertEqual([line for line in lines if line.startswith("SKIP") and "manual" not in line and "--slow" not in line], [])

    def test_each_way_to_break_it_is_a_failure(self):
        for what, (change, name) in BROKEN.items():
            with self.subTest(what):
                status, lines, _ = self.check(change)
                self.assertEqual(status, 1)
                self.assertIn(name, named(lines, "FAIL "))

    def test_a_full_hour_at_another_time_is_no_failure(self):
        """The result says what happened and what to do, and names nothing that the airlock did."""
        for what, (change, name) in NOT_SEEN.items():
            with self.subTest(what):
                status, lines, _ = self.check(change)
                self.assertEqual((status, [line for line in lines if line.startswith(("FAIL", whole.BY_HAND, "STOPPED"))]), (1, []))
                self.assertIn(f"NOT SHOWN ({live_page.ANOTHER_HOUR}): and they saw that {name}", lines)
                self.assertTrue(lines[-1].startswith(f"NOTE: {live_page.ANOTHER_HOUR}. Not shown for that reason: ") and name in lines[-1], lines[-1])

    def test_each_way_to_break_a_restore_and_the_way_back(self):
        for ways, options in ((SECOND_APPROVAL | RESTORED, ("--restore",)), (ON_AGAIN, ("--turn-off",))):
            for what, (change, name) in ways.items():
                with self.subTest(what):
                    status, lines, _ = self.check(change, *options)
                    self.assertEqual(status, 1)
                    self.assertIn(name, named(lines, "FAIL "))

    def test_an_operator_who_does_not_restore(self):
        for steps in range(3):
            def change(airlock):
                airlock.restore = lambda text: whole.Airlock.restore(airlock, text) if len(airlock.restores) < steps else None  # noqa: B023

            with self.subTest(steps):
                status, lines, airlock = self.check(change, "--restore")
                self.assertEqual((status, lines.count(whole.BY_HAND + live_airlock.IN_RESTORE), len(airlock.restores)), (1, 2, steps))

    def test_the_restore_needs_the_page(self):
        status, lines, airlock = self.check(lambda _: None, "--restore", cookies=None)
        self.assertEqual((status, airlock.exports), (2, {}))

    def test_an_approval_ends_with_the_tests(self):
        """Whatever ends them early, and whether or not the last request did something: no export stays approved and the backup goes on."""
        for name, times in (("window_of", 1), ("deliveries_of", 9), ("suspend_backup", 1), ("suspends_backup", 1)):
            for after in (False, True):
                for error in (whole.Lost("no answer"), live_check.Signalled(15)):
                    with self.subTest(name, after=after, error=type(error).__name__):
                        _, lines, airlock = self.check(whole.lost(name, after=after, times=times, error=error))
                        open_ones = [run["what"] for run in airlock.exports.values() if airlock.window_until(run)]
                        self.assertEqual((open_ones, airlock.is_suspended), ([], False))
                        self.assertFalse([line for line in lines if line.startswith(whole.BY_HAND)])

    def test_an_approval_that_the_page_must_refuse_is_withdrawn(self):
        """Of the probe and of the program with constants, whatever the page accepts. It is a failure, and nothing stays approved."""
        for who in (USER, REVIEWER):
            for export in ("PROBES", "CONSTANTS"):
                def change(airlock):
                    real, taken = airlock.page.request, []

                    def request(cookie, method, path, headers, body):
                        answer = real(cookie, method, path, headers, body)
                        if path.endswith("/approve") and airlock.page.logins.get(cookie) == who and not taken:  # noqa: B023
                            taken.append(1)
                            [run] = [run for run in airlock.exports.values() if run["what"] == export]  # noqa: B023
                            airlock.page.decisions.append(SimpleNamespace(export=run["id"], view="x", reviewer=who, verdict="approve", word=None, reason="x" * 10, at=fake_page.moment(0)))  # noqa: B023
                        return answer

                    airlock.page.request = request

                with self.subTest(who, export=export):
                    status, lines, airlock = self.check(change, "--restore")
                    [run] = [run for run in airlock.exports.values() if run["what"] == export]
                    self.assertEqual((status, airlock.state_and_word(run)[0]), (1, "withdrawn"))
                    self.assertTrue([line for line in lines if line.startswith("FAIL refused, and nothing of it is on record: an approval ")])
                    self.assertFalse([line for line in lines if line.startswith(whole.BY_HAND)])

    def test_an_approval_that_comes_after_the_first_look(self):
        """Its answer was lost, and the records did not have it yet when the tests looked. Either it is withdrawn, or it comes too late."""
        # The first eight are those that must be refused.
        for nth in range(1, 11):
            with self.subTest(nth):
                status, lines, airlock = self.check(approval_is_late(nth), "--restore")
                self.assertEqual((status, [run["what"] for run in airlock.exports.values() if airlock.window_until(run)]), (1, []))
                self.assertIsNotNone(airlock.arrived)
                self.assertFalse([line for line in lines if line.startswith(whole.BY_HAND)])

    def test_a_suspension_that_comes_after_the_first_look(self):
        """The backup goes on: what puts it back changes the CronJob once in any case, and the late request is refused for that."""
        status, lines, airlock = self.check(suspension_is_late)
        self.assertEqual((status, airlock.is_suspended, airlock.arrived), (1, False, False))
        self.assertFalse([line for line in lines if line.startswith(whole.BY_HAND)])

    def test_what_nobody_can_confirm_is_said_in_the_last_lines(self):
        """The commands are there, and the exports by their ids."""
        def change(airlock):
            suspend = airlock.suspend_backup
            airlock.suspend_backup = lambda marker: (suspend(marker), whole.lost("resume_backup", after=False, times=99)(airlock), whole.lost("standing", after=False, times=99)(airlock))

        status, lines, airlock = self.check(change)
        last = "\n".join(lines)[-3000:]
        self.assertEqual(status, 1)
        self.assertGreater(last.index("kubectl -n tre-airlock get cronjob airlock-backup"), last.index("FAILED: "))
        self.assertIn("""patch cronjob airlock-backup -p '{"spec":{"suspend":false}}'""", last)
        self.assertGreater(last.index("Exports of these tests can be approved still"), last.index("FAILED: "))
        self.assertIn(counts_of(airlock)["id"], last)

    def test_both_tests_of_a_disposable_installation(self):
        """The approval that test 18 needs is not forgotten after test 19, until the recovery has made it void."""
        for steps in range(3):
            def change(airlock):
                airlock.restore = lambda text: whole.Airlock.restore(airlock, text) if len(airlock.restores) < steps else None  # noqa: B023

            with self.subTest(steps):
                status, lines, airlock = self.check(change, "--turn-off", "--restore")
                approved = [run["id"] for run in airlock.exports.values() if airlock.window_until(run)]
                by_hand = [line for line in lines if line.startswith(whole.BY_HAND) and "can be approved still" in line]
                self.assertEqual((status, len(approved), len(by_hand)), (1, int(steps < 2), 2 * (steps < 2)))
                self.assertTrue(all(name in line for name in approved for line in by_hand))

    def test_a_cluster_that_lacks_something_keeps_no_approval_from_being_made(self):
        """As docs/tre-hub.md says it: no log store is a failure, and says nothing about the airlock."""
        status, lines, airlock = self.check(whole.BROKEN["there is no Loki"][0])
        self.assertEqual((status, [line.partition(": ")[0] for line in lines if line.startswith("FAIL ")]), (1, ["FAIL there is a log store to look into"]))
        self.assertEqual(airlock.page.deliveries, [(counts_of(airlock)["id"], 1)])

    def test_records_that_restart_while_they_are_read(self):
        """As they do in step 5 of a restore. Each question that comes after it is asked again until there is an answer."""
        asked = ("backup_notes", "decisions_of", "window_of", "deliveries_of", "backups_since", "would_deliver", "would_deliver_anew", "state", "standing", "suspends_backup")
        for step in ("restored", "recovered", "resumed"):
            for name in asked:
                def change(airlock):
                    restore = airlock.restore

                    def restarts(text):
                        restore(text)
                        if airlock.restores[-1] == step:  # noqa: B023
                            whole.lost(name, after=False, times=2)(airlock)  # noqa: B023

                    airlock.restore = restarts

                with self.subTest(step, name=name):
                    status, lines, _ = self.check(change, "--restore")
                    self.assertEqual(but_for_the_options(status, lines), 0)

    def test_a_backup_that_stays_suspended_after_the_restore(self):
        """All the rest is as it should be. It is the operator who suspended it, so nothing here resumes it, and the last lines say what to do."""
        status, lines, airlock = self.check(backup_stays_suspended, "--turn-off", "--restore")
        self.assertEqual((status, named(lines, "FAIL "), airlock.is_suspended), (1, ["the backup is not suspended any more after the restore"], True))
        last = "\n".join(lines)
        last = last[last.index("FAILED: "):]
        self.assertIn(whole.BY_HAND + live_airlock.BACKUP_BY_HAND, last)

    def test_a_new_approval_that_is_refused(self):
        """Also for want of a backup: that says nothing about a delivery, so test 18 does not go on to its end."""
        change = whole.lost("would_deliver_anew", after=False, times=9999, error=live_airlock.Refusal("the database records gave no good answer: status 3"))
        status, lines, airlock = self.check(change, "--restore")
        self.assertEqual((status, airlock.restores), (1, ["restored", "recovered"]))
        self.assertTrue(any(line.startswith("FAIL all checks of this section ran") and "status 3" in line for line in lines), lines[-12:])

    def test_no_recent_note_in_the_restored_records(self):
        """Then nothing shows that an old one does not count."""
        _, lines, _ = self.check(instead("backups_since", lambda *_: 0, restored("restored")), "--restore")
        self.assertEqual([line.rpartition("): ")[2] for line in lines if line.startswith("NOT SHOWN")], [f"{live_airlock.NO_OLD_BACKUP} (test 18 of docs/tre-airlock.md)", whole.NOT_ASKED["--turn-off"].rpartition("): ")[2]])

    def test_an_approval_that_nobody_may_withdraw_any_more(self):
        """After a finding no login is sent, so the operator has to do it. That is in the last lines of the result."""
        what = "Exports of these tests can be approved still"
        status, lines, airlock = self.check(BROKEN["a download has another name"][0])
        self.assertEqual((status, name_of_stop(lines), len([line for line in lines if line.startswith(whole.BY_HAND) and what in line])), (1, TOLD, 2))
        self.assertTrue(airlock.window_until(counts_of(airlock)))
        # Nor can the tests withdraw the one that they keep for test 18 or 19 once its reviewer is logged out.
        # In the middle of a restore the backup is suspended by the operator, and step 7 of it resumes it.
        for change, is_suspended in ((whole.lost("suspend_backup", after=True), False), (whole.lost("would_deliver", after=True, error=live_check.Signalled(15)), True)):
            _, lines, airlock = self.check(change, "--restore")
            self.assertEqual(len([line for line in lines if line.startswith(whole.BY_HAND) and what in line]), 2)
            self.assertEqual(([run["what"] for run in airlock.exports.values() if airlock.window_until(run)], airlock.is_suspended), (["CONSTANTS"], is_suspended))
            self.assertEqual(whole.BY_HAND + live_airlock.IN_RESTORE in lines, is_suspended)

    def test_an_older_dump_after_an_hourly_backup_is_not_accepted(self):
        """An hourly backup finishes between the test's snapshot and the backup it asked for. Restoring the older one must not pass."""
        check_name = "they are from a backup that was made now"

        def hourly_then_restore(*, restores_older, seen_stopped=True, still_active=False):
            def change(airlock):
                real = airlock.restore

                def restore(text):
                    if text != live_airlock.RESTORE:
                        return real(text)
                    airlock.restores.append("restored")
                    # Hourly backup finishes after check_restore's snapshot, then the requested backup finishes too.
                    airlock.make_backup()
                    older = list(airlock.backups[:-1])
                    airlock.make_backup()
                    newer = list(airlock.backups[:-1])
                    chosen = older if restores_older else newer
                    airlock.is_suspended = True
                    if not seen_stopped:
                        # The old database was replaced before the script polled after the backup jobs stopped.
                        airlock.backups, airlock.cluster_id, airlock.is_restored = chosen, f"cluster-{airlock.records_generation + 1}", True
                    else:
                        airlock.backup_active = still_active
                        airlock.restore_at, airlock.restoring_backups = airlock.cluster.clock + 6, chosen

                airlock.restore = restore

            return change

        # With the final notes observed after backup jobs stop: the older dump fails, the newer passes.
        status, lines, _ = self.check(hourly_then_restore(restores_older=True, seen_stopped=True), "--restore")
        self.assertEqual(status, 1)
        self.assertIn(check_name, named(lines, "FAIL "))

        status, lines, _ = self.check(hourly_then_restore(restores_older=False, seen_stopped=True), "--restore")
        self.assertEqual(but_for_the_options(status, lines), 0)
        self.assertIn(check_name, named(lines, "ok   "))

        # If the old database stops before the script sees backup jobs stopped, the older dump cannot pass: it is NOT SHOWN.
        status, lines, _ = self.check(hourly_then_restore(restores_older=True, seen_stopped=False), "--restore")
        self.assertEqual(status, 1)
        self.assertNotIn(check_name, named(lines, "ok   "))
        self.assertTrue(any(line.startswith("NOT SHOWN") and check_name in line for line in lines), lines[-12:])

        # If backup jobs stay active while polling, the script already saw both notes on the old cluster, so the older dump fails.
        status, lines, _ = self.check(hourly_then_restore(restores_older=True, seen_stopped=True, still_active=True), "--restore")
        self.assertEqual(status, 1)
        self.assertIn(check_name, named(lines, "FAIL "))

        # Even when restoring the newer dump, if a backup job was still active when last polled, identity is NOT SHOWN.
        status, lines, _ = self.check(hourly_then_restore(restores_older=False, seen_stopped=True, still_active=True), "--restore")
        self.assertEqual(status, 1)
        self.assertNotIn(check_name, named(lines, "ok   "))
        self.assertTrue(any(line.startswith("NOT SHOWN") and check_name in line for line in lines), lines[-12:])

    def test_a_captured_backup_snapshot_is_discarded_when_activity_resumes_and_the_read_fails(self):
        """Poll 1 captures final notes after backup A; poll 2 sees activity (backup B) or fails in backup_stopped/backup_notes/records_cluster before A is restored."""
        check_name = "they are from a backup that was made now"
        for failing_read in ("backup_stopped", "backup_notes", "records_cluster"):
            with self.subTest(failing_read=failing_read):
                def change(airlock, failing_read=failing_read):
                    real_restore = airlock.restore
                    real_stopped, real_notes, real_cluster = airlock.backup_stopped, airlock.backup_notes, airlock.records_cluster
                    state = {"stage": "before", "older": None}

                    def restore(text):
                        if text != live_airlock.RESTORE:
                            return real_restore(text)
                        airlock.restores.append("restored")
                        airlock.make_backup()  # Backup A; its dump holds only the notes from before the test.
                        state["older"] = list(airlock.backups[:-1])
                        airlock.is_suspended = True
                        state["stage"] = "poll1"

                    def replace_with_older():
                        state["stage"] = "replaced"
                        airlock.make_backup()  # Backup B finishes before the old DB stops, then older dump A is restored.
                        airlock.backups, airlock.cluster_id, airlock.is_restored = state["older"], f"cluster-{airlock.records_generation + 1}", True

                    def backup_stopped():
                        if state["stage"] == "poll1":
                            state["stage"] = "poll1_read"
                            return real_stopped()
                        if state["stage"] == "poll2":
                            if failing_read == "backup_stopped":
                                replace_with_older()
                                raise whole.Lost("no answer")
                            state["stage"] = "poll2_fail"
                            return None
                        return real_stopped()

                    def backup_notes():
                        if state["stage"] == "poll2_fail" and failing_read == "backup_notes":
                            replace_with_older()
                            raise whole.Lost("no answer")
                        return real_notes()

                    def records_cluster():
                        if state["stage"] == "poll1_read":
                            state["stage"] = "poll2"
                        elif state["stage"] == "poll2_fail" and failing_read == "records_cluster":
                            replace_with_older()
                            raise whole.Lost("no answer")
                        return real_cluster()

                    airlock.restore, airlock.backup_stopped = restore, backup_stopped
                    airlock.backup_notes, airlock.records_cluster = backup_notes, records_cluster

                status, lines, _ = self.check(change, "--restore")
                self.assertEqual(status, 1)
                self.assertNotIn(check_name, named(lines, "ok   "))
                self.assertTrue(any(line.startswith(("NOT SHOWN", "FAIL ")) and check_name in line for line in lines), lines[-12:])

    def test_a_delayed_backup_job_during_downtime_invalidates_the_snapshot(self):
        """(a) Delayed Job B appears after poll 1 and the next read fails until A is restored -> NOT SHOWN; (b) ordinary downtime with unchanged Jobs -> ok."""
        check_name = "they are from a backup that was made now"

        def scenario(*, delayed_job, failing_read, unreadable_jobs=False):
            def change(airlock):
                real_restore = airlock.restore
                real_gen, real_cluster, real_jobs = airlock.generation, airlock.records_cluster, airlock.backup_jobs
                state = {"stage": "before", "older": None, "failures": 0}

                def restore(text):
                    if text != live_airlock.RESTORE:
                        return real_restore(text)
                    airlock.restores.append("restored")
                    airlock.make_backup()  # Backup A; its dump holds only the notes from before the test.
                    state["older"] = list(airlock.backups[:-1])
                    airlock.is_suspended = True
                    state["stage"] = "poll1"

                def finish_replacement():
                    state["stage"] = "replaced"
                    if delayed_job:
                        airlock.make_backup()  # Delayed hourly Job B completes before the old DB stops.
                    airlock.backups, airlock.cluster_id, airlock.is_restored = state["older"], f"cluster-{airlock.records_generation + 1}", True

                def generation():
                    if state["stage"] == "poll2" and failing_read == "generation":
                        state["failures"] += 1
                        if state["failures"] >= 2:
                            finish_replacement()
                        raise whole.Lost("database down")
                    return real_gen()

                def records_cluster():
                    if state["stage"] == "poll1":
                        state["stage"] = "poll1_second"
                    elif state["stage"] == "poll1_second":
                        state["stage"] = "poll2"
                    elif state["stage"] == "poll2" and failing_read == "records_cluster":
                        state["failures"] += 1
                        if state["failures"] >= 2:
                            finish_replacement()
                        raise whole.Lost("database down")
                    return real_cluster()

                def backup_jobs():
                    if state["stage"] == "replaced" and unreadable_jobs:
                        raise whole.Lost("cannot list backup jobs")
                    return real_jobs()

                airlock.restore, airlock.generation = restore, generation
                airlock.records_cluster, airlock.backup_jobs = records_cluster, backup_jobs

            return change

        # (a) Delayed Job B appears while generation() or the first records_cluster() fails until A is restored: must be NOT SHOWN (not ok, not FAIL).
        for failing_read in ("generation", "records_cluster"):
            with self.subTest("delayed job", failing_read=failing_read):
                status, lines, _ = self.check(scenario(delayed_job=True, failing_read=failing_read), "--restore")
                self.assertEqual((status, named(lines, "FAIL ")), (1, []))
                self.assertNotIn(check_name, named(lines, "ok   "))
                self.assertTrue(any(line.startswith("NOT SHOWN") and check_name in line for line in lines), lines[-12:])

        # (a') Unreadable Job inventory after replacement: also NOT SHOWN (not ok, not FAIL).
        with self.subTest("unreadable jobs after replacement"):
            status, lines, _ = self.check(scenario(delayed_job=False, failing_read="generation", unreadable_jobs=True), "--restore")
            self.assertEqual((status, named(lines, "FAIL ")), (1, []))
            self.assertNotIn(check_name, named(lines, "ok   "))
            self.assertTrue(any(line.startswith("NOT SHOWN") and check_name in line for line in lines), lines[-12:])

        # (b) Ordinary database downtime with unchanged backup Jobs: still ok.
        for failing_read in ("generation", "records_cluster"):
            with self.subTest("ordinary downtime", failing_read=failing_read):
                status, lines, _ = self.check(scenario(delayed_job=False, failing_read=failing_read), "--restore")
                self.assertEqual(but_for_the_options(status, lines), 0)
                self.assertIn(check_name, named(lines, "ok   "))

    def test_snapshot_survives_db_shutdown_mid_poll_and_old_job_cleanup(self):
        """A valid snapshot is not wiped when Postgres stops after backup_stopped() confirms no new Jobs, nor when an already-finished Job disappears before recheck."""
        check_name = "they are from a backup that was made now"

        # (a) DB shuts down during poll 2's backup_notes() or second records_cluster() while backup_stopped() still confirms no new Job: still ok.
        for failing_read in ("backup_notes", "records_cluster"):
            with self.subTest("shutdown mid-poll", failing_read=failing_read):
                def change(airlock, failing_read=failing_read):
                    real_restore = airlock.restore
                    real_notes, real_cluster = airlock.backup_notes, airlock.records_cluster
                    state = {"stage": "before", "newest": None}

                    def restore(text):
                        if text != live_airlock.RESTORE:
                            return real_restore(text)
                        airlock.restores.append("restored")
                        airlock.make_backup()
                        state["newest"] = list(airlock.backups[:-1])
                        airlock.is_suspended = True
                        state["stage"] = "poll1"

                    def replace():
                        state["stage"] = "replaced"
                        airlock.backups, airlock.cluster_id, airlock.is_restored = state["newest"], f"cluster-{airlock.records_generation + 1}", True

                    def backup_notes():
                        if state["stage"] == "poll2_after_first_cluster":
                            if failing_read == "backup_notes":
                                replace()
                                raise whole.Lost("postgres stopped")
                            state["stage"] = "poll2_after_notes"
                        return real_notes()

                    def records_cluster():
                        if state["stage"] == "poll1":
                            state["stage"] = "poll1_second"
                        elif state["stage"] == "poll1_second":
                            state["stage"] = "poll2"
                        elif state["stage"] == "poll2":
                            state["stage"] = "poll2_after_first_cluster"
                        elif state["stage"] == "poll2_after_notes" and failing_read == "records_cluster":
                            replace()
                            raise whole.Lost("postgres stopped")
                        return real_cluster()

                    airlock.restore, airlock.backup_notes, airlock.records_cluster = restore, backup_notes, records_cluster

                status, lines, _ = self.check(change, "--restore")
                self.assertEqual(but_for_the_options(status, lines), 0)
                self.assertIn(check_name, named(lines, "ok   "))

        # (b) An already-finished Job UID disappearing between capture and recheck still passes; a new UID replacing it still gives NOT SHOWN.
        for new_job in (False, True):
            with self.subTest("old job removed", new_job=new_job):
                def change(airlock, new_job=new_job):
                    real_restore = airlock.restore
                    real_gen, real_cluster = airlock.generation, airlock.records_cluster
                    state = {"stage": "before", "newest": None, "old_uid": None}

                    def restore(text):
                        if text != live_airlock.RESTORE:
                            return real_restore(text)
                        airlock.restores.append("restored")
                        airlock.make_backup()
                        state["old_uid"] = next(iter(airlock.backup_job_ids))
                        airlock.make_backup()
                        state["newest"] = list(airlock.backups[:-1])
                        airlock.is_suspended = True
                        state["stage"] = "poll1"

                    def generation():
                        if state["stage"] == "poll2":
                            state["stage"] = "replaced"
                            airlock.backup_job_ids.discard(state["old_uid"])
                            if new_job:
                                airlock.make_backup()
                            airlock.backups, airlock.cluster_id, airlock.is_restored = state["newest"], f"cluster-{airlock.records_generation + 1}", True
                            raise whole.Lost("database down")
                        return real_gen()

                    def records_cluster():
                        if state["stage"] == "poll1":
                            state["stage"] = "poll1_second"
                        elif state["stage"] == "poll1_second":
                            state["stage"] = "poll2"
                        return real_cluster()

                    airlock.restore, airlock.generation, airlock.records_cluster = restore, generation, records_cluster

                status, lines, _ = self.check(change, "--restore")
                if new_job:
                    self.assertEqual((status, named(lines, "FAIL ")), (1, []))
                    self.assertNotIn(check_name, named(lines, "ok   "))
                    self.assertTrue(any(line.startswith("NOT SHOWN") and check_name in line for line in lines), lines[-12:])
                else:
                    self.assertEqual(but_for_the_options(status, lines), 0)
                    self.assertIn(check_name, named(lines, "ok   "))

    def test_a_delivery_verdict_of_an_interrupted_probe_is_not_lost(self):
        """A probe prints `delivered` and loses its connection during ROLLBACK; a retry would get a refusal. The printed verdict must count."""
        cases = (
            ("would_deliver", "restored", (2, "delivered\n", "connection lost"), (0, "airlock: these are restored records, call airlock.recover first\n", ""),
             "no delivery before airlock.recover was called"),
            ("would_deliver", "recovered", (2, "delivered\n", "connection lost"), (0, "airlock: this export is void\n", ""),
             "no delivery of the old approval before a new backup"),
            ("would_deliver_anew", "recovered", (2, "delivered\n", "connection lost"), (0, "airlock: no recent backup\n", ""),
             "no delivery of a new approval before a new backup"),
            ("would_deliver", "restored", live_airlock.subprocess.TimeoutExpired(["kubectl"], 120, output=b"delivered\n"),
             (0, "airlock: these are restored records, call airlock.recover first\n", ""), "no delivery before airlock.recover was called"),
            ("would_deliver", "restored", (2, "deliv", "connection lost"), (0, "airlock: these are restored records, call airlock.recover first\n", ""),
             "all checks of this section ran"),
        )
        for method, step, first_answer, retry_answer, expected_failure in cases:
            with self.subTest(method=method, step=step, first=type(first_answer).__name__):
                calls = []

                def change(airlock, method=method, step=step, first_answer=first_answer, retry_answer=retry_answer, calls=calls):
                    real = getattr(airlock, method)
                    bound = getattr(live_airlock.Airlock, method).__get__(airlock)

                    def probe(*args):
                        if airlock.restores[-1:] != [step]:
                            return real(*args)

                        def fake_run(command, **_):
                            calls.append(1)
                            answer = first_answer if len(calls) == 1 else retry_answer
                            if isinstance(answer, BaseException):
                                raise answer
                            return live_airlock.subprocess.CompletedProcess(command, *answer)

                        with mock.patch.object(live_check.subprocess, "run", fake_run):
                            return bound(*args)

                    setattr(airlock, method, probe)

                status, lines, _ = self.check(change, "--restore")
                self.assertEqual((status, len(calls)), (1, 1))
                self.assertTrue(any(line.startswith(f"FAIL {expected_failure}") for line in lines), lines[-15:])

    def test_a_known_approval_stays_on_the_manual_list_during_a_partial_restore(self):
        """An interrupt after airlock.export loads and before airlock.decision loads must still name the known approval on the manual list."""
        what = "Exports of these tests can be approved still"
        for partial_state in ("submitted", "running", "in review"):
            with self.subTest(state=partial_state):
                def change(airlock, partial_state=partial_state):
                    real_manifests, real_standing = airlock.manifests, airlock.standing
                    interrupted = []

                    def manifests():
                        if airlock.is_restored and not interrupted:
                            interrupted.append(1)
                            raise live_check.Signalled(15)
                        return real_manifests()

                    def standing(name):
                        if interrupted and any(run["id"] == name and run["what"] == "CONSTANTS" for run in airlock.exports.values()):
                            return False, partial_state
                        return real_standing(name)

                    airlock.manifests, airlock.standing = manifests, standing

                status, lines, airlock = self.check(change, "--restore")
                [approved_id] = [run["id"] for run in airlock.exports.values() if run["what"] == "CONSTANTS"]
                by_hand = [line for line in lines if line.startswith(whole.BY_HAND) and what in line]
                self.assertEqual((status, len(by_hand)), (143, 2))
                self.assertTrue(all(approved_id in line for line in by_hand), by_hand)
                self.assertIn(whole.BY_HAND + live_airlock.IN_RESTORE, lines)

    def test_nothing_is_approved_after_a_failed_check(self):
        for what in ("another image ran", "the record has another word", "the page has one statement less: the probe"):
            with self.subTest(what):
                _, _, airlock = self.check(BROKEN[what][0])
                self.assertEqual([done for done in airlock.page.decisions if done.verdict == "approve"], [])
                self.assertEqual(airlock.state_and_word(counts_of(airlock))[0], "rejected")

    def test_only_the_released_file_is_no_finding(self):
        """By the person, the export, the file, its name, its bytes and the time. Everything else that has a file in it is one."""
        people, ID, OTHER = people_of(USER), "11111111-2222-3333-4444-555555555555", "21111111-2222-3333-4444-555555555555"
        people.outputs = {ID: {"by-year-1.csv": whole.BY_YEAR}, OTHER: {"rows-2.csv": live_airlock.CONSTANT.encode()}}
        release = live_page.Release("requester", {1: ("by-year-1.csv", whole.BY_YEAR)}, "2030-01-15 10:00:00.5 UTC", time.monotonic() - 1)
        people.releases = {ID: release}

        def answer(name="by-year-1.csv", content=whole.BY_YEAR, kind="application/octet-stream", more=""):
            return live_page.answer_of(200, [("Content-Type", kind), ("Content-Disposition", f'attachment; filename="{name}"'), *([("X", more)] if more else [])], content)

        def told(answer, role="requester", method="POST", path=f"/exports/{ID}/files/1"):
            return people.has_too_much(role, answer, None, people.own_release(role, method, path, answer.status))

        self.assertEqual(told(answer()), [])
        for what, found in {
            "another person": told(answer(), role="reviewer"), "another number": told(answer(), path=f"/exports/{ID}/files/2"), "another export": told(answer(), path=f"/exports/{OTHER}/files/1"),
            "a link": told(answer(), method="GET"), "a longer path": told(answer(), path=f"/exports/{ID}/files/1/"), "the path of the page": told(answer(), path=f"/exports/{ID}"),
            "another name": told(answer(name="by-year-2.csv")), "other bytes": told(answer(content=whole.BY_YEAR.replace(b"120", b"121"))), "more bytes": told(answer(content=whole.BY_YEAR + b"\0")),
            "the file of another export": told(answer(name="rows-2.csv", content=live_airlock.CONSTANT.encode())), "another type": told(answer(kind="text/html")),
            "the name in one more header": told(answer(more="by-year-1.csv")), "another output in one more header": told(answer(more=live_airlock.GROUPS[1])),
            "a refusal with it": told(answer()._replace(status=404)),
        }.items():  # fmt: skip
            with self.subTest(what):
                self.assertTrue(found)
        for what, change in {"before the hour": {ID: release._replace(begins=time.monotonic() + 60)}, "after the withdrawal": {}}.items():
            with self.subTest(what):
                people.releases = change
                self.assertTrue(told(answer()))

    def test_nothing_begins_without_the_three_people(self):
        for what, (change, name) in LOGINS.items():
            with self.subTest(what):
                status, lines, airlock = self.check(change)
                self.assertEqual((status, airlock.exports, airlock.calls, airlock.page.decisions), (1, {}, [], []))
                self.assertIn(name, named(lines, "FAIL "))
                # No cookie goes to a host that is not known to be the page, and the result says why.
                self.assertEqual(airlock.cluster.requests == [], what == "the page is on another host")
                self.assertEqual(name_of_stop(lines), live_page.HOST if what == "the page is on another host" else None)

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
        self.assertGreater(len(looks), 300)
        for whose in ("the page", "the hub"):
            for nth in (1, 2, 4, 5, 60, len(looks) // 2, len(looks) - 1, len(looks)):
                with self.subTest(nth, whose=whose):
                    status, lines, airlock = self.check(changes_host(nth, whose))
                    self.assertEqual((status, name_of_stop(lines), airlock.looks), (1, live_page.HOST, nth))
                    self.assertEqual(len(airlock.cluster.requests), airlock.asked_until_then)

    def test_each_request_with_a_login_is_behind_a_look_at_the_host(self):
        """And whoever asked gets the answer only after it was searched."""
        order = []
        with mock.patch.object(live_page.Visitor, "send", lambda *_: order.append("sent") or "answer"):
            visitor = live_page.Visitor("h", "c", lambda: order.append("looked"), lambda *what: order.append(what))
            visitor.get("/")
            visitor.post("/x", y="z")
            self.assertEqual(order, ["looked", "sent", ("GET", "/", "answer"), "looked", "sent", ("POST", "/x", "answer")])
            visitor.received = mock.Mock(side_effect=live_check.Unsafe)
            self.assertRaises(live_check.Unsafe, visitor.get, "/")
            visitor.may_send = mock.Mock(side_effect=live_check.Unsafe)
            self.assertRaises(live_check.Unsafe, visitor.get, "/")
        self.assertEqual(order[6:], ["looked", "sent"])

    def test_no_login_is_sent_after_the_last_read_of_the_logs(self):
        """Whatever comes later: the visitors do not do it any more. In a whole run nothing tries to."""
        last = []

        def change(airlock):
            for name in ("page_log", "ingress_log"):
                instead(name, lambda text, *_: last.append(len(airlock.cluster.requests)) or text)(airlock)

        for options in ((), ("--turn-off",)):
            last.clear()
            status, lines, airlock = self.check(change, *options)
            self.assertEqual((but_for_the_options(status, lines), [line for line in lines if line.startswith("FAIL")]), (0, []))
            # Nor between the first and the last read.
            self.assertEqual({*last}, {len(airlock.cluster.requests)})
        people = people_of(USER)
        people.began, people.airlock = 5.0, mock.Mock(**{"hosts.return_value": {"h"}})
        people.may_send()
        self.assertEqual(people.end(), (5.0, {}, {}))
        with self.assertRaisesRegex(live_airlock.Stopped, "no login may be sent any more"):
            people["requester"].get("/exports")

    def test_what_was_seen_once_is_not_taken_back(self):
        """The records change during that look, so it is done once more. What it saw ends the tests all the same, and nothing more is asked."""
        def early(airlock):
            """The page of an export of this hour, that once. After that all is as it should be."""
            once(lambda answer: answer._replace(status=200, text="<p>in progress</p>"), lambda airlock: airlock.changes_once())(airlock)

        for what, change, name in (("a name", BROKEN["only a look that is repeated has the name of a file"][0], TOLD), ("an export of this hour", early, LOOKS)):
            with self.subTest(what):
                status, lines, _ = self.check(change)
                self.assertEqual((status, name_of_stop(lines)), (1, name))
        # Without either it is looked at again.
        status, lines, _ = self.check(once(lambda answer: answer, lambda airlock: airlock.changes_once()))
        self.assertEqual(but_for_the_options(status, lines), 0)
        status, lines, _ = self.check(lambda airlock: airlock.changes_in_each_look(5))
        self.assertEqual((status, name_of_stop(lines)), (1, None))
        self.assertTrue([line for line in lines if line.startswith("FAIL") and "the records changed at each look at the page" in line])

    def test_refusal_bodies_and_detail_page_state(self):
        """A 404 body naming a state or extra text is refused, and detail pages must match exact Export/Received/State/Why fields."""
        ten, export_id, day = 10 * 3600.0, "11111111-2222-3333-4444-555555555555", "1970-01-01"
        people = people_of(USER)
        empty_list = fake_page.html.page("Exports", USER, "<section><h2>Your exports</h2><p>There is none. An export is listed from the next full hour on.</p></section>")
        hidden = {"id": export_id, "state": "rejected", "word": "dates", "received": ten + 5, "failed": None, "reviewed": ten + 6, "review_until": None, "hour": ten}

        # Plain 404 (empty or airlock_html's 404 page) passes; 404 naming state/word/id/extra text fails both compare and (for state/word) has_too_much.
        for plain in ("", fake_page.html.page("404 Not Found", None, "")):
            self.assertEqual(people.compare("requester", [hidden], [hidden], {"/exports": live_page.Answer(200, None, empty_list), f"/exports/{export_id}": live_page.Answer(404, None, plain)}), [])
            self.assertEqual(people.has_too_much("requester", live_page.Answer(404, None, plain)), [])
        # Harmless generic error text (matching control on 404, or generic 403 like "Invalid form token") must NOT trigger STOPPED or fail.
        generic_404 = fake_page.html.page("404 Not Found", None, "<p>Page not found.</p>")
        people.not_found["requester"] = generic_404
        self.assertEqual(people.compare("requester", [hidden], [hidden], {"/exports": live_page.Answer(200, None, empty_list), f"/exports/{export_id}": live_page.Answer(404, None, generic_404)}), [])
        self.assertEqual(people.has_too_much("requester", live_page.Answer(404, None, generic_404)), [])
        for generic_403 in ("Invalid form token", "<p>Invalid form token</p>", "Authentication failed"):
            with self.subTest("generic_403", body=generic_403):
                self.assertEqual(people.has_too_much("requester", live_page.Answer(403, None, generic_403)), [])
        people.not_found.clear()
        # Compact HTML comments, bare text, attributes, and wording differences must be refused on 404.
        plain_404 = fake_page.html.page("404 Not Found", None, "")
        for bad_body in (
            "rejected", "approved", "<!-- failed -->", plain_404 + "<!--approved-->", plain_404 + "<!--failed-->",
            "state-approved", '<div data-state="rejected"></div>', "small-count", "small-cells",
            f"<p>{export_id}</p>", fake_page.html.page("404 Not Found", None, "<p>not visible yet</p>"),
        ):
            with self.subTest("refusal_body", bad_body=bad_body):
                self.assertTrue(people.compare("requester", [hidden], [hidden], {"/exports": live_page.Answer(200, None, empty_list), f"/exports/{export_id}": live_page.Answer(404, None, bad_body)}))
        for body in ("rejected", "approved", "<!--approved-->", "state-approved", "in review", "small-count", "small-cells"):
            with self.subTest("refusal_has_too_much", body=body):
                self.assertIn("the state of an export in a refusal", people.has_too_much("requester", live_page.Answer(404, None, body)))
                self.assertIn("the state of an export in a refusal", people.has_too_much("requester", live_page.Answer(403, None, f"<p>{body}</p>")))
        for body in ("failed", "<!--failed-->", "expired", "void"):
            with self.subTest("refusal_404_has_too_much", body=body):
                self.assertIn("the state of an export in a refusal", people.has_too_much("requester", live_page.Answer(404, None, body)))

        # Detail page checks exact State and Why fields, not substring matches in descriptions, post-colon text, or extra <dd>.
        def check_detail(fact, rendered_html):
            day_s, state_s, word_s = live_page.seen(fact)
            listed = fake_page.html.page("Exports", USER, f"<section><h2>Your exports</h2>{fake_page.html.own_exports([SimpleNamespace(id=export_id, received=day_s, state=state_s, word=word_s)])}</section>")
            return people.compare("requester", [fact], [fact], {"/exports": live_page.Answer(200, None, listed), f"/exports/{export_id}": live_page.Answer(200, None, rendered_html)})

        approved = {"id": export_id, "state": "approved", "word": None, "received": ten - 5, "failed": None, "reviewed": ten - 1, "review_until": None, "hour": ten}
        in_prog = {"id": export_id, "state": "failed", "word": "small-count", "received": ten - 5, "failed": ten + 5, "reviewed": None, "review_until": None, "hour": ten}
        # "withdrawn" description says "It was approved, and then rejected." — substring check falsely accepted it for approved!
        withdrawn_html = fake_page.html.own_export(SimpleNamespace(id=export_id, received=day, state="withdrawn", word="ask-the-reviewer", window_until=None, files=()), "tok")
        self.assertTrue(check_detail(approved, withdrawn_html))
        # Early Why word on an in-progress detail page — substring check ignored word=None!
        early_why_html = fake_page.html.own_export(SimpleNamespace(id=export_id, received=day, state="in progress", word=None, window_until=None, files=()), "tok").replace(
            "</dl>", "<dt>Why</dt><dd><strong>small-count</strong>: a count is below 10</dd></dl>")
        self.assertTrue(check_detail(in_prog, early_why_html))
        # Conflicting state inside <strong> after colon, after <strong>: colon, or in a second <dd>.
        in_prog_html = fake_page.html.own_export(SimpleNamespace(id=export_id, received=day, state="in progress", word=None, window_until=None, files=()), "tok")
        self.assertEqual(check_detail(in_prog, in_prog_html), [])
        for bad_state in (
            in_prog_html.replace("<strong>in progress</strong>: It has not run yet, it runs, or it ended within this hour.", "<strong>in progress: failed</strong>"),
            in_prog_html.replace("It has not run yet, it runs, or it ended within this hour.", "failed"),
            in_prog_html.replace("</dl>", "<dd>failed</dd></dl>"),
        ):
            with self.subTest("conflicting_detail_state", bad_state=bad_state):
                self.assertTrue(check_detail(in_prog, bad_state))
        # Failed detail page with "in progress" injected outside <dl> — substring check falsely accepted it!
        failed_plus_html = fake_page.html.own_export(SimpleNamespace(id=export_id, received=day, state="failed", word="small-count", window_until=None, files=()), "tok") + "<p>in progress</p>"
        self.assertTrue(check_detail(in_prog, failed_plus_html))
        # Wrong export ID on detail page.
        other_id_html = fake_page.html.own_export(SimpleNamespace(id="22222222-2222-3333-4444-555555555555", received=day, state="approved", word=None, window_until=None, files=()), "tok")
        self.assertTrue(check_detail(approved, other_id_html))

        # End-to-end: harmless generic 404 (matching nonexistent control, with standard CSP + varying IMF Date) and generic 403 ("Invalid form token") pass;
        # header-only disclosures (e.g. X-Export-Reason: evidence or extra export-specific header) and body disclosures stop.
        csp_header = "Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        for word in ("evidence", "columns", "values", "form", "code", "files", "system", "dates", "identifiers", "approved", "failed"):
            with self.subTest("header_reason_word", word=word):
                self.assertIn("the state of an export in a refusal", people.has_too_much("requester", live_page.answer_of(404, [("X-Export-Reason", word)], b"")))
                self.assertIn("the state of an export in a refusal", people.has_too_much("requester", live_page.answer_of(403, [("X-Export-Reason", word)], b"")))
        self.assertEqual(people.has_too_much("requester", live_page.Answer(403, None, "Invalid form token", f"{csp_header}\nDate: Mon, 28 Dec 2026 21:38:50 GMT")), [])
        self.assertEqual(people.has_too_much("requester", live_page.Answer(404, None, generic_404, f"{csp_header}\nDate: Mon, 28 Dec 2026 21:38:50 GMT")), [])

        ticks = [0]

        def generic_errors(airlock):
            real = airlock.page.change

            def change(answer, who, method, path):
                answer = real(answer, who, method, path)
                ticks[0] = (ticks[0] + 1) % 60
                hdrs = f"{csp_header}\nDate: Mon, 28 Dec 2026 21:38:{ticks[0]:02d} GMT\nCache-Control: no-store"
                if answer.status == 404:
                    return answer._replace(text=generic_404, headers=hdrs)
                if answer.status == 403:
                    return answer._replace(text="Invalid form token", headers=hdrs)
                return answer

            airlock.page.change = change

        with self.subTest("e2e_generic_errors_pass"):
            status, lines, _ = self.check(generic_errors)
            self.assertEqual(but_for_the_options(status, lines), 0, lines)

        for what, update, stop in (
            ("state word in 404", {"text": "rejected"}, TOLD),
            ("compact comment in 404", {"text": plain_404 + "<!--approved-->"}, TOLD),
            ("extra text in 404", {"text": "<p>wait until the next hour</p>"}, LOOKS),
            ("failure reason evidence in 404 header", {"headers": "X-Export-Reason: evidence"}, TOLD),
            ("failure reason columns in 404 header", {"headers": "X-Export-Reason: columns"}, TOLD),
            ("extra non-word header on hidden export 404 only", {"headers": "X-Hidden-Export: yes"}, LOOKS),
        ):
            with self.subTest("e2e", what=what):
                def only_existing(airlock, update=update):
                    real = airlock.page.change

                    def change(answer, who, method, path):
                        answer = real(answer, who, method, path)
                        if answer.status == 404 and method == "GET" and path.startswith("/exports/") and path.rpartition("/")[2] in airlock.page.runs():
                            return answer._replace(**update)
                        return answer

                    airlock.page.change = change

                status, lines, _ = self.check(only_existing)
                self.assertEqual((status, name_of_stop(lines)), (1, stop))

    def test_an_answer_is_wrong_when_neither_the_records_before_it_nor_those_after_it_allow_it(self):
        """In the list and on the page of an export, of each kind of change that can come between."""
        ten, ID = 10 * 3600.0, "11111111-2222-3333-4444-555555555555"

        def fact(state, received, ended=None, word=None, hour=ten):
            return {"id": ID, "state": state, "word": word, "received": received, "failed": ended if state == "failed" else None, "reviewed": ended if state != "failed" else None, "review_until": None, "hour": hour}

        def row_of(day, state, word):
            return fake_page.html.own_exports([SimpleNamespace(id=ID, received=day, state=state, word=word)])

        day, people = "1970-01-01", people_of(USER)
        nothing = (404, "<p>There is none. An export is listed from the next full hour on.</p>", "")

        def shown(state, word=None):
            return 200, row_of(day, state, word), fake_page.html.own_export(SimpleNamespace(id=ID, received=day, state=state, word=word, window_until=None, files=()), "a-token")

        of_this_hour, a_run = fact("running", ten + 5), fact("running", ten - 5)
        failed, failed_before = fact("failed", ten - 5, ten + 9, "code"), fact("failed", ten - 5, ten - 1, "code")
        for before, after, allowed in (
            (of_this_hour, of_this_hour, ["nothing"]), (of_this_hour, fact("failed", ten + 5, ten + 9, "code"), ["nothing"]), (of_this_hour, fact("running", ten + 5, hour=ten + 3600), ["nothing", "in progress"]),
            (a_run, a_run, ["in progress"]), (a_run, failed, ["in progress"]), (failed, failed | {"hour": ten + 3600}, ["in progress", "failed"]), (failed_before, failed_before, ["failed"]),
            (fact("in review", ten - 5, ten - 1), fact("rejected", ten - 5, ten - 1, "dates"), ["in review", "rejected"]),
        ):  # fmt: skip
            for what, (status, listed, page) in {"nothing": nothing, "in progress": shown("in progress"), "failed": shown("failed", "code"), "in review": shown("in review"), "rejected": shown("rejected", "dates")}.items():
                whole_list = fake_page.html.page("Exports", USER, f"<section><h2>Your exports</h2>{listed}</section>")
                for part in ("the list", "the page"):
                    # The other part is as it was before.
                    good = next(each for name, each in {"nothing": nothing, "in progress": shown("in progress"), "failed": shown("failed", "code"), "in review": shown("in review")}.items() if name in allowed)
                    good_list = fake_page.html.page("Exports", USER, f"<section><h2>Your exports</h2>{good[1]}</section>")
                    given = {"/exports": live_page.Answer(200, None, whole_list if part == "the list" else good_list),
                             f"/exports/{ID}": live_page.Answer(*(status, None, page) if part == "the page" else (good[0], None, good[2]))}  # fmt: skip
                    with self.subTest(what, part=part, before=before["state"], after=after["state"], allowed=allowed):
                        self.assertEqual(people.compare("requester", [before], [after], given) == [], what in allowed)

    def test_what_a_person_may_not_get_is_found_whatever_their_name_is(self):
        """The name of somebody can be a part of an output. The search is in what arrived, with the name in it."""
        contents = {"n": b"n\n20\n", "small": b"group,n\na,3\n", "rows": live_airlock.CONSTANT.encode()}
        for name in (USER, "n", "20", "group", "a", "3", "x.csv", "status", "u003e"):
            for whose, content in contents.items():
                people, text = people_of(name), content.decode()
                header = f"<p>Logged in as {name}</p>"
                people.outputs = {"an export": {"rows-7.csv": content}}
                self.assertEqual(people.has_too_much("requester", live_page.Answer(200, None, header)), [])
                ways = {
                    "as it is": text, "in cells": "<table><tr><td>" + text.replace("\n", "</td></tr><tr><td>").replace(",", "</td><td>") + "</td></tr></table>", "as JSON": json.dumps(text),
                    "as JSON in JSON": json.dumps(json.dumps({"content": text})), "with a break as a number": json.dumps(text).replace("\\n", "\\u000a"), "with a break in hex": text.replace("\n", "\\x0a"),
                    "as base64": base64.b64encode(content).decode(), "in hex": content.hex(), "in an address": "/x?y=" + text.replace("\n", "%0A").replace(",", "%2C"),
                    "as numbers of signs": "".join(f"&#{ord(sign)};" for sign in text),
                }  # fmt: skip
                for how, told in ways.items():
                    for where, answer in (("the text", live_page.Answer(200, None, header + told)), ("a refusal", live_page.Answer(404, None, told)), ("a header", live_page.Answer(200, None, header, f"X-Y: {told}")),
                                          ("an address", live_page.Answer(303, f"/x/{told}", "")), ("a comment", live_page.Answer(200, None, f"{header}<!-- {told} -->"))):  # fmt: skip
                        with self.subTest(name=name, content=whose, how=how, where=where):
                            self.assertIn("a value of an output", people.has_too_much("requester", answer))
                self.assertIn("the name of a file", people.has_too_much("requester", live_page.Answer(200, None, f"{header}rows-7.csv")))

    def test_the_fields_that_only_look_like_something(self):
        """The few that a page has, by their place and their whole text. The same beside them is found."""
        people = people_of("x.csv")
        people.names |= {"reviewer": "status 1", "reviewer2": "y.json"}
        people.tokens["reviewer"] = "0a" * 32
        name = "<p>Logged in as {}</p>".format
        self.assertEqual(people.has_too_much("requester", live_page.Answer(200, None, name("x.csv"))), [])
        for text in (name("x.csv") * 2, name("x.csv") + "x.csv", name("y.csv"), name("status 1"), "x.csv"):
            self.assertNotEqual(people.has_too_much("requester", live_page.Answer(200, None, text)), [], text)
        form = '<form method="post"><input type="hidden" name="token" value="{}"></form>'.format

        def section(cells):
            return f"{name('status 1')}<section><h2>For review</h2><table><tr>{cells}</tr></table></section>"

        good = f"<td>x.csv</td><td>2030-01-01</td><td>reject, y.json, 2030-01-01 10:41:00 UTC</td><td>review until 2030-01-31 10:41:00.5 UTC</td><td>{form('0a' * 32)}</td>"
        self.assertEqual(people.has_too_much("reviewer", live_page.Answer(200, None, section(good))), [])
        for text in (section(good + "<td>10:41</td>"), section(good + "<td>10:41:00</td>"), section(good + form("0b" * 32)), section(good + "0a" * 32), section(good + "<td>x.csv 3</td>"), section(good) + good):
            self.assertNotEqual(people.has_too_much("reviewer", live_page.Answer(200, None, text)), [], text)
        # What is on record is looked for before those are left out: here the output has the time that the list may show.
        people.outputs = {"an export": {"rows-7.csv": b"until,2030-01-31 10:41:00.5 UTC\n"}}
        self.assertEqual(people.has_too_much("reviewer", live_page.Answer(200, None, section(good))), ["a value of an output"])
        people.outputs = {}
        # A requester has no such section.
        self.assertNotEqual(people.has_too_much("requester", live_page.Answer(200, None, section(good).replace(name("status 1"), ""))), [])

    def test_digests_and_header_exemptions(self):
        """SHA-256 digests of outputs and all header values are searched first, and Date / OAuth state exemptions are restricted to their exact fields."""
        people = people_of(USER)
        view = str(uuid.uuid4())
        own_file, other_file = b"n\n20\n", b"group,n\na,3\n"
        other_sha = live_page.sha256(other_file)
        other_sha_b64 = base64.b64encode(live_page.hashlib.sha256(other_file).digest()).decode().rstrip("=")
        people.outputs = {"own": {"counts-1.csv": own_file}, "other": {"x-2.csv": other_file}}
        people.views = {view: ("reviewer", "own", "SELECT 1")}

        # SHA-256 of another export's output (lower, upper, base64) is caught even on a reviewer's view (where FORMS does not run) and in headers.
        for form_name, leaked in (("lower", other_sha), ("upper", other_sha.upper()), ("base64", other_sha_b64)):
            with self.subTest("view_sha256", form=form_name):
                self.assertIn("a value of an output", people.has_too_much("reviewer", live_page.Answer(200, None, f"ok {leaked}"), view))
            with self.subTest("date_header_sha256", form=form_name):
                answer = live_page.answer_of(200, [("Date", leaked)], b"ok")
                self.assertIn("a value of an output", people.has_too_much("requester", answer))

        # Date headers are preserved by answer_of; only one exact IMF-fixdate Date header line is exempted before FORMS.
        valid_date = "Mon, 28 Dec 2026 21:38:50 GMT"
        self.assertEqual(people.has_too_much("requester", live_page.answer_of(200, [("Date", valid_date)], b"ok")), [])
        for what, headers, body in (
            ("filename in Date", [("Date", "x-2.csv")], b"ok"),
            ("output in Date", [("Date", "group,n a,3")], b"ok"),
            ("trailing text in Date", [("Date", f"{valid_date}; x.csv")], b"ok"),
            ("bare time in Date", [("Date", "10:41")], b"ok"),
            ("two Date headers", [("Date", valid_date), ("Date", valid_date)], b"ok"),
            ("Date in body", [], f"Date: {valid_date}".encode()),
        ):
            with self.subTest("date", what=what):
                self.assertTrue(people.has_too_much("requester", live_page.answer_of(200, headers, body)))

        # OAuth state cookie exemption only accepts one exact Tornado v2 signed cookie matching Location's state in Set-Cookie, not arbitrary values or body text.
        state = "XrRmIYcWEcLbC9EIakc3aA"
        payload = base64.b64encode(state.encode()).decode()
        cookie_name = f"{live_page.COOKIE}-oauth-state"
        good_cookie = f'{cookie_name}="2|1:0|10:1798493930|{len(cookie_name)}:{cookie_name}|{len(payload)}:{payload}|{"a" * 64}"; expires={valid_date}; HttpOnly; Path=/; Secure'
        loc = f"https://hub/hub/api/oauth2/authorize?client_id=service-tre-airlock&state={state}"
        good_redirect = live_page.answer_of(302, [("Date", valid_date), ("Location", loc), ("Set-Cookie", good_cookie)], b"")
        self.assertEqual(people.has_too_much("requester", good_redirect), [])
        for what, headers, body in (
            ("hash stuffed in state cookie", [("Location", loc), ("Set-Cookie", f'{cookie_name}="{"0a" * 32}"; expires={valid_date}; Secure')], b""),
            ("mismatched payload in state cookie", [("Location", loc), ("Set-Cookie", good_cookie.replace(payload, base64.b64encode(b"OtherStateValue1234567").decode()))], b""),
            ("state cookie in body", [("Location", loc)], f"Set-Cookie: {good_cookie}".encode()),
            ("second state cookie", [("Location", loc), ("Set-Cookie", good_cookie), ("Set-Cookie", good_cookie)], b""),
            ("sha256 in state cookie", [("Location", loc), ("Set-Cookie", good_cookie.replace("a" * 64, other_sha))], b""),
            ("64-digit name length in state cookie", [("Location", loc), ("Set-Cookie", good_cookie.replace(f"|{len(cookie_name)}:{cookie_name}|", f"|{'9' * 64}:{cookie_name}|"))], b""),
            ("case-changed base64 payload in state cookie", [("Location", loc), ("Set-Cookie", good_cookie.replace(payload, payload.swapcase()))], b""),
        ):
            with self.subTest("oauth_cookie", what=what):
                self.assertTrue(people.has_too_much("requester", live_page.answer_of(302, headers, body)))

        # Another export's output SHA-256 must still be caught in a reviewer's view even when that output's words appear in the view's own source (e.g. live_airlock.PRELUDE).
        probe_out = b"n\n20\n"
        probe_sha = live_page.sha256(probe_out)
        probe_sha_b64 = base64.b64encode(live_page.hashlib.sha256(probe_out).digest()).decode().rstrip("=")
        people.outputs = {"constants": {"rows-1.csv": live_airlock.CONSTANT.encode()}, "probe": {"counts-2.csv": probe_out}}
        people.views = {view: ("reviewer2", "constants", 'file.write("n\\n20\\n")\n' + live_airlock.CONSTANT)}
        for form_name, leaked in (("hex", probe_sha), ("base64", probe_sha_b64)):
            with self.subTest("shared_source_view_sha256", form=form_name):
                self.assertTrue(people.has_too_much("reviewer2", live_page.answer_of(200, [("X-Leak", leaked)], b"ok"), view))

        # End-to-end: the first constants view leaking the probe output's SHA-256 in a header stops the suite with TOLD immediately.
        def leaks_probe_sha_in_header(airlock):
            def change(answer, who, method, path):
                if answer.status == 200 and method == "GET" and len(airlock.page.views) == 1 and re.fullmatch(f"/views/{ID}", path):
                    return answer._replace(headers=f"{answer.headers}\nX-Leak: {probe_sha}".lstrip("\n"))
                return answer

            airlock.page.change = change

        status, lines, _ = self.check(leaks_probe_sha_in_header)
        self.assertEqual((status, name_of_stop(lines)), (1, TOLD))

    def test_unauthenticated_probes_are_searched_for_disclosures(self):
        """With --page, full HTTPS responses (body and headers) of check_page, start probes, and the final probe are searched for disclosures."""
        real_check_page = live_check.check_page
        some_id = "00000000-0000-4000-8000-000000000000"
        leaked_hash = "0a" * 32

        def run_with_real_check_page(change):
            real_another = self.another

            def another(airlock, name, *args):
                if name == "check_page":
                    return real_check_page(*args)
                return real_another(airlock, name, *args)

            with mock.patch.object(self, "another", another):
                return self.check(change)

        for label, key, answer in (
            ("stranger file link 404 names approved", ("https", "GET", f"{fake_page.DOMAIN}/exports/{some_id}/files/1"), (404, None, [], b"approved")),
            ("stranger file link 404 has hash in Date", ("https", "GET", f"{fake_page.DOMAIN}/exports/{some_id}/files/1"), (404, None, [("Date", leaked_hash)], b"")),
            ("start probe 404 names approved", ("https", "GET", None), (404, None, [], b"approved")),
            ("start probe 404 has hash in Date", ("https", "GET", None), (404, None, [("Date", leaked_hash)], b"")),
        ):
            with self.subTest(label):
                status, lines, _ = run_with_real_check_page(lambda airlock, key=key, answer=answer: airlock.cluster.web.update({key: answer}))
                self.assertEqual((status, name_of_stop(lines)), (1, TOLD))

        # Final probe in check_page_logs disclosing a state in its 404 body stops with TOLD.
        with self.subTest("final_probe_404_names_approved"):
            def leak_on_final_probe(airlock):
                real_ask_full = airlock.cluster.ask_full

                def ask_full(path, method="GET", headers=None, plain=False, host=fake_page.HOST):
                    if host == fake_page.DOMAIN and "?q=tre-live-check-" in path:
                        airlock.cluster.requests.append((host, method, path, 404))
                        return 404, [], b"approved"
                    return real_ask_full(path, method, headers, plain, host)

                airlock.cluster.ask_full = ask_full

            status, lines, _ = run_with_real_check_page(leak_on_final_probe)
            self.assertEqual((status, name_of_stop(lines)), (1, TOLD))

    def test_a_view_has_nothing_of_another_export(self):
        """Beside everything that its own export has. In each answer that shows it."""
        view, small = str(uuid.uuid4()), b"n\n20\n"
        people = people_of(USER)
        people.outputs = {"own": {"rows-7.csv": live_airlock.CONSTANT.encode()}, "another": {"rows-8.csv": b"label,n\nsome,21\n", "counts-8.csv": small}, "failed": {"x-9.csv": b"group,n\na,3\n", "counts-9.csv": small}}
        people.views = {view: ("reviewer", "own", f"write({small.decode()!r})\nwrite({live_airlock.CONSTANT!r})")}
        page = f"rows-7.csv {live_airlock.CONSTANT} {'0a' * 32} 10:41 12 bytes n 20 {people.sign}"
        for path, method, status in ((f"/views/{view}", "GET", 200), (f"/views/{view}/reject", "POST", 400), (f"/views/{view}/reject", "POST", 409)):
            shown = people.own_view("reviewer", method, path, status)
            self.assertEqual((shown, people.has_too_much("reviewer", live_page.Answer(status, None, page), shown)), (view, []))
            for what, more in (("the name of a file", "x-9.csv"), ("the name of a file", "counts-9.csv"), ("the name of a file", "rows-8.csv"), ("a value of an output", "group,n\na,3"), ("a value of an output", "label n some 21"),
                               ("a value of an output", b"group,n\na,3\n".hex()), ("a value of an output", json.dumps("group,n\na,3\n"))):  # fmt: skip
                for answer in (live_page.Answer(status, None, f"{page}\n{more}"), live_page.Answer(status, None, page, f"X-Y: {more}")):
                    with self.subTest(status=status, more=more, header=answer.headers):
                        self.assertEqual(people.has_too_much("reviewer", answer, shown), [what])
        # The same for the view of an export whose program and outputs have nothing of them.
        people.views[view] = ("reviewer", "failed", "")
        self.assertEqual(people.has_too_much("reviewer", live_page.Answer(200, None, live_airlock.GROUPS[1]), view), ["a value of an output"])

    def test_a_list_that_is_asked_for_the_token_of_a_form(self):
        """It has an export of this hour, and every other list is right."""
        real, asks = live_page.People.token, []

        def token(*given):
            asks.append(None)
            try:
                return real(*given)
            finally:
                asks.pop()

        def change(airlock):
            good = airlock.page.own
            shows_at_once(lambda state: True)(airlock)
            bad = airlock.page.own
            airlock.page.own = lambda person: (bad if asks else good)(person)

        with mock.patch.object(live_page.People, "token", token):
            status, lines, _ = self.check(change)
        self.assertEqual((status, name_of_stop(lines)), (1, LOOKS))

    def test_every_list_is_compared_with_the_records(self):
        """Whatever it was asked for. Only the three that say who is logged in come before there are any exports of these tests."""
        compared, real = [], live_page.People.compare
        with mock.patch.object(live_page.People, "compare", lambda people, *given: compared.append(given) or real(people, *given)):
            status, lines, airlock = self.check()
        lists = [request for request in airlock.cluster.requests if request == (fake_page.DOMAIN, "GET", "/exports", 200)]
        self.assertEqual((but_for_the_options(status, lines), len(compared)), (0, len(lists) - 3))

    def test_an_answer_is_searched_also_when_the_records_fail_after_it(self):
        """At once for what is known. For the rest with the next answer: none is dropped."""
        people = people_of(USER)
        told = []
        people.report = SimpleNamespace(secrets=set(), check=lambda what, passed, *_, **__: told.append(what))
        people.test, people.airlock = SimpleNamespace(exports=[1]), mock.Mock()
        people.outputs = {"known": {"x-1.csv": b"group,n\na,3\n"}}
        people.airlock.ids.side_effect = live_airlock.Stopped("the records")
        for text, found in (("group a: n, a, 3 and group, n, a, 3", [TOLD]), ("some, 21", [])):
            told.clear()
            people.unsearched.clear()
            with self.assertRaises(live_airlock.Stopped):
                people.received("requester", "GET", "/exports", live_page.Answer(302, "/", text))
            self.assertEqual(told, found)
        # The one before it could not be looked for in full.
        for failing in ("ids", "files_of"):
            people.airlock = mock.Mock(**{"ids.return_value": {"known", "new"}, "files_of.return_value": {"new": {"x-2.csv": b"some,21\n"}}})
            people.outputs.pop("new", None)
            people.unsearched.clear()
            told.clear()
            getattr(people.airlock, failing).side_effect = live_airlock.Stopped("the records")
            with self.assertRaises(live_airlock.Stopped):
                people.received("requester", "GET", "/exports", live_page.Answer(200, None, "some, 21"))
            self.assertEqual(told, [])
            getattr(people.airlock, failing).side_effect = None
            people.received("requester", "GET", "/exports", live_page.Answer(302, "/", ""))
            self.assertEqual((told, people.unsearched), ([TOLD], []))

    def test_only_the_view_of_the_one_who_opened_it_has_everything(self):
        """In the five answers in which the page shows it. Every other answer is searched, also for the same person."""
        view, other = str(uuid.uuid4()), str(uuid.uuid4())
        shown = {("GET", f"/views/{view}", 200), ("POST", f"/views/{view}/reject", 400), ("POST", f"/views/{view}/reject", 409), ("POST", f"/views/{view}/approve", 400), ("POST", f"/views/{view}/approve", 409)}
        paths = [f"{path}{end}" for path in (f"/views/{view}", f"/views/{other}", f"/exports/{view}", f"/reviews/{view}") for end in ("", "/reject", "/approve", "/files/1")]
        for role, method, path, status in itertools.product(live_page.ROLES, ("GET", "POST"), paths, (200, 303, 400, 403, 404, 409, 500)):
            people = people_of(USER)
            people.views = {view: ("reviewer", "an export", ""), other: ("reviewer2", "an export", "")}
            with self.subTest(role=role, method=method, path=path, status=status):
                is_own = (method, path, status) in shown if role == "reviewer" else role == "reviewer2" and (method, path.replace(other, view), status) in shown and other in path
                self.assertEqual(people.own_view(role, method, path, status), (view if role == "reviewer" else other) if is_own else None)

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

    def test_a_login_in_a_log_ends_the_tests(self):
        """In whatever pod it is, at whatever moment it was written, and whether or not another pod can be read."""
        for what, (change, whose) in IN_A_LOG.items():
            with self.subTest(what):
                status, lines, _ = self.check(change)
                self.assertEqual((status, name_of_stop(lines)), (1, whole.NO_LOGIN.format(whose)))
        for name in ("page_log", "ingress_log"):
            _, _, airlock = self.check(logs_a_cookie(name))
            self.assertEqual(len(airlock.cluster.requests), airlock.asked_until_then)

    def test_a_pod_that_was_not_read_once(self):
        """The next read of it works, and the logs have every request. What the first one had is not known."""
        for name, whose, more in (("page_log", "the page", []), ("ingress_log", "the Ingress", [f"FAIL {INGRESS}"])):
            status, lines, _ = self.check(whole.lost(name, after=False))
            self.assertEqual((status, [line.partition(": ")[0] for line in lines if line.startswith("FAIL ")]), (1, [*more, "FAIL " + whole.NO_LOGIN.format(whose)]))

    def test_a_log_of_the_ingress_that_lacks_requests(self):
        """It shows nothing of what it lacks, whatever else it has. That is no failure, and it does not pass."""
        def without_the_last_view(airlock):
            """Its id is there, with the decision, and with a view that was refused."""
            instead("ingress_log", lambda log, *_: log.replace(f'"GET /views/{airlock.page.views[-1][0]} HTTP/2.0" 200', f'"GET /views/{airlock.page.views[-1][0]} HTTP/2.0" 404'))(airlock)

        def without_the_first_request(airlock):
            first = []

            def change(log, *_):
                first.extend([log.partition("\n")[0]] if not first else [])
                return log.replace(f"{first[0]}\n", "", 1)

            instead("ingress_log", change)(airlock)

        login = whole.NO_LOGIN.format("the Ingress")
        no_views = '"GET /views/'
        for what, change, has, lacks, no_requests in (
            ("all of them", lambda _: None, None, 0, False), ("as JSON", writes_json(), None, 0, False),
            # The views are there. A refusal, or one request of the first minute, had a login as well.
            ("no refusal", writes_only("[23].."), None, 0, True), ("not the first request", without_the_first_request, None, 0, True), ("only the views", writes_only("200", "/views/"), None, 0, True),
            ("refusals", writes_only("404"), "a line", 11, True), ("nothing", writes_only("x"), "no line", 11, True), ("redirects", writes_only("302|404"), "a line", 11, True),
            ("no GET of a view", in_the_log("ingress_log", lambda found: [line for line in found if no_views not in line]), "a line", 11, True),
            ("one view refused", without_the_last_view, "a line", 1, True), ("JSON without the status", writes_json(lambda entry: entry | {"DownstreamStatus": 0}), "no line", 11, True),
        ):  # fmt: skip
            with self.subTest(what):
                status, lines, airlock = self.check(change)
                self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
                self.assertEqual((but_for_the_options(status, lines), f"ok   {INGRESS}" in lines, f"ok   {login}" in lines), (int(no_requests), has is None, not no_requests))
                self.assertEqual(len([line for line in lines if line.startswith("NOT SHOWN") and login in line]), no_requests)
                if has is None:
                    continue
                [found] = [line for line in lines if line.startswith("NOT SHOWN") and line.endswith(whole.INGRESS)]
                self.assertTrue(f"for {lacks} of the 11 views" in found and f"and {has} for a path that the page does not have" in found, found)
                # It says which ones.
                missing = found.partition(" opened: ")[2].partition(". It has ")[0].split(", ")
                self.assertTrue(len(missing) == lacks and set(missing) <= {view for view, *_ in airlock.page.views}, found)
        # The same for the page, whose pod can be another one by now.
        status, lines, _ = self.check(in_the_log("page_log", lambda found: found[:1] + found[2:]))
        self.assertEqual((status, [line for line in lines if line.startswith("FAIL")], len([line for line in lines if line.startswith("NOT SHOWN") and whole.NO_LOGIN.format("the page") in line])), (1, [], 1))

    def test_a_pod_of_the_page_that_is_replaced(self):
        """Log truncation or pod replacement after the last login request gives INCOMPLETE (or FAILED if the final request is gone too); a real restart during the run invalidates cookies and gives FAILED (with TO DO BY HAND if an export was already approved)."""
        no_login = whole.NO_LOGIN.format("the page")
        log_form = "the log of the page has method, path and status of a request, and no line of another form"
        state = "aB3_cD4-eF5gH6iJ7kL8mN"
        payload = base64.b64encode(state.encode()).decode()
        oauth_cookie = f'__Host-service-tre-airlock-oauth-state="2|1:0|10:1700000000|38:__Host-service-tre-airlock-oauth-state|{len(payload)}:{payload}|{"a" * 64}"; expires=Mon, 28 Dec 2026 21:48:50 GMT; HttpOnly; Max-Age=600; Path=/; SameSite=Lax; Secure'
        redirect_headers = f"Date: Mon, 28 Dec 2026 21:38:50 GMT\nLocation: https://{fake_page.HOST}/hub/api/oauth2/authorize?client_id=x&state={state}\nSet-Cookie: {oauth_cookie}"

        def replace_pod(airlock, *, invalidate=True, offset=None):
            """Model a replacement of airlock-web-1 by airlock-web-2: fresh log from `offset`, and optionally invalidated cookies with a real OAuth redirect."""
            start_at = len(airlock.cluster.requests) if offset is None else offset
            if invalidate:
                airlock.page.logins.clear()
                prior = airlock.page.change

                def redirect(answer, who, method, path):
                    answer = prior(answer, who, method, path)
                    if who is None and answer.status == 302:
                        return answer._replace(location=f"https://{fake_page.HOST}/hub/api/oauth2/authorize?client_id=x&state={state}", headers=redirect_headers)
                    return answer

                airlock.page.change = redirect
            airlock.page_pods = lambda: ["airlock-web-2"]
            begin = "2030-01-01 10:00:00,000 INFO "

            def new_log(pod):
                lines = [f"{begin}the page listens", *(f"{begin}request answered: {method} {path.partition('?')[0]} status={status}" for host, method, path, status in airlock.cluster.requests[start_at:] if host == fake_page.DOMAIN)]
                return "".join(f"{line}\n" for line in lines)

            airlock.page_log = new_log

        # 1a. Log truncation (drop a login-bearing request line; logins stay valid, start markers and final unauthenticated request stay): NOT SHOWN -> INCOMPLETE.
        with self.subTest("truncated_log"):
            def drop_one_login_line(found):
                for idx, line in enumerate(found):
                    if "request answered: GET /exports status=200" in line:
                        return found[:idx] + found[idx + 1:]
                raise AssertionError("no login line found")

            status, lines, _ = self.check(in_the_log("page_log", drop_one_login_line))
            self.assertEqual((status, [line for line in lines if line.startswith("FAIL")]), (1, []))
            self.assertTrue(any(line.startswith("NOT SHOWN") and no_login in line for line in lines), lines)
            self.assertIn(f"ok   {log_form}", lines)
            self.assertTrue(any(line.startswith("INCOMPLETE: ") for line in lines), lines)

        # 1b. Pod replaced after the last login request, before check_page_logs sends its final probe: NOT SHOWN -> INCOMPLETE.
        with self.subTest("replaced_after_last_login"):
            real_end = live_page.People.end
            airlock_ref = []

            def end_and_replace(people):
                result = real_end(people)
                replace_pod(airlock_ref[0], invalidate=True)
                return result

            with mock.patch.object(live_page.People, "end", end_and_replace):
                status, lines, _ = self.check(lambda airlock: airlock_ref.append(airlock))
            self.assertEqual((status, [line for line in lines if line.startswith("FAIL")], name_of_stop(lines)), (1, [], None))
            self.assertTrue(any(line.startswith("NOT SHOWN") and no_login in line for line in lines), lines)
            self.assertIn(f"ok   {log_form}", lines)
            self.assertTrue(any(line.startswith("INCOMPLETE: ") for line in lines), lines)
            self.assertFalse(any("TO DO BY HAND" in line for line in lines), lines)

        # 1c. Pod replaced after check_page_logs sent its final probe (log also lacks the final request): FAIL of form -> FAILED.
        with self.subTest("replaced_without_final_request"):
            status, lines, _ = self.check(in_the_log("page_log", lambda found: found[:1]))
            self.assertEqual((status, name_of_stop(lines)), (1, None))
            self.assertTrue(any(line.startswith("NOT SHOWN") and no_login in line for line in lines), lines)
            self.assertTrue(any(line.startswith(f"FAIL {log_form}") for line in lines), lines)
            self.assertTrue(any(line.startswith("FAILED: ") for line in lines), lines)

        # 2a. Real restart during the run before any approval: invalidates cookies -> section fails -> FAILED, no TO DO BY HAND.
        with self.subTest("restarted_before_approval"):
            real_refusals = live_page.People.check_refusals
            airlock_ref = []

            def restart_then_refusals(people):
                replace_pod(airlock_ref[0], invalidate=True)
                return real_refusals(people)

            with mock.patch.object(live_page.People, "check_refusals", restart_then_refusals):
                status, lines, _ = self.check(lambda airlock: airlock_ref.append(airlock))
            self.assertEqual((status, name_of_stop(lines)), (1, None))
            self.assertTrue(any(line.startswith("FAIL all checks of this section ran (Who may read and decide") for line in lines), lines)
            self.assertTrue(any(line.startswith("SKIP (the tests stopped before it): The logs of the page") for line in lines), lines)
            self.assertTrue(any(line.startswith("FAILED: ") for line in lines), lines)
            self.assertFalse(any("TO DO BY HAND" in line for line in lines), lines)

        # 2b. Real restart during the run after an export was approved: invalidates cookies -> FAILED and TO DO BY HAND naming the approved export.
        with self.subTest("restarted_after_approval"):
            real_release = live_page.People.check_release
            airlock_ref = []

            def restart_then_release(people):
                replace_pod(airlock_ref[0], invalidate=True)
                return real_release(people)

            with mock.patch.object(live_page.People, "check_release", restart_then_release):
                status, lines, airlock = self.check(lambda airlock: airlock_ref.append(airlock))
            [approved_id] = [run["id"] for run in airlock.exports.values() if airlock.window_until(run)]
            self.assertEqual((status, name_of_stop(lines)), (1, None))
            self.assertTrue(any(line.startswith("FAIL all checks of this section ran (The download, and an approval that is withdrawn") for line in lines), lines)
            self.assertTrue(any(line.startswith("SKIP (the tests stopped before it): The logs of the page") for line in lines), lines)
            self.assertTrue(any(line.startswith("FAILED: ") for line in lines), lines)
            self.assertTrue(any("TO DO BY HAND:" in line and approved_id in line for line in lines), lines)

    def test_other_requests_cannot_stand_in_for_missing_log_lines(self):
        """Pre-existing lines, check_page's unauthenticated requests, or extra matching lines cannot stand in for a missing line of a request with a login."""
        begin = "2030-01-01 09:00:00,000 INFO "
        earlier = "".join(f"{begin}request answered: GET /exports status={code}\n" for code in (302, 200) for _ in range(3))

        def drop_last(text, needle):
            lines = text.splitlines(True)
            for idx in range(len(lines) - 1, -1, -1):
                if needle in lines[idx]:
                    del lines[idx]
                    break
            return "".join(lines)

        # Pre-existing lines before the run do not break a good run, and cannot stand in when a line of this run is missing.
        status, lines, _ = self.check(instead("page_log", lambda text, *_: earlier + text))
        self.assertEqual(but_for_the_options(status, lines), 0)
        for code in (200, 302):
            with self.subTest("earlier_page_log", code=code):
                needle = f"request answered: GET /exports status={code}\n"
                status, lines, _ = self.check(instead("page_log", lambda text, *_, needle=needle: earlier + drop_last(text, needle)))
                self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
                self.assertIn(f"NOT SHOWN", "\n".join(lines))
                self.assertTrue(any(line.startswith("NOT SHOWN") and whole.NO_LOGIN.format("the page") in line for line in lines), lines)

        # Extra indistinguishable lines during the run (in page_log or ingress_log) must be NOT SHOWN.
        for name, whose, extra_line in (
            ("page_log", "the page", f"{begin}request answered: GET /exports status=200\n"),
            ("page_log", "the page", f"{begin}request answered: GET /exports status=302\n"),
            ("ingress_log", "the Ingress", '10.0.0.1 - - "GET /exports HTTP/2.0" 200\n'),
            ("ingress_log", "the Ingress", '10.0.0.1 - - "GET /exports HTTP/2.0" 302\n'),
        ):
            with self.subTest("extra_line", name=name, line=extra_line.strip()):
                change = instead(name, lambda text, *_, line=extra_line: text + line) if name == "page_log" else of_pod(0, lambda text, line=extra_line: text + line)
                status, lines, _ = self.check(change)
                self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
                self.assertTrue(any(line.startswith("NOT SHOWN") and whole.NO_LOGIN.format(whose) in line for line in lines), lines)

        # Unauthenticated GET /exports -> 302 from check_page is counted too: dropping one 302 line is NOT SHOWN.
        real_check_page = live_check.check_page

        def with_real_check_page(change=lambda airlock: None):
            real_another = self.another

            def another(airlock, name, *args):
                if name == "check_page":
                    return real_check_page(*args)
                return real_another(airlock, name, *args)

            with mock.patch.object(self, "another", another):
                return self.check(change)

        status, lines, _ = with_real_check_page()
        self.assertEqual(but_for_the_options(status, lines), 0)
        for name, whose, needle in (
            ("page_log", "the page", "request answered: GET /exports status=302\n"),
            ("ingress_log", "the Ingress", '"GET /exports HTTP/2.0" 302\n'),
        ):
            with self.subTest("check_page_standin", name=name):
                chosen = []

                def drop_from_one_pod(text, pod, *_, needle=needle, chosen=chosen):
                    if needle in text and (not chosen or chosen[0] == pod):
                        chosen[:] = [pod]
                        return drop_last(text, needle)
                    return text

                status, lines, _ = with_real_check_page(instead(name, drop_from_one_pod))
                self.assertTrue(chosen)
                self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
                self.assertTrue(any(line.startswith("NOT SHOWN") and whole.NO_LOGIN.format(whose) in line for line in lines), lines)

        # Offsetting pre-run GET /exports 302 on the second Ingress replica (both unmarked and marked) with a dropped
        # revoked GET /exports 302 gives equal totals, and must still report NOT SHOWN.
        pre_run_302 = '10.0.0.1 - - "GET /exports HTTP/2.0" 302\n'
        for mode in ("unmarked_second_replica", "marked_second_replica"):
            with self.subTest("second_replica_offset", mode=mode):
                def offset_on_second(airlock, mode=mode):
                    real = airlock.ingress_log

                    def ingress_log(pod, seconds):
                        text = real(pod, seconds)
                        if mode == "unmarked_second_replica":
                            # Route any start marker from replica 2 onto replica 1 so every marker is logged,
                            # replica 2 is unmarked, and a pre-run 302 on replica 2 offsets a dropped 302 (equal totals!).
                            other = real(("traefik", "traefik-2"), seconds).splitlines(True)
                            moved = [line for line in other[:-1] if "/live-check-" in line]
                            if pod == ("traefik", "traefik-1"):
                                return "".join(moved) + text
                            lines = [line for line in text.splitlines(True) if line not in moved]
                            return pre_run_302 + drop_last("".join(lines), '"GET /exports HTTP/2.0" 302\n')
                        if pod == ("traefik", "traefik-2"):
                            return pre_run_302 + drop_last(text, '"GET /exports HTTP/2.0" 302\n')
                        return text

                    airlock.ingress_log = ingress_log

                status, lines, _ = self.check(offset_on_second)
                self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
                self.assertTrue(any(line.startswith("NOT SHOWN") and whole.NO_LOGIN.format("the Ingress") in line for line in lines), lines)

        # In JSON Ingress logs, a line for another RequestHost cannot stand in for a missing line of the page's host.
        with self.subTest("wrong_request_host_json"):
            def wrong_host_offset(airlock):
                writes_json()(airlock)
                real = airlock.ingress_log

                def ingress_log(pod, seconds):
                    text = real(pod, seconds)
                    if pod == ("traefik", "traefik-1"):
                        needle = '"RequestPath": "/exports", "DownstreamStatus": 302'
                        other = json.dumps({"RequestHost": fake_page.HOST, "RequestMethod": "GET", "RequestPath": "/exports", "DownstreamStatus": 302}) + "\n"
                        text = drop_last(text, needle) + other
                    return text

                airlock.ingress_log = ingress_log

            status, lines, _ = self.check(wrong_host_offset)
            self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
            self.assertTrue(any(line.startswith("NOT SHOWN") and whole.NO_LOGIN.format("the Ingress") in line for line in lines), lines)

    def test_log_rotation_between_polls_keeps_the_final_probe(self):
        """If poll 1 sees the start marker and all logins while the final probe is still buffered, and rotation drops the marker before poll 2 sees the final probe, the page log form check must still pass."""
        def rotated(airlock):
            real, reads = airlock.page_log, [0]

            def page_log(pod):
                reads[0] += 1
                lines = real(pod).splitlines(True)
                if reads[0] == 1:
                    # Poll 1: startup, start marker, and all login requests, without the final probe yet.
                    return "".join(lines[:-1])
                # Poll 2: rotated log has only the startup line and the final probe (no start marker).
                return lines[0] + lines[-1]

            airlock.page_log = page_log

        status, lines, _ = self.check(rotated)
        self.assertEqual(but_for_the_options(status, lines), 0, lines)

    def test_both_start_markers_on_one_ingress_replica_is_not_shown_not_fail(self):
        """If both start markers hit replica 1 while logins also hit replica 2, complete logs hit the polling deadline cleanly — both before and during a read (NOT SHOWN, never FAIL) — while genuine read failures still FAIL and partial cut-off output is still searched for secrets."""
        def move_markers_to_first(airlock):
            real_log = airlock.ingress_log

            def ingress_log(pod, seconds):
                text = real_log(pod, seconds)
                other = real_log(("traefik", "traefik-2"), seconds).splitlines(True)
                moved = [line for line in other[:-1] if "/live-check-" in line]
                if pod == ("traefik", "traefik-1"):
                    return "".join(moved) + text
                return "".join(line for line in text.splitlines(True) if line not in moved)

            airlock.ingress_log = ingress_log

        # 1. Deadline expires before a read starts (0.5s get latency).
        with self.subTest("deadline_before_read"):
            def before_read(airlock):
                move_markers_to_first(airlock)
                real_pods = airlock.ingress_pods

                def ingress_pods():
                    airlock.cluster.clock += 0.5
                    return real_pods()

                airlock.ingress_pods = ingress_pods

            status, lines, _ = self.check(before_read)
            self.assertEqual((status, [line for line in lines if line.startswith("FAIL")]), (1, []), lines)
            self.assertIn(f"ok   {INGRESS}", lines)
            self.assertTrue(any(line.startswith("NOT SHOWN") and whole.NO_LOGIN.format("the Ingress") in line and "start marker" in line for line in lines), lines)
            self.assertTrue(any(line.startswith("INCOMPLETE: ") for line in lines), lines)

        # 2. Deadline expires DURING a healthy in-flight kubectl logs read (1.45s per log read, 0.2s per get).
        with self.subTest("deadline_during_read"):
            def during_read(airlock):
                move_markers_to_first(airlock)
                airlock.read_takes = lambda what, pod: 0.2 if what == "get" else 1.45 if isinstance(pod, tuple) else 0

            status, lines, _ = self.check(during_read)
            self.assertEqual((status, [line for line in lines if line.startswith("FAIL")]), (1, []), lines)
            self.assertIn(f"ok   {INGRESS}", lines)
            self.assertTrue(any(line.startswith("NOT SHOWN") and whole.NO_LOGIN.format("the Ingress") in line and "start marker" in line for line in lines), lines)
            self.assertTrue(any(line.startswith("INCOMPLETE: ") for line in lines), lines)

        # 3. Partial output emitted by a read cut off at the polling deadline is still searched for secrets (STOPPED).
        with self.subTest("deadline_during_read_with_cookie_in_partial"):
            def during_read_leak(airlock):
                move_markers_to_first(airlock)
                airlock.read_takes = lambda what, pod: (0.2, b"") if what == "get" else (1.45, A_COOKIE.encode()) if isinstance(pod, tuple) else (0, b"")

            status, lines, _ = self.check(during_read_leak)
            self.assertEqual((status, name_of_stop(lines)), (1, whole.NO_LOGIN.format("the Ingress")))

        # 4. A replica that hangs and is NEVER successfully read before the polling deadline must still FAIL.
        with self.subTest("replica_never_read_before_deadline_fails"):
            def replica_hangs(airlock):
                airlock.read_takes = lambda what, pod: (999, b"") if pod == ("traefik", "traefik-2") else (0, b"")

            status, lines, _ = self.check(replica_hangs)
            self.assertEqual(status, 1)
            self.assertTrue(any(line.startswith(f"FAIL {whole.NO_LOGIN.format('the Ingress')}") for line in lines), lines)

        # 5. Direct test through real live_airlock.kubectl: deadline-capped TimeoutExpired becomes Late (with partial stdout),
        # while a command timeout with polling budget remaining stays TimeoutExpired.
        with self.subTest("kubectl_within_deadline_conversion"):
            now = [100.0]

            def fake_run(cmd, timeout=None, **_):
                now[0] += timeout
                raise live_check.subprocess.TimeoutExpired(cmd, timeout, output=b"partial-secret")

            with mock.patch.object(live_airlock.time, "monotonic", lambda: now[0]), mock.patch.object(live_check.subprocess, "run", fake_run):
                with live_airlock.CLOCK.within(2.5):
                    with self.assertRaises(live_airlock.Late) as caught:
                        live_airlock.kubectl("-n", "traefik", "logs", "traefik-1", timeout=60)
                    self.assertEqual(caught.exception.stdout, b"partial-secret")
                now[0] = 100.0
                with live_airlock.CLOCK.within(120):
                    with self.assertRaises(live_check.subprocess.TimeoutExpired):
                        live_airlock.kubectl("-n", "traefik", "logs", "traefik-1", timeout=60)

    def test_new_replica_after_interrupted_read_fails(self):
        """A newly listed replica after an interrupted redundant read stays unread and must FAIL both Ingress checks."""
        added_third, read_third = [], []

        def scale_up_on_final_poll(airlock):
            real_pods, real_log = airlock.ingress_pods, airlock.ingress_log

            def ingress_pods():
                pods = real_pods()
                if live_airlock.CLOCK.deadlines and min(live_airlock.CLOCK.deadlines) - live_airlock.time.monotonic() < 1.45:
                    added_third.append(True)
                    return [*pods, ("traefik", "traefik-3")]
                return pods

            def ingress_log(pod, seconds):
                if pod == ("traefik", "traefik-3"):
                    read_third.append(True)
                    return "a line\n"
                text = real_log(pod, seconds)
                # Move replica 2's start marker onto replica 1 without charging read_takes twice.
                saved, airlock.read_takes = airlock.read_takes, None
                try:
                    other = real_log(("traefik", "traefik-2"), seconds).splitlines(True)
                finally:
                    airlock.read_takes = saved
                moved = [line for line in other[:-1] if "/live-check-" in line]
                if pod == ("traefik", "traefik-1"):
                    return "".join(moved) + text
                return "".join(line for line in text.splitlines(True) if line not in moved)

            # 0.4s discovery + 2 * 1.45s log reads + 2s pause = 5.3s/cycle -> 58.7s after 12th discovery, leaving 1.3s < 1.45s.
            airlock.read_takes = lambda what, pod: 0.4 if what == "get" else 1.45 if isinstance(pod, tuple) else 0
            airlock.ingress_pods, airlock.ingress_log = ingress_pods, ingress_log

        status, lines, _ = self.check(scale_up_on_final_poll)
        self.assertTrue(added_third and not read_third, (added_third, read_third))
        self.assertEqual(status, 1)
        self.assertTrue(any(line.startswith(f"FAIL {INGRESS}") for line in lines), lines)
        self.assertTrue(any(line.startswith(f"FAIL {whole.NO_LOGIN.format('the Ingress')}") for line in lines), lines)
        self.assertNotIn(f"ok   {INGRESS}", lines)
        self.assertFalse(any(line.startswith("NOT SHOWN") and whole.NO_LOGIN.format("the Ingress") in line for line in lines), lines)

    def test_partial_stdout_of_cut_off_page_log_is_checked_for_form(self):
        """Complete stdout lines of a cut-off page log read go through PAGE_LINES, while an unfinished tail and stderr do not (yet still scan for secrets)."""
        form_check = "the log of the page has method, path and status of a request, and no line of another form"
        bad_query_line = b"2030-01-01 10:00:00,000 INFO request answered: GET /exports?other=1 status=200\n"
        valid_plus_tail = b"2030-01-01 10:00:00,000 INFO the page listens\n2030-01-01 10:00:00,000 INFO request ans"
        kubectl_stderr = b"Error from server: context deadline exceeded\n"

        def page_polls_to_cutoff(partial_stdout, partial_stderr=b""):
            cut_off = []

            def apply(airlock):
                real_page_log = airlock.page_log

                def page_log(pod):
                    text = real_page_log(pod)
                    # Drop one earlier login request while keeping the final probe, so polling continues after pod is in written.
                    lines = text.splitlines(True)
                    dropped = False
                    kept = []
                    for line in lines:
                        if not dropped and "request answered: GET /exports status=200" in line:
                            dropped = True
                            continue
                        kept.append(line)
                    return "".join(kept)

                def takes(what, pod):
                    if what == "logs" and pod == "airlock-web-1":
                        if live_airlock.CLOCK.deadlines and min(live_airlock.CLOCK.deadlines) - live_airlock.time.monotonic() < 1.45:
                            cut_off.append(True)
                        return (1.45, partial_stdout, partial_stderr)
                    return 0

                airlock.read_takes = takes
                airlock.page_log = page_log

            return apply, cut_off

        with self.subTest("complete_malformed_line_fails"):
            apply, cut_off = page_polls_to_cutoff(bad_query_line)
            status, lines, _ = self.check(apply)
            self.assertTrue(cut_off)
            self.assertEqual(status, 1)
            self.assertTrue(any(line.startswith(f"FAIL {form_check}") for line in lines), lines)
            self.assertTrue(any(line.startswith("FAILED: ") for line in lines), lines)

        with self.subTest("unfinished_tail_and_stderr_do_not_false_fail"):
            apply, cut_off = page_polls_to_cutoff(valid_plus_tail, kubectl_stderr)
            status, lines, _ = self.check(apply)
            self.assertTrue(cut_off)
            self.assertEqual((status, [line for line in lines if line.startswith("FAIL")]), (1, []), lines)
            self.assertIn(f"ok   {form_check}", lines)
            self.assertTrue(any(line.startswith("INCOMPLETE: ") for line in lines), lines)

        with self.subTest("cookie_in_stderr_of_cut_off_read_stops"):
            apply, cut_off = page_polls_to_cutoff(valid_plus_tail, A_COOKIE.encode())
            status, lines, _ = self.check(apply)
            self.assertTrue(cut_off)
            self.assertEqual((status, name_of_stop(lines)), (1, whole.NO_LOGIN.format("the page")))

    def test_the_log_of_the_ingress_is_read_from_the_first_login_on(self):
        """That is before the first export: 2 seconds here, and more than the second that is added for the clocks."""
        real = live_page.People.check_logins

        def check_logins(*given):
            passed = real(*given)
            threading.Event().wait(2)
            return passed

        with mock.patch.object(live_page.People, "check_logins", check_logins), mock.patch.object(live_airlock, "CLOCKS", 1):
            status, lines, _ = self.check(lambda _: None)
        self.assertEqual(but_for_the_options(status, lines), 0)

    def test_a_login_in_a_log_that_is_gone_when_it_is_read_again(self):
        """Each time that a log is read counts. No request with a login comes after it."""
        cookie = COOKIES["reviewer"].strip('"')
        for name, whose, lacks in (("page_log", "the page", "/live-check-"), ("ingress_log", "the Ingress", "/views/")):
            status, lines, airlock = self.check(first_read(name, lambda _: f"2030-01-01 10:00:00,000 INFO {cookie}", lacks))
            self.assertEqual((status, name_of_stop(lines), len(airlock.cluster.requests)), (1, whole.NO_LOGIN.format(whose), airlock.asked_until_then))

    def test_partial_output_of_a_failed_log_read_is_searched(self):
        """When kubectl logs fails or times out after writing something, its partial output is still searched for credentials so STOPPED is not missed."""
        cookie = COOKIES["reviewer"].strip('"')
        # Direct test through live_airlock.Airlock.page_log / ingress_log + PodLogs with real kubectl non-zero exit and TimeoutExpired.
        airlock_real = live_airlock.Airlock.__new__(live_airlock.Airlock)
        for kind, fail_with in (
            ("nonzero_stdout", lambda cmd, **_: live_check.subprocess.CompletedProcess(cmd, 1, f"line\n{A_COOKIE}", "connection reset")),
            ("nonzero_stderr", lambda cmd, **_: live_check.subprocess.CompletedProcess(cmd, 1, "", f"err {cookie}")),
            ("timeout_bytes", lambda cmd, **_: (_ for _ in ()).throw(live_check.subprocess.TimeoutExpired(cmd, 5, output=A_COOKIE.encode()))),
        ):
            for whose, reader, pod in (("the page", airlock_real.page_log, "airlock-web-1"), ("the Ingress", lambda p: airlock_real.ingress_log(p, 60), ("traefik", "traefik-1"))):
                with self.subTest(kind=kind, whose=whose), mock.patch.object(live_check.subprocess, "run", fail_with):
                    report = live_airlock.Said(live_check.Report())
                    report.secrets.add(cookie)
                    logs = live_airlock.PodLogs(report, whose, lambda pod=pod: [pod], reader, [])
                    with self.assertRaises(live_check.Unsafe), whole.contextlib.redirect_stdout(whole.io.StringIO()):
                        logs.read()
                    self.assertEqual(report.stops, [whole.NO_LOGIN.format(whose)])
                    # The error recorded in unread never contains the secret.
                    self.assertFalse(any(cookie in msg for msg in logs.unread.values()))

        # Timed-out run logs via Airlock.logs_of must keep partial output as safe.Raw so a UUID-shaped credential is measured, never printed verbatim.
        secret_uuid = "12345678-1234-4321-8765-123456789abc"
        run_pod = {"metadata": {"name": "run-1"}, "spec": {"initContainers": [{"name": "run"}], "containers": []},
                   "status": {"initContainerStatuses": [{"name": "run", "state": {"running": {}}}]}}
        for error in (
            live_check.subprocess.TimeoutExpired(["kubectl", "logs"], 60, output=secret_uuid.encode()),
            live_check.subprocess.CompletedProcess(["kubectl", "logs"], 1, secret_uuid, "err"),
        ):
            with self.subTest("run_log_raw", kind=type(error).__name__):
                def run_fail(cmd, error=error, **_):
                    if isinstance(error, Exception):
                        raise error
                    return error

                with mock.patch.object(live_check.subprocess, "run", run_fail):
                    found = airlock_real.logs_of(run_pod)
                self.assertIsInstance(found["run"], live_page.safe.Raw)
                out = whole.io.StringIO()
                report = live_airlock.Said(live_check.Report())
                with whole.contextlib.redirect_stdout(out):
                    with self.assertRaises(live_check.Unsafe):
                        report.check("nothing of the run is in its log", not any(found.values()), found, unsafe=True)
                self.assertNotIn(secret_uuid, out.getvalue())

        # End-to-end through check(): a failed read with partial stdout containing a cookie stops with STOPPED, not just FAIL.
        def fails_with_partial(name, error):
            return lambda airlock: setattr(airlock, name, lambda *_: (_ for _ in ()).throw(error))

        stopped_with_cookie = live_airlock.Stopped("kubectl logs ended with 1")
        stopped_with_cookie.stdout = A_COOKIE
        timed_out_with_cookie = live_check.subprocess.TimeoutExpired(["kubectl", "logs"], 300, output=A_COOKIE.encode())
        for name, whose in (("page_log", "the page"), ("ingress_log", "the Ingress")):
            for label, error in (("nonzero", stopped_with_cookie), ("timeout", timed_out_with_cookie)):
                with self.subTest("e2e", name=name, label=label):
                    status, lines, _ = self.check(fails_with_partial(name, error))
                    self.assertEqual((status, name_of_stop(lines)), (1, whole.NO_LOGIN.format(whose)))

    def test_a_log_that_nobody_could_read(self):
        for people in (COOKIES, None):
            status, lines, _ = super().check(instead("ingress_pods", cannot_be_read), cookies=people)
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
        """The newest day first, and within a day by the id."""
        facts = [{"id": name, "state": "failed", "word": "code", "received": day * 86400.0, "failed": day * 86400.0, "reviewed": None, "review_until": None, "hour": 9e9} for name, day in (("b", 1), ("c", 2), ("a", 1), ("d", 2))]
        days, people = {fact["id"]: fake_page.datetime.datetime.fromtimestamp(fact["received"], fake_page.datetime.timezone.utc).date().isoformat() for fact in facts}, people_of(USER)
        for order in itertools.permutations("abcd"):
            rows = fake_page.html.own_exports([SimpleNamespace(id=name, received=days[name], state="failed", word="code") for name in order])
            answer = live_page.Answer(200, None, fake_page.html.page("Exports", USER, f"<section><h2>Your exports</h2>{rows}</section>"))
            self.assertEqual(people.compare("requester", facts, facts, {"/exports": answer}), [] if "".join(order) == "cdab" else ["the order of the list"])

    def test_without_waiting_never_splits_a_full_hour(self):
        """Across starting minutes of an hour, without_waiting keeps the hour-sensitive steps in one hour, and a real page failure still fails."""
        import verify_airlock_controller

        def run_with_without_waiting(start, seconds, extra=lambda airlock: None):
            stack = contextlib.ExitStack()

            def change(airlock):
                airlock.seconds = seconds
                airlock.cluster.clock = 2 * HOUR + start
                extra(airlock)

                def goes_back(tables, condition="true"):
                    if condition == "true":
                        for run in airlock.exports.values():
                            run["received"] -= HOUR
                            if run["over"] is not None:
                                run["over"] -= HOUR
                        airlock.approved_at = {name: at - HOUR for name, at in airlock.approved_at.items()}
                    else:
                        for marker, run in airlock.exports.items():
                            if marker in condition:
                                run["received"] -= HOUR

                stack.enter_context(verify_airlock_controller.without_waiting(airlock))
                stack.enter_context(mock.patch.object(verify_airlock_controller.time, "sleep", airlock.cluster.sleep))
                stack.enter_context(mock.patch.object(verify_airlock_controller, "goes_back", goes_back))
                stack.enter_context(mock.patch.object(live_airlock, "lines_of", lambda *_: []))

            with stack:
                return self.check(change, "--turn-off", "--restore")

        # With k3s's 300 s limit and with the fake's 1800 s limit, starting at minutes that used to cross a full hour at wait #2.
        for seconds, starts in ((verify_airlock_controller.SECONDS, (0, 1800, 2000, 2100, 2250, 2350, 2700, 3400)), (1800, (500, 1000, 2500))):
            for start in starts:
                with self.subTest(seconds=seconds, start=start):
                    status, lines, _ = run_with_without_waiting(start, seconds)
                    self.assertEqual((status, [line for line in lines if line.startswith(("FAIL", "NOT SHOWN", "NOTE:", "STOPPED"))]), (0, []))
        # A real page defect still fails with without_waiting active.
        broken, expected = BROKEN["the hash of the code is another one"]
        status, lines, _ = run_with_without_waiting(2100, verify_airlock_controller.SECONDS, broken)
        self.assertEqual(status, 1)
        self.assertIn(expected, named(lines, "FAIL "))

    def test_after_step_1_clears_stage_when_cluster_read_raises(self):
        """If the second records_cluster read raises, the first read of the next poll must not release after_step_1."""
        import verify_airlock_controller

        real_event = threading.Event

        def tracked_events():
            """Instrument watch_step_1's Events so tests synchronize deterministically on entry into notes_captured.wait()."""
            created, entered = [], real_event()

            class TrackedEvent(real_event):
                def __init__(self):
                    super().__init__()
                    created.append(self)

                def wait(self, timeout=None):
                    entered.set()
                    return super().wait(timeout)

            return created, entered, TrackedEvent

        # Direct state-machine test of watch_step_1.
        for failing in ("records_cluster", "backup_notes"):
            with self.subTest(direct=failing):
                calls = {"cluster": 0, "notes": 0}
                fail_next = {"cluster": failing == "records_cluster", "notes": failing == "backup_notes"}

                def stopped():
                    return {"job-1"}

                def notes():
                    calls["notes"] += 1
                    if fail_next["notes"]:
                        fail_next["notes"] = False
                        raise whole.Lost("no answer")
                    return {"n1"}

                def cluster():
                    calls["cluster"] += 1
                    if calls["cluster"] == 2 and fail_next["cluster"]:
                        fail_next["cluster"] = False
                        raise whole.Lost("no answer")
                    return "cluster-1"

                airlock = SimpleNamespace(backup_stopped=stopped, backup_notes=notes, records_cluster=cluster)
                released = real_event()
                created, entered, tracked = tracked_events()
                with contextlib.ExitStack() as direct_stack:
                    with mock.patch.object(verify_airlock_controller.threading, "Event", tracked):
                        after_step_1 = direct_stack.enter_context(verify_airlock_controller.watch_step_1(airlock))
                    step1_done, notes_captured = created
                    worker = threading.Thread(target=lambda: (after_step_1(), released.set()), daemon=True)
                    direct_stack.callback(lambda: worker.join(5))
                    worker.start()
                    # Wait until after_step_1 has called step1_done.set() and entered notes_captured.wait().
                    self.assertTrue(entered.wait(5))
                    self.assertTrue(step1_done.is_set())
                    # Poll 1: opening cluster read, backup_stopped, then a failing notes or closing cluster read.
                    self.assertEqual(airlock.records_cluster(), "cluster-1")
                    self.assertEqual(airlock.backup_stopped(), {"job-1"})
                    if failing == "backup_notes":
                        with self.assertRaises(whole.Lost):
                            airlock.backup_notes()
                    else:
                        self.assertEqual(airlock.backup_notes(), {"n1"})
                        with self.assertRaises(whole.Lost):
                            airlock.records_cluster()
                    # Poll 2 opening cluster read must NOT set notes_captured.
                    self.assertEqual(airlock.records_cluster(), "cluster-1")
                    self.assertFalse(notes_captured.is_set())
                    # Finishing Poll 2 sets notes_captured only on the closing cluster read and unblocks the worker.
                    self.assertEqual(airlock.backup_stopped(), {"job-1"})
                    self.assertEqual(airlock.backup_notes(), {"n1"})
                    self.assertFalse(notes_captured.is_set())
                    self.assertEqual(airlock.records_cluster(), "cluster-1")
                    self.assertTrue(notes_captured.is_set())
                    self.assertTrue(released.wait(5))
                    worker.join(5)

        # End-to-end with check_restore: Poll 1's second records_cluster raises; Poll 2 must still capture final_notes before restore replaces Postgres.
        check_name = "they are from a backup that was made now"
        stack = contextlib.ExitStack()

        def change_e2e(airlock):
            real_restore, real_cluster = airlock.restore, airlock.records_cluster
            created, entered, tracked = tracked_events()
            state = {"stage": "before", "older": None, "released": real_event()}

            def failing_cluster():
                if state["stage"] == "poll1":
                    state["stage"] = "poll1_second"
                    return real_cluster()
                if state["stage"] == "poll1_second":
                    state["stage"] = "poll2_first"
                    raise whole.Lost("transient read failure")
                return real_cluster()

            airlock.records_cluster = failing_cluster
            with mock.patch.object(verify_airlock_controller.threading, "Event", tracked):
                after_step_1 = stack.enter_context(verify_airlock_controller.watch_step_1(airlock))
            _step1_done, notes_captured = created
            watched_cluster = airlock.records_cluster

            def outer_cluster():
                found = watched_cluster()
                if state["stage"] == "poll2_first":
                    state["stage"] = "poll2_second"
                    # If the hook released prematurely on Poll 2's opening read, wait for replace_db() deterministically.
                    if notes_captured.is_set():
                        self.assertTrue(state["released"].wait(5))
                elif state["stage"] == "poll2_second":
                    state["stage"] = "done"
                    self.assertTrue(notes_captured.is_set())
                    self.assertTrue(state["released"].wait(5))
                return found

            def replace_db():
                airlock.backups = state["older"]
                airlock.cluster_id = f"cluster-{airlock.records_generation + 1}"
                airlock.is_restored = True
                state["released"].set()

            def restore(text):
                if text != live_airlock.RESTORE:
                    return real_restore(text)
                airlock.restores.append("restored")
                airlock.make_backup()
                state["older"] = list(airlock.backups[:-1])
                airlock.is_suspended = True
                state["stage"] = "poll1"
                worker = threading.Thread(target=lambda: (after_step_1(), replace_db()), daemon=True)
                stack.callback(lambda: worker.join(5))
                worker.start()
                self.assertTrue(entered.wait(5))

            airlock.records_cluster, airlock.restore = outer_cluster, restore

        with stack:
            status, lines, _ = self.check(change_e2e, "--restore")
        self.assertEqual(but_for_the_options(status, lines), 0)
        self.assertIn(check_name, named(lines, "ok   "))


if __name__ == "__main__":
    unittest.main()
