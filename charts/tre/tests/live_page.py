"""The page of the airlock in the live tests: 9 to 11 and 13 of docs/tre-airlock.md, as three people who are logged in.

live_airlock.py runs these between its own tests, on exports that those leave `in review`: no program is
submitted for them alone. Nobody logs in here. An operator does that in a browser, as each of the three,
and puts the values of the cookies into a folder (`cookies_in`). A cookie is in no argument and no output.

What a requester must see is worked out here from the records, by the rule of the contract, and not by the
function that the page asks. Every look at the page (`People.look`) is compared with that.
"""
import collections
import datetime
import hashlib
import html
import http.client
import re
import secrets
from urllib.parse import unquote, urlencode, urlsplit

import live_airlock
import live_check
import safe
from live_airlock import HOUR, SOON, SYNC, Stopped
from page_reader import Document, read_back

COOKIE = "__Host-service-tre-airlock"
ROLES = ("requester", "reviewer", "reviewer2")
FORM = "application/x-www-form-urlencoded"
# What the requester must not get: (what it is, how to find it in an answer as it arrives, with its markup and its headers).
NOT_FOR_A_REQUESTER = (
    ("a hash", "[0-9a-f]{40}"), ("a time of day", r"\d\d:\d\d"), ("the name of a file", r"\.(?:csv|json|txt)"), ("a size", r"\d ?(?:byte|[kM]i?B)"), ("an exit status", r"exit|status \d"),
    ("a value of an output", "|".join(live_airlock.GROUPS)),
)  # fmt: skip
# docs/tre-airlock.md, "What the requester sees". Test 10 needs a look at each of these.
SITUATIONS = {
    "an export of this hour does not exist": "hidden",
    "nor one of this hour that was decided": "hidden, rejected",
    "a failure of this hour shows as in progress": "in progress, failed",
    "from the next full hour on it shows with its word": "failed",
    "and so does what a reviewer rejected": "rejected",
}
LOOKS = "at each look, both people got of their exports what the contract says of that moment, and no hash, name, size, time, output or reason"
HOST = "the page has the host that the configuration of the hub names"
VIEWS = "each view that the page opened was on record as a new one, for the export and the person that asked for it"
LOGOUT = """Now log {name} out: open {url} in the browser in which they are logged in. The script waits for up to an hour until the page
     does not know that login any more. It cannot do this itself, because it has only the cookie of the page."""

# `headers`: the lines of all of them but the time of the answer.
Answer = collections.namedtuple("Answer", "status location text headers", defaults=[""])


def forms_of(text):
    """The text as it arrived, and as a browser, a person or a program would take it: without markup, and with each sign that is written as a number or a name."""
    return {text, html.unescape(text), unquote(text), *(html.unescape(re.sub("<[^>]*>", by, text)) for by in ("", " "))}


def content_in(content, text):
    """Whether a text has this output, whatever stands between its words: a line break, a comma, or the marker of one."""
    words = re.findall(r"\w+", content.decode(errors="replace"))
    return len(words) > 1 and re.search(rf"(?<!\w){r'\W+'.join(map(re.escape, words))}(?!\w)", text) is not None


class Visitor(live_check.Outside):
    """A browser that is logged in on the page. Follows no redirect. `look` is done before each request, and raises when the cookie may not be sent."""

    def __init__(self, host, cookie, look):
        super().__init__(host)
        self.cookie, self.origin, self.look = cookie, f"https://{host}", look

    def request(self, method, path, headers=None, body=None):
        self.look()
        return self.send(method, path, headers, body)

    def send(self, method, path, headers, body):
        connection = self.connection()
        try:
            connection.request(method, path, body=body, headers={"Cookie": f"{COOKIE}={self.cookie}"} | (headers or {}))
            reply = connection.getresponse()
            headers = "\n".join(f"{name}: {value}" for name, value in reply.getheaders() if name.lower() != "date")
            return Answer(reply.status, reply.headers["Location"], reply.read().decode(), headers)
        except (OSError, http.client.HTTPException) as error:
            raise Stopped("the page cannot be asked", type(error)) from None
        finally:
            connection.close()

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, origin="its own", **fields):
        """A form, as a page on `origin` would send it. None: without that header."""
        given = {} if origin is None else {"Origin": self.origin if origin == "its own" else origin}
        return self.request("POST", path, {"Content-Type": FORM} | given, urlencode(fields))


def cookies_in(folder):
    """{role: cookie} from the files with these names. A file has the value of the cookie, or its name and `=` before that."""
    found = {}
    for role in ROLES:
        try:
            text = (folder / role).read_text().strip().removeprefix(f"{COOKIE}=").strip('"')
        except OSError as error:
            raise Stopped(f"the file for the {role} cannot be read", type(error)) from None
        # The signs of RFC 6265.
        if not re.fullmatch(r"[!#-+\--:<-\[\]-~]{40,4096}", text):
            raise Stopped(f"the file for the {role} does not have the value of the cookie {COOKIE}")
        found[role] = text
    return found


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def seen(fact):
    """(day, state, word) as the requester has to see this export at that moment, or None when it does not exist for them yet. From the text of the contract."""
    cutoff, state = fact["hour"], fact["state"]
    if fact["received"] >= cutoff:
        return None
    day = datetime.datetime.fromtimestamp(fact["received"], datetime.timezone.utc).date().isoformat()
    if state in ("submitted", "running") or state == "failed" and fact["failed"] >= cutoff or state == "in review" and fact["reviewed"] >= cutoff:
        return day, "in progress", None
    if state == "expired" and fact["review_until"] is not None and fact["review_until"] >= cutoff:
        return day, "in review", None
    return day, state, fact["word"]


def expected(facts):
    """The rows of the list: the newest day first, and within a day by the id."""
    rows = sorted((fact["id"], *found) for fact in facts if (found := seen(fact)))
    return sorted(rows, key=lambda row: row[1], reverse=True)


def without_the_facts(section):
    """The list of what a reviewer can open, without the token of its forms and the times of decisions and ends. Whatever else is in it, no requester may get."""
    text = re.sub(r'(<input(?=[^>]* name="token")[^>]* value=")[^"]*', r"\1", section[0])
    return re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? UTC", "", text)


def situation(fact):
    found, state = seen(fact), fact["state"]
    if found and found[1] != "in progress":
        return found[1]
    return ("in progress" if found else "hidden") + (f", {state}" if found or state == "rejected" else "")


class People:
    """The requester, who is USER, the reviewer, who is OTHER and has exports as well, and a second reviewer."""

    def __init__(self, host, hub, cookies, requester, reviewer):
        self.host, self.hub, self.names = host, hub, {"requester": requester, "reviewer": reviewer}
        self.visitors = {role: Visitor(host, cookie, self.look_at_the_host) for role, cookie in cookies.items()}
        # The sign is what an answer to a requester is searched for. The rest is there to be read back from the page of the reviewer.
        self.sign = secrets.token_hex(8)
        self.reason = f"a live test {self.sign}:  two spaces, <b>markup</b> &amp;\na second line, and \u27e6U+0041\u27e7"
        self.airlock, self.report, self.test, self.kept, self.situations, self.looks = None, None, None, None, set(), 0
        self.opened = {}  # {the id of each view that these tests opened: its export}
        self.outputs = {}  # {the id of an export of these tests: {name: bytes}}, as soon as it has any on record.

    def __getitem__(self, role):
        return self.visitors[role]

    def page(self, role, path):
        """One that has to be there."""
        answer = self[role].get(path)
        if answer.status != 200:
            raise Stopped(f"the page did not answer the {role} with what they asked for", answer.status)
        return Document(answer.text)

    def look_at_the_host(self):
        """A cookie goes to no host on which the hub and the page do not agree: that of only one of them can belong to something else by now.

        Before each request, because an operator can change either while these tests run.
        """
        if self.airlock.hosts() != {self.host}:
            self.report.check(HOST, False, unsafe=True)

    def check_logins(self, report, airlock):
        """Whether these are the people that the tests need. Changes nothing."""
        said, settings = live_airlock.Said(report), airlock.page_settings()
        self.airlock, self.report = airlock, said
        if not said.check(HOST, self.host and airlock.hosts() == {self.host}):
            return False
        for role in ROLES:
            answer = self[role].get("/exports")
            if not said.check(f"the {role} is logged in on the page", answer.status == 200, safe.Plain(f"{answer.status}: log in with a browser, and put the value of the cookie into the folder")):
                continue
            header = Document(answer.text).header
            name = header.partition("Logged in as ")[2]
            is_right = name == self.names[role] if role in self.names else name not in ("", *self.names.values())
            self.names[role] = name
            said.check(f"the {role} is the person that these tests need", is_right and (name in settings["reviewers"]) == (role != "requester"), safe.Plain(
                "the requester is USER and no reviewer, the reviewer is OTHER, and the second reviewer is somebody else. Both are in airlock.reviewers"))  # fmt: skip
        return not said.wrong

    # Test 10.

    def after(self, work):
        """A section of the tests, and what both people see then."""
        work()
        self.look()

    def look(self):
        for role in ("requester", "reviewer"):
            for _ in range(5):
                facts, answers = self.airlock.facts(self.names[role]), []
                wrong, situations = self.compare(role, facts, answers)
                after = self.airlock.facts(self.names[role])
                # Again, with what came on record meanwhile, and before a next try takes the place of these answers.
                self.keep_outputs(after)
                self.nothing_told(role, *answers)
                # An hour can end meanwhile, and then what they had to see is not known.
                if after == facts:
                    break
            else:
                raise Stopped("the records changed at each look at the page")
            if wrong:
                self.report.check(LOOKS, False, [safe.Plain(each) for each in wrong], unsafe=True)
            self.situations |= situations
        self.looks += 1

    def compare(self, role, facts, answers):
        """(what is wrong with what this person sees, the situations that they saw). Each answer goes to `answers`."""
        ours, name = self.airlock.ids(self.test.exports), self.names[role]
        self.keep_outputs(facts)

        def ask(path):
            answers.append(self[role].get(path))
            self.nothing_told(role, answers[-1])
            return answers[-1]

        listed = ask("/exports")
        if listed.status != 200:
            raise Stopped(f"the page did not answer the {role} with their list", listed.status)
        page, wrong, situations = Document(listed.text), [], set()
        rows = [(export, day, state, word.partition(":")[0] or None) for export, day, state, word in page.tables.get("Your exports", [])[1:]]
        # Without a row the page has to say so. A page with nothing on it says nothing of the exports.
        is_a_list = bool(rows) != ("There is none." in page.sections.get("Your exports", ""))
        if page.header.partition("Logged in as ")[2] != name or not is_a_list or rows != expected(facts):
            wrong.append("the list")
        for fact in facts:
            if fact["id"] in ours:
                answer, found = ask(f"/exports/{fact['id']}"), seen(fact)
                if answer.status != (200 if found else 404):
                    wrong.append(f"{answer.status} for an export that {'they may' if found else 'does not exist for them'}")
                elif found:
                    text = Document(answer.text).text
                    wrong += ["the page of one export"] if any(part and part not in text for part in found) else []
                situations.add(situation(fact))
        return wrong, situations

    def keep_outputs(self, facts):
        """What the exports of these tests have on record by now. None of it may reach a requester."""
        if missing := {fact["id"] for fact in facts if fact["reviewed"] is not None} & self.airlock.ids(self.test.exports) - self.outputs.keys():
            self.outputs |= self.airlock.files_of(missing)

    def nothing_told(self, role, *answers):
        """A look that is repeated, or whatever comes next, takes nothing of this back."""
        if told := self.has_too_much(role, *answers):
            self.report.check(LOOKS, False, [safe.Plain(each) for each in told], unsafe=True)

    def has_too_much(self, role, *answers):
        """What these answers have that no requester may get, wherever it is in them: also in an attribute, a comment, a header, or the text of a refusal."""
        found = set()
        files = [each for export in self.outputs.values() for each in export.items()]
        for answer in answers:
            # Their own name can have anything in it.
            text = f"{answer.headers}\n{answer.location}\n{answer.text}".replace(self.names[role], "")
            if role == "reviewer":
                text = re.sub("<section><h2>For review</h2>.*?</section>", without_the_facts, text, flags=re.S)
            for form in forms_of(text):
                found |= {what for what, pattern in (*NOT_FOR_A_REQUESTER, ("the reason of a reviewer", self.sign)) if re.search(pattern, form)}
                found |= {"the name of a file" for name, _ in files if name in form} | {"a value of an output" for _, content in files if content_in(content, form)}
        return sorted(found)

    # The sections.

    def sections(self, test, kept):
        self.test, self.kept = test, kept
        return [
            ("A reviewer reads a bundle (tests 9 and 13 of docs/tre-airlock.md)", self.check_views),
            ("Who may read and decide (test 11 of docs/tre-airlock.md)", self.check_refusals),
            ("A login that was revoked (test 11 of docs/tre-airlock.md)", self.check_logout),
            ("The next full hour (test 10 of docs/tre-airlock.md)", self.check_the_hour),
        ]

    def token(self, role):
        """The form token of this login, from the list of exports to review."""
        found = [attrs["value"] for tag, attrs in self.page(role, "/exports").elements if tag == "input" and attrs.get("name") == "token"]
        if not found:
            raise Stopped(f"the {role} has nothing to review")
        self.test.report.secrets.add(found[0])
        return found[0]

    def open(self, role, export):
        """(the id of a new view of this export of these tests, its page).

        A decision is about the export of its view. So the records have to say that the view is this one before anything is done with it.
        """
        airlock, name = self.test.airlock, self.test.airlock.id_of(export)
        before = airlock.views_of(name)
        answer = self[role].post(f"/reviews/{name}", token=self.token(role))
        if answer.status != 303:
            raise Stopped(f"the {role} could not open a view", answer.status)
        # Wherever else it leads, that is no view of these tests.
        found = re.fullmatch(r"/views/([0-9a-f-]{36})", answer.location or "")
        new = [each for each in airlock.views_of(name) if each not in before]
        if not found or (found[1], self.names[role]) not in new:
            self.report.check(VIEWS, False, len(new), unsafe=True)
        self.opened[found[1]] = export
        return found[1], self.page(role, f"/views/{found[1]}")

    def reviewer_of(self, person):
        """Who may decide on an export of this person."""
        return "reviewer" if person == self.names["requester"] else "reviewer2"

    def check_views(self):
        report, airlock, export = self.test.report, self.test.airlock, self.kept["constants"]
        _, page = self.open("reviewer2", export)
        code, image = airlock.ran(export)
        shown = [read_back(lines) for heading, lines in page.texts if heading.startswith("Code, for ")]
        report.check("a program with rows as constants passed the check, and the page shows its code whole, with its hash", shown == [code] and page.code() == sha256(code.encode()) and repr(live_airlock.CONSTANT) in code, len(shown))
        flags = page.sections["Flags"]
        report.check("the flags are raised: a long constant, and a value that is in the code", all(f"{flag}:" in flags for flag in ("long constant", "value in the code")), len(flags))
        name, content = f"rows-{export.key}.csv", live_airlock.CONSTANT.encode()
        shown = page.files()
        report.check("the page shows each output whole, with its number, its name and its hash",
                     shown == [(1, name, content, sha256(content))] and airlock.outputs_on_record(export) == {name: content}, len(shown))  # fmt: skip
        report.check("and the image that ran", [read_back(lines) for heading, lines in page.texts if heading == "Image that ran"] == [image])
        for whose, export in (("the program with constants", self.kept["constants"]), ("the probe", self.kept["probe"])):
            _, page = self.open(self.reviewer_of(export.person), export)
            shown = [read_back(lines) for heading, lines in page.texts if re.fullmatch(r"Statement \d+", heading)]
            sent = airlock.statements_of(airlock.state(export)["execution"])
            report.check(f"the statements on the page are those of the audit volume, one for one: {whose}", shown == sent and len(sent) > 1, len(shown), len(sent))

    def check_refusals(self):
        """After each refusal the records are as they were. The last one that is asked for is taken."""
        report, airlock = self.test.report, self.test.airlock
        export, own = airlock.id_of(self.kept["probe"]), airlock.id_of(self.kept["constants"])
        view, _ = self.open("reviewer", self.kept["probe"])
        second, _ = self.open("reviewer2", self.kept["probe"])
        token, token2 = self.token("reviewer"), self.token("reviewer2")
        requester, reviewer, sibling = self["requester"], self["reviewer"], f"https://{self.hub}"
        decision = {"word": "small-cells", "reason": self.reason}

        def on_record():
            return [found(name) for found in (airlock.views_of, airlock.decisions_of) for name in (export, own)]

        def refused(what, status, answer):
            # Whoever asked is told nothing, as somebody who may not know that it exists.
            stays, told = on_record() == before, self.has_too_much("requester", answer)
            report.check(f"refused, and nothing of it is on record: {what}", answer.status == status and stays and not told, answer.status, stays, [safe.Plain(each) for each in told], unsafe=bool(told))

        self.outputs |= airlock.files_of({export, own})
        before = on_record()
        refused("a review by a person who is no reviewer", 404, requester.post(f"/reviews/{own}", token=token))
        refused("the view of a reviewer, for the requester", 404, requester.get(f"/views/{view}"))
        refused("a decision by the requester", 404, requester.post(f"/views/{view}/reject", token=token, **decision))
        refused("a review by the reviewer who is the requester", 404, reviewer.post(f"/reviews/{own}", token=token))
        refused("the view of the second reviewer", 404, reviewer.get(f"/views/{second}"))
        refused("a decision with the view of the second reviewer", 404, reviewer.post(f"/views/{second}/reject", token=token, **decision))
        refused("a decision without the page's Origin", 403, reviewer.post(f"/views/{view}/reject", origin=None, token=token, **decision))
        refused("a decision from another host of the domain", 403, reviewer.post(f"/views/{view}/reject", origin=sibling, token=token, **decision))
        refused("a decision without the form token", 403, reviewer.post(f"/views/{view}/reject", **decision))
        refused("a decision with the form token of another login", 403, reviewer.post(f"/views/{view}/reject", token=token2, **decision))
        refused("a review that a page on another host of the domain asks for", 403, reviewer.post(f"/reviews/{export}", origin=sibling, token=token))
        # Neither exists before unit 7.
        refused("an approval", 404, reviewer.post(f"/views/{view}/approve", token=token, reason=self.reason))
        refused("a download", 404, requester.post(f"/exports/{export}/files/1", token=token))

        answer = reviewer.post(f"/views/{view}/reject", token=token, **decision)
        wanted = [(view, self.names["reviewer"], "reject", decision["word"], self.reason)]
        report.check("a rejection with all of that is taken", (answer.status, answer.location) == (303, f"/views/{view}") and airlock.decisions_of(export) == wanted, answer.status)
        report.check("and the reviewer reads the reason on that view as it was given", self.page("reviewer", f"/views/{view}").reasons() == [self.reason])
        answer = self["reviewer2"].post(f"/views/{second}/reject", token=token2, **decision)
        report.check("and one by the second reviewer comes too late", answer.status == 409 and airlock.decisions_of(export) == wanted, answer.status)

    def in_review(self, person):
        """The exports of these tests that this person has in review."""
        return [export for export in self.test.exports if export.person == person and (state := self.test.airlock.state(export)) and state["state"] == "in review"]

    def reject_all(self, person):
        """They are of no use to anybody, and each of them would wait for a reviewer for 30 days."""
        role = self.reviewer_of(person)
        for export in self.in_review(person):
            view, _ = self.open(role, export)
            answer = self[role].post(f"/views/{view}/reject", token=self.token(role), word="ask-the-reviewer", reason=self.reason)
            if answer.status != 303:
                raise Stopped(f"the {role} could not reject an export of these tests", answer.status)

    def check_logout(self):
        report, airlock, second = self.test.report, self.test.airlock, self["reviewer2"]
        # Only the second reviewer can do that. It is in the hour in which that export arrived.
        self.reject_all(self.names["reviewer"])
        self.look()
        left = self.in_review(self.names["requester"])
        if not left:
            raise Stopped("the requester has no export in review")
        view, _ = self.open("reviewer2", left[0])
        token = self.token("reviewer2")
        live_airlock.ask_operator(LOGOUT.format(name=self.names["reviewer2"], url=f"https://{self.hub}/hub/logout"))
        self.test.until("the page does not know the login of the second reviewer any more", lambda: second.get("/exports").status == 302, SYNC, 5)
        way = urlsplit(second.get("/exports").location)
        report.check("after the logout the page sends its cookie to the login of the hub", (way.scheme, way.hostname, way.path) == ("https", self.hub, "/hub/api/oauth2/authorize"))
        answer = second.post(f"/views/{view}/reject", token=token, word="dates", reason=self.reason)
        report.check("a decision after the login was revoked is refused, and it is not on record", answer.status == 403 and airlock.decisions_of(airlock.id_of(left[0])) == [], answer.status)
        self.reject_all(self.names["requester"])
        left = [export for person in (self.names["requester"], self.names["reviewer"]) for export in self.in_review(person)]
        report.check("every export of these tests is decided", not left, len(left))
        report.check(VIEWS, True)

    def wait_for_the_next_hour(self):
        before = self.test.airlock.this_hour()
        self.test.until("the next full hour begins", lambda: self.test.airlock.this_hour() > before, HOUR + SOON, 20)

    def check_the_hour(self):
        """From the next full hour on, nothing of these tests is hidden."""
        report = self.test.report
        self.look()
        self.wait_for_the_next_hour()
        self.look()
        report.check(LOOKS, True)
        for what, wanted in SITUATIONS.items():
            report.check(f"and they saw that {what}", wanted in self.situations, safe.Plain("nothing of these tests was in that state at a look"), lacks=True)
