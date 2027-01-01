"""The page of the airlock in the live tests: 1 and 9 to 13 of docs/tre-airlock.md, as three people who are logged in.

live_airlock.py runs these between its own tests, on exports that those leave `in review`. Only test 1 submits
a program of its own, and that export is the only one whose file is downloaded. Nobody logs in here. An operator does that in a browser, as each of the three,
and puts the values of the cookies into a folder (`cookies_in`). A cookie is in no argument and no output.

What a requester must see is worked out here from the records, by the rule of the contract, and not by the
function that the page asks. Every look at the page (`People.look`) is compared with that.

Every request with a login goes through `Visitor.request`. Before it `People.may_send` looks at the hosts, and
after it `People.received` searches the answer as it arrived. What either finds ends the tests at once, so no
later request can take it back.

From the approval on, a file does leave. `People.releases` has what these tests approved, for whom, and from when until when. An answer
is a download of theirs only by the path, the person and the bytes of one of those (`own_release`). Of such an answer, and of the page
of that export, exactly the released parts are taken out, and what is left is searched as any other.
"""
import base64
import collections
import datetime
import functools
import hashlib
import html
import http.client
import re
import secrets
import time
import uuid
from urllib.parse import unquote, urlencode, urlsplit

import live_airlock
import live_check
import safe
from live_airlock import HOUR, SOON, SYNC, Stopped
from page_reader import Document, read_back

COOKIE = "__Host-service-tre-airlock"
ROLES = ("requester", "reviewer", "reviewer2")
FORM = "application/x-www-form-urlencoded"
# What a requester must not get, by its form alone: (what it is, how to find it in an answer, with its markup and its headers).
FORMS = (("a hash", "[0-9a-fA-F]{40}"), ("a time of day", r"\d\d:\d\d"), ("the name of a file", r"\.(?:csv|json|txt)"), ("a size", r"\d ?(?:byte|[kM]i?B)"), ("an exit status", r"exit|status \d"))
IMF_DATE = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d\d (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d\d:\d\d:\d\d GMT"
# Export states and airlock-specific refusal words that must never appear in a 403 or 404 refusal.
REFUSAL_WORDS = re.compile(
    r"(?<![A-Za-z])(?:"
    r"submitted|in progress|in review|approved|released|rejected|withdrawn|"
    r"small-cells|too-many-rows|purpose-unclear|ask-the-reviewer|"
    r"code-failed|time-limit|small-count|data-changed"
    r")(?![A-Za-z])", re.I,
)
# Additional export states that never belong in a 404 (not-found) response.
REFUSAL_404_WORDS = re.compile(r"(?<![A-Za-z])(?:failed|expired|void)(?![A-Za-z])", re.I)
# All export states, verdicts, rejection words and failure reasons of the contract: none belongs in a 403/404 response header.
REFUSAL_HEADER_WORDS = re.compile(
    r"(?<![A-Za-z])(?:"
    r"submitted|running|in progress|in review|approved|released|rejected|withdrawn|failed|expired|void|"
    r"approve|reject|withdraw|"
    r"small-cells|dates|identifiers|too-many-rows|purpose-unclear|ask-the-reviewer|"
    r"code-failed|time-limit|small-count|data-changed|code|files|form|columns|values|evidence|system"
    r")(?![A-Za-z])", re.I,
)
EXPORT_STATES = ("in progress", "in review", "approved", "released", "rejected", "withdrawn", "failed", "expired", "void")
# docs/tre-airlock.md, "What the requester sees". Test 10 needs a look at each of these.
SITUATIONS = {
    "an export of this hour does not exist": "hidden",
    "nor one of this hour that was decided": "hidden, rejected",
    "a failure of this hour shows as in progress": "in progress, failed",
    "from the next full hour on it shows with its word": "failed",
    "and so does what a reviewer rejected": "rejected",
    "one of this hour that was approved does not exist either": "hidden, approved",
    "from the next full hour on it shows as approved": "approved",
}
# Those that need two steps of these tests within one hour, or on both sides of a full one.
OF_ONE_HOUR = {"hidden, rejected", "hidden, approved", "in progress, failed"}
ANOTHER_HOUR = "a full hour began between steps that must be in the same one. This says nothing about the airlock. Start the tests again"
# After the download, and after the approval was withdrawn.
RELEASED = {"a downloaded export shows as released": "released", "one whose approval was withdrawn shows as withdrawn": "withdrawn"}
LOOKS = "at each look, both people got of their exports what the contract says of that moment"
TOLD = "no answer of the page had a hash, name, size, time, output or reason that this person may not get"
HOST = "the page has the host that the configuration of the hub names"
VIEWS = "each view that the page opened was on record as a new one, for the export and the person that asked for it"
LOGOUT = """Now log {name} out: open {url} in the browser in which they are logged in. The script waits for up to an hour until the page
     does not know that login any more. It cannot do this itself, because it has only the cookie of the page."""

# docs/tre-airlock.md, "The page": what no browser renders, sniffs or keeps.
OF_A_FILE = {
    "content-type": "application/octet-stream",
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
}
DISPOSITION = "Content-Disposition: "

# `headers`: the lines of all headers as they arrived. `body`: the bytes as they arrived.
Answer = collections.namedtuple("Answer", "status location text headers body", defaults=["", b""])
# What these tests approved. `files`: {number: (name, content)}. `until`: when the downloads end, as the page writes it. `begins`: when its requester can see it, in time.monotonic.
Release = collections.namedtuple("Release", "role files until begins")


def disposition_of(name):
    return f'{DISPOSITION}attachment; filename="{name}"'


def answer_of(status, headers, body):
    """`headers`: the pairs that came."""
    return Answer(status, next((value for name, value in headers if name.lower() == "location"), None), body.decode(errors="replace"),
                  "\n".join(f"{name}: {value}" for name, value in headers), body)  # fmt: skip




def forms_of(text):
    """The text as it arrived, and as a browser, a person or a program would take it: without markup, and with each sign that is written as a number, a name or an escape."""
    def sign(found):
        return {"n": "\n", "r": "\r", "t": "\t"}.get(found[1]) or chr(int(found[1][1:], 16))

    plain = {text, html.unescape(text), unquote(text), *(html.unescape(re.sub("<[^>]*>", by, text)) for by in ("", " "))}
    # Of a text in JSON or in a program, which may be in another one itself.
    return plain | {re.sub(r"\\+([nrt]|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})", sign, each) for each in plain}


def content_in(content, text):
    """Whether a text has this output, whatever stands between its words: a line break, a comma, or the marker of one. Or as base64, in hex, or as its SHA-256."""
    words = re.findall(r"\w+", content.decode(errors="replace"))
    if len(words) > 1 and re.search(rf"(?<!\w){r'\W+'.join(map(re.escape, words))}(?!\w)", text):
        return True
    digest = hashlib.sha256(content).digest()
    lower = text.lower()
    if digest.hex() in lower or base64.b64encode(digest).decode().rstrip("=") in text:
        return True
    return bool(content) and (base64.b64encode(content).decode().rstrip("=") in text or content.hex() in lower)


class Visitor(live_check.Outside):
    """A browser that is logged in on the page. Follows no redirect. `may_send` is done before each request, and raises when the cookie may not be sent.
    `received` gets (method, path, answer) of each, before anybody else does."""

    def __init__(self, host, cookie, may_send, received):
        super().__init__(host)
        self.cookie, self.origin, self.may_send, self.received = cookie, f"https://{host}", may_send, received

    def request(self, method, path, headers=None, body=None):
        self.may_send()
        answer = self.send(method, path, headers, body)
        self.received(method, path, answer)
        return answer

    def send(self, method, path, headers, body):
        connection = self.connection()
        try:
            connection.request(method, path, body=body, headers={"Cookie": f"{COOKIE}={self.cookie}"} | (headers or {}))
            reply = connection.getresponse()
            return answer_of(reply.status, reply.getheaders(), reply.read())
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


def tokens_in(text):
    """The form tokens of a page."""
    return re.findall(r'<input(?=[^>]* name="token")[^>]* value="([^"]*)', text)


def detail_of(text):
    """(export, day, state, word) from the definition list of an export's detail page, or None."""
    page = Document(text)
    keys = [key for key, _ in page.definitions]
    if None in keys or len(keys) != len(set(keys)) or not {"Export", "Received (UTC)", "State"} <= set(keys) or set(keys) - {"Export", "Received (UTC)", "State", "Why"}:
        return None
    if any(len(values) != 1 for _, values in page.definitions):
        return None
    fields = {key: values[0] for key, values in page.definitions}

    def label_and_rest(entry):
        full, strongs = entry
        if strongs:
            if len(strongs) != 1:
                return None, None
            label = strongs[0]
            if full == label:
                return label, ""
            if full.startswith(f"{label}: "):
                return label, full[len(label) + 2:]
            return None, None
        label, sep, rest = full.partition(":")
        return label, rest if sep else ""

    state, state_rest = label_and_rest(fields["State"])
    if state is None:
        return None
    allowed = {state} | ({"approved", "rejected"} if state == "withdrawn" else set())
    conflicting = [other for other in EXPORT_STATES if other not in allowed]
    if state_rest and (re.search(rf"(?<![A-Za-z])(?:{'|'.join(map(re.escape, conflicting))})(?![A-Za-z])", state_rest, re.I)
                       or re.search(r"(?<![A-Za-z])(?:small-cells|too-many-rows|purpose-unclear|ask-the-reviewer|code-failed|time-limit|small-count|data-changed)(?![A-Za-z])", state_rest, re.I)):  # fmt: skip
        return None
    word = None
    if "Why" in fields:
        word, _ = label_and_rest(fields["Why"])
        if word is None:
            return None
    return fields["Export"][0], fields["Received (UTC)"][0], state, word


def refusal_headers_for_scan(headers):
    """403/404 headers with only the standard CSP `form-action` directive token stripped before scanning for contract state/reason words."""
    return re.sub(r"^(?i:Content-Security-Policy): [^\n]*", lambda match: re.sub(r"\bform-action\b", "", match[0]), headers, flags=re.M)


# Response headers that a deployment middleware should never vary per request on 404s.
NEVER_VARYING_REFUSAL_HEADERS = frozenset({
    "cache-control", "content-disposition", "content-security-policy",
    "content-type", "location", "set-cookie", "vary", "www-authenticate",
    "x-content-type-options",
})


def normalized_refusal_headers(headers, varying=()):
    """Headers of a 404 normalized for comparison with the nonexistent-resource control.

    Only one exact IMF-fixdate Date header, standard Connection keep-alive/close, and any
    non-sensitive header names empirically observed to vary per request across control 404s
    are normalized; every other header (including any custom header or malformed Date) must
    match identically.
    """
    found, saw_date = [], False
    for line in headers.splitlines():
        if not line:
            continue
        name, sep, value = line.partition(": ")
        lower = name.lower() if sep else ""
        if lower == "date" and not saw_date and re.fullmatch(IMF_DATE, value):
            saw_date = True
            found.append(("date", ""))
        elif lower == "connection" and value.lower() in ("keep-alive", "close"):
            continue
        elif sep and lower in varying:
            found.append((lower, ""))
        else:
            found.append((lower, value) if sep else ("", line))
    return sorted(found)


def control_refusal_of(first, second=None):
    """Build a 404 control (text, normalized_headers, varying_names) from one or two nonexistent-export 404s.

    When two 404 answers are given, any non-sensitive header name that appears with the same
    multiplicity in both answers but with different values is recorded as varying per request,
    so deployment middleware headers (e.g. X-Request-Id) do not break identical-body comparisons.
    Returns None if two answers disagree on body or on non-varying headers.
    """
    if second is None:
        return (first.text, normalized_refusal_headers(first.headers), frozenset())
    if first.text != second.text:
        return None
    first_norm, second_norm = normalized_refusal_headers(first.headers), normalized_refusal_headers(second.headers)
    by_name1, by_name2 = collections.defaultdict(list), collections.defaultdict(list)
    for name, value in first_norm:
        by_name1[name].append(value)
    for name, value in second_norm:
        by_name2[name].append(value)
    varying = frozenset(
        name for name, values in by_name1.items()
        if name and name not in NEVER_VARYING_REFUSAL_HEADERS and len(values) == len(by_name2.get(name, ())) and values != by_name2[name]
    )
    norm1, norm2 = normalized_refusal_headers(first.headers, varying), normalized_refusal_headers(second.headers, varying)
    return (first.text, norm1, varying) if norm1 == norm2 else None


def is_plain_refusal(answer, export_id, control=None):
    """Whether a 404 refusal (body and headers) reveals nothing about the export. When `control` is given, body and normalized headers must match it."""
    text, headers = (answer.text, answer.headers) if isinstance(answer, Answer) else (answer, "")
    if any(export_id in form for form in forms_of(text)):
        return False
    if any(export_id in form or REFUSAL_HEADER_WORDS.search(form) for form in forms_of(refusal_headers_for_scan(headers))):
        return False
    if control is not None:
        if isinstance(control, tuple):
            control_text, control_headers, varying = control if len(control) == 3 else (control[0], control[1], ())
        else:
            control_text, control_headers, varying = control, None, ()
        if text != control_text:
            return False
        return control_headers is None or normalized_refusal_headers(headers, varying) == control_headers
    if any(REFUSAL_WORDS.search(form) or REFUSAL_404_WORDS.search(form) for form in forms_of(text)):
        return False
    if "<!--" in text or "-->" in text:
        return False
    if not text.strip():
        return True
    try:
        page = Document(text)
    except AssertionError:
        return False
    without_header = re.sub(r"<header>.*?</header>", "", text, count=1, flags=re.S) if page.header in ("", "Exports") else text
    visible = html.unescape(re.sub(r"<[^>]*>", " ", without_header))
    return set(page.sections) == {""} and not page.definitions and not page.tables and bool(re.fullmatch(r"(?:\s*(?:404(?:\s+Not\s+Found)?|Not\s+Found))*\s*", visible, re.I))


def situation(fact):
    found, state = seen(fact), fact["state"]
    if found and found[1] != "in progress":
        return found[1]
    return ("in progress" if found else "hidden") + (f", {state}" if found or state in ("approved", "rejected") else "")


class People:
    """The requester, who is USER, the reviewer, who is OTHER and has exports as well, and a second reviewer."""

    def __init__(self, host, hub, cookies, requester, reviewer):
        self.host, self.hub, self.names = host, hub, {"requester": requester, "reviewer": reviewer}
        self.visitors = {role: Visitor(host, cookie, self.may_send, functools.partial(self.received, role)) for role, cookie in cookies.items()}
        # The sign is what an answer to a requester is searched for. The rest is there to be read back from the page of the reviewer.
        self.sign = secrets.token_hex(8)
        self.reason = f"a live test {self.sign}:  two spaces, <b>markup</b> &amp;\na second line, and \u27e6U+0041\u27e7"
        self.airlock, self.report, self.test, self.kept, self.situations, self.looks = None, None, None, None, set(), 0
        self.opened, self.views = {}, {}  # {the id of each view that these tests opened: its export}, and {it: (who opened it, the id of the export, its code)}
        self.unsearched = []  # Answers that came before the outputs of that moment were known: [(role, answer, the view that it is, the release that it is of)]
        self.outputs = {}  # {the id of an export of these tests, also of one that failed: {name: bytes}}, as soon as it has any on record.
        self.uncompared, self.looking = [], None  # Looks at the page that were not compared with the records yet: [(role, the records before it, {path: answer})], and the answers of the one that goes on.
        self.releases = {}  # {the id of an export that these tests approved and did not withdraw: its Release}
        # {the id of each export that a request of these tests can approve: the export}, that id for each such request without an answer that says what became of it,
        # and {the id of one that was approved: the hashes of its files, as the reviewer saw them}.
        self.approvable, self.unanswered, self.digests = {}, [], {}
        self.tokens = {}  # {role: the form token of this login}
        self.began, self.sent, self.ended = None, collections.Counter(), False  # The requests with a login: when the first one began, and how many there were.
        # Unauthenticated requests of this run: start markers before the first login request, and those of check_page (HTTPS and plain HTTP).
        self.start_signs, self.unauth, self.unauth_http = [], collections.Counter(), collections.Counter()
        # Genuine nonexistent-export 404 response per role, used as control when checking hidden-export 404s.
        self.not_found, self._control_request = {}, None

    def __getitem__(self, role):
        return self.visitors[role]

    def page(self, role, path):
        """One that has to be there."""
        answer = self[role].get(path)
        if answer.status != 200:
            raise Stopped(f"the page did not answer the {role} with what they asked for", answer.status)
        return Document(answer.text)

    def may_send(self):
        """A cookie goes to no host on which the hub and the page do not agree: that of only one of them can belong to something else by now.

        Before each request, because an operator can change either while these tests run.
        """
        if self.ended:
            raise Stopped("the logs of the page were read for the last time, so no login may be sent any more")
        if not self.host or self.airlock.hosts() != {self.host}:
            self.report.check(HOST, False, unsafe=True)
        self.began = self.began or time.monotonic()

    def received(self, role, method, path, answer):
        """What each answer goes through, as it arrived. What this finds ends the tests, whatever a later answer or the records say."""
        self.sent[method, path, str(answer.status)] += 1
        if self.looking is not None:
            self.looking[path] = answer
        if self._control_request == (role, path) and answer.status == 404 and role not in self.not_found:
            self.not_found[role] = (answer.text, None, frozenset())
        for token in tokens_in(answer.text):
            self.report.secrets.add(token)
            self.tokens.setdefault(role, token)
        # First for what is known. The records can fail after that, and then this answer waits for the next one.
        self.unsearched.append((role, answer, self.own_view(role, method, path, answer.status), self.own_release(role, method, path, answer.status)))
        self.search()
        # What could be in it is on record by now.
        if self.test and (names := self.airlock.ids(self.test.exports) - self.outputs.keys()) and (found := self.airlock.files_of(names)):
            self.outputs |= found
            self.search()
        self.unsearched.clear()

    def search(self):
        for role, answer, view, release in self.unsearched:
            if told := self.has_too_much(role, answer, view, release):
                self.report.check(TOLD, False, [safe.Plain(each) for each in told], unsafe=True)

    def own_view(self, role, method, path, status):
        """The id of the view that this answer shows to the person who opened it, or None. The page shows it for a GET, and again when it takes no decision
        because of its fields (400) or because of where the export stands (409)."""
        view = re.fullmatch(r"/views/([0-9a-f-]{36})(/reject|/approve)?", path)
        is_it = view and self.views.get(view[1], [None])[0] == role and (method, status) in ((("POST", 400), ("POST", 409)) if view[2] else (("GET", 200),))
        return view[1] if is_it else None

    def own_release(self, role, method, path, status):
        """(the Release, None) when this answer is the page of an export that these tests approved, for its requester. (the Release, the number) when it is that file of it.

        None before the hour in which the export arrived is over, and after its approval was withdrawn: whatever comes then is searched as any other answer.
        """
        asked = re.fullmatch(r"(GET /exports/([0-9a-f-]{36})|POST /exports/([0-9a-f-]{36})/files/([1-9][0-9]*))", f"{method} {path}")
        release = asked and self.releases.get(asked[2] or asked[3])
        if not release or status != 200 or release.role != role or time.monotonic() < release.begins:
            return None
        number = int(asked[4]) if asked[4] else None
        return (release, number) if number is None or number in release.files else None

    def read_windows(self):
        """When each release begins and ends, by the records."""
        for name, release in [*self.releases.items()]:
            now, window = time.monotonic(), self.airlock.window_of(name)
            if window:
                self.releases[name] = release._replace(until=window.until, begins=now + window.hidden_for)
            else:
                del self.releases[name]

    def end(self):
        """(when the first request with a login began, {(method, path, status): how many of these there were}, the views that were opened). None comes after this."""
        self.ended = True
        return self.began and (self.began, self.sent, self.opened)

    def ask_unauth(self, method, path):
        """Send an unauthenticated HTTPS request to the page and search its full response (headers and body) for disclosures."""
        try:
            status, headers, body = live_check.Outside(self.host).ask_full(path, method)
        except (OSError, http.client.HTTPException) as error:
            raise Stopped("the page cannot be asked", type(error)) from None
        answer = answer_of(status, headers, body)
        if told := self.has_too_much("stranger", answer):
            self.report.check(TOLD, False, [safe.Plain(each) for each in told], unsafe=True)
        return answer

    def fetch_not_found_control(self, role):
        """Fetch two 404 responses for nonexistent well-formed export IDs to establish a baseline for body and headers."""
        probes = []
        for _ in range(2):
            path = f"/exports/{uuid.uuid4()}"
            self._control_request = (role, path)
            try:
                probes.append(self[role].get(path))
            finally:
                self._control_request = None
        control = control_refusal_of(*probes) if all(answer.status == 404 for answer in probes) else None
        if control is not None:
            self.not_found[role] = control
        else:
            self.not_found.pop(role, None)

    def matches_control_404_body(self, role, text):
        control = self.not_found.get(role)
        if control is None:
            return False
        return text == (control[0] if isinstance(control, tuple) else control)

    def check_logins(self, report, airlock):
        """Whether these are the people that the tests need. Changes nothing."""
        said, settings = live_airlock.Said(report), airlock.page_settings()
        self.airlock, self.report = airlock, said
        # Mark the start of this run in the logs before sending any login, after confirming the host.
        # Send one marker per Ingress pod so each replica gets a start boundary when load-balanced.
        self.may_send()
        try:
            markers = max(1, len(airlock.ingress_pods()))
        except Exception:  # noqa: BLE001
            markers = 1
        self.start_signs = []
        for _ in range(markers):
            start_path = f"/live-check-{secrets.token_hex(8)}"
            answer = self.ask_unauth("GET", start_path)
            self.start_signs.append(("GET", start_path, str(answer.status)))
        for role in ROLES:
            answer = self[role].get("/exports")
            if role == ROLES[0]:
                # It was looked at before that one.
                said.check(HOST, True)
            if not said.check(f"the {role} is logged in on the page", answer.status == 200, safe.Plain(f"{answer.status}: log in with a browser, and put the value of the cookie into the folder")):
                continue
            header = Document(answer.text).header
            name = header.partition("Logged in as ")[2]
            is_right = name == self.names[role] if role in self.names else name not in ("", *self.names.values())
            self.names[role] = name
            said.check(f"the {role} is the person that these tests need", is_right and (name in settings["reviewers"]) == (role != "requester"), safe.Plain(
                "the requester is USER and no reviewer, the reviewer is OTHER, and the second reviewer is somebody else. Both are in airlock.reviewers"))  # fmt: skip
            if role in ("requester", "reviewer"):
                self.fetch_not_found_control(role)
        return not said.wrong

    # Test 10.

    def after(self, work):
        """A section of the tests, and what both people see then."""
        work()
        self.look()

    def look(self):
        for role in ("requester", "reviewer"):
            for _ in range(5):
                ours = self.airlock.ids([export for export in self.test.exports if export.person == self.names[role]])
                answers, before, after = self.looked_at(role, *(f"/exports/{name}" for name in sorted(ours)))
                if answers["/exports"].status != 200:
                    raise Stopped(f"the page did not answer the {role} with their list", answers["/exports"].status)
                # An hour can end meanwhile, and then it is not known in which situation they saw it. Whether it was right is known all the same.
                if after == before:
                    self.situations |= {situation(fact) for fact in before if fact["id"] in ours}
                    break
            else:
                raise Stopped("the records changed at each look at the page")
        self.looks += 1

    def looked_at(self, role, *paths):
        """({path: answer} for the list of this person and these paths, what the records had before and after them). Every list is asked for here, whatever it is needed for.

        The records can fail at any moment. An answer that came is compared all the same, before the page is asked for the next list.
        """
        self.compare_what_came()
        before, self.looking = self.airlock.facts(self.names[role]), {}
        self.uncompared.append((role, before, self.looking))
        try:
            answers = {path: self[role].get(path) for path in ("/exports", *paths)}
        finally:
            self.looking = None
        return answers, before, self.compare_what_came()

    def compare_what_came(self):
        """What the records have now of the person of the last look."""
        after = None
        while self.uncompared:
            role, before, answers = self.uncompared[0]
            after = self.airlock.facts(self.names[role])
            # Without a login there is no list.
            if "/exports" in answers and answers["/exports"].status == 200 and (wrong := self.compare(role, before, after, answers)):
                self.report.check(LOOKS, False, [safe.Plain(each) for each in wrong], unsafe=True)
            self.uncompared.pop(0)
        return after

    def list_of(self, role):
        return self.looked_at(role)[0]["/exports"]

    def compare(self, role, before, after, answers):
        """What is wrong with these answers, both by the records before them and by those after them: what neither allows was wrong at any moment between."""
        # None: at that moment it does not exist for them.
        rows = [{fact["id"]: seen(fact) for fact in facts} for facts in (before, after)]
        may_be = {name: {each.get(name) for each in rows} for name in rows[0].keys() | rows[1].keys()}
        listed, wrong = answers["/exports"], []
        page = Document(listed.text)
        shown = [(export, day, state, word.partition(":")[0] or None) for export, day, state, word in page.tables.get("Your exports", [])[1:]]
        if [name for name, *found in shown if tuple(found) not in may_be.get(name, ())]:
            wrong.append("a row of the list that is not to be there, or not like that")
        if [name for name, found in may_be.items() if None not in found and name not in [row[0] for row in shown]]:
            wrong.append("no row for an export that is to be in the list")
        # The newest day first, and within a day by the id.
        if shown != sorted(sorted({row[0]: row for row in shown}.values()), key=lambda row: row[1], reverse=True):
            wrong.append("the order of the list")
        # Without a row the page has to say so. A page with nothing on it says nothing of the exports.
        if page.header.partition("Logged in as ")[2] != self.names[role] or bool(shown) == ("There is none." in page.sections.get("Your exports", "")):
            wrong.append("the list")
        for path, answer in answers.items():
            if path != "/exports":
                export_id = path.rpartition("/")[2]
                found = may_be[export_id]
                if answer.status != 200:
                    if answer.status != 404 or None not in found:
                        wrong.append(f"{answer.status} for an export that they may see")
                    elif not is_plain_refusal(answer, export_id, self.not_found.get(role)):
                        wrong.append("a refusal with content for an export that does not exist for them")
                elif found == {None}:
                    wrong.append("200 for an export that does not exist for them")
                else:
                    detail = detail_of(answer.text)
                    if not detail or detail[0] != export_id or detail[1:] not in found:
                        wrong.append("the page of one export")
        return wrong

    def has_too_much(self, role, answer, view=None, release=None):
        """What this answer has that no requester may get, wherever it is in it: also in an attribute, a comment, a header, or the text of a refusal.

        `view`: the one that it shows to the person who opened it. That has all of this of its own export, and nothing of the outputs of another one.
        `release`: as `own_release` has it. Without its own released parts the answer is searched as any other.
        An output that is also in its own code or outputs is no sign of another one: every program here can write the same small file.
        What is on record is looked for in all that arrived. Only for what has nothing but the form of such a thing, a few fields are left out:
        those that `without_the_login` and `without_the_fields` know by their place and their whole text.
        """
        answer, found = self.without_the_release(role, answer, release), set()
        if DISPOSITION.lower() in answer.headers.lower() or "application/octet-stream" in answer.headers.lower():
            found.add("a file that these tests did not release to this person, or not as it is on record")
        whole = "\n".join((answer.headers, answer.location or "", answer.text))
        _, own, code = self.views[view] if view else (None, None, "")
        may_have = forms_of("\n".join((code, *(content.decode(errors="replace") for content in self.outputs.get(own, {}).values()))))
        files = [(name, content) for export, each in self.outputs.items() if export != own for name, content in each.items()]
        contents = [content for _, content in files if not any(content_in(content, each) for each in may_have)]
        own_digests = ({sha256(code.encode())} if code else set()) | {sha256(content) for content in self.outputs.get(own, {}).values()}
        digests = (
            {sha256(content) for _, content in files}
            | {digest.lower() for export, each in self.digests.items() if export != own for digest in each.values()}
            | {sha256(other_code.encode()) for _, export, other_code in self.views.values() if export != own and other_code}
        ) - own_digests
        digest_b64 = [base64.b64encode(bytes.fromhex(digest)).decode().rstrip("=") for digest in digests if re.fullmatch("[0-9a-f]{64}", digest)]
        groups = [group for group in live_airlock.GROUPS if not any(group in each for each in may_have)]
        for form in forms_of(whole):
            lower = form.lower()
            found |= {"the name of a file" for name, _ in files if name in form} | {"a value of an output" for content in contents if content_in(content, form)}
            found |= {"a hash" for digest in digests if digest in lower} | {"a hash" for encoded in digest_b64 if encoded in form}
            found |= {"a value of an output" for group in groups if group in form} | ({"the reason of a reviewer"} if self.sign in form and not view else set())
        if answer.status in (403, 404):
            body_forms = forms_of(answer.text)
            header_forms = forms_of("\n".join((refusal_headers_for_scan(answer.headers), answer.location or "")))
            matches_control = answer.status == 404 and self.matches_control_404_body(role, answer.text)
            if ((not matches_control and any(REFUSAL_WORDS.search(form) or (answer.status == 404 and REFUSAL_404_WORDS.search(form)) for form in body_forms))
                    or any(REFUSAL_HEADER_WORDS.search(form) for form in header_forms)):
                found.add("the state of an export in a refusal")
        if view:
            return sorted(found)
        headers = self.without_the_date(answer.headers)
        headers, location = self.without_the_login(answer, headers, answer.location or "")
        text = self.without_the_fields(role, answer.text)
        for form in forms_of("\n".join((headers, location, text))):
            found |= {what for what, pattern in FORMS if re.search(pattern, form)}
        return sorted(found)

    def without_the_release(self, role, answer, release):
        """The answer without what this person may have of their own release. Everything else stays in it, also a second copy of these parts in another place."""
        if not release:
            return answer
        (_, files, until, _), number = release
        if number is not None:
            name, content = files[number]
            lines = answer.headers.splitlines()
            type_of_it = f"Content-Type: {OF_A_FILE['content-type']}"
            if answer.body != content or [lines.count(line) for line in (disposition_of(name), type_of_it)] != [1, 1]:
                return answer
            return answer._replace(text="", body=b"", headers="\n".join(line for line in lines if line not in (disposition_of(name), type_of_it)))

        def rest(section):
            text = section.replace(f"<p>Downloads end {until}.</p>", "<p></p>", 1)
            text = text.replace(f' value="{self.tokens[role]}"', "") if role in self.tokens else text
            for name, _ in files.values():
                text = text.replace(f"<td><code>{html.escape(name)}</code></td>", "<td></td>", 1)
            return text

        return answer._replace(text=re.sub("<section><h2>Files</h2>.*?</section>", lambda section: rest(section[0]), answer.text, count=1, flags=re.S))

    @staticmethod
    def without_the_date(headers):
        """Without one standard HTTP Date header line."""
        return re.sub(rf"^(?i:Date): {IMF_DATE}$", "Date:", headers, count=1, flags=re.M)

    def without_the_login(self, answer, headers, location):
        """Who is not logged in is sent to the hub. Without the random state of that login in Location, and without its signed cookie and expires timestamp in Set-Cookie."""
        if answer.status != 302 or not location.startswith(f"https://{self.hub}/hub/api/oauth2/authorize?"):
            return headers, location
        state_match = re.search(r"([?&]state=)([\w-]{22})(?![\w-])", location)
        if not state_match:
            return headers, location
        state = state_match[2]
        payload = base64.b64encode(state.encode()).decode()
        base_name = f"{COOKIE}-oauth-state"
        cookie_name = rf"(?:{re.escape(base_name)}|{re.escape(base_name)}-[A-Za-z0-9_-]{{8}})"
        signed = rf'2\|1:0\|10:\d{{10}}\|(?P<namelen>\d+):(?P=name)\|{len(payload)}:{re.escape(payload)}\|[0-9a-f]{{64}}'
        cookie_line = rf'^(?P<hdr>(?i:Set-Cookie)): (?P<name>{cookie_name})="{signed}"; expires={IMF_DATE};'
        stripped = False

        def strip_cookie(match):
            nonlocal stripped
            if not stripped and match["namelen"] == str(len(match["name"])):
                stripped = True
                return f'{match["hdr"]}: {match["name"]}="";'
            return match[0]

        headers = re.sub(cookie_line, strip_cookie, headers, flags=re.M)
        loc_pattern = rf"([?&]state=){re.escape(state)}(?![\w-])"
        headers = re.sub(rf"^((?i:Location): [^\n]*?){loc_pattern}", r"\1\2", headers, count=1, flags=re.M)
        location = re.sub(loc_pattern, r"\1", location, count=1)
        return headers, location

    def without_the_fields(self, role, text):
        """Without the name of this person in the header. And in the list of what a reviewer can open without the token of its forms, the names of the people, and the times of decisions and ends."""
        if role not in ROLES:
            return text
        text = text.replace(f"<p>Logged in as {html.escape(self.names.get(role, ''))}</p>", "", 1)
        if role == "requester":
            return text

        def facts(section):
            for name in self.names.values():
                section = section.replace(f"<td>{html.escape(name)}</td>", "<td></td>").replace(f", {html.escape(name)}, ", ", , ")
            section = section.replace(f' value="{self.tokens[role]}"', "") if role in self.tokens else section
            return re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? UTC", "", section)

        return re.sub("<section><h2>For review</h2>.*?</section>", lambda section: facts(section[0]), text, flags=re.S)

    # The sections.

    def sections(self, test, kept, keeps_one=False):
        """(title, what it does, whether no check may have failed before it). `keeps_one`: one more export is approved, and it stays so for the tests that come after these."""
        self.test, self.kept, self.keeps_one = test, kept, keeps_one
        return [
            ("A reviewer reads a bundle (tests 9 and 13 of docs/tre-airlock.md)", self.check_views),
            ("Who may read and decide (test 11 of docs/tre-airlock.md)", self.check_refusals),
            ("From psql to an approval (test 1 of docs/tre-airlock.md)", self.check_approval, True),
            ("A login that was revoked (test 11 of docs/tre-airlock.md)", self.check_logout),
            ("The next full hour (test 10 of docs/tre-airlock.md)", self.check_the_hour),
            ("The download, and an approval that is withdrawn (tests 1 and 12 of docs/tre-airlock.md)", self.check_release, True),
        ]

    def token(self, role):
        """The form token of this login, from the list of exports to review."""
        found = tokens_in(self.list_of(role).text)
        if not found:
            raise Stopped(f"the {role} has nothing to review")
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
        self.opened[found[1]], self.views[found[1]] = export, (role, name, airlock.ran(export)[0])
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
        of_own, _ = self.open("reviewer2", self.kept["constants"])
        token, token2 = self.token("reviewer"), self.token("reviewer2")
        requester, reviewer, sibling = self["requester"], self["reviewer"], f"https://{self.hub}"
        decision = {"word": "small-cells", "reason": self.reason}

        def on_record():
            return [found(name) for found in (airlock.views_of, airlock.decisions_of, airlock.deliveries_of) for name in (export, own)]

        def refused(what, status, answer):
            # That whoever asked is told nothing is looked at in each answer (TOLD).
            stays = on_record() == before
            report.check(f"refused, and nothing of it is on record: {what}", answer.status == status and stays, answer.status, stays)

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
        # The page can take one that it must refuse. Which export it is then about, only the page knows.
        self.may_be_approved(self.kept["probe"], self.kept["constants"])
        refused("an approval by the requester", 404, self.ask_to_approve("requester", view, token=token))
        refused("an approval of their own export, with the view of the second reviewer", 404, self.ask_to_approve("reviewer", of_own, token=token))
        refused("an approval with the view of the second reviewer", 404, self.ask_to_approve("reviewer", second, token=token))
        refused("an approval without the page's Origin", 403, self.ask_to_approve("reviewer", view, origin=None, token=token))
        refused("an approval from another host of the domain", 403, self.ask_to_approve("reviewer", view, origin=sibling, token=token))
        refused("an approval without the form token", 403, self.ask_to_approve("reviewer", view))
        refused("an approval with the form token of another login", 403, self.ask_to_approve("reviewer", view, token=token2))
        if self.outstanding():
            # It is a failure already. Nothing can be shown with this export any more, and it does not stay approved.
            self.test.undone("approval")
            return
        # The requester has no token of their own yet: only a page with a form gives them one.
        refused("a download before any approval, with the form token of another login", 403, requester.post(f"/exports/{export}/files/1", token=token))
        refused("a download by the reviewer, of an export in review", 404, reviewer.post(f"/exports/{export}/files/1", token=token))

        answer = reviewer.post(f"/views/{view}/reject", token=token, **decision)
        wanted = [(view, self.names["reviewer"], "reject", decision["word"], self.reason)]
        report.check("a rejection with all of that is taken", (answer.status, answer.location) == (303, f"/views/{view}") and airlock.decisions_of(export) == wanted, answer.status)
        report.check("and the reviewer reads the reason on that view as it was given", self.page("reviewer", f"/views/{view}").reasons() == [self.reason])
        answer = self["reviewer2"].post(f"/views/{second}/reject", token=token2, **decision)
        report.check("and one by the second reviewer comes too late", answer.status == 409 and airlock.decisions_of(export) == wanted, answer.status)
        answer = self.ask_to_approve("reviewer2", second, token=token2)
        report.check("and so does their approval, from a view that was opened before the rejection", answer.status == 409 and airlock.decisions_of(export) == wanted, answer.status)
        self.test.undone("approval")

    # Tests 1 and 12.

    def _approved(self):
        return self.__dict__.setdefault("approved", set())

    def may_be_approved(self, *exports):
        """Before any request that can approve one of these. The way back is there whatever becomes of the request, and of its answer."""
        self.approvable |= {self.airlock.id_of(export): export for export in exports}
        self.test.undo.add("approval", self.withdraw_all, lambda: not self.outstanding(), self.approvals_by_hand)

    def outstanding(self):
        """The exports of these tests that have an approval, or that can still get one: by a request whose answer said nothing of the records."""
        approved = self._approved()
        found = [(name, export, *self.airlock.standing(name)) for name, export in self.approvable.items()]
        for name, _, is_approved, _ in found:
            if is_approved:
                approved.add(name)
        return [export for name, export, is_approved, state in found
                if is_approved or name in self.unanswered and state == "in review"
                or name in approved and not (state == "withdrawn" or state == "void" and self.airlock.generation()[1])]

    def approvals_by_hand(self):
        names = ", ".join(f"'{name}'" for name in sorted(self.approvable))
        return ("Exports of these tests can be approved still, and then their requester can download their files for 14 days. The function airlock_psql is in docs/tre-airlock.md, Operating."
                f""" Run airlock_psql -c "SELECT id, requester, state, may_withdraw FROM airlock.export_state WHERE id IN ({names})". Each one with may_withdraw = t, and each one in review,"""
                " has to be rejected: a reviewer who is not its requester opens a new view of it on the page, and rejects it. Then run it again: no line may have t or in review")  # fmt: skip

    def ask_to_approve(self, role, view, origin="its own", **token):
        """The answer. Every approval that these tests ask for goes through here, also one that must be refused."""
        name = self.views[view][1]
        if name not in self.approvable:
            raise Stopped("there is no way back from an approval of this export yet")
        self.unanswered.append(name)
        answer = self[role].post(f"/views/{view}/approve", origin=origin, **token, reason=self.reason)
        if answer.status == 303:
            self._approved().add(name)
        if answer.status < 500:
            # The page says this only when it knows what the records have.
            self.unanswered.remove(name)
        return answer

    def approve(self, whose, export):
        """The approval by the reviewer of this export, with the hashes that this reviewer saw. From here on its requester may get these files, and nobody else."""
        report, airlock, name, role = self.test.report, self.test.airlock, self.airlock.id_of(export), self.reviewer_of(export.person)
        view, page = self.open(role, export)
        files, on_record = page.files(), airlock.outputs_on_record(export)
        if not report.check(f"the reviewer sees each file whole, with the hash of what is on record: {whose}",
                            files and [(file, content, digest) for _, file, content, digest in files] == [(file, content, sha256(content)) for file, content in sorted(on_record.items())], len(files), len(on_record)):  # fmt: skip
            raise Stopped("so nothing is approved")
        token = self.token(role)
        self.may_be_approved(export)
        answer = self.ask_to_approve(role, view, token=token)
        decisions, window = airlock.decisions_of(name), airlock.window_of(name)
        if any(verdict == "approve" for _, _, verdict, *_ in decisions):
            self._approved().add(name)
        if not report.check(f"the approval is on record once, with the view, the reviewer and the reason: {whose}",
                            (answer.status, answer.location) == (303, f"/views/{view}") and decisions == [(view, self.names[role], "approve", None, self.reason)] and window, answer.status, len(decisions)):  # fmt: skip
            raise Stopped("the approval is not what was asked for")
        self.digests[name] = {number: digest for number, _, _, digest in files}
        person = next(each for each in ROLES if self.names[each] == export.person)
        self.releases[name] = Release(person, {number: (file, content) for number, file, content, _ in files}, window.until, float("inf"))
        self.read_windows()

    def withdraw(self, export):
        """By a rejection, in a new view. After it no approval can come any more, also none that is on its way."""
        role, name = self.reviewer_of(export.person), self.airlock.id_of(export)
        view, _ = self.open(role, export)
        answer = self[role].post(f"/views/{view}/reject", token=self.token(role), word="ask-the-reviewer", reason=self.reason)
        is_approved, state = self.airlock.standing(name)
        if answer.status != 303 or is_approved or name in self._approved() and state != "withdrawn":
            raise Stopped(f"the {role} could not withdraw an approval of these tests", answer.status)
        self.releases.pop(name, None)

    def withdraw_all(self):
        """The way back, when these tests end early. After a finding, or after the last look at the logs, no login is sent any more."""
        if self.ended or self.test.report.stops:
            raise Stopped("no login may be sent any more")
        problems = []
        for export in self.outstanding():
            # One that cannot be withdrawn keeps nobody from the others.
            try:
                self.withdraw(export)
            except live_check.Unsafe:
                raise
            except Exception as error:  # noqa: BLE001
                problems.append(live_airlock.described(error))
        if problems:
            raise Stopped("; ".join(problems))

    def check_approval(self):
        """What leaves here is what `psql` in a session asked for, before test 17 ended that session. The download is in `check_release`, because until the next full hour the export does not exist for its requester."""
        test, export = self.test, self.kept["counts"]
        state = test.goes_into_review("a program of psql that counts by year goes into review", export)
        if state["state"] != "in review":
            raise Stopped("so nothing is approved")
        self.approve("the counts by year", export)
        if self.keeps_one:
            # Nobody downloads this one: a test of the airlock's records needs an approval that nobody used.
            self.approve("the program with constants", self.kept["constants"])
            self.kept["approved"] = self.kept["constants"]

    def check_release(self):
        """Test 1, and test 12 on the same export."""
        test, report, airlock, export = self.test, self.test.report, self.test.airlock, self.kept["counts"]
        name, other, requester, reviewer, sibling = airlock.id_of(export), airlock.id_of(self.kept["constants"]), self["requester"], self["reviewer"], f"https://{self.hub}"
        if not report.check("a backup of the records is on record that began in the last 6 hours", airlock.backups_since(), safe.Plain("without one no file is delivered. See docs/tre-airlock.md, Operating"), lacks=True):
            raise Stopped("so there is no download to look at")
        self.read_windows()
        release, path = self.releases[name], f"/exports/{name}"
        [(number, (file, content))] = release.files.items()
        page = Document(self.looked_at("requester", path)[0][path].text)
        report.check("the page of the export has each file with its number, name and size, and the end of the downloads",
                     page.tables.get("Files", [])[1:] == [[str(number), file, str(len(content)), "Download"]] and f"Downloads end {release.until}." in page.sections.get("Files", ""))  # fmt: skip
        token, token2 = self.tokens["requester"], self.token("reviewer")

        def refused(what, status, answer):
            found = airlock.deliveries_of(name), airlock.deliveries_of(other)
            report.check(f"refused, and no delivery is on record: {what}", answer.status == status and found == before, answer.status, *map(len, found))

        before = airlock.deliveries_of(name), airlock.deliveries_of(other)
        refused("the page of an approved export, for the reviewer who approved it", 404, reviewer.get(path))
        refused("its download, for that reviewer", 404, reviewer.post(f"{path}/files/{number}", token=token2))
        refused("a download without the page's Origin", 403, requester.post(f"{path}/files/{number}", origin=None, token=token))
        refused("a download that a page on another host of the domain asks for", 403, requester.post(f"{path}/files/{number}", origin=sibling, token=token))
        refused("a download without the form token", 403, requester.post(f"{path}/files/{number}"))
        refused("a download with the form token of another login", 403, requester.post(f"{path}/files/{number}", token=token2))
        refused("a download by a link", 404, requester.get(f"{path}/files/{number}"))
        refused("a file that the export does not have", 404, requester.post(f"{path}/files/{number + 1}", token=token))
        refused("a file of somebody else", 404, requester.post(f"/exports/{other}/files/1", token=token))
        refused("a file of an export that does not exist", 404, requester.post(f"/exports/{uuid.uuid4()}/files/1", token=token))

        answer = requester.post(f"{path}/files/{number}", token=token)
        report.check("the file that arrives has the hash that the reviewer saw", answer.status == 200 and sha256(answer.body) == self.digests[name][number], answer.status, len(answer.body))
        given = dict((key.lower(), value) for key, _, value in (line.partition(": ") for line in answer.headers.splitlines()))
        report.check("it comes with the name on record, and no browser shows, guesses or keeps it", disposition_of(file) in answer.headers.splitlines() and given.items() >= OF_A_FILE.items())
        found = airlock.deliveries_of(name)
        report.check("its delivery is on record, once, and the export is released", found == [number] and airlock.state(export)["state"] == "released", len(found))
        self.look()

        # A withdrawal needs no backup, and is not kept from working by one that is missing.
        test.disrupts()
        if airlock.suspends_backup():
            raise Stopped("the backup is suspended already, and not by these tests")
        marker = f"tre-live-check-{self.sign}"
        test.undo.add("backup", lambda: airlock.resume_backup(marker), lambda: not airlock.suspends_backup(), live_airlock.BACKUP_BY_HAND, at_least_once=True)
        airlock.suspend_backup(marker)
        self.withdraw(export)
        answer, found = requester.post(f"{path}/files/{number}", token=token), airlock.deliveries_of(name)
        report.check("after a rejection of the approved export the next download fails, while the backup is suspended", answer.status == 404 and found == [number] and airlock.suspends_backup(), answer.status, len(found))
        test.undone("backup")
        page = Document(self.looked_at("requester", path)[0][path].text)
        report.check("its page has no file any more", "Files" not in page.sections and not page.forms())
        self.look()
        if self.outstanding() != ([self.kept["approved"]] if self.keeps_one else []):
            raise Stopped("an approval of these tests is left that is not the one that is kept")
        self.saw(RELEASED)
        report.check(LOOKS, True)
        report.check(TOLD, True)

    def saw(self, situations):
        """Each of these comes from the records alone. So one that is missing says nothing about the page, and one that needs a certain hour is missing when that ended too early."""
        by_the_hour = [what for what, wanted in situations.items() if wanted in OF_ONE_HOUR and wanted not in self.situations]
        for what, wanted in situations.items():
            if what in by_the_hour:
                self.test.report.leave_unseen(f"and they saw that {what}", ANOTHER_HOUR)
            else:
                self.test.report.check(f"and they saw that {what}", wanted in self.situations, safe.Plain("nothing of these tests was in that state at a look"), lacks=True)
        if by_the_hour:
            self.test.report.remind(f"{ANOTHER_HOUR}. Not shown for that reason: {'; '.join(by_the_hour)}")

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
        self.test.until("the page does not know the login of the second reviewer any more", lambda: self.list_of("reviewer2").status == 302, SYNC, 5)
        way = urlsplit(self.list_of("reviewer2").location or "")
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
        self.look()
        self.wait_for_the_next_hour()
        self.look()
        self.saw(SITUATIONS)
