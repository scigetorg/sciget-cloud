"""The page of the airlock: a requester sees their exports and downloads what was approved, and a reviewer reads a bundle and decides.

    browser -> Ingress -> page -> hub (who is this?) and the airlock's database

One process, in the stock hub image. Contract: docs/tre-airlock.md, "Identity" and "The page". The
login is that of the hub, with the classes of tre_gate.py. Every request asks the hub about the token
again. The page writes through the functions of records.sql only, and no GET writes. A file is sent when
its delivery is on record, and never before.

What the table of the contract does not have is 404, whatever it is: also another method, and a body
that is too large. The log has method, path and status. A line of a library is reduced to its place, because its text
can have a query, a header or an answer of the hub.
"""

import asyncio
import concurrent.futures
import contextlib
import hashlib
import hmac
import itertools
import json
import logging
import os
import pathlib
import re
import signal
import sys
from urllib.parse import parse_qsl

import airlock_html as html
import tre_gate
from airlock_store import Refused, Store, Unknown, Waits
from tornado import web
from tornado.httpserver import HTTPServer
from tornado.httputil import url_concat
from tornado.iostream import StreamClosedError

HERE = pathlib.Path(__file__).resolve().parent
CONFIG = pathlib.Path("/etc/airlock-web/config.json")
PORT = 8080
# Checked here too, because the chart cannot see Secrets the operator created.
STRONG = r"[!-~]{32,}"
KEYS = ("JUPYTERHUB_API_TOKEN", "AIRLOCK_WEB_PASSWORD")
SCOPE = "access:services!service=tre-airlock"

WATCH_SECONDS = 5
MAX_HEADERS = 16 * 1024
MAX_FORM = 16 * 1024
# What is larger is answered before any of it is read.
MAX_BODY = 4 * MAX_FORM
FORM = re.compile("application/x-www-form-urlencoded(; *charset=utf-8)?", re.IGNORECASE)
# Requests that render or wait for the database at the same time.
WORKERS = 4

UUID = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
HEALTH = "/healthz"
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    # With no-referrer, a browser sends "Origin: null" with the page's own forms.
    "Referrer-Policy": "same-origin",
}

log = logging.getLogger("airlock-web")


# --- the login


class PageAuth(tre_gate.GateAuth):
    """The login of the gate, on a host of its own: no other host can set a cookie with this prefix."""

    cookie_host_prefix_enabled = True


class Unfit(web.HTTPError):
    """A form of which nothing is taken. `why` is what the page says of it."""

    def __init__(self, why):
        super().__init__(404)
        self.why = why


class Page(tre_gate.Quiet):
    """What every answer has, and what the log gets of it."""

    def initialize(self):
        # By its type tornado reads a body before prepare(), puts what it finds beside the arguments of the query, and answers 400 itself.
        self.content_type = ",".join(self.request.headers.get_list("Content-Type"))
        self.request.headers.pop("Content-Type", None)

    def set_default_headers(self):
        self.clear_header("Server")
        for name, value in HEADERS.items():
            self.set_header(name, value)

    def _request_summary(self):
        # ascii: a path is what anybody sent.
        return f"{self.request.method} {ascii(self.request.path)[1:-1]}"

    def log_exception(self, kind, error, trace):
        if not isinstance(error, web.HTTPError):
            log.error("request failed: %s error=%s", self._request_summary(), kind.__name__)

    def send_error(self, status_code=500, **kwargs):
        # tornado has 405 for a method that it does not know, before it asks a handler, and for one that a handler does not have.
        super().send_error(404 if status_code == 405 else status_code, **kwargs)

    def write_error(self, status_code, **kwargs):
        error = kwargs.get("exc_info", (None, None))[1]
        self.finish(html.page(f"{status_code} {self._reason}", None, error.why if isinstance(error, Unfit) else ""))


class NotFound(Page):
    def prepare(self):
        raise web.HTTPError(404)


@web.stream_request_body
class Unread(Page):
    """Answers when the headers are there. Then tornado closes the connection, and reads no body."""

    def prepare(self):
        # A length that is there as well does not count.
        raise Unfit(html.NO_LENGTH if "Transfer-Encoding" in self.request.headers else html.TOO_LARGE)

    def data_received(self, chunk):
        """Nothing gets here."""


class Health(Page):
    def get(self):
        self.set_status(204)


class Style(Page):
    def get(self):
        self.set_header("Content-Type", "text/css; charset=utf-8")
        self.finish(self.settings["site"].style)


class Callback(Page, tre_gate.Callback):
    """The end of a login. It takes a state that this process gave to this browser, and only once."""

    hub_auth_class = PageAuth

    async def get(self):
        # The class of the hub would take an argument from there too, and before one of the query.
        if self.request.body:
            raise web.HTTPError(403)
        states, codes = self.get_query_arguments("state", strip=False), self.get_query_arguments("code", strip=False)
        if len(states) != 1 or len(codes) != 1:
            raise web.HTTPError(403)
        cookie = self.get_secure_cookie(self.hub_auth.get_state_cookie_name(states[0]))
        # The class of the hub leads to "/" when the state is gone and somebody is logged in.
        if cookie != states[0].encode() or states[0] not in self.hub_auth._oauth_states:
            raise web.HTTPError(403)
        await tre_gate.Callback.get(self)


class LoggedIn(Page):
    """A route for a person whom the hub knows at this moment."""

    # {name of a form's field} besides the token. A route without a form has None.
    fields = None
    reviewers_only = False
    person = is_reviewer = form = None

    # The order is that of the contract: whether somebody forged the request comes first, and only then what is in the form.

    @property
    def site(self):
        return self.settings["site"]

    async def ask_hub(self, token):
        """Who has this token, without a cache. The hub's answer, or None if it does not know the token."""
        try:
            return await PageAuth.instance().user_for_token(token, use_cache=False, sync=False)
        except Exception as error:
            log.error("the hub did not say who this is: %s error=%s", self._request_summary(), type(error).__name__)
            raise web.HTTPError(503) from None

    async def prepare(self):
        method = self.request.method
        if method != ("GET" if self.fields is None else "POST"):
            raise web.HTTPError(404)
        if method == "POST" and self.request.headers.get_list("Origin") != [self.site.origin]:
            raise web.HTTPError(403)
        token = PageAuth.instance().get_token(self)
        user = await self.ask_hub(token) if token else None
        if user is None:
            if method == "GET" and self.request.headers.get("Sec-Fetch-Mode", "navigate") == "navigate":
                self.log_in()
                return
            raise web.HTTPError(403)
        if user.get("kind") != "user" or user["name"] not in self.site.allowed_users or not PageAuth.instance().check_scopes({SCOPE}, user):
            raise web.HTTPError(403)
        self.person, self.is_reviewer = user["name"], user["name"] in self.site.reviewers
        self.form_token = hmac.new(self.site.form_key, token.encode(), hashlib.sha256).hexdigest()
        if self.reviewers_only and not self.is_reviewer:
            raise web.HTTPError(404)
        if method == "POST":
            self.form = self.read_form()
        elif self.request.body:
            raise web.HTTPError(400)

    def log_in(self):
        """To the hub, and then back to this path. It is a GET of the table, and goes without its query."""
        auth = PageAuth.instance()
        self.redirect(url_concat(auth.login_url, {"state": auth.set_state_cookie(self, next_url=self.request.path)}))

    def read_form(self):
        """The fields of the one form in the body: first its token, once, and then each expected one once and no other."""
        pairs = []
        if FORM.fullmatch(self.content_type):
            # What cannot be read has no token.
            with contextlib.suppress(ValueError):
                pairs = parse_qsl(self.request.body.decode("ascii"), keep_blank_values=True, strict_parsing=True, errors="strict")
        tokens = [value for name, value in pairs if name == "token"]
        if len(tokens) != 1 or not hmac.compare_digest(tokens[0].encode(), self.form_token.encode()):
            raise web.HTTPError(403)
        if len(self.request.body) > MAX_FORM:
            raise Unfit(html.TOO_LARGE)
        if self.request.query or sorted(name for name, _ in pairs) != sorted({"token", *self.fields}):
            raise web.HTTPError(400)
        return dict(pairs)

    async def work(self, function, *values):
        """In a thread: it renders, and it waits for the database."""
        try:
            return await asyncio.get_running_loop().run_in_executor(self.site.executor, function, *values)
        except Unknown as error:
            log.error("no answer of the database: %s error=%s", self._request_summary(), type(error.__cause__).__name__)
            raise web.HTTPError(503) from None

    def answer(self, title, body, status=200):
        self.set_status(status)
        self.finish(html.page(title, self.person, body))


# --- the routes


class Start(LoggedIn):
    def get(self):
        self.redirect("/exports")


class Exports(LoggedIn):
    async def get(self):
        self.answer("Exports", await self.work(self.lists))

    def lists(self):
        body = f"<section><h2>Your exports</h2>{html.own_exports(self.site.store.own_exports(self.person))}</section>"
        if self.is_reviewer:
            others, backup = self.site.store.for_review(self.person)
            body += f"<section><h2>For review</h2>{html.last_backup(backup)}{html.review_list(others, self.form_token)}</section>"
        return body


class Export(LoggedIn):
    async def get(self, export):
        for own in await self.work(self.site.store.own_exports, self.person):
            if own.id == export:
                self.answer("Export", html.own_export(own, self.form_token))
                return
        raise web.HTTPError(404)


class Download(LoggedIn):
    fields = frozenset()

    async def post(self, export, number):
        try:
            found = await self.work(self.deliver, export, int(number))
        except Waits:
            self.answer("Not yet", "<p>This download has to wait for a new backup of the records. Nothing was sent. Try it again later.</p>", 503)
            return
        except Refused:
            self.answer("No download", "<p>The records did not give out this file. An operator has to look at them.</p>", 409)
            return
        except web.HTTPError:
            # The delivery may be on record. Nobody can tell which one it was, so another request makes another one.
            self.answer("No answer", "<p>The database did not answer, so no file was sent."
                        f' <a href="/exports/{export}">Go back</a> and download it again.</p>', 503)  # fmt: skip
            return
        if found is None:
            raise web.HTTPError(404)
        name, content = found
        self.set_header("Content-Type", "application/octet-stream")
        self.set_header("Content-Disposition", f'attachment; filename="{name}"')
        self.finish(content)

    def deliver(self, export, number):
        """(name, bytes) with the delivery on record, or None if there is no such file for this person."""
        # First, so that the request has the cutoff of its beginning, also when the records wait for a lock.
        if not self.is_there(export, number):
            return None
        try:
            return self.site.store.deliver(export, self.person, number)
        except Refused:
            # Withdrawn meanwhile, or its window ended.
            if not self.is_there(export, number):
                return None
            raise

    def is_there(self, export, number):
        return any(own.id == export and any(each.number == number for each in own.files) for own in self.site.store.own_exports(self.person))


class Review(LoggedIn):
    fields = frozenset()
    reviewers_only = True

    async def post(self, export):
        try:
            view = await self.work(self.open, export)
        except Refused:
            self.answer("No view", "<p>The records did not open a view. An operator has to look at them.</p>", 409)
            return
        if view is None:
            raise web.HTTPError(404)
        self.redirect(f"/views/{view}", status=303)

    def open(self, export):
        bundle = self.site.store.bundle(export, self.person)
        if bundle is None:
            return None
        return self.site.store.open_view(export, self.person, self.site.page_sha256(html.reviewed(bundle)))


class OfView(LoggedIn):
    """What is shown is rendered again each time, and has to have the hash with which the view was opened.

    It is rendered twice, and never held as a whole: once for its hash, before anything is sent, and
    then for the browser, which gets the next part when it has taken the last one.
    """

    reviewers_only = True

    async def load(self, view):
        """What the store has of it, or None if this version of the page shows something else. Then this has answered."""
        found, page_sha256 = await self.work(self.render_view, view)
        if found.view.page_sha256 == page_sha256:
            return found
        self.answer("Open it again", "<p>This view was opened with another version of the page.</p>"
                    + html.form(f"/reviews/{found.view.export}", self.form_token, "Open a new view"), 409)  # fmt: skip
        return None

    def render_view(self, view):
        found = self.site.store.shown(view, self.person)
        if found is None:
            raise web.HTTPError(404)
        return found, self.site.page_sha256(html.reviewed(found.bundle))

    async def show(self, found, notice="", status=200):
        body = itertools.chain(
            [f'<p class="notice"><strong>{notice}</strong></p>' if notice else "", html.standing_of(found.standing, found.earlier, self.form_token)],
            html.reviewed(found.bundle), [html.decision_form(found.view.id, found.standing, self.form_token)])  # fmt: skip
        parts = html.gathered(html.page_parts("Review", self.person, body))
        self.set_status(status)
        # A browser that went away needs no answer.
        with contextlib.suppress(StreamClosedError):
            while part := await self.work(next, parts, None):
                self.write(part)
                await self.flush()


class ShowView(OfView):
    async def get(self, view):
        if found := await self.load(view):
            await self.show(found)


class Decide(OfView):
    """A decision, once for each view."""

    verdict = None

    async def post(self, view):
        if not (found := await self.load(view)):
            return
        # A browser sends each line break as two characters.
        reason = self.form["reason"].replace("\r\n", "\n").strip()
        if "word" in self.fields and self.form["word"] not in html.REJECTIONS or len(reason) not in html.REASON_LENGTH or "\0" in reason:
            await self.show(found, f"Nothing was decided. {'Choose a word, and give' if 'word' in self.fields else 'Give'} a reason of"
                            f" {html.REASON_LENGTH[0]} to {html.REASON_LENGTH[-1]} characters.", 400)  # fmt: skip
            return
        try:
            notice = await self.work(self.decide, found.view, reason)
        except web.HTTPError:
            self.answer("No answer", "<p>The database did not answer. Whether your decision is on record shows when you"
                        f' <a href="/views/{view}">load the view again</a>.</p>', 503)  # fmt: skip
            return
        if notice is None:
            self.redirect(f"/views/{view}", status=303)
        elif found := await self.load(view):
            await self.show(found, notice, 409)

    def decide(self, view, reason):
        """None once the decision is on record, or why it is not."""
        try:
            self.record(view, reason)
        except Refused:
            return "The records refused this decision. Below is where the export stands now."
        except Unknown:
            log.warning("no reply to a decision, looking for it: %s", self._request_summary())
            if not self.site.store.is_decided(view, self.person, self.verdict):
                return "The database did not take this decision. Below is where the export stands now."
        return None

    def record(self, view, reason):
        raise NotImplementedError


class Approve(Decide):
    fields = frozenset({"reason"})
    verdict = "approve"

    def record(self, view, reason):
        self.site.store.approve(view, self.person, reason)


class Reject(Decide):
    fields = frozenset({"word", "reason"})
    verdict = "reject"

    def record(self, view, reason):
        self.site.store.reject(view, self.person, self.form["word"], reason)


# Regular expressions, each for a whole path.
ROUTES = (
    (HEALTH, Health),
    (r"/style\.css", Style),
    ("/oauth_callback", Callback),
    ("/", Start),
    ("/exports", Exports),
    (f"/exports/({UUID})", Export),
    (f"/exports/({UUID})/files/([1-9]|10)", Download),
    (f"/reviews/({UUID})", Review),
    (f"/views/({UUID})", ShowView),
    (f"/views/({UUID})/approve", Approve),
    (f"/views/({UUID})/reject", Reject),
)


# --- the process


def digest_of(files):
    """One hash for {name: bytes}, whatever their order."""
    parts = (hashlib.sha256(part).digest() for name in sorted(files) for part in (name.encode(), files[name]))
    return hashlib.sha256(b"".join(parts)).digest()


class Site:
    """What the process has from its files and its configuration, and the keys that end with it."""

    def __init__(self, settings, store, directory=HERE):
        self.origin = f"https://{settings['domain']}"
        self.allowed_users = frozenset(settings["allowedUsers"])
        self.reviewers = frozenset(settings["reviewers"]) & self.allowed_users
        self.store = store
        self.executor = concurrent.futures.ThreadPoolExecutor(WORKERS)
        self.style = (directory / "airlock_style.css").read_bytes()
        self.program_sha256 = digest_of({path.name: path.read_bytes() for path in directory.glob("*.py")})
        self.form_key = os.urandom(32)

    def page_sha256(self, reviewed):
        """What a view records of the page: its program, its style sheet and the reviewed part, which comes in parts."""
        digest = hashlib.sha256(self.program_sha256 + hashlib.sha256(self.style).digest())
        for part in html.gathered(reviewed):
            digest.update(part.encode())
        return digest.digest()


def log_request(handler):
    if handler.request.path != HEALTH:
        log.info("request answered: %s status=%s", handler._request_summary(), handler.get_status())


def is_unfit(headers):
    """Whether a request says that its body is too large, or does not say how large it is. A browser gives the length of each form.

    Without either header there is no body, and the routes judge that as any other form.
    """
    if "Transfer-Encoding" in headers:
        return True
    length = re.match("0*([0-9]*)", headers.get("Content-Length", ""))[1]
    # Python reads no number of thousands of digits.
    return len(length) > 9 or int(length or 0) > MAX_BODY


class App(web.Application):
    def find_handler(self, request, **kwargs):
        """The last place before tornado judges the length of the body, which it answers without the headers of this page."""
        if is_unfit(request.headers):
            return self.get_handler_delegate(request, Unread)
        return super().find_handler(request, **kwargs)


def make_app(site):
    return App(
        [(route, handler) for route, handler in ROUTES],
        default_handler_class=NotFound,
        log_function=log_request,
        # New at every start: a restart sends everyone through the login again.
        cookie_secret=os.urandom(32),
        xsrf_cookie_kwargs={"secure": True, "samesite": "Lax"},
        site=site,
    )


def make_server(app):
    # The protocol is the configured one. Without xheaders, no header changes it.
    return HTTPServer(app, protocol="https", max_header_size=MAX_HEADERS, max_body_size=MAX_BODY)


class Reduced(logging.Formatter):
    """The page's own lines as they are, and of any other its place and the type of its error."""

    def format(self, record):
        when = self.formatTime(record)
        if record.name == log.name:
            return f"{when} {record.levelname} {record.getMessage()}"
        kind = record.exc_info[0].__name__ if record.exc_info and record.exc_info[0] else "no error"
        return f"{when} {record.levelname} {record.name} {record.module}:{record.lineno} {kind}"


def read_keys(environ):
    wrong = [name for name in KEYS if not re.fullmatch(STRONG, environ.get(name, ""))]
    if wrong:
        raise SystemExit(
            f"keys that are missing, too short, or contain a space or line break: {', '.join(wrong)}. See docs/tre-airlock.md")
    return {name: environ[name] for name in KEYS}


async def serve(loaded, keys):
    PageAuth.instance()
    settings = json.loads(loaded)
    make_server(make_app(Site(settings, Store(settings["records"], keys["AIRLOCK_WEB_PASSWORD"])))).listen(PORT)
    log.info("the page listens")
    while CONFIG.read_bytes() == loaded:
        await asyncio.sleep(WATCH_SECONDS)
    # Kubernetes starts it again, with the lists of now.
    log.info("the configuration changed, starting again")


def main():
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(Reduced())
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    # Process 1 gets no default action for a signal.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit())
    asyncio.run(serve(CONFIG.read_bytes(), read_keys(os.environ)))


if __name__ == "__main__":
    main()
