"""The gate: the only way into the TRE from outside.

    browser -> Ingress -> gate -> hub proxy -> hub           /hub/...
                                            -> session pod   /user/<name>/...

It forwards /hub/ as it is. Under /user/<name>/ it serves only the hub user
<name>, after a hub OAuth login of its own, and removes every credential before
forwarding, so a session pod never receives one.

Runs in the stock hub image. Environment:

  TRE_GATE_UPSTREAM            the hub proxy, such as http://proxy-public
  TRE_GATE_ORIGIN              what the browser shows, such as https://tre.example.org
  TRE_GATE_PORT                default 8080
  JUPYTERHUB_API_TOKEN         as for any JupyterHub service
  JUPYTERHUB_API_URL
  JUPYTERHUB_CLIENT_ID         service-tre-gate
  JUPYTERHUB_SERVICE_PREFIX    /services/tre-gate/
  JUPYTERHUB_OAUTH_CALLBACK_URL  /services/tre-gate/oauth_callback

The hub registers it as a service with this oauth_client_id and
oauth_redirect_uri, `oauth_no_confirm`, and
`oauth_client_allowed_scopes: ["access:servers!user"]`. The role of the
researchers needs `access:services!service=tre-gate`.

A login ends when the hub no longer knows its token: after a logout, or when an
admin removes the user or the token. The gate notices within CACHE_SECONDS for
a page or file, and within RECHECK_SECONDS plus RECHECK_TIMEOUT for an open
stream. It also closes a stream when the check fails for any other reason.

The page of a session comes from the gateway image and runs in the hub's
origin. Its policy keeps its requests to its own session, but does not isolate
it from the hub: a page can always open another page of its origin. That image
is trusted; the `desktop` container cannot change what it serves.
"""
import asyncio
import base64
import hashlib
import os
import re
import sys
from urllib.parse import quote, urlsplit

from jupyterhub.services.auth import HubOAuth, HubOAuthCallbackHandler, HubOAuthenticated
from tornado import httputil, ioloop, web
from tornado.httpclient import HTTPClientError, HTTPRequest
from tornado.httpserver import HTTPServer
from tornado.log import app_log, enable_pretty_logging
from tornado.routing import PathMatches
from tornado.simple_httpclient import SimpleAsyncHTTPClient
from tornado.websocket import WebSocketClosedError, WebSocketError, WebSocketHandler, websocket_connect

HEALTH = "/tre-gate/healthz"
MAX_HEADERS = 16 * 1024
MAX_BODY = 1024 * 1024
MAX_CLIENT_MESSAGE = 1024 * 1024
MAX_FRAME = 64 * 1024 * 1024
CACHE_SECONDS = 10  # 0 would mean forever.
# Together the longest that a stream outlives its login.
RECHECK_SECONDS = 50
RECHECK_TIMEOUT = 10
MAX_ANSWER_TIME = 24 * 3600  # the hub's spawn progress is one long answer

# Characters a path may contain as they are. In a user name, others appear
# percent-encoded; below it, and in /hub/, see clean_path().
SEGMENT = r"[A-Za-z0-9._~@!$&'()*+,=:-]"
SESSION_PATH = re.compile(rf"/user/((?:{SEGMENT}|%[0-9A-F]{{2}})+)(?:/{SEGMENT}+)*/?")

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
    "te", "trailer", "transfer-encoding", "upgrade", "expect",
}
# What a client claims about the way here. The gate says it itself.
FORWARDING = re.compile(r"forwarded|x-forwarded-.*|x-scheme|x-real-ip|x-original-.*|x-client-ip|host", re.I)
# The only headers a session pod gets from the browser, and the browser from it.
TO_SESSION = ("Accept", "Accept-Encoding", "Accept-Language", "User-Agent")
FROM_SESSION = ("Content-Type", "Content-Encoding", "Content-Length", "Location")
# What the Selkies page consists of, and plain text for errors.
SESSION_TYPES = re.compile(
    r"(text/(html|javascript|css|plain)|application/json|font/woff2"
    r"|image/(png|svg\+xml|x-icon|vnd\.microsoft\.icon))(; *charset=utf-8)?", re.I)

# The inline scripts of the Selkies 2.2.1 page. images/tre-desktop/test checks
# that the page still runs under the policy.
INLINE_SCRIPTS = (
    '!function(){var e=new URL(document.URL);(e.username||e.password)&&'
    '(e.username="",e.password="",location.replace(e.href))}()',
    "window.__SELKIES_DEFER_INITIALIZATION=!0",
)


def clean_path(path):
    """Whether every server on the way reads this path the same way."""
    return (
        path.startswith("/")
        and "//" not in path
        and "\\" not in path
        and not re.search(r"%(?:2[ef]|5c|25|[01][0-9a-f]|7f)", path, re.I)
        and not any(segment in (".", "..") for segment in path.split("/"))
    )


def session_owner(path):
    """The <name> of /user/<name>/..., still percent-encoded; None when malformed."""
    match = SESSION_PATH.fullmatch(path) if clean_path(path) else None
    return match and match[1]


def public_origin(text):
    """TRE_GATE_ORIGIN, checked: https://HOST[:PORT] and nothing else."""
    if not re.fullmatch(r"https://[a-z0-9.-]+(:[0-9]+)?", text or ""):
        raise SystemExit("TRE_GATE_ORIGIN must be https://HOST[:PORT], in lower case")
    return text.removesuffix(":443")


def allowed_redirect(location, owner):
    """A session may redirect within itself, and the hub proxy to the hub."""
    # One slash, then no character that a browser drops or reads as a slash.
    if not re.fullmatch(r"/(?!/)[!-\[\]-~]*", location):
        return False
    parts = urlsplit(location)
    if parts.geturl() != location or not clean_path(parts.path):
        return False
    return parts.path.startswith("/hub/") or (
        session_owner(parts.path) == owner and not parts.query and not parts.fragment)


def content_security_policy(origin, owner):
    """Limits the page to its own session's files and stream, not the hub's API."""
    here = f"{origin}/user/{owner}/"
    hashes = " ".join(
        "'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'"
        for s in INLINE_SCRIPTS)
    return "; ".join((
        "default-src 'none'",
        f"script-src {here} 'wasm-unsafe-eval' {hashes}",
        f"worker-src {here} blob: data:",
        # https: does not cover wss:.
        f"connect-src {here} wss{here.removeprefix('https')}",
        f"img-src {here} blob: data:",
        f"style-src {here} 'unsafe-inline'",
        f"font-src {here}",
        f"media-src {here} blob:",
        f"manifest-src {here}",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ))


class GateAuth(HubOAuth):
    """The gate's own login cookie, valid for the whole site, is the only credential."""

    cookie_path = "/"
    cache_max_age = CACHE_SECONDS
    # Gone when the browser closes; without expires_days, tornado says 30 days.
    cookie_options = {"secure": True, "samesite": "Lax", "expires_days": None}

    def get_token(self, handler, in_cookie=True):
        # Not from a header or the URL, unlike the base class.
        return self._get_token_cookie(handler) if in_cookie else ""


class Quiet(web.RequestHandler):
    """Never writes a query string to the log or an error page: they carry login codes."""

    def _request_summary(self):
        return f"{self.request.method} {self.request.path} ({self.request.remote_ip})"

    def log_exception(self, kind, error, trace):
        if isinstance(error, web.HTTPError):
            if error.log_message:
                app_log.warning("%s: %s", self._request_summary(), error.log_message)
        else:
            app_log.error("Failed %s", self._request_summary(), exc_info=(kind, error, trace))

    def compute_etag(self):
        return None

    def write_error(self, status_code, **kwargs):
        self.finish(f"{status_code} {self._reason}\n")


class Forward(Quiet):
    """Passes a request to the hub proxy and streams the answer back."""

    def request_headers(self):
        raise NotImplementedError

    def answer_headers(self, headers):
        raise NotImplementedError

    def upstream_uri(self):
        raise NotImplementedError

    def acceptable(self, headers):
        return True

    def way_here(self):
        """The forwarding headers for upstream, from configuration and not from the request."""
        host = urlsplit(self.settings["origin"])
        return {"Host": host.netloc, "X-Forwarded-Proto": "https", "X-Forwarded-Host": host.netloc,
                "X-Forwarded-Port": str(host.port or 443), "X-Forwarded-For": self.request.remote_ip}

    async def forward(self):
        lines = []
        refused = False

        def begin():
            nonlocal refused
            start = httputil.parse_response_start_line(lines[0].strip())
            headers = httputil.HTTPHeaders.parse("".join(lines[1:]))
            lines.clear()
            if not self.acceptable(headers):
                refused = True
                return
            self.set_status(start.code, start.reason or None)
            self.answer_headers(headers)

        async def stream(chunk):
            if lines:
                begin()
            if refused:
                return
            self.write(chunk)
            await self.flush()

        def header(line):
            if line.startswith("HTTP/"):
                lines.clear()
            lines.append(line)

        body = self.request.body
        request = HTTPRequest(
            self.settings["upstream"] + self.upstream_uri(), method=self.request.method,
            headers=self.request_headers(), body=body or None, allow_nonstandard_methods=True,
            follow_redirects=False, decompress_response=False, header_callback=header,
            streaming_callback=stream, connect_timeout=10, request_timeout=MAX_ANSWER_TIME)
        try:
            await self.settings["http"].fetch(request, raise_error=False)
        except (HTTPClientError, OSError) as e:  # StreamClosedError is an OSError.
            if self._headers_written:
                # A cut connection, so that half an answer does not look whole.
                self.request.connection.close()
                return
            raise web.HTTPError(502, "%s", e) from e
        if lines:
            begin()
        if refused:
            raise web.HTTPError(502, "refused the answer's headers")
        self.finish()


class Hub(Forward):
    """/hub/...: unchanged, cookies included, apart from the forwarding headers."""

    async def prepare(self):
        if not clean_path(self.request.path):
            raise web.HTTPError(404)
        await self.forward()

    def upstream_uri(self):
        return self.request.uri

    def request_headers(self):
        named = {v.strip().lower() for v in self.request.headers.get("Connection", "").split(",")}
        headers = httputil.HTTPHeaders()
        for name, value in self.request.headers.get_all():
            if name.lower() not in HOP_BY_HOP | named and not FORWARDING.fullmatch(name):
                headers.add(name, value)
        headers.update(self.way_here())
        return headers

    def answer_headers(self, headers):
        self.clear_header("Server")
        self.clear_header("Content-Type")
        for name, value in headers.get_all():
            if name.lower() not in HOP_BY_HOP:
                self.add_header(name, value)


class OwnerOnly(HubOAuthenticated, Quiet):
    """/user/<name>/...: only for the hub user <name>, checked before anything is forwarded."""

    hub_auth_class = GateAuth

    def set_default_headers(self):
        self.clear_header("Server")
        self.set_header("Cache-Control", "no-store")
        self.set_header("Content-Security-Policy", content_security_policy(
            self.settings["origin"], session_owner(self.request.path) or "-"))
        self.set_header("Cross-Origin-Opener-Policy", "same-origin")
        self.set_header("Cross-Origin-Resource-Policy", "same-origin")
        self.set_header("Permissions-Policy", "camera=(), microphone=(), display-capture=(), "
                        "clipboard-read=(), clipboard-write=()")
        self.set_header("Referrer-Policy", "no-referrer")
        self.set_header("X-Content-Type-Options", "nosniff")

    def check_xsrf_cookie(self):
        # JupyterHub asks for an XSRF token with script and style requests,
        # which the page does not send. Nothing here changes on GET, the only
        # method served, no answer is readable from another origin, and the
        # WebSocket has its own Origin check.
        pass

    async def user(self, fresh):
        """The logged-in hub user or None. `fresh` asks the hub, whatever the cache says."""
        token = self.hub_auth.get_token(self)
        if fresh:
            # Whatever the answer, no page is served on an older one.
            self.hub_auth.cache.clear()
        return await self.hub_auth.user_for_token(token, use_cache=not fresh, sync=False) if token else None

    def owns(self, user):
        name = user["name"]
        # JupyterHub escapes names in URLs this way. Comparing the escaped
        # form leaves no second spelling of a name.
        return user.get("kind") == "user" and quote(name, safe="@~") == session_owner(self.request.path) \
            and bool(self.hub_auth.check_scopes({f"access:servers!server={name}/"}, user))

    async def prepare(self):
        if session_owner(self.request.path) is None:
            raise web.HTTPError(403)
        if self.request.method not in ("GET", "HEAD"):
            raise web.HTTPError(405)
        if self.request.body or "Transfer-Encoding" in self.request.headers:
            raise web.HTTPError(400, "a request body")
        upgrade = "Upgrade" in self.request.headers
        user = await self.user(fresh=upgrade)
        if user is None:
            if self.request.headers.get("Sec-Fetch-Mode", "navigate") == "navigate" and not upgrade:
                self.redirect(self.get_login_url())
                return
            raise web.HTTPError(403)
        if not self.owns(user):
            app_log.warning("Refused %s %r at %s", user.get("kind"), user["name"], self.request.path)
            raise web.HTTPError(403)
        await self.serve()

    def session_headers(self):
        given = self.request.headers
        return httputil.HTTPHeaders({n: given[n] for n in TO_SESSION if n in given},
                                    Host=urlsplit(self.settings["origin"]).netloc)


class Session(OwnerOnly, Forward):
    async def serve(self):
        if self.request.path == f"/user/{session_owner(self.request.path)}":
            # The page finds its files and its stream from the slash form.
            self.redirect(self.request.path + "/")
            return
        await self.forward()

    def upstream_uri(self):
        # Without the query: Selkies needs none, and it can carry a token.
        return self.request.path

    def request_headers(self):
        return self.session_headers()

    def acceptable(self, headers):
        types = headers.get_list("Content-Type")
        return len(types) <= 1 and all(SESSION_TYPES.fullmatch(t) for t in types) and all(
            allowed_redirect(value, session_owner(self.request.path)) for value in headers.get_list("Location"))

    def answer_headers(self, headers):
        self.clear_header("Content-Type")
        for name in FROM_SESSION:
            if name in headers:
                self.set_header(name, headers[name])


class SessionSocket(OwnerOnly, WebSocketHandler):
    upstream = None
    rechecks = None
    revoked = False

    def check_origin(self, origin):
        return True  # prepare() did: tornado compares with the Host header, and lets a missing Origin pass.

    async def prepare(self):
        if self.request.headers.get_list("Origin") != [self.settings["origin"]]:
            raise web.HTTPError(403)
        if self.request.method != "GET":
            raise web.HTTPError(405)
        await super().prepare()

    async def serve(self):
        url = "ws" + self.settings["upstream"].removeprefix("http") + self.request.path
        try:
            self.upstream = await websocket_connect(
                HTTPRequest(url, headers=self.session_headers(), follow_redirects=False,
                            connect_timeout=10),
                max_message_size=MAX_FRAME)
        except (HTTPClientError, WebSocketError, OSError) as e:
            app_log.warning("No stream at %s: %s", self.request.path, e)
            raise web.HTTPError(502) from e

    def open(self):
        self.set_nodelay(True)
        ioloop.IOLoop.current().spawn_callback(self.pump)
        self.rechecks = asyncio.create_task(self.recheck())

    async def recheck(self):
        """Returns only by ending the stream: its login no longer holds, or the check failed in any way."""
        try:
            while True:
                await asyncio.sleep(RECHECK_SECONDS)
                async with asyncio.timeout(RECHECK_TIMEOUT):
                    user = await self.user(fresh=True)
                if user is None or not self.owns(user):
                    app_log.warning("Ended the stream at %s: the login no longer holds", self.request.path)
                    return
        except Exception:
            app_log.exception("Ended the stream at %s: the login could not be checked", self.request.path)
        finally:
            self.revoked = True
            try:
                self.upstream.close()
            finally:
                self.close()

    async def pump(self):
        try:
            while (message := await self.upstream.read_message()) is not None and not self.revoked:
                await self.write_message(message, binary=isinstance(message, bytes))
        except WebSocketClosedError:
            pass
        # Without the reason: it is text from the session.
        self.close(self.upstream.close_code)

    async def on_message(self, message):
        if self.revoked:
            return
        try:
            await self.upstream.write_message(message, binary=isinstance(message, bytes))
        except WebSocketClosedError:
            self.close()

    def on_connection_close(self):
        super().on_connection_close()
        if self.upstream is not None:
            self.upstream.close()

    def on_close(self):
        self.rechecks.cancel()
        self.upstream.close()

    def on_finish(self):
        # tornado calls this after the handshake too, with status 101.
        if self.upstream is not None and self.get_status() != 101:
            self.upstream.close()


class Callback(HubOAuthCallbackHandler, Quiet):
    hub_auth_class = GateAuth


class Health(Quiet):
    def get(self):
        self.set_status(204)


class NotFound(Quiet):
    def prepare(self):
        raise web.HTTPError(404)


class WebSocketTo(PathMatches):
    def match(self, request):
        if request.headers.get("Upgrade", "").lower() == "websocket":
            return super().match(request)
        return None


def log_request(handler):
    if handler.request.path != HEALTH:
        app_log.info("%d %s", handler.get_status(), handler._request_summary())


def make_app(upstream, prefix, origin):
    return web.Application(
        [
            (HEALTH, Health),
            (re.escape(prefix) + "oauth_callback", Callback),
            (r"/hub(?:/.*)?", Hub),
            (WebSocketTo(r"/user/.*"), SessionSocket),
            (r"/user/.*", Session),
        ],
        default_handler_class=NotFound,
        log_function=log_request,
        # New at every start: a restart sends everyone through the login again.
        cookie_secret=os.urandom(32),
        xsrf_cookie_kwargs={"secure": True, "samesite": "Lax"},
        websocket_max_message_size=MAX_CLIENT_MESSAGE,
        websocket_ping_interval=30,
        upstream=upstream.rstrip("/"),
        origin=public_origin(origin),
        http=SimpleAsyncHTTPClient(force_instance=True, max_clients=1000, max_body_size=1 << 40),
    )


def make_server(app):
    # The protocol is the configured one. Without xheaders, no header changes it.
    return HTTPServer(app, protocol="https", max_header_size=MAX_HEADERS, max_body_size=MAX_BODY)


def main():
    enable_pretty_logging()
    upstream = os.environ["TRE_GATE_UPSTREAM"]
    if urlsplit(upstream).scheme != "http" or urlsplit(upstream).path not in ("", "/"):
        sys.exit("TRE_GATE_UPSTREAM must be http://HOST[:PORT]")
    server = make_server(make_app(
        upstream, os.environ["JUPYTERHUB_SERVICE_PREFIX"], os.environ.get("TRE_GATE_ORIGIN")))
    GateAuth.instance()
    port = int(os.environ.get("TRE_GATE_PORT") or 8080)
    server.listen(port)
    app_log.info("Forwarding port %d to %s", port, upstream)
    ioloop.IOLoop.current().start()


if __name__ == "__main__":
    main()
