"""The gate against a fake hub proxy that also answers as the hub's API."""
import asyncio
import json
import os
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

try:
    from jupyterhub.services.auth import HubOAuth
    from tornado import testing, web, websocket
    from tornado.httpclient import HTTPClientError, HTTPRequest
    from tornado.httpserver import HTTPServer
except ModuleNotFoundError as error:
    if os.environ.get("CI"):
        raise
    raise unittest.SkipTest(f"needs jupyterhub==5.5.5 ({error})") from error

sys.path.insert(0, str(Path(__file__).parents[1] / "files"))
import tre_gate

SERVERS = "access:servers!user="
ORIGIN = "https://tre.example.org"


def user(name, *scopes, admin=False, kind="user"):
    return {"kind": kind, "name": name, "admin": admin, "groups": [], "scopes": list(scopes)}


# What the hub answers for each access token.
USERS = {
    "alice": user("alice", SERVERS + "alice"),
    "bob": user("bob", SERVERS + "bob"),
    "mail": user("a+b@example.org", SERVERS + "a+b@example.org"),
    "noscope": user("alice", "read:users!user=alice"),
    "admin": user("root", "access:servers", admin=True),
    "robot": user("alice", "access:servers", kind="service"),
}


class FakeHubProxy:
    """Records what the gate forwards. Answers hub API calls apart from that."""

    def __init__(self):
        self.requests = []
        self.messages = []
        self.streams = 0
        self.answer = {}
        self.close_with = None
        self.revoked = set()
        self.hub_down = False
        self.hub_hangs = False
        self.hub_breaks = None
        self.release = asyncio.Event()
        outer = self

        class Echo(web.RequestHandler):
            async def prepare(self):
                outer.requests.append(self.request)
                self.set_status(outer.answer.get("status", 200))
                self.set_header("Set-Cookie", "from=upstream; Path=/")
                self.set_header("X-Internal", "1")
                for name, value in outer.answer.get("headers", {}).items():
                    if isinstance(value, list):
                        self.clear_header(name)
                        for item in value:
                            self.add_header(name, item)
                    else:
                        self.set_header(name, value)
                if outer.answer.get("stream"):
                    self.write("first")
                    await self.flush()
                    await outer.release.wait()
                self.finish(outer.answer.get("body", "upstream"))

        class Socket(websocket.WebSocketHandler):
            def open(self, *_):
                outer.requests.append(self.request)
                outer.streams += 1
                self.write_message(b"\x04video", binary=True)

            def on_message(self, message):
                outer.messages.append(message)
                if outer.close_with:
                    self.close(*outer.close_with)

            def on_close(self):
                outer.streams -= 1

        class User(web.RequestHandler):
            async def get(self):
                if outer.hub_hangs:
                    await outer.release.wait()
                if outer.hub_breaks == "cut":
                    self.request.connection.stream.close()
                    return
                if outer.hub_breaks == "text":
                    self.finish("not JSON")
                    return
                if outer.hub_down:
                    raise web.HTTPError(503)
                token = self.request.headers.get("Authorization", "").removeprefix("token ")
                found = USERS.get(token)
                if found is None or token in outer.revoked:
                    raise web.HTTPError(403)
                self.finish(found)

        class Token(web.RequestHandler):
            def check_xsrf_cookie(self):
                pass

            def post(self):
                self.finish({"access_token": self.get_body_argument("code")})

        self.app = web.Application([
            ("/api/user", User), ("/api/oauth2/token", Token),
            (r"/user/[^/]+/api/websockets", Socket),
            (".*", Echo)],
            log_function=lambda handler: None)


class GateTest(testing.AsyncHTTPTestCase):
    def get_app(self):
        self.upstream = FakeHubProxy()
        server = HTTPServer(self.upstream.app)
        sock, port = testing.bind_unused_port()
        server.add_socket(sock)
        HubOAuth.clear_instance()
        tre_gate.GateAuth.clear_instance()
        self.addCleanup(tre_gate.GateAuth.clear_instance)
        self.auth = tre_gate.GateAuth.instance(
            api_url=f"http://127.0.0.1:{port}/api", api_token="gate-secret", hub_prefix="/hub/",
            base_url="/services/tre-gate/", oauth_client_id="service-tre-gate",
            oauth_redirect_uri="/services/tre-gate/oauth_callback")
        return tre_gate.make_app(f"http://127.0.0.1:{port}/", "/services/tre-gate/", ORIGIN)

    def get_http_server(self):
        return tre_gate.make_server(self._app)

    def cookie(self, token):
        value = web.create_signed_value(
            self._app.settings["cookie_secret"], self.auth.cookie_name, token).decode()
        return f"{self.auth.cookie_name}={value}; jupyterhub-session-id=s; _xsrf=x"

    def get(self, path, token="alice", headers=None, **kwargs):
        headers = dict(headers or {})
        if token:
            headers["Cookie"] = self.cookie(token)
        return self.fetch(path, headers=headers, follow_redirects=False,
                          allow_nonstandard_methods=True, **kwargs)

    def raw_status(self, request):
        """Send bytes that an HTTP client library would normalise or refuse."""
        async def send():
            reader, writer = await asyncio.open_connection("127.0.0.1", self.get_http_port())
            writer.write(request)
            line = await reader.readline()
            writer.close()
            return int(line.split()[1]) if line else None
        return self.io_loop.run_sync(send)


class AccessTest(GateTest):
    def test_owner_is_served(self):
        reply = self.get("/user/alice/index.html")
        self.assertEqual((reply.code, reply.body), (200, b"upstream"))
        self.assertEqual(self.upstream.requests[0].uri, "/user/alice/index.html")

    def test_escaped_names_match_the_hub_spelling_only(self):
        self.assertEqual(self.get("/user/a%2Bb@example.org/", token="mail").code, 200)
        for other in ("/user/a+b@example.org/", "/user/a%2bb@example.org/", "/user/a%2Bb%40example.org/"):
            self.assertEqual(self.get(other, token="mail").code, 403, other)

    def test_a_visitor_logs_in_at_the_hub_and_comes_back(self):
        reply = self.get("/user/alice/", token=None)
        self.assertEqual(reply.code, 302)
        location = urlsplit(reply.headers["Location"])
        query = parse_qs(location.query)
        self.assertEqual(location.path, "/hub/api/oauth2/authorize")
        self.assertEqual(query["redirect_uri"], ["/services/tre-gate/oauth_callback"])
        state = reply.headers["Set-Cookie"]
        state_cookie = state.split(";")[0]

        callback = "/services/tre-gate/oauth_callback?code=alice&state="
        reply = self.fetch(callback + query["state"][0], headers={"Cookie": state_cookie},
                           follow_redirects=False)
        self.assertEqual((reply.code, reply.headers["Location"]), (302, "/user/alice/"))
        login = next(c for c in reply.headers.get_list("Set-Cookie")
                     if c.startswith("service-tre-gate=") and "expires" not in c.split("=", 1)[1][:3])
        for cookie in [c for c in reply.headers.get_list("Set-Cookie") if '=""' not in c] + [state]:
            self.assertIn("Secure", cookie)
            self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Path=/;", login + ";")
        self.assertIn("HttpOnly", login)
        self.assertNotRegex(login.lower(), "expires|max-age")
        reply = self.fetch("/user/alice/", headers={"Cookie": login.split(";")[0]})
        self.assertEqual(reply.body, b"upstream")
        self.assertEqual(self.fetch(callback + "forged", follow_redirects=False).code, 403)

    def test_a_visitor_gets_nothing_else(self):
        reply = self.get("/user/alice/a.js", token=None, headers={"Sec-Fetch-Mode": "cors"})
        self.assertEqual(reply.code, 403)
        self.assertEqual(self.upstream.requests, [])

    def test_everyone_but_the_owner_is_refused(self):
        for token in ("bob", "admin", "noscope", "robot"):
            self.assertEqual(self.get("/user/alice/", token=token).code, 403, token)
        self.assertEqual(self.upstream.requests, [])

    def test_only_the_gate_cookie_logs_in(self):
        for headers in ({"Authorization": "token alice"}, {"Authorization": "Bearer alice"},
                        {"Cookie": "service-tre-gate=alice"},
                        {"Cookie": "service-tre-gate=" + web.create_signed_value(
                            "guess", "service-tre-gate", "alice").decode()}):
            self.assertEqual(self.get("/user/alice/", token=None, headers=headers).code, 302, headers)
        self.assertEqual(self.get("/user/alice/?token=alice", token=None).code, 302)
        self.assertEqual(self.get("/user/alice/", token="unknown").code, 302)
        self.assertEqual(self.upstream.requests, [])

    def test_a_request_body_is_refused(self):
        self.assertEqual(self.get("/user/alice/", body="data").code, 400)
        chunked = (f"GET /user/alice/ HTTP/1.1\r\nHost: h\r\nCookie: {self.cookie('alice')}\r\n"
                   "Transfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n").encode()
        self.assertEqual(self.raw_status(chunked), 400)
        self.assertEqual(self.raw_status(chunked.replace(b"4\r\ndata\r\n0", b"0")), 400)
        self.assertEqual(self.upstream.requests, [])
        self.assertEqual(self.get("/user/alice/", headers={"Content-Length": "0"}).code, 200)

    def test_a_revoked_login_ends_with_the_cache(self):
        self.assertEqual(self.get("/user/alice/").code, 200)
        self.assertTrue(0 < self.auth.cache.max_age <= 15)
        self.upstream.revoked.add("alice")
        self.auth.cache.max_age = 0.05
        self.io_loop.run_sync(lambda: asyncio.sleep(0.1))
        self.assertEqual(self.get("/user/alice/").code, 302)
        self.assertEqual(len(self.upstream.requests), 1)

    def test_only_get_and_head(self):
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            self.assertEqual(self.get("/user/alice/api/upload", method=method).code, 405, method)
        self.assertEqual(self.get("/user/alice/", method="HEAD").code, 200)
        self.assertEqual([r.method for r in self.upstream.requests], ["HEAD"])


class PathTest(GateTest):
    def test_tricks_on_the_name_reach_nobody(self):
        for path in (
                "/user/bob/", "/user/Alice/", "/user/ALICE/", "/user/alice", "/user/", "/user/alice%2F",
                "/user/alice/../bob/", "/user/alice/..%2fbob/", "/user/alice/%2e%2e/bob/",
                "/user/alice/%2E%2E%2Fbob/", "/user/alice%2f..%2fbob/", "/user/bob%2f..%2falice/",
                "/user/alice/%252e%252e/bob/", "/user//bob/", "/user//alice/", "/user/alice//x",
                "/user/./alice/", "/user/alice/./x", "/user/%61lice/", "/user/alice%00/", "/user/alice%20/",
                "/user/alice;/", "/user/alice\\..\\bob/", "/user/alice/%5c..%5cbob/"):
            request = (f"GET {path} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n"
                       f"Cookie: {self.cookie('alice')}\r\n\r\n").encode()
            expected = 302 if path == "/user/alice" else 403
            self.assertEqual(self.raw_status(request), expected, path)
        self.assertEqual(self.upstream.requests, [])
        self.assertEqual(self.get("/user/alice?x=1").headers["Location"], "/user/alice/")
        self.assertEqual(self.get("/user/alice", token="bob").code, 403)

    def test_other_paths_do_not_exist(self):
        for path in ("/", "/hubble", "/HUB/", "/Hub/home", "/USER/alice/", "/services/other/",
                     "/services/tre-gate/", "/tre-gate/", "//hub/", "//user/alice/", "/hub/../user/bob/",
                     "/hub/%2e%2e/user/bob/", "/hub/..%2fuser/bob/", "/hub//x", "http://evil/user/alice/",
                     "http://evil/hub/", "*"):
            request = (f"GET {path} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n"
                       f"Cookie: {self.cookie('alice')}\r\n\r\n").encode()
            self.assertEqual(self.raw_status(request), 404, path)
        self.assertEqual(self.upstream.requests, [])

    def test_oversized_headers_are_refused(self):
        big = b"X-Big: " + b"a" * tre_gate.MAX_HEADERS + b"\r\n"
        for path in (b"/hub/", b"/user/alice/", b"/tre-gate/healthz"):
            status = self.raw_status(b"GET " + path + b" HTTP/1.1\r\nHost: h\r\n" + big + b"\r\n")
            self.assertIn(status, (None, 400, 431), path)
        self.assertEqual(self.upstream.requests, [])

    def test_health_is_open_and_empty(self):
        reply = self.get("/tre-gate/healthz", token=None)
        self.assertEqual((reply.code, reply.body), (204, b""))


class HeaderTest(GateTest):
    def test_the_session_gets_no_credential(self):
        self.get("/user/alice/?token=t&x=1", headers={
            "Authorization": "token abc", "X-XSRFToken": "x", "Proxy-Authorization": "p",
            "Referer": "http://h/?code=1", "X-Custom": "c", "Accept": "text/html"})
        sent, = self.upstream.requests
        self.assertEqual(sent.uri, "/user/alice/")
        self.assertEqual(sent.headers["Accept"], "text/html")
        self.assertLessEqual(set(sent.headers), {"Host", "Accept", "Accept-Encoding", "Accept-Language",
                                                 "User-Agent", "Connection"})

    def test_the_session_sets_no_cookie_and_no_policy(self):
        self.upstream.answer = {"headers": {"Content-Security-Policy": "default-src *",
                                            "Cache-Control": "public", "Content-Type": "text/css"}}
        headers = self.get("/user/alice/a.css").headers
        self.assertNotIn("Set-Cookie", headers)
        self.assertNotIn("X-Internal", headers)
        self.assertNotIn("Server", headers)
        self.assertEqual(headers["Content-Type"], "text/css")
        self.assertEqual(headers.get_list("Cache-Control"), ["no-store"])
        policy, = headers.get_list("Content-Security-Policy")
        self.assertIn("default-src 'none'", policy)
        here = "tre.example.org/user/alice/"
        self.assertIn(f"connect-src https://{here} wss://{here};", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertEqual({name: headers.get_list(name) for name in (
            "X-Content-Type-Options", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy",
            "Permissions-Policy", "Referrer-Policy")}, {
            "X-Content-Type-Options": ["nosniff"],
            "Cross-Origin-Opener-Policy": ["same-origin"],
            "Cross-Origin-Resource-Policy": ["same-origin"],
            "Permissions-Policy": ["camera=(), microphone=(), display-capture=(), clipboard-read=(), clipboard-write=()"],
            "Referrer-Policy": ["no-referrer"]})

    def test_refusals_carry_the_policy_too(self):
        headers = self.get("/user/alice/", token="bob").headers
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])

    def test_forwarding_headers_are_the_gates_own(self):
        claims = {"X-Scheme": "http", "Forwarded": "proto=http;host=evil", "X-Forwarded-Proto": "http",
                  "X-Forwarded-Host": "evil", "X-Forwarded-Port": "1", "X-Forwarded-For": "6.6.6.6",
                  "X-Real-Ip": "6.6.6.6", "X-Original-Uri": "/user/bob/", "Host": "evil"}
        self.assertEqual(self.get("/hub/", headers=claims).code, 200)
        sent = self.upstream.requests[0].headers
        self.assertEqual({n: sent.get_list(n) for n in claims if n in sent}, {
            "Host": ["tre.example.org"], "X-Forwarded-Proto": ["https"], "X-Forwarded-Host": ["tre.example.org"],
            "X-Forwarded-Port": ["443"], "X-Forwarded-For": ["127.0.0.1"]})
        reply = self.get("/user/alice/", headers=claims)
        self.assertIn("connect-src https://tre.example.org/user/alice/ wss://tre.example.org/user/alice/;",
                      reply.headers["Content-Security-Policy"])
        self.assertNotIn("evil", str(self.upstream.requests[1].headers))
        for cookie in self.get("/user/alice/", token=None, headers=claims).headers.get_list("Set-Cookie"):
            self.assertIn("Secure", cookie)

    def test_the_hub_gets_the_request_unchanged(self):
        reply = self.get("/hub/login?next=%2Fhub%2F", method="POST", body="username=a", headers={
            "Authorization": "token abc", "Connection": "close, X-Hop", "X-Hop": "1"})
        sent, = self.upstream.requests
        self.assertEqual((sent.method, sent.uri, sent.body), ("POST", "/hub/login?next=%2Fhub%2F", b"username=a"))
        self.assertEqual(sent.headers["Authorization"], "token abc")
        self.assertIn("jupyterhub-session-id=s", sent.headers["Cookie"])
        self.assertNotIn("X-Hop", sent.headers)
        self.assertEqual(reply.headers["Set-Cookie"], "from=upstream; Path=/")
        self.upstream.answer = {"status": 302, "headers": {"Location": "/hub/user/alice/"}}
        reply = self.get("/hub/")
        self.assertEqual((reply.code, reply.headers["Location"]), (302, "/hub/user/alice/"))
        self.assertEqual(len(self.upstream.requests), 2)

    def test_a_session_redirects_within_itself_or_to_the_hub_only(self):
        for location, code in {
                "/user/alice/x": 302, "/hub/user/alice/?next=%2F": 302, "/user/bob/": 502, "/": 502,
                "//evil.example/": 502, "https://evil.example/": 502, "https://tre.example.org/user/alice/": 502,
                "/hub/../user/bob/": 502, "/user/alice/../bob/": 502, "/user/alice/%2e%2e/bob/": 502,
                "/\\evil.example/": 502, "x": 502, "/user/alice/?data": 502, "/hubble": 502,
                "javascript:alert(1)": 502, "": 502, "///hub/home": 502, "////hub/home": 502, "//hub/home": 502,
                "/hub//x": 502, "/hub\\x": 502, "/\t/hub/home": 502, "/hub/\tx": 502, "/hub/x y": 502, "/hub/é": 502,
                "/hub/%09x": 502, "/hub/x?next=\\\\evil": 502, "/hub/x#": 502}.items():
            self.upstream.answer = {"status": 302, "headers": {"Location": location}, "body": "leak"}
            reply = self.get("/user/alice/")
            self.assertEqual(reply.code, code, location)
            if code == 502:
                self.assertNotIn("Location", reply.headers)
                self.assertNotIn(b"leak", reply.body)
            else:
                self.assertEqual(reply.headers["Location"], location)

    def test_a_session_serves_the_types_of_its_page_only(self):
        for kind, code in {
                "text/html": 200, "text/html; charset=UTF-8": 200, "text/javascript": 200, "text/css": 200,
                "text/plain; charset=utf-8": 200, "application/json; charset=utf-8": 200, "font/woff2": 200,
                "image/svg+xml": 200, "image/png": 200, "image/x-icon": 200, "image/vnd.microsoft.icon": 200,
                "application/octet-stream": 502, "application/pdf": 502, "text/html; charset=utf-7": 502,
                "text/html, application/pdf": 502, "text/xml": 502, "image/svg": 502, "": 502, "html": 502}.items():
            self.upstream.answer = {"headers": {"Content-Type": kind}, "body": "leak"}
            reply = self.get("/user/alice/x")
            self.assertEqual(reply.code, code, kind)
            self.assertEqual(b"leak" in reply.body, code == 200, kind)
        self.upstream.answer = {"headers": {"Content-Type": ["text/html", "text/html"]}, "body": "leak"}
        reply = self.get("/user/alice/x")
        self.assertEqual(reply.code, 502)
        self.assertNotIn(b"leak", reply.body)

    def test_query_strings_are_not_logged(self):
        with self.assertLogs("tornado", "INFO") as logs:
            self.get("/hub/x?code=SECRET1")
            self.get("/user/alice/?token=SECRET2")
            self.get("/user/bob/?token=SECRET2")
            # JupyterHub itself logs a state that did not match; that one opens nothing.
            self.get("/services/tre-gate/oauth_callback?code=SECRET3&state=wrong", token=None)
        self.assertNotIn("SECRET", "\n".join(logs.output))

    @testing.gen_test
    async def test_answers_are_streamed(self):
        self.upstream.answer = {"stream": True, "body": "last"}
        chunks = []

        def chunk(data):
            chunks.append(data)
            self.upstream.release.set()

        await asyncio.wait_for(self.http_client.fetch(
            self.get_url("/hub/api/users/alice/server/progress"), streaming_callback=chunk), 5)
        self.assertEqual(chunks, [b"first", b"last"])

    def test_a_missing_upstream_is_a_bad_gateway(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self._app.settings["upstream"] = f"http://127.0.0.1:{s.getsockname()[1]}"
        with self.assertLogs("tornado", "WARNING") as logs:
            self.assertEqual(self.get("/hub/?code=SECRET").code, 502)
        self.assertNotIn("SECRET", "\n".join(logs.output))

    def test_an_answer_cut_short_is_not_completed(self):
        self.upstream.answer = {"headers": {"Content-Length": "9"}, "stream": True}
        self.upstream.release.set()
        self.upstream.answer["body"] = ""

        async def fetch():
            reader, writer = await asyncio.open_connection("127.0.0.1", self.get_http_port())
            writer.write(b"GET /hub/ HTTP/1.1\r\nHost: h\r\n\r\n")
            answer = await asyncio.wait_for(reader.read(), 5)
            writer.close()
            return answer
        self.assertTrue(self.io_loop.run_sync(fetch).endswith(b"\r\n\r\nfirst"))


class WebSocketTest(GateTest):
    path = "/user/alice/api/websockets"

    async def connect(self, token="alice", origin="own", path=path, **headers):
        host = f"127.0.0.1:{self.get_http_port()}"
        if token:
            headers["Cookie"] = self.cookie(token)
        if origin:
            headers["Origin"] = ORIGIN if origin == "own" else origin
        return await websocket.websocket_connect(HTTPRequest(f"ws://{host}{path}", headers=headers))

    async def refused(self, **kwargs):
        with self.assertRaises(HTTPClientError) as caught:
            await self.connect(**kwargs)
        return caught.exception.code

    @testing.gen_test
    async def test_messages_pass_both_ways(self):
        connection = await self.connect(Authorization="token abc")
        self.assertEqual(await connection.read_message(), b"\x04video")
        await connection.write_message("kd,65")
        await connection.write_message(b"\x00", binary=True)
        while len(self.upstream.messages) < 2:
            await asyncio.sleep(0.01)
        self.assertEqual(self.upstream.messages, ["kd,65", b"\x00"])
        for name in ("Cookie", "Authorization", "Origin"):
            self.assertNotIn(name, self.upstream.requests[0].headers)
        connection.close()

    @testing.gen_test
    async def test_only_the_owner_connects(self):
        for token in (None, "bob", "admin", "noscope", "unknown"):
            self.assertEqual(await self.refused(token=token), 403, token)
        self.assertEqual(await self.refused(path="/user/bob/api/websockets"), 403)
        self.assertEqual(self.upstream.requests, [])

    @testing.gen_test
    async def test_only_from_its_own_origin(self):
        for origin in (None, "http://evil.example", "http://tre.example.org", ORIGIN + ":8443", "null",
                       f"http://127.0.0.1:{self.get_http_port()}"):
            self.assertEqual(await self.refused(origin=origin, **{"X-Forwarded-Proto": "http", "X-Scheme": "http"}),
                             403, origin)
        self.assertEqual(self.upstream.requests, [])

    @testing.gen_test
    async def test_a_revoked_login_opens_no_stream_even_when_cached(self):
        (await self.connect()).close()
        reply = await self.http_client.fetch(self.get_url("/user/alice/"), headers={"Cookie": self.cookie("alice")})
        self.assertEqual((reply.code, len(self.auth.cache)), (200, 1))
        self.upstream.revoked.add("alice")
        self.assertEqual(await self.refused(), 403)
        # Nor is a page served from the cache after that.
        reply = await self.http_client.fetch(self.get_url("/user/alice/"), headers={"Cookie": self.cookie("alice")},
                                             follow_redirects=False, raise_error=False)
        self.assertEqual(reply.code, 302)

    def test_only_get_upgrades(self):
        for method in ("HEAD", "POST"):
            self.assertEqual(self.raw_status((
                f"{method} {self.path} HTTP/1.1\r\nHost: h\r\nOrigin: {ORIGIN}\r\nCookie: {self.cookie('alice')}\r\n"
                "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Key: MDAwMDAwMDAwMDAwMDAwMA==\r\n\r\n").encode()), 405, method)
        self.assertEqual(self.upstream.streams, 0)
        self.assertEqual(self.upstream.requests, [])

    async def ends(self, change):
        with mock.patch.object(tre_gate, "RECHECK_SECONDS", 0.05), mock.patch.object(tre_gate, "RECHECK_TIMEOUT", 0.3):
            connection = await self.connect()
            self.assertEqual(await connection.read_message(), b"\x04video")
            await asyncio.sleep(0.2)
            await connection.write_message("kd,1")
            while not self.upstream.messages:
                await asyncio.sleep(0.01)
            change()
            self.assertIsNone(await asyncio.wait_for(connection.read_message(), 2))
            while self.upstream.streams:  # The session's side ends too.
                await asyncio.sleep(0.01)

    @testing.gen_test
    async def test_upstream_close_reason_is_stripped(self):
        self.upstream.close_with = (1008, "secret upstream reason")
        connection = await self.connect()
        self.assertEqual(await connection.read_message(), b"\x04video")
        await connection.write_message("kd,65")
        self.assertIsNone(await asyncio.wait_for(connection.read_message(), 2))
        self.assertEqual((connection.close_code, connection.close_reason or ""), (1008, ""))

    @testing.gen_test
    async def test_an_open_stream_ends_when_login_cannot_be_confirmed(self):
        self.assertLessEqual(tre_gate.RECHECK_SECONDS + tre_gate.RECHECK_TIMEOUT, 60)
        for name, change in (
            ("revoked", lambda: self.upstream.revoked.add("alice")),
            ("scope", lambda: USERS.update(alice=USERS["noscope"])),
            ("hub_down", lambda: setattr(self.upstream, "hub_down", True)),
            ("hub_hangs", lambda: setattr(self.upstream, "hub_hangs", True)),
            ("cut", lambda: setattr(self.upstream, "hub_breaks", "cut")),
            ("text", lambda: setattr(self.upstream, "hub_breaks", "text")),
        ):
            with self.subTest(name), mock.patch.dict(USERS):
                self.upstream.messages.clear()
                try:
                    await self.ends(change)
                finally:
                    self.upstream.revoked.clear()
                    self.upstream.hub_down = False
                    if self.upstream.hub_hangs:
                        self.upstream.release.set()
                        self.upstream.hub_hangs = False
                        self.upstream.release = asyncio.Event()
                    self.upstream.hub_breaks = None

    @testing.gen_test
    async def test_an_open_stream_ends_on_recheck_failure(self):
        for model in ({"kind": "user"}, {**USERS["alice"], "name": None}, {**USERS["alice"], "scopes": None}, {"x": 1}):
            with mock.patch.dict(USERS), self.subTest(model=model), self.assertLogs("tornado", "WARNING") as logs:
                self.upstream.messages.clear()
                await self.ends(lambda: USERS.update(alice=model))
                self.assertIn("Ended the stream at", "\n".join(logs.output))

        class Unforeseen(BaseException):
            pass

        with self.subTest("base_exception"), mock.patch.object(
                tre_gate.OwnerOnly, "owns", autospec=True, side_effect=tre_gate.OwnerOnly.owns) as owns:
            self.upstream.messages.clear()
            await self.ends(lambda: setattr(owns, "side_effect", Unforeseen("x")))

        def cancel_rechecks():
            [task] = [t for t in asyncio.all_tasks() if t.get_coro().cr_code is tre_gate.SessionSocket.recheck.__code__]
            task.cancel()

        with self.subTest("cancelled"):
            self.upstream.messages.clear()
            await self.ends(cancel_rechecks)

    @testing.gen_test
    async def test_other_paths_take_no_websocket(self):
        self.assertEqual(await self.refused(path="/services/x/"), 404)
        self.assertEqual(await self.refused(path="/user/alice/no-stream"), 502)


class OriginTest(unittest.TestCase):
    def test_no_start_without_a_public_https_origin(self):
        for origin in (None, "", "tre.example.org", "http://tre.example.org", ORIGIN + "/", ORIGIN + "/x",
                       "https://a b", "https://TRE.example.org", "https://u@tre.example.org", ORIGIN + "\n"):
            with self.assertRaises(SystemExit, msg=origin) as stop:
                tre_gate.make_app("http://proxy", "/services/tre-gate/", origin)
            self.assertIn("TRE_GATE_ORIGIN", str(stop.exception))
        self.assertEqual(tre_gate.public_origin(ORIGIN + ":443"), ORIGIN)
        self.assertEqual(tre_gate.public_origin(ORIGIN + ":8443"), ORIGIN + ":8443")


if __name__ == "__main__":
    unittest.main()
