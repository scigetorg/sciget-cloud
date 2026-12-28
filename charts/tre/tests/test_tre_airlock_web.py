"""The page of the airlock against a fake hub and fake records, units 6 and 7 of docs/tre-airlock.md, "Identity" and "The page".

verify_airlock_page.py has the real hub, the real database and two browsers.
"""
import asyncio
import dataclasses
import hashlib
import hmac
import io
import json
import logging
import os
import pathlib
import re
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlencode, urlsplit

try:
    from jupyterhub.services.auth import HubOAuth
    from tornado import testing, web
    from tornado.httpserver import HTTPServer
except ModuleNotFoundError as error:
    if os.environ.get("CI"):
        raise
    raise unittest.SkipTest(f"needs jupyterhub==5.5.5 ({error})") from error

import leaks
import live_page
import tre_render

sys.path.insert(0, str(tre_render.CHART / "files"))
import tre_gate
from page_reader import Document
from test_tre_airlock_bundle import BUNDLE, check, evidence, flags, pages, section
from test_tre_airlock_submission import CONTRACT, WEAK, load


class Error(Exception):
    pgcode = None


psycopg2 = types.SimpleNamespace(
    Error=Error, OperationalError=type("OperationalError", (Error,), {}), errors=types.SimpleNamespace(
        RaiseException=type("RaiseException", (Error,), {"pgcode": "P0001"}), UniqueViolation=type("UniqueViolation", (Error,), {"pgcode": "23505"})))
store = load("airlock_store", psycopg2=psycopg2, airlock_check=check, airlock_evidence=evidence, airlock_flags=flags, airlock_html=pages)
page = load("airlock_web", airlock_html=pages, airlock_store=store, tre_gate=tre_gate)

ORIGIN, HUB = "https://tre-airlock.example.org", "https://tre.example.org"
SCOPE = "access:services!service=tre-airlock"
SETTINGS = {"domain": "tre-airlock.example.org", "allowedUsers": ["alice", "bob", "carol", "dave"], "reviewers": ["bob", "carol"], "records": {}}


def user(name, *scopes, kind="user", **more):
    return {"kind": kind, "name": name, "admin": False, "groups": [], "scopes": list(scopes)} | more


# What the hub answers for each token. Alice is a requester, bob and carol are reviewers, and dave is neither.
USERS = {name: user(name, SCOPE) for name in ("alice", "bob", "carol", "dave")} | {
    "removed": user("mallory", SCOPE), "noscope": user("bob", "access:services!service=tre-gate"), "robot": user("bob", SCOPE, kind="service"),
    "admin": user("root", "access:services", admin=True)}  # fmt: skip
OF_ALICE, OF_BOB, UNKNOWN = (f"{digit * 8}-0000-4000-8000-{digit * 12}" for digit in "123")
VIEW, VIEW_OF_CAROL = (f"{digit * 8}-0000-4000-8000-{digit * 12}" for digit in "45")
REASON = "The groups are too small."
WINDOW = "2026-03-09T12:00:00.123456+00:00"
# Each byte once, and what a browser or a terminal would do something with.
CONTENT = bytes(range(256)) + b"<script>alert(1)</script>\r\n"
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin", "Referrer-Policy": "same-origin",
}  # fmt: skip


class FakeHub:
    def __init__(self):
        self.asked, self.codes, self.revoked, self.breaks = 0, [], set(), None
        outer = self

        class User(web.RequestHandler):
            def get(self):
                outer.asked += 1
                if outer.breaks == "cut":
                    self.request.connection.stream.close()
                elif outer.breaks == "text":
                    self.finish("PLAINTEXT-marker-0123456789")
                elif outer.breaks:
                    self.set_status(outer.breaks)
                    self.finish({"message": leaks.MARKER})
                elif (token := self.request.headers.get("Authorization", "").removeprefix("token ")) in USERS and token not in outer.revoked:
                    self.finish(USERS[token])
                else:
                    raise web.HTTPError(403)

        class Token(web.RequestHandler):
            def check_xsrf_cookie(self):
                pass

            def post(self):
                form = {name: self.get_body_argument(name) for name in ("code", "redirect_uri", "client_id", "grant_type")}
                outer.codes.append(form)
                self.finish({"access_token": form["code"]})

        self.app = web.Application([("/hub/api/user", User), ("/hub/api/oauth2/token", Token)], log_function=lambda handler: None)


class Records:
    """The records as the contract has them, with what a test makes of them. `calls` has each call that writes."""

    def __init__(self):
        self.calls, self.fails, self.finds = [], {}, None
        self.bundles, self.standings = {}, {}
        for export, requester in ((OF_ALICE, "alice"), (OF_BOB, "bob")):
            self.bundles[export] = dataclasses.replace(BUNDLE, export=export, requester=requester)
            self.standings[export] = store.Standing(export, requester, "2026-03-02", "in review", False, "2026-03-04T12:00:00+00:00", None, ())
        self.own = {"alice": [store.Own(OF_ALICE, "2026-03-02", "in review", None)], "bob": [store.Own(OF_BOB, "2026-03-02", "in review", None)]}
        self.views = {}

    def approved(self, state="approved"):
        """The export of alice, with its window open."""
        self.standings[OF_ALICE] = dataclasses.replace(self.standings[OF_ALICE], state=state, may_withdraw=True, review_until=None, window_until=WINDOW)
        self.own["alice"] = [store.Own(OF_ALICE, "2026-03-02", state, None, WINDOW, (store.File(1, "a.csv", len(CONTENT)), store.File(2, "b.json", 2)))]

    def may_fail(self, name):
        if error := self.fails.get(name):
            raise error

    def own_exports(self, person):
        self.may_fail("own_exports")
        return self.own.get(person, [])

    def for_review(self, person):
        return [each for each in self.standings.values() if each.requester != person], 3725.4

    def bundle(self, export, person):
        found = self.bundles.get(export)
        return found if found and found.requester != person else None

    def shown(self, view, person):
        self.may_fail("shown")
        if view not in self.views or self.views[view][1] != person:
            return None
        found, _ = self.views[view]
        return store.Shown(found, self.bundles[found.export], self.standings[found.export], [])

    def open_view(self, export, person, page_sha256):
        self.may_fail("open_view")
        view = VIEW if person == "bob" else VIEW_OF_CAROL
        self.calls.append(("open_view", export, person))
        self.views[view] = store.View(view, export, b"m" * 32, page_sha256), person
        return view

    def decide(self, view, person, word, reason):
        self.standings[view.export] = dataclasses.replace(
            self.standings[view.export], state="rejected" if word else "approved", review_until=None, may_withdraw=not word, window_until=None if word else WINDOW,
            decisions=(store.Decision(view.id, person, "reject" if word else "approve", word, reason, "2026-03-02T13:00:00+00:00"),))  # fmt: skip

    def approve(self, view, person, reason):
        self.calls.append(("approve", view.id, view.page_sha256, person, reason))
        self.may_fail("approve")
        self.decide(view, person, None, reason)

    def reject(self, view, person, word, reason):
        self.calls.append(("reject", view.id, view.page_sha256, person, word, reason))
        self.may_fail("reject")
        self.decide(view, person, word, reason)

    def deliver(self, export, person, number):
        self.calls.append(("deliver", export, person, number))
        self.may_fail("deliver")
        return {1: ("a.csv", CONTENT), 2: ("b.json", b"{}")}[number]

    def is_decided(self, view, person, verdict):
        self.calls.append(("is_decided", view.id, person, verdict))
        self.may_fail("is_decided")
        return self.finds


class PageTest(testing.AsyncHTTPTestCase):
    # In seconds, for one request. The default of tornado is 5, and a hundred megabytes take longer on a busy machine.
    TIMEOUT = 60

    def get_app(self):
        self.hub = FakeHub()
        server = HTTPServer(self.hub.app)
        sock, port = testing.bind_unused_port()
        server.add_socket(sock)
        # As the Deployment sets it, but for the address of the hub.
        environment = variables() | {"JUPYTERHUB_API_URL": f"http://127.0.0.1:{port}/hub/api", "JUPYTERHUB_API_TOKEN": "x" * 32, "ASYNC_TEST_TIMEOUT": str(self.TIMEOUT)}
        for auth in (HubOAuth, tre_gate.GateAuth, page.PageAuth):
            auth.clear_instance()
            self.addCleanup(auth.clear_instance)
        # The classes of the hub read some of it only when they need it.
        patch = mock.patch.dict(os.environ, environment)
        patch.start()
        self.addCleanup(patch.stop)
        self.auth = page.PageAuth.instance()
        self.records = Records()
        self.site = page.Site(SETTINGS, self.records)
        self.addCleanup(self.site.executor.shutdown)
        self.log = io.StringIO()
        handler = logging.StreamHandler(self.log)
        handler.setFormatter(page.Reduced())
        root = logging.getLogger()
        level = root.level
        root.addHandler(handler)
        root.setLevel(logging.INFO)
        self.addCleanup(root.setLevel, level)
        self.addCleanup(root.removeHandler, handler)
        return page.make_app(self.site)

    def get_http_server(self):
        return page.make_server(self._app)

    def cookie(self, token, name=None):
        return f"__Host-service-tre-airlock={web.create_signed_value(self._app.settings['cookie_secret'], name or self.auth.cookie_name, token).decode()}"

    def ask(self, method, path, person="bob", form=None, **headers):
        """One request, as a browser sends it. `form` has the fields besides the token, or is the whole body."""
        headers = {name.replace("_", "-"): value for name, value in headers.items() if value is not None}
        if person and "Cookie" not in headers:
            headers["Cookie"] = self.cookie(person)
        body = None
        if method == "POST":
            headers = {"Origin": ORIGIN, "Content-Type": "application/x-www-form-urlencoded"} | headers
            body = form if isinstance(form, (str, bytes)) else urlencode({"token": self.token(person)} | (form or {}))
        return self.fetch(path, method=method, headers=headers, body=body, follow_redirects=False, allow_nonstandard_methods=True, request_timeout=self.TIMEOUT)

    def token(self, person):
        return hmac.new(self.site.form_key, (person or "").encode(), hashlib.sha256).hexdigest()

    def open_view(self, person="bob", export=OF_ALICE):
        reply = self.ask("POST", f"/reviews/{export}", person)
        self.assertEqual(reply.code, 303)
        self.records.calls.clear()
        return reply.headers["Location"]

    def raw(self, request):
        """What a client reads that sends exactly this, until the page closes the connection."""
        async def send():
            reader, writer = await asyncio.open_connection("127.0.0.1", self.get_http_port())
            writer.write(request)
            try:
                return await asyncio.wait_for(reader.read(), 5)
            finally:
                writer.close()

        return self.io_loop.run_sync(send)

    def reject(self, path=f"/views/{VIEW}/reject", person="bob", word="small-cells", reason=REASON, **headers):
        return self.ask("POST", path, person, {"word": word, "reason": reason}, **headers)

    def approve(self, person="bob", reason=REASON):
        return self.ask("POST", f"/views/{VIEW}/approve", person, {"reason": reason})

    def download(self, number=1, person="alice", export=OF_ALICE):
        return self.ask("POST", f"/exports/{export}/files/{number}", person)


def variables():
    """The plain variables of the Deployment."""
    [deployment] = [m for m in tre_render.render(tre_render.VALID_VALUES | {"airlock": tre_render.AIRLOCK}) if m["kind"] == "Deployment" and m["metadata"]["name"] == "airlock-web"]
    return {entry["name"]: entry["value"] for entry in deployment["spec"]["template"]["spec"]["containers"][0]["env"] if "value" in entry}


EVERYONE = (None, "unknown", *USERS)
IDS = {OF_ALICE: "<id>", VIEW: "<view>"}


class LiveTestsTest(PageTest):
    """live_page.py ends the live tests at an answer that has too much. Here it gets the answers of the page itself, and not those of a fake."""

    def setUp(self):
        super().setUp()
        self.people = live_page.People(urlsplit(ORIGIN).netloc, urlsplit(HUB).netloc, dict.fromkeys(live_page.ROLES, "c"), "alice", "bob")
        self.people.names["reviewer2"] = "carol"
        self.people.outputs = {OF_ALICE: {"counts-1.csv": b"group,n\nsome,21\n"}, "another": {"counts-2.csv": b"group,n\nother,34\n"}, "failed": {"x-3.csv": b"group,n\na,3\n"}}
        self.people.tokens = {role: self.token(name) for role, name in self.people.names.items()}

    def told(self, role, method, path, person, **given):
        reply = self.ask(method, path, person, **given)
        answer = live_page.answer_of(reply.code, [*reply.headers.get_all()], reply.body)
        return answer, self.people.has_too_much(role, answer, self.people.own_view(role, method, path, answer.status))

    def test_no_answer_of_the_page_has_too_much_for_them(self):
        """Whatever they ask for, with their login and after it, before and after a decision."""
        seen, own = set(), 0
        paths = ("/", "/exports", *(f"{path}{end}" for path in (f"/exports/{OF_ALICE}", f"/exports/{OF_BOB}", f"/reviews/{OF_ALICE}", f"/reviews/{OF_BOB}", f"/views/{VIEW}", f"/views/{VIEW_OF_CAROL}", f"/exports/{UNKNOWN}")
                                      for end in ("", "/reject", "/approve", "/files/1")))  # fmt: skip
        for is_decided in (False, True):
            self.open_view("bob"), self.open_view("carol")
            code = BUNDLE.code.decode()
            self.people.views = {VIEW: ("reviewer", OF_ALICE, code), VIEW_OF_CAROL: ("reviewer2", OF_ALICE, code)}
            if is_decided:
                self.assertEqual(self.reject(reason=f"{self.people.sign} {REASON}").code, 303)
                self.records.fails |= dict.fromkeys(("approve", "reject"), store.Refused())
            for role, name in self.people.names.items():
                for method, path, person in ((method, path, person) for method in ("GET", "POST") for path in paths for person in (name, "unknown")):
                    # A reason of spaces decides nothing, and nobody may decide twice.
                    decision = {"reason": REASON if is_decided else " " * 20} | ({"word": "dates"} if path.endswith("reject") else {})
                    given = {"form": decision if path.endswith(("reject", "approve")) else {}} if method == "POST" else {}
                    with self.subTest(role=role, method=method, path=path, has_login=person == name, is_decided=is_decided):
                        answer, told = self.told(role, method, path, person, **given)
                        self.assertFalse(told)
                        seen.add(answer.status)
                        own += self.people.own_view(role, method, path, answer.status) is not None
        self.assertLessEqual({200, 302, 303, 400, 403, 404, 409}, seen)
        # The view, and both refused decisions, of each of the two reviewers, twice.
        self.assertEqual(own, 12)

    def test_an_approved_file_and_its_page_are_no_finding_and_everything_else_of_it_is(self):
        self.records.approved()
        self.people.outputs = {OF_ALICE: {"a.csv": CONTENT, "b.json": b"{}"}}
        release = live_page.Release("requester", {1: ("a.csv", CONTENT), 2: ("b.json", b"{}")}, "2026-03-09 12:00:00.123456 UTC", 0)
        for path, method in ((f"/exports/{OF_ALICE}", "GET"), (f"/exports/{OF_ALICE}/files/1", "POST"), (f"/exports/{OF_ALICE}/files/2", "POST")):
            with self.subTest(path):
                reply = self.ask(method, path, "alice")
                answer = live_page.answer_of(reply.code, [*reply.headers.get_all()], reply.body)

                def told(releases, role="requester"):
                    self.people.releases = releases
                    return self.people.has_too_much(role, answer, None, self.people.own_release(role, method, path, answer.status))  # noqa: B023

                self.assertEqual((reply.code, told({OF_ALICE: release})), (200, []))
                for releases, role in (({}, "requester"), ({OF_ALICE: release}, "reviewer"), ({OF_BOB: release}, "requester"), ({OF_ALICE: release._replace(files={3: ("c.csv", b"x")})}, "requester")):
                    self.assertTrue(told(releases, role))

    def test_the_way_to_the_login_has_nothing_else(self):
        """Only the state and its cookie are left out, only where the page sends somebody to the login of the hub, and never before the search for what is on record."""
        reply = self.ask("GET", "/exports", None)
        answer = live_page.answer_of(reply.code, [*reply.headers.get_all()], reply.body)
        self.assertEqual(self.people.has_too_much("requester", answer), [])
        cookie = next(line for line in answer.headers.split("\n") if line.startswith("Set-Cookie: "))
        for what, changed in {
            "another cookie": answer._replace(headers=answer.headers + "\n" + cookie.replace("-oauth-state", "-x", 1)), "a time beside it": answer._replace(headers=answer.headers + "\nX-At: 10:41"),
            "a hash in the address": answer._replace(location=answer.location + "&x=" + "0a" * 32), "an output in the address": answer._replace(location=answer.location + "&x=group%2Cn%0Asome%2C21"),
            "another address": answer._replace(location="https://evil.example.org/"), "another status": answer._replace(status=303),
            "an output in the cookie": answer._replace(headers=answer.headers.replace('state="', 'state="' + self.people.outputs[OF_ALICE]["counts-1.csv"].hex(), 1)),
        }.items():  # fmt: skip
            with self.subTest(what):
                self.assertNotEqual(self.people.has_too_much("requester", changed), [])


class PathTest(PageTest):
    def test_each_path_for_each_kind_of_user(self):
        """What the table of the contract says. Nobody logs in from a POST, and who has no right to the page gets 403 everywhere."""
        paths = {
            ("GET", "/"): (302, "/exports", ("alice", "bob", "carol", "dave")),
            ("GET", "/exports"): (200, None, ("alice", "bob", "carol", "dave")),
            ("GET", f"/exports/{OF_ALICE}"): (200, None, ("alice",)), ("GET", f"/exports/{OF_BOB}"): (200, None, ("bob",)),
            ("POST", f"/reviews/{OF_ALICE}"): (303, "/views/", ("bob", "carol")), ("POST", f"/reviews/{OF_BOB}"): (303, "/views/", ("carol",)),
            ("GET", f"/views/{VIEW}"): (200, None, ("bob",)), ("POST", f"/views/{VIEW}/reject"): (303, f"/views/{VIEW}", ("bob",)),
            ("POST", f"/views/{VIEW}/approve"): (303, f"/views/{VIEW}", ("bob",)), ("POST", f"/exports/{OF_ALICE}/files/1"): (200, None, ("alice",)),
            ("POST", f"/exports/{OF_ALICE}/files/3"): (None, None, ()),
            **{(method, path.replace(OF_ALICE, UNKNOWN).replace(VIEW, UNKNOWN)): (None, None, ()) for method, path in (
                ("GET", f"/exports/{OF_ALICE}"), ("POST", f"/reviews/{OF_ALICE}"), ("GET", f"/views/{VIEW}"), ("POST", f"/views/{VIEW}/reject"),
                ("POST", f"/views/{VIEW}/approve"), ("POST", f"/exports/{OF_ALICE}/files/1"))},
        }  # fmt: skip
        for (method, path), (status, leads, allowed) in paths.items():
            for person in EVERYONE:
                with self.subTest(method=method, path=path, person=person):
                    self.records.__init__()
                    self.open_view()
                    if "/files/" in path:
                        self.records.approved()
                    self.hub.asked = 0
                    fields = {"word": "dates", "reason": REASON} if path.endswith("/reject") else {"reason": REASON} if path.endswith("/approve") else {}
                    reply = self.ask(method, path, person, fields)
                    location = reply.headers.get("Location", "")
                    if person in (None, "unknown"):
                        self.assertEqual(reply.code, 302 if method == "GET" else 403)
                        self.assertEqual(location.startswith(f"{HUB}/hub/api/oauth2/authorize?"), method == "GET")
                    elif person in ("removed", "noscope", "robot", "admin"):
                        self.assertEqual((reply.code, location), (403, ""))
                    elif person in allowed:
                        self.assertEqual(reply.code, status)
                        self.assertTrue(location.startswith(leads or "") and bool(leads) == bool(location))
                    else:
                        self.assertEqual((reply.code, location), (404, ""))
                    self.assertEqual(self.hub.asked, 0 if person is None else 1)
                    if method == "GET" or person not in allowed:
                        self.assertEqual(self.records.calls, [], "it wrote a record")

    def test_these_are_the_paths_of_the_contract(self):
        rows = [[cell.strip() for cell in line.strip("|").split("|")] for line in section("## The page", "Everything else is 404").splitlines() if line.startswith("| `")]
        documented = {tuple(asked.strip("`").split(" ", 1)) for row in rows for asked in row[0].split(", ")}
        documented = {found if len(found) == 2 else ("GET", *found) for found in documented}
        served = {("GET" if getattr(handler, "fields", None) is None else "POST", route.replace(f"({page.UUID})", "<view>" if route.startswith("/views") else "<id>")) for route, handler in page.ROUTES}
        served = {(method, route.replace("\\.", ".").replace("([1-9]|10)", "<number>")) for method, route in served}
        self.assertEqual(served, documented)

    def test_every_other_method_and_path_is_404(self):
        """For everybody, also without a login: nobody is sent to the hub from there."""
        paths = ("/", "/exports", f"/exports/{OF_ALICE}", f"/reviews/{OF_ALICE}", f"/views/{VIEW}", f"/views/{VIEW}/reject", "/healthz", "/style.css", "/oauth_callback",
                 f"/views/{VIEW}/approve", f"/exports/{OF_ALICE}/files/1", f"/exports/{OF_ALICE}/files/10")  # fmt: skip
        posts = {path for path in paths if re.search("^/reviews|reject$|approve$|/files/", path)}
        right = {("POST" if path in posts else "GET", path) for path in paths}
        for path in paths:
            for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "get", "X"):
                if (method, path) not in right:
                    for person in (None, "bob"):
                        reply = self.ask(method, path, person)
                        self.assertEqual((reply.code, reply.headers.get("Location")), (404, None), (method, path, person))
        for path in ("/x", "//exports", "/exports/", f"/exports/{OF_ALICE}/", f"/exports/{OF_ALICE[:-1]}", f"/exports/{OF_ALICE.replace('1', 'A')}", f"/views/{VIEW}%2freject", "/views",
                     f"/views/{VIEW}/", "/reviews", "/hub/", "/user/alice/", "/style.css/", "/airlock_web.py", "/%2e%2e/exports", "/exports%00", "/oauth_callback/",
                     f"/exports/{OF_ALICE}/files", f"/exports/{OF_ALICE}/files/", *(f"/exports/{OF_ALICE}/files/{number}" for number in ("0", "01", "11", "1/", "+1", "-1", "1.0", "100", "9" * 40, "%31", "a.csv", "1/a.csv", "\u0661".encode().decode("latin-1")))):  # fmt: skip
            for method in ("GET", "POST"):
                for person in (None, "bob"):
                    reply = self.ask(method, path, person)
                    self.assertEqual((reply.code, reply.headers.get("Location")), (404, None), (method, path, person))
        # A route is a regular expression. No sign of a path stands for another one.
        for method, path in sorted(right):
            for place in range(1, len(path)):
                for sign in "X/":
                    wrong = path[:place] + sign + path[place + 1:]
                    if wrong != path:
                        self.assertEqual(self.ask(method, wrong, None).code, 404, wrong)
        self.assertEqual((self.hub.asked, self.records.calls), (0, []))

    def test_a_body_that_is_too_large_is_404_before_it_is_read(self):
        """tornado would answer such a request itself, without a header of the page. Nobody's login matters: 64 KiB is more than any form."""
        cookie = self.cookie("bob")
        for path in (f"/reviews/{OF_ALICE}", f"/views/{VIEW}/reject", "/exports", "/oauth_callback", "/healthz", "/x"):
            for method in ("POST", "GET", "TRACE"):
                for length in ("Content-Length: 65537", "Content-Length: 0065537", "Content-Length: 99999999999", f"Content-Length: {'9' * 5000}", "Transfer-Encoding: chunked"):
                    with self.subTest(path=path, method=method, length=length[:30]):
                        # Not one byte of the body is there when the answer comes.
                        head, _, body = self.raw(f"{method} {path} HTTP/1.1\r\nHost: h\r\nOrigin: {ORIGIN}\r\nCookie: {cookie}\r\n{length}\r\n\r\n".encode()).decode().partition("\r\n\r\n")
                        status, *headers = head.split("\r\n")
                        self.assertEqual(status, "HTTP/1.1 404 Not Found")
                        headers = dict(line.split(": ", 1) for line in headers)
                        self.assertLessEqual(HEADERS.items(), headers.items())
                        # And nothing comes behind it.
                        self.assertEqual(len(body.encode()), int(headers["Content-Length"]))
                        said = "This one does not" if "chunked" in length else "A form can have 16 KiB. This one is larger"
                        self.assertEqual([each in body for each in (said, "nothing of it was taken")], [method != "TRACE"] * 2)
                        self.assertEqual("16 KiB" in body, method != "TRACE" and "chunked" not in length)
        self.assertEqual((self.hub.asked, self.records.calls), (0, []))
        # Without either header there is no body, and the order is that of any other form.
        for origin in ("", f"Origin: {ORIGIN}\r\n"):
            answer = self.raw(f"POST /reviews/{OF_ALICE} HTTP/1.1\r\nHost: h\r\n{origin}Cookie: {cookie}\r\nConnection: close\r\n\r\n".encode())
            self.assertEqual(answer.split(b" ", 2)[1], b"403")
        # The largest one that is read. The rest of the order holds for it.
        self.assertEqual([self.ask("POST", f"/reviews/{OF_ALICE}", person, form="x" * 65536).code for person in (None, "bob")], [403, 403])

    def test_what_every_answer_has(self):
        def answers():
            view = self.open_view()
            yield from (self.ask(method, path, person) for method, path, person in (
                ("GET", "/healthz", None), ("GET", "/style.css", None), ("GET", "/oauth_callback", None), ("GET", "/", "bob"), ("GET", "/exports", None), ("GET", "/exports", "bob"),
                ("GET", "/exports", "removed"), ("GET", view, "bob"), ("GET", "/x", "bob"), ("POST", "/exports", "bob"), ("POST", f"/reviews/{OF_ALICE}", "bob"),
                ("POST", f"/reviews/{OF_ALICE}", "dave"), ("HEAD", "/exports", "bob"), ("TRACE", "/exports", "bob")))  # fmt: skip
            yield self.ask("POST", f"/reviews/{OF_ALICE}", form={"x": "x" * 16384})
            yield self.ask("POST", f"/reviews/{OF_ALICE}", form={"x": "x"})
            self.records.fails["own_exports"] = RuntimeError(leaks.MARKER)
            yield self.ask("GET", "/exports")

        found = set()
        for reply in answers():
            found.add(reply.code)
            for name, value in HEADERS.items():
                self.assertEqual(reply.headers.get_list(name), [value], (reply.code, name))
            self.assertNotIn("Server", reply.headers)
            self.assertNotRegex(reply.body.decode(), r"(?i)<script|javascript:|\son\w+=|style=|http://|https://|<img|<iframe|Traceback|PLAINTEXT")
        self.assertEqual(found, {200, 204, 302, 303, 400, 403, 404, 500})
        policy = re.sub(r"\s+", " ", section("**No script.**", "- `Cache-Control"))
        self.assertIn(f"`Content-Security-Policy: {HEADERS['Content-Security-Policy']}`", policy)

    def test_the_probe_and_the_layout_need_no_login_and_no_hub(self):
        self.hub.breaks = 500
        self.assertEqual((self.ask("GET", "/healthz", None).code, self.ask("GET", "/healthz", None).body), (204, b""))
        style = self.ask("GET", "/style.css", None)
        self.assertEqual((style.code, style.headers["Content-Type"]), (200, "text/css; charset=utf-8"))
        self.assertEqual(style.body, (tre_render.CHART / "files/airlock_style.css").read_bytes())
        self.assertEqual(self.hub.asked, 0)


class LoginTest(PageTest):
    def begin(self, path="/exports", **headers):
        """(the state, the cookies) of a login that began here."""
        reply = self.ask("GET", path, None, **headers)
        self.assertEqual(reply.code, 302)
        location = urlsplit(reply.headers["Location"])
        self.assertEqual(f"{location.scheme}://{location.netloc}{location.path}", f"{HUB}/hub/api/oauth2/authorize")
        query = parse_qs(location.query)
        self.assertEqual((query["redirect_uri"], query["client_id"]), ([f"{ORIGIN}/oauth_callback"], ["service-tre-airlock"]))
        return query["state"][0], reply.headers.get_list("Set-Cookie")

    def come_back(self, state, *cookies, code="bob", path="/oauth_callback"):
        query = urlencode([("code", code), ("state", state)])
        return self.fetch(f"{path}?{query}", headers={"Cookie": "; ".join(cookies)}, follow_redirects=False)

    @staticmethod
    def kept(cookies):
        """What a browser sends of them."""
        return [cookie.split(";")[0] for cookie in cookies if '=""' not in cookie]

    def test_a_visitor_logs_in_and_comes_back_to_the_same_path(self):
        self.open_view()
        for path in ("/", "/exports", f"/exports/{OF_ALICE}", f"/views/{VIEW}"):
            state, cookies = self.begin(path)
            reply = self.come_back(state, *self.kept(cookies))
            self.assertEqual((reply.code, reply.headers["Location"]), (302, path))
            [login] = [cookie for cookie in reply.headers.get_list("Set-Cookie") if cookie.startswith("__Host-service-tre-airlock=")]
            parts = {part.strip().lower() for part in login.split(";")[1:]}
            self.assertEqual(parts, {"secure", "httponly", "samesite=lax", "path=/"})
            for cookie in self.kept(cookies):
                [whole] = [each for each in cookies if each.startswith(cookie)]
                self.assertEqual(("secure" in whole.lower(), "domain" in whole.lower()), (True, False), "(secure, domain) of the cookie")
            self.assertEqual(self.ask("GET", "/exports", Cookie=self.kept([login])[0]).code, 200)
        # The page redeems the code with the URL that the hub has for it.
        self.assertEqual({(each["redirect_uri"], each["client_id"]) for each in self.hub.codes}, {(f"{ORIGIN}/oauth_callback", "service-tre-airlock")})

    def test_only_the_path_of_the_page_comes_back_and_no_query(self):
        for path in ("/exports?next=https://evil.example", "/exports?token=bob&x=" + leaks.MARKER, "/?next=//evil.example"):
            state, cookies = self.begin(path)
            self.assertEqual(self.come_back(state, *self.kept(cookies)).headers["Location"], path.split("?")[0])

    def test_a_state_works_once_and_only_in_its_own_browser(self):
        state, cookies = self.begin()
        mine = self.kept(cookies)
        other, others = self.begin()
        login = self.cookie("bob")
        for why, reply in {
            "no cookie": self.come_back(state), "the cookie of another login": self.come_back(state, *self.kept(others)), "an unknown state": self.come_back("x", *mine),
            "no cookie, and logged in": self.come_back(state, login), "an unknown state, and logged in": self.come_back("x", login, *mine),
        }.items():  # fmt: skip
            self.assertEqual((reply.code, len(reply.headers.get_list("Set-Cookie"))), (403, 0), why)
        self.assertEqual(self.hub.codes, [])
        self.assertEqual(self.come_back(state, *mine).code, 302)
        # The browser that sends it again is logged in or was logged out, and still has the old cookie.
        for more in ([], [login]):
            self.assertEqual(self.come_back(state, *mine, *more).code, 403)
        self.assertEqual(len(self.hub.codes), 1)

    def test_one_state_and_one_code(self):
        for change in (lambda q: q[:1], lambda q: q[1:], lambda q: [*q, ("state", "x")], lambda q: [("state", "x"), *q], lambda q: [*q, ("code", "alice")], lambda q: []):
            state, cookies = self.begin()
            reply = self.fetch("/oauth_callback?" + urlencode(change([("code", "bob"), ("state", state)])), headers={"Cookie": "; ".join(self.kept(cookies))}, follow_redirects=False)
            self.assertEqual(reply.code, 403)
        self.assertEqual(self.hub.codes, [])

    def test_a_callback_has_its_arguments_in_the_query(self):
        """The class of the hub also takes them from a body, and that of a body first."""
        login = self.cookie("bob")
        for body in ("state=gone", "code=carol", "code=bob&state=gone", "x"):
            state, cookies = self.begin()
            for more in ([], [login]):
                reply = self.fetch("/oauth_callback?" + urlencode([("code", "bob"), ("state", state)]), body=body, allow_nonstandard_methods=True, follow_redirects=False,
                                   headers={"Cookie": "; ".join([*self.kept(cookies), *more]), "Content-Type": "application/x-www-form-urlencoded"})  # fmt: skip
                self.assertEqual((reply.code, "Location" in reply.headers, len(reply.headers.get_list("Set-Cookie"))), (403, False, 0), body)
            # That took nothing of the login.
            self.assertEqual(self.come_back(state, *self.kept(cookies)).code, 302)
        self.assertEqual({each["code"] for each in self.hub.codes}, {"bob"})

    def test_a_cookie_that_another_host_planted_logs_nobody_in(self):
        """A sibling can set any name but those with the prefix `__Host-`, and does not know the key."""
        signed = self.cookie("bob").split("=", 1)[1]
        for cookie in (f"service-tre-airlock={signed}", f"service-tre-airlock={signed}; _xsrf=planted", "__Host-service-tre-airlock=bob", f"jupyterhub-session-id={signed}",
                       "__Host-service-tre-airlock=" + web.create_signed_value("guess", self.auth.cookie_name, "bob").decode(), self.cookie("bob", "service-tre-gate")):  # fmt: skip
            self.assertEqual(self.ask("GET", "/exports", None, Cookie=cookie).code, 302, cookie.split("=")[0])
            self.assertEqual(self.ask("POST", f"/reviews/{OF_ALICE}", None, Cookie=cookie).code, 403)
        # Beside the right one a planted one changes nothing.
        planted = f"service-tre-airlock=x; _xsrf=x; {self.cookie('bob')}"
        self.assertEqual(self.ask("GET", "/exports", Cookie=planted).code, 200)
        self.assertEqual(self.ask("POST", f"/reviews/{OF_ALICE}", Cookie=planted).code, 303)

    def test_no_token_from_a_header_or_a_url(self):
        for path, headers in (("/exports?token=bob", {}), ("/exports", {"Authorization": "token bob"}), ("/exports", {"Authorization": "Bearer bob"})):
            self.assertEqual(self.ask("GET", path, None, **headers).code, 302)
        self.assertEqual(self.hub.asked, 0)

    def test_every_request_asks_the_hub(self):
        """`cache_max_age = 0` would mean forever, so this is no setting."""
        for number in range(1, 4):
            self.assertEqual(self.ask("GET", "/exports").code, 200)
            self.assertEqual(self.hub.asked, number)
        self.hub.revoked.add("bob")
        self.assertEqual(self.ask("GET", "/exports").code, 302)

    def test_an_expired_login(self):
        view = self.open_view()
        self.hub.revoked.add("bob")
        for method, path, status in (("GET", view, 302), ("POST", f"{view}/reject", 403), ("POST", f"/reviews/{OF_ALICE}", 403)):
            reply = self.ask(method, path, form={"word": "dates", "reason": REASON} if path.endswith("reject") else {})
            self.assertEqual(reply.code, status)
            self.assertNotIn(REASON, str(reply.headers) + reply.body.decode())
        # No page behind it is for a program of another page.
        self.assertEqual(self.ask("GET", "/exports", None, Sec_Fetch_Mode="cors").code, 403)
        self.assertEqual(self.records.calls, [])

    def test_a_person_who_was_removed_loses_a_view_that_is_open(self):
        view = self.open_view()
        for name in ("allowed_users", "reviewers"):
            with mock.patch.object(self.site, name, getattr(self.site, name) - {"bob"}):
                wanted = 403 if name == "allowed_users" else 404
                self.assertEqual((self.ask("GET", view).code, self.reject().code), (wanted, wanted), name)
        self.assertEqual(self.records.calls, [])
        # Only who is a user can be a reviewer.
        site = page.Site(SETTINGS | {"allowedUsers": ["bob"]}, self.records)
        self.addCleanup(site.executor.shutdown)
        self.assertEqual(site.reviewers, {"bob"})

    def test_without_an_answer_of_the_hub_everything_is_refused(self):
        view = self.open_view()
        for breaks in (500, 502, "cut", "text"):
            self.hub.breaks = breaks
            for reply in (self.ask("GET", "/exports"), self.ask("GET", view), self.reject()):
                self.assertEqual((reply.code, reply.headers.get("Location")), (503, None), breaks)
        self.assertEqual(self.records.calls, [])
        leaks.without(self, self.log.getvalue())


class PostTest(PageTest):
    def setUp(self):
        super().setUp()
        self.open_view()

    def assert_refused(self, status, reply, why):
        self.assertEqual(reply.code, status, why)
        self.assertNotIn("Location", reply.headers)
        self.assertEqual(self.records.calls, [], why)

    def test_the_origin_is_the_page_itself(self):
        for origin in (None, "null", "", HUB, "https://evil.example.org", ORIGIN + "/", ORIGIN + ":443", ORIGIN.upper(), "http" + ORIGIN[5:], f"{ORIGIN}, {ORIGIN}", f"https://x.{ORIGIN[8:]}"):
            headers = {"Origin": origin} if origin is not None else {}
            for path, fields in ((f"/reviews/{OF_ALICE}", {}), (f"/views/{VIEW}/reject", {"word": "dates", "reason": REASON})):
                headers = {"Cookie": self.cookie("bob"), "Content-Type": "application/x-www-form-urlencoded"} | headers
                reply = self.fetch(path, method="POST", headers=headers, body=urlencode({"token": self.token("bob")} | fields), follow_redirects=False)
                self.assert_refused(403, reply, origin)

    def test_the_form_token_is_that_of_this_login_and_this_process(self):
        good = self.token("bob")
        for token in ("", good[:-1], good.upper(), self.token("carol"), hmac.new(os.urandom(32), b"bob", hashlib.sha256).hexdigest(), "bob", "é" * 32):
            self.assert_refused(403, self.ask("POST", f"/views/{VIEW}/reject", form={"token": token, "word": "dates", "reason": REASON}), len(token))
        shown = self.ask("GET", f"/views/{VIEW}").body.decode()
        self.assertTrue(f'name="token" value="{good}"' in shown, "the form has the token of this login")
        self.assertTrue(re.fullmatch("[0-9a-f]{64}", good), "the token has the form of a hash")

    def test_a_requester_gets_404_whatever_the_token(self):
        """No page shows them a form of a reviewer, so they have no token to send."""
        for path in (f"/reviews/{OF_BOB}", f"/views/{VIEW}/reject"):
            for person in ("alice", "dave"):
                form = {"token": "x"} | ({"word": "dates", "reason": REASON} if path.endswith("reject") else {})
                self.assertEqual(self.ask("POST", path, person, form).code, 404, (path, person))
        self.assertEqual(self.records.calls, [])

    def test_each_field_once_and_no_other_and_only_in_the_body(self):
        path, token = f"/views/{VIEW}/reject", ("token", self.token("bob"))
        word, reason = ("word", "dates"), ("reason", REASON)
        for fields in ((token, word), (token, reason), (token, word, reason, reason), (token, word, reason, ("reason", "")),
                       (token, word, reason, ("x", "")), (token, word, reason, ("person", "carol")), (token, word, ("Reason", REASON)), (token,)):  # fmt: skip
            self.assert_refused(400, self.ask("POST", path, form=urlencode(fields)), [name for name, _ in fields])
        whole = urlencode((token, word, reason))
        # A field in the query, in addition or instead.
        for query, body in ((urlencode([word]), whole), (urlencode([word]), urlencode((token, reason))), (whole, whole), ("x", whole)):
            self.assert_refused(400, self.ask("POST", f"{path}?{query}", form=body), "query")
        # Without the token, once and in a form that can be read, it can be a forged request like any other.
        for fields in ((word, reason), (token, token, word, reason), (("token", "x"), token, word, reason), (("Token", token[1]), word, reason), ()):
            self.assert_refused(403, self.ask("POST", path, form=urlencode(fields)), [name for name, _ in fields])
        self.assert_refused(403, self.ask("POST", f"{path}?{whole}", form=""), "all in the query")
        self.assert_refused(403, self.ask("POST", f"{path}?{urlencode([token])}", form=urlencode([word, reason])), "the token in the query")
        for body in (whole + "&", whole + "&x", whole.replace("groups", "%ff"), whole.replace("groups", "gr\u00f6ups").encode(), whole.encode("utf-16")):
            self.assert_refused(403, self.ask("POST", path, form=body), "form")
        for kind in ("text/plain", "multipart/form-data; boundary=x", "application/json", "", "application/x-www-form-urlencoded; charset=utf-7"):
            self.assert_refused(403, self.ask("POST", path, form=whole, Content_Type=kind), kind)
        self.assert_refused(403, self.ask("POST", path, form=whole, Content_Type="application/x-www-form-urlencoded, text/plain"), "two types")
        self.assert_refused(400, self.ask("POST", f"/reviews/{OF_ALICE}", form={"word": "dates"}), "a field of another form")
        self.assertEqual(self.ask("POST", path, form=whole).code, 303)

    def test_the_form_is_judged_last(self):
        """The Origin, then the login, which the hub is asked for each time, then the rights, then the form token. Whatever else is wrong with the form."""
        path, good = f"/views/{VIEW}/reject", {"word": "dates", "reason": REASON}
        malformed = ("", "token=x&token=y", "x", "%ff", "token=x&word=", "x=" + "x" * 20000, urlencode({"token": self.token("bob"), "x": "x"}), urlencode({"token": self.token("bob")} | good) + "&x=1")
        for number, form in enumerate(malformed):
            for where in (path, f"{path}?x", f"/reviews/{OF_ALICE}"):
                for person, asked, status in ((None, 0, 403), ("unknown", 1, 403), ("removed", 1, 403), ("dave", 1, 404), ("bob", 1, None)):
                    self.hub.asked = 0
                    reply = self.ask("POST", where, person, form)
                    self.assertEqual(self.hub.asked, asked, (person, number))
                    if status:
                        self.assert_refused(status, reply, (person, number))
                    self.assertNotIn("Location", reply.headers)
                for more in ({"Content_Type": "multipart/form-data; boundary=x"}, {"Content_Encoding": "gzip"}):
                    self.assert_refused(403, self.ask("POST", where, None, form, **more), "tornado would say 400 here, before the page is asked")
                self.hub.asked = 0
                self.assert_refused(403, self.ask("POST", where, form=form, Origin=HUB), number)
                self.assertEqual(self.hub.asked, 0)
                self.hub.breaks = 500
                self.assert_refused(503, self.ask("POST", where, form=form), number)
                self.hub.breaks = None
        # With a token that is no good, nothing else of the form is judged either.
        for more in ({}, good, {"x": "x"}, {"reason": "x" * 20000}):
            self.assert_refused(403, self.ask("POST", path, form={"token": self.token("carol")} | more), "the token of somebody else")

    def test_a_form_has_at_most_16_kib(self):
        empty = len(urlencode({"token": self.token("bob"), "x": ""}))
        for size, status in ((16385, 404), (65536, 404), (16384, 400)):
            reply = self.ask("POST", f"/views/{VIEW}/reject", form={"x": "x" * (size - empty)})
            self.assert_refused(status, reply, size)
            self.assertEqual("A form can have 16 KiB." in reply.body.decode(), status == 404)
        # A reason that is short enough can be longer than this in the encoding of a form. It is refused, and never cut.
        self.assert_refused(404, self.reject(reason="\u2028" * 2000), "three bytes for each character")

    def test_what_a_route_does_comes_from_the_path_and_the_login(self):
        self.assertEqual(self.reject(word="identifiers").code, 303)
        self.assertEqual(self.records.calls, [("reject", VIEW, self.records.views[VIEW][0].page_sha256, "bob", "identifiers", REASON)])

    def test_the_reason_is_trimmed_and_then_measured(self):
        for reason, kept in (
            ("x" * 9, None), (" " * 20 + "x" * 9 + "\n\t ", None), ("", None), ("\r\n" * 20, None), ("x" * 2001, None), ("x" * 9 + "\0", None),
            ("x" * 10, "x" * 10), ("  " + "x" * 10 + "\r\n", "x" * 10), (" " * 50 + "x" * 2000 + " " * 50, "x" * 2000), ("a\r\nb\r\n\r\nc 1234", "a\nb\n\nc 1234"),
            ("\u00e9" * 10, "\u00e9" * 10), ("<b>" + "x" * 10, "<b>" + "x" * 10),
            # In characters, as the records count them, and not in bytes or in the units of a browser.
            ("\U0001f600" * 9, None), ("\U0001f600" * 10, "\U0001f600" * 10), ("\U0001f600" * 1000 + "x" * 1000, "\U0001f600" * 1000 + "x" * 1000), ("\U0001f600" + "x" * 2000, None),
        ):  # fmt: skip
            with self.subTest(length=len(reason), kept=bool(kept)):
                self.records.__init__()
                self.open_view()
                reply = self.reject(reason=reason)
                self.assertEqual(reply.code, 303 if kept else 400)
                self.assertEqual([call[-1] for call in self.records.calls], [kept] if kept else [])
                if not kept:
                    self.assertIn("Nothing was decided.", reply.body.decode())
                    self.assertIn(f"/views/{VIEW}/reject", Document(reply.body.decode()).forms())

    def test_the_browser_counts_nothing(self):
        """It would count the text before it is trimmed, and a sign outside the first 65536 as two."""
        fields = [attrs for tag, attrs in Document(self.ask("GET", f"/views/{VIEW}").body.decode()).elements if tag == "textarea"]
        self.assertEqual([(field["name"], [name for name in field if "length" in name or name == "pattern"]) for field in fields], [("reason", [])] * 2)
        self.assertRegex(re.sub(r"\s+", " ", CONTRACT), r"length\(reason\) BETWEEN 10 AND 2000")

    def test_the_words(self):
        for word in ("", "Dates", "code-failed", "approve", "dates ", "x"):
            self.assertEqual(self.reject(word=word).code, 400, word)
        self.assertEqual(self.records.calls, [])


class ViewTest(PageTest):
    def test_the_view_has_the_hash_of_what_is_shown(self):
        """And each byte of the reviewed part, of the program and of the style sheet changes it."""
        self.open_view()
        reviewed = "".join(pages.reviewed(self.records.bundles[OF_ALICE]))
        self.assertIn(reviewed, self.ask("GET", f"/views/{VIEW}").body.decode())
        recorded = self.records.views[VIEW][0].page_sha256
        # The parts in which it comes are not in the hash.
        self.assertEqual((len(recorded), recorded, recorded), (32, self.site.page_sha256([reviewed]), self.site.page_sha256(pages.reviewed(self.records.bundles[OF_ALICE]))))
        self.assertNotEqual(self.site.page_sha256([reviewed, " "]), recorded)
        with tempfile.TemporaryDirectory() as scratch:
            folder = pathlib.Path(scratch)
            for path in (tre_render.CHART / "files").iterdir():
                if path.suffix in (".py", ".css"):
                    (folder / path.name).write_bytes(path.read_bytes())

            def of(folder):
                site = page.Site(SETTINGS, None, folder)
                site.executor.shutdown()
                return site.page_sha256([reviewed])

            self.assertEqual(of(folder), recorded)
            for name in ("airlock_web.py", "airlock_html.py", "airlock_flags.py", "airlock_store.py", "airlock_style.css", "tre_gate.py"):
                before = (folder / name).read_bytes()
                (folder / name).write_bytes(before + b"\n")
                self.assertNotEqual(of(folder), recorded, name)
                (folder / name).write_bytes(before)
            self.assertEqual(of(folder), recorded)

    def test_a_large_bundle_is_never_held_as_a_whole(self):
        """Three megabytes of tabs, which the audit log can have in one statement, are a page of a hundred. Browsers may take it at any speed."""
        statement = dataclasses.replace(BUNDLE.statements[0], text="SET timezone = '" + "\t" * 3_000_000 + "'", rows=None)
        self.records.bundles[OF_ALICE] = dataclasses.replace(self.records.bundles[OF_ALICE], statements=[statement])
        self.open_view()
        marked = len(pages.marker("\t"))
        read = held = 0
        parts = iter(pages.reviewed(self.records.bundles[OF_ALICE]))
        for part in pages.gathered(parts):
            read, held = read + len(part), max(held, len(part))
        self.assertGreater(read, 3_000_000 * marked)
        self.assertLess(held, 1_000_000)

        async def slow():
            """A browser that asks for the page and takes nothing of it, and then goes away."""
            reader, writer = await asyncio.open_connection("127.0.0.1", self.get_http_port())
            writer.write(f"GET /views/{VIEW} HTTP/1.1\r\nHost: h\r\nCookie: {self.cookie('bob')}\r\n\r\n".encode())
            self.assertIn(b"200 OK", await asyncio.wait_for(reader.readline(), 60))
            await asyncio.sleep(1)
            sent = written[0]
            await asyncio.sleep(0.5)
            writer.transport.abort()
            return sent, written[0]

        written, flush = [0], page.ShowView.flush

        def count(handler, *values, **options):
            written[0] += sum(map(len, handler._write_buffer))
            return flush(handler, *values, **options)

        with mock.patch.object(page.ShowView, "flush", count):
            first, later = self.io_loop.run_sync(slow, timeout=90)
            self.io_loop.run_sync(lambda: asyncio.sleep(0.2))
        # What the buffers of two sockets take, and then it waits.
        self.assertEqual(first, later)
        self.assertLess(first, 30_000_000)
        self.assertNotIn("error=", self.log.getvalue())

    def test_a_view_of_another_version_of_the_page_shows_and_takes_nothing(self):
        self.open_view()
        found, person = self.records.views[VIEW]
        self.records.views[VIEW] = dataclasses.replace(found, page_sha256=b"x" * 32), person
        for reply in (self.ask("GET", f"/views/{VIEW}"), self.reject()):
            body = reply.body.decode()
            self.assertEqual((reply.code, list(Document(body).forms())), (409, [f"/reviews/{OF_ALICE}"]))
            self.assertNotIn("SELECT", body)
        self.assertEqual(self.records.calls, [])

    def test_the_manifest_is_computed_as_the_records_compute_it(self):
        """The role of the page may not call the function of the records, so its text is here a second time, and nothing may differ."""
        records = (tre_render.CHART / "files" / "airlock" / "records.sql").read_text()
        [function] = re.findall(r"CREATE FUNCTION airlock\.manifest\(target uuid\).*?AS \$f\$\n(.*?)\$f\$;", records, re.S)
        self.assertIn("'checker_sha256'", function)
        self.assertEqual(store.MANIFEST.strip("\n"), function.rstrip().removesuffix(";"))

    def test_a_bundle_that_does_not_fit_its_manifest_is_not_shown(self):
        self.open_view()
        self.records.fails["shown"] = store.Tampered()
        for reply in (self.ask("GET", f"/views/{VIEW}"), self.reject()):
            self.assertEqual(reply.code, 500)
            self.assertNotIn("SELECT", reply.body.decode())
        self.assertEqual(self.records.calls, [])
        self.assertIn("error=Tampered", self.log.getvalue())

    def test_a_view_that_carries_a_decision_has_no_form(self):
        self.open_view()
        self.assertIn(f"/views/{VIEW}/reject", Document(self.ask("GET", f"/views/{VIEW}").body.decode()).forms())
        approved = store.Decision(VIEW, "bob", "approve", None, REASON, "2026-03-02T13:00:00+00:00")
        standing = self.records.standings[OF_ALICE]
        for state, window, view, forms in (
            ("approved", True, VIEW, [f"/reviews/{OF_ALICE}"]), ("approved", True, VIEW_OF_CAROL, [f"/views/{VIEW}/reject"]), ("released", True, VIEW, [f"/reviews/{OF_ALICE}"]),
            ("released", False, VIEW_OF_CAROL, []), ("rejected", False, VIEW, []), ("withdrawn", False, VIEW_OF_CAROL, []), ("expired", False, VIEW_OF_CAROL, []), ("void", False, VIEW_OF_CAROL, []),
        ):  # fmt: skip
            self.records.standings[OF_ALICE] = dataclasses.replace(standing, state=state, may_withdraw=window, window_until="2026-03-09T12:00:00+00:00", decisions=(dataclasses.replace(approved, view=view),))
            self.assertEqual(list(Document(self.ask("GET", f"/views/{VIEW}").body.decode()).forms()), forms, (state, view == VIEW))

    def test_the_form_says_what_the_requester_sees(self):
        self.open_view()
        body = self.ask("GET", f"/views/{VIEW}").body.decode()
        self.assertIn("The requester sees only the word, and not the reason.", body)
        self.assertEqual(Document(body).forms()[f"/views/{VIEW}/reject"], ["token", "word", "reason"])

    def test_the_list_of_a_reviewer_has_only_facts(self):
        self.records.standings[OF_ALICE] = dataclasses.replace(self.records.standings[OF_ALICE], decisions=(
            store.Decision(VIEW, "carol", "reject", "dates", "PLAINTEXT-reason", "2026-03-02T13:00:00+00:00"),))  # fmt: skip
        body = self.ask("GET", "/exports").body.decode()
        for text in (OF_ALICE, "alice", "2026-03-02", "in review", "carol", "2026-03-02 13:00:00 UTC", "review until 2026-03-04 12:00:00 UTC", "Last backup: began 1 h 2 min ago."):
            self.assertIn(text, body)
        for text in ("PLAINTEXT-reason", "SELECT", "Counts", "a.csv", "dates"):
            self.assertNotIn(text, body)
        own = Document(body).forms()
        self.assertEqual(list(own), [f"/reviews/{OF_ALICE}"], "an own export can be opened")
        # Why an export expired: its review ended, or the time for its files. Each is still on record.
        for ends, shown in (({"review_until": "2026-03-04T12:00:00+00:00"}, "review ended 2026-03-04 12:00:00 UTC"), ({"review_until": None, "window_until": "2026-03-09T12:00:00+00:00"}, "window ended 2026-03-09 12:00:00 UTC")):
            self.records.standings[OF_ALICE] = dataclasses.replace(self.records.standings[OF_ALICE], state="expired", decisions=(), **ends)
            view = self.open_view()
            for path in ("/exports", view):
                self.assertIn(shown, self.ask("GET", path).body.decode(), path)
        for person in ("alice", "dave"):
            body = self.ask("GET", "/exports", person).body.decode()
            self.assertNotIn("For review", body)
            self.assertNotIn("backup", body)

    def test_a_requester_sees_state_day_and_word_and_nothing_else(self):
        for state, word in (("in progress", None), ("in review", None), ("failed", "small-count"), ("rejected", "dates"), ("withdrawn", "identifiers"), ("released", None), ("void", None)):
            self.records.own["alice"] = [store.Own(OF_ALICE, "2026-03-02", state, word)]
            for path in ("/exports", f"/exports/{OF_ALICE}"):
                body = self.ask("GET", path, "alice").body.decode()
                for text in (OF_ALICE, "2026-03-02", state, word or ""):
                    self.assertIn(text, body)
                rest = body.replace(OF_ALICE, "")
                self.assertNotRegex(rest, r"[0-9a-f]{16}|\d\d:\d\d|a\.csv|bytes|SHA|SELECT|Counts|generation|bob|carol", path)

    def test_an_answer_that_was_lost(self):
        """Afterwards it is looked for with this view, and only what is on record counts."""
        lost = store.Unknown()
        lost.__cause__ = Error(leaks.MARKER)
        for finds, status, state in ((True, 303, None), (False, 409, "did not take this decision")):
            self.records.__init__()
            self.open_view()
            self.records.fails["reject"], self.records.finds = lost, finds
            reply = self.reject()
            self.assertEqual((reply.code, reply.headers.get("Location")), (status, f"/views/{VIEW}" if finds else None))
            self.assertEqual([call[0] for call in self.records.calls], ["reject", "is_decided"])
            self.assertEqual(self.records.calls[-1], ("is_decided", VIEW, "bob", "reject"))
            if state:
                self.assertIn(state, reply.body.decode())
        self.records.fails["is_decided"] = lost
        reply = self.reject()
        self.assertEqual((reply.code, "Whether your decision is on record shows when you" in reply.body.decode()), (503, True))
        leaks.without(self, self.log.getvalue() + reply.body.decode())

    def test_what_the_records_refuse(self):
        self.open_view()
        self.records.fails["reject"] = store.Refused()
        reply = self.reject()
        self.assertEqual((reply.code, "The records refused this decision." in reply.body.decode()), (409, True))
        self.assertEqual([call[0] for call in self.records.calls], ["reject"])
        self.records.fails["open_view"] = store.Refused()
        self.assertEqual(self.ask("POST", f"/reviews/{OF_ALICE}").code, 409)

    def test_without_the_database_nothing_is_shown(self):
        lost = store.Unknown()
        lost.__cause__ = psycopg2.OperationalError(leaks.MARKER)
        self.records.fails["own_exports"] = lost
        reply = self.ask("GET", "/exports")
        self.assertEqual(reply.code, 503)
        leaks.without(self, self.log.getvalue() + reply.body.decode())
        self.assertIn("error=OperationalError", self.log.getvalue())


class ReleaseTest(PageTest):
    """Approval and download, unit 7."""

    def test_an_approval_has_a_reason_and_no_word(self):
        self.open_view()
        self.assertEqual(Document(self.ask("GET", f"/views/{VIEW}").body.decode()).forms()[f"/views/{VIEW}/approve"], ["token", "reason"])
        for reason in ("", "x" * 9, " " * 20, "x" * 2001, "x" * 20 + "\0"):
            reply = self.approve(reason=reason)
            self.assertEqual((reply.code, "Nothing was decided. Give a reason of 10 to 2000 characters." in reply.body.decode()), (400, True))
        self.assertEqual(self.ask("POST", f"/views/{VIEW}/approve", form={"word": "dates", "reason": REASON}).code, 400)
        self.assertEqual(self.ask("POST", f"/views/{VIEW}/reject", form={"reason": REASON}).code, 400)
        self.assertEqual(self.records.calls, [])
        page_sha256 = self.records.views[VIEW][0].page_sha256
        reply = self.approve(reason=f" {REASON}\r\nSo be it.\n")
        self.assertEqual((reply.code, reply.headers["Location"]), (303, f"/views/{VIEW}"))
        self.assertEqual(self.records.calls, [("approve", VIEW, page_sha256, "bob", f"{REASON}\nSo be it.")])

    def test_nobody_approves_their_own_export_or_with_the_view_of_somebody_else(self):
        self.assertEqual(self.ask("POST", f"/reviews/{OF_BOB}").code, 404)
        self.open_view("carol", OF_BOB)
        for person, view in (("bob", VIEW_OF_CAROL), ("alice", VIEW_OF_CAROL), ("dave", VIEW_OF_CAROL), ("bob", UNKNOWN)):
            self.assertEqual(self.ask("POST", f"/views/{view}/approve", person, {"reason": REASON}).code, 404, (person, view))
        self.assertEqual(self.records.calls, [])

    def test_a_view_of_another_version_of_the_page_approves_nothing(self):
        self.open_view()
        found, person = self.records.views[VIEW]
        self.records.views[VIEW] = dataclasses.replace(found, page_sha256=b"x" * 32), person
        reply = self.approve()
        self.assertEqual((reply.code, list(Document(reply.body.decode()).forms())), (409, [f"/reviews/{OF_ALICE}"]))
        self.records.fails["shown"] = store.Tampered()
        self.assertEqual(self.approve().code, 500)
        self.assertEqual(self.records.calls, [])

    def test_the_forms_by_state(self):
        self.open_view()
        def forms():
            return list(Document(self.ask("GET", f"/views/{VIEW}").body.decode()).forms())

        self.assertEqual(forms(), [f"/views/{VIEW}/approve", f"/views/{VIEW}/reject"])
        for state in ("approved", "released"):
            self.records.approved(state)
            self.assertEqual(forms(), [f"/views/{VIEW}/reject"])

    def test_a_requester_sees_the_files_while_the_window_is_open(self):
        def shown(person="alice"):
            reply = self.ask("GET", f"/exports/{OF_ALICE}", person)
            return reply.code, reply.body.decode()

        for state in ("approved", "released"):
            self.records.approved(state)
            code, body = shown()
            self.assertEqual((code, list(Document(body).forms().items())), (200, [(f"/exports/{OF_ALICE}/files/{number}", ["token"]) for number in (1, 2)]))
            for text in ("a.csv", "b.json", f"<td>{len(CONTENT)}</td>", "Downloads end 2026-03-09 12:00:00.123456 UTC."):
                self.assertIn(text, body)
            self.assertNotRegex(body.replace(OF_ALICE, "").replace(self.token("alice"), ""), "[0-9a-f]{16}|bob|carol|SHA")
            # Neither the list nor somebody else has any of it.
            self.assertNotRegex(self.ask("GET", "/exports", "alice").body.decode(), r"a\.csv|b\.json|Downloads|12:00")
            for person in ("bob", "carol", "dave"):
                self.assertEqual(shown(person)[0], 404)
        self.records.own["alice"] = [store.Own(OF_ALICE, "2026-03-02", "withdrawn", "dates")]
        self.assertNotRegex(shown()[1], r"a\.csv|b\.json|Downloads|12:00|/files/")

    def test_a_file_goes_out_as_it_is_on_record(self):
        self.records.approved()
        for number, name, content in ((1, "a.csv", CONTENT), (2, "b.json", b"{}")):
            reply = self.download(number)
            self.assertEqual((reply.code, reply.body), (200, content))
            self.assertEqual({key: reply.headers.get_list(key) for key in ("Content-Type", "Content-Disposition", "Content-Length", *HEADERS)}, {
                "Content-Type": ["application/octet-stream"], "Content-Disposition": [f'attachment; filename="{name}"'], "Content-Length": [str(len(content))],
                **{key: [value] for key, value in HEADERS.items()}})  # fmt: skip
        self.assertEqual(self.records.calls, [("deliver", OF_ALICE, "alice", number) for number in (1, 2)])
        self.assertIn(f"request answered: POST /exports/{OF_ALICE}/files/1 status=200", self.log.getvalue())
        self.assertNotRegex(self.log.getvalue(), r"a\.csv|b\.json|alice|script")

    def test_nothing_is_sent_before_the_delivery_is_on_record(self):
        """While the records are at work a client has not one byte, not even of the head."""
        self.records.approved()
        begun, goes_on, deliver = threading.Event(), threading.Event(), self.records.deliver

        def slow(*values):
            begun.set()
            goes_on.wait(30)
            return deliver(*values)

        body = urlencode({"token": self.token("alice")})

        async def ask():
            reader, writer = await asyncio.open_connection("127.0.0.1", self.get_http_port())
            writer.write((f"POST /exports/{OF_ALICE}/files/1 HTTP/1.1\r\nHost: h\r\nOrigin: {ORIGIN}\r\nCookie: {self.cookie('alice')}\r\nConnection: close\r\n"
                          f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n{body}").encode())  # fmt: skip
            try:
                self.assertTrue(await asyncio.to_thread(begun.wait, 30))
                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(reader.read(1), 1)
            finally:
                goes_on.set()
            return await asyncio.wait_for(reader.read(), 30)

        with mock.patch.object(self.records, "deliver", slow):
            self.assertTrue(self.io_loop.run_sync(ask, timeout=90).endswith(CONTENT))

    def test_what_is_not_theirs_is_404_also_without_a_backup(self):
        """Only the requester of a file with an open window hears that it has to wait."""
        self.records.approved()
        self.records.fails["deliver"] = store.Waits()
        for number, person, export in ((3, "alice", OF_ALICE), (1, "alice", OF_BOB), (1, "alice", UNKNOWN), (1, "bob", OF_ALICE), (1, "carol", OF_ALICE), (1, "dave", OF_ALICE), (1, "bob", OF_BOB)):
            reply = self.download(number, person, export)
            self.assertEqual((reply.code, "wait" in reply.body.decode()), (404, False), (number, person))
        self.assertEqual(self.records.calls, [], "the records were not even asked")
        reply = self.download()
        self.assertEqual((reply.code, "has to wait for a new backup" in reply.body.decode(), reply.headers.get("Content-Disposition")), (503, True, None))
        self.assertNotIn("a.csv", reply.body.decode())

    def test_what_the_records_refuse_to_deliver(self):
        self.records.approved()
        self.records.fails["deliver"] = store.Refused()
        reply = self.download()
        self.assertEqual((reply.code, "An operator has to look at them." in reply.body.decode()), (409, True))

        # Withdrawn between the look and the call.
        def withdrawn(*values):
            self.records.own["alice"] = [store.Own(OF_ALICE, "2026-03-02", "withdrawn", "dates")]
            raise store.Refused

        with mock.patch.object(self.records, "deliver", withdrawn):
            self.assertEqual(self.download().code, 404)
        self.assertEqual(self.download().code, 404)

    def test_one_cutoff_for_a_download(self):
        """What does not exist when the request begins is 404, also when it would exist a moment later."""
        own = self.records.own["alice"]
        self.records.approved()
        later, self.records.own["alice"] = self.records.own["alice"], []
        looks = []

        def look(person):
            looks.append(person)
            return [] if len(looks) == 1 else later

        with mock.patch.object(self.records, "own_exports", look):
            self.assertEqual(self.download().code, 404)
        self.assertEqual((looks, self.records.calls), (["alice"], []))
        self.assertTrue(own)

    def test_a_lost_reply_to_a_download_sends_nothing(self):
        """And the page does not ask again by itself: each call makes a delivery."""
        self.records.approved()
        lost = store.Unknown()
        lost.__cause__ = psycopg2.OperationalError(leaks.MARKER)
        self.records.fails["deliver"] = lost
        reply = self.download()
        self.assertEqual((reply.code, "so no file was sent" in reply.body.decode(), reply.headers.get("Content-Disposition")), (503, True, None))
        self.assertEqual(self.records.calls, [("deliver", OF_ALICE, "alice", 1)])
        self.assertNotIn(CONTENT[-10:], reply.body)
        leaks.without(self, self.log.getvalue() + reply.body.decode())

    def test_a_lost_reply_to_an_approval(self):
        """It is looked for with its verdict: the same view can have been rejected in another window."""
        lost = store.Unknown()
        lost.__cause__ = Error(leaks.MARKER)
        for finds, status in ((True, 303), (False, 409)):
            self.records.__init__()
            self.open_view()
            self.records.fails["approve"], self.records.finds = lost, finds
            self.assertEqual(self.approve().code, status)
            self.assertEqual([call[0] for call in self.records.calls], ["approve", "is_decided"])
            self.assertEqual(self.records.calls[-1], ("is_decided", VIEW, "bob", "approve"))
        self.records.fails["is_decided"] = lost
        self.assertEqual(self.approve().code, 503)

    def test_a_form_of_a_download_is_judged_like_any_other(self):
        self.records.approved()
        path = f"/exports/{OF_ALICE}/files/1"
        for status, reply in (
            (403, self.ask("POST", path, "alice", Origin=HUB)), (403, self.ask("POST", path, None)), (403, self.ask("POST", path, "alice", {"token": self.token("bob")})),
            (400, self.ask("POST", path, "alice", {"x": "x"})), (400, self.ask("POST", f"{path}?x=1", "alice")), (404, self.ask("GET", path, "alice")), (404, self.ask("HEAD", path, "alice")),
        ):  # fmt: skip
            self.assertEqual((reply.code, "Content-Disposition" in reply.headers, reply.headers.get("Location")), (status, False, None))
        self.assertEqual(self.records.calls, [])


class StoreTest(unittest.TestCase):
    """How the store tells the answers of the database apart. verify_airlock_page.py has the database itself."""

    def asked(self, error=None, row=None):
        cursor = mock.MagicMock()
        cursor.fetchone.return_value = row
        cursor.execute.side_effect = error
        connection = mock.MagicMock(closed=0)
        connection.cursor.return_value.__enter__.return_value = cursor
        with mock.patch.object(store, "connect", return_value=connection):
            try:
                return store.Store({}, "x").deliver(OF_ALICE, "alice", 1)
            finally:
                # The row comes with its commit. Before a later one, the delivery would not be on record yet.
                self.assertEqual(connection.mock_calls[0], mock.call.set_session(autocommit=True))

    def test_the_end_of_a_delivery(self):
        self.assertEqual(self.asked(row=("id", "a.csv", memoryview(CONTENT))), ("a.csv", CONTENT))
        waits = psycopg2.OperationalError()
        waits.pgcode = "55000"
        gone = psycopg2.OperationalError()
        gone.pgcode = "57P01"
        for error, raised in ((waits, store.Waits), (gone, store.Unknown), (psycopg2.OperationalError(), store.Unknown), (Error(), store.Unknown),
                              (psycopg2.errors.RaiseException(), store.Refused), (psycopg2.errors.UniqueViolation(), store.Refused)):  # fmt: skip
            with self.assertRaises(raised):
                self.asked(error)

    def test_only_a_name_of_the_records_goes_into_a_header(self):
        for name in ('a".csv', "a.csv\r\nX: x", "a.csv\n", "../a.csv", "A.csv", "a.html", "\u00fc.csv", "", "a" * 65 + ".csv"):
            with self.assertRaises(store.Tampered):
                self.asked(row=("id", name, b"x"))
        self.assertIn(f"CHECK (name ~ '^{store.FILE_NAME.pattern}$')", CONTRACT)


class LogTest(PageTest):
    def test_no_query_form_or_header(self):
        """In the log of answers and in that of errors, also of what the libraries write themselves."""
        marker = leaks.MARKER
        self.open_view()
        self.ask("GET", f"/exports?x={marker}", None)
        self.ask("GET", f"/oauth_callback?code={marker}&state={marker}", None)
        self.ask("GET", f"/oauth_callback?error={marker}&error_description={marker}", None)
        self.reject(reason=marker + " \0")
        self.reject(reason=marker)
        self.ask("POST", f"/views/{VIEW}/reject", form=f"token={marker}", User_Agent=marker, Referer=f"https://x/{marker}", Authorization=f"token {marker}")
        self.ask("GET", "/exports", None, Cookie=f"__Host-service-tre-airlock={marker}; {marker}={marker}")
        self.ask("GET", "/exports", None, Cookie=self.cookie(marker))
        self.records.fails["own_exports"] = RuntimeError(marker)
        self.ask("GET", f"/exports?{marker}")
        self.records.fails["own_exports"] = Error(marker)
        self.ask("GET", f"/exports?{marker}")
        self.hub.breaks = "text"
        self.ask("GET", "/exports")

        for request in (f"GET /{marker} {marker}\r\n\r\n", f"{marker}\r\n\r\n", f"GET / HTTP/1.1\r\n{marker}\r\n\r\n", f"GET / HTTP/1.1\r\nHost: h\r\nX: {marker}\0\r\n\r\n",
                        f"POST /reviews/{OF_ALICE} HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999\r\nX: {marker}\r\n\r\n", f"GET / HTTP/1.1\r\nHost: h\r\nX: {marker * 1000}\r\n\r\n"):  # fmt: skip
            self.raw(request.encode())
        logged = self.log.getvalue()
        leaks.without(self, logged)
        self.assertNotRegex(logged, r"\?|token=|code=|state=|Mozilla|127\.0\.0\.1|bob|alice")
        self.assertIn(f"request answered: POST /reviews/{OF_ALICE} status=303", logged)
        self.assertIn("request failed: GET /exports error=RuntimeError", logged)

    def test_a_path_has_no_line_break_and_no_other_sign(self):
        self.ask("GET", "/a%0ab%1b\u202e".encode().decode("latin-1"), None)
        self.assertEqual(len(self.log.getvalue().splitlines()), 1)
        self.assertRegex(self.log.getvalue(), r"^[ -~]+\n$")

    def test_the_probe_is_not_logged(self):
        self.ask("GET", "/healthz", None)
        self.assertEqual(self.log.getvalue(), "")


class ProcessTest(unittest.TestCase):
    def test_a_weak_or_missing_key(self):
        good = dict.fromkeys(("JUPYTERHUB_API_TOKEN", "AIRLOCK_WEB_PASSWORD"), "x" * 32)
        self.assertEqual(page.read_keys(good | {"OTHER": "x"}), good)
        for name in good:
            for value in (None, *WEAK):
                environ = {key: text for key, text in (good | {name: value}).items() if text is not None}
                with self.assertRaises(SystemExit) as raised:
                    page.read_keys(environ)
                self.assertIn(name, str(raised.exception))
                self.assertNotIn("x" * 20, str(raised.exception))

    def test_it_ends_when_the_configuration_changes(self):
        """Kubernetes starts it again, with the lists of now."""
        with tempfile.TemporaryDirectory() as scratch:
            config = pathlib.Path(scratch) / "config.json"
            config.write_text(json.dumps(SETTINGS))

            async def run():
                with (mock.patch.object(page, "CONFIG", config), mock.patch.object(page, "WATCH_SECONDS", 0.05), mock.patch.object(page, "PORT", 0),
                      mock.patch.object(page, "PageAuth"), mock.patch.object(page, "Site"), mock.patch.object(page, "make_app", lambda site: web.Application())):  # fmt: skip
                    serving = asyncio.create_task(page.serve(config.read_bytes(), {"AIRLOCK_WEB_PASSWORD": "x"}))
                    await asyncio.sleep(0.3)
                    self.assertFalse(serving.done())
                    config.write_text(json.dumps(SETTINGS | {"reviewers": ["carol"]}))
                    await asyncio.wait_for(serving, 5)

            asyncio.run(run())
            self.assertLessEqual(page.WATCH_SECONDS, 60)


if __name__ == "__main__":
    unittest.main()
