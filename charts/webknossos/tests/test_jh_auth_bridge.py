"""Unit tests for the WEBKNOSSOS JupyterHub OAuth2 login bridge."""

from __future__ import annotations

import base64
from email.message import Message
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import pathlib
import re
import socket
import sys
import threading
import time
import unittest
from urllib.parse import parse_qs, urlsplit


FILES_DIR = pathlib.Path(__file__).resolve().parents[1] / "files"
if str(FILES_DIR) not in sys.path:
    sys.path.insert(0, str(FILES_DIR))

import jh_auth_bridge as bridge_mod  # noqa: E402


BROWSER_FP = bridge_mod.BrowserFingerprint(
    user_agent="Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0",
    accept_language="en-AU,en;q=0.9",
    accept_charset="utf-8",
)


def make_headers(pairs: list[tuple[str, str]] | None = None) -> Message:
    msg = Message()
    for k, v in pairs or []:
        msg.add_header(k, v)
    return msg


def make_config(**overrides) -> bridge_mod.BridgeConfig:
    defaults = {
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "path_prefix": "/jh-auth",
        "wk_public_origin": "https://webknossos.example.org",
        "wk_internal_url": "http://webknossos:9000",
        "wk_organization_id": "Scigetorg",
        "wk_bridge_email": "jh-sso-bridge@sciget.org",
        "wk_bridge_password": "bridge-secret-password",
        "hub_public_url": "https://play.example.org",
        "hub_internal_url": "http://hub.jupyter.svc.cluster.local:8081",
        "oauth_client_id": "service-webknossos",
        "oauth_client_secret": "hub-oauth-client-secret",
        "state_cookie_secret": "0123456789abcdef0123456789abcdef",
        "wk_auth_cookie_name": "id",
        "state_ttl_seconds": 300,
        "http_timeout_seconds": 5,
        "default_next": "/dashboard",
        "allow_provision_domains": (),
        "allow_privileged_emails": ("alice.researcher@example.org",),
    }
    defaults.update(overrides)
    return bridge_mod.BridgeConfig(**defaults)


class FakeHttpClient:
    def __init__(self, responses: list[bridge_mod.HttpResponse]):
        self._responses = list(responses)
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []
        self.request_options: list[dict[str, object]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout_seconds: int | float | None = None,
        max_response_bytes: int | None = None,
    ) -> bridge_mod.HttpResponse:
        self.calls.append((method, url, dict(headers or {}), body))
        self.request_options.append(
            {
                "timeout_seconds": timeout_seconds,
                "max_response_bytes": max_response_bytes,
            }
        )
        if not self._responses:
            raise AssertionError(f"Unexpected HTTP call: {method} {url}")
        return self._responses.pop(0)


class HelpersTest(unittest.TestCase):
    def test_sanitize_next_path_rejects_open_redirects_and_loops(self):
        cases = [
            (None, "/dashboard"),
            ("", "/dashboard"),
            ("/datasets/123?view=1", "/datasets/123?view=1"),
            ("//evil.example/phish", "/dashboard"),
            ("https://evil.example/", "/dashboard"),
            ("/\\evil.example", "/dashboard"),
            ("/path\\evil", "/dashboard"),
            ("/bad\r\nHeader: 1", "/dashboard"),
            ("/jh-auth/login", "/dashboard"),
            ("/jh-auth", "/dashboard"),
        ]
        for candidate, expected in cases:
            self.assertEqual(
                bridge_mod.sanitize_next_path(
                    candidate, default="/dashboard", path_prefix="/jh-auth"
                ),
                expected,
                msg=f"candidate={candidate!r}",
            )

    def test_state_cookie_roundtrip_and_tamper_detection(self):
        secret = "0123456789abcdef0123456789abcdef"
        now = 1_700_000_000
        token = bridge_mod.sign_state_cookie(
            secret, state="abc123", next_path="/datasets", expires_at=now + 300
        )
        data = bridge_mod.verify_state_cookie(
            secret, token, expected_state="abc123", now=now + 10
        )
        self.assertEqual(data["n"], "/datasets")

        with self.assertRaises(bridge_mod.BridgeError):
            bridge_mod.verify_state_cookie(
                secret, token, expected_state="wrong-state", now=now + 10
            )
        with self.assertRaises(bridge_mod.BridgeError):
            bridge_mod.verify_state_cookie(
                secret, token + "x", expected_state="abc123", now=now + 10
            )
        with self.assertRaises(bridge_mod.BridgeError):
            bridge_mod.verify_state_cookie(
                secret, token, expected_state="abc123", now=now + 301
            )

    def test_https_origin_uses_host_prefixed_state_cookie(self):
        bridge = bridge_mod.AuthBridge(make_config(), FakeHttpClient([]))
        _, set_cookie = bridge.build_login_redirect("/dashboard")
        self.assertTrue(set_cookie.startswith("__Host-wk_jh_oauth_state="))
        self.assertIn("Path=/", set_cookie)
        self.assertIn("Secure", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)
        self.assertNotIn("Domain=", set_cookie)

    def test_derive_names_from_email(self):
        self.assertEqual(
            bridge_mod.derive_names_from_email("alice.researcher@example.org"),
            ("Alice", "Researcher"),
        )
        self.assertEqual(
            bridge_mod.derive_names_from_email("alice_o'neill+lab@uni.edu.au"),
            ("Alice", "Oneill"),
        )
        self.assertEqual(
            bridge_mod.derive_names_from_email("jdoe@uni.edu.au"),
            ("Jdoe", "User"),
        )
        self.assertEqual(
            bridge_mod.derive_names_from_email("+++@uni.edu.au"),
            ("SciGet", "User"),
        )

    def test_parse_request_cookie_tolerates_unrelated_cookies(self):
        hdr = "bad[cookie]=1; _ga=GA1.2.3; __Host-wk_jh_oauth_state=tok.sig; other=val"
        self.assertEqual(
            bridge_mod.parse_request_cookie(hdr, "__Host-wk_jh_oauth_state"),
            "tok.sig",
        )

    def test_extract_single_auth_set_cookie_rejects_multiple_values(self):
        self.assertIsNone(
            bridge_mod.extract_single_auth_set_cookie(
                [
                    "id=first; Path=/; Secure; HttpOnly",
                    "id=second; Path=/; Secure; HttpOnly",
                ],
                "id",
            )
        )
        self.assertEqual(
            bridge_mod.extract_single_auth_set_cookie(
                [
                    "id=; Max-Age=0; Path=/",
                    "id=real-cookie; Path=/; Secure; HttpOnly",
                ],
                "id",
            ),
            ("id=real-cookie; Path=/; Secure; HttpOnly", "real-cookie"),
        )


class AuthBridgeFlowTest(unittest.TestCase):
    def _start_login(self, bridge: bridge_mod.AuthBridge, next_param: str | None = None):
        url, set_cookie = bridge.build_login_redirect(next_param)
        parsed = urlsplit(url)
        q = parse_qs(parsed.query)
        state = q["state"][0]
        cookie_pair = set_cookie.split(";", 1)[0]
        return url, state, cookie_pair, set_cookie

    def test_existing_allowlisted_admin_flow_forwards_fingerprint_and_revokes_bridge_cookie(self):
        fake_http = FakeHttpClient(
            [
                # 1. JupyterHub token exchange
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                # 2. JupyterHub /hub/api/user
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "Alice.Researcher@example.org"}).encode()
                ),
                # 3. WEBKNOSSOS bridge login (cookie name is 'id')
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/; Secure; HttpOnly")]),
                    b"",
                ),
                # 4. WEBKNOSSOS /api/users
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        [
                            {
                                "id": "u1",
                                "email": "alice.researcher@example.org",
                                "isActive": True,
                                "isAdmin": True,
                                "isOrganizationOwner": True,
                            }
                        ]
                    ).encode(),
                ),
                # 5. WEBKNOSSOS /api/auth/switch
                bridge_mod.HttpResponse(
                    303,
                    make_headers(
                        [
                            ("Location", "/dashboard"),
                            (
                                "Set-Cookie",
                                "id=user-sess-123; Path=/; Secure; HttpOnly; SameSite=Lax",
                            ),
                        ]
                    ),
                    b"",
                ),
                # 6. WEBKNOSSOS /api/auth/logoutEverywhere (server-side bridge revocation)
                bridge_mod.HttpResponse(200, make_headers(), b""),
                # 7. WEBKNOSSOS /api/user verification with minted user cookie + browser fingerprint
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "u1",
                            "email": "alice.researcher@example.org",
                            "organization": "Scigetorg",
                            "isActive": True,
                            "isAdmin": True,
                            "isOrganizationOwner": True,
                            "isSuperUser": False,
                        }
                    ).encode(),
                ),
                # 8. WEBKNOSSOS /api/organizations?compact=true verification
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps([{"id": "Scigetorg", "name": "Sciget.org"}]).encode(),
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge, "/datasets/42")

        next_path, cookies = bridge.handle_callback(
            query_params={"code": ["auth-code-1"], "state": [state]},
            cookie_header=cookie_pair,
            fingerprint=BROWSER_FP,
        )
        self.assertEqual(next_path, "/datasets/42")
        self.assertEqual(len(cookies), 1)
        self.assertIn("id=user-sess-123", cookies[0])
        self.assertEqual(len(fake_http.calls), 8)

        # Verify Origin, Host, and Silhouette browser fingerprint headers on EVERY WK call.
        for call in fake_http.calls[2:]:
            hdrs = call[2]
            self.assertEqual(hdrs["Host"], "webknossos.example.org")
            self.assertEqual(hdrs["Origin"], "https://webknossos.example.org")
            self.assertEqual(hdrs["User-Agent"], BROWSER_FP.user_agent)
            self.assertEqual(hdrs["Accept-Language"], BROWSER_FP.accept_language)
            self.assertEqual(hdrs["Accept-Charset"], BROWSER_FP.accept_charset)

        self.assertEqual(
            fake_http.calls[4][1],
            "http://webknossos:9000/api/auth/switch?to=alice.researcher%40example.org",
        )
        self.assertEqual(fake_http.calls[5][0], "POST")
        self.assertTrue(fake_http.calls[5][1].endswith("/api/auth/logoutEverywhere"))
        self.assertEqual(fake_http.calls[5][2]["Cookie"], "id=bridge-sess")
        self.assertEqual(fake_http.calls[6][0], "GET")
        self.assertTrue(fake_http.calls[6][1].endswith("/api/user"))
        self.assertEqual(fake_http.calls[6][2]["Cookie"], "id=user-sess-123")

    def test_unallowlisted_privileged_account_is_refused(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "other.admin@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/; HttpOnly")]),
                    b"",
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        [
                            {
                                "id": "u2",
                                "email": "other.admin@example.org",
                                "isActive": True,
                                "isAdmin": True,
                            }
                        ]
                    ).encode(),
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 403)
        self.assertTrue(fake_http.calls[-1][1].endswith("/api/auth/logoutEverywhere"))

    def test_new_user_auto_provisioned_without_password(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "new.researcher@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/; HttpOnly")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b"[]"),
                bridge_mod.HttpResponse(200, make_headers(), b"new-user-id"),
                bridge_mod.HttpResponse(
                    303,
                    make_headers([("Set-Cookie", "id=new-user-sess; Path=/; HttpOnly")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "new-user-id",
                            "email": "new.researcher@example.org",
                            "organization": "Scigetorg",
                            "isActive": True,
                            "isAdmin": False,
                            "isOrganizationOwner": False,
                            "isSuperUser": False,
                        }
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps([{"id": "Scigetorg", "name": "Sciget.org"}]).encode(),
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        next_path, cookies = bridge.handle_callback(
            query_params={"code": ["c1"], "state": [state]},
            cookie_header=cookie_pair,
            fingerprint=BROWSER_FP,
        )
        self.assertEqual(next_path, "/dashboard")
        self.assertIn("id=new-user-sess", cookies[0])
        create_call = fake_http.calls[4]
        self.assertEqual(create_call[0], "POST")
        self.assertTrue(
            create_call[1].endswith("/api/auth/createUserInOrganization/Scigetorg")
        )
        payload = json.loads(create_call[3].decode("utf-8"))
        self.assertEqual(
            payload,
            {
                "firstName": "New",
                "lastName": "Researcher",
                "email": "new.researcher@example.org",
                "autoActivate": True,
            },
        )
        self.assertNotIn("password", payload)

    def test_concurrent_create_race_retries_until_user_row_visible(self):
        sleeps: list[float] = []
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "race.user@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b"[]"),
                # Concurrent create returns 400 Email.taken while org user insert is still in flight
                bridge_mod.HttpResponse(400, make_headers(), b'{"messages":[{"error":"taken"}]}'),
                # First recheck still empty
                bridge_mod.HttpResponse(200, make_headers(), b"[]"),
                # Second recheck finds newly inserted org user
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        [{"id": "u-race", "email": "race.user@example.org", "isActive": True}]
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    303,
                    make_headers([("Set-Cookie", "id=race-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "u-race",
                            "email": "race.user@example.org",
                            "organization": "Scigetorg",
                            "isActive": True,
                        }
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps([{"id": "Scigetorg", "name": "Sciget.org"}]).encode(),
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=sleeps.append)
        _, state, cookie_pair, _ = self._start_login(bridge)
        _, cookies = bridge.handle_callback(
            query_params={"code": ["c1"], "state": [state]},
            cookie_header=cookie_pair,
            fingerprint=BROWSER_FP,
        )
        self.assertIn("id=race-sess", cookies[0])
        self.assertEqual(sleeps, [0.1])

    def test_cross_organization_switch_is_rejected(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "alice@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        [{"id": "u-sciget", "email": "alice@example.org", "isActive": True}]
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    303,
                    make_headers([("Set-Cookie", "id=wrong-org-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
                # /api/user reveals switch selected identity in another org
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "u-other",
                            "email": "alice@example.org",
                            "organization": "OtherOrg",
                            "isActive": True,
                        }
                    ).encode(),
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 403)

    def test_deactivated_user_is_rejected_and_bridge_session_revoked(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "disabled@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps([{"email": "disabled@example.org", "isActive": False}]).encode(),
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(fake_http.calls[-1][0], "POST")
        self.assertTrue(fake_http.calls[-1][1].endswith("/api/auth/logoutEverywhere"))

    def test_bridge_service_account_cannot_sign_in(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "jh-sso-bridge@sciget.org"}).encode()
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(len(fake_http.calls), 2)

    def test_multi_organization_unallowlisted_account_is_refused(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "multi.org@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        [{"id": "u-sciget", "email": "multi.org@example.org", "isActive": True}]
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    303,
                    make_headers([("Set-Cookie", "id=multi-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "u-sciget",
                            "email": "multi.org@example.org",
                            "organization": "Scigetorg",
                            "isActive": True,
                            "isAdmin": False,
                        }
                    ).encode(),
                ),
                # User also belongs to another org where they could hold admin privileges
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        [
                            {"id": "Scigetorg", "name": "Sciget.org"},
                            {"id": "OtherAdminOrg", "name": "Other"},
                        ]
                    ).encode(),
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 403)

    def test_failed_bridge_revocation_refuses_to_issue_user_cookie(self):
        sleeps: list[float] = []
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "alice@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        [{"id": "u-alice", "email": "alice@example.org", "isActive": True}]
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    303,
                    make_headers([("Set-Cookie", "id=alice-sess; Path=/")]),
                    b"",
                ),
                # All 3 logoutEverywhere attempts fail
                bridge_mod.HttpResponse(503, make_headers(), b"busy"),
                bridge_mod.HttpResponse(503, make_headers(), b"busy"),
                bridge_mod.HttpResponse(503, make_headers(), b"busy"),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=sleeps.append)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 502)
        self.assertEqual(sleeps, [0.1, 0.2])

    def test_missing_directory_user_id_fails_closed_before_switch(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "noid@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps([{"email": "noid@example.org", "isActive": True}]).encode(),
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 502)
        self.assertTrue(fake_http.calls[-1][1].endswith("/api/auth/logoutEverywhere"))

    def test_refuses_to_forward_bridge_cookie_if_switch_reuses_it(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "alice@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        [{"id": "u-alice", "email": "alice@example.org", "isActive": True}]
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    303,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 502)
        self.assertTrue(fake_http.calls[-1][1].endswith("/api/auth/logoutEverywhere"))

    def test_refuses_multiple_id_cookies_from_switch(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "alice@example.org"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/")]),
                    b"",
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        [{"id": "u-alice", "email": "alice@example.org", "isActive": True}]
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    303,
                    make_headers(
                        [
                            ("Set-Cookie", "id=bridge-sess; Path=/"),
                            ("Set-Cookie", "id=user-sess; Path=/"),
                        ]
                    ),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 502)

    def test_github_username_mapped_to_synthetic_email_and_provisioned(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "ExampleAdmin"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/; Secure; HttpOnly")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), json.dumps([]).encode()),
                bridge_mod.HttpResponse(200, make_headers(), b'"u-gh-1"'),
                bridge_mod.HttpResponse(
                    303,
                    make_headers(
                        [
                            ("Location", "/dashboard"),
                            ("Set-Cookie", "id=gh-user-sess; Path=/; Secure; HttpOnly"),
                        ]
                    ),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "u-gh-1",
                            "email": "exampleadmin@github.sciget.org",
                            "organization": "Scigetorg",
                            "isActive": True,
                            "isAdmin": False,
                            "isOrganizationOwner": False,
                            "isSuperUser": False,
                        }
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps([{"id": "Scigetorg", "name": "Sciget.org"}]).encode(),
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(
            make_config(username_email_domain="github.sciget.org"),
            fake_http,
            sleep_fn=lambda _: None,
        )
        _, state, cookie_pair, _ = self._start_login(bridge)

        next_path, cookies = bridge.handle_callback(
            query_params={"code": ["gh-code"], "state": [state]},
            cookie_header=cookie_pair,
            fingerprint=BROWSER_FP,
        )
        self.assertEqual(next_path, "/dashboard")
        self.assertEqual(len(cookies), 1)
        self.assertIn("id=gh-user-sess", cookies[0])
        create_payload = json.loads(fake_http.calls[4][3].decode("utf-8"))
        self.assertEqual(
            create_payload,
            {
                "firstName": "Exampleadmin",
                "lastName": "User",
                "email": "exampleadmin@github.sciget.org",
                "autoActivate": True,
            },
        )
        self.assertEqual(
            fake_http.calls[5][1],
            "http://webknossos:9000/api/auth/switch?to=exampleadmin%40github.sciget.org",
        )

    def test_direct_email_in_reserved_synthetic_domain_is_rejected(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps({"name": "exampleadmin@github.sciget.org"}).encode(),
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(
            make_config(username_email_domain="github.sciget.org"),
            fake_http,
            sleep_fn=lambda _: None,
        )
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(len(fake_http.calls), 2)

    def test_non_email_username_rejected_when_synthetic_domain_unset(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"name": "example-admin"}).encode()
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(), fake_http, sleep_fn=lambda _: None)
        _, state, cookie_pair, _ = self._start_login(bridge)

        with self.assertRaises(bridge_mod.BridgeError) as ctx:
            bridge.handle_callback(
                query_params={"code": ["c1"], "state": [state]},
                cookie_header=cookie_pair,
                fingerprint=BROWSER_FP,
            )
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(len(fake_http.calls), 2)


class UsernameEmailResolutionTest(unittest.TestCase):
    def test_resolve_user_email_handles_aaf_and_github_usernames(self):
        self.assertEqual(
            bridge_mod.resolve_user_email(
                "Alice.Researcher@example.org", username_email_domain="github.sciget.org"
            ),
            "alice.researcher@example.org",
        )
        self.assertEqual(
            bridge_mod.resolve_user_email(
                "ExampleAdmin", username_email_domain="github.sciget.org"
            ),
            "exampleadmin@github.sciget.org",
        )
        self.assertEqual(
            bridge_mod.resolve_user_email(
                "alice-smith", username_email_domain="@github.sciget.org"
            ),
            "alice-smith@github.sciget.org",
        )
        self.assertEqual(
            bridge_mod.resolve_user_email("a", username_email_domain="github.sciget.org"),
            "a@github.sciget.org",
        )

    def test_resolve_user_identity_handles_orcid_disjoint_from_github_and_aaf(self):
        orcid = bridge_mod.resolve_user_identity(
            "orcid_0000-0002-1694-233X", username_email_domain="github.sciget.org"
        )
        self.assertEqual(orcid.sub, "orcid:0000-0002-1694-233X")
        self.assertEqual(orcid.email, "orcid_0000-0002-1694-233x@github.sciget.org")
        self.assertEqual(orcid.provider, "orcid")
        self.assertFalse(orcid.email_verified)

        orcid_digit = bridge_mod.resolve_user_identity(
            "orcid_0000-0002-1825-0097", username_email_domain="github.sciget.org"
        )
        self.assertEqual(orcid_digit.sub, "orcid:0000-0002-1825-0097")
        self.assertEqual(orcid_digit.email, "orcid_0000-0002-1825-0097@github.sciget.org")

        # Disjoint from a GitHub username using a hyphen instead of underscore.
        gh_lookalike = bridge_mod.resolve_user_identity(
            "orcid-0000-0002-1694-233x", username_email_domain="github.sciget.org"
        )
        self.assertEqual(gh_lookalike.sub, "github:orcid-0000-0002-1694-233x")
        self.assertNotEqual(gh_lookalike.email, orcid.email)
        self.assertFalse(gh_lookalike.email_verified)

        aaf = bridge_mod.resolve_user_identity(
            "alice@uni.example.org", username_email_domain="github.sciget.org"
        )
        self.assertEqual(aaf.sub, "aaf:alice@uni.example.org")
        self.assertTrue(aaf.email_verified)

        # Reserved orcid_ prefix MUST be rejected BEFORE AAF email classification
        # even when containing '@' and whether or not username_email_domain is set.
        for domain in ("", "github.sciget.org"):
            for spoof_email in (
                "orcid_invalid@example.org",
                "ORCID_invalid@example.org",
                "orcid_0000-0002-1825-0097@example.org",
                "orcid_0000-0002-1694-233x@github.sciget.org",
            ):
                with self.assertRaises(
                    bridge_mod.BridgeError, msg=f"domain={domain!r} spoof={spoof_email!r}"
                ) as spoof:
                    bridge_mod.resolve_user_identity(spoof_email, username_email_domain=domain)
                self.assertEqual(spoof.exception.status, 403)

        # Fail closed when username_email_domain is not configured.
        with self.assertRaises(bridge_mod.BridgeError) as unset:
            bridge_mod.resolve_user_identity(
                "orcid_0000-0002-1694-233x", username_email_domain=""
            )
        self.assertEqual(unset.exception.status, 403)

        # Malformed, bad-checksum, and Unicode-digit orcid_* usernames are rejected.
        for bad_orcid in (
            "orcid_",
            "orcid_invalid",
            "orcid_0000-0002-1825-009X",  # invalid ISO 7064 MOD 11-2 checksum
            "orcid_0000-0002-1825-0098",  # invalid ISO 7064 MOD 11-2 checksum
            "orcid_００００-０００２-１８２５-００９７",  # Unicode digits rejected
            "orcid_0000-0002-1825-00999",
            "orcid_0000-0002-1825-009y",
            "orcid_0000-0002-1825-009",
        ):
            with self.assertRaises(bridge_mod.BridgeError, msg=f"bad_orcid={bad_orcid!r}") as err:
                bridge_mod.resolve_user_identity(
                    bad_orcid, username_email_domain="github.sciget.org"
                )
            self.assertEqual(err.exception.status, 403)

    def test_orcid_callback_provisions_distinct_non_privileged_account(self):
        fake_http = FakeHttpClient(
            [
                bridge_mod.HttpResponse(
                    200, make_headers(), json.dumps({"access_token": "jh-tok"}).encode()
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps({"name": "orcid_0000-0002-1694-233x"}).encode(),
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers([("Set-Cookie", "id=bridge-sess; Path=/; Secure; HttpOnly")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), json.dumps([]).encode()),
                bridge_mod.HttpResponse(200, make_headers(), b'"wk-orcid-u1"'),
                bridge_mod.HttpResponse(
                    303,
                    make_headers([("Set-Cookie", "id=orcid-user-sess; Path=/; Secure; HttpOnly")]),
                    b"",
                ),
                bridge_mod.HttpResponse(200, make_headers(), b""),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "wk-orcid-u1",
                            "email": "orcid_0000-0002-1694-233x@github.sciget.org",
                            "organization": "Scigetorg",
                            "isActive": True,
                            "isAdmin": False,
                        }
                    ).encode(),
                ),
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps([{"id": "Scigetorg", "name": "Sciget.org"}]).encode(),
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(
            make_config(username_email_domain="github.sciget.org"),
            fake_http,
            sleep_fn=lambda _: None,
        )
        url, set_cookie = bridge.build_login_redirect("/dashboard")
        state = parse_qs(urlsplit(url).query)["state"][0]
        cookie_pair = set_cookie.split(";", 1)[0]
        next_path, cookies = bridge.handle_callback(
            query_params={"code": ["orcid-code"], "state": [state]},
            cookie_header=cookie_pair,
            fingerprint=BROWSER_FP,
        )
        self.assertEqual(next_path, "/dashboard")
        self.assertIn("id=orcid-user-sess", cookies[0])
        create_payload = json.loads(fake_http.calls[4][3].decode("utf-8"))
        self.assertEqual(create_payload["email"], "orcid_0000-0002-1694-233x@github.sciget.org")
        self.assertEqual(create_payload["firstName"], "Orcid")
        self.assertEqual(create_payload["lastName"], "0000 0002 1694 233x")

    def test_resolve_user_email_rejects_invalid_and_colliding_usernames(self):
        for bad in (
            None,
            "",
            "   ",
            "local:demo",
            "aaf_12345",
            "-leading",
            "trailing-",
            "double--hyphen",
            "under_score",
            "a" * 40,
            "exampleadmin@github.sciget.org",
            "bad@",
        ):
            with self.assertRaises(bridge_mod.BridgeError, msg=f"bad={bad!r}") as ctx:
                bridge_mod.resolve_user_email(
                    bad, username_email_domain="github.sciget.org"
                )
            self.assertEqual(ctx.exception.status, 403)

    def test_from_env_validates_username_email_domain(self):
        base_env = {
            "WK_PUBLIC_ORIGIN": "https://webknossos.example.org",
            "WK_INTERNAL_URL": "http://webknossos:9000",
            "WK_ORGANIZATION_ID": "Scigetorg",
            "WK_BRIDGE_EMAIL": "jh-sso-bridge@sciget.org",
            "WK_BRIDGE_PASSWORD": "secret-password",
            "HUB_PUBLIC_URL": "https://play.example.org",
            "HUB_INTERNAL_URL": "http://hub.jupyter.svc.cluster.local:8081",
            "OAUTH_CLIENT_ID": "service-webknossos",
            "OAUTH_CLIENT_SECRET": "oauth-secret",
            "STATE_COOKIE_SECRET": "0123456789abcdef0123456789abcdef",
        }
        cfg = bridge_mod.BridgeConfig.from_env(
            {**base_env, "WK_USERNAME_EMAIL_DOMAIN": "@GitHub.SciGet.org"}
        )
        self.assertEqual(cfg.username_email_domain, "github.sciget.org")

        with self.assertRaises(ValueError):
            bridge_mod.BridgeConfig.from_env(
                {**base_env, "WK_USERNAME_EMAIL_DOMAIN": "notadomain"}
            )
        with self.assertRaises(ValueError):
            bridge_mod.BridgeConfig.from_env(
                {**base_env, "WK_USERNAME_EMAIL_DOMAIN": "sciget.org"}
            )


class HttpServerIntegrationTest(unittest.TestCase):
    def test_healthz_login_and_callback_error_clearing_cookie(self):
        bridge = bridge_mod.AuthBridge(make_config(), FakeHttpClient([]))
        server = bridge_mod.BridgeHTTPServer(("127.0.0.1", 0), bridge_mod.make_handler(bridge))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            with self.assertLogs("webknossos_jh_auth", level="INFO") as log_cm:
                conn.request("GET", "/jh-auth/healthz")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.read(), b"ok\n")

                conn.request("GET", "/jh-auth/login?next=/datasets/1")
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 302)
            self.assertFalse(any("/healthz" in line for line in log_cm.output))
            self.assertTrue(any("GET /jh-auth/login 302" in line for line in log_cm.output))
            loc = resp.getheader("Location")
            self.assertTrue(
                loc.startswith("https://play.example.org/hub/api/oauth2/authorize?")
            )
            set_cookie = resp.getheader("Set-Cookie")
            self.assertTrue(set_cookie.startswith("__Host-wk_jh_oauth_state="))
            self.assertIn("Path=/", set_cookie)
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("Secure", set_cookie)
            self.assertIn("SameSite=Lax", set_cookie)

            # Callback with mismatched state returns 400 and clears __Host- state cookie
            conn.request(
                "GET",
                "/jh-auth/callback?code=abc&state=wrong",
                headers={"Cookie": set_cookie.split(";", 1)[0]},
            )
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 400)
            cleared = resp.getheader("Set-Cookie")
            self.assertTrue(cleared.startswith("__Host-wk_jh_oauth_state="))
            self.assertIn("Max-Age=0", cleared)
            self.assertIn("Path=/", cleared)
            self.assertIn("Sign-in could not be completed", body)
            self.assertIn('<main class="card">', body)
            self.assertIn("Start a new sign-in", body)
            self.assertIn('href="/jh-auth/login"', body)
            self.assertNotIn("code=abc", body)
            self.assertEqual(resp.getheader("Content-Security-Policy"), bridge_mod._ERROR_CSP)

            # Duplicate state cookies fail closed
            self.assertIsNone(
                bridge_mod.parse_request_cookie(
                    "__Host-wk_jh_oauth_state=a; __Host-wk_jh_oauth_state=b",
                    "__Host-wk_jh_oauth_state",
                )
            )
            # Unsafe error query param is normalized to access_denied (no log/message injection)
            conn.request("GET", "/jh-auth/callback?error=bad%0D%0Aforged%20line")
            resp = conn.getresponse()
            err_body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 403)
            self.assertIn("check your access to WEBKNOSSOS", err_body)
            self.assertIn("(access_denied)", err_body)
            self.assertNotIn("forged", err_body)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()


class RootLandingConfigTest(unittest.TestCase):
    BASE_ENV = {
        "WK_PUBLIC_ORIGIN": "https://webknossos.example.org",
        "WK_INTERNAL_URL": "http://webknossos:9000",
        "WK_ORGANIZATION_ID": "Scigetorg",
        "WK_BRIDGE_EMAIL": "jh-sso-bridge@sciget.org",
        "WK_BRIDGE_PASSWORD": "secret-password",
        "HUB_PUBLIC_URL": "https://play.example.org",
        "HUB_INTERNAL_URL": "http://hub.jupyter.svc.cluster.local:8081",
        "OAUTH_CLIENT_ID": "service-webknossos",
        "OAUTH_CLIENT_SECRET": "oauth-secret",
        "STATE_COOKIE_SECRET": "0123456789abcdef0123456789abcdef",
    }

    def test_from_env_root_landing_defaults_false_and_validates_booleans(self):
        cfg_default = bridge_mod.BridgeConfig.from_env(self.BASE_ENV)
        self.assertFalse(cfg_default.root_landing_enabled)
        self.assertEqual(
            cfg_default.root_session_timeout_seconds,
            bridge_mod.DEFAULT_ROOT_SESSION_TIMEOUT_SECONDS,
        )

        cfg_false = bridge_mod.BridgeConfig.from_env(
            {**self.BASE_ENV, "ROOT_LANDING_ENABLED": "false"}
        )
        self.assertFalse(cfg_false.root_landing_enabled)

        cfg_true = bridge_mod.BridgeConfig.from_env(
            {
                **self.BASE_ENV,
                "ROOT_LANDING_ENABLED": "true",
                "ROOT_SESSION_TIMEOUT_SECONDS": "2",
            }
        )
        self.assertTrue(cfg_true.root_landing_enabled)
        self.assertEqual(cfg_true.root_session_timeout_seconds, 2)

        with self.assertRaises(ValueError):
            bridge_mod.BridgeConfig.from_env(
                {**self.BASE_ENV, "ROOT_LANDING_ENABLED": "maybe"}
            )

    def test_auth_cookie_name_cannot_collide_with_state_cookie_or_be_malformed(self):
        for bad_name in (
            bridge_mod.PLAIN_STATE_COOKIE_NAME,
            bridge_mod.HOST_STATE_COOKIE_NAME,
            "__host-wk_jh_oauth_state",
            "id; evil=1",
            "id\r\nX-Inject: 1",
        ):
            with self.assertRaises(ValueError, msg=f"bad_name={bad_name!r}"):
                bridge_mod.BridgeConfig.from_env(
                    {**self.BASE_ENV, "WK_AUTH_COOKIE_NAME": bad_name}
                )

    def test_authenticated_root_redirect_target_never_loops_to_root(self):
        for default_next, expected in (
            ("/dashboard", "/dashboard"),
            ("/datasets", "/datasets"),
            ("/", "/dashboard"),
            ("/?foo=1", "/dashboard"),
            ("///", "/dashboard"),
            ("/jh-auth/login", "/dashboard"),
            ("https://evil.example/x", "/dashboard"),
        ):
            bridge = bridge_mod.AuthBridge(
                make_config(default_next=default_next, root_landing_enabled=True),
                FakeHttpClient([]),
            )
            self.assertEqual(
                bridge.authenticated_root_redirect_target(),
                expected,
                msg=f"default_next={default_next!r}",
            )


class RootLandingBehaviorTest(unittest.TestCase):
    def _start_server(self, bridge: bridge_mod.AuthBridge):
        server = bridge_mod.BridgeHTTPServer(("127.0.0.1", 0), bridge_mod.make_handler(bridge))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, port

    def test_disabled_default_keeps_root_404_with_no_upstream_calls(self):
        fake_http = FakeHttpClient([])
        bridge = bridge_mod.AuthBridge(make_config(root_landing_enabled=False), fake_http)
        server, port = self._start_server(bridge)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                for method in ("GET", "HEAD"):
                    conn.request(method, "/")
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 404, msg=f"method={method}")
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(fake_http.calls, [])

    def test_enabled_unauthenticated_root_renders_branded_landing_with_strict_csp(self):
        fake_http = FakeHttpClient([])
        bridge = bridge_mod.AuthBridge(make_config(root_landing_enabled=True), fake_http)
        server, port = self._start_server(bridge)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")

            self.assertEqual(resp.status, 200)
            self.assertIsNone(resp.getheader("Location"))
            self.assertEqual(resp.headers.get_all("Set-Cookie") or [], [])
            self.assertEqual(resp.getheader("Content-Type"), "text/html; charset=utf-8")
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")
            self.assertEqual(resp.getheader("Pragma"), "no-cache")
            self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")
            self.assertEqual(resp.getheader("Referrer-Policy"), "no-referrer")
            self.assertEqual(resp.getheader("Cross-Origin-Opener-Policy"), "same-origin")
            self.assertIsNotNone(resp.getheader("Permissions-Policy"))
            self.assertEqual(resp.getheader("Vary"), "Cookie")

            csp = resp.getheader("Content-Security-Policy") or ""
            self.assertIn("default-src 'none'", csp)
            self.assertIn("script-src 'none'", csp)
            self.assertIn("img-src 'none'", csp)
            self.assertIn("form-action 'none'", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertIn("base-uri 'none'", csp)
            self.assertNotIn("unsafe-inline", csp)
            self.assertNotIn("unsafe-eval", csp)

            # Verify the CSP style-src sha256 hash matches the exact <style> contents.
            style_match = re.search(r"<style>(.*?)</style>", body, flags=re.DOTALL)
            self.assertIsNotNone(style_match)
            expected_digest = base64.b64encode(
                hashlib.sha256(style_match.group(1).encode("utf-8")).digest()
            ).decode("ascii")
            self.assertIn(f"style-src 'sha256-{expected_digest}'", csp)

            # Primary SSO CTA + secondary local admin link, no auto-redirect, no inline scripts/styles, no cluster hosts.
            self.assertIn('href="/jh-auth/login"', body)
            self.assertIn("Sign in with SciGetHub", body)
            self.assertIn("team membership and access to the dataset", body)
            self.assertIn('href="/auth/login"', body)
            self.assertIn("Local admin sign-in", body)
            self.assertNotIn("<script", body.lower())
            self.assertNotIn("http-equiv=\"refresh\"", body.lower())
            self.assertNotIn("style=", body.lower())
            self.assertNotIn("example.org", body)
            self.assertNotIn("bridge-secret-password", body)
            self.assertNotIn("hub-oauth-client-secret", body)

            # HEAD / returns 200 with matching Content-Length, security headers, and empty body.
            conn.request("HEAD", "/")
            head_resp = conn.getresponse()
            head_body = head_resp.read()
            self.assertEqual(head_resp.status, 200)
            self.assertEqual(head_body, b"")
            self.assertEqual(head_resp.getheader("Content-Length"), str(len(body.encode("utf-8"))))
            self.assertEqual(head_resp.getheader("Content-Security-Policy"), csp)
            self.assertEqual(head_resp.getheader("X-Frame-Options"), "DENY")

            # Non-root paths are NOT served as landing page.
            for other_path in (
                "/auth/login",
                "/login",
                "/api/user",
                "/dashboard",
                "/datasets",
                "/assets/app.js",
            ):
                conn.request("GET", other_path)
                other_resp = conn.getresponse()
                other_resp.read()
                self.assertEqual(other_resp.status, 404, msg=f"path={other_path!r}")

            # Query string on exact `/` still renders static landing without reflecting query input.
            conn.request("GET", "/?next=https://evil.example&probe=UNIQUE_MARKER")
            q_resp = conn.getresponse()
            q_body = q_resp.read().decode("utf-8")
            self.assertEqual(q_resp.status, 200)
            self.assertNotIn("evil.example", q_body)
            self.assertNotIn("UNIQUE_MARKER", q_body)

            # Non-GET/HEAD methods keep strict security headers.
            conn.request("POST", "/", body=b"{}")
            post_resp = conn.getresponse()
            post_resp.read()
            self.assertEqual(post_resp.status, 501)
            self.assertEqual(post_resp.getheader("X-Frame-Options"), "DENY")
            self.assertIn("default-src 'none'", post_resp.getheader("Content-Security-Policy") or "")
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
        self.assertEqual(fake_http.calls, [])

    def test_landing_page_respects_custom_path_prefix(self):
        bridge = bridge_mod.AuthBridge(
            make_config(path_prefix="/custom-sso", root_landing_enabled=True),
            FakeHttpClient([]),
        )
        server, port = self._start_server(bridge)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn('href="/custom-sso/login"', body)
            self.assertIn('href="/auth/login"', body)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_logout_landing_does_not_auto_redirect_to_sso_or_dashboard(self):
        fake_http = FakeHttpClient(
            [
                # Revoked session after logoutEverywhere
                bridge_mod.HttpResponse(401, make_headers(), b'{"message":"Unauthorized"}'),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(root_landing_enabled=True), fake_http)
        server, port = self._start_server(bridge)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            # Case 1: Post-logout redirect to / with cleared (absent) id cookie
            conn.request("GET", "/")
            resp1 = conn.getresponse()
            body1 = resp1.read().decode("utf-8")
            self.assertEqual(resp1.status, 200)
            self.assertIsNone(resp1.getheader("Location"))
            self.assertIn("Sign in with SciGetHub", body1)

            # Case 2: Post-logout redirect to / with empty id= cookie
            conn.request("GET", "/", headers={"Cookie": "id="})
            resp2 = conn.getresponse()
            body2 = resp2.read().decode("utf-8")
            self.assertEqual(resp2.status, 200)
            self.assertIsNone(resp2.getheader("Location"))
            self.assertIn("Sign in with SciGetHub", body2)
            self.assertEqual(fake_http.calls, [])

            # Case 3: Post-logoutEverywhere with stale id cookie rejected by /api/user
            conn.request("GET", "/", headers={"Cookie": "id=revoked-session-token"})
            resp3 = conn.getresponse()
            body3 = resp3.read().decode("utf-8")
            self.assertEqual(resp3.status, 200)
            self.assertIsNone(resp3.getheader("Location"))
            self.assertEqual(resp3.headers.get_all("Set-Cookie") or [], [])
            self.assertIn("Sign in with SciGetHub", body3)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(len(fake_http.calls), 1)
        self.assertEqual(fake_http.calls[0][1], "http://webknossos:9000/api/user")

    def test_signed_in_user_visiting_root_redirects_to_dashboard_without_trapping(self):
        fake_http = FakeHttpClient(
            [
                # 1. GET / by SSO user
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "u-researcher",
                            "email": "researcher@example.org",
                            "organization": "Scigetorg",
                            "isActive": True,
                            "isAnonymous": False,
                            "isAdmin": False,
                        }
                    ).encode(),
                ),
                # 2. GET / by break-glass local admin (even outside allow_privileged_emails)
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "u-local-admin",
                            "email": "local.admin@example.org",
                            "organization": "OtherOrg",
                            "isActive": True,
                            "isAnonymous": False,
                            "isAdmin": True,
                        }
                    ).encode(),
                ),
                # 3. HEAD / by signed-in user
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "u-researcher",
                            "email": "researcher@example.org",
                            "organization": "Scigetorg",
                            "isActive": True,
                            "isAnonymous": False,
                        }
                    ).encode(),
                ),
            ]
        )
        bridge = bridge_mod.AuthBridge(
            make_config(root_landing_enabled=True, default_next="/"),
            fake_http,
        )
        server, port = self._start_server(bridge)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            fp_headers = {
                "User-Agent": BROWSER_FP.user_agent,
                "Accept-Language": BROWSER_FP.accept_language,
                "Accept-Charset": BROWSER_FP.accept_charset,
                "Cookie": "id=valid-sso-sess",
            }
            conn.request("GET", "/", headers=fp_headers)
            resp1 = conn.getresponse()
            resp1.read()
            self.assertEqual(resp1.status, 302)
            # Even with default_next="/", redirect target safely falls back to /dashboard.
            self.assertEqual(resp1.getheader("Location"), "/dashboard")
            self.assertEqual(resp1.getheader("Vary"), "Cookie")
            self.assertEqual(resp1.getheader("Cache-Control"), "no-store")
            self.assertEqual(resp1.headers.get_all("Set-Cookie") or [], [])

            conn.request("GET", "/", headers={**fp_headers, "Cookie": "id=local-admin-sess"})
            resp2 = conn.getresponse()
            resp2.read()
            self.assertEqual(resp2.status, 302)
            self.assertEqual(resp2.getheader("Location"), "/dashboard")

            conn.request("HEAD", "/", headers=fp_headers)
            resp3 = conn.getresponse()
            self.assertEqual(resp3.read(), b"")
            self.assertEqual(resp3.status, 302)
            self.assertEqual(resp3.getheader("Location"), "/dashboard")
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(len(fake_http.calls), 3)
        for call, opts in zip(fake_http.calls, fake_http.request_options, strict=True):
            self.assertEqual(call[0], "GET")
            self.assertEqual(call[1], "http://webknossos:9000/api/user")
            self.assertEqual(call[2]["Host"], "webknossos.example.org")
            self.assertEqual(call[2]["Origin"], "https://webknossos.example.org")
            self.assertEqual(call[2]["User-Agent"], BROWSER_FP.user_agent)
            self.assertEqual(call[2]["Accept-Language"], BROWSER_FP.accept_language)
            self.assertEqual(call[2]["Accept-Charset"], BROWSER_FP.accept_charset)
            self.assertEqual(
                opts["timeout_seconds"],
                bridge_mod.DEFAULT_ROOT_SESSION_TIMEOUT_SECONDS,
            )
            self.assertEqual(
                opts["max_response_bytes"],
                bridge_mod.MAX_SESSION_CHECK_RESPONSE_BYTES,
            )

    def test_invalid_deactivated_anonymous_and_upstream_error_sessions_fail_closed(self):
        class FlakyHttpClient(FakeHttpClient):
            def request(
                self,
                method,
                url,
                *,
                headers=None,
                body=None,
                timeout_seconds=None,
                max_response_bytes=None,
            ):
                self.calls.append((method, url, dict(headers or {}), body))
                self.request_options.append(
                    {
                        "timeout_seconds": timeout_seconds,
                        "max_response_bytes": max_response_bytes,
                    }
                )
                item = self._responses.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item

        fake_http = FlakyHttpClient(
            [
                # Deactivated user
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps({"id": "u1", "email": "x@example.org", "isActive": False}).encode(),
                ),
                # Anonymous session
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {"id": "u2", "email": "anon@example.org", "isActive": True, "isAnonymous": True}
                    ).encode(),
                ),
                # Missing id
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps({"email": "x@example.org", "isActive": True}).encode(),
                ),
                # Bridge service account itself
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {"id": "u-bridge", "email": "jh-sso-bridge@sciget.org", "isActive": True}
                    ).encode(),
                ),
                # Malformed JSON
                bridge_mod.HttpResponse(200, make_headers(), b"not-json"),
                # Upstream 503
                bridge_mod.HttpResponse(503, make_headers(), b"restarting"),
                # Upstream network failure
                bridge_mod.BridgeError(502, "upstream down", "Upstream request error for /api/user: connection refused"),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(root_landing_enabled=True), fake_http)
        server, port = self._start_server(bridge)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            # Duplicate, malformed, and oversized cookies never hit upstream.
            for bad_cookie_hdr in (
                "id=first; id=second",
                "id=bad value with spaces",
                'id=bad"quote',
                "id=" + ("a" * (bridge_mod.MAX_WK_COOKIE_LEN + 1)),
            ):
                conn.request("GET", "/", headers={"Cookie": bad_cookie_hdr})
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 200, msg=f"bad_cookie_hdr={bad_cookie_hdr[:40]!r}")

            # Duplicate id across separate Cookie header lines also fails closed without hitting upstream.
            conn.putrequest("GET", "/")
            conn.putheader("Cookie", "id=first")
            conn.putheader("Cookie", "id=second")
            conn.endheaders()
            split_resp = conn.getresponse()
            split_resp.read()
            self.assertEqual(split_resp.status, 200)
            self.assertEqual(fake_http.calls, [])

            # All 7 upstream failure / invalid-profile cases fall back cleanly to 200 landing page.
            for i in range(7):
                conn.request("GET", "/", headers={"Cookie": f"id=candidate-{i}"})
                resp = conn.getresponse()
                body = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200, msg=f"case={i}")
                self.assertIsNone(resp.getheader("Location"))
                self.assertIn("Sign in with SciGetHub", body)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(len(fake_http.calls), 7)

    def test_bridge_oauth_state_cookie_is_never_read_logged_or_forwarded_on_root(self):
        secret_state_val = "top-secret-state-payload.hmac-signature-xyz"
        wk_sess_val = "real-wk-session-token-987"
        fake_http = FakeHttpClient(
            [
                # 1. Valid session check with both state cookie + id cookie present
                bridge_mod.HttpResponse(
                    200,
                    make_headers(),
                    json.dumps(
                        {
                            "id": "u-alice",
                            "email": "alice.researcher@example.org",
                            "organization": "Scigetorg",
                            "isActive": True,
                            "isAnonymous": False,
                        }
                    ).encode(),
                ),
                # 2. Upstream 503 check to ensure warning logs never contain cookies
                bridge_mod.HttpResponse(503, make_headers(), b"unavailable"),
            ]
        )
        bridge = bridge_mod.AuthBridge(make_config(root_landing_enabled=True), fake_http)
        server, port = self._start_server(bridge)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            with self.assertLogs("webknossos_jh_auth", level="DEBUG") as log_cm:
                # 1. Only __Host-wk_jh_oauth_state present: zero upstream calls.
                conn.request(
                    "GET",
                    "/",
                    headers={"Cookie": f"__Host-wk_jh_oauth_state={secret_state_val}"},
                )
                resp1 = conn.getresponse()
                body1 = resp1.read().decode("utf-8")
                self.assertEqual(resp1.status, 200)
                self.assertEqual(fake_http.calls, [])
                self.assertNotIn(secret_state_val, body1)
                self.assertNotIn("wk_jh_oauth_state", body1)

                # 2. Both __Host-wk_jh_oauth_state AND id present: ONLY id forwarded to /api/user.
                conn.request(
                    "GET",
                    "/",
                    headers={
                        "Cookie": (
                            f"__Host-wk_jh_oauth_state={secret_state_val}; "
                            f"wk_jh_oauth_state={secret_state_val}; "
                            f"id={wk_sess_val}; unrelated=abc"
                        ),
                        "Authorization": "Bearer should-never-forward",
                    },
                )
                resp2 = conn.getresponse()
                resp2.read()
                self.assertEqual(resp2.status, 302)
                self.assertEqual(resp2.getheader("Location"), "/dashboard")

                # 3. Same mixed cookies during upstream 503 error.
                conn.request(
                    "GET",
                    "/",
                    headers={
                        "Cookie": f"__Host-wk_jh_oauth_state={secret_state_val}; id={wk_sess_val}"
                    },
                )
                resp3 = conn.getresponse()
                resp3.read()
                self.assertEqual(resp3.status, 200)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(len(fake_http.calls), 2)
        for call in fake_http.calls:
            hdrs = call[2]
            self.assertEqual(hdrs.get("Cookie"), f"id={wk_sess_val}")
            self.assertNotIn("Authorization", hdrs)
            serialized_hdrs = json.dumps(hdrs)
            self.assertNotIn(secret_state_val, serialized_hdrs)
            self.assertNotIn("wk_jh_oauth_state", serialized_hdrs)
            self.assertNotIn("unrelated", serialized_hdrs)
            self.assertNotIn("should-never-forward", serialized_hdrs)

        all_logs = "\n".join(log_cm.output)
        self.assertNotIn(secret_state_val, all_logs)
        self.assertNotIn("wk_jh_oauth_state", all_logs)
        self.assertNotIn(wk_sess_val, all_logs)

    def test_rejects_get_and_head_request_bodies_and_closes_socket_against_smuggling(self):
        bridge = bridge_mod.AuthBridge(
            make_config(root_landing_enabled=True), FakeHttpClient([])
        )
        server, port = self._start_server(bridge)
        smuggled = (
            b"GET /jh-auth/callback?code=evil&state=evil HTTP/1.1\r\n"
            b"Host: webknossos.example.org\r\n"
            b"\r\n"
        )
        chunked_smuggled = (
            f"{len(smuggled):x}\r\n".encode("ascii") + smuggled + b"\r\n0\r\n\r\n"
        )

        def send_and_read_until_eof(payload: bytes) -> bytes:
            chunks: list[bytes] = []
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.settimeout(3)
                sock.sendall(payload)
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
            return b"".join(chunks)

        try:
            smuggle_cases = [
                (
                    "GET / with non-zero Content-Length",
                    (
                        b"GET / HTTP/1.1\r\n"
                        b"Host: webknossos.example.org\r\n"
                        b"Connection: keep-alive\r\n"
                        + f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii")
                        + smuggled
                    ),
                ),
                (
                    "GET /jh-auth/login with non-zero Content-Length",
                    (
                        b"GET /jh-auth/login HTTP/1.1\r\n"
                        b"Host: webknossos.example.org\r\n"
                        b"Connection: keep-alive\r\n"
                        + f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii")
                        + smuggled
                    ),
                ),
                (
                    "GET / with Transfer-Encoding: chunked",
                    (
                        b"GET / HTTP/1.1\r\n"
                        b"Host: webknossos.example.org\r\n"
                        b"Connection: keep-alive\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                        + chunked_smuggled
                    ),
                ),
                (
                    "GET /jh-auth/login with Transfer-Encoding: chunked",
                    (
                        b"GET /jh-auth/login HTTP/1.1\r\n"
                        b"Host: webknossos.example.org\r\n"
                        b"Connection: keep-alive\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                        + chunked_smuggled
                    ),
                ),
                (
                    "HEAD / with non-zero Content-Length",
                    (
                        b"HEAD / HTTP/1.1\r\n"
                        b"Host: webknossos.example.org\r\n"
                        b"Connection: keep-alive\r\n"
                        + f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii")
                        + smuggled
                    ),
                ),
                (
                    "GET / with duplicate Content-Length headers",
                    (
                        b"GET / HTTP/1.1\r\n"
                        b"Host: webknossos.example.org\r\n"
                        b"Connection: keep-alive\r\n"
                        b"Content-Length: 0\r\n"
                        + f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii")
                        + smuggled
                    ),
                ),
                (
                    "GET / with duplicate zero Content-Length headers",
                    (
                        b"GET / HTTP/1.1\r\n"
                        b"Host: webknossos.example.org\r\n"
                        b"Connection: keep-alive\r\n"
                        b"Content-Length: 0\r\n"
                        b"Content-Length: 0\r\n\r\n"
                    ),
                ),
                (
                    "GET / with Expect: 100-continue and non-zero Content-Length",
                    (
                        b"GET / HTTP/1.1\r\n"
                        b"Host: webknossos.example.org\r\n"
                        b"Connection: keep-alive\r\n"
                        b"Expect: 100-continue\r\n"
                        + f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii")
                        + smuggled
                    ),
                ),
            ]
            for label, wire_req in smuggle_cases:
                raw_resp = send_and_read_until_eof(wire_req)
                self.assertTrue(
                    raw_resp.startswith(b"HTTP/1.1 400 Bad Request\r\n"),
                    msg=f"{label}: unexpected status line: {raw_resp[:120]!r}",
                )
                # Exactly one HTTP response must be emitted and socket closed immediately.
                self.assertEqual(
                    raw_resp.count(b"HTTP/1.1 "),
                    1,
                    msg=f"{label}: smuggled second response detected: {raw_resp!r}",
                )
                self.assertIn(b"\r\nConnection: close\r\n", raw_resp, msg=label)
                self.assertNotIn(b"100 Continue", raw_resp, msg=label)
                self.assertNotIn(b"Set-Cookie:", raw_resp, msg=label)
                if label.startswith("HEAD "):
                    self.assertTrue(raw_resp.endswith(b"\r\n\r\n"), msg=label)

            # Legitimate GET with Content-Length: 0 still works cleanly on keep-alive.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/", headers={"Content-Length": "0"})
                r1 = conn.getresponse()
                r1.read()
                self.assertEqual(r1.status, 200)
                conn.request("GET", "/jh-auth/healthz")
                r2 = conn.getresponse()
                self.assertEqual(r2.status, 200)
                self.assertEqual(r2.read(), b"ok\n")
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_root_session_check_enforces_short_timeout_and_response_size_cap(self):
        release_hang = threading.Event()
        mode = {"value": "valid"}

        class FakeWkHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:  # noqa: N802
                cur = mode["value"]
                if cur == "hang":
                    release_hang.wait(timeout=5.0)
                    return
                if cur == "oversized":
                    payload = json.dumps(
                        {
                            "id": "u-big",
                            "email": "big@example.org",
                            "isActive": True,
                            "isAnonymous": False,
                            "pad": "x" * (bridge_mod.MAX_SESSION_CHECK_RESPONSE_BYTES + 4096),
                        }
                    ).encode("utf-8")
                else:
                    payload = json.dumps(
                        {
                            "id": "u-ok",
                            "email": "ok@example.org",
                            "isActive": True,
                            "isAnonymous": False,
                        }
                    ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except OSError:
                    pass

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), FakeWkHandler)
        upstream.daemon_threads = True
        upstream_port = upstream.server_address[1]
        upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        upstream_thread.start()
        try:
            cfg = make_config(
                wk_internal_url=f"http://127.0.0.1:{upstream_port}",
                http_timeout_seconds=15,
                root_session_timeout_seconds=0.25,
                root_landing_enabled=True,
            )
            bridge = bridge_mod.AuthBridge(cfg)

            # 1. Normal active user within size limit succeeds.
            mode["value"] = "valid"
            self.assertTrue(
                bridge.has_active_wk_session(
                    cookie_header="id=valid-sess",
                    fingerprint=BROWSER_FP,
                )
            )

            # 2. Oversized /api/user response (> 64 KiB) fails closed to False.
            mode["value"] = "oversized"
            self.assertFalse(
                bridge.has_active_wk_session(
                    cookie_header="id=valid-sess",
                    fingerprint=BROWSER_FP,
                )
            )

            # 3. Hung /api/user fails closed using short root_session_timeout_seconds, not 15s.
            mode["value"] = "hang"
            started = time.monotonic()
            self.assertFalse(
                bridge.has_active_wk_session(
                    cookie_header="id=valid-sess",
                    fingerprint=BROWSER_FP,
                )
            )
            elapsed = time.monotonic() - started
            self.assertLess(
                elapsed,
                1.5,
                msg=f"Expected short root session timeout (~0.25s), took {elapsed:.2f}s",
            )
        finally:
            release_hang.set()
            upstream.shutdown()
            upstream.server_close()


if __name__ == "__main__":
    unittest.main()
