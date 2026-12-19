"""Unit tests for the WEBKNOSSOS JupyterHub OAuth2 login bridge."""

from __future__ import annotations

from email.message import Message
import http.client
import json
import pathlib
import sys
import threading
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

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> bridge_mod.HttpResponse:
        self.calls.append((method, url, dict(headers or {}), body))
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
            self.assertIn("(access_denied)", err_body)
            self.assertNotIn("forged", err_body)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
