"""Unit tests for charts/omop/files/jh_oidc_bridge.py (OIDC + Ares ForwardAuth)."""

from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlsplit


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(val_bytes: bytes) -> bytes:
    stripped = val_bytes.lstrip(b"\x00") or b"\x00"
    if stripped[0] & 0x80:
        stripped = b"\x00" + stripped
    return _der_tlv(0x02, stripped)


def _jwk_to_spki_pem(jwk: dict) -> bytes:
    n = bridge.b64url_decode(jwk["n"])
    e = bridge.b64url_decode(jwk["e"])
    rsa_pub = _der_tlv(0x30, _der_int(n) + _der_int(e))
    # rsaEncryption OID (1.2.840.113549.1.1.1) + NULL
    alg_id = _der_tlv(0x30, bytes.fromhex("06092a864886f70d0101010500"))
    bit_string = _der_tlv(0x03, b"\x00" + rsa_pub)
    spki = _der_tlv(0x30, alg_id + bit_string)
    b64 = base64.encodebytes(spki).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n".encode("ascii")


BRIDGE_PATH = pathlib.Path(__file__).resolve().parents[1] / "files" / "jh_oidc_bridge.py"
_SPEC = importlib.util.spec_from_file_location("omop_jh_oidc_bridge", BRIDGE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
bridge = importlib.util.module_from_spec(_SPEC)
sys.modules["omop_jh_oidc_bridge"] = bridge
_SPEC.loader.exec_module(bridge)


class FakeHubClient:
    def __init__(self, username="alice@uni.example.org", fail_status: int | None = None):
        self.username = username
        self.fail_status = fail_status
        self.user_calls = 0

    def exchange_code(self, code: str) -> str:
        return f"hub-tok-{code}"

    def fetch_user(self, access_token: str) -> dict:
        self.user_calls += 1
        if self.fail_status is not None:
            raise bridge.BridgeError(self.fail_status, "Hub error")
        return {"name": self.username}


class OmopOidcBridgeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.key_path = pathlib.Path(cls._tmpdir.name) / "oidc.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(cls.key_path)],
            check=True,
            capture_output=True,
        )
        cls.signer = bridge.OpenSslRsaSigner(cls.key_path)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def _make_config(self, **overrides) -> bridge.BridgeConfig:
        base = dict(
            listen_host="127.0.0.1",
            listen_port=8080,
            path_prefix="/jh-auth",
            public_origin="https://omop.example.org",
            internal_origin="http://omop-jh-auth:8080",
            internal_oidc_endpoints=True,
            oidc_client_id="omop-webapi",
            oidc_client_secret="oidc-secret-1",
            oidc_redirect_uri="https://omop.example.org/WebAPI/user/oauth/callback/openid",
            oidc_signing_key_path=self.key_path,
            hub_public_url="https://hub.example.org",
            hub_internal_url="http://hub.jupyter.svc.cluster.local:8081",
            hub_oauth_client_id="service-omop",
            hub_oauth_client_secret="hub-secret-2",
            state_cookie_secret="cookie-secret-3",
            allow_confidential_no_pkce=False,
            ares_forwardauth_enabled=True,
            username_email_domain="github.example.org",
        )
        base.update(overrides)
        return bridge.BridgeConfig(**base)

    def _decode_jwt_payload(self, token: str) -> dict:
        _, payload_b64, _ = token.split(".")
        return json.loads(bridge.b64url_decode(payload_b64).decode("utf-8"))

    def _verify_rs256_against_jwk(self, token: str, jwk: dict, *, expect_valid: bool = True) -> None:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(bridge.b64url_decode(header_b64).decode("utf-8"))
        self.assertEqual(header["alg"], "RS256")
        self.assertEqual(header["kid"], jwk["kid"])
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = bridge.b64url_decode(sig_b64)
        with tempfile.TemporaryDirectory() as tmp:
            pub_file = pathlib.Path(tmp) / "jwk.pub.pem"
            sig_file = pathlib.Path(tmp) / "jwt.sig"
            pub_file.write_bytes(_jwk_to_spki_pem(jwk))
            sig_file.write_bytes(sig)
            proc = subprocess.run(
                [
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-verify",
                    str(pub_file),
                    "-signature",
                    str(sig_file),
                ],
                input=signing_input,
                capture_output=True,
                check=False,
            )
        if expect_valid:
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        else:
            self.assertNotEqual(proc.returncode, 0)

    def test_pkce_required_by_default_and_relaxed_only_when_opted_in(self):
        now = [1000.0]
        hub = FakeHubClient("alice@uni.example.org")
        broker = bridge.OidcBroker(
            self._make_config(allow_confidential_no_pkce=False),
            self.signer,
            hub,
            clock=lambda: now[0],
        )

        # Missing PKCE must redirect back with invalid_request when allow_confidential_no_pkce=False.
        redir, cookie = broker.start_authorize(
            {
                "client_id": ["omop-webapi"],
                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
                "response_type": ["code"],
                "scope": ["openid email profile"],
                "state": ["st1"],
                "nonce": ["n1"],
            }
        )
        self.assertIsNone(cookie)
        self.assertIn("error=invalid_request", redir)

        # When allow_confidential_no_pkce=True, Spring Security confidential flow succeeds without PKCE.
        broker_no_pkce = bridge.OidcBroker(
            self._make_config(allow_confidential_no_pkce=True),
            self.signer,
            hub,
            clock=lambda: now[0],
        )
        hub_redir, cookie = broker_no_pkce.start_authorize(
            {
                "client_id": ["omop-webapi"],
                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
                "response_type": ["code"],
                "scope": ["openid email profile"],
                "state": ["st2"],
                "nonce": ["nonce-abc"],
            }
        )
        self.assertIsNotNone(cookie)
        hub_state = parse_qs(urlsplit(hub_redir).query)["state"][0]
        cb_redir, ares_cookie = broker_no_pkce.handle_hub_callback(
            {"state": [hub_state], "code": ["hub-code-1"]}, cookie
        )
        self.assertIsNone(ares_cookie)
        oidc_code = parse_qs(urlsplit(cb_redir).query)["code"][0]

        basic = base64.b64encode(b"omop-webapi:oidc-secret-1").decode("ascii")
        tok = broker_no_pkce.handle_token(
            {
                "grant_type": ["authorization_code"],
                "code": [oidc_code],
                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
            },
            f"Basic {basic}",
        )
        claims = self._decode_jwt_payload(tok["id_token"])
        self.assertEqual(claims["sub"], "aaf:alice@uni.example.org")
        self.assertIs(claims["email_verified"], True)
        self.assertEqual(claims["nonce"], "nonce-abc")
        self.assertEqual(claims["iss"], "https://omop.example.org/jh-auth")

        # Synthetic GitHub identity must NOT assert email_verified=True.
        hub_gh = FakeHubClient("octocat")
        broker_gh = bridge.OidcBroker(
            self._make_config(allow_confidential_no_pkce=True), self.signer, hub_gh, clock=lambda: now[0]
        )
        r_gh, c_gh = broker_gh.start_authorize(
            {
                "client_id": ["omop-webapi"],
                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
                "response_type": ["code"],
                "scope": ["openid"],
                "state": ["st-gh"],
                "nonce": ["n-gh"],
            }
        )
        hs_gh = parse_qs(urlsplit(r_gh).query)["state"][0]
        cb_gh, _ = broker_gh.handle_hub_callback({"state": [hs_gh], "code": ["hc-gh"]}, c_gh)
        code_gh = parse_qs(urlsplit(cb_gh).query)["code"][0]
        tok_gh = broker_gh.handle_token(
            {
                "grant_type": ["authorization_code"],
                "code": [code_gh],
                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
            },
            f"Basic {basic}",
        )
        claims_gh = self._decode_jwt_payload(tok_gh["id_token"])
        self.assertEqual(claims_gh["sub"], "github:octocat")
        self.assertIs(claims_gh["email_verified"], False)

        # Even with allow_confidential_no_pkce=True, if code_challenge WAS sent, verifier is STILL enforced!
        verifier = "a" * 48
        challenge = bridge.b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
        hub_redir2, cookie2 = broker_no_pkce.start_authorize(
            {
                "client_id": ["omop-webapi"],
                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
                "response_type": ["code"],
                "scope": ["openid"],
                "state": ["st3"],
                "nonce": ["n3"],
                "code_challenge": [challenge],
                "code_challenge_method": ["S256"],
            }
        )
        hs2 = parse_qs(urlsplit(hub_redir2).query)["state"][0]
        cb2, _ = broker_no_pkce.handle_hub_callback({"state": [hs2], "code": ["hc2"]}, cookie2)
        code2 = parse_qs(urlsplit(cb2).query)["code"][0]
        with self.assertRaises(bridge.TokenError):
            broker_no_pkce.handle_token(
                {
                    "grant_type": ["authorization_code"],
                    "code": [code2],
                    "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
                },
                f"Basic {basic}",
            )

    def test_identity_disjointness_prevents_aaf_github_collision(self):
        gh = bridge.resolve_user_identity("admin", username_email_domain="github.example.org")
        self.assertEqual(gh.sub, "github:admin")
        self.assertEqual(gh.email, "admin@github.example.org")

        aaf = bridge.resolve_user_identity("admin@uni.example.org", username_email_domain="github.example.org")
        self.assertEqual(aaf.sub, "aaf:admin@uni.example.org")
        self.assertNotEqual(gh.sub, aaf.sub)

        with self.assertRaises(bridge.BridgeError):
            bridge.resolve_user_identity("admin@github.example.org", username_email_domain="github.example.org")

    def test_sanitize_ares_next_path(self) -> None:
        # Default /ares allowlist: valid relative paths pass, external/traversal/unallowlisted/CRLF fall back.
        self.assertEqual(bridge.sanitize_ares_next_path("/ares/network"), "/ares/network")
        for bad in (
            "https://evil.example/ares/",
            "//evil.example/ares/",
            "/atlas/",
            "/ares/../hub/login",
            "/ares/%2e%2e/hub/login",
            "/ares/\r\nSet-Cookie: x=1",
        ):
            with self.subTest(prefix="default", bad=bad):
                self.assertEqual(bridge.sanitize_ares_next_path(bad), "/ares/")

        # Multi-prefix allowlist (/ares, /shiny): both prefixes work; traversal & external URLs fall back to first prefix.
        allowed = ("/ares", "/shiny")
        self.assertEqual(bridge.sanitize_ares_next_path("/shiny/", allowed), "/shiny/")
        self.assertEqual(bridge.sanitize_ares_next_path("/shiny/app?tab=dqd", allowed), "/shiny/app?tab=dqd")
        self.assertEqual(bridge.sanitize_ares_next_path("/ares/data", allowed), "/ares/data")
        for bad in (
            "/shiny/../atlas/",
            "/shiny/%2e%2e/atlas/",
            "/atlas/",
            "https://evil.example/shiny/",
        ):
            with self.subTest(prefix="multi", bad=bad):
                self.assertEqual(bridge.sanitize_ares_next_path(bad, allowed), "/ares/")

    def test_ares_forwardauth_session_lifecycle(self):
        now = [2000.0]
        hub = FakeHubClient("bob@uni.example.org")
        broker = bridge.OidcBroker(self._make_config(), self.signer, hub, clock=lambda: now[0])

        hub_redir, state_cookie = broker.start_ares_login("/ares/dqd?source=1")
        hub_state = parse_qs(urlsplit(hub_redir).query)["state"][0]
        final_redir, ares_cookie = broker.handle_hub_callback(
            {"state": [hub_state], "code": ["hc-ares"]}, state_cookie
        )
        self.assertEqual(final_redir, "/ares/dqd?source=1")
        self.assertIsNotNone(ares_cookie)

        ident = broker.verify_ares_session(ares_cookie)
        self.assertIsNotNone(ident)
        self.assertEqual(ident.sub, "aaf:bob@uni.example.org")
        self.assertEqual(hub.user_calls, 1)

        self.assertIsNone(broker.verify_ares_session(ares_cookie + "x"))

        now[0] += 301.0
        hub.fail_status = 401
        self.assertIsNone(broker.verify_ares_session(ares_cookie))
        self.assertEqual(hub.user_calls, 2)

        # Per-user Ares session cap prevents one noisy user from evicting another user's session.
        hub.fail_status = None
        hub.username = "victim@uni.example.org"
        vr, vc = broker.start_ares_login("/ares/")
        vs = parse_qs(urlsplit(vr).query)["state"][0]
        _, victim_cookie = broker.handle_hub_callback({"state": [vs], "code": ["v1"]}, vc)

        hub.username = "flooder@uni.example.org"
        flood_cookies = []
        for i in range(bridge.MAX_ARES_SESSIONS_PER_USER + 4):
            now[0] += 1.0
            fr, fc = broker.start_ares_login("/ares/")
            fs = parse_qs(urlsplit(fr).query)["state"][0]
            _, fcookie = broker.handle_hub_callback({"state": [fs], "code": [f"f{i}"]}, fc)
            flood_cookies.append(fcookie)

        # Flooder's earliest sessions were evicted, while victim's session remains valid.
        self.assertIsNone(broker.verify_ares_session(flood_cookies[0]))
        self.assertIsNotNone(broker.verify_ares_session(flood_cookies[-1]))
        hub.username = "victim@uni.example.org"
        self.assertIsNotNone(broker.verify_ares_session(victim_cookie))

    def test_refresh_rotation_replay_revocation_state_replay_and_basic_auth_decoding(self):
        now = [5000.0]
        hub = FakeHubClient("carol@uni.example.org")
        broker = bridge.OidcBroker(
            self._make_config(
                allow_confidential_no_pkce=True,
                oidc_client_secret="sec+with%20special/chars",
            ),
            self.signer,
            hub,
            clock=lambda: now[0],
        )
        hub_redir, state_cookie = broker.start_authorize(
            {
                "client_id": ["omop-webapi"],
                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
                "response_type": ["code"],
                "scope": ["openid"],
                "state": ["st-rot"],
                "nonce": ["n-rot"],
            }
        )
        hub_state = parse_qs(urlsplit(hub_redir).query)["state"][0]
        cb_redir, _ = broker.handle_hub_callback({"state": [hub_state], "code": ["hc1"]}, state_cookie)

        # Replaying the same state cookie must fail.
        with self.assertRaises(bridge.BridgeError):
            broker.handle_hub_callback({"state": [hub_state], "code": ["hc1"]}, state_cookie)

        oidc_code = parse_qs(urlsplit(cb_redir).query)["code"][0]

        # Wrong client secret fails with 401 invalid_client.
        bad_basic = base64.b64encode(b"omop-webapi:wrong").decode("ascii")
        with self.assertRaises(bridge.TokenError) as bad_ctx:
            broker.handle_token(
                {
                    "grant_type": ["authorization_code"],
                    "code": [oidc_code],
                    "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
                },
                f"Basic {bad_basic}",
            )
        self.assertEqual(bad_ctx.exception.error, "invalid_client")

        # RFC 6749 §2.3.1 URL-encoded Basic Auth secret succeeds.
        encoded_secret = "sec%2Bwith%2520special%2Fchars"
        good_basic = base64.b64encode(f"omop-webapi:{encoded_secret}".encode("ascii")).decode("ascii")
        tok1 = broker.handle_token(
            {
                "grant_type": ["authorization_code"],
                "code": [oidc_code],
                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
            },
            f"Basic {good_basic}",
        )
        rt1 = tok1["refresh_token"]

        # Rotating refresh token issues rt2.
        now[0] += 60.0
        tok2 = broker.handle_token({"grant_type": ["refresh_token"], "refresh_token": [rt1]}, f"Basic {good_basic}")
        rt2 = tok2["refresh_token"]
        self.assertNotEqual(rt1, rt2)

        # Replaying consumed rt1 revokes the entire family (so rt2 also fails!).
        with self.assertRaises(bridge.TokenError):
            broker.handle_token({"grant_type": ["refresh_token"], "refresh_token": [rt1]}, f"Basic {good_basic}")
        with self.assertRaises(bridge.TokenError):
            broker.handle_token({"grant_type": ["refresh_token"], "refresh_token": [rt2]}, f"Basic {good_basic}")

    def test_verify_redirects_browser_to_absolute_public_ares_login_url(self):
        import http.client
        import threading

        cfg = self._make_config(listen_port=0)
        broker = bridge.OidcBroker(cfg, self.signer, FakeHubClient())
        handler_cls = bridge.make_handler(broker)
        server = bridge.BoundedThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "GET",
                "/jh-auth/verify",
                headers={
                    "Accept": "text/html",
                    "X-Forwarded-Method": "GET",
                    "X-Forwarded-Uri": "/ares/",
                },
            )
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 302)
            self.assertEqual(
                resp.getheader("Location"),
                "https://omop.example.org/jh-auth/ares-login?next=%2Fares%2F",
            )
            self.assertEqual(resp.getheader("Server"), "omop-jh-auth")
            self.assertNotIn("Python", resp.getheader("Server") or "")
            self.assertEqual(
                resp.getheader("Content-Security-Policy"),
                "default-src 'none'; frame-ancestors 'none'",
            )
            conn.close()

            # Unhandled HTTP methods (e.g. HEAD/DELETE) must keep security headers & hide Python version.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("HEAD", "/jh-auth/callback")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 501)
            self.assertEqual(resp.getheader("Server"), "omop-jh-auth")
            self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")
            self.assertEqual(
                resp.getheader("Content-Security-Policy"),
                "default-src 'none'; frame-ancestors 'none'",
            )
            conn.close()

            # Duplicate OAuth query parameters (including blank+non-blank) must be rejected.
            for q in ("client_id=a&client_id=b", "client_id=&client_id=b"):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", f"/jh-auth/authorize?{q}")
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 400)
                conn.close()

            # Duplicate callback parameters must be rejected.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/jh-auth/callback?state=a&state=b&code=x")
            resp = conn.getresponse()
            error = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 400)
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")
            self.assertEqual(resp.getheader("Referrer-Policy"), "no-referrer")
            self.assertIn("<main>", error)
            self.assertIn("OMOP VRE Sign-In Error", error)
            self.assertIn("start a new sign-in", error)
            self.assertIn(f'href="{cfg.hub_public_url}/hub/home"', error)
            self.assertNotIn("code=x", error)
            conn.close()

            # Duplicate Content-Length header on /token must be rejected.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.putrequest("POST", "/jh-auth/token")
            conn.putheader("Content-Length", "0")
            conn.putheader("Content-Length", "0")
            conn.endheaders()
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 400)
            conn.close()

            # Duplicate form parameter on /token must be rejected.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            body = (
                f"grant_type=authorization_code&grant_type=refresh_token"
                f"&client_id={broker.config.oidc_client_id}"
                f"&client_secret={broker.config.oidc_client_secret}"
            ).encode("utf-8")
            conn.request(
                "POST",
                "/jh-auth/token",
                body=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 400)
            conn.close()

            # H1 raw-socket smuggling check: GET with non-zero Content-Length & smuggled second request
            # must be rejected with 400 + Connection: close and NEVER parse the smuggled bytes.
            import socket

            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                smuggled = (
                    b"GET /jh-auth/ares-login HTTP/1.1\r\n"
                    b"Host: omop.example.org\r\n\r\n"
                )
                req_bytes = (
                    b"GET /jh-auth/healthz HTTP/1.1\r\n"
                    b"Host: omop.example.org\r\n"
                    + f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii")
                    + smuggled
                )
                sock.sendall(req_bytes)
                raw_resp = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw_resp += chunk
                self.assertTrue(raw_resp.startswith(b"HTTP/1.1 400 "))
                self.assertIn(b"Connection: close", raw_resp)
                # Server closed after one response — smuggled /ares-login must NOT appear.
                self.assertNotIn(b"HTTP/1.1 302", raw_resp)

            # L3: malformed request line must still return a response with security headers.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"BADREQUEST\r\n\r\n")
                raw_bad = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw_bad += chunk
                self.assertTrue(raw_bad.startswith(b"HTTP/1.1 400 "))
                self.assertIn(b"X-Content-Type-Options: nosniff", raw_bad)

            # L4: incomplete POST body must be rejected with 400.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(
                    b"POST /jh-auth/token HTTP/1.1\r\n"
                    b"Host: omop.example.org\r\n"
                    b"Content-Length: 50\r\n\r\n"
                    b"short"
                )
                sock.shutdown(socket.SHUT_WR)
                raw_short = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw_short += chunk
                self.assertTrue(raw_short.startswith(b"HTTP/1.1 400 "))
        finally:
            server.shutdown()
            server.server_close()

    def test_discovery_split_horizon_and_jwks_rs256_verification(self) -> None:
        # 1. Split-horizon discovery over HTTP for internal_oidc_endpoints=True vs False.
        for internal in (True, False):
            with self.subTest(internal_oidc_endpoints=internal):
                cfg = self._make_config(listen_port=0, internal_oidc_endpoints=internal)
                broker = bridge.OidcBroker(cfg, self.signer, FakeHubClient())
                server = bridge.BoundedThreadingHTTPServer(("127.0.0.1", 0), bridge.make_handler(broker))
                port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", "/jh-auth/.well-known/openid-configuration")
                    resp = conn.getresponse()
                    doc = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(doc["issuer"], "https://omop.example.org/jh-auth")
                    self.assertEqual(
                        doc["authorization_endpoint"],
                        "https://omop.example.org/jh-auth/authorize",
                    )
                    expected_backend = (
                        "http://omop-jh-auth:8080/jh-auth"
                        if internal
                        else "https://omop.example.org/jh-auth"
                    )
                    self.assertEqual(doc["token_endpoint"], f"{expected_backend}/token")
                    self.assertEqual(doc["jwks_uri"], f"{expected_backend}/.well-known/jwks.json")

                    # Fetch JWKS over HTTP and cryptographically verify a minted RS256 id_token.
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", "/jh-auth/.well-known/jwks.json")
                    jwks_resp = conn.getresponse()
                    jwks = json.loads(jwks_resp.read().decode("utf-8"))
                    conn.close()
                    self.assertEqual(jwks_resp.status, 200)
                    self.assertEqual(len(jwks["keys"]), 1)
                    jwk = jwks["keys"][0]
                    self.assertEqual(jwk["kty"], "RSA")
                    self.assertEqual(jwk["alg"], "RS256")

                    if internal:
                        verifier = "v" * 48
                        challenge = bridge.b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
                        hub_redir, cookie = broker.start_authorize(
                            {
                                "client_id": ["omop-webapi"],
                                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
                                "response_type": ["code"],
                                "scope": ["openid email"],
                                "state": ["st-sig"],
                                "nonce": ["n-sig"],
                                "code_challenge": [challenge],
                                "code_challenge_method": ["S256"],
                            }
                        )
                        hub_state = parse_qs(urlsplit(hub_redir).query)["state"][0]
                        cb_redir, _ = broker.handle_hub_callback(
                            {"state": [hub_state], "code": ["hc-sig"]}, cookie
                        )
                        oidc_code = parse_qs(urlsplit(cb_redir).query)["code"][0]
                        basic = base64.b64encode(b"omop-webapi:oidc-secret-1").decode("ascii")
                        tok = broker.handle_token(
                            {
                                "grant_type": ["authorization_code"],
                                "code": [oidc_code],
                                "redirect_uri": ["https://omop.example.org/WebAPI/user/oauth/callback/openid"],
                                "code_verifier": [verifier],
                            },
                            f"Basic {basic}",
                        )
                        self._verify_rs256_against_jwk(tok["id_token"], jwk, expect_valid=True)
                        # Tampering with payload claims must invalidate the RS256 signature.
                        hdr, pay, sig = tok["id_token"].split(".")
                        tampered_claims = json.loads(bridge.b64url_decode(pay).decode("utf-8"))
                        tampered_claims["sub"] = "aaf:admin@uni.example.org"
                        tampered_pay = bridge.b64url_encode(
                            json.dumps(tampered_claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
                        )
                        self._verify_rs256_against_jwk(
                            f"{hdr}.{tampered_pay}.{sig}", jwk, expect_valid=False
                        )
                finally:
                    server.shutdown()
                    server.server_close()

    def test_verify_returns_401_for_non_browser_api_requests(self) -> None:
        cfg = self._make_config(listen_port=0)
        broker = bridge.OidcBroker(cfg, self.signer, FakeHubClient())
        server = bridge.BoundedThreadingHTTPServer(("127.0.0.1", 0), bridge.make_handler(broker))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cases = [
                (
                    "json_accept",
                    {"Accept": "application/json", "X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/ares/data/index.json"},
                ),
                (
                    "post_method",
                    {"Accept": "text/html", "X-Forwarded-Method": "POST", "X-Forwarded-Uri": "/ares/"},
                ),
                (
                    "cors_fetch_mode",
                    {"Accept": "text/html", "Sec-Fetch-Mode": "cors", "X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/ares/"},
                ),
            ]
            for name, hdrs in cases:
                with self.subTest(case=name):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", "/jh-auth/verify", headers=hdrs)
                    resp = conn.getresponse()
                    body = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    self.assertEqual(resp.status, 401)
                    self.assertIsNone(resp.getheader("Location"))
                    self.assertEqual(body, {"error": "unauthorized"})
        finally:
            server.shutdown()
            server.server_close()

    def test_no_redirect_handler_rejects_3xx(self) -> None:
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class RedirectServer(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/steal")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, fmt: str, *args) -> None:
                pass

        srv = HTTPServer(("127.0.0.1", 0), RedirectServer)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            req = bridge.Request(
                f"http://127.0.0.1:{port}/hub/api/user",
                headers={"Authorization": "token secret-token"},
            )
            with self.assertRaises(bridge.HTTPError) as ctx:
                bridge._NO_REDIRECT_OPENER.open(req, timeout=5)
            self.assertEqual(ctx.exception.code, 302)
            ctx.exception.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
