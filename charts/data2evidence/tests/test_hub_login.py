"""JupyterHub federation and first-login behavior for the training portal."""
import base64
import hashlib
import hmac
import http.client
import io
import json
import os
from pathlib import Path
import socket
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import hub_login as login


class HubLoginTest(unittest.TestCase):
    def test_login_preserves_signed_parameters_and_stops_on_failure(self):
        self.assertIsNone(login.login_redirect("manual=true"))
        self.assertIsNone(login.login_redirect("error=denied&sig=abc"))
        path = login.login_redirect("state=a%2Bb&prompt=login&sig=A%2FB")
        params = parse_qs(urlsplit(path).query)
        self.assertEqual(params["provider"], ["jupyterhub"])
        self.assertEqual(params["redirect_to"], ["/trex/oidc/oauth2/authorize?state=a%2Bb&sig=A%2FB"])

    @patch.dict(os.environ, SUBJECT_KEY="local-test-key")
    @patch.object(login.bridge.HubClient, "fetch_user")
    def test_researcher_accounts_are_stable_and_disjoint(self, fetch):
        client = login.ResearcherClient(None)
        fetch.return_value = {"kind": "user", "name": "alpha"}
        first = client.fetch_user("test")["name"]
        self.assertRegex(first, r"^[a-f0-9]{40}@hub\.invalid$")
        self.assertEqual(first, client.fetch_user("other")["name"])
        fetch.return_value = {"kind": "user", "name": "beta"}
        self.assertNotEqual(first, client.fetch_user("test")["name"])
        fetch.return_value = {"kind": "service", "name": "alpha"}
        with self.assertRaises(login.bridge.BridgeError):
            client.fetch_user("test")

    @patch.dict(os.environ, SUBJECT_KEY="local-test-key")
    @patch.object(login.bridge.HubClient, "fetch_user")
    def test_signer_sets_pseudonym_name_and_preserves_sub_and_email(self, fetch):
        captured = []

        def fake_super_sign(self_signer, claims):
            captured.append(claims)
            return "signed.jwt.token"

        signer = object.__new__(login.ResearcherSigner)
        config = SimpleNamespace(
            issuer="https://d2e.example.org/jh-auth",
            oidc_client_id="d2e-hub",
            id_token_ttl_seconds=900,
        )
        client = login.ResearcherClient(None)
        broker = login.ResearcherBroker(config, signer, client)

        with patch.object(login.bridge.OpenSslRsaSigner, "sign_jwt", fake_super_sign):
            for hub_user in ("alice@uni.example.edu", "bob-researcher"):
                fetch.return_value = {"kind": "user", "name": hub_user}
                resolved_hub = client.fetch_user("tok")
                identity = login.bridge.resolve_user_identity(resolved_hub["name"])
                token = broker._mint_id_token(identity, nonce="n1", now=1700000000.0)
                self.assertEqual(token, "signed.jwt.token")

                expected_digest = hmac.new(
                    b"local-test-key", hub_user.encode(), hashlib.sha256
                ).hexdigest()[:40]
                expected_email = f"{expected_digest}@hub.invalid"
                claims = captured[-1]
                self.assertEqual(claims["sub"], expected_email)
                self.assertEqual(claims["email"], expected_email)
                self.assertEqual(claims["preferred_username"], expected_email)
                self.assertTrue(claims["email_verified"])
                self.assertEqual(claims["name"], f"Researcher {expected_digest[:8]}")
                # Raw Hub username must never appear in any claim.
                for val in claims.values():
                    if isinstance(val, str):
                        self.assertNotIn(hub_user, val)
                        self.assertNotIn("alice", val)
                        self.assertNotIn("bob", val)

            self.assertNotEqual(captured[0]["name"], captured[1]["name"])

            # Reject unexpected or malformed researcher identities.
            for bad_claims in (
                {},
                {"email": None},
                {"email": "alice@example.org"},
                {"email": "@hub.invalid"},
                {"email": "short@hub.invalid"},
                {"email": ("A" * 40) + "@hub.invalid"},
                {"email": ("g" * 40) + "@hub.invalid"},
                {"email": ("a" * 39) + "@hub.invalid"},
                {"email": ("a" * 41) + "@hub.invalid"},
                {"email": ("a" * 40) + "@sub.hub.invalid"},
            ):
                with self.subTest(bad_claims), self.assertRaises(ValueError):
                    signer.sign_jwt(bad_claims)

    @patch.object(login.bridge._NO_REDIRECT_OPENER, "open")
    def test_first_login_syncs_then_refreshes_before_returning(self, send):
        config = SimpleNamespace(public_origin="https://d2e.example.org")
        form = dict(grant_type="authorization_code", client_id="d2e-webapi",
                    redirect_uri=config.public_origin + "/d2e/portal/login-callback")
        payload = base64.urlsafe_b64encode(b'{"sub":"one","roles":[]}').decode()
        responses = [
            dict(access_token=f"x.{payload}.y", refresh_token="old", id_token="original"),
            {},
            dict(access_token="scoped", refresh_token="rotated", id_token="second"),
        ]
        send.side_effect = [io.BytesIO(json.dumps(r).encode()) for r in responses]
        tokens = login.portal_tokens(form, config)
        self.assertEqual(tokens, dict(access_token="scoped", refresh_token="rotated", id_token="original"))
        requests = [call.args[0] for call in send.call_args_list]
        self.assertEqual(json.loads(requests[1].data), {"userId": "one", "sync": True})
        self.assertEqual(parse_qs(requests[2].data)[b"refresh_token"], [b"old"])
        for field, value in [("grant_type", "password"), ("client_id", "other"),
                             ("redirect_uri", "https://elsewhere.example.org")]:
            with self.assertRaises(ValueError):
                login.portal_tokens({**form, field: value}, config)
        self.assertEqual(send.call_count, 3)

    @patch.object(login.bridge._NO_REDIRECT_OPENER, "open")
    def test_portal_tokens_short_circuit_refresh_and_extra_key_rejection(self, send):
        config = SimpleNamespace(public_origin="https://d2e.example.org")
        callback = config.public_origin + "/d2e/portal/login-callback"

        # 1. Existing non-empty roles short-circuits after a single token exchange (no sync/refresh).
        payload = base64.urlsafe_b64encode(b'{"sub":"one","roles":["researcher"]}').decode()
        existing = dict(access_token=f"x.{payload}.y", refresh_token="rt-1", id_token="id-1")
        send.return_value = io.BytesIO(json.dumps(existing).encode())
        result = login.portal_tokens(
            dict(grant_type="authorization_code", client_id="d2e-webapi", redirect_uri=callback, code="c1"),
            config,
        )
        self.assertEqual(result, existing)
        self.assertEqual(send.call_count, 1)

        # 2. refresh_token grant passes straight through in one HTTP call.
        send.reset_mock()
        refreshed = dict(access_token="new-access", refresh_token="rt-2")
        send.return_value = io.BytesIO(json.dumps(refreshed).encode())
        rt_result = login.portal_tokens(
            dict(grant_type="refresh_token", client_id="d2e-webapi", refresh_token="rt-1"),
            config,
        )
        self.assertEqual(rt_result, refreshed)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(parse_qs(send.call_args.args[0].data)[b"grant_type"], [b"refresh_token"])

        # 3. Extra unexpected form keys are rejected before any outbound call.
        send.reset_mock()
        for bad_form in (
            dict(grant_type="authorization_code", client_id="d2e-webapi", redirect_uri=callback, scope="admin"),
            dict(grant_type="authorization_code", client_id="d2e-webapi", redirect_uri=callback, refresh_token="rt"),
            dict(grant_type="refresh_token", client_id="d2e-webapi", refresh_token="rt-1", code="c1"),
            dict(grant_type="refresh_token", client_id="d2e-webapi", refresh_token="rt-1", extra="1"),
        ):
            with self.subTest(bad_form=bad_form), self.assertRaises(ValueError):
                login.portal_tokens(bad_form, config)
        self.assertEqual(send.call_count, 0)

    def test_researcher_broker_injects_nonce_when_omitted_and_preserves_explicit(self):
        cfg = login.bridge.BridgeConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            path_prefix="/jh-auth",
            public_origin="https://d2e.example.org",
            internal_origin="http://127.0.0.1:9081",
            internal_oidc_endpoints=True,
            oidc_client_id="d2e-hub",
            oidc_client_secret="oidc-secret-1",
            oidc_redirect_uri="https://d2e.example.org/trex/auth/v1/callback",
            oidc_signing_key_path=Path("/nonexistent"),
            hub_public_url="https://hub.example.org",
            hub_internal_url="http://hub.jupyter.svc.cluster.local:8081",
            hub_oauth_client_id="service-d2e",
            hub_oauth_client_secret="hub-secret-2",
            state_cookie_secret="cookie-secret-3",
        )
        broker = login.ResearcherBroker(cfg, SimpleNamespace(), SimpleNamespace())
        challenge = login.bridge.b64url_encode(hashlib.sha256(b"v" * 48).digest())
        base_params = {
            "client_id": ["d2e-hub"],
            "redirect_uri": ["https://d2e.example.org/trex/auth/v1/callback"],
            "response_type": ["code"],
            "scope": ["openid email profile"],
            "state": ["st-1"],
            "code_challenge": [challenge],
            "code_challenge_method": ["S256"],
        }

        # Omitted nonce -> ResearcherBroker injects a generated nonce rather than failing.
        redir, cookie = broker.start_authorize(base_params)
        self.assertIsNotNone(cookie)
        hub_state = parse_qs(urlsplit(redir).query)["state"][0]
        txn = login.bridge.verify_pending_txn_cookie(cookie, hub_state, cfg.state_cookie_secret)
        self.assertIsNotNone(txn)
        self.assertTrue(txn.oidc_nonce)

        # Explicit nonce is preserved verbatim.
        redir2, cookie2 = broker.start_authorize({**base_params, "nonce": ["caller-nonce"]})
        self.assertIsNotNone(cookie2)
        hub_state2 = parse_qs(urlsplit(redir2).query)["state"][0]
        txn2 = login.bridge.verify_pending_txn_cookie(cookie2, hub_state2, cfg.state_cookie_secret)
        self.assertIsNotNone(txn2)
        self.assertEqual(txn2.oidc_nonce, "caller-nonce")

    def test_handler_http_token_validation_and_login_redirect(self):
        cfg = login.bridge.BridgeConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            path_prefix="/jh-auth",
            public_origin="https://d2e.example.org",
            internal_origin="http://127.0.0.1:9081",
            internal_oidc_endpoints=True,
            oidc_client_id="d2e-hub",
            oidc_client_secret="oidc-secret-1",
            oidc_redirect_uri="https://d2e.example.org/trex/auth/v1/callback",
            oidc_signing_key_path=Path("/nonexistent"),
            hub_public_url="https://hub.example.org",
            hub_internal_url="http://hub.jupyter.svc.cluster.local:8081",
            hub_oauth_client_id="service-d2e",
            hub_oauth_client_secret="hub-secret-2",
            state_cookie_secret="cookie-secret-3",
        )
        captured_handler = {}

        def fake_server(_addr, handler_cls):
            captured_handler["cls"] = handler_cls
            return SimpleNamespace(serve_forever=lambda: None)

        with (
            patch.object(login.bridge.BridgeConfig, "from_env", return_value=cfg),
            patch.object(login, "ResearcherSigner", return_value=SimpleNamespace()),
            patch.object(login.bridge, "BoundedThreadingHTTPServer", side_effect=fake_server),
        ):
            login.main()

        server = login.bridge.BoundedThreadingHTTPServer(("127.0.0.1", 0), captured_handler["cls"])
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. GET /d2e-login/ redirects with Cache-Control: no-store for signed requests.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/d2e-login/?state=a%2Bb&prompt=login&sig=A%2FB")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            self.assertEqual(resp.status, 302)
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")
            self.assertTrue((resp.getheader("Location") or "").startswith("/trex/auth/v1/authorize?"))

            # 2. GET /d2e-login/ returns 403 HTML error page on error or missing sig.
            for query in ("error=denied&sig=abc", "manual=true"):
                with self.subTest(login_query=query):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", f"/d2e-login/?{query}")
                    resp = conn.getresponse()
                    body = resp.read().decode("utf-8")
                    conn.close()
                    self.assertEqual(resp.status, 403)
                    self.assertIn("text/html", resp.getheader("Content-Type") or "")
                    self.assertIn("JupyterHub sign-in failed", body)

            # 3. POST /d2e/oauth/token rejects duplicate form params -> 400 invalid_request.
            dup_body = b"grant_type=authorization_code&grant_type=refresh_token&client_id=d2e-webapi"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/d2e/oauth/token",
                body=dup_body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            conn.close()
            self.assertEqual(resp.status, 400)
            self.assertEqual(data, {"error": "invalid_request"})

            # 4. POST /d2e/oauth/token rejects missing Content-Length, duplicate Content-Length,
            #    and Transfer-Encoding -> 400 invalid_request.
            raw_bad_requests = [
                (
                    "missing_content_length",
                    b"POST /d2e/oauth/token HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Type: application/x-www-form-urlencoded\r\n\r\n",
                ),
                (
                    "duplicate_content_length",
                    b"POST /d2e/oauth/token HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Type: application/x-www-form-urlencoded\r\n"
                    b"Content-Length: 10\r\n"
                    b"Content-Length: 10\r\n\r\n"
                    b"a=1&b=2&c=",
                ),
                (
                    "transfer_encoding",
                    b"POST /d2e/oauth/token HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Type: application/x-www-form-urlencoded\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"Content-Length: 5\r\n\r\n"
                    b"0\r\n\r\n",
                ),
            ]
            for name, raw_req in raw_bad_requests:
                with self.subTest(raw_req=name):
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                        sock.sendall(raw_req)
                        raw_resp = b""
                        while True:
                            chunk = sock.recv(4096)
                            if not chunk:
                                break
                            raw_resp += chunk
                    self.assertTrue(raw_resp.startswith(b"HTTP/1.1 400 "), raw_resp)
                    self.assertIn(b'{"error":"invalid_request"}', raw_resp)

            # 5. Upstream HTTPError on POST /d2e/oauth/token maps to invalid_grant with upstream status.
            valid_body = urlencode(
                {"grant_type": "refresh_token", "client_id": "d2e-webapi", "refresh_token": "rt-bad"}
            ).encode("utf-8")
            with patch.object(
                login.bridge._NO_REDIRECT_OPENER,
                "open",
                side_effect=HTTPError("http://127.0.0.1:33001/d2e/oauth/token", 401, "Unauthorized", {}, None),
            ):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/d2e/oauth/token",
                    body=valid_body,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                conn.close()
                self.assertEqual(resp.status, 401)
                self.assertEqual(data, {"error": "invalid_grant"})
        finally:
            server.shutdown()
            server.server_close()
