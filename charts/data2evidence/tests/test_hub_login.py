"""JupyterHub federation and first-login behavior for the training portal."""
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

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
        import base64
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
