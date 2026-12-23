"""JupyterHub federation and first-login behavior for the training portal."""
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
