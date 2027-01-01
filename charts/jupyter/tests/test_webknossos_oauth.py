"""Unit tests for JupyterHub WEBKNOSSOS OAuth2 client registration."""

from __future__ import annotations

import hashlib
import os
import pathlib
import re
import sys
import types
import unittest
from unittest import mock


FILES_DIR = pathlib.Path(__file__).resolve().parents[1] / "files"
if str(FILES_DIR) not in sys.path:
    sys.path.insert(0, str(FILES_DIR))

import webknossos_oauth  # noqa: E402


def make_config_obj(services=None, load_roles=None):
    c = types.SimpleNamespace()
    c.JupyterHub = types.SimpleNamespace(
        services=list(services or []),
        load_roles=list(load_roles or []),
    )
    return c


class WebknossosOAuthInstallTest(unittest.TestCase):
    def test_registers_service_and_user_role_scope(self):
        with self.subTest("creates user role alongside existing services and roles"):
            c = make_config_obj(
                services=[{"name": "prometheus", "api_token": "tok"}],
                load_roles=[{"name": "prometheus", "scopes": ["read:metrics"]}],
            )
            cfg = {
                "enabled": True,
                "serviceName": "webknossos",
                "clientId": "service-webknossos",
                "redirectUri": "https://webknossos.example.org/jh-auth/callback",
            }
            with mock.patch.dict(os.environ, {"WEBKNOSSOS_OAUTH_CLIENT_SECRET": "sec-123"}, clear=False):
                webknossos_oauth.install(c, lambda key, default=None: cfg)

            self.assertEqual(len(c.JupyterHub.services), 2)
            wk_svc = [s for s in c.JupyterHub.services if s["name"] == "webknossos"][0]
            self.assertEqual(wk_svc["oauth_client_id"], "service-webknossos")
            self.assertEqual(
                wk_svc["oauth_redirect_uri"],
                "https://webknossos.example.org/jh-auth/callback",
            )
            self.assertEqual(wk_svc["api_token"], "sec-123")
            self.assertTrue(wk_svc["oauth_no_confirm"])
            self.assertEqual(wk_svc["oauth_client_allowed_scopes"], [])

            user_role = [r for r in c.JupyterHub.load_roles if r["name"] == "user"][0]
            self.assertEqual(
                user_role["scopes"],
                ["self", "access:services!service=webknossos"],
            )

        with self.subTest("extends existing user role idempotently without duplication"):
            c = make_config_obj(
                load_roles=[{"name": "user", "scopes": ["self", "read:users:shares"]}]
            )
            cfg = {
                "enabled": True,
                "redirectUri": "https://webknossos.example.org/jh-auth/callback",
            }
            with mock.patch.dict(os.environ, {"WEBKNOSSOS_OAUTH_CLIENT_SECRET": "sec-123"}, clear=False):
                webknossos_oauth.install(c, lambda key, default=None: cfg)
                webknossos_oauth.install(c, lambda key, default=None: cfg)

            user_roles = [r for r in c.JupyterHub.load_roles if r["name"] == "user"]
            self.assertEqual(len(user_roles), 1)
            self.assertEqual(
                user_roles[0]["scopes"],
                ["self", "read:users:shares", "access:services!service=webknossos"],
            )

    def test_rejects_non_https_redirect_uri_and_invalid_client_id_prefix(self):
        with mock.patch.dict(os.environ, {"WEBKNOSSOS_OAUTH_CLIENT_SECRET": "sec-123"}, clear=False):
            for bad_cfg, expected_msg in (
                (
                    {"enabled": True, "redirectUri": "http://webknossos.example.org/jh-auth/callback"},
                    "https://",
                ),
                (
                    {"enabled": True, "redirectUri": ""},
                    "https://",
                ),
                (
                    {
                        "enabled": True,
                        "clientId": "webknossos-no-prefix",
                        "redirectUri": "https://webknossos.example.org/jh-auth/callback",
                    },
                    "service-",
                ),
            ):
                with self.subTest(bad_cfg=bad_cfg):
                    c = make_config_obj()
                    with self.assertRaisesRegex(ValueError, expected_msg):
                        webknossos_oauth.install(c, lambda key, default=None, cfg=bad_cfg: cfg)

    def test_fails_fast_when_secret_missing(self):
        c = make_config_obj()
        cfg = {
            "enabled": True,
            "redirectUri": "https://webknossos.example.org/jh-auth/callback",
        }
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                webknossos_oauth.install(c, lambda key, default=None: cfg)

    def test_values_module_sha256_matches_file_for_hub_rollout(self):
        chart_dir = FILES_DIR.parent
        module_bytes = (FILES_DIR / "webknossos_oauth.py").read_bytes()
        expected = hashlib.sha256(module_bytes).hexdigest()[:12]
        values_text = (chart_dir / "values.yaml").read_text(encoding="utf-8")
        match = re.search(r'webknossosOAuthModuleSha256:\s*"([0-9a-f]{12})"', values_text)
        self.assertIsNotNone(match, "webknossosOAuthModuleSha256 missing from values.yaml")
        self.assertEqual(match.group(1), expected)


if __name__ == "__main__":
    unittest.main()
