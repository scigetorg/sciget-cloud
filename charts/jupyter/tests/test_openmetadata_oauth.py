"""Unit tests for JupyterHub OpenMetadata OAuth2 client registration."""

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

import openmetadata_oauth  # noqa: E402


def make_config_obj(services=None, load_roles=None):
    c = types.SimpleNamespace()
    c.JupyterHub = types.SimpleNamespace(
        services=list(services or []),
        load_roles=list(load_roles or []),
    )
    return c


class OpenMetadataOAuthInstallTest(unittest.TestCase):
    def test_registers_service_and_user_role_scope(self):
        c = make_config_obj(
            services=[{"name": "prometheus", "api_token": "tok"}],
            load_roles=[{"name": "prometheus", "scopes": ["read:metrics"]}],
        )
        cfg = {
            "enabled": True,
            "serviceName": "openmetadata",
            "clientId": "service-openmetadata",
            "redirectUri": "https://openmetadata.example.org/jh-auth/callback",
        }
        with mock.patch.dict(
            os.environ, {"OPENMETADATA_OAUTH_CLIENT_SECRET": "sec-om-123"}, clear=False
        ):
            openmetadata_oauth.install(c, lambda key, default=None: cfg)
            openmetadata_oauth.install(c, lambda key, default=None: cfg)

        self.assertEqual([s["name"] for s in c.JupyterHub.services], ["prometheus", "openmetadata"])
        om_svc = [s for s in c.JupyterHub.services if s["name"] == "openmetadata"][0]
        self.assertEqual(om_svc["oauth_client_id"], "service-openmetadata")
        self.assertEqual(
            om_svc["oauth_redirect_uri"],
            "https://openmetadata.example.org/jh-auth/callback",
        )
        self.assertEqual(om_svc["api_token"], "sec-om-123")
        self.assertTrue(om_svc["oauth_no_confirm"])
        self.assertEqual(om_svc["oauth_client_allowed_scopes"], [])

        user_roles = [r for r in c.JupyterHub.load_roles if r["name"] == "user"]
        self.assertEqual(len(user_roles), 1)
        self.assertEqual(
            user_roles[0]["scopes"],
            ["self", "access:services!service=openmetadata"],
        )

    def test_rejects_non_https_redirect_uri_and_invalid_client_id_prefix(self):
        with mock.patch.dict(
            os.environ, {"OPENMETADATA_OAUTH_CLIENT_SECRET": "sec-om-123"}, clear=False
        ):
            for bad_cfg, expected_msg in (
                (
                    {"enabled": True, "redirectUri": "http://openmetadata.example.org/jh-auth/callback"},
                    "https://",
                ),
                (
                    {"enabled": True, "redirectUri": ""},
                    "https://",
                ),
                (
                    {
                        "enabled": True,
                        "clientId": "openmetadata-no-prefix",
                        "redirectUri": "https://openmetadata.example.org/jh-auth/callback",
                    },
                    "service-",
                ),
            ):
                with self.subTest(bad_cfg=bad_cfg):
                    c = make_config_obj()
                    with self.assertRaisesRegex(ValueError, expected_msg):
                        openmetadata_oauth.install(c, lambda key, default=None, cfg=bad_cfg: cfg)

    def test_fails_fast_when_secret_missing(self):
        c = make_config_obj()
        cfg = {
            "enabled": True,
            "redirectUri": "https://openmetadata.example.org/jh-auth/callback",
        }
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                openmetadata_oauth.install(c, lambda key, default=None: cfg)

    def test_values_module_sha256_matches_file_for_hub_rollout(self):
        chart_dir = FILES_DIR.parent
        module_bytes = (FILES_DIR / "openmetadata_oauth.py").read_bytes()
        expected = hashlib.sha256(module_bytes).hexdigest()[:12]
        values_text = (chart_dir / "values.yaml").read_text(encoding="utf-8")
        match = re.search(
            r'openmetadataOAuthModuleSha256:\s*"([0-9a-f]{12})"', values_text
        )
        self.assertIsNotNone(
            match, "openmetadataOAuthModuleSha256 missing from values.yaml"
        )
        self.assertEqual(match.group(1), expected)


if __name__ == "__main__":
    unittest.main()
