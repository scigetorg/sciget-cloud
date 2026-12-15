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
import webknossos_oauth  # noqa: E402


def make_config_obj(services=None, load_roles=None):
    c = types.SimpleNamespace()
    c.JupyterHub = types.SimpleNamespace(
        services=list(services or []),
        load_roles=list(load_roles or []),
    )
    return c


class OpenMetadataOAuthInstallTest(unittest.TestCase):
    def test_noop_when_disabled(self):
        c = make_config_obj()
        openmetadata_oauth.install(c, lambda key, default=None: {"enabled": False})
        self.assertEqual(c.JupyterHub.services, [])
        self.assertEqual(c.JupyterHub.load_roles, [])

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

        self.assertEqual(len(c.JupyterHub.services), 2)
        om_svc = [s for s in c.JupyterHub.services if s["name"] == "openmetadata"][0]
        self.assertEqual(om_svc["oauth_client_id"], "service-openmetadata")
        self.assertEqual(
            om_svc["oauth_redirect_uri"],
            "https://openmetadata.example.org/jh-auth/callback",
        )
        self.assertEqual(om_svc["api_token"], "sec-om-123")
        self.assertTrue(om_svc["oauth_no_confirm"])
        self.assertEqual(om_svc["oauth_client_allowed_scopes"], [])

        user_role = [r for r in c.JupyterHub.load_roles if r["name"] == "user"][0]
        self.assertEqual(
            user_role["scopes"],
            ["self", "access:services!service=openmetadata"],
        )

    def test_coexists_with_webknossos_oauth_without_clobbering(self):
        c = make_config_obj()
        wk_cfg = {
            "enabled": True,
            "redirectUri": "https://webknossos.example.org/jh-auth/callback",
        }
        om_cfg = {
            "enabled": True,
            "redirectUri": "https://openmetadata.example.org/jh-auth/callback",
        }
        with mock.patch.dict(
            os.environ,
            {
                "WEBKNOSSOS_OAUTH_CLIENT_SECRET": "sec-wk",
                "OPENMETADATA_OAUTH_CLIENT_SECRET": "sec-om",
            },
            clear=False,
        ):
            webknossos_oauth.install(c, lambda key, default=None: wk_cfg)
            openmetadata_oauth.install(c, lambda key, default=None: om_cfg)
            openmetadata_oauth.install(c, lambda key, default=None: om_cfg)

        service_names = [s["name"] for s in c.JupyterHub.services]
        self.assertEqual(service_names, ["webknossos", "openmetadata"])
        user_roles = [r for r in c.JupyterHub.load_roles if r["name"] == "user"]
        self.assertEqual(len(user_roles), 1)
        self.assertEqual(
            user_roles[0]["scopes"],
            [
                "self",
                "access:services!service=webknossos",
                "access:services!service=openmetadata",
            ],
        )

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
