"""Unit tests for JupyterHub OMOP OAuth2 client registration."""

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

import omop_oauth  # noqa: E402
import openmetadata_oauth  # noqa: E402
import webknossos_oauth  # noqa: E402


def make_config_obj(services=None, load_roles=None):
    c = types.SimpleNamespace()
    c.JupyterHub = types.SimpleNamespace(
        services=list(services or []),
        load_roles=list(load_roles or []),
    )
    return c


class OmopOAuthInstallTest(unittest.TestCase):
    def test_noop_when_disabled(self):
        c = make_config_obj()
        omop_oauth.install(c, lambda key, default=None: {"enabled": False})
        self.assertEqual(c.JupyterHub.services, [])
        self.assertEqual(c.JupyterHub.load_roles, [])

    def test_registers_service_and_coexists_with_webknossos_and_openmetadata(self):
        c = make_config_obj()
        with mock.patch.dict(
            os.environ,
            {
                "WEBKNOSSOS_OAUTH_CLIENT_SECRET": "sec-wk",
                "OPENMETADATA_OAUTH_CLIENT_SECRET": "sec-om",
                "OMOP_OAUTH_CLIENT_SECRET": "sec-omop",
            },
            clear=False,
        ):
            webknossos_oauth.install(
                c,
                lambda k, d=None: {"enabled": True, "redirectUri": "https://wk.example.org/jh-auth/callback"},
            )
            openmetadata_oauth.install(
                c,
                lambda k, d=None: {"enabled": True, "redirectUri": "https://om.example.org/jh-auth/callback"},
            )
            omop_oauth.install(
                c,
                lambda k, d=None: {"enabled": True, "redirectUri": "https://omop.example.org/jh-auth/callback"},
            )

        self.assertEqual([s["name"] for s in c.JupyterHub.services], ["webknossos", "openmetadata", "omop"])
        user_role = [r for r in c.JupyterHub.load_roles if r["name"] == "user"][0]
        self.assertEqual(
            user_role["scopes"],
            [
                "self",
                "access:services!service=webknossos",
                "access:services!service=openmetadata",
                "access:services!service=omop",
            ],
        )

    def test_supports_scoped_training_group_role(self):
        c = make_config_obj()
        cfg = {
            "enabled": True,
            "redirectUri": "https://omop.example.org/jh-auth/callback",
            "roleName": "omop-trainees",
            "roleGroups": ["omop-2027"],
        }
        with mock.patch.dict(os.environ, {"OMOP_OAUTH_CLIENT_SECRET": "sec-omop"}, clear=False):
            omop_oauth.install(c, lambda k, d=None: cfg)
        role = [r for r in c.JupyterHub.load_roles if r["name"] == "omop-trainees"][0]
        self.assertEqual(role["scopes"], ["access:services!service=omop"])
        self.assertEqual(role["groups"], ["omop-2027"])

    def test_rejects_role_groups_with_user_role_or_conflicting_existing_role(self):
        with mock.patch.dict(os.environ, {"OMOP_OAUTH_CLIENT_SECRET": "sec-omop"}, clear=False):
            c1 = make_config_obj()
            with self.assertRaises(ValueError):
                omop_oauth.install(
                    c1,
                    lambda k, d=None: {
                        "enabled": True,
                        "redirectUri": "https://omop.example.org/jh-auth/callback",
                        "roleName": "user",
                        "roleGroups": ["omop-2027"],
                    },
                )

            c2 = make_config_obj(
                load_roles=[{"name": "omop-trainees", "groups": ["other-group"], "scopes": ["self"]}]
            )
            with self.assertRaises(ValueError):
                omop_oauth.install(
                    c2,
                    lambda k, d=None: {
                        "enabled": True,
                        "redirectUri": "https://omop.example.org/jh-auth/callback",
                        "roleName": "omop-trainees",
                        "roleGroups": ["omop-2027"],
                    },
                )

    def test_fails_fast_when_secret_missing(self):
        c = make_config_obj()
        cfg = {"enabled": True, "redirectUri": "https://omop.example.org/jh-auth/callback"}
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                omop_oauth.install(c, lambda k, d=None: cfg)

    def test_values_module_sha256_matches_file_for_hub_rollout(self):
        chart_dir = FILES_DIR.parent
        expected = hashlib.sha256((FILES_DIR / "omop_oauth.py").read_bytes()).hexdigest()[:12]
        values_text = (chart_dir / "values.yaml").read_text(encoding="utf-8")
        match = re.search(r'omopOAuthModuleSha256:\s*"([0-9a-f]{12})"', values_text)
        self.assertIsNotNone(match, "omopOAuthModuleSha256 missing from values.yaml")
        self.assertEqual(match.group(1), expected)

    def test_omop_mounts_hook_chains_and_enforces_startswith_image_filter(self):
        import asyncio
        import yaml

        values = yaml.safe_load((FILES_DIR.parent / "values.yaml").read_text(encoding="utf-8"))
        code = values["jupyterhub"]["hub"]["extraConfig"]["omop-mounts"]

        called = []

        async def prev_hook(spawner, pod):
            called.append("prev")
            return pod

        fake_k8s = types.SimpleNamespace(
            V1Volume=lambda **kw: types.SimpleNamespace(**kw),
            V1PersistentVolumeClaimVolumeSource=lambda **kw: types.SimpleNamespace(**kw),
            V1ConfigMapVolumeSource=lambda **kw: types.SimpleNamespace(**kw),
            V1VolumeMount=lambda **kw: types.SimpleNamespace(**kw),
        )
        fake_mod = types.ModuleType("kubernetes_asyncio")
        fake_mod.client = fake_k8s

        c = types.SimpleNamespace(KubeSpawner=types.SimpleNamespace(modify_pod_hook=prev_hook))
        cfg_map = {
            "custom.omopStorage": {
                "onlyForImages": ["ghcr.io/scigetorg/omopdesktop"],
                "usagiIndex": {"enabled": True, "claimName": "omop-usagi-index", "mountPath": "/data/omop/usagi-index"},
            },
            "custom.disableDownloadUI": {"enabled": True},
        }
        ns = {"c": c, "get_config": lambda k, d=None: cfg_map.get(k, d)}
        with mock.patch.dict(sys.modules, {"kubernetes_asyncio": fake_mod}):
            exec(compile(code, "omop-mounts", "exec"), ns)

            def make_pod(image):
                return types.SimpleNamespace(
                    spec=types.SimpleNamespace(
                        volumes=[],
                        containers=[types.SimpleNamespace(name="notebook", image=image, volume_mounts=[])],
                    )
                )

            # Exact prefix matches -> mounts omop-usagi-index (read_only=True) + disable-download-ui.
            p1 = asyncio.run(c.KubeSpawner.modify_pod_hook(None, make_pod("ghcr.io/scigetorg/omopdesktop:1.0")))
            self.assertEqual(called, ["prev"])
            vnames1 = [v.name for v in p1.spec.volumes]
            self.assertIn("omop-usagi-index", vnames1)
            self.assertIn("disable-download-ui", vnames1)

            # Substring-only match (evil.example/ghcr.io/scigetorg/omopdesktop) must NOT match!
            p2 = asyncio.run(c.KubeSpawner.modify_pod_hook(None, make_pod("evil.example/ghcr.io/scigetorg/omopdesktop:1.0")))
            vnames2 = [v.name for v in p2.spec.volumes]
            self.assertNotIn("omop-usagi-index", vnames2)
            self.assertIn("disable-download-ui", vnames2)


if __name__ == "__main__":
    unittest.main()
