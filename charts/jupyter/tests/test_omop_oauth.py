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


def make_config_obj(services=None, load_roles=None):
    c = types.SimpleNamespace()
    c.JupyterHub = types.SimpleNamespace(
        services=list(services or []),
        load_roles=list(load_roles or []),
    )
    return c


class OmopOAuthInstallTest(unittest.TestCase):
    def test_independent_portal_client_preserves_omop_group_scope(self):
        c = make_config_obj()
        def config(key, default):
            return dict(enabled=True, roleName="training", roleGroups=["students"],
                        redirectUri="https://example.org/" + key)
        with mock.patch.dict(os.environ, OMOP_OAUTH_CLIENT_SECRET="one",
                             DATA2EVIDENCE_OAUTH_CLIENT_SECRET="two"):
            omop_oauth.install(c, config)
            omop_oauth.install(c, config, "data2evidence")
        self.assertEqual([s["api_token"] for s in c.JupyterHub.services], ["one", "two"])
        client = c.JupyterHub.services[1]
        self.assertEqual(client["oauth_client_id"], "service-data2evidence")
        self.assertTrue(client["oauth_no_confirm"])
        self.assertEqual(client["oauth_client_allowed_scopes"], [])
        self.assertEqual(c.JupyterHub.load_roles, [dict(name="training", groups=["students"],
            scopes=["access:services!service=omop", "access:services!service=data2evidence"])])

    def test_registers_service_and_user_role_scope(self):
        c = make_config_obj(
            services=[{"name": "prometheus", "api_token": "tok"}],
            load_roles=[{"name": "prometheus", "scopes": ["read:metrics"]}],
        )
        cfg = {
            "enabled": True,
            "redirectUri": "https://omop.example.org/jh-auth/callback",
        }
        with mock.patch.dict(os.environ, {"OMOP_OAUTH_CLIENT_SECRET": "sec-omop"}, clear=False):
            omop_oauth.install(c, lambda k, d=None: cfg)
            omop_oauth.install(c, lambda k, d=None: cfg)

        self.assertEqual([s["name"] for s in c.JupyterHub.services], ["prometheus", "omop"])
        omop_svc = [s for s in c.JupyterHub.services if s["name"] == "omop"][0]
        self.assertEqual(omop_svc["oauth_client_id"], "service-omop")
        self.assertEqual(omop_svc["oauth_redirect_uri"], "https://omop.example.org/jh-auth/callback")
        self.assertEqual(omop_svc["api_token"], "sec-omop")
        self.assertTrue(omop_svc["oauth_no_confirm"])
        self.assertEqual(omop_svc["oauth_client_allowed_scopes"], [])

        user_role = [r for r in c.JupyterHub.load_roles if r["name"] == "user"][0]
        self.assertEqual(user_role["scopes"], ["self", "access:services!service=omop"])

    def test_rejects_non_https_redirect_uri_and_invalid_client_id_prefix(self):
        with mock.patch.dict(os.environ, {"OMOP_OAUTH_CLIENT_SECRET": "sec-omop"}, clear=False):
            for bad_cfg, expected_msg in (
                (
                    {"enabled": True, "redirectUri": "http://omop.example.org/jh-auth/callback"},
                    "https://",
                ),
                (
                    {"enabled": True, "redirectUri": ""},
                    "https://",
                ),
                (
                    {
                        "enabled": True,
                        "clientId": "omop-no-prefix",
                        "redirectUri": "https://omop.example.org/jh-auth/callback",
                    },
                    "service-",
                ),
            ):
                with self.subTest(bad_cfg=bad_cfg):
                    c = make_config_obj()
                    with self.assertRaisesRegex(ValueError, expected_msg):
                        omop_oauth.install(c, lambda k, d=None, cfg=bad_cfg: cfg)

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
            V1EmptyDirVolumeSource=lambda **kw: types.SimpleNamespace(**kw),
            V1SecretVolumeSource=lambda **kw: types.SimpleNamespace(**kw),
            V1VolumeMount=lambda **kw: types.SimpleNamespace(**kw),
            V1EnvVar=lambda **kw: types.SimpleNamespace(**kw),
            V1Container=lambda **kw: types.SimpleNamespace(**kw),
            V1SecurityContext=lambda **kw: types.SimpleNamespace(**kw),
            V1Capabilities=lambda **kw: types.SimpleNamespace(**kw),
            V1SeccompProfile=lambda **kw: types.SimpleNamespace(**kw),
            V1ResourceRequirements=lambda **kw: types.SimpleNamespace(**kw),
        )
        fake_mod = types.ModuleType("kubernetes_asyncio")
        fake_mod.client = fake_k8s

        c = types.SimpleNamespace(KubeSpawner=types.SimpleNamespace(modify_pod_hook=prev_hook))
        cfg_map = {
            "custom.omopStorage": {
                "onlyForImages": ["ghcr.io/scigetorg/omopdesktop"],
                "vocabularies": {"enabled": True, "claimName": "omop-vocabularies", "mountPath": "/omop/vocabularies"},
                "usagiIndex": {"enabled": True, "claimName": "omop-usagi-index", "mountPath": "/data/omop/usagi-index"},
                "agentAssets": {
                    "enabled": True,
                    "claimName": "omop-agent-assets",
                    "mountPath": "/omop/agent-assets",
                    "oaConfigPath": "/omop/agent-assets/omop-config.toml",
                },
            },
            "custom.omopAgents": {
                "enabled": True,
                "onlyForImages": ["ghcr.io/scigetorg/omopdesktop"],
                "groundworkersTransport": "stdio",
                "groundworkersVersion": "0.19.1",
            },
            "custom.offlineScigetCatalog": {
                "enabled": True,
                "existingClaim": "omop-sciget-catalog",
                "mountPath": "/etc/sciget/offline-catalog",
                "onlyForImages": ["ghcr.io/scigetorg/omopdesktop"],
            },
            "custom.omopCdmAccess": {
                "enabled": True,
                "host": "omop-cdm-postgres.omop.svc.cluster.local",
                "port": 5432,
                "database": "omop_cdm",
                "user": "omop_reader",
                "credentialsSecretName": "omop-cdm-reader-secret",
                "onlyForImages": ["ghcr.io/scigetorg/omopdesktop"],
                "requiredPodLabels": {
                    "omop-access": "true",
                    "app": "must-not-override",
                    "hub.jupyter.org/username": "must-not-override",
                },
            },
            "custom.disableDownloadUI": {
                "enabled": True, "onlyForImages": ["ghcr.io/scigetorg/omopdesktop"],
                "blockFileRoutes": True,
            },
        }
        ns = {"c": c, "get_config": lambda k, d=None: cfg_map.get(k, d)}
        with mock.patch.dict(sys.modules, {"kubernetes_asyncio": fake_mod}):
            exec(compile(code, "omop-mounts", "exec"), ns)

            def make_pod(image):
                return types.SimpleNamespace(
                    metadata=types.SimpleNamespace(labels={"app": "jupyterhub", "component": "singleuser-server"}),
                    spec=types.SimpleNamespace(
                        security_context=types.SimpleNamespace(fs_group=100),
                        volumes=[],
                        init_containers=[],
                        containers=[
                            types.SimpleNamespace(
                                name="notebook",
                                image=image,
                                env=[],
                                volume_mounts=[],
                                security_context=types.SimpleNamespace(run_as_user=1000, run_as_group=100),
                            )
                        ],
                    ),
                )

            # Exact prefix matches -> mounts vocabularies + usagi + PGPASSFILE init + labels.
            p1 = asyncio.run(c.KubeSpawner.modify_pod_hook(None, make_pod("ghcr.io/scigetorg/omopdesktop:1.0")))
            self.assertEqual(called, ["prev"])
            vnames1 = [v.name for v in p1.spec.volumes]
            self.assertIn("omop-vocabularies", vnames1)
            self.assertIn("omop-usagi-index", vnames1)
            self.assertIn("omop-agent-assets", vnames1)
            self.assertIn("offline-sciget-catalog-data", vnames1)
            self.assertIn("offline-sciget-catalogs-json", vnames1)
            self.assertIn("omop-pgpass", vnames1)
            self.assertIn("omop-cdm-reader-secret", vnames1)
            self.assertIn("disable-download-ui", vnames1)

            nb1 = p1.spec.containers[0]
            nb1_envs = {e.name: e.value for e in nb1.env}
            self.assertEqual(nb1_envs["SCIDESKTOP_DISABLE_DOWNLOADS"], "true")
            self.assertEqual(nb1_envs["NEURODESKTOP_DISABLE_DOWNLOADS"], "true")
            self.assertIn("download-policy", vnames1)
            self.assertEqual(nb1_envs["JUPYTER_CONFIG_PATH"], "/etc/sciget/jupyter-download-policy")
            self.assertEqual(nb1_envs["OMOP_VOCAB_DIR"], "/omop/vocabularies")
            self.assertEqual(nb1_envs["USAGI_INDEX_DIR"], "/data/omop/usagi-index")
            self.assertEqual(nb1_envs["OMOP_AGENT_ASSETS_DIR"], "/omop/agent-assets")
            self.assertEqual(nb1_envs["OA_CONFIG_PATH"], "/omop/agent-assets/omop-config.toml")
            self.assertEqual(nb1_envs["OMOP_AGENTS_ENABLE"], "1")
            self.assertEqual(nb1_envs["OMOP_GROUNDWORKERS_TRANSPORT"], "stdio")
            self.assertEqual(nb1_envs["OMOP_GROUNDWORKERS_VERSION"], "0.19.1")
            self.assertEqual(nb1_envs["PGHOST"], "omop-cdm-postgres.omop.svc.cluster.local")
            self.assertEqual(nb1_envs["PGPORT"], "5432")
            self.assertEqual(nb1_envs["PGDATABASE"], "omop_cdm")
            self.assertEqual(nb1_envs["PGUSER"], "omop_reader")
            self.assertEqual(nb1_envs["PGPASSFILE"], "/run/omop-pgpass/pgpass")
            self.assertNotIn("PGPASSWORD", nb1_envs)

            # Notebook container mounts omop-pgpass, agent-assets, and offline catalog read-only.
            nb1_mounts = {m.name: m for m in nb1.volume_mounts}
            self.assertTrue(nb1_mounts["omop-pgpass"].read_only)
            self.assertTrue(nb1_mounts["omop-agent-assets"].read_only)
            self.assertEqual(nb1_mounts["omop-agent-assets"].mount_path, "/omop/agent-assets")
            self.assertTrue(nb1_mounts["offline-sciget-catalog-data"].read_only)
            self.assertEqual(nb1_mounts["offline-sciget-catalog-data"].mount_path, "/etc/sciget/offline-catalog")
            self.assertTrue(nb1_mounts["offline-sciget-catalogs-json"].read_only)
            self.assertEqual(nb1_mounts["offline-sciget-catalogs-json"].mount_path, "/etc/sciget/catalogs.json")
            self.assertEqual(nb1_mounts["offline-sciget-catalogs-json"].sub_path, "catalogs.json")
            self.assertNotIn("omop-cdm-reader-secret", nb1_mounts)

            # Hardened non-root initContainer creates 0600 PGPASSFILE.
            self.assertEqual(len(p1.spec.init_containers), 1)
            init_ct = p1.spec.init_containers[0]
            self.assertEqual(init_ct.name, "omop-pgpass-init")
            self.assertIn("@sha256:", init_ct.image)
            self.assertTrue(init_ct.security_context.run_as_non_root)
            self.assertEqual(init_ct.security_context.run_as_user, 1000)
            self.assertEqual(init_ct.security_context.run_as_group, 100)
            self.assertTrue(init_ct.security_context.read_only_root_filesystem)
            self.assertFalse(init_ct.security_context.allow_privilege_escalation)
            self.assertEqual(init_ct.security_context.capabilities.drop, ["ALL"])

            # Reserved labels must not be clobbered while omop-access is stamped.
            self.assertEqual(p1.metadata.labels["omop-access"], "true")
            self.assertEqual(p1.metadata.labels["app"], "jupyterhub")
            self.assertNotIn("hub.jupyter.org/username", p1.metadata.labels)

            # Substring-only and repo-suffix-spoofed images must NOT match!
            for bad_img in (
                "evil.example/ghcr.io/scigetorg/omopdesktop:1.0",
                "ghcr.io/scigetorg/omopdesktop-evil:1.0",
            ):
                p2 = asyncio.run(c.KubeSpawner.modify_pod_hook(None, make_pod(bad_img)))
                vnames2 = [v.name for v in p2.spec.volumes]
                self.assertNotIn("omop-vocabularies", vnames2)
                self.assertNotIn("omop-usagi-index", vnames2)
                self.assertNotIn("omop-agent-assets", vnames2)
                self.assertNotIn("offline-sciget-catalog-data", vnames2)
                self.assertNotIn("offline-sciget-catalogs-json", vnames2)
                self.assertNotIn("omop-pgpass", vnames2)
                self.assertNotIn("omop-cdm-reader-secret", vnames2)
                self.assertNotIn("disable-download-ui", vnames2)
                self.assertNotIn("download-policy", vnames2)
                self.assertEqual(p2.spec.init_containers, [])
                self.assertEqual(p2.spec.containers[0].env, [])
                self.assertNotIn("omop-access", p2.metadata.labels)

            # CamelCase dict securityContext (as produced by KubeSpawner extra_container_config / extraPodConfig)
            # must propagate its exact UID/GID to omop-pgpass-init.
            dict_pod = types.SimpleNamespace(
                metadata=types.SimpleNamespace(labels={"app": "jupyterhub"}),
                spec=types.SimpleNamespace(
                    security_context={"fsGroup": 200},
                    volumes=[],
                    init_containers=[],
                    containers=[
                        types.SimpleNamespace(
                            name="notebook",
                            image="ghcr.io/scigetorg/omopdesktop@sha256:deadbeef",
                            env=[],
                            volume_mounts=[],
                            security_context={"runAsUser": 1234, "runAsGroup": 200},
                        )
                    ],
                ),
            )
            p_dict = asyncio.run(c.KubeSpawner.modify_pod_hook(None, dict_pod))
            self.assertEqual(p_dict.spec.init_containers[0].security_context.run_as_user, 1234)
            self.assertEqual(p_dict.spec.init_containers[0].security_context.run_as_group, 200)

            # Verify the pgpass init script escapes colons/backslashes and enforces 0600.
            import stat
            import subprocess
            import tempfile

            script = ns["_OMOP_PGPASS_SCRIPT"]
            with tempfile.TemporaryDirectory() as tmp:
                out_path = pathlib.Path(tmp) / "pgpass"
                sec_path = pathlib.Path(tmp) / "cdm-reader-password"
                sec_path.write_text("ab:cd\\ef\n", encoding="utf-8")
                patched = script.replace("/run/omop-pgpass/pgpass", str(out_path)).replace(
                    "/var/run/omop-secret/cdm-reader-password", str(sec_path)
                )
                env = {
                    "PGHOST": "omop-cdm-postgres.omop.svc.cluster.local",
                    "PGPORT": "5432",
                    "PGDATABASE": "omop_cdm",
                    "PGUSER": "omop_reader",
                }
                subprocess.run([sys.executable, "-I", "-c", patched], env=env, check=True)
                self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
                self.assertEqual(
                    out_path.read_text(encoding="utf-8"),
                    "omop-cdm-postgres.omop.svc.cluster.local:5432:omop_cdm:omop_reader:ab\\:cd\\\\ef\n",
                )

                # Missing optional secret writes empty 0600 file so omop-runtime never fails.
                sec_path.unlink()
                subprocess.run([sys.executable, "-I", "-c", patched], env=env, check=True)
                self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
                self.assertEqual(out_path.read_text(encoding="utf-8"), "")

            # Empty config (non-OMOP cluster) must not raise NameError or install a hook.
            c_empty = types.SimpleNamespace(KubeSpawner=types.SimpleNamespace(modify_pod_hook=None))
            exec(compile(code, "omop-mounts", "exec"), {"c": c_empty, "get_config": lambda k, d=None: d})
            self.assertIsNone(c_empty.KubeSpawner.modify_pod_hook)

            # Download-only config (without omopStorage/CDM/agents) installs hook and trims image prefixes.
            c_dl = types.SimpleNamespace(KubeSpawner=types.SimpleNamespace(modify_pod_hook=None))
            dl_cfg = {
                "custom.disableDownloadUI": {
                    "enabled": True,
                    "onlyForImages": ["  ghcr.io/scigetorg/omopdesktop  "],
                    "blockFileRoutes": True,
                }
            }
            exec(
                compile(code, "omop-mounts", "exec"),
                {"c": c_dl, "get_config": lambda k, d=None: dl_cfg.get(k, d)},
            )
            self.assertIsNotNone(c_dl.KubeSpawner.modify_pod_hook)

            matched_dl = asyncio.run(
                c_dl.KubeSpawner.modify_pod_hook(None, make_pod("ghcr.io/scigetorg/omopdesktop:v1"))
            )
            matched_dl_env = {e.name: e.value for e in matched_dl.spec.containers[0].env}
            self.assertEqual(matched_dl_env["SCIDESKTOP_DISABLE_DOWNLOADS"], "true")
            self.assertEqual(matched_dl_env["NEURODESKTOP_DISABLE_DOWNLOADS"], "true")

            other_dl = asyncio.run(
                c_dl.KubeSpawner.modify_pod_hook(None, make_pod("ghcr.io/scigetorg/datadesktop:v1"))
            )
            other_dl_env = {e.name: e.value for e in other_dl.spec.containers[0].env}
            self.assertNotIn("SCIDESKTOP_DISABLE_DOWNLOADS", other_dl_env)


if __name__ == "__main__":
    unittest.main()
