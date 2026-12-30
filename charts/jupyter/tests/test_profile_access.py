"""Unit tests for two-layer group-gated GPU / high-memory profile access."""

from __future__ import annotations

import asyncio
import hashlib
import pathlib
import re
import subprocess
import sys
import tempfile
import types
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[3]
FILES_DIR = pathlib.Path(__file__).resolve().parents[1] / "files"
if str(FILES_DIR) not in sys.path:
    sys.path.insert(0, str(FILES_DIR))

import profile_access  # noqa: E402


PROFILES = [
    {
        "slug": "small",
        "display_name": "Default Environment",
        "description": "CPU only",
        "kubespawner_override": {
            "extra_resource_limits": {"cpu": 4, "memory": "8G"},
        },
    },
    {
        "slug": "gpu",
        "display_name": "GPU Environment",
        "description": "NVIDIA GPU 1",
        "kubespawner_override": {
            "extra_resource_limits": {"cpu": 8, "memory": "32G", "nvidia.com/gpu": 1},
            "extra_resource_guarantees": {"nvidia.com/gpu": 1},
        },
    },
    {
        "slug": "highmem",
        "display_name": "High Memory Environment",
        "description": "Memory 128G",
        "kubespawner_override": {
            "extra_resource_limits": {"cpu": 16, "memory": "128G"},
        },
    },
]

POLICIES = {
    "gpu": {"displayName": "GPU Environment", "allowedGroups": ["gpu-users"]},
    "highmem": {"displayName": "High Memory Environment", "allowedGroups": ["highmem-users", "gpu-users"]},
}


def make_spawner(username="alice", groups=None, user_options=None, extra_limits=None, broken_groups=False):
    if broken_groups:
        class BrokenOrmUser:
            @property
            def groups(self):
                raise RuntimeError("db error")

        user = types.SimpleNamespace(name=username, orm_user=BrokenOrmUser())
    elif groups is None:
        user = types.SimpleNamespace(name=username)
    else:
        grp_objs = [types.SimpleNamespace(name=g) for g in groups]
        user = types.SimpleNamespace(name=username, orm_user=types.SimpleNamespace(groups=grp_objs))
    return types.SimpleNamespace(
        user=user,
        user_options=dict(user_options or {}),
        extra_resource_limits=dict(extra_limits or {}),
        extra_resource_guarantees={},
    )


def make_pod(limits=None, requests=None):
    ct = types.SimpleNamespace(
        name="notebook",
        resources=types.SimpleNamespace(
            limits=dict(limits or {}),
            requests=dict(requests or {}),
        ),
    )
    return types.SimpleNamespace(spec=types.SimpleNamespace(containers=[ct]))


def make_config(profiles=None, pre_spawn_hook=None, modify_pod_hook=None):
    return types.SimpleNamespace(
        KubeSpawner=types.SimpleNamespace(
            profile_list=list(profiles) if isinstance(profiles, list) else profiles,
            modify_pod_hook=modify_pod_hook,
        ),
        Spawner=types.SimpleNamespace(pre_spawn_hook=pre_spawn_hook),
    )


class ProfileAccessTest(unittest.TestCase):
    def test_sha256_matches_values_yaml(self):
        chart_dir = FILES_DIR.parent
        module_bytes = (FILES_DIR / "profile_access.py").read_bytes()
        expected = hashlib.sha256(module_bytes).hexdigest()[:12]
        values_text = (chart_dir / "values.yaml").read_text(encoding="utf-8")
        match = re.search(r'profileAccessModuleSha256:\s*"([0-9a-f]{12})"', values_text)
        self.assertIsNotNone(match, "profileAccessModuleSha256 missing from values.yaml")
        self.assertEqual(match.group(1), expected)

    def test_backwards_compatible_noop_when_allowed_groups_unset(self):
        c = make_config(profiles=PROFILES)
        installed = profile_access.install(c, lambda k, d=None: d)
        self.assertFalse(installed)
        self.assertIsInstance(c.KubeSpawner.profile_list, list)
        self.assertIsNone(c.Spawner.pre_spawn_hook)
        self.assertIsNone(c.KubeSpawner.modify_pod_hook)

    def test_dynamic_profile_list_filtering_by_group(self):
        c = make_config(profiles=PROFILES)
        installed = profile_access.install(
            c, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d
        )
        self.assertTrue(installed)
        self.assertTrue(callable(c.KubeSpawner.profile_list))

        # Regular user sees only unrestricted CPU profile
        regular_profiles = asyncio.run(c.KubeSpawner.profile_list(make_spawner("bob", groups=["students"])))
        self.assertEqual([p["slug"] for p in regular_profiles], ["small"])

        # Highmem user sees small + highmem
        hm_profiles = asyncio.run(c.KubeSpawner.profile_list(make_spawner("carol", groups=["highmem-users"])))
        self.assertEqual([p["slug"] for p in hm_profiles], ["small", "highmem"])

        # GPU user sees all three
        gpu_profiles = asyncio.run(c.KubeSpawner.profile_list(make_spawner("alice", groups=["gpu-users"])))
        self.assertEqual([p["slug"] for p in gpu_profiles], ["small", "gpu", "highmem"])

        # Broken/missing group info fails closed on gated profiles, keeps unrestricted CPU profile
        broken_profiles = asyncio.run(c.KubeSpawner.profile_list(make_spawner("dave", broken_groups=True)))
        self.assertEqual([p["slug"] for p in broken_profiles], ["small"])

    def test_pre_spawn_rejects_direct_api_bypass_and_resumed_configs(self):
        chained_calls = []

        async def existing_pre_spawn(spawner):
            chained_calls.append(spawner.user.name)

        c = make_config(profiles=PROFILES, pre_spawn_hook=existing_pre_spawn)
        profile_access.install(
            c, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d
        )
        pre_spawn = c.Spawner.pre_spawn_hook

        # Unauthorized direct API requests by slug, display_name, or slugified display_name
        for requested in ("gpu", "GPU Environment", "gpu-environment", "highmem"):
            with self.subTest(requested=requested):
                sp = make_spawner("bob", groups=["students"], user_options={"profile": requested})
                with self.assertRaises(profile_access.ProfileAccessDenied) as ctx:
                    asyncio.run(pre_spawn(sp))
                self.assertEqual(ctx.exception.status_code, 403)

        # Broken group lookup fails closed on gated profile
        sp_broken = make_spawner("alice", broken_groups=True, user_options={"profile": "gpu"})
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(pre_spawn(sp_broken))

        # Direct GPU extra_resource_limits injection rejected for non-GPU user
        sp_inject = make_spawner(
            "bob",
            groups=["students"],
            user_options={"profile": "small"},
            extra_limits={"nvidia.com/gpu": 1},
        )
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(pre_spawn(sp_inject))

        self.assertEqual(chained_calls, [])

        # Authorized CPU user succeeds and chains previous hook
        sp_ok_cpu = make_spawner("bob", groups=["students"], user_options={"profile": "small"})
        asyncio.run(pre_spawn(sp_ok_cpu))
        self.assertEqual(chained_calls, ["bob"])

        # Authorized GPU user succeeds and chains previous hook
        sp_ok_gpu = make_spawner("alice", groups=["gpu-users"], user_options={"profile": "gpu"})
        asyncio.run(pre_spawn(sp_ok_gpu))
        self.assertEqual(chained_calls, ["bob", "alice"])

    def test_modify_pod_hook_defense_in_depth_rejects_unauthorized_gpu_pod(self):
        c = make_config(profiles=PROFILES)
        profile_access.install(
            c, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d
        )
        pod_hook = c.KubeSpawner.modify_pod_hook

        gpu_pod = make_pod(limits={"nvidia.com/gpu": "1"})
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(pod_hook(make_spawner("bob", groups=["students"]), gpu_pod))

        # Authorized GPU user passes
        res = asyncio.run(pod_hook(make_spawner("alice", groups=["gpu-users"]), gpu_pod))
        self.assertIs(res, gpu_pod)

        # CPU pod passes for regular user
        cpu_pod = make_pod(limits={"cpu": "4", "memory": "8G"})
        res2 = asyncio.run(pod_hook(make_spawner("bob", groups=["students"]), cpu_pod))
        self.assertIs(res2, cpu_pod)

    def test_composes_with_async_profile_list_such_as_image_releases(self):
        async def async_profiles(spawner):
            return list(PROFILES)

        c = make_config(profiles=async_profiles)
        profile_access.install(
            c, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d
        )
        filtered = asyncio.run(c.KubeSpawner.profile_list(make_spawner("bob", groups=["students"])))
        self.assertEqual([p["slug"] for p in filtered], ["small"])

    def test_empty_allowed_groups_fails_closed_for_all_users(self):
        c = make_config(profiles=PROFILES)
        locked_policy = {"gpu": {"displayName": "GPU Environment", "allowedGroups": []}}
        profile_access.install(
            c, lambda k, d=None: locked_policy if k == "custom.profileAccess" else d
        )
        filtered = asyncio.run(c.KubeSpawner.profile_list(make_spawner("alice", groups=["gpu-users"])))
        self.assertEqual([p["slug"] for p in filtered], ["small", "highmem"])
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(
                c.Spawner.pre_spawn_hook(
                    make_spawner("alice", groups=["gpu-users"], user_options={"profile": "gpu"})
                )
            )

    def test_helm_apps_renders_profile_access_and_omits_allowed_groups_from_extra_resource(self):
        values_yaml = yaml.safe_dump(
            {
                "global": {"domain": "hub.example.org"},
                "email": "ops@example.org",
                "resources": {
                    "storage": "50Gi",
                    "profiles": {
                        "gpu": {
                            "displayName": "GPU Environment",
                            "allowedGroups": ["gpu-users"],
                            "limits": {"cpu": 8, "memory": "32G", "nvidia.com/gpu": 1},
                        },
                        "small": {
                            "limits": {"cpu": 4, "memory": "8G"},
                        },
                    },
                },
            }
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(values_yaml)
            tf.flush()
            rendered = subprocess.check_output(
                ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                text=True,
            )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
        jup_src = next(s for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals = yaml.safe_load(jup_src["helm"]["values"])

        # Default extraResource picked the unrestricted small profile, without allowedGroups or GPU
        extra_res = jup_vals["jupyterhub"]["singleuser"]["extraResource"]
        self.assertNotIn("allowedGroups", extra_res)
        self.assertNotIn("nvidia.com/gpu", extra_res.get("limits", {}))

        # profileAccess carries only the restricted gpu profile
        pa = jup_vals["jupyterhub"]["custom"]["profileAccess"]
        self.assertEqual(pa, {"gpu": {"displayName": "GPU Environment", "allowedGroups": ["gpu-users"]}})

        # profileList includes explicit slugs
        slugs = [p["slug"] for p in jup_vals["jupyterhub"]["singleuser"]["profileList"]]
        self.assertEqual(slugs, ["small", "gpu"])

        # ConfigMap contains profile_access.py
        cm_yaml = subprocess.check_output(
            [
                "helm",
                "template",
                "jupyter",
                str(ROOT / "charts/jupyter"),
                "-n",
                "jupyter",
                "-s",
                "templates/user-approval.yml",
            ],
            text=True,
        )
        cm = next(d for d in yaml.safe_load_all(cm_yaml) if d and d["kind"] == "ConfigMap")
        self.assertIn("profile_access.py", cm["data"])

        # Malformed allowedGroups fails closed in Helm render
        bad_yaml = yaml.safe_dump(
            {
                "global": {"domain": "hub.example.org"},
                "resources": {
                    "profiles": {
                        "gpu": {"allowedGroups": "not-a-list", "limits": {"cpu": 4}},
                    }
                },
            }
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(bad_yaml)
            tf.flush()
            proc = subprocess.run(
                ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("allowedGroups must be a list", proc.stderr)


if __name__ == "__main__":
    unittest.main()
