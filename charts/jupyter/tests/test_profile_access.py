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


# Mirror real Helm-rendered profileList (no overridden slug -> KubeSpawner generates
# slugs like "default-environment", "gpu-environment", "high-memory-environment").
PROFILES = [
    {
        "display_name": "Default Environment",
        "description": "CPU only",
        "kubespawner_override": {
            "extra_resource_limits": {"cpu": 4, "memory": "8G"},
            "extra_resource_guarantees": {"cpu": 2, "memory": "4G"},
        },
    },
    {
        "display_name": "GPU Environment",
        "description": "NVIDIA GPU 1",
        "kubespawner_override": {
            "extra_resource_limits": {"cpu": 8, "memory": "32G", "nvidia.com/gpu": 1},
            "extra_resource_guarantees": {"cpu": 4, "memory": "16G", "nvidia.com/gpu": 1},
        },
    },
    {
        "display_name": "High Memory Environment",
        "description": "Memory 128G",
        "kubespawner_override": {
            "extra_resource_limits": {"cpu": 16, "memory": "128G"},
            "extra_resource_guarantees": {"cpu": 8, "memory": "64G"},
        },
    },
]

POLICIES = {
    "gpu": {"displayName": "GPU Environment", "allowedGroups": ["gpu-users"]},
    "highmem": {"displayName": "High Memory Environment", "allowedGroups": ["highmem-users", "gpu-users"]},
}


def make_spawner(
    username="alice",
    groups=None,
    user_options=None,
    extra_limits=None,
    extra_guarantees=None,
    broken_groups=False,
):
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
        extra_resource_guarantees=dict(extra_guarantees or {}),
    )


def make_pod(containers=None, init_containers=None):
    def _build_ct(spec):
        return types.SimpleNamespace(
            name=spec.get("name", "notebook"),
            restart_policy=spec.get("restartPolicy") or spec.get("restart_policy"),
            resources=types.SimpleNamespace(
                limits=dict(spec.get("limits") or {}),
                requests=dict(spec.get("requests") or {}),
            ),
        )

    cts = [_build_ct(c) for c in (containers or [])]
    icts = [_build_ct(c) for c in (init_containers or [])]
    return types.SimpleNamespace(
        spec=types.SimpleNamespace(containers=cts, init_containers=icts)
    )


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

    def test_explicit_null_allowed_groups_fails_closed_in_python(self):
        # P1-5: explicit allowedGroups: None in custom.profileAccess or inline profile must raise
        c1 = make_config(profiles=PROFILES)
        with self.assertRaises(ValueError):
            profile_access.install(
                c1,
                lambda k, d=None: {"gpu": {"displayName": "GPU Environment", "allowedGroups": None}}
                if k == "custom.profileAccess"
                else d,
            )

        c2 = make_config(
            profiles=[{**PROFILES[1], "allowedGroups": None}]
        )
        with self.assertRaises(ValueError):
            profile_access.install(c2, lambda k, d=None: d)

    def test_dynamic_profile_list_filtering_preserves_legacy_slugs(self):
        c = make_config(profiles=PROFILES)
        installed = profile_access.install(
            c, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d
        )
        self.assertTrue(installed)
        self.assertTrue(callable(c.KubeSpawner.profile_list))

        regular = asyncio.run(c.KubeSpawner.profile_list(make_spawner("bob", groups=["students"])))
        self.assertEqual([p["display_name"] for p in regular], ["Default Environment"])
        # P2-5: does not inject custom slug overriding KubeSpawner's default-environment
        self.assertNotIn("slug", regular[0])

        hm = asyncio.run(c.KubeSpawner.profile_list(make_spawner("carol", groups=["highmem-users"])))
        self.assertEqual([p["display_name"] for p in hm], ["Default Environment", "High Memory Environment"])

        gpu = asyncio.run(c.KubeSpawner.profile_list(make_spawner("alice", groups=["gpu-users"])))
        self.assertEqual(len(gpu), 3)

        broken = asyncio.run(c.KubeSpawner.profile_list(make_spawner("dave", broken_groups=True)))
        self.assertEqual([p["display_name"] for p in broken], ["Default Environment"])

    def test_pre_spawn_rejects_bypass_and_resets_spawner_resource_baselines(self):
        chained_calls = []

        async def existing_pre_spawn(spawner):
            chained_calls.append(spawner.user.name)

        c = make_config(profiles=PROFILES, pre_spawn_hook=existing_pre_spawn)
        profile_access.install(
            c, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d
        )
        pre_spawn = c.Spawner.pre_spawn_hook

        # Unauthorized direct API / resumed requests by policy key, display_name, or legacy KubeSpawner slug
        for requested in ("gpu", "GPU Environment", "gpu-environment", "highmem", "high-memory-environment"):
            with self.subTest(requested=requested):
                sp = make_spawner("bob", groups=["students"], user_options={"profile": requested})
                with self.assertRaises(profile_access.ProfileAccessDenied) as ctx:
                    asyncio.run(pre_spawn(sp))
                self.assertEqual(ctx.exception.status_code, 403)

        # P2-1: Larger inherited baseline (e.g. 8 CPU / 32G or stale GPU from prior spawn)
        # is replaced from the authorized selected profile FIRST (no false 403 on smaller profile!)
        smaller_profiles = [
            {
                "display_name": "Tiny Environment",
                "kubespawner_override": {
                    "extra_resource_limits": {"cpu": 1, "memory": "2G"},
                    "extra_resource_guarantees": {"cpu": 1, "memory": "2G"},
                },
            },
            *PROFILES,
        ]
        c_small = make_config(profiles=smaller_profiles, pre_spawn_hook=existing_pre_spawn)
        profile_access.install(
            c_small, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d
        )
        sp_tiny = make_spawner(
            "bob",
            groups=["students"],
            user_options={"profile": "tiny-environment"},
            extra_limits={"cpu": 4, "memory": "8G", "nvidia.com/gpu": 1},
            extra_guarantees={"cpu": 2, "memory": "4G", "nvidia.com/gpu": 1},
        )
        asyncio.run(c_small.Spawner.pre_spawn_hook(sp_tiny))
        self.assertEqual(sp_tiny.extra_resource_limits, {"cpu": 1, "memory": "2G"})
        self.assertEqual(sp_tiny.extra_resource_guarantees, {"cpu": 1, "memory": "2G"})
        self.assertEqual(chained_calls, ["bob"])

        # Authorized legacy saved slug "default-environment" succeeds and resets baseline cleanly
        sp_ok = make_spawner(
            "bob",
            groups=["students"],
            user_options={"profile": "default-environment"},
            extra_limits={"cpu": 2, "memory": "4G", "ephemeral-storage": "1Gi"},
        )
        asyncio.run(pre_spawn(sp_ok))
        self.assertEqual(chained_calls, ["bob", "bob"])
        # P1-4: extra_resource_limits explicitly replaced with selected profile's limits
        self.assertEqual(sp_ok.extra_resource_limits, {"cpu": 4, "memory": "8G"})
        self.assertEqual(sp_ok.extra_resource_guarantees, {"cpu": 2, "memory": "4G"})

    def test_modify_pod_hook_enforces_full_resource_envelope_across_all_containers_and_inits(self):
        c = make_config(profiles=PROFILES)
        profile_access.install(
            c, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d
        )
        pre_spawn = c.Spawner.pre_spawn_hook
        pod_hook = c.KubeSpawner.modify_pod_hook

        # 1) Regular CPU user (4 CPU / 8G / 0 GPU)
        bob = make_spawner("bob", groups=["students"], user_options={"profile": "default-environment"})
        asyncio.run(pre_spawn(bob))

        # Valid CPU pod + small init container passes
        ok_pod = make_pod(
            containers=[{"name": "notebook", "limits": {"cpu": "4", "memory": "8G"}, "requests": {"cpu": "2", "memory": "4G"}}],
            init_containers=[{"name": "omop-pgpass-init", "limits": {"cpu": "100m", "memory": "64Mi"}}],
        )
        self.assertIs(asyncio.run(pod_hook(bob, ok_pod)), ok_pod)

        # Reject GPU in notebook, GPU in initContainer, excess memory, excess CPU, and aggregate container excess
        for bad_pod in (
            make_pod(containers=[{"name": "notebook", "limits": {"nvidia.com/gpu": "1"}}]),
            make_pod(
                containers=[{"name": "notebook", "limits": {"cpu": "2", "memory": "4G"}}],
                init_containers=[{"name": "sneaky-init", "limits": {"nvidia.com/gpu": "1"}}],
            ),
            make_pod(
                containers=[{"name": "notebook", "limits": {"cpu": "2", "memory": "4G"}}],
                init_containers=[{"name": "huge-init", "limits": {"memory": "16G"}}],
            ),
            make_pod(containers=[{"name": "notebook", "limits": {"cpu": "4", "memory": "32G"}}]),
            make_pod(containers=[{"name": "notebook", "limits": {"cpu": "8", "memory": "8G"}}]),
            make_pod(
                containers=[
                    {"name": "notebook", "limits": {"cpu": "3", "memory": "6G"}},
                    {"name": "sidecar", "limits": {"cpu": "2", "memory": "4G"}},
                ]
            ),
        ):
            with self.subTest(bad_pod=bad_pod):
                with self.assertRaises(profile_access.ProfileAccessDenied):
                    asyncio.run(pod_hook(bob, bad_pod))

        # 2) GPU user (1 GPU profile): 1 GPU passes, 2 GPUs (single or split across sidecar) rejected!
        alice = make_spawner("alice", groups=["gpu-users"], user_options={"profile": "gpu-environment"})
        asyncio.run(pre_spawn(alice))

        gpu1_pod = make_pod(
            containers=[{"name": "notebook", "limits": {"cpu": "8", "memory": "32G", "nvidia.com/gpu": "1"}}]
        )
        self.assertIs(asyncio.run(pod_hook(alice, gpu1_pod)), gpu1_pod)

        gpu2_pod = make_pod(
            containers=[{"name": "notebook", "limits": {"cpu": "8", "memory": "32G", "nvidia.com/gpu": "2"}}]
        )
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(pod_hook(alice, gpu2_pod))

        gpu_split_pod = make_pod(
            containers=[
                {"name": "notebook", "limits": {"nvidia.com/gpu": "1"}},
                {"name": "sidecar", "limits": {"nvidia.com/gpu": "1"}},
            ]
        )
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(pod_hook(alice, gpu_split_pod))

        # AMD GPU, MIG slice, shared GPU, Intel GPU, and Habana accelerator rejected on unauthorized profiles
        for bad_gpu_key in (
            "amd.com/gpu",
            "nvidia.com/mig-1g.5gb",
            "nvidia.com/gpu.shared",
            "gpu.intel.com/xe",
            "habana.ai/gaudi",
        ):
            with self.subTest(bad_gpu_key=bad_gpu_key):
                bad_gpu_pod = make_pod(containers=[{"name": "notebook", "limits": {bad_gpu_key: "1"}}])
                with self.assertRaises(profile_access.ProfileAccessDenied):
                    asyncio.run(pod_hook(alice, bad_gpu_pod))

        # P2-2: Native sidecar initContainer (restartPolicy: Always) counts toward aggregate limits!
        sidecar_gpu_pod = make_pod(
            containers=[{"name": "notebook", "limits": {"cpu": "4", "memory": "16G", "nvidia.com/gpu": "1"}}],
            init_containers=[
                {
                    "name": "native-sidecar",
                    "restartPolicy": "Always",
                    "limits": {"cpu": "1", "memory": "4G", "nvidia.com/gpu": "1"},
                }
            ],
        )
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(pod_hook(alice, sidecar_gpu_pod))

        sidecar_cpu_overflow = make_pod(
            containers=[{"name": "notebook", "limits": {"cpu": "4", "memory": "6G"}}],
            init_containers=[
                {
                    "name": "native-sidecar-cpu",
                    "restartPolicy": "Always",
                    "limits": {"cpu": "1", "memory": "3G"},
                }
            ],
        )
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(pod_hook(bob, sidecar_cpu_overflow))

    def test_exact_display_name_match_precedes_slug_lookup_and_helm_rejects_collisions(self):
        # P1-4: Restricted `large` named "GPU" alongside unrestricted `gpu` named "Shared GPU"
        # must NOT collide in policy matching!
        profiles_p14 = [
            {
                "display_name": "GPU",
                "kubespawner_override": {"extra_resource_limits": {"cpu": 8, "nvidia.com/gpu": 1}},
            },
            {
                "display_name": "Shared GPU",
                "kubespawner_override": {"extra_resource_limits": {"cpu": 4}},
            },
        ]
        policies_p14 = {
            "large": {"displayName": "GPU", "allowedGroups": ["vip-gpu"]},
            "gpu": {"displayName": "Shared GPU", "allowedGroups": ["shared-gpu"]},
        }
        c = make_config(profiles=profiles_p14)
        profile_access.install(c, lambda k, d=None: policies_p14 if k == "custom.profileAccess" else d)

        # User in shared-gpu sees ONLY "Shared GPU" (never accidentally matches "GPU" via key "gpu"!)
        shared_list = asyncio.run(c.KubeSpawner.profile_list(make_spawner("s1", groups=["shared-gpu"])))
        self.assertEqual([p["display_name"] for p in shared_list], ["Shared GPU"])
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(
                c.Spawner.pre_spawn_hook(
                    make_spawner("s1", groups=["shared-gpu"], user_options={"profile": "GPU"})
                )
            )

        # User in vip-gpu sees ONLY "GPU"
        vip_list = asyncio.run(c.KubeSpawner.profile_list(make_spawner("v1", groups=["vip-gpu"])))
        self.assertEqual([p["display_name"] for p in vip_list], ["GPU"])

        # Helm template rejects colliding normalized slugs / displayNames across profiles
        for bad_profiles, expected_err in (
            (
                {
                    "large": {"displayName": "GPU", "allowedGroups": ["vip"], "limits": {"cpu": 8}},
                    "gpu": {"displayName": "Shared GPU", "limits": {"cpu": 4}},
                },
                "collides with profile key",
            ),
            (
                {
                    "alpha": {"displayName": "Same Name", "limits": {"cpu": 4}},
                    "beta": {"displayName": "same name", "limits": {"cpu": 8}},
                },
                "collides with profile",
            ),
            (
                {
                    "alpha": {"displayName": "GPU-Node", "limits": {"cpu": 4}},
                    "beta": {"displayName": "GPU Node", "limits": {"cpu": 8}},
                },
                "normalized slug",
            ),
        ):
            with self.subTest(bad_profiles=bad_profiles):
                bad_yaml = yaml.safe_dump(
                    {"global": {"domain": "hub.example.org"}, "resources": {"profiles": bad_profiles}}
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
                    self.assertIn(expected_err, proc.stderr)

    def test_kep753_sidecar_plus_ordinary_init_container_effective_envelope(self):
        # P2-3: 500m sidecar BEFORE 1-CPU ordinary initContainer = 1.5 CPU effective peak -> FAILS 1-CPU envelope!
        tiny_profiles = [
            {
                "display_name": "Tiny Environment",
                "kubespawner_override": {
                    "extra_resource_limits": {"cpu": 1, "memory": "2G"},
                    "extra_resource_guarantees": {"cpu": 1, "memory": "2G"},
                },
            },
            PROFILES[1],
        ]
        c = make_config(profiles=tiny_profiles)
        profile_access.install(c, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d)
        bob = make_spawner("bob", groups=["students"], user_options={"profile": "tiny-environment"})
        asyncio.run(c.Spawner.pre_spawn_hook(bob))

        # Sidecar (500m) starts FIRST, then ordinary initContainer (1 CPU) runs concurrently -> 1.5 CPU > 1 CPU!
        bad_init_peak_pod = make_pod(
            containers=[{"name": "notebook", "limits": {"cpu": "500m", "memory": "1G"}}],
            init_containers=[
                {"name": "sidecar", "restartPolicy": "Always", "limits": {"cpu": "500m", "memory": "512Mi"}},
                {"name": "setup-init", "limits": {"cpu": "1", "memory": "1G"}},
            ],
        )
        with self.assertRaises(profile_access.ProfileAccessDenied):
            asyncio.run(c.KubeSpawner.modify_pod_hook(bob, bad_init_peak_pod))

        # Ordinary initContainer (1 CPU) runs BEFORE sidecar starts (500m) + notebook (500m) -> peaks at 1.0 CPU <= 1 CPU!
        ok_ordered_pod = make_pod(
            containers=[{"name": "notebook", "limits": {"cpu": "500m", "memory": "1G"}}],
            init_containers=[
                {"name": "setup-init", "limits": {"cpu": "1", "memory": "1G"}},
                {"name": "sidecar", "restartPolicy": "Always", "limits": {"cpu": "500m", "memory": "512Mi"}},
            ],
        )
        self.assertIs(asyncio.run(c.KubeSpawner.modify_pod_hook(bob, ok_ordered_pod)), ok_ordered_pod)

    def test_helm_apps_restricted_baseline_never_leaks_and_null_allowed_groups_rejected(self):
        # 1) Mixed restricted + unrestricted: extraResource picks unrestricted small, no slug override
        mixed_yaml = yaml.safe_dump(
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
            tf.write(mixed_yaml)
            tf.flush()
            rendered = subprocess.check_output(
                ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                text=True,
            )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
        jup_src = next(s for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals = yaml.safe_load(jup_src["helm"]["values"])

        extra_res = jup_vals["jupyterhub"]["singleuser"]["extraResource"]
        self.assertNotIn("allowedGroups", extra_res)
        self.assertNotIn("nvidia.com/gpu", extra_res.get("limits", {}))
        # P2-5: no slug key injected on profileList items
        for item in jup_vals["jupyterhub"]["singleuser"]["profileList"]:
            self.assertNotIn("slug", item)

        # 2) P1-4: When ALL profiles are restricted, extraResource MUST be empty {} (zero leakage!)
        all_restricted_yaml = yaml.safe_dump(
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
                        "highmem": {
                            "displayName": "High Memory Environment",
                            "allowedGroups": ["highmem-users"],
                            "limits": {"cpu": 16, "memory": "128G"},
                        },
                    },
                },
            }
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(all_restricted_yaml)
            tf.flush()
            rendered2 = subprocess.check_output(
                ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                text=True,
            )
        docs2 = [d for d in yaml.safe_load_all(rendered2) if d]
        jup2 = next(d for d in docs2 if d["metadata"]["name"] == "jupyter")
        jup_src2 = next(s for s in jup2["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals2 = yaml.safe_load(jup_src2["helm"]["values"])
        self.assertEqual(jup_vals2["jupyterhub"]["singleuser"]["extraResource"], {})

        # 3) P1-5: Explicit allowedGroups: null fails closed in Helm render
        for bad_allowed in (None, "not-a-list", 123):
            with self.subTest(bad_allowed=bad_allowed):
                bad_yaml = yaml.safe_dump(
                    {
                        "global": {"domain": "hub.example.org"},
                        "resources": {
                            "profiles": {
                                "gpu": {"allowedGroups": bad_allowed, "limits": {"cpu": 4}},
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

        # 4) P1-2: Built-in profile (large) with custom displayName matches in BOTH profileList and profileAccess
        builtin_custom_yaml = yaml.safe_dump(
            {
                "global": {"domain": "hub.example.org"},
                "email": "ops@example.org",
                "resources": {
                    "storage": "50Gi",
                    "profiles": {
                        "small": {"limits": {"cpu": 4, "memory": "8G"}},
                        "large": {
                            "displayName": "Microscopy GPU",
                            "allowedGroups": ["microscopy-gpu"],
                            "limits": {"cpu": 8, "memory": "32G", "nvidia.com/gpu": 1},
                        },
                    },
                },
            }
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(builtin_custom_yaml)
            tf.flush()
            rendered_bc = subprocess.check_output(
                ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                text=True,
            )
        jup_bc = next(
            d for d in yaml.safe_load_all(rendered_bc) if d and d["metadata"]["name"] == "jupyter"
        )
        jup_src_bc = next(s for s in jup_bc["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals_bc = yaml.safe_load(jup_src_bc["helm"]["values"])
        pl_bc = jup_vals_bc["jupyterhub"]["singleuser"]["profileList"]
        pa_bc = jup_vals_bc["jupyterhub"]["custom"]["profileAccess"]
        self.assertEqual([p["display_name"] for p in pl_bc], ["Default Environment", "Microscopy GPU"])
        self.assertEqual(
            pa_bc,
            {"large": {"displayName": "Microscopy GPU", "allowedGroups": ["microscopy-gpu"]}},
        )
        # Verify profile_access enforces the rendered profileList + profileAccess pair end-to-end
        c_bc = make_config(profiles=pl_bc)
        profile_access.install(c_bc, lambda k, d=None: pa_bc if k == "custom.profileAccess" else d)
        bob_list = asyncio.run(c_bc.KubeSpawner.profile_list(make_spawner("bob", groups=["students"])))
        self.assertEqual([p["display_name"] for p in bob_list], ["Default Environment"])
        for attempt in ("Microscopy GPU", "microscopy-gpu", "large"):
            with self.assertRaises(profile_access.ProfileAccessDenied):
                asyncio.run(
                    c_bc.Spawner.pre_spawn_hook(
                        make_spawner("bob", groups=["students"], user_options={"profile": attempt})
                    )
                )

        # 5) P1-6: Secret-bearing / unrecognized keys on resources.profiles.<name> rejected fail-closed
        for bad_key in ("password", "secret", "token", "unknownField"):
            with self.subTest(bad_key=bad_key):
                bad_profile_yaml = yaml.safe_dump(
                    {
                        "global": {"domain": "hub.example.org"},
                        "resources": {
                            "profiles": {
                                "small": {"limits": {"cpu": 4}, bad_key: "top-secret"},
                            }
                        },
                    }
                )
                with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
                    tf.write(bad_profile_yaml)
                    tf.flush()
                    proc = subprocess.run(
                        ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("unrecognized key", proc.stderr)

    def test_unicode_nfkd_slugify_and_collision_rejection_python(self):
        # P1-4: _slugify uses NFKD ASCII decomposition matching KubeSpawner, and
        # colliding Unicode lookalikes, duplicate display names, or empty slugs fail closed!
        for fn in (profile_access._slugify, profile_access._fallback_slugify):
            self.assertEqual(fn("Café"), "cafe")
            self.assertEqual(fn("Cafe"), "cafe")
            self.assertEqual(fn("GPU A100"), "gpu-a100")
            self.assertEqual(fn("GPU.1"), "gpu-1")
            self.assertEqual(fn("GPU 1,000"), "gpu-1000")
            self.assertEqual(fn("GPU 1000"), "gpu-1000")
            self.assertEqual(fn("GPU A 1000"), "gpu-a-1000")
            self.assertEqual(fn("GPU A.1,000"), "gpu-a-1000")
            self.assertEqual(fn("GPU 1,000,000"), "gpu-1000000")
            self.assertEqual(fn("GPU's A100"), "gpu-s-a100")

        # Slug-only policy gpu-1 protects GPU.1 in BOTH filtering and spawn validation!
        dotted_profiles = [
            {"display_name": "CPU", "kubespawner_override": {"extra_resource_limits": {"cpu": 2}}},
            {
                "display_name": "GPU.1",
                "kubespawner_override": {"extra_resource_limits": {"cpu": 8, "nvidia.com/gpu": 1}},
            },
        ]
        c_dot = make_config(profiles=dotted_profiles)
        profile_access.install(
            c_dot,
            lambda k, d=None: {"gpu-1": ["gpu-users"]} if k == "custom.profileAccess" else d,
        )
        ungrouped_list = asyncio.run(c_dot.KubeSpawner.profile_list(make_spawner("bob", groups=[])))
        self.assertEqual([p["display_name"] for p in ungrouped_list], ["CPU"])
        gpu_list = asyncio.run(c_dot.KubeSpawner.profile_list(make_spawner("alice", groups=["gpu-users"])))
        self.assertEqual([p["display_name"] for p in gpu_list], ["CPU", "GPU.1"])
        for attempt in ("GPU.1", "gpu-1"):
            with self.assertRaises(profile_access.ProfileAccessDenied):
                asyncio.run(
                    c_dot.Spawner.pre_spawn_hook(
                        make_spawner("bob", groups=[], user_options={"profile": attempt})
                    )
                )
        asyncio.run(
            c_dot.Spawner.pre_spawn_hook(
                make_spawner("alice", groups=["gpu-users"], user_options={"profile": "gpu-1"})
            )
        )

        # P1-4: GPU 1000 vs GPU 1,000 AND GPU A 1000 vs GPU A.1,000 collapse in python-slugify!
        for pair in (("GPU 1000", "GPU 1,000"), ("GPU A 1000", "GPU A.1,000")):
            colliding = [
                {"display_name": pair[0], "kubespawner_override": {"extra_resource_limits": {"cpu": 2}}},
                {
                    "display_name": pair[1],
                    "allowedGroups": ["gpu-users"],
                    "kubespawner_override": {"extra_resource_limits": {"cpu": 8, "nvidia.com/gpu": 1}},
                },
            ]
            with self.assertRaisesRegex(ValueError, "collides"):
                profile_access.install(make_config(profiles=colliding), lambda k, d=None: d)
            with self.assertRaisesRegex(ValueError, "collides"):
                profile_access.filter_profiles(colliding, frozenset({"gpu-users"}), {})

        colliding_profiles = [
            {"display_name": "Cafe", "kubespawner_override": {"extra_resource_limits": {"cpu": 2}}},
            {
                "display_name": "Café",
                "allowedGroups": ["gpu-users"],
                "kubespawner_override": {"extra_resource_limits": {"cpu": 8, "nvidia.com/gpu": 1}},
            },
        ]
        c = make_config(profiles=colliding_profiles)
        with self.assertRaisesRegex(ValueError, "collides"):
            profile_access.install(c, lambda k, d=None: d)

        with self.assertRaisesRegex(ValueError, "collides"):
            profile_access.filter_profiles(colliding_profiles, frozenset({"gpu-users"}), {})

        # Policy-level Unicode slug collision fails closed in parse_profile_access
        with self.assertRaisesRegex(ValueError, "collides"):
            profile_access.parse_profile_access(
                {
                    "a": {"displayName": "Café", "allowedGroups": ["g1"]},
                    "b": {"displayName": "Cafe", "allowedGroups": ["g2"]},
                }
            )

        # Empty-slug display_name fails closed
        with self.assertRaisesRegex(ValueError, "empty ASCII slug"):
            profile_access.filter_profiles(
                [{"display_name": "---", "allowedGroups": ["g1"]}],
                frozenset({"g1"}),
                {},
            )

    def test_helm_apps_rejects_non_ascii_multiline_whitespace_empty_slug_display_names(self):
        # P1-4: Helm charts/apps enforces single-line printable ASCII displayName without
        # leading/trailing whitespace, non-empty ASCII slug, and quotes display_name safely.
        bad_cases = [
            ("Microscopy\nGPU", "single-line printable ASCII"),
            ("Microscopy\rGPU", "single-line printable ASCII"),
            ("Café GPU", "single-line printable ASCII"),
            (" Microscopy GPU ", "single-line printable ASCII"),
            ("---", "at least one ASCII letter or digit"),
        ]
        for bad_name, expected_err in bad_cases:
            with self.subTest(bad_name=bad_name):
                bad_yaml = yaml.safe_dump(
                    {
                        "global": {"domain": "hub.example.org"},
                        "resources": {
                            "profiles": {
                                "gpu": {
                                    "displayName": bad_name,
                                    "allowedGroups": ["gpu-users"],
                                    "limits": {"cpu": 4, "nvidia.com/gpu": 1},
                                }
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
                    self.assertIn(expected_err, proc.stderr)

        # Valid printable ASCII with quotes renders identically in profileList and profileAccess
        quoted_yaml = yaml.safe_dump(
            {
                "global": {"domain": "hub.example.org"},
                "email": "ops@example.org",
                "resources": {
                    "storage": "50Gi",
                    "profiles": {
                        "small": {"limits": {"cpu": 2, "memory": "4G"}},
                        "gpu": {
                            "displayName": 'GPU "A100"',
                            "allowedGroups": ["gpu-users"],
                            "limits": {"cpu": 8, "memory": "32G", "nvidia.com/gpu": 1},
                        },
                    },
                },
            }
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(quoted_yaml)
            tf.flush()
            rendered = subprocess.check_output(
                ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                text=True,
            )
        jup = next(
            d for d in yaml.safe_load_all(rendered) if d and d["metadata"]["name"] == "jupyter"
        )
        jup_src = next(s for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals = yaml.safe_load(jup_src["helm"]["values"])
        pl = jup_vals["jupyterhub"]["singleuser"]["profileList"]
        pa = jup_vals["jupyterhub"]["custom"]["profileAccess"]
        self.assertEqual([p["display_name"] for p in pl], ["Default Environment", 'GPU "A100"'])
        self.assertEqual(pa["gpu"]["displayName"], 'GPU "A100"')

        # P1-4: Helm charts/apps rejects python-slugify collisions (GPU 1000 vs GPU 1,000
        # AND GPU A 1000 vs GPU A.1,000) fail-closed
        for name_a, name_b in (("GPU 1000", "GPU 1,000"), ("GPU A 1000", "GPU A.1,000")):
            with self.subTest(pair=(name_a, name_b)):
                comma_helm_yaml = yaml.safe_dump(
                    {
                        "global": {"domain": "hub.example.org"},
                        "resources": {
                            "profiles": {
                                "small": {"displayName": name_a, "limits": {"cpu": 2}},
                                "gpu": {
                                    "displayName": name_b,
                                    "allowedGroups": ["gpu-users"],
                                    "limits": {"cpu": 8, "nvidia.com/gpu": 1},
                                },
                            }
                        },
                    }
                )
                with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
                    tf.write(comma_helm_yaml)
                    tf.flush()
                    proc = subprocess.run(
                        ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("collides", proc.stderr)

    def test_modify_pod_hook_gpu_key_case_insensitivity_and_non_gpu_resources(self):
        c = make_config(profiles=PROFILES)
        profile_access.install(
            c, lambda k, d=None: POLICIES if k == "custom.profileAccess" else d
        )
        bob = make_spawner("bob", groups=["students"], user_options={"profile": "default-environment"})
        asyncio.run(c.Spawner.pre_spawn_hook(bob))
        pod_hook = c.KubeSpawner.modify_pod_hook

        # Uppercase GPU resource key must still be blocked on a non-GPU profile.
        for blocked_key in ("NVIDIA.COM/GPU", "gpu.intel.com/i915"):
            with self.subTest(blocked_key=blocked_key):
                pod = make_pod(containers=[{"name": "notebook", "limits": {blocked_key: "1"}}])
                with self.assertRaises(profile_access.ProfileAccessDenied):
                    asyncio.run(pod_hook(bob, pod))

        # Non-GPU resources (custom extended resources, ephemeral-storage, non-matching prefixes) are allowed.
        for allowed_key, val in (
            ("example.com/custom-resource", "1"),
            ("ephemeral-storage", "2Gi"),
            ("evil-nvidia.com/gpu", "1"),
            ("example.com/nvidia.com/gpu", "1"),
        ):
            with self.subTest(allowed_key=allowed_key):
                pod = make_pod(
                    containers=[{"name": "notebook", "limits": {"cpu": "2", "memory": "4G", allowed_key: val}}]
                )
                self.assertIs(asyncio.run(pod_hook(bob, pod)), pod)


if __name__ == "__main__":
    unittest.main()
