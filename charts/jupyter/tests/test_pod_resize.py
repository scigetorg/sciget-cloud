"""Unit and Helm rendering tests for opt-in in-place pod resizing (podResize)."""

from __future__ import annotations

import asyncio
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import types
import unittest
from unittest import mock

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CHART_DIR = REPO_ROOT / "charts" / "jupyter"
FILES_DIR = CHART_DIR / "files"
APPS_CHART_DIR = REPO_ROOT / "charts" / "apps"

if str(FILES_DIR) not in sys.path:
    sys.path.insert(0, str(FILES_DIR))

import image_releases  # noqa: E402
import pod_resize  # noqa: E402
import profile_access  # noqa: E402


def _make_profile(
    display_name: str,
    *,
    limits: dict | None = None,
    guarantees: dict | None = None,
    node_selector: dict | None = None,
    tolerations: list | None = None,
    extra_container_config: dict | None = None,
    image_choices: dict | None = None,
    allowed_groups: list[str] | None = None,
    start_timeout: int = 900,
    extra_override: dict | None = None,
) -> dict:
    override: dict = {
        "start_timeout": start_timeout,
        "http_timeout": 120,
    }
    if limits is not None:
        override["extra_resource_limits"] = copy.deepcopy(limits)
    if guarantees is not None:
        override["extra_resource_guarantees"] = copy.deepcopy(guarantees)
    if node_selector is not None:
        override["node_selector"] = copy.deepcopy(node_selector)
    if tolerations is not None:
        override["tolerations"] = copy.deepcopy(tolerations)
    if extra_container_config is not None:
        override["extra_container_config"] = copy.deepcopy(extra_container_config)
    if extra_override:
        override.update(copy.deepcopy(extra_override))
    prof: dict = {
        "display_name": display_name,
        "description": f"{display_name} desc",
        "kubespawner_override": override,
    }
    if image_choices is not None:
        prof["profile_options"] = {
            "image": {
                "display_name": "Notebook environment",
                "choices": copy.deepcopy(image_choices),
            }
        }
    if allowed_groups is not None:
        prof["allowedGroups"] = list(allowed_groups)
    return prof


def _make_pod(
    *,
    uid: str = "uid-1",
    rv: str = "100",
    generation: int = 1,
    observed_generation: int | None = 1,
    owner: str = "alice",
    server_name: str = "",
    req_cpu: str = "2",
    lim_cpu: str = "4",
    req_mem: str = "8G",
    lim_mem: str = "8G",
    actual_req_cpu: str | None = None,
    actual_lim_cpu: str | None = None,
    actual_req_mem: str | None = None,
    actual_lim_mem: str | None = None,
    alloc_cpu: str | None = None,
    alloc_mem: str | None = None,
    ephemeral_storage: str | None = "3Gi",
    fuse: int | None = 1,
    gpu: int | None = None,
    conditions: list[dict] | None = None,
    phase: str = "Running",
    scheduler_name: str = "default-scheduler",
    deletion_timestamp: str | None = None,
    resize_policy: list[dict] | None = None,
    init_containers: list[dict] | None = None,
    component_label: str = "singleuser-server",
) -> dict:
    reqs = {"cpu": req_cpu, "memory": req_mem}
    lims = {"cpu": lim_cpu, "memory": lim_mem}
    if ephemeral_storage is not None:
        lims["ephemeral-storage"] = ephemeral_storage
    if fuse is not None:
        reqs["smarter-devices/fuse"] = str(fuse)
        lims["smarter-devices/fuse"] = str(fuse)
    if gpu is not None:
        reqs["nvidia.com/gpu"] = str(gpu)
        lims["nvidia.com/gpu"] = str(gpu)

    act_reqs = {"cpu": actual_req_cpu or req_cpu, "memory": actual_req_mem or req_mem}
    act_lims = {"cpu": actual_lim_cpu or lim_cpu, "memory": actual_lim_mem or lim_mem}
    nb_ct: dict = {
        "name": "notebook",
        "image": "ghcr.io/scigetorg/scidesktop:v1",
        "resources": {"requests": reqs, "limits": lims},
    }
    if resize_policy is not None:
        nb_ct["resizePolicy"] = resize_policy

    meta: dict = {
        "name": f"jupyter-{owner}" + (f"---{server_name}" if server_name else ""),
        "namespace": "jupyter",
        "uid": uid,
        "resourceVersion": rv,
        "generation": generation,
        "labels": {"component": component_label},
        "annotations": {
            "hub.jupyter.org/username": owner,
            "hub.jupyter.org/servername": server_name,
        },
    }
    if deletion_timestamp is not None:
        meta["deletionTimestamp"] = deletion_timestamp

    status: dict = {
        "phase": phase,
        "conditions": list(conditions or []),
        "containerStatuses": [
            {
                "name": "notebook",
                "state": {"running": {"startedAt": "2026-12-31T00:00:00Z"}},
                "resources": {"requests": act_reqs, "limits": act_lims},
                "allocatedResources": {
                    "cpu": alloc_cpu or act_reqs["cpu"],
                    "memory": alloc_mem or act_reqs["memory"],
                },
            }
        ],
    }
    if observed_generation is not None:
        status["observedGeneration"] = observed_generation

    spec: dict = {
        "schedulerName": scheduler_name,
        "restartPolicy": "Never",
        "containers": [nb_ct],
    }
    if init_containers is not None:
        spec["initContainers"] = init_containers

    return {"metadata": meta, "spec": spec, "status": status}


class FakeApiException(Exception):
    def __init__(self, status: int, body: dict | str = ""):
        super().__init__(f"K8s API error {status}")
        self.status = status
        self.body = json.dumps(body) if isinstance(body, dict) else body


class FakeCoreV1Api:
    def __init__(self, pod: dict):
        self.pod = copy.deepcopy(pod)
        self.read_calls = 0
        self.patch_calls: list[dict] = []
        self.patch_side_effects: list = []

    async def read_namespaced_pod(self, *, name: str, namespace: str, _request_timeout: int = 10):
        self.read_calls += 1
        return copy.deepcopy(self.pod)

    async def patch_namespaced_pod_resize(
        self,
        *,
        name: str,
        namespace: str,
        body: dict,
        _content_type: str = "",
        _request_timeout: int = 10,
    ):
        self.patch_calls.append(
            {
                "name": name,
                "namespace": namespace,
                "body": copy.deepcopy(body),
                "content_type": _content_type,
            }
        )
        if self.patch_side_effects:
            effect = self.patch_side_effects.pop(0)
            if isinstance(effect, Exception):
                raise effect
            if callable(effect):
                return effect(self, body)
        self.pod["metadata"]["generation"] = int(self.pod["metadata"].get("generation", 1)) + 1
        self.pod["metadata"]["resourceVersion"] = str(int(self.pod["metadata"]["resourceVersion"]) + 1)
        patch_nb = body["spec"]["containers"][0]["resources"]
        nb_ct = self.pod["spec"]["containers"][0]["resources"]
        nb_ct["requests"].update(patch_nb["requests"])
        nb_ct["limits"].update(patch_nb["limits"])
        return copy.deepcopy(self.pod)


class FakeSpawner:
    def __init__(
        self,
        *,
        owner_name: str = "alice",
        groups: list[str] | None = None,
        server_name: str = "",
        pod: dict | None = None,
        resize_state: dict | None = None,
        ready: bool = True,
        pending: str | None = None,
        profile_list_hook=None,
    ):
        self.user = types.SimpleNamespace(
            name=owner_name,
            admin=False,
            groups=[types.SimpleNamespace(name=g) for g in (groups or [])],
        )
        self.name = server_name
        self.namespace = "jupyter"
        self.pod_name = (pod["metadata"]["name"] if pod else f"jupyter-{owner_name}")
        self.ready = ready
        self.pending = pending
        self._pod_resize_state = copy.deepcopy(resize_state)
        self.pod_reflector = types.SimpleNamespace(
            pods={f"jupyter/{self.pod_name}": copy.deepcopy(pod)} if pod else {}
        )
        self.orm_spawner = types.SimpleNamespace(state={})
        self.user_options = {"profile": (resize_state or {}).get("profile", "default-environment")}
        self._profile_list_hook = profile_list_hook

    def get_state(self):
        state = {"pod_name": self.pod_name}
        if self._pod_resize_state is not None:
            state["pod_resize"] = copy.deepcopy(self._pod_resize_state)
        return state

    async def _resolved_profile_list(self):
        if self._profile_list_hook is not None:
            res = self._profile_list_hook(self)
            if asyncio.iscoroutine(res):
                return await res
            return res
        return []


class PackagingAndHelmGuardTest(unittest.TestCase):
    def test_module_sha256_and_values_wiring(self):
        expected = hashlib.sha256((FILES_DIR / "pod_resize.py").read_bytes()).hexdigest()[:12]
        values_text = (CHART_DIR / "values.yaml").read_text(encoding="utf-8")
        match = re.search(r'podResizeModuleSha256:\s*"([0-9a-f]{12})"', values_text)
        self.assertIsNotNone(match, "podResizeModuleSha256 missing from charts/jupyter/values.yaml")
        self.assertEqual(match.group(1), expected)

        parsed = yaml.safe_load(values_text)
        custom = parsed["jupyterhub"]["custom"]
        self.assertEqual(custom["podResize"], {"enabled": False})
        self.assertEqual(custom["podResizeModuleSha256"], expected)
        self.assertIn("z-pod-resize", parsed["jupyterhub"]["hub"]["extraConfig"])

        # Verify FriendlyKubeSpawner._load_profile accepts (self, slug, profile_list) and deep-copies state.
        fe_code = parsed["jupyterhub"]["hub"]["extraConfig"]["friendly-errors"]
        self.assertIn("def _load_profile(self, slug, profile_list):", fe_code)
        self.assertIn("copy.deepcopy(pr_state)", fe_code)

        # Verify pod_resize.html sends X-XSRFToken on GET via window.jhdata.xsrf_token.
        html_text = (FILES_DIR / "branding" / "pod_resize.html").read_text(encoding="utf-8")
        self.assertIn("window.jhdata.xsrf_token", html_text)
        fetch_idx = html_text.index("function fetchState")
        self.assertIn('headers["X-XSRFToken"] = xsrf', html_text[fetch_idx:])

        cm_tpl = (CHART_DIR / "templates" / "user-approval.yml").read_text(encoding="utf-8")
        self.assertIn("pod_resize.py", cm_tpl)
        branding_tpl = (CHART_DIR / "templates" / "branding.yml").read_text(encoding="utf-8")
        self.assertIn("pod_resize.html", branding_tpl)

    @unittest.skipUnless(shutil.which("helm"), "helm is required for chart rendering tests")
    def test_jupyter_pod_resize_rbac_disabled_and_guards(self):
        res = subprocess.run(
            ["helm", "template", "jupyter", str(CHART_DIR), "-s", "templates/pod-resize-rbac.yml"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("could not find template", res.stderr.lower())

        res_old = subprocess.run(
            [
                "helm",
                "template",
                "jupyter",
                str(CHART_DIR),
                "--kube-version",
                "1.34.0",
                "--set",
                "jupyterhub.custom.podResize.enabled=true",
                "--set",
                "jupyterhub.scheduling.userScheduler.enabled=false",
                "-s",
                "templates/pod-resize-rbac.yml",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_old.returncode, 0)
        self.assertIn("requires Kubernetes 1.35 or later", res_old.stderr)

        res_sched = subprocess.run(
            [
                "helm",
                "template",
                "jupyter",
                str(CHART_DIR),
                "--kube-version",
                "1.37.1",
                "--set",
                "jupyterhub.custom.podResize.enabled=true",
                "-s",
                "templates/pod-resize-rbac.yml",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_sched.returncode, 0)
        self.assertIn("userScheduler.enabled=false", res_sched.stderr)

        res_ok = subprocess.run(
            [
                "helm",
                "template",
                "jupyter",
                str(CHART_DIR),
                "-n",
                "jupyter",
                "--kube-version",
                "1.37.1",
                "--set",
                "jupyterhub.custom.podResize.enabled=true",
                "--set",
                "jupyterhub.scheduling.userScheduler.enabled=false",
                "--set",
                "jupyterhub.hub.serviceAccount.create=false",
                "--set",
                "jupyterhub.hub.serviceAccount.name=custom-hub-sa",
                "-s",
                "templates/pod-resize-rbac.yml",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        docs = [d for d in yaml.safe_load_all(res_ok.stdout) if d]
        self.assertEqual(len(docs), 2)
        role, binding = docs
        self.assertEqual(role["kind"], "Role")
        self.assertEqual(role["rules"], [{"apiGroups": [""], "resources": ["pods/resize"], "verbs": ["patch"]}])
        self.assertEqual(binding["kind"], "RoleBinding")
        self.assertEqual(binding["subjects"][0]["name"], "custom-hub-sa")
        self.assertEqual(binding["subjects"][0]["namespace"], "jupyter")

    @unittest.skipUnless(shutil.which("helm"), "helm is required for chart rendering tests")
    def test_apps_chart_user_scheduler_and_pod_resize_wiring(self):
        ex = REPO_ROOT / "examples" / "openstack-magnum"
        base_cmd = [
            "helm",
            "template",
            "apps",
            str(APPS_CHART_DIR),
            "-n",
            "argo",
            "-f",
            str(ex / "config.yaml"),
            "-f",
            str(ex / "org.yaml"),
            "-f",
            str(ex / "server.yaml"),
            "-f",
            str(ex / "alerts.yaml"),
            "-s",
            "templates/jupyter.yml",
        ]

        res_fail = subprocess.run(
            [*base_cmd, "--set", "podResize.enabled=true"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("jupyter.userScheduler.enabled=false", res_fail.stderr)

        res_unk = subprocess.run(
            [*base_cmd, "--set", "podResize.bogus=true"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_unk.returncode, 0)
        self.assertIn("unrecognized key", res_unk.stderr)

        # Top-level null podResize combined with jupyter.podResize.enabled=false is accepted.
        res_null = subprocess.run(
            [*base_cmd, "--set", "podResize=null", "--set", "jupyter.podResize.enabled=false"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_null.returncode, 0, res_null.stderr)

        res_ok = subprocess.run(
            [
                *base_cmd,
                "--set",
                "podResize.enabled=true",
                "--set",
                "jupyter.userScheduler.enabled=false",
                "--set",
                "userPlaceholder.replicas=2",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        app_doc = yaml.safe_load(res_ok.stdout)
        jup_vals = yaml.safe_load(app_doc["spec"]["sources"][2]["helm"]["values"])
        self.assertEqual(jup_vals["jupyterhub"]["custom"]["podResize"], {"enabled": True})
        sched = jup_vals["jupyterhub"]["scheduling"]
        self.assertEqual(sched["userScheduler"]["enabled"], False)
        self.assertEqual(sched["userPlaceholder"]["replicas"], 2)
        self.assertNotIn("podResize", jup_vals)

    def test_tre_chart_untouched(self):
        tre_dir = REPO_ROOT / "charts" / "tre"
        for path in [tre_dir / "values.yaml", *(tre_dir / "templates").rglob("*")]:
            if path.is_file():
                self.assertNotIn("podResize", path.read_text(encoding="utf-8"))
                self.assertNotIn("pod-resize", path.read_text(encoding="utf-8"))


class QuantityAndCompatibilityTest(unittest.TestCase):
    def test_quantities_exact(self):
        self.assertEqual(pod_resize.parse_cpu_millicores("1000m"), pod_resize.parse_cpu_millicores("1"))
        self.assertEqual(pod_resize.parse_cpu_millicores(2.5), 2500)
        self.assertNotEqual(pod_resize.parse_byte_quantity("8G"), pod_resize.parse_byte_quantity("8Gi"))
        self.assertEqual(pod_resize.parse_byte_quantity("8G"), 8_000_000_000)
        self.assertEqual(pod_resize.parse_byte_quantity("8Gi"), 8 * 1024 ** 3)
        for bad in (0, -1, True, "", "abc", "4x"):
            with self.assertRaises(ValueError):
                pod_resize.parse_cpu_millicores(bad)
            with self.assertRaises(ValueError):
                pod_resize.parse_byte_quantity(bad)

    def test_compatibility_matrix_and_image_releases(self):
        small = _make_profile(
            "Default Environment",
            limits={"cpu": 4, "memory": "8G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 2, "memory": "8G", "smarter-devices/fuse": 1},
            image_choices={"desk": {"default": True, "kubespawner_override": {"image": "ghcr.io/scigetorg/scidesktop:v1@sha256:" + "a" * 64, "cmd": ["start.sh"]}}},
        )
        medium = _make_profile(
            "Medium Environment",
            limits={"cpu": 8, "memory": "16G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 4, "memory": "16G", "smarter-devices/fuse": 1},
            image_choices={"desk": {"default": True, "kubespawner_override": {"image": "ghcr.io/scigetorg/scidesktop:v2-bumped", "cmd": ["start.sh"]}}},
        )
        cpu_down = _make_profile(
            "Low CPU Environment",
            limits={"cpu": 2, "memory": "8G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 1, "memory": "8G", "smarter-devices/fuse": 1},
            image_choices={"desk": {"default": True, "kubespawner_override": {"image": "ghcr.io/scigetorg/scidesktop:v2-bumped", "cmd": ["start.sh"]}}},
        )
        diff_storage = _make_profile(
            "Large Disk Environment",
            limits={"cpu": 8, "memory": "16G", "smarter-devices/fuse": 1, "ephemeral-storage": "10Gi"},
            guarantees={"cpu": 4, "memory": "16G", "smarter-devices/fuse": 1},
            image_choices={"desk": {"default": True, "kubespawner_override": {"image": "ghcr.io/scigetorg/scidesktop:v1", "cmd": ["start.sh"]}}},
        )
        gpu_prof = _make_profile(
            "GPU Environment",
            limits={"cpu": 8, "memory": "16G", "nvidia.com/gpu": 1, "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 4, "memory": "16G", "nvidia.com/gpu": 1, "smarter-devices/fuse": 1},
            image_choices={"desk": {"default": True, "kubespawner_override": {"image": "ghcr.io/scigetorg/scidesktop:v1", "cmd": ["start.sh"]}}},
        )
        guaranteed_prof = _make_profile(
            "Guaranteed Environment",
            limits={"cpu": 4, "memory": "8G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 4, "memory": "8G", "smarter-devices/fuse": 1},
            image_choices={"desk": {"default": True, "kubespawner_override": {"image": "ghcr.io/scigetorg/scidesktop:v1", "cmd": ["start.sh"]}}},
        )
        changed_choice_cmd = _make_profile(
            "Different Cmd Environment",
            limits={"cpu": 8, "memory": "16G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 4, "memory": "16G", "smarter-devices/fuse": 1},
            image_choices={"desk": {"default": True, "kubespawner_override": {"image": "ghcr.io/scigetorg/scidesktop:v1", "cmd": ["other.sh"]}}},
        )

        # Simulate spawning with an image_releases dynamic release choice (desk-2026.12).
        expanded = image_releases.expand_profile_list(
            [small], {"desk": {"repo": "org/desk", "digests": {"2026.12": "sha256:" + "b" * 64}}},
            {"desk": ["2026.12"]},
        )[0]
        spawner_rel = types.SimpleNamespace(user_options={"image": "desk-2026.12"})
        captured = pod_resize.capture_spawn_profile_state(spawner_rel, expanded)
        self.assertIsNotNone(captured)

        pod = _make_pod(req_cpu="2", lim_cpu="4", req_mem="8G", lim_mem="8G")
        state = {
            "v": 1,
            "pod_uid": "uid-1",
            "profile": captured["profile"],
            "static_fp": captured["static_fp"],
            "option_override_fps": captured["option_override_fps"],
            "op": None,
        }

        # Dynamic image_releases tag matches static medium profile cleanly!
        ok, reasons, tgt = pod_resize.evaluate_profile_compatibility(pod, state, medium)
        self.assertTrue(ok, reasons)
        self.assertEqual(tgt["limits"]["cpu"], "8")
        self.assertEqual(tgt["limits"]["memory"], "16G")

        # CPU decrease with same memory is eligible!
        ok, reasons, _ = pod_resize.evaluate_profile_compatibility(pod, state, cpu_down)
        self.assertTrue(ok, reasons)

        # Memory decrease is rejected in v1.
        big_pod = _make_pod(req_cpu="4", lim_cpu="8", req_mem="16G", lim_mem="16G")
        ok, reasons, _ = pod_resize.evaluate_profile_compatibility(big_pod, state, small)
        self.assertFalse(ok)
        self.assertTrue(any("reduces memory" in r for r in reasons))

        # Ephemeral-storage mismatch rejected.
        ok, reasons, _ = pod_resize.evaluate_profile_compatibility(pod, state, diff_storage)
        self.assertFalse(ok)
        self.assertTrue(any("temporary disk" in r for r in reasons))

        # GPU addition rejected.
        ok, reasons, _ = pod_resize.evaluate_profile_compatibility(pod, state, gpu_prof)
        self.assertFalse(ok)
        self.assertTrue(any("GPU" in r for r in reasons))

        # QoS change (Burstable -> Guaranteed) rejected.
        ok, reasons, _ = pod_resize.evaluate_profile_compatibility(pod, state, guaranteed_prof)
        self.assertFalse(ok)
        self.assertTrue(any("QoS" in r for r in reasons))

        # Non-image override change inside image choice invalidates compatibility!
        ok, reasons, _ = pod_resize.evaluate_profile_compatibility(pod, state, changed_choice_cmd)
        self.assertFalse(ok)
        self.assertTrue(any("environment or node placement" in r for r in reasons))

        # Incompatible explicit resizePolicy rejected.
        restart_pod = _make_pod(resize_policy=[{"resourceName": "memory", "restartPolicy": "RestartContainer"}])
        ok, reasons, _ = pod_resize.evaluate_profile_compatibility(restart_pod, state, medium)
        self.assertFalse(ok)
        self.assertTrue(any("resizePolicy" in r for r in reasons))

    def test_effective_resources_match_kubespawner_defaults_and_precedence(self):
        # Z2JH sets singleuser.memory.guarantee="1G" by default (JupyterHub ByteSpecification = 1073741824 bytes).
        # Profile with limits only (no memory guarantee) gets 1073741824 bytes request, NOT 8G.
        prof_lim_only = _make_profile("LimOnly", limits={"cpu": 4, "memory": "8G"}, guarantees={"cpu": 2})
        eff = pod_resize.compute_effective_profile_resources(
            prof_lim_only,
            base_mem_guarantee="1G",
            gated=True,
        )
        self.assertEqual(eff["requests"]["memory"], str(1024 ** 3))
        self.assertEqual(eff["limits"]["memory"], "8G")

        # KubeSpawner precedence: extra_resource_* overrides cpu_limit / mem_guarantee!
        prof_both = _make_profile(
            "Precedence",
            limits={"cpu": 6, "memory": "12G"},
            guarantees={"cpu": 3, "memory": "12G"},
            extra_override={"cpu_limit": 2, "mem_guarantee": "2G"},
        )
        eff2 = pod_resize.compute_effective_profile_resources(prof_both, base_mem_guarantee="1G", gated=True)
        self.assertEqual(eff2["limits"]["cpu"], "6")
        self.assertEqual(eff2["requests"]["memory"], "12G")

        # Ungated default merge vs gated reset.
        default_limits = {"cpu": 4, "memory": "8G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"}
        default_guarantees = {"cpu": 2, "memory": "8G", "smarter-devices/fuse": 1}
        partial = _make_profile("Big", limits={"cpu": 8, "memory": "16G"}, guarantees={"cpu": 4})

        eff_ungated = pod_resize.compute_effective_profile_resources(
            partial,
            default_limits=default_limits,
            default_guarantees=default_guarantees,
            base_mem_guarantee="1G",
            gated=False,
        )
        self.assertEqual(eff_ungated["requests"]["memory"], "8G")
        self.assertEqual(eff_ungated["limits"]["smarter-devices/fuse"], "1")

        eff_gated = pod_resize.compute_effective_profile_resources(
            partial,
            default_limits=default_limits,
            default_guarantees=default_guarantees,
            base_mem_guarantee="1G",
            gated=True,
        )
        self.assertEqual(eff_gated["requests"]["memory"], str(1024 ** 3))
        self.assertNotIn("smarter-devices/fuse", eff_gated["limits"])


class StrictProfileAccessHelperTest(unittest.TestCase):
    def test_strict_resolver_no_default_fallback(self):
        p_small = _make_profile("Small", limits={"cpu": 4, "memory": "8G"}, guarantees={"cpu": 2, "memory": "8G"})
        p_gpu = _make_profile(
            "GPU",
            limits={"cpu": 8, "memory": "32G", "nvidia.com/gpu": 1},
            guarantees={"cpu": 4, "memory": "32G", "nvidia.com/gpu": 1},
        )
        policies = profile_access.parse_profile_access({"gpu": {"displayName": "GPU", "allowedGroups": ["gpu-users"]}})

        with self.assertRaises(KeyError):
            profile_access.resolve_authorized_profile_strict("nonexistent", [p_small, p_gpu], frozenset(), policies)
        with self.assertRaises(profile_access.ProfileAccessDenied):
            profile_access.resolve_authorized_profile_strict("gpu", [p_small, p_gpu], frozenset(["other"]), policies)

        matched = profile_access.resolve_authorized_profile_strict("gpu", [p_small, p_gpu], frozenset(["gpu-users"]), policies)
        self.assertEqual(matched["display_name"], "GPU")


class StateMachineAndRuntimeTest(unittest.TestCase):
    def _small_and_medium(self):
        small = _make_profile(
            "Default Environment",
            limits={"cpu": 4, "memory": "8G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 2, "memory": "8G", "smarter-devices/fuse": 1},
        )
        medium = _make_profile(
            "Medium Environment",
            limits={"cpu": 8, "memory": "16G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 4, "memory": "16G", "smarter-devices/fuse": 1},
        )
        return small, medium

    def test_stale_reflector_grace_period_and_ambiguous_cancel_recovery(self):
        small, medium = self._small_and_medium()
        prev_tuple = pod_resize._normalize_cpu_mem_tuple(pod_resize.compute_effective_profile_resources(small))
        target_tuple = pod_resize._normalize_cpu_mem_tuple(pod_resize.compute_effective_profile_resources(medium))
        t0 = datetime(2026, 12, 31, 12, 0, 0, tzinfo=timezone.utc)

        state = {
            "v": 1,
            "pod_uid": "uid-1",
            "profile": "default-environment",
            "display_name": "Default Environment",
            "static_fp": pod_resize.compute_static_fingerprint(small),
            "option_override_fps": {},
            "op": {
                "from": "default-environment",
                "to": "medium-environment",
                "to_display_name": "Medium Environment",
                "prev": prev_tuple,
                "target": target_tuple,
                "target_generation": 2,
                "cancelling": False,
                "requested_at": t0.isoformat(),
                "submitted_at": t0.isoformat(),
                "by": "alice",
            },
        }
        # Stale reflector snapshot at generation 1 NEVER clears committed op.
        stale_pod = _make_pod(generation=1, observed_generation=1, req_cpu="2", lim_cpu="4", req_mem="8G", lim_mem="8G")
        view, changed = pod_resize.reconcile_and_derive_status(stale_pod, state, is_fresh_read=False)
        self.assertEqual(view["state"], "requested")
        self.assertFalse(changed)
        self.assertIsNotNone(state["op"])

        # I4: Ambiguous resize timeout stays in requested during 20s grace window!
        state["op"]["target_generation"] = None
        view_grace, ch_grace = pod_resize.reconcile_and_derive_status(
            stale_pod, state, is_fresh_read=True, grace_seconds=20.0, now_utc=t0 + timedelta(seconds=5)
        )
        self.assertEqual(view_grace["state"], "requested")
        self.assertFalse(ch_grace)
        self.assertIsNotNone(state["op"])

        # Late-landing resize PATCH appears during grace window -> adopts generation and settles to medium!
        late_pod = _make_pod(generation=2, observed_generation=2, req_cpu="4", lim_cpu="8", req_mem="16G", lim_mem="16G")
        view_late, ch_late = pod_resize.reconcile_and_derive_status(
            late_pod, state, is_fresh_read=True, grace_seconds=20.0, now_utc=t0 + timedelta(seconds=8)
        )
        self.assertEqual(view_late["state"], "idle")
        self.assertTrue(ch_late)
        self.assertIsNone(state["op"])
        self.assertEqual(state["profile"], "medium-environment")

        # I3 Case A: Cancel got 503 while pod stayed Deferred at target -> after grace, cancelling resets to False so user can retry!
        state["profile"] = "default-environment"
        state["op"] = {
            "from": "default-environment",
            "to": "medium-environment",
            "to_display_name": "Medium Environment",
            "prev": prev_tuple,
            "target": target_tuple,
            "target_generation": None,
            "cancelling": True,
            "requested_at": t0.isoformat(),
            "submitted_at": t0.isoformat(),
            "by": "alice",
        }
        deferred_pod = _make_pod(
            generation=2,
            observed_generation=2,
            req_cpu="4",
            lim_cpu="8",
            req_mem="16G",
            lim_mem="16G",
            actual_req_cpu="2",
            actual_lim_cpu="4",
            actual_req_mem="8G",
            actual_lim_mem="8G",
            alloc_cpu="2",
            alloc_mem="8G",
            conditions=[{"type": "PodResizePending", "status": "True", "reason": "Deferred", "observedGeneration": 2}],
        )
        view_c, ch_c = pod_resize.reconcile_and_derive_status(
            deferred_pod, state, is_fresh_read=True, grace_seconds=20.0, now_utc=t0 + timedelta(seconds=25)
        )
        self.assertTrue(ch_c)
        self.assertFalse(state["op"]["cancelling"])
        self.assertEqual(state["op"]["target_generation"], 2)
        self.assertEqual(view_c["state"], "deferred")
        self.assertTrue(view_c["resize"]["can_cancel"])

        # I3 Case B: Cancel got 503 and original resize landed -> immediately settles profile to medium!
        state["op"]["cancelling"] = True
        state["op"]["target_generation"] = None
        view_c2, ch_c2 = pod_resize.reconcile_and_derive_status(
            late_pod, state, is_fresh_read=True, grace_seconds=20.0, now_utc=t0 + timedelta(seconds=2)
        )
        self.assertTrue(ch_c2)
        self.assertEqual(view_c2["state"], "idle")
        self.assertIsNone(state["op"])
        self.assertEqual(state["profile"], "medium-environment")

        # External third-size resize during a tracked op clears the superseded op instead of sticking in_progress.
        state["op"] = {
            "from": "default-environment",
            "to": "medium-environment",
            "to_display_name": "Medium Environment",
            "prev": prev_tuple,
            "target": target_tuple,
            "target_generation": 2,
            "cancelling": False,
            "requested_at": t0.isoformat(),
            "submitted_at": t0.isoformat(),
            "by": "alice",
        }
        third_size_pod = _make_pod(
            generation=3, observed_generation=3, req_cpu="6", lim_cpu="12", req_mem="24G", lim_mem="24G"
        )
        view_ext, ch_ext = pod_resize.reconcile_and_derive_status(third_size_pod, state, is_fresh_read=False)
        self.assertTrue(ch_ext)
        self.assertEqual(view_ext["state"], "idle")
        self.assertIsNone(state["op"])

    def test_guarded_cancel_preconditions(self):
        small, medium = self._small_and_medium()
        prev_tuple = pod_resize._normalize_cpu_mem_tuple(pod_resize.compute_effective_profile_resources(small))
        target_tuple = pod_resize._normalize_cpu_mem_tuple(pod_resize.compute_effective_profile_resources(medium))
        state = {
            "v": 1,
            "pod_uid": "uid-1",
            "profile": "default-environment",
            "static_fp": pod_resize.compute_static_fingerprint(small),
            "op": {"from": "default-environment", "to": "medium-environment", "prev": prev_tuple, "target": target_tuple, "target_generation": 2, "cancelling": False},
        }
        deferred_pod = _make_pod(
            generation=2,
            observed_generation=2,
            req_cpu="4",
            lim_cpu="8",
            req_mem="16G",
            lim_mem="16G",
            actual_req_cpu="2",
            actual_lim_cpu="4",
            actual_req_mem="8G",
            actual_lim_mem="8G",
            alloc_cpu="2",
            alloc_mem="8G",
            conditions=[{"type": "PodResizePending", "status": "True", "reason": "Deferred", "observedGeneration": 2}],
        )
        ok, msg = pod_resize.validate_cancel_preconditions(deferred_pod, state)
        self.assertTrue(ok, msg)

        raced_pod = copy.deepcopy(deferred_pod)
        raced_pod["status"]["containerStatuses"][0]["allocatedResources"] = {"cpu": "4", "memory": "16G"}
        ok, _ = pod_resize.validate_cancel_preconditions(raced_pod, state)
        self.assertFalse(ok)

        inprog_pod = copy.deepcopy(deferred_pod)
        inprog_pod["status"]["conditions"].append({"type": "PodResizeInProgress", "status": "True"})
        ok, _ = pod_resize.validate_cancel_preconditions(inprog_pod, state)
        self.assertFalse(ok)

        stale_cond_pod = copy.deepcopy(deferred_pod)
        stale_cond_pod["status"]["conditions"][0]["observedGeneration"] = 1
        ok, _ = pod_resize.validate_cancel_preconditions(stale_cond_pod, state)
        self.assertFalse(ok)

    def test_runtime_post_resize_conflict_retry_cancel_and_auth_guards(self):
        small, medium = self._small_and_medium()
        restricted = _make_profile(
            "Restricted Large",
            limits={"cpu": 16, "memory": "32G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 8, "memory": "32G", "smarter-devices/fuse": 1},
        )
        policies = profile_access.parse_profile_access(
            {"restricted": {"displayName": "Restricted Large", "allowedGroups": ["vip"]}}
        )
        pod = _make_pod(uid="uid-1", rv="100", generation=1, observed_generation=1)
        core = FakeCoreV1Api(pod)
        state = {
            "v": 1,
            "pod_uid": "uid-1",
            "profile": "default-environment",
            "display_name": "Default Environment",
            "static_fp": pod_resize.compute_static_fingerprint(small, gated=True),
            "option_override_fps": {},
            "op": None,
        }
        spawner = FakeSpawner(owner_name="alice", groups=[], pod=pod, resize_state=state)
        runtime = pod_resize.PodResizeRuntime(
            all_profiles=[small, medium, restricted],
            policies=policies,
            gated=True,
            approval_enabled=True,
            cooldown_seconds=30.0,
            grace_seconds=0.0,
            core_api_factory=lambda: core,
            log=mock.Mock(),
        )

        # Missing approval runtime fails closed with 503.
        with self.assertRaises(pod_resize._ResizeHTTPError) as ctx:
            asyncio.run(
                runtime.handle_post(
                    actor_name="alice",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "medium-environment", "pod_uid": "uid-1"},
                    authenticator=types.SimpleNamespace(),
                )
            )
        self.assertEqual(ctx.exception.status_code, 503)

        # Unapproved owner fails with 403 not_approved.
        def _deny_approval(user, context):
            err = Exception("not approved")
            err.status_code = 403
            raise err

        auth_denied = types.SimpleNamespace(approval_runtime=types.SimpleNamespace(require_approved_user=_deny_approval))
        with self.assertRaises(pod_resize._ResizeHTTPError) as ctx:
            asyncio.run(
                runtime.handle_post(
                    actor_name="instructor1",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "medium-environment", "pod_uid": "uid-1"},
                    authenticator=auth_denied,
                )
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.reason, "not_approved")

        # Approved owner: instructor cannot escalate student; message not double-wrapped (M4).
        auth_ok = types.SimpleNamespace(approval_runtime=types.SimpleNamespace(require_approved_user=lambda u, c: None))
        with self.assertRaises(pod_resize._ResizeHTTPError) as ctx:
            asyncio.run(
                runtime.handle_post(
                    actor_name="instructor1",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "restricted-large", "pod_uid": "uid-1"},
                    authenticator=auth_ok,
                )
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.reason, "profile_not_authorized")
        self.assertNotIn("HTTP 403:", ctx.exception.message)

        # Synchronous 403 NodeCapacity maps to 409 node_too_small and clears op.
        core.patch_side_effects.append(
            FakeApiException(403, {"details": {"causes": [{"reason": "NodeCapacity"}]}})
        )
        with self.assertRaises(pod_resize._ResizeHTTPError) as ctx:
            asyncio.run(
                runtime.handle_post(
                    actor_name="instructor1",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "medium-environment", "pod_uid": "uid-1"},
                    authenticator=auth_ok,
                )
            )
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertEqual(ctx.exception.reason, "node_too_small")
        self.assertIsNone(spawner._pod_resize_state["op"])

        # 409 Conflict retries and succeeds on 2nd attempt with strategic merge patch!
        core.patch_side_effects.append(FakeApiException(409, {"reason": "Conflict"}))
        res = asyncio.run(
            runtime.handle_post(
                actor_name="instructor1",
                owner_user=spawner.user,
                spawner=spawner,
                server_name="",
                body={"action": "resize", "profile": "medium-environment", "pod_uid": "uid-1"},
                authenticator=auth_ok,
            )
        )
        self.assertEqual(res["resize"]["state"], "requested")
        last_patch = core.patch_calls[-1]
        self.assertEqual(last_patch["content_type"], "application/strategic-merge-patch+json")
        self.assertEqual(last_patch["body"]["metadata"]["uid"], "uid-1")
        self.assertEqual(last_patch["body"]["spec"]["containers"][0]["name"], "notebook")
        self.assertEqual(spawner._pod_resize_state["op"]["by"], "instructor1")
        self.assertEqual(spawner._pod_resize_state["op"]["target_generation"], 2)

        # GET while not idle returns empty options[].
        spawner.pod_reflector.pods[f"jupyter/{spawner.pod_name}"] = copy.deepcopy(core.pod)
        get_res = asyncio.run(runtime.handle_get(owner_user=spawner.user, spawner=spawner, server_name=""))
        self.assertEqual(get_res["options"], [])

        # Simulate Deferred on node -> guarded cancel works even during cooldown!
        core.pod["status"]["observedGeneration"] = 2
        core.pod["status"]["conditions"] = [
            {"type": "PodResizePending", "status": "True", "reason": "Deferred", "observedGeneration": 2}
        ]
        spawner.pod_reflector.pods[f"jupyter/{spawner.pod_name}"] = copy.deepcopy(core.pod)
        get_def = asyncio.run(runtime.handle_get(owner_user=spawner.user, spawner=spawner, server_name=""))
        self.assertEqual(get_def["resize"]["state"], "deferred")
        self.assertTrue(get_def["resize"]["can_cancel"])
        self.assertTrue(get_def["resize"]["memory_cancel_warning"])

        cancel_res = asyncio.run(
            runtime.handle_post(
                actor_name="alice",
                owner_user=spawner.user,
                spawner=spawner,
                server_name="",
                body={"action": "cancel", "pod_uid": "uid-1"},
                authenticator=auth_ok,
            )
        )
        self.assertTrue(spawner._pod_resize_state["op"]["cancelling"])
        self.assertEqual(core.patch_calls[-1]["body"]["spec"]["containers"][0]["resources"]["limits"]["memory"], "8G")
        self.assertEqual(cancel_res["resize"]["state"], "requested")

        # Complete cancellation -> settles to idle, then cooldown blocks immediate re-resize!
        core.pod["status"]["observedGeneration"] = 3
        core.pod["status"]["conditions"] = []
        spawner.pod_reflector.pods[f"jupyter/{spawner.pod_name}"] = copy.deepcopy(core.pod)
        get_idle = asyncio.run(runtime.handle_get(owner_user=spawner.user, spawner=spawner, server_name=""))
        self.assertEqual(get_idle["resize"]["state"], "idle")
        self.assertIsNone(spawner._pod_resize_state["op"])

        with self.assertRaises(pod_resize._ResizeHTTPError) as ctx:
            asyncio.run(
                runtime.handle_post(
                    actor_name="alice",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "medium-environment", "pod_uid": "uid-1"},
                    authenticator=auth_ok,
                )
            )
        self.assertEqual(ctx.exception.status_code, 429)
        self.assertEqual(ctx.exception.reason, "cooldown")

    def test_cohort_revocation_timeout_lock_separation_and_live_profile_sync(self):
        small, medium = self._small_and_medium()
        restricted = _make_profile(
            "Cohort Medium",
            limits={"cpu": 8, "memory": "16G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 4, "memory": "16G", "smarter-devices/fuse": 1},
        )
        policies = profile_access.parse_profile_access(
            {"cohort-medium": {"displayName": "Cohort Medium", "allowedGroups": ["cohort-a"]}}
        )
        pod = _make_pod(uid="uid-1", rv="100", generation=1, observed_generation=1)
        core = FakeCoreV1Api(pod)
        state = {
            "v": 1,
            "pod_uid": "uid-1",
            "profile": "default-environment",
            "display_name": "Default Environment",
            "static_fp": pod_resize.compute_static_fingerprint(small, gated=True),
            "option_override_fps": {},
            "op": None,
        }

        async def _revoke_cohort(sp):
            sp.user.groups = []
            return [small]

        spawner = FakeSpawner(
            owner_name="alice",
            groups=["cohort-a"],
            pod=pod,
            resize_state=state,
            profile_list_hook=_revoke_cohort,
        )
        runtime = pod_resize.PodResizeRuntime(
            all_profiles=[small, restricted],
            policies=policies,
            gated=True,
            approval_enabled=False,
            grace_seconds=0.0,
            core_api_factory=lambda: core,
            log=mock.Mock(),
        )
        with self.assertRaises(pod_resize._ResizeHTTPError) as ctx:
            asyncio.run(
                runtime.handle_post(
                    actor_name="alice",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "cohort-medium", "pod_uid": "uid-1"},
                )
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.reason, "profile_not_authorized")
        self.assertEqual(len(core.patch_calls), 0)

        # Ambiguous network timeout preserves op with target_generation=None (no auto-replay).
        spawner2 = FakeSpawner(owner_name="alice", groups=["cohort-a"], pod=pod, resize_state=copy.deepcopy(state))
        core2 = FakeCoreV1Api(pod)
        core2.patch_side_effects.append(TimeoutError("connection timed out"))
        runtime2 = pod_resize.PodResizeRuntime(
            all_profiles=[small, medium],
            policies={},
            gated=False,
            approval_enabled=False,
            grace_seconds=0.0,
            core_api_factory=lambda: core2,
            log=mock.Mock(),
        )
        with self.assertRaises(pod_resize._ResizeHTTPError) as ctx:
            asyncio.run(
                runtime2.handle_post(
                    actor_name="alice",
                    owner_user=spawner2.user,
                    spawner=spawner2,
                    server_name="",
                    body={"action": "resize", "profile": "medium-environment", "pod_uid": "uid-1"},
                )
            )
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertIsNotNone(spawner2._pod_resize_state["op"])
        self.assertIsNone(spawner2._pod_resize_state["op"]["target_generation"])

        # Subsequent GET triggers fresh API read and reconciles op cleanly back to idle.
        before_reads = core2.read_calls
        reconciled = asyncio.run(runtime2.handle_get(owner_user=spawner2.user, spawner=spawner2, server_name=""))
        self.assertGreater(core2.read_calls, before_reads)
        self.assertEqual(reconciled["resize"]["state"], "idle")
        self.assertIsNone(spawner2._pod_resize_state["op"])

        # Live profile sync (I4): if pod resources landed late to medium after op cleared, GET syncs profile.
        late_pod = _make_pod(uid="uid-1", generation=2, observed_generation=2, req_cpu="4", lim_cpu="8", req_mem="16G", lim_mem="16G")
        spawner2.pod_reflector.pods[f"jupyter/{spawner2.pod_name}"] = late_pod
        synced = asyncio.run(runtime2.handle_get(owner_user=spawner2.user, spawner=spawner2, server_name=""))
        self.assertEqual(synced["profile"]["slug"], "medium-environment")

        # M2: Separate post_lock vs state_lock: holding post_lock rejects concurrent POST with 409.
        async def _test_post_lock_busy():
            plock = runtime2.post_lock("alice", "")
            async with plock:
                with self.assertRaises(pod_resize._ResizeHTTPError) as err_ctx:
                    await runtime2.handle_post(
                        actor_name="alice",
                        owner_user=spawner2.user,
                        spawner=spawner2,
                        server_name="",
                        body={"action": "resize", "profile": "medium-environment", "pod_uid": "uid-1"},
                    )
                self.assertEqual(err_ctx.exception.status_code, 409)
                self.assertEqual(err_ctx.exception.reason, "resize_pending")

        asyncio.run(_test_post_lock_busy())

    def test_capture_spawn_profile_state_and_install_wiring(self):
        small = _make_profile(
            "Default Environment",
            limits={"cpu": 4, "memory": "8G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 2, "memory": "8G", "smarter-devices/fuse": 1},
            image_choices={
                "desk": {"default": True, "kubespawner_override": {"image": "ghcr.io/scigetorg/scidesktop:v1"}},
                "alt": {"default": False, "kubespawner_override": {"image": "ghcr.io/scigetorg/alt:v1", "cmd": ["alt.sh"]}},
            },
        )
        spawner = types.SimpleNamespace(
            user_options={"profile": "default-environment", "image": "alt"},
        )
        captured = pod_resize.capture_spawn_profile_state(spawner, small)
        self.assertIsNotNone(captured)
        self.assertEqual(captured["profile"], "default-environment")
        self.assertEqual(
            captured["option_override_fps"]["image"],
            pod_resize.compute_choice_override_fingerprint({"cmd": ["alt.sh"]}),
        )

        # Disabled install sets template_vars["pod_resize_enabled"] = False and adds no handlers.
        c = types.SimpleNamespace(JupyterHub=types.SimpleNamespace(template_vars={}, extra_handlers=[]))
        rt_off = pod_resize.install(c, lambda key, default=None: {"enabled": False} if key == "custom.podResize" else default)
        self.assertIsNone(rt_off)
        self.assertFalse(c.JupyterHub.template_vars["pod_resize_enabled"])
        self.assertEqual(c.JupyterHub.extra_handlers, [])

        # Enabled install sets template_vars["pod_resize_enabled"] = True and registers both routes.
        fake_handler_cls = object()
        with mock.patch.object(pod_resize, "make_api_handler", return_value=fake_handler_cls):
            def _cfg(key, default=None):
                mapping = {
                    "custom.podResize": {"enabled": True},
                    "singleuser.profileList": [small],
                    "custom.profileAccess": {},
                    "singleuser.extraResource": {},
                    "custom.userApproval": {"enabled": False},
                }
                return mapping.get(key, default)

            rt_on = pod_resize.install(c, _cfg, log=mock.Mock())
        self.assertIsNotNone(rt_on)
        self.assertTrue(c.JupyterHub.template_vars["pod_resize_enabled"])
        patterns = [p for p, _ in c.JupyterHub.extra_handlers]
        self.assertEqual(
            patterns,
            [
                r"/api/users/([^/]+)/server/resources",
                r"/api/users/([^/]+)/servers/([^/]+)/resources",
            ],
        )

    def test_legacy_user_scheduler_and_forged_pod_rejected(self):
        small, _ = self._small_and_medium()
        legacy_pod = _make_pod(scheduler_name="jupyter-user-scheduler")
        state = {
            "v": 1,
            "pod_uid": "uid-1",
            "profile": "default-environment",
            "static_fp": pod_resize.compute_static_fingerprint(small),
            "op": None,
        }
        view, _ = pod_resize.reconcile_and_derive_status(legacy_pod, state)
        self.assertEqual(view["state"], "unavailable")

        forged_pod = _make_pod(owner="bob")
        ok, reason = pod_resize.verify_pod_ownership(
            forged_pod, owner_username="alice", server_name="", expected_uid="uid-1"
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "pod_replaced")

    def test_rejected_post_audit_logging_and_log_sanitization(self):
        small, medium = self._small_and_medium()
        restricted = _make_profile(
            "Restricted Large",
            limits={"cpu": 16, "memory": "32G", "smarter-devices/fuse": 1, "ephemeral-storage": "3Gi"},
            guarantees={"cpu": 8, "memory": "32G", "smarter-devices/fuse": 1},
        )
        policies = profile_access.parse_profile_access(
            {"restricted-large": {"displayName": "Restricted Large", "allowedGroups": ["vip"]}}
        )
        pod = _make_pod(
            uid="uid-1",
            rv="100",
            generation=1,
            observed_generation=1,
            req_cpu="4",
            lim_cpu="8",
            req_mem="16G",
            lim_mem="16G",
        )
        core = FakeCoreV1Api(pod)
        state = {
            "v": 1,
            "pod_uid": "uid-1",
            "profile": "medium-environment",
            "display_name": "Medium Environment",
            "static_fp": pod_resize.compute_static_fingerprint(medium, gated=True),
            "option_override_fps": {},
            "op": None,
        }
        spawner = FakeSpawner(owner_name="alice", groups=["students"], pod=pod, resize_state=state)
        log = mock.Mock()
        runtime = pod_resize.PodResizeRuntime(
            all_profiles=[small, medium, restricted],
            policies=policies,
            gated=True,
            approval_enabled=True,
            cooldown_seconds=30.0,
            core_api_factory=lambda: core,
            log=log,
        )

        def _formatted_calls(mock_fn):
            return [call.args[0] % call.args[1:] for call in mock_fn.call_args_list]

        # 1. Invalid request with newline/control characters -> info audit log, sanitized.
        with self.assertRaises(pod_resize._ResizeHTTPError):
            asyncio.run(
                runtime.handle_post(
                    actor_name="bob",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "bad\nfake=1", "pod_uid": "uid\r\nforged"},
                )
            )
        info_lines = _formatted_calls(log.info)
        self.assertEqual(len(info_lines), 1)
        self.assertIn("pod_resize_audit", info_lines[0])
        self.assertIn("result=invalid_request", info_lines[0])
        self.assertIn("actor=bob", info_lines[0])
        self.assertNotIn("\n", info_lines[0])
        self.assertNotIn("\r", info_lines[0])
        self.assertEqual(log.warning.call_count, 0)

        # 2. Unapproved owner -> warning audit log.
        def _deny_approval(u, ctx):
            raise RuntimeError("not approved")

        auth_deny = types.SimpleNamespace(approval_runtime=types.SimpleNamespace(require_approved_user=_deny_approval))
        with self.assertRaises(pod_resize._ResizeHTTPError):
            asyncio.run(
                runtime.handle_post(
                    actor_name="alice",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "restricted-large", "pod_uid": "uid-1"},
                    authenticator=auth_deny,
                )
            )
        warn_lines = _formatted_calls(log.warning)
        self.assertEqual(len(warn_lines), 1)
        self.assertIn("result=not_approved", warn_lines[0])
        self.assertIn("owner=alice", warn_lines[0])

        # 3. Unauthorized profile -> warning audit log.
        auth_ok = types.SimpleNamespace(approval_runtime=types.SimpleNamespace(require_approved_user=lambda u, c: None))
        with self.assertRaises(pod_resize._ResizeHTTPError):
            asyncio.run(
                runtime.handle_post(
                    actor_name="instructor1",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "restricted-large", "pod_uid": "uid-1"},
                    authenticator=auth_ok,
                )
            )
        warn_lines = _formatted_calls(log.warning)
        self.assertEqual(len(warn_lines), 2)
        self.assertIn("result=unauthorized", warn_lines[-1])
        self.assertIn("actor=instructor1", warn_lines[-1])
        self.assertIn("to=restricted-large", warn_lines[-1])

        # 4. Stale pod_uid -> warning audit log.
        with self.assertRaises(pod_resize._ResizeHTTPError):
            asyncio.run(
                runtime.handle_post(
                    actor_name="alice",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "default-environment", "pod_uid": "stale-uid"},
                    authenticator=auth_ok,
                )
            )
        warn_lines = _formatted_calls(log.warning)
        self.assertEqual(len(warn_lines), 3)
        self.assertIn("result=pod_replaced", warn_lines[-1])

        # 5. Incompatible (memory reduction) -> info audit log.
        with self.assertRaises(pod_resize._ResizeHTTPError):
            asyncio.run(
                runtime.handle_post(
                    actor_name="alice",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "default-environment", "pod_uid": "uid-1"},
                    authenticator=auth_ok,
                )
            )
        info_lines = _formatted_calls(log.info)
        self.assertIn("result=incompatible", info_lines[-1])
        self.assertIn("from=medium-environment", info_lines[-1])
        self.assertIn("to=default-environment", info_lines[-1])

        # 6. Cooldown -> info audit log.
        runtime.mark_cooldown("alice", "")
        with self.assertRaises(pod_resize._ResizeHTTPError):
            asyncio.run(
                runtime.handle_post(
                    actor_name="alice",
                    owner_user=spawner.user,
                    spawner=spawner,
                    server_name="",
                    body={"action": "resize", "profile": "default-environment", "pod_uid": "uid-1"},
                    authenticator=auth_ok,
                )
            )
        info_lines = _formatted_calls(log.info)
        self.assertIn("result=cooldown", info_lines[-1])

        # 7. Busy lock -> info audit log.
        async def _check_busy():
            async with runtime.post_lock("alice", ""):
                with self.assertRaises(pod_resize._ResizeHTTPError):
                    await runtime.handle_post(
                        actor_name="alice",
                        owner_user=spawner.user,
                        spawner=spawner,
                        server_name="",
                        body={"action": "resize", "profile": "default-environment", "pod_uid": "uid-1"},
                        authenticator=auth_ok,
                    )

        asyncio.run(_check_busy())
        info_lines = _formatted_calls(log.info)
        self.assertIn("result=busy", info_lines[-1])

    def test_install_defers_startup_logs_to_init_spawners(self):
        small, _ = self._small_and_medium()

        def _cfg(key, default=None):
            mapping = {
                "custom.podResize": {"enabled": True},
                "singleuser.profileList": [small],
                "custom.profileAccess": {},
                "singleuser.extraResource": {},
                "custom.userApproval": {"enabled": True},
            }
            return mapping.get(key, default)

        init_calls = []

        class FakeJupyterHub:
            def __init__(self):
                self.log = mock.Mock()

            async def init_spawners(self):
                init_calls.append("orig")
                return "ok"

        fake_jh_pkg = types.ModuleType("jupyterhub")
        fake_jh_app = types.ModuleType("jupyterhub.app")
        fake_jh_app.JupyterHub = FakeJupyterHub
        fake_jh_pkg.app = fake_jh_app

        c = types.SimpleNamespace(JupyterHub=types.SimpleNamespace(template_vars={}, extra_handlers=[]))
        install_log = mock.Mock()
        with mock.patch.dict(sys.modules, {"jupyterhub": fake_jh_pkg, "jupyterhub.app": fake_jh_app}):
            with mock.patch.object(pod_resize, "make_api_handler", return_value=object()):
                pod_resize.install(c, _cfg, log=install_log)
                # Calling install a second time must remain idempotent (no stacked wrappers).
                pod_resize.install(c, _cfg, log=install_log)

            # Startup INFO log must NOT fire during extraConfig load.
            self.assertEqual(install_log.info.call_count, 0)

            hub = FakeJupyterHub()
            res = asyncio.run(hub.init_spawners())
            self.assertEqual(res, "ok")
            self.assertEqual(init_calls, ["orig"])
            self.assertEqual(hub.log.info.call_count, 1)
            msg = hub.log.info.call_args.args[0] % hub.log.info.call_args.args[1:]
            self.assertEqual(msg, "pod_resize enabled profiles=1 gated=False approval=True")

    def test_ui_caveat_avoids_unconditional_dev_shm_claim(self):
        html = (FILES_DIR / "branding" / "pod_resize.html").read_text(encoding="utf-8")
        self.assertIn('id="scigethub-resize-caveat"', html)
        self.assertIn("Existing worker pools keep their startup sizing until that kernel restarts.", html)
        self.assertNotIn("/dev/shm", html)


if __name__ == "__main__":
    unittest.main()
