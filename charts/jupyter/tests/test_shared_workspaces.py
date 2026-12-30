"""Unit tests for group-scoped shared project workspaces."""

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

import shared_workspaces  # noqa: E402


class FakeV1PersistentVolumeClaimVolumeSource:
    def __init__(self, claim_name, read_only=False):
        self.claim_name = claim_name
        self.read_only = read_only


class FakeV1Volume:
    def __init__(self, name, persistent_volume_claim=None, csi=None):
        self.name = name
        self.persistent_volume_claim = persistent_volume_claim
        self.csi = csi


class FakeV1VolumeMount:
    def __init__(self, name, mount_path, read_only=False, sub_path=None):
        self.name = name
        self.mount_path = mount_path
        self.read_only = read_only
        self.sub_path = sub_path


class FakeK8sClient:
    V1Volume = FakeV1Volume
    V1PersistentVolumeClaimVolumeSource = FakeV1PersistentVolumeClaimVolumeSource
    V1VolumeMount = FakeV1VolumeMount


def make_pod(image="ghcr.io/scigetorg/scidesktop:latest", volumes=None, mounts=None):
    nb = types.SimpleNamespace(
        name="notebook",
        image=image,
        volume_mounts=list(mounts or []),
    )
    spec = types.SimpleNamespace(
        volumes=list(volumes or []),
        containers=[nb],
    )
    return types.SimpleNamespace(spec=spec)


def make_spawner(username="alice", groups=None, *, orm=True, broken_groups=False):
    if broken_groups:
        class BrokenOrmUser:
            @property
            def groups(self):
                raise RuntimeError("db unavailable")

        user = types.SimpleNamespace(name=username, orm_user=BrokenOrmUser())
    elif groups is None:
        user = types.SimpleNamespace(name=username)
    elif orm:
        grp_objs = [types.SimpleNamespace(name=g) for g in groups]
        user = types.SimpleNamespace(name=username, orm_user=types.SimpleNamespace(groups=grp_objs))
    else:
        user = types.SimpleNamespace(name=username, groups=list(groups))
    return types.SimpleNamespace(user=user)


class SharedWorkspacesTest(unittest.TestCase):
    def test_defaults_fail_closed_and_sha256_matches(self):
        chart_dir = FILES_DIR.parent
        values = yaml.safe_load((chart_dir / "values.yaml").read_text(encoding="utf-8"))
        self.assertIs(values["sharedWorkspaces"]["enabled"], False)
        self.assertEqual(values["sharedWorkspaces"]["workspaces"], [])
        self.assertIs(values["jupyterhub"]["custom"]["sharedWorkspaces"]["enabled"], False)

        module_bytes = (FILES_DIR / "shared_workspaces.py").read_bytes()
        expected = hashlib.sha256(module_bytes).hexdigest()[:12]
        values_text = (chart_dir / "values.yaml").read_text(encoding="utf-8")
        match = re.search(r'sharedWorkspacesModuleSha256:\s*"([0-9a-f]{12})"', values_text)
        self.assertIsNotNone(match, "sharedWorkspacesModuleSha256 missing from values.yaml")
        self.assertEqual(match.group(1), expected)

    def test_authorized_mount_and_readonly_default(self):
        c = types.SimpleNamespace(KubeSpawner=types.SimpleNamespace(modify_pod_hook=None))
        cfg = {
            "enabled": True,
            "workspaces": [
                {
                    "name": "micro-ref",
                    "claimName": "pvc-micro-ref",
                    "mountPath": "/shared/micro-ref",
                    "allowedGroups": ["microscopy-users"],
                    # readOnly intentionally omitted -> must default to True
                },
                {
                    "name": "proj-rw",
                    "claimName": "pvc-proj-rw",
                    "mountPath": "/shared/proj-rw",
                    "allowedGroups": ["proj-rw-team"],
                    "readOnly": False,
                },
            ],
        }
        shared_workspaces.install(c, lambda k, d=None: cfg if "sharedWorkspaces" in k else d, k8s_client=FakeK8sClient)
        hook = c.KubeSpawner.modify_pod_hook

        pod = make_pod()
        spawner = make_spawner("alice", groups=["microscopy-users"])
        asyncio.run(hook(spawner, pod))

        vols = {v.name: v for v in pod.spec.volumes}
        mounts = {m.name: m for m in pod.spec.containers[0].volume_mounts}
        self.assertEqual(set(vols), {"shared-ws-micro-ref"})
        self.assertEqual(vols["shared-ws-micro-ref"].persistent_volume_claim.claim_name, "pvc-micro-ref")
        self.assertIs(vols["shared-ws-micro-ref"].persistent_volume_claim.read_only, True)
        self.assertEqual(mounts["shared-ws-micro-ref"].mount_path, "/shared/micro-ref")
        self.assertIs(mounts["shared-ws-micro-ref"].read_only, True)
        self.assertIsNone(mounts["shared-ws-micro-ref"].sub_path)

        # User in proj-rw-team gets rw mount only
        pod2 = make_pod()
        spawner2 = make_spawner("bob", groups=["proj-rw-team"])
        asyncio.run(hook(spawner2, pod2))
        vols2 = {v.name: v for v in pod2.spec.volumes}
        mounts2 = {m.name: m for m in pod2.spec.containers[0].volume_mounts}
        self.assertEqual(set(vols2), {"shared-ws-proj-rw"})
        self.assertIs(vols2["shared-ws-proj-rw"].persistent_volume_claim.read_only, False)
        self.assertIs(mounts2["shared-ws-proj-rw"].read_only, False)

    def test_unauthorized_and_missing_or_broken_group_info_fail_closed(self):
        c = types.SimpleNamespace(KubeSpawner=types.SimpleNamespace(modify_pod_hook=None))
        cfg = {
            "enabled": True,
            "workspaces": [
                {
                    "name": "secret-lab",
                    "claimName": "pvc-secret-lab",
                    "mountPath": "/shared/secret-lab",
                    "allowedGroups": ["secret-lab-group"],
                }
            ],
        }
        shared_workspaces.install(c, lambda k, d=None: cfg if "sharedWorkspaces" in k else d, k8s_client=FakeK8sClient)
        hook = c.KubeSpawner.modify_pod_hook

        for spawner in (
            make_spawner("eve", groups=["other-group"]),
            make_spawner("eve", groups=[]),
            make_spawner("eve", groups=None),
            make_spawner("eve", broken_groups=True),
            types.SimpleNamespace(user=None),
        ):
            # Include a stale shared-ws volume to confirm it gets pruned on unauthorized spawn
            pod = make_pod(
                volumes=[FakeV1Volume("shared-ws-secret-lab", FakeV1PersistentVolumeClaimVolumeSource("pvc-secret-lab", True))],
                mounts=[FakeV1VolumeMount("shared-ws-secret-lab", "/shared/secret-lab", True)],
            )
            asyncio.run(hook(spawner, pod))
            self.assertEqual(pod.spec.volumes, [])
            self.assertEqual(pod.spec.containers[0].volume_mounts, [])

    def test_rejects_traversal_reserved_paths_duplicates_subpath_and_empty_groups(self):
        base = {
            "name": "proj1",
            "claimName": "pvc-proj1",
            "mountPath": "/shared/proj1",
            "allowedGroups": ["g1"],
        }
        bad_entries = [
            {**base, "mountPath": "/shared/../etc"},
            {**base, "mountPath": "/shared/proj1/../other"},
            {**base, "mountPath": "/shared/./proj1"},
            {**base, "mountPath": "/shared//proj1"},
            {**base, "mountPath": "/shared"},
            {**base, "mountPath": "/shared/"},
            {**base, "mountPath": "/home/jovyan/shared"},
            {**base, "mountPath": "/etc/shared"},
            {**base, "mountPath": "/opt/shared"},
            {**base, "subPath": "subdir"},
            {**base, "sub_path": "subdir"},
            {**base, "allowedGroups": []},
            {**base, "allowedGroups": None},
            {**base, "readOnly": "false"},
            {**base, "name": "Bad_Name"},
            {**base, "claimName": "../bad"},
        ]
        for entry in bad_entries:
            with self.subTest(entry=entry):
                with self.assertRaises(ValueError):
                    shared_workspaces.parse_workspaces({"workspaces": [entry]})

        # Duplicate mountPath
        with self.assertRaises(ValueError):
            shared_workspaces.parse_workspaces(
                {
                    "workspaces": [
                        base,
                        {**base, "name": "proj2", "claimName": "pvc-proj2", "mountPath": "/shared/proj1"},
                    ]
                }
            )

    def test_only_for_images_filtering(self):
        c = types.SimpleNamespace(KubeSpawner=types.SimpleNamespace(modify_pod_hook=None))
        cfg = {
            "enabled": True,
            "workspaces": [
                {
                    "name": "micro-img",
                    "claimName": "pvc-micro",
                    "mountPath": "/shared/micro-img",
                    "allowedGroups": ["bio"],
                    "onlyForImages": ["ghcr.io/scigetorg/microscopy"],
                }
            ],
        }
        shared_workspaces.install(c, lambda k, d=None: cfg if "sharedWorkspaces" in k else d, k8s_client=FakeK8sClient)
        hook = c.KubeSpawner.modify_pod_hook

        spawner = make_spawner("alice", groups=["bio"])
        pod_match = make_pod(image="ghcr.io/scigetorg/microscopy:2026-01")
        asyncio.run(hook(spawner, pod_match))
        self.assertEqual([v.name for v in pod_match.spec.volumes], ["shared-ws-micro-img"])

        pod_other = make_pod(image="ghcr.io/scigetorg/scidesktop:2026-01")
        asyncio.run(hook(spawner, pod_other))
        self.assertEqual(pod_other.spec.volumes, [])

    def test_coexistence_with_home_nfs_and_omop_storage_hook_chaining(self):
        # Simulate chained modify_pod_hook: homeNfs + omopStorage already ran before sharedWorkspaces.
        called = []

        async def prev_hook(spawner, pod):
            called.append("prev")
            # Repoint home to homeNfs CSI and attach omop-vocabularies RO PVC
            pod.spec.volumes.append(FakeV1Volume("home", csi={"driver": "home-image.csi.sciget.org"}))
            pod.spec.containers[0].volume_mounts.append(FakeV1VolumeMount("home", "/home/jovyan", False))
            pod.spec.volumes.append(
                FakeV1Volume("omop-vocabularies", FakeV1PersistentVolumeClaimVolumeSource("omop-vocabularies", True))
            )
            pod.spec.containers[0].volume_mounts.append(
                FakeV1VolumeMount("omop-vocabularies", "/omop/vocabularies", True)
            )
            return pod

        c = types.SimpleNamespace(KubeSpawner=types.SimpleNamespace(modify_pod_hook=prev_hook))
        cfg = {
            "enabled": True,
            "workspaces": [
                {
                    "name": "cohort-data",
                    "claimName": "pvc-cohort-data",
                    "mountPath": "/shared/cohort-data",
                    "allowedGroups": ["cohort-micro-students"],
                }
            ],
        }
        shared_workspaces.install(c, lambda k, d=None: cfg if "sharedWorkspaces" in k else d, k8s_client=FakeK8sClient)
        hook = c.KubeSpawner.modify_pod_hook

        pod = make_pod()
        spawner = make_spawner("stu1", groups=["cohort-micro-students"])
        asyncio.run(hook(spawner, pod))

        self.assertEqual(called, ["prev"])
        vol_names = [v.name for v in pod.spec.volumes]
        mount_paths = [m.mount_path for m in pod.spec.containers[0].volume_mounts]
        self.assertEqual(vol_names, ["home", "omop-vocabularies", "shared-ws-cohort-data"])
        self.assertEqual(mount_paths, ["/home/jovyan", "/omop/vocabularies", "/shared/cohort-data"])

    def test_helm_apps_validation_and_configmap_delivery(self):
        good_yaml = yaml.safe_dump(
            {
                "global": {"domain": "hub.example.org"},
                "email": "ops@example.org",
                "sharedWorkspaces": {
                    "enabled": True,
                    "workspaces": [
                        {
                            "name": "project-a",
                            "claimName": "shared-project-a",
                            "mountPath": "/shared/project-a",
                            "allowedGroups": ["group-a"],
                        }
                    ],
                },
            }
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(good_yaml)
            tf.flush()
            rendered = subprocess.check_output(
                ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                text=True,
            )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
        jup_src = next(s for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals = yaml.safe_load(jup_src["helm"]["values"])
        self.assertTrue(jup_vals["sharedWorkspaces"]["enabled"])
        self.assertEqual(
            jup_vals["jupyterhub"]["custom"]["sharedWorkspaces"]["workspaces"][0]["mountPath"],
            "/shared/project-a",
        )

        # ConfigMap contains shared_workspaces.py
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
        self.assertIn("shared_workspaces.py", cm["data"])

        # Bad paths / subPath / empty allowedGroups fail closed in Helm
        for bad_ws, expected_err in (
            (
                {"name": "p1", "claimName": "c1", "mountPath": "/home/jovyan/x", "allowedGroups": ["g"]},
                "/shared/<slug>",
            ),
            (
                {"name": "p1", "claimName": "c1", "mountPath": "/shared/a/../b", "allowedGroups": ["g"]},
                "/shared/<slug>",
            ),
            (
                {"name": "p1", "claimName": "c1", "mountPath": "/shared/p1", "subPath": "x", "allowedGroups": ["g"]},
                "subPath",
            ),
            (
                {"name": "p1", "claimName": "c1", "mountPath": "/shared/p1", "allowedGroups": []},
                "allowedGroups",
            ),
        ):
            with self.subTest(bad_ws=bad_ws):
                bad_yaml = yaml.safe_dump(
                    {
                        "global": {"domain": "hub.example.org"},
                        "sharedWorkspaces": {"enabled": True, "workspaces": [bad_ws]},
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


if __name__ == "__main__":
    unittest.main()
