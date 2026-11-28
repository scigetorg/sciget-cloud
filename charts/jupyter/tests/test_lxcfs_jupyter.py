"""Unit tests for Stage 2 LXCFS notebook mounts, /cvmfs readOnly, and ai-ready pin."""

from __future__ import annotations

from pathlib import Path
import types
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[3]


def _load_lxcfs_script() -> str:
    values = yaml.safe_load((ROOT / "charts/jupyter/values.yaml").read_text())
    return values["jupyterhub"]["hub"]["extraConfig"]["lxcfs.py"]


def _exec_lxcfs(custom_cfg, volumes, volume_mounts):
    c = types.SimpleNamespace(
        KubeSpawner=types.SimpleNamespace(volumes=volumes, volume_mounts=volume_mounts)
    )
    ns = {
        "c": c,
        "get_config": lambda key, default=None: custom_cfg if key == "custom.lxcfs" else default,
    }
    exec(compile(_load_lxcfs_script(), "charts/jupyter/values.yaml#lxcfs.py", "exec"), ns)
    return c.KubeSpawner.volumes, c.KubeSpawner.volume_mounts


class LxcfsJupyterTest(unittest.TestCase):
    def test_disabled_is_noop(self):
        vols, mounts = _exec_lxcfs({"enabled": False}, [], [])
        self.assertEqual(vols, [])
        self.assertEqual(mounts, [])

    def test_enabled_appends_four_readonly_file_mounts_list(self):
        vols, mounts = _exec_lxcfs({"enabled": True}, [], [])
        self.assertEqual(len(vols), 4)
        self.assertEqual(len(mounts), 4)
        self.assertEqual(
            {m["mountPath"] for m in mounts},
            {"/proc/meminfo", "/proc/cpuinfo", "/proc/stat", "/sys/devices/system/cpu/online"},
        )
        for v, m in zip(vols, mounts):
            self.assertEqual(v["name"], m["name"])
            self.assertEqual(v["hostPath"]["type"], "File")
            self.assertEqual(v["hostPath"]["path"], "/var/lib/neurocloud-lxcfs/mnt" + m["mountPath"])
            self.assertTrue(m["readOnly"])

    def test_enabled_handles_dict_and_skips_collisions(self):
        existing_vols = {
            "lxcfs-proc-meminfo": {"name": "lxcfs-proc-meminfo", "emptyDir": {}},
            "other": {"name": "other", "emptyDir": {}},
        }
        existing_mounts = {
            "custom": {"name": "other", "mountPath": "/proc/stat"},
            "custom-python": {"name": "other", "mount_path": "/proc/cpuinfo"},
        }
        vols, mounts = _exec_lxcfs(
            {"enabled": True, "mountPath": "/srv/lxcfs/mnt/"},
            existing_vols,
            existing_mounts,
        )
        self.assertEqual(set(vols), {"lxcfs-proc-meminfo", "other", "lxcfs-sys-cpu-online"})
        self.assertEqual(set(mounts), {"custom", "custom-python", "lxcfs-sys-cpu-online"})
        self.assertEqual(
            vols["lxcfs-sys-cpu-online"]["hostPath"]["path"],
            "/srv/lxcfs/mnt/sys/devices/system/cpu/online",
        )

    def test_cvmfs_mount_is_readonly(self):
        values = yaml.safe_load((ROOT / "charts/jupyter/values.yaml").read_text())
        mounts = values["jupyterhub"]["singleuser"]["storage"]["extraVolumeMounts"]
        cvmfs = [m for m in mounts if m["name"] == "cvmfs"]
        self.assertEqual(len(cvmfs), 1)
        self.assertTrue(cvmfs[0]["readOnly"])
        self.assertEqual(cvmfs[0]["mountPropagation"], "HostToContainer")

    def test_ai_ready_is_digest_pinned(self):
        server = yaml.safe_load((ROOT / "examples/openstack-magnum/server.yaml").read_text())
        img = server["notebookImages"]["ai-ready"]["kubespawnerOverride"]["image"]
        self.assertIn("@sha256:", img)


if __name__ == "__main__":
    unittest.main()
