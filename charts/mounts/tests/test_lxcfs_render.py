"""Helm render tests for the LXCFS DaemonSet in charts/mounts."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[3]
HELM = shutil.which("helm")


def render_mounts(overrides=(), values_file=None):
    command = [
        HELM, "template", "mounts", str(ROOT / "charts/mounts"), "-n", "mounts",
        "--kube-version", "1.35.3", "--set-string",
        "cvmfs-csi.server=https://repo.example.test/cvmfs/@fqrn@",
    ]
    if values_file is not None:
        command.extend(["-f", str(values_file)])
    for value in overrides:
        command.extend(["--set", value])
    result = subprocess.run(command, text=True, capture_output=True, check=False)
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    items = []
    for document in yaml.safe_load_all(result.stdout):
        if document:
            items.extend(document["items"] if document["kind"] == "List" else [document])
    return {(item["kind"], item["metadata"]["name"]): item for item in items}


@unittest.skipIf(HELM is None, "Helm is required")
class LxcfsRenderTests(unittest.TestCase):
    def test_lxcfs_disabled_by_default(self):
        self.assertNotIn(("DaemonSet", "lxcfs"), render_mounts())

    def test_lxcfs_daemonset_preserves_safety_invariants_and_node_selector(self):
        with tempfile.TemporaryDirectory() as tmp:
            values_file = Path(tmp) / "lxcfs.yaml"
            values_file.write_text(
                yaml.safe_dump({
                    "lxcfs": {
                        "enabled": True,
                        "nodeSelector": {
                            "capi.stackhpc.com/node-group": "app-worker-200g",
                        },
                    }
                }),
                encoding="utf-8",
            )
            rendered = render_mounts(values_file=values_file)

        ds = rendered["DaemonSet", "lxcfs"]
        self.assertEqual(ds["spec"]["updateStrategy"], {"type": "OnDelete"})
        pod = ds["spec"]["template"]["spec"]
        self.assertIs(pod["automountServiceAccountToken"], False)
        self.assertIs(pod["hostPID"], True)
        self.assertEqual(pod["priorityClassName"], "system-node-critical")
        self.assertEqual(
            pod["nodeSelector"], {"capi.stackhpc.com/node-group": "app-worker-200g"}
        )

        container = pod["containers"][0]
        self.assertTrue(
            container["image"].startswith("ghcr.io/scigetorg/sciget-cloud/lxcfs:")
        )
        self.assertIn("@sha256:", container["image"])
        self.assertEqual(container["imagePullPolicy"], "IfNotPresent")
        self.assertIs(container["securityContext"]["privileged"], True)
        self.assertNotIn("command", container)
        self.assertNotIn("livenessProbe", container)

        env = {item["name"]: item["value"] for item in container["env"]}
        self.assertEqual(env["LXCFS_MOUNT_PATH"], "/var/lib/neurocloud-lxcfs/mnt")

        probe = container["readinessProbe"]
        self.assertEqual(probe["timeoutSeconds"], 5)
        probe_script = probe["exec"]["command"][-1]
        subprocess.run(["bash", "-n"], input=probe_script, text=True, check=True)
        self.assertIn("fuse.lxcfs", probe_script)
        self.assertIn("^[0-9]+([-,][0-9]+)*$", probe_script)
        for suffix in (
            "/proc/meminfo",
            "/proc/cpuinfo",
            "/proc/stat",
            "/sys/devices/system/cpu/online",
        ):
            self.assertIn(suffix, probe_script)

        mounts = {m["name"]: m for m in container["volumeMounts"]}
        # HostPath mounts the stable parent directory, NOT the FUSE endpoint itself.
        self.assertEqual(mounts["lxcfs-root"]["mountPath"], "/var/lib/neurocloud-lxcfs")
        self.assertEqual(mounts["lxcfs-root"]["mountPropagation"], "Bidirectional")
        self.assertEqual(mounts["cgroup"]["mountPath"], "/sys/fs/cgroup")
        self.assertIs(mounts["cgroup"]["readOnly"], True)
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(
            volumes["lxcfs-root"]["hostPath"],
            {
                "path": "/var/lib/neurocloud-lxcfs",
                "type": "DirectoryOrCreate",
            },
        )

    def test_lxcfs_node_selector_matches_notebook_nodes(self):
        cfg = yaml.safe_load((ROOT / "examples/openstack-magnum/config.yaml").read_text())
        srv = yaml.safe_load((ROOT / "examples/openstack-magnum/server.yaml").read_text())
        self.assertEqual(
            cfg["lxcfs"]["nodeSelector"], srv["jupyter"]["singleuserNodeSelector"]
        )

    def test_lxcfs_rejects_unsafe_mount_paths(self):
        bad_paths = (
            "relative/path",
            "/var/lib/../lxcfs/mnt",
            "/var/lib/neurocloud-lxcfs/./mnt",
            "/var/lib//neurocloud-lxcfs/mnt",
            "/lxcfs",
            "/var/lib/bad path/mnt",
        )
        for bad_path in bad_paths:
            with self.subTest(bad_path=bad_path):
                result = subprocess.run(
                    [
                        HELM, "template", "mounts", str(ROOT / "charts/mounts"), "-n", "mounts",
                        "--kube-version", "1.35.3", "--set-string",
                        "cvmfs-csi.server=https://repo.example.test/cvmfs/@fqrn@",
                        "--set", "lxcfs.enabled=true",
                        "--set-string", f"lxcfs.mountPath={bad_path}",
                    ],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("lxcfs.mountPath", result.stderr)


if __name__ == "__main__":
    unittest.main()
