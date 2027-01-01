"""Render regression tests for cvmfs-csi image mirroring and digest pinning."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[3]
HELM = shutil.which("helm")

DIGEST_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
CVMFS_REPO_PREFIX = "ghcr.io/scigetorg/sciget-cloud/cvmfs-csi:"
REGISTRAR_REPO_PREFIX = "registry.k8s.io/sig-storage/csi-node-driver-registrar:"
PROVISIONER_REPO_PREFIX = "registry.k8s.io/sig-storage/csi-provisioner:"


def render_mounts(values_file=None):
    command = [
        HELM,
        "template",
        "mounts",
        str(ROOT / "charts/mounts"),
        "-n",
        "mounts",
        "--kube-version",
        "1.35.3",
        "--set-string",
        "cvmfs-csi.server=https://repo.example.test/cvmfs/@fqrn@",
    ]
    if values_file is not None:
        command.extend(["-f", str(values_file)])
    result = subprocess.run(command, text=True, capture_output=True, check=False)
    if result.returncode != 0:
        raise AssertionError(f"{' '.join(command)} failed:\n{result.stderr}")
    items = []
    for document in yaml.safe_load_all(result.stdout):
        if document:
            items.extend(document["items"] if document["kind"] == "List" else [document])
    return {(item["kind"], item["metadata"]["name"]): item for item in items}


@unittest.skipIf(HELM is None, "Helm is required")
class CvmfsCsiRenderTests(unittest.TestCase):
    def _assert_pinned_repo(self, container, expected_prefix):
        image = container["image"]
        self.assertTrue(
            image.startswith(expected_prefix),
            f"Container {container['name']} image {image!r} must start with {expected_prefix!r}",
        )
        self.assertRegex(
            image,
            DIGEST_PIN_RE,
            f"Container {container['name']} image {image!r} must be pinned by @sha256 digest",
        )
        self.assertEqual(container["imagePullPolicy"], "IfNotPresent")

    def test_cvmfs_csi_workloads_use_mirrored_and_pinned_images(self):
        rendered = render_mounts()

        nodeplugin = rendered["DaemonSet", "mounts-cvmfs-csi-nodeplugin"]
        self.assertEqual(nodeplugin["spec"]["updateStrategy"]["type"], "OnDelete")
        np_containers = {
            c["name"]: c for c in nodeplugin["spec"]["template"]["spec"]["containers"]
        }
        expected_np_prefixes = {
            "registrar": REGISTRAR_REPO_PREFIX,
            "nodeplugin": CVMFS_REPO_PREFIX,
            "automount": CVMFS_REPO_PREFIX,
            "automount-reconciler": CVMFS_REPO_PREFIX,
            "singlemount": CVMFS_REPO_PREFIX,
        }
        self.assertEqual(set(np_containers), set(expected_np_prefixes))
        for name, prefix in expected_np_prefixes.items():
            self._assert_pinned_repo(np_containers[name], prefix)

        cvmfs_image = np_containers["nodeplugin"]["image"]
        for name in ("automount", "automount-reconciler", "singlemount"):
            self.assertEqual(np_containers[name]["image"], cvmfs_image)

        controller = rendered["Deployment", "mounts-cvmfs-csi-controllerplugin"]
        self.assertEqual(controller["spec"]["strategy"]["type"], "RollingUpdate")
        cp_containers = {
            c["name"]: c for c in controller["spec"]["template"]["spec"]["containers"]
        }
        expected_cp_prefixes = {
            "provisioner": PROVISIONER_REPO_PREFIX,
            "controllerplugin": CVMFS_REPO_PREFIX,
        }
        self.assertEqual(set(cp_containers), set(expected_cp_prefixes))
        for name, prefix in expected_cp_prefixes.items():
            self._assert_pinned_repo(cp_containers[name], prefix)
        self.assertEqual(cp_containers["controllerplugin"]["image"], cvmfs_image)

        # No rendered workload in charts/mounts may pull images from registry.cern.ch.
        for (kind, name), item in rendered.items():
            if kind not in {"DaemonSet", "Deployment", "StatefulSet", "Job", "CronJob"}:
                continue
            pod_spec = (
                item["spec"]["jobTemplate"]["spec"]["template"]["spec"]
                if kind == "CronJob"
                else item["spec"]["template"]["spec"]
            )
            for group in ("initContainers", "containers"):
                for container in pod_spec.get(group, ()):
                    self.assertNotIn(
                        "registry.cern.ch",
                        container["image"],
                        f"{kind}/{name} {group}[{container['name']}] still uses registry.cern.ch",
                    )

    def test_prefetcher_inherits_pinned_ghcr_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            values_file = Path(tmp) / "prefetcher.yaml"
            values_file.write_text(
                yaml.safe_dump(
                    {
                        "cvmfs-csi": {
                            "nodeplugin": {
                                "prefetcher": {
                                    "enabled": True,
                                    "jobs": [
                                        {
                                            "name": "warm-repo",
                                            "schedule": "0 * * * *",
                                            "script": "#!/bin/sh\nls /cvmfs/example.org\n",
                                        }
                                    ],
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            rendered = render_mounts(values_file=values_file)

        nodeplugin = rendered["DaemonSet", "mounts-cvmfs-csi-nodeplugin"]
        containers = {
            c["name"]: c for c in nodeplugin["spec"]["template"]["spec"]["containers"]
        }
        self.assertIn("prefetcher-warm-repo", containers)
        self.assertEqual(
            containers["prefetcher-warm-repo"]["image"],
            containers["nodeplugin"]["image"],
        )

    def test_cvmfs_csi_chart_is_vendored_without_cern_registry_dependency(self):
        chart_yaml = yaml.safe_load((ROOT / "charts/mounts/Chart.yaml").read_text(encoding="utf-8"))
        deps = {d["name"]: d for d in chart_yaml.get("dependencies", ())}
        self.assertIn("cvmfs-csi", deps)
        self.assertEqual(deps["cvmfs-csi"]["repository"], "file://./vendor/cvmfs-csi")
        for dep in deps.values():
            self.assertNotIn("registry.cern.ch", dep.get("repository", ""))
        vendor_dir = ROOT / "charts/mounts/vendor/cvmfs-csi"
        self.assertTrue((vendor_dir / "Chart.yaml").is_file())
        self.assertTrue((vendor_dir / "LICENSE").is_file())


if __name__ == "__main__":
    unittest.main()
