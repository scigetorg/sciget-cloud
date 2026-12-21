"""Helm render tests for OMOP shared read-only storage mounts in charts/mounts."""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import unittest

import yaml


REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
HELM = shutil.which("helm")


def _helm_template(args: list[str]) -> list[dict]:
    proc = subprocess.run(
        ["helm", "template", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"helm template failed: {proc.stderr}\n{proc.stdout}")
    return [doc for doc in yaml.safe_load_all(proc.stdout) if doc is not None]


@unittest.skipUnless(HELM, "helm binary not available on PATH")
class OmopStorageRenderTest(unittest.TestCase):
    def test_nfs_backed_omop_storage_renders_retain_pv_and_rox_pvc(self):
        docs = _helm_template(
            [
                "mounts",
                "charts/mounts",
                "-n",
                "mounts",
                "--set", "omopStorage.usagiIndex.enabled=true",
                "--set", "omopStorage.usagiIndex.nfs.server=198.51.100.10",
                "--set", "omopStorage.usagiIndex.nfs.path=/exports/usagi",
                "--set", "omopStorage.etlData.enabled=true",
                "--set", "omopStorage.etlData.createPvc=false",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        pv = by_kn[("PersistentVolume", "omop-usagi-index")]
        self.assertEqual(pv["spec"]["persistentVolumeReclaimPolicy"], "Retain")
        self.assertEqual(pv["spec"]["accessModes"], ["ReadOnlyMany"])
        self.assertTrue(pv["spec"]["nfs"]["readOnly"])

        pvc = by_kn[("PersistentVolumeClaim", "omop-usagi-index")]
        self.assertEqual(pvc["metadata"]["namespace"], "jupyter")
        self.assertEqual(
            pvc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
            "Prune=false,Delete=false",
        )
        # createPvc=false skips PVC creation (uses pre-provisioned claim).
        self.assertNotIn(("PersistentVolumeClaim", "omop-etl-data"), by_kn)

    def test_fails_closed_when_create_pvc_lacks_backend_or_storage_class(self):
        with self.assertRaises(AssertionError):
            _helm_template(
                [
                    "mounts",
                    "charts/mounts",
                    "-n",
                    "mounts",
                    "--set", "omopStorage.usagiIndex.enabled=true",
                ]
            )


if __name__ == "__main__":
    unittest.main()
