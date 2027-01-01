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

    def test_vocabularies_and_writer_pvc_render_producer_in_omop_and_consumer_in_jupyter(self):
        docs = _helm_template(
            [
                "mounts",
                "charts/mounts",
                "-n",
                "mounts",
                "--set", "omopStorage.vocabularies.enabled=true",
                "--set", "omopStorage.vocabularies.nfs.server=198.51.100.10",
                "--set", "omopStorage.vocabularies.nfs.path=/exports/vocab",
                "--set", "omopStorage.vocabularies.writerPvc.enabled=true",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        ro_pv = by_kn[("PersistentVolume", "omop-vocabularies")]
        self.assertTrue(ro_pv["spec"]["nfs"]["readOnly"])
        self.assertEqual(ro_pv["spec"]["claimRef"]["namespace"], "jupyter")

        rw_pv = by_kn[("PersistentVolume", "omop-vocabularies-rw")]
        self.assertFalse(rw_pv["spec"]["nfs"]["readOnly"])
        self.assertEqual(rw_pv["spec"]["persistentVolumeReclaimPolicy"], "Retain")
        self.assertEqual(rw_pv["spec"]["accessModes"], ["ReadWriteMany"])
        self.assertEqual(rw_pv["spec"]["claimRef"]["namespace"], "omop")

        rw_pvc = by_kn[("PersistentVolumeClaim", "omop-vocabularies-rw")]
        self.assertEqual(rw_pvc["metadata"]["namespace"], "omop")
        self.assertEqual(
            rw_pvc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
            "Prune=false,Delete=false",
        )

    def test_writer_pvc_fails_closed_for_s3_storage_class_wrong_ns_create_pvc_false_or_quoted_bool(self):
        # S3 CSI cannot have a writerPvc.
        with self.assertRaisesRegex(
            AssertionError,
            r"omopStorage\.vocabularies\.writerPvc requires nfs\.server and nfs\.path",
        ):
            _helm_template(
                [
                    "mounts",
                    "charts/mounts",
                    "-n",
                    "mounts",
                    "--set", "omopStorage.s3CsiEnabled=true",
                    "--set", "omopStorage.vocabularies.enabled=true",
                    "--set", "omopStorage.vocabularies.s3.bucketName=example-omop-vocab",
                    "--set", "omopStorage.vocabularies.writerPvc.enabled=true",
                ]
            )
        # Dynamic StorageClass without NFS cannot have a writerPvc (would create a disconnected volume).
        with self.assertRaisesRegex(
            AssertionError,
            r"omopStorage\.vocabularies\.writerPvc requires nfs\.server and nfs\.path",
        ):
            _helm_template(
                [
                    "mounts",
                    "charts/mounts",
                    "-n",
                    "mounts",
                    "--set", "omopStorage.vocabularies.enabled=true",
                    "--set", "omopStorage.vocabularies.storageClassName=rwx-sc",
                    "--set", "omopStorage.vocabularies.writerPvc.enabled=true",
                ]
            )
        # writerPvc cannot be combined with createPvc=false.
        with self.assertRaisesRegex(
            AssertionError,
            r"omopStorage\.vocabularies\.writerPvc\.enabled=true cannot be combined with createPvc=false",
        ):
            _helm_template(
                [
                    "mounts",
                    "charts/mounts",
                    "-n",
                    "mounts",
                    "--set", "omopStorage.vocabularies.enabled=true",
                    "--set", "omopStorage.vocabularies.createPvc=false",
                    "--set", "omopStorage.vocabularies.writerPvc.enabled=true",
                ]
            )
        # writerPvc.namespace must be "omop" (rejects jupyter and arbitrary namespaces).
        for bad_ns in ("jupyter", "default"):
            with self.assertRaisesRegex(
                AssertionError,
                r'omopStorage\.vocabularies\.writerPvc\.namespace must be "omop"',
            ):
                _helm_template(
                    [
                        "mounts",
                        "charts/mounts",
                        "-n",
                        "mounts",
                        "--set", "omopStorage.vocabularies.enabled=true",
                        "--set", "omopStorage.vocabularies.nfs.server=198.51.100.10",
                        "--set", "omopStorage.vocabularies.nfs.path=/exports/vocab",
                        "--set", "omopStorage.vocabularies.writerPvc.enabled=true",
                        "--set", f"omopStorage.vocabularies.writerPvc.namespace={bad_ns}",
                    ]
                )
        # S3 mount without s3CsiEnabled or openneuro.enabled fails closed.
        with self.assertRaisesRegex(
            AssertionError,
            r"omopStorage\.vocabularies: S3 CSI mount requires omopStorage\.s3CsiEnabled=true",
        ):
            _helm_template(
                [
                    "mounts",
                    "charts/mounts",
                    "-n",
                    "mounts",
                    "--set", "openneuro.enabled=false",
                    "--set", "omopStorage.vocabularies.enabled=true",
                    "--set", "omopStorage.vocabularies.s3.bucketName=example-omop-vocab",
                ]
            )
        # Quoted booleans must fail closed rather than evaluating truthy.
        for bad_flag in (
            "omopStorage.vocabularies.enabled=false",
            "omopStorage.vocabularies.createPvc=false",
        ):
            key = bad_flag.split("=", 1)[0]
            with self.assertRaisesRegex(
                AssertionError,
                rf"{key.replace('.', r'\.')} must be a boolean",
            ):
                _helm_template(
                    [
                        "mounts",
                        "charts/mounts",
                        "-n",
                        "mounts",
                        "--set-string", bad_flag,
                    ]
                )
        # createPvc=true without nfs, s3, or storageClassName fails closed.
        with self.assertRaisesRegex(
            AssertionError,
            r"omopStorage\.usagiIndex: when createPvc=true without nfs or s3, set a multi-node ROX/RWX storageClassName",
        ):
            _helm_template(
                [
                    "mounts",
                    "charts/mounts",
                    "-n",
                    "mounts",
                    "--set", "omopStorage.usagiIndex.enabled=true",
                ]
            )

    def test_s3_csi_driver_activates_for_omop_storage_without_openneuro(self):
        docs = _helm_template(
            [
                "mounts",
                "charts/mounts",
                "-n",
                "mounts",
                "--set", "openneuro.enabled=false",
                "--set", "omopStorage.s3CsiEnabled=true",
                "--set", "omopStorage.vocabularies.enabled=true",
                "--set", "omopStorage.vocabularies.s3.bucketName=example-omop-vocab",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertIn(("PersistentVolume", "omop-vocabularies"), by_kn)
        self.assertIn(("CSIDriver", "s3.csi.aws.com"), by_kn)
        self.assertNotIn(("PersistentVolume", "openneuro"), by_kn)


if __name__ == "__main__":
    unittest.main()
