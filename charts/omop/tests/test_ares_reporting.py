"""Ares reporting Job: script wiring, cohort source option and R unit tests."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import unittest

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TESTS = pathlib.Path("charts/omop/tests")


def _render(*sets: str) -> subprocess.CompletedProcess:
    args = ["existingSecret=omop-secrets", "ares.indexerJob.enabled=true", *sets]
    return subprocess.run(
        ["helm", "template", "omop", "charts/omop", "-n", "omop"]
        + [part for value in args for part in ("--set", value)],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False,
    )


@unittest.skipUnless(shutil.which("helm"), "helm binary not available on PATH")
class AresIndexerJobTest(unittest.TestCase):
    def _job(self, *sets: str) -> tuple[dict, dict]:
        proc = _render(*sets)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        docs = {(d["kind"], d["metadata"]["name"]): d
                for d in yaml.safe_load_all(proc.stdout) if d}
        container = docs["Job", "omop-ares-indexer-1"]["spec"]["template"]["spec"]["containers"][0]
        env = {item["name"]: item.get("value") for item in container["env"]}
        return docs["ConfigMap", "omop-ares-indexer-script"]["data"], env

    def test_every_sourced_script_is_mounted(self) -> None:
        scripts, _ = self._job()
        sourced = re.findall(r'^source\("/scripts/([^"]+)"\)', scripts["ares_index.R"], re.M)
        self.assertTrue(sourced)
        for name in sourced:
            self.assertIn(name, scripts)

    def test_cohort_source_and_threads_env_wiring(self) -> None:
        _, env = self._job()
        self.assertEqual(env["COHORT_SOURCE"], "cdm")
        # Publishing ATLAS users' own cohorts to every Ares user is an explicit choice.
        for source in ("results", "training-aspirin", "none"):
            _, env = self._job(f"ares.indexerJob.cohortSource={source}")
            self.assertEqual(env["COHORT_SOURCE"], source)
        _, env = self._job("ares.indexerJob.numThreads=4")
        self.assertEqual(env["NUM_THREADS"], "4")

    def test_unknown_cohort_source_is_rejected(self) -> None:
        proc = _render("ares.indexerJob.cohortSource=webapi")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cohortSource", proc.stderr)


@unittest.skipUnless(shutil.which("Rscript"), "Rscript not available on PATH")
class AresRScriptsTest(unittest.TestCase):
    def test_r_unit_tests(self) -> None:
        for name in ("ares_checks.R", "ares_cohorts.R"):
            with self.subTest(name):
                proc = subprocess.run(["Rscript", str(TESTS / name)], cwd=REPO_ROOT,
                                      capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
