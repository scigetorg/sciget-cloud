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

    def test_every_sourced_script_is_mounted_unmodified(self) -> None:
        scripts, _ = self._job()
        sourced = re.findall(r'^source\("/scripts/([^"]+)"\)', scripts["ares_index.R"], re.M)
        self.assertEqual(sourced, ["ares_checks.R", "ares_cohorts.R"])
        for name in [*sourced, "ares_index.R"]:
            on_disk = (REPO_ROOT / "charts/omop/files" / name).read_text(encoding="utf-8")
            self.assertEqual(scripts[name].splitlines(), on_disk.splitlines(), name)

    def test_cohort_source_defaults_to_curated_cohorts(self) -> None:
        _, env = self._job()
        self.assertEqual(env["COHORT_SOURCE"], "cdm")
        # Publishing ATLAS users' own cohorts to every Ares user is an explicit choice.
        for source in ("results", "training-aspirin", "none"):
            _, env = self._job(f"ares.indexerJob.cohortSource={source}")
            self.assertEqual(env["COHORT_SOURCE"], source)

    def test_unknown_cohort_source_is_rejected(self) -> None:
        proc = _render("ares.indexerJob.cohortSource=webapi")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cohortSource", proc.stderr)

    def test_threads_apply_to_achilles_but_never_to_dqd(self) -> None:
        # DQD 2.9.1 raises on return from every multi-threaded run.
        scripts, env = self._job("ares.indexerJob.numThreads=4")
        self.assertEqual(env["NUM_THREADS"], "4")
        script = scripts["ares_index.R"]
        achilles = script.split("Achilles::achilles(", 1)[1].split("\n    )\n", 1)[0]
        dqd = script.split("DataQualityDashboard::executeDqChecks(", 1)[1].split("\n      )\n", 1)[0]
        self.assertIn("numThreads = num_threads,", achilles)
        self.assertIn("numThreads = 1,", dqd)

    def test_release_without_quality_results_is_never_published(self) -> None:
        script = self._job()[0]["ares_index.R"]
        guard = script.index("require_dqd(dq_file, release_key)")
        self.assertGreater(guard, script.index("reuse_dqd("))
        self.assertLess(guard, script.index("file.rename(live_release_dir"))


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
