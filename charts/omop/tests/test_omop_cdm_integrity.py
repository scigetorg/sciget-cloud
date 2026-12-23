"""CDM/vocabulary integrity audit, seed and Usagi wiring tests for charts/omop.

The live SQL tests need psql on PATH and OMOP_TEST_DATABASE_URL set to a
disposable PostgreSQL database. They create and drop the schemas itest_cdm and
itest_vocab. All rows are fabricated.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
FILES = REPO_ROOT / "charts/omop/files"
SEED = ["--set", "cdmPostgres.seedJob.enabled=true"]
DB_URL = os.environ.get("OMOP_TEST_DATABASE_URL", "")


def _helm(*args: str, chart: str = "charts/omop") -> subprocess.CompletedProcess:
    return subprocess.run(
        ["helm", "template", "omop", chart, "-n", "omop", "--set", "existingSecret=omop-secrets", *args],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False,
    )


def _render(*args: str) -> dict:
    proc = _helm(*args)
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all(proc.stdout) if d}


def _env(container: dict) -> dict:
    return {e["name"]: e.get("value") for e in container["env"]}


@unittest.skipUnless(shutil.which("helm"), "helm binary not available on PATH")
class IntegrityRenderTest(unittest.TestCase):
    def test_default_reports_without_changing_source_keys(self) -> None:
        docs = _render(*SEED, "--set", "cdmPostgres.seedJob.dataset=eunomia-gibleed")
        spec = docs["Job", "omop-cdm-seed-1"]["spec"]["template"]["spec"]
        self.assertEqual(_env(spec["initContainers"][0])["DANGLING_VISIT_KEYS"], "preserve")
        self.assertEqual(_env(spec["containers"][0])["INTEGRITY_POLICY"], "report")
        self.assertEqual(_env(spec["containers"][0])["MIN_VISIT_LINK_PERCENT"], "90")

    def test_audit_runs_before_the_completion_marker(self) -> None:
        data = _render(*SEED)["ConfigMap", "omop-cdm-seed-scripts"]["data"]
        r_script, shell = data["run-ddl-and-seed.R"], data["load-vocab-and-index.sh"]
        for marker in ("('seed_completed', 'eunomia-gibleed:%s')", "('seed_completed', 'cdm-csv-from-pvc:%s')"):
            before = r_script[: r_script.index(marker)]
            self.assertGreater(before.rindex("integrity_sql,"), before.rindex("vocab_allowlist_sql,"))
        load = shell[shell.index("BEGIN;"):]
        load = load[: load.index("COMMIT;")]
        self.assertIn(r"\i /scripts/cdm_integrity.sql", load)
        self.assertIn("vocab_source_sha256", load)

    def test_integrity_check_mode_is_read_only(self) -> None:
        args = [*SEED, "--set", "cdmPostgres.seedJob.dataset=integrity-check"]
        docs = _render(*args)
        spec = docs["Job", "omop-cdm-seed-1"]["spec"]["template"]["spec"]
        self.assertNotIn("initContainers", spec)
        shell = docs["ConfigMap", "omop-cdm-seed-scripts"]["data"]["load-vocab-and-index.sh"]
        branch = shell[shell.index('"$DATASET" == "integrity-check"'):]
        branch = branch[: branch.index("exit 0")]
        self.assertIn("default_transaction_read_only=on", branch)
        self.assertNotEqual(_helm(*args, "--set", "cdmPostgres.seedJob.force=true").returncode, 0)

    def test_invalid_settings_fail(self) -> None:
        seed = "cdmPostgres.seedJob."
        for bad in (
            [f"{seed}integrity.policy=warn"],
            [f"{seed}integrity.danglingVisitKeys=guess"],
            [f"{seed}integrity.minVisitLinkPercent=101"],
            [f"{seed}integrity.typo=1"],
            # nullify must never apply to a run that loads no clinical data
            [f"{seed}integrity.danglingVisitKeys=nullify"],
            [f"{seed}dataset=integrity-check", f"{seed}integrity.danglingVisitKeys=nullify"],
            ["usagiIndexJob.enabled=true", "usagiIndexJob.useSharedNfs=false", "usagiIndexJob.expectedVocabSha256=abc"],
        ):
            with self.subTest(bad):
                self.assertNotEqual(_helm(*SEED, *[x for b in bad for x in ("--set", b)]).returncode, 0)

    def test_minimum_link_percent_zero_is_kept(self) -> None:
        docs = _render(*SEED, "--set", "cdmPostgres.seedJob.dataset=integrity-check",
                       "--set", "cdmPostgres.seedJob.integrity.minVisitLinkPercent=0")
        ct = docs["Job", "omop-cdm-seed-1"]["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(_env(ct)["MIN_VISIT_LINK_PERCENT"], "0")

    def test_seed_and_usagi_share_one_fingerprint_function(self) -> None:
        sha = "a" * 64
        docs = _render(
            *SEED, "--set", "usagiIndexJob.enabled=true", "--set", "usagiIndexJob.useSharedNfs=false",
            "--set", f"usagiIndexJob.expectedVocabSha256={sha}",
        )
        ct = docs["Job", "omop-usagi-index-1"]["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(_env(ct)["EXPECTED_VOCAB_SHA256"], sha)
        function = docs["ConfigMap", "omop-cdm-seed-scripts"]["data"]["vocab_fingerprint.sh"].strip()
        script = ct["command"][4]
        self.assertIn(function, script)
        # The mismatch check must run before anything is built or published.
        self.assertLess(script.index("Keeping the current index"), script.index("mktemp -d"))
        for text in (script, docs["ConfigMap", "omop-cdm-seed-scripts"]["data"]["load-vocab-and-index.sh"]):
            subprocess.run(["bash", "-n"], input=text, text=True, check=True)

    def test_parent_chart_forwards_new_settings(self) -> None:
        sha = "b" * 64
        ex = "examples/omop-vre/"
        proc = _helm(
            "-f", f"{ex}config.yaml", "-f", f"{ex}org.yaml", "-f", f"{ex}server.yaml", "-f", f"{ex}alerts.yaml",
            "--set", "omop.enabled=true", "--set", f"omop.usagiIndexJob.expectedVocabSha256={sha}",
            "--set", "omop.cdmPostgres.seedJob.integrity.policy=enforce", chart="charts/apps",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        app = next(d for d in yaml.safe_load_all(proc.stdout)
                   if d and d["kind"] == "Application" and d["metadata"]["name"] == "omop")
        sources = app["spec"].get("sources") or [app["spec"]["source"]]
        values = yaml.safe_load(next(s["helm"]["values"] for s in sources if "values" in s.get("helm", {})))
        self.assertEqual(values["usagiIndexJob"]["expectedVocabSha256"], sha)
        self.assertEqual(values["cdmPostgres"]["seedJob"]["integrity"]["policy"], "enforce")


@unittest.skipUnless(shutil.which("bash") and shutil.which("sha256sum"), "bash and sha256sum required")
class FingerprintTest(unittest.TestCase):
    def test_fingerprint_changes_with_any_file(self) -> None:
        def fingerprint(folder: str) -> str:
            script = (FILES / "vocab_fingerprint.sh").read_text().replace("\r\n", "\n") + '\nvocab_fingerprint "$1"\n'
            return subprocess.run(["bash", "-euo", "pipefail", "-c", script, "_", folder],
                                  capture_output=True, text=True, check=True).stdout.strip()

        with tempfile.TemporaryDirectory() as tmp:
            concept = pathlib.Path(tmp, "CONCEPT.csv")
            concept.write_text("concept_id\n1\n")
            first = fingerprint(tmp)
            self.assertRegex(first, r"^[a-f0-9]{64}$")
            self.assertEqual(first, fingerprint(tmp))
            pathlib.Path(tmp, "CONCEPT_RELATIONSHIP.csv").write_text("concept_id_1\n")
            second = fingerprint(tmp)
            self.assertNotEqual(first, second)
            concept.write_text("concept_id\n2\n")
            self.assertNotEqual(second, fingerprint(tmp))


@unittest.skipUnless(DB_URL and shutil.which("psql"), "psql and OMOP_TEST_DATABASE_URL required")
class IntegritySqlTest(unittest.TestCase):
    """Person 1 has one linked and one dangling condition. The concept 99 is absent."""

    EVENTS = {
        "condition_occurrence": ("condition", "condition_start_date"),
        "drug_exposure": ("drug", "drug_exposure_start_date"),
        "procedure_occurrence": ("procedure", "procedure_date"),
        "measurement": ("measurement", "measurement_date"),
        "observation": ("observation", "observation_date"),
        "device_exposure": ("device", "device_exposure_start_date"),
    }

    def psql(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            ["psql", DB_URL, "-XAt", "-v", "ON_ERROR_STOP=1", "-v", "cdm_schema=itest_cdm",
             "-v", "vocab_schema=itest_vocab", *args],
            cwd=REPO_ROOT, capture_output=True, text=True, check=False,
        )
        if check and proc.returncode != 0:
            raise AssertionError(proc.stderr)
        return proc

    def drop(self) -> None:
        self.psql("-c", "DROP SCHEMA IF EXISTS itest_cdm, itest_vocab CASCADE")

    def setUp(self) -> None:
        self.drop()
        self.addCleanup(self.drop)
        ddl = [
            "CREATE SCHEMA itest_cdm; CREATE SCHEMA itest_vocab; SET search_path = itest_cdm",
            "CREATE TABLE person (person_id int, gender_concept_id int, race_concept_id int, ethnicity_concept_id int)",
            "CREATE TABLE observation_period (person_id int, period_type_concept_id int)",
            "CREATE TABLE visit_occurrence (visit_occurrence_id int, person_id int, visit_concept_id int,"
            " visit_type_concept_id int, visit_start_date date, visit_end_date date, preceding_visit_occurrence_id int)",
            "CREATE TABLE visit_detail (visit_detail_id int)",
            "CREATE TABLE note (note_id int, visit_occurrence_id int, visit_detail_id int)",
            "CREATE TABLE sciget_vre_metadata (key text PRIMARY KEY, value text NOT NULL, updated_at timestamptz DEFAULT now())",
            "CREATE TABLE itest_vocab.concept (concept_id int, standard_concept text, invalid_reason text)",
            "CREATE TABLE itest_vocab.concept_relationship (concept_id_1 int, concept_id_2 int, relationship_id text, invalid_reason text)",
            "CREATE TABLE itest_vocab.concept_ancestor (ancestor_concept_id int, descendant_concept_id int)",
        ]
        for table, (stem, date) in self.EVENTS.items():
            ddl.append(
                f"CREATE TABLE {table} ({table}_id int, person_id int, {stem}_concept_id int, {stem}_type_concept_id int,"
                f" {stem}_source_concept_id int, route_concept_id int, unit_concept_id int, value_as_concept_id int,"
                f" {date} date, visit_occurrence_id int, visit_detail_id int)"
            )
        ddl += [
            "INSERT INTO itest_vocab.concept VALUES (1, 'S', NULL)",
            "INSERT INTO person VALUES (1, 1, 0, 0)",
            "INSERT INTO observation_period VALUES (1, 1)",
            "INSERT INTO visit_occurrence VALUES (10, 1, 1, 1, '2020-01-01', '2020-01-02', NULL)",
            "INSERT INTO condition_occurrence (condition_occurrence_id, person_id, condition_concept_id,"
            " condition_type_concept_id, condition_start_date, visit_occurrence_id) VALUES"
            " (1, 1, 1, 1, '2020-01-01', 10), (2, 1, 1, 99, '2020-01-01', 77)",
            "INSERT INTO sciget_vre_metadata VALUES ('data_classification', 'synthetic-and-open-only')",
        ]
        self.psql("-c", "; ".join(ddl))

    def report(self) -> dict:
        proc = self.psql("-c", "BEGIN READ ONLY", "-f", "charts/omop/files/cdm_integrity.sql", "-c", "COMMIT")
        rows = [line.split("|") for line in proc.stdout.splitlines() if line.count("|") >= 5]
        return {(r[0], r[1]): r[2:] for r in rows}

    def reconcile(self, action: str, people: int = 1) -> subprocess.CompletedProcess:
        return self.psql("-v", f"action={action}", "-v", f"expect_people={people}",
                         "-f", "scripts/omop/reconcile_visit_keys.sql", check=False)

    def keys(self) -> str:
        return self.psql("-c", "SELECT string_agg(coalesce(visit_occurrence_id::text, 'null'), ',' ORDER BY"
                               " condition_occurrence_id) FROM itest_cdm.condition_occurrence").stdout.strip()

    def test_report_finds_dangling_key_and_missing_type_concept(self) -> None:
        report = self.report()
        self.assertEqual(report["visit_key_has_no_visit", "condition_occurrence"][:3], ["2", "1", "t"])
        missing = report["concept_missing_from_vocabulary", "condition_occurrence.condition_type_concept_id"]
        self.assertEqual(missing, ["2", "1", "t", "99 (1 rows)"])
        self.assertEqual(self.keys(), "10,77")

    def test_enforce_blocks_then_passes_once_data_is_complete(self) -> None:
        enforce = ("-v", "integrity_policy=enforce", "-f", "charts/omop/files/cdm_integrity.sql")
        self.assertNotEqual(self.psql(*enforce, check=False).returncode, 0)
        self.psql("-c", "INSERT INTO itest_vocab.concept VALUES (99, 'S', NULL);"
                        " INSERT INTO itest_cdm.visit_occurrence VALUES (77, 1, 1, 1, '2020-01-01', '2020-01-02', 10)")
        self.psql(*enforce)

    def test_nullify_is_guarded_and_reversible(self) -> None:
        self.assertNotEqual(self.reconcile("apply", people=2).returncode, 0)
        self.assertEqual(self.reconcile("plan").returncode, 0)
        self.assertEqual(self.keys(), "10,77")
        self.assertEqual(self.reconcile("apply").returncode, 0)
        self.assertEqual(self.keys(), "10,null")
        saved = json.loads(self.psql("-c", "SELECT json_agg(json_build_array(table_name, column_name, record_id,"
                                           " original_value)) FROM itest_cdm.sciget_dangling_visit_keys").stdout)
        self.assertEqual(saved, [["condition_occurrence", "visit_occurrence_id", 2, 77]])
        self.assertEqual(self.reconcile("restore").returncode, 0)
        self.assertEqual(self.keys(), "10,77")

    def test_repair_refuses_database_not_marked_synthetic(self) -> None:
        self.psql("-c", "UPDATE itest_cdm.sciget_vre_metadata SET value = 'other'")
        self.assertNotEqual(self.reconcile("apply").returncode, 0)
        self.assertEqual(self.keys(), "10,77")


if __name__ == "__main__":
    unittest.main()
