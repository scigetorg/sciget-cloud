"""Tests for CSIRO Queensland Synthea staging and offline advanced dbt ETL module."""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
STAGE_SCRIPT = ROOT / "scripts/omop/stage_csiro_synthea.py"
ADV_WORKSHOP = ROOT / "examples/omop-vre/workshop-etl-advanced"
ETL_ASSETS_TEMPLATE = ROOT / "charts/omop/templates/etl-assets-job.yaml"


def _load_stage_module():
    spec = importlib.util.spec_from_file_location("stage_csiro_synthea", STAGE_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _write_synthetic_csiro_source(src_dir: Path, *, synthea_v4: bool = False, reverse_patients: bool = False) -> None:
    src_dir.mkdir(parents=True, exist_ok=True)
    extra_p_hdr = ",FIPS" if synthea_v4 else ""
    extra_p_val = ",25017" if synthea_v4 else ""
    p_rows = [
        f"p-003,1985-04-12,,999-00-0003,,,,A,B,,,,white,nonhispanic,F,Brisbane Queensland AU,1 St,Brisbane,Queensland,Brisbane (C),4000,-27.4,153.0,100,50,50000{extra_p_val}",
        f"p-001,1975-06-01,,999-00-0001,,,,C,D,,,,native,nonhispanic,M,Alpha Queensland AU,2 St,Alpha,Queensland,Barcaldine (R),4724,-23.6,146.6,200,100,60000{extra_p_val}",
        f"p-002,1992-11-20,,999-00-0002,,,,E,F,,,,asian,nonhispanic,F,Kedron Queensland AU,3 St,Kedron,Queensland,Brisbane (C),4031,-27.4,153.0,150,75,55000{extra_p_val}",
    ]
    if reverse_patients:
        p_rows = list(reversed(p_rows))
    (src_dir / "patients.csv").write_text(
        f"Id,BIRTHDATE,DEATHDATE,SSN,DRIVERS,PASSPORT,PREFIX,FIRST,LAST,SUFFIX,MAIDEN,MARITAL,RACE,ETHNICITY,GENDER,BIRTHPLACE,ADDRESS,CITY,STATE,COUNTY,ZIP,LAT,LON,HEALTHCARE_EXPENSES,HEALTHCARE_COVERAGE,INCOME{extra_p_hdr}\n"
        + "\n".join(p_rows)
        + "\n",
        encoding="utf-8",
    )
    (src_dir / "organizations.csv").write_text(
        "Id,NAME,ADDRESS,CITY,STATE,ZIP,LAT,LON,PHONE,REVENUE,UTILIZATION\n"
        "org-1,Alpha Hospital,1 Burns St,Alpha,Queensland,4724,-23.6,146.6,748097000,0.0,10\n"
        "org-2,Atherton Hospital,2 St,Atherton,Queensland,4883,-17.2,145.4,740910211,0.0,5\n"
        "org-unused,Unused Clinic,9 Rd,Cairns,Queensland,4870,-16.9,145.7,740000000,0.0,1\n",
        encoding="utf-8",
    )
    (src_dir / "providers.csv").write_text(
        "Id,ORGANIZATION,NAME,GENDER,SPECIALITY,ADDRESS,CITY,STATE,ZIP,LAT,LON,UTILIZATION\n"
        "prov-1,org-1,Dr One,F,GENERAL PRACTICE,1 Burns St,Alpha,Queensland,4724,-23.6,146.6,10\n"
        "prov-2,org-2,Dr Two,M,GENERAL PRACTICE,2 St,Atherton,Queensland,4883,-17.2,145.4,5\n",
        encoding="utf-8",
    )
    (src_dir / "payers.csv").write_text(
        "Id,NAME\n"
        "pay-1,Medicare\n"
        "pay-2,NO_INSURANCE\n",
        encoding="utf-8",
    )
    (src_dir / "encounters.csv").write_text(
        "Id,START,STOP,PATIENT,ORGANIZATION,PROVIDER,PAYER,ENCOUNTERCLASS,CODE,DESCRIPTION,BASE_ENCOUNTER_COST,TOTAL_CLAIM_COST,PAYER_COVERAGE,REASONCODE,REASONDESCRIPTION\n"
        "enc-2,2022-05-01T14:00:00Z,2022-05-03T11:00:00Z,p-002,org-1,prov-1,pay-1,inpatient,32485007,Hospital admission,500,500,400,,\n"
        "enc-1,2022-03-10T09:00:00Z,2022-03-10T10:00:00Z,p-001,org-1,prov-1,pay-1,ambulatory,185349003,Encounter for check up,100,100,80,,\n"
        "enc-3,2022-06-01T08:00:00Z,2022-06-01T09:00:00Z,p-003,org-2,prov-2,pay-2,emergency,50849002,Emergency visit,300,300,250,,\n",
        encoding="utf-8",
    )
    extra_c_hdr = ",SYSTEM" if synthea_v4 else ""
    extra_c_val = ",http://snomed.info/sct" if synthea_v4 else ""
    (src_dir / "conditions.csv").write_text(
        f"START,STOP,PATIENT,ENCOUNTER,CODE,DESCRIPTION{extra_c_hdr}\n"
        f"2022-05-01,,p-002,enc-2,999999999,Unmapped synthetic condition{extra_c_val}\n"
        f"2022-03-10,2022-03-20,p-001,enc-1,65363002,Otitis media{extra_c_val}\n"
        f"2022-06-01,2022-06-02,p-003,enc-3,65363002,Otitis media{extra_c_val}\n",
        encoding="utf-8",
    )
    (src_dir / "medications.csv").write_text(
        "START,STOP,PATIENT,PAYER,ENCOUNTER,CODE,DESCRIPTION,BASE_COST,PAYER_COVERAGE,DISPENSES,TOTALCOST,REASONCODE,REASONDESCRIPTION\n"
        "2022-05-01T15:00:00Z,2022-05-05T15:00:00Z,p-002,pay-1,enc-2,888888,Unmapped drug,20,15,2,40,,\n"
        "2022-03-10T09:30:00Z,2022-03-20T09:30:00Z,p-001,pay-1,enc-1,198405,Ibuprofen 100 MG Oral Tablet,10,8,1,10,,\n"
        "2022-06-01T08:30:00Z,2022-06-04T08:30:00Z,p-003,pay-2,enc-3,198405,Ibuprofen 100 MG Oral Tablet,10,8,1,10,,\n",
        encoding="utf-8",
    )


FAKE_DBT = '''#!{python}
import csv, json, os, sys
from pathlib import Path

Path("dbt-env.json").write_text(json.dumps(dict(os.environ)))
source = os.environ.get("APPTAINERENV_SYNTHEA_CSV")
vocab = os.environ.get("APPTAINERENV_OMOP_VOCAB_DUCKDB")
if not source:
    sys.exit("SYNTHEA_CSV did not reach dbt")
if not vocab:
    sys.exit("OMOP_VOCAB_DUCKDB did not reach dbt")
source = os.environ.get("FAKE_WRONG_SOURCE", source)

out = Path("target/compiled/omop_etl_advanced/models/staging")
out.mkdir(parents=True, exist_ok=True)
if not os.environ.get("FAKE_NO_COMPILE"):
    for model, name in (
        ("stg_patients", "patients"),
        ("stg_encounters", "encounters"),
        ("stg_conditions", "conditions"),
        ("stg_medications", "medications"),
    ):
        (out / f"{{model}}.sql").write_text(
            f"select * from read_csv('{{source}}/{{name}}.csv', header = true, all_varchar = true)"
        )

bad_enc = any(r["STOP"] and r["STOP"] < r["START"] for r in csv.DictReader(open(source + "/encounters.csv")))
bad_cond = any(r["STOP"] and r["STOP"] < r["START"] for r in csv.DictReader(open(source + "/conditions.csv")))
if os.environ.get("FAKE_BLIND"):
    bad_enc = False
    bad_cond = False

results = [
    {{"unique_id": "model.omop_etl_advanced.person", "status": "success"}},
    {{"unique_id": "model.omop_etl_advanced.visit_occurrence", "status": "success"}},
    {{"unique_id": "model.omop_etl_advanced.condition_occurrence", "status": "success"}},
    {{"unique_id": "model.omop_etl_advanced.drug_exposure", "status": "success"}},
    {{"unique_id": "test.omop_etl_advanced.concept_record_completeness_condition", "status": "warn"}},
    {{"unique_id": "test.omop_etl_advanced.visit_dates", "status": "fail" if bad_enc else "pass"}},
    {{"unique_id": "test.omop_etl_advanced.condition_dates", "status": "fail" if bad_cond else "pass"}},
]
Path("target/run_results.json").write_text(json.dumps({{"results": results}}))
sys.exit(1 if (bad_enc or bad_cond) else 0)
'''


class StageCsiroSyntheaTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_stage_module()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_deterministic_sorted_id_sampling_fk_and_manifest(self):
        src_a = self.root / "src_a"
        src_b = self.root / "src_b"
        _write_synthetic_csiro_source(src_a, reverse_patients=False)
        _write_synthetic_csiro_source(src_b, reverse_patients=True)

        out_a = self.root / "out_a"
        out_b = self.root / "out_b"
        manifest_a = self.mod.sample_csiro_dataset(src_a, out_a, sample_size=2)
        manifest_b = self.mod.sample_csiro_dataset(src_b, out_b, sample_size=2)

        self.assertEqual(manifest_a, manifest_b)
        self.assertEqual(manifest_a["classification"], "synthetic-and-open-only")
        self.assertEqual(manifest_a["license"], "CC-BY-4.0")
        self.assertEqual(manifest_a["source_doi"], "10.25919/efcw-bm49")
        self.assertEqual(manifest_a["sampling"]["method"], "sorted_patient_id_asc")
        self.assertFalse(manifest_a["sampling"]["rng_used"])
        self.assertEqual(manifest_a["sampling"]["selected_patients"], 2)
        self.assertEqual(manifest_a["sampling"]["first_patient_id"], "p-001")
        self.assertEqual(manifest_a["sampling"]["last_patient_id"], "p-002")
        self.assertTrue(manifest_a["fk_integrity"]["verified"])
        self.assertEqual(manifest_a["fk_integrity"]["organizations"], 1)
        self.assertEqual(manifest_a["fk_integrity"]["providers"], 1)
        self.assertEqual(manifest_a["fk_integrity"]["payers"], 1)
        self.assertEqual(manifest_a["fk_integrity"]["encounters"], 2)

        # Verify every manifest SHA-256 matches file bytes and out_a == out_b byte-for-byte.
        for entry in manifest_a["files"]:
            pa = out_a / entry["path"]
            pb = out_b / entry["path"]
            self.assertEqual(pa.read_bytes(), pb.read_bytes())
            self.assertEqual(hashlib.sha256(pa.read_bytes()).hexdigest(), entry["sha256"])

        attr = (out_a / "ATTRIBUTION.md").read_text(encoding="utf-8")
        self.assertIn("10.25919/efcw-bm49", attr)
        self.assertIn("CC-BY-4.0", attr)
        self.assertIn("synthetic-and-open-only", attr)

    def test_accepts_synthea_v4_extra_columns(self):
        src = self.root / "src_v4"
        out = self.root / "out_v4"
        _write_synthetic_csiro_source(src, synthea_v4=True)
        manifest = self.mod.sample_csiro_dataset(src, out, sample_size=2)
        self.assertTrue(manifest["fk_integrity"]["verified"])

    def test_fails_closed_on_dangling_encounter_fk(self):
        src = self.root / "src_bad_fk"
        _write_synthetic_csiro_source(src)
        cond = src / "conditions.csv"
        cond.write_text(
            cond.read_text(encoding="utf-8").replace("enc-1", "enc-missing"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "missing encounter"):
            self.mod.sample_csiro_dataset(src, self.root / "out_bad_fk", sample_size=2)

    def test_fails_closed_on_cross_patient_encounter_fk(self):
        src = self.root / "src_cross_fk"
        _write_synthetic_csiro_source(src)
        cond = src / "conditions.csv"
        cond.write_text(
            cond.read_text(encoding="utf-8").replace("p-001,enc-1", "p-001,enc-2"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "owned by p-002"):
            self.mod.sample_csiro_dataset(src, self.root / "out_cross_fk", sample_size=2)

    def test_fails_closed_on_missing_required_columns(self):
        src = self.root / "src_bad_schema"
        _write_synthetic_csiro_source(src)
        (src / "conditions.csv").write_text("START,STOP,PATIENT\n2022-01-01,,p-001\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "missing required columns"):
            self.mod.sample_csiro_dataset(src, self.root / "out_bad_schema", sample_size=2)

    def test_refuses_symlinks_in_source_and_output(self):
        src = self.root / "src_sym"
        _write_synthetic_csiro_source(src)
        (src / "evil-link").symlink_to(src / "patients.csv")
        with self.assertRaisesRegex(ValueError, "Refusing symlink"):
            self.mod.sample_csiro_dataset(src, self.root / "out_sym", sample_size=2)

        clean_src = self.root / "clean_src"
        _write_synthetic_csiro_source(clean_src)
        sym_out = self.root / "sym_out"
        sym_out.symlink_to(self.root / "nonexistent_target")
        with self.assertRaisesRegex(ValueError, "Refusing symlink"):
            self.mod.sample_csiro_dataset(clean_src, sym_out, sample_size=2)

    def test_remote_download_security_and_size_caps(self):
        with self.assertRaisesRegex(ValueError, "non-HTTPS"):
            self.mod.validate_https_url("http://data.csiro.au/x")
        with self.assertRaisesRegex(ValueError, "outside allowlist"):
            self.mod.validate_https_url("https://example.org/patients.csv")
        with self.assertRaisesRegex(ValueError, "embedded credentials"):
            self.mod.validate_https_url("https://user:pass@data.csiro.au/x")

        # Missing SHA-256 pin for patients.csv must fail closed unless bootstrap mode is explicit.
        expected = self.mod.resolve_expected_sha256(list(self.mod.CORE_TABLES))
        with self.assertRaisesRegex(ValueError, "Refusing remote download without pinned SHA-256"):
            self.mod.download_csiro_csvs(
                list(self.mod.CORE_TABLES),
                self.root / "dl",
                expected_sha256=expected,
            )

        # Exceeding per-file or total size cap fails before any network call.
        full_pins = {t: "a" * 64 for t in self.mod.CORE_TABLES}
        with self.assertRaisesRegex(ValueError, "exceeds --max-file-bytes"):
            self.mod.download_csiro_csvs(
                list(self.mod.CORE_TABLES),
                self.root / "dl",
                expected_sha256=full_pins,
                max_file_bytes=1024,
            )
        with self.assertRaisesRegex(ValueError, "exceeding --max-total-bytes"):
            self.mod.download_csiro_csvs(
                list(self.mod.CORE_TABLES),
                self.root / "dl",
                expected_sha256=full_pins,
                max_total_bytes=100_000,
            )

    def test_cli_offline_with_checksum_verification_and_mismatch_failure(self):
        src = self.root / "cli_src"
        _write_synthetic_csiro_source(src)
        checksums = {
            t: hashlib.sha256((src / t).read_bytes()).hexdigest()
            for t in self.mod.CORE_TABLES
        }
        cs_file = self.root / "checksums.json"
        cs_file.write_text(json.dumps({"files": checksums}), encoding="utf-8")

        out = self.root / "cli_out"
        rc = self.mod.main([
            "--source-dir", str(src),
            "--checksums-file", str(cs_file),
            "--output-dir", str(out),
            "--sample-size", "2",
        ])
        self.assertEqual(rc, 0)
        self.assertTrue((out / "manifest.json").is_file())
        self.assertTrue((out / "ATTRIBUTION.md").is_file())

        # Tampered checksum must fail closed.
        checksums["patients.csv"] = "0" * 64
        cs_file.write_text(json.dumps({"files": checksums}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Local SHA-256 mismatch"):
            self.mod.main([
                "--source-dir", str(src),
                "--checksums-file", str(cs_file),
                "--output-dir", str(out),
                "--sample-size", "2",
                "--overwrite",
            ])


@unittest.skipIf(os.name == "nt", "the workshop runs in a Linux desktop")
class AdvancedWorkshopTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home"
        self.project = self.home / "workshop-etl-advanced"
        shutil.copytree(ADV_WORKSHOP, self.project)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        dbt = bin_dir / "dbt"
        dbt.write_text(FAKE_DBT.format(python=sys.executable), encoding="utf-8")
        dbt.chmod(0o755)

        self.shared_etl = self.root / "etl"
        self.shared_csv = self.shared_etl / "synthea-100/csv"
        _write_synthetic_csiro_source(self.shared_csv, synthea_v4=True)
        self.vocab_db = self.shared_etl / "vocab.duckdb"
        self.vocab_db.write_bytes(b"fake-ro-vocab")
        self.vocab_db.chmod(0o444)

        self.private_csv = self.home / "my synthea"
        _write_synthetic_csiro_source(self.private_csv, synthea_v4=False)

        self.env = {
            "HOME": str(self.home),
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "OMOP_ETL_DATA_DIR": str(self.shared_etl),
        }

    def run_workshop(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "workshop.py", *args],
            cwd=self.project,
            env={**self.env, **env},
            text=True,
            capture_output=True,
        )

    def dbt_env(self) -> dict[str, str]:
        return json.loads((self.project / "dbt-env.json").read_text(encoding="utf-8"))

    def test_apptainer_env_forwarding_and_ro_binds(self):
        res = self.run_workshop(
            "dbt", "build",
            SYNTHEA_CSV=str(self.private_csv),
            APPTAINERENV_SYNTHEA_CSV=str(self.shared_csv),
            SINGULARITYENV_SYNTHEA_CSV=str(self.shared_csv),
            SINGULARITYENV_OMOP_VOCAB_DUCKDB="/stale/vocab.duckdb",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(f"Input confirmed in compiled SQL", res.stdout)
        self.assertIn(str(self.private_csv), res.stdout)
        env = self.dbt_env()
        self.assertEqual(env["APPTAINERENV_SYNTHEA_CSV"], str(self.private_csv))
        self.assertEqual(env["APPTAINERENV_OMOP_VOCAB_DUCKDB"], str(self.vocab_db))
        self.assertEqual(env["APPTAINERENV_OMOP_TARGET_DUCKDB"], "workshop_etl_advanced.duckdb")
        self.assertNotIn("SINGULARITYENV_SYNTHEA_CSV", env)
        self.assertNotIn("SINGULARITYENV_OMOP_VOCAB_DUCKDB", env)
        # Shared vocab dir outside $HOME is bound :ro; private_csv inside $HOME is not duplicated.
        self.assertIn(f"{self.shared_etl}:{self.shared_etl}:ro", env.get("APPTAINER_BINDPATH", ""))
        self.assertNotIn(str(self.private_csv), env.get("APPTAINER_BINDPATH", ""))

    def test_refuses_missing_or_unsafe_inputs_and_vocab_overwrite(self):
        self.assertIn("Cannot read", self.run_workshop("dbt", "build", SYNTHEA_CSV="/nope").stderr)
        self.assertIn("Cannot read", self.run_workshop("dbt", "build", OMOP_VOCAB_DUCKDB="/nope/vocab.duckdb").stderr)
        unsafe = self.home / "bad,dir"
        _write_synthetic_csiro_source(unsafe)
        self.assertIn("must not contain", self.run_workshop("dbt", "build", SYNTHEA_CSV=str(unsafe)).stderr)
        self.assertIn(
            "private writable file",
            self.run_workshop("dbt", "build", OMOP_TARGET_DUCKDB=str(self.vocab_db)).stderr,
        )

    def test_wrong_or_missing_compiled_sql_fails(self):
        res = self.run_workshop("dbt", "build", SYNTHEA_CSV=str(self.private_csv), FAKE_WRONG_SOURCE=str(self.shared_csv))
        self.assertEqual(res.returncode, 1)
        self.assertIn("did not read", res.stderr)
        res2 = self.run_workshop("dbt", "build", FAKE_NO_COMPILE="1")
        self.assertEqual(res2.returncode, 1)
        self.assertIn("unconfirmed", res2.stderr)

    def test_check_catches_both_deliberate_defects_and_preserves_workspace(self):
        enc_before = (self.shared_csv / "encounters.csv").read_bytes()
        cond_before = (self.shared_csv / "conditions.csv").read_bytes()
        (self.project / "workshop_etl_advanced.duckdb").write_text("user-db", encoding="utf-8")

        res = self.run_workshop("check")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("OK: baseline: failures=[]", res.stdout)
        self.assertIn("OK: bad encounter date: failures=['visit_dates']", res.stdout)
        self.assertIn("OK: bad condition date: failures=['condition_dates']", res.stdout)
        self.assertIn("OK: corrected: failures=[]", res.stdout)
        self.assertEqual((self.shared_csv / "encounters.csv").read_bytes(), enc_before)
        self.assertEqual((self.shared_csv / "conditions.csv").read_bytes(), cond_before)
        self.assertEqual((self.project / "workshop_etl_advanced.duckdb").read_text(encoding="utf-8"), "user-db")
        self.assertEqual(list(self.project.glob("override-check-*")), [])

    def test_check_fails_when_defect_is_missed(self):
        res = self.run_workshop("check", FAKE_BLIND="1")
        self.assertEqual(res.returncode, 1)
        self.assertIn("FAILED: bad encounter date", res.stderr)

    def test_offline_module_structure_and_contracts(self):
        # Strictly offline: no dbt Hub packages.yml.
        self.assertFalse((ADV_WORKSHOP / "packages.yml").exists())
        self.assertFalse((ADV_WORKSHOP / "package-lock.yml").exists())

        # profiles.yml attaches read-only vocab.duckdb with no silent shared path.
        prof = (ADV_WORKSHOP / "profiles.yml").read_text(encoding="utf-8")
        self.assertIn("OMOP_VOCAB_DUCKDB", prof)
        self.assertIn("read_only: true", prof)
        self.assertNotIn("/data/omop", prof)

        # All 4 staging models call synthea_csv() and have no hardcoded /data/omop path.
        for name in ("stg_patients", "stg_encounters", "stg_conditions", "stg_medications"):
            sql = (ADV_WORKSHOP / f"models/staging/{name}.sql").read_text(encoding="utf-8")
            self.assertIn("synthea_csv(", sql)
            self.assertNotIn("/data/omop", sql)
        self.assertIn("raise_compiler_error", (ADV_WORKSHOP / "macros/synthea_csv.sql").read_text(encoding="utf-8"))

        # All 6 OMOP CDM v5.5 models + 2 reporting models exist.
        for name in (
            "models/omop/person.sql",
            "models/omop/observation_period.sql",
            "models/omop/visit_occurrence.sql",
            "models/omop/condition_occurrence.sql",
            "models/omop/drug_exposure.sql",
            "models/omop/cdm_source.sql",
            "models/reporting/etl_mapping_coverage.sql",
            "models/reporting/etl_unmapped_concepts.sql",
        ):
            self.assertTrue((ADV_WORKSHOP / name).is_file(), f"Missing {name}")

        # Verify etlAssetsJob covers the exact 9 required Athena CSV tables.
        etl_tpl = ETL_ASSETS_TEMPLATE.read_text(encoding="utf-8")
        for csv_name in (
            "CONCEPT.csv",
            "VOCABULARY.csv",
            "DOMAIN.csv",
            "CONCEPT_CLASS.csv",
            "CONCEPT_RELATIONSHIP.csv",
            "RELATIONSHIP.csv",
            "CONCEPT_SYNONYM.csv",
            "CONCEPT_ANCESTOR.csv",
            "DRUG_STRENGTH.csv",
        ):
            self.assertIn(csv_name, etl_tpl)


if __name__ == "__main__":
    unittest.main()
