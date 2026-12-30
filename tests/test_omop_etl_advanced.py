"""Tests for CSIRO Queensland Synthea staging and offline advanced dbt ETL module."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
STAGE_SCRIPT = ROOT / "scripts/omop/stage_csiro_synthea.py"
ADV_WORKSHOP = ROOT / "examples/omop-vre/workshop-etl-advanced"
ETL_ASSETS_TEMPLATE = ROOT / "charts/omop/templates/etl-assets-job.yaml"
DBT_IMAGE = "ghcr.io/neurodesk/dbt:1.12.8@sha256:b14676a94d85f7a2035adb12eede89bda3a552c599fc0b6f14b47db62cb48e77"


def _load_stage_module():
    spec = importlib.util.spec_from_file_location("stage_csiro_synthea", STAGE_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _has_local_dbt_image() -> bool:
    if not shutil.which("docker"):
        return False
    return (
        subprocess.run(
            ["docker", "image", "inspect", DBT_IMAGE],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )


class _FakeHTTPResponse:
    def __init__(self, body: bytes, *, status: int = 200, headers: dict[str, str] | None = None):
        self._stream = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _write_synthetic_csiro_source(
    src_dir: Path,
    *,
    synthea_v4: bool = False,
    reverse_patients: bool = False,
    include_payer_transitions: bool = False,
) -> None:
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
        "pay-2,NO_INSURANCE\n"
        "pay-sec,Secondary Insurer\n",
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
        "2022-05-01T15:00:00Z,,p-002,pay-1,enc-2,888888,Unmapped drug,20,15,2,40,,\n"
        "2022-03-10T09:30:00Z,2022-03-20T09:30:00Z,p-001,pay-1,enc-1,198405,Ibuprofen 100 MG Oral Tablet,10,8,3,10,,\n"
        "2022-06-01T08:30:00Z,2022-06-04T08:30:00Z,p-003,pay-2,enc-3,198405,Ibuprofen 100 MG Oral Tablet,10,8,1,10,,\n",
        encoding="utf-8",
    )
    if include_payer_transitions:
        (src_dir / "payer_transitions.csv").write_text(
            "PATIENT,MEMBERID,START_YEAR,END_YEAR,PAYER,SECONDARY_PAYER,OWNERSHIP,OWNERNAME\n"
            "p-001,,2022-01-01T00:00:00Z,2023-01-01T00:00:00Z,pay-1,pay-sec,,\n",
            encoding="utf-8",
        )


FAKE_DBT = '''#!{python}
import csv, json, os, sys
from pathlib import Path

Path("dbt-env.json").write_text(json.dumps(dict(os.environ)))
source = os.environ.get("APPTAINERENV_SYNTHEA_CSV")
vocab_pq = os.environ.get("APPTAINERENV_OMOP_VOCAB_PARQUET_DIR")
vocab_db = os.environ.get("APPTAINERENV_OMOP_VOCAB_DUCKDB")
if not source:
    sys.exit("SYNTHEA_CSV did not reach dbt")
if bool(vocab_pq) == bool(vocab_db):
    sys.exit("Exactly one of OMOP_VOCAB_PARQUET_DIR or OMOP_VOCAB_DUCKDB must reach dbt")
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
    for model, tbl in (
        ("stg_vocab_concept", "concept"),
        ("stg_vocab_concept_relationship", "concept_relationship"),
        ("stg_vocab_vocabulary", "vocabulary"),
    ):
        if vocab_pq:
            wrong_tbl = os.environ.get("FAKE_WRONG_VOCAB_TABLE")
            actual_tbl = wrong_tbl if wrong_tbl and tbl == "vocabulary" else tbl
            (out / f"{{model}}.sql").write_text(
                f"select * from read_parquet('{{vocab_pq}}/{{actual_tbl}}.parquet')"
            )
        else:
            (out / f"{{model}}.sql").write_text(f"select * from vocab.main.{{tbl}}")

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

        for entry in manifest_a["files"]:
            pa = out_a / entry["path"]
            pb = out_b / entry["path"]
            self.assertEqual(pa.read_bytes(), pb.read_bytes())
            self.assertEqual(hashlib.sha256(pa.read_bytes()).hexdigest(), entry["sha256"])

        attr = (out_a / "ATTRIBUTION.md").read_text(encoding="utf-8")
        self.assertIn("10.25919/efcw-bm49", attr)
        self.assertIn("CC-BY-4.0", attr)
        self.assertIn("synthetic-and-open-only", attr)

    def test_payer_transitions_secondary_payer_included_and_verified(self):
        src = self.root / "src_pt"
        _write_synthetic_csiro_source(src, include_payer_transitions=True)
        out = self.root / "out_pt"
        tables = list(self.mod.CORE_TABLES) + ["payer_transitions.csv"]
        manifest = self.mod.sample_csiro_dataset(src, out, sample_size=2, tables=tables)
        self.assertTrue(manifest["fk_integrity"]["verified"])
        # Both primary (pay-1) and secondary (pay-sec) payers must be retained.
        self.assertEqual(manifest["fk_integrity"]["payers"], 2)
        self.assertIn("pay-sec", (out / "csv/payers.csv").read_text(encoding="utf-8"))

        # Dangling SECONDARY_PAYER must fail FK verification.
        pt = src / "payer_transitions.csv"
        pt.write_text(pt.read_text(encoding="utf-8").replace("pay-sec", "pay-missing"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "missing SECONDARY_PAYER"):
            self.mod.sample_csiro_dataset(src, self.root / "out_pt_bad", sample_size=2, tables=tables)

    def test_accepts_synthea_v4_extra_columns(self):
        src = self.root / "src_v4"
        out = self.root / "out_v4"
        _write_synthetic_csiro_source(src, synthea_v4=True)
        manifest = self.mod.sample_csiro_dataset(src, out, sample_size=2)
        self.assertTrue(manifest["fk_integrity"]["verified"])

    def test_fails_closed_on_dangling_and_cross_patient_fks(self):
        src = self.root / "src_bad_fk"
        _write_synthetic_csiro_source(src)
        cond = src / "conditions.csv"
        cond.write_text(cond.read_text(encoding="utf-8").replace("enc-1", "enc-missing"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "missing encounter"):
            self.mod.sample_csiro_dataset(src, self.root / "out_bad_fk", sample_size=2)

        src2 = self.root / "src_cross_fk"
        _write_synthetic_csiro_source(src2)
        cond2 = src2 / "conditions.csv"
        cond2.write_text(cond2.read_text(encoding="utf-8").replace("p-001,enc-1", "p-001,enc-2"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "owned by p-002"):
            self.mod.sample_csiro_dataset(src2, self.root / "out_cross_fk", sample_size=2)

    def test_fails_closed_on_missing_required_columns(self):
        src = self.root / "src_bad_schema"
        _write_synthetic_csiro_source(src)
        (src / "conditions.csv").write_text("START,STOP,PATIENT\n2022-01-01,,p-001\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "missing required columns"):
            self.mod.sample_csiro_dataset(src, self.root / "out_bad_schema", sample_size=2)

    def test_refuses_symlinks_in_source_output_ancestors_and_lockfiles(self):
        src = self.root / "src_sym"
        _write_synthetic_csiro_source(src)
        (src / "evil-link").symlink_to(src / "patients.csv")
        with self.assertRaisesRegex(ValueError, "Refusing symlink"):
            self.mod.sample_csiro_dataset(src, self.root / "out_sym", sample_size=2)

        clean_src = self.root / "clean_src"
        _write_synthetic_csiro_source(clean_src)

        # Symlinked multi-level ancestor of output_dir must be refused.
        real_parent = self.root / "real_parent"
        real_parent.mkdir()
        sym_ancestor = self.root / "sym_ancestor"
        sym_ancestor.symlink_to(real_parent)
        nested_out = sym_ancestor / "sub" / "out"
        with self.assertRaisesRegex(ValueError, "Refusing symlink component"):
            self.mod.sample_csiro_dataset(clean_src, nested_out, sample_size=2)

        # Symlinked lockfile must be refused by load_checksums_file.
        real_lock = self.root / "real_lock.json"
        real_lock.write_text(json.dumps({"files": {"patients.csv": "a" * 64}}), encoding="utf-8")
        sym_lock = self.root / "sym_lock.json"
        sym_lock.symlink_to(real_lock)
        with self.assertRaisesRegex(ValueError, "Refusing symlink component"):
            self.mod.load_checksums_file(sym_lock)

        # Unnormalized /symlink/../target traversal must be rejected before normalization.
        dotdot_via_symlink = Path(f"{sym_ancestor}/../target_out")
        with self.assertRaisesRegex(ValueError, "Refusing parent-traversal"):
            self.mod.assert_no_symlink_ancestors(dotdot_via_symlink)
        with self.assertRaisesRegex(ValueError, "Refusing parent-traversal"):
            self.mod.sample_csiro_dataset(clean_src, dotdot_via_symlink, sample_size=2)

    def test_overwrite_failure_rolls_back_completely(self):
        src_v1 = self.root / "src_v1"
        _write_synthetic_csiro_source(src_v1)
        out = self.root / "out_rollback"
        self.mod.sample_csiro_dataset(src_v1, out, sample_size=1)

        # Capture exact pre-update snapshot of every file in out.
        before = {
            str(p.relative_to(out)): p.read_bytes()
            for p in sorted(out.rglob("*"))
            if p.is_file()
        }

        # Prepare a v2 source (2 patients + extra optional payer_transitions.csv) and inject
        # a failure when os.replace reaches manifest.json (after CSVs & ATTRIBUTION.md replaced).
        src_v2 = self.root / "src_v2"
        _write_synthetic_csiro_source(src_v2, include_payer_transitions=True)
        real_replace = os.replace

        def failing_replace(src, dst):
            if ".rb." not in Path(src).name and Path(dst).name == "manifest.json":
                raise OSError("simulated disk full during manifest.json replace")
            return real_replace(src, dst)

        tables_v2 = list(self.mod.CORE_TABLES) + ["payer_transitions.csv"]
        with mock.patch.object(os, "replace", side_effect=failing_replace):
            with self.assertRaisesRegex(OSError, "simulated disk full"):
                self.mod.sample_csiro_dataset(src_v2, out, sample_size=2, tables=tables_v2, overwrite=True)

        # Every pre-existing file must match v1 byte-for-byte, newly added payer_transitions.csv
        # must have been removed by rollback, staging dir cleaned up, and complete backup preserved.
        after = {
            str(p.relative_to(out)): p.read_bytes()
            for p in sorted(out.rglob("*"))
            if p.is_file()
        }
        self.assertEqual(after, before)
        self.assertFalse((out / "csv/payer_transitions.csv").exists())
        self.assertEqual(list(self.root.glob(".out_rollback-staging-*")), [])
        backups = list(self.root.glob(".out_rollback-backup-*"))
        self.assertEqual(len(backups), 1)
        backup_snapshot = {
            str(p.relative_to(backups[0])): p.read_bytes()
            for p in sorted(backups[0].rglob("*"))
            if p.is_file()
        }
        self.assertEqual(backup_snapshot, before)

    def test_overwrite_preserves_backup_when_rollback_fails(self):
        src_v1 = self.root / "src_rb_v1"
        _write_synthetic_csiro_source(src_v1)
        out = self.root / "out_rb_fail"
        self.mod.sample_csiro_dataset(src_v1, out, sample_size=1)
        orig_csv_names = sorted(p.name for p in (out / "csv").iterdir())

        src_v2 = self.root / "src_rb_v2"
        _write_synthetic_csiro_source(src_v2)
        real_replace = os.replace

        def fail_manifest_and_rollback(src, dst):
            if ".rb." not in Path(src).name and Path(dst).name == "manifest.json":
                raise OSError("simulated failure replacing manifest.json")
            # Fail when rollback tries to restore conditions.csv via temp file.
            if ".rb." in Path(src).name and Path(dst).name == "conditions.csv":
                raise OSError("simulated failure restoring conditions.csv")
            return real_replace(src, dst)

        with mock.patch.object(os, "replace", side_effect=fail_manifest_and_rollback):
            with self.assertRaisesRegex(RuntimeError, "complete backup preserved at"):
                self.mod.sample_csiro_dataset(src_v2, out, sample_size=2, overwrite=True)

        # Complete backup directory must be preserved intact with ALL original files!
        backups = list(self.root.glob(".out_rb_fail-backup-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(sorted(p.name for p in (backups[0] / "csv").iterdir()), orig_csv_names)
        self.assertTrue((backups[0] / "ATTRIBUTION.md").is_file())

    def test_overwrite_interrupt_after_replace_triggers_rollback_and_interrupt_in_rollback_preserves_backup(self):
        src_v1 = self.root / "src_int_v1"
        _write_synthetic_csiro_source(src_v1)
        out = self.root / "out_int"
        self.mod.sample_csiro_dataset(src_v1, out, sample_size=1)
        before = {
            str(p.relative_to(out)): p.read_bytes()
            for p in sorted(out.rglob("*"))
            if p.is_file()
        }

        src_v2 = self.root / "src_int_v2"
        _write_synthetic_csiro_source(src_v2)
        real_replace = os.replace

        # Case A: KeyboardInterrupt raised right AFTER os.replace succeeds on conditions.csv.
        def interrupt_after_replace(src, dst):
            res = real_replace(src, dst)
            if ".rb." not in Path(src).name and Path(dst).name == "conditions.csv":
                raise KeyboardInterrupt("simulated Ctrl-C right after os.replace")
            return res

        with mock.patch.object(os, "replace", side_effect=interrupt_after_replace):
            with self.assertRaises(KeyboardInterrupt):
                self.mod.sample_csiro_dataset(src_v2, out, sample_size=2, overwrite=True)

        after = {
            str(p.relative_to(out)): p.read_bytes()
            for p in sorted(out.rglob("*"))
            if p.is_file()
        }
        self.assertEqual(after, before)
        # Single post-mutation KeyboardInterrupt must BOTH restore all files AND preserve complete backup_dir.
        case_a_backups = list(self.root.glob(".out_int-backup-*"))
        self.assertEqual(len(case_a_backups), 1)
        case_a_snapshot = {
            str(p.relative_to(case_a_backups[0])): p.read_bytes()
            for p in sorted(case_a_backups[0].rglob("*"))
            if p.is_file()
        }
        self.assertEqual(case_a_snapshot, before)
        shutil.rmtree(case_a_backups[0])

        # Case B: KeyboardInterrupt raised INSIDE rollback must preserve complete backup_dir.
        def interrupt_in_rollback(src, dst):
            if ".rb." not in Path(src).name and Path(dst).name == "manifest.json":
                raise OSError("trigger rollback")
            if ".rb." in Path(src).name and Path(dst).name == "conditions.csv":
                raise KeyboardInterrupt("Ctrl-C during rollback")
            return real_replace(src, dst)

        with mock.patch.object(os, "replace", side_effect=interrupt_in_rollback):
            with self.assertRaisesRegex(RuntimeError, "rollback was interrupted.*complete backup preserved at"):
                self.mod.sample_csiro_dataset(src_v2, out, sample_size=2, overwrite=True)

        backups = list(self.root.glob(".out_int-backup-*"))
        self.assertEqual(len(backups), 1)
        self.assertTrue((backups[0] / "csv/conditions.csv").is_file())
        self.assertTrue((backups[0] / "ATTRIBUTION.md").is_file())

    def test_overwrite_early_double_interrupt_preserves_complete_backup(self):
        src_v1 = self.root / "src_dbl_v1"
        _write_synthetic_csiro_source(src_v1)
        out = self.root / "out_dbl"
        self.mod.sample_csiro_dataset(src_v1, out, sample_size=1)
        (out / "README.txt").write_text("optional readme\n", encoding="utf-8")
        before = {
            str(p.relative_to(out)): p.read_bytes()
            for p in sorted(out.rglob("*"))
            if p.is_file()
        }

        src_v2 = self.root / "src_dbl_v2"
        _write_synthetic_csiro_source(src_v2)
        real_replace = os.replace

        # Interrupt immediately after replacing the VERY FIRST CSV (conditions.csv),
        # then interrupt again during rollback of that same first CSV.
        def double_interrupt(src, dst):
            if ".rb." in Path(src).name and Path(dst).name == "conditions.csv":
                raise KeyboardInterrupt("second Ctrl-C during rollback")
            res = real_replace(src, dst)
            if ".rb." not in Path(src).name and Path(dst).name == "conditions.csv":
                raise KeyboardInterrupt("first Ctrl-C right after first file replace")
            return res

        with mock.patch.object(os, "replace", side_effect=double_interrupt):
            with self.assertRaisesRegex(RuntimeError, "rollback was interrupted.*complete backup preserved at"):
                self.mod.sample_csiro_dataset(src_v2, out, sample_size=2, overwrite=True)

        backups = list(self.root.glob(".out_dbl-backup-*"))
        self.assertEqual(len(backups), 1)
        backup_snapshot = {
            str(p.relative_to(backups[0])): p.read_bytes()
            for p in sorted(backups[0].rglob("*"))
            if p.is_file()
        }
        # Complete pre-mutation backup must contain EVERY original file byte-for-byte
        # (all 7 CSVs + ATTRIBUTION.md + manifest.json + README.txt).
        self.assertEqual(backup_snapshot, before)

    def test_overwrite_refuses_unexpected_subdirectory_and_preserves_it(self):
        src_v1 = self.root / "src_unexp_v1"
        _write_synthetic_csiro_source(src_v1)
        out = self.root / "out_unexp"
        self.mod.sample_csiro_dataset(src_v1, out, sample_size=1)

        archive_dir = out / "csv/archive"
        archive_dir.mkdir()
        notes = archive_dir / "notes.txt"
        notes.write_text("operator archive notes", encoding="utf-8")

        before = {
            str(p.relative_to(out)): p.read_bytes()
            for p in sorted(out.rglob("*"))
            if p.is_file()
        }

        with self.assertRaisesRegex(ValueError, "unexpected subdirectory"):
            self.mod.sample_csiro_dataset(src_v1, out, sample_size=2, overwrite=True)

        after = {
            str(p.relative_to(out)): p.read_bytes()
            for p in sorted(out.rglob("*"))
            if p.is_file()
        }
        self.assertEqual(after, before)
        self.assertEqual(notes.read_text(encoding="utf-8"), "operator archive notes")

    @unittest.skipIf(os.name == "nt", "POSIX shell publish script")
    def test_generated_publish_shell_rollback_backup_stage_removal_and_preflight(self):
        src_v1 = self.root / "sh_v1"
        _write_synthetic_csiro_source(src_v1)
        target = self.root / "nfs/csiro-qld-1000"
        self.mod.sample_csiro_dataset(src_v1, target, sample_size=1)
        before = {
            str(p.relative_to(target)): p.read_bytes()
            for p in sorted(target.rglob("*"))
            if p.is_file()
        }

        # Stage a v2 bundle that introduces a new CSV (payer_transitions.csv) and modifies existing ones.
        src_v2 = self.root / "sh_v2"
        _write_synthetic_csiro_source(src_v2, include_payer_transitions=True)
        staged_v2 = self.root / "staged_v2"
        tables_v2 = list(self.mod.CORE_TABLES) + ["payer_transitions.csv"]
        self.mod.sample_csiro_dataset(src_v2, staged_v2, sample_size=2, tables=tables_v2)

        # 1. Early mv failure rolls back byte-for-byte via cp -af and removes newly added CSV.
        shim_bin = self.root / "shim_bin"
        shim_bin.mkdir()
        real_mv = shutil.which("mv")
        real_cp = shutil.which("cp")
        assert real_mv is not None and real_cp is not None
        mv_shim = shim_bin / "mv"
        mv_shim.write_text(
            f"#!/usr/bin/env bash\n"
            f'if [[ "$*" == *".new."*"/csv/payers.csv"* ]]; then\n'
            f'  echo "simulated early mv failure on payers.csv" >&2\n'
            f"  exit 1\n"
            f"fi\n"
            f'exec "{real_mv}" "$@"\n',
            encoding="utf-8",
        )
        mv_shim.chmod(0o755)

        script = self.mod.render_publish_shell(staged_v2, str(target), chown_root=False)
        res = subprocess.run(
            ["bash", "-c", script],
            env={**os.environ, "PATH": f"{shim_bin}:{os.environ.get('PATH', '')}"},
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Swap failed; restoring previous dataset", res.stderr)
        after = {
            str(p.relative_to(target)): p.read_bytes()
            for p in sorted(target.rglob("*"))
            if p.is_file()
        }
        self.assertEqual(after, before)
        self.assertFalse((target / "csv/payer_transitions.csv").exists())
        self.assertEqual(list(target.parent.glob(".csiro-qld-1000.*")), [])

        # 2. Failed rollback preserves a COMPLETE backup (non-destructive cp -af) AND blocks retries.
        cp_shim = shim_bin / "cp"
        cp_shim.write_text(
            f"#!/usr/bin/env bash\n"
            f'if [[ "$*" == *".backup."*"/csv/patients.csv"* ]]; then\n'
            f'  echo "simulated rollback cp failure on patients.csv" >&2\n'
            f"  exit 1\n"
            f"fi\n"
            f'exec "{real_cp}" "$@"\n',
            encoding="utf-8",
        )
        cp_shim.chmod(0o755)
        res_rb_fail = subprocess.run(
            ["bash", "-c", script],
            env={**os.environ, "PATH": f"{shim_bin}:{os.environ.get('PATH', '')}"},
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(res_rb_fail.returncode, 0)
        self.assertIn("complete backup preserved at", res_rb_fail.stderr)
        preserved = list(target.parent.glob(".csiro-qld-1000.backup.*"))
        self.assertEqual(len(preserved), 1)
        # Because cp -af was used (not mv), ALL original CSVs + manifest remain in backup!
        self.assertEqual(
            sorted(p.name for p in (preserved[0] / "csv").iterdir()),
            sorted(self.mod.CORE_TABLES),
        )
        self.assertTrue((preserved[0] / "manifest.json").is_file())

        # Retrying while unrecovered backup exists must fail closed without touching backup!
        res_retry = subprocess.run(["bash", "-c", script], text=True, capture_output=True)
        self.assertNotEqual(res_retry.returncode, 0)
        self.assertIn("Existing unrecovered backup found", res_retry.stderr)
        self.assertTrue(preserved[0].is_dir())
        shutil.rmtree(preserved[0])

        # Restore target cleanly to v1 for next checks.
        self.mod.sample_csiro_dataset(src_v1, target, sample_size=1, overwrite=True)

        # 3. Deleting $STAGE right after rsync must NOT wipe $TARGET/csv (stale check uses EXPECTED_CSVS).
        staged_disappear = self.root / "staged_disappear"
        shutil.copytree(staged_v2, staged_disappear)
        script_disappear = self.mod.render_publish_shell(staged_disappear, str(target), chown_root=False)
        # Inject `rm -rf "$STAGE"` immediately after `EXPECTED_CSVS` capture (before moving CSVs).
        marker = 'mkdir -p "$TARGET/csv"\n'
        self.assertIn(marker, script_disappear)
        script_disappear = script_disappear.replace(marker, f'rm -rf "$STAGE"\n{marker}', 1)
        res_dis = subprocess.run(["bash", "-c", script_disappear], text=True, capture_output=True)
        self.assertEqual(res_dis.returncode, 0, res_dis.stderr)
        self.assertEqual(
            sorted(p.name for p in (target / "csv").iterdir()),
            sorted(tables_v2),
        )

        # 4. A directory named manifest.json in $TARGET must be rejected during preflight.
        bad_target = self.root / "nfs/bad-meta-dir"
        (bad_target / "csv").mkdir(parents=True)
        (bad_target / "manifest.json").mkdir()
        script_bad = self.mod.render_publish_shell(staged_v2, str(bad_target), chown_root=False)
        res_bad = subprocess.run(["bash", "-c", script_bad], text=True, capture_output=True)
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("manifest.json must be a regular file", res_bad.stderr)

    def test_remote_download_security_caps_and_mocked_http_errors(self):
        with self.assertRaisesRegex(ValueError, "non-HTTPS"):
            self.mod.validate_https_url("http://data.csiro.au/x")
        with self.assertRaisesRegex(ValueError, "outside allowlist"):
            self.mod.validate_https_url("https://example.org/patients.csv")
        with self.assertRaisesRegex(ValueError, "embedded credentials"):
            self.mod.validate_https_url("https://user:pass@data.csiro.au/x")

        # Missing SHA-256 pin fails closed unless capture-only mode is explicit.
        expected = self.mod.resolve_expected_sha256(list(self.mod.CORE_TABLES))
        with self.assertRaisesRegex(ValueError, "Refusing remote download without pinned SHA-256"):
            self.mod.download_csiro_csvs(
                list(self.mod.CORE_TABLES),
                self.root / "dl",
                expected_sha256=expected,
            )

        # Per-file and total size caps fail before any network call.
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

        # Mocked HTTP tests against pinned payers.csv (604 bytes).
        spec = self.mod.PINNED_FILES["payers.csv"]
        good_body = b"x" * spec.size_bytes
        good_sha = hashlib.sha256(good_body).hexdigest()
        presigned = "https://s3.data.csiro.au/dapprd/000061499v001/data/csv/payers.csv"

        def make_dap(dap_id=spec.dap_id, file_size=spec.size_bytes):
            return json.dumps({
                "file": [{
                    "filename": spec.remote_name,
                    "id": dap_id,
                    "fileSize": file_size,
                    "presignedLink": {"href": presigned},
                }]
            }).encode("utf-8")

        def run_mock(dap_bytes, body_bytes, hdrs, exp_sha):
            dl_dir = self.root / f"dl_{hashlib.sha256(dap_bytes + body_bytes + str(hdrs).encode()).hexdigest()[:8]}"
            def fake_open(url, accept=None, timeout=60.0):
                if url == self.mod.CSIRO_DAP_DATA_URL:
                    return _FakeHTTPResponse(dap_bytes)
                return _FakeHTTPResponse(body_bytes, headers=hdrs)
            with mock.patch.object(self.mod, "_open_https", side_effect=fake_open):
                return dl_dir, self.mod.download_csiro_csvs(
                    ["payers.csv"], dl_dir, expected_sha256={"payers.csv": exp_sha}
                )

        good_hdrs = {"ETag": f'"{spec.s3_etag}"', "x-amz-version-id": spec.s3_version_id}

        # 1. Valid download succeeds and leaves zero temp files.
        dl_ok, prov = run_mock(make_dap(), good_body, good_hdrs, good_sha)
        self.assertEqual(prov["payers.csv"]["sha256"], good_sha)
        self.assertEqual(list(dl_ok.glob("*.tmp")), [])

        # 2. SHA-256 mismatch fails and leaves no leftover temp or target file.
        with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
            run_mock(make_dap(), good_body, good_hdrs, "0" * 64)

        # 3. Truncated body fails.
        with self.assertRaisesRegex(RuntimeError, "Truncated download"):
            run_mock(make_dap(), good_body[:-10], good_hdrs, good_sha)

        # 4. Oversized body fails.
        with self.assertRaisesRegex(RuntimeError, "exceeded expected/cap size"):
            run_mock(make_dap(), good_body + b"extra", good_hdrs, good_sha)

        # 5. DAP ID, fileSize, ETag, and S3 version drift all fail closed.
        with self.assertRaisesRegex(RuntimeError, "DAP file ID drift"):
            run_mock(make_dap(dap_id=999), good_body, good_hdrs, good_sha)
        with self.assertRaisesRegex(RuntimeError, "DAP fileSize drift"):
            run_mock(make_dap(file_size=spec.size_bytes + 1), good_body, good_hdrs, good_sha)
        with self.assertRaisesRegex(RuntimeError, "S3 ETag mismatch"):
            run_mock(make_dap(), good_body, {**good_hdrs, "ETag": '"wrong"'}, good_sha)
        with self.assertRaisesRegex(RuntimeError, "S3 version mismatch"):
            run_mock(make_dap(), good_body, {**good_hdrs, "x-amz-version-id": "wrong"}, good_sha)

    def test_capture_mode_is_isolated_from_staging(self):
        dl_dir = self.root / "cap_dl"
        cap_lock = self.root / "captured.json"

        # Combining --capture-checksums-out with --output-dir is rejected by argparse.
        with self.assertRaises(SystemExit):
            self.mod.main([
                "--download-dir", str(dl_dir),
                "--capture-checksums-out", str(cap_lock),
                "--output-dir", str(self.root / "should_not_exist"),
            ])

        # Capture mode writes unreviewed lockfile and never publishes a dataset.
        fake_prov = {t: {"sha256": "b" * 64} for t in self.mod.CORE_TABLES}
        with mock.patch.object(self.mod, "download_csiro_csvs", return_value=fake_prov) as m_dl, \
             mock.patch.object(self.mod, "sample_csiro_dataset") as m_sample:
            rc = self.mod.main([
                "--download-dir", str(dl_dir),
                "--capture-checksums-out", str(cap_lock),
            ])
        self.assertEqual(rc, 0)
        m_dl.assert_called_once()
        self.assertTrue(m_dl.call_args.kwargs["allow_unpinned_capture"])
        m_sample.assert_not_called()
        doc = json.loads(cap_lock.read_text(encoding="utf-8"))
        self.assertEqual(doc["status"], "unreviewed-capture")
        self.assertEqual(len(doc["files"]), len(self.mod.CORE_TABLES))

    def test_cli_offline_checksum_completeness_and_mismatch(self):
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

        # In-place overwrite preserves output directory inode cleanly.
        inode_before = out.stat().st_ino
        rc_ov = self.mod.main([
            "--source-dir", str(src),
            "--checksums-file", str(cs_file),
            "--output-dir", str(out),
            "--sample-size", "2",
            "--overwrite",
        ])
        self.assertEqual(rc_ov, 0)
        self.assertEqual(out.stat().st_ino, inode_before)

        # Empty checksum file must fail closed.
        empty_cs = self.root / "empty.json"
        empty_cs.write_text(json.dumps({"files": {}}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "is empty"):
            self.mod.main([
                "--source-dir", str(src),
                "--checksums-file", str(empty_cs),
                "--output-dir", str(out),
                "--overwrite",
            ])

        # Incomplete checksum file missing one requested table must fail closed.
        partial = dict(checksums)
        partial.pop("medications.csv")
        partial_cs = self.root / "partial.json"
        partial_cs.write_text(json.dumps({"files": partial}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "is incomplete.*medications.csv"):
            self.mod.main([
                "--source-dir", str(src),
                "--checksums-file", str(partial_cs),
                "--output-dir", str(out),
                "--overwrite",
            ])

        # Tampered digest must fail closed.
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

    def test_apptainer_env_forwarding_telemetry_off_and_ro_binds(self):
        res = self.run_workshop(
            "dbt", "build",
            SYNTHEA_CSV=str(self.private_csv),
            APPTAINERENV_SYNTHEA_CSV=str(self.shared_csv),
            SINGULARITYENV_SYNTHEA_CSV=str(self.shared_csv),
            SINGULARITYENV_OMOP_VOCAB_DUCKDB="/stale/vocab.duckdb",
            SINGULARITYENV_DBT_SEND_ANONYMOUS_USAGE_STATS="true",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Input confirmed in compiled SQL", res.stdout)
        self.assertIn(str(self.private_csv), res.stdout)
        env = self.dbt_env()
        self.assertEqual(env["APPTAINERENV_SYNTHEA_CSV"], str(self.private_csv))
        self.assertEqual(env["APPTAINERENV_OMOP_VOCAB_DUCKDB"], str(self.vocab_db))
        self.assertEqual(env["APPTAINERENV_OMOP_TARGET_DUCKDB"], "workshop_etl_advanced.duckdb")
        self.assertEqual(env["DBT_SEND_ANONYMOUS_USAGE_STATS"], "false")
        self.assertEqual(env["APPTAINERENV_DBT_SEND_ANONYMOUS_USAGE_STATS"], "false")
        self.assertNotIn("SINGULARITYENV_SYNTHEA_CSV", env)
        self.assertNotIn("SINGULARITYENV_OMOP_VOCAB_DUCKDB", env)
        self.assertNotIn("SINGULARITYENV_DBT_SEND_ANONYMOUS_USAGE_STATS", env)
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
        self.assertFalse((ADV_WORKSHOP / "packages.yml").exists())
        self.assertFalse((ADV_WORKSHOP / "package-lock.yml").exists())

        prof = (ADV_WORKSHOP / "profiles.yml").read_text(encoding="utf-8")
        self.assertIn("OMOP_VOCAB_PARQUET_DIR", prof)
        self.assertIn("OMOP_VOCAB_DUCKDB", prof)
        self.assertIn("read_only: true", prof)
        self.assertNotIn("/data/omop", prof)
        import yaml
        prof_doc = yaml.safe_load(prof)
        self.assertNotIn("attach", prof_doc["omop_etl_advanced"]["outputs"]["parquet"])
        self.assertIn("attach", prof_doc["omop_etl_advanced"]["outputs"]["local"])

        for name in ("stg_patients", "stg_encounters", "stg_conditions", "stg_medications"):
            sql = (ADV_WORKSHOP / f"models/staging/{name}.sql").read_text(encoding="utf-8")
            self.assertIn("synthea_csv(", sql)
            self.assertNotIn("/data/omop", sql)
        for name in ("stg_vocab_concept", "stg_vocab_concept_relationship", "stg_vocab_vocabulary"):
            sql = (ADV_WORKSHOP / f"models/staging/{name}.sql").read_text(encoding="utf-8")
            self.assertIn("vocab_source(", sql)
            self.assertNotIn("/data/omop", sql)
        self.assertIn("raise_compiler_error", (ADV_WORKSHOP / "macros/synthea_csv.sql").read_text(encoding="utf-8"))
        vocab_macro = (ADV_WORKSHOP / "macros/vocab_source.sql").read_text(encoding="utf-8")
        self.assertIn("read_parquet(", vocab_macro)
        self.assertIn("raise_compiler_error", vocab_macro)

        for name in (
            "models/omop/person.sql",
            "models/omop/observation_period.sql",
            "models/omop/visit_occurrence.sql",
            "models/omop/condition_occurrence.sql",
            "models/omop/drug_exposure.sql",
            "models/omop/cdm_source.sql",
            "models/reporting/etl_mapping_coverage.sql",
            "models/reporting/etl_unmapped_concepts.sql",
            "tests/source_referential_integrity.sql",
            "tests/source_to_target_row_counts.sql",
        ):
            self.assertTrue((ADV_WORKSHOP / name).is_file(), f"Missing {name}")

        cdm_src = (ADV_WORKSHOP / "models/omop/cdm_source.sql").read_text(encoding="utf-8")
        self.assertIn("cdm_release_identifier", cdm_src)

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

    def _make_ro_parquet_dir(self, path: Path) -> Path:
        path.mkdir(parents=True, exist_ok=True)
        for fname in ("concept.parquet", "concept_relationship.parquet", "vocabulary.parquet"):
            f = path / fname
            f.write_bytes(b"PAR1fakePAR1")
            f.chmod(0o444)
        path.chmod(0o555)
        self.addCleanup(lambda p=path: p.exists() and p.chmod(0o755))
        return path

    def test_vocab_auto_detection_precedence_and_ro_parquet_mode(self):
        # 1. With no vocab-parquet present, default auto-detect falls back to vocab.duckdb.
        res_fallback = self.run_workshop("dbt", "build")
        self.assertEqual(res_fallback.returncode, 0, res_fallback.stderr)
        env = self.dbt_env()
        self.assertEqual(env["APPTAINERENV_OMOP_VOCAB_DUCKDB"], str(self.vocab_db))
        self.assertNotIn("OMOP_VOCAB_PARQUET_DIR", env)
        self.assertNotIn("APPTAINERENV_OMOP_VOCAB_PARQUET_DIR", env)

        # 2. Once <OMOP_ETL_DATA_DIR>/vocab-parquet exists (0555 dir, 0444 files), default prefers Parquet
        #    and strips OMOP_VOCAB_DUCKDB so profiles.yml never attaches vocab.duckdb.
        default_pq = self._make_ro_parquet_dir(self.shared_etl / "vocab-parquet")
        res_auto_pq = self.run_workshop(
            "dbt", "build",
            APPTAINERENV_OMOP_VOCAB_DUCKDB=str(self.vocab_db),
            SINGULARITYENV_OMOP_VOCAB_DUCKDB=str(self.vocab_db),
        )
        self.assertEqual(res_auto_pq.returncode, 0, res_auto_pq.stderr)
        self.assertIn("lock-free read-only vocabulary Parquet directory", res_auto_pq.stdout)
        env = self.dbt_env()
        self.assertEqual(env["APPTAINERENV_OMOP_VOCAB_PARQUET_DIR"], str(default_pq))
        self.assertNotIn("OMOP_VOCAB_DUCKDB", env)
        self.assertNotIn("APPTAINERENV_OMOP_VOCAB_DUCKDB", env)
        self.assertNotIn("SINGULARITYENV_OMOP_VOCAB_DUCKDB", env)
        self.assertIn(f"{default_pq}:{default_pq}:ro", env.get("APPTAINER_BINDPATH", ""))

        # 3. Explicit OMOP_VOCAB_DUCKDB overrides default vocab-parquet!
        res_explicit_db = self.run_workshop("dbt", "build", OMOP_VOCAB_DUCKDB=str(self.vocab_db))
        self.assertEqual(res_explicit_db.returncode, 0, res_explicit_db.stderr)
        env = self.dbt_env()
        self.assertEqual(env["APPTAINERENV_OMOP_VOCAB_DUCKDB"], str(self.vocab_db))
        self.assertNotIn("OMOP_VOCAB_PARQUET_DIR", env)
        self.assertNotIn("APPTAINERENV_OMOP_VOCAB_PARQUET_DIR", env)

        # 4. Explicit OMOP_VOCAB_PARQUET_DIR overrides explicit OMOP_VOCAB_DUCKDB!
        custom_pq = self._make_ro_parquet_dir(self.root / "custom-vocab-parquet")
        res_explicit_pq = self.run_workshop(
            "dbt", "build",
            OMOP_VOCAB_PARQUET_DIR=str(custom_pq),
            OMOP_VOCAB_DUCKDB=str(self.vocab_db),
        )
        self.assertEqual(res_explicit_pq.returncode, 0, res_explicit_pq.stderr)
        env = self.dbt_env()
        self.assertEqual(env["APPTAINERENV_OMOP_VOCAB_PARQUET_DIR"], str(custom_pq))
        self.assertNotIn("OMOP_VOCAB_DUCKDB", env)
        self.assertNotIn("APPTAINERENV_OMOP_VOCAB_DUCKDB", env)

        # 5. workshop.py check works cleanly in Parquet mode.
        res_check = self.run_workshop("check", OMOP_VOCAB_PARQUET_DIR=str(custom_pq))
        self.assertEqual(res_check.returncode, 0, res_check.stdout + res_check.stderr)
        self.assertIn("read-only vocab-parquet", res_check.stdout)

    def test_explicit_parquet_dir_fails_closed_on_invalid_symlink_traversal_and_unsafe_chars(self):
        # 1. Missing explicit OMOP_VOCAB_PARQUET_DIR must NOT fall back to vocab.duckdb.
        res_missing = self.run_workshop("dbt", "build", OMOP_VOCAB_PARQUET_DIR=str(self.root / "missing-pq"))
        self.assertNotEqual(res_missing.returncode, 0)
        self.assertIn("Cannot read", res_missing.stderr)

        # 2. Incomplete Parquet dir (missing concept_relationship.parquet or vocabulary.parquet) must fail closed.
        incomplete = self.root / "incomplete-pq"
        incomplete.mkdir()
        (incomplete / "concept.parquet").write_bytes(b"PAR1")
        res_inc = self.run_workshop("dbt", "build", OMOP_VOCAB_PARQUET_DIR=str(incomplete))
        self.assertNotEqual(res_inc.returncode, 0)
        self.assertIn("concept_relationship.parquet", res_inc.stderr)

        missing_vocab = self.root / "missing-vocab-pq"
        missing_vocab.mkdir()
        (missing_vocab / "concept.parquet").write_bytes(b"PAR1")
        (missing_vocab / "concept_relationship.parquet").write_bytes(b"PAR1")
        res_mv = self.run_workshop("dbt", "build", OMOP_VOCAB_PARQUET_DIR=str(missing_vocab))
        self.assertNotEqual(res_mv.returncode, 0)
        self.assertIn("vocabulary.parquet", res_mv.stderr)

        # 2b. Auto-detected default <OMOP_ETL_DATA_DIR>/vocab-parquet that exists but is incomplete
        #     or a broken symlink must fail closed (NEVER silently fall back to vocab.duckdb!).
        default_pq = self.shared_etl / "vocab-parquet"
        default_pq.mkdir()
        (default_pq / "concept.parquet").write_bytes(b"PAR1")
        (default_pq / "concept_relationship.parquet").write_bytes(b"PAR1")
        res_def_inc = self.run_workshop("dbt", "build")
        self.assertNotEqual(res_def_inc.returncode, 0)
        self.assertIn("vocabulary.parquet", res_def_inc.stderr)
        shutil.rmtree(default_pq)

        default_pq.symlink_to(self.root / "nonexistent-target")
        res_def_broken_sym = self.run_workshop("dbt", "build")
        self.assertNotEqual(res_def_broken_sym.returncode, 0)
        self.assertIn("symlink", res_def_broken_sym.stderr)
        default_pq.unlink()

        # 3. Symlink directory, symlink ancestor, and symlinked parquet file must fail closed.
        real_pq = self._make_ro_parquet_dir(self.root / "real-pq")
        sym_dir = self.root / "sym-pq"
        sym_dir.symlink_to(real_pq)
        res_sym_dir = self.run_workshop("dbt", "build", OMOP_VOCAB_PARQUET_DIR=str(sym_dir))
        self.assertNotEqual(res_sym_dir.returncode, 0)
        self.assertIn("symlink", res_sym_dir.stderr)

        sym_parent = self.root / "sym-parent"
        sym_parent.symlink_to(self.root)
        res_sym_anc = self.run_workshop("dbt", "build", OMOP_VOCAB_PARQUET_DIR=str(sym_parent / "real-pq"))
        self.assertNotEqual(res_sym_anc.returncode, 0)
        self.assertIn("symlink", res_sym_anc.stderr)

        sym_file_dir = self.root / "sym-file-pq"
        sym_file_dir.mkdir()
        (sym_file_dir / "concept.parquet").symlink_to(real_pq / "concept.parquet")
        (sym_file_dir / "concept_relationship.parquet").write_bytes(b"PAR1")
        (sym_file_dir / "vocabulary.parquet").write_bytes(b"PAR1")
        res_sym_file = self.run_workshop("dbt", "build", OMOP_VOCAB_PARQUET_DIR=str(sym_file_dir))
        self.assertNotEqual(res_sym_file.returncode, 0)
        self.assertIn("symlink", res_sym_file.stderr)

        # 4. Parent '..' traversal, DuckDB globs (*, ?, [a-z]), backslashes, quotes, semicolons, and control chars must fail closed.
        res_dotdot = self.run_workshop("dbt", "build", OMOP_VOCAB_PARQUET_DIR=f"{real_pq}/../real-pq")
        self.assertNotEqual(res_dotdot.returncode, 0)
        self.assertIn("..", res_dotdot.stderr)

        for bad_name in ("bad'pq", 'bad"pq', "bad;pq", "bad\npq", "bad*pq", "bad?pq", "bad[a-z]pq", r"bad\pq"):
            res_bad = self.run_workshop("dbt", "build", OMOP_VOCAB_PARQUET_DIR=f"{self.root}/{bad_name}")
            self.assertNotEqual(res_bad.returncode, 0)
            self.assertIn("must not contain", res_bad.stderr)

        # 4b. Compiled SQL check must verify stg_vocab_vocabulary.
        res_wrong_vocab = self.run_workshop(
            "dbt", "build",
            OMOP_VOCAB_PARQUET_DIR=str(real_pq),
            FAKE_WRONG_VOCAB_TABLE="wrong_vocab",
        )
        self.assertEqual(res_wrong_vocab.returncode, 1)
        self.assertIn("stg_vocab_vocabulary did not read", res_wrong_vocab.stderr)

        # 5. Refuses writing OMOP_TARGET_DUCKDB inside OMOP_VOCAB_PARQUET_DIR.
        res_target = self.run_workshop(
            "dbt", "build",
            OMOP_VOCAB_PARQUET_DIR=str(real_pq),
            OMOP_TARGET_DUCKDB=str(real_pq / "out.duckdb"),
        )
        self.assertNotEqual(res_target.returncode, 0)
        self.assertIn("not inside OMOP_VOCAB_PARQUET_DIR", res_target.stderr)


@unittest.skipUnless(_has_local_dbt_image(), f"Requires local {DBT_IMAGE} image (never pulled in tests)")
class OfflineDbtContainerRegressionTests(unittest.TestCase):
    """Real DuckDB + dbt 1.12.8 SQL regression suite executed with --network=none."""

    def test_offline_dbt_sql_models_and_defect_gates(self):
        script = r"""
import duckdb, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    raw = root / "raw"
    raw.mkdir()
    (raw / "patients.csv").write_text(
        "Id,BIRTHDATE,DEATHDATE,SSN,DRIVERS,PASSPORT,PREFIX,FIRST,LAST,SUFFIX,MAIDEN,MARITAL,RACE,ETHNICITY,GENDER,BIRTHPLACE,ADDRESS,CITY,STATE,COUNTY,ZIP,LAT,LON,HEALTHCARE_EXPENSES,HEALTHCARE_COVERAGE,INCOME\n"
        "p-001,1975-06-01,,999-00-0001,,,,C,D,,,,native,nonhispanic,M,Alpha Queensland AU,2 St,Alpha,Queensland,Barcaldine (R),4724,-23.6,146.6,200,100,60000\n"
        "p-002,1992-11-20,,999-00-0002,,,,E,F,,,,asian,nonhispanic,F,Kedron Queensland AU,3 St,Kedron,Queensland,Brisbane (C),4031,-27.4,153.0,150,75,55000\n"
    )
    (raw / "organizations.csv").write_text(
        "Id,NAME,ADDRESS,CITY,STATE,ZIP,LAT,LON,PHONE,REVENUE,UTILIZATION\n"
        "org-1,Alpha Hospital,1 Burns St,Alpha,Queensland,4724,-23.6,146.6,748097000,0.0,10\n"
    )
    (raw / "providers.csv").write_text(
        "Id,ORGANIZATION,NAME,GENDER,SPECIALITY,ADDRESS,CITY,STATE,ZIP,LAT,LON,UTILIZATION\n"
        "prov-1,org-1,Dr One,F,GENERAL PRACTICE,1 Burns St,Alpha,Queensland,4724,-23.6,146.6,10\n"
    )
    (raw / "payers.csv").write_text("Id,NAME\npay-1,Medicare\n")
    (raw / "encounters.csv").write_text(
        "Id,START,STOP,PATIENT,ORGANIZATION,PROVIDER,PAYER,ENCOUNTERCLASS,CODE,DESCRIPTION,BASE_ENCOUNTER_COST,TOTAL_CLAIM_COST,PAYER_COVERAGE,REASONCODE,REASONDESCRIPTION\n"
        "enc-1,2022-03-10T09:00:00Z,2022-03-10T10:00:00Z,p-001,org-1,prov-1,pay-1,ambulatory,185349003,Check up,100,100,80,,\n"
        "enc-2,2022-05-01T14:00:00Z,2022-05-03T11:00:00Z,p-002,org-1,prov-1,pay-1,inpatient,32485007,Admission,500,500,400,,\n"
    )
    (raw / "conditions.csv").write_text(
        "START,STOP,PATIENT,ENCOUNTER,CODE,DESCRIPTION\n"
        "2022-03-10,2022-03-20,p-001,enc-1,65363002,Otitis media\n"
        "2022-05-01,,p-002,enc-2,999999999,Unmapped condition\n"
    )
    # Row 2 has 15:00 START and missing STOP (must NOT produce 00:00 end_datetime).
    (raw / "medications.csv").write_text(
        "START,STOP,PATIENT,PAYER,ENCOUNTER,CODE,DESCRIPTION,BASE_COST,PAYER_COVERAGE,DISPENSES,TOTALCOST,REASONCODE,REASONDESCRIPTION\n"
        "2022-03-10T09:30:00Z,2022-03-20T09:30:00Z,p-001,pay-1,enc-1,198405,Ibuprofen 100 MG Oral Tablet,10,8,3,10,,\n"
        "2022-05-01T15:00:00Z,,p-002,pay-1,enc-2,888888,Unmapped drug,20,15,2,40,,\n"
    )

    vocab_db = root / "vocab.duckdb"
    con = duckdb.connect(str(vocab_db))
    con.execute('''
        CREATE TABLE concept (
            concept_id INTEGER, concept_name VARCHAR, domain_id VARCHAR,
            vocabulary_id VARCHAR, concept_class_id VARCHAR, standard_concept VARCHAR,
            concept_code VARCHAR, valid_start_date DATE, valid_end_date DATE, invalid_reason VARCHAR
        );
        CREATE TABLE concept_relationship (
            concept_id_1 INTEGER, concept_id_2 INTEGER, relationship_id VARCHAR,
            valid_start_date DATE, valid_end_date DATE, invalid_reason VARCHAR
        );
        CREATE TABLE vocabulary (
            vocabulary_id VARCHAR, vocabulary_name VARCHAR, vocabulary_reference VARCHAR,
            vocabulary_version VARCHAR, vocabulary_concept_id INTEGER
        );
        INSERT INTO vocabulary VALUES ('None', 'OMOP Vocab', 'Athena', 'v5.0 2026-01-01', 44819096);
        INSERT INTO concept VALUES
            (8507, 'MALE', 'Gender', 'Gender', 'Gender', 'S', 'M', DATE '1970-01-01', DATE '2099-12-31', NULL),
            (8532, 'FEMALE', 'Gender', 'Gender', 'Gender', 'S', 'F', DATE '1970-01-01', DATE '2099-12-31', NULL),
            (9201, 'Inpatient Visit', 'Visit', 'Visit', 'Visit', 'S', 'IP', DATE '1970-01-01', DATE '2099-12-31', NULL),
            (9202, 'Outpatient Visit', 'Visit', 'Visit', 'Visit', 'S', 'OP', DATE '1970-01-01', DATE '2099-12-31', NULL),
            (380731, 'Otitis media', 'Condition', 'SNOMED', 'Clinical Finding', 'S', '65363002', DATE '1970-01-01', DATE '2099-12-31', NULL),
            (19019073, 'Ibuprofen 100 MG Oral Tablet', 'Drug', 'RxNorm', 'Clinical Drug', 'S', '198405', DATE '1970-01-01', DATE '2099-12-31', NULL),
            (798878, 'OMOP CDM Version 5.5', 'Metadata', 'CDM', 'CDM', NULL, 'CDM v5.5', DATE '1970-01-01', DATE '2099-12-31', NULL);
        INSERT INTO concept_relationship VALUES
            (380731, 380731, 'Maps to', DATE '1970-01-01', DATE '2099-12-31', NULL),
            (19019073, 19019073, 'Maps to', DATE '1970-01-01', DATE '2099-12-31', NULL);
        CHECKPOINT;
    ''')
    # Export immutable ZSTD Parquet files alongside vocab.duckdb (matching etlAssetsJob).
    vocab_pq_dir = root / "vocab-parquet"
    vocab_pq_dir.mkdir()
    for tbl in ("concept", "concept_relationship", "vocabulary"):
        pq_file = vocab_pq_dir / f"{tbl}.parquet"
        con.execute(f"COPY {tbl} TO '{pq_file}' (FORMAT PARQUET, COMPRESSION ZSTD);")
        os.chmod(pq_file, 0o444)
    con.close()
    os.chmod(vocab_db, 0o444)
    os.chmod(vocab_pq_dir, 0o555)

    proj = root / "workshop-etl-advanced"
    shutil.copytree("/repo/examples/omop-vre/workshop-etl-advanced", proj)
    base_env_duckdb = {**os.environ, "HOME": str(root), "OMOP_VOCAB_DUCKDB": str(vocab_db)}
    base_env_parquet = {**os.environ, "HOME": str(root), "OMOP_VOCAB_PARQUET_DIR": str(vocab_pq_dir)}
    base_env_parquet.pop("OMOP_VOCAB_DUCKDB", None)

    def run_build(csv_path, db_name, env_base=None):
        r = subprocess.run(
            [sys.executable, "workshop.py", "dbt", "build"],
            cwd=proj,
            env={**(env_base or base_env_duckdb), "SYNTHEA_CSV": str(csv_path), "OMOP_TARGET_DUCKDB": db_name},
            capture_output=True, text=True,
        )
        rr_path = proj / "target/run_results.json"
        assert rr_path.is_file(), f"dbt did not produce run_results.json (rc={r.returncode}):\n{r.stdout}\n{r.stderr}"
        rr = json.loads(rr_path.read_text())["results"]
        failed = sorted(x["unique_id"].split(".")[2] for x in rr if x["status"] not in {"success", "pass", "warn"})
        return r.returncode, failed, r.stdout + r.stderr

    # 0. Lock-free Parquet mode on read-only 0555 dir + 0444 files (NO vocab.duckdb attached!):
    #    Verify dbt build, compiled read_parquet SQL, CDM outputs, and workshop.py check.
    rc_pq, failed_pq, out_pq = run_build(raw, "clean_parquet.duckdb", env_base=base_env_parquet)
    assert rc_pq == 0 and failed_pq == [], f"Parquet build failed: {failed_pq}\n{out_pq}"
    compiled_concept = (proj / "target/compiled/omop_etl_advanced/models/staging/stg_vocab_concept.sql").read_text()
    assert f"read_parquet('{vocab_pq_dir / 'concept.parquet'}')" in compiled_concept, compiled_concept
    db_pq = duckdb.connect(str(proj / "clean_parquet.duckdb"), read_only=True)
    assert db_pq.sql("SELECT COUNT(*) FROM person").fetchall()[0][0] == 2
    assert db_pq.sql("SELECT COUNT(*) FROM condition_occurrence WHERE condition_concept_id = 380731").fetchall()[0][0] == 1
    assert db_pq.sql("SELECT COUNT(*) FROM drug_exposure WHERE drug_concept_id = 19019073").fetchall()[0][0] == 1
    assert db_pq.sql("SELECT vocabulary_version FROM cdm_source").fetchall()[0][0] == "v5.0 2026-01-01"
    db_pq.close()
    chk_pq = subprocess.run(
        [sys.executable, "workshop.py", "check"],
        cwd=proj,
        env={**base_env_parquet, "SYNTHEA_CSV": str(raw)},
        capture_output=True, text=True,
    )
    assert chk_pq.returncode == 0, f"Parquet workshop.py check failed:\n{chk_pq.stdout}\n{chk_pq.stderr}"
    assert "read-only vocab-parquet" in chk_pq.stdout

    # 0b. Direct dbt invocation with DuckDB glob metacharacters (*, ?, [a-z]) or ASCII control
    #     characters (\x01, \x1b, \x7f) must fail closed in macros/vocab_source.sql.
    for bad_pattern in (
        f"{root}/vocab-*",
        f"{root}/vocab-parque?",
        f"{root}/vocab-[p]arquet",
        f"{root}/vocab-\x01parquet",
        f"{root}/vocab-\x1bparquet",
        f"{root}/vocab-\x7fparquet",
    ):
        bad_res = subprocess.run(
            ["dbt", "parse", "--target", "parquet", "--profiles-dir", "."],
            cwd=proj,
            env={**os.environ, "HOME": str(root), "SYNTHEA_CSV": str(raw), "OMOP_VOCAB_PARQUET_DIR": bad_pattern},
            capture_output=True, text=True,
        )
        assert bad_res.returncode != 0, f"Expected rejection for {bad_pattern!r}, got rc=0"
        assert "glob metacharacter" in (bad_res.stdout + bad_res.stderr), bad_res.stdout + bad_res.stderr

    # 1. Clean baseline build in DuckDB attach mode: verifies cdm_release_identifier,
    #    missing-STOP end_datetime >= start_datetime, and NULL quantity/days_supply.
    rc, failed, out = run_build(raw, "clean.duckdb")
    assert rc == 0 and failed == [], f"Clean build failed: {failed}\n{out}"
    chk_db = subprocess.run(
        [sys.executable, "workshop.py", "check"],
        cwd=proj,
        env={**base_env_duckdb, "SYNTHEA_CSV": str(raw)},
        capture_output=True, text=True,
    )
    assert chk_db.returncode == 0, f"DuckDB workshop.py check failed:\n{chk_db.stdout}\n{chk_db.stderr}"
    assert "read-only vocab.duckdb" in chk_db.stdout
    db = duckdb.connect(str(proj / "clean.duckdb"), read_only=True)
    cdm_cols = [r[0].lower() for r in db.sql("DESCRIBE cdm_source").fetchall()]
    assert "cdm_release_identifier" in cdm_cols, cdm_cols
    med_rows = db.sql(
        "SELECT drug_source_value, drug_exposure_start_datetime, drug_exposure_end_datetime, quantity, days_supply "
        "FROM drug_exposure ORDER BY drug_source_value"
    ).fetchall()
    assert len(med_rows) == 2
    for src_code, start_dt, end_dt, qty, ds in med_rows:
        assert end_dt >= start_dt, f"Inverted datetime for {src_code}: {start_dt} -> {end_dt}"
        assert qty is None, f"quantity must be NULL (not DISPENSES), got {qty}"
        assert ds is None, f"days_supply must be NULL, got {ds}"
    unmapped_row = [r for r in med_rows if r[0] == "888888"][0]
    assert unmapped_row[1] == unmapped_row[2], f"Missing STOP must match start_datetime (15:00), got {unmapped_row}"
    db.close()

    # 2. Same-day inverted timestamp (STOP 14:00 < START 15:00) must fail drug_dates.
    bad_ts = root / "bad_ts"
    shutil.copytree(raw, bad_ts)
    (bad_ts / "medications.csv").write_text(
        (bad_ts / "medications.csv").read_text().replace(
            "2022-05-01T15:00:00Z,,", "2022-05-01T15:00:00Z,2022-05-01T14:00:00Z,"
        )
    )
    rc, failed, out = run_build(bad_ts, "bad_ts.duckdb")
    assert rc != 0 and "drug_dates" in failed, f"Expected drug_dates failure, got {failed}\n{out}"

    # 3. Cross-patient encounter link must fail source_referential_integrity (never silently nullified).
    bad_cross = root / "bad_cross"
    shutil.copytree(raw, bad_cross)
    (bad_cross / "conditions.csv").write_text(
        (bad_cross / "conditions.csv").read_text().replace("p-001,enc-1", "p-001,enc-2")
    )
    rc, failed, out = run_build(bad_cross, "bad_cross.duckdb")
    assert rc != 0 and "source_referential_integrity" in failed, f"Expected source_referential_integrity, got {failed}\n{out}"

    # 4. Unknown patient in conditions.csv must fail BOTH source_referential_integrity and source_to_target_row_counts.
    bad_pat = root / "bad_pat"
    shutil.copytree(raw, bad_pat)
    (bad_pat / "conditions.csv").write_text(
        (bad_pat / "conditions.csv").read_text()
        + "2022-04-01,2022-04-05,p-unknown,,65363002,Otitis media\n"
    )
    rc, failed, out = run_build(bad_pat, "bad_pat.duckdb")
    assert rc != 0 and "source_referential_integrity" in failed and "source_to_target_row_counts" in failed, (
        f"Expected source_referential_integrity + source_to_target_row_counts, got {failed}\n{out}"
    )

    print("ALL REAL DUCKDB + DBT 1.12.8 REGRESSION CHECKS PASSED")
"""
        proc = subprocess.run(
            [
                "docker", "run", "--rm", "--network=none",
                "-v", f"{ROOT}:/repo:ro",
                "--entrypoint", "/opt/dbt-venv/bin/python3",
                DBT_IMAGE, "-c", script,
            ],
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
        self.assertIn("ALL REAL DUCKDB + DBT 1.12.8 REGRESSION CHECKS PASSED", proc.stdout)


@unittest.skipUnless(
    os.name != "nt" and shutil.which("helm") and shutil.which("Rscript"),
    "Requires Linux/POSIX, helm, and Rscript",
)
class EtlAssetsPublisherExecutionTests(unittest.TestCase):
    """Real Rscript execution tests of the rendered build_vocab_duckdb.R publisher."""

    REQUIRED_TABLES = (
        "concept",
        "vocabulary",
        "domain",
        "concept_class",
        "concept_relationship",
        "relationship",
        "concept_synonym",
        "concept_ancestor",
        "drug_strength",
    )

    @classmethod
    def setUpClass(cls) -> None:
        import yaml

        cls._tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls._tmp.name).resolve()
        rendered = subprocess.check_output(
            [
                "helm", "template", "omop", "charts/omop", "-n", "omop",
                "--set", "cni=cilium",
                "--set", "sharedNfs.enabled=true",
                "--set", "sharedNfs.clusterIP=172.24.20.50",
                "--set", "existingSecret=omop-secrets",
                "--set", "etlAssetsJob.enabled=true",
                "--set", "etlAssetsJob.revision=1",
            ],
            cwd=ROOT,
            text=True,
        )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "omop-etl-assets-script")
        cls.script_path = cls.base / "build_vocab_duckdb.R"
        cls.script_path.write_text(cm["data"]["build_vocab_duckdb.R"], encoding="utf-8")

        # Install minimal pure-R stub DBI & duckdb packages into an isolated R_LIBS_USER so
        # Rscript executes every line of build_vocab_duckdb.R's preflight, backup, rename,
        # stale cleanup, rollback, and post-publish verification without requiring R duckdb.
        cls.r_lib = cls.base / "r_lib"
        cls.r_lib.mkdir()
        pkg_src = cls.base / "pkg_src"
        for pkg_name, ns_body, r_body in (
            (
                "DBI",
                "export(dbConnect, dbExecute, dbGetQuery, dbDisconnect)\n",
                """
                dbConnect <- function(drv, ...) {
                  if (!is.null(drv$dbdir) && drv$dbdir != ":memory:" && !isTRUE(drv$read_only)) {
                    gen <- Sys.getenv("STUB_GEN", unset = "gen1")
                    writeLines(paste0("DUCKDB-", gen), drv$dbdir)
                  }
                  drv
                }
                dbExecute <- function(con, statement, ...) {
                  m <- regexec("^COPY ([A-Za-z0-9_]+) TO '([^']+)' \\\\(FORMAT PARQUET, COMPRESSION ZSTD\\\\);$", statement)
                  parts <- regmatches(statement, m)[[1]]
                  if (length(parts) == 3L) {
                    gen <- Sys.getenv("STUB_GEN", unset = "gen1")
                    writeLines(paste0("PARQUET-", parts[2], "-", gen), parts[3])
                  }
                  0L
                }
                dbGetQuery <- function(con, statement, ...) {
                  if (grepl("SELECT COUNT\\\\(\\\\*\\\\)", statement)) {
                    return(data.frame(n = 42))
                  }
                  data.frame(vocabulary_id = "SNOMED", stringsAsFactors = FALSE)
                }
                dbDisconnect <- function(con, ...) TRUE
                """,
            ),
            (
                "duckdb",
                "export(duckdb)\n",
                """
                duckdb <- function(dbdir = ":memory:", read_only = FALSE, ...) {
                  list(dbdir = dbdir, read_only = read_only)
                }
                """,
            ),
        ):
            pdir = pkg_src / pkg_name
            (pdir / "R").mkdir(parents=True)
            (pdir / "DESCRIPTION").write_text(
                f"Package: {pkg_name}\nVersion: 0.0.1\nTitle: Stub {pkg_name}\nDescription: Test stub.\n",
                encoding="utf-8",
            )
            (pdir / "NAMESPACE").write_text(ns_body, encoding="utf-8")
            (pdir / "R" / "stub.R").write_text(r_body, encoding="utf-8")
            subprocess.run(
                ["R", "CMD", "INSTALL", "--no-multiarch", "-l", str(cls.r_lib), str(pdir)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _make_vocab_dir(self, path: Path) -> Path:
        path.mkdir(parents=True, exist_ok=True)
        for tbl in self.REQUIRED_TABLES:
            (path / f"{tbl.upper()}.csv").write_text("col\n1\n", encoding="utf-8")
        return path

    def _run_builder(
        self,
        vocab_dir: Path,
        target_dir: Path,
        staging_parent: Path,
        *,
        gen: str = "gen1",
        r_profile: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "R_LIBS_USER": str(self.r_lib),
            "VOCAB_DIR": str(vocab_dir),
            "TARGET_ETL_DIR": str(target_dir),
            "STAGING_PARENT": str(staging_parent),
            "OUTPUT_FILENAME": "vocab.duckdb",
            "JOB_REV": "1",
            "STUB_GEN": gen,
        }
        if r_profile is not None:
            env["R_PROFILE_USER"] = str(r_profile)
        return subprocess.run(
            ["Rscript", str(self.script_path)],
            env=env,
            capture_output=True,
            text=True,
        )

    def test_literal_wildcard_stale_file_does_not_delete_published_parquet_tables(self) -> None:
        work = Path(tempfile.mkdtemp(dir=self.base))
        vocab_dir = self._make_vocab_dir(work / "vocab")
        target_dir = work / "etl-source"
        pq_dir = target_dir / "vocab-parquet"
        pq_dir.mkdir(parents=True)

        # Pre-populate a stale file literally named "*.parquet" plus a stale optional table.
        wildcard_file = pq_dir / "*.parquet"
        wildcard_file.write_text("stale-wildcard", encoding="utf-8")
        stale_opt = pq_dir / "legacy_optional.parquet"
        stale_opt.write_text("stale-opt", encoding="utf-8")
        inode_before = pq_dir.stat().st_ino

        res = self._run_builder(vocab_dir, target_dir, work, gen="gen1")
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        self.assertEqual(pq_dir.stat().st_ino, inode_before)
        self.assertFalse(wildcard_file.exists())
        self.assertFalse(stale_opt.exists())
        self.assertTrue((target_dir / "vocab.duckdb").is_file())
        for tbl in self.REQUIRED_TABLES:
            p = pq_dir / f"{tbl}.parquet"
            self.assertTrue(p.is_file() and not p.is_symlink(), f"Missing {p}")
            self.assertEqual(p.stat().st_mode & 0o777, 0o444)
            self.assertIn("gen1", p.read_text(encoding="utf-8"))

    def test_preflight_symlink_refusal_leaves_prior_generation_untouched(self) -> None:
        work = Path(tempfile.mkdtemp(dir=self.base))
        vocab_dir = self._make_vocab_dir(work / "vocab")
        target_dir = work / "etl-source"
        pq_dir = target_dir / "vocab-parquet"

        # Publish generation 1 cleanly.
        res1 = self._run_builder(vocab_dir, target_dir, work, gen="gen1")
        self.assertEqual(res1.returncode, 0, res1.stdout + "\n" + res1.stderr)

        # Replace domain.parquet with a symlink and snapshot prior generation.
        domain_pq = pq_dir / "domain.parquet"
        domain_pq.unlink()
        domain_pq.symlink_to(pq_dir / "concept.parquet")
        db_before = (target_dir / "vocab.duckdb").read_bytes()
        concept_before = (pq_dir / "concept.parquet").read_bytes()
        inode_before = pq_dir.stat().st_ino

        res2 = self._run_builder(vocab_dir, target_dir, work, gen="gen2")
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("Refusing symlink", res2.stderr)
        # ZERO mutation to vocab.duckdb or vocab-parquet!
        self.assertEqual((target_dir / "vocab.duckdb").read_bytes(), db_before)
        self.assertEqual((pq_dir / "concept.parquet").read_bytes(), concept_before)
        self.assertEqual(pq_dir.stat().st_ino, inode_before)

    def test_mid_publish_failure_rolls_back_both_duckdb_and_parquet_preserving_inode(self) -> None:
        work = Path(tempfile.mkdtemp(dir=self.base))
        vocab_dir = self._make_vocab_dir(work / "vocab")
        target_dir = work / "etl-source"
        pq_dir = target_dir / "vocab-parquet"

        # Publish generation 1 cleanly.
        res1 = self._run_builder(vocab_dir, target_dir, work, gen="gen1")
        self.assertEqual(res1.returncode, 0, res1.stdout + "\n" + res1.stderr)

        db_before = (target_dir / "vocab.duckdb").read_bytes()
        pq_before = {
            p.name: p.read_bytes()
            for p in sorted(pq_dir.iterdir())
        }
        inode_before = pq_dir.stat().st_ino

        # Inject a failure when renaming staged domain.parquet (AFTER vocab.duckdb, concept.parquet,
        # and vocabulary.parquet have already been renamed into place!).
        profile = work / "fail_mid_publish.R"
        profile.write_text(
            'suppressMessages(trace(base::file.rename, tracer = quote({\n'
            '  if (grepl("vocab-parquet/domain\\\\.parquet$", to) && !grepl("\\\\.rb-pq-", from)) {\n'
            '    stop("simulated mid-publish rename failure on domain.parquet", call. = FALSE)\n'
            '  }\n'
            '}), print = FALSE))\n',
            encoding="utf-8",
        )

        res2 = self._run_builder(vocab_dir, target_dir, work, gen="gen2", r_profile=profile)
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("rolled back cleanly", res2.stderr)

        # BOTH vocab.duckdb AND every file in vocab-parquet must match generation 1 byte-for-byte,
        # the vocab-parquet directory inode must be preserved, and backup dir must be cleaned up.
        self.assertEqual((target_dir / "vocab.duckdb").read_bytes(), db_before)
        pq_after = {
            p.name: p.read_bytes()
            for p in sorted(pq_dir.iterdir())
        }
        self.assertEqual(pq_after, pq_before)
        self.assertEqual(pq_dir.stat().st_ino, inode_before)
        self.assertEqual(list(work.glob(".etl-assets-backup-*")), [])

    def test_unreadable_parquet_dir_fails_closed_without_mutating_or_deleting_files(self) -> None:
        work = Path(tempfile.mkdtemp(dir=self.base))
        vocab_dir = self._make_vocab_dir(work / "vocab")
        target_dir = work / "etl-source"
        pq_dir = target_dir / "vocab-parquet"

        res1 = self._run_builder(vocab_dir, target_dir, work, gen="gen1")
        self.assertEqual(res1.returncode, 0, res1.stdout + "\n" + res1.stderr)
        db_before = (target_dir / "vocab.duckdb").read_bytes()
        pq_before = {p.name: p.read_bytes() for p in sorted(pq_dir.iterdir())}
        inode_before = pq_dir.stat().st_ino

        pq_dir.chmod(0o000)
        try:
            res2 = self._run_builder(vocab_dir, target_dir, work, gen="gen2")
        finally:
            pq_dir.chmod(0o755)

        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("not readable/writable/searchable", res2.stderr)
        self.assertEqual((target_dir / "vocab.duckdb").read_bytes(), db_before)
        self.assertEqual({p.name: p.read_bytes() for p in sorted(pq_dir.iterdir())}, pq_before)
        self.assertEqual(pq_dir.stat().st_ino, inode_before)

    def test_inaccessible_target_dir_0600_fails_closed_without_mutating_prior_generation(self) -> None:
        work = Path(tempfile.mkdtemp(dir=self.base))
        vocab_dir = self._make_vocab_dir(work / "vocab")
        target_dir = work / "etl-source"
        pq_dir = target_dir / "vocab-parquet"

        res1 = self._run_builder(vocab_dir, target_dir, work, gen="gen1")
        self.assertEqual(res1.returncode, 0, res1.stdout + "\n" + res1.stderr)
        db_before = (target_dir / "vocab.duckdb").read_bytes()
        pq_before = {p.name: p.read_bytes() for p in sorted(pq_dir.iterdir())}
        inode_before = pq_dir.stat().st_ino

        # Remove search (+x) bit on target_dir (mode 0600) so child existence probes would return FALSE.
        target_dir.chmod(0o600)
        try:
            res2 = self._run_builder(vocab_dir, target_dir, work, gen="gen2")
        finally:
            target_dir.chmod(0o755)

        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("not readable/writable/searchable", res2.stderr)
        self.assertEqual((target_dir / "vocab.duckdb").read_bytes(), db_before)
        self.assertEqual({p.name: p.read_bytes() for p in sorted(pq_dir.iterdir())}, pq_before)
        self.assertEqual(pq_dir.stat().st_ino, inode_before)

    def test_chmod_failure_and_failed_new_dir_rollback_preserve_backup(self) -> None:
        # (a) Failed Sys.chmod() must raise an error.
        work_a = Path(tempfile.mkdtemp(dir=self.base))
        vocab_dir_a = self._make_vocab_dir(work_a / "vocab")
        target_dir_a = work_a / "etl-source"
        profile_chmod = work_a / "fail_chmod.R"
        profile_chmod.write_text(
            'unlockBinding("Sys.chmod", baseenv())\n'
            'orig_chmod <- base::Sys.chmod\n'
            'assign("Sys.chmod", function(paths, mode = "0777", use_umask = TRUE) {\n'
            '  if (any(grepl("concept\\\\.parquet$", paths))) return(rep(FALSE, length(paths)))\n'
            '  orig_chmod(paths, mode = mode, use_umask = use_umask)\n'
            '}, envir = baseenv())\n',
            encoding="utf-8",
        )
        res_chmod = self._run_builder(vocab_dir_a, target_dir_a, work_a, gen="gen1", r_profile=profile_chmod)
        self.assertNotEqual(res_chmod.returncode, 0)
        self.assertIn("chmod 0444 failed", res_chmod.stderr)
        self.assertFalse((target_dir_a / "vocab.duckdb").exists())

        # (b) Prior vocab.duckdb exists, vocab-parquet does NOT exist yet; mid-publish rename fails
        #     AND removing newly created vocab-parquet during rollback fails -> rollback must fail
        #     and preserve the complete backup directory with its exact path reported.
        work_b = Path(tempfile.mkdtemp(dir=self.base))
        vocab_dir_b = self._make_vocab_dir(work_b / "vocab")
        target_dir_b = work_b / "etl-source"
        target_dir_b.mkdir(parents=True)
        (target_dir_b / "vocab.duckdb").write_text("DUCKDB-gen1\n", encoding="utf-8")
        (target_dir_b / "vocab.duckdb").chmod(0o444)

        profile_rb_fail = work_b / "fail_new_dir_rollback.R"
        profile_rb_fail.write_text(
            'suppressMessages(trace(base::file.rename, tracer = quote({\n'
            '  if (grepl("vocab-parquet/domain\\\\.parquet$", to) && !grepl("\\\\.rb-pq-", from)) {\n'
            '    stop("simulated rename failure on domain.parquet", call. = FALSE)\n'
            '  }\n'
            '}), print = FALSE))\n'
            'unlockBinding("unlink", baseenv())\n'
            'orig_unlink <- base::unlink\n'
            'assign("unlink", function(x, recursive = FALSE, force = FALSE, expand = TRUE) {\n'
            '  if (any(grepl("etl-source/vocab-parquet$", x))) return(1L)\n'
            '  orig_unlink(x, recursive = recursive, force = force, expand = expand)\n'
            '}, envir = baseenv())\n',
            encoding="utf-8",
        )
        res_rb = self._run_builder(vocab_dir_b, target_dir_b, work_b, gen="gen2", r_profile=profile_rb_fail)
        self.assertNotEqual(res_rb.returncode, 0)
        self.assertIn("rollback failed", res_rb.stderr)
        self.assertIn("complete backup preserved at", res_rb.stderr)
        backups = list(work_b.glob(".etl-assets-backup-*"))
        self.assertEqual(len(backups), 1)
        self.assertIn(str(backups[0]), res_rb.stderr)
        self.assertEqual((backups[0] / "vocab.duckdb").read_text(encoding="utf-8"), "DUCKDB-gen1\n")


if __name__ == "__main__":
    unittest.main()
