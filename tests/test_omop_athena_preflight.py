import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.omop import preflight_athena_upgrade as preflight

REPO_ROOT = Path(__file__).resolve().parents[1]
FINGERPRINT_SH = REPO_ROOT / "charts" / "omop" / "files" / "vocab_fingerprint.sh"


def _write_tsv(path: Path, header: tuple[str, ...], rows: list[list[str]], newline: str = "\n") -> None:
    lines = ["\t".join(header)] + ["\t".join(row) for row in rows]
    path.write_bytes((newline.join(lines) + newline).encode("utf-8"))


def _create_valid_athena_dir(base: Path) -> None:
    _write_tsv(
        base / "VOCABULARY.csv",
        preflight.REQUIRED_ATHENA_SCHEMAS["VOCABULARY.csv"],
        [
            ["None", "OMOP Standardized Vocabularies", "OMOP", "v5.0 2026-01-01", "44819096"],
            ["SNOMED", "SNOMED CT", "http://snomed.org", "2026-01-01", "44819097"],
            ["RxNorm", "RxNorm", "https://nlm.nih.gov", "2026-01-01", "44819104"],
            ["ICD10CM", "ICD-10-CM", "https://cms.gov", "2026", "44819098"],
        ],
    )
    _write_tsv(
        base / "CONCEPT.csv",
        preflight.REQUIRED_ATHENA_SCHEMAS["CONCEPT.csv"],
        [
            ["1112807", "Aspirin", "Drug", "RxNorm", "Ingredient", "S", "1191", "19700101", "20991231", ""],
            ["192671", "Gastrointestinal hemorrhage", "Condition", "SNOMED", "Clinical Finding", "S", "74474003", "19700101", "20991231", ""],
            ["35208414", "Gastrointestinal hemorrhage, unspecified", "Condition", "ICD10CM", "4-char billing code", "", "K92.2", "19700101", "20991231", ""],
        ],
    )
    _write_tsv(
        base / "DOMAIN.csv",
        preflight.REQUIRED_ATHENA_SCHEMAS["DOMAIN.csv"],
        [
            ["Drug", "Drug", "13"],
            ["Condition", "Condition", "19"],
        ],
    )
    _write_tsv(
        base / "CONCEPT_CLASS.csv",
        preflight.REQUIRED_ATHENA_SCHEMAS["CONCEPT_CLASS.csv"],
        [
            ["Ingredient", "Ingredient", "44818998"],
            ["Clinical Finding", "Clinical Finding", "44818999"],
        ],
    )
    _write_tsv(
        base / "RELATIONSHIP.csv",
        preflight.REQUIRED_ATHENA_SCHEMAS["RELATIONSHIP.csv"],
        [
            ["Maps to", "Non-standard to Standard map (OMOP)", "0", "0", "Mapped from", "44818868"],
        ],
    )
    _write_tsv(
        base / "CONCEPT_RELATIONSHIP.csv",
        preflight.REQUIRED_ATHENA_SCHEMAS["CONCEPT_RELATIONSHIP.csv"],
        [
            ["35208414", "192671", "Maps to", "19700101", "20991231", ""],
            ["1112807", "1112807", "Maps to", "19700101", "20991231", "D"],
        ],
    )
    _write_tsv(
        base / "CONCEPT_SYNONYM.csv",
        preflight.REQUIRED_ATHENA_SCHEMAS["CONCEPT_SYNONYM.csv"],
        [
            ["1112807", "acetylsalicylic acid", "4180186"],
        ],
    )
    _write_tsv(
        base / "CONCEPT_ANCESTOR.csv",
        preflight.REQUIRED_ATHENA_SCHEMAS["CONCEPT_ANCESTOR.csv"],
        [
            ["192671", "192671", "0", "0"],
        ],
    )
    _write_tsv(
        base / "DRUG_STRENGTH.csv",
        preflight.REQUIRED_ATHENA_SCHEMAS["DRUG_STRENGTH.csv"],
        [
            ["1112807", "1112807", "81", "8576", "", "", "", "", "", "19700101", "20991231", ""],
        ],
    )


class AthenaPreflightTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.vocab_dir = Path(tmp.name)
        _create_valid_athena_dir(self.vocab_dir)

    def test_fingerprint_matches_vocab_fingerprint_sh_exactly(self):
        def bash_fp(directory: Path) -> str:
            cmd = f'. "{FINGERPRINT_SH}" && vocab_fingerprint "{directory}"'
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", cmd],
                capture_output=True,
                text=True,
                check=True,
            )
            return proc.stdout.strip()

        self.assertEqual(preflight.compute_vocab_fingerprint(self.vocab_dir), bash_fp(self.vocab_dir))

        # Also verify parity when one of the fingerprinted files is missing.
        (self.vocab_dir / "CONCEPT_SYNONYM.csv").unlink()
        self.assertEqual(preflight.compute_vocab_fingerprint(self.vocab_dir), bash_fp(self.vocab_dir))

    def test_valid_directory_passes_structural_and_allowlist_checks(self):
        report = preflight.inspect_athena_dir(
            self.vocab_dir,
            vocabulary_allowlist=["None", "SNOMED", "RxNorm", "ICD10CM"],
            budget=preflight.ChartBudget(reader_connection_limit=55, target_seats=50),
        )
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["structural_warnings"], [])
        self.assertEqual(report["estimates"]["warnings"], [])
        self.assertEqual(report["vocabulary_version"], "v5.0 2026-01-01")
        self.assertEqual(report["summary"]["required_files_present"], 9)
        self.assertEqual(report["summary"]["concepts"], 3)
        self.assertEqual(report["summary"]["standard_concepts"], 2)
        self.assertEqual(report["summary"]["active_maps_to"], 1)

    def test_missing_required_file_and_bad_header_fail_closed(self):
        (self.vocab_dir / "DRUG_STRENGTH.csv").unlink()
        report = preflight.inspect_athena_dir(self.vocab_dir)
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("DRUG_STRENGTH.csv", report["summary"]["missing_required_files"])
        self.assertTrue(any("DRUG_STRENGTH.csv" in e for e in report["errors"]))

        # Comma-delimited file instead of tab-delimited fails header validation.
        (self.vocab_dir / "DRUG_STRENGTH.csv").write_text(
            ",".join(preflight.REQUIRED_ATHENA_SCHEMAS["DRUG_STRENGTH.csv"]) + "\n",
            encoding="utf-8",
        )
        report_csv = preflight.inspect_athena_dir(self.vocab_dir)
        self.assertEqual(report_csv["status"], "FAIL")
        self.assertTrue(any("comma-delimited" in e for e in report_csv["errors"]))

    def test_vocabulary_allowlist_rejects_disallowed_vocabs_including_optional_stcm(self):
        report = preflight.inspect_athena_dir(
            self.vocab_dir,
            vocabulary_allowlist=["None", "SNOMED", "RxNorm"],
        )
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["summary"]["disallowed_vocabularies"], ["ICD10CM"])

        # Disallowed vocab in optional SOURCE_TO_CONCEPT_MAP.csv also fails closed.
        _write_tsv(
            self.vocab_dir / "SOURCE_TO_CONCEPT_MAP.csv",
            preflight.OPTIONAL_ATHENA_SCHEMAS["SOURCE_TO_CONCEPT_MAP.csv"],
            [["X1", "0", "CPT4", "Example", "192671", "SNOMED", "19700101", "20991231", ""]],
        )
        report_stcm = preflight.inspect_athena_dir(
            self.vocab_dir,
            vocabulary_allowlist=["None", "SNOMED", "RxNorm", "ICD10CM"],
        )
        self.assertEqual(report_stcm["status"], "FAIL")
        self.assertEqual(report_stcm["summary"]["disallowed_vocabularies"], ["CPT4"])

    def test_explicit_empty_allowlist_fails_closed(self):
        report_empty_list = preflight.inspect_athena_dir(
            self.vocab_dir,
            vocabulary_allowlist=[],
        )
        self.assertEqual(report_empty_list["status"], "FAIL")
        self.assertTrue(any("contains no vocabulary_id entries" in e for e in report_empty_list["errors"]))

        for cli_args in (
            [str(self.vocab_dir), "--vocabulary-allowlist", ""],
            [str(self.vocab_dir), "--vocabulary-allowlist", " ,  "],
        ):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = preflight.main(cli_args)
            self.assertEqual(code, 1, out.getvalue())
            self.assertIn("contains no vocabulary_id entries", out.getvalue())

        empty_file = self.vocab_dir / "allowlist.txt"
        empty_file.write_text("# comment only\n   \n", encoding="utf-8")
        out_file = io.StringIO()
        with contextlib.redirect_stdout(out_file):
            code_file = preflight.main([str(self.vocab_dir), "--vocabulary-allowlist-file", str(empty_file)])
        self.assertEqual(code_file, 1, out_file.getvalue())

    def test_whitespace_in_tsv_vocabulary_id_is_compared_literally_like_loaders(self):
        _write_tsv(
            self.vocab_dir / "CONCEPT.csv",
            preflight.REQUIRED_ATHENA_SCHEMAS["CONCEPT.csv"],
            [
                ["1112807", "Aspirin", "Drug", "RxNorm", "Ingredient", "S", "1191", "19700101", "20991231", ""],
                ["192671", "Gastrointestinal hemorrhage", "Condition", " SNOMED ", "Clinical Finding", " S ", "74474003", "19700101", "20991231", ""],
            ],
        )
        report = preflight.inspect_athena_dir(
            self.vocab_dir,
            vocabulary_allowlist=["None", "SNOMED", "RxNorm", "ICD10CM"],
        )
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["summary"]["disallowed_vocabularies"], [" SNOMED "])
        # " S " is not literal "S" (matching usagi-index-job.yaml awk $6 == "S").
        self.assertEqual(report["summary"]["standard_concepts"], 1)

    def test_crlf_warning_and_empty_core_table_error(self):
        _write_tsv(
            self.vocab_dir / "DOMAIN.csv",
            preflight.REQUIRED_ATHENA_SCHEMAS["DOMAIN.csv"],
            [["Drug", "Drug", "13"]],
            newline="\r\n",
        )
        report_crlf = preflight.inspect_athena_dir(self.vocab_dir)
        self.assertTrue(any("CRLF" in w for w in report_crlf["structural_warnings"]))

        _write_tsv(
            self.vocab_dir / "CONCEPT.csv",
            preflight.REQUIRED_ATHENA_SCHEMAS["CONCEPT.csv"],
            [],
        )
        report_empty = preflight.inspect_athena_dir(self.vocab_dir)
        self.assertEqual(report_empty["status"], "FAIL")
        self.assertTrue(any("CONCEPT.csv: core Athena table has 0 data rows" in e for e in report_empty["errors"]))

    def test_full_athena_scale_warns_against_all_modest_chart_defaults(self):
        # Typical full-Athena download (~15 GiB TSVs, ~8M concepts, ~6M synonyms).
        est = preflight.estimate_resources(
            raw_tsv_bytes=15 * preflight.GIB,
            concept_bytes=3 * preflight.GIB,
            synonym_bytes=1 * preflight.GIB,
            relationship_bytes=8 * preflight.GIB,
            concept_rows=8_000_000,
            synonym_rows=6_000_000,
            budget=preflight.ChartBudget(),  # exact chart defaults
        )
        warned_settings = {w["setting"] for w in est["warnings"]}
        expected_warnings = {
            "cdmPostgres.persistence.size",
            "cdmPostgres.resources.limits.memory",
            "usagiIndexJob.heap",
            "usagiIndexJob.resources.limits.memory",
            "etlAssetsJob.resources.limits.memory",
            "persistence.trex.size",
            "resources.trex.limits.memory",
            "cdmPostgres.roleLimits.readerConnectionLimit",
        }
        self.assertTrue(expected_warnings <= warned_settings, warned_settings)

        # Verify readerConnectionLimit warning mentions bootstrapJob.revision.
        reader_warn = next(
            w for w in est["warnings"] if w["setting"] == "cdmPostgres.roleLimits.readerConnectionLimit"
        )
        self.assertIn("bootstrapJob.revision", reader_warn["message"])

        # Upgraded cluster budget clears every sizing warning.
        upgraded = preflight.estimate_resources(
            raw_tsv_bytes=15 * preflight.GIB,
            concept_bytes=3 * preflight.GIB,
            synonym_bytes=1 * preflight.GIB,
            relationship_bytes=8 * preflight.GIB,
            concept_rows=8_000_000,
            synonym_rows=6_000_000,
            budget=preflight.ChartBudget(
                cdm_pvc_gib=150,
                cdm_memory_gib=16,
                usagi_heap_gib=16,
                usagi_memory_gib=24,
                etl_memory_gib=24,
                shared_nfs_gib=200,
                trex_pvc_gib=60,
                trex_memory_gib=16,
                reader_connection_limit=55,
                target_seats=50,
            ),
        )
        self.assertEqual(upgraded["warnings"], [])

    def test_cli_json_and_strict_warnings(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            # Default reader_connection_limit=40 < target_seats=50 triggers a sizing warning.
            code = preflight.main([str(self.vocab_dir), "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["status"], "WARN")
        self.assertEqual(
            parsed["vocab_source_sha256"], preflight.compute_vocab_fingerprint(self.vocab_dir)
        )

        out_strict = io.StringIO()
        with contextlib.redirect_stdout(out_strict):
            code_strict = preflight.main([str(self.vocab_dir), "--strict-warnings"])
        self.assertEqual(code_strict, 1)
        self.assertIn("readerConnectionLimit", out_strict.getvalue())


if __name__ == "__main__":
    unittest.main()
