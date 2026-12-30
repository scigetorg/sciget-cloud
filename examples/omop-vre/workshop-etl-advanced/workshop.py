#!/usr/bin/env python3
"""Run the offline advanced OMOP CDM v5.5 dbt ETL project with verified inputs.

    module load dbt/1.12.8
    python3 workshop.py dbt build     # build 6 CDM v5.5 tables + dqdbt-style tests
    python3 workshop.py check         # automated pass / deliberate-fail / pass check

Environment variables:
    SYNTHEA_CSV         Directory with patients.csv, encounters.csv, conditions.csv,
                        and medications.csv (default: $OMOP_ETL_DATA_DIR/synthea-100/csv).
    OMOP_VOCAB_DUCKDB   Read-only Athena vocabulary DuckDB built by etlAssetsJob
                        (default: $OMOP_ETL_DATA_DIR/vocab.duckdb).
    OMOP_TARGET_DUCKDB  Private writable DuckDB output path
                        (default: workshop_etl_advanced.duckdb in project dir).

Desktop containers start with Apptainer --cleanenv, so this wrapper forwards
SYNTHEA_CSV, OMOP_VOCAB_DUCKDB, and OMOP_TARGET_DUCKDB via APPTAINERENV_*,
binds external input paths read-only when needed, and verifies the compiled SQL.
Only the Python standard library is required.
"""

from __future__ import annotations

import csv
from datetime import date, timedelta
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

PROJECT = Path(__file__).resolve().parent
INPUTS = {
    "stg_patients": "patients.csv",
    "stg_encounters": "encounters.csv",
    "stg_conditions": "conditions.csv",
    "stg_medications": "medications.csv",
}
COMPILING = {"build", "run", "compile"}
UNSAFE_PATH_RE = re.compile(r"[\x00-\x1f\x7f,:'\"]")


def _validate_path(label: str, path: Path) -> Path:
    if UNSAFE_PATH_RE.search(str(path)):
        raise SystemExit(
            f"{label} must not contain commas, colons, quotes or control characters"
        )
    return path


def resolve_inputs(env: dict[str, str]) -> tuple[Path, Path, str]:
    shared = env.get("OMOP_ETL_DATA_DIR") or "/data/omop/etl-source"
    csv_dir = _validate_path(
        "SYNTHEA_CSV",
        Path(env.get("SYNTHEA_CSV") or f"{shared}/synthea-100/csv").expanduser().resolve(),
    )
    vocab_db = _validate_path(
        "OMOP_VOCAB_DUCKDB",
        Path(env.get("OMOP_VOCAB_DUCKDB") or f"{shared}/vocab.duckdb").expanduser().resolve(),
    )
    target_raw = env.get("OMOP_TARGET_DUCKDB") or "workshop_etl_advanced.duckdb"
    if UNSAFE_PATH_RE.search(target_raw):
        raise SystemExit(
            "OMOP_TARGET_DUCKDB must not contain commas, colons, quotes or control characters"
        )
    for name in INPUTS.values():
        if not os.access(csv_dir / name, os.R_OK):
            raise SystemExit(f"Cannot read {csv_dir / name}. Check SYNTHEA_CSV.")
    if not os.access(vocab_db, os.R_OK):
        raise SystemExit(
            f"Cannot read {vocab_db}. Check OMOP_VOCAB_DUCKDB (built by etlAssetsJob)."
        )
    target_resolved = (
        Path(target_raw).expanduser().resolve()
        if Path(target_raw).is_absolute()
        else (PROJECT / target_raw).resolve()
    )
    if target_resolved == vocab_db:
        raise SystemExit("OMOP_TARGET_DUCKDB must be a private writable file, not OMOP_VOCAB_DUCKDB.")
    return csv_dir, vocab_db, target_raw


def _append_ro_bind(env: dict[str, str], host_path: Path) -> None:
    binds = [b for b in env.get("APPTAINER_BINDPATH", "").split(",") if b]
    visible = [Path(b.split(":")[0]) for b in binds]
    if env.get("HOME"):
        visible.append(Path(env["HOME"]).resolve())
    if not any(host_path.is_relative_to(p) for p in visible):
        binds.append(f"{host_path}:{host_path}:ro")
        env["APPTAINER_BINDPATH"] = ",".join(binds)


def container_env(
    env: dict[str, str],
    csv_dir: Path,
    vocab_db: Path,
    target_db: str,
) -> dict[str, str]:
    out = dict(env)
    for key, val in (
        ("SYNTHEA_CSV", str(csv_dir)),
        ("OMOP_VOCAB_DUCKDB", str(vocab_db)),
        ("OMOP_TARGET_DUCKDB", target_db),
        ("DBT_SEND_ANONYMOUS_USAGE_STATS", "false"),
    ):
        out[key] = out[f"APPTAINERENV_{key}"] = val
        out.pop(f"SINGULARITYENV_{key}", None)
    _append_ro_bind(out, csv_dir)
    _append_ro_bind(out, vocab_db.parent)
    return out


def run_dbt(
    args: list[str],
    csv_dir: Path,
    vocab_db: Path,
    target_db: str,
    project: Path = PROJECT,
    env: dict[str, str] | None = None,
) -> int:
    """Run dbt offline and confirm the compiled staging SQL used csv_dir."""
    if not shutil.which("dbt"):
        raise SystemExit("dbt is not on PATH. Run: module load dbt/1.12.8")
    if not os.access(project, os.W_OK):
        raise SystemExit(
            f"{project} is read-only. Copy workshop-etl-advanced into your home folder first."
        )
    compiled = {
        m: project / f"target/compiled/omop_etl_advanced/models/staging/{m}.sql"
        for m in INPUTS
    }
    for path in compiled.values():
        path.unlink(missing_ok=True)
    code = subprocess.run(
        ["dbt", *args, "--profiles-dir", "."],
        cwd=project,
        env=container_env(dict(os.environ) if env is None else env, csv_dir, vocab_db, target_db),
    ).returncode
    if args[0] not in COMPILING:
        return code
    built = [m for m, path in compiled.items() if path.is_file()]
    for model in built:
        expected = f"read_csv('{csv_dir / INPUTS[model]}'"
        if expected not in compiled[model].read_text(encoding="utf-8"):
            print(f"ERROR: {model} did not read {csv_dir / INPUTS[model]}", file=sys.stderr)
            return 1
    if built:
        print(f"Input confirmed in compiled SQL ({', '.join(built)}): {csv_dir}")
        print(f"Attached read-only vocabulary DuckDB: {vocab_db}")
    elif code == 0:
        print("ERROR: no compiled staging model found, so the input is unconfirmed", file=sys.stderr)
        return 1
    return code


def test_outcomes(project: Path) -> tuple[list[str], list[str]]:
    """Return (failures, warnings) from dbt target/run_results.json."""
    results = json.loads((project / "target/run_results.json").read_text(encoding="utf-8"))["results"]
    failed = sorted(
        r["unique_id"].split(".")[2]
        for r in results
        if r["status"] not in {"success", "pass", "warn"}
    )
    warned = sorted(
        r["unique_id"].split(".")[2]
        for r in results
        if r["status"] == "warn"
    )
    return failed, warned


def check(csv_dir: Path, vocab_db: Path, _target_db: str) -> int:
    """Pass baseline, fail on inverted encounter & condition dates, then pass again."""
    with tempfile.TemporaryDirectory(prefix="override-check-", dir=PROJECT) as tmp:
        project = Path(tmp, "project")
        shutil.copytree(
            PROJECT,
            project,
            ignore=shutil.ignore_patterns(
                "override-check-*", "target", "logs", "*.duckdb*", "*.csv"
            ),
        )
        private = Path(tmp, "csv").resolve()
        private.mkdir()
        for name in INPUTS.values():
            shutil.copyfile(csv_dir / name, private / name)

        encounters = private / "encounters.csv"
        conditions = private / "conditions.csv"
        good_enc = encounters.read_bytes()
        good_cond = conditions.read_bytes()

        with encounters.open(newline="", encoding="utf-8-sig") as fh:
            enc_reader = csv.DictReader(fh)
            enc_fields = list(enc_reader.fieldnames or [])
            enc_rows = list(enc_reader)
        if not enc_rows:
            raise SystemExit("encounters.csv has no rows")
        bad_enc_rows = [dict(r) for r in enc_rows]
        enc_start = date.fromisoformat(bad_enc_rows[0]["START"][:10])
        bad_enc_rows[0]["STOP"] = (enc_start - timedelta(days=1)).isoformat() + "T00:00:00Z"

        with conditions.open(newline="", encoding="utf-8-sig") as fh:
            cond_reader = csv.DictReader(fh)
            cond_fields = list(cond_reader.fieldnames or [])
            cond_rows = list(cond_reader)
        if not cond_rows:
            raise SystemExit("conditions.csv has no rows")
        bad_cond_rows = [dict(r) for r in cond_rows]
        cond_start = date.fromisoformat(bad_cond_rows[0]["START"][:10])
        bad_cond_rows[0]["STOP"] = (cond_start - timedelta(days=1)).isoformat()

        steps = (
            ("baseline", "clean", []),
            ("bad encounter date", "bad_enc", ["visit_dates"]),
            ("bad condition date", "bad_cond", ["condition_dates"]),
            ("corrected", "clean", []),
        )
        for label, mode, expected in steps:
            if mode == "bad_enc":
                with encounters.open("w", newline="", encoding="utf-8") as fh:
                    w = csv.DictWriter(fh, enc_fields, lineterminator="\n")
                    w.writeheader()
                    w.writerows(bad_enc_rows)
                conditions.write_bytes(good_cond)
            elif mode == "bad_cond":
                encounters.write_bytes(good_enc)
                with conditions.open("w", newline="", encoding="utf-8") as fh:
                    w = csv.DictWriter(fh, cond_fields, lineterminator="\n")
                    w.writeheader()
                    w.writerows(bad_cond_rows)
            else:
                encounters.write_bytes(good_enc)
                conditions.write_bytes(good_cond)

            (project / "target/run_results.json").unlink(missing_ok=True)
            code = run_dbt(
                ["build"],
                private,
                vocab_db,
                "check_etl_advanced.duckdb",
                project=project,
            )
            if not (project / "target/run_results.json").is_file():
                print(f"FAILED: {label}: dbt stopped before running", file=sys.stderr)
                return 1
            failed, warned = test_outcomes(project)
            if failed != expected or bool(code) != bool(expected):
                print(
                    f"FAILED: {label}: expected failures {expected}, got {failed} (exit {code})",
                    file=sys.stderr,
                )
                return 1
            print(f"OK: {label}: failures={failed}, warnings={len(warned)}")

    print("Advanced ETL check passed. Private CSVs, read-only vocab.duckdb, and quality gates verified.")
    return 0


def main(argv: list[str]) -> int:
    if argv[:1] == ["dbt"] and len(argv) > 1 and not argv[1].startswith("-"):
        action = lambda c, v, t: run_dbt(argv[1:], c, v, t)
    elif argv == ["check"]:
        action = check
    else:
        print(__doc__)
        return 0 if argv in (["-h"], ["--help"]) else 2
    if PROJECT.is_relative_to("/tmp"):
        print(
            "WARNING: /tmp is lost when your server restarts. Work in your home folder.",
            file=sys.stderr,
        )
    csv_dir, vocab_db, target_db = resolve_inputs(dict(os.environ))
    return action(csv_dir, vocab_db, target_db)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
