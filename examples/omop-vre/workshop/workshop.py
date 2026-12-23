#!/usr/bin/env python3
"""Run the workshop's dbt project against a known input directory.

    module load dbt/1.12.8
    python3 workshop.py dbt build    # dbt build, with the input path confirmed
    python3 workshop.py check        # prove that a private CSV is really used

SYNTHEA_CSV selects the input directory. The default is the shared Synthea
export. Desktop containers start with a clean environment, so this script also
sets APPTAINERENV_SYNTHEA_CSV, then reads the compiled SQL to confirm the path.
Only the Python standard library is needed.
"""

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
INPUTS = {"person": "patients.csv", "visit_occurrence": "encounters.csv"}
# Commands that compile the models, so the input path can be read back.
COMPILING = {"build", "run", "compile"}


def input_dir(env):
    shared = env.get("OMOP_ETL_DATA_DIR") or "/data/omop/etl-source"
    path = Path(env.get("SYNTHEA_CSV") or f"{shared}/synthea-100/csv").expanduser().resolve()
    # Commas and colons are separators in Apptainer bind paths.
    if re.search(r"[\x00-\x1f\x7f,:'\"]", str(path)):
        raise SystemExit("SYNTHEA_CSV must not contain commas, colons, quotes or control characters")
    for name in INPUTS.values():
        if not os.access(path / name, os.R_OK):
            raise SystemExit(f"Cannot read {path / name}. Check SYNTHEA_CSV.")
    return path


def container_env(env, source):
    env = dict(env)
    env["SYNTHEA_CSV"] = env["APPTAINERENV_SYNTHEA_CSV"] = str(source)
    env.pop("SINGULARITYENV_SYNTHEA_CSV", None)
    # $HOME and the desktop's shared mounts are already bound into containers.
    binds = [b for b in env.get("APPTAINER_BINDPATH", "").split(",") if b]
    visible = [Path(b.split(":")[0]) for b in binds]
    if env.get("HOME"):
        visible.append(Path(env["HOME"]).resolve())
    if not any(source.is_relative_to(p) for p in visible):
        env["APPTAINER_BINDPATH"] = ",".join([*binds, f"{source}:{source}:ro"])
    return env


def run_dbt(args, source, project=PROJECT, env=None):
    """Run dbt and return its exit code, or 1 if the compiled input is wrong."""
    if not shutil.which("dbt"):
        raise SystemExit("dbt is not on PATH. Run: module load dbt/1.12.8")
    if not os.access(project, os.W_OK):
        raise SystemExit(f"{project} is read-only. Copy the workshop into your home folder first.")
    compiled = {m: project / f"target/compiled/omop_workshop/models/{m}.sql" for m in INPUTS}
    for path in compiled.values():  # Old output must not pass for this run's.
        path.unlink(missing_ok=True)
    code = subprocess.run(
        ["dbt", *args, "--profiles-dir", "."], cwd=project,
        env=container_env(os.environ if env is None else env, source),
    ).returncode
    if args[0] not in COMPILING:
        return code
    built = [m for m, path in compiled.items() if path.is_file()]
    for model in built:
        if f"read_csv('{source / INPUTS[model]}'" not in compiled[model].read_text(encoding="utf-8"):
            print(f"ERROR: {model} did not read {source / INPUTS[model]}", file=sys.stderr)
            return 1
    if built:
        print(f"Input confirmed in compiled SQL ({', '.join(built)}): {source}")
    elif code == 0:
        print("ERROR: no compiled model found, so the input is unconfirmed", file=sys.stderr)
        return 1
    return code


def failures(project):
    results = json.loads((project / "target/run_results.json").read_text(encoding="utf-8"))["results"]
    return sorted(r["unique_id"].split(".")[2] for r in results if r["status"] not in {"success", "pass"})


def check(source):
    """Pass with good data, fail with one bad date, then pass again."""
    with tempfile.TemporaryDirectory(prefix="override-check-", dir=PROJECT) as tmp:
        # A separate project copy keeps your own workshop.duckdb untouched.
        project = Path(tmp, "project")
        shutil.copytree(PROJECT, project, ignore=shutil.ignore_patterns(
            "override-check-*", "target", "logs", "*.duckdb*", "*.csv"))
        private = Path(tmp, "csv").resolve()
        private.mkdir()
        for name in INPUTS.values():
            shutil.copyfile(source / name, private / name)

        encounters = private / "encounters.csv"
        good = encounters.read_bytes()
        with encounters.open(newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            rows = list(reader)
        if not rows:
            raise SystemExit("encounters.csv has no rows")
        # Some historical Synthea encounters start before 1900.
        start = date.fromisoformat(rows[0]["START"][:10])
        rows[0]["STOP"] = (start - timedelta(days=1)).isoformat() + "T00:00:00Z"

        for label, expected in (("baseline", []), ("bad date", ["visit_dates"]), ("corrected", [])):
            if expected:
                with encounters.open("w", newline="", encoding="utf-8") as handle:
                    writer = csv.DictWriter(handle, reader.fieldnames)
                    writer.writeheader()
                    writer.writerows(rows)
            else:
                encounters.write_bytes(good)
            (project / "target/run_results.json").unlink(missing_ok=True)
            code = run_dbt(["build"], private, project)
            if not (project / "target/run_results.json").is_file():
                print(f"FAILED: {label}: dbt stopped before running", file=sys.stderr)
                return 1
            found = failures(project)
            if found != expected or bool(code) != bool(expected):
                print(f"FAILED: {label}: expected failures {expected}, got {found} (exit {code})", file=sys.stderr)
                return 1
            print(f"OK: {label}: failures {found}")
    print("Override check passed. dbt reads the private CSVs.")
    return 0


def main(argv):
    if argv[:1] == ["dbt"] and len(argv) > 1 and not argv[1].startswith("-"):
        action = lambda source: run_dbt(argv[1:], source)
    elif argv == ["check"]:
        action = check
    else:
        print(__doc__)
        return 0 if argv in (["-h"], ["--help"]) else 2
    if PROJECT.is_relative_to("/tmp"):
        print("WARNING: /tmp is lost when your server restarts. Work in your home folder.", file=sys.stderr)
    return action(input_dir(os.environ))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
