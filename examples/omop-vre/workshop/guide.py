"""Helpers for "Start here.ipynb". Only the Python standard library is needed.

Each function runs one workshop step and raises WorkshopError if it fails, so
Run All stops there. Only counts are displayed, never rows from the data.
"""

from collections import Counter
import csv
from html import escape
import json
import os
from pathlib import Path
import subprocess

PROJECT = Path(__file__).resolve().parent
SHARED_COPY = "/data/omop/etl-source/workshop-cdm55"
SOURCE = Path("/data/omop/etl-source/synthea-100/csv")
DBT = "dbt/1.12.8"
HADES = "ohdsihades/1.23.0"
STUDY = "study-output/first-aspirin-81mg"
SMALL = 5  # Groups of 1 to 4 people or visits are not shown exactly.

# The columns the dbt models read, and the OMOP fields they become.
FIELDS = {
    "patients.csv": {
        "Id": "person_id", "BIRTHDATE": "year_of_birth", "GENDER": "gender_concept_id"},
    "encounters.csv": {
        "Id": "visit_occurrence_id", "PATIENT": "person_id", "ENCOUNTERCLASS": "visit_concept_id",
        "START": "visit_start_date", "STOP": "visit_end_date"},
}
GENDERS = {"F": 8532, "M": 8507}
VISITS = {"inpatient": 9201, "ambulatory": 9202, "outpatient": 9202, "emergency": 9203}


class WorkshopError(RuntimeError):
    """A step failed. Later steps should not run."""


class Tables:
    """Small tables that Jupyter shows as HTML."""

    def __init__(self, *tables):
        self.tables = tables  # (title, column names, rows)

    def _repr_html_(self):
        parts = []
        for title, columns, rows in self.tables:
            head = "".join(f"<th>{escape(str(c))}</th>" for c in columns)
            body = "".join("<tr>" + "".join(f"<td>{escape(str(v))}</td>" for v in row) + "</tr>" for row in rows)
            parts.append(f"<h4>{escape(title)}</h4><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
        return "".join(parts)

    def __repr__(self):
        return "\n\n".join(
            "\n".join([title, *(" | ".join(map(str, row)) for row in [columns, *rows])])
            for title, columns, rows in self.tables)


def run(command, module=None, only=None):
    """Run a fixed command in a login shell. `only` limits the lines shown."""
    script = command
    if module:
        script = (f'module load {module} || exit 1\n'
                  f'case ":$LOADEDMODULES:" in *":{module}:"*) ;; '
                  f'*) echo "{module} did not load" >&2; exit 1 ;; esac\n{command}')
        print(f"$ module load {module}")
    print(f"$ {command}", flush=True)
    lines = []
    env = {**os.environ, "SYNTHEA_CSV": str(SOURCE)}
    with subprocess.Popen(["bash", "-lc", script], cwd=PROJECT, env=env, umask=0o077,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace") as process:
        for line in process.stdout:
            line = line.rstrip("\n").replace(str(Path.home()), "~")
            lines.append(line)
            if only is None or line.startswith(only):
                print(line, flush=True)
    if process.returncode:
        if only is not None:
            print("\n".join(lines[-40:]))
        raise WorkshopError(f"Stopped: `{command}` failed (exit code {process.returncode}). Read the output above.")


def start():
    """Check that this is a private copy and that the input can be read."""
    home = Path.home().resolve()
    if home == PROJECT or not PROJECT.is_relative_to(home):
        raise WorkshopError(
            "This is not your own copy. Open a terminal, run the lines below, then open "
            "omop-workshop/Start here.ipynb from your home folder.\n\n"
            f"mkdir ~/omop-workshop &&\ncp -r {SHARED_COPY}/. ~/omop-workshop/ &&\nchmod -R u+rwX,go-rwx ~/omop-workshop")
    try:
        PROJECT.chmod(0o700)
    except OSError:
        raise WorkshopError("You do not own this folder. Copy the workshop into your own home folder.") from None
    if not os.access(PROJECT, os.W_OK):
        raise WorkshopError("This folder is read-only. Copy the workshop again, including the chmod line.")
    for name in FIELDS:
        if not os.access(SOURCE / name, os.R_OK):
            raise WorkshopError(f"Cannot read {SOURCE / name}. Ask your instructor to check the shared data.")
    print("Ready. This is your private copy, and the synthetic input files can be read.")


def _hide_small(n):
    return f"under {SMALL}" if 0 < n < SMALL else f"{n:,}"


def _levels(counts, concepts):
    """Known values by name. Anything else is counted together as Other."""
    rows = [(value, _hide_small(counts[value]), concept) for value, concept in concepts.items()]
    other = sum(n for value, n in counts.items() if value not in concepts)
    return [*rows, ("Other", _hide_small(other), "0 (not mapped)")]


def profile():
    """Count what is in the two input files, without showing any row."""
    start()
    files, columns, data = [], [], {}
    for name, fields in FIELDS.items():
        with (SOURCE / name).open(newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            missing = set(fields) - set(reader.fieldnames or [])
            if missing:
                raise WorkshopError(f"{name} has no column named {', '.join(sorted(missing))}.")
            rows = data[name] = [{field: row[field] or "" for field in fields} for row in reader]
        if not rows:
            raise WorkshopError(f"{name} has no rows.")
        files.append((name, f"{len(rows):,}", len(reader.fieldnames)))
        for field, target in fields.items():
            columns.append((name, field, target, sum(not row[field].strip() for row in rows)))
    patients, visits = data["patients.csv"], data["encounters.csv"]
    known = {row["Id"] for row in patients}
    problems = [
        ("Repeated patient identifiers", len(patients) - len(known)),
        ("Repeated visit identifiers", len(visits) - len({row["Id"] for row in visits})),
        ("Visits for an unknown patient", sum(row["PATIENT"] not in known for row in visits)),
        ("Visits that end before they start", sum(row["STOP"][:10] < row["START"][:10] for row in visits)),
    ]
    return Tables(
        ("Files", ["File", "Rows", "Columns"], files),
        ("Columns used, and where they go in OMOP", ["File", "Column", "OMOP field", "Empty values"], columns),
        ("Patients", ["GENDER", "Patients", "OMOP concept"],
         _levels(Counter(row["GENDER"] for row in patients), GENDERS)),
        ("Visits", ["ENCOUNTERCLASS", "Visits", "OMOP concept"],
         _levels(Counter(row["ENCOUNTERCLASS"].lower() for row in visits), VISITS)),
        ("Possible problems", ["Check", "Count"], problems),
    )


def build():
    """Build the two OMOP tables once. After that, only test them."""
    start()
    results = PROJECT / "target/run_results.json"
    results.unlink(missing_ok=True)
    if (PROJECT / "workshop.duckdb").exists():
        print("workshop.duckdb already exists, so it is tested again and not rebuilt.\n"
              "To rebuild it, rename or delete workshop.duckdb and run this cell again.")
        run("python3 workshop.py dbt test", DBT)
    else:
        run("python3 workshop.py dbt build", DBT)
    if not results.is_file():
        raise WorkshopError("dbt did not record any results.")
    rows = []
    for result in json.loads(results.read_text(encoding="utf-8"))["results"]:
        kind, _, name = result["unique_id"].split(".")[:3]
        rows.append((kind, name, result["status"]))
    if not any(kind == "test" for kind, _, _ in rows) or any(status not in {"success", "pass"} for _, _, status in rows):
        raise WorkshopError("Not every dbt check passed.")
    return Tables(("dbt results", ["Type", "Name", "Result"], rows))


def bad_date():
    """Show that the visit_dates test catches a bad date, in a temporary copy."""
    start()
    print("This builds three times: good data, one bad date, then good data again.")
    run("python3 workshop.py check", DBT, only=("OK:", "FAILED:", "Override check passed"))


def private_cdm():
    """Create the private GiBleed database, or reuse it, and count aspirin users."""
    start()
    run("Rscript private_cdm.R", HADES)


def study():
    """Run the study once, check its results, then show them."""
    start()
    folder = PROJECT / STUDY
    if os.path.lexists(folder):
        print(f"{STUDY} already exists, so the study is not run again. Its results are checked instead.\n"
              "To run it again, rename that folder and run this cell again.")
    else:
        run("Rscript study/run_study.R", HADES)
    run(f"python3 study/check_bundle.py {STUDY}")

    tables = []
    for title, name in (("Who is included", "attrition"), ("Who they are", "characteristics"),
                        ("Another aspirin record during follow-up", "repeat_records")):
        with (folder / f"{name}.csv").open(newline="", encoding="utf-8") as handle:
            columns, *rows = csv.reader(handle)
        tables.append((title, columns, rows))
    return Tables(*tables)
