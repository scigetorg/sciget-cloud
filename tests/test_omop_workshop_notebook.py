"""Run every cell of the workshop notebook in a login shell with fake dbt and R.

workshop.py and study/check_bundle.py are the real ones.
"""
import ast
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

WORKSHOP = Path(__file__).resolve().parents[1] / "examples/omop-vre/workshop"
NOTEBOOK = "Start here.ipynb"

# A login shell reads this, as it reads the desktop's module setup.
PROFILE = '''module() {{
  [ "$1" = load ] || return 1
  [ -z "$FAKE_NO_MODULE" ] || {{ echo "module not found" >&2; return 1; }}
  [ -z "$FAKE_SILENT_MODULE" ] || return 0
  export LOADEDMODULES="$2" PATH="{bin}/${{2%%/*}}:/usr/bin:/bin"
}}
'''

FAKE_DBT = '''#!{python}
import csv, json, os, sys
from pathlib import Path
with open(os.environ["CALLS"], "a") as log:
    log.write("dbt " + sys.argv[1] + (" (check)" if "override-check" in os.getcwd() else "") + "\\n")
if os.environ.get("FAKE_DBT_FAILS"):
    sys.exit("dbt broke")
source = os.environ["APPTAINERENV_SYNTHEA_CSV"]
if sys.argv[1] == "build":
    out = Path("target/compiled/omop_workshop/models")
    out.mkdir(parents=True, exist_ok=True)
    for model, name in (("person", "patients"), ("visit_occurrence", "encounters")):
        (out / (model + ".sql")).write_text("from read_csv('%s/%s.csv')" % (source, name))
    Path("workshop.duckdb").write_text("built by " + str(os.getpid()))
Path("target").mkdir(exist_ok=True)
bad = any(r["STOP"] < r["START"] for r in csv.DictReader(open(source + "/encounters.csv")))
bad = bad and not os.environ.get("FAKE_BLIND")
Path("target/run_results.json").write_text(json.dumps({{"results": [
    {{"unique_id": "model.omop_workshop.person", "status": "success"}},
    {{"unique_id": "test.omop_workshop.visit_dates", "status": "fail" if bad else "pass"}}]}}))
sys.exit(1 if bad else 0)
'''

FAKE_RSCRIPT = '''#!{python}
import os, shutil, sys
from pathlib import Path
with open(os.environ["CALLS"], "a") as log:
    log.write("Rscript " + sys.argv[1] + "\\n")
if os.environ.get("FAKE_R_FAILS") == sys.argv[1]:
    sys.exit("R broke")
if sys.argv[1] == "private_cdm.R":
    Path("private-gibleed.duckdb").touch()
else:
    shutil.copytree({bundle!r}, "study-output/first-aspirin-81mg")
'''

# Run the cells in order, as Run All does, and show the last value of each cell.
DRIVER = '''import ast, json, sys
from pathlib import Path
sys.path.insert(0, "")
import guide
guide.SOURCE = Path(sys.argv[1])
scope = {"__name__": "__main__"}
for cell in json.loads(Path("Start here.ipynb").read_text(encoding="utf-8"))["cells"]:
    if cell["cell_type"] != "code":
        continue
    print("CELL", cell["id"], flush=True)
    tree = ast.parse("".join(cell["source"]))
    last = tree.body.pop()
    exec(compile(tree, cell["id"], "exec"), scope)
    value = eval(compile(ast.Expression(last.value), cell["id"], "eval"), scope)
    if value is not None:
        print(value._repr_html_())
        print(repr(value))
print("ALL CELLS FINISHED")
'''


def write_bundle(folder):
    """Write the bundle that a successful reference study would publish."""
    shutil.copytree(WORKSHOP / "study/reference", folder)
    for name in ("definition.json", "cohort.sql"):
        shutil.copy(WORKSHOP / "study" / name, folder)
    (folder / "checks.csv").write_text("check,observed,expected\nexample,1,1\n")
    (folder / "environment.csv").write_text("component,version\nR,4\n")
    (folder / "report.html").write_text("<p>Report</p>")
    rows = [(p.name, hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(folder.iterdir())]
    with (folder / "manifest.csv").open("w", newline="") as handle:
        csv.writer(handle).writerows([("file", "sha256"), *rows])


class NotebookFileTests(unittest.TestCase):
    def test_is_clean_plain_python(self):
        notebook = json.loads((WORKSHOP / NOTEBOOK).read_text(encoding="utf-8"))
        self.assertEqual("python3", notebook["metadata"]["kernelspec"]["name"])
        ids = [cell["id"] for cell in notebook["cells"]]
        self.assertEqual(len(ids), len(set(ids)))
        for cell in notebook["cells"]:
            if cell["cell_type"] == "code":
                self.assertEqual([], cell["outputs"])
                self.assertIsNone(cell["execution_count"])
                ast.parse("".join(cell["source"]))  # Magics would not parse.

    def test_guide_needs_only_the_standard_library(self):
        tree = ast.parse((WORKSHOP / "guide.py").read_text(encoding="utf-8"))
        names = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        names |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertLessEqual({name.split(".")[0] for name in names}, sys.stdlib_module_names)


@unittest.skipIf(os.name == "nt", "the workshop runs in a Linux desktop")
class RunAllTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home"
        self.project = self.home / "omop-workshop"
        shutil.copytree(WORKSHOP, self.project, ignore=shutil.ignore_patterns("__pycache__", "study-output", "*.duckdb*"))
        self.bundle = self.root / "bundle"
        write_bundle(self.bundle)
        for tool, name, text in (("dbt", "dbt", FAKE_DBT), ("ohdsihades", "Rscript", FAKE_RSCRIPT)):
            path = self.root / "bin" / tool / name
            path.parent.mkdir(parents=True)
            path.write_text(text.format(python=sys.executable, bundle=str(self.bundle)))
            path.chmod(0o755)
        (self.home / ".bash_profile").write_text(PROFILE.format(bin=self.root / "bin"))
        self.source = self.root / "csv"
        self.source.mkdir()
        (self.source / "patients.csv").write_text(
            "Id,BIRTHDATE,GENDER,LAST\n" + "".join(f"secret-p{i},1950-01-0{i},F,Secretname\n" for i in range(1, 7))
            + "secret-p7,1950-01-07,M,Secretname\n")
        (self.source / "encounters.csv").write_text(
            "Id,START,STOP,PATIENT,ENCOUNTERCLASS\n" + "".join(
                f"secret-e{i},2020-01-01T01:00:00Z,2020-01-01T02:00:00Z,secret-p1,wellness\n" for i in range(6)))
        self.calls = self.root / "calls"

    def run_all(self, project=None, **env):
        self.calls.write_text("")
        result = subprocess.run(
            [sys.executable, "-c", DRIVER, str(self.source)], cwd=project or self.project,
            env={"HOME": str(self.home), "PATH": "/usr/bin:/bin", "CALLS": str(self.calls), **env},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
        return result.returncode, result.stdout, self.calls.read_text().splitlines()

    def assert_stops_at(self, cell, message, **env):
        code, output, calls = self.run_all(**env)
        self.assertNotEqual(0, code, output)
        self.assertIn(message, output)
        self.assertIn("WorkshopError", output)
        self.assertEqual(cell, [line[5:] for line in output.splitlines() if line.startswith("CELL ")][-1])
        return output, calls

    def test_run_all_then_run_all_again(self):
        before = {p.name: p.read_bytes() for p in self.source.iterdir()}
        code, output, calls = self.run_all()
        self.assertEqual(0, code, output)
        self.assertIn("ALL CELLS FINISHED", output)
        self.assertEqual(["dbt build"] + ["dbt build (check)"] * 3
                         + ["Rscript private_cdm.R", "Rscript study/run_study.R"], calls)
        self.assertIn("Override check passed", output)
        self.assertIn("results match the reference", output)
        self.assertIn("<td>F</td><td>6</td><td>8532</td>", output)
        self.assertIn("<td>M</td><td>under 5</td><td>8507</td>", output)
        self.assertIn("<td>Other</td><td>6</td><td>0 (not mapped)</td>", output)
        self.assertNotIn("secret", output.lower())
        self.assertNotIn(str(self.home), output)
        self.assertEqual(0o700, self.project.stat().st_mode & 0o777)

        study = self.project / "study-output/first-aspirin-81mg"
        kept = [self.project / "workshop.duckdb", study / "report.html", study / "manifest.csv"]
        first = [(p.read_bytes(), p.stat().st_mtime_ns) for p in kept]
        code, output, calls = self.run_all()
        self.assertEqual(0, code, output)
        self.assertEqual(["dbt test"] + ["dbt build (check)"] * 3 + ["Rscript private_cdm.R"], calls)
        self.assertEqual(first, [(p.read_bytes(), p.stat().st_mtime_ns) for p in kept])
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.source.iterdir()})

    def test_refuses_to_run_outside_home(self):
        shared = self.root / "shared"
        shutil.move(self.project, shared)
        mode = shared.stat().st_mode
        code, output, calls = self.run_all(project=shared)
        self.assertNotEqual(0, code)
        self.assertIn("This is not your own copy", output)
        self.assertEqual([], calls)
        self.assertEqual(mode, shared.stat().st_mode)

    def test_module_failure_stops(self):
        for name in ("FAKE_NO_MODULE", "FAKE_SILENT_MODULE"):
            with self.subTest(name):
                _, calls = self.assert_stops_at("build", "failed (exit code 1)", **{name: "1"})
                self.assertEqual([], calls)

    def test_missing_column_stops_without_showing_rows(self):
        (self.source / "encounters.csv").write_text("Id,START,PATIENT,ENCOUNTERCLASS\nsecret-e1,x,secret-p1,y\n")
        output, calls = self.assert_stops_at("profile", "no column named STOP")
        self.assertNotIn("secret", output)
        self.assertEqual([], calls)

    def test_tool_failures_stop_at_their_cell(self):
        cases = (
            ("dbt", "build", "dbt broke", {"FAKE_DBT_FAILS": "1"}),
            ("bad-date", "bad-date", "FAILED: bad date", {"FAKE_BLIND": "1"}),
            ("private_cdm.R", "cdm", "R broke", {"FAKE_R_FAILS": "private_cdm.R"}),
            ("study/run_study.R", "study", "R broke", {"FAKE_R_FAILS": "study/run_study.R"}),
        )
        for label, cell, message, env in cases:
            with self.subTest(label):
                self.assert_stops_at(cell, message, **env)
        self.assertFalse((self.project / "study-output").exists())

    def test_changed_results_stop_and_are_kept(self):
        study = self.project / "study-output/first-aspirin-81mg"
        shutil.copytree(self.bundle, study)
        (study / "report.html").write_text("changed")
        output, calls = self.assert_stops_at("study", "report.html changed after it was published")
        self.assertNotIn("Rscript study/run_study.R", calls)
        self.assertNotIn("Who is included", output)
        self.assertEqual("changed", (study / "report.html").read_text())


if __name__ == "__main__":
    unittest.main()
