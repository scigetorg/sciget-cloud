"""Workshop dbt input tests. A fake dbt sees only what Apptainer --cleanenv allows."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import jinja2

WORKSHOP = Path(__file__).resolve().parents[1] / "examples/omop-vre/workshop"

FAKE_DBT = '''#!{python}
import csv, json, os, sys
from pathlib import Path
Path("dbt-env.json").write_text(json.dumps(dict(os.environ)))
source = os.environ.get("APPTAINERENV_SYNTHEA_CSV")
if not source:
    sys.exit("SYNTHEA_CSV did not reach dbt")
source = os.environ.get("FAKE_WRONG_SOURCE", source)
out = Path("target/compiled/omop_workshop/models")
out.mkdir(parents=True, exist_ok=True)
if not os.environ.get("FAKE_NO_COMPILE"):
    for model, name in (("person", "patients"), ("visit_occurrence", "encounters")):
        (out / (model + ".sql")).write_text("from read_csv('%s/%s.csv', header = true)" % (source, name))
bad = any(r["STOP"] < r["START"] for r in csv.DictReader(open(source + "/encounters.csv")))
bad = bad and not os.environ.get("FAKE_BLIND")
Path("target/run_results.json").write_text(json.dumps({{"results": [
    {{"unique_id": "model.omop_workshop.person", "status": "success"}},
    {{"unique_id": "test.omop_workshop.visit_dates", "status": "fail" if bad else "pass"}}]}}))
sys.exit(1 if bad else 0)
'''


@unittest.skipIf(os.name == "nt", "the workshop runs in a Linux desktop")
class WorkshopTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home"
        self.project = self.home / "workshop"
        shutil.copytree(WORKSHOP, self.project)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        dbt = bin_dir / "dbt"
        dbt.write_text(FAKE_DBT.format(python=sys.executable))
        dbt.chmod(0o755)
        self.shared = self.data(self.root / "etl/synthea-100/csv")
        self.private = self.data(self.home / "my csv")
        self.env = {"HOME": str(self.home), "PATH": f"{bin_dir}:/usr/bin:/bin",
                    "OMOP_ETL_DATA_DIR": str(self.root / "etl")}

    def data(self, path):
        path.mkdir(parents=True)
        (path / "patients.csv").write_text("Id,BIRTHDATE,GENDER\np,1950-01-01,F\n")
        (path / "encounters.csv").write_text(
            "Id,START,STOP,PATIENT,ENCOUNTERCLASS\ne,2020-01-01T01:00:00Z,2020-01-01T02:00:00Z,p,inpatient\n")
        return path

    def run_workshop(self, *args, **env):
        return subprocess.run([sys.executable, "workshop.py", *args], cwd=self.project,
                              env={**self.env, **env}, text=True, capture_output=True)

    def dbt_env(self):
        return json.loads((self.project / "dbt-env.json").read_text())

    def test_override_reaches_the_container_and_beats_a_stale_value(self):
        result = self.run_workshop("dbt", "build", SYNTHEA_CSV=str(self.private),
                                   APPTAINERENV_SYNTHEA_CSV=str(self.shared),
                                   SINGULARITYENV_SYNTHEA_CSV=str(self.shared))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Input confirmed in compiled SQL (person, visit_occurrence): {self.private}", result.stdout)
        env = self.dbt_env()
        self.assertEqual(env["APPTAINERENV_SYNTHEA_CSV"], str(self.private))
        self.assertNotIn("SINGULARITYENV_SYNTHEA_CSV", env)
        self.assertNotIn("APPTAINER_BINDPATH", env)  # $HOME is already bound.

    def test_default_input_is_bound_read_only_once(self):
        spec = f"{self.shared}:{self.shared}:ro"
        self.assertEqual(self.run_workshop("dbt", "build", APPTAINER_BINDPATH="/opt/x").returncode, 0)
        self.assertEqual(self.dbt_env()["APPTAINER_BINDPATH"], f"/opt/x,{spec}")
        parent = f"{self.root / 'etl'}:{self.root / 'etl'}:ro"
        self.assertEqual(self.run_workshop("dbt", "build", APPTAINER_BINDPATH=parent).returncode, 0)
        self.assertEqual(self.dbt_env()["APPTAINER_BINDPATH"], parent)

    def test_wrong_or_unconfirmed_input_fails(self):
        result = self.run_workshop("dbt", "build", SYNTHEA_CSV=str(self.private), FAKE_WRONG_SOURCE=str(self.shared))
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not read", result.stderr)
        # Compiled files from that run must not vouch for this one.
        result = self.run_workshop("dbt", "build", FAKE_NO_COMPILE="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("unconfirmed", result.stderr)

    def test_missing_or_unsafe_input_is_refused(self):
        self.assertIn("Cannot read", self.run_workshop("dbt", "build", SYNTHEA_CSV="/nope").stderr)
        unsafe = self.data(self.home / "a,b")
        self.assertIn("must not contain", self.run_workshop("dbt", "build", SYNTHEA_CSV=str(unsafe)).stderr)

    def test_check_detects_the_defect_and_leaves_inputs_alone(self):
        before = (self.shared / "encounters.csv").read_bytes()
        (self.project / "workshop.duckdb").write_text("mine")
        result = self.run_workshop("check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("OK: bad date: failures ['visit_dates']", result.stdout)
        self.assertEqual((self.shared / "encounters.csv").read_bytes(), before)
        self.assertEqual((self.project / "workshop.duckdb").read_text(), "mine")
        self.assertEqual(list(self.project.glob("override-check-*")), [])

    def test_check_fails_when_the_defect_goes_unnoticed(self):
        result = self.run_workshop("check", FAKE_BLIND="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAILED: bad date", result.stderr)

    def test_check_inverts_dates_even_before_1900(self):
        encounters = self.shared / "encounters.csv"
        encounters.write_text(encounters.read_text().replace("2020-01-01", "1899-04-13"))
        result = self.run_workshop("check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("OK: bad date: failures ['visit_dates']", result.stdout)

    def test_models_have_no_silent_shared_default(self):
        for name in ("person", "visit_occurrence"):
            sql = (WORKSHOP / f"models/{name}.sql").read_text()
            self.assertIn("synthea_csv(", sql)
            self.assertNotIn("/data/omop", sql)

        class _CompilerError(Exception):
            pass

        def render_macro(filename, env):
            class _Exceptions:
                @staticmethod
                def raise_compiler_error(msg):
                    raise _CompilerError(msg)

            jenv = jinja2.Environment()
            jenv.globals["env_var"] = lambda var, default="": env.get(var, default)
            jenv.globals["exceptions"] = _Exceptions()
            src = (WORKSHOP / "macros/synthea_csv.sql").read_text() + "\n{{ synthea_csv(filename) }}"
            return jenv.from_string(src).render(filename=filename).strip()

        with self.assertRaisesRegex(_CompilerError, "SYNTHEA_CSV"):
            render_macro("patients.csv", {})
        self.assertEqual(
            render_macro("patients.csv", {"SYNTHEA_CSV": "/tmp/o'brien"}),
            "/tmp/o''brien/patients.csv",
        )


if __name__ == "__main__":
    unittest.main()
