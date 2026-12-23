"""Cohort deletion tests for the WebAPI results tables in charts/omop.

WebAPI 3.0.2 deletes from three heracles_* tables that its own DDL endpoint no
longer creates, logs the failure and still reports the job as COMPLETED.

The end-to-end test needs Docker and OMOP_DOCKER_TESTS=1. It starts throwaway
containers from the chart's pinned images, generates and deletes cohorts through
the WebAPI REST API, and removes the containers. All rows are fabricated.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
HERACLES = ("heracles_heel_results", "heracles_results", "heracles_results_dist")
PASSWORD = secrets.token_hex(24)
LOGIN = "github:cohort-tester"
# Documented in docs/omop-vre.md. Keep both in step.
DDL_FILTER = ["sed", "-E", "-e", "/heracles_periods/Id", "-e", "s/^CREATE INDEX /CREATE INDEX IF NOT EXISTS /"]


def _render(*args: str) -> dict:
    proc = subprocess.run(
        ["helm", "template", "omop", "charts/omop", "-n", "omop", "--set", "existingSecret=omop-secrets", *args],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all(proc.stdout) if d}


def _init_script(docs: dict) -> str:
    return docs["ConfigMap", "omop-cdm-postgres-init"]["data"]["01-init-cdm.sh"]


@unittest.skipUnless(shutil.which("helm"), "helm binary not available on PATH")
class HeraclesDdlRenderTest(unittest.TestCase):
    def test_tables_follow_the_configured_results_schema(self) -> None:
        script = _init_script(_render("--set", "cdmPostgres.schemas.results=course_results"))
        for table in HERACLES:
            self.assertIn(f"CREATE TABLE IF NOT EXISTS course_results.{table} (", script)
            self.assertNotIn(f" results.{table}", script)

    def test_heracles_ddl_is_additive(self) -> None:
        script = _init_script(_render())
        ddl = script[script.index("SET LOCAL ROLE omop_webapi;"):]
        self.assertNotRegex(ddl, r"(?i)\b(DROP|TRUNCATE|DELETE|UPDATE|INSERT|ALTER|GRANT)\b")
        self.assertEqual(re.findall(r"CREATE (?:TABLE|INDEX) (?!IF NOT EXISTS)", ddl), [])

    def test_docs_use_the_tested_ddl_filter(self) -> None:
        docs = (REPO_ROOT / "docs/omop-vre.md").read_text(encoding="utf-8")
        self.assertIn(f"sed -E -e '{DDL_FILTER[3]}' -e '{DDL_FILTER[5]}'", docs)


@unittest.skipUnless(os.environ.get("OMOP_DOCKER_TESTS") == "1", "set OMOP_DOCKER_TESTS=1 to run containers")
class CohortCleanupEndToEndTest(unittest.TestCase):
    """UPGRADED is a database from before the fix. FRESH is a new deployment."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.docs = _render(
            "--set", "domain=omop.example.org", "--set", "email=ops@example.org",
            "--set", "cdmPostgres.bootstrapJob.enabled=true", "--set", "atlas.sourceRegisterJob.enabled=true",
            "--set", "auth.allowPublicDbAuth=true", "--set", f"auth.adminLogins={{{LOGIN}}}",
            "--set", "ares.indexerJob.enabled=true",
        )
        cls.run_id = f"omop-cohort-{secrets.token_hex(8)}"
        cls.containers: list[str] = []
        cls.dir = tempfile.TemporaryDirectory(prefix="omop-cohort.")
        cls.addClassCleanup(cls.dir.cleanup)
        for name in ("omop-cdm-postgres-init", "omop-webapi-postgres-init"):
            for key, body in cls.docs["ConfigMap", name]["data"].items():
                path = pathlib.Path(cls.dir.name, name, key)
                path.parent.mkdir()
                path.write_bytes(body.encode())
                path.chmod(0o555)
                path.parent.chmod(0o755)
        pathlib.Path(cls.dir.name).chmod(0o755)
        cls._docker("network", "create", cls.run_id)
        cls.addClassCleanup(cls._remove_containers)
        for host in ("omop-cdm-postgres", "fresh-cdm-postgres"):
            cls._start_db(host, "omop-cdm-postgres")
        cls._start_db("omop-webapi-postgres", "omop-webapi-postgres")
        for host in ("omop-cdm-postgres", "fresh-cdm-postgres"):
            cls._load_cdm(host)
        # The state of a database bootstrapped by an earlier chart release.
        cls._sql("omop-cdm-postgres", "DROP TABLE " + ", ".join(f"results.{t}" for t in HERACLES))
        cls._start_webapi()

    # Containers

    @staticmethod
    def _docker(*args: str, stdin: str | None = None) -> str:
        proc = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"docker {args[0]} failed: {proc.stderr[-3000:]}")
        return proc.stdout.strip()

    @classmethod
    def _remove_containers(cls) -> None:
        for name in cls.containers:
            subprocess.run(["docker", "rm", "-fv", name], capture_output=True, check=False)
        subprocess.run(["docker", "network", "rm", cls.run_id], capture_output=True, check=False)

    @classmethod
    def _start(cls, host: str, image: str, env: dict, *options: str) -> None:
        name = f"{cls.run_id}-{host}"
        flags = [x for k, v in env.items() for x in ("-e", f"{k}={v}")]
        container_id = cls._docker("run", "-d", "--name", name, "--network", cls.run_id,
                                   "--network-alias", host, *flags, *options, image)
        cls.containers.append(container_id)

    @staticmethod
    def _wait(check, what: str, seconds: int = 240):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            result = check()
            if result:
                return result
            time.sleep(1)
        raise AssertionError(f"timed out waiting for {what}")

    @staticmethod
    def _env(container: dict) -> dict:
        return {e["name"]: e.get("value", PASSWORD) for e in container["env"]}

    @classmethod
    def _container(cls, kind: str, name: str) -> dict:
        return cls.docs[kind, name]["spec"]["template"]["spec"]["containers"][0]

    @classmethod
    def _start_db(cls, host: str, deployment: str) -> None:
        container = cls._container("Deployment", deployment)
        cls._start(host, container["image"], cls._env(container),
                   "-v", f"{cls.dir.name}/{deployment}-init:/docker-entrypoint-initdb.d:ro")

        def ready() -> bool:
            # TCP: the temporary server that runs the init scripts only has a socket.
            return subprocess.run(
                ["docker", "exec", f"{cls.run_id}-{host}", "pg_isready", "-h", "127.0.0.1"],
                capture_output=True, check=False).returncode == 0
        cls._wait(ready, host)

    @classmethod
    def _job(cls, name: str, **overrides: str) -> None:
        """Run a chart Job's own command, as Kubernetes would."""
        container = cls._container("Job", name)
        env = {**cls._env(container), **overrides}
        flags = [x for k, v in env.items() for x in ("-e", f"{k}={v}")]
        cls._docker("run", "--rm", "--network", cls.run_id, *flags,
                    "-v", f"{cls.dir.name}/omop-cdm-postgres-init:/scripts:ro",
                    "--entrypoint", container["command"][0], container["image"], *container["command"][1:])

    @classmethod
    def _bootstrap(cls) -> None:
        cls._job("omop-cdm-bootstrap-1")

    # Databases

    @classmethod
    def _sql(cls, host: str, sql: str, role: str = "postgres", db: str = "omop_cdm") -> str:
        return cls._docker("exec", "-i", "-e", f"PGPASSWORD={PASSWORD}", f"{cls.run_id}-{host}",
                           "psql", "-X", "-qAt", "-1", "-v", "ON_ERROR_STOP=1",
                           "-h", "127.0.0.1", "-U", role, "-d", db, "-f", "-", stdin=sql)

    @classmethod
    def _load_cdm(cls, host: str) -> None:
        """Twenty people, alternating gender, with the columns that Circe's SQL reads."""
        cls._sql(host, """
            CREATE TABLE cdm.person (person_id bigint, gender_concept_id int, year_of_birth int);
            CREATE TABLE cdm.observation_period (observation_period_id bigint, person_id bigint,
              observation_period_start_date date, observation_period_end_date date, period_type_concept_id int);
            CREATE TABLE vocab.concept (concept_id int, concept_name varchar(255), domain_id varchar(20),
              vocabulary_id varchar(20), concept_class_id varchar(20), standard_concept varchar(1),
              concept_code varchar(50), valid_start_date date, valid_end_date date, invalid_reason varchar(1));
            CREATE TABLE vocab.concept_ancestor (ancestor_concept_id int, descendant_concept_id int,
              min_levels_of_separation int, max_levels_of_separation int);
            CREATE TABLE vocab.concept_relationship (concept_id_1 int, concept_id_2 int, relationship_id varchar(20),
              valid_start_date date, valid_end_date date, invalid_reason varchar(1));
            INSERT INTO cdm.person SELECT i, CASE WHEN i % 2 = 0 THEN 8507 ELSE 8532 END, 1970 FROM generate_series(1, 20) i;
            INSERT INTO cdm.observation_period SELECT i, i, '2010-01-01', '2020-01-01', 0 FROM generate_series(1, 20) i;
            """, role="omop_etl")

    @classmethod
    def _count(cls, host: str, table: str, where: str) -> int:
        return int(cls._sql(host, f"SELECT count(*) FROM results.{table} WHERE {where}"))

    @classmethod
    def _snapshot(cls, host: str) -> dict:
        """Owner, grants, indexes and content of every results table."""
        tables = cls._sql(host, "SELECT tablename FROM pg_tables WHERE schemaname = 'results' ORDER BY 1").split()
        return {t: cls._sql(host, f"""
            SELECT c.oid, c.relfilenode, c.relowner::regrole, c.relacl FROM pg_class c WHERE c.oid = 'results.{t}'::regclass;
            SELECT indexdef FROM pg_indexes WHERE schemaname = 'results' AND tablename = '{t}' ORDER BY 1;
            SELECT count(*), md5(coalesce(string_agg(x::text, '|' ORDER BY x::text), '')) FROM results.{t} x;
            """) for t in tables}

    # WebAPI

    @classmethod
    def _start_webapi(cls) -> None:
        container = cls._container("Deployment", "omop-webapi")
        cls._start("omop-webapi", container["image"], cls._env(container), "-p", "127.0.0.1:0:8080")
        port = cls._docker("port", f"{cls.run_id}-omop-webapi", "8080/tcp").splitlines()[0].rsplit(":", 1)[1]
        cls.base, cls.token = f"http://127.0.0.1:{port}/WebAPI", ""

        def up() -> bool:
            try:
                return bool(cls._api("GET", "/info"))
            except (OSError, urllib.error.URLError):
                return False
        cls._wait(up, "WebAPI")
        cls._sql("omop-webapi-postgres", f"""
            CREATE TABLE webapi.auth_user (login varchar, first_name varchar, middle_name varchar, last_name varchar,
              password_hash varchar, enabled boolean, failed_attempts int, locked_until timestamp);
            INSERT INTO webapi.auth_user VALUES ('{LOGIN}', 'Cohort', NULL, 'Tester', '{{noop}}{PASSWORD}', true, 0, NULL);
            """, role="ohdsi_admin_user", db="webapi")
        form = urllib.parse.urlencode({"login": LOGIN, "password": PASSWORD}).encode()
        with urllib.request.urlopen(f"{cls.base}/user/login/db", data=form, timeout=60) as response:
            cls.token = json.load(response)["jwt"]
        cls._job("omop-webapi-source-register-1", SOURCE_KEY="UPGRADED")
        cls._job("omop-webapi-source-register-1", SOURCE_KEY="FRESH",
                 JDBC_URL="jdbc:postgresql://fresh-cdm-postgres:5432/omop_cdm")
        cls._api("GET", "/source/refresh")
        ddl = cls._api("GET", "/ddl/results?dialect=postgresql&schema=results&vocabSchema=vocab&initConceptHierarchy=false")
        ddl = subprocess.run(DDL_FILTER, input=ddl, capture_output=True, text=True, check=True).stdout
        cls._sql("fresh-cdm-postgres", ddl, role="omop_webapi")
        cls._sql("fresh-cdm-postgres", ddl, role="omop_webapi")  # the documented command can be repeated
        without_heracles = "\n".join(x for x in ddl.splitlines() if "heracles" not in x.lower())
        cls._sql("omop-cdm-postgres", without_heracles, role="omop_webapi")

    @classmethod
    def _api(cls, method: str, path: str, body: dict | None = None):
        request = urllib.request.Request(cls.base + path, method=method,
                                         data=json.dumps(body).encode() if body is not None else None)
        if body is not None:
            request.add_header("Content-Type", "application/json")
        if cls.token:
            request.add_header("Authorization", f"Bearer {cls.token}")
        try:
            response = urllib.request.urlopen(request, timeout=60)
        except urllib.error.HTTPError as error:
            with error:
                raise AssertionError(f"{method} {path}: {error.code} {error.read()[:2000]!r}") from None
        with response:
            text = response.read().decode()
            return json.loads(text) if "json" in response.headers.get("Content-Type", "") else text

    def _generate_cohort(self, name: str, gender: int) -> int:
        rule = {"name": "Gender", "expression": {"Type": "ALL", "CriteriaList": [], "Groups": [],
                "DemographicCriteriaList": [{"Gender": [{"CONCEPT_ID": gender, "CONCEPT_NAME": "gender"}]}]}}
        expression = {
            "ConceptSets": [], "InclusionRules": [rule], "CensoringCriteria": [],
            "PrimaryCriteria": {"CriteriaList": [{"ObservationPeriod": {}}], "PrimaryCriteriaLimit": {"Type": "All"},
                                "ObservationWindow": {"PriorDays": 0, "PostDays": 0}},
            "QualifiedLimit": {"Type": "First"}, "ExpressionLimit": {"Type": "First"},
            "CollapseSettings": {"CollapseType": "ERA", "EraPad": 0}, "CensorWindow": {},
        }
        cohort_id = self._api("POST", "/cohortdefinition", {
            "name": name, "expressionType": "SIMPLE_EXPRESSION", "expression": expression})["id"]
        for source in ("UPGRADED", "FRESH"):
            self._api("GET", f"/cohortdefinition/{cohort_id}/generate/{source}")

        def finished() -> bool:
            info = self._api("GET", f"/cohortdefinition/{cohort_id}/info")
            return len(info) == 2 and all(i["status"] == "COMPLETE" for i in info)
        self._wait(finished, f"generation of {name}", 120)
        for host in ("omop-cdm-postgres", "fresh-cdm-postgres"):
            self.assertEqual(self._count(host, "cohort", f"cohort_definition_id = {cohort_id}"), 10)
        return cohort_id

    def _delete_cohort(self, cohort_id: int) -> str:
        """Delete through the API and return the status of WebAPI's cleanup job."""
        self._api("DELETE", f"/cohortdefinition/{cohort_id}")
        return self._wait(lambda: self._sql("omop-webapi-postgres", f"""
            SELECT e.status FROM webapi.batch_job_execution e
            JOIN webapi.batch_job_instance i USING (job_instance_id)
            JOIN webapi.batch_job_execution_params p USING (job_execution_id)
            WHERE i.job_name = 'cleanupCohort' AND p.parameter_name = 'cohort_definition_id'
              AND p.parameter_value = '{cohort_id}' AND e.end_time IS NOT NULL""", db="webapi"), "cleanup job", 60)

    def _seed_reports(self, host: str, *cohort_ids: int) -> None:
        for i in cohort_ids:
            self._sql(host, f"""
                INSERT INTO results.heracles_heel_results VALUES ({i}, 1, 'note');
                INSERT INTO results.heracles_results (cohort_definition_id, analysis_id, count_value) VALUES ({i}, 1, 5);
                INSERT INTO results.heracles_results_dist (cohort_definition_id, analysis_id, avg_value) VALUES ({i}, 1, 0.5);
                INSERT INTO results.cohort_censor_stats VALUES ({i}, 1);
                INSERT INTO results.ir_analysis_result VALUES (1, {i}, {i}, 0, 1, 1, 1);
                """, role="omop_webapi")

    def test_deletion_after_upgrade_and_on_a_new_deployment(self) -> None:
        old, new = "omop-cdm-postgres", "fresh-cdm-postgres"
        kept = self._generate_cohort("kept", 8507)
        orphaned = self._generate_cohort("orphaned", 8532)

        # Before the upgrade: COMPLETED, yet no row is deleted.
        self.assertEqual(self._delete_cohort(orphaned), "COMPLETED")
        self.assertEqual(self._count(old, "cohort", f"cohort_definition_id = {orphaned}"), 10)
        self.assertEqual(self._count(new, "cohort", f"cohort_definition_id = {orphaned}"), 0)
        self.assertEqual(self._count(new, "cohort", f"cohort_definition_id = {kept}"), 10)

        # The upgrade adds three tables and changes nothing that exists.
        before = self._snapshot(old)
        self._bootstrap()
        after = self._snapshot(old)
        self.assertEqual(set(after) - set(before), set(HERACLES))
        self.assertEqual({t: after[t] for t in before}, before)
        columns = """SELECT table_name, ordinal_position, column_name, data_type, character_maximum_length, column_default
            FROM information_schema.columns WHERE table_schema = 'results' ORDER BY 1, 2;
            SELECT indexdef FROM pg_indexes WHERE schemaname = 'results' ORDER BY 1;
            SELECT relname, relowner::regrole, relacl FROM pg_class WHERE relnamespace = 'results'::regnamespace ORDER BY 1;"""
        self.assertEqual(self._sql(old, columns), self._sql(new, columns))

        # After the upgrade: deletion removes the cohort and leaves the others alone.
        doomed = self._generate_cohort("doomed", 8532)
        for host in (old, new):
            self._seed_reports(host, kept, doomed)
        kept_rows = {(h, t): self._count(h, t, f"cohort_definition_id = {kept}")
                     for h in (old, new) for t in self._cohort_tables(h)}
        doomed_before = {t for t in self._cohort_tables(old) if self._count(old, t, f"cohort_definition_id = {doomed}")}
        self.assertLessEqual({"cohort", "cohort_inclusion", "cohort_inclusion_result", "cohort_inclusion_stats",
                              "cohort_summary_stats", "cohort_censor_stats", *HERACLES}, doomed_before)
        self.assertEqual(self._delete_cohort(doomed), "COMPLETED")
        for host in (old, new):
            for table in self._cohort_tables(host):
                with self.subTest(host=host, table=table):
                    self.assertEqual(self._count(host, table, f"cohort_definition_id = {doomed}"), 0)
                    self.assertEqual(self._count(host, table, f"cohort_definition_id = {kept}"), kept_rows[host, table])
            self.assertEqual(self._count(host, "ir_analysis_result", f"target_id = {doomed}"), 0)
            self.assertEqual(self._count(host, "ir_analysis_result", f"target_id = {kept}"), 1)
        # Earlier orphans are never cleaned up automatically.
        self.assertEqual(self._count(old, "cohort", f"cohort_definition_id = {orphaned}"), 10)

        # A repeated bootstrap keeps populated tables as they are.
        before = self._snapshot(old)
        self._bootstrap()
        self.assertEqual(self._snapshot(old), before)

        # No role gained access.
        roles = "SELECT count(*) FROM pg_roles WHERE rolname LIKE 'omop%' AND (rolsuper OR rolcreaterole OR rolcreatedb)"
        self.assertEqual(self._sql(old, roles), "0")
        for role, statement in (
            ("omop_webapi", "DELETE FROM cdm.person"),
            ("omop_webapi", "CREATE TABLE cdm.nope (i int)"),
            ("omop_reader", "SELECT * FROM results.heracles_results"),
            ("omop_reader", "DELETE FROM results.heracles_results"),
        ):
            with self.subTest(role=role, statement=statement):
                with self.assertRaisesRegex(AssertionError, "permission denied"):
                    self._sql(old, statement, role=role)

    def _cohort_tables(self, host: str) -> list[str]:
        return self._sql(host, """SELECT table_name FROM information_schema.columns
            WHERE table_schema = 'results' AND column_name = 'cohort_definition_id' ORDER BY 1""").split()


if __name__ == "__main__":
    unittest.main()
