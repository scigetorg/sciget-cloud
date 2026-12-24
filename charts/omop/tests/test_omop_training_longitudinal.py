"""Tests for scripts/omop/training_longitudinal.sql and its checker.

Needs psql on PATH and OMOP_TEST_DATABASE_URL set to a disposable PostgreSQL
database, connecting as a superuser. Creates and drops the schemas itest_long*
and the roles itest_long_etl and itest_long_reader. All rows are fabricated.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
DB_URL = os.environ.get("OMOP_TEST_DATABASE_URL", "")
ETL, READER = "itest_long_etl", "itest_long_reader"
SRC, VOCAB, DST = "itest_long_cdm", "itest_long_vocab", "itest_long"
BUILD = "scripts/omop/training_longitudinal.sql"
CHECK = "scripts/omop/check_training_longitudinal.sql"
EXERCISES = "scripts/omop/training_longitudinal_exercises.sql"

# table: stem, start column, end column
EVENTS = {
    "condition_occurrence": ("condition", "condition_start_date", "condition_end_date"),
    "drug_exposure": ("drug", "drug_exposure_start_date", "drug_exposure_end_date"),
    "procedure_occurrence": ("procedure", "procedure_date", None),
    "measurement": ("measurement", "measurement_date", None),
    "observation": ("observation", "observation_date", None),
    "device_exposure": ("device", "device_exposure_start_date", "device_exposure_end_date"),
}


def fixture_sql() -> str:
    ddl = [
        f"CREATE SCHEMA {SRC}; CREATE SCHEMA {VOCAB}; SET search_path = {SRC}",
        "CREATE TABLE person (person_id int, gender_concept_id int, year_of_birth int, month_of_birth int,"
        " day_of_birth int, race_concept_id int, ethnicity_concept_id int)",
        "CREATE TABLE observation_period (observation_period_id int, person_id int, observation_period_start_date date,"
        " observation_period_end_date date, period_type_concept_id int)",
        "CREATE TABLE visit_occurrence (visit_occurrence_id int, person_id int, visit_concept_id int,"
        " visit_start_date date, visit_end_date date, visit_type_concept_id int, visit_source_concept_id int,"
        " preceding_visit_occurrence_id int)",
        "CREATE TABLE sciget_vre_metadata (key text PRIMARY KEY, value text NOT NULL)",
        f"CREATE TABLE {VOCAB}.concept (concept_id int, domain_id text, standard_concept text, invalid_reason text)",
        f"CREATE TABLE {VOCAB}.concept_relationship (concept_id_1 int, concept_id_2 int, relationship_id text,"
        " invalid_reason text)",
        f"CREATE TABLE {VOCAB}.concept_ancestor (ancestor_concept_id int, descendant_concept_id int)",
    ]
    for table, (stem, start, end) in EVENTS.items():
        ddl.append(
            f"CREATE TABLE {table} ({table}_id int, person_id int, {stem}_concept_id int, {start} date,"
            + (f" {end} date," if end else "")
            + f" {stem}_type_concept_id int, {stem}_source_concept_id int, visit_occurrence_id int, quantity float,"
            " days_supply int, route_concept_id int, value_as_number float, value_as_concept_id int, unit_concept_id int)")
    ddl += [
        # 8 and 9 are deliberately non-standard and invalid. 99 is absent.
        f"INSERT INTO {VOCAB}.concept VALUES (1,'Visit','S',NULL),(2,'Condition','S',NULL),(3,'Drug','S',NULL),"
        "(4,'Procedure','S',NULL),(8,'Condition',NULL,NULL),(9,'Condition','S','D')",
        # Person 3 has only a reversed period, person 4 one that starts before birth.
        "INSERT INTO person VALUES (1,1,1980,1,1,0,0),(2,1,1990,1,1,0,0),(3,1,1970,1,1,0,0),(4,1,2000,1,1,0,0)",
        "INSERT INTO observation_period VALUES (11,1,'2020-01-01','2020-12-31',1),(12,2,'2020-01-01','2020-12-31',1),"
        "(13,3,'2020-12-31','2020-01-01',1),(14,4,'1999-01-01','2020-01-01',1),(15,77,'2020-01-01','2020-12-31',1)",
        # 23 is outside person 1's period and 24 is reversed, so both are excluded.
        "INSERT INTO visit_occurrence VALUES (21,1,1,'2020-02-01','2020-02-03',1,0,999),"
        "(22,2,1,'2020-03-01','2020-03-01',1,0,21),(23,1,1,'2021-02-01','2021-02-02',1,0,21),"
        "(24,1,1,'2020-05-05','2020-05-01',1,0,NULL),(25,1,1,'2020-04-01','2020-04-01',1,0,21)",
        "INSERT INTO condition_occurrence (condition_occurrence_id, person_id, condition_concept_id,"
        " condition_start_date, condition_end_date, condition_type_concept_id, visit_occurrence_id) VALUES"
        " (1,1,2,'2020-02-02',NULL,99,21),"          # linked, open ended
        " (2,1,2,'2020-02-02','2020-02-03',99,777),"  # visit was never supplied
        " (3,1,2,'2020-02-02','2020-02-03',99,NULL)," # no key, though visit 21 covers the date
        " (4,1,2,'2020-03-01','2020-03-02',99,22),"   # visit of person 2
        " (5,1,2,'2020-01-31','2021-03-01',99,21),"   # day before the visit, ends after the period
        " (6,1,2,'2020-05-02','2020-05-03',99,24),"   # visit itself excluded
        " (7,1,2,'2019-12-31',NULL,99,NULL),"         # before the period
        " (8,1,2,'2020-06-02','2020-06-01',99,NULL)," # reversed
        " (9,77,2,'2020-02-02',NULL,99,NULL),"        # nobody
        " (10,3,2,'2020-02-02',NULL,99,NULL),"        # person without a usable period
        " (11,1,0,'2020-02-02',NULL,99,NULL),(12,1,99,'2020-02-02',NULL,99,NULL),"
        " (13,1,8,'2020-02-02',NULL,99,NULL),(14,1,9,'2020-02-02',NULL,99,NULL),"
        " (15,1,2,NULL,NULL,99,NULL),"
        " (16,1,3,'2020-02-02',NULL,99,NULL)",        # drug concept in the condition table
        "INSERT INTO drug_exposure (drug_exposure_id, person_id, drug_concept_id, drug_exposure_start_date,"
        " drug_exposure_end_date, drug_type_concept_id, visit_occurrence_id, quantity) VALUES"
        " (1,1,3,'2020-01-15','2020-01-20',99,NULL,1.5),(2,2,3,'2020-03-01','2020-03-01',99,22,2)",
        "INSERT INTO procedure_occurrence (procedure_occurrence_id, person_id, procedure_concept_id, procedure_date,"
        " procedure_type_concept_id, visit_occurrence_id) VALUES (1,2,4,'2020-03-01',99,22)",
        "INSERT INTO sciget_vre_metadata VALUES ('data_classification', 'synthetic-and-open-only')",
        f"GRANT USAGE ON SCHEMA {SRC}, {VOCAB} TO {READER}",
        f"GRANT SELECT ON ALL TABLES IN SCHEMA {SRC}, {VOCAB} TO {READER}",
    ]
    return "; ".join(ddl)


@unittest.skipUnless(DB_URL and shutil.which("psql"), "psql and OMOP_TEST_DATABASE_URL required")
class TrainingLongitudinalTest(unittest.TestCase):
    def psql(self, *args: str, role: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
        env = {**os.environ, "PGOPTIONS": f"-c role={role}" if role else ""}
        proc = subprocess.run(
            ["psql", DB_URL, "-XAtq", "-v", "ON_ERROR_STOP=1", "-v", f"source_schema={SRC}",
             "-v", f"vocab_schema={VOCAB}", "-v", f"target_schema={DST}", "-v", f"reader_role={READER}", *args],
            cwd=REPO_ROOT, capture_output=True, text=True, check=False, env=env,
        )
        if check and proc.returncode != 0:
            raise AssertionError(proc.stderr)
        return proc

    def sql(self, statement: str, **kwargs) -> str:
        return self.psql("-c", statement, **kwargs).stdout.strip()

    def build(self, action: str = "apply", people: int = 4, *extra: str, check: bool = True, role: str = ETL):
        return self.psql("-v", f"action={action}", "-v", f"expect_people={people}", *extra, "-f", BUILD,
                         check=check, role=role)

    def refuse(self, message: str, *args, **kwargs) -> None:
        proc = self.build(*args, check=False, **kwargs)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(message, proc.stderr)

    def verify(self, check: bool = True, role: str = READER):
        return self.psql("-f", CHECK, role=role, check=check)

    def reject(self, message: str, change: str) -> None:
        """The checker must fail after this change to an otherwise good build."""
        self.sql(change)
        proc = self.verify(check=False)
        self.assertNotEqual(proc.returncode, 0, change)
        self.assertIn(message, proc.stderr)
        self.build()  # Restores a good state for the next case.

    def drop(self) -> None:
        self.sql(f"DROP SCHEMA IF EXISTS {DST}, {SRC}, {VOCAB} CASCADE")
        for role in (ETL, READER):
            if self.sql(f"SELECT 1 FROM pg_roles WHERE rolname = '{role}'"):
                self.sql(f"DROP OWNED BY {role}; DROP ROLE {role}")

    def setUp(self) -> None:
        self.drop()
        self.addCleanup(self.drop)
        self.sql(f"CREATE ROLE {ETL} NOLOGIN; CREATE ROLE {READER} NOLOGIN; DO $$ BEGIN"
                 f" EXECUTE format('GRANT CREATE, TEMP ON DATABASE %I TO {ETL}', current_database()); END $$")
        self.sql(fixture_sql(), role=ETL)

    def counts(self, table: str) -> dict:
        rows = self.sql(f"SELECT category, reason, row_count FROM {DST}.source_reconciliation"
                        f" WHERE table_name = '{table}' AND row_count > 0").splitlines()
        return {tuple(r.split("|")[:2]): int(r.split("|")[2]) for r in rows}

    def contents(self, *schemas: str) -> str:
        """Row contents of every base table, plus owner, ACL and storage of each relation outside DST."""
        out = []
        for name in self.sql("SELECT oid::regclass FROM pg_class WHERE relkind = 'r' AND relnamespace::regnamespace::text"
                             f" IN ({', '.join(repr(s) for s in schemas)}) ORDER BY 1").splitlines():
            out.append(name + self.sql(f"SELECT md5(coalesce(string_agg(t::text, ';' ORDER BY t::text), '')) FROM {name} t"))
        out.append(self.sql("SELECT string_agg(format('%s %s %s %s', oid, relfilenode, relowner, relacl), ';' ORDER BY oid)"
                            f" FROM pg_class WHERE relnamespace::regnamespace::text IN ('{SRC}', '{VOCAB}')"))
        return "\n".join(out)

    def test_rows_links_and_exclusions(self) -> None:
        before = self.contents(SRC, VOCAB)
        self.build()
        self.assertEqual(self.contents(SRC, VOCAB), before)
        self.assertEqual(self.counts("person"), {
            ("source", "all_rows"): 4, ("retained", "all_rows"): 2, ("excluded", "no_usable_observation_period"): 2})
        self.assertEqual(self.counts("observation_period"), {
            ("source", "all_rows"): 5, ("retained", "all_rows"): 2, ("excluded", "person_missing"): 1,
            ("excluded", "end_before_start"): 1, ("excluded", "starts_before_birth_year"): 1})
        self.assertEqual(self.counts("condition_occurrence"), {
            ("source", "all_rows"): 16, ("retained", "all_rows"): 7,
            ("excluded", "starts_outside_own_observation_period"): 1, ("excluded", "end_before_start"): 1,
            ("excluded", "person_missing"): 1, ("excluded", "person_excluded"): 1, ("excluded", "concept_unmapped"): 1,
            ("excluded", "concept_not_in_vocabulary"): 1, ("excluded", "concept_not_standard_or_invalid"): 2,
            ("excluded", "date_missing"): 1,
            ("visit_link_verified", "linked"): 1, ("visit_link_unknown", "visit_not_supplied"): 1,
            ("visit_link_unknown", "no_key"): 2, ("visit_link_rejected", "visit_of_other_person"): 1,
            ("visit_link_rejected", "outside_visit_dates"): 1, ("visit_link_rejected", "visit_excluded"): 1,
            ("remaining", "end_date_unknown"): 2, ("remaining", "ends_after_observation_period"): 1,
            ("remaining", "concept_outside_expected_domain"): 1})
        # Condition 3 stays unlinked although a visit covers its date: nothing is inferred.
        self.assertEqual(self.sql(f"SELECT string_agg(condition_occurrence_id || ':' || visit_link_status, ','"
                                  f" ORDER BY condition_occurrence_id) FROM {DST}.condition_occurrence"),
                         "1:linked,2:visit_not_supplied,3:no_key,4:visit_of_other_person,5:outside_visit_dates,"
                         "6:visit_excluded,16:no_key")
        # 21 names an absent visit and 22 one of another person. Only 25 -> 21 holds.
        self.assertEqual(self.sql(f"SELECT string_agg(visit_occurrence_id || ':' || coalesce("
                                  f"preceding_visit_occurrence_id, 0), ',' ORDER BY 1) FROM {DST}.visit_occurrence"),
                         "21:0,22:0,25:21")
        self.assertEqual(self.counts("visit_occurrence")["reference_withheld", "preceding_visit_not_verified"], 2)
        self.assertEqual(self.sql(f"SELECT domain, event_id, visit_occurrence_id FROM {DST}.visit_linked_event ORDER BY 1"),
                         "condition|1|21\ndrug|2|22\nprocedure|1|22")
        self.assertEqual(self.sql(f"SELECT quantity FROM {DST}.drug_exposure ORDER BY 1"), "1.5\n2")

    def test_audit_keeps_reporting_unresolved_problems(self) -> None:
        # The caller cannot relax the audit.
        self.build("apply", 4, "-v", "min_visit_link_percent=0")
        blocks = set(self.sql(f"SELECT check_name || ' ' || scope FROM {DST}.integrity_audit WHERE blocks").splitlines())
        self.assertIn("event_not_linked_to_own_visit condition_occurrence", blocks)
        self.assertIn("concept_missing_from_vocabulary condition_occurrence.condition_type_concept_id", blocks)
        for solved in ("visit_key_has_no_visit", "visit_belongs_to_other_person", "person_missing"):
            self.assertFalse([b for b in blocks if b.startswith(solved)])
        out = self.verify().stdout
        self.assertIn("concept_missing_from_vocabulary|condition_occurrence.condition_type_concept_id|7|7|t", out)

    def test_plan_is_the_default_and_changes_nothing(self) -> None:
        proc = self.psql("-v", "expect_people=4", "-f", BUILD, role=ETL)
        self.assertIn("Plan only", proc.stdout)
        self.assertEqual(self.sql(f"SELECT to_regnamespace('{DST}') IS NULL"), "t")

    def test_rebuild_is_idempotent_and_follows_the_source(self) -> None:
        self.build()
        first = self.contents(DST)
        self.build()
        self.assertEqual(self.contents(DST), first)
        self.sql(f"INSERT INTO {SRC}.procedure_occurrence (procedure_occurrence_id, person_id, procedure_concept_id,"
                 " procedure_date) VALUES (2,2,4,'2020-03-02')")
        self.assertIn("Stale build", self.verify(check=False).stderr)
        self.build("plan")
        self.assertEqual(self.contents(DST), first)
        self.build()
        self.verify()
        self.assertEqual(self.sql(f"SELECT count(*) FROM {DST}.procedure_occurrence"), "2")

    def test_failed_rebuild_keeps_the_previous_build(self) -> None:
        self.build()
        first = self.contents(DST)
        # A duplicate source key only fails halfway through the load.
        self.sql(f"INSERT INTO {SRC}.procedure_occurrence SELECT * FROM {SRC}.procedure_occurrence")
        self.refuse("duplicate key")
        self.assertEqual(self.contents(DST), first)

    def test_refuses_unsafe_targets_and_sources(self) -> None:
        self.refuse("expect_people", "apply", 5)
        self.refuse("action must be", "force")
        self.refuse("must be separate", "apply", 4, "-v", f"target_schema={SRC}")
        self.refuse("run as the owner", role=READER)
        self.sql(f"CREATE SCHEMA {DST}; CREATE TABLE {DST}.mine (x int)", role=ETL)
        self.refuse("did not create")
        self.assertEqual(self.sql(f"SELECT count(*) FROM {DST}.mine"), "0")
        self.sql(f"DROP SCHEMA {DST} CASCADE; CREATE SCHEMA {DST}")
        self.refuse("is not owned by")
        self.sql(f"DROP SCHEMA {DST}")
        self.sql(f"INSERT INTO {SRC}.observation_period VALUES (16,1,'2020-12-31','2021-06-01',1)")
        self.refuse("overlapping observation periods")
        self.sql(f"DELETE FROM {SRC}.observation_period WHERE observation_period_id = 16")
        self.sql(f"UPDATE {SRC}.sciget_vre_metadata SET value = 'other'")
        self.refuse("not marked synthetic")
        self.sql(f"UPDATE {SRC}.sciget_vre_metadata SET value = 'synthetic-and-open-only'")
        self.sql(f"DELETE FROM {SRC}.visit_occurrence")
        self.refuse("Refusing an empty teaching dataset")
        self.assertEqual(self.sql(f"SELECT to_regnamespace('{DST}') IS NULL"), "t")

    def test_admin_prepared_schema_needs_no_database_create_right(self) -> None:
        self.sql(f"DO $$ BEGIN EXECUTE format('REVOKE CREATE ON DATABASE %I FROM {ETL}', current_database()); END $$")
        self.refuse("permission denied")
        self.sql(f"CREATE SCHEMA {DST} AUTHORIZATION {ETL}")
        self.build()
        self.verify()
        self.assertEqual(self.sql("SELECT DISTINCT pg_get_userbyid(relowner) FROM pg_class"
                                  f" WHERE relnamespace = '{DST}'::regnamespace"), ETL)

    def test_reader_only_reads(self) -> None:
        self.build()
        self.verify()
        self.assertEqual(self.sql(f"SELECT count(*) FROM {DST}.event_timeline", role=READER), "10")
        for statement in (f"DELETE FROM {DST}.person", f"UPDATE {DST}.condition_occurrence SET person_id = 2",
                          f"TRUNCATE {DST}.integrity_audit", f"CREATE TABLE {DST}.x (x int)",
                          f"INSERT INTO {DST}.person (person_id, year_of_birth) VALUES (5, 2000)"):
            proc = self.psql("-c", statement, role=READER, check=False)
            self.assertIn("permission denied", proc.stderr, statement)
        self.assertIn("Privilege check failed", self.verify(check=False, role=ETL).stderr)
        self.reject("Privilege check failed", f"GRANT SELECT ON {DST}.person TO PUBLIC")
        self.reject("Privilege check failed", f"GRANT INSERT ON {DST}.person TO {READER}")

    def test_constraints_reject_bad_references_even_from_the_owner(self) -> None:
        self.build()
        for change, error in (
            (f"UPDATE {DST}.condition_occurrence SET visit_occurrence_id = 22 WHERE visit_occurrence_id = 21", "foreign key"),
            (f"UPDATE {DST}.condition_occurrence SET observation_period_id = 12", "foreign key"),
            (f"UPDATE {DST}.condition_occurrence SET visit_occurrence_id = 21 WHERE condition_occurrence_id = 3", "check"),
            (f"UPDATE {DST}.drug_exposure SET drug_exposure_end_date = '1900-01-01'", "check"),
            (f"DELETE FROM {DST}.person", "foreign key"),
        ):
            with self.subTest(change):
                self.assertIn(f"{error} constraint", self.psql("-c", change, role=ETL, check=False).stderr)

    def test_checker_detects_tampering(self) -> None:
        self.build()
        self.verify()
        condition = f"{DST}.condition_occurrence"
        self.reject("differs from the source rules", f"DELETE FROM {condition} WHERE condition_occurrence_id = 2")
        self.reject("differs from the source rules", f"UPDATE {condition} SET condition_start_date = '2020-01-02'"
                                                     " WHERE condition_occurrence_id = 2")
        self.reject("unverified or missing visit links",
                    f"UPDATE {condition} SET visit_occurrence_id = 21, visit_link_status = 'linked'"
                    " WHERE condition_occurrence_id = 3")
        self.reject("unverified or missing visit links",
                    f"UPDATE {condition} SET visit_occurrence_id = NULL, visit_link_status = 'no_key'"
                    " WHERE condition_occurrence_id = 1")
        self.reject("preceding visit references", f"UPDATE {DST}.visit_occurrence SET preceding_visit_occurrence_id = NULL")
        self.reject("People or observation periods",
                    f"UPDATE {DST}.observation_period SET observation_period_end_date = '2022-01-01'")
        self.reject("does not add up", f"UPDATE {DST}.source_reconciliation SET row_count = row_count + 1"
                                       " WHERE table_name = 'condition_occurrence' AND category = 'excluded'")
        self.verify()

    def test_exercises_run_as_reader(self) -> None:
        self.build()
        out = self.psql("-f", EXERCISES, role=READER).stdout
        self.assertIn("condition|7|1|3|3", out)


if __name__ == "__main__":
    unittest.main()
