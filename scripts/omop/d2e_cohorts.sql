-- Run after d2e_training.sql as the CDM database administrator. Safe to rerun.
-- Trex offers Materialize for a saved exploration only when d2e_results holds
-- both cohort and cohort_definition. Columns match the v0.19 results schema.
-- The restricted role already owns d2e_results, so this grants nothing.
-- Restart Trex afterwards, which does not see tables created after it connected.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog;
SET LOCAL ROLE d2e_training_reader;
-- Trex allocates MAX(id)+1. The key makes a simultaneous save fail instead of
-- merging two trainees' cohorts under one id.
CREATE TABLE IF NOT EXISTS d2e_results.cohort_definition (
  cohort_definition_id integer PRIMARY KEY,
  cohort_definition_name varchar(255) NOT NULL,
  cohort_definition_description text,
  definition_type_concept_id integer NOT NULL,
  cohort_definition_syntax text,
  subject_concept_id integer NOT NULL,
  cohort_initiation_date date
);
DO $$
BEGIN
  IF (SELECT count(*) FROM pg_class
      WHERE oid IN (to_regclass('d2e_results.cohort'), to_regclass('d2e_results.cohort_definition'))
        AND relkind = 'r' AND pg_get_userbyid(relowner) = 'd2e_training_reader') <> 2
     OR NOT EXISTS (SELECT FROM pg_constraint
       WHERE conrelid = 'd2e_results.cohort_definition'::regclass AND contype = 'p'
         AND conkey = ARRAY[(SELECT attnum FROM pg_attribute
           WHERE attrelid = 'd2e_results.cohort_definition'::regclass
             AND attname = 'cohort_definition_id' AND NOT attisdropped)])
     OR EXISTS (SELECT FROM d2e_results.cohort c
       WHERE NOT EXISTS (SELECT FROM d2e_results.cohort_definition d
         WHERE d.cohort_definition_id = c.cohort_definition_id))
     OR has_schema_privilege('cdm','USAGE') OR has_schema_privilege('vocab','USAGE')
     OR has_table_privilege('d2e_training.person','INSERT')
  THEN RAISE EXCEPTION 'Cohort table or role validation failed'; END IF;
END $$;
COMMIT;
