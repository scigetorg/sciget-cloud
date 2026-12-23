-- Run once as the CDM database owner after training_analysis.sql. Supply
-- the psql variable reader_password via stdin. Never pass it in argv.
-- No changes to the raw fixture or to any pre-existing user's grants.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog;
CREATE ROLE d2e_training_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  CONNECTION LIMIT 12 PASSWORD :'reader_password';
ALTER ROLE d2e_training_reader SET statement_timeout = '60s';
ALTER ROLE d2e_training_reader SET temp_file_limit = '256MB';
SELECT format('GRANT CONNECT, TEMP ON DATABASE %I TO d2e_training_reader', current_database()) \gexec
CREATE SCHEMA d2e_training AUTHORIZATION omop_etl;
CREATE SCHEMA d2e_results AUTHORIZATION d2e_training_reader;
SET LOCAL ROLE omop_etl;

-- Keep the CDM shape for generated SQL, projecting only the curated columns.
-- Unavailable fields are typed NULL. Uncurated events have no rows.
DO $$
DECLARE
  tbl text;
  projection text;
  curated boolean;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['person','observation_period','visit_occurrence',
    'condition_occurrence','drug_exposure','procedure_occurrence','measurement',
    'observation','death','visit_detail','device_exposure','specimen','condition_era',
    'drug_era','dose_era','care_site','provider','location','note','cost',
    'payer_plan_period','episode','episode_event','fact_relationship'] LOOP
    curated := tbl IN ('person','observation_period','visit_occurrence',
      'condition_occurrence','drug_exposure','procedure_occurrence','measurement','observation');
    SELECT string_agg(CASE WHEN curated AND b.attname IS NOT NULL
        AND a.attname !~ 'source|_text$|_string$'
      THEN format('t.%I', a.attname)
      ELSE format('NULL::%s AS %I', format_type(a.atttypid,a.atttypmod), a.attname)
      END, ', ' ORDER BY a.attnum)
    INTO projection FROM pg_attribute a
    LEFT JOIN pg_attribute b ON b.attrelid = to_regclass(format('training_analysis.%I',tbl))
      AND b.attname = a.attname AND NOT b.attisdropped
    WHERE a.attrelid = to_regclass(format('cdm.%I',tbl))
      AND a.attnum > 0 AND NOT a.attisdropped;
    IF projection IS NOT NULL THEN
      EXECUTE format('CREATE VIEW d2e_training.%I AS SELECT %s %s',tbl,projection,
        CASE WHEN curated THEN format('FROM training_analysis.%I t',tbl) ELSE 'WHERE false' END);
    END IF;
  END LOOP;
END $$;
CREATE VIEW d2e_training.concept AS SELECT c.* FROM vocab.concept c
JOIN training_analysis.concept a USING (concept_id);
CREATE VIEW d2e_training.concept_ancestor AS SELECT ca.* FROM vocab.concept_ancestor ca
JOIN training_analysis.concept a ON a.concept_id=ca.ancestor_concept_id
JOIN training_analysis.concept d ON d.concept_id=ca.descendant_concept_id;
CREATE VIEW d2e_training.concept_relationship AS SELECT cr.* FROM vocab.concept_relationship cr
JOIN training_analysis.concept a ON a.concept_id=cr.concept_id_1
JOIN training_analysis.concept d ON d.concept_id=cr.concept_id_2;
CREATE VIEW d2e_training.concept_synonym AS SELECT s.* FROM vocab.concept_synonym s
JOIN training_analysis.concept a USING (concept_id);
CREATE VIEW d2e_training.vocabulary AS SELECT * FROM vocab.vocabulary;
CREATE VIEW d2e_training.domain AS SELECT * FROM vocab.domain;
CREATE VIEW d2e_training.concept_class AS SELECT * FROM vocab.concept_class;
CREATE VIEW d2e_training.relationship AS SELECT * FROM vocab.relationship;
REVOKE ALL ON SCHEMA d2e_training FROM PUBLIC;
GRANT USAGE ON SCHEMA d2e_training TO d2e_training_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA d2e_training TO d2e_training_reader;
RESET ROLE;
SET LOCAL ROLE d2e_training_reader;
CREATE TABLE d2e_results.cohort (
  cohort_definition_id integer NOT NULL,
  subject_id bigint NOT NULL,
  cohort_start_date date NOT NULL,
  cohort_end_date date NOT NULL
);
CREATE INDEX ON d2e_results.cohort (cohort_definition_id, subject_id);
DO $$
BEGIN
  IF has_schema_privilege('cdm','USAGE') OR has_schema_privilege('vocab','USAGE')
     OR has_table_privilege('d2e_training.person','INSERT')
     OR NOT EXISTS (SELECT FROM d2e_training.person)
     OR EXISTS (SELECT FROM d2e_training.concept WHERE standard_concept IS DISTINCT FROM 'S')
     OR EXISTS (SELECT FROM d2e_training.observation_period o LEFT JOIN d2e_training.person p USING(person_id) WHERE p.person_id IS NULL)
  THEN RAISE EXCEPTION 'Training view or role validation failed'; END IF;
END $$;
COMMIT;
