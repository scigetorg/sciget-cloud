-- GENERATED TEST DATA. Every row is made up by generate_series and describes
-- nobody. Loaded only when postgres.testFixture is true and no CDM exists yet, in
-- one transaction with the airlock's file, which looks at `fixture_alone`: whether the
-- data schemas had nothing to read but the table that the bootstrap keeps there. That one is
-- its own only as database.sql makes it, with no other keys, and without a child, a rule or a
-- trigger. Anything else in its place, or added to it, is data that somebody else brought.
\set VERBOSITY terse
SELECT to_regclass('cdm.person') IS NULL AS empty_cdm,
  NOT EXISTS (SELECT FROM pg_class WHERE relnamespace IN ('cdm'::regnamespace, 'vocab'::regnamespace)
    AND relkind IN ('r', 'p', 'v', 'm', 'f')
    AND NOT (oid = 'cdm.tre_metadata'::regclass AND relkind = 'r' AND relowner = current_user::regrole AND (
      SELECT string_agg(format('%s %s %s', attname, format_type(atttypid, atttypmod), attnotnull), ', ' ORDER BY attnum)
      FROM pg_attribute WHERE attrelid = pg_class.oid AND attnum > 0 AND NOT attisdropped
    ) = 'key text t, value text t, updated_at timestamp with time zone t'
      AND NOT EXISTS (SELECT FROM pg_inherits WHERE pg_class.oid IN (inhparent, inhrelid))
      AND NOT EXISTS (SELECT FROM pg_rewrite WHERE ev_class = pg_class.oid)
      AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid = pg_class.oid)))
  AND NOT EXISTS (SELECT FROM ONLY cdm.tre_metadata WHERE key NOT IN ('data_classification', 'test_fixture')) AS nothing_else \gset
\if :empty_cdm
\set fixture_alone :nothing_else
INSERT INTO cdm.tre_metadata (key, value) VALUES ('test_fixture', 'generated')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
SET LOCAL ROLE tre_owner;

CREATE TABLE vocab.concept (
  concept_id integer PRIMARY KEY,
  concept_name varchar(255) NOT NULL,
  domain_id varchar(20) NOT NULL,
  vocabulary_id varchar(20) NOT NULL,
  concept_class_id varchar(20) NOT NULL,
  standard_concept varchar(1),
  concept_code varchar(50) NOT NULL,
  valid_start_date date NOT NULL,
  valid_end_date date NOT NULL,
  invalid_reason varchar(1)
);
INSERT INTO vocab.concept
SELECT 2000000000 + n, 'Generated condition ' || n, 'Condition', 'TRE_FIXTURE',
       'Fixture', 'S', 'FIX' || n, DATE '1970-01-01', DATE '2099-12-31', NULL
FROM generate_series(1, 20) AS n;

CREATE TABLE cdm.person (
  person_id integer PRIMARY KEY,
  gender_concept_id integer NOT NULL,
  year_of_birth integer NOT NULL,
  month_of_birth integer,
  day_of_birth integer,
  race_concept_id integer NOT NULL,
  ethnicity_concept_id integer NOT NULL,
  person_source_value varchar(50)
);
INSERT INTO cdm.person
SELECT n, CASE n % 2 WHEN 0 THEN 8507 ELSE 8532 END, 1930 + n % 80,
       1 + n % 12, 1 + n % 28, 0, 0, 'fixture-' || n
FROM generate_series(1, 1000) AS n;

CREATE TABLE cdm.observation_period (
  observation_period_id integer PRIMARY KEY,
  person_id integer NOT NULL REFERENCES cdm.person,
  observation_period_start_date date NOT NULL,
  observation_period_end_date date NOT NULL,
  period_type_concept_id integer NOT NULL
);
INSERT INTO cdm.observation_period
SELECT n, n, DATE '2010-01-01' + n % 365, DATE '2020-01-01' + n % 365, 32817
FROM generate_series(1, 1000) AS n;

CREATE TABLE cdm.condition_occurrence (
  condition_occurrence_id integer PRIMARY KEY,
  person_id integer NOT NULL REFERENCES cdm.person,
  condition_concept_id integer NOT NULL,
  condition_start_date date NOT NULL,
  condition_end_date date,
  condition_type_concept_id integer NOT NULL
);
INSERT INTO cdm.condition_occurrence
SELECT n, 1 + n % 1000, 2000000001 + n % 20, DATE '2012-01-01' + n % 2500,
       DATE '2012-01-01' + n % 2500 + n % 30, 32817
FROM generate_series(1, 5000) AS n;
RESET ROLE;
\endif
