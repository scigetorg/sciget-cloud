-- Side-by-side person-time teaching copy of a synthetic CDM, in its own schema.
-- Reads cdm and vocab. Writes only to target_schema (training_longitudinal).
-- See docs/omop-longitudinal-training.md for what it does and does not repair.
--
-- Run from a repository checkout as omop_etl, the owner of the CDM tables:
--   psql -v expect_people=2694 -f scripts/omop/training_longitudinal.sql
--      action=plan (default): build, print the counts, then roll back
--   psql -v expect_people=2694 -v action=apply -f ...   commit the build
-- Rerun with action=apply after any CDM reload. One transaction replaces the rows.
\set ON_ERROR_STOP on
\if :{?action} \else \set action plan
\endif
\if :{?expect_people} \else \set expect_people -1
\endif
\if :{?source_schema} \else \set source_schema cdm
\endif
\if :{?vocab_schema} \else \set vocab_schema vocab
\endif
\if :{?target_schema} \else \set target_schema training_longitudinal
\endif
\if :{?reader_role} \else \set reader_role omop_reader
\endif
BEGIN ISOLATION LEVEL REPEATABLE READ;
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog;
SET LOCAL client_min_messages = warning;
SELECT set_config('sciget.action', :'action', true) AS action,
       set_config('sciget.expect_people', :'expect_people', true) AS expect_people,
       set_config('sciget.src', :'source_schema', true) AS source_schema,
       set_config('sciget.voc', :'vocab_schema', true) AS vocab_schema,
       set_config('sciget.dst', :'target_schema', true) AS target_schema;

DO $$
DECLARE
  src text := current_setting('sciget.src');
  dst text := current_setting('sciget.dst');
  marker CONSTANT text := 'sciget training_longitudinal v1';
  class text;
  people bigint;
  ns oid;
BEGIN
  IF current_setting('sciget.action') NOT IN ('plan', 'apply') THEN
    RAISE EXCEPTION 'action must be plan or apply';
  END IF;
  IF dst IN (src, current_setting('sciget.voc')) THEN
    RAISE EXCEPTION 'Refusing: target_schema must be separate from the source';
  END IF;
  -- Keeps ownership and rights with the ETL role instead of an administrator.
  IF NOT EXISTS (SELECT FROM pg_class WHERE oid = to_regclass(format('%I.person', src))
                 AND pg_get_userbyid(relowner) = current_user) THEN
    RAISE EXCEPTION 'Refusing: run as the owner of %.person, not %', src, current_user;
  END IF;
  EXECUTE format('SELECT value FROM %I.sciget_vre_metadata WHERE key = ''data_classification''', src) INTO class;
  IF class IS DISTINCT FROM 'synthetic-and-open-only' THEN
    RAISE EXCEPTION 'Refusing: this database is not marked synthetic-and-open-only';
  END IF;
  EXECUTE format('SELECT count(*) FROM %I.person', src) INTO people;
  IF people <> current_setting('sciget.expect_people')::bigint THEN
    RAISE EXCEPTION 'Refusing: %.person has % rows, but expect_people is %', src, people, current_setting('sciget.expect_people');
  END IF;

  SELECT oid INTO ns FROM pg_namespace WHERE nspname = dst;
  IF ns IS NULL THEN
    EXECUTE format('CREATE SCHEMA %I', dst);
  ELSIF NOT EXISTS (SELECT FROM pg_namespace WHERE oid = ns AND pg_get_userbyid(nspowner) = current_user) THEN
    RAISE EXCEPTION 'Refusing: schema % is not owned by %', dst, current_user;
  ELSIF obj_description(ns, 'pg_namespace') IS DISTINCT FROM marker
        AND EXISTS (SELECT FROM pg_class WHERE relnamespace = ns) THEN
    RAISE EXCEPTION 'Refusing: schema % holds objects this script did not create', dst;
  END IF;
  EXECUTE format('COMMENT ON SCHEMA %I IS %L', dst, marker);
  EXECUTE format('REVOKE ALL ON SCHEMA %I FROM PUBLIC', dst);
END $$;

SET LOCAL search_path = :"target_schema", pg_catalog;

CREATE TABLE IF NOT EXISTS person (
  person_id bigint PRIMARY KEY,
  gender_concept_id bigint, year_of_birth integer NOT NULL, month_of_birth integer, day_of_birth integer,
  race_concept_id bigint, ethnicity_concept_id bigint
);
CREATE TABLE IF NOT EXISTS observation_period (
  observation_period_id bigint PRIMARY KEY,
  person_id bigint NOT NULL REFERENCES person,
  observation_period_start_date date NOT NULL,
  observation_period_end_date date NOT NULL,
  period_type_concept_id bigint,
  UNIQUE (observation_period_id, person_id),
  CHECK (observation_period_start_date <= observation_period_end_date)
);
CREATE TABLE IF NOT EXISTS visit_occurrence (
  visit_occurrence_id bigint PRIMARY KEY,
  person_id bigint NOT NULL,
  observation_period_id bigint NOT NULL,
  visit_concept_id bigint NOT NULL,
  visit_start_date date NOT NULL,
  visit_end_date date NOT NULL,
  visit_type_concept_id bigint,
  visit_source_concept_id bigint,
  preceding_visit_occurrence_id bigint,
  UNIQUE (visit_occurrence_id, person_id),
  FOREIGN KEY (observation_period_id, person_id) REFERENCES observation_period (observation_period_id, person_id),
  FOREIGN KEY (preceding_visit_occurrence_id, person_id) REFERENCES visit_occurrence (visit_occurrence_id, person_id),
  CHECK (visit_start_date <= visit_end_date),
  CHECK (preceding_visit_occurrence_id <> visit_occurrence_id)
);
-- One row per count. category separates rows left out (excluded), links that
-- cannot be known from the source (visit_link_unknown), links the source
-- contradicts (visit_link_rejected) and problems still in the kept rows (remaining).
CREATE TABLE IF NOT EXISTS source_reconciliation (
  table_name text NOT NULL,
  category text NOT NULL CHECK (category IN ('source', 'retained', 'excluded', 'visit_link_verified',
    'visit_link_unknown', 'visit_link_rejected', 'reference_withheld', 'remaining')),
  reason text NOT NULL,
  row_count bigint NOT NULL CHECK (row_count >= 0),
  PRIMARY KEY (table_name, category, reason)
);
-- Result of the unchanged cdm_integrity.sql, at its standard threshold, on this schema.
CREATE TABLE IF NOT EXISTS integrity_audit (
  check_name text NOT NULL,
  scope text NOT NULL,
  total bigint NOT NULL,
  affected bigint NOT NULL,
  blocks boolean NOT NULL,
  detail text,
  PRIMARY KEY (check_name, scope)
);

CREATE TEMP TABLE event_spec ON COMMIT DROP AS
SELECT * FROM (VALUES
  (1, 'visit_occurrence', 'visit', 'visit_start_date', 'visit_end_date', 'Visit', '{}'::text[]),
  (2, 'condition_occurrence', 'condition', 'condition_start_date', 'condition_end_date', 'Condition', '{}'),
  (3, 'drug_exposure', 'drug', 'drug_exposure_start_date', 'drug_exposure_end_date', 'Drug',
      '{quantity,days_supply,route_concept_id}'),
  (4, 'procedure_occurrence', 'procedure', 'procedure_date', NULL, 'Procedure', '{}'),
  (5, 'measurement', 'measurement', 'measurement_date', NULL, 'Measurement',
      '{value_as_number,value_as_concept_id,unit_concept_id}'),
  (6, 'observation', 'observation', 'observation_date', NULL, 'Observation',
      '{value_as_number,value_as_concept_id,unit_concept_id}'),
  (7, 'device_exposure', 'device', 'device_exposure_start_date', 'device_exposure_end_date', 'Device', '{}')
) AS s(ord, tbl, stem, start_col, end_col, domain, extras);

-- Event tables. The composite keys make PostgreSQL reject a visit or period of
-- another person. The period key also proves the person exists. visit_link_status explains every NULL visit key.
DO $$
DECLARE
  s record;
BEGIN
  FOR s IN SELECT * FROM pg_temp.event_spec WHERE tbl <> 'visit_occurrence' ORDER BY ord LOOP
    CONTINUE WHEN to_regclass(format('%I.%I', current_setting('sciget.dst'), s.tbl)) IS NOT NULL;
    EXECUTE format($q$
      CREATE TABLE %1$I (
        %2$I bigint PRIMARY KEY,
        person_id bigint NOT NULL,
        observation_period_id bigint NOT NULL,
        %3$I bigint NOT NULL,
        %4$I date NOT NULL,
        %5$s
        %6$I bigint,
        %7$I bigint,
        %8$s
        visit_occurrence_id bigint,
        visit_link_status text NOT NULL CHECK (visit_link_status IN
          ('linked', 'no_key', 'visit_not_supplied', 'visit_of_other_person', 'visit_excluded', 'outside_visit_dates')),
        CHECK ((visit_link_status = 'linked') = (visit_occurrence_id IS NOT NULL)),
        FOREIGN KEY (observation_period_id, person_id) REFERENCES observation_period (observation_period_id, person_id),
        FOREIGN KEY (visit_occurrence_id, person_id) REFERENCES visit_occurrence (visit_occurrence_id, person_id)
      )$q$,
      s.tbl, s.tbl || '_id', s.stem || '_concept_id', s.start_col,
      CASE WHEN s.end_col IS NOT NULL
        THEN format('%1$I date, CHECK (%2$I <= %1$I),', s.end_col, s.start_col) END,
      s.stem || '_type_concept_id', s.stem || '_source_concept_id',
      (SELECT string_agg(format('%I %s,', x, CASE WHEN x LIKE '%concept_id' THEN 'bigint' ELSE 'numeric' END), ' ')
       FROM unnest(s.extras) x));
    EXECUTE format('CREATE INDEX ON %I (person_id, %I)', s.tbl, s.start_col);
  END LOOP;
END $$;

TRUNCATE person, observation_period, visit_occurrence, condition_occurrence, drug_exposure,
  procedure_occurrence, measurement, observation, device_exposure, source_reconciliation, integrity_audit;

-- People and periods. A person needs one usable period of their own.
CREATE TEMP TABLE period_stage ON COMMIT DROP AS
SELECT o.observation_period_id, o.person_id, o.observation_period_start_date AS start_date,
       o.observation_period_end_date AS end_date, o.period_type_concept_id,
       CASE WHEN p.person_id IS NULL THEN 'person_missing'
            WHEN o.observation_period_start_date IS NULL OR o.observation_period_end_date IS NULL THEN 'date_missing'
            WHEN o.observation_period_end_date < o.observation_period_start_date THEN 'end_before_start'
            WHEN extract(year FROM o.observation_period_start_date) < p.year_of_birth THEN 'starts_before_birth_year'
       END AS reason
FROM :"source_schema".observation_period o
LEFT JOIN :"source_schema".person p ON p.person_id = o.person_id;
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_temp.period_stage a JOIN pg_temp.period_stage b
             ON a.person_id = b.person_id AND a.observation_period_id < b.observation_period_id
             AND a.start_date <= b.end_date AND b.start_date <= a.end_date
             WHERE a.reason IS NULL AND b.reason IS NULL) THEN
    RAISE EXCEPTION 'Refusing: overlapping observation periods make event assignment ambiguous';
  END IF;
END $$;

INSERT INTO person
SELECT person_id, gender_concept_id, year_of_birth, month_of_birth, day_of_birth, race_concept_id, ethnicity_concept_id
FROM :"source_schema".person p
WHERE EXISTS (SELECT FROM pg_temp.period_stage o WHERE o.person_id = p.person_id AND o.reason IS NULL);
INSERT INTO observation_period
SELECT observation_period_id, person_id, start_date, end_date, period_type_concept_id
FROM pg_temp.period_stage WHERE reason IS NULL;
-- New rows have no statistics yet, and without them the joins below are slow.
ANALYZE person;
ANALYZE observation_period;

INSERT INTO source_reconciliation
SELECT 'person', 'source', 'all_rows', count(*) FROM :"source_schema".person
UNION ALL SELECT 'person', 'retained', 'all_rows', count(*) FROM person
UNION ALL SELECT 'person', 'excluded', 'no_usable_observation_period', count(*)
  FROM :"source_schema".person s WHERE NOT EXISTS (SELECT FROM person p WHERE p.person_id = s.person_id) HAVING count(*) > 0
UNION ALL SELECT 'observation_period', 'source', 'all_rows', count(*) FROM :"source_schema".observation_period
UNION ALL SELECT 'observation_period', 'retained', 'all_rows', count(*) FROM observation_period
UNION ALL SELECT 'observation_period', 'excluded', reason, count(*)
  FROM pg_temp.period_stage WHERE reason IS NOT NULL GROUP BY reason;

-- Events. Each source row gets the first matching exclusion reason or is kept.
-- Visits come first because the other tables link to the kept visits.
DO $$
DECLARE
  s record;
  src text := current_setting('sciget.src');
  is_visit boolean;
  extras text;
BEGIN
  FOR s IN SELECT * FROM pg_temp.event_spec ORDER BY ord LOOP
    is_visit := s.tbl = 'visit_occurrence';
    SELECT coalesce(string_agg(', ' || quote_ident(x), '' ORDER BY n), '') INTO extras
      FROM unnest(s.extras) WITH ORDINALITY u(x, n);
    DROP TABLE IF EXISTS pg_temp.stage;
    EXECUTE format($q$
      CREATE TEMP TABLE stage ON COMMIT DROP AS
      SELECT e.*, o.observation_period_id AS period_id, o.observation_period_end_date AS period_end,
        c.domain_id AS concept_domain,
        CASE WHEN sp.person_id IS NULL THEN 'person_missing'
             WHEN p.person_id IS NULL THEN 'person_excluded'
             WHEN e.%1$I IS NULL OR %2$s THEN 'date_missing'
             WHEN %3$s < e.%1$I THEN 'end_before_start'
             WHEN coalesce(e.%4$I, 0) = 0 THEN 'concept_unmapped'
             WHEN c.concept_id IS NULL THEN 'concept_not_in_vocabulary'
             WHEN c.standard_concept IS DISTINCT FROM 'S' OR c.invalid_reason IS NOT NULL THEN 'concept_not_standard_or_invalid'
             WHEN o.observation_period_id IS NULL THEN 'starts_outside_own_observation_period'
        END AS reason
      FROM %5$I.%6$I e
      LEFT JOIN %5$I.person sp ON sp.person_id = e.person_id
      LEFT JOIN person p ON p.person_id = e.person_id
      LEFT JOIN observation_period o ON o.person_id = e.person_id
        AND e.%1$I BETWEEN o.observation_period_start_date AND o.observation_period_end_date
      LEFT JOIN %7$I.concept c ON c.concept_id = e.%4$I$q$,
      s.start_col,
      CASE WHEN is_visit THEN format('e.%I IS NULL', s.end_col) ELSE 'false' END,
      CASE WHEN s.end_col IS NULL THEN 'NULL::date' ELSE format('e.%I', s.end_col) END,
      s.stem || '_concept_id', src, s.tbl, current_setting('sciget.voc'));
    ANALYZE pg_temp.stage;

    EXECUTE format($q$
      INSERT INTO %1$I (%1$s_id, person_id, observation_period_id, %2$s_concept_id, %3$s,
        %2$s_type_concept_id, %2$s_source_concept_id%4$s%5$s)
      SELECT e.%1$s_id, e.person_id, e.period_id, e.%2$s_concept_id, %6$s,
        e.%2$s_type_concept_id, e.%2$s_source_concept_id%4$s%7$s
      FROM pg_temp.stage e %8$s WHERE e.reason IS NULL$q$,
      s.tbl, s.stem, concat_ws(', ', s.start_col, s.end_col), extras,
      CASE WHEN NOT is_visit THEN ', visit_occurrence_id, visit_link_status' END,
      concat_ws(', ', 'e.' || s.start_col, 'e.' || s.end_col),
      CASE WHEN NOT is_visit THEN ', CASE WHEN l.status = ''linked'' THEN e.visit_occurrence_id END, l.status' END,
      CASE WHEN NOT is_visit THEN format($j$
        LEFT JOIN %1$I.visit_occurrence sv ON sv.visit_occurrence_id = e.visit_occurrence_id
        LEFT JOIN visit_occurrence v ON v.visit_occurrence_id = e.visit_occurrence_id
        CROSS JOIN LATERAL (SELECT CASE
          WHEN e.visit_occurrence_id IS NULL THEN 'no_key'
          WHEN sv.visit_occurrence_id IS NULL THEN 'visit_not_supplied'
          WHEN sv.person_id IS DISTINCT FROM e.person_id THEN 'visit_of_other_person'
          WHEN v.visit_occurrence_id IS NULL THEN 'visit_excluded'
          WHEN e.%2$I NOT BETWEEN v.visit_start_date AND v.visit_end_date THEN 'outside_visit_dates'
          ELSE 'linked' END AS status) l$j$, src, s.start_col) END);
    EXECUTE format('ANALYZE %I', s.tbl);

    EXECUTE format($q$
      INSERT INTO source_reconciliation
      SELECT %1$L, 'source', 'all_rows', count(*) FROM %2$I.%1$I
      UNION ALL SELECT %1$L, 'retained', 'all_rows', count(*) FROM %1$I
      UNION ALL SELECT %1$L, 'excluded', reason, count(*) FROM pg_temp.stage WHERE reason IS NOT NULL GROUP BY reason
      UNION ALL SELECT %1$L, 'remaining', 'concept_outside_expected_domain', count(*) FROM pg_temp.stage
        WHERE reason IS NULL AND concept_domain IS DISTINCT FROM %3$L$q$, s.tbl, src, s.domain);
    IF s.end_col IS NOT NULL THEN
      EXECUTE format($q$
        INSERT INTO source_reconciliation
        SELECT %1$L, 'remaining', 'end_date_unknown', count(*) FILTER (WHERE %2$I IS NULL)
          FROM pg_temp.stage WHERE reason IS NULL
        UNION ALL SELECT %1$L, 'remaining', 'ends_after_observation_period', count(*) FILTER (WHERE %2$I > period_end)
          FROM pg_temp.stage WHERE reason IS NULL$q$, s.tbl, s.end_col);
    END IF;
    IF is_visit THEN
      -- Keep a preceding visit only if it was kept, is the same person's and did not start later.
      UPDATE visit_occurrence v SET preceding_visit_occurrence_id = b.visit_occurrence_id
      FROM pg_temp.stage e JOIN visit_occurrence b ON b.visit_occurrence_id = e.preceding_visit_occurrence_id
      WHERE e.visit_occurrence_id = v.visit_occurrence_id AND b.person_id = v.person_id
        AND b.visit_occurrence_id <> v.visit_occurrence_id AND b.visit_start_date <= v.visit_start_date;
      INSERT INTO source_reconciliation
      SELECT s.tbl, 'reference_withheld', 'preceding_visit_not_verified', count(*)
      FROM pg_temp.stage e JOIN visit_occurrence v USING (visit_occurrence_id)
      WHERE e.preceding_visit_occurrence_id IS NOT NULL AND v.preceding_visit_occurrence_id IS NULL;
    ELSE
      EXECUTE format($q$
        INSERT INTO source_reconciliation
        SELECT %1$L, CASE WHEN visit_link_status = 'linked' THEN 'visit_link_verified'
                          WHEN visit_link_status IN ('no_key', 'visit_not_supplied') THEN 'visit_link_unknown'
                          ELSE 'visit_link_rejected' END, visit_link_status, count(*)
        FROM %1$I GROUP BY visit_link_status$q$, s.tbl);
    END IF;
  END LOOP;
END $$;

CREATE OR REPLACE VIEW event_timeline AS
SELECT e.domain, e.event_id, e.person_id, e.concept_id, e.event_date, e.event_end_date, e.observation_period_id,
       e.event_date - o.observation_period_start_date AS days_since_period_start,
       o.observation_period_end_date - e.event_date AS days_to_period_end,
       e.visit_occurrence_id, e.visit_link_status
FROM (
  SELECT 'condition' AS domain, condition_occurrence_id AS event_id, person_id, condition_concept_id AS concept_id,
         condition_start_date AS event_date, condition_end_date AS event_end_date, observation_period_id,
         visit_occurrence_id, visit_link_status FROM condition_occurrence
  UNION ALL SELECT 'drug', drug_exposure_id, person_id, drug_concept_id, drug_exposure_start_date,
         drug_exposure_end_date, observation_period_id, visit_occurrence_id, visit_link_status FROM drug_exposure
  UNION ALL SELECT 'procedure', procedure_occurrence_id, person_id, procedure_concept_id, procedure_date,
         NULL, observation_period_id, visit_occurrence_id, visit_link_status FROM procedure_occurrence
  UNION ALL SELECT 'measurement', measurement_id, person_id, measurement_concept_id, measurement_date,
         NULL, observation_period_id, visit_occurrence_id, visit_link_status FROM measurement
  UNION ALL SELECT 'observation', observation_id, person_id, observation_concept_id, observation_date,
         NULL, observation_period_id, visit_occurrence_id, visit_link_status FROM observation
  UNION ALL SELECT 'device', device_exposure_id, person_id, device_concept_id, device_exposure_start_date,
         device_exposure_end_date, observation_period_id, visit_occurrence_id, visit_link_status FROM device_exposure
) e JOIN observation_period o USING (observation_period_id);

-- Only events whose own visit key was verified for person and dates. A small,
-- non-random subset: not for rates, prevalence or complete histories.
CREATE OR REPLACE VIEW visit_linked_event AS
SELECT t.domain, t.event_id, t.person_id, t.concept_id, t.event_date, v.visit_occurrence_id, v.visit_concept_id,
       v.visit_start_date, v.visit_end_date, t.event_date - v.visit_start_date AS days_since_visit_start
FROM event_timeline t
JOIN visit_occurrence v ON v.visit_occurrence_id = t.visit_occurrence_id AND v.person_id = t.person_id
WHERE t.visit_link_status = 'linked' AND t.event_date BETWEEN v.visit_start_date AND v.visit_end_date;

DO $$
BEGIN
  IF EXISTS (SELECT FROM source_reconciliation GROUP BY table_name
             HAVING sum(row_count) FILTER (WHERE category = 'source')
               <> sum(row_count) FILTER (WHERE category IN ('retained', 'excluded')))
  THEN RAISE EXCEPTION 'Reconciliation failed: source rows do not equal retained plus excluded'; END IF;
  IF NOT EXISTS (SELECT FROM event_timeline) OR NOT EXISTS (SELECT FROM visit_linked_event)
  THEN RAISE EXCEPTION 'Refusing an empty teaching dataset: no usable events or no verified visit links'; END IF;
END $$;

-- Existing audit, unmodified. Pinned so a caller cannot relax it here.
\set cdm_schema :target_schema
\set integrity_policy report
\set min_visit_link_percent 90
\ir ../../charts/omop/files/cdm_integrity.sql
INSERT INTO integrity_audit
SELECT r."check", r.scope, r.total, r.affected, r.blocks, r.detail
FROM jsonb_to_recordset(:'integrity_report'::jsonb)
  AS r("check" text, scope text, total bigint, affected bigint, blocks boolean, detail text);

REVOKE ALL ON ALL TABLES IN SCHEMA :"target_schema" FROM PUBLIC, :"reader_role";
REVOKE ALL ON SCHEMA :"target_schema" FROM :"reader_role";
GRANT USAGE ON SCHEMA :"target_schema" TO :"reader_role";
GRANT SELECT ON ALL TABLES IN SCHEMA :"target_schema" TO :"reader_role";

SELECT * FROM source_reconciliation ORDER BY table_name, category, reason;
SELECT :'action' = 'plan' AS do_plan \gset
\if :do_plan
ROLLBACK;
\echo 'Plan only. Rolled back, nothing was changed. Use -v action=apply to commit.'
\else
COMMIT;
\endif
