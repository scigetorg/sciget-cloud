-- Independent, read-only acceptance check. Run as omop_reader after
-- training_longitudinal.sql. Recomputes every kept row from the source and
-- exits non-zero if rows, links, counts, freshness or privileges are wrong.
-- Passing does NOT mean the data passed the integrity audit: see the last table.
\set ON_ERROR_STOP on
\if :{?source_schema} \else \set source_schema cdm
\endif
\if :{?vocab_schema} \else \set vocab_schema vocab
\endif
\if :{?target_schema} \else \set target_schema training_longitudinal
\endif
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = :"target_schema", pg_catalog;
SELECT set_config('sciget.src', :'source_schema', true) AS source_schema,
       set_config('sciget.voc', :'vocab_schema', true) AS vocab_schema,
       set_config('sciget.dst', :'target_schema', true) AS target_schema;
DO $$
DECLARE
  src text := current_setting('sciget.src');
  dst text := current_setting('sciget.dst');
  s record;
  bad bigint;
  bad_link bigint;
BEGIN
  IF has_schema_privilege(dst, 'CREATE')
     OR EXISTS (SELECT FROM pg_class WHERE relnamespace = dst::regnamespace AND relkind IN ('r', 'v')
                AND has_table_privilege(oid, 'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'))
     OR EXISTS (SELECT FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = dst AND a.grantee = 0)
     OR EXISTS (SELECT FROM pg_class c, aclexplode(c.relacl) a WHERE c.relnamespace = dst::regnamespace AND a.grantee = 0)
  THEN RAISE EXCEPTION 'Privilege check failed: % must only be able to read, and PUBLIC must have no access', current_user;
  END IF;

  -- First, so that a reloaded source is reported as such and not as wrong rows.
  FOR s IN SELECT table_name, row_count FROM source_reconciliation WHERE category = 'source' LOOP
    EXECUTE format('SELECT count(*) FROM %I.%I', src, s.table_name) INTO bad;
    IF bad <> s.row_count THEN
      RAISE EXCEPTION 'Stale build: %.% now has % rows, not %. Rebuild it.', src, s.table_name, bad, s.row_count;
    END IF;
  END LOOP;

  EXECUTE format($q$
    WITH expected AS (
      SELECT o.observation_period_id::bigint, o.person_id::bigint, o.observation_period_start_date, o.observation_period_end_date
      FROM %1$I.observation_period o JOIN %1$I.person p USING (person_id)
      WHERE o.observation_period_start_date <= o.observation_period_end_date
        AND NOT extract(year FROM o.observation_period_start_date) < p.year_of_birth),
    actual AS (
      SELECT observation_period_id, person_id, observation_period_start_date, observation_period_end_date FROM observation_period)
    SELECT (SELECT count(*) FROM (TABLE expected EXCEPT TABLE actual) a)
         + (SELECT count(*) FROM (TABLE actual EXCEPT TABLE expected) b)
         + (SELECT count(*) FROM (SELECT person_id FROM expected EXCEPT SELECT person_id FROM person) c)
         + (SELECT count(*) FROM (SELECT person_id FROM person EXCEPT SELECT person_id FROM expected) d)$q$, src) INTO bad;
  IF bad > 0 THEN RAISE EXCEPTION 'People or observation periods differ from the source rules: % rows', bad; END IF;

  FOR s IN SELECT * FROM (VALUES
      ('visit_occurrence', 'visit', 'visit_start_date', 'visit_end_date'),
      ('condition_occurrence', 'condition', 'condition_start_date', 'condition_end_date'),
      ('drug_exposure', 'drug', 'drug_exposure_start_date', 'drug_exposure_end_date'),
      ('procedure_occurrence', 'procedure', 'procedure_date', 'procedure_date'),
      ('measurement', 'measurement', 'measurement_date', 'measurement_date'),
      ('observation', 'observation', 'observation_date', 'observation_date'),
      ('device_exposure', 'device', 'device_exposure_start_date', 'device_exposure_end_date')
    ) AS t(tbl, stem, start_col, end_col) LOOP
    EXECUTE format($q$
      WITH expected AS (
        SELECT e.%2$s_id::bigint, e.person_id::bigint, e.%3$s_concept_id::bigint, e.%4$I AS s, e.%5$I AS f,
               o.observation_period_id AS period_id
        FROM %1$I.%2$I e
        JOIN observation_period o ON o.person_id = e.person_id
          AND o.observation_period_start_date <= e.%4$I AND o.observation_period_end_date >= e.%4$I
        WHERE (e.%5$I IS NULL AND %7$L <> 'visit_occurrence' OR e.%5$I >= e.%4$I)
          AND e.%3$s_concept_id IN (SELECT concept_id FROM %6$I.concept
            WHERE standard_concept = 'S' AND invalid_reason IS NULL AND concept_id <> 0)),
      actual AS (SELECT %2$s_id, person_id, %3$s_concept_id, %4$I, %5$I, observation_period_id FROM %2$I)
      SELECT (SELECT count(*) FROM (TABLE expected EXCEPT TABLE actual) a)
           + (SELECT count(*) FROM (TABLE actual EXCEPT TABLE expected) b)$q$,
      src, s.tbl, s.stem, s.start_col, s.end_col, current_setting('sciget.voc'), s.tbl) INTO bad;
    IF bad > 0 THEN RAISE EXCEPTION '% differs from the source rules: % rows', s.tbl, bad; END IF;

    IF s.tbl <> 'visit_occurrence' THEN
      -- A link must be exactly the source key, and every verifiable source key must be linked.
      EXECUTE format($q$
        SELECT count(*) FROM %2$I t JOIN %1$I.%2$I r ON r.%2$s_id = t.%2$s_id
        LEFT JOIN visit_occurrence v ON v.visit_occurrence_id = r.visit_occurrence_id AND v.person_id = t.person_id
          AND v.visit_start_date <= t.%3$I AND v.visit_end_date >= t.%3$I
        WHERE t.visit_occurrence_id IS DISTINCT FROM v.visit_occurrence_id$q$, src, s.tbl, s.start_col) INTO bad_link;
      IF bad_link > 0 THEN RAISE EXCEPTION '% has % unverified or missing visit links', s.tbl, bad_link; END IF;
    END IF;
  END LOOP;

  EXECUTE format($q$
    SELECT count(*) FROM visit_occurrence v JOIN %1$I.visit_occurrence r ON r.visit_occurrence_id = v.visit_occurrence_id
    LEFT JOIN visit_occurrence b ON b.visit_occurrence_id = r.preceding_visit_occurrence_id AND b.person_id = v.person_id
      AND b.visit_start_date <= v.visit_start_date AND b.visit_occurrence_id <> v.visit_occurrence_id
    WHERE v.preceding_visit_occurrence_id IS DISTINCT FROM b.visit_occurrence_id$q$, src) INTO bad;
  IF bad > 0 THEN RAISE EXCEPTION '% preceding visit references are wrong', bad; END IF;

  -- Stored counts must add up and describe the kept rows.
  FOR s IN SELECT table_name, sum(row_count) FILTER (WHERE category = 'source') AS source,
                  sum(row_count) FILTER (WHERE category = 'retained') AS retained,
                  coalesce(sum(row_count) FILTER (WHERE category = 'excluded'), 0) AS excluded,
                  coalesce(sum(row_count) FILTER (WHERE category LIKE 'visit\_link\_%'), 0) AS link_states
           FROM source_reconciliation GROUP BY table_name LOOP
    EXECUTE format('SELECT count(*) FROM %I', s.table_name) INTO bad;
    IF bad <> s.retained OR s.source <> s.retained + s.excluded
       OR (s.table_name NOT IN ('person', 'observation_period', 'visit_occurrence') AND s.link_states <> s.retained)
    THEN RAISE EXCEPTION 'Reconciliation of % does not add up', s.table_name; END IF;
  END LOOP;
  IF (SELECT count(DISTINCT table_name) FROM source_reconciliation) <> 9 OR NOT EXISTS (SELECT FROM integrity_audit)
  THEN RAISE EXCEPTION 'Reconciliation or audit results are missing'; END IF;

  -- The exercises need a drug followed by a condition, and visit-linked events.
  IF NOT EXISTS (SELECT FROM drug_exposure d JOIN condition_occurrence c USING (person_id, observation_period_id)
                 WHERE c.condition_start_date > d.drug_exposure_start_date)
     OR NOT EXISTS (SELECT FROM visit_linked_event)
  THEN RAISE EXCEPTION 'No rows support the longitudinal or visit-linked exercises'; END IF;
END $$;
SELECT * FROM source_reconciliation ORDER BY table_name, category, reason;
SELECT * FROM integrity_audit WHERE blocks ORDER BY check_name, scope;
COMMIT;
