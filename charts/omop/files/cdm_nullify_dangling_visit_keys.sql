-- Set visit keys that match no loaded visit to NULL and record each original
-- value in <cdm_schema>.sciget_dangling_visit_keys, so the change is reversible.
--
-- This does NOT link any event to a visit. A NULL states that no visit is
-- available, where the dangling key broke the CDM foreign key. Visit-linked
-- exercises still need a dataset that contains the visits.
--
-- Run inside a transaction as the table owner. Requires psql variable cdm_schema.
\set ON_ERROR_STOP on
CREATE TABLE IF NOT EXISTS :"cdm_schema".sciget_dangling_visit_keys (
  table_name text NOT NULL,
  column_name text NOT NULL,
  record_id bigint NOT NULL,
  original_value bigint NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (table_name, column_name, record_id)
);
SELECT set_config('sciget.cdm_schema', :'cdm_schema', true) AS normalizing_schema;
DO $$
DECLARE
  s text := current_setting('sciget.cdm_schema');
  r record;
  n bigint;
BEGIN
  FOR r IN
    SELECT t.tbl, t.pk, c.col, c.parent, c.parent_key
    FROM (VALUES
      ('condition_occurrence', 'condition_occurrence_id'), ('drug_exposure', 'drug_exposure_id'),
      ('procedure_occurrence', 'procedure_occurrence_id'), ('measurement', 'measurement_id'),
      ('observation', 'observation_id'), ('device_exposure', 'device_exposure_id'),
      ('note', 'note_id')) AS t(tbl, pk)
    CROSS JOIN (VALUES
      ('visit_occurrence_id', 'visit_occurrence', 'visit_occurrence_id'),
      ('visit_detail_id', 'visit_detail', 'visit_detail_id')) AS c(col, parent, parent_key)
    UNION ALL
    SELECT 'visit_occurrence', 'visit_occurrence_id', 'preceding_visit_occurrence_id',
           'visit_occurrence', 'visit_occurrence_id'
  LOOP
    EXECUTE format(
      'WITH bad AS (
         SELECT t.%2$I AS id, t.%3$I AS val FROM %1$I.%4$I t
         WHERE t.%3$I IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM %1$I.%5$I p WHERE p.%6$I = t.%3$I)
       ), saved AS (
         INSERT INTO %1$I.sciget_dangling_visit_keys (table_name, column_name, record_id, original_value)
         SELECT %4$L, %3$L, id, val FROM bad
         ON CONFLICT (table_name, column_name, record_id)
         DO UPDATE SET original_value = EXCLUDED.original_value, recorded_at = now()
       )
       UPDATE %1$I.%4$I t SET %3$I = NULL FROM bad WHERE t.%2$I = bad.id',
      s, r.pk, r.col, r.tbl, r.parent, r.parent_key);
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n > 0 THEN
      RAISE NOTICE 'Set % dangling %.% values to NULL', n, r.tbl, r.col;
    END IF;
  END LOOP;
END $$;
