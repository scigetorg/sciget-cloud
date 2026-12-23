-- Explicit repair for an EXISTING synthetic training database: set visit keys
-- that match no loaded visit to NULL, keeping every original value in
-- cdm.sciget_dangling_visit_keys. It does not add visits or link any event.
--
-- 1. Take a backup. 2. Run as omop_etl from a repository checkout:
--   psql -v expect_people=2694 -f scripts/omop/reconcile_visit_keys.sql
--      action=plan (default): make the change, show the counts, then roll back
--   psql -v expect_people=2694 -v action=apply   -f ...   commit the change
--   psql -v expect_people=2694 -v action=restore -f ...   put the originals back
-- expect_people must equal the row count of cdm.person, to confirm the target.
-- Afterwards rerun ares.indexerJob and rebuild any D2E cache from this source.
\set ON_ERROR_STOP on
\if :{?action} \else \set action plan
\endif
\if :{?cdm_schema} \else \set cdm_schema cdm
\endif
\if :{?expect_people} \else \set expect_people -1
\endif
BEGIN;
SET LOCAL lock_timeout = '3s';
SELECT set_config('sciget.action', :'action', true) AS action,
       set_config('sciget.expect_people', :'expect_people', true) AS expect_people,
       set_config('sciget.cdm_schema', :'cdm_schema', true) AS cdm_schema;
DO $$
DECLARE
  s text := current_setting('sciget.cdm_schema');
  people bigint;
  class text;
BEGIN
  IF current_setting('sciget.action') NOT IN ('plan', 'apply', 'restore') THEN
    RAISE EXCEPTION 'action must be plan, apply or restore';
  END IF;
  EXECUTE format('SELECT value FROM %I.sciget_vre_metadata WHERE key = ''data_classification''', s) INTO class;
  IF class IS DISTINCT FROM 'synthetic-and-open-only' THEN
    RAISE EXCEPTION 'Refusing: this database is not marked synthetic-and-open-only';
  END IF;
  EXECUTE format('SELECT count(*) FROM %I.person', s) INTO people;
  IF people <> current_setting('sciget.expect_people')::bigint THEN
    RAISE EXCEPTION 'Refusing: %.person has % rows, but expect_people is %', s, people, current_setting('sciget.expect_people');
  END IF;
END $$;
SELECT :'action' = 'restore' AS do_restore, :'action' = 'plan' AS do_plan \gset
\if :do_restore
DO $$
DECLARE
  s text := current_setting('sciget.cdm_schema');
  r record;
  n bigint;
BEGIN
  EXECUTE format('ANALYZE %I.sciget_dangling_visit_keys', s);
  FOR r IN EXECUTE format('SELECT table_name, column_name, count(*) AS saved FROM %I.sciget_dangling_visit_keys GROUP BY 1, 2', s) LOOP
    EXECUTE format(
      'UPDATE %1$I.%2$I t SET %3$I = k.original_value FROM %1$I.sciget_dangling_visit_keys k
       WHERE k.table_name = %2$L AND k.column_name = %3$L AND t.%4$I = k.record_id AND t.%3$I IS NULL',
      s, r.table_name, r.column_name, r.table_name || '_id');
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n <> r.saved THEN
      RAISE EXCEPTION 'Refusing partial restore of %.%: % saved, % restorable', r.table_name, r.column_name, r.saved, n;
    END IF;
    RAISE NOTICE 'Restored % values in %.%', n, r.table_name, r.column_name;
  END LOOP;
  EXECUTE format('DELETE FROM %I.sciget_dangling_visit_keys', s);
END $$;
\else
\ir ../../charts/omop/files/cdm_nullify_dangling_visit_keys.sql
\endif
INSERT INTO :"cdm_schema".sciget_vre_metadata (key, value)
VALUES ('dangling_visit_keys', CASE WHEN :'action' = 'restore' THEN 'preserve' ELSE 'nullify' END)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();
\ir ../../charts/omop/files/cdm_integrity.sql
INSERT INTO :"cdm_schema".sciget_vre_metadata (key, value) VALUES ('integrity_report', :'integrity_report')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();
\if :do_plan
ROLLBACK;
\echo 'Plan only. Rolled back, nothing was changed. Use -v action=apply to commit.'
\else
COMMIT;
\endif
