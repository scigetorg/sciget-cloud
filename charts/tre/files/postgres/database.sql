-- Schemas, grants and revocations inside the tre database. Runs on every start.
\set VERBOSITY terse
\getenv data_classification TRE_DATA_CLASSIFICATION

REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- PUBLIC may execute these by default. Large objects are writable storage;
-- advisory locks and pg_notify are signals between sessions. pg_export_snapshot
-- writes a file into the data volume at each call, and pg_logical_emit_message
-- as much write-ahead log as its argument is long. No limit counts either.
SELECT format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', oid::regprocedure)
FROM pg_proc
WHERE pronamespace = 'pg_catalog'::regnamespace
  AND (proname ~ '^(lo_|pg_advisory_|pg_try_advisory_)'
       OR proname IN ('loread', 'lowrite', 'pg_notify', 'pg_export_snapshot',
                       'pg_logical_emit_message')) \gexec

-- No DO blocks for sessions: a statement that fails inside a block that catches
-- the error is in no log, and the error text can carry data.
REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC;
GRANT USAGE ON LANGUAGE plpgsql TO tre_owner;

CREATE SCHEMA IF NOT EXISTS cdm;
CREATE SCHEMA IF NOT EXISTS vocab;
ALTER SCHEMA cdm OWNER TO tre_owner;
ALTER SCHEMA vocab OWNER TO tre_owner;
GRANT USAGE ON SCHEMA cdm, vocab TO tre_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA cdm, vocab TO tre_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE tre_owner IN SCHEMA cdm, vocab
  GRANT SELECT ON TABLES TO tre_reader;

CREATE TABLE IF NOT EXISTS cdm.tre_metadata (
  key text PRIMARY KEY,
  value text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON cdm.tre_metadata TO tre_reader;
INSERT INTO cdm.tre_metadata (key, value)
VALUES ('data_classification', :'data_classification')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()
WHERE tre_metadata.value <> EXCLUDED.value;
