-- What the airlock adds to the tre database while it is on, see docs/tre-airlock.md.
-- Runs on every start, as one transaction.
\set VERBOSITY terse
\getenv airlock_password TRE_AIRLOCK_PASSWORD
SET password_encryption = 'scram-sha-256';

SELECT format('CREATE ROLE %I', name)
FROM unnest(ARRAY['tre_submitter', 'tre_airlock']) AS name
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = name) \gexec

ALTER ROLE tre_submitter WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS PASSWORD NULL;
SELECT format('ALTER ROLE tre_airlock WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
  'NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD %L', :'airlock_password') \gexec
GRANT CONNECT ON DATABASE tre TO tre_airlock;
-- By this the hub's broker sees that the airlock is on, and adds each new session
-- role to the group. A session that is open already does not get the right to submit.
GRANT tre_submitter TO tre_broker WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;

-- Of the superuser, not of tre_owner, so that no load of data can change it.
CREATE SCHEMA IF NOT EXISTS airlock;

CREATE TABLE IF NOT EXISTS airlock.submission (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  budget       integer GENERATED ALWAYS AS IDENTITY (MINVALUE 1 MAXVALUE 100 NO CYCLE),
  session_role name NOT NULL DEFAULT session_user,
  submitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  entrypoint   text NOT NULL CHECK (entrypoint IN ('psql', 'python3')),
  purpose      text NOT NULL CHECK (octet_length(purpose) BETWEEN 20 AND 2000),
  code         text NOT NULL CHECK (octet_length(code) BETWEEN 1 AND 32768)
);
GRANT USAGE ON SCHEMA airlock TO tre_submitter;
GRANT INSERT (entrypoint, purpose, code) ON airlock.submission TO tre_submitter;

-- One row: when the budget was last set back.
CREATE TABLE IF NOT EXISTS airlock.budget_reset (
  one boolean PRIMARY KEY DEFAULT true CHECK (one),
  at  timestamptz NOT NULL
);
INSERT INTO airlock.budget_reset (at) VALUES ('-infinity') ON CONFLICT DO NOTHING;

-- Sets the budget back, and says whether it did. The budget is a sequence, which no
-- transaction holds, so a session with an open insert cannot stop this. Rows that were
-- removed keep their space while an old snapshot is open: hence the limit on the size.
CREATE OR REPLACE FUNCTION airlock.reset_budget() RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  moment timestamptz;
BEGIN
  -- Two calls at the same time: the second one waits here, and then sees the first.
  PERFORM FROM airlock.budget_reset FOR UPDATE;
  moment := clock_timestamp();
  -- A time in the future comes from a clock that was set back, and must not block.
  UPDATE airlock.budget_reset SET at = moment
  WHERE (at <= moment - interval '60 s' OR at > moment)
    AND pg_total_relation_size('airlock.submission') < 64 * 1024 * 1024;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  PERFORM setval(pg_get_serial_sequence('airlock.submission', 'budget'), 1, false);
  RETURN true;
END $$;
REVOKE ALL ON FUNCTION airlock.reset_budget() FROM PUBLIC;

GRANT USAGE ON SCHEMA airlock TO tre_airlock;
GRANT SELECT, DELETE ON airlock.submission TO tre_airlock;
GRANT EXECUTE ON FUNCTION airlock.reset_budget() TO tre_airlock;
