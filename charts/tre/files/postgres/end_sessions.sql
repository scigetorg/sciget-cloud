-- End every research session and every run of the airlock, and print how many of their roles could log
-- in. server.sh runs this after each start and when the shared catalogs have grown. session_roles has the
-- names of these roles. Which of them did it is not certain: a change that is rolled back leaves no trace.
-- No other role is touched.
-- For run_sql() of server.sh: the file could be opened. Before every statement.
\warn begun
\set roles `awk -f /opt/tre-postgres/list_roles.awk /opt/tre-postgres/session_roles`
\if :SHELL_ERROR
DO $$ BEGIN RAISE EXCEPTION 'the list of the session roles is not whole'; END $$;
\quit
\endif
-- For the block below, in which psql replaces nothing.
SELECT set_config('tre.roles', :'roles', false) AS roles \gset
SET client_min_messages = error;
SET statement_timeout = '5s';
SET lock_timeout = '500ms';
SELECT count(*) AS enabled FROM pg_roles WHERE rolname ~ :'roles' AND rolcanlogin \gset

-- First, because this stops the growth and frees the locks on the roles.
SELECT count(pg_terminate_backend(pid)) AS ended FROM pg_stat_activity
WHERE usename ~ :'roles' \gset
-- In random order: a role that is changed at this moment is an error here, which
-- calls for another run, and must not keep the same others from their turn each
-- time. A verifier of the hub has 133 characters. A session can set one of megabytes.
SELECT format('ALTER ROLE %I NOLOGIN %s', rolname, CASE WHEN length(rolpassword) >= 1000 THEN 'PASSWORD NULL' END)
FROM pg_authid
WHERE rolname ~ :'roles' AND (rolcanlogin OR length(rolpassword) >= 1000)
ORDER BY random() \gexec
-- For the logins in between. This one waits for their end, but not for longer.
SELECT count(pg_terminate_backend(pid, 2000)) AS ended FROM pg_stat_activity
WHERE usename ~ :'roles' \gset
-- What is left calls for another run: a connection that has not ended in that time, or
-- a role that the hub has made meanwhile.
DO $$
DECLARE
  roles int := (SELECT count(*) FROM pg_roles WHERE rolname ~ current_setting('tre.roles') AND rolcanlogin);
  connections int := (SELECT count(*) FROM pg_stat_activity WHERE usename ~ current_setting('tre.roles'));
BEGIN
  IF roles + connections > 0 THEN
    RAISE EXCEPTION 'left are % session roles that can log in and % connections', roles, connections;
  END IF;
END $$;
\echo :enabled
