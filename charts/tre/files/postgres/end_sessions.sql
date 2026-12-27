-- End every research session, and print how many roles could log in. server.sh runs this
-- after each start and when the shared catalogs have grown. Every role that logs in by the rule in
-- pg_hba_sessions.conf must match here: with one more kind, extend each tre_s_ in this file, in
-- reclaim_catalogs.sql and in who_changed() of server.sh. Which session did it is not certain: a change
-- that is rolled back leaves no trace. No other role is touched.
-- For run_sql() of server.sh: the file could be opened. Before every statement.
\warn begun
SET client_min_messages = error;
SET statement_timeout = '5s';
SET lock_timeout = '500ms';
SELECT count(*) AS enabled FROM pg_roles WHERE starts_with(rolname, 'tre_s_') AND rolcanlogin \gset

-- First, because this stops the growth and frees the locks on the roles.
SELECT count(pg_terminate_backend(pid)) AS ended FROM pg_stat_activity
WHERE starts_with(usename, 'tre_s_') \gset
-- In random order: a role that is changed at this moment is an error here, which
-- calls for another run, and must not keep the same others from their turn each
-- time. A verifier of the hub has 133 characters. A session can set one of megabytes.
SELECT format('ALTER ROLE %I NOLOGIN %s', rolname, CASE WHEN length(rolpassword) >= 1000 THEN 'PASSWORD NULL' END)
FROM pg_authid
WHERE starts_with(rolname, 'tre_s_') AND (rolcanlogin OR length(rolpassword) >= 1000)
ORDER BY random() \gexec
-- For the logins in between. This one waits for their end, but not for longer.
SELECT count(pg_terminate_backend(pid, 2000)) AS ended FROM pg_stat_activity
WHERE starts_with(usename, 'tre_s_') \gset
-- What is left calls for another run: a connection that has not ended in that time, or
-- a role that the hub has made meanwhile.
DO $$
DECLARE
  roles int := (SELECT count(*) FROM pg_roles WHERE starts_with(rolname, 'tre_s_') AND rolcanlogin);
  connections int := (SELECT count(*) FROM pg_stat_activity WHERE starts_with(usename, 'tre_s_'));
BEGIN
  IF roles + connections > 0 THEN
    RAISE EXCEPTION 'left are % session roles that can log in and % connections', roles, connections;
  END IF;
END $$;
\echo :enabled
