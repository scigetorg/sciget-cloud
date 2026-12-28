-- Give back the space that ended sessions took in the shared catalogs. server.sh runs
-- this after end_sessions.sql. At any other time it ends every research session too. It fails when Postgres
-- counts old versions in a table that is still large. A success does not say that none
-- are left: the count is an estimate. server.sh looks at the size.
-- For run_sql() of server.sh: the file could be opened. Before every statement.
\warn begun
\set roles `awk -f /opt/tre-postgres/list_roles.awk /opt/tre-postgres/session_roles`
\if :SHELL_ERROR
DO $$ BEGIN RAISE EXCEPTION 'the list of the session roles is not whole'; END $$;
\quit
\endif
\set catalogs `awk -f /opt/tre-postgres/list_catalogs.awk /opt/tre-postgres/shared_catalogs`
\if :SHELL_ERROR
DO $$ BEGIN RAISE EXCEPTION 'the list of the shared catalogs is not whole'; END $$;
\endif
SET client_min_messages = error;
SET statement_timeout = '8s';
-- Longer than deadlock_timeout, after which an autovacuum makes way. No longer,
-- because a login waits while REINDEX waits.
SET lock_timeout = '2s';
-- What a disabled role has set stays until the role is dropped. Reset as that role,
-- this leaves temp_file_limit, and what makes the plans of a run readable, for a login
-- that was let in before the role was disabled.
-- A role may only reset what this connection knows, so also the settings of plpgsql.
LOAD 'plpgsql';
SELECT format('SET ROLE %I', rolname),
  format('ALTER ROLE CURRENT_USER %s RESET ALL', 'IN DATABASE ' || quote_ident(datname)),
  'RESET ROLE'
FROM pg_db_role_setting JOIN pg_roles AS role ON role.oid = setrole
LEFT JOIN pg_database AS base ON base.oid = setdatabase
WHERE rolname ~ :'roles' AND NOT rolcanlogin
  AND EXISTS (SELECT FROM unnest(setconfig) AS setting WHERE setting !~ '^(temp_file_limit=|auto_explain[.])') \gexec
-- VACUUM keeps each old version that an open transaction may still see, also of another
-- database. So print who has the oldest: by its snapshot, or by what it has written.
SELECT format('Old versions may be kept for pid %s (%s), at work since %s', pid, coalesce(usename, backend_type), xact_start::timestamptz(0))
FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND (backend_xmin IS NOT NULL OR backend_xid IS NOT NULL)
ORDER BY greatest(age(backend_xmin), age(backend_xid)) DESC, xact_start LIMIT 3;
-- One statement for each table and index, small ones first. So a try that fails has done what came
-- before, and the next one goes on from there. Each may take 8 s and one more for each MiB, or a large
-- table on a slow disk would never be done. That is long enough for a login that Postgres had let in
-- before the sessions ended and that appears only now, so they end once more before each statement.
\set end 'DO $$ BEGIN PERFORM pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename ~ ' :'roles' '; END $$'
SELECT format('SET statement_timeout = ''%s s''', 8 + size / 1048576), :'end', format('VACUUM %s', name)
FROM (SELECT oid::regclass AS name, pg_total_relation_size(oid) AS size FROM pg_class
  WHERE oid IN (:catalogs) AND relkind = 'r') AS main ORDER BY size \gexec
-- VACUUM does not shorten a table with a row in use on its last page, which is where a small
-- change leaves it. It is no error either when it keeps old versions. Then this is one, after
-- the other tables, because a rewrite would copy them.
SELECT format('SET statement_timeout = ''%s s''', 8 + size / 1048576), :'end',
  format(CASE WHEN dead > 0 THEN 'DO $$ BEGIN RAISE EXCEPTION ''%s has %s old versions that an open transaction may still see''; END $$'
    ELSE 'VACUUM FULL %s' END, name, dead)
FROM (SELECT main.oid::regclass AS name, pg_total_relation_size(main.oid) AS size,
    pg_stat_get_dead_tuples(main.oid) + coalesce(pg_stat_get_dead_tuples(toast.oid), 0) AS dead
  FROM pg_class AS main LEFT JOIN pg_class AS toast ON toast.oid = main.reltoastrelid
  WHERE main.oid IN (:catalogs) AND main.relkind = 'r'
    AND pg_relation_size(main.oid) + coalesce(pg_relation_size(toast.oid), 0) > 262144) AS large
ORDER BY dead > 0, size \gexec
-- Nor does VACUUM make an index smaller.
SELECT format('SET statement_timeout = ''%s s''', 8 + pg_relation_size(oid) / 1048576), :'end', format('REINDEX INDEX %s', oid::regclass)
FROM pg_class WHERE oid IN (:catalogs) AND relkind = 'i' AND pg_relation_size(oid) > 262144
ORDER BY pg_relation_size(oid) \gexec
