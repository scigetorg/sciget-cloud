-- Give back the space that ended sessions took in the shared catalogs. server.sh
-- runs this after end_sessions.sql. It is safe at any other time too.
SET client_min_messages = error;
SET statement_timeout = '8s';
-- Longer than deadlock_timeout, after which an autovacuum makes way. No longer,
-- because a login waits while REINDEX waits.
SET lock_timeout = '2s';
-- What a disabled role has set stays until the role is dropped. Reset as that role,
-- this leaves temp_file_limit, for a login that was let in before the role was disabled.
SELECT format('SET ROLE %I', rolname),
  format('ALTER ROLE CURRENT_USER %s RESET ALL', 'IN DATABASE ' || quote_ident(datname)),
  'RESET ROLE'
FROM pg_db_role_setting JOIN pg_roles AS role ON role.oid = setrole
LEFT JOIN pg_database AS base ON base.oid = setdatabase
WHERE starts_with(rolname, 'tre_s_') AND NOT rolcanlogin
  AND (setdatabase <> 0 OR pg_column_size(setconfig) > 1000) \gexec
VACUUM pg_db_role_setting, pg_authid;
-- VACUUM does not make an index smaller.
SELECT format('REINDEX TABLE %s', oid::regclass) FROM pg_class
WHERE oid IN ('pg_db_role_setting'::regclass, 'pg_authid'::regclass)
  AND pg_indexes_size(oid) + pg_indexes_size(reltoastrelid) > 1048576 \gexec
