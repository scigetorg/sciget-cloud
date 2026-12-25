-- Give back the space that ended sessions took in the shared catalogs. server.sh
-- runs this after end_sessions.sql. It is safe at any other time too.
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
WHERE rolname ~ '^tre_[srw]_' AND NOT rolcanlogin
  AND EXISTS (SELECT FROM unnest(setconfig) AS setting WHERE setting !~ '^(temp_file_limit=|auto_explain[.])') \gexec
VACUUM pg_db_role_setting, pg_authid;
-- VACUUM does not make an index smaller.
SELECT format('REINDEX INDEX %s', indexrelid::regclass) FROM pg_class JOIN pg_index ON indrelid IN (pg_class.oid, reltoastrelid)
WHERE pg_class.oid IN ('pg_db_role_setting'::regclass, 'pg_authid'::regclass)
  AND pg_relation_size(indexrelid) > 1048576 \gexec
