-- Disable every session role that changed itself, and print the names. server.sh
-- runs this only while the shared catalogs are larger than any normal use makes them.
--
-- The hub writes a role, its settings and its membership in one transaction, so
-- the three rows carry one transaction ID (xmin). A session cannot change the
-- membership. Whatever it changes on itself gets another ID, also when it then
-- restores the first values. A change that is not committed shows as a lock.
SET lock_timeout = '500ms';
SET statement_timeout = '10s';
SELECT COALESCE(array_agg(role.rolname), '{}') AS changed
FROM pg_authid AS role
JOIN pg_auth_members AS made ON made.member = role.oid AND made.roleid = 'tre_reader'::regrole
WHERE starts_with(role.rolname, 'tre_s_')
  AND (role.rolcanlogin OR EXISTS (SELECT FROM pg_stat_activity WHERE usesysid = role.oid))
  AND (role.xmin <> made.xmin
    OR NOT EXISTS (SELECT FROM pg_db_role_setting AS s
                   WHERE s.setrole = role.oid AND s.setdatabase = 0 AND s.xmin = made.xmin)
    OR EXISTS (SELECT FROM pg_db_role_setting AS s WHERE s.setrole = role.oid AND s.setdatabase <> 0)
    OR EXISTS (SELECT FROM pg_locks JOIN pg_stat_activity USING (pid)
               WHERE usesysid = role.oid AND mode = 'RowExclusiveLock'
                 AND relation IN ('pg_authid'::regclass, 'pg_db_role_setting'::regclass))) \gset

-- Before the role is disabled, to free the lock on it, and after that for a late login.
SELECT count(pg_terminate_backend(pid)) AS ended FROM pg_stat_activity
WHERE usename = ANY (:'changed'::name[]) \gset
SELECT format('ALTER ROLE %I NOLOGIN', name) FROM unnest(:'changed'::name[]) AS name \gexec
SELECT count(pg_terminate_backend(pid)) AS ended FROM pg_stat_activity
WHERE usename = ANY (:'changed'::name[]) \gset
-- The settings may be large, and the role stays for hours. Autovacuum frees them.
SELECT format('ALTER ROLE %I %s RESET ALL', rolname, 'IN DATABASE ' || quote_ident(datname))
FROM pg_db_role_setting JOIN pg_roles ON pg_roles.oid = setrole LEFT JOIN pg_database ON pg_database.oid = setdatabase
WHERE rolname = ANY (:'changed'::name[]) \gexec
SELECT rolname FROM pg_roles WHERE rolname = ANY (:'changed'::name[]) AND NOT rolcanlogin;
