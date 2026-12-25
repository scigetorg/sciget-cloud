-- With the airlock off: its logins, its grants and what was not taken in go. Runs on every
-- start, as one transaction, and does nothing in a database that never had the airlock.
-- Roles and schema are looked for one by one, because a restored database can have either
-- without the other.
\set VERBOSITY terse

SELECT 'ALTER ROLE tre_airlock WITH NOLOGIN PASSWORD NULL'
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tre_airlock') \gexec
SELECT 'REVOKE ALL ON DATABASE tre FROM tre_airlock'
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tre_airlock') \gexec

-- From every session role, and last from the broker its right to give it to new ones.
SELECT format('REVOKE tre_submitter FROM %I GRANTED BY %I CASCADE', pg_get_userbyid(member), pg_get_userbyid(grantor))
FROM pg_auth_members WHERE roleid = to_regrole('tre_submitter')
ORDER BY pg_get_userbyid(member) = 'tre_broker' \gexec

SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA airlock FROM %1$I;'
  'REVOKE ALL ON ALL FUNCTIONS IN SCHEMA airlock FROM %1$I;'
  'REVOKE ALL ON SCHEMA airlock FROM %1$I', rolname)
FROM pg_roles
WHERE rolname IN ('tre_submitter', 'tre_airlock') AND to_regnamespace('airlock') IS NOT NULL \gexec

SELECT 'TRUNCATE airlock.submission'
WHERE to_regclass('airlock.submission') IS NOT NULL \gexec
