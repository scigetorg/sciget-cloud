-- With the airlock off: its logins, its grants, its runs and what was not taken in go. Runs
-- on every start, as one transaction, and does nothing in a database that never had the
-- airlock, except that tre_owner has its login. Roles and schema are looked for one by one,
-- because a restored database can have either without the other.
\set VERBOSITY terse
\getenv data_classification TRE_DATA_CLASSIFICATION

SELECT 'ALTER ROLE tre_airlock WITH NOLOGIN NOCREATEROLE PASSWORD NULL'
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tre_airlock') \gexec

-- The runs. Nothing is connected during the bootstrap.
SELECT format('DROP OWNED BY %1$I; DROP ROLE %1$I', rolname)
FROM pg_roles WHERE rolname ~ '^tre_[rw]_' \gexec

-- What the login of the airlock was given, tre_submitter from every session role, and last
-- from the broker its right to give that to new ones.
SELECT format('REVOKE %I FROM %I GRANTED BY %I CASCADE',
  pg_get_userbyid(roleid), pg_get_userbyid(member), pg_get_userbyid(grantor))
FROM pg_auth_members WHERE roleid = to_regrole('tre_submitter') OR member = to_regrole('tre_airlock')
ORDER BY pg_get_userbyid(member) = 'tre_broker' \gexec

-- Every grant to them, on the database, on settings and in it. With tre_log_reader goes its
-- function, which airlock.sql creates each time.
SELECT format('DROP OWNED BY %I', rolname) FROM pg_roles
WHERE rolname IN ('tre_submitter', 'tre_airlock', 'tre_runner', 'tre_run_writer', 'tre_log_reader') \gexec

SELECT format('TRUNCATE %s', oid::regclass) FROM pg_class
WHERE relnamespace = to_regnamespace('airlock') AND relkind = 'r'
  AND relname IN ('submission', 'claim', 'collection', 'output') \gexec

-- Without the airlock nobody says when data is loaded. So a load is open from here on, and
-- has to be closed before a run after the airlock is on again.
SELECT format('UPDATE airlock.dataset SET sealed_at = clock_timestamp(), data_classification = %L'
    ' WHERE sealed_at IS NULL AND dataset IS NOT NULL', :'data_classification'),
  'INSERT INTO airlock.dataset SELECT WHERE NOT EXISTS (SELECT FROM airlock.dataset WHERE sealed_at IS NULL)'
WHERE to_regclass('airlock.dataset') IS NOT NULL \gexec
ALTER ROLE tre_owner LOGIN;
