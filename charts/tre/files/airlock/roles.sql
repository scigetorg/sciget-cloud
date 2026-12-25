-- The login roles and who may connect. Runs on every start.
\set VERBOSITY terse
\getenv controller_password AIRLOCK_CONTROLLER_PASSWORD
\getenv web_password AIRLOCK_WEB_PASSWORD
\getenv backup_password AIRLOCK_BACKUP_PASSWORD
SET password_encryption = 'scram-sha-256';

ALTER ROLE postgres WITH PASSWORD NULL;

SELECT format('CREATE ROLE %I', name)
FROM unnest(ARRAY['airlock_controller', 'airlock_web', 'airlock_backup']) AS name
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = name) \gexec

SELECT format('ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
  'NOREPLICATION NOBYPASSRLS PASSWORD %L', name, password)
FROM (VALUES ('airlock_controller', :'controller_password'), ('airlock_web', :'web_password'),
             ('airlock_backup', :'backup_password')) AS login (name, password) \gexec

-- The chart makes none of them a member of another role.
SELECT format('REVOKE %I FROM %I GRANTED BY %I CASCADE', pg_get_userbyid(m.roleid), pg_get_userbyid(m.member), pg_get_userbyid(m.grantor))
FROM pg_auth_members m
WHERE m.member IN ('airlock_controller'::regrole, 'airlock_web'::regrole, 'airlock_backup'::regrole) \gexec

SELECT 'CREATE DATABASE airlock TEMPLATE template0'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'airlock') \gexec

SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', datname) FROM pg_database \gexec
GRANT CONNECT ON DATABASE airlock TO airlock_controller, airlock_web, airlock_backup;
