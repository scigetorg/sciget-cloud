-- Cluster-wide roles and database access. Runs on every start.
\set VERBOSITY terse
\getenv superuser_password TRE_SUPERUSER_PASSWORD
\getenv owner_password TRE_OWNER_PASSWORD
\getenv broker_password TRE_BROKER_PASSWORD
SET password_encryption = 'scram-sha-256';

SELECT format('CREATE ROLE %I', name)
FROM unnest(ARRAY['tre_owner', 'tre_reader', 'tre_broker']) AS name
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = name) \gexec

SELECT format('ALTER ROLE postgres WITH PASSWORD %L', :'superuser_password') \gexec
-- Whether it can log in is set by the last step of bootstrap.sh: with the airlock on,
-- only while a load is open.
SELECT format('ALTER ROLE tre_owner WITH NOSUPERUSER NOCREATEDB NOCREATEROLE '
  'NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 8 PASSWORD %L', :'owner_password') \gexec
SELECT format('ALTER ROLE tre_broker WITH LOGIN NOSUPERUSER NOCREATEDB CREATEROLE '
  'NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 8 PASSWORD %L', :'broker_password') \gexec
ALTER ROLE tre_reader WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS PASSWORD NULL;

GRANT tre_reader TO tre_broker WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
GRANT pg_signal_backend, pg_use_reserved_connections TO tre_broker;
-- To see how long a session's statement has run. A session can raise its own
-- statement_timeout, so the broker cancels what runs past the limit.
GRANT pg_read_all_stats TO tre_broker;
-- temp_file_limit is superuser-only; the broker sets it on each session role.
GRANT SET ON PARAMETER temp_file_limit TO tre_broker;

SELECT 'CREATE DATABASE tre TEMPLATE template0'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'tre') \gexec

SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', datname) FROM pg_database \gexec
GRANT CONNECT ON DATABASE tre TO tre_reader, tre_broker;
GRANT CONNECT, TEMPORARY ON DATABASE tre TO tre_owner;
