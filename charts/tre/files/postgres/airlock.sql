-- What the airlock adds to the tre database while it is on, see docs/tre-airlock.md.
-- Runs on every start, as one transaction, together with the test fixture if that is loaded.
\set VERBOSITY terse
\getenv airlock_password TRE_AIRLOCK_PASSWORD
\getenv data_classification TRE_DATA_CLASSIFICATION
SET password_encryption = 'scram-sha-256';

SELECT format('CREATE ROLE %I', name)
FROM unnest(ARRAY['tre_submitter', 'tre_airlock', 'tre_runner', 'tre_run_writer', 'tre_log_reader']) AS name
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = name) \gexec

SELECT format('ALTER ROLE %I WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL', name)
FROM unnest(ARRAY['tre_submitter', 'tre_runner', 'tre_run_writer', 'tre_log_reader']) AS name \gexec
SELECT format('ALTER ROLE tre_airlock WITH LOGIN NOSUPERUSER NOCREATEDB CREATEROLE '
  'NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD %L', :'airlock_password') \gexec
GRANT CONNECT ON DATABASE tre TO tre_airlock, tre_run_writer;
-- For the two roles of a run: tre_r_ is in the first two groups, tre_w_ in the third.
GRANT tre_reader, tre_runner, tre_run_writer TO tre_airlock WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
-- To close them, and to end what a run keeps going, as the hub's broker does for sessions.
GRANT pg_signal_backend, pg_read_all_stats, pg_use_reserved_connections TO tre_airlock;
GRANT EXECUTE ON FUNCTION pg_ls_tmpdir() TO tre_airlock;
-- Only a superuser sets these otherwise, so a run cannot change what it gets.
GRANT SET ON PARAMETER temp_file_limit, auto_explain.log_format, auto_explain.log_verbose,
  auto_explain.log_analyze, auto_explain.log_timing TO tre_airlock;
-- By this the hub's broker sees that the airlock is on, and adds each new session
-- role to the group. A session that is open already does not get the right to submit.
GRANT tre_submitter TO tre_broker WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;

-- Of the superuser, not of tre_owner, so that no load of data can change it.
CREATE SCHEMA IF NOT EXISTS airlock;

CREATE TABLE IF NOT EXISTS airlock.submission (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  budget       integer GENERATED ALWAYS AS IDENTITY (MINVALUE 1 MAXVALUE 100 NO CYCLE),
  session_role name NOT NULL DEFAULT session_user,
  submitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  entrypoint   text NOT NULL CHECK (entrypoint IN ('psql', 'python3')),
  purpose      text NOT NULL CHECK (octet_length(purpose) BETWEEN 20 AND 2000),
  code         text NOT NULL CHECK (octet_length(code) BETWEEN 1 AND 32768)
);
GRANT USAGE ON SCHEMA airlock TO tre_submitter;
GRANT INSERT (entrypoint, purpose, code) ON airlock.submission TO tre_submitter;

-- When the budget was last set back, in microseconds since 1970. A sequence, as the budget
-- is one: a reset that is undone or cancelled gives new attempts, so its time must stay too.
CREATE SEQUENCE IF NOT EXISTS airlock.budget_reset_at MINVALUE 0;

-- Sets the budget back, and says whether it did. No transaction holds a sequence, so a
-- session with an open insert cannot stop this. Rows that were removed keep their space
-- while an old snapshot is open: hence the limit on the size.
CREATE OR REPLACE FUNCTION airlock.reset_budget() RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  moment bigint;
BEGIN
  -- Two calls at the same time: the second one waits here, and then sees the first.
  -- Sessions may not take advisory locks (database.sql), so none can hold this one.
  PERFORM pg_advisory_xact_lock(1);
  IF pg_total_relation_size('airlock.submission') >= 64 * 1024 * 1024 THEN
    RETURN false;
  END IF;
  -- Only now, because the size can wait for a lock on the table.
  moment := extract(epoch FROM clock_timestamp()) * 1000000;
  IF moment < (SELECT last_value FROM airlock.budget_reset_at) + 60 * 1000000 THEN
    RETURN false;
  END IF;
  -- The time first: whatever ends this between the two gives no attempts too many.
  PERFORM setval('airlock.budget_reset_at', moment);
  PERFORM setval(pg_get_serial_sequence('airlock.submission', 'budget'), 1, false);
  RETURN true;
END $$;

GRANT USAGE ON SCHEMA airlock TO tre_airlock;
GRANT SELECT, DELETE ON airlock.submission TO tre_airlock;
GRANT EXECUTE ON FUNCTION airlock.reset_budget() TO tre_airlock;

-- The run. One claim for each reader role, and one collection for each writer role.
CREATE TABLE IF NOT EXISTS airlock.claim (
  reader_role name PRIMARY KEY,
  pod_uid     uuid NOT NULL,
  generation  integer NOT NULL,
  entrypoint  text NOT NULL,
  code_sha256 text NOT NULL,
  at          timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS airlock.collection (
  writer_role name PRIMARY KEY DEFAULT session_user,
  pod_uid     uuid NOT NULL,
  files       integer NOT NULL CHECK (files BETWEEN 1 AND 10),
  at          timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- Without a foreign key: its check would run a statement inside the COPY, and put a record
-- into the evidence that nobody wrote.
CREATE TABLE IF NOT EXISTS airlock.output (
  writer_role name NOT NULL DEFAULT session_user,
  name        text NOT NULL,
  content     bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 262144),
  PRIMARY KEY (writer_role, name)
);
GRANT SELECT, DELETE ON airlock.claim, airlock.collection, airlock.output TO tre_airlock;
GRANT USAGE ON SCHEMA airlock TO tre_runner, tre_run_writer;
GRANT INSERT (pod_uid, files) ON airlock.collection TO tre_run_writer;
GRANT INSERT (name, content) ON airlock.output TO tre_run_writer;

-- The loads of the data. A generation is open without its three names, closed with them,
-- and sealed with sealed_at.
CREATE TABLE IF NOT EXISTS airlock.dataset (
  generation          integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  opened_at           timestamptz NOT NULL DEFAULT clock_timestamp(),
  dataset             text CHECK (dataset <> ''),
  dataset_version     text CHECK (dataset_version <> ''),
  vocabulary_version  text CHECK (vocabulary_version <> ''),
  data_classification text CHECK (data_classification <> ''),
  sealed_at           timestamptz,
  CHECK (num_nonnulls(dataset, dataset_version, vocabulary_version) IN (0, 3)),
  CHECK (sealed_at IS NULL OR num_nulls(dataset, data_classification) = 0)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_load ON airlock.dataset ((true)) WHERE sealed_at IS NULL;
GRANT SELECT ON airlock.dataset TO tre_airlock;

-- These two are for an operator, who is the superuser.
CREATE OR REPLACE FUNCTION airlock.open_load() RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  opened integer;
BEGIN
  INSERT INTO airlock.dataset DEFAULT VALUES RETURNING generation INTO opened;
  ALTER ROLE tre_owner LOGIN;
  RETURN opened;
END $$;

CREATE OR REPLACE FUNCTION airlock.close_load(load integer, dataset text, dataset_version text, vocabulary_version text)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF num_nulls($2, $3, $4) > 0 OR '' IN ($2, $3, $4) THEN
    RAISE EXCEPTION 'a load needs the names of the dataset, its version and the version of the vocabulary';
  END IF;
  UPDATE airlock.dataset AS d SET dataset = $2, dataset_version = $3, vocabulary_version = $4
  WHERE d.generation = $1 AND d.sealed_at IS NULL AND d.dataset IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'load % is not open', $1;
  END IF;
  ALTER ROLE tre_owner NOLOGIN;
END $$;

-- The claim. It works once for each reader role, and only while the generation that was
-- reserved is the newest. Its lock and the one that open_load needs exclude each other.
CREATE OR REPLACE FUNCTION airlock.start_run(pod_uid uuid, generation integer, entrypoint text, code_sha256 text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET auto_explain.log_min_duration = -1 AS $f$
BEGIN
  -- With a snapshot from before the lock, a claim could miss a load that was opened meanwhile.
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'a claim needs the isolation level read committed';
  END IF;
  LOCK TABLE airlock.dataset IN SHARE MODE;
  IF $2 IS DISTINCT FROM (SELECT CASE WHEN d.sealed_at IS NOT NULL THEN d.generation END
                          FROM airlock.dataset d ORDER BY d.generation DESC LIMIT 1) THEN
    RAISE EXCEPTION 'the data has changed';
  END IF;
  INSERT INTO airlock.claim VALUES (session_user, $1, $2, $3, $4);
END $f$;

-- The evidence: every record of the audit log, line by line, of each connection that was
-- authorised as one of the two roles of `execution`, or from one of `addresses`. From the
-- statement 'airlock begin <execution>' to 'airlock end <execution> <mark>'. It reads
-- `first_file` and the later ones. Without the end so far it fails with P0002, and the
-- caller tries again.
CREATE OR REPLACE FUNCTION airlock.run_log(execution text, first_file text, mark text, addresses inet[])
RETURNS SETOF text LANGUAGE plpgsql SECURITY DEFINER STRICT
SET search_path = pg_catalog, pg_temp SET auto_explain.log_min_duration = -1 AS $$
DECLARE
  most_read constant bigint := 4294967296;
  most_returned constant bigint := 4194304;
  piece_size constant bigint := 4194304;
  -- What is looked at of a line. All that is compared below is shorter.
  head constant integer := 1000;
  audit_name constant text := '^audit-[0-9]{8}T[0-9]{6}[.]log$';
  -- Session, role, database, address and the message, after log_line_prefix in postgresql.conf.
  form constant text := '^time=\d{4}-\d\d-\d\d \d\d:\d\d:\d\d[.]\d{3} UTC pid=\d+ session=([0-9a-f]+[.][0-9a-f]+)'
    ' line=\d+ role=([^ ]*) db=([^ ]*) client=([^ ]*) ([A-Z]+:  .*)$';
  begins constant text := format('LOG:  statement: SELECT ''airlock begin %s''', execution);
  ends constant text := format('LOG:  statement: SELECT ''airlock end %s %s''', execution, mark);
  restarted constant text[] := ARRAY['LOG:  database system is ready to accept connections',
    'LOG:  all server processes terminated; reinitializing'];
  run_roles constant text[] := ARRAY['tre_r_' || execution, 'tre_w_' || execution];
  hosts constant text[] := ARRAY(SELECT host(address) FROM unnest(addresses) AS address);
  -- A piece without one of these has nothing to look at.
  words constant text[] := ARRAY[execution] || restarted || ARRAY(SELECT format(' client=%s ', name) FROM unnest(hosts) AS name);
  files text[];
  file text;
  word text;
  line text;
  got text[];
  bytes bytea;
  place bigint;
  piece text;
  rest text;
  found_word boolean;
  begun boolean := false;
  own text[] := '{}';
  wanted boolean := false;
  have_read bigint := 0;
  have_returned bigint := 0;
BEGIN
  IF execution !~ '^[0-9a-f]{32}$' OR mark !~ '^[0-9a-f]{32}$' OR first_file !~ audit_name
     OR cardinality(addresses) NOT BETWEEN 1 AND 8 OR array_position(addresses, NULL) IS NOT NULL
     OR EXISTS (SELECT FROM unnest(addresses) AS address WHERE masklen(address) <> CASE family(address) WHEN 4 THEN 32 ELSE 128 END) THEN
    RAISE EXCEPTION 'run_log: the arguments';
  END IF;
  -- Listed once, so that a rotation meanwhile changes nothing here.
  files := ARRAY(SELECT name FROM pg_ls_logdir() WHERE name ~ audit_name AND name COLLATE "C" >= first_file ORDER BY name COLLATE "C");
  IF files[1] IS DISTINCT FROM first_file THEN
    RAISE EXCEPTION 'run_log: the first file is gone';
  END IF;
  FOREACH file IN ARRAY files LOOP
    place := 0;
    rest := '';
    LOOP
      IF have_read >= most_read THEN
        RAISE EXCEPTION 'run_log: no end within % bytes', most_read;
      END IF;
      bytes := pg_read_binary_file('/var/log/tre-audit/' || file, place, least(piece_size, most_read - have_read), false);
      EXIT WHEN octet_length(bytes) = 0;
      place := place + octet_length(bytes);
      have_read := have_read + octet_length(bytes);
      -- LATIN1 has a character for every byte, so a piece can end anywhere.
      piece := rest || convert_from(bytes, 'LATIN1');
      rest := CASE position(E'\n' IN piece) WHEN 0 THEN piece
        ELSE right(piece, position(E'\n' IN reverse(piece)) - 1) END;
      piece := left(piece, length(piece) - length(rest));
      found_word := wanted;
      FOREACH word IN ARRAY words LOOP
        found_word := found_word OR position(word IN piece) > 0;
      END LOOP;
      -- FOREACH and not a SELECT: auto_explain would log that with the lines in it.
      FOREACH line IN ARRAY CASE WHEN found_word THEN string_to_array(piece, E'\n') ELSE '{}' END LOOP
        CONTINUE WHEN line = '';
        IF starts_with(line, 'time=') THEN
          -- Postgres does not escape the names in the prefix, and who is refused can have
          -- sent any. So a line of another form is nobody's, and no error.
          got := regexp_match(left(line, head), form);
          IF got[2] = 'tre_airlock' AND got[5] = begins THEN
            begun := true;
          ELSIF got[2] = 'tre_airlock' AND got[5] = ends THEN
            IF NOT begun THEN
              RAISE EXCEPTION 'run_log: the beginning is missing';
            END IF;
            RETURN;
          ELSIF begun AND got[2] = '' AND got[4] = '' AND got[5] = ANY (restarted) THEN
            RAISE EXCEPTION 'run_log: the server started or recovered';
          -- The whole form, for the same reason: names have at most 63 bytes, too few to
          -- pose as a login from an address of the pod.
          ELSIF begun AND (got[2] = ANY (run_roles) OR got[4] = ANY (hosts)) AND got[2] <> '' AND got[3] <> ''
            AND substring(got[5] FROM '^LOG:  (?:replication )?connection authorized: user=[^ ]+(?: database=[^ ]+)?(?= application_name=| SSL enabled | GSS |$)')
              IN (format('LOG:  connection authorized: user=%s database=%s', got[2], got[3]),
                  format('LOG:  replication connection authorized: user=%s', got[2])) THEN
            own := own || got[1];
          END IF;
          wanted := coalesce(got[1] = ANY (own), false);
        END IF;
        IF wanted THEN
          have_returned := have_returned + length(line) + 1;
          IF have_returned > most_returned THEN
            RAISE EXCEPTION 'run_log: more than % bytes of records', most_returned;
          END IF;
          RETURN NEXT convert_from(convert_to(line, 'LATIN1'), 'UTF8');
        END IF;
      END LOOP;
      -- One statement can have a line of a gigabyte. Of somebody else's only the head is kept.
      IF length(rest) > piece_size THEN
        IF starts_with(rest, 'time=') THEN
          got := regexp_match(left(rest, head), form);
          wanted := coalesce(got[1] = ANY (own), false);
        END IF;
        IF wanted THEN
          RAISE EXCEPTION 'run_log: more than % bytes of records', most_returned;
        END IF;
        rest := left(rest, head);
      END IF;
    END LOOP;
    IF rest <> '' AND file <> files[cardinality(files)] THEN
      RAISE EXCEPTION 'run_log: a file ends inside a line';
    END IF;
  END LOOP;
  RAISE no_data_found USING MESSAGE = 'run_log: the end is not in the log yet';
END $$;
-- Not a superuser: this role can read the log, and nothing else.
ALTER FUNCTION airlock.run_log(text, text, text, inet[]) OWNER TO tre_log_reader;
GRANT EXECUTE ON FUNCTION pg_ls_logdir(), pg_read_binary_file(text, bigint, bigint, boolean) TO tre_log_reader;
GRANT SET ON PARAMETER auto_explain.log_min_duration TO tre_log_reader;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA airlock FROM PUBLIC;
GRANT EXECUTE ON FUNCTION airlock.start_run(uuid, integer, text, text) TO tre_runner;
GRANT EXECUTE ON FUNCTION airlock.run_log(text, text, text, inet[]), pg_current_logfile() TO tre_airlock;

-- Every connection from before this start has ended, so nothing can write to a load that
-- was closed: seal it. The class is that of the chart.
UPDATE airlock.dataset SET sealed_at = clock_timestamp(), data_classification = :'data_classification'
WHERE sealed_at IS NULL AND dataset IS NOT NULL;
-- The fixture that this transaction made needs no operator, if it is all the data there is.
-- Beside a load that is open it is a part of that. Beside older data it is a load that an
-- operator has to close.
\if :{?fixture_alone}
\if :fixture_alone
INSERT INTO airlock.dataset (dataset, dataset_version, vocabulary_version, data_classification, sealed_at)
SELECT 'generated-fixture', '1', '1', :'data_classification', clock_timestamp()
WHERE NOT EXISTS (SELECT FROM airlock.dataset WHERE sealed_at IS NULL);
\else
INSERT INTO airlock.dataset SELECT WHERE NOT EXISTS (SELECT FROM airlock.dataset WHERE sealed_at IS NULL);
\endif
\endif
INSERT INTO airlock.dataset SELECT WHERE NOT EXISTS (SELECT FROM airlock.dataset);
-- The only role that loads data can log in only while a load is open.
SELECT CASE WHEN EXISTS (SELECT FROM airlock.dataset WHERE sealed_at IS NULL)
  THEN 'ALTER ROLE tre_owner LOGIN' ELSE 'ALTER ROLE tre_owner NOLOGIN' END \gexec
