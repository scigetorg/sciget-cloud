-- The records of the airlock and their rules. docs/tre-airlock.md, "Records", is the contract.
-- Runs on every start, in one transaction and before any client connects. The tables stay.
-- Everything else in the schema is dropped and made again, so that nothing of another
-- version of the chart survives, also not what a restored dump brought back.
\set VERBOSITY terse
SET client_min_messages = warning;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS airlock;

DO $$
DECLARE command text;
BEGIN
  FOR command IN
    SELECT format('DROP TRIGGER %I ON %s', t.tgname, t.tgrelid::regclass)
    FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
    WHERE c.relnamespace = 'airlock'::regnamespace AND NOT t.tgisinternal
  LOOP EXECUTE command; END LOOP;
  FOR command IN
    SELECT format('DROP ROUTINE %s', oid::regprocedure) FROM pg_proc WHERE pronamespace = 'airlock'::regnamespace
  LOOP EXECUTE command; END LOOP;
  FOR command IN
    SELECT format('DROP VIEW %s', oid::regclass) FROM pg_class
    WHERE relnamespace = 'airlock'::regnamespace AND relkind = 'v'
  LOOP EXECUTE command; END LOOP;
END $$;

CREATE TABLE IF NOT EXISTS airlock.generation (
  id      integer PRIMARY KEY,
  cluster bigint NOT NULL,
  reason  text NOT NULL,
  at      timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS airlock.export (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  submission_id uuid NOT NULL UNIQUE,
  generation    integer NOT NULL REFERENCES airlock.generation,
  requester     text NOT NULL,
  session_role  text NOT NULL CHECK (session_role ~ '^tre_s_[0-9a-f]{24}_[0-9a-f]{8}$'),
  submitted_at  timestamptz NOT NULL,
  entrypoint    text NOT NULL CHECK (entrypoint IN ('psql', 'python3')),
  purpose       text NOT NULL,
  code          bytea NOT NULL CHECK (octet_length(code) BETWEEN 1 AND 32768),
  at            timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS airlock.execution (
  export_id       uuid PRIMARY KEY REFERENCES airlock.export,
  execution       text NOT NULL UNIQUE CHECK (execution ~ '^[0-9a-f]{32}$'),
  audit_file      text NOT NULL,
  image           text NOT NULL CHECK (image ~ '@sha256:[0-9a-f]{64}$'),
  data            jsonb NOT NULL,
  template_sha256 bytea NOT NULL CHECK (octet_length(template_sha256) = 32),
  deadline        timestamptz NOT NULL,
  at              timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS airlock.result (
  export_id     uuid PRIMARY KEY REFERENCES airlock.execution,
  job_uid       uuid,
  pod_uid       uuid,
  pod_addresses inet[],
  exit_code     integer,
  started_at    timestamptz,
  finished_at   timestamptz,
  data_after    jsonb,
  log           bytea,
  at            timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS airlock.check_result (
  export_id      uuid PRIMARY KEY REFERENCES airlock.result,
  checker_sha256 bytea NOT NULL CHECK (octet_length(checker_sha256) = 32),
  findings       jsonb NOT NULL CHECK (jsonb_typeof(findings) = 'array'),
  at             timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS airlock.output (
  export_id uuid NOT NULL REFERENCES airlock.check_result,
  number    integer NOT NULL CHECK (number BETWEEN 1 AND 10),
  name      text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,63}[.](csv|json)$'),
  content   bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 262144),
  PRIMARY KEY (export_id, number),
  UNIQUE (export_id, name)
);
CREATE TABLE IF NOT EXISTS airlock.failure (
  export_id uuid PRIMARY KEY REFERENCES airlock.export,
  reason    text NOT NULL CHECK (reason IN ('code', 'code-failed', 'time-limit', 'files', 'form', 'columns',
                                            'values', 'small-count', 'evidence', 'data-changed', 'system')),
  detail    text NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS airlock.bundle (
  export_id uuid PRIMARY KEY REFERENCES airlock.check_result,
  manifest  text NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS airlock.bundle_view (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  export_id       uuid NOT NULL REFERENCES airlock.bundle,
  manifest_sha256 bytea NOT NULL,
  page_sha256     bytea NOT NULL CHECK (octet_length(page_sha256) = 32),
  reviewer        text NOT NULL,
  at              timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (id, export_id, reviewer)
);
CREATE TABLE IF NOT EXISTS airlock.decision (
  view_id   uuid PRIMARY KEY,
  export_id uuid NOT NULL,
  reviewer  text NOT NULL,
  verdict   text NOT NULL CHECK (verdict IN ('approve', 'reject')),
  code      text CHECK (code IN ('small-cells', 'dates', 'identifiers', 'too-many-rows', 'purpose-unclear', 'ask-the-reviewer')),
  reason    text NOT NULL CHECK (length(reason) BETWEEN 10 AND 2000),
  at        timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK ((verdict = 'approve') = (code IS NULL)),
  UNIQUE (export_id, verdict),
  FOREIGN KEY (view_id, export_id, reviewer) REFERENCES airlock.bundle_view (id, export_id, reviewer)
);
CREATE TABLE IF NOT EXISTS airlock.delivery (
  id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  export_id uuid NOT NULL,
  number    integer NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (export_id, number) REFERENCES airlock.output
);
CREATE TABLE IF NOT EXISTS airlock.backup (
  sha256     bytea PRIMARY KEY CHECK (octet_length(sha256) = 32),
  generation integer NOT NULL REFERENCES airlock.generation,
  begun      timestamptz NOT NULL,
  at         timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION airlock.refuse_change() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
  RAISE EXCEPTION 'airlock: a row in % is never changed or removed', TG_TABLE_NAME;
END $f$;
DO $$
DECLARE name text;
BEGIN
  FOR name IN SELECT tablename FROM pg_tables WHERE schemaname = 'airlock' LOOP
    EXECUTE format('CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON airlock.%I '
                   'FOR EACH STATEMENT EXECUTE FUNCTION airlock.refuse_change()', name);
  END LOOP;
END $$;

INSERT INTO airlock.generation (id, cluster, reason)
SELECT 1, system_identifier, 'first start' FROM pg_control_system()
WHERE NOT EXISTS (SELECT FROM airlock.generation);

-- The state of an export is derived here and stored nowhere. The first WHEN that fits decides.
-- checked_at is the clock, read once for an export. For an export from before a recovery,
-- time stands still at the recovery that came next.
CREATE VIEW airlock.export_state AS
SELECT e.id, e.requester, e.at AS received_at,
  -- For its requester it does not exist before the full hour that follows its receipt.
  date_trunc('hour', e.at, 'UTC') + interval '1 hour' AS shown_from,
  CASE WHEN f.at IS NOT NULL THEN 'failed'
       WHEN a.at IS NOT NULL AND r.at IS NOT NULL THEN 'withdrawn'
       WHEN r.at IS NOT NULL THEN 'rejected'
       WHEN d.first_delivery IS NOT NULL THEN 'released'
       WHEN t.now >= COALESCE(a.at + interval '336 hours', b.at + interval '720 hours') THEN 'expired'
       WHEN later.at IS NOT NULL THEN 'void'
       WHEN a.at IS NOT NULL THEN 'approved'
       WHEN b.at IS NOT NULL THEN 'in review'
       WHEN x.at IS NOT NULL THEN 'running'
       ELSE 'submitted' END AS state,
  COALESCE(f.reason, r.code) AS word,
  f.at AS failed_at, b.at AS in_review_at,
  CASE WHEN a.at IS NULL THEN b.at + interval '720 hours' END AS review_until,
  a.at + interval '336 hours' AS window_until,
  COALESCE(r.at IS NULL AND later.at IS NULL AND t.now < a.at + interval '336 hours', false) AS window_open,
  d.first_delivery, clock.checked_at
FROM airlock.export e
CROSS JOIN LATERAL (SELECT clock_timestamp() AS checked_at OFFSET 0) clock
LEFT JOIN airlock.generation later ON later.id = e.generation + 1
CROSS JOIN LATERAL (SELECT COALESCE(later.at, clock.checked_at) AS now) t
LEFT JOIN airlock.execution x ON x.export_id = e.id
LEFT JOIN airlock.failure f ON f.export_id = e.id
LEFT JOIN airlock.bundle b ON b.export_id = e.id
LEFT JOIN airlock.decision a ON a.export_id = e.id AND a.verdict = 'approve'
LEFT JOIN airlock.decision r ON r.export_id = e.id AND r.verdict = 'reject'
CROSS JOIN LATERAL (SELECT min(at) AS first_delivery FROM airlock.delivery WHERE export_id = e.id) d;

-- What a requester may see of their exports. Every route for a requester reads this.
CREATE FUNCTION airlock.own_exports(person text)
RETURNS TABLE (id uuid, received date, state text, word text, window_until timestamptz, window_open boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
  SELECT s.id, (s.received_at AT TIME ZONE 'UTC')::date,
    CASE WHEN NOT hidden.yet THEN s.state WHEN s.state = 'expired' THEN 'in review' ELSE 'in progress' END,
    CASE WHEN NOT hidden.yet THEN s.word END,
    CASE WHEN s.window_open THEN s.window_until END,
    s.window_open
  FROM (SELECT date_trunc('hour', clock_timestamp(), 'UTC') AS cutoff OFFSET 0) c
  JOIN airlock.export_state s ON s.shown_from <= c.cutoff
  -- What a program can time shows from the next full hour on, what a person decided at once.
  CROSS JOIN LATERAL (SELECT CASE s.state
    WHEN 'submitted' THEN true
    WHEN 'running' THEN true
    WHEN 'failed' THEN s.failed_at >= c.cutoff
    WHEN 'in review' THEN s.in_review_at >= c.cutoff
    -- A review that ended by itself. An approval that expired has no review_until.
    WHEN 'expired' THEN COALESCE(s.review_until >= c.cutoff, false)
    ELSE false END AS yet) hidden
  WHERE s.requester = person
  ORDER BY 2 DESC, 1
$f$;

-- The way into every function that writes, but for recover. The lock keeps a recovery out
-- until the transaction ends.
CREATE FUNCTION airlock.enter() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'airlock: the transaction must be READ COMMITTED';
  END IF;
  LOCK TABLE airlock.generation IN ROW SHARE MODE;
  IF (SELECT system_identifier FROM pg_control_system())
     IS DISTINCT FROM (SELECT g.cluster FROM airlock.generation g ORDER BY g.id DESC LIMIT 1) THEN
    RAISE EXCEPTION 'airlock: these are restored records, call airlock.recover first';
  END IF;
END $f$;

-- The limits on exports and runs are counted by one transaction at a time.
CREATE FUNCTION airlock.lock_limits() RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $f$ SELECT pg_advisory_xact_lock(1) $f$;

-- The same for a function that is about an export on record: its state behind its lock. The
-- caller takes checked_at for everything that it compares or writes. `counted` is for a call
-- that also counts what others have, and so waits for them before the clock is read.
CREATE FUNCTION airlock.enter_export(target uuid, counted boolean DEFAULT false) RETURNS airlock.export_state
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $f$
DECLARE s airlock.export_state;
BEGIN
  PERFORM airlock.enter();
  PERFORM FROM airlock.export e WHERE e.id = target FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'airlock: no such export'; END IF;
  IF counted THEN PERFORM airlock.lock_limits(); END IF;
  SELECT * INTO s FROM airlock.export_state e WHERE e.id = target;
  RETURN s;
END $f$;

-- After a restore, and after a rollback of the volume. For the superuser only. The caller
-- names the newest generation, so the same call again is refused.
CREATE FUNCTION airlock.recover(newest integer, reason text) RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
  LOCK TABLE airlock.generation IN EXCLUSIVE MODE;
  IF newest IS DISTINCT FROM (SELECT max(g.id) FROM airlock.generation g) THEN
    RAISE EXCEPTION 'airlock: % is not the newest generation', newest;
  END IF;
  INSERT INTO airlock.generation (id, cluster, reason)
  VALUES (newest + 1, (SELECT system_identifier FROM pg_control_system()), $2);
  RETURN newest + 1;
END $f$;

-- `fault` is why the text is not allowed, or null. Returns the export, also for a submission
-- that is on record already, and null for one beyond the user's limit, which leaves no record.
CREATE FUNCTION airlock.take_in(submission uuid, person text, role text, submitted timestamptz,
                                program text, purpose text, code bytea, fault text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
  known airlock.export;
  moment timestamptz;
  new_id uuid;
BEGIN
  PERFORM airlock.enter();
  PERFORM airlock.lock_limits();
  moment := clock_timestamp();
  SELECT * INTO known FROM airlock.export e WHERE e.submission_id = submission;
  IF FOUND THEN
    IF (known.requester, known.session_role, known.submitted_at, known.entrypoint, known.purpose, known.code)
       IS DISTINCT FROM (person, role, submitted, program, $6, $7) THEN
      RAISE EXCEPTION 'airlock: another submission has this id';
    END IF;
    RETURN known.id;
  END IF;
  IF (SELECT count(*) FROM airlock.export e
      WHERE e.requester = person AND e.at > moment - interval '24 hours') >= 10 THEN
    RETURN NULL;
  END IF;
  INSERT INTO airlock.export (submission_id, generation, requester, session_role, submitted_at,
                              entrypoint, purpose, code, at)
  VALUES (submission, (SELECT max(g.id) FROM airlock.generation g), person, role, submitted, program, $6, $7, moment)
  RETURNING id INTO new_id;
  IF fault IS NOT NULL THEN
    INSERT INTO airlock.failure (export_id, reason, detail, at) VALUES (new_id, 'code', fault, moment);
  END IF;
  RETURN new_id;
END $f$;

CREATE FUNCTION airlock.reserve(target uuid, execution text, audit_file text, image text, data jsonb,
                                template_sha256 bytea, deadline timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE s airlock.export_state := airlock.enter_export(target, counted => true);
BEGIN
  IF s.state <> 'submitted' THEN RAISE EXCEPTION 'airlock: this export is %', s.state; END IF;
  IF (SELECT count(*) >= 4 OR bool_or(running.requester = s.requester)
      FROM airlock.export_state running WHERE running.state = 'running') THEN
    RAISE EXCEPTION 'airlock: no room for this run';
  END IF;
  INSERT INTO airlock.execution (export_id, execution, audit_file, image, data, template_sha256, deadline, at)
  VALUES (target, $2, $3, $4, $5, $6, $7, s.checked_at);
END $f$;

-- `seen` is a JSON object with the names of airlock.result, the log in base64.
CREATE FUNCTION airlock.keep_result(target uuid, seen jsonb, moment timestamptz) RETURNS airlock.result
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $f$
  INSERT INTO airlock.result (export_id, job_uid, pod_uid, pod_addresses, exit_code, started_at, finished_at,
                              data_after, log, at)
  SELECT target, r.job_uid, r.pod_uid, r.pod_addresses, r.exit_code, r.started_at, r.finished_at,
         r.data_after, decode(r.log, 'base64'), moment
  FROM jsonb_to_record(seen) AS r (job_uid uuid, pod_uid uuid, pod_addresses inet[], exit_code integer,
                                   started_at timestamptz, finished_at timestamptz, data_after jsonb, log text)
  RETURNING *
$f$;

-- The text that a reviewer decides on, computed from the rows. It names each column, so that
-- one that a later version adds does not change the text of an older bundle.
CREATE FUNCTION airlock.manifest(target uuid) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' AS $f$
  SELECT jsonb_build_object(
    'version', 1,
    'export', jsonb_build_object(
      'id', e.id, 'submission_id', e.submission_id, 'generation', e.generation, 'requester', e.requester,
      'session_role', e.session_role, 'submitted_at', e.submitted_at, 'entrypoint', e.entrypoint,
      'purpose', e.purpose, 'code_sha256', encode(sha256(e.code), 'hex'), 'at', e.at),
    'execution', jsonb_build_object(
      'execution', x.execution, 'audit_file', x.audit_file, 'image', x.image, 'data', x.data,
      'template_sha256', encode(x.template_sha256, 'hex'), 'deadline', x.deadline, 'at', x.at),
    'result', jsonb_build_object(
      'job_uid', r.job_uid, 'pod_uid', r.pod_uid, 'pod_addresses', to_jsonb(r.pod_addresses),
      'exit_code', r.exit_code, 'started_at', r.started_at, 'finished_at', r.finished_at,
      'data_after', r.data_after, 'log_sha256', encode(sha256(r.log), 'hex'), 'at', r.at),
    'checker_sha256', encode(c.checker_sha256, 'hex'),
    'outputs', (
      SELECT jsonb_agg(jsonb_build_object('number', o.number, 'name', o.name, 'size', octet_length(o.content),
                                          'sha256', encode(sha256(o.content), 'hex')) ORDER BY o.number)
      FROM airlock.output o WHERE o.export_id = e.id)
  )::text
  FROM airlock.export e
  JOIN airlock.execution x ON x.export_id = e.id
  JOIN airlock.result r ON r.export_id = e.id
  JOIN airlock.check_result c ON c.export_id = e.id
  WHERE e.id = target
$f$;

-- The hash of a bundle, if the stored bytes still give its text.
CREATE FUNCTION airlock.bundle_sha256(target uuid) RETURNS bytea
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $f$
DECLARE manifest text := (SELECT b.manifest FROM airlock.bundle b WHERE b.export_id = target);
BEGIN
  IF manifest IS NULL THEN RAISE EXCEPTION 'airlock: this export has no bundle'; END IF;
  IF manifest IS DISTINCT FROM airlock.manifest(target) THEN
    RAISE EXCEPTION 'airlock: the stored bytes are not those of the bundle';
  END IF;
  RETURN sha256(convert_to(manifest, 'UTF8'));
END $f$;

-- The end of a run whose outputs were checked: without a finding a bundle, and else a
-- failure, whose reason it returns. `outputs` is a JSON list of objects with name and
-- content, in base64.
CREATE FUNCTION airlock.finish(target uuid, seen jsonb, outputs jsonb, checker_sha256 bytea, findings jsonb) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
  s airlock.export_state := airlock.enter_export(target);
  r airlock.result;
  reasons CONSTANT text[] := ARRAY['form', 'columns', 'values', 'small-count'];
  first_reason text;
BEGIN
  IF s.state <> 'running' THEN RAISE EXCEPTION 'airlock: this export is %', s.state; END IF;
  r := airlock.keep_result(target, seen, s.checked_at);
  IF num_nulls(r.job_uid, r.pod_uid, r.pod_addresses, r.exit_code, r.started_at, r.finished_at, r.data_after, r.log) > 0
     OR cardinality(r.pod_addresses) = 0 OR array_position(r.pod_addresses, NULL) IS NOT NULL
     OR octet_length(r.log) = 0 THEN
    RAISE EXCEPTION 'airlock: the result is not complete';
  END IF;
  IF r.exit_code <> 0 OR r.data_after <> (SELECT x.data FROM airlock.execution x WHERE x.export_id = target) THEN
    RAISE EXCEPTION 'airlock: not a run that ended well on the data that was reserved';
  END IF;
  INSERT INTO airlock.check_result (export_id, checker_sha256, findings, at) VALUES (target, $4, $5, s.checked_at);
  INSERT INTO airlock.output (export_id, number, name, content)
  SELECT target, row_number() OVER (ORDER BY o.name COLLATE "C"), o.name, decode(o.content, 'base64')
  FROM jsonb_to_recordset(outputs) AS o (name text, content text);
  IF ((SELECT sum(octet_length(o.content)) FROM airlock.output o WHERE o.export_id = target) BETWEEN 1 AND 262144)
     IS NOT TRUE THEN
    RAISE EXCEPTION 'airlock: no output, or too large together';
  END IF;
  IF jsonb_array_length(findings) = 0 THEN
    INSERT INTO airlock.bundle (export_id, manifest, at) VALUES (target, airlock.manifest(target), s.checked_at);
    RETURN NULL;
  END IF;
  IF EXISTS (SELECT FROM jsonb_array_elements(findings) f WHERE (f ->> 'reason' = ANY (reasons)) IS NOT TRUE) THEN
    RAISE EXCEPTION 'airlock: not a finding of the check';
  END IF;
  SELECT f ->> 'reason' INTO first_reason FROM jsonb_array_elements(findings) f
  ORDER BY array_position(reasons, f ->> 'reason') LIMIT 1;
  INSERT INTO airlock.failure (export_id, reason, detail, at)
  VALUES (target, first_reason, 'see airlock.check_result.findings', s.checked_at);
  RETURN first_reason;
END $f$;

-- Every other end. `seen` is null for an export that waits, and an object for a run, so that
-- a call that was made for one cannot end the other.
CREATE FUNCTION airlock.fail(target uuid, reason text, detail text, seen jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE s airlock.export_state := airlock.enter_export(target);
BEGIN
  IF s.state = 'submitted' AND seen IS NULL AND reason = 'system' THEN
    NULL;
  ELSIF s.state = 'running' AND jsonb_typeof(seen) = 'object'
        AND reason IN ('code-failed', 'time-limit', 'files', 'evidence', 'data-changed', 'system') THEN
    PERFORM airlock.keep_result(target, seen, s.checked_at);
  ELSE
    RAISE EXCEPTION 'airlock: this call does not end an export that is %', s.state;
  END IF;
  INSERT INTO airlock.failure (export_id, reason, detail, at) VALUES (target, $2, $3, s.checked_at);
END $f$;

-- Also for an export that has ended or is from before a recovery.
CREATE FUNCTION airlock.open_view(target uuid, person text, page_sha256 bytea) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
  s airlock.export_state := airlock.enter_export(target);
  new_id uuid;
BEGIN
  IF person = s.requester THEN RAISE EXCEPTION 'airlock: nobody reviews their own export'; END IF;
  INSERT INTO airlock.bundle_view (export_id, manifest_sha256, page_sha256, reviewer, at)
  VALUES (target, airlock.bundle_sha256(target), $3, person, s.checked_at) RETURNING id INTO new_id;
  RETURN new_id;
END $f$;

CREATE FUNCTION airlock.decide(view uuid, person text, page_sha256 bytea, verdict text, code text, reason text) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
  v airlock.bundle_view;
  s airlock.export_state;
BEGIN
  PERFORM airlock.enter();
  SELECT * INTO v FROM airlock.bundle_view w WHERE w.id = view AND w.reviewer = person AND w.page_sha256 = $3;
  IF NOT FOUND THEN RAISE EXCEPTION 'airlock: not what this reviewer was shown'; END IF;
  s := airlock.enter_export(v.export_id);
  IF NOT (s.state = 'in review' OR verdict = 'reject' AND s.window_open) THEN
    RAISE EXCEPTION 'airlock: this export is %', s.state;
  END IF;
  IF v.manifest_sha256 <> airlock.bundle_sha256(v.export_id) THEN
    RAISE EXCEPTION 'airlock: the view is of another bundle';
  END IF;
  INSERT INTO airlock.decision (view_id, export_id, reviewer, verdict, code, reason, at)
  VALUES (v.id, v.export_id, person, $4, $5, $6, s.checked_at);
END $f$;
CREATE FUNCTION airlock.approve(view uuid, person text, page_sha256 bytea, reason text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $f$ SELECT airlock.decide($1, $2, $3, 'approve', NULL, $4) $f$;
CREATE FUNCTION airlock.reject(view uuid, person text, page_sha256 bytea, code text, reason text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $f$ SELECT airlock.decide($1, $2, $3, 'reject', $4, $5) $f$;

-- Only a refusal for want of a backup has the SQLSTATE 55000, and it comes last: before
-- that, the caller has shown that the file is theirs.
CREATE FUNCTION airlock.deliver(target uuid, person text, file integer)
RETURNS TABLE (delivery uuid, name text, content bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE s airlock.export_state := airlock.enter_export(target);
BEGIN
  IF person IS DISTINCT FROM s.requester OR s.checked_at < s.shown_from THEN
    RAISE EXCEPTION 'airlock: no such export';
  END IF;
  IF NOT s.window_open THEN RAISE EXCEPTION 'airlock: this export is %', s.state; END IF;
  SELECT o.name, o.content INTO name, content FROM airlock.output o WHERE o.export_id = target AND o.number = file;
  IF NOT FOUND THEN RAISE EXCEPTION 'airlock: no such file'; END IF;
  PERFORM airlock.bundle_sha256(target);
  IF NOT EXISTS (SELECT FROM airlock.backup b
                 WHERE b.generation = (SELECT max(g.id) FROM airlock.generation g)
                   AND s.checked_at - interval '6 hours' < b.begun AND b.begun <= s.checked_at) THEN
    RAISE EXCEPTION 'airlock: no recent backup' USING ERRCODE = 'object_not_in_prerequisite_state';
  END IF;
  INSERT INTO airlock.delivery (export_id, number, at) VALUES (target, file, s.checked_at) RETURNING id INTO delivery;
  RETURN NEXT;
END $f$;

CREATE FUNCTION airlock.note_backup(sha256 bytea, generation integer, begun timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE moment timestamptz;
BEGIN
  PERFORM airlock.enter();
  moment := clock_timestamp();
  IF $2 IS DISTINCT FROM (SELECT max(g.id) FROM airlock.generation g) THEN
    RAISE EXCEPTION 'airlock: not a backup of the newest generation';
  END IF;
  IF ($3 <= moment) IS NOT TRUE THEN RAISE EXCEPTION 'airlock: a backup cannot begin in the future'; END IF;
  INSERT INTO airlock.backup (sha256, generation, begun, at) VALUES ($1, $2, $3, moment);
END $f$;

-- A login role reads everything and writes through functions only. Each function is granted
-- with the unit of the contract that first calls it.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA airlock FROM PUBLIC;
REVOKE ALL ON SCHEMA airlock FROM PUBLIC, airlock_controller, airlock_web, airlock_backup;
REVOKE ALL ON ALL TABLES IN SCHEMA airlock FROM PUBLIC, airlock_controller, airlock_web, airlock_backup;
GRANT USAGE ON SCHEMA airlock TO airlock_controller, airlock_web, airlock_backup;
GRANT SELECT ON ALL TABLES IN SCHEMA airlock TO airlock_controller, airlock_web, airlock_backup;
GRANT EXECUTE ON FUNCTION airlock.note_backup TO airlock_backup;
