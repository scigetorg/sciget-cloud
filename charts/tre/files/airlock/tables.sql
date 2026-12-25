-- The tables of the records, as docs/tre-airlock.md has them. records.sql runs this twice, in
-- the schema that the search_path names: once for temporary copies to compare with, once for the records.
CREATE TABLE IF NOT EXISTS generation (
  id      integer PRIMARY KEY,
  cluster bigint NOT NULL,
  reason  text NOT NULL,
  at      timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS export (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  submission_id uuid NOT NULL UNIQUE,
  generation    integer NOT NULL REFERENCES generation,
  requester     text NOT NULL,
  session_role  text NOT NULL CHECK (session_role ~ '^tre_s_[0-9a-f]{24}_[0-9a-f]{8}$'),
  submitted_at  timestamptz NOT NULL,
  entrypoint    text NOT NULL CHECK (entrypoint IN ('psql', 'python3')),
  purpose       text NOT NULL,
  code          bytea NOT NULL CHECK (octet_length(code) BETWEEN 1 AND 32768),
  at            timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS execution (
  export_id       uuid PRIMARY KEY REFERENCES export,
  execution       text NOT NULL UNIQUE CHECK (execution ~ '^[0-9a-f]{32}$'),
  audit_file      text NOT NULL,
  image           text NOT NULL CHECK (image ~ '@sha256:[0-9a-f]{64}$'),
  data            jsonb NOT NULL,
  template_sha256 bytea NOT NULL CHECK (octet_length(template_sha256) = 32),
  deadline        timestamptz NOT NULL,
  at              timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS result (
  export_id     uuid PRIMARY KEY REFERENCES execution,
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
CREATE TABLE IF NOT EXISTS check_result (
  export_id      uuid PRIMARY KEY REFERENCES result,
  checker_sha256 bytea NOT NULL CHECK (octet_length(checker_sha256) = 32),
  findings       jsonb NOT NULL CHECK (jsonb_typeof(findings) = 'array'),
  at             timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS output (
  export_id uuid NOT NULL REFERENCES check_result,
  number    integer NOT NULL CHECK (number BETWEEN 1 AND 10),
  name      text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,63}[.](csv|json)$'),
  content   bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 262144),
  PRIMARY KEY (export_id, number),
  UNIQUE (export_id, name)
);
CREATE TABLE IF NOT EXISTS failure (
  export_id uuid PRIMARY KEY REFERENCES export,
  reason    text NOT NULL CHECK (reason IN ('code', 'code-failed', 'time-limit', 'files', 'form', 'columns',
                                            'values', 'small-count', 'evidence', 'data-changed', 'system')),
  detail    text NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS bundle (
  export_id uuid PRIMARY KEY REFERENCES check_result,
  manifest  text NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS bundle_view (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  export_id       uuid NOT NULL REFERENCES bundle,
  manifest_sha256 bytea NOT NULL,
  page_sha256     bytea NOT NULL CHECK (octet_length(page_sha256) = 32),
  reviewer        text NOT NULL,
  at              timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (id, export_id, reviewer)
);
CREATE TABLE IF NOT EXISTS decision (
  view_id   uuid PRIMARY KEY,
  export_id uuid NOT NULL,
  reviewer  text NOT NULL,
  verdict   text NOT NULL CHECK (verdict IN ('approve', 'reject')),
  code      text CHECK (code IN ('small-cells', 'dates', 'identifiers', 'too-many-rows', 'purpose-unclear', 'ask-the-reviewer')),
  reason    text NOT NULL CHECK (length(reason) BETWEEN 10 AND 2000),
  at        timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK ((verdict = 'approve') = (code IS NULL)),
  UNIQUE (export_id, verdict),
  FOREIGN KEY (view_id, export_id, reviewer) REFERENCES bundle_view (id, export_id, reviewer)
);
CREATE TABLE IF NOT EXISTS delivery (
  id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  export_id uuid NOT NULL,
  number    integer NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (export_id, number) REFERENCES output
);
CREATE TABLE IF NOT EXISTS backup (
  sha256     bytea PRIMARY KEY CHECK (octet_length(sha256) = 32),
  generation integer NOT NULL REFERENCES generation,
  begun      timestamptz NOT NULL,
  at         timestamptz NOT NULL DEFAULT clock_timestamp()
);
