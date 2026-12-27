"""What the page of the airlock reads from the records, and the calls with which it writes.

Contract: docs/tre-airlock.md, "Records". Its role may read every table, and nothing here gives a
requester more than `airlock.own_exports` does. A bundle leaves here only if its rows still give its
manifest.
"""

import contextlib
import hashlib
import json
import re
from dataclasses import dataclass

import psycopg2
from airlock_evidence import judge
from airlock_flags import flags
from airlock_html import Bundle
from tre_db import connect

SETTINGS = "-c timezone=UTC -c client_encoding=UTF8"
# Of `deliver`: only a refusal for want of a backup has it.
NO_BACKUP = "55000"
# As the records have it. It goes into a header, so nothing else may.
FILE_NAME = re.compile("[a-z0-9][a-z0-9_-]{0,63}[.](csv|json)")


@dataclass(frozen=True)
class File:
    """What a requester may see of a file while its window is open."""

    number: int
    name: str
    size: int


@dataclass(frozen=True)
class Own:
    """What a requester may see of an export."""

    id: str
    received: str
    state: str
    word: str | None
    # Without an open window there is no end of it, and no file.
    window_until: str | None = None
    files: tuple = ()


@dataclass(frozen=True)
class Decision:
    view: str
    reviewer: str
    verdict: str
    word: str | None
    reason: str
    at: str


@dataclass(frozen=True)
class Standing:
    """Where an export with a bundle stands."""

    export: str
    requester: str
    received: str
    state: str
    may_withdraw: bool
    review_until: str | None
    window_until: str | None
    decisions: tuple


@dataclass(frozen=True)
class View:
    id: str
    export: str
    manifest_sha256: bytes
    page_sha256: bytes


@dataclass(frozen=True)
class Shown:
    """All that the page of a view shows."""

    view: View
    bundle: Bundle
    standing: Standing
    # The exports of the same requester that came before.
    earlier: list


class Tampered(Exception):
    """The rows do not give the manifest of the bundle, or the view is of another one."""


class Refused(Exception):
    """A function of the records refused, and nothing was written."""


class Waits(Exception):
    """There is no recent backup, so no file goes out yet. Everything else about the download is in order."""


class Unknown(Exception):
    """The database gave no answer. Whether a call wrote, nobody knows here."""


STANDINGS = """
SELECT s.id::text, s.requester, (s.received_at AT TIME ZONE 'UTC')::date::text, s.state, s.may_withdraw,
  to_jsonb(s.review_until) #>> '{}', to_jsonb(s.window_until) #>> '{}',
  ARRAY(SELECT jsonb_build_object('view', d.view_id, 'reviewer', d.reviewer, 'verdict', d.verdict, 'word', d.code,
                                  'reason', d.reason, 'at', d.at)
        FROM airlock.decision d WHERE d.export_id = s.id ORDER BY d.at, d.verdict)
FROM airlock.export_state s JOIN airlock.bundle b ON b.export_id = s.id
"""

# What airlock.manifest() of records.sql computes, word for word. This role may read the rows, and
# not call that function. Only the text shows each difference: for Python, 1, 1.0 and true are equal.
MANIFEST = """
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
"""

# Nothing of an own export is read for a reviewer, so its page says no more and takes no longer than any other.
ROWS = f"""
SELECT b.manifest, ({MANIFEST.replace("target", "b.export_id")}), own.code, run.log
FROM airlock.bundle b JOIN airlock.export own ON own.id = b.export_id JOIN airlock.result run USING (export_id)
WHERE b.export_id = %s AND own.requester <> %s
"""


# The files are those of the manifest, which is what was approved.
OWN_EXPORTS = """
SELECT own.id::text, own.received::text, own.state, own.word, to_jsonb(own.window_until) #>> '{}',
  CASE WHEN own.window_open THEN (SELECT b.manifest::jsonb -> 'outputs' FROM airlock.bundle b WHERE b.export_id = own.id) END
FROM airlock.own_exports(%s) own
"""


def read_own_exports(cursor, person):
    cursor.execute(OWN_EXPORTS, (person,))
    return [Own(*row, tuple(File(each["number"], each["name"], each["size"]) for each in files or ())) for *row, files in cursor.fetchall()]


def read_standings(cursor, condition, *values):
    cursor.execute(f"{STANDINGS} WHERE {condition} ORDER BY s.received_at DESC, s.id", values)
    return [Standing(*row, tuple(Decision(**done) for done in decisions)) for *row, decisions in cursor.fetchall()]


def read_bundle(cursor, export, person, manifest_sha256=None):
    """The bundle of an export of somebody else, or None. Its rows have to give its manifest, and that the hash of a view."""
    cursor.execute(ROWS, (export, person))
    row = cursor.fetchone()
    if row is None:
        return None
    text, computed, code, evidence = row
    if text != computed or manifest_sha256 not in (None, hashlib.sha256(text.encode()).digest()):
        raise Tampered
    code, evidence = bytes(code), bytes(evidence)
    cursor.execute("SELECT number, name, content FROM airlock.output WHERE export_id = %s ORDER BY number", (export,))
    outputs = [(number, name, bytes(content)) for number, name, content in cursor.fetchall()]
    manifest = json.loads(text)
    submitted, execution, result = manifest["export"], manifest["execution"], manifest["result"]
    statements = judge(evidence, execution["execution"], result["pod_addresses"], result["pod_uid"])
    return Bundle(
        export=submitted["id"], requester=submitted["requester"], entrypoint=submitted["entrypoint"],
        times={"Submitted": submitted["submitted_at"], "Received": submitted["at"], "Run started": result["started_at"],
               "Run ended": result["finished_at"], "Checked": result["at"]},
        purpose=submitted["purpose"], data=execution["data"], image=execution["image"], code=code,
        flags=flags({name: content for _, name, content in outputs}, submitted["entrypoint"], code.decode(), statements),
        statements=statements, outputs=outputs)  # fmt: skip


class Store:
    """The airlock's database, with one connection for each piece of work."""

    def __init__(self, where, password):
        self.where, self.password = where, password

    @contextlib.contextmanager
    def connection(self, **session):
        """A cursor. Without an answer of the database this raises Unknown, and other errors as they are."""
        connection = None
        try:
            connection = connect(**self.where, user="airlock_web", password=self.password, application_name="airlock-web", settings=SETTINGS)
            connection.set_session(**session)
            with connection.cursor() as cursor:
                yield cursor
        except psycopg2.Error as error:
            # For psycopg2 this one is an OperationalError too, but the database did answer.
            if error.pgcode == NO_BACKUP:
                raise Waits from error
            if isinstance(error, psycopg2.OperationalError) or connection.closed or not error.pgcode:
                raise Unknown from error
            raise
        finally:
            if connection:
                connection.close()

    def reading(self):
        """All from one moment, and the database refuses to write."""
        return self.connection(isolation_level="REPEATABLE READ", readonly=True)

    def own_exports(self, person):
        """Every route of a requester reads this, and once: the function has one cutoff for all."""
        with self.reading() as cursor:
            return read_own_exports(cursor, person)

    def for_review(self, person):
        """(the exports of others with a bundle, the seconds since the last backup that counts began)"""
        with self.reading() as cursor:
            others = read_standings(cursor, "s.requester <> %s", person)
            # One from before a recovery does not count.
            cursor.execute("SELECT extract(epoch FROM clock_timestamp() - max(begun)) FROM airlock.backup"
                           " WHERE generation = (SELECT max(id) FROM airlock.generation)")
            return others, cursor.fetchone()[0]

    def bundle(self, export, person):
        """The bundle of an export, or None. For its requester there is none."""
        with self.reading() as cursor:
            return read_bundle(cursor, export, person)

    def shown(self, view, person):
        """The view of this reviewer, or None."""
        with self.reading() as cursor:
            cursor.execute("SELECT id::text, export_id::text, manifest_sha256, page_sha256 FROM airlock.bundle_view"
                           " WHERE id = %s AND reviewer = %s", (view, person))
            row = cursor.fetchone()
            if row is None:
                return None
            found = View(*row[:2], bytes(row[2]), bytes(row[3]))
            bundle = read_bundle(cursor, found.export, person, found.manifest_sha256)
            if bundle is None:
                return None
            [standing] = read_standings(cursor, "s.id = %s", found.export)
            earlier = read_standings(
                cursor, "s.requester = %s AND (s.received_at, s.id) < (SELECT at, id FROM airlock.export WHERE id = %s)",
                bundle.requester, found.export)  # fmt: skip
            return Shown(found, bundle, standing, earlier)

    def call(self, function, *values):
        """The row that one call of a function that writes returns. When this returns, it is committed."""
        try:
            with self.connection(autocommit=True) as cursor:
                cursor.execute(f"SELECT * FROM airlock.{function}({', '.join(['%s'] * len(values))})", values)
                return cursor.fetchone()
        # The second one is a key that is there already: a view that carries a decision takes no other.
        except (psycopg2.errors.RaiseException, psycopg2.errors.UniqueViolation) as error:
            raise Refused from error

    def open_view(self, export, person, page_sha256):
        [view] = self.call("open_view", export, person, page_sha256)
        return view

    def approve(self, view, person, reason):
        self.call("approve", view.id, person, view.page_sha256, reason)

    def reject(self, view, person, word, reason):
        self.call("reject", view.id, person, view.page_sha256, word, reason)

    def deliver(self, export, person, number):
        """(the name of the file, all its bytes), once their delivery is on record. Every call makes a new one."""
        _, name, content = self.call("deliver", export, person, number)
        if not FILE_NAME.fullmatch(name):
            raise Tampered
        return name, bytes(content)

    def is_decided(self, view, person, verdict):
        """Whether `view` carries this decision, also when the call for it is still at work.

        That call has the lock on the export. This role cannot lock a row by itself, so it opens a view,
        which waits for the same lock, and takes it back. The look is a new statement behind the lock. It
        asks for this view, because another reviewer may have decided the same, and for the verdict, because
        this one may have decided otherwise in another window.
        """
        try:
            with self.connection(isolation_level="READ COMMITTED") as cursor:
                cursor.execute("SELECT airlock.open_view(%s, %s, %s)", (view.export, person, view.page_sha256))
                cursor.execute("SELECT EXISTS (SELECT FROM airlock.decision WHERE view_id = %s AND verdict = %s)", (view.id, verdict))
                [decided] = cursor.fetchone()
                cursor.connection.rollback()
                return decided
        except psycopg2.Error as error:
            raise Unknown from error
