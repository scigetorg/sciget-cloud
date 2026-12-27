"""What the page of the airlock reads from the records, and the two calls with which it writes.

Contract: docs/tre-airlock.md, "Records". Its role may read every table, and nothing here gives a
requester more than `airlock.own_exports` does. A bundle leaves here only if its rows still give its
manifest.
"""

import contextlib
import hashlib
import json
from dataclasses import dataclass

import psycopg2
from airlock_evidence import judge
from airlock_flags import flags
from airlock_html import Bundle
from tre_db import connect

SETTINGS = "-c timezone=UTC -c client_encoding=UTF8"


@dataclass(frozen=True)
class Own:
    """What a requester may see of an export."""

    id: str
    received: str
    state: str
    word: str | None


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
    window_open: bool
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


class Unknown(Exception):
    """The database gave no answer. Whether a call wrote, nobody knows here."""


STANDINGS = """
SELECT s.id::text, s.requester, (s.received_at AT TIME ZONE 'UTC')::date::text, s.state, s.window_open,
  to_jsonb(s.review_until) #>> '{}', to_jsonb(s.window_until) #>> '{}',
  ARRAY(SELECT jsonb_build_object('view', d.view_id, 'reviewer', d.reviewer, 'verdict', d.verdict, 'word', d.code,
                                  'reason', d.reason, 'at', d.at)
        FROM airlock.decision d WHERE d.export_id = s.id ORDER BY d.at, d.verdict)
FROM airlock.export_state s JOIN airlock.bundle b ON b.export_id = s.id
"""

# Whole rows: what the manifest names is compared with it, and a column of a later version is not in it.
ROWS = """
SELECT b.manifest, jsonb_build_object(
    'export', to_jsonb(e) - 'code' || jsonb_build_object('code_sha256', encode(sha256(e.code), 'hex')),
    'execution', to_jsonb(x) || jsonb_build_object('template_sha256', encode(x.template_sha256, 'hex')),
    'result', to_jsonb(r) - 'log' || jsonb_build_object('log_sha256', encode(sha256(r.log), 'hex')),
    'checker_sha256', encode(c.checker_sha256, 'hex')),
  e.code, r.log
FROM airlock.bundle b JOIN airlock.export e ON e.id = b.export_id JOIN airlock.execution x USING (export_id)
JOIN airlock.result r USING (export_id) JOIN airlock.check_result c USING (export_id)
WHERE b.export_id = %s
"""


def read_own_exports(cursor, person):
    cursor.execute("SELECT id::text, received::text, state, word FROM airlock.own_exports(%s)", (person,))
    return [Own(*row) for row in cursor.fetchall()]


def read_standings(cursor, condition, *values):
    cursor.execute(f"{STANDINGS} WHERE {condition} ORDER BY s.received_at DESC, s.id", values)
    return [Standing(*row, tuple(Decision(**done) for done in decisions)) for *row, decisions in cursor.fetchall()]


def read_bundle(cursor, export, manifest_sha256=None):
    """The bundle of an export, or None. Its rows have to give its manifest, and that the hash of a view."""
    cursor.execute(ROWS, (export,))
    row = cursor.fetchone()
    if row is None:
        return None
    text, rows, code, evidence = row
    code, evidence = bytes(code), bytes(evidence)
    cursor.execute("SELECT number, name, content FROM airlock.output WHERE export_id = %s ORDER BY number", (export,))
    outputs = [(number, name, bytes(content)) for number, name, content in cursor.fetchall()]
    rows |= {"version": 1, "outputs": [
        {"number": number, "name": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}
        for number, name, content in outputs]}  # fmt: skip
    manifest = json.loads(text)
    for part in ("export", "execution", "result"):
        rows[part] = {name: value for name, value in rows[part].items() if name in manifest[part]}
    if rows != manifest or manifest_sha256 not in (None, hashlib.sha256(text.encode()).digest()):
        raise Tampered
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

    def bundle(self, export):
        with self.reading() as cursor:
            return read_bundle(cursor, export)

    def shown(self, view, person):
        """The view of this reviewer, or None."""
        with self.reading() as cursor:
            cursor.execute("SELECT id::text, export_id::text, manifest_sha256, page_sha256 FROM airlock.bundle_view"
                           " WHERE id = %s AND reviewer = %s", (view, person))
            row = cursor.fetchone()
            if row is None:
                return None
            found = View(*row[:2], bytes(row[2]), bytes(row[3]))
            bundle = read_bundle(cursor, found.export, found.manifest_sha256)
            [standing] = read_standings(cursor, "s.id = %s", found.export)
            earlier = read_standings(
                cursor, "s.requester = %s AND (s.received_at, s.id) < (SELECT at, id FROM airlock.export WHERE id = %s)",
                bundle.requester, found.export)  # fmt: skip
            return Shown(found, bundle, standing, earlier)

    def call(self, function, *values):
        """One call of a function that writes. When this returns, it is committed."""
        try:
            with self.connection(autocommit=True) as cursor:
                cursor.execute(f"SELECT airlock.{function}({', '.join(['%s'] * len(values))})", values)
                return cursor.fetchone()[0]
        except psycopg2.errors.RaiseException as error:
            raise Refused from error

    def open_view(self, export, person, page_sha256):
        return self.call("open_view", export, person, page_sha256)

    def reject(self, view, person, word, reason):
        self.call("reject", view.id, person, view.page_sha256, word, reason)

    def is_decided(self, view, person):
        """Whether `view` carries a decision, also when the call for it is still at work.

        That call has the lock on the export. This role cannot lock a row by itself, so it opens a view,
        which waits for the same lock, and takes it back. The look is a new statement behind the lock. It
        asks for this view, because another reviewer may have decided the same.
        """
        try:
            with self.connection(isolation_level="READ COMMITTED") as cursor:
                cursor.execute("SELECT airlock.open_view(%s, %s, %s)", (view.export, person, view.page_sha256))
                cursor.execute("SELECT EXISTS (SELECT FROM airlock.decision WHERE view_id = %s)", (view.id,))
                [decided] = cursor.fetchone()
                cursor.connection.rollback()
                return decided
        except psycopg2.Error as error:
            raise Unknown from error
