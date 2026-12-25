"""The two database roles of each run: made, closed and dropped, and the rows that runs leave.

Contract: docs/tre-airlock.md, "Database roles" and "The controller". The records say which
execution is running, and a role is made only after its execution is on record. So whoever
decides here lists the roles or rows first, and asks the records after that.
"""

import contextlib
import logging
import secrets
import threading
import time

from tre_db import (
    DROP_AFTER_SECONDS, OVERDUE, READER_ROLE, RUN_ROLES, Overdue,
    create_statements, disable_role, drop_role, scram_verifier, session_settings,
)  # fmt: skip

REAP_SECONDS = 30
CONTROLLER_ROLE = "tre_airlock"
READER, WRITER = "tre_r_", "tre_w_"
# What a role of each kind is a member of, and the table whose rows go with it.
GROUPS = {READER: (READER_ROLE, "tre_runner"), WRITER: ("tre_run_writer",)}
# Plans that the parser of the evidence can read. A run cannot change these.
READABLE_PLANS = {
    "auto_explain.log_format": "json", "auto_explain.log_verbose": "on",
    "auto_explain.log_analyze": "on", "auto_explain.log_timing": "off",
}  # fmt: skip

IS_OPEN = "(rolcanlogin OR EXISTS (SELECT FROM pg_stat_activity WHERE usename = rolname))"

log = logging.getLogger("airlock")
# The main loop and the reaper both close roles, and Postgres lets only one change a role.
_closing = threading.Lock()


def open_run(cursor, execution, deadline, limits):
    """Create both roles of an execution that is on record, and return their passwords.

    In the transaction of the caller, so that there are both or none. `limits` are those of
    a session, and hold for the reader.
    """
    passwords = {role: secrets.token_urlsafe(32) for role in (READER, WRITER)}
    for role, connections, settings in (
        (READER, limits["connectionLimit"], session_settings(limits) | READABLE_PLANS), (WRITER, 1, {}),
    ):
        verifier = scram_verifier(passwords[role])
        for statement in create_statements(role + execution, verifier, deadline, connections, GROUPS[role], settings):
            cursor.execute(statement)
    return passwords[READER], passwords[WRITER]


def running_executions(records):
    """The executions that may have open roles and rows."""
    with records.cursor() as cursor:
        cursor.execute(
            "SELECT x.execution FROM airlock.execution x JOIN airlock.export_state s ON s.id = x.export_id WHERE s.state = 'running'")
        return {execution for [execution] in cursor.fetchall()}


@contextlib.contextmanager
def transactions(connection):
    """For a connection that commits each statement: here the caller commits."""
    connection.autocommit = False
    try:
        yield
    finally:
        connection.rollback()
        connection.autocommit = True


@contextlib.contextmanager
def apart(cursor, what, *names):
    """One step whose failure must not stop the next one. A lost connection does."""
    try:
        yield
        cursor.connection.commit()
    except Exception as error:
        log.error(f"{what}, trying again: %s", *names, type(error).__name__)
        cursor.connection.rollback()


def close_roles(cursor, read_running):
    """Close each run role that is past its deadline or whose execution is not running.

    Without the records, when `read_running` returns None, only the first. A role that is
    closed already but has a connection is one whose login appeared late.
    """
    with _closing:
        cursor.execute(
            "SELECT rolname, rolcanlogin, COALESCE(rolvaliduntil <= now(), false) FROM pg_roles"
            f" WHERE rolname ~ %s AND {IS_OPEN} ORDER BY rolname", (RUN_ROLES,))
        found = cursor.fetchall()
        cursor.connection.commit()
        running = read_running()
        for role, can_login, expired in found:
            if not can_login:
                reason = "still connected"
            elif expired:
                reason = "expired"
            elif running is not None and role[len(READER):] not in running:
                reason = "not running"
            else:
                continue
            with apart(cursor, "run role not closed: role=%s reason=%s", role, reason):
                disable_role(cursor, role)
                log.info("run role closed: role=%s reason=%s", role, reason)


def drop_roles(cursor):
    """Drop each closed role an hour after its deadline, and with it its claim or collection."""
    cursor.execute(
        f"SELECT rolname FROM pg_roles WHERE rolname ~ %s AND NOT {IS_OPEN}"
        " AND rolvaliduntil < now() - make_interval(secs => %s) ORDER BY rolname",
        (RUN_ROLES, DROP_AFTER_SECONDS))
    spent = [role for [role] in cursor.fetchall()]
    cursor.connection.commit()
    for role in spent:
        with apart(cursor, "run role not dropped: role=%s", role):
            if role.startswith(READER):
                cursor.execute("DELETE FROM airlock.claim WHERE reader_role = %s", (role,))
            else:
                cursor.execute("DELETE FROM airlock.collection WHERE writer_role = %s", (role,))
            drop_role(cursor, role, GROUPS[role[:len(READER)]], CONTROLLER_ROLE)
            cursor.connection.commit()
            log.info("run role dropped: role=%s", role)


def sweep(tre, records):
    """Remove what belongs to no running execution: first the logins, then the outputs."""
    with transactions(tre), tre.cursor() as cursor:
        close_roles(cursor, lambda: running_executions(records))
        # Only of roles that are closed, so that no row can come after this.
        cursor.execute(
            "SELECT DISTINCT writer_role::text FROM airlock.output WHERE NOT EXISTS"
            f" (SELECT FROM pg_roles WHERE rolname = writer_role AND {IS_OPEN}) ORDER BY 1")
        found = [role for [role] in cursor.fetchall()]
        tre.commit()
        running = running_executions(records)
        for role in found:
            if role.removeprefix(WRITER) not in running:
                with apart(cursor, "outputs not removed: role=%s", role):
                    cursor.execute("DELETE FROM airlock.output WHERE writer_role = %s", (role,))
                    files = cursor.rowcount
                    tre.commit()
                    log.info("outputs removed: role=%s files=%s", role, files)


class Reaper:
    """Looks every REAP_SECONDS, on connections of its own, also while the main loop is busy.

    It goes on while the records are down, because deadlines and the statement limit need
    none of them.
    """

    def __init__(self, connect, statement_timeout):
        # connect(name) is a new connection to "tre" or "records".
        self._connect = connect
        self._statement_timeout = statement_timeout
        self._overdue = Overdue(RUN_ROLES, statement_timeout)
        self._tre = self._records = None

    def _running(self):
        try:
            self._records = self._records or self._connect("records")
            return running_executions(self._records)
        except Exception as error:
            log.error("the reaper cannot read the records: %s", type(error).__name__)
            self._records = _closed(self._records)
            return None

    def look(self):
        try:
            if not self._tre:
                self._tre = self._connect("tre")
                self._tre.autocommit = False
            with self._tre.cursor() as cursor:
                # In this order, see Overdue.end_cursors. The queue of NOTIFY is one for the
                # whole server, and the hub looks at it.
                for check in (self._overdue.end_cursors, self._overdue.cancel):
                    with apart(cursor, "a check of the reaper failed"):
                        for role, pid, what in check(cursor):
                            log.warning("run %s %s: role=%s pid=%s", OVERDUE[what], self._statement_timeout, role, pid)
                with apart(cursor, "run roles not closed"):
                    close_roles(cursor, self._running)
                with apart(cursor, "run roles not dropped"):
                    drop_roles(cursor)
        except Exception as error:
            log.error("look of the reaper ended, trying again: %s", type(error).__name__)
            self._tre = _closed(self._tre)

    def run_forever(self, at_work):
        """`at_work` is set while this controller is the one that works."""
        while True:
            at_work.wait()
            self.look()
            time.sleep(REAP_SECONDS)


def _closed(connection):
    """Close it if there is one, and return None in its place."""
    if connection:
        connection.close()
