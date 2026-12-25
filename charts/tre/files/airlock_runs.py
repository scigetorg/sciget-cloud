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
# How long the reaper waits for the records. Then it does what needs none of them.
ANSWER_SECONDS = 5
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
# The main loop and the reaper both change roles, and Postgres lets only one change a role. It is
# held for the change of one role, never while the records are asked.
_changing = threading.Lock()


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


def open_roles(cursor):
    """The run roles that can log in or have a connection, each with the reason to close it that
    needs no records, or None.

    A role that is closed already but has a connection is one whose login appeared late.
    """
    cursor.execute(
        "SELECT rolname, CASE WHEN NOT rolcanlogin THEN 'still connected' WHEN rolvaliduntil <= now() THEN 'expired' END"
        f" FROM pg_roles WHERE rolname ~ %s AND {IS_OPEN} ORDER BY rolname", (RUN_ROLES,))
    found = cursor.fetchall()
    cursor.connection.commit()
    return found


def close_role(cursor, role, reason):
    with _changing, apart(cursor, "run role not closed: role=%s reason=%s", role, reason):
        # The other thread can have closed or dropped it since it was listed.
        cursor.execute(f"SELECT FROM pg_roles WHERE rolname = %s AND {IS_OPEN}", (role,))
        if cursor.rowcount:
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
        with _changing, apart(cursor, "run role not dropped: role=%s", role):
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
        found = open_roles(cursor)
        running = running_executions(records)
        for role, reason in found:
            if reason or role[len(READER):] not in running:
                close_role(cursor, role, reason or "not running")
        # Only where both roles are closed: the reader's rights end before the outputs go, and
        # with the writer closed no row can come after this.
        cursor.execute(
            "SELECT DISTINCT writer_role::text FROM airlock.output WHERE NOT EXISTS (SELECT FROM pg_roles"
            f" WHERE rolname IN (writer_role, regexp_replace(writer_role, '^{WRITER}', '{READER}')) AND {IS_OPEN}) ORDER BY 1")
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


def session_of(connection):
    """What tells this connection from every other one, also from a later one with its process ID."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT pid, backend_start::text FROM pg_stat_activity WHERE pid = pg_backend_pid()")
        return cursor.fetchone()


class Reaper:
    """Looks every REAP_SECONDS, on connections of its own, also while the main loop is busy.

    It works only for the controller that holds the lock in the records. If they say that the
    connection with the lock is gone, another controller can be at work, and this one does
    nothing until it has the lock again. If they do not answer, it goes on with what needs none
    of them: the deadlines and the statement limit.
    """

    def __init__(self, connect, holder, statement_timeout):
        # connect(name) is a new connection to "tre" or "records".
        self._connect = connect
        # holder() is the `session_of` the connection that got the lock last.
        self._holder = holder
        self._statement_timeout = statement_timeout
        self._overdue = Overdue(RUN_ROLES, statement_timeout)
        self._tre = self._records = self._asking = None

    def _ask(self, question):
        """What question(records) returns, or None without an answer within ANSWER_SECONDS.

        In a thread of its own, because a call can wait for much longer. While one does, there
        is no second one.
        """
        answers = []

        def ask():
            try:
                self._records = self._records or self._connect("records")
                answers.append(question(self._records))
            except Exception as error:
                log.error("the reaper cannot read the records: %s", type(error).__name__)
                self._records = _closed(self._records)

        if not (self._asking and self._asking.is_alive()):
            self._asking = threading.Thread(target=ask, daemon=True)
            self._asking.start()
            self._asking.join(ANSWER_SECONDS)
        if self._asking.is_alive():
            log.error("the reaper has no answer from the records yet")
        return answers[0] if answers else None

    def _holds_lock(self, records):
        with records.cursor() as cursor:
            cursor.execute("SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pid = %s AND backend_start::text = %s)", self._holder())
            return cursor.fetchone()[0]

    def _running(self, records):
        return running_executions(records) if self._holds_lock(records) else None

    def look(self):
        if self._ask(self._holds_lock) is False:
            log.warning("the reaper does nothing, this controller does not hold the lock")
            return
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
                others = []
                with apart(cursor, "run roles not closed"):
                    for role, reason in open_roles(cursor):
                        if reason:
                            close_role(cursor, role, reason)
                        else:
                            others.append(role)
                with apart(cursor, "run roles not dropped"):
                    drop_roles(cursor)
                # Last, because the records can say now that the lock is gone. They are asked
                # after the roles are listed.
                running = self._ask(self._running) if others else None
                if running is not None:
                    for role in others:
                        if role[len(READER):] not in running:
                            close_role(cursor, role, "not running")
        except Exception as error:
            log.error("look of the reaper ended, trying again: %s", type(error).__name__)
            self._tre = _closed(self._tre)

    def run_forever(self, at_work):
        """`at_work` is set while this controller had the lock last."""
        while True:
            at_work.wait()
            begun = time.monotonic()
            self.look()
            time.sleep(max(1, REAP_SECONDS - (time.monotonic() - begun)))


def _closed(connection):
    """Close it if there is one, and return None in its place."""
    if connection:
        connection.close()
