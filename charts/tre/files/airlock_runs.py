"""The two database roles of each run: made, closed and dropped, and the rows that runs leave.

Contract: docs/tre-airlock.md, "Database roles" and "The controller". The records say which
execution is running, and a role is made only after its execution is on record. So the sweep
lists the roles or rows first, and asks the records after that.

The main loop and the reaper, and those of another controller, can work on the same role at
the same time. No name is used twice and nothing that is over runs again, so whoever finds that
the other one was first is done.
"""

import contextlib
import logging
import secrets
import time

from airlock_kubernetes import JOB_PREFIX, NoAnswer
from tre_db import (
    DROP_AFTER_SECONDS, OVERDUE, READER_ROLE, RUN_ROLES, Overdue,
    create_statements, disable_role, drop_role, end_by, scram_verifier, session_settings,
)  # fmt: skip

REAP_SECONDS = 30
# How long the reaper waits at most for the locks on one role, in all, to close it or to drop it. So one
# that somebody else holds does not use up the time of the others. The next look tries it again.
REAPER_ROLE_SECONDS = 3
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
def apart(cursor, what, *names, to_do=None):
    """One step whose failure must not stop the next one. A lost connection does.

    `to_do()` says whether there is still something to do. If not, somebody else did it.
    """
    try:
        yield
        cursor.connection.commit()
    except Exception as error:
        failed = type(error).__name__
        cursor.connection.rollback()
        if to_do is None or to_do():
            log.error(f"{what}, trying again: %s", *names, failed)


@contextlib.contextmanager
def without_kubernetes(what):
    """What the next pass does again, so that the rest of this one goes on while the API is down."""
    try:
        yield
    except NoAnswer as error:
        log.error("%s, trying again: %s", what, error)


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


def there_is(cursor, role, condition="true"):
    cursor.execute(f"SELECT FROM pg_roles WHERE rolname = %s AND {condition}", (role,))
    found = cursor.rowcount == 1
    cursor.connection.commit()
    return found


def close_role(cursor, role, reason, seconds=None):
    def is_open():
        return there_is(cursor, role, IS_OPEN)

    with apart(cursor, "run role not closed: role=%s reason=%s", role, reason, to_do=is_open):
        if is_open():
            disable_role(cursor, role, seconds)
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
        with apart(cursor, "run role not dropped: role=%s", role, to_do=lambda: there_is(cursor, role)):  # noqa: B023
            deadline = time.monotonic() + REAPER_ROLE_SECONDS
            end_by(cursor, deadline)
            if role.startswith(READER):
                cursor.execute("DELETE FROM airlock.claim WHERE reader_role = %s", (role,))
            else:
                cursor.execute("DELETE FROM airlock.collection WHERE writer_role = %s", (role,))
            drop_role(cursor, role, GROUPS[role[:len(READER)]], CONTROLLER_ROLE, deadline)
            cursor.connection.commit()
            log.info("run role dropped: role=%s", role)


def delete_jobs(cursor, kubernetes, names, running):
    """Delete each of these Jobs that belongs to no running execution, once its roles are closed. Returns how many could not be.

    The one of a run that was just reserved is not in the list: it was made after the list.
    """
    left = 0
    for name in names:
        execution = name.removeprefix(JOB_PREFIX)
        if name == JOB_PREFIX + execution and (execution in running or any(there_is(cursor, role + execution, IS_OPEN) for role in GROUPS)):
            continue
        # Each by itself: one that cannot be deleted keeps no other one.
        try:
            kubernetes.delete_job(name)
        except NoAnswer as error:
            left += 1
            log.error("Job not deleted: name=%s answer=%s", name, error)
        else:
            log.info("Job deleted: name=%s", name)
    return left


def sweep(tre, records, kubernetes):
    """Remove what belongs to no running execution: first the logins, then the Jobs and the outputs.

    Only for the controller that holds the lock, on that connection to the records. If the lock is
    lost after an answer, the work on that answer still ends, beside the next controller.

    Returns how many Jobs it could not delete, which the next pass tries again.
    """
    jobs = []
    with without_kubernetes("Jobs not listed"):
        jobs = kubernetes.jobs()
    with transactions(tre), tre.cursor() as cursor:
        found = open_roles(cursor)
        running = running_executions(records)
        for role, reason in found:
            if reason or role[len(READER):] not in running:
                close_role(cursor, role, reason or "not running")
        left = delete_jobs(cursor, kubernetes, jobs, running)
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
                    if files:
                        log.info("outputs removed: role=%s files=%s", role, files)
    return left


class Reaper:
    """Looks every REAP_SECONDS, on a connection of its own, also while the main loop is busy.

    It asks the TRE database alone, and ends only what that shows to be over: roles past their
    deadline or closed already, and work past the statement limit. So every controller does it,
    with or without the lock, and also while the records are down. Two that do it at the same
    time have one outcome. What only the records can tell is for `sweep`.
    """

    def __init__(self, connect, statement_timeout):
        # A new connection to the TRE database.
        self._connect = connect
        self._statement_timeout = statement_timeout
        self._overdue = Overdue(RUN_ROLES, statement_timeout)
        self._tre = None

    def look(self):
        """What is due now. If the connection turns out to be dead, all of it once more on a new one."""
        for last in (False, True):
            try:
                self._look()
                return
            except Exception as error:
                # Without a connection, the database is down.
                again = self._tre is not None and not last
                if self._tre:
                    self._tre.close()
                self._tre = None
                if not again:
                    log.error("look of the reaper ended, trying again: %s", type(error).__name__)
                    return
                log.warning("the reaper lost its connection, looking again: %s", type(error).__name__)

    def _look(self):
        if not self._tre:
            self._tre = self._connect()
            self._tre.autocommit = False
        with self._tre.cursor() as cursor:
            # In this order, see Overdue.end_cursors. The queue of NOTIFY is one for the
            # whole server, and the hub looks at it.
            for check in (self._overdue.end_cursors, self._overdue.cancel):
                with apart(cursor, "a check of the reaper failed"):
                    for role, pid, what in check(cursor):
                        log.warning("run %s %s: role=%s pid=%s", OVERDUE[what], self._statement_timeout, role, pid)
            with apart(cursor, "run roles not closed"):
                for role, reason in open_roles(cursor):
                    if reason:
                        close_role(cursor, role, reason, REAPER_ROLE_SECONDS)
            with apart(cursor, "run roles not dropped"):
                drop_roles(cursor)

    def run_forever(self):
        while True:
            begun = time.monotonic()
            self.look()
            # From the start of the look. After a longer one, the next comes at once.
            left = REAP_SECONDS - (time.monotonic() - begun)
            if left > 0:
                time.sleep(left)
