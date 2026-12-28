"""Postgres roles that live as long as one session, managed with the tre_broker login.

The airlock's controller manages the roles of its runs with the same functions.
"""

import asyncio
import base64
import datetime
import hashlib
import hmac
import logging
import math
import os
import re
import secrets
import time
from dataclasses import dataclass

import psycopg2
from psycopg2 import sql

SESSION_ROLE_PREFIX = "tre_s_"
# Regular expressions of Postgres. The runs of the airlock have a reader and a writer each.
RUN_ROLES = "^tre_[rw]_"
SESSION_AND_RUN_ROLES = "^tre_[srw]_"
TERMINATE_SECONDS = 5
# What Postgres says when somebody else changed the role while this waited for it. It has no code
# of its own for that, only the one of every internal error.
CHANGED_MEANWHILE = "tuple concurrently updated"
# How long to try for the lock on a role that someone else holds.
LOCK_SECONDS = 20
# A login that passed the check of the role appears in pg_stat_activity within this.
SETTLE_SECONDS = 0.5
# A disabled role is dropped this long after its lifetime. A login that was let
# in before the role was disabled may still appear until then: post_auth_delay
# is at most 2147 s.
DROP_AFTER_SECONDS = 3600
# How far past the limit a statement may be before its connection is ended. A
# backend that waits for its client to read, as in COPY TO STDOUT, sees no cancel.
STUCK_SECONDS = 120
# From this fill level on, the queue of NOTIFY counts as held back. Of its 8 GiB this
# is about 80 MiB, little on a volume of 16 GiB or more. A listener in normal use reads
# what is queued at once, so the level stays near zero.
QUEUE_HELD = 0.01
# What the checks below find, and how the hub's log says what was done.
OVERDUE = {
    "statement": "statement cancelled, it or its transaction is older than",
    "stuck": "connection ended, its statement went on after the limit of",
    "transaction": "connection ended, its transaction was open for longer than",
    "failed": "connection ended, every check found it in a failed transaction, the same or another, for longer than",
    "cursor": "connection ended, it kept the file of a cursor for longer than",
    "queue": "connection ended, it was at work while the queue of NOTIFY had been held back for longer than",
}
# The connections of these roles. `age` is what the time limit applies to: see
# `Overdue.cancel`. A transaction that has failed has no start any more. That shows
# also while its connection is at a further statement, when the state is "active".
CONNECTIONS = (
    "SELECT usename, pid, backend_start, state, now() - LEAST(xact_start, CASE state"
    " WHEN 'active' THEN query_start WHEN 'fastpath function call' THEN state_change END) AS age,"
    " xact_start IS NULL AND state <> 'idle' AS failed, wait_event"
    " FROM pg_stat_activity WHERE usename ~ %(roles)s AND backend_type = 'client backend'"
)
READER_ROLE = "tre_reader"
# Whose members may submit to the airlock. It exists from the first time that is on.
SUBMITTER_ROLE = "tre_submitter"
BROKER_ROLE = "tre_broker"
TIMEOUT_UNITS = {"s": 1, "min": 60, "h": 3600}

# A child of the hub's own logger, so INFO records reach the hub log.
log = logging.getLogger("JupyterHub.tre")


def role_prefix(username):
    """What the name of every session role of this user begins with.

    It is also the whole name of the one role that a user had before each
    session got its own. The digest has a fixed length, so no other user's
    role begins with it.
    """
    digest = hashlib.sha256(username.encode()).hexdigest()[:24]
    return f"{SESSION_ROLE_PREFIX}{digest}"


def scram_verifier(password, salt=None, iterations=4096):
    """Return the SCRAM-SHA-256 verifier Postgres stores (RFC 5802, RFC 7677).

    Sending this instead of the password keeps the password out of the
    statement log. The password must be ASCII, because SASLprep is not applied.
    """
    password.encode("ascii")
    salt = salt or os.urandom(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.digest(salted, b"Client Key", "sha256")
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.digest(salted, b"Server Key", "sha256")
    b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


def timeout_seconds(setting):
    """Seconds in a statementTimeout that the chart accepts, such as 30min."""
    match = re.fullmatch(r"([1-9][0-9]*)(s|min|h)", setting)
    if not match:
        raise ValueError(f"statementTimeout {setting!r} is not a number with s, min or h")
    return int(match[1]) * TIMEOUT_UNITS[match[2]]


@dataclass(frozen=True)
class SessionCredentials:
    role: str
    password: str

    def __repr__(self):
        return f"SessionCredentials(role={self.role!r})"


def connect(host, port, database, user, password, application_name, settings="", **keepalives):
    """A connection to a Postgres of this chart, with more server `settings` as "-c name=value"."""
    return psycopg2.connect(
        host=host,
        port=port,
        dbname=database,
        user=user,
        password=password,
        application_name=application_name,
        # Channel binding proves that the certificate belongs to a server
        # that knows this role's verifier, without a CA to distribute.
        sslmode="require",
        channel_binding="require",
        connect_timeout=10,
        tcp_user_timeout=30000,
        options=f"-c statement_timeout=30000 {settings}".strip(),
        **keepalives,
    )


def session_groups(cursor):
    """The groups of a session role: the reader, and while the airlock is on the submitter.

    The bootstrap of the database lets the broker give the second one only while the
    airlock is on. So the database decides, and not a copy of the setting.
    """
    cursor.execute(
        "SELECT rolname FROM pg_roles WHERE rolname = %s AND pg_has_role(oid, 'MEMBER WITH ADMIN OPTION')",
        (SUBMITTER_ROLE,),
    )
    return [READER_ROLE, *(name for [name] in cursor.fetchall())]


def session_settings(limits):
    """The settings that the role of a session gets."""
    # A role may change its own defaults, so statement_timeout is only the default
    # of a session: `Overdue` is what holds the limit.
    return {"statement_timeout": limits["statementTimeout"], "temp_file_limit": limits["tempFileLimit"]}


def create_statements(role, verifier, valid_until, connections, groups, settings):
    """SQL that creates `role`, a member of `groups`, able to log in until `valid_until`."""
    name = sql.Identifier(role)
    return [
        sql.SQL("CREATE ROLE {} NOLOGIN").format(name),
        *(
            sql.SQL("ALTER ROLE {} SET {} = {}").format(name, sql.SQL(setting), sql.Literal(value))
            for setting, value in settings.items()
        ),
        sql.SQL("GRANT {} TO {} WITH INHERIT TRUE, SET FALSE").format(
            sql.SQL(", ").join(map(sql.Identifier, groups)), name
        ),
        sql.SQL(
            "ALTER ROLE {} WITH LOGIN CONNECTION LIMIT {} PASSWORD {} VALID UNTIL {}"
        ).format(
            name,
            sql.Literal(int(connections)),
            sql.Literal(verifier),
            sql.Literal(valid_until.isoformat()),
        ),
    ]


def end_by(cursor, deadline):
    """In this transaction, the next statement ends by then, whatever it waits for."""
    left = max(1, math.ceil((deadline - time.monotonic()) * 1000))
    cursor.execute("SELECT set_config('statement_timeout', %s, true)", (f"{left}ms",))


def disable_role(cursor, role, seconds=None):
    """Refuse new logins, end the connections, and fail if one is left.

    `seconds` is how long this waits for the lock, over all attempts, and then for the end of the
    connections. The looks at them, of which the last is SETTLE_SECONDS after the role was closed, can
    come on top. Without it, there are LOCK_SECONDS for the lock and TERMINATE_SECONDS after that.

    A login that takes longer than SETTLE_SECONDS to appear, as with
    post_auth_delay, which every client may set, is left to the reaper:
    the role stays disabled, so it is ended there as "still connected".
    """
    terminate = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s"
    deadline = time.monotonic() + (LOCK_SECONDS if seconds is None else seconds)
    while True:
        # A session that changed its own password and did not commit holds
        # the lock on its role. Ending it frees the lock, so do that first
        # and wait for the lock a short time only.
        cursor.execute(terminate, (role,))
        cursor.connection.commit()
        cursor.execute("SET LOCAL lock_timeout = '500ms'")
        end_by(cursor, deadline)
        try:
            cursor.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(role)))
        except (psycopg2.errors.LockNotAvailable, psycopg2.errors.QueryCanceled, psycopg2.errors.InternalError_) as error:
            over = time.monotonic() >= deadline
            if isinstance(error, psycopg2.errors.InternalError_) and error.diag.message_primary != CHANGED_MEANWHILE:
                raise
            # Not by the deadline, so somebody else cancelled it.
            if isinstance(error, psycopg2.errors.QueryCanceled) and not over:
                raise
            cursor.connection.rollback()
            if over:
                raise RuntimeError(f"{role} is locked by another transaction") from None
            continue
        # Commit first: a login racing the terminate must already be refused.
        cursor.connection.commit()
        break
    refused = time.monotonic()
    patience = TERMINATE_SECONDS if seconds is None else min(TERMINATE_SECONDS, deadline - refused)
    while True:
        # A login that was let in just before the commit can appear after it.
        # So end the connections on every round, and take a count of none as
        # final only SETTLE_SECONDS after the commit.
        cursor.execute(terminate, (role,))
        # A transaction sees one snapshot of pg_stat_activity, so each
        # look at it is in its own.
        cursor.connection.commit()
        cursor.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (role,)
        )
        [connections] = cursor.fetchone()
        cursor.connection.commit()
        waited = time.monotonic() - refused
        if not connections and waited >= SETTLE_SECONDS:
            return
        if connections and waited > max(patience, SETTLE_SECONDS):
            raise RuntimeError(f"{role} still has {connections} open connections")
        time.sleep(0.2 if connections else min(0.2, SETTLE_SECONDS - waited))


def drop_role(cursor, role, groups, holder, deadline=None):
    """Drop a role that `holder`, who asks for it, has made a member of `groups`.

    With a `deadline`, no statement goes on after it.

    A role may give itself default privileges, and Postgres drops no role that
    has any. Removing them takes the privileges of the role, so the role first
    loses those of its groups.
    """
    name = sql.Identifier(role)
    for statement in (
        *(sql.SQL("REVOKE {} FROM {}").format(sql.Identifier(group), name) for group in groups),
        sql.SQL("GRANT {} TO {} WITH INHERIT TRUE, SET FALSE").format(name, sql.Identifier(holder)),
        sql.SQL("DROP OWNED BY {}").format(name),
        sql.SQL("DROP ROLE {}").format(name),
    ):
        if deadline is not None:
            end_by(cursor, deadline)
        cursor.execute(statement)


class Overdue:
    """Ends what the roles that match `roles` keep going or open past `statement_timeout`.

    Each check returns (role, pid, a key of OVERDUE) for what it ended.
    """

    def __init__(self, roles, statement_timeout):
        self.roles = roles
        self.seconds = timeout_seconds(statement_timeout)
        # When a pass first saw a connection in a failed transaction, by process
        # ID and start of the connection. Only `cancel` uses it.
        self._failed = {}
        # The first of the passes in a row that found the queue of NOTIFY held
        # back, or None. Only `release_queue` uses it.
        self._queue_held = None

    def cancel(self, cursor):
        """End what one of the roles keeps going or open for longer than the limit.

        Postgres lets a role raise its own statement_timeout and
        idle_in_transaction_session_timeout, so no setting holds. The clock is
        the start of the transaction. A session cannot reset that one as it
        could the time since its last statement, with a small query now and
        then. For a statement it is query_start if that is earlier: the arrival
        of the client's message, so the statements of one message count
        together. A function called through the fast path has no statement, so
        it counts from the change of state.

        Postgres forgets the start of a transaction that has failed, but the
        connection still holds back the queue of NOTIFY if it listens. Every
        further statement, though refused, is a change of state. So the clock is
        the first pass that saw the connection like that, and a pass that does
        not see it like that stops it. A rollback between two passes is not seen,
        so transactions that fail one after the other can count as one.

        A statement is cancelled, and its connection is ended STUCK_SECONDS
        later if it is still there. A transaction between two statements has
        nothing to cancel, so its connection is ended.
        """
        # Without this role the state and start time of other roles read
        # as NULL, and nothing would ever be overdue.
        cursor.execute("SELECT pg_has_role('pg_read_all_stats', 'USAGE')")
        if not cursor.fetchone()[0]:
            raise RuntimeError("pg_stat_activity cannot be read: pg_read_all_stats is missing")
        cursor.execute(
            f"SELECT pid, backend_start FROM ({CONNECTIONS}) AS connections"
            " WHERE failed", {"roles": self.roles},
        )
        now = time.monotonic()
        self._failed = {found: self._failed.get(found, now) for found in cursor.fetchall()}
        failed = [found for found, since in self._failed.items() if now - since > self.seconds]
        # Choose first, then signal: as one more condition, the planner may
        # call the function for a row that the others would drop.
        cursor.execute(
            f"WITH connections AS MATERIALIZED ({CONNECTIONS}),"
            " overdue AS MATERIALIZED (SELECT usename, pid, CASE"
            " WHEN failed AND (pid, backend_start) IN"
            " (SELECT * FROM unnest(%(pids)s::int[], %(starts)s::timestamptz[])) THEN 'failed'"
            " WHEN age > make_interval(secs => %(limit)s) THEN CASE"
            " WHEN state = 'idle in transaction' THEN 'transaction'"
            " WHEN age > make_interval(secs => %(limit)s + %(stuck)s) THEN 'stuck'"
            " ELSE 'statement' END END AS what FROM connections)"
            " SELECT usename, pid, what FROM overdue WHERE CASE WHEN what = 'statement'"
            " THEN pg_cancel_backend(pid) WHEN what IS NOT NULL THEN pg_terminate_backend(pid) END",
            {"roles": self.roles, "limit": self.seconds, "stuck": STUCK_SECONDS,
             "pids": [pid for pid, _ in failed], "starts": [start for _, start in failed]},
        )
        return cursor.fetchall()

    def end_cursors(self, cursor):
        """End each connection that keeps a temporary file from before the limit.

        That is a cursor WITH HOLD, which no transaction shows. Work that is itself
        past the limit is left to `cancel`, unless the file is older than
        that work. So this comes before it: just after, the file of a statement
        that it cancelled could look like one of a cursor. Apart from it, because
        a database from before this check does not let the broker list the files.
        """
        # The time of a file is cut to whole seconds, so it gets one more.
        cursor.execute(
            "WITH holders AS MATERIALIZED (SELECT substring(name FROM '^pgsql_tmp([0-9]+)')::int AS pid,"
            " now() - min(modification) - interval '1 s' AS held FROM pg_ls_tmpdir() GROUP BY 1),"
            f" overdue AS MATERIALIZED (SELECT usename, pid FROM ({CONNECTIONS}) AS connections"
            " JOIN holders USING (pid) WHERE held > make_interval(secs => %(limit)s)"
            " AND (age > make_interval(secs => %(limit)s) AND age >= held) IS NOT TRUE)"
            " SELECT usename, pid, 'cursor' FROM overdue WHERE pg_terminate_backend(pid)",
            {"roles": self.roles, "limit": self.seconds},
        )
        return cursor.fetchall()

    def release_queue(self, cursor):
        """Free what NOTIFY has queued and every listener has read or left.

        Postgres does this only when more is queued, or when asked how full it is.

        A listener reads only between two transactions, and when its client takes
        what it sends. One message such as "COMMIT; BEGIN" after the other leaves
        no such moment, and each transaction is new, so `cancel` finds
        nothing. No view shows who holds the queue back. So if that lasts for
        longer than the limit, every connection of the roles is ended that has a
        statement or a transaction, or waits for its client to take what it sent.
        The others have read all.
        """
        cursor.execute("SELECT pg_notification_queue_usage() > %s", (QUEUE_HELD,))
        now = time.monotonic()
        if not cursor.fetchone()[0]:
            self._queue_held = None
            return []
        if self._queue_held is None:
            self._queue_held = now
        if now - self._queue_held <= self.seconds:
            return []
        # A listener whose client does not read is "idle". It has a transaction, or
        # none when what it sent was small, and then it waits to write and not to read.
        cursor.execute(
            f"WITH overdue AS MATERIALIZED (SELECT usename, pid FROM ({CONNECTIONS}) AS connections"
            " WHERE state <> 'idle' OR age IS NOT NULL OR wait_event = 'ClientWrite')"
            " SELECT usename, pid, 'queue' FROM overdue WHERE pg_terminate_backend(pid)",
            {"roles": self.roles},
        )
        self._queue_held = None
        return cursor.fetchall()


class SessionBroker:
    """Creates, disables and drops session roles.

    Every session has a role of its own, which is enabled once and never
    again. So nothing that an earlier session left behind, such as a login
    that Postgres let in just before the role was disabled, or a password
    that it set for itself, reaches into the next one. A user has at most one
    role that can log in: `open_session` disables the others first.

    `_starting` holds the prefixes of the users whose pod is on its way, from
    `open_session` to `start_finished`. After that the pod itself shows that
    the user's role is in use. It changes only under `_lock`, which `reap`
    holds while it lists the pods, so a role is always seen in one of the two
    places.
    """

    def __init__(self, host, port, database, password_file, limits, max_age_seconds):
        self.host = host
        self.port = port
        self.database = database
        self.password_file = password_file
        self.limits = limits
        # Those of the runs too: one of them can hold back what the sessions wait for.
        self._overdue = Overdue(SESSION_AND_RUN_ROLES, limits["statementTimeout"])
        self.max_age = datetime.timedelta(seconds=max_age_seconds)
        self._lock = asyncio.Lock()
        self._starting = set()

    def _run(self, work):
        connection = connect(
            self.host, self.port, self.database, BROKER_ROLE,
            self.password_file.read_text().strip(), "tre-hub",
        )
        try:
            with connection, connection.cursor() as cursor:
                return work(cursor)
        finally:
            connection.close()

    async def _finish(self, work):
        """Run `work` on the database and wait for its end, also when cancelled.

        The thread cannot be stopped. If a cancelled caller let go of `_lock`
        while it ran, the next start would not see the role that it is about
        to commit, and the user would have two.
        """
        # Not `asyncio.to_thread`: that is a task, and a hub that shuts down
        # cancels every task, which would end the wait here.
        thread = asyncio.get_running_loop().run_in_executor(None, self._run, work)
        cancelled = False
        while not thread.done():
            try:
                await asyncio.wait([thread])
            except asyncio.CancelledError:
                cancelled = True
        if cancelled:
            # Take the result, so that an error in it is not reported as lost.
            thread.exception()
            raise asyncio.CancelledError
        return thread.result()

    @staticmethod
    def _live_roles(cursor, prefix):
        """The roles of one user that can log in or still have a connection."""
        cursor.execute(
            "SELECT rolname FROM pg_roles WHERE starts_with(rolname, %s) AND (rolcanlogin OR EXISTS"
            " (SELECT FROM pg_stat_activity WHERE usename = rolname)) ORDER BY rolname",
            (prefix,),
        )
        return [role for [role] in cursor.fetchall()]

    async def open_session(self, username):
        prefix = role_prefix(username)
        role = f"{prefix}_{secrets.token_hex(4)}"
        password = secrets.token_urlsafe(32)
        verifier = scram_verifier(password)
        valid_until = datetime.datetime.now(datetime.timezone.utc) + self.max_age

        def work(cursor):
            for earlier in self._live_roles(cursor, prefix):
                disable_role(cursor, earlier)
            groups = session_groups(cursor)
            for statement in create_statements(
                role, verifier, valid_until, self.limits["connectionLimit"], groups, session_settings(self.limits)
            ):
                cursor.execute(statement)

        async with self._lock:
            await self._finish(work)
            self._starting.add(prefix)
        log.info(
            "TRE session opened: user=%s role=%s valid_until=%s",
            username, role, valid_until.isoformat(timespec="seconds"),
        )
        return SessionCredentials(role=role, password=password)

    async def start_finished(self, username):
        """The pod exists, or never will."""
        async with self._lock:
            self._starting.discard(role_prefix(username))

    async def close_session(self, username):
        prefix = role_prefix(username)

        def work(cursor):
            roles = self._live_roles(cursor, prefix)
            for role in roles:
                disable_role(cursor, role)
            return roles

        async with self._lock:
            self._starting.discard(prefix)
            roles = await self._finish(work)
        log.info("TRE session closed: user=%s role=%s", username, ",".join(roles) or "none")

    async def _check(self, check):
        ended = await asyncio.to_thread(self._run, check)
        for role, pid, what in ended:
            log.warning("TRE %s %s: role=%s pid=%s", OVERDUE[what], self.limits["statementTimeout"], role, pid)
        return ended

    async def cancel_overdue(self):
        return await self._check(self._overdue.cancel)

    async def end_cursors(self):
        return await self._check(self._overdue.end_cursors)

    async def release_queue(self):
        return await self._check(self._overdue.release_queue)

    async def reap(self, list_prefixes_with_pods):
        """Disable each role that expired or that no pod or start accounts for.

        A role that is disabled already but still has a connection is one whose
        earlier termination failed or whose login appeared late, so it is tried
        again. A role that has been of no use for DROP_AFTER_SECONDS is dropped.
        """
        def candidates(cursor):
            cursor.execute(
                "SELECT rolname, rolcanlogin, COALESCE(rolvaliduntil <= now(), false)"
                " FROM pg_roles WHERE starts_with(rolname, %s) AND (rolcanlogin OR EXISTS"
                " (SELECT FROM pg_stat_activity WHERE usename = rolname))",
                (SESSION_ROLE_PREFIX,),
            )
            return cursor.fetchall()

        def spent(cursor):
            cursor.execute(
                "SELECT rolname FROM pg_roles WHERE starts_with(rolname, %s) AND NOT rolcanlogin"
                " AND rolvaliduntil < now() - make_interval(secs => %s) AND NOT EXISTS"
                " (SELECT FROM pg_stat_activity WHERE usename = rolname)",
                (SESSION_ROLE_PREFIX, DROP_AFTER_SECONDS),
            )
            return [role for [role] in cursor.fetchall()]

        def drop(role):
            return lambda cursor: drop_role(cursor, role, session_groups(cursor), BROKER_ROLE)

        reaped = {}
        async with self._lock:
            in_use = tuple(await list_prefixes_with_pods() | self._starting)
            for role, can_login, expired in await self._finish(candidates):
                if not can_login:
                    reason = "still connected"
                elif expired:
                    reason = "expired"
                elif not role.startswith(in_use):
                    reason = "orphaned"
                else:
                    continue
                try:
                    await self._finish(lambda cursor: disable_role(cursor, role))
                except Exception:
                    # One stuck role must not shield the others.
                    log.exception("TRE session not reaped, retrying: role=%s reason=%s", role, reason)
                else:
                    log.warning("TRE session reaped: role=%s reason=%s", role, reason)
                    reaped[role] = reason
            for role in await self._finish(spent):
                try:
                    await self._finish(drop(role))
                except Exception:
                    log.exception("TRE role not dropped, retrying: role=%s", role)
                else:
                    log.info("TRE role dropped: role=%s", role)
        return reaped
