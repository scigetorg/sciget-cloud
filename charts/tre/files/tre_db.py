"""Per-session Postgres roles, managed with the tre_broker login."""

import asyncio
import base64
import datetime
import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from dataclasses import dataclass

import psycopg2
from psycopg2 import sql

SESSION_ROLE_PREFIX = "tre_s_"
TERMINATE_SECONDS = 5
# How long to try for the lock on a role that someone else holds.
LOCK_SECONDS = 20
# A login that passed the check of the role appears in pg_stat_activity within this.
SETTLE_SECONDS = 0.5
# How far past the limit a statement may be before its connection is ended. A
# backend that waits for its client to read, as in COPY TO STDOUT, sees no cancel.
STUCK_SECONDS = 120
READER_ROLE = "tre_reader"
BROKER_ROLE = "tre_broker"
TIMEOUT_UNITS = {"s": 1, "min": 60, "h": 3600}

# A child of the hub's own logger, so INFO records reach the hub log.
log = logging.getLogger("JupyterHub.tre")


def session_role(username):
    digest = hashlib.sha256(username.encode()).hexdigest()[:24]
    return SESSION_ROLE_PREFIX + digest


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


def rotate_statements(role, exists, verifier, valid_until, opened, database, limits):
    """SQL that leaves `role` able to log in once, with nothing it set earlier.

    `opened` is the database's time now, kept as the comment on the role. Only
    the broker can write it. `end_earlier_connections` reads it.
    """
    name = sql.Identifier(role)
    db = sql.Identifier(database)
    statements = [] if exists else [sql.SQL("CREATE ROLE {} NOLOGIN").format(name)]
    return statements + [
        # A role may change its own defaults, so drop whatever it left behind.
        # For the same reason statement_timeout is only the default of a
        # session: `cancel_overdue` is what holds the limit.
        sql.SQL("ALTER ROLE {} RESET ALL").format(name),
        sql.SQL("ALTER ROLE {} IN DATABASE {} RESET ALL").format(name, db),
        sql.SQL("ALTER ROLE {} SET statement_timeout = {}").format(
            name, sql.Literal(limits["statementTimeout"])
        ),
        sql.SQL("ALTER ROLE {} SET temp_file_limit = {}").format(
            name, sql.Literal(limits["tempFileLimit"])
        ),
        sql.SQL("GRANT {} TO {} WITH INHERIT TRUE, SET FALSE").format(
            sql.Identifier(READER_ROLE), name
        ),
        sql.SQL("COMMENT ON ROLE {} IS {}").format(name, sql.Literal(opened)),
        sql.SQL(
            "ALTER ROLE {} WITH LOGIN CONNECTION LIMIT {} PASSWORD {} VALID UNTIL {}"
        ).format(
            name,
            sql.Literal(int(limits["connectionLimit"])),
            sql.Literal(verifier),
            sql.Literal(valid_until.isoformat()),
        ),
    ]


class SessionBroker:
    """Creates, rotates and disables session roles.

    `_starting` holds the roles whose pod is on its way, from `open_session` to
    `start_finished`. After that the pod itself shows that the role is in use.
    It changes only under `_lock`, which `reap` holds while it lists the pods,
    so a role is always seen in one of the two places.
    """

    def __init__(self, host, port, database, password_file, limits, max_age_seconds):
        self.host = host
        self.port = port
        self.database = database
        self.password_file = password_file
        self.limits = limits
        self.statement_seconds = timeout_seconds(limits["statementTimeout"])
        self.max_age = datetime.timedelta(seconds=max_age_seconds)
        self._lock = asyncio.Lock()
        self._starting = set()

    def _run(self, work):
        connection = psycopg2.connect(
            host=self.host,
            port=self.port,
            dbname=self.database,
            user=BROKER_ROLE,
            password=self.password_file.read_text().strip(),
            application_name="tre-hub",
            # Channel binding proves that the certificate belongs to a server
            # that knows this role's verifier, without a CA to distribute.
            sslmode="require",
            channel_binding="require",
            connect_timeout=10,
            tcp_user_timeout=30000,
            options="-c statement_timeout=30000",
        )
        try:
            with connection, connection.cursor() as cursor:
                return work(cursor)
        finally:
            connection.close()

    @staticmethod
    def _disable(cursor, role):
        """Refuse new logins, end the connections, and fail if one is left.

        A login that takes longer than SETTLE_SECONDS to appear is left to the
        reaper: as "still connected", or by `end_earlier_connections` once the
        role is in use again.
        """
        terminate = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s"
        lock_deadline = time.monotonic() + LOCK_SECONDS
        while True:
            # A session that changed its own password and did not commit holds
            # the lock on its role. Ending it frees the lock, so do that first
            # and wait for the lock a short time only.
            cursor.execute(terminate, (role,))
            cursor.connection.commit()
            try:
                cursor.execute("SET LOCAL lock_timeout = '500ms'")
                cursor.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(role)))
            except psycopg2.errors.LockNotAvailable:
                cursor.connection.rollback()
                if time.monotonic() > lock_deadline:
                    raise RuntimeError(f"{role} is locked by another transaction") from None
                continue
            # Commit first: a login racing the terminate must already be refused.
            cursor.connection.commit()
            break
        refused = time.monotonic()
        while True:
            # A login that was let in just before the commit can appear after
            # it. So end the connections on every round, and take a count of
            # none as final only SETTLE_SECONDS after the commit.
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
            if connections and waited > TERMINATE_SECONDS:
                raise RuntimeError(f"{role} still has {connections} open connections")
            time.sleep(0.2 if connections else min(0.2, SETTLE_SECONDS - waited))

    @staticmethod
    def _exists(cursor, role):
        cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
        return cursor.fetchone() is not None

    async def open_session(self, username):
        role = session_role(username)
        password = secrets.token_urlsafe(32)
        verifier = scram_verifier(password)
        valid_until = datetime.datetime.now(datetime.timezone.utc) + self.max_age

        def work(cursor):
            exists = self._exists(cursor, role)
            if exists:
                self._disable(cursor, role)
            # The database's clock, as it is compared with its backend_start.
            cursor.execute("SELECT clock_timestamp()::text")
            [opened] = cursor.fetchone()
            for statement in rotate_statements(
                role, exists, verifier, valid_until, opened, self.database, self.limits
            ):
                cursor.execute(statement)

        async with self._lock:
            await asyncio.to_thread(self._run, work)
            self._starting.add(role)
        log.info(
            "TRE session opened: user=%s role=%s valid_until=%s",
            username, role, valid_until.isoformat(timespec="seconds"),
        )
        return SessionCredentials(role=role, password=password)

    async def start_finished(self, username):
        """The pod exists, or never will."""
        async with self._lock:
            self._starting.discard(session_role(username))

    async def close_session(self, username):
        role = session_role(username)

        def work(cursor):
            if self._exists(cursor, role):
                self._disable(cursor, role)

        async with self._lock:
            self._starting.discard(role)
            await asyncio.to_thread(self._run, work)
        log.info("TRE session closed: user=%s role=%s", username, role)

    def _watch(self, statement, **values):
        """Signal the session backends that `statement` selects; return its rows."""
        def work(cursor):
            # Without this role the state and the times of other roles read as
            # NULL, and nothing would ever be selected.
            cursor.execute("SELECT pg_has_role('pg_read_all_stats', 'USAGE')")
            if not cursor.fetchone()[0]:
                raise RuntimeError(f"{BROKER_ROLE} cannot read pg_stat_activity: pg_read_all_stats is missing")
            cursor.execute(statement, {"prefix": SESSION_ROLE_PREFIX, **values})
            return cursor.fetchall()

        return asyncio.to_thread(self._run, work)

    async def cancel_overdue(self):
        """Cancel each statement of a session that has run for longer than the limit.

        Postgres lets a role raise its own statement_timeout, so the setting
        alone does not hold. The clock is query_start: the arrival of the
        client's message, so the statements of one message count together,
        and each fetch from a cursor of the extended protocol counts anew. A
        function called through the fast path has no statement, so it counts
        from the change of state. A connection whose statement is there
        STUCK_SECONDS past the limit is ended, cancelled before or not.
        Returns (role, pid, ended) for each one.
        """
        # Choose first, then signal: as one more condition, the planner may
        # call the function for a row that the others would drop.
        signalled = await self._watch(
            "WITH running AS MATERIALIZED (SELECT usename, pid, now() - CASE state"
            " WHEN 'active' THEN query_start ELSE state_change END AS age"
            " FROM pg_stat_activity WHERE starts_with(usename, %(prefix)s)"
            " AND backend_type = 'client backend'"
            " AND state IN ('active', 'fastpath function call')),"
            " overdue AS MATERIALIZED (SELECT usename, pid,"
            " age > make_interval(secs => %(limit)s + %(stuck)s) AS stuck"
            " FROM running WHERE age > make_interval(secs => %(limit)s))"
            " SELECT usename, pid, stuck FROM overdue WHERE CASE WHEN stuck"
            " THEN pg_terminate_backend(pid) ELSE pg_cancel_backend(pid) END",
            limit=self.statement_seconds, stuck=STUCK_SECONDS,
        )
        for role, pid, ended in signalled:
            log.warning(
                "TRE %s: role=%s pid=%s ran longer than %s",
                "connection ended" if ended else "statement cancelled",
                role, pid, self.limits["statementTimeout"],
            )
        return signalled

    async def end_earlier_connections(self):
        """End each connection that began before its role's session was opened.

        A login that Postgres let in just before the role was disabled can take
        longer than `_disable` waits to appear, as with post_auth_delay, which
        every client may set. After a new start the role is in use again, so
        only its age tells such a connection from those of the new session.
        Returns the (role, pid) pairs.
        """
        ended = await self._watch(
            "WITH earlier AS MATERIALIZED (SELECT usename, pid FROM pg_stat_activity"
            " JOIN pg_roles ON rolname = usename"
            " WHERE starts_with(usename, %(prefix)s) AND backend_type = 'client backend'"
            " AND backend_start < shobj_description(pg_roles.oid, 'pg_authid')::timestamptz)"
            " SELECT usename, pid FROM earlier WHERE pg_terminate_backend(pid)"
        )
        for role, pid in ended:
            log.warning("TRE connection ended: role=%s pid=%s is from before this session", role, pid)
        return ended

    async def reap(self, list_roles_with_pods):
        """Disable each role that expired or that no pod or start accounts for.

        A role that is disabled already but still has a connection is one whose
        earlier termination failed, so it is tried again.
        """
        def candidates(cursor):
            cursor.execute(
                "SELECT rolname, rolcanlogin, COALESCE(rolvaliduntil <= now(), false)"
                " FROM pg_roles WHERE starts_with(rolname, %s) AND (rolcanlogin OR EXISTS"
                " (SELECT FROM pg_stat_activity WHERE usename = rolname))",
                (SESSION_ROLE_PREFIX,),
            )
            return cursor.fetchall()

        reaped = {}
        async with self._lock:
            in_use = await list_roles_with_pods() | self._starting
            for role, can_login, expired in await asyncio.to_thread(self._run, candidates):
                if not can_login:
                    reason = "still connected"
                elif expired:
                    reason = "expired"
                elif role not in in_use:
                    reason = "orphaned"
                else:
                    continue
                try:
                    await asyncio.to_thread(self._run, lambda cursor: self._disable(cursor, role))
                except Exception:
                    # One stuck role must not shield the others.
                    log.exception("TRE session not reaped, retrying: role=%s reason=%s", role, reason)
                else:
                    log.warning("TRE session reaped: role=%s reason=%s", role, reason)
                    reaped[role] = reason
        return reaped
