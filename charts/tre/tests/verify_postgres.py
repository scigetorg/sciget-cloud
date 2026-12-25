#!/usr/bin/env python3
"""Integration check: the TRE database, driven by the hub's own broker code.

Bootstraps the pinned Postgres image twice, opens a session role from the
pinned hub image, and tries what a researcher in a session could try. Needs
Docker. Contract: docs/tre-hub.md, "Data access and audit".
"""
import hashlib
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
import time

import yaml
from docker_postgres import docker, postgres

CHART = pathlib.Path(__file__).resolve().parents[1]
PASSWORDS = {
    "TRE_SUPERUSER_PASSWORD": "it's-a-PLAINTEXT-superuser-0123456789",
    "TRE_OWNER_PASSWORD": "PLAINTEXT-owner-0123456789-0123456789",
    "TRE_BROKER_PASSWORD": "PLAINTEXT-broker-0123456789-0123456789",
}
LIMITS = {"connectionLimit": 3, "statementTimeout": "5min", "tempFileLimit": "1GB"}

# Runs in the hub's image, before each of the two scripts below.
CLIENT = r'''
import asyncio, ctypes, datetime, json, logging, os, pathlib, struct, sys, time
from unittest import mock
sys.path.insert(0, "/files")
import psycopg2
from kubernetes_asyncio.client.models import V1PodSpec
import tre_db
from tre_db import SessionBroker, role_prefix
from tre_spawner import session_pod_spec

HOST = "tre-postgres.tre-data.svc.cluster.local"

def connect(user, password, dbname="tre", host=HOST, **options):
    """Log in as a program in a session does: from the environment that the spawner gives the desktop."""
    container = {"resources": {}}
    spec = session_pod_spec(
        V1PodSpec(containers=[]), {"image": "x", "session": {"gateway": container, "desktop": container}}, "/",
        {"host": host, "port": 5432, "name": dbname, "user": user, "password": password}, "claim", 60)
    [desktop] = spec.containers
    environment = dict((e["name"], e["value"]) if isinstance(e, dict) else (e.name, e.value) for e in desktop["env"])
    with mock.patch.dict(os.environ, environment):
        connection = psycopg2.connect("", **options)
    connection.autocommit = True
    return connection

def one(connection, statement):
    with connection.cursor() as cursor:
        cursor.execute(statement)
        return cursor.fetchone()[0]

def execute(connection, statement):
    with connection.cursor() as cursor:
        cursor.execute(statement)
'''

IN_HUB = r'''

password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
PASSWORD = "PLAINTEXT-broker-0123456789-0123456789"
LIMITS = json.loads(sys.argv[1])

def broker(max_age=3600):
    return SessionBroker(HOST, 5432, "tre", password_file, LIMITS, max_age)

def execute_as_a_driver(connection, statement, value):
    """With the value apart from the text, as R and Java clients send it. psycopg2 cannot, but its libpq can."""
    [path] = {line.split()[-1] for line in open("/proc/self/maps") if "/libpq.so" in line}
    libpq = ctypes.CDLL(path)
    libpq.PQexecParams.restype = ctypes.c_void_p
    result = libpq.PQexecParams(ctypes.c_void_p(connection.pgconn_ptr), statement.encode(), 1, None,
                                (ctypes.c_char_p * 1)(value.encode()), None, None, 0)
    if libpq.PQresultStatus(ctypes.c_void_p(result)) != 2:  # PGRES_TUPLES_OK
        raise SystemExit(f"FAIL {statement} did not run")

class FastPathArgument(ctypes.Structure):
    """PQArgBlock of libpq, for a value that is passed by reference."""
    _fields_ = [("len", ctypes.c_int), ("isint", ctypes.c_int), ("ptr", ctypes.c_char_p)]

def fast_path(connection, oid, *values):
    """Call the function with no statement around it, as PQfn does. Returns the SQLSTATE, or None."""
    [path] = {line.split()[-1] for line in open("/proc/self/maps") if "/libpq.so" in line}
    libpq = ctypes.CDLL(path)
    libpq.PQfn.restype = libpq.PQresultErrorField.restype = ctypes.c_void_p
    arguments = (FastPathArgument * len(values))(*(FastPathArgument(len(v), 0, v) for v in values))
    answer, length = ctypes.create_string_buffer(1 << 16), ctypes.c_int()
    result = libpq.PQfn(ctypes.c_void_p(connection.pgconn_ptr), oid, answer, ctypes.byref(length), 0,
                        arguments, len(values))
    state = libpq.PQresultErrorField(ctypes.c_void_p(result), ord("C"))
    return ctypes.string_at(state).decode() if state else None

DENIED = "42501"  # insufficient_privilege

def refused(what, action, code=DENIED):
    """`code` is the SQLSTATE. Any other error, or none, is a failure."""
    try:
        action()
    except psycopg2.Error as error:
        if error.pgcode != code:
            raise SystemExit(f"FAIL {what}: SQLSTATE {error.pgcode} instead of {code}: {error}")
        print(f"ok   refused: {what}: {code} {str(error).strip().splitlines()[0]}")
    else:
        raise SystemExit(f"FAIL allowed: {what}")

def cut(what, connection):
    """The server ended this connection."""
    try:
        one(connection, "SELECT 1")
    except psycopg2.OperationalError:
        print(f"ok   cut: {what}")
    else:
        raise SystemExit(f"FAIL still open: {what}")

def no_login(what, reason, *arguments, **options):
    """libpq passes no SQLSTATE on for a failed login, so match the server's words."""
    try:
        connect(*arguments, **options)
    except psycopg2.OperationalError as error:
        if reason not in str(error):
            raise SystemExit(f"FAIL {what}: refused for another reason than {reason!r}: {error}")
        print(f"ok   no login: {what}: {reason}")
    else:
        raise SystemExit(f"FAIL logged in: {what}")

def pods(*users):
    """The reaper's list: what the role names of the users with a pod begin with."""
    async def list_prefixes():
        return {role_prefix(user) for user in users}
    return list_prefixes

def check(what, condition):
    if not condition:
        raise SystemExit(f"FAIL {what}")
    print(f"ok   {what}")

async def main():
    hub = broker()
    alice = await hub.open_session("alice@example.org")
    print("SESSION_PASSWORD", alice.password)
    session = connect(alice.role, alice.password)
    check("session reads the CDM", one(session, "SELECT count(*) FROM cdm.person") == 1000)
    check("session reads the vocabulary", one(session, "SELECT count(*) FROM vocab.concept") == 20)
    check("classification stamp", one(session, "SELECT value FROM cdm.tre_metadata WHERE key='data_classification'") == "synthetic-and-open-only")
    check("statement timeout applied", one(session, "SHOW statement_timeout") == LIMITS["statementTimeout"])
    check("temp file limit applied", one(session, "SHOW temp_file_limit") == LIMITS["tempFileLimit"])
    check("only plpgsql is installed", one(session, "SELECT string_agg(lanname, ',' ORDER BY lanname) FROM pg_language") == "c,internal,plpgsql,sql")
    check("only plpgsql extension", one(session, "SELECT string_agg(extname, ',') FROM pg_extension") == "plpgsql")
    for statement in (
        "INSERT INTO cdm.person SELECT * FROM cdm.person LIMIT 1",
        "UPDATE cdm.tre_metadata SET value = 'x'",
        "CREATE TABLE cdm.leak (x text)", "CREATE TABLE public.leak (x text)",
        "CREATE TEMP TABLE leak (x text)", "CREATE SCHEMA leak",
        "SELECT lo_create(0)", "SELECT lo_from_bytea(0, 'x')", "SELECT lo_creat(-1)",
        "SELECT pg_advisory_lock(1)", "SELECT pg_try_advisory_xact_lock_shared(1)",
        "SELECT pg_notify('a', 'b')", "SET ROLE tre_reader", "SET ROLE tre_owner",
        "SET log_statement = 'none'", "ALTER ROLE CURRENT_USER SET log_statement = 'none'",
        "DO $$ BEGIN END $$", "DO LANGUAGE plpgsql $$ BEGIN PERFORM 1; END $$",
        "CREATE FUNCTION public.f() RETURNS int LANGUAGE plpgsql AS 'BEGIN RETURN 1; END'",
        "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        "SET auto_explain.log_min_duration = -1", "SET auto_explain.log_nested_statements = off",
        "SET temp_file_limit = -1", "SET temp_tablespaces = 'pg_global'", "SELECT pg_export_snapshot()",
        "SELECT pg_logical_emit_message(false, 'a', 'b'::text)", "SELECT pg_logical_emit_message(false, 'a', 'b'::bytea)", "COPY cdm.person TO PROGRAM 'cat'",
        "COPY cdm.person TO '/tmp/x'", "SELECT pg_read_file('/etc/passwd')",
        "CREATE EXTENSION dblink SCHEMA cdm", "CREATE EXTENSION postgres_fdw SCHEMA cdm", "CREATE ROLE leak",
        "ALTER ROLE CURRENT_USER VALID UNTIL 'infinity'",
        "GRANT tre_reader TO CURRENT_USER WITH SET TRUE",
        "ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC",
        "ALTER DEFAULT PRIVILEGES IN SCHEMA cdm REVOKE ALL ON TABLES FROM PUBLIC",
    ):
        refused(statement, lambda: execute(session, statement))
    refused("DO LANGUAGE sql", lambda: execute(session, "DO LANGUAGE sql 'SELECT 1'"), "0A000")
    check("no procedural language is usable", one(session,
          "SELECT count(*) FROM pg_language WHERE lanispl AND has_language_privilege(oid, 'USAGE')") == 0)
    for database in ("postgres", "template1"):
        no_login(f"to {database}", "pg_hba.conf rejects connection", alice.role, alice.password, database)
    no_login("superuser over the network", "pg_hba.conf rejects connection",
             "postgres", "it's-a-PLAINTEXT-superuser-0123456789")
    no_login("without TLS", "pg_hba.conf rejects connection", alice.role, alice.password,
             sslmode="disable", channel_binding="disable")
    no_login("wrong password", "password authentication failed", alice.role, "nope")
    check("the session is encrypted and bound to the certificate", session.info.ssl_in_use)

    # Statements that must reach the audit log under the session role.
    print("AUDITED_ROLE", alice.role)
    one(session, "SELECT 'AUDIT-PLAIN'")
    with session.cursor() as cursor:
        # Built at run time: the marker is an md5 that no outer statement holds.
        cursor.execute("SELECT query_to_xml(format('SELECT %L::text', md5('nested-1')), true, false, '')")
        # One that fails is in the log too, because nothing can catch the error.
        refused("a failing nested statement", lambda: execute(
            session, "SELECT query_to_xml(format('SELECT %L::date', md5('nested-2')), true, false, '')"), "22007")
        cursor.execute("PREPARE p AS SELECT 'AUDIT-PREPARED'::text || $1::text")
        cursor.execute("EXECUTE p('AUDIT-PREPARED-VALUE')")
        execute_as_a_driver(session, "SELECT 'AUDIT-DRIVER'::text || $1::text", "AUDIT-DRIVER-VALUE")
        cursor.execute("SELECT 'AUDIT-LINE\nrole=tre_owner forged'")
    # The log names a function called through the fast path without its arguments.
    # What it runs is logged as any nested statement.
    check("a fast-path call runs", fast_path(
        session, one(session, "SELECT 'query_to_xml(text,boolean,boolean,text)'::regprocedure::oid::int"),
        b"SELECT 'AUDIT-FAST' || 'PATH'", b"\1", b"\0", b"") is None)
    with session.cursor() as cursor:
        # Anything the role sets on itself must not survive into the next session.
        cursor.execute("ALTER ROLE CURRENT_USER SET statement_timeout = 0")
        cursor.execute("ALTER ROLE CURRENT_USER IN DATABASE tre SET work_mem = '1GB'")

    extra = [connect(alice.role, alice.password) for _ in range(2)]
    no_login("a connection over the limit", "too many connections for role", alice.role, alice.password)
    [c.close() for c in extra]

    again = await hub.open_session("alice@example.org")
    check("a new start has a role of its own", again.role != alice.role
          and {again.role[:-8], alice.role[:-8]} == {role_prefix("alice@example.org") + "_"})
    cut("old connection after a new start", session)
    no_login("with the old role after a new start", "not permitted to log in", alice.role, alice.password)
    no_login("with the old password and the new role", "password authentication failed", again.role, alice.password)
    session = connect(again.role, again.password)
    check("role defaults that a session set do not reach the next", one(session, "SHOW statement_timeout") == LIMITS["statementTimeout"])
    check("nor do its database defaults", one(session, "SHOW work_mem") != "1GB")

    # One broker throughout, as in one hub process.
    check("reaper leaves a role whose pod is starting", await hub.reap(pods()) == {})
    await hub.start_finished("alice@example.org")
    check("reaper leaves a role with a pod", await hub.reap(pods("alice@example.org")) == {})
    check("session continues", one(session, "SELECT 1") == 1)
    check("reaper takes a role whose start failed or whose pod is gone",
          await hub.reap(pods()) == {again.role: "orphaned"})
    cut("connection after reaping", session)
    no_login("after reaping", "not permitted to log in", again.role, again.password)

    bob = await hub.open_session("bob")
    check("roles differ per user", bob.role.startswith(role_prefix("bob")) and not again.role.startswith(role_prefix("bob")))
    session = connect(bob.role, bob.password)
    await hub.close_session("bob")
    cut("connection after stop", session)
    no_login("after stop", "not permitted to log in", bob.role, bob.password)
    await hub.close_session("never-started")

    # A termination that failed after NOLOGIN was committed.
    erin = await hub.open_session("erin")
    session = connect(erin.role, erin.password)
    execute(connect("tre_broker", PASSWORD), f"ALTER ROLE {erin.role} NOLOGIN")
    check("a disabled role keeps its connection", one(session, "SELECT 1") == 1)
    check("reaper ends it", await hub.reap(pods("erin")) == {erin.role: "still connected"})
    cut("connection of a disabled role", session)
    check("and is done", await hub.reap(pods("erin")) == {})

    # A session may raise its own statement_timeout. The hub still ends the statement.
    strict = SessionBroker(HOST, 5432, "tre", password_file, {**LIMITS, "statementTimeout": "1s"}, 3600)
    frank = await strict.open_session("frank")
    session, idle = connect(frank.role, frank.password), connect(frank.role, frank.password)
    execute(session, "SET statement_timeout = 0")
    check("nothing is overdue yet", await strict.cancel_overdue() == [])
    endless = asyncio.create_task(asyncio.to_thread(
        refused, "a statement past the limit, with its own timeout off",
        lambda: execute(session, "SELECT pg_sleep(600)"), "57014"))
    # Only sessions have the limit: a load by the owner runs for as long as it needs.
    loading = asyncio.create_task(asyncio.to_thread(
        one, connect("tre_owner", "PLAINTEXT-owner-0123456789-0123456789"), "SELECT count(*) FROM pg_sleep(5)"))
    await asyncio.sleep(2.5)
    check("the lenient broker leaves it", await hub.cancel_overdue() == [])
    check("the hub cancels only that statement",
          [(role, what) for role, _, what in await strict.cancel_overdue()] == [(frank.role, "statement")])
    await endless
    check("the owner's statement past the limit runs to its end", await loading == 1)
    check("its connection and the idle one continue", one(session, "SELECT 1") == one(idle, "SELECT 1") == 1)

    # The fast path starts no statement, so its clock is the change of state.
    # Its last statement is past the limit by then, and must not count.
    one(session, "SELECT 1")
    sleep = one(idle, "SELECT 'pg_sleep(double precision)'::regprocedure::oid::int")
    await asyncio.sleep(2.5)
    endless = asyncio.create_task(asyncio.to_thread(fast_path, session, sleep, struct.pack(">d", 600)))
    await asyncio.sleep(0.5)
    check("a fast-path call that has just begun is left", await strict.cancel_overdue() == [])
    await asyncio.sleep(2)
    check("the hub cancels a fast-path call past the limit",
          [(role, what) for role, _, what in await strict.cancel_overdue()] == [(frank.role, "statement")])
    check("and it ends as a cancelled statement does", await endless == "57014")

    # A statement that outlasts its cancellation by STUCK_SECONDS loses its connection.
    endless = asyncio.create_task(asyncio.to_thread(one, session, "SELECT pg_sleep(600)"))
    await asyncio.sleep(2.5)
    with mock.patch.object(tre_db, "STUCK_SECONDS", 1):
        check("the hub ends a connection whose statement stayed",
              [(role, what) for role, _, what in await strict.cancel_overdue()] == [(frank.role, "stuck")])
    try:
        await endless
    except psycopg2.Error:
        pass
    # A cancel alone would leave the connection open.
    check("the connection of a statement that stayed is closed", session.closed)
    check("the idle connection continues", one(idle, "SELECT 1") == 1)

    # A transaction left open. What a session sets for itself does not keep it, nor does a query now and then.
    kept, failed = connect(frank.role, frank.password), connect(frank.role, frank.password)
    for connection, begin in ((kept, "BEGIN ISOLATION LEVEL REPEATABLE READ"), (failed, "BEGIN")):
        execute(connection, "SET idle_in_transaction_session_timeout = 0")
        execute(connection, begin)
    refused("an error inside a transaction", lambda: execute(failed, "SELECT 1/0"), "22012")
    check("a transaction that has just begun is left", await strict.cancel_overdue() == [])
    for _ in range(5):
        await asyncio.sleep(0.5)
        one(kept, "SELECT 1")
    pids = [kept.info.backend_pid, failed.info.backend_pid]
    check("the lenient broker leaves both", await hub.cancel_overdue() == [])
    check("the hub ends the connection of each transaction past the limit",
          sorted(await strict.cancel_overdue()) == sorted((frank.role, pid, "transaction") for pid in pids))
    try:
        one(kept, "SELECT 1")
    except psycopg2.OperationalError as error:
        check(f"the researcher reads: {str(error).strip()}", "closed" in str(error) or "terminating" in str(error))
    else:
        raise SystemExit("FAIL a transaction past the limit goes on")
    cut("a transaction after an error", failed)
    check("a connection that is idle outside a transaction is left", one(idle, "SELECT 1") == 1)
    # A new statement in an old transaction does not start the clock again.
    kept = connect(frank.role, frank.password)
    execute(kept, "SET statement_timeout = 0")
    execute(kept, "BEGIN")
    await asyncio.sleep(1.5)
    endless = asyncio.create_task(asyncio.to_thread(
        refused, "a new statement in a transaction past the limit", lambda: execute(kept, "SELECT pg_sleep(600)"), "57014"))
    await asyncio.sleep(0.3)
    check("the hub cancels it", [what for _, _, what in await strict.cancel_overdue()] == ["statement"])
    await endless
    # The cancellation made the transaction fail, which released what it held.
    check("a transaction that has just failed is left", await strict.cancel_overdue() == [])
    execute(kept, "ROLLBACK")
    check("and its connection continues after a ROLLBACK", one(kept, "SELECT 1") == 1)
    kept.close()

    # Postgres lets every role set its own password. It is good for this session only.
    lifetime = "SELECT rolvaliduntil FROM pg_roles WHERE rolname = CURRENT_USER"
    until = one(idle, lifetime)
    print("SELF_SET_ROLE", frank.role)
    execute(idle, "ALTER ROLE CURRENT_USER PASSWORD 'SELF-CHOSEN-0123456789'")
    check("a self-set password leaves the lifetime as it was", one(idle, lifetime) == until)
    session = connect(frank.role, "SELF-CHOSEN-0123456789")
    refused("a self-set lifetime", lambda: execute(session, "ALTER ROLE CURRENT_USER VALID UNTIL 'infinity'"))
    # Not committed, the change keeps the lock on the role, which NOLOGIN needs.
    session.autocommit = False
    execute(session, "ALTER ROLE CURRENT_USER PASSWORD 'SELF-CHOSEN-AND-HELD-0123456789'")
    began = time.monotonic()
    await strict.close_session("frank")
    check("a session that holds the lock on its role is stopped at once", time.monotonic() - began < 3)
    cut("the connection that held the lock", session)
    cut("the other connection of that session", idle)
    no_login("with a self-set password after stop", "not permitted to log in", frank.role, "SELF-CHOSEN-0123456789")
    renewed = await strict.open_session("frank")
    no_login("with a self-set password and the old role after the next start", "not permitted to log in",
             frank.role, "SELF-CHOSEN-0123456789")
    no_login("with a self-set password and the new role", "password authentication failed",
             renewed.role, "SELF-CHOSEN-0123456789")
    await strict.close_session("frank")

    # A login that Postgres lets in just before a stop, but that takes its time to appear.
    gina = await hub.open_session("gina")
    late = asyncio.create_task(asyncio.to_thread(
        connect, gina.role, gina.password, options="-c post_auth_delay=4"))
    await asyncio.sleep(1.5)
    began = time.monotonic()
    again = await hub.open_session("gina")
    check("a start does not wait for a login that has not appeared", time.monotonic() - began < 2.5)
    current = connect(again.role, again.password)
    late = await late
    check("the late login got in, on the role of the session before", one(late, "SELECT CURRENT_USER::text") == gina.role)
    # All it can change is that role, which is never enabled again.
    execute(late, "ALTER ROLE CURRENT_USER PASSWORD 'LATE-CHOSEN-0123456789'")
    no_login("with the late login's password and its role", "not permitted to log in", gina.role, "LATE-CHOSEN-0123456789")
    no_login("with the late login's password and the new role", "password authentication failed",
             again.role, "LATE-CHOSEN-0123456789")
    await hub.start_finished("gina")
    check("the reaper ends the late login and leaves the new session",
          await hub.reap(pods("gina")) == {gina.role: "still connected"})
    cut("the late login", late)
    check("the connection of the new session continues", one(current, "SELECT 1") == 1)
    await hub.close_session("gina")

    # A hub from before each session had its own role left one role per user,
    # named with what is now only the beginning. It is that user's role still.
    # The name is written out: it is what the earlier hub put into databases that exist.
    legacy, legacy_password = "tre_s_927a3aed189d610b2e151c42", "LEGACY-0123456789-0123456789"
    check("a role of the old form is named as its user's roles begin", legacy == role_prefix("henry"))
    valid_until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
    as_the_broker = connect("tre_broker", PASSWORD)
    for statement in tre_db.create_statements(
            legacy, tre_db.scram_verifier(legacy_password), valid_until, LIMITS):
        execute(as_the_broker, statement)
    session = connect(legacy, legacy_password)
    check("the reaper leaves a role of the old form while its pod runs", await hub.reap(pods("henry")) == {})
    check("its session continues", one(session, "SELECT 1") == 1)
    henry = await hub.open_session("henry")
    cut("a connection on a role of the old form after a new start", session)
    no_login("with a role of the old form after a new start", "not permitted to log in", legacy, legacy_password)
    check("the new role works", one(connect(henry.role, henry.password), "SELECT 1") == 1)
    await hub.close_session("henry")
    execute(as_the_broker, f"ALTER ROLE {legacy} LOGIN")
    session = connect(legacy, legacy_password)
    await hub.close_session("henry")
    cut("a connection on a role of the old form after a stop", session)
    execute(as_the_broker, f"ALTER ROLE {legacy} LOGIN")
    check("the reaper takes a role of the old form without a pod",
          await hub.reap(pods("alice@example.org")) == {legacy: "orphaned"})

    short = broker(max_age=2)
    carol = await short.open_session("carol")
    session = connect(carol.role, carol.password)
    # Postgres drops no role that has default privileges. A session from before they were refused may have some.
    as_broker = connect("tre_broker", PASSWORD)
    execute(as_broker, f"GRANT {carol.role} TO tre_broker WITH INHERIT TRUE, SET FALSE")
    execute(as_broker, f"ALTER DEFAULT PRIVILEGES FOR ROLE {carol.role} GRANT SELECT ON TABLES TO PUBLIC")
    await asyncio.sleep(2.5)
    no_login("after expiry", "password authentication failed", carol.role, carol.password)
    check("reaper takes expired roles", await short.reap(pods("carol")) == {carol.role: "expired"})
    cut("connection of an expired role", session)
    # A role is dropped only when no late login can appear on it any more.
    exists = "SELECT count(*) FROM pg_roles WHERE rolname = '%s'"
    await short.reap(pods())
    check("a role just past its lifetime is kept", one(as_broker, exists % carol.role) == 1)
    with mock.patch.object(tre_db, "DROP_AFTER_SECONDS", 0):
        await short.reap(pods())
    check("a spent role is dropped, with the default privileges that it had",
          one(as_broker, exists % carol.role) == 0)
    # To drop it, the broker took the privileges of that role. It has those of no role that is left.
    check("the broker inherits from no session role", one(
        as_broker, "SELECT count(*) FROM pg_auth_members WHERE member = 'tre_broker'::regrole"
                   " AND inherit_option AND roleid::regrole::text LIKE 'tre_s_%'") == 0)
    check("a disabled role within its lifetime is kept", one(as_broker, exists % alice.role) == 1)

    # Researchers hold every ordinary connection; the broker must still get in.
    crowd, users = [], []
    for number in range(40):
        user = await hub.open_session(f"crowd-{number}")
        users.append(user.role)
        try:
            crowd += [connect(user.role, user.password) for _ in range(LIMITS["connectionLimit"])]
        except psycopg2.OperationalError as error:
            check("ordinary connections run out first", "remaining connection slots are reserved" in str(error))
            break
    else:
        raise SystemExit("FAIL the connections never ran out")
    check("reaper gets in when all ordinary connections are taken",
          len(await broker().reap(pods())) == len(users))
    cut("a crowded-out connection", crowd[0])

    owner = connect("tre_owner", "PLAINTEXT-owner-0123456789-0123456789")
    with owner.cursor() as cursor:
        cursor.execute("CREATE TABLE cdm.loaded AS SELECT 7 AS x")
        cursor.execute("DO $$ BEGIN PERFORM 1; END $$")
    dave = await hub.open_session("dave")
    check("tables the owner loads are readable", one(connect(dave.role, dave.password), "SELECT x FROM cdm.loaded") == 7)
    broker_login = connect("tre_broker", PASSWORD)
    refused("broker reading data", lambda: one(broker_login, "SELECT count(*) FROM cdm.person"))
    refused("broker assuming the reader", lambda: execute(broker_login, "SET ROLE tre_reader"))

asyncio.run(main())
'''


def records(log):
    """Join each log record with its continuation lines, which start with a tab."""
    found = []
    for line in log.splitlines():
        if line.startswith("\t") and found:
            found[-1] += "\n" + line
        else:
            found.append(line)
    return found


# What the log must hold of each statement above. The kind of the record counts:
# the text of a prepared statement alone does not show that it ran, nor with what.
AUDITED = {
    "a statement": "LOG:  statement: SELECT 'AUDIT-PLAIN'",
    "a statement with a line break": "LOG:  statement: SELECT 'AUDIT-LINE",
    "the run of a prepared statement, with its value": "LOG:  statement: EXECUTE p('AUDIT-PREPARED-VALUE')",
    "the text of a prepared statement at its run": "DETAIL:  prepare: PREPARE p AS SELECT 'AUDIT-PREPARED'",
    "the run of a driver's statement": "LOG:  execute <unnamed>: SELECT 'AUDIT-DRIVER'",
    "the value of a driver's statement": "DETAIL:  parameters: $1 = 'AUDIT-DRIVER-VALUE'",
    "the statement that a fast-path call ran": "Query Text: SELECT 'AUDIT-FAST' || 'PATH'",
    "the text of nested-1": hashlib.md5(b"nested-1").hexdigest(),
    "the text of nested-2": hashlib.md5(b"nested-2").hexdigest(),
}


# log_line_prefix in files/postgres/postgresql.conf, up to the text of the record.
PREFIX = re.compile(r"time=\S+ \S+ \S+ pid=\d+ session=\S+ line=\d+ role=(\S*) db=(\S*) client=(\S*) [A-Z]+:  ")


def check_audit_log(audit_log, role):
    """What is missing, and what is not in the name of `role` with the address it came from."""
    for what, text in AUDITED.items():
        found = [r for r in records(audit_log) if text in r]
        if not found:
            yield f"the audit log lacks {what}"
        for record in found:
            prefix = PREFIX.match(record)
            if not prefix or prefix.group(1, 2) != (role, "tre") or not is_address(prefix[3]):
                yield f"{what} is not attributed to {role} in the audit log: {record!r}"


def is_address(text):
    try:
        return bool(ipaddress.ip_address(text))
    except ValueError:
        return False


def fill_the_audit_volume(server):
    """An open connection must end, and the server must stay down until there is room."""
    def used():
        return docker("exec", server.name, "df", "--output=pcent", "/var/log/tre-audit").split()[-1]

    def running():
        return docker("inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", server.name).strip()

    client = subprocess.Popen(
        ["docker", "exec", server.name, "psql", "-U", "postgres", "-c", "SELECT pg_sleep(60)"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )  # fmt: skip
    time.sleep(1)
    docker("exec", server.name, "fallocate", "-l", "118M", "/var/log/tre-audit/fill")
    print("     audit volume at", used())
    start = time.monotonic()
    while running() != "false 1" and time.monotonic() - start < 20:
        time.sleep(0.2)
    seconds = time.monotonic() - start
    yield f"the server stopped {seconds:.1f} s after the audit volume filled", running() == "false 1" and seconds < 6
    client.communicate(timeout=10)
    yield "its open connection ended", client.returncode != 0


def fail_a_log_write(server):
    """The same server, with a df that never sees the volume fill."""
    name = f"{server.name}-write"
    (server.files / "fake").mkdir()
    fake = server.files / "fake/df"
    fake.write_text("#!/bin/sh\nprintf 'Use%%\\n 1%%\\n'\n")
    for path in (fake.parent, fake):
        path.chmod(0o755)
    try:
        docker("run", "-d", "--name", name, "-v", f"{fake}:/usr/local/sbin/df:ro", *server.start)
        docker("exec", name, "bash", "-c", "for i in $(seq 60); do"
               " pg_isready -q -h /var/run/postgresql && exit; sleep 0.5; done; exit 1")  # fmt: skip
        fill = "fallocate -l 128M /var/log/tre-audit/fill 2>/dev/null; dd if=/dev/zero of=/var/log/tre-audit/rest bs=1k"
        subprocess.run(["docker", "exec", name, "sh", "-c", fill], capture_output=True, check=False)
        # Longer than the free part of the last page of the current log file.
        subprocess.run(["docker", "exec", name, "psql", "-U", "postgres", "-c", f"SELECT length('{'x' * 9000}')"],
                       capture_output=True, check=False)  # fmt: skip
        status = subprocess.run(["timeout", "12", "docker", "wait", name], capture_output=True, text=True, check=False)
        log = docker("logs", name)
        yield "a failed write of the log stops the server", (
            status.stdout.strip() == "1" and "could not write to log file: No space left" in log
            and "the audit log could not be written" in log)  # fmt: skip
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


SPILL = r'''
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
limits = {"connectionLimit": 5, "statementTimeout": "5min", "tempFileLimit": "6MB"}
spill = asyncio.run(SessionBroker(HOST, 5432, "tre", password_file, limits, 600).open_session("spill"))
# In the options of a login, Postgres takes the name of a tablespace that the role may not use.
session = connect(spill.role, spill.password, options="-c temp_tablespaces=pg_global")
for setting in ("work_mem = '64kB'", "hash_mem_multiplier = 1", "parallel_setup_cost = 0", "parallel_tuple_cost = 0",
                "min_parallel_table_scan_size = 0", "enable_mergejoin = off", "enable_nestloop = off"):
    execute(session, f"SET {setting}")
for what, statement, code in (
    ("temp_file_limit ends a sort", "SELECT count(*) FROM (SELECT * FROM cdm.wide ORDER BY pad OFFSET 0) AS x", "53400"),
    ("only the end of the volume ends a parallel hash join",
     "SELECT max(a.pad), max(b.pad) FROM cdm.wide AS a JOIN cdm.wide AS b USING (id)", "53100"),
):
    try:
        found = one(session, statement)
    except psycopg2.Error as error:
        found = f"{error.pgcode} {str(error).strip().splitlines()[0]}"
    in_place = code != "53100" or 'to file "base/pgsql_tmp/' in str(found)
    print("ok  " if str(found).startswith(code) and in_place else "FAIL", f"{what}: {found}")
print("ok  " if one(session, "SELECT count(*) FROM cdm.wide") == 300000 else "FAIL", "the connection continues")
'''


# Goes on to its next step at each line on stdin.
OPEN_CURSORS = r'''
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
limits = {"connectionLimit": 5, "statementTimeout": "1s", "tempFileLimit": "16MB"}
hub = SessionBroker(HOST, 5432, "tre", password_file, limits, 600)
reader = asyncio.run(hub.open_session("reader"))
cursors = {"": connect(reader.role, reader.password), "WITH HOLD": connect(reader.role, reader.password)}
print("connected", flush=True); sys.stdin.readline()
rows = "SELECT * FROM cdm.wide WHERE id <= 15000 ORDER BY pad"
for kind, session in cursors.items():
    for statement in ("SET work_mem = '64kB'", "BEGIN", f"DECLARE held CURSOR {kind} FOR {rows}", "FETCH held"):
        execute(session, statement)
execute(cursors["WITH HOLD"], "COMMIT")
print("open, ended:", asyncio.run(hub.cancel_overdue()), flush=True); sys.stdin.readline()
for _ in range(7):
    time.sleep(0.5)
    for session in cursors.values():
        one(session, "SELECT 1")
print("later, ended:", sorted(what for _, _, what in asyncio.run(hub.cancel_overdue())), flush=True); sys.stdin.readline()
'''


def hold_cursors(server, hub_image, temporary_files, data):
    """An open cursor of a session keeps its files on their own volume, and until the statement limit."""
    def kib(directory):
        return int(docker("exec", server.name, "du", "-xsk", "--exclude=pg_wal", directory).split()[0])

    client = subprocess.Popen(
        ["docker", "run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
         hub_image, "python3", "-B", "-c", CLIENT + OPEN_CURSORS],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )  # fmt: skip

    def go_on():
        client.stdin.write("\n")
        client.stdin.flush()
        return client.stdout.readline().strip()

    with client:
        yield "a session with a statement limit of 1 s connects", client.stdout.readline().strip() == "connected"
        before = kib(data)
        yield "the hub leaves two cursors that were just opened", go_on() == "open, ended: []"
        held, grown = kib(f"{data}/base/pgsql_tmp"), kib(data) - before
        yield f"they hold {held} KiB on the volume for temporary files", held > 6144
        yield f"the data volume without its write-ahead log grew by {grown} KiB meanwhile", grown < 1024
        yield "past the limit the hub ends both, although each connection was used", (
            go_on() == "later, ended: ['cursor', 'transaction']")  # fmt: skip
        yield "their files are gone", wait_for(lambda: temporary_files() == [])
        client.stdin.close()


GROW = r'''
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
limits = {"connectionLimit": 5, "statementTimeout": "5min", "tempFileLimit": "6MB"}
hub = SessionBroker(HOST, 5432, "tre", password_file, limits, 600)
def check(what, condition):
    print("ok  " if condition else "FAIL", what)
def disabled(session):
    try:
        connect(session.role, session.password)
    except psycopg2.OperationalError as error:
        return "not permitted to log in" in str(error)

# One session holds a snapshot, so that no old version can go. It leaves its settings alone.
holder, modest = (asyncio.run(hub.open_session(name)) for name in ("holder", "modest"))
snapshot = connect(holder.role, holder.password)
execute(snapshot, "BEGIN ISOLATION LEVEL REPEATABLE READ"); one(snapshot, "SELECT 1")
execute(connect(modest.role, modest.password), "ALTER ROLE CURRENT_USER SET work_mem = '8MB'")
time.sleep(5)
check("a role that changed its settings is left while the catalogs are small", not disabled(modest))
# The value is made on the server, so the audit log sees a short statement. The last one looks as
# if nothing had changed, whether it restores the settings or rolls everything back.
grow = "".join("ALTER ROLE CURRENT_USER SET work_mem = '%skB';" % (64 + n) for n in range(5))
for end in ("ALTER ROLE CURRENT_USER RESET ALL; ALTER ROLE CURRENT_USER SET statement_timeout = '5min'; COMMIT", "ROLLBACK"):
    grower = asyncio.run(hub.open_session("grower"))
    session = connect(grower.role, grower.password)
    one(session, "SELECT length(set_config('search_path', (SELECT string_agg(md5(n::text), '') FROM generate_series(1, 120000) AS n), false))")
    until = time.monotonic() + 25
    try:
        while time.monotonic() < until:
            execute(session, f"BEGIN; ALTER ROLE CURRENT_USER SET search_path FROM CURRENT; {grow} {end}")
    except psycopg2.Error as error:
        check(f"it is ended: {str(error).strip().splitlines()[0]}", error.pgcode in (None, "57P01"))
    else:
        check("it is ended", False)
    time.sleep(1)
    check(f"and disabled, with {end.split()[-1]} as its last word", disabled(grower))
check("the one that changed its settings in passing is disabled with them", disabled(modest))
check("the one that did not continues", one(snapshot, "SELECT 1") == 1 and not disabled(holder))
'''
QUEUE = r'''
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
limits = {"connectionLimit": 5, "statementTimeout": "5min", "tempFileLimit": "6MB"}
notifier = asyncio.run(SessionBroker(HOST, 5432, "tre", password_file, limits, 600).open_session("notifier"))
listener, session = (connect(notifier.role, notifier.password) for _ in range(2))
execute(listener, "LISTEN a"); execute(listener, "BEGIN")
code = None
try:
    for number in range(60):
        execute(session, ";".join(f"NOTIFY a, '{number}-{n}-{'x' * 7900}'" for n in range(50)))
except psycopg2.Error as error:
    code = error.pgcode
print("ok  " if code == "53100" else "FAIL", f"the end of the volume ends NOTIFY: {code}")
print("ok  " if one(session, "SELECT count(*) FROM cdm.person") == 1000 else "FAIL", "the connection continues")
'''
RELEASE = r'''
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
asyncio.run(SessionBroker(HOST, 5432, "tre", password_file, {"statementTimeout": "5min"}, 60).release_queue())
'''


def wait_for(condition):
    for _ in range(100):
        if condition():
            return True
        time.sleep(0.1)
    return False


def grow_the_data_volume(server, hub_image):
    """A session that may write no row has other ways to make the server write."""
    data = "/var/lib/postgresql/data/pgdata"

    def mib(directory):
        return int(docker("exec", server.name, "du", "-sxm", f"{data}/{directory}").split()[0])

    def as_client(script):
        result = docker("run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
                        hub_image, "python3", "-B", "-", input=CLIENT + script)  # fmt: skip
        print(result, end="")
        return result

    before = mib("global")
    result = as_client(GROW)
    grown = mib("global") - before
    yield "sessions that grow the shared catalogs are ended", result.count("ok  ") == 7 and "FAIL" not in result
    yield f"the shared catalogs grew by {grown} MiB, over the limit of 64 and not far", 60 < grown < 1024
    named = [line for line in docker("logs", server.name).splitlines() if "had changed themselves: tre_s_" in line]
    yield "the pod log names them", len(named) >= 2

    # Nearly full, so that the audit volume of this test need not hold as much.
    docker("exec", server.name, "fallocate", "-l", "58M", f"{data}/base/pgsql_tmp/filler")
    result = as_client(QUEUE)
    yield "a session cannot queue more than fits on the volume for temporary files", result.count("ok  ") == 2
    yield f"the queue takes {mib('pg_notify')} MiB there", mib("pg_notify") >= 4
    docker("exec", server.name, "rm", f"{data}/base/pgsql_tmp/filler")
    as_client(RELEASE)
    yield "the hub frees it when nobody listens any more", mib("pg_notify") <= 1


def fill_the_temporary_volume(server, hub_image):
    """A session past every limit fills the volume for temporary files, and nothing else."""
    data = "/var/lib/postgresql/data/pgdata"

    def psql(statement):
        return docker("exec", server.name, "psql", "-U", "postgres", "-d", "tre", "-qAtc", statement).strip()

    def temporary_files():
        return docker("exec", server.name, "find", f"{data}/base/pgsql_tmp", "-mindepth", "1", "-name", "pgsql_tmp*").split()

    psql("SET ROLE tre_owner; CREATE TABLE cdm.wide AS SELECT n AS id, repeat(md5(n::text), 8) AS pad"
         " FROM generate_series(1, 300000) AS n")  # fmt: skip
    psql("VACUUM ANALYZE")
    started = psql("SELECT pg_postmaster_start_time()")
    # What the data volume holds, in KiB, all the while. -x leaves out the volume mounted inside it.
    watch = subprocess.Popen(
        ["docker", "exec", server.name, "bash", "-c", "touch /tmp/watch; while [ -e /tmp/watch ]; do"
         f" du -xsk --exclude=pg_wal {data} 2>/dev/null | cut -f1; sleep 0.05; done"],
        stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    try:
        result = docker("run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
                        hub_image, "python3", "-B", "-", input=CLIENT + SPILL)  # fmt: skip
    finally:
        docker("exec", server.name, "rm", "-f", "/tmp/watch")
    sizes = [int(line) for line in watch.communicate(timeout=10)[0].split()]
    print(result, end="")
    yield "a session cannot pass the volume for temporary files", result.count("ok  ") == 3 and "FAIL" not in result
    grown = max(sizes) - sizes[0]
    yield f"the data volume without its write-ahead log grew by {grown} KiB meanwhile, in {len(sizes)} looks", len(sizes) > 10 and grown < 2048
    yield "the server stayed up", psql("SELECT pg_postmaster_start_time()") == started
    yield "the files went with the statement", temporary_files() == []
    yield from hold_cursors(server, hub_image, temporary_files, data)

    # The container runtime creates a missing mount point as root. Without the mount,
    # as after a rollback, Postgres could then write no temporary file.
    owner = docker("run", "--rm", "-v", f"{server.data}:/d:ro", "--entrypoint", "stat", server.start[-2],
                   "-c", "%u:%g %a", "/d/pgdata/base/pgsql_tmp").strip()  # fmt: skip
    yield f"the bootstrap made the directory under the mount: {owner}", owner == "999:999 700"

    docker("exec", "-d", server.name, "psql", "-U", "postgres", "-d", "tre", "-c", "SET work_mem = '64kB'",
           "-c", "DECLARE held CURSOR WITH HOLD FOR SELECT * FROM cdm.wide LIMIT 100000", "-c", "SELECT pg_sleep(60)")  # fmt: skip
    sleeping = "SELECT pid FROM pg_stat_activity WHERE state = 'active' AND query = 'SELECT pg_sleep(60)'"
    yield "a cursor holds a file", wait_for(lambda: psql(sleeping)) and temporary_files() != []
    docker("exec", server.name, "bash", "-c", f"kill -KILL {psql(sleeping)}")
    yield "the files went with the crash of a process", wait_for(lambda: temporary_files() == [])
    yield "and the data is there", wait_for(
        lambda: subprocess.run(["docker", "exec", server.name, "pg_isready", "-q", "-h", "/var/run/postgresql"], check=False).returncode == 0
    ) and psql("SELECT count(*) FROM cdm.wide") == "300000"  # fmt: skip


IMPOSTOR = r'''
initdb -D /tmp/d -A trust >/dev/null; cd /tmp/d
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=tre-postgres \
  -keyout server.key -out server.crt 2>/dev/null
printf "%s\n" "CREATE ROLE tre_broker LOGIN PASSWORD 'another'" \
  "CREATE ROLE tre_s_x LOGIN PASSWORD 'another'" "CREATE DATABASE tre" "CREATE DATABASE asks" \
  "CREATE DATABASE wrong" | postgres --single -D /tmp/d postgres >/dev/null
printf "host %s all all %s\n" tre trust asks password wrong scram-sha-256 > pg_hba.conf
exec postgres -D /tmp/d -k /tmp -c listen_addresses=* -c ssl="$1"
'''
TO_IMPOSTORS = r'''
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
def as_broker(host, database):
    SessionBroker(host, 5432, database, password_file, {"statementTimeout": "30min"}, 60)._run(lambda cursor: None)
def as_session(host, database):
    connect("tre_s_x", "PLAINTEXT-session-0123456789-0123456789", database, host)
def error(log_in, host, database):
    for _ in range(60):
        try:
            log_in(host, database)
        except psycopg2.OperationalError as error:
            if "Connection refused" not in str(error) and "starting up" not in str(error):
                return str(error)
            time.sleep(0.5)
        else:
            return "it connected"
    return "it never started"
for what, host, database, reason in (
    ("a server without TLS", "off", "tre", "server does not support SSL, but SSL was required"),
    ("a server that lets anyone in", "on", "tre", "channel binding required"),
    ("a server that asks for the password itself", "on", "asks", "channel binding required"),
    ("a server with another verifier", "on", "wrong", "password authentication failed"),
):
    for who, log_in in (("the broker", as_broker), ("a session", as_session)):
        found = error(log_in, f"{sys.argv[1]}-{host}", database)
        print("ok  " if reason in found else "FAIL", f"{who} refuses {what}: {found.strip()}")
'''


def refuse_impostors(server, image, hub_image):
    """Servers under the database's address that do not know the verifier of the role that logs in."""
    names = [f"{server.name}-{ssl}" for ssl in ("on", "off")]
    try:
        for name in names:
            docker("run", "-d", "--name", name, "--network", server.network, "--user", "999:999", "--tmpfs", "/tmp",
                   "--entrypoint", "bash", image, "-ec", IMPOSTOR, "impostor", name.rsplit("-", 1)[1])  # fmt: skip
        result = docker("run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
                        hub_image, "python3", "-B", "-", server.name, input=CLIENT + TO_IMPOSTORS)  # fmt: skip
    finally:
        subprocess.run(["docker", "rm", "-f", *names], capture_output=True, check=False)
    print(result, end="")
    lines = [line for line in result.splitlines() if line.startswith(("ok", "FAIL"))]
    yield "the broker and a session refuse four impostors each", len(lines) == 8 and all(line.startswith("ok") for line in lines)


def main():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    hub = values["jupyterhub"]["hub"]["image"]
    hub_image = f"{hub['name']}:{hub['tag']}"
    failures = []
    try:
        with postgres(values["postgres"]["image"], PASSWORDS) as server:
            result = docker(
                "run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
                hub_image, "python3", "-B", "-", json.dumps(LIMITS), input=CLIENT + IN_HUB,
            )  # fmt: skip
            session_passwords = [
                line.split()[1] for line in result.splitlines()
                if line.startswith("SESSION_PASSWORD")
            ]  # fmt: skip
            [audited_role] = [line.split()[1] for line in result.splitlines() if line.startswith("AUDITED_ROLE")]
            print("\n".join(l for l in result.splitlines() if "SESSION_PASSWORD" not in l))
            for what, passed in fill_the_temporary_volume(server, hub_image):
                print("ok  " if passed else "FAIL", what)
                failures += [] if passed else [what]
            for what, passed in grow_the_data_volume(server, hub_image):
                print("ok  " if passed else "FAIL", what)
                failures += [] if passed else [what]
            for what, passed in refuse_impostors(server, values["postgres"]["image"], hub_image):
                failures += [] if passed else [what]
            audit_log = docker("exec", server.name, "bash", "-c", "cat /var/log/tre-audit/*")
            for what, passed in fill_the_audit_volume(server):
                print("ok  " if passed else "FAIL", what)
                failures += [] if passed else [what]
            for what, passed in fail_a_log_write(server):
                print("ok  " if passed else "FAIL", what)
                failures += [] if passed else [what]
            pod_log = server.bootstrap_log + docker("logs", server.name)
    except subprocess.CalledProcessError as error:
        print(error.stdout or "", f"\nFAIL: {error}", file=sys.stderr)
        return 1

    failures += [
        f"password in a log: {secret[:12]}..."
        for secret in [*PASSWORDS.values(), *session_passwords, "PLAINTEXT"]
        if secret in audit_log or secret in pod_log
    ]
    failures += check_audit_log(audit_log, audited_role)
    # Typed by the researcher, so logged like every statement. The hub's own never is.
    [self_set_role] = [line.split()[1] for line in result.splitlines() if line.startswith("SELF_SET_ROLE")]
    if not any(f" role={self_set_role} " in line and "PASSWORD 'SELF-CHOSEN-0123456789'" in line
               for line in audit_log.splitlines()):
        failures.append("the audit log lacks the password that a session set for itself, under its role")
    if any(line.startswith("role=tre_owner forged") for line in audit_log.splitlines()):
        failures.append("a statement can forge an audit line")
    for failure in failures:
        print("FAIL", failure, file=sys.stderr)
    if not failures:
        print("OK: roles, revocations, expiry, reaping, temporary files and the audit log behave as specified.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
