#!/usr/bin/env python3
"""Integration check: the TRE database, driven by the hub's own broker code.

Bootstraps the pinned Postgres image twice, opens a session role from the
pinned hub image, and tries what a researcher in a session could try. Needs
Docker. Contract: docs/tre-hub.md, "Data access and audit".
"""
import concurrent.futures
import hashlib
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
import time

import yaml
from docker_postgres import docker, postgres, wait_until_ready

CHART = pathlib.Path(__file__).resolve().parents[1]
PASSWORDS = {
    "TRE_SUPERUSER_PASSWORD": "it's-a-PLAINTEXT-superuser-0123456789",
    "TRE_OWNER_PASSWORD": "PLAINTEXT-owner-0123456789-0123456789",
    "TRE_BROKER_PASSWORD": "PLAINTEXT-broker-0123456789-0123456789",
}
DATA = "/var/lib/postgresql/data/pgdata"
LIMITS = {"connectionLimit": 3, "statementTimeout": "5min", "tempFileLimit": "1GB"}

# Runs in the hub's image, before each of the two scripts below.
CLIENT = r'''
import asyncio, ctypes, datetime, json, logging, os, pathlib, socket, struct, sys, threading, time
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
        refused("a query after the error", lambda: one(failed, "SELECT 1"), "25P02")
    pids = [kept.info.backend_pid, failed.info.backend_pid]
    check("the lenient broker leaves both", await hub.cancel_overdue() == [])
    check("the hub ends the connection of each transaction past the limit",
          sorted(await strict.cancel_overdue()) == sorted(zip([frank.role] * 2, pids, ("transaction", "failed"))))
    try:
        one(kept, "SELECT 1")
    except psycopg2.OperationalError as error:
        check(f"the researcher reads: {str(error).strip()}", "closed" in str(error) or "terminating" in str(error))
    else:
        raise SystemExit("FAIL a transaction past the limit goes on")
    cut("a transaction after an error", failed)
    check("a connection that is idle outside a transaction is left", one(idle, "SELECT 1") == 1)
    # One that has failed still holds back the queue of NOTIFY, although Postgres forgets its start. Queries
    # without a pause do not stop the clock, not even when each pass comes during one.
    listener, notifier = connect(frank.role, frank.password), connect(frank.role, frank.password)
    execute(listener, "LISTEN a")
    execute(listener, "BEGIN")
    refused("an error in the transaction of a listener", lambda: execute(listener, "SELECT 1/0"), "22012")
    execute(notifier, ";".join(f"NOTIFY a, '{n}-{'x' * 7000}'" for n in range(200)))
    stop = threading.Event()
    def busy(connection, message):
        while not stop.is_set():
            try:
                execute(connection, message)
            except (psycopg2.OperationalError, psycopg2.InterfaceError):
                return
            except psycopg2.errors.InFailedSqlTransaction:
                pass
    queue = "SELECT pg_notification_queue_usage() > 0"
    keeping = asyncio.create_task(asyncio.to_thread(busy, listener, "SELECT 1;" * 100))
    try:
        ended, passes = [], 0
        while not ended and passes < 12:
            await strict.release_queue()
            check("the queue is held back", one(notifier, queue))
            ended, passes = await strict.cancel_overdue(), passes + 1
            await asyncio.sleep(0.25)
        check(f"the hub ends the connection of the listener at pass {passes}", [what for _, _, what in ended] == ["failed"])
    finally:
        stop.set()
        await keeping
    await strict.release_queue()
    check("and the queue is free", not one(notifier, queue))
    notifier.close()

    # A listener reads only between two transactions, and one message can end one and begin the next. Another
    # one is idle, but its client does not take what it sends. Both hold the queue back, and no clock shows the first.
    heidi, ivan = await strict.open_session("heidi"), await strict.open_session("ivan")
    looping, working, notifier = (connect(heidi.role, heidi.password) for _ in range(3))
    deaf = connect(ivan.role, ivan.password)
    socket.socket(fileno=os.dup(deaf.fileno())).setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    # A third one got so little at a time that it read all, ended its transaction, and then could not send.
    # It waits to write, with no transaction and no statement, and reads nothing more.
    # When it fell behind by more than its buffer takes, it could not send inside the transaction, as the
    # other one. Then another one tries.
    seeing = connect(ivan.role, ivan.password)
    for _ in range(5):
        stuck = connect(ivan.role, ivan.password)
        socket.socket(fileno=os.dup(stuck.fileno())).setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        execute(stuck, "LISTEN b")
        # A role sees this of its own connections only.
        writes = f"SELECT wait_event = 'ClientWrite' FROM pg_stat_activity WHERE pid = {stuck.info.backend_pid}"
        waits = writes.replace("SELECT ", "SELECT state = 'idle' AND xact_start IS NULL AND ")
        for n in range(4000):
            execute(notifier, f"NOTIFY b, '{n}-{'x' * 3500}'")
            if n % 20 == 19 and one(seeing, writes):
                break
        waiting = one(seeing, waits)
        if waiting:
            break
        # Its connection must be gone before the next one comes, or the role has too many.
        gone = f"SELECT NOT EXISTS (SELECT FROM pg_stat_activity WHERE pid = {stuck.info.backend_pid})"
        stuck.close()
        for _ in range(100):
            if one(seeing, gone):
                break
            await asyncio.sleep(0.1)
    check("a listener that got little at a time waits to write, idle and without a transaction", waiting)
    for connection in (looping, deaf):
        execute(connection, "LISTEN a")
    execute(looping, "BEGIN")
    # More than the buffers between the server and the client take.
    for part in range(24):
        execute(notifier, ";".join(f"NOTIFY a, '{part}-{n}-{'x' * 7900}'" for n in range(50)))
    pids = {connection.info.backend_pid for connection in (looping, deaf, stuck)}
    at_work = working.info.backend_pid
    stop.clear()
    keeping = [asyncio.create_task(asyncio.to_thread(busy, *what)) for what in (
        (looping, "COMMIT; BEGIN;"), (working, "SELECT pg_sleep(0.4)"))]
    try:
        with mock.patch.object(tre_db, "QUEUE_HELD", 0.0001, create=True):
            check("a queue that has just filled is left", not await strict.release_queue())
            ended, passes = None, 0
            while not ended and passes < 12:
                await asyncio.sleep(0.25)
                check("no other limit finds the listener that begins again and again",
                      looping.info.backend_pid not in [pid for _, pid, _ in await strict.cancel_overdue()])
                ended, passes = await strict.release_queue(), passes + 1
        check(f"a queue held back past the limit ends everything at work, at pass {passes}",
              # The one at work is idle between two statements, and is then left.
              ended and {what for _, _, what in ended} == {"queue"}
              and pids <= {pid for _, pid, _ in ended} <= pids | {at_work})
    finally:
        stop.set()
        await asyncio.gather(*keeping)
    await asyncio.sleep(0.5)
    check("and then the queue is free", await strict.release_queue() == [] and not one(notifier, queue))
    check("a connection that is idle goes on", one(notifier, "SELECT 1") == 1 and one(seeing, "SELECT 1") == 1)
    for user in ("heidi", "ivan"):
        await strict.close_session(user)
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
    # The cancellation made the transaction fail, which counts anew.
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
            legacy, tre_db.scram_verifier(legacy_password), valid_until, LIMITS["connectionLimit"], [tre_db.READER_ROLE], tre_db.session_settings(LIMITS)):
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
    def running():
        return docker("inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", server.name).strip()

    client = subprocess.Popen(
        ["docker", "exec", server.name, "psql", "-U", "postgres", "-c", "SELECT pg_sleep(60)"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )  # fmt: skip
    time.sleep(1)
    # In one command, because the server can stop the container just after it.
    used = docker("exec", server.name, "bash", "-c",
                  "fallocate -l $(($(df --output=avail -B1 /var/log/tre-audit | tail -n 1) - (4 << 20))) /var/log/tre-audit/fill"
                  "; df --output=pcent /var/log/tre-audit").split()[-1]  # fmt: skip
    print("     audit volume at", used)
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
        wait_until_ready(name)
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
# Two whose statement is past the limit too: one keeps a cursor from before it, the other has only the files of that statement.
both, sorting = connect(reader.role, reader.password), connect(reader.role, reader.password)
pids = [session.info.backend_pid for session in (*cursors.values(), both, sorting)]
print("connected", flush=True); sys.stdin.readline()
rows = "SELECT * FROM cdm.wide WHERE id <= 15000 ORDER BY pad"
for kind, session in cursors.items():
    for statement in ("SET work_mem = '64kB'", "BEGIN", f"DECLARE held CURSOR {kind} FOR {rows}", "FETCH held"):
        execute(session, statement)
execute(cursors["WITH HOLD"], "COMMIT")
for session in (both, sorting):
    # Far beyond the look at them below, but this test must end when the hub does not cancel them.
    for statement in ("SET work_mem = '64kB'", "SET statement_timeout = '30s'"):
        execute(session, statement)
execute(both, f"DECLARE held CURSOR WITH HOLD FOR {rows}")
def ended():
    """In the order of the reaper. What the first one ended, the second may still see."""
    found = {}
    for _, pid, what in asyncio.run(hub.end_cursors()) + asyncio.run(hub.cancel_overdue()):
        found.setdefault(pid, what)
    return found
print("open, ended:", ended(), flush=True); sys.stdin.readline()
# So that the file is older than the statement, by more than the whole second to which its time is cut.
time.sleep(2.1)
def run(session, statement):
    try:
        execute(session, statement)
    except psycopg2.Error:
        pass
threads = [threading.Thread(target=run, args=arguments) for arguments in (
    (both, "SELECT pg_sleep(60)"), (sorting, f"SELECT pg_sleep(60) FROM ({rows}) AS x"))]
[thread.start() for thread in threads]
for _ in range(7):
    time.sleep(0.5)
    for session in cursors.values():
        one(session, "SELECT 1")
found = ended()
print("later, ended:", [found.get(pid) for pid in pids], flush=True)
[thread.join() for thread in threads]; sys.stdin.readline()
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
        yield "the hub leaves cursors that were just opened", go_on() == "open, ended: {}"
        held, grown = kib(f"{data}/base/pgsql_tmp"), kib(data) - before
        yield f"they hold {held} KiB on the volume for temporary files", held > 6144
        yield f"the data volume without its write-ahead log grew by {grown} KiB meanwhile", grown < 1024
        later = go_on()
        yield f"past the limit the hub ends each cursor, used or with a new statement, and cancels a sort: {later}", (
            later == "later, ended: ['transaction', 'cursor', 'cursor', 'statement']")  # fmt: skip
        yield "their files are gone", wait_for(lambda: temporary_files() == [])
        client.stdin.close()


GROW = r'''
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
limits = {"connectionLimit": 5, "statementTimeout": "5min", "tempFileLimit": "6MB"}
hub = SessionBroker(HOST, 5432, "tre", password_file, limits, 600)
how, connections = sys.argv[1], int(sys.argv[2])
def check(what, condition):
    print("ok  " if condition else "FAIL", what, flush=True)
def answer(session):
    """What Postgres says to a login, or nothing when it succeeds."""
    try:
        connect(session.role, session.password)
    except psycopg2.OperationalError as error:
        return str(error)
def disabled(session):
    """Or nobody can log in, while the cleanup is at work."""
    return any(text in (answer(session) or "") for text in ("not permitted to log in", "pg_hba.conf rejects connection"))
def ended(connection):
    try:
        return one(connection, "SELECT 1") != 1
    except (psycopg2.OperationalError, psycopg2.InterfaceError):
        return True
def later(condition, seconds):
    until = time.monotonic() + seconds
    while not condition() and time.monotonic() < until:
        time.sleep(0.05)
    return condition()
def until_ended(write, *arguments):
    """Write until the server ends every writer. When it does not, this must end too, and it is a failure."""
    until = time.monotonic() + 90
    while alive := write(*arguments):
        if time.monotonic() > until:
            break
    check("the server ends every writer", not alive)

grower, bystander, other = (asyncio.run(hub.open_session(name)) for name in ("grower", "bystander", "other"))
changed = connect(other.role, other.password)
# This also loads plpgsql into the connection, so that the role can keep a setting of it.
try:
    execute(changed, "ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC")
except psycopg2.errors.InsufficientPrivilege:
    pass
execute(changed, "ALTER ROLE CURRENT_USER SET plpgsql.extra_warnings = 'all'")
execute(changed, f"ALTER ROLE CURRENT_USER PASSWORD 'SCRAM-SHA-256$4096:{'A' * 8000}${'A' * 43}=:{'A' * 43}='")
spy, quiet = connect(grower.role, grower.password), connect(bystander.role, bystander.password)
owner, as_broker = connect("tre_owner", "PLAINTEXT-owner-0123456789-0123456789"), connect("tre_broker", password_file.read_text())
# The catalog has one row for all databases, and one for each, also for those that refuse the session.
places = ["", "IN DATABASE tre", "IN DATABASE postgres", "IN DATABASE template0", "IN DATABASE template1"][:connections]
writers = [connect(grower.role, grower.password) for _ in places]
for writer in writers:
    # The value is made on the server, so the audit log sees a short statement.
    one(writer, "SELECT length(set_config('search_path', (SELECT string_agg(md5(n::text), '') FROM generate_series(1, 120000) AS n), false))")

def each_writes(statement):
    """Every writer sends its statement, all at the same time. False when the server has ended them all. One that
    only had an error counts as there: the caller goes on, and fails when they do not end."""
    def run(writer, number, place):
        try:
            execute(writer, statement(number, place))
        except psycopg2.Error:
            pass
    threads = [threading.Thread(target=run, args=(writer, *place)) for writer, place in zip(writers, enumerate(places))]
    [thread.start() for thread in threads]; [thread.join() for thread in threads]
    return any(not writer.closed for writer in writers)
def write(mib, end):
    """Rewrite each row at the same time, with this much for all of them."""
    return each_writes(lambda _, place: "ROLLBACK; BEGIN;" + f"ALTER ROLE CURRENT_USER {place} SET search_path FROM CURRENT;"
                       * max(1, mib // 4 // len(places)) + end)

def ends_everything():
    # The server ends the connections and disables the roles one after another. When one fails, the rest waits
    # for its next try, which begins after 1, 2, 4 and so on seconds and takes at most five.
    check("it ended, with every connection that wrote", later(lambda: ended(spy), 30) and later(lambda: all(ended(writer) for writer in writers), 30) and later(lambda: disabled(grower), 30))
    check("so did the session that changed nothing", later(lambda: ended(quiet), 30) and later(lambda: disabled(bystander), 30))
    check("the connections of the owner and of the hub continue", not ended(owner) and not ended(as_broker))

if how == "rolled-back":
    # When the server looks into the roles, that shows as a connection of the superuser.
    # Short steps with rests until the first look, and from then on only just after one.
    # A change that was rolled back is then no longer to be seen.
    watched = "SELECT count(*) FROM pg_stat_activity WHERE usename = 'postgres' AND datname = 'tre'"
    until, alive, seen = time.monotonic() + 25, True, False
    try:
        while alive and time.monotonic() < until:
            alive = write(16 if seen else 4, "ROLLBACK")
            if later(lambda: one(spy, watched), 2.3 if seen else 0.6):
                seen = later(lambda: not one(spy, watched), 5)
    except psycopg2.Error:
        alive = False
    ends_everything()
elif how == "locked":
    # Something else holds the lock on the role, so that it cannot be disabled.
    # Until it is, it must keep the limit that the server takes from it.
    state = f"SELECT CASE WHEN rolcanlogin THEN 'temp_file_limit=6MB' = ANY (rolconfig) END FROM pg_roles WHERE rolname = '{grower.role}'"
    execute(as_broker, "BEGIN"); execute(as_broker, f"ALTER ROLE {grower.role} CONNECTION LIMIT 5")
    until_ended(write, 16, "COMMIT")
    kept = later(lambda: one(owner, state) is False, 5) is False
    check("a role that could not be disabled keeps its limit for temporary files", kept and one(owner, state) is True)
    execute(as_broker, "ROLLBACK")
    check("the next try disables it", later(lambda: one(owner, state) is None, 30))
    ends_everything()
elif how == "pinned":
    # Two transactions from before, as during a load, so nothing can be given back. The first rests between two
    # statements and has no snapshot, only the number of a transaction that writes. The second has a snapshot.
    execute(owner, "BEGIN"); one(owner, "SELECT pg_current_xact_id()::text")
    reader = connect("tre_owner", "PLAINTEXT-owner-0123456789-0123456789")
    execute(reader, "BEGIN ISOLATION LEVEL REPEATABLE READ"); one(reader, "SELECT 1")
    print("HOLD", owner.info.backend_pid, reader.info.backend_pid, flush=True)
    until_ended(write, 16, "COMMIT")
    ends_everything()
    # The cleanup first takes the settings away. It then fails, because the space is not back, and only
    # after that do the sessions end again. They stay closed until a cleanup succeeds.
    reset = f"SELECT rolconfig = '{{temp_file_limit=6MB}}' FROM pg_roles WHERE rolname = '{grower.role}'"
    check("the cleanup begins", later(lambda: one(as_broker, reset), 30))
    # All were disabled before that. Now the hub makes new ones, which are not.
    answers, until = [], time.monotonic() + 8
    while time.monotonic() < until:
        try:
            late = asyncio.run(hub.open_session("late"))
            answers.append(answer(late))
        except (psycopg2.Error, RuntimeError):
            pass
    check(f"none of {len(answers)} sessions that the hub starts meanwhile can log in", len(answers) > 9 and all(
        "pg_hba.conf rejects connection" in (text or "") for text in answers))
    check("the owner's transactions are left alone", one(owner, "SELECT 1") == 1 and one(reader, "SELECT 1") == 1)
    execute(owner, "ROLLBACK"); execute(reader, "ROLLBACK")
    check("the last of them can when the cleanup has succeeded", later(lambda: answer(late) is None, 75))
elif how in ("refused", "warned"):
    # Postgres writes a row for each name before it looks at the permission. And it writes the row of
    # the database again when it grants nothing, which is only a warning.
    until_ended(each_writes, (lambda *_: "BEGIN;" + "GRANT CONNECT ON DATABASE tre TO PUBLIC;" * 500 + "COMMIT") if how == "warned" else (
        lambda number, _: "GRANT SET ON PARAMETER " + ",".join(f"a{number}.b{n}" for n in range(20000)) + " TO PUBLIC"))
    ends_everything()
elif how == "modest":
    modest = asyncio.run(hub.open_session("modest"))
    session = connect(modest.role, modest.password)
    execute(session, "ALTER ROLE CURRENT_USER SET work_mem = '8MB'")
    one(session, "SELECT 'QUIET-FROM-HERE'")
    time.sleep(6)
    check("a session that changes its role a little afterwards is left alone", not ended(session) and not disabled(modest))
    one(session, "SELECT 'QUIET-TO-HERE'")
'''
# Leaves what a session can: settings in each row that a role has. From when the server stops, it logs in without
# a pause, with that role and with new ones. At each line on stdin it says how often it could, and how often the
# server refused each kind. After "wait", it first waits until it could.
EARLY = r'''
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
hub = SessionBroker(HOST, 5432, "tre", password_file, {"connectionLimit": 5, "statementTimeout": "5min", "tempFileLimit": "6MB"}, 600)
said = {"in": 0, "old": 0, "new": 0}
earlier = asyncio.run(hub.open_session("earlier")); before = connect(earlier.role, earlier.password)
one(before, "SELECT length(set_config('search_path', (SELECT string_agg(md5(n::text), '') FROM generate_series(1, 120000) AS n), false))")
for place in ("", "IN DATABASE tre", "IN DATABASE postgres", "IN DATABASE template0", "IN DATABASE template1"):
    execute(before, f"ALTER ROLE CURRENT_USER {place} SET search_path FROM CURRENT")
def attempt(kind, session):
    try:
        connect(session.role, session.password)
    except psycopg2.OperationalError as error:
        said[kind] += "pg_hba.conf rejects connection" in str(error)
        return
    said["in"] += 1
def run():
    try:
        while True:
            one(before, "SELECT 1")
            time.sleep(0.01)
    except psycopg2.Error:
        pass
    while not said["in"]:
        try:
            for _ in range(20):
                attempt("old", earlier)
            attempt("new", asyncio.run(hub.open_session("new")))
        except (psycopg2.Error, RuntimeError):
            pass
threading.Thread(target=run, daemon=True).start()
print(json.dumps(earlier.role), flush=True)
for line in sys.stdin:
    until = time.monotonic() + 60
    while "wait" in line and not said["in"] and time.monotonic() < until:
        time.sleep(0.1)
    print(json.dumps(said), flush=True)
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


def wait_for(condition, seconds=10):
    until = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > until:
            return False
        time.sleep(0.1)
    return True


# In MiB. The threshold of 64, and what the fastest writers add in the two seconds until they are stopped.
CATALOG_BOUND = 300


def constant(name):
    return int(re.search(rf"(?m)^{name}=(\d+)$", (CHART / "files/postgres/server.sh").read_text())[1])


# In seconds. How long research sessions can stay closed when it was only the space that was missing: the longest
# pause between two tries, then the script that ends the sessions, and 30 for the cleanup of what is left by then.
CLEANUP_LIMIT = constant("catalog_pause") + constant("sql_limit") + 30


def grow_the_catalogs(server, hub_image):
    """No session can keep changing its own role, however it goes about it."""
    def psql(statement):
        return docker("exec", server.name, "psql", "-U", "postgres", "-d", "tre", "-qAtc", statement).strip()

    def size():
        return int(docker("exec", server.name, "du", "-sm", f"{DATA}/global").split()[0])

    def cleanups(failed=False, **limit):
        """The lines of the pod log about cleanups that succeeded, or about those that failed."""
        return [line for line in docker("logs", server.name, **limit).splitlines()
                if "Ended every research session" in line and ("The cleanup failed" in line) is failed]  # fmt: skip

    def cleaned_again(done):
        """Whether more cleanups than these succeed in time, and let the sessions in again."""
        until = time.monotonic() + CLEANUP_LIMIT
        while (left := until - time.monotonic()) > 0:
            try:
                if len(cleanups(timeout=left)) > done:
                    return wait_for(lambda: len(bases()) == len(cleanups()))
            except subprocess.TimeoutExpired:
                break
            time.sleep(0.1)
        return False

    def attack(how, connections):
        """Whether it went as it should, how far the catalogs grew in MiB, what is left of that when the
        server says that a cleanup succeeded, and what the client says."""
        before, done = size(), len(cleanups())
        watch = subprocess.Popen(
            ["docker", "exec", server.name, "bash", "-c", "touch /tmp/watch; while [ -e /tmp/watch ]; do"
             f" du -sk {DATA}/global 2>/dev/null; sleep 0.05; done"],
            stdout=subprocess.PIPE, text=True,
        )  # fmt: skip
        try:
            result = client(how, connections)
            left = size() - before if cleaned_again(done) else None
        finally:
            docker("exec", server.name, "rm", "-f", "/tmp/watch")
        sizes = [int(line.split()[0]) for line in watch.communicate(timeout=10)[0].splitlines()]
        passed = result.count("ok  ") >= 3 and "FAIL" not in result
        return passed, max(sizes) // 1024 - before, left, result

    def bases():
        """The base of each start, from the pod log."""
        return [int(base) for base in re.findall(r"research sessions can log in\. The base of the shared catalogs is (\d+) MiB", docker("logs", server.name))]

    def reclaim_until(condition):
        """Again when it did not help, as server.sh does: an autovacuum can keep the old versions for a moment."""
        return wait_for(lambda: run_script(server, "reclaim_catalogs.sql").returncode == 0 and condition())

    def client(how, connections):
        # So that it also ends when a statement in it never does.
        result = docker("run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
                        hub_image, "timeout", "--kill-after=5", "240", "python3", "-B", "-", how, connections, input=CLIENT + GROW)  # fmt: skip
        print(result, end="")
        return result

    listed = [line for line in (CHART / "files/postgres/shared_catalogs").read_text().splitlines() if not line.startswith("#")]
    # The line comes a moment after the first login that works.
    yield f"the database has started with a base of {bases()} MiB", wait_for(lambda: bases() == [1])
    yield f"the list has every shared catalog of the server: {len(listed)} relations", psql(
        "SELECT oid || ' ' || relname FROM pg_class WHERE relisshared ORDER BY oid").splitlines() == listed  # fmt: skip
    # Of many roles, so that the row of the database is large, and the writers need seconds and not minutes.
    psql("DO $$ BEGIN FOR n IN 1..1000 LOOP EXECUTE format('CREATE ROLE granted_%s', n);"
         " EXECUTE format('GRANT CONNECT ON DATABASE tre TO granted_%s', n); END LOOP; END $$")  # fmt: skip
    attacks = (("rolled-back", 1), ("rolled-back", 4), ("locked", 4), ("refused", 4), ("warned", 4))
    for how, connections in attacks:
        passed, peak, left, _ = attack(how, connections)
        what = f"growth of the shared catalogs, {how}, {connections} at a time"
        yield f"{what}: every session is ended", passed
        yield f"{what}: at most {peak} MiB, {left} are left", 60 <= peak <= CATALOG_BOUND and left is not None and left <= 2
    log = docker("logs", server.name)
    print("\n".join(line for line in log.splitlines() if "shared catalogs" in line))
    yield "the pod log says so, once each time, with a hint", (
        [bool(re.search(r"only a hint: tre_s_\w+", line)) for line in cleanups()] == [False] + [True] * len(attacks))  # fmt: skip
    psql("DO $$ BEGIN FOR n IN 1..1000 LOOP EXECUTE format('REVOKE ALL ON DATABASE tre FROM granted_%s', n);"
         " EXECUTE format('DROP ROLE granted_%s', n); END LOOP; END $$")  # fmt: skip
    yield "and that a role could not be disabled", "the research sessions could not all be ended: " in log
    # The three limits that the scripts above give to their sessions. A role without a row has NULL.
    yield "each disabled role keeps its limit for temporary files, no other setting and no long password", psql(
        "SELECT count(*) FROM pg_authid LEFT JOIN pg_db_role_setting ON setrole = pg_authid.oid WHERE NOT rolcanlogin"
        " AND starts_with(rolname, 'tre_s_') AND (length(rolpassword) >= 1000 OR (setdatabase = 0 AND setconfig IN ("
        "'{temp_file_limit=1GB}', '{temp_file_limit=6MB}', '{temp_file_limit=16MB}')) IS NOT TRUE)") == "0"  # fmt: skip

    failed = len(cleanups(failed=True))
    passed, peak, left, result = attack("pinned", 4)
    yield f"growth that the owner's transactions keep: every session is ended, also later ones, at most {peak} MiB", (
        passed and 60 <= peak <= CATALOG_BOUND)  # fmt: skip
    held = [f"pid {pid} (tre_owner)" for pid in re.search(r"HOLD (\d+) (\d+)", result).groups()]
    yield "the cleanup fails meanwhile, and says who has the transactions", any(
        "old versions that an open transaction may still see" in line and all(pid in line for pid in held)
        for line in cleanups(failed=True)[failed:])  # fmt: skip
    yield f"it is tried again and succeeds when they have ended: {left} MiB are left", left is not None and left <= 2
    grown = re.findall(r"the shared catalogs grew from (\d+) to", docker("logs", server.name))
    yield f"the base has been the same all the time: {set(grown)}", len(grown) > len(attacks) and set(grown) == {"1"}
    yield "research sessions are open again", client("modest", 1).count("ok  ") == 1
    # The names of the files have the time, so this is their order.
    audit = docker("exec", server.name, "bash", "-c", "cat /var/log/tre-audit/audit-*.log | sed -n '/QUIET-FROM-HERE/,/QUIET-TO-HERE/p'")
    quiet = between(audit, "QUIET-FROM-HERE", "QUIET-TO-HERE")
    yield "and the server does not look again while nothing grows", quiet is not None and "role=postgres" not in quiet

    # Small changes grow the table itself, and leave the row in use on its last page.
    table = "SELECT pg_relation_size('pg_db_role_setting')"
    psql("CREATE ROLE small; DO $$ BEGIN FOR n IN 1..3000 LOOP"
         " EXECUTE format('ALTER ROLE small SET search_path = %L', repeat(chr(97 + n % 26), 1500)); END LOOP; END $$")  # fmt: skip
    grown = int(psql(table))
    small = reclaim_until(lambda: int(psql(table)) <= 1 << 18)
    yield f"the script makes a table of {grown} bytes smaller, to {psql(table)}", grown > 4 << 20 and small
    psql("DROP ROLE small")

    # One index over 256 KiB, and one of the same table far below.
    for statement in ("format('CREATE ROLE large_%s_%s', repeat('x', 50), n) FROM generate_series(1, 7000) AS n",
                      "format('DROP ROLE %I', rolname) FROM pg_roles WHERE starts_with(rolname, 'large_')"):  # fmt: skip
        docker("exec", "-i", server.name, "psql", "-qX1", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "tre",
               input=f"SELECT {statement} \\gexec\n")  # fmt: skip
    files = "SELECT pg_relation_filenode('pg_authid_rolname_index'), pg_relation_filenode('pg_authid_oid_index')"
    large = int(psql("SELECT pg_relation_size('pg_authid_rolname_index')"))
    names, numbers = psql(files).split("|")
    reclaim_until(lambda: int(psql("SELECT pg_relation_size('pg_authid_rolname_index')")) <= 1 << 18)
    now = int(psql("SELECT pg_relation_size('pg_authid_rolname_index')"))
    yield f"it makes an index of {large} bytes smaller, to {now}, and leaves a small one", (
        large > 1 << 18 >= now and psql(files).split("|")[0] != names and psql(files).split("|")[1] == numbers)  # fmt: skip

    # A login that Postgres let in before all sessions ended can appear when the cleanup is at work.
    psql("CREATE ROLE tre_s_late LOGIN PASSWORD 'late' IN ROLE tre_reader")
    late = subprocess.Popen(["docker", "exec", "-e", "PGPASSWORD=late", server.name, "psql", "-Xqc", "SELECT pg_sleep(60)",
                             "host=localhost dbname=tre user=tre_s_late sslmode=require"], stderr=subprocess.PIPE, text=True)  # fmt: skip
    there = wait_for(lambda: psql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'tre_s_late'") == "1")
    done = run_script(server, "reclaim_catalogs.sql").returncode
    _, error = late.communicate(timeout=90)
    yield "the cleanup itself ends a session that appears during it", there and done == 0 and "terminating connection due to administrator command" in error
    psql("DROP ROLE tre_s_late")

    # A reload that does not find the rule for sessions, as an operator could cause. Nobody restores it here. The
    # server looks once a minute.
    # Again when the server has put the file back before the reload, and nothing was lost.
    def lose():
        docker("exec", server.name, "bash", "-c", "rm -f /var/run/postgresql/pg_hba_sessions.conf; psql -qU postgres -c 'SELECT pg_reload_conf()'")
        return wait_for(lambda: "The rule for them is loaded again, and they can" in docker("logs", server.name), 70)

    again = lose() or lose()
    yield "when a reload loses the rule for sessions, the server loads it again and says so", again
    yield "and they can log in", client("modest", 1).count("ok  ") == 1

    yield from share_the_volume(server)
    yield from lock_the_roles(server, psql)
    yield from start_again(server, hub_image, psql, cleanups, bases)
    yield "and research sessions are open again", client("modest", 1).count("ok  ") == 1


def share_the_volume(server):
    """As when a pod is deleted by force, and the next one starts before the first has ended."""
    others = {f"{server.name}-other": server.start, f"{server.name}-bootstrap": [arg for arg in server.bootstrap if arg != "--rm"]}
    try:
        for name, arguments in others.items():
            docker("run", "-d", "--name", name, *arguments)
        waits = wait_for(lambda: "another container still has the data volume, waiting" in docker("logs", f"{server.name}-other"))
        time.sleep(2)
        states = [docker("inspect", "-f", "{{.State.Running}}", name).strip() for name in others]
        yield f"neither the server nor the bootstrap of another pod touches the volume of one that runs: {states}", (
            waits and states == ["true", "true"] and docker("logs", f"{server.name}-bootstrap") == "")  # fmt: skip
    finally:
        subprocess.run(["docker", "rm", "-f", *others], capture_output=True, check=False)


def probe(server, name):
    """Whether the probe of the template with this name succeeds, in its time."""
    template = (CHART / "templates/postgres.yaml").read_text()
    [found] = re.findall(rf"{name}:\n +exec:(?: \*(\w+)| ?&?\w*\n +command: (.*))\n", template)
    command = yaml.safe_load(found[1] or re.search(rf"&{found[0]}\n +command: (.*)\n", template)[1])
    return subprocess.run(["docker", "exec", server.name, "timeout", "5", *command], capture_output=True, check=False).returncode == 0


def lock_the_roles(server, psql):
    """As VACUUM FULL does, for up to 8 s and one more for each MiB."""
    lock = subprocess.Popen(["docker", "exec", server.name, "psql", "-qU", "postgres", "-d", "tre", "-c",
                             "BEGIN; LOCK pg_authid IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(12)"], stdout=subprocess.DEVNULL)  # fmt: skip
    time.sleep(1)
    found = {name: probe(server, name) for name in ("startupProbe", "livenessProbe", "readinessProbe")}
    held = lock.poll() is None
    lock.wait(timeout=30)
    yield f"while a cleanup has locked the roles, only the probe of readiness fails: {found}", held and list(found.values()) == [True, True, False]


def start_again(server, hub_image, psql, cleanups, bases):
    """Each start cleans up before a session can log in, and what is left then is the base."""
    files = server.files / "postgres"
    rules, rule, whole, script = (files / name for name in ("pg_hba.conf", "pg_hba_sessions.conf", "shared_catalogs", "reclaim_catalogs.sql"))
    right = {path: path.read_text() for path in (rules, rule, whole, script)}
    # Rows in use that somebody wants: five values of 3.7 MiB.
    value = "set_config('search_path', (SELECT string_agg(md5(n::text), '') FROM generate_series(1, 120000) AS n), false)"
    psql(f"DO $$ BEGIN PERFORM {value}; FOR n IN 1..5 LOOP EXECUTE format('CREATE ROLE kept_%s', n);"
         " EXECUTE format('ALTER ROLE kept_%s SET search_path FROM CURRENT', n); END LOOP; END $$")  # fmt: skip
    writer = subprocess.Popen(
        ["docker", "run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
         hub_image, "timeout", "--kill-after=5", "240", "python3", "-B", "-c", CLIENT + EARLY],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )  # fmt: skip

    def next_base(count):
        """Of the start after so many. The line comes a moment after the first login that works."""
        return bases()[-1] if wait_for(lambda: len(bases()) == count + 1) else None

    def ask(line=""):
        writer.stdin.write(f"{line}\n")
        writer.stdin.flush()
        return json.loads(writer.stdout.readline())

    def on_the_socket(role):
        """What Postgres says there. No role but the superuser has a rule for it, whether sessions can log in or not."""
        result = subprocess.run(["docker", "exec", server.name, "psql", "-Xwqc", "SELECT 1", f"host=/var/run/postgresql dbname=tre user={role}"],
                                capture_output=True, text=True, check=False)  # fmt: skip
        return result.returncode, "no pg_hba.conf entry for host" in result.stderr

    def log_volume():
        return int(docker("exec", server.name, "df", "--output=used", "-BM", "/var/log/tre-audit").split()[-1][:-1])

    with writer:
        role = json.loads(writer.stdout.readline())
        live = int(psql("SELECT sum(pg_column_size(setconfig)) / 1048576 FROM pg_db_role_setting WHERE starts_with(setrole::regrole::text, 'tre_s_')"))
        time.sleep(3)
        yield f"a session leaves settings of {live} MiB before the restart, and no cleanup comes", live > 15 and len(cleanups()) == 7
        yield f"the server goes on, with {log_volume()} MiB on the volume of the audit log", True
        docker("stop", "--time", "30", server.name)
        status = docker("inspect", "-f", "{{.State.ExitCode}}", server.name).strip()
        yield f"the server stops as asked, with status {status}", status == "0" and "stopping:" not in docker("logs", server.name)
        # First the list of the catalogs is not whole, and then the rule for the sessions cannot be read.
        whole.write_text(right[whole][:-1000])
        rule.write_text("hostssl tre\n")
        failed, opened = len(cleanups(failed=True)), len(bases())
        docker("start", server.name)
        wait_until_ready(server.name, sessions=False)
        waits = wait_for(lambda: len(cleanups(failed=True)) >= failed + 3, 30)
        # The rules of an earlier chart arrive, and Postgres loads its rules again. It has its own copy.
        earlier = right[rules].replace("include_if_exists /var/run/postgresql/pg_hba_sessions.conf", right[rule].splitlines()[-1])
        rules.write_text(earlier)
        psql("SELECT pg_reload_conf()")
        time.sleep(2)
        rules.write_text(right[rules])
        early, local = ask(), on_the_socket(role)
        yield f"without the whole list no cleanup succeeds, and no session can log in, old or new: {early}", (
            waits and "the list of the shared catalogs is not whole" in cleanups(failed=True)[-1] and len(bases()) == opened and not early["in"] and early["old"] and early["new"])  # fmt: skip
        whole.write_text(right[whole])
        said = wait_for(lambda: "no login shows that research sessions can log in" in docker("logs", server.name), CLEANUP_LIMIT)
        later = ask()
        yield f"nor with a rule that Postgres did not load, and the pod log says so: {later}", (
            said and len(bases()) == opened and not later["in"] and later["old"] > early["old"])  # fmt: skip
        rule.write_text(right[rule])
        docker("restart", "--time", "30", server.name)
        late = ask("wait")
        yield f"with it, a new session can: {late}", late["in"] > 0
        yield "and none on the local socket, before and after", local == on_the_socket(role) == (2, True)
        writer.stdin.close()
    wait_until_ready(server.name)
    kept = next_base(opened)
    yield f"the base has what is in use, and nothing that the session left: {kept} MiB", kept and 18 < kept < 23

    # Killed in the middle of a cleanup, with old versions and with a transaction that did not end.
    grow = f"PERFORM {value}; FOR n IN 1..6 LOOP ALTER ROLE kept_1 SET search_path FROM CURRENT; END LOOP;"
    psql(f"DO $$ BEGIN {grow} END $$")
    script.write_text(right[script].replace("-- VACUUM does not shorten", "SELECT pg_sleep(8);\n-- VACUUM does not shorten"))
    docker("kill", server.name)
    docker("start", server.name)
    in_it = "SELECT count(*) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(8)%' AND pid <> pg_backend_pid()"
    wait_until_ready(server.name, sessions=False)
    killed = wait_for(lambda: psql(in_it) == "1", 30)
    docker("kill", server.name)
    script.write_text(right[script])
    opened = len(bases())
    docker("start", server.name)
    wait_until_ready(server.name)
    base = next_base(opened)
    yield f"after a kill during a cleanup, the next start does a whole one: {base} MiB", killed and base == kept

    # Several times the limit, from a transaction that did not end, and little processor time to clean it up.
    grow = f"DO $$ BEGIN PERFORM {value}; FOR n IN 1..90 LOOP ALTER ROLE kept_1 SET search_path FROM CURRENT; END LOOP; PERFORM pg_sleep(60); END $$"
    bloat = subprocess.Popen(["docker", "exec", server.name, "psql", "-qU", "postgres", "-d", "tre", "-c", grow], stderr=subprocess.DEVNULL)
    size = lambda: int(docker("exec", server.name, "du", "-sm", "--apparent-size", f"{DATA}/global").split()[0])  # noqa: E731
    large = wait_for(lambda: size() > 300, 60)
    docker("kill", server.name)
    bloat.wait()
    opened, failed = len(bases()), len(cleanups(failed=True))
    docker("update", "--cpus", "0.15", server.name)
    began = time.monotonic()
    docker("start", server.name)
    alive = []
    while len(bases()) == opened and time.monotonic() < began + 300:
        alive.append(probe(server, "livenessProbe"))
        time.sleep(3)
    base = bases()[-1] if len(bases()) == opened + 1 else None
    took = time.monotonic() - began
    # All of them again. With 0 it would change nothing.
    docker("update", "--cpus", docker("info", "-f", "{{.NCPU}}").strip(), server.name)
    found = re.findall(r"until the shared catalogs are cleaned up. They have (\d+) MiB now", docker("logs", server.name))
    yield f"a start with {found[-1]} MiB and little processor time cleans up at the first try: {base} MiB after {took:.0f} s", (
        large and int(found[-1]) > 290 and base == kept and len(cleanups(failed=True)) == failed)  # fmt: skip

    # Three in a row would restart the container.
    text = "".join("ox"[not one] for one in alive).lstrip("x")
    yield f"the probe of liveness does not fail three times in a row during that start: {text}", "o" in text and "xxx" not in text

    # Postgres keeps its open rules when it cannot load new ones, so nothing would keep the sessions out.
    docker("exec", server.name, "bash", "-c", "echo broken >> /var/run/postgresql/pg_hba.conf")
    opened = len(bases())
    grow = f"DO $$ BEGIN PERFORM {value}; FOR n IN 1..30 LOOP ALTER ROLE kept_1 SET search_path FROM CURRENT; END LOOP; END $$"
    subprocess.run(["docker", "exec", server.name, "psql", "-qU", "postgres", "-d", "tre", "-c", grow], capture_output=True, check=False)
    began = time.monotonic()
    status = docker("wait", server.name, timeout=60).strip()
    log = docker("logs", "--tail", "200", server.name)
    yield f"a server that cannot shut the sessions out stops, {time.monotonic() - began:.0f} s after the growth, with status {status}", (
        status == "1" and "no login shows that new research sessions are refused. So the server must stop" in log)  # fmt: skip
    docker("start", server.name)
    wait_until_ready(server.name)
    yield "and starts again with the same base", next_base(opened) == kept

    # As when the pod has the scripts of this chart, and still the rules of the one before.
    rules.write_text(earlier)
    docker("stop", server.name)
    docker("start", server.name)
    status = docker("wait", server.name, timeout=30).strip()
    yield f"with the login rules of an earlier chart, the server does not start: status {status}", (
        status == "1" and "not started: pg_hba.conf is not the one for this script" in docker("logs", "--tail", "3", server.name))  # fmt: skip
    rules.write_text(right[rules])
    docker("start", server.name)
    wait_until_ready(server.name)
    next_base(opened + 1)
    # The image has neither ps nor kill, but bash has. The watch is the only child of the script that runs it too.
    docker("exec", server.name, "bash", "-c", "for p in /proc/[0-9]*; do [[ $(tr '\\0' ' ' 2>/dev/null < $p/cmdline) == *server.sh* ]] || continue;"
           " read -r _ _ _ parent _ < $p/stat && [ $parent = 1 ] && kill -KILL ${p#/proc/} && exit; done; exit 1")  # fmt: skip
    status = docker("wait", server.name, timeout=60).strip()
    yield f"when the watch over the catalogs dies, the server stops: status {status}", (
        status == "1" and "stopping: the watch over the shared catalogs ended with status 137" in docker("logs", "--tail", "20", server.name))  # fmt: skip
    docker("start", server.name)
    wait_until_ready(server.name)
    next_base(opened + 2)
    psql("; ".join(f"DROP ROLE kept_{n}" for n in range(1, 6)))
    docker("restart", server.name)
    wait_until_ready(server.name)
    base = next_base(opened + 3)
    yield f"when that is dropped, the next start has a small base again: {base} MiB", base and base <= 2


def print_log(name):
    """The end of the log of a container that is about to go, for docker_postgres.postgres."""
    print(subprocess.run(["docker", "logs", "--tail", "20", name], text=True, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout)


def run_script(server, name):
    """As server.sh runs it."""
    return subprocess.run(
        ["docker", "exec", server.name, "psql", "-qXAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "tre",
         "-f", f"/opt/tre-postgres/{name}"], capture_output=True, text=True, check=False)  # fmt: skip


def between(log, first, last):
    """What the log has between the two markers, or None when it lacks one."""
    _, begins, rest = log.rpartition(first)
    found, ends, _ = rest.partition(last)
    return found if begins and ends else None


STAY = r'''
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
limits = {"connectionLimit": 5, "statementTimeout": "5min", "tempFileLimit": "6MB"}
stays = asyncio.run(SessionBroker(HOST, 5432, "tre", password_file, limits, 600).open_session("stays"))
session = connect(stays.role, stays.password)
print(session.info.backend_pid, flush=True); sys.stdin.readline()
'''


def leave_no_session(server, hub_image):
    """end_sessions.sql fails while a session is left, because server.sh takes its success for the end of all."""
    def psql(statement):
        return docker("exec", server.name, "psql", "-U", "postgres", "-d", "tre", "-qAtc", statement).strip()

    client = subprocess.Popen(
        ["docker", "run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
         hub_image, "python3", "-B", "-c", CLIENT + STAY],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    with client:
        backend = int(client.stdout.readline())
        # As one that waits for a disk that does not answer: it takes no signal.
        docker("exec", server.name, "bash", "-c", f"kill -STOP {backend}")
        try:
            result = run_script(server, "end_sessions.sql")
            yield f"a connection that does not end is an error: {result.stderr.strip()}", (
                result.returncode != 0 and "0 session roles that can log in and 1 connections" in result.stderr)  # fmt: skip
            # The hub makes a role after the others were disabled, while the script waits for that connection.
            with concurrent.futures.ThreadPoolExecutor() as pool:
                running = pool.submit(run_script, server, "end_sessions.sql")
                waits = wait_for(lambda: psql("SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid()"
                                              " AND state = 'active' AND query LIKE '%(pid, 2000)%'") == "1")
                psql("CREATE ROLE tre_s_late LOGIN")
                docker("exec", server.name, "bash", "-c", f"kill -CONT {backend}")
                result = running.result()
            yield f"so is a role that can log in: {result.stderr.strip()}", (
                waits and result.returncode != 0 and "1 session roles that can log in and 0 connections" in result.stderr)  # fmt: skip
        finally:
            docker("exec", server.name, "bash", "-c", f"kill -CONT {backend} 2>/dev/null || true")
        result = run_script(server, "end_sessions.sql")
        yield "the next run ends what was left", result.returncode == 0 and result.stdout.strip() == "1"
        psql("DROP ROLE tre_s_late")
        client.stdin.close()


def fill_the_queue(server, hub_image):
    """A session that may write no row can still queue notifications."""
    def mib(directory):
        return int(docker("exec", server.name, "du", "-sxm", f"{DATA}/{directory}").split()[0])

    def as_client(script):
        result = docker("run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
                        hub_image, "python3", "-B", "-", input=CLIENT + script)  # fmt: skip
        print(result, end="")
        return result

    # Nearly full, so that the audit volume of this test need not hold as much.
    docker("exec", server.name, "fallocate", "-l", "58M", f"{DATA}/base/pgsql_tmp/filler")
    result = as_client(QUEUE)
    yield "a session cannot queue more than fits on the volume for temporary files", result.count("ok  ") == 2
    yield f"the queue takes {mib('pg_notify')} MiB there", mib("pg_notify") >= 4
    docker("exec", server.name, "rm", f"{DATA}/base/pgsql_tmp/filler")
    as_client(RELEASE)
    yield "the hub frees it when nobody listens any more", mib("pg_notify") <= 1


ROLL_OUT = r'''
from types import SimpleNamespace
from tre_reaper import Reaper
password_file = pathlib.Path("/dev/shm/broker"); password_file.write_text("PLAINTEXT-broker-0123456789-0123456789")
limits = {"connectionLimit": 5, "statementTimeout": "1s", "tempFileLimit": "6MB"}
hub = SessionBroker(HOST, 5432, "tre", password_file, limits, 600)
pod = SimpleNamespace(metadata=SimpleNamespace(name="a", annotations={"hub.jupyter.org/username": "early"}),
                      status=SimpleNamespace(phase="Running"))
api = mock.AsyncMock()
api.list_namespaced_pod.return_value = SimpleNamespace(items=[pod])
reaper = Reaper("tre", {"early"}, hub, [], "")
async def main():
    early = await hub.open_session("early")
    running, kept = connect(early.role, early.password), connect(early.role, early.password)
    execute(running, "SET statement_timeout = 0"); execute(kept, "BEGIN")
    def run():
        try:
            execute(running, "SELECT pg_sleep(20)")
        except psycopg2.Error as error:
            return error.pgcode
    statement = asyncio.create_task(asyncio.to_thread(run))
    await asyncio.sleep(2)
    await reaper.run_once(api)
    print("ok  " if await statement == "57014" else "FAIL", "the statement past the limit is cancelled")
    try:
        one(kept, "SELECT 1")
        print("FAIL the transaction past the limit goes on")
    except psycopg2.OperationalError:
        print("ok   the connection of the transaction past the limit is ended")
    await hub.close_session("early")
asyncio.run(main())
'''


def roll_out(server, hub_image):
    """A new hub works on the database from before it, which does not let it list temporary files yet."""
    def psql(statement):
        docker("exec", server.name, "psql", "-U", "postgres", "-d", "tre", "-qAtc", statement)

    psql("REVOKE EXECUTE ON FUNCTION pg_ls_tmpdir() FROM tre_broker")
    result = docker("run", "--rm", "-i", "--network", server.network, "-v", f"{server.files}:/files:ro",
                    hub_image, "python3", "-B", "-", input=CLIENT + ROLL_OUT)  # fmt: skip
    psql("GRANT EXECUTE ON FUNCTION pg_ls_tmpdir() TO tre_broker")
    print("\n".join(line for line in result.splitlines() if line.startswith(("ok", "FAIL"))))
    yield "a hub that cannot list the temporary files says so and does the rest", (
        "permission denied for function pg_ls_tmpdir" in result and result.count("ok  ") == 2 and "FAIL" not in result)  # fmt: skip


def move_the_temporary_volume(server):
    """It was full of the files of an earlier chart, which mounts all of it, and that chart may come back."""
    def on_the_volume(command):
        return docker("exec", "-u", "999:999", f"{server.name}-hold", "bash", "-c", f"cd /temp; {command}").split()

    yield "the bootstrap emptied the full volume of an earlier chart", on_the_volume("ls") == ["pgsql_tmp", "pgsql_tmp.notify"]
    log = docker("exec", server.name, "bash", "-c", "cat /var/log/tre-audit/*")
    yield "Postgres finds nothing unexpected there", "unexpected file found in temporary-files directory" not in log
    docker("stop", server.name)
    on_the_volume("set -e; mkdir pgsql_tmp/pgsql_tmp9.0.fileset; for f in pgsql_tmp/pgsql_tmp9.1 pgsql_tmp/pgsql_tmp9.0.fileset/i0 pgsql_tmp.notify/0001;"
                  " do echo x > $f; done; cat /dev/zero > pgsql_tmp.notify/0002 2>/dev/null || true")
    full = on_the_volume("stat -c %s pgsql_tmp.notify/0002; { echo x > pgsql_tmp.notify/0003; } 2>&1 | grep -o 'No space left'; true")
    yield f"the queue has filled the volume: {full}", int(full[0]) > 0 and full[1:] == ["No", "space", "left"]
    earlier = f"{server.name}-earlier"
    try:
        start = server.start[server.start.index("--user"):]
        docker("run", "-d", "--name", earlier, "-v", f"{server.temp}:{DATA}/base/pgsql_tmp", *start)
        wait_until_ready(earlier)
        left = on_the_volume("ls")
        docker("stop", earlier)
        yield f"after a rollback, Postgres empties the full volume itself: {left}", left == []
    finally:
        subprocess.run(["docker", "rm", "-f", earlier], capture_output=True, check=False)
    docker("run", *server.bootstrap)
    docker("start", server.name)
    wait_until_ready(server.name)
    yield "and after the next upgrade it is as before", on_the_volume("ls") == ["pgsql_tmp", "pgsql_tmp.notify"]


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
    # The recovery reads the log of the whole table again, which takes long on a busy host.
    yield "and the data is there", wait_for(
        lambda: subprocess.run(["docker", "exec", server.name, "pg_isready", "-q", "-h", "/var/run/postgresql"], check=False).returncode == 0, 60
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
        subprocess.run(["docker", "rm", "-fv", *names], capture_output=True, check=False)
    print(result, end="")
    lines = [line for line in result.splitlines() if line.startswith(("ok", "FAIL"))]
    yield "the broker and a session refuse four impostors each", len(lines) == 8 and all(line.startswith("ok") for line in lines)


def main():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    hub = values["jupyterhub"]["hub"]["image"]
    hub_image = f"{hub['name']}:{hub['tag']}"
    failures = []
    try:
        with postgres(values["postgres"]["image"], PASSWORDS, on_failure=print_log) as server:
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
            for checks in (
                fill_the_temporary_volume(server, hub_image), roll_out(server, hub_image),
                grow_the_catalogs(server, hub_image), leave_no_session(server, hub_image),
                fill_the_queue(server, hub_image), move_the_temporary_volume(server),
            ):  # fmt: skip
                for what, passed in checks:
                    print("ok  " if passed else "FAIL", what, flush=True)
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
