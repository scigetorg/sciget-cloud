"""The database side of a run, used the way the controller, the launcher and the collector will use it.

verify_airlock_tre_db.py runs this in the hub's image with the modules of the chart, beside the
sockets of both servers, with the audit volume and the processes of the TRE database. There is
no Job: this container is the pod, and the tests make the rows of the records themselves. What
needs Kubernetes is in verify_airlock_controller.py.
"""
import contextlib
import ctypes
import datetime
import json
import logging
import os
import pathlib
import re
import signal
import socket
import sys
import threading
import time
import uuid
from unittest import mock

sys.path.insert(0, "/files")
import airlock_controller
import airlock_evidence
import airlock_kubernetes
import airlock_runs
import psycopg2
import safe
import tre_db

HOST = "tre-postgres.tre-data.svc.cluster.local"
AUDIT = pathlib.Path("/var/log/tre-audit")
LIMITS = {"connectionLimit": 5, "statementTimeout": "5min", "tempFileLimit": "1GB"}
SETTINGS = {
    "allowedUsers": ["alice"], "dataClassification": "none", **LIMITS, "tre": {"host": HOST, "port": 5432, "database": "tre"},
    "records": {"host": "airlock-postgres", "port": 5432, "database": "airlock"},
}  # fmt: skip
IMAGE = "example.org/session@sha256:" + "a" * 64
MINUTE = datetime.timedelta(minutes=1)
# Every wait of these tests ends.
WAIT = 30

# In an output of a run and in the text of each error that a case makes up: in no line of a log.
OUTPUT = "OUTPUT-MARKER"

failures = []


class Said(logging.Handler):
    """What the controller's code logged in these cases, as it is written."""

    def __init__(self):
        super().__init__()
        self.lines = []
        self.setFormatter(logging.Formatter("%(levelname)s %(message)s"))

    def emit(self, record):
        self.lines.append(self.format(record))


# What no line of a log may have: the logins that this process has, and both passwords of each run whose roles it made, from the moment at
# which it made them. So also those of a run whose Job was never asked for or was refused, and of roles that were not even committed.
LOGINS = {value for name, value in os.environ.items() if name.endswith("_PASSWORD")}
PASSWORDS = set()


def noted(verifier):
    """Every role of a run is made with the verifier of its password, and nothing else here asks for one."""
    def made(password, *args, **options):
        PASSWORDS.add(password)
        return verifier(password, *args, **options)

    return made


airlock_runs.scram_verifier = noted(airlock_runs.scram_verifier)

SAID = Said()
airlock_runs.log.addHandler(SAID)
airlock_runs.log.setLevel(logging.INFO)


def check(what, passed, found=""):
    safe.write(safe.line(what, passed, found))
    failures.extend([] if passed else [what])


def later(condition, seconds=WAIT):
    deadline = time.monotonic() + seconds
    while not (found := condition()) and time.monotonic() < deadline:
        time.sleep(0.05)
    return found


def superuser(directory, database):
    connection = psycopg2.connect(host=directory, user="postgres", dbname=database, connect_timeout=WAIT, options="-c statement_timeout=60000")
    connection.autocommit = True
    return connection


class NoRuns:
    """A Kubernetes API that has no Job, and no answer to anything else. So the controller starts no run."""

    def jobs(self):
        return []

    def job(self, *_):
        raise airlock_kubernetes.NoAnswer("not here")

    pods = template = delete_job = job


KUBERNETES = NoRuns()


def controller(drain=False, **settings):
    """Without what ends runs, which are never over here: also not when their outputs are there, or while it drains."""
    made = airlock_controller.Controller(SETTINGS | settings, {name: os.environ[name] for name in airlock_controller.PASSWORDS}, drain, KUBERNETES)
    made.executions.finish = made.executions.drain = lambda *_: None
    return made


RECORDS = superuser("/run/records", "airlock")


def connect(tre, airlock):
    """The superuser, and tre_airlock as the controller has it, which commits each statement. Under
    another name, or the next controller that gets the lock would end it."""
    global TRE, AIRLOCK
    TRE, AIRLOCK = tre, airlock


connect(superuser("/var/run/postgresql", "tre"), controller().connect("tre", "airlock-test"))


def rows(sql, *values, connection=None):
    """Without a connection, as the superuser of the TRE database."""
    if sql.startswith("SELECT FROM"):
        raise safe.Failed("psycopg2 does not tell whether an answer without a column has a row")
    with (connection or TRE).cursor() as cursor:
        cursor.execute(sql, values or None)
        return cursor.fetchall() if cursor.description else []


def one(sql, *values, connection=None):
    return rows(sql, *values, connection=connection)[0][0]


ADDRESS = one("SELECT host(inet_client_addr())", connection=AIRLOCK)


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def login(role, password, autocommit=True, **options):
    connection = psycopg2.connect(host=HOST, dbname="tre", user=role, password=password, sslmode="require", channel_binding="require",
                                  connect_timeout=WAIT, **options)  # fmt: skip
    connection.autocommit = autocommit
    return connection


def error(action):
    """The SQLSTATE and first line of the refusal, or None."""
    try:
        action()
    except psycopg2.Error as refusal:
        return f"{refusal.pgcode} {str(refusal).splitlines()[0]}"
    return None


def refused(what, code, action):
    found = error(action)
    check(f"refused: {what} ({code})", found is not None and found.startswith(code), found or "it was done")


# A login that did not reach the server, or got no answer, begins in another way.
BY_THE_SERVER = re.compile(r'connection to server at "[^"]+" \([0-9a-f.:]+\), port 5432 failed: FATAL:  ')


def not_let_in(what, why, action):
    """The server refused this login, and for this reason."""
    try:
        action().close()
        said = "it was let in"
    except psycopg2.OperationalError as refusal:
        said = str(refusal)
    begins = BY_THE_SERVER.match(said)
    check(f"refused: {what}", bool(begins) and said[begins.end():].startswith(why), said)


class Run:
    """One execution with its roles. With `recorded`, an export in the records says that it is running."""

    def __init__(self, deadline=15 * MINUTE, recorded=False):
        self.execution = uuid.uuid4().hex
        self.pod = str(uuid.uuid4())
        self.reader, self.writer = "tre_r_" + self.execution, "tre_w_" + self.execution
        # How many logins of either role succeeded.
        self.connections = 0
        if recorded:
            person = "person-" + self.execution
            # At once: a controller that runs fails what waits of a person who is not in its list.
            rows("BEGIN", connection=RECORDS)
            self.export = one("SELECT airlock.take_in(gen_random_uuid(), %s, %s, now(), 'psql', 'Counts by year for the report', 'x', NULL)",
                              person, f"tre_s_{'0' * 24}_{'0' * 8}", connection=RECORDS)  # fmt: skip
            rows("SELECT airlock.reserve(%s, %s, 'audit', %s, '{\"generation\": 1}', sha256('x'), now() + interval '15 min')",
                 self.export, self.execution, IMAGE, connection=RECORDS)  # fmt: skip
            rows("COMMIT", connection=RECORDS)
        with airlock_runs.transactions(AIRLOCK), AIRLOCK.cursor() as cursor:
            self.passwords = airlock_runs.open_run(cursor, self.execution, now() + deadline, LIMITS)
            AIRLOCK.commit()

    def read(self, **options):
        return self._counted(login(self.reader, self.passwords[0], **options))

    def write(self, **options):
        return self._counted(login(self.writer, self.passwords[1], **options))

    def _counted(self, connection):
        self.connections += 1
        return connection

    def claim(self, connection=None, generation=None, pod=None):
        """As the launcher, with a connection for this alone."""
        with contextlib.closing(connection or self.read()) as own:
            rows(f"SELECT airlock.start_run('{pod or self.pod}', {generation or newest()}, 'psql', '{'0' * 64}')", connection=own)

    def collect(self, files=1, name="counts.csv", content=OUTPUT, pod=None):
        """As the collector."""
        self.collects({name: content.encode()}, files, pod)

    def collects(self, outputs, files=None, pod=None):
        """These files. `files`: how many it says that there are, when that is another number."""
        with contextlib.closing(self.write()) as own, own.cursor() as cursor:
            cursor.execute("BEGIN")
            cursor.execute(f"INSERT INTO airlock.collection (pod_uid, files) VALUES ('{pod or self.pod}', {files or len(outputs)})")
            cursor.copy_expert("COPY airlock.output (name, content) FROM STDIN", _Lines([f"{name}\t\\\\x{content.hex()}\n" for name, content in outputs.items()]))
            cursor.execute("COMMIT")

    def ends(self):
        """It is over in the records."""
        rows("SELECT airlock.fail(%s, 'system', 'a test', '{}')", self.export, connection=RECORDS)

    def left(self):
        """What there is of it: which roles are open, which are closed, and in which tables it has a row."""
        found = dict(rows("SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname IN (%s, %s)", self.reader, self.writer))
        names = {role: {None: "gone", True: "open", False: "closed"}[found.get(role)] for role in (self.reader, self.writer)}
        tables = one("SELECT concat_ws(' ', (SELECT 'claim' FROM airlock.claim WHERE reader_role = %s),"
                     " (SELECT 'collection' FROM airlock.collection WHERE writer_role = %s), (SELECT DISTINCT 'output' FROM airlock.output WHERE writer_role = %s))",
                     self.reader, self.writer, self.writer)  # fmt: skip
        return names[self.reader], names[self.writer], tables


class _Lines:
    def __init__(self, lines):
        self.lines = lines

    def read(self, _):
        return self.lines.pop(0) if self.lines else ""


def newest():
    return one("SELECT max(generation) FROM airlock.dataset")


def drop(*runs):
    """Take the roles away, so that the parts do not see each other's."""
    for run in runs:
        for role in (run.reader, run.writer):
            if rows("SELECT 1 FROM pg_roles WHERE rolname = %s", role):
                rows(f"SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = '{role}'")
                rows(f"DROP OWNED BY {role}; DROP ROLE {role}")
        if hasattr(run, "export") and one("SELECT state FROM airlock.export_state WHERE id = %s", run.export, connection=RECORDS) == "running":
            run.ends()
    rows("TRUNCATE airlock.claim, airlock.collection, airlock.output")


# The roles

def roles():
    run = Run()
    found = rows("SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolconnlimit,"
                 " rolvaliduntil - now() BETWEEN '14 min' AND '15 min' FROM pg_roles WHERE rolname LIKE %s ORDER BY 1", "%" + run.execution)  # fmt: skip
    check("a run gets a reader with the connections of a session and a writer with one, both until the deadline, without any attribute",
          found == [(run.reader, True, False, False, False, False, False, 5, True), (run.writer, True, False, False, False, False, False, 1, True)], found)  # fmt: skip
    found = dict(rows("SELECT rolname, rolconfig FROM pg_roles WHERE rolname LIKE %s", "%" + run.execution))
    check("the reader has the limits of a session and plans that a program can read, the writer has no setting", found == {
        run.reader: ["statement_timeout=5min", "temp_file_limit=1GB", "auto_explain.log_format=json", "auto_explain.log_verbose=on",
                     "auto_explain.log_analyze=on", "auto_explain.log_timing=off"], run.writer: None}, found)  # fmt: skip
    found = rows("SELECT pg_get_userbyid(member), pg_get_userbyid(roleid), admin_option, inherit_option, set_option FROM pg_auth_members"
                 " WHERE pg_get_userbyid(member) LIKE %s ORDER BY 1, 2", "%" + run.execution)  # fmt: skip
    check("each is a member of its groups only", found == [
        (run.reader, "tre_reader", False, True, False), (run.reader, "tre_runner", False, True, False), (run.writer, "tre_run_writer", False, True, False)], found)  # fmt: skip
    log = "".join(path.read_text(errors="replace") for path in AUDIT.glob("audit-*.log"))
    check("the audit log has verifiers and no password", "SCRAM-SHA-256$" in log and not any(password in log for password in run.passwords))

    with contextlib.closing(run.read()) as reader, contextlib.closing(run.write()) as writer:
        check("the reader reads the data, over TLS", one("SELECT count(*) FROM cdm.person", connection=reader) > 0
              and one("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()", connection=reader))  # fmt: skip
        for setting in ("log_format = text", "log_verbose = off", "log_analyze = off", "log_timing = on", "log_min_duration = -1", "log_nested_statements = off"):
            for how in ("SET", "SET LOCAL", f"ALTER ROLE {run.reader} SET"):
                refused(f"the reader may not {how} auto_explain.{setting}", "42501", lambda: rows(f"{how} auto_explain.{setting}", connection=reader))
        for what, sql in {
            "raise the limit on temporary files": "SET temp_file_limit = -1", "make a claim itself": f"INSERT INTO airlock.claim VALUES ('x', '{run.pod}', 1, 'psql', 'x')",
            "read the claims": "SELECT * FROM airlock.claim", "read the generations": "SELECT * FROM airlock.dataset", "read the outputs": "SELECT * FROM airlock.output",
            "write a collection": f"INSERT INTO airlock.collection (pod_uid, files) VALUES ('{run.pod}', 1)",
            "write an output": "INSERT INTO airlock.output (name, content) VALUES ('x', 'x')",
            "submit": "INSERT INTO airlock.submission (entrypoint, purpose, code) VALUES ('psql', 'Counts by year for the report', 'x')",
            "read the log": f"SELECT airlock.run_log('{run.execution}', 'audit-20260101T000000.log', '{'0' * 32}', '{{192.0.2.1}}')",
            "read files": "SELECT pg_read_binary_file('PG_VERSION')", "open a load": "SELECT airlock.open_load()",
            "close a load": "SELECT airlock.close_load(1, 'x', 'x', 'x')", "reset the budget": "SELECT airlock.reset_budget()",
            "set default privileges": "ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC", "create a table": "CREATE TABLE airlock.x (y int)",
            "create a temporary table": "CREATE TEMP TABLE x (y int)", "change the data": "DELETE FROM cdm.person", "run a block": "DO $$ BEGIN END $$",
            "become its group": "SET ROLE tre_runner",
        }.items():  # fmt: skip
            refused(f"the reader may not {what}", "42501", lambda: rows(sql, connection=reader))
        for what, sql in {
            "read the data": "SELECT count(*) FROM cdm.person", "read an output": "SELECT content FROM airlock.output", "read its collection": "SELECT * FROM airlock.collection",
            "name another role": f"INSERT INTO airlock.collection (writer_role, pod_uid, files) VALUES ('x', '{run.pod}', 1)",
            "name another role for an output": "INSERT INTO airlock.output (writer_role, name, content) VALUES ('x', 'x', 'x')",
            "choose the time": f"INSERT INTO airlock.collection (pod_uid, files, at) VALUES ('{run.pod}', 1, now())",
            "change an output": "UPDATE airlock.output SET name = 'x'", "delete an output": "DELETE FROM airlock.output",
            "claim": f"SELECT airlock.start_run('{run.pod}', 1, 'psql', 'x')", "get a value back": "INSERT INTO airlock.output (name, content) VALUES ('x', 'x') RETURNING name",
        }.items():  # fmt: skip
            refused(f"the writer may not {what}", "42501", lambda: rows(sql, connection=writer))
        not_let_in("a second connection of the writer", f'too many connections for role "{run.writer}"', run.write)
        others = [run.read() for _ in range(4)]
        not_let_in("a sixth connection of the reader", f'too many connections for role "{run.reader}"', run.read)
        for connection in others:
            connection.close()
        for sizes, code in ((0, "23514"), (262145, "23514")):
            refused(f"an output of {sizes} bytes", code, lambda: rows("INSERT INTO airlock.output (name, content) VALUES ('x', repeat('x', %s)::bytea)", sizes, connection=writer))
        for files in (0, 11):
            refused(f"a collection of {files} files", "23514", lambda: rows(f"INSERT INTO airlock.collection (pod_uid, files) VALUES ('{run.pod}', {files})", connection=writer))
        rows("INSERT INTO airlock.output (name, content) VALUES ('x', repeat('x', 262144)::bytea)", connection=writer)
    run.collect(files=10)
    refused("a second collection of the same writer", "23505", run.collect)
    check("the collection has the writer's name", one("SELECT writer_role FROM airlock.collection") == run.writer)

    # The other login that makes roles
    session, late = f"tre_s_{'0' * 24}_{'0' * 8}", now() + 10 * MINUTE
    with contextlib.closing(login("tre_broker", os.environ["TRE_BROKER_PASSWORD"])) as broker:
        for statement in tre_db.create_statements(session, tre_db.scram_verifier("x" * 32), late, 5, ["tre_reader"], {}):
            with broker.cursor() as cursor:
                cursor.execute(statement)
        for maker, connection, theirs in (("the hub's broker", broker, run.reader), ("tre_airlock", AIRLOCK, session)):
            for sql in ("ALTER ROLE {} NOLOGIN", "DROP ROLE {}", "ALTER ROLE {} SET work_mem = '1GB'", "REVOKE tre_reader FROM {}", "GRANT {} TO CURRENT_USER"):
                found = error(lambda: rows(sql.format(theirs), connection=connection))
                kept = rows("SELECT rolcanlogin, pg_has_role(oid, 'tre_reader', 'USAGE') FROM pg_roles WHERE rolname = %s", theirs) == [(True, True)]
                # REVOKE of what somebody else granted is a warning.
                check(f"{maker} cannot change a role of the other: {sql.format('...')}", kept and (sql.startswith("REVOKE") or (found or "").startswith("42501")), found)
        # Postgres looks at the group only when one is granted. So the names of the groups are what holds here.
        for maker, connection, theirs, own, others in (
            ("the hub's broker", broker, run.reader, ("tre_reader", "tre_submitter"), ("tre_runner", "tre_run_writer")),
            ("tre_airlock", AIRLOCK, session, ("tre_reader", "tre_runner", "tre_run_writer"), ("tre_submitter",)),
        ):  # fmt: skip
            for group in own:
                found = error(lambda: rows(f"GRANT {group} TO {theirs}", connection=connection))
                check(f"{maker} could give its group {group} to a role of the other", found is None and one("SELECT pg_has_role(%s, %s, 'MEMBER')", theirs, group), found)
                rows(f"REVOKE {group} FROM {theirs}", connection=connection)
            for group in others:
                refused(f"{maker} may not give {group}, a group of the other", "42501", lambda: rows(f"GRANT {group} TO {theirs}", connection=connection))
            held = {group for [group] in rows("SELECT pg_get_userbyid(roleid)::text FROM pg_auth_members WHERE member = %s::regrole", theirs)}
            check(f"which leaves the role its own groups, given by its maker: {maker}", held == ({"tre_reader", "tre_runner"} if theirs == run.reader else {"tre_reader"}), held)
        rows(f"DROP ROLE {session}", connection=broker)
    drop(run)


# The claim

def claims():
    generation = newest()
    run = Run()
    refused("a claim for another generation", "P0001", lambda: run.claim(generation=generation + 1))
    check("which leaves no claim", run.left() == ("open", "open", ""), run.left())
    with contextlib.closing(run.read()) as reader:
        refused("a claim without a generation", "P0001", lambda: rows("SELECT airlock.start_run(%s, NULL, 'psql', 'x')", run.pod, connection=reader))
        refused("a claim without a pod", "23502", lambda: rows("SELECT airlock.start_run(NULL, %s, 'psql', 'x')", generation, connection=reader))
    run.claim()
    found = rows("SELECT reader_role, pod_uid::text, generation, entrypoint, code_sha256, clock_timestamp() - at < '1 min' FROM airlock.claim")
    check("a claim says who, where, on what data, and what", found == [(run.reader, run.pod, generation, "psql", "0" * 64, True)], found)
    refused("a second claim of the same reader", "23505", run.claim)
    drop(run)


def second_launcher():
    """Kubernetes can start the program of a pod twice. The second one was let in, and its connection appears late."""
    run = Run(recorded=True)
    run.claim()
    run.collect()
    results = {}

    def launch(name, delay):
        def body():
            try:
                connection = run.read(options=f"-c post_auth_delay={delay}")
            except psycopg2.Error as refusal:
                results[name] = time.monotonic(), f"no connection: {refusal}"
                return
            appeared = time.monotonic()
            results[name] = appeared, error(lambda: run.claim(connection)) or "it claimed"

        thread = threading.Thread(target=body, daemon=True)
        thread.start()
        return thread

    def let_in(count):
        """Its password was checked, and it is no connection yet."""
        text = f"LOG:  connection authorized: user={run.reader} "
        return later(lambda: sum(path.read_text(errors="replace").count(text) for path in AUDIT.glob("audit-*.log")) >= count, 10)

    seen = sum(path.read_text(errors="replace").count(f"LOG:  connection authorized: user={run.reader} ") for path in AUDIT.glob("audit-*.log"))
    early, late = launch("before the drop", 6), launch("after the drop", 14)
    waiting = let_in(seen + 2) and one("SELECT count(*) FROM pg_stat_activity WHERE usename = %s", run.reader) == 0
    run.ends()
    airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
    swept = time.monotonic()
    check("while a second launcher waits to appear, its roles are closed and the outputs are swept, and the claim stays",
          waiting and run.left() == ("closed", "closed", "claim collection"), (waiting, run.left()))  # fmt: skip
    early.join(WAIT)
    dropping_at = time.monotonic()
    moment, found = results.get("before the drop", (0, "it did not end"))
    check("its claim is then refused by the first one", swept < moment < dropping_at and found.startswith("23505"), (swept, dropping_at, results))
    rows(f"ALTER ROLE {run.reader} VALID UNTIL '2020-01-01'; ALTER ROLE {run.writer} VALID UNTIL '2020-01-01'")
    with airlock_runs.transactions(AIRLOCK), AIRLOCK.cursor() as cursor:
        airlock_runs.drop_roles(cursor)
    dropped = time.monotonic()
    check("an hour after the deadline the roles go, and the claim with them", run.left() == ("gone", "gone", ""), run.left())
    late.join(WAIT)
    moment, found = results.get("after the drop", (0, "it did not end"))
    check("one that appears after that has no right to claim", moment > dropped and found.startswith("42501 permission denied for schema airlock"), (dropped, results))
    check("and there is no claim", one("SELECT count(*) FROM airlock.claim") == 0)
    drop(run)


# The evidence

class Evidence:
    """What the controller does around one run: the marks, and the reading."""

    def __init__(self, run=None, addresses=(ADDRESS,), claimed=True):
        self.run, self.addresses = run or Run(), list(addresses)
        self.file = one("SELECT pg_current_logfile()", connection=AIRLOCK).rsplit("/", 1)[-1]
        rows(f"SELECT 'airlock begin {self.run.execution}'", connection=AIRLOCK)
        if claimed:
            self.run.claim()

    def ended(self):
        """Wait until every connection that the run had is in the log with its last record."""
        def are_there():
            log = b"".join(path.read_bytes() for path in sorted(AUDIT.glob("audit-*.log")) if path.name >= self.file)
            begun = re.findall(rb"session=(\S+) line=\d+ role=tre_[rw]_%s \S+ \S+ LOG:  connection authorized" % self.run.execution.encode(), log)
            ended = re.findall(rb"session=(\S+) line=\d+ role=tre_[rw]_%s \S+ \S+ LOG:  disconnection" % self.run.execution.encode(), log)
            return len(set(begun)) == self.run.connections and set(begun) == set(ended)

        if not later(are_there):
            raise safe.Failed("not all connections of the run are in the log with their end", self.run.connections)

    def log(self, mark=None, send=True, **changes):
        """The answer of run_log to a new end mark."""
        mark = mark or uuid.uuid4().hex
        if send:
            rows(f"SELECT 'airlock end {self.run.execution} {mark}'", connection=AIRLOCK)
        given = {"execution": self.run.execution, "file": self.file, "mark": mark, "addresses": self.addresses} | changes
        deadline = time.monotonic() + WAIT
        while True:
            try:
                return [line for [line] in rows("SELECT airlock.run_log(%s, %s, %s, %s::inet[])", *given.values(), connection=AIRLOCK)]
            except psycopg2.errors.NoDataFound:
                # The collector of the server writes the mark a moment later.
                if not send or time.monotonic() > deadline:
                    raise
                time.sleep(0.02)

    def judge(self, wait=True, **changes):
        if wait:
            self.ended()
        lines = self.log()
        given = {"execution": self.run.execution, "addresses": self.addresses, "pod_uid": self.run.pod} | changes
        try:
            return airlock_evidence.judge("".join(line + "\n" for line in lines).encode(), **given)
        except airlock_evidence.Refused as refusal:
            return f"refused: {refusal}"

    def after(self, *statements):
        """The judgement of a run whose code sends these over one connection."""
        with contextlib.closing(self.run.read()) as reader:
            for statement in statements:
                with contextlib.suppress(psycopg2.Error):
                    if "TO STDOUT" in statement.upper():
                        with reader.cursor() as cursor:
                            cursor.copy_expert(statement, mock.Mock(write=len, spec=["write"]))
                    else:
                        rows(statement, connection=reader)
        self.run.collect()
        return self.judge()


def statements(found):
    return [(s.text, s.rows, s.returns, s.tables, s.functions) for s in found] if isinstance(found, list) else found


def supported():
    first = "SELECT gender_concept_id, count(*) AS n FROM cdm.person GROUP BY 1"
    # Text, rows, tables, functions.
    queries = [
        (first, 2, ("cdm.person",), ()), (first + ";", 2, ("cdm.person",), ()), ("  \n\t" + first + " ; -- done", 2, ("cdm.person",), ()),
        ("WITH a AS MATERIALIZED (SELECT * FROM cdm.person LIMIT 7) SELECT a.person_id FROM a JOIN cdm.observation_period USING (person_id)", 7, ("cdm.person", "cdm.observation_period"), ()),
        ("VALUES (1), (2), (3)", 3, (), ()), ("TABLE vocab.concept", 20, ("vocab.concept",), ()),
        ("(SELECT 1) UNION ALL (SELECT 2)", 2, (), ()), ("/* a /* nested; */ comment */ select 1 -- and; another", 1, (), ()),
        ("SELECT 'a;b', \"count;\" FROM (SELECT count(*) AS \"count;\" FROM cdm.person) x", 1, ("cdm.person",), ()),
        ("SELECT $$;$$, $a$ ; $$ ; $a$", 1, (), ()), ("SELECT 'one\ntime=2026-01-01 00:00:00.000 UTC pid=1 session=1.1 line=1 role= db= client= LOG:  statement: x\n\ttwo'", 1, (), ()),
        ("SELECT E'\\\\ and \\'' AS x", 1, (), ()), ("SELECT 'naïve €' WHERE 'É' <> 'é'", 1, (), ()),
        ("SELECT * FROM generate_series(1, 12) AS g", 12, (), ("pg_catalog.generate_series",)),
        ("SELECT * FROM ROWS FROM (generate_series(1, 2), generate_series(1, 4)) AS g (a, b)", 4, (), (None,)),
        ("SELECT * FROM xmltable('/a/b' PASSING ('<a><b/><b/></a>'::xml) COLUMNS n FOR ORDINALITY)", 2, (), ("xmltable",)),
        ("SELECT set_config('work_mem', '8MB', false)", 1, (), ()), ("SELECT 1 WHERE false", 0, (), ()),
        ("COPY (SELECT person_id FROM cdm.person ORDER BY 1 LIMIT 5) TO STDOUT", 5, ("cdm.person",), ()),
        ("copy(select (1), ')' ) to stdout with (format csv, header)", 1, (), ()), ("COPY ( VALUES (1),(2) ) TO STDOUT CSV HEADER;", 2, (), ()),
    ]  # fmt: skip
    plain = ["BEGIN", "SET LOCAL work_mem = '8MB'", "COMMIT;", "START TRANSACTION", "ROLLBACK", "begin -- x", "END", "SET statement_timeout TO 0", "SET SESSION search_path = cdm, vocab",
             "set datestyle to 'ISO, DMY'", "SET intervalstyle = 'iso_8601'", "SET TimeZone='UTC'", "SET extra_float_digits = 3", "RESET search_path", "RESET statement_timeout ;"]  # fmt: skip
    evidence = Evidence()
    found = evidence.after(*(query[0] for query in queries), *plain)
    expected = [(text, count, tables, functions) for text, count, tables, functions in queries] + [(text, None, (), ()) for text in plain]
    check(f"a run of {len(expected)} supported statements passes, each with its text, rows, tables and functions",
          isinstance(found, list) and [(s.text, s.rows, s.tables, s.functions) for s in found] == expected,
          found if isinstance(found, str) else [pair for pair in zip(found, expected) if (pair[0].text, pair[0].rows, pair[0].tables, pair[0].functions) != pair[1]])  # fmt: skip
    if isinstance(found, list):
        check("what the top node puts out is there, where the plan has it",
              (found[0].returns, found[6].returns, found[-1].returns) == (("gender_concept_id", "count(*)"), None, None), (found[0].returns, found[6].returns))  # fmt: skip
    drop(evidence.run)


def not_supported():
    other = "COPY cdm.person TO STDOUT"
    secret = "SELECT 1 --\r; COPY cdm.person TO STDOUT"
    cases = {
        "a copy of a table": [other], "a second statement behind a comment that ends with a carriage return": [secret],
        "two statements in a message": ["SELECT 1; SELECT 2"], "a statement and an empty one": ["SELECT 1;;"], "a cursor": ["BEGIN", "DECLARE c CURSOR FOR SELECT 1", "FETCH ALL FROM c", "COMMIT"],
        "PREPARE": ["PREPARE p AS SELECT 1", "EXECUTE p"], "EXPLAIN": ["EXPLAIN SELECT * FROM cdm.person"], "SHOW": ["SHOW work_mem"],
        "a statement that failed": ["SELECT 1 / 0"], "a statement that was cancelled": ["SET statement_timeout = 100", "SELECT pg_sleep(5)"],
        "a table that is not there": ["SELECT * FROM cdm.nothing"], "a change of the data": ["DELETE FROM cdm.person"],
        "a warning": ["BEGIN", "BEGIN", "COMMIT"], "a commit without a transaction": ["COMMIT"], "a function that runs SQL": ["SELECT query_to_xml('SELECT 1', false, false, '')"],
        "another setting": ["SET client_encoding = 'LATIN1'"], "a longer name of a setting": ["SET work_mem.x = 1"], "SET ROLE": ["SET ROLE NONE"], "RESET ALL": ["RESET ALL"],
        "BEGIN with options": ["BEGIN READ ONLY", "COMMIT"], "a savepoint": ["BEGIN", "SAVEPOINT x", "COMMIT"], "LISTEN": ["LISTEN x"], "DISCARD": ["DISCARD PLANS"], "an empty message": [";"],
        "a Unicode escape": ["SELECT U&\"\\0070erson_id\" FROM cdm.person"], "one inside a literal": ["SELECT 'u&\"'"], "a backslash and a semicolon": ["SELECT E'\\'', ';'"],
        "a second claim": ["SELECT airlock.start_run('00000000-0000-0000-0000-000000000000', 1, 'psql', 'x')"], "a block": ["DO $$ BEGIN END $$"], "a notice": ["SELECT lo_unlink(1)"],
    }  # fmt: skip
    for what, sent in cases.items():
        evidence = Evidence()
        found = evidence.after(*sent)
        check(f"evidence with {what} is refused", isinstance(found, str) and "another form" not in found, found)
        drop(evidence.run)


def fast_path():
    """A call without a statement, as PQfn of libpq makes it. psycopg2 cannot, but its libpq can."""
    [path] = {line.split()[-1] for line in pathlib.Path("/proc/self/maps").read_text().splitlines() if "/libpq.so" in line}
    libpq = ctypes.CDLL(path)
    libpq.PQfn.restype = ctypes.c_void_p
    evidence = Evidence()
    with contextlib.closing(evidence.run.read()) as reader:
        answer, length = ctypes.c_int(), ctypes.c_int()
        libpq.PQfn(ctypes.c_void_p(reader.pgconn_ptr), one("SELECT 'pg_backend_pid'::regproc::oid::int"), ctypes.byref(answer), ctypes.byref(length), 1, None, 0)
        ran = answer.value == reader.get_backend_pid()
    evidence.run.collect()
    found = evidence.judge()
    sent = [line for line in evidence.log() if 'LOG:  fastpath function call: "pg_backend_pid"' in line]
    check("a call through the fast path fails the run", ran and len(sent) == 1 and found == "refused: a record is not supported", (ran, sent, found))
    drop(evidence.run)


def bounds():
    """Whose records run_log returns, and what makes a run incomplete."""
    stranger = f"tre_s_{'1' * 24}_{'1' * 8}"
    rows(f"DROP ROLE IF EXISTS {stranger}; CREATE ROLE {stranger} LOGIN PASSWORD '{'x' * 32}' IN ROLE tre_reader")
    evidence = Evidence()
    with contextlib.closing(login(stranger, "x" * 32)) as session:
        rows("SELECT 'STRANGER'", connection=session)
    evidence.run.collect()
    found = evidence.judge()
    check("a session with the address of the run fails it", found == "refused: another login came from the address of the run", found)
    lines = evidence.log(addresses=["192.0.2.1"])
    check("from another address nothing of it is in the evidence, and the run's own logins are",
          "STRANGER" not in "".join(lines) and sum("connection authorized: user=tre_r_" in line for line in lines) == 1
          and sum("connection authorized: user=tre_w_" in line for line in lines) == 1, lines)  # fmt: skip
    found = evidence.judge(addresses=["192.0.2.1"])
    check("a login of the run from another address fails it", found.startswith("refused: "), found)
    records = [line for line in lines if line.startswith("time=")]
    check("records of the run's roles only", len(records) > 2 and all(re.search(f" role=tre_[rw]_{evidence.run.execution} ", line) for line in records), lines)
    drop(evidence.run)

    before = Run()
    before.claim()
    evidence = Evidence(before, claimed=False)
    before.collect()
    found = evidence.judge()
    check("a claim from before the mark is not in the evidence, which fails the run", found == "refused: the run did not begin with its claim", found)
    drop(before)

    evidence = Evidence(claimed=False)
    evidence.run.read().close()
    evidence.run.claim()
    evidence.run.collect()
    found = evidence.judge()
    check("a connection of the reader before the claim fails it", found == "refused: the first connection is not the claim alone", found)
    drop(evidence.run)

    evidence = Evidence()
    found = evidence.judge()
    check("no collector fails it", found == "refused: the collector did not connect exactly once", found)
    evidence.run.collect()
    with contextlib.closing(evidence.run.write()):
        pass
    found = evidence.judge()
    check("a second connection of the collector fails it, also an empty one", found == "refused: the collector did not connect exactly once", found)
    drop(evidence.run)

    evidence = Evidence()
    evidence.run.collect(pod=str(uuid.uuid4()))
    found = evidence.judge()
    check("a collection of another pod fails it", found == "refused: the collector sent something else", found)
    drop(evidence.run)

    evidence = Evidence()
    evidence.run.collect()
    evidence.ended()
    with contextlib.closing(evidence.run.read()) as reader:
        found = evidence.judge(wait=False)
        check("a connection that is still open fails it", found == "refused: a connection has no end", found)
        rows("SELECT 1", connection=reader)
    check("and passes once it has ended", statements(evidence.judge()) == [("SELECT 1", 1, ("1",), (), ())], evidence.judge())

    drop(evidence.run)
    evidence = Evidence()
    with contextlib.closing(evidence.run.read()) as one_, contextlib.closing(evidence.run.read()) as two:
        for number, connection in enumerate((two, one_, two, one_, one_, two)):
            rows(f"SELECT {number}", connection=connection)
    evidence.run.collect()
    found = evidence.judge()
    check("statements of two connections come in the order of their arrival", [s.text for s in found] == [f"SELECT {n}" for n in range(6)], found)

    # The arguments
    good = {"execution": evidence.run.execution, "file": evidence.file, "mark": "0" * 32, "addresses": [ADDRESS]}
    for what, change in (
        ("another execution", {"execution": "x" * 32}), ("a long execution", {"execution": "0" * 33}), ("a mark with a quote", {"mark": "0" * 31 + "'"}),
        ("a path", {"file": "../" + evidence.file}), ("another file", {"file": "server.key"}), ("no address", {"addresses": []}), ("nine addresses", {"addresses": [ADDRESS] * 9}),
        ("an address that is null", {"addresses": [ADDRESS, None]}), ("a network", {"addresses": ["10.0.0.0/8"]}), ("a network of IPv6", {"addresses": ["2001:db8::/64"]}),
    ):  # fmt: skip
        found = error(lambda: evidence.log(send=False, **(good | change)))
        check(f"run_log refuses {what}", found == "P0001 run_log: the arguments", found)
    refused("an end mark that was not sent", "P0002", lambda: evidence.log(send=False))
    drop(evidence.run)
    absent = Run()
    refused("a reading without the first mark", "P0001 run_log: the beginning is missing", lambda: Evidence.log(
        mock.Mock(run=absent, addresses=[ADDRESS], file=evidence.file)))  # fmt: skip
    drop(absent)
    rows(f"DROP ROLE {stranger}")


def wrong_password(user):
    return f'password authentication failed for user "{user}"'


def no_rule(user, database, encryption="SSL"):
    """What the last line of pg_hba.conf says. The server cuts each name after 63 bytes."""
    return f'pg_hba.conf rejects connection for host "{ADDRESS}", user "{user[:63]}", database "{database[:63]}", {encryption} encryption'


def refuse_login(user, why, database="tre", sslmode="require"):
    """A login that the server refuses for this reason, with names of any form. Never `prefer`, which tries twice and has two answers."""
    try:
        psycopg2.connect(host=HOST, dbname=database, user=user, password="wrong", sslmode=sslmode, connect_timeout=WAIT).close()
    except psycopg2.OperationalError as error:
        said = str(error)
        begins = BY_THE_SERVER.match(said)
        if not begins or said[begins.end():].removesuffix("\n") != why:
            raise safe.Failed("the login was refused for another reason, or did not reach the server", said) from None
        return
    raise safe.Failed("the login was not refused")


def strangers():
    """What somebody else can put into the log does not disturb a run."""
    evidence = Evidence()
    # Names that make the prefix of a refused login look like that of another record.
    execution = evidence.run.execution
    for address in (ADDRESS, "1.1.1.1"):
        for user, database in (
            ("x", f"t client={address} LOG:  connection authorized: user=x database=t"), ("x", f" client={address} LOG:  connection authorized: user=x database="),
            ("x", f"t client={address} LOG:  connection authorized: user=x\n"), (f"x db=t client={address} LOG:  connection authorized: ", "tre"),
            (f"x db=t client={address} LOG:  connection authorized: \n", "tre"), ("x", f"t client={address} LOG:  replication connection authorized: user=x\n"),
            (f"x db=t client={address} FATAL:  \ttime=", "\n\t"), ("x\ntime=2026-01-01", "tre"), (f"tre_r_{execution}", "tre"), (f"tre_w_{execution}\n", "x y"),
            (" db= client= LOG:  all server processes terminated; reinitializing", "\n"), (" db= client= LOG:  database system is ready to accept connections\n", "x"),
            (f"tre_airlock db= client= LOG:  statement: SELECT 'airlock end {execution}", "x"),
        ):  # fmt: skip
            # Only the role that there is gets as far as its password.
            refuse_login(user, wrong_password(user) if (user, database) == (evidence.run.reader, "tre") else no_rule(user, database), database)
            refuse_login(user, no_rule(user, database, "no"), database, sslmode="disable")
    with contextlib.closing(evidence.run.read()) as reader:
        rows("SELECT 'mine'", connection=reader)
    evidence.run.collect()
    found = evidence.judge(addresses=[ADDRESS])
    check("refused logins with names that look like records do not disturb a run", statements(found) == [("SELECT 'mine'", 1, ("'mine'::text",), (), ())], found)
    lines = evidence.log(addresses=[ADDRESS, "1.1.1.1"])
    check("and none of them is returned", len({re.search(r"session=(\S+)", line)[1] for line in lines if line.startswith("time=")}) == 3, lines)
    drop(evidence.run)

    stranger = f"tre_s_{'2' * 24}_{'2' * 8}"
    rows(f"DROP ROLE IF EXISTS {stranger}; CREATE ROLE {stranger} LOGIN PASSWORD '{'x' * 32}' IN ROLE tre_reader")
    evidence = Evidence()
    threads = [threading.Thread(target=lambda: [refuse_login(stranger, wrong_password(stranger)) for _ in range(125)], daemon=True) for _ in range(8)]
    for thread in threads:
        thread.start()
    with contextlib.closing(evidence.run.read()) as reader:
        rows("SELECT 'mine'", connection=reader)
    for thread in threads:
        thread.join(4 * WAIT)

    def logged():
        log = "".join(path.read_text(errors="replace") for path in AUDIT.glob("audit-*.log"))
        return log.count(f"role={stranger} db=tre client={ADDRESS} FATAL:  password authentication failed")

    # Another process of the server writes the file, so the last lines can come after the answers to these logins.
    later(lambda: logged() >= 1000)
    count = logged()
    evidence.run.collect()
    found = evidence.judge()
    check(f"nor do a thousand refused logins from its own address ({count})", count >= 1000 and isinstance(found, list) and len(found) == 1, found)
    drop(evidence.run)
    rows(f"DROP ROLE {stranger}")


def rotate():
    before = one("SELECT pg_current_logfile()")
    # The name of a file is the second in which it was begun.
    time.sleep(1.1)
    rows("SELECT pg_rotate_logfile()")
    assert later(lambda: one("SELECT pg_current_logfile()") != before), "the log was not rotated"


def files():
    """A run whose records are in several files, among large ones of others."""
    foreign = superuser("/var/run/postgresql", "tre")
    evidence = Evidence()
    texts = []
    with contextlib.closing(evidence.run.read()) as reader:
        def send(text):
            texts.append(text)
            rows(text, connection=reader)

        send("SELECT 'before the rotation'")
        rotate()
        path = AUDIT / one("SELECT pg_current_logfile()").rsplit("/", 1)[-1]
        inside, number = False, 0
        while not inside and number < 12:
            # A statement of characters of three bytes across the end of a piece that the function
            # reads. That of the others in front of it is in the log twice, as every query. Its length
            # changes where the characters begin.
            number += 1
            edge = (path.stat().st_size // 4194304 + 1) * 4194304
            rows(f"SELECT length('{'x' * ((edge - path.stat().st_size - 60000) // 2 + number)}')", connection=foreign)
            send(f"SELECT length('{'€' * 40000}'), {number}")
            later(lambda: path.stat().st_size > edge)
            with path.open("rb") as log:
                log.seek(edge)
                inside = log.read(1)[0] & 0xC0 == 0x80
        # One line of 20 MB, and 100 MB in all, half of it in lines of 80 characters.
        rows(f"SELECT length('{'y' * 20000000}')", connection=foreign)
        for _ in range(4):
            rows("SELECT length('" + ("z" * 79 + "\n") * 125000 + "')", connection=foreign)
        send("SELECT 'after the traffic'")
        rotate()
        send("SELECT 'after the second rotation'")
    evidence.run.collect()
    size = sum(path.stat().st_size for path in AUDIT.glob("audit-*.log") if path.name >= evidence.file)
    begun = time.monotonic()
    found = evidence.judge()
    took = time.monotonic() - begun
    check(f"a run is read whole from three files with {size // 1000000} MB of others, in {took:.0f} s", size > 100000000 and took < 30 and isinstance(found, list)
          and [s.text for s in found] == texts, found if isinstance(found, str) else [s.text[:80] for s in found])  # fmt: skip
    check("also where a piece ends inside a character", inside)

    drop(evidence.run)
    foreign.close()


def single_files():
    """The files one by one: gone, cut, not to be read, or no audit files."""
    evidence = Evidence()
    rotate()
    rotate()
    evidence.run.collect()
    check("a run whose records are in three files", isinstance(evidence.judge(), list), evidence.judge())
    names = sorted(path.name for path in AUDIT.glob("audit-*.log"))
    first = AUDIT / evidence.file
    # By its name between the first and the last.
    other = AUDIT / f"{evidence.file}.copy"
    other.write_text("a line without an end")
    check("another file in the directory changes nothing", isinstance(evidence.judge(), list), evidence.judge())
    other.unlink()
    middle = AUDIT / names[-2]
    with middle.open("ab") as log:
        log.write(b"time=2026")
    refused("a file that ends inside a line", "P0001 run_log: a file ends inside a line", evidence.log)
    os.truncate(middle, middle.stat().st_size - len(b"time=2026"))
    check("and is read again when it is whole", isinstance(evidence.judge(), list), evidence.judge())
    away = first.rename(AUDIT / "away")
    refused("a first file that is gone", "P0001 run_log: the first file is gone", evidence.log)
    away.rename(first)
    first.chmod(0)
    refused("a file that cannot be read", "42501", evidence.log)
    first.chmod(0o600)
    shipped = one("SELECT pg_get_functiondef('airlock.run_log'::regproc)")
    assert shipped.count(":= 4294967296;") == 1
    with contextlib.closing(superuser("/var/run/postgresql", "tre")) as foreign:
        rows(f"SELECT length('{'x' * 5000000}')", connection=foreign)
    *earlier, last = [path for path in sorted(AUDIT.glob("audit-*.log")) if path.name >= evidence.file]
    assert later(lambda: last.stat().st_size > 2 * 4194304), "the log did not grow"
    # A thousand bytes behind the first piece of the last file.
    limit = sum(path.stat().st_size for path in earlier) + 4194304 + 1000
    process = pathlib.Path(f"/proc/{AIRLOCK.get_backend_pid()}/io")
    try:
        rows(shipped.replace(":= 4294967296;", f":= {limit};"))
        before = process.read_text()
        refused("more than the limit to read", f"P0001 run_log: no end within {limit} bytes", evidence.log)
        before, after = (int(re.match(r"rchar: (\d+)", text)[1]) for text in (before, process.read_text()))
        # The rest is what the server reads for itself.
        check("and it reads no more than that", limit <= after - before < limit + 1000000, (limit, after - before))
    finally:
        rows(shipped)
    drop(evidence.run)

    evidence = Evidence()
    with contextlib.closing(evidence.run.read()) as reader:
        rows(f"SELECT length('{'x' * 4200000}')", connection=reader)
    refused("a record of the run of more than 4 MiB", "P0001 run_log: more than 4194304 bytes of records", evidence.log)
    drop(evidence.run)
    evidence = Evidence()
    with contextlib.closing(evidence.run.read()) as reader:
        for _ in range(3):
            rows("SELECT length('" + ("x" * 99 + "\n") * 10000 + "')", connection=reader)
    # Each is there twice, once in its plan.
    refused("several of more than that together", "P0001 run_log: more than 4194304 bytes of records", evidence.log)
    drop(evidence.run)


def no_copy():
    """The log does not get the contents of the log."""
    evidence = Evidence()
    marker = "MARKER-" + evidence.run.execution
    with contextlib.closing(evidence.run.read()) as reader:
        rows(f"SELECT '{marker}'", connection=reader)
    evidence.run.collect(name="marker.csv", content=marker)

    def seen():
        return sum(path.read_text(errors="replace").count(marker) for path in AUDIT.glob("audit-*.log"))

    evidence.judge()
    before = seen()
    lines = [evidence.log() for _ in range(10)]
    check("ten readings put no copy of a statement into the log", before >= 2 and seen() == before and marker in "".join(lines[-1]), (before, seen()))
    log = "".join(path.read_text(errors="replace") for path in AUDIT.glob("audit-*.log"))
    check("but each call is there", len(re.findall(rf"role=tre_airlock .*statement: SELECT airlock[.]run_log\('{evidence.run.execution}'", log)) >= 11)
    check("and no plan of what the claim runs inside", log.count('"Query Text": "SELECT airlock.start_run(') > 0 and '"Query Text": "INSERT INTO airlock.claim' not in log)
    drop(evidence.run)


def crash():
    """Last, because every connection ends."""
    evidence = Evidence()
    evidence.run.collect()
    evidence.ended()
    os.kill(one("SELECT pg_backend_pid()", connection=AIRLOCK), signal.SIGKILL)

    def is_gone():
        try:
            rows("SELECT 1")
        except psycopg2.Error:
            return True

    # A new connection before that is ended with a message that libpq itself writes to stderr.
    check("the crash ends every other connection", later(is_gone))

    def back():
        with contextlib.suppress(psycopg2.Error):
            return superuser("/var/run/postgresql", "tre"), controller().connect("tre", "airlock-test")

    connect(*later(back))
    refused("evidence with a crash of the server between the marks", "P0001 run_log: the server started or recovered", evidence.log)
    drop(evidence.run)


# The sweep and the reaper

class Stopped(Exception):
    pass


# Of this module, for a case that replaces it.
time_sleep = time.sleep


def broken(*_):
    raise psycopg2.OperationalError(f"it is down, {OUTPUT}")


def new_reaper(connect=None, timeout="5min"):
    return airlock_runs.Reaper(connect or (lambda: controller().connect("tre", airlock_controller.REAPER)), timeout)


def look(connect=None, timeout="5min"):
    """One look of a new reaper. Returns the seconds that it took."""
    reaper = new_reaper(connect, timeout)
    begun = time.monotonic()
    reaper.look()
    took = time.monotonic() - begun
    if reaper._tre:
        reaper._tre.close()
    return took


def spent_run(rows_too=True):
    """A run whose deadline was 90 minutes ago, closed and with the rows that go with its roles."""
    run = Run(recorded=True)
    if rows_too:
        run.claim()
        run.collect()
    rows(f"ALTER ROLE {run.reader} NOLOGIN; ALTER ROLE {run.writer} NOLOGIN")
    [[moment]] = rows("SELECT (now() - interval '90 min')::text")
    rows(f"ALTER ROLE {run.reader} VALID UNTIL '{moment}'; ALTER ROLE {run.writer} VALID UNTIL '{moment}'")
    return run


def errors(before):
    """What was logged as an error since then."""
    return [line for line in SAID.lines[before:] if line.startswith("ERROR")]


def waiting_for_a_lock(count):
    """So many connections of the controller wait for one in the TRE database."""
    return later(lambda: one("SELECT count(*) FROM pg_stat_activity WHERE usename = 'tre_airlock' AND wait_event_type = 'Lock'") == count, 10)


def three():
    """A run that goes on, one that is over in the records, and one that is not in them."""
    runs = Run(recorded=True), Run(recorded=True), Run()
    for run in runs:
        run.claim()
        run.collect()
    runs[1].ends()
    return runs


def sweeping():
    on, over, unknown = three()
    rows("INSERT INTO airlock.output VALUES ('tre_w_gone', 'x', 'x'), ('tre_w_gone', 'y', 'y')")
    for drain in (True, False):
        with contextlib.closing(controller(drain)) as swept:
            assert swept.run_once(), "another controller is at work"
        what = "a pass while the airlock drains" if drain else "a pass"
        check(f"{what} leaves a run that goes on as it is", on.left() == ("open", "open", "claim collection output"), on.left())
        for run, which in ((over, "that is over"), (unknown, "without a record")):
            check(f"{what} closes the roles of a run {which} and deletes its outputs, not its claim and collection",
                  run.left() == ("closed", "closed", "claim collection"), run.left())  # fmt: skip
        check(f"{what} deletes outputs whose role is gone", rows("SELECT DISTINCT writer_role FROM airlock.output") == [(on.writer,)])
        drop(over, unknown, on)
        on, over, unknown = three()
    with contextlib.suppress(psycopg2.OperationalError):
        airlock_runs.sweep(AIRLOCK, mock.Mock(cursor=broken), KUBERNETES)
    check("without the records the sweep changes nothing", {run.left() for run in (on, over, unknown)} == {("open", "open", "claim collection output")})
    check("and the connection commits each statement again", AIRLOCK.autocommit is True)
    drop(on, over, unknown)

    # It stops between two steps, as when its process is killed.
    on, over, unknown = three()
    answers = iter([{on.execution}])
    with mock.patch.object(airlock_runs, "running_executions", lambda _: next(answers)), contextlib.suppress(StopIteration):
        airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
    check("stopped after the roles, the outputs are there", over.left() == ("closed", "closed", "claim collection output"), over.left())
    airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
    check("and the next sweep deletes them", over.left() == ("closed", "closed", "claim collection"), over.left())
    drop(on, over, unknown)


def a_run_that_starts_meanwhile():
    """The records are read after the roles and the outputs are listed, or this would close or empty a new run."""
    real, started = airlock_runs.running_executions, []

    def reading(records):
        before = real(records)
        run = Run(recorded=True)
        run.collect()
        started.append(run)
        return before

    with mock.patch.object(airlock_runs, "running_executions", reading):
        airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
    found = [run.left() for run in started]
    check("a run that starts during a sweep keeps its roles and outputs", len(found) == 2 and set(found) == {("open", "open", "collection output")}, found)
    drop(*started)


def one_that_is_stuck():
    """A role that somebody else holds, and outputs that cannot be deleted, do not stop the rest."""
    holder = superuser("/var/run/postgresql", "tre")
    holder.autocommit = False
    try:
        for kind, there_is in (("reader", ("open", "closed")), ("writer", ("closed", "open"))):
            on, first, second = three()
            first, second = sorted((first, second), key=lambda run: run.execution)
            rows(f"ALTER ROLE {getattr(first, kind)} CONNECTION LIMIT 1", connection=holder)
            with mock.patch.object(tre_db, "LOCK_SECONDS", 1):
                airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
            check(f"a {kind} that is locked stays open, and the outputs of the run stay", first.left() == (*there_is, "claim collection output"), first.left())
            check("and the runs after it are swept", second.left() == ("closed", "closed", "claim collection"), second.left())
            holder.rollback()
            airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
            check("later it is swept too", first.left() == ("closed", "closed", "claim collection"), first.left())
            check("but not the one that goes on", on.left() == ("open", "open", "claim collection output"), on.left())
            if kind == "reader":
                drop(on, first, second)

        rows("INSERT INTO airlock.output VALUES (%s, 'x', 'x'), (%s, 'x', 'x')", first.writer, second.writer)
        rows("SELECT 1 FROM airlock.output WHERE writer_role = %s FOR UPDATE", first.writer, connection=holder)
        rows("SET statement_timeout = '1s'", connection=AIRLOCK)
        airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
        check("outputs that somebody holds stay, and those after them go", (first.left()[2], second.left()[2]) == ("claim collection output", "claim collection"))
    finally:
        holder.close()
        rows("SET statement_timeout = '30s'", connection=AIRLOCK)
    drop(on, first, second)


def connection_of(run):
    return rows("SELECT state, wait_event FROM pg_stat_activity WHERE usename = %s", run.reader)


def loses_its_lock(who):
    rows("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE pid = %s", who.records.get_backend_pid(), connection=RECORDS)


def connected(pid):
    return one("SELECT count(*) FROM pg_stat_activity WHERE pid = %s", pid) == 1


def late_logins():
    """A disabled role with a connection, as after a login that appears late."""
    run = Run(recorded=True)
    late = run.read()
    there = connection_of(run)
    rows(f"ALTER ROLE {run.reader} NOLOGIN; ALTER ROLE {run.writer} NOLOGIN")
    airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
    check("the sweep ends a connection of a closed role, also while its execution is running", len(there) == 1 and connection_of(run) == [], connection_of(run))
    late.close()
    drop(run)


def reaping():
    on, over, unknown = three()
    late, half = Run(deadline=-MINUTE, recorded=True), Run(recorded=True)
    rows(f"ALTER ROLE {half.reader} NOLOGIN")
    everyone = on, over, unknown, late, half
    before = len(SAID.lines)
    look()
    check("the reaper closes what is past its deadline", late.left() == ("closed", "closed", ""), late.left())
    check("and no other role: which run is over is for the sweep", [run.left() for run in (on, over, unknown)] == [("open", "open", "claim collection output")] * 3 and
          half.left()[:2] == ("closed", "open"), [run.left() for run in everyone])  # fmt: skip
    check("without an error", errors(before) == [], errors(before))
    rows(f"ALTER ROLE {half.reader} LOGIN")
    appears = half.read()
    there = connection_of(half)
    rows(f"ALTER ROLE {half.reader} NOLOGIN")
    look()
    check("it ends a connection of a closed role", len(there) == 1 and connection_of(half) == [], connection_of(half))
    appears.close()

    drop(*everyone)


def a_reaper_that_lost_its_connection():
    """Between two looks, the server ends the connection of the reaper and the deadline of a run passes."""
    on, slept, before = Run(recorded=True), [], len(SAID.lines)
    reaper = new_reaper()

    def sleep(seconds):
        slept.append(seconds)
        if len(slept) == 2:
            raise Stopped
        rows("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE pid = %s", reaper._tre.get_backend_pid())
        [[moment]] = rows("SELECT (now() - interval '1 s')::text")
        rows(f"ALTER ROLE {on.reader} VALID UNTIL '{moment}'")

    with contextlib.closing(on.read()), mock.patch.object(airlock_runs.time, "sleep", side_effect=lambda seconds: sleep(seconds) if seconds > 1 else time_sleep(seconds)):
        with contextlib.suppress(Stopped):
            reaper.run_forever()
        check("the next look, on a new connection, closes it", len(slept) == 2 and on.left()[:2] == ("closed", "open") and connection_of(on) == [], (slept, on.left()))
    said = SAID.lines[before:]
    text, _, name = said[0].rpartition(" ")
    lost = getattr(psycopg2, name, None) or getattr(psycopg2.errors, name)
    check("and says so", text == "WARNING the reaper lost its connection, looking again:" and issubclass(lost, (psycopg2.InterfaceError, psycopg2.OperationalError))
          and errors(before) == [], said)  # fmt: skip

    # The database is down: one attempt to connect, and no more in this look.
    rows("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE pid = %s", reaper._tre.get_backend_pid())
    asked, before = [], len(SAID.lines)
    reaper._connect = lambda: asked.append(1) or broken()
    reaper.look()
    check("without the database, the look ends after one attempt", len(asked) == 1 and errors(before) == ["ERROR look of the reaper ended, trying again: OperationalError"], (asked, errors(before)))
    reaper.look()
    check("and so does the next one", len(asked) == 2, asked)
    # A connection that dies again and again.
    ended, before = [], len(SAID.lines)
    reaper._connect = lambda: controller().connect("tre", airlock_controller.REAPER)
    with mock.patch.object(airlock_runs, "open_roles", lambda cursor: ended.append(cursor.connection.close()) or broken()):
        reaper.look()
    check("a look that loses two connections ends", len(ended) == 2 and len(errors(before)) == 1, (ended, errors(before)))
    drop(on)


def the_cadence():
    """Each look begins 30 seconds after the one before began. After one that took longer, the next begins at once."""
    clock, begun = [100.0], []
    reaper = new_reaper()

    def look_that_takes():
        begun.append(clock[0])
        clock[0] += [0.5, 12, 29.9, 47, 1][len(begun) - 1]

    def sleep(seconds):
        if len(begun) == 5:
            raise Stopped
        clock[0] += seconds

    # By the clock, and not by what is asked of sleep.
    with mock.patch.object(reaper, "look", look_that_takes), mock.patch.object(airlock_runs.time, "monotonic", lambda: clock[0]), \
            mock.patch.object(airlock_runs.time, "sleep", sleep), contextlib.suppress(Stopped):  # fmt: skip
        reaper.run_forever()
    apart = [later - earlier for earlier, later in zip(begun, begun[1:])]
    check("a long look does not push the next one out", len(apart) == 4 and all(abs(found - due) < 1e-6 for found, due in zip(apart, [30, 30, 30, 47])), apart)


def two_reapers():
    """Two controllers look at the same time, at the same roles. There is one outcome and no error."""
    def both(waits_for=None, end=None):
        reapers = [new_reaper(), new_reaper()]
        barrier = threading.Barrier(2, timeout=WAIT)

        def body(reaper):
            reaper._tre = reaper._connect()
            reaper._tre.autocommit = False
            barrier.wait()
            reaper.look()

        threads = [threading.Thread(target=body, args=(reaper,), daemon=True) for reaper in reapers]
        for thread in threads:
            thread.start()
        met = waiting_for_a_lock(waits_for) if waits_for else True
        if end:
            end()
        for thread in threads:
            thread.join(WAIT)
        ended = not any(thread.is_alive() for thread in threads)
        for reaper in reapers:
            if ended and reaper._tre:
                reaper._tre.close()
        return met and ended

    # Outputs are for the sweep.
    closed, dropped, untouched = ("closed", "closed", ""), ("gone", "gone", "output"), ("open", "open", "collection output")
    before = len(SAID.lines)
    for _ in range(5):
        late, spent = [Run(deadline=-MINUTE) for _ in range(3)], [spent_run(rows_too=number > 0) for number in range(3)]
        on = Run(recorded=True)
        on.collect()
        ended = both()
        found = [run.left() for run in (*late, *spent, on)]
        check("two reapers at once close and drop everything that is due, and nothing else",
              ended and found == [closed] * 3 + [("gone", "gone", ""), dropped, dropped, untouched], (ended, found))  # fmt: skip
        drop(*late, *spent, on)
    check("and neither has an error", errors(before) == [], errors(before))

    # The two meet for certain: somebody holds the role, then the row, until both of them wait for it.
    holder = superuser("/var/run/postgresql", "tre")
    holder.autocommit = False
    try:
        for what, make, hold, after in (
            ("a role to close", lambda: Run(deadline=-MINUTE), lambda run: f"ALTER ROLE {run.reader} CONNECTION LIMIT 1", closed),
            ("a role to drop", spent_run, lambda run: f"SELECT 1 FROM airlock.claim WHERE reader_role = '{run.reader}' FOR UPDATE", dropped),
        ):  # fmt: skip
            run, before = make(), len(SAID.lines)
            rows(hold(run), connection=holder)
            met = both(2, holder.rollback)
            check(f"two that wait for the same lock on {what} both go on", met and run.left() == after, (met, run.left()))
            check("without an error", errors(before) == [], errors(before))
            drop(run)

        # Postgres refuses the second of two changes that waited for each other: "tuple concurrently updated".
        def disable(role, results):
            with contextlib.closing(controller().connect("tre")) as connection, airlock_runs.transactions(connection), connection.cursor() as cursor:
                try:
                    results.append(tre_db.disable_role(cursor, role))
                except Exception as problem:
                    results.append(f"{type(problem).__name__}: {problem}")

        found = []
        for _ in range(5):
            run, results = Run(), []
            rows(f"ALTER ROLE {run.reader} CONNECTION LIMIT 1", connection=holder)
            threads = [threading.Thread(target=disable, args=(run.reader, results), daemon=True) for _ in range(2)]
            for thread in threads:
                thread.start()
            met = waiting_for_a_lock(2)
            holder.rollback()
            for thread in threads:
                thread.join(WAIT)
            found.append((met, results, run.left()[0]))
            drop(run)
        check("two that disable a role at once both succeed", found == [(True, [None, None], "closed")] * 5, found)
    finally:
        holder.close()


def one_role_that_waits():
    """A role that somebody else holds costs the reaper a few seconds, not the time of the ones after it."""
    holder = superuser("/var/run/postgresql", "tre")
    holder.autocommit = False
    try:
        for what, make, hold, done in (
            ("closed", lambda: Run(deadline=-MINUTE), lambda run: f"ALTER ROLE {run.reader} CONNECTION LIMIT 1", "closed"),
            ("dropped", spent_run, lambda run: f"SELECT 1 FROM airlock.claim WHERE reader_role = '{run.reader}' FOR UPDATE", "gone"),
        ):  # fmt: skip
            first, second = sorted((make(), make()), key=lambda run: run.execution)
            was = first.left()[0]
            rows(hold(first), connection=holder)
            reaper, before = new_reaper(), len(SAID.lines)
            begun = time.monotonic()
            reaper.look()
            took = time.monotonic() - begun
            check(f"in the look in which one role cannot be {what}, the ones after it are", (first.left()[0], *second.left()[:2]) == (was, done, done), (first.left(), second.left()))
            check(f"and the look took {took:.0f} s", took < 12, took)
            check("the log says which one waits", len(errors(before)) == 1 and first.reader in errors(before)[0], errors(before))
            holder.rollback()
            reaper.look()
            check("the next look has it too", first.left()[:2] == (done, done), first.left())
            reaper._tre.close()
            drop(first, second)

        # A lock that goes just before the 3 seconds are over. The half second for late logins comes on top.
        first, second = sorted((Run(deadline=-MINUTE), Run(deadline=-MINUTE)), key=lambda run: run.execution)
        rows(f"ALTER ROLE {first.reader} CONNECTION LIMIT 1", connection=holder)
        real, closings, before = tre_db.disable_role, [], len(SAID.lines)

        def disable(cursor, role, *others):
            if role == first.reader:
                threading.Timer(2.8, holder.rollback).start()
            begun = time.monotonic()
            real(cursor, role, *others)
            closings.append((role, time.monotonic() - begun))

        with mock.patch.object(airlock_runs, "disable_role", disable):
            look()
        check("a role whose lock goes after 2.8 s is closed in that look, and so are the ones after it",
              (first.left()[:2], second.left()[:2]) == (("closed", "closed"),) * 2 and errors(before) == [], (first.left(), second.left(), errors(before)))  # fmt: skip
        check(f"the half second for late logins came on top: {closings[0][1]:.1f} s", closings[0][0] == first.reader and 3.3 <= closings[0][1] < 4.5, closings)
        drop(first, second)

        # One lock after the other, each for less than the time of a role: first the claim, then the role itself.
        run, other, before = spent_run(), superuser("/var/run/postgresql", "tre"), len(SAID.lines)
        rows(f"SELECT 1 FROM airlock.claim WHERE reader_role = '{run.reader}' FOR UPDATE", connection=holder)
        with contextlib.closing(other):
            other.autocommit = False
            rows(f"ALTER ROLE {run.reader} CONNECTION LIMIT 1", connection=other)
            took = []
            looking = threading.Thread(target=lambda: took.append(look()), daemon=True)
            looking.start()
            met = waiting_for_a_lock(1)
            time.sleep(2)
            holder.rollback()
            looking.join(WAIT)
            check(f"two locks of one role do not add up, and the look took {(took or [0])[0]:.1f} s", met and bool(took) and 2.5 < took[0] < 4, (met, took))
            check("it is left as it was", run.left() == ("closed", "gone", "claim output"), run.left())
            check("with one line in the log", errors(before) == [f"ERROR run role not dropped: role={run.reader}, trying again: QueryCanceled"], errors(before))
        look()
        check("and the next look drops it", run.left()[:2] == ("gone", "gone"), run.left())
        drop(run)
    finally:
        holder.close()


def dropping():
    young, old, stuck, unclosed = (Run(recorded=True) for _ in range(4))
    for run in (young, old, stuck, unclosed):
        run.claim()
        run.collect()
        run.ends()
    airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
    for run, age in ((young, "59 min"), (old, "61 min"), (stuck, "61 min"), (unclosed, "61 min")):
        for role in (run.reader, run.writer):
            [[moment]] = rows("SELECT (now() - %s::interval)::text", age)
            rows(f"ALTER ROLE {role} {'LOGIN' if run is unclosed else ''} VALID UNTIL '{moment}'")
    # A role may have set default privileges in a version that let it.
    rows(f"ALTER DEFAULT PRIVILEGES FOR ROLE {old.reader} GRANT SELECT ON TABLES TO PUBLIC")
    real = airlock_runs.drop_role

    def drop_role(cursor, role, *others):
        real(cursor, role, *others)
        if role in (stuck.reader, stuck.writer):
            raise RuntimeError("the last step failed")

    with mock.patch.object(airlock_runs, "drop_role", drop_role), airlock_runs.transactions(AIRLOCK), AIRLOCK.cursor() as cursor:
        airlock_runs.drop_roles(cursor)
    check("61 minutes after the deadline both roles are dropped, with claim and collection", old.left() == ("gone", "gone", ""), old.left())
    check("not after 59 minutes", young.left() == ("closed", "closed", "claim collection"), young.left())
    check("a drop that fails takes no row away", stuck.left() == ("closed", "closed", "claim collection"), stuck.left())
    check("a role that is open is not dropped", unclosed.left() == ("open", "open", "claim collection"), unclosed.left())
    look()
    check("the reaper does the same", (stuck.left(), young.left()) == (("gone", "gone", ""), ("closed", "closed", "claim collection")), (stuck.left(), young.left()))
    drop(young, unclosed)


def while_the_records_block():
    """The records take connections and answer no question about the runs. The sweep waits, the reaper does not."""
    late, busy, over = Run(deadline=-MINUTE, recorded=True), Run(recorded=True), Run(recorded=True)
    over.collect()
    over.ends()
    results, swept = [], []
    statement = busy.read(options="-c statement_timeout=0")
    sleeping = threading.Thread(target=lambda: results.append(error(lambda: rows("SELECT pg_sleep(60)", connection=statement))), daemon=True)
    sleeping.start()
    holder, main = superuser("/run/records", "airlock"), controller()
    connections = main.connect("tre"), main.connect("records")
    holder.autocommit = False

    def sweep():
        try:
            airlock_runs.sweep(*connections, KUBERNETES)
            swept.append("it ended")
        except Exception as problem:
            swept.append(f"{type(problem).__name__}: {problem}")

    main_loop = threading.Thread(target=sweep, daemon=True)
    try:
        rows("LOCK TABLE airlock.execution IN ACCESS EXCLUSIVE MODE", connection=holder)
        main_loop.start()
        blocked = later(lambda: one("SELECT count(*) FROM pg_stat_activity WHERE usename = 'airlock_controller' AND wait_event_type = 'Lock'", connection=RECORDS) == 1)
        old = later(lambda: one("SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep' AND now() - query_start > '1100 ms'") == 1)
        took = look(timeout="1s")
        sleeping.join(WAIT)
        check(f"a look does not wait for the records, and took {took:.1f} s", blocked and old and main_loop.is_alive() and took < 5, (blocked, old, main_loop.is_alive(), took))
        check("it closed what is past its deadline", late.left()[:2] == ("closed", "closed"), late.left())
        check("it cancelled a statement past the limit", (results or [""])[0].startswith("57014"), results)
        check("and left what only the records can tell", (busy.left()[:2], over.left()) == (("open", "open"), ("open", "open", "collection output")), (busy.left(), over.left()))
    finally:
        holder.close()
        main_loop.join(2 * WAIT)
    check("the sweep goes on when the records answer", swept == ["it ended"], swept)
    check("and takes the roles and the outputs of the run that is over", over.left() == ("closed", "closed", "collection"), over.left())
    check("not those of the one that goes on", busy.left()[:2] == ("open", "open"), busy.left())
    for connection in (statement, *connections):
        connection.close()
    drop(late, busy, over)


def overdue():
    """Runs past the statement limit beside a session, once for the reaper and once for the hub."""
    session = f"tre_s_{'3' * 24}_{'3' * 8}"
    rows(f"DROP ROLE IF EXISTS {session}; CREATE ROLE {session} LOGIN PASSWORD '{'x' * 32}' IN ROLE tre_reader")

    def busy(connection, results, name):
        def body():
            results[name] = error(lambda: rows("SELECT pg_sleep(60)", connection=connection)) or "it ended by itself"

        thread = threading.Thread(target=body, daemon=True)
        thread.start()
        return thread

    def the_hubs():
        """The checks as the hub's broker has them, with a limit of a second."""
        return tre_db.SessionBroker("", 0, "", None, LIMITS | {"statementTimeout": "1s"}, 60)._overdue

    def hub(check):
        with contextlib.closing(login("tre_broker", os.environ["TRE_BROKER_PASSWORD"], autocommit=False)) as broker, broker.cursor() as cursor:
            ended = check(cursor)
            broker.commit()
            return ended

    for who in ("reaper", "hub"):
        run, results = Run(recorded=True), {}
        options = {"options": "-c statement_timeout=0"}
        connections = {"reader": run.read(**options), "writer": run.write(**options), "session": login(session, "x" * 32, **options)}
        idle, fresh = run.read(autocommit=False), run.read()
        rows("SELECT 1", connection=idle)
        pids = {name: connection.get_backend_pid() for name, connection in (*connections.items(), ("idle", idle), ("fresh", fresh))}
        threads = {name: busy(connection, results, name) for name, connection in connections.items()}
        all_busy = later(lambda: one("SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep' AND now() - query_start > '1100 ms'") == 3)
        look(timeout="1s") if who == "reaper" else hub(the_hubs().cancel)
        for role in ("reader", "writer"):
            threads[role].join(WAIT)
            check(f"the {who} cancels a statement of a {role} that is past the limit", all_busy and results.get(role, "").startswith("57014"), results)
        check(f"the {who} ends a transaction of a run that is open for longer", later(lambda: not connected(pids["idle"]), 5))
        check(f"the {who} leaves a connection that does nothing", connected(pids["fresh"]))
        if who == "hub":
            threads["session"].join(WAIT)
            check("the hub cancels that of the session beside it", results.get("session", "").startswith("57014"), results)
        else:
            check("the reaper leaves that of the session beside it to the hub", "session" not in results and threads["session"].is_alive(), results)
        for pid in pids.values():
            rows("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE pid = %s", pid)
        threads["session"].join(WAIT)

        for role, log_in in (("reader", run.read), ("writer", run.write)):
            with contextlib.closing(log_in(autocommit=False)) as holder:
                rows("SET work_mem = '64kB'; DECLARE c CURSOR WITH HOLD FOR SELECT repeat('x', 100) FROM generate_series(1, 100000)", connection=holder)
                holder.commit()
                time.sleep(3)
                look(timeout="1s") if who == "reaper" else hub(the_hubs().end_cursors)
                check(f"the {who} ends a connection of a {role} that keeps the file of a cursor", later(lambda: not connected(holder.get_backend_pid()), 5))
        drop(run)

    # The queue of NOTIFY is held back by a listener in a transaction. The hub frees it, and the reaper does not look.
    run = Run(recorded=True)
    for role, log_in in (("reader", run.read), ("writer", run.write)):
        with contextlib.closing(log_in(autocommit=False)) as listener:
            rows("LISTEN x", connection=listener)
            listener.commit()
            rows("SELECT 1", connection=listener)
            for number in range(4):
                rows("SELECT pg_notify('x', %s)", str(number) + "y" * 7000)
            checks, pid = the_hubs(), listener.get_backend_pid()
            with mock.patch.object(tre_db, "QUEUE_HELD", 0):
                first = hub(checks.release_queue)
                time.sleep(1.2)
                with mock.patch.object(tre_db.Overdue, "release_queue", side_effect=AssertionError) as asked:
                    look()
                check("the reaper leaves the queue of NOTIFY to the hub", not asked.called and connected(pid))
                second = hub(checks.release_queue)
            check(f"the hub ends a {role} that holds the queue of NOTIFY back", (first, second) == ([], [(getattr(run, role), pid, "queue")]), (first, second))
    drop(run)
    rows(f"DROP ROLE {session}")


def a_pass_that_ends(of):
    """One pass of the main loop that ends with an error, which gives the lock back."""
    with mock.patch.object(airlock_controller, "sweep", broken), mock.patch.object(airlock_controller.time, "sleep", side_effect=Stopped), contextlib.suppress(Stopped):
        of.run_forever()


def one_controller():
    """Only the controller that holds the lock sweeps. Without it, the deadlines still hold."""
    first, second = controller(), controller()
    check("a controller takes the lock", first.run_once())
    on, over, unknown = three()
    late = Run(deadline=-MINUTE, recorded=True)
    before = [run.left() for run in (on, over, unknown, late)]
    check("one without the lock does not work", second.run_once() is False)
    found = [run.left() for run in (on, over, unknown, late)]
    check("and sweeps nothing", found == before, found)
    look(lambda: second.connect("tre", airlock_controller.REAPER))
    found = [run.left()[:2] for run in (on, over, unknown, late)]
    check("its reaper closes what is past its deadline and nothing else", found == [("open", "open")] * 3 + [("closed", "closed")], found)
    a_pass_that_ends(first)
    check("a pass that ends with an error gives the lock back", first.records is None and second.run_once())
    found = [run.left() for run in (on, over, unknown)]
    check("and the next controller sweeps", found == [("open", "open", "claim collection output"), *[("closed", "closed", "claim collection")] * 2], found)
    check("then the first one waits", first.run_once() is False)
    second.close()
    drop(on, over, unknown, late)


def a_handoff_during_a_sweep():
    """The lock goes after an answer of the records. The former holder may go on until the next one begins, and there is one outcome."""
    real_running, real_close = airlock_runs.running_executions, airlock_runs.close_role

    def hand_over(first, second):
        rows("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE pid = %s", first.records.get_backend_pid(), connection=RECORDS)
        with mock.patch.object(airlock_runs, "running_executions", real_running), mock.patch.object(airlock_runs, "close_role", real_close):
            return second.run_once()

    for where in ("before the first role is closed", "between two roles", "before the outputs are deleted"):
        on, *over = three()
        over = sorted(over, key=lambda run: run.execution)
        first, second = controller(), controller()
        started, took_over, answers, closing = [], [], [], []

        def take_over():
            took_over.append(hand_over(first, second))  # noqa: B023
            # A run of the next holder, which the former one knows nothing of.
            started.append(Run(recorded=True))  # noqa: B023
            started[0].collect()  # noqa: B023

        def running(records):
            answers.append(real_running(records))  # noqa: B023
            if (where, len(answers)) in (("before the first role is closed", 1), ("before the outputs are deleted", 2)):  # noqa: B023
                take_over()  # noqa: B023
            return answers[-1]  # noqa: B023

        def close(cursor, role, *others):
            closing.append(role)  # noqa: B023
            if where == "between two roles" and len(closing) == 2:  # noqa: B023
                take_over()  # noqa: B023
            real_close(cursor, role, *others)

        before = len(SAID.lines)
        with mock.patch.object(airlock_runs, "running_executions", running), mock.patch.object(airlock_runs, "close_role", close), contextlib.suppress(psycopg2.Error):
            first.run_once()
        check(f"the lock changes hands {where}", took_over == [True], took_over)
        found = [run.left() for run in over]
        check("what was over is gone, once", found == [("closed", "closed", "claim collection")] * 2, found)
        found = [on.left(), *(run.left() for run in started)]
        check("what goes on and what the next holder started is as it was", found == [("open", "open", "claim collection output"), ("open", "open", "collection output")], found)
        check("without an error for a role or its outputs", errors(before) == [], errors(before))
        first.close()
        check("the former holder is then without the lock", first.run_once() is False)
        check("and the next pass changes nothing", second.run_once() and [run.left() for run in (on, *started, *over)] == [*found, *[("closed", "closed", "claim collection")] * 2])
        second.close()
        drop(on, *over, *started)


def a_handoff_before_intake():
    """The lock goes after the sweep has read for the last time. The former holder takes nothing in, drops nothing and resets nothing."""
    zoe = f"{tre_db.role_prefix('zoe')}_{'0' * 8}"
    users = SETTINGS["allowedUsers"] + ["zoe"]
    real_running, real_proof = airlock_runs.running_executions, airlock_controller.Controller.prove_lock

    def there_is_left():
        """Submissions, and whether the budget, which is due, was set back."""
        return one("SELECT count(*) FROM airlock.submission"), one("SELECT last_value FROM airlock.budget_reset_at")

    for submits in (True, False):
        what = "with a submission of a person that only the next one knows" if submits else "without a submission"

        def arrives():
            if submits:  # noqa: B023
                rows("INSERT INTO airlock.submission (session_role, entrypoint, purpose, code) VALUES (%s, 'psql', 'Counts by year for the report', 'SELECT 1')", zoe)

        # Somebody has the lock, and does nothing in the TRE database yet.
        rows("SELECT setval('airlock.budget_reset_at', 0)")
        first, answers = controller(), []
        with contextlib.closing(controller().connect("records")) as holder:
            def running(records):
                answers.append(real_running(records))  # noqa: B023
                if len(answers) == 2:  # noqa: B023
                    loses_its_lock(first)  # noqa: B023
                    answers.append(one("SELECT pg_try_advisory_lock(%s)", airlock_controller.CONTROLLER_LOCK, connection=holder))  # noqa: B023
                    arrives()  # noqa: B023
                    return answers[1]  # noqa: B023
                return answers[-1]  # noqa: B023

            with mock.patch.object(airlock_runs, "running_executions", running):
                ended = error(first.run_once)
            found = there_is_left()
            check(f"a pass that loses the lock after the sweep, {what}, ends there", answers[2:] == [True] and ended is not None and found == (int(submits), 0), (answers, ended, found))
            first.close()
        rows("TRUNCATE airlock.submission")

        # The lock goes just after it was proved, and the next controller begins its work.
        first, second, calls, proofs = controller(), controller(drain=True, allowedUsers=users), [], []
        arrives()

        def proof(records):
            real_proof(records)
            calls.append(1)  # noqa: B023
            # The first one was before the sweep, when it looked for a former holder.
            if len(calls) == 2:  # noqa: B023
                loses_its_lock(first)  # noqa: B023
                proofs.append(second.run_once())  # noqa: B023

        with mock.patch.object(airlock_controller.Controller, "prove_lock", staticmethod(proof)):
            ended = error(first.run_once)
        found = there_is_left()
        check(f"one that loses it after the proof, {what}, cannot write any more", proofs == [True] and ended is not None and found == (int(submits), 0), (proofs, ended, found))
        first.close()
        second.drain = False
        before = one("SELECT count(*) FROM airlock.export WHERE requester = 'zoe'", connection=RECORDS)
        second.run_once()
        taken = one("SELECT count(*) FROM airlock.export WHERE requester = 'zoe'", connection=RECORDS) - before
        waiting, reset_at = there_is_left()
        check("and the next one takes in what is there and sets the budget back", (taken, waiting) == (int(submits), 0) and reset_at > 0, (taken, waiting, reset_at))
        second.close()


def a_former_holder_that_connects_late():
    """It loses the lock before it has a connection to the TRE database. It must not end the one of the next holder."""
    first, second, began, before = controller(), controller(), [], len(SAID.lines)
    real_connect = first.connect

    def connect(name, *others):
        if name == "tre":
            loses_its_lock(first)
            began.extend((second.run_once(), second.tre.get_backend_pid()))
        return real_connect(name, *others)

    first.connect = connect
    ended = error(first.run_once)
    check("a former holder that connects only after the next one began ends there", began[:1] == [True] and ended is not None, (began, ended))
    check("and ends no connection", connected(began[1]) and not any("former controller" in line for line in SAID.lines[before:]), SAID.lines[before:])
    first.close()
    check("the next holder goes on with the one that it had", second.run_once() and second.tre.get_backend_pid() == began[1])
    second.close()

    # The next one connects just after the proof of the former one, and has not looked for others yet.
    first, second, late, before = controller(), controller(), [], len(SAID.lines)
    real_proof = airlock_controller.Controller.prove_lock

    def proof(records):
        real_proof(records)
        loses_its_lock(first)
        late.append(second.connect("tre"))

    first.prove_lock = proof
    with mock.patch.object(airlock_controller, "sweep") as swept:
        try:
            first.run_once()
            ended = "it went on"
        except RuntimeError as problem:
            ended = str(problem)
    check("one that connects after the proof is not ended, and the pass ends", len(late) == 1 and connected(late[0].get_backend_pid()) and not swept.called
          and ended == "the connection of a former controller is still there" and not any("former controller" in line for line in SAID.lines[before:]), (ended, SAID.lines[before:]))  # fmt: skip
    first.close()
    late[0].close()


def a_read_that_hangs():
    """A read of the reaper ends after 5 seconds, and the rest of the look is done."""
    spent, before = spent_run(), len(SAID.lines)

    def hangs(cursor):
        cursor.execute("SELECT pg_sleep(20)")

    with mock.patch.object(airlock_runs, "open_roles", hangs):
        took = look()
    check(f"a read of the reaper that hangs ends: the look took {took:.1f} s", 5 <= took < 10 and errors(before) == ["ERROR run roles not closed, trying again: QueryCanceled"], (took, errors(before)))
    check("and the look goes on", spent.left()[:2] == ("gone", "gone"), spent.left())
    drop(spent)


def the_former_connection():
    """The next holder ends the main loop's connection of the former one, and nothing else."""
    first, second = controller(), controller()
    first.run_once()
    reaper = new_reaper(lambda: first.connect("tre", airlock_controller.REAPER))
    reaper.look()
    main, reaping = first.tre.get_backend_pid(), reaper._tre.get_backend_pid()
    loses_its_lock(first)
    said = lambda: [line for line in SAID.lines[before:] if "former controller" in line]  # noqa: E731
    before = len(SAID.lines)
    # A server process that does not end, as in a write to a disk that hangs.
    os.kill(main, signal.SIGSTOP)
    try:
        with mock.patch.object(airlock_controller, "FORMER_SECONDS", 1), mock.patch.object(airlock_controller, "sweep") as swept:
            try:
                second.run_once()
                ended = "it went on"
            except RuntimeError as problem:
                ended = str(problem)
        check("as long as it is there, the next one does not begin", ended == "the connection of a former controller is still there" and not swept.called, ended)
        check("the log says that it is still there", said() == [f"WARNING connection of a former controller is still there: pid={main}"], said())
    finally:
        os.kill(main, signal.SIGCONT)
    second.close()
    check("then it does", later(lambda: not connected(main), 5) and second.run_once())
    check("and the reaper of the former one keeps its connection", connected(reaping) and connected(second.tre.get_backend_pid()))
    pid = second.tre.get_backend_pid()
    check("a further pass ends nothing", second.run_once() and connected(pid))
    loses_its_lock(second)
    third, before = controller(), len(SAID.lines)
    check("the log says which connection has ended", third.run_once() and said() == [f"WARNING connection of a former controller ended: pid={pid}"] and not connected(pid), said())
    third.close()
    second.close()
    first.close()
    reaper._tre.close()


def failures_say_no_more():
    """Each step of a look and of a sweep can fail, the others go on, and the log has names and types of errors only."""
    for step, line in (("open_roles", "run roles not closed: OperationalError"), ("drop_roles", "run roles not dropped: OperationalError"),
                       ("cancel", "a check of the reaper failed: OperationalError"), ("end_cursors", "a check of the reaper failed: OperationalError")):  # fmt: skip
        late, spent = Run(deadline=-MINUTE, recorded=True), Run(deadline=-90 * MINUTE)
        rows(f"ALTER ROLE {spent.reader} NOLOGIN; ALTER ROLE {spent.writer} NOLOGIN")
        before = len(SAID.lines)
        with mock.patch.object(airlock_runs if hasattr(airlock_runs, step) else tre_db.Overdue, step, broken):
            look()
        done = late.left()[0], spent.left()[0]
        check(f"a look whose step {step} fails does the others", done == ("open" if step == "open_roles" else "closed", "closed" if step == "drop_roles" else "gone"), done)
        check("and says so", any(line in said.replace(", trying again", "") for said in SAID.lines[before:]), SAID.lines[before:])
        drop(late, spent)
    on, over, unknown = three()
    before = len(SAID.lines)
    look(broken)
    rows(f"ALTER ROLE {unknown.reader} NOLOGIN VALID UNTIL '2020-01-01'")
    late = Run(deadline=-MINUTE)
    with mock.patch.object(airlock_runs, "disable_role", broken), mock.patch.object(airlock_runs, "drop_role", broken):
        look()
        airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
    # A row whose text is in the error of the delete.
    rows("CREATE FUNCTION airlock.refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'not this one: %', convert_from(OLD.content, 'UTF8'); END $$;"
         " CREATE TRIGGER refuse BEFORE DELETE ON airlock.output FOR EACH ROW EXECUTE FUNCTION airlock.refuse()")  # fmt: skip
    try:
        airlock_runs.sweep(AIRLOCK, RECORDS, KUBERNETES)
    finally:
        rows("DROP TRIGGER refuse ON airlock.output; DROP FUNCTION airlock.refuse()")
    said = SAID.lines[before:]
    for line in ("ERROR look of the reaper ended, trying again: OperationalError", f"ERROR run role not closed: role={late.reader} reason=expired, trying again: OperationalError",
                 f"ERROR run role not closed: role={over.writer} reason=not running, trying again: OperationalError",
                 f"ERROR run role not dropped: role={unknown.reader}, trying again: OperationalError", f"ERROR outputs not removed: role={over.writer}, trying again: RaiseException"):  # fmt: skip
        check(f"the log has: {re.sub('[0-9a-f]{32}', '...', line)}", line in said, said)
    drop(on, over, unknown, late)
    text = "\n".join(SAID.lines)
    found = [word for word in (OUTPUT, "it is down", "not this one", "SELECT", "DELETE", "ALTER", "canceling", "permission denied", "connection to server", "locked by", "Traceback") if word in text]
    check(f"no output, SQL or text of an error is in the {len(SAID.lines)} lines that these cases logged", not found and len(SAID.lines) > 5, found)


def no_password_is_told():
    """After all others, in what the code of the controller logged in this process."""
    text = "\n".join(SAID.lines)
    known = sum(password in text for password in PASSWORDS | LOGINS)
    check(f"none of {len(PASSWORDS)} passwords of runs and {len(LOGINS)} logins is in the {len(SAID.lines)} lines that these cases logged",
          not known and len(PASSWORDS) > 5 and len(LOGINS) == 3 and len(SAID.lines) > 5, (known, len(PASSWORDS), len(LOGINS), len(SAID.lines)))  # fmt: skip


def the_real_one():
    """Against the controller of the chart, which runs beside this."""
    on, over = Run(recorded=True), Run(recorded=True)
    for run in (on, over):
        run.claim()
    over.collect()
    # Outputs without a collection, which no run has: that one would be over.
    rows("INSERT INTO airlock.output VALUES (%s, 'x', 'x')", on.writer)
    over.ends()
    # The controller may close this one at once.
    unknown = Run()
    rows("INSERT INTO airlock.output VALUES (%s, 'x', 'x')", unknown.writer)
    done = later(lambda: (over.left(), unknown.left()) == (("closed", "closed", "claim collection"), ("closed", "closed", "")))
    check("the controller sweeps a run that is over and one without a record", done, (over.left(), unknown.left()))
    check("and leaves the one that goes on", on.left() == ("open", "open", "claim output"), on.left())
    holder = superuser("/var/run/postgresql", "tre")
    holder.autocommit = False
    try:
        # The main loop waits for this. The reaper does not.
        rows("LOCK TABLE airlock.submission, airlock.output IN ACCESS EXCLUSIVE MODE", connection=holder)
        waits = later(lambda: one("SELECT count(*) FROM pg_stat_activity WHERE usename = 'tre_airlock' AND wait_event_type = 'Lock'") == 1)
        rows(f"ALTER ROLE {on.reader} VALID UNTIL '2020-01-01'; ALTER ROLE {on.writer} VALID UNTIL '2020-01-01'")
        gone = later(lambda: rows("SELECT 1 FROM pg_roles WHERE rolname IN (%s, %s)", on.reader, on.writer) == [], 15)
        still = one("SELECT count(*) FROM pg_stat_activity WHERE usename = 'tre_airlock' AND wait_event_type = 'Lock'") == 1
        check("while the main loop waits, the reaper closes and drops a run that is long past its deadline", waits and gone and still, (waits, gone, still))
        holder.close()
        # Nor does it wait for the records, while they answer no question about the runs.
        late, holder = Run(deadline=MINUTE, recorded=True), superuser("/run/records", "airlock")
        holder.autocommit = False
        rows("LOCK TABLE airlock.execution IN ACCESS EXCLUSIVE MODE", connection=holder)
        waits = later(lambda: one("SELECT count(*) FROM pg_stat_activity WHERE usename = 'airlock_controller' AND wait_event_type = 'Lock'", connection=RECORDS) >= 1)
        rows(f"ALTER ROLE {late.reader} VALID UNTIL '2020-01-01'; ALTER ROLE {late.writer} VALID UNTIL '2020-01-01'")
        gone = later(lambda: rows("SELECT 1 FROM pg_roles WHERE rolname IN (%s, %s)", late.reader, late.writer) == [], 20)
        check("the same while the main loop waits for the records", waits and gone, (waits, gone))
    finally:
        holder.close()
    drop(on, over, unknown, late)


PARTS = {
    "roles": (roles, claims, second_launcher, sweeping, a_run_that_starts_meanwhile, one_that_is_stuck, late_logins, reaping, a_reaper_that_lost_its_connection, the_cadence, dropping,
              two_reapers, one_role_that_waits, no_password_is_told),
    "controllers": (while_the_records_block, overdue, one_controller, a_handoff_during_a_sweep, a_handoff_before_intake, a_former_holder_that_connects_late,
                    the_former_connection, a_read_that_hangs, failures_say_no_more, no_password_is_told),
    "evidence": (supported, not_supported, fast_path, bounds, strangers, no_copy, files, single_files, crash),
    "controller": (the_real_one,),
}  # fmt: skip


def main():
    safe.catch_all()
    for case in PARTS[sys.argv[1]]:
        if sys.argv[2:] and case.__name__ not in sys.argv[2:]:
            continue
        begun = time.monotonic()
        try:
            case()
        except Exception as problem:
            safe.failed(problem)
            check(f"{case.__name__} ended early", False, problem)
        safe.write(f"     {case.__name__}: {time.monotonic() - begun:.1f} s")
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
