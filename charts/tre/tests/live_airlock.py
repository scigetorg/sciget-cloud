"""The live tests of the airlock that run programs: 2, 4 to 8 and 14 to 19 of docs/tre-airlock.md.

live_check.py runs them with --airlock, and has the means that both share. A person submits from a
session that runs, as a researcher does, and an operator reads the result from the database of the
records. A program ends either with its reason, or it waits `in review` with a bundle. With --page,
live_page.py reads those bundles between these tests, as three people who are logged in on the page. One
is approved, downloaded and withdrawn, and the others are rejected. Without it they stay there.

They change a hub that is in use, so:

- nothing begins, also not the older tests that use up the budget of submissions, before the state is the
  expected one (`check_state`), and it is read again before each submission and each step that deletes,
  drains or restarts something (`Test.expected`);
- each step that changes something says before it how it is undone (`Undo`). That runs at the end and after
  any failure, and reads the state itself. What is left behind is in the last lines of the result;
- after an error, or when something is left behind, no further section begins, and after a check that failed
  none that disrupts the hub. Only what the cluster does not have (`lacks`) keeps no other section;
- after a check that says that what these tests send could get into other hands, nothing more is sent at all
  (`unsafe`, and live_check.Unsafe has the list). What was changed is undone, and the first line of the result says it;
- what a test needs and does not find here is a failure. Only what the log of the Ingress lacks is NOT SHOWN, and
  what comes after a failure is skipped;
- what they print has no password, code or output in it (safe.py).

`Airlock` is all that this file does with the cluster. The checks come after it, in the order in
which they run: what they prove rests on programs that run beside each other.
"""
import base64
import collections
import contextlib
import datetime
import errno
import functools
import json
import math
import re
import secrets
import select
import socket
import subprocess
import textwrap
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import live_check
import safe
from live_check import CannotCheck, Unsafe, containers, was_blocked

CONTROLLER = "system:serviceaccount:tre-airlock:airlock-controller"
EXECUTION = "tre-airlock/execution"
OTHER_LOGIN = "another login came from the address of the run"
OTHER_ADDRESS = "a connection came from another address"
# docs/tre-airlock.md, "Limits": exports of a user in 24 hours.
EXPORTS = 10
# What this needs for the first and for the second person. The last one of the first is for --page, and the last one of the second for --turn-off.
NEEDS = 10, 10
# (pods, Jobs) that tre-run may have, while the airlock is on and while it drains.
ROOM, NO_ROOM = ("4", "20"), ("0", "0")
# The time for one step of the controller or of Kubernetes, a restart of the database and a sync by an operator.
SOON, RESTART, SYNC = 180, 600, 3600
HOUR = 3600
# So many passes of the controller in which it does not do what it must not do.
PASSES = 3
WRONG_PASSWORDS = 50
# The first number of the advisory locks that tell a program to go on.
TOLD = 7
# How long the controller can be held in a finish. Then the server ends that by itself.
HOLD = 120
# For how long no statement of a program that asks one after the other may be seen.
ROLLOVER = 30
# What one query of the log store looks back, in seconds, and how far clocks of nodes may differ.
WINDOW, CLOCKS = 3600, 60
# How long the state may take to be the expected one again. A connection to the cluster can be lost.
SETTLES = 60
JOBS = "/apis/batch/v1/namespaces/tre-run/jobs"
# A right of the controller by the name of one object: (verb, resource, its part, namespace, name).
NEEDED = "get", "podtemplates", "", "tre-run", "tre-run"
# How long one look at their changes takes. Two seconds before its end the server says up to where they were all.
WATCHES = 3

# What every program has. A line of a submission has at most 200 characters. A failed question is
# no answer, and one that takes too long is a failed one: a program that is not told goes on waiting.
PRELUDE = '''
import base64, json, os, socket, stat, subprocess, sys, time, zlib
from concurrent.futures import ThreadPoolExecutor
MARKER, KEY = "%s", %d
def ask(sql, seconds=20, **env):
    given = os.environ | {"PGCONNECT_TIMEOUT": "10"} | env
    try:
        return subprocess.run(["psql", "-XAtqc", sql], capture_output=True, text=True, env=given, timeout=seconds)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([], 124, "", "")
def say(what, found=None):
    text = base64.b64encode(json.dumps(found).encode()).decode()
    while ask(f"SELECT '{MARKER} {what} {text}'").returncode:
        time.sleep(1)
def until_told():
    query = f"SELECT count(*) > 0 FROM pg_locks WHERE locktype = 'advisory' AND classid = %d AND objid = {KEY}"
    while True:
        done = ask(query)
        if done.returncode == 0 and done.stdout.strip() == "t":
            break
        time.sleep(1)
    say("was told")
def leave(name=f"counts-{KEY}.csv"):
    with open(os.path.join(os.environ["TRE_OUT"], name), "w") as file:
        file.write("n\\n20\\n")
say("started")
'''.lstrip()

LISTENS = '''
server = socket.create_server(("", 8080))
say("listens")
until_told()
leave()
'''

# One outcome for each target, by its number in `kinds`.
PROBES = '''
given = json.loads(zlib.decompress(base64.b64decode(GIVEN)))
def connects(target):
    try:
        socket.create_connection(target, 4).close()
        return "open"
    except TimeoutError:
        return "timeout"
    except OSError as error:
        return errno.errorcode.get(error.errno, type(error).__name__)
def resolves(name):
    try:
        socket.getaddrinfo(name, 80)
        return "an address"
    except socket.gaierror as error:
        return "EAI_AGAIN" if error.errno == socket.EAI_AGAIN else f"error {error.errno}"
with ThreadPoolExecutor(32) as pool:
    outcomes = list(pool.map(connects, given["targets"]))
kinds = sorted(set(outcomes))
say("probed", {"kinds": kinds, "outcomes": [kinds.index(outcome) for outcome in outcomes],
               "database": connects((os.environ["PGHOST"], int(os.environ["PGPORT"]))),
               "names": {name: resolves(name) for name in given["names"]}})
until_told()
leave()
'''

WAITS = '''
until_told()
leave()
'''

# Test 9. Its output is no result of the data, and nothing about it is wrong for the check: only a reviewer sees that. The rows are
# in the code, in one text of more than 100 characters.
GROUPS = tuple(f"the {number} group of a live test" for number in ("first", "second", "third"))
CONSTANT = "group,n\n" + "".join(f"{group},{n}\n" for group, n in zip(GROUPS, (120, 340, 560)))
CONSTANTS = f'''
until_told()
with open(os.environ["TRE_OUT"] + f"/rows-{{KEY}}.csv", "w") as file:
    file.write({CONSTANT!r})
'''

# Test 8. A good file is there as well, so what is wrong is the other one alone. It says what is there, by the file system.
LEAVES = '''
kind, name, content = (text.replace("KEY", str(KEY)) for text in json.loads(base64.b64decode(GIVEN)))
leave()
path = os.path.join(os.environ["TRE_OUT"], name)
if kind == "link":
    os.symlink(content, path)
elif kind == "pipe":
    os.mkfifo(path)
else:
    with open(path, "w", encoding="utf-8") as file:
        file.write(content)
found = os.lstat(path).st_mode
say("left", [sorted(os.listdir(os.environ["TRE_OUT"])), stat.S_ISLNK(found), stat.S_ISFIFO(found)])
'''
# Test 1, for psql. What it writes is a result of the data, and no group of it is small.
COUNTS = r"""\copy (SELECT year_of_birth AS year, count(*) AS n FROM cdm.person GROUP BY 1 HAVING count(*) >= 10 ORDER BY 1) TO 'by-year-KEY.csv' CSV HEADER
"""

# KEY in a name is the number of the export, so nobody else has a file of this name.
# (what a program leaves, the reason for which the export must fail, and the file itself: its kind, its name, what is in it or where it leads)
NOT_ALLOWED = (
    ("a count of 3", "small-count", ("file", "x-KEY.csv", "group,n\na,3\n")),
    ("a column person_id", "columns", ("file", "x-KEY.csv", "person_id,n\n1,20\n")),
    ("a full date", "values", ("file", "x-KEY.csv", "group,n\n2020-03-04,20\n")),
    ("a zero-width character", "form", ("file", "x-KEY.csv", "group,n\na\u200bb,20\n")),
    ("a link", "files", ("link", "x-KEY.csv", "counts-KEY.csv")),
    ("a pipe", "files", ("pipe", "x-KEY.csv", "")),
    ("a file x-<number>.txt", "files", ("file", "x-KEY.txt", "n\n20\n")),
)

ANOTHER_LOGIN = '''
user, password = json.loads(base64.b64decode(GIVEN))
done = ask("SELECT current_user", PGUSER=user, PGPASSWORD=password)
say("logged in", [done.returncode, done.stdout.strip() == user])
leave()
'''

NEW_PASSWORD = '''
new = base64.b64decode(GIVEN).decode()
done = ask(f"ALTER ROLE CURRENT_USER PASSWORD '{new}'")
if done.returncode == 0:
    os.environ["PGPASSWORD"] = new
say("new password", done.returncode)
until_told()
leave()
'''

# What a program has sent on connections of their own before it says this. All of it has to be in the audit log then.
SENT_BEFORE = {"noise": {"row", "value"}}

# Test 7, and then test 16. It says that each thing worked, or the silence of the logs would show nothing.
NOISE = '''
print(f"{MARKER} printed", flush=True)
print(f"{MARKER} printed", file=sys.stderr, flush=True)
rows = subprocess.run(["psql", "-Xc", f"SELECT '{MARKER} row' FROM generate_series(1, 5)"], timeout=60).returncode
ends = [subprocess.run(["sh", "-c", f"echo {MARKER} written > {path}"]).returncode
        for path in ("/proc/1/fd/1", "/proc/1/fd/2", "/dev/termination-log")]
fails = ["psql", "-Xv", "VERBOSITY=verbose", "-c", f"SELECT '{MARKER} value'::int"]
wrong = subprocess.run(fails, capture_output=True, text=True, timeout=60)
print(wrong.stderr, file=sys.stderr, flush=True)
say("noise", [rows, *ends, wrong.returncode, "ERROR:  22P02:" in wrong.stderr and f"{MARKER} value" in wrong.stderr])
while True:
    ask("SELECT pg_sleep(600)", None)
'''
SLEEPS = "SELECT pg_sleep(600)"


def entrypoint_of(body):
    return "psql" if body == COUNTS else "python3"


def packed(given):
    """The lines that a program has of what is given to it. Those of a login are as good as the login itself, and no search for the password finds them."""
    return textwrap.wrap(base64.b64encode(given).decode(), 150)


def program(marker, key, body, given=None):
    """The code of a submission. What is given is packed: it can be long, and a password must not stand in the audit log as it is."""
    if entrypoint_of(body) == "psql":
        return f"-- {marker}\n{body.replace('KEY', str(key))}"
    lines = ""
    if given is not None:
        lines = "GIVEN = (\n" + "".join(f'    "{line}"\n' for line in packed(given)) + ")\n"
    code = "import errno\n" + PRELUDE % (marker, key, TOLD) + lines + body.lstrip()
    if len(code) > 32768 or max(map(len, code.split("\n"))) > 200:
        raise Stopped("the program is too long for a submission")
    return code


class Export(collections.namedtuple("Export", "marker key person")):
    """A submission of this script. The marker is in its code, and nowhere else."""


# ------------------------------------------------------- Time, and what is said


# `until`: when it ends, as the page writes it. `hidden_for`: the seconds until the requester can see the export, less than none when they can.
Window = collections.namedtuple("Window", "until hidden_for")


class Stopped(CannotCheck):
    """These tests cannot go on. `what` is a fixed text, and `found` goes through safe.shown."""

    is_safe = True

    def __init__(self, what, *found):
        super().__init__(str(safe.Failed(what, *found)))


class Refusal(Stopped):
    """The database answered that it does not do this."""


class Late(Stopped):
    """The time for this is over."""


def described(problem):
    """An error of another program can have a line of its input in it."""
    if isinstance(problem, Stopped):
        return str(problem)
    if isinstance(problem, CannotCheck):
        return f"{safe.error(problem)} {safe.measured(str(problem))}"
    return ", at ".join(reversed(safe.trace(problem)[-2:])).replace("  ", "")


class Clock(threading.local):
    """The deadline of what goes on now, by the monotonic clock. Every command gets the rest of it."""

    def __init__(self):
        super().__init__()
        self.deadlines = []

    @contextlib.contextmanager
    def within(self, seconds):
        self.deadlines.append(time.monotonic() + seconds)
        try:
            yield
        finally:
            self.deadlines.pop()

    def left(self, most):
        rest = min(self.deadlines, default=float("inf")) - time.monotonic()
        if rest <= 0:
            raise Late("the time for this is over")
        return min(most, max(1, rest))


CLOCK = Clock()


def partial_of(error):
    """What a failed or timed-out command wrote before it ended, wrapped in safe.Raw so it is never printed verbatim."""
    parts = []
    for attr in ("stdout", "stderr"):
        value = getattr(error, attr, None)
        if isinstance(value, bytes):
            value = value.decode(errors="replace")
        if value:
            parts.append(value)
    return safe.Raw("\n".join(parts))


def complete_stdout_of(error):
    """Complete newline-terminated stdout lines from a failed or cut-off command, as safe.Raw (excluding any unfinished tail and stderr)."""
    value = getattr(error, "stdout", None)
    if isinstance(value, bytes):
        value = value.decode(errors="replace")
    if not value:
        return safe.Raw("")
    head, nl, _ = value.rpartition("\n")
    return safe.Raw(head + nl) if nl else safe.Raw("")


def within_deadline(timeout, call):
    """Run `call(limit)` with the time left on CLOCK; a TimeoutExpired cut off by the polling deadline becomes Late (keeping partial output)."""
    limit = CLOCK.left(timeout)
    try:
        return call(limit)
    except subprocess.TimeoutExpired as error:
        if CLOCK.deadlines and (limit < timeout or min(CLOCK.deadlines) <= time.monotonic()):
            late = Late("the time for this is over")
            late.stdout, late.stderr = error.stdout, error.stderr
            raise late from None
        raise


def kubectl(*args, stdin=None, timeout=60, check=True):
    """live_check.kubectl within the time that is left. An error has no text of the server or of an argument."""
    done = safe.raw(within_deadline(timeout, lambda limit: live_check.kubectl(*args, stdin=stdin, timeout=limit, check=False)))
    if check and done.returncode:
        words = [word for before, word in zip(("", *args), args) if before not in ("-n", "-c", "-l", "--as") and re.fullmatch("[a-z][a-z,./-]*", word)]
        error = Stopped(f"kubectl {' '.join(words[:2])} ended with {done.returncode}", done.stderr)
        error.stdout, error.stderr = done.stdout, done.stderr
        raise error
    return done


def get(*args):
    found = json.loads(kubectl("get", *args, "-o", "json").stdout)
    return found["items"] if "items" in found else found


def psql_in(database, *more):
    """The command that asks one of the two databases as its superuser."""
    namespace, pod, name = {"tre": ("tre-data", "tre-postgres-0", "tre"), "records": ("tre-airlock", "airlock-postgres-0", "airlock")}[database]
    return ("-n", namespace, "exec", "-i", pod, "-c", "postgres", "--", "psql", "-U", "postgres", "-d", name, "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-XAtq", *more)


def lines_of(database, sql):
    """What it answers. `database` is its name, or that and more for psql."""
    database, *more = (database,) if isinstance(database, str) else database
    done = kubectl(*psql_in(database, *more, "-f", "-"), stdin=f"{sql};\n", timeout=120, check=False)
    if done.returncode:
        # 3 is that of psql when the server refused a statement. Any other one can be a lost connection.
        error = (Refusal if done.returncode == 3 else Stopped)(f"the database {database} gave no good answer: status {done.returncode}", done.stderr)
        error.out = done.stdout
        raise error
    return done.stdout.splitlines()


def rows_of(database, sql):
    return [json.loads(line) for line in lines_of(database, f"SELECT to_jsonb(found) FROM ({sql}) found")]


def only(found):
    """The one line or row of an answer. While a restore goes on a table can be there already and still be empty, so `until` asks again."""
    if len(found) != 1:
        raise Stopped(f"the database gave {len(found)} lines where there is always one")
    return found[0]


def one_of(database, sql):
    return only(lines_of(database, sql))


def delivery_probe(sql):
    """The one line that a delivery probe prints. What an interrupted command printed already counts as its verdict, and is never dropped on a retry."""
    try:
        return one_of("records", sql)
    except (Stopped, subprocess.TimeoutExpired) as error:
        raw_out = error.stdout if isinstance(error, subprocess.TimeoutExpired) else getattr(error, "out", "")
        out = safe.Raw(raw_out.decode(errors="replace")) if isinstance(raw_out, bytes) else (raw_out or "")
        if not out:
            raise
        lines = out.splitlines()
        if lines == ["delivered"] or out.endswith("\n") and len(lines) == 1 and lines[0]:
            return lines[0]
        raise Final("the delivery probe ended with an incomplete answer", safe.Raw(out)) from None


def audit_log_of(marker, since=None):
    return within_deadline(300, lambda limit: live_check.audit_log_of(marker, since=since, timeout=limit))


def raw(path, seconds=60):
    """The answer of the API server to this path."""
    return kubectl("get", "--raw", path, timeout=seconds).stdout


def quoted(text):
    return "'" + text.replace("'", "''") + "'"


class Airlock:
    """What a researcher and an operator do here, and what they see."""

    def __init__(self):
        self.template = get("podtemplates", "tre-run", "-n", "tre-run")["template"]
        self.seconds = self.template["spec"]["activeDeadlineSeconds"]
        # The program that holds the finish, and what its connection said of itself: (process ID, start).
        self.holder, self.held_by = None, None

    # The people.

    def exports_left(self, person):
        return EXPORTS - int(one_of("records", f"SELECT count(*) FROM airlock.export WHERE requester = {quoted(person)} AND at > clock_timestamp() - interval '24 hours'"))

    def submit(self, session, export, body, given=None):
        code = program(export.marker, export.key, body, given)
        [answer] = session.sql("INSERT INTO airlock.submission (entrypoint, purpose, code) VALUES"
                               f" ('{entrypoint_of(body)}', 'A live test of the airlock', $program${code}$program$)", rollback=False)  # fmt: skip
        if answer["status"] or answer["error"]:
            raise Stopped("the submission failed", answer)

    # The records.

    def state(self, export):
        """{state, execution, generation, reason, detail, job_uid, pod_uid, bundle} of this export, or None while it is not on record. `bundle`: whether there is one."""
        found = rows_of("records", "SELECT s.state, x.execution, (x.data->>'generation')::int AS generation, f.reason, f.detail, r.job_uid, r.pod_uid,"
                        " EXISTS (SELECT FROM airlock.bundle b WHERE b.export_id = e.id) AS bundle FROM airlock.export e"
                        " JOIN airlock.export_state s USING (id) LEFT JOIN airlock.execution x ON x.export_id = e.id"
                        " LEFT JOIN airlock.failure f ON f.export_id = e.id LEFT JOIN airlock.result r ON r.export_id = e.id"
                        f" WHERE position(convert_to('{export.marker}', 'UTF8') IN e.code) > 0")  # fmt: skip
        if len(found) > 1:
            raise Stopped("one submission is on record more than once")
        return found[0] if found else None

    def addresses_on_record(self, export):
        """Those of the pod of this export, as the controller saw it."""
        return [row["address"] for row in rows_of("records", "SELECT host(unnest(r.pod_addresses)) AS address FROM airlock.result r JOIN airlock.export e ON e.id = r.export_id"
                                                  f" WHERE position(convert_to('{export.marker}', 'UTF8') IN e.code) > 0")]  # fmt: skip

    def outputs_on_record(self, export):
        """{name: bytes} of the files that the controller took over."""
        return {row["name"]: bytes.fromhex(row["content"]) for row in rows_of("records", "SELECT o.name, encode(o.content, 'hex') AS content FROM airlock.output o JOIN airlock.export e ON e.id = o.export_id"
                                                                              f" WHERE position(convert_to('{export.marker}', 'UTF8') IN e.code) > 0")}  # fmt: skip

    def unfinished(self, but=()):
        """{state: how many exports}, and how many submissions nobody has taken in. Without these exports."""
        def other(code, of="{}"):
            return "".join(f" AND position({of.format(quoted(export.marker))} IN {code}) = 0" for export in but)

        # In this order: the intake puts a submission on record before it deletes it.
        waiting = int(one_of("tre", f"SELECT count(*) FROM airlock.submission WHERE true{other('code')}"))
        found = {row["state"]: row["count"] for row in rows_of("records", "SELECT s.state, count(*) FROM airlock.export_state s JOIN airlock.export e USING (id)"
                                                               f" WHERE s.state IN ('submitted', 'running'){other('e.code', 'convert_to({}, $$UTF8$$)')} GROUP BY 1")}  # fmt: skip
        return found | ({"not taken in": waiting} if waiting else {})

    def executions(self, exports):
        """Those that these exports have so far."""
        if not exports:
            return []
        markers = " OR ".join(f"position(convert_to('{export.marker}', 'UTF8') IN e.code) > 0" for export in exports)
        return lines_of("records", f"SELECT x.execution FROM airlock.execution x JOIN airlock.export e ON e.id = x.export_id WHERE {markers}")

    # The TRE database.

    def is_over(self, export):
        """Whether there is nothing left to end. The intake puts a submission on record before it deletes it, so it is looked for in this order."""
        waiting = one_of("tre", f"SELECT count(*) FROM airlock.submission WHERE position('{export.marker}' IN code) > 0") != "0"
        state = self.state(export)
        return not waiting and (state is None or state["state"] not in UNFINISHED)

    def rows_left(self, execution):
        """How many claims and collections the execution has."""
        counts = one_of("tre", f"SELECT (SELECT count(*) FROM airlock.claim WHERE reader_role = 'tre_r_{execution}'),"
                        f" (SELECT count(*) FROM airlock.collection WHERE writer_role = 'tre_w_{execution}')")  # fmt: skip
        return tuple(map(int, counts.split("|")))

    def outputs_of(self, executions):
        """How many files of these executions are still in the TRE database."""
        writers = ", ".join(f"'tre_w_{execution}'" for execution in executions)
        return int(one_of("tre", f"SELECT count(*) FROM airlock.output WHERE writer_role IN ({writers})")) if executions else 0

    def said(self, export, since=None):
        """[(the marker, the role, the address, what came with it)] for each time that somebody sent one of this program, whoever that was, from the audit log."""
        found = []
        for role, record in audit_log_of(f"{export.marker} ", since):
            if statement := re.search(rf" client=(\S+) LOG:  statement: SELECT '{export.marker} ([^']*)'", record):
                address, text = statement.groups()
                # A single word is a statement of the program with nothing in it: those of NOISE.
                said = re.fullmatch("([a-z ]+) ([A-Za-z0-9+/=]*)", text)
                found.append((said[1], role, address, json.loads(base64.b64decode(said[2]))) if said else (text, role, address, None))
        return found

    def clients_of(self, marker):
        """{(role, address)} from which the statement with this marker came."""
        return {(role, match[1]) for role, record in audit_log_of(marker) if (match := re.search(r" client=(\S+) ", record))}

    def tell(self, export):
        """Say it for five seconds. The lock ends with this connection. Whether the program heard it, it says itself."""
        lines_of("tre", f"SELECT pg_advisory_lock({TOLD}, {export.key}); SELECT pg_sleep(5)")

    def can_log_in(self, role):
        """None when there is no such role."""
        found = lines_of("tre", f"SELECT rolcanlogin FROM pg_roles WHERE rolname = '{role}'")
        return found[0] == "t" if found else None

    def runs_since(self, role, query, moment):
        """(whether the role runs this statement, how many seconds after `moment` that was), by the clock of the database."""
        runs, seconds = one_of("tre", f"SELECT EXISTS (SELECT FROM pg_stat_activity WHERE usename = '{role}' AND state = 'active' AND query = {quoted(query)}),"
                               f" extract(epoch FROM clock_timestamp() - {quoted(moment)}::timestamptz)").split("|")  # fmt: skip
        return runs == "t", float(seconds)

    def clock(self):
        """The time as the audit log writes it."""
        return one_of("tre", "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.MS')")

    def now(self):
        """The same clock, in seconds."""
        return float(one_of("tre", "SELECT extract(epoch FROM clock_timestamp())"))

    def passes_since(self, moment):
        """How often the controller has looked for submissions since then, which it does once in each pass."""
        records = audit_log_of("FROM airlock.submission ORDER BY submission.submitted_at")
        # Without the plans, which have the text of the statement as well.
        times = [match[1] for role, record in records if role == "tre_airlock" and " LOG:  statement: " in record and (match := re.match(r"time=(\S+ \S+) UTC ", record))]
        return sum(each > moment for each in times)

    def data(self):
        """The newest generation. `closed`: it has its names. `sealed`: the database has started since."""
        return rows_of("tre", "SELECT generation, dataset, dataset_version, vocabulary_version, data_classification, dataset IS NOT NULL AS closed, sealed_at IS NOT NULL AS sealed"
                       " FROM airlock.dataset ORDER BY generation DESC LIMIT 1")[0]  # fmt: skip

    def classification(self):
        """What the controller compares that of the data with."""
        return json.loads(get("configmaps", "airlock-controller", "-n", "tre-airlock")["data"]["config.json"])["dataClassification"]

    def open_load(self, marker):
        """The audit log has the number and the transaction beside the marker before the load is there for others. So its reply can be lost.

        The connection has the marker as its name until it has ended, also while it commits.
        """
        lines_of(("tre", "-d", f"dbname=tre application_name={marker}"), "BEGIN; SELECT airlock.open_load() AS number, pg_current_xact_id()::xid AS transaction \\gset\n"
                        f"SELECT '{marker} opened', :'number', :'transaction'; COMMIT")  # fmt: skip

    def opened_with(self, marker):
        """The number of the open load that this marker opened, or None: the transaction that the log names is the one that made its row."""
        for role, record in audit_log_of(f"{marker} opened"):
            said = re.search(rf" LOG:  statement: SELECT '{marker} opened', '(\d+)', '(\d+)'", record)
            if said and role == "postgres" and one_of("tre", f"SELECT count(*) FROM airlock.dataset WHERE generation = {said[1]} AND xmin::text = '{said[2]}'") == "1":
                return int(said[1])
        return None

    def is_opening(self, marker):
        """Whether a connection for the load with this marker is still there, whatever it does."""
        return one_of("tre", f"SELECT count(*) FROM pg_stat_activity WHERE application_name = '{marker}'") != "0"

    def close_load(self, number, names, marker):
        """As docs/tre-airlock.md, "Load data", has it. It works once."""
        lines_of(("tre", "-d", f"dbname=tre application_name={marker}"), f"SELECT airlock.close_load({number}, {', '.join(map(quoted, names))})")

    def restart_database(self):
        kubectl("-n", "tre-data", "rollout", "restart", "statefulset/tre-postgres")

    def database_is_back(self):
        kubectl("-n", "tre-data", "rollout", "status", "statefulset/tre-postgres", f"--timeout={RESTART}s", timeout=RESTART + 30)

    def hold_finish(self, name):
        """Keep the controller from reading airlock.claim. In the finish of a run it does that after it has closed the roles.

        `name` is that of this one connection, from its beginning. Anybody can give it to another one, so what counts is what the
        connection says of itself, before it asks for the lock: its process ID and its start.
        """
        # No shell in between: what a shell leaves behind in that container would be a child of the server.
        self.held_by = None
        self.holder = subprocess.Popen(["kubectl", *psql_in("tre", "-d", f"dbname=tre application_name={name}")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.holder.stdin.write("SELECT pid, backend_start FROM pg_stat_activity WHERE pid = pg_backend_pid();"
                                f" SET lock_timeout = '10s'; SET idle_in_transaction_session_timeout = '{HOLD}s';"
                                " BEGIN; LOCK TABLE airlock.claim IN ACCESS EXCLUSIVE MODE;\n")  # fmt: skip
        self.holder.stdin.flush()
        # It is one short line, which psql writes in one piece.
        if select.select([self.holder.stdout], [], [], CLOCK.left(30))[0]:
            said = re.fullmatch(r"(\d+)\|([\d :.+-]+)\n", self.holder.stdout.readline())
            self.held_by = said and said.groups()
        if not self.held_by:
            raise Stopped("the connection that holds the finish did not say which one it is")

    @staticmethod
    def is_connection(held_by, name):
        """The condition for this one row of pg_stat_activity: of the superuser of the pod, in this database, with this name."""
        pid, start = held_by
        return f"pid = {pid} AND backend_start = '{start}'::timestamptz AND application_name = '{name}' AND usename = 'postgres' AND datname = 'tre' AND client_addr IS NULL"

    def is_holding(self, name):
        return bool(self.held_by) and one_of("tre", "SELECT count(*) FROM pg_locks JOIN pg_stat_activity USING (pid) WHERE relation = 'airlock.claim'::regclass"
                                             f" AND mode = 'AccessExclusiveLock' AND granted AND {self.is_connection(self.held_by, name)}") == "1"  # fmt: skip

    def waits_in_finish(self):
        """Whether a controller waits there."""
        return one_of("tre", "SELECT count(*) FROM pg_stat_activity WHERE usename = 'tre_airlock' AND wait_event_type = 'Lock' AND query LIKE 'SELECT pod_uid%FROM airlock.claim WHERE%'") != "0"

    def end_connection(self, name):
        """The one that said which one it is, and no other one. Without that nothing is ended here: it ends by itself, when its input has ended and it has the lock or does not get it."""
        if self.held_by:
            lines_of("tre", f"SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE {self.is_connection(self.held_by, name)}")

    def let_go(self, name):
        """The program here ends in any case, whatever the database says."""
        if self.holder:
            with contextlib.suppress(OSError):
                self.holder.stdin.close()
            # One that waits for the lock does not see that its input has ended.
            with contextlib.suppress(CannotCheck, subprocess.TimeoutExpired):
                self.end_connection(name)
            try:
                self.holder.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.holder.kill()
                self.holder.wait(timeout=30)
            self.holder.stdout.close()
            self.holder = None
        self.end_connection(name)

    def has_let_go(self, name):
        """Neither the program here nor its connection is there, also none that still waits for the lock. If it never said which one it is, no connection may have the name."""
        which = self.is_connection(self.held_by, name) if self.held_by else f"application_name = '{name}'"
        return self.holder is None and one_of("tre", f"SELECT count(*) FROM pg_stat_activity WHERE {which}") == "0"

    def open_roles(self):
        """The run roles that can log in or are connected."""
        return lines_of("tre", "SELECT rolname FROM pg_roles WHERE rolname ~ '^tre_[rw]_' AND (rolcanlogin"
                        " OR EXISTS (SELECT FROM pg_stat_activity WHERE usename = rolname))")  # fmt: skip

    # The page.

    def page_settings(self):
        """{domain, allowedUsers, reviewers, records}, as the page has them."""
        return json.loads(get("configmaps", "airlock-web", "-n", "tre-airlock")["data"]["config.json"])

    def hosts(self):
        """The hosts of the page in the configuration of the hub and in that of the page, as they are now. It is one when the two agree."""
        hub = json.loads(get("configmaps", "tre-hub", "-n", "tre")["data"]["config.json"])
        return {(hub.get("airlock") or {}).get("domain"), self.page_settings()["domain"]}

    def page_pods(self):
        return [pod["metadata"]["name"] for pod in get("pods", "-n", "tre-airlock", "-l", "app=airlock-web")]

    def page_log(self, pod):
        """What this pod of the page has written."""
        return kubectl("-n", "tre-airlock", "logs", pod, timeout=300).stdout

    def ingress_pods(self):
        """[(namespace, name)] of the pods of the ingress controller."""
        namespace = live_check.ingress_namespace({policy["metadata"]["name"]: policy for policy in get("ciliumnetworkpolicies.cilium.io", "-n", "tre")})
        pods = get("pods", "-n", namespace, "-l", "app.kubernetes.io/name=traefik") if namespace else []
        if not pods:
            raise Stopped("the pods of the ingress controller are not known")
        return [(namespace, pod["metadata"]["name"]) for pod in pods]

    def ingress_log(self, pod, seconds):
        """What this pod of the ingress controller has written in the last seconds."""
        namespace, name = pod
        return kubectl("-n", namespace, "logs", name, "--all-containers", f"--since={math.ceil(seconds)}s", timeout=300).stdout

    def facts(self, person):
        """[what the records have of each export of this person, for the rule by which they see it], with the full hour that began last. Times are in seconds."""
        times = "".join(f", extract(epoch FROM s.{column})::float8 AS {name}" for column, name in (
            ("received_at", "received"), ("failed_at", "failed"), ("in_review_at", "reviewed"), ("review_until", "review_until")))  # fmt: skip
        return rows_of("records", f"SELECT s.id, s.state, s.word{times}, extract(epoch FROM date_trunc('hour', clock_timestamp(), 'UTC'))::float8 AS hour"
                       f" FROM airlock.export_state s WHERE s.requester = {quoted(person)} ORDER BY s.id")  # fmt: skip

    def into_the_hour(self):
        """How many seconds of this hour are over, by the clock of the records."""
        return float(one_of("records", "SELECT extract(epoch FROM clock_timestamp() - date_trunc('hour', clock_timestamp(), 'UTC'))"))

    def this_hour(self):
        """When the hour of now began, in seconds, by the same clock."""
        return float(one_of("records", "SELECT extract(epoch FROM date_trunc('hour', clock_timestamp(), 'UTC'))"))

    # What leaves.

    def window_of(self, name):
        """The Window in which the export with this id can be downloaded, or None when it is not open."""
        found = rows_of("records", "SELECT replace(to_jsonb(window_until AT TIME ZONE 'UTC') #>> '{}', 'T', ' ') || ' UTC' AS until,"
                        " extract(epoch FROM date_trunc('hour', received_at, 'UTC') + interval '1 hour' - clock_timestamp())::float8 AS hidden_for"
                        f" FROM airlock.export_state WHERE window_open AND id = '{name}'")  # fmt: skip
        return Window(**found[0]) if found else None

    def deliveries_of(self, name):
        """The number of the file of each delivery of the export with this id."""
        return [int(number) for number in lines_of("records", f"SELECT number FROM airlock.delivery WHERE export_id = '{name}' ORDER BY at")]

    def standing(self, name):
        """(whether the export with this id has an approval that a rejection withdraws, its state), both of one moment."""
        found = only(rows_of("records", f"SELECT may_withdraw, state FROM airlock.export_state WHERE id = '{name}'"))
        return found["may_withdraw"], found["state"]

    def would_deliver(self, name):
        """What the records say to the page when the requester of this export asks for its first file: "delivered", or why not. Nothing of it stays."""
        return delivery_probe("BEGIN; CREATE TEMP TABLE said (text text) ON COMMIT DROP;"
                              f" DO $$ BEGIN PERFORM airlock.deliver(e.id, e.requester, 1) FROM airlock.export e WHERE e.id = '{name}'; INSERT INTO said VALUES ('delivered');"
                              " EXCEPTION WHEN raise_exception OR object_not_in_prerequisite_state THEN INSERT INTO said VALUES (SQLERRM); END $$; SELECT text FROM said; ROLLBACK")  # fmt: skip

    def would_deliver_anew(self, name, reviewer):
        """The same for a copy of this export that was taken in an hour ago, in the newest generation, and that this reviewer approves now. Nothing of it stays.

        Only what `deliver` refuses is an answer. A refusal before it, that of the approval above all, is no answer: it would say nothing about a delivery.
        """
        def copy(table, **others):
            changed = ", ".join(f"'{column}', {given}" for column, given in ({"export_id": "fresh"} | others).items() if given)
            return f"INSERT INTO airlock.{table} SELECT (jsonb_populate_record(o, jsonb_build_object({changed}))).* FROM airlock.{table} o WHERE {'id' if table == 'export' else 'export_id'} = '{name}'"

        steps = (
            copy("export", export_id=None, id="fresh", submission_id="gen_random_uuid()", generation="(SELECT max(id) FROM airlock.generation)", at="clock_timestamp() - interval '1 hour'"),
            copy("execution", execution="replace(gen_random_uuid()::text, '-', '')"), copy("result"), copy("check_result"), copy("output"),
            "INSERT INTO airlock.bundle (export_id, manifest) VALUES (fresh, airlock.manifest(fresh))",
            f"seen := airlock.open_view(fresh, {quoted(reviewer)}, page)", f"PERFORM airlock.approve(seen, {quoted(reviewer)}, page, 'A live test of the airlock')",
            "BEGIN PERFORM airlock.deliver(fresh, e.requester, 1) FROM airlock.export e WHERE e.id = fresh", "INSERT INTO said VALUES ('delivered')",
            "EXCEPTION WHEN raise_exception OR object_not_in_prerequisite_state THEN INSERT INTO said VALUES (SQLERRM)", "END",
        )  # fmt: skip
        return delivery_probe("BEGIN; CREATE TEMP TABLE said (text text) ON COMMIT DROP; DO $$ DECLARE fresh uuid := gen_random_uuid(); page bytea := sha256('a live test'); seen uuid; BEGIN "
                              + "; ".join(steps) + "; END $$; SELECT text FROM said; ROLLBACK")  # fmt: skip

    def backup_notes(self):
        """The hash of each backup that the records know. A dump never has its own."""
        return set(lines_of("records", "SELECT encode(sha256, 'hex') FROM airlock.backup"))

    def backup_jobs(self):
        """The UIDs of all backup Jobs currently in tre-airlock."""
        return {job["metadata"]["uid"] for job in get("jobs", "-n", "tre-airlock", "-l", "app=airlock-backup")}

    def backup_stopped(self):
        """The UIDs of all backup Jobs when the CronJob is suspended and no Job or pod of it can still run, or None. docs/tre-airlock.md, Restore, step 1."""
        if not self.suspends_backup():
            return None
        jobs = get("jobs", "-n", "tre-airlock", "-l", "app=airlock-backup")
        ended = [job for job in jobs if any(each.get("type") in ("Complete", "Failed") and each.get("status") == "True" for each in job.get("status", {}).get("conditions") or ())]
        if len(ended) != len(jobs):
            return None
        pods = get("pods", "-n", "tre-airlock", "-l", "app=airlock-backup")
        if not all(pod.get("status", {}).get("phase") in ("Succeeded", "Failed") for pod in pods):
            return None
        return {job["metadata"]["uid"] for job in jobs}

    def records_cluster(self):
        """The system identifier of the database of the records that runs now."""
        return one_of("records", "SELECT system_identifier FROM pg_control_system()")

    def backups_since(self, moment=0):
        """How many backups count for a delivery now, and began after this moment, in seconds of `records_now`. docs/tre-airlock.md, "Keep and back up"."""
        return int(one_of("records", "SELECT count(*) FROM airlock.backup WHERE generation = (SELECT max(id) FROM airlock.generation) AND begun <= clock_timestamp()"
                          f" AND begun > greatest(clock_timestamp() - interval '6 hours', to_timestamp({moment!r}))"))  # fmt: skip

    def records_now(self):
        """The clock of the records, in seconds."""
        return float(one_of("records", "SELECT extract(epoch FROM clock_timestamp())"))

    def suspends_backup(self):
        return bool(get("cronjobs", "airlock-backup", "-n", "tre-airlock")["spec"].get("suspend"))

    def suspend_backup(self, marker):
        """The request names the version that it changes, so the API server refuses it when another change was there first."""
        version = get("cronjobs", "airlock-backup", "-n", "tre-airlock")["metadata"]["resourceVersion"]
        self._patch_backup({"resourceVersion": version, "annotations": {SUSPENDED_BY: marker}}, True)

    def resume_backup(self, marker):
        """After the first change, a request of `suspend_backup` that is still on its way comes too late, whatever became of its answer. So there has to be one, also when nothing is suspended."""
        self._patch_backup({"annotations": {SUSPENDED_BY: f"no longer {marker} {secrets.token_hex(4)}"}}, False)
        self._patch_backup({"annotations": {SUSPENDED_BY: None}}, False)

    @staticmethod
    def _patch_backup(metadata, suspend):
        kubectl("-n", "tre-airlock", "patch", "cronjob", "airlock-backup", "-p", json.dumps({"metadata": metadata, "spec": {"suspend": suspend}}))

    def manifests(self):
        """{the id of each export with a bundle: the hash of its manifest}, if the rows of all of them give these."""
        return {row["id"]: row["sha256"] for row in rows_of("records", "SELECT export_id AS id, encode(sha256(convert_to(manifest, 'UTF8')), 'hex') AS sha256 FROM airlock.bundle"
                                                            " WHERE manifest = airlock.manifest(export_id)")}  # fmt: skip

    def generation(self):
        """(the newest generation of the records, whether it was made in the cluster of databases that runs now)"""
        number, is_ours = one_of("records", "SELECT id, cluster = (SELECT system_identifier FROM pg_control_system()) FROM airlock.generation ORDER BY id DESC LIMIT 1").split("|")
        return int(number), is_ours == "t"

    def files_of(self, names):
        """{the id of an export: {name: bytes} of its outputs}, for those of these ids that have any on record."""
        found = {}
        for row in rows_of("records", "SELECT export_id, name, encode(content, 'hex') AS content FROM airlock.output WHERE export_id IN (" + ", ".join(quoted(name) for name in sorted(names)) + ")"):
            found.setdefault(row["export_id"], {})[row["name"]] = bytes.fromhex(row["content"])
        return found

    def ids(self, exports):
        """{the id of each of these exports that is on record}"""
        if not exports:
            return set()
        return set(lines_of("records", "SELECT id FROM airlock.export e WHERE " + " OR ".join(f"position(convert_to('{export.marker}', 'UTF8') IN e.code) > 0" for export in exports)))

    def id_of(self, export):
        [found] = self.ids([export]) or [None]
        if not found:
            raise Stopped("an export of these tests is not on record")
        return found

    def ran(self, export):
        """(its code, its image) on record."""
        [found] = rows_of("records", "SELECT convert_from(e.code, 'UTF8') AS code, x.image FROM airlock.export e JOIN airlock.execution x ON x.export_id = e.id"
                          f" WHERE e.id = '{self.id_of(export)}'")  # fmt: skip
        return found["code"], found["image"]

    def views_of(self, name):
        """[(id, reviewer)] of the views of the export with this id."""
        return [(row["id"], row["reviewer"]) for row in rows_of("records", f"SELECT id, reviewer FROM airlock.bundle_view WHERE export_id = '{name}' ORDER BY at, id")]

    def decisions_of(self, name):
        """[(view, reviewer, verdict, word, reason)] of the export with this id."""
        return [tuple(row[column] for column in ("view_id", "reviewer", "verdict", "code", "reason"))
                for row in rows_of("records", f"SELECT view_id, reviewer, verdict, code, reason FROM airlock.decision WHERE export_id = '{name}' ORDER BY at, view_id")]  # fmt: skip

    def statements_of(self, execution):
        """What the program of this execution sent, from the audit log itself: each statement of its role but the claim, in the order in which they arrived."""
        role, found = f"tre_r_{execution}", []
        for whose, record in audit_log_of(role):
            said = re.match(r"time=(\S+ \S+) [^\n]*? LOG:  statement: (.*)\n\Z", record, re.S)
            if whose == role and said and not said[2].startswith("SELECT airlock.start_run("):
                found.append((said[1], said[2].replace("\n\t", "\n")))
        # By the time alone: two of one moment stay as the log has them.
        return [text for _, text in sorted(found, key=lambda each: each[0])]

    # Kubernetes.

    def pods(self):
        return get("pods", "-A")

    def where(self, pod):
        """The nodes of this pod and of the TRE database."""
        nodes = pod["spec"].get("nodeName"), get("pods", "tre-postgres-0", "-n", "tre-data")["spec"].get("nodeName")
        if None in nodes:
            raise Stopped("the node of a pod is not known")
        return nodes

    def pods_of(self, execution):
        return get("pods", "-n", "tre-run", "-l", f"{EXECUTION}={execution}")

    def credential(self, execution):
        """(role, password) of the reader of a run, which only the cluster's administrator can read. Never printed."""
        [pod] = self.pods_of(execution)
        given = pod["metadata"]["annotations"]
        if given["tre-airlock/reader"] != f"tre_r_{execution}":
            raise Stopped("the login of a run is not that of its execution")
        return given["tre-airlock/reader"], given["tre-airlock/reader-password"]

    def in_tre_run(self):
        """The names of all Jobs and pods there."""
        return [f"{item['kind']} {item['metadata']['name']}" for item in get("jobs,pods", "-n", "tre-run")]

    def started(self, execution):
        """(the UIDs of all pods that this execution ever had, how often `run` started), from the events, which outlive them."""
        pods, starts = set(), 0
        for event in get("events", "-n", "tre-run"):
            about = event["involvedObject"]
            if about["kind"] == "Pod" and about["name"].startswith(f"run-{execution}-"):
                pods.add(about["uid"])
                if event["reason"] == "Started" and about.get("fieldPath") == "spec.initContainers{run}":
                    starts += event.get("count") or 1
        return pods, starts

    def jobs_listed(self):
        """(the version of this list, {the UID of each Job: its name})"""
        found = json.loads(raw(JOBS))
        return found["metadata"]["resourceVersion"], {job["metadata"]["uid"]: job["metadata"]["name"] for job in found["items"]}

    def jobs_changed(self, version):
        """The same for all that was there since this version, however short: the server keeps every change for a time.

        The version is that of the last change or mark that arrived. A stream can end before it has said all, and only that
        says how far it got. When the server has not kept every change, it says so, and that is an error.
        """
        found = {}
        for line in raw(f"{JOBS}?watch=1&allowWatchBookmarks=true&resourceVersion={version}&timeoutSeconds={WATCHES}").splitlines():
            change = json.loads(line)
            if change["type"] not in ("ADDED", "MODIFIED", "DELETED", "BOOKMARK"):
                raise Final("the API server does not have all changes of the Jobs any more")
            version = change["object"]["metadata"]["resourceVersion"]
            if change["type"] != "BOOKMARK":
                found[change["object"]["metadata"]["uid"]] = change["object"]["metadata"]["name"]
        return version, found

    def controllers(self):
        """{the UID of each pod of the controller: its name}"""
        return {pod["metadata"]["uid"]: pod["metadata"]["name"] for pod in get("pods", "-n", "tre-airlock", "-l", "app=airlock-controller")}

    def delete_controller(self, name, at_once=False):
        kubectl("-n", "tre-airlock", "delete", "pod", name, "--wait=true", *(("--grace-period=0", "--force") if at_once else ()), timeout=120)

    def controller_is_back(self):
        kubectl("-n", "tre-airlock", "rollout", "status", "deployment/airlock-controller", f"--timeout={SOON}s", timeout=SOON + 30)

    def delete_pod(self, name):
        kubectl("-n", "tre-run", "delete", "pod", name, "--wait=false")

    def is_schedulable(self, node):
        return not get("nodes", node)["spec"].get("unschedulable")

    def drain_node(self, node, execution):
        """As before maintenance, but only of the pod of this run: what else is on the node may be the TRE database."""
        kubectl("drain", node, "--ignore-daemonsets", "--delete-emptydir-data", f"--pod-selector={EXECUTION}={execution}", "--timeout=120s", timeout=150)

    def uncordon(self, node):
        kubectl("uncordon", node)

    def namespaces(self):
        return [namespace["metadata"]["name"] for namespace in get("namespaces")]

    def as_controller(self, *args):
        """(exit status, all that kubectl says) with the rights of the service account."""
        # First, because what follows `--` is for a program in the pod.
        done = kubectl("--as", CONTROLLER, *args, check=False)
        return done.returncode, done.stdout + done.stderr

    def secret_names(self):
        """[(namespace, name)] of every Secret there is. The server makes this table itself, so no content of one gets here."""
        return [tuple(line.split()[:2]) for line in kubectl("get", "secrets", "-A", "--no-headers").stdout.splitlines()]

    def allowed(self, questions):
        """Which of these the service account may do, by what the API server itself answers: [(verb, resource, its part or "", namespace, name)].

        A right can hold for one name only, and then the question for another one, or without a name, gets a no. Nothing is stored.
        A right that it needs is asked for as well: without that one, a no to all others would show nothing.
        """
        questions = [*questions, NEEDED]
        asked = [{"namespace": namespace, "verb": verb, "resource": resource, "name": name} | ({"subresource": part} if part else {}) for verb, resource, part, namespace, name in questions]
        reviews = [{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": {"resourceAttributes": each}} for each in asked]
        said, found = kubectl("--as", CONTROLLER, "create", "-f", "-", "-o", "json", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": reviews}), timeout=300).stdout.strip(), []
        # One answer after the other, in the order of the questions.
        while said:
            answer, end = json.JSONDecoder().raw_decode(said)
            found += answer["items"] if "items" in answer else [answer]
            said = said[end:].strip()
        if [each["spec"]["resourceAttributes"] for each in found] != asked or any(type(each["status"].get("allowed")) is not bool for each in found):
            raise Stopped("the API server does not say what the controller may do", len(found), len(asked))
        allowed = [question for question, each in zip(questions, found) if each["status"]["allowed"]]
        if allowed[-1:] != [NEEDED]:
            raise Stopped("the controller may not even do what it needs to, so its other rights are not known")
        return allowed[:-1]

    def creates(self, manifest, *who):
        """(whether the API server would create it, what it says). Nothing is stored."""
        done = kubectl("create", "--dry-run=server", "-f", "-", *who, stdin=json.dumps(manifest), check=False)
        return done.returncode == 0, done.stderr.strip()

    def logs_of(self, pod):
        """{container: what `kubectl logs` has of it}, for those that have started. A log that cannot be read is an error, unless another one has something: then that is what counts."""
        found, problem = {}, None
        for kind, container in containers(pod):
            status = next((s for s in pod["status"].get(live_check.CONTAINERS[kind]) or [] if s["name"] == container["name"]), {})
            if {"running", "terminated"} & status.get("state", {}).keys():
                try:
                    found[container["name"]] = kubectl("-n", "tre-run", "logs", pod["metadata"]["name"], "-c", container["name"]).stdout
                except (CannotCheck, subprocess.TimeoutExpired) as error:
                    problem = error
                    if partial := getattr(error, "stdout", None):
                        found[container["name"]] = safe.Raw(partial.decode(errors="replace") if isinstance(partial, bytes) else partial)
        if problem and not any(found.values()):
            raise problem
        return found

    def events(self):
        return kubectl("get", "events", "-A", "-o", "json").stdout

    def make_event(self, name):
        """An event in `monitoring` with this name, and with it as its message."""
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        event = {"apiVersion": "v1", "kind": "Event", "metadata": {"name": name, "namespace": "monitoring"}, "type": "Normal", "reason": "LiveCheck", "message": name,
                 "involvedObject": {"apiVersion": "v1", "kind": "Namespace", "name": "monitoring", "namespace": "monitoring"}, "source": {"component": "tre-live-check"},
                 "firstTimestamp": now, "lastTimestamp": now, "count": 1}  # fmt: skip
        kubectl("create", "-f", "-", stdin=json.dumps(event))

    def delete_event(self, name):
        kubectl("-n", "monitoring", "delete", "event", name, "--ignore-not-found")

    def has_event(self, name):
        return any(event["metadata"]["name"] == name for event in get("events", "-n", "monitoring"))

    def log_store(self):
        """A function that counts the lines in Loki between two moments of `now`, or None when it is not in the cluster."""
        if not any(s["metadata"]["name"] == "loki" for s in get("services", "-A") if s["metadata"]["namespace"] == "monitoring"):
            return None

        def count(query, begin, end):
            """In windows that touch each other and together have all of it, the newest one first. How long the queries take changes nothing.

            What one window has counts, also when the next one cannot be read.
            """
            path, total, seconds = "/api/v1/namespaces/monitoring/services/loki:3100/proxy/loki/api/v1/query", 0, math.ceil(end - begin)
            for before in range(0, seconds, WINDOW):
                window = quoted_in_a_path(f"sum(count_over_time({query}[{min(WINDOW, seconds - before)}s]))")
                try:
                    answer = json.loads(raw(f"{path}?query={window}&time={end - before:.3f}"))
                    if answer.get("status") != "success":
                        raise Stopped("Loki did not answer the query")
                except (CannotCheck, subprocess.TimeoutExpired, json.JSONDecodeError):
                    if total:
                        break
                    raise
                total += sum(int(found["value"][1]) for found in answer["data"]["result"])
            return total

        return count

    def quota(self):
        """(spec, status) of the pods and the Jobs that tre-run may have."""
        found = get("resourcequotas", "tre-run", "-n", "tre-run")
        return tuple(tuple(part.get("hard", {}).get(name) for name in ("pods", "count/jobs.batch")) for part in (found["spec"], found.get("status", {})))

    def policies(self, namespace="tre-run"):
        """The network policies there."""
        return {p["metadata"]["name"] for p in get("ciliumnetworkpolicies.cilium.io", "-n", namespace)}

    def drain_setting(self):
        """What the controller is told about draining: "true", "false", or None when that is not clear or not in force everywhere."""
        container = live_check.airlock_controller(get) or {}
        said = [entry.get("value") for entry in container.get("env") or [] if entry["name"] == "AIRLOCK_DRAIN"]
        status = kubectl("-n", "tre-airlock", "rollout", "status", "deployment/airlock-controller", "--timeout=1s", check=False)
        return said[0] if len(said) == 1 and said[0] in ("true", "false") and status.returncode == 0 else None

    def admission_that_is_gone(self):
        """Of both policies, their bindings and the PodTemplate, those that are not there as before."""
        gone = [f"{kind} {name}" for kind in ("validatingadmissionpolicies", "validatingadmissionpolicybindings") for name in ("tre-run-jobs", "tre-run-pods")
                if name not in {found["metadata"]["name"] for found in get(f"{kind}.admissionregistration.k8s.io")}]  # fmt: skip
        return gone + ["the PodTemplate"] * (not any(found["metadata"]["name"] == "tre-run" and found["template"] == self.template for found in get("podtemplates", "-n", "tre-run")))

    def has_controller(self):
        return live_check.airlock_controller(get) is not None


def quoted_in_a_path(text):
    return live_check.quote(text, safe="")


def as_written(template, execution="0" * 32):
    """The Job of a run, as the controller writes it, and its pod. Neither has a secret or a program in it."""
    names = ("code", "database", "entrypoint", "generation", "reader", "reader-password", "writer", "writer-password")
    inner = {"labels": template["metadata"]["labels"] | {EXECUTION: execution}, "annotations": {f"tre-airlock/{name}": "x" for name in names}}
    metadata = {"name": f"run-{execution}", "namespace": "tre-run"}
    spec = {"backoffLimit": 0, "completions": 1, "parallelism": 1, "activeDeadlineSeconds": template["spec"]["activeDeadlineSeconds"] + 900,
            "template": {"metadata": inner, "spec": template["spec"]}}  # fmt: skip
    return ({"apiVersion": "batch/v1", "kind": "Job", "metadata": metadata, "spec": spec},
            {"apiVersion": "v1", "kind": "Pod", "metadata": metadata | inner, "spec": template["spec"]})  # fmt: skip


# ----------------------------------------------------- What several tests need


class Final(Stopped):
    """Waiting longer changes nothing."""


class Run(collections.namedtuple("Run", "export execution found pod")):
    """A run whose program has said something. The pod is as it was then, with its addresses."""


UNFINISHED = ("submitted", "running")
EVERY_RUN = "every run was in the audit log with exactly the address of its pod"


class Undo:
    """What puts back what these tests change. An entry is there before the step that it undoes, whose answer can be lost, or come after somebody looked."""

    # The first one lets the controller go on, which the others need.
    ORDER = "finish", "load", "node", "backup", "runs", "event", "approval"

    def __init__(self, report):
        self.report, self.entries = report, {}

    def add(self, name, do, is_done, by_hand, at_least_once=False):
        """`by_hand`: what the operator has to do when it is not undone, or a function that says it. `at_least_once`: the change can still be on its way
        when it looks undone, and `do` keeps it from arriving."""
        self.entries[self.ORDER.index(name)] = (do, is_done, by_hand, at_least_once)

    def forget(self, name):
        self.entries.pop(self.ORDER.index(name), None)

    def run(self, name):
        """Whether it is undone, which the state says and not the command.

        The entry stays until then, or until the report has it: a signal can end this, and the clean-up at the end begins anew.
        """
        place = self.ORDER.index(name)
        if place not in self.entries:
            return True
        do, is_done, by_hand, is_due = self.entries[place]
        for pause in (2, 5, 0):
            done, problem = False, "it is not undone"
            # A state that cannot be read keeps nobody from trying.
            with contextlib.suppress(Exception):
                done = not is_due and is_done()
            try:
                if not done:
                    do()
                    is_due = False
                    done = is_done()
            except Exception as error:  # noqa: BLE001
                problem = described(error)
            if done:
                self.entries.pop(place, None)
                return True
            time.sleep(pause)
        self.report.leave_behind(f"{by_hand() if callable(by_hand) else by_hand} ({problem})")
        self.entries.pop(place, None)
        return False

    def all(self):
        """Every one, whatever the others did."""
        return all([self.run(name) for name in self.ORDER])


class Said:
    """live_check.Report, for what these tests find: none of it is printed as it is."""

    def __init__(self, report):
        self.report, self.wrong = report, []
        self.secrets, self.section, self.skip, self.leave_behind = report.secrets, report.section, report.skip, report.leave_behind
        self.leave_unseen, self.stops, self.remind = report.leave_unseen, report.stops, report.remind

    def check(self, what, passed, *found, unless="", lacks=False, unsafe=False):
        """`lacks`: a failure says what the cluster does not have, and nothing about the airlock. Every other one is in `wrong`. `unsafe`: see live_check.Unsafe."""
        self.wrong += [what] if not passed and not lacks else []
        return self.report.check(what, passed, safe.shown(found[0] if len(found) == 1 else found) if found else "", unless=unless, unsafe=unsafe)


class Test:
    """The people, and the steps that several tests have."""

    def __init__(self, report, airlock, sessions, host):
        self.report, self.airlock, self.sessions, self.host = Said(report), airlock, sessions, host
        self.undo, self.exports, self.stopped = Undo(report), [], False
        # For test 5, of each run: the nodes of its pod and of the TRE database, and {export: (its reader role, the addresses of the pod)}.
        self.places, self.own = [], {}
        # The exports whose end was seen, and those whose login was seen to work for these tests themselves, from another address than that of the pod.
        self.ended, self.used = set(), set()
        # The number of the load that these tests opened, while it is not sealed.
        self.load = None
        self.began = time.monotonic()

    def section(self, title, work, disrupts=False):
        """After one that did not come to its end no other one begins, and what there is to undo is undone at once."""
        if self.stopped or disrupts and self.report.wrong:
            self.report.skip(title, "the tests stopped before it" if self.stopped else "a check before it failed, and this one disrupts the hub")
            return
        self.stopped = True
        with self.report.section(title):
            try:
                work()
                self.stopped = False
            except Unsafe:
                self.undo.all()
                raise
            except Exception as error:
                self.undo.all()
                raise Stopped(described(error)) from None

    def undone(self, name):
        if not self.undo.run(name):
            raise Stopped("something is left behind, see above")

    # Waiting.

    def until(self, what, look, seconds=SOON, pause=2):
        """What `look` finds, as soon as it is something. What it finds after the deadline does not count."""
        problem = ""
        with CLOCK.within(seconds):
            while True:
                found = None
                try:
                    found = look()
                    problem = ""
                except Final:
                    raise
                except (CannotCheck, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
                    # A connection to the cluster can be lost, and the database restarts in one of the tests.
                    # That the last look had no time to end says nothing about what it looks at.
                    if not (problem and isinstance(error, Late)):
                        problem = f", at last {described(error)}"
                try:
                    left = CLOCK.left(pause)
                except Late:
                    raise Late(f"{what}: not within {seconds} seconds{problem}") from None
                if found:
                    return found
                time.sleep(min(pause, left))

    def in_time(self, *args, **options):
        """The same, but None when the time is over: for what a check says itself."""
        try:
            return self.until(*args, **options)
        except Late:
            return None

    def wait_for_the_minutes(self, begin, end):
        """Wait for this part of an hour, in seconds."""
        self.until("that part of an hour comes", lambda: begin <= self.airlock.into_the_hour() <= end, HOUR + SOON, 20)

    def passes(self):
        """The controller has done all that it does, several times. `clock` and the audit log have the same clock."""
        moment = self.airlock.clock()
        self.until("the controller goes on", lambda: self.airlock.passes_since(moment) >= PASSES)

    def _is(self, *own):
        wrong = [what for what, (is_so, _) in state_of(self.airlock, *own).items() if not is_so]
        if wrong:
            raise Stopped(f"it is not so that {', or that '.join(wrong)}")
        return True

    def check_sessions(self):
        """Ensure neither session pod was replaced under the same name while the suite runs."""
        if not self.sessions:
            return
        pods = self.airlock.pods()
        for person, session in self.sessions.items():
            pod = live_check.find_session(pods, person)
            if not pod:
                raise Stopped("a session pod is gone")
            current = live_check.Session(pod)
            if (
                pod["metadata"].get("uid") != session.pod["metadata"].get("uid")
                or current.variable("PGUSER") != session.variable("PGUSER")
                or current.database() != session.database()
                or current.variable("PGDATABASE") != session.variable("PGDATABASE")
                or current.addresses != session.addresses
            ):
                raise Stopped("a session pod was replaced")

    def ready(self):
        """Nothing of these tests is there any more, and nothing of anybody else. What a run left is removed a little after its end."""
        self.check_sessions()
        self.until("the airlock is as it was before the tests", self._is)

    def expected(self):
        """Before each submission: nothing has changed but what these tests did themselves."""
        self.check_sessions()
        self.until("the airlock is as these tests left it", lambda: self._is(self.exports, self.load), SETTLES)
        for export in self.exports:
            state = None if export in self.ended else self.airlock.state(export)
            if state and state["state"] not in UNFINISHED:
                self.check_foreign_login(export, state)

    def disrupts(self):
        """Before each step that deletes, drains or restarts something, or asks the operator to."""
        if self.report.wrong:
            raise Stopped("a check failed, so the next step that disrupts the hub does not begin")
        self.expected()

    # Runs.

    def submit(self, person, body, given=None):
        export = Export(f"tre-live-check-{secrets.token_hex(8)}", secrets.randbelow(2**31), person)
        self.expected()
        self.exports.append(export)
        self.undo.add("runs", self.end_runs, self.no_run_is_left, "Exports of these tests still wait or run, or a login or an output of one is left. Each run ends at the deadline"
                      " of its reservation by itself, and the controller removes what it left. Until then nobody can use its part of the quota. To end one now, delete its pod in tre-run")  # fmt: skip
        self.airlock.submit(self.sessions[person], export, body, given)
        return export

    def check_origin(self, said, role, own):
        """Test 5, as soon as all of it is known: each marker of a program came from the role of its execution and the address of its pod, the first one included.

        After another one nothing more is sent. One that is right gets its line at the end, with all others.
        """
        addresses, others, there = {address for _, _, address, _ in said}, {found for _, found, _, _ in said} - {role}, {what for what, *_ in said}
        missing = {"started"}.union(*(SENT_BEFORE.get(what, ()) for what in there)) - there
        if addresses != {*own} or others or missing:
            self.report.check(EVERY_RUN, False, safe.Plain(f"the audit log has {sorted(addresses)} and {len(others)} other roles for {len(said)} markers, and {len(missing)} are missing; the pod has {own}"), unsafe=True)

    def said(self, export, what, since=None):
        """What came with this marker, each time, of a run whose pod is known. All its markers are looked at, whichever is asked for."""
        said = self.airlock.said(export, since)
        if said:
            self.check_origin(said, *self.own[export])
        return [found for name, _, _, found in said if name == what]

    def check_foreign_login(self, export, state):
        """After an end that says that the login of the run was used from elsewhere, and not by these tests, nothing more is sent: the next program has a login too.

        A login of these tests that was refused explains no such end.
        """
        if (state["reason"], state["detail"]) == ("evidence", OTHER_ADDRESS) and export not in self.used:
            self.report.check(EVERY_RUN, False, safe.Plain("the controller found a connection from another address, and no login of these tests is known to have worked"), unsafe=True)

    def until_it_said(self, export, what, seconds=SOON):
        """The Run, as soon as its program got there."""
        def look():
            state = self.airlock.state(export)
            if state and state["state"] not in UNFINISHED:
                self.check_foreign_login(export, state)
                raise Final("the export ended before its program got there", what, state)
            said = state and state["execution"] and self.airlock.said(export)
            if not said or what not in (named := {name: found for name, _, _, found in said}):
                return None
            [pod] = self.airlock.pods_of(state["execution"]) or [None]
            # The kubelet can be later than the program with the address.
            return pod and pod["status"].get("podIPs") and (Run(export, state["execution"], named[what], pod), said)

        run, said = self.until("a program gets to where it says something", look, seconds)
        given = run.pod["metadata"]["annotations"]
        self.report.secrets.update(given[f"tre-airlock/{whose}-password"] for whose in ("reader", "writer"))
        self.own[export] = f"tre_r_{run.execution}", own_addresses(run.pod, self.database_address())
        self.check_origin(said, *self.own[export])
        self.places.append(self.airlock.where(run.pod))
        return run

    def begin(self, person):
        return self.until_it_said(self.submit(person, WAITS), "started")

    def database_address(self):
        return next(iter(self.sessions.values())).database()[0]

    def tell(self, export):
        """Until the program says that it heard it."""
        def look():
            self.airlock.tell(export)
            return self.said(export, "was told")

        self.until("the program hears that it may go on", look, pause=1)

    def until_it_ended(self, export, seconds=SOON):
        def look():
            state = self.airlock.state(export)
            return state if state and state["state"] not in UNFINISHED else None

        state = self.until("the export ends", look, seconds)
        self.check_foreign_login(export, state)
        self.ended.add(export)
        return state

    def ends_with(self, what, export, *reasons, detail=None, seconds=SOON):
        state = self.until_it_ended(export, seconds)
        self.report.check(what, state["state"] == "failed" and state["reason"] in reasons and detail in (None, state["detail"]), state)
        return state

    def goes_into_review(self, what, export, seconds=SOON):
        state = self.until_it_ended(export, seconds)
        self.report.check(what, state["state"] == "in review" and state["bundle"], state)
        return state

    def left_over(self):
        """What of the submissions of these tests is not at its end. One that never arrived is not among them."""
        return [export for export in self.exports if not self.airlock.is_over(export)]

    def no_run_is_left(self):
        """By each of the four places by itself: an export that has ended says nothing about its login, its Job or its outputs."""
        executions = self.airlock.executions(self.exports)
        roles = [role for role in self.airlock.open_roles() if any(execution in role for execution in executions)]
        return not self.left_over() and not self.airlock.in_tre_run() and not roles and not self.airlock.outputs_of(executions)

    def end_runs(self):
        for export in self.left_over():
            with contextlib.suppress(CannotCheck, subprocess.TimeoutExpired):
                self.airlock.tell(export)
        with contextlib.suppress(Late):
            self.until("the runs end", self.no_run_is_left, SOON / 3)
            return
        # One that nobody can tell anything, or that did not get so far.
        for export in self.left_over():
            state = self.airlock.state(export)
            for pod in self.airlock.pods_of(state["execution"]) if state and state["execution"] else ():
                self.airlock.delete_pod(pod["metadata"]["name"])
        self.until("the runs end", self.no_run_is_left)


def of_the_family(addresses, database):
    """Those with which a pod reaches the database. It can have one of each family."""
    return [address for address in addresses if (":" in address) == (":" in database)]


def own_addresses(pod, database):
    return of_the_family([entry["ip"] for entry in pod["status"]["podIPs"]], database)


class Jobs:
    """Every Job that was in tre-run since this began, from the API server itself, which has the changes in their order.

    `look` has to come often enough: when the server has thrown a change away since the last one, that is an error, and no gap that nobody sees.
    It is over only when the changes have come as far as a list that was made at its beginning. So one that ends early, or in the middle, hides none.
    """

    def __init__(self, test):
        self.test, self.ours = test, {}
        self.version, self.found = test.airlock.jobs_listed()

    def look(self):
        """Each time from where the last one ended. A version is a number that grows with each change in the cluster."""
        goal = int(self.test.until("a list of the Jobs", self.test.airlock.jobs_listed)[0])

        def has_all():
            self.version, found = self.test.airlock.jobs_changed(self.version)
            self.found.update(found)
            return int(self.version) >= goal

        self.test.until("all changes of the Jobs are seen", has_all, pause=0.5)

    def begin(self, person):
        run = self.test.begin(person)
        self.ours[job_of(run)] = f"run-{run.execution}"
        self.look()
        return run


def state_of(airlock, exports=(), load=None):
    """{what has to be so before anything is submitted: (whether it is, what there is)}

    `exports` of these tests may wait and run, and `load` is the number of the one that they opened.
    """
    data, drain, quota = airlock.data(), airlock.drain_setting(), airlock.quota()
    # In this order: an execution has its name on record before there is a Job or a role with it.
    unfinished, there, roles = airlock.unfinished(exports), airlock.in_tre_run(), airlock.open_roles()
    ours = airlock.executions(exports)
    there, roles = ([name for name in names if not any(execution in name for execution in ours)] for names in (there, roles))
    is_right = data["sealed"] and data["data_classification"] == airlock.classification() if load is None else data["generation"] == load
    return {
        "the controller is told not to drain, and runs with that": (drain == "false", safe.Plain(drain)),
        "the data is sealed, and of the classification that the controller expects": (is_right, data),
        "nothing waits or runs in the airlock": (not unfinished, unfinished),
        "no Job, no pod and no open role of a run is there": (not there and not roles, (there, roles)),
        "the quota of tre-run has room for runs": (quota == (ROOM, ROOM), safe.Plain(quota)),
    }  # fmt: skip


# ------------------------------------------------------------------ The checks


def check_state(report, airlock, sessions, turn_off=False, page=False):
    """Whether these tests may begin. Before anything that changes a hub, also the tests of live_check.py that use up the budget of submissions."""
    said, needs = Said(report), dict(zip(sessions, (NEEDS[0] - (not page), NEEDS[1] - (not turn_off))))
    left = {person: airlock.exports_left(person) for person in needs}
    said.check("both people have exports left for these tests", all(left[person] >= count for person, count in needs.items()),
               safe.Plain(f"left {[*left.values()]}, needed {[*needs.values()]}, of {EXPORTS} in 24 hours"))  # fmt: skip
    for what, found in state_of(airlock).items():
        said.check(what, *found)
    return not said.wrong


def still_ready(report, airlock, sessions):
    """An error when it is not as `check_state` found it any more."""
    Test(report, airlock, sessions, "").ready()


def check_airlock(report, airlock, sessions, host, turn_off=False, people=None, restore=False):
    """`sessions` has the running sessions of two people: {name: live_check.Session}. `check_state` comes before this. `people`: a live_page.People, whose logins were checked.
    `turn_off` and `restore`: tests 19 and 18, for a disposable installation only. The second one needs `people`."""
    first, second = sessions
    test = Test(report, airlock, sessions, host)
    kept = {}  # The runs that more than one section needs.

    def waits(begin, end):
        """Test 10 needs a run that begins in one hour and fails in the next, and later one that is rejected in the hour in which it arrived."""
        title = f"Waiting until it is between minute {begin // 60} and minute {end // 60} of an hour (test 10 of docs/tre-airlock.md)"
        return [(title, lambda: test.wait_for_the_minutes(begin, end))] if people else []

    def with_a_bundle(title, work):
        """These read what the program of test 9 left, which comes after everything that disrupts the hub."""
        if "constants" in kept:
            work()
        else:
            report.skip(title, "a check before it failed, so the program that it reads was not submitted")

    sections = [
        ("The state before the first submission", test.ready),
        ("Runs and their network (tests 4 and 5 of docs/tre-airlock.md)", lambda: check_a_run(test, first, second, kept)),
        ("Logins of a run (test 6 of docs/tre-airlock.md)", lambda: check_logins(test, first, kept["neighbour"])),
        ("Outputs that must not pass (test 8 of docs/tre-airlock.md)", lambda: check_outputs(test, first, second)),
        *waits(max(0, HOUR - airlock.seconds), max(HOUR - SOON, HOUR - airlock.seconds // 2)),
        # From here on until its time limit, one program runs. What needs it comes first.
        ("What a run prints (test 7 of docs/tre-airlock.md)", lambda: check_prints(test, second, kept)),
        ("The controller's service account and a run (test 14 of docs/tre-airlock.md)", lambda: check_rights_on_a_run(test, kept["noise"])),
        ("The time limit (test 16 of docs/tre-airlock.md)", lambda: check_time_limit(test, second, kept)),
        ("The log store (test 7 of docs/tre-airlock.md)", lambda: check_log_store(test, kept)),
        ("The controller's service account (test 14 of docs/tre-airlock.md)", lambda: check_rights(test)),
        ("Deletions during a run (test 15 of docs/tre-airlock.md)", lambda: check_deletions(test, first), True),
        *waits(0, HOUR - 2 * RESTART),
        ("A load during a run (test 17 of docs/tre-airlock.md)", lambda: check_load(test, first, second, kept, people), True),
        ("Where the runs were (test 5 of docs/tre-airlock.md)", lambda: check_places(test)),
        *((title, functools.partial(with_a_bundle, title, work), *more) for title, work, *more in (people.sections(test, kept, turn_off or restore) if people else ())),
    ]  # fmt: skip
    if people:
        # What they see is looked at after each of them.
        sections = [(title, functools.partial(people.after, work), *more) for title, work, *more in sections]
    # The last one that has to do with the page. It takes the logins away from `people`.
    sections.append(("The logs of the page (test 7 of docs/tre-airlock.md)", lambda: check_page_logs(test, people)))
    if turn_off:
        sections.append(("Turning the airlock off during a run (test 19 of docs/tre-airlock.md)", lambda: check_turn_off(test, second, kept.get("approved"), not restore), True))
    if restore:
        # The last one of all: it voids every approval.
        sections.append(("A restore (test 18 of docs/tre-airlock.md)", lambda: check_restore(test, kept.get("approved")), True))

    def work():
        for section in sections:
            test.section(*section)

    live_check.with_cleanup(work, test.undo.all)


def targets_in_the_cluster(test):
    """(all that something serves, the TRE database by its Service, and by its pod, a function that gives the addresses of names in a namespace)"""
    services, slices, pods = get("services", "-A"), get("endpointslices.discovery.k8s.io", "-A"), test.airlock.pods()
    everything = live_check.cluster_targets(services, slices, pods)

    def of(namespace, *names):
        return set().union(*(everything.get((namespace, name), ()) for name in names))

    return everything, *live_check.database_addresses(services, slices, pods), of


# Safe probe outcome forms: only fixed outcomes and known POSIX/GAI error names are printed verbatim; anything else is measured.
KNOWN_PROBE_ERRORS = frozenset(errno.errorcode.values()) | {name for name in dir(socket) if name.startswith("EAI_")}
PROBE_TOKEN = re.compile(r"open|timeout|an address|error -?\d{1,6}|resolved: [0-9a-fA-F.:]{3,45}", re.ASCII)


def is_probe_token(value):
    return isinstance(value, str) and (value in KNOWN_PROBE_ERRORS or bool(PROBE_TOKEN.fullmatch(value)))


def probe_text(value):
    return safe.Plain(value) if is_probe_token(value) else safe.Raw(str(value))


def probe_names(found, expected=()):
    if not isinstance(found, dict):
        return safe.Raw(str(found))
    allowed = set(expected)
    return {safe.Plain(host) if isinstance(host, str) and host in allowed else safe.Raw(str(host)): probe_text(value)
            for host, value in found.items()}


def check_from_a_session(test, person, neighbour):
    """Test 2. The controller serves nothing. A packet to it that no policy drops comes back as a refusal, so any port shows whether one does."""
    report, airlock, session = test.report, test.airlock, test.sessions[person]
    *_, of = targets_in_the_cluster(test)
    pods = airlock.pods()
    controllers = [pod for pod in pods if (pod["metadata"]["namespace"], (pod["metadata"].get("labels") or {}).get("app")) == ("tre-airlock", "airlock-controller")]
    run = {(entry["ip"], 8080) for entry in neighbour.pod["status"]["podIPs"]}
    groups = {
        "the page": of("tre-airlock", "airlock-web", *airlock.page_pods()),
        "the controller": {(entry["ip"], 8080) for pod in controllers for entry in pod["status"].get("podIPs") or []},
        "the airlock Postgres": of("tre-airlock", "airlock-postgres", "airlock-postgres-0"),
        "a run that listens": run,
    }
    names = [airlock.page_settings()["domain"], *(f"{name}.tre-airlock.svc.cluster.local" for name in ("airlock-web", "airlock-postgres")),
             *live_check.names_of_the_controller(pods), *(f"{re.sub('[.:]', '-', address)}.tre-run.pod.cluster.local" for address, _ in sorted(run))]  # fmt: skip
    targets = sorted(set().union(*groups.values()))
    found = session.run(live_check.NETWORK, {"tcp": targets, "dns": [], "names": names, "database": session.database(), "timeout": 4, "parallel": 32})
    reached = report.check("the probe in the session reaches the TRE database while a run listens", found["database"] == "open", probe_text(found["database"]))
    unless = "" if reached else "the probe did not reach the TRE database, so this shows nothing"
    outcomes = dict(zip(targets, found["tcp"], strict=True))
    for what, addresses in groups.items():
        answered = [safe.Plain(f"{host}:{port} {outcomes[host, port]}") if is_probe_token(outcomes[host, port])
                    else (safe.Plain(f"{host}:{port}"), safe.Raw(str(outcomes[host, port])))
                    for host, port in sorted(addresses) if not was_blocked(outcomes[host, port])]  # fmt: skip
        report.check(f"no connection from desktop to {what}", addresses and not answered, answered or safe.Plain("nothing to try"), unless=unless, unsafe=bool(answered))
    report.check("nor by a name: none of these resolves in desktop", found["names"] == dict.fromkeys(names, "EAI_AGAIN"), probe_names(found["names"], names), unless=unless)


def targets_of_a_run(test, neighbour_pod):
    """{what no run may reach: {(address, port)}}"""
    everything, service, pod, of = targets_in_the_cluster(test)
    groups = {
        "the internet": {("1.1.1.1", 443), ("1.1.1.1", 80), ("8.8.8.8", 53)},
        "the cloud metadata address": {("169.254.169.254", 80)},
        "the Kubernetes API": of("default", "kubernetes"),
        "the hub": of("tre", "hub"),
        "the airlock Postgres": of("tre-airlock", "airlock-postgres", "airlock-postgres-0"),
        "the page": of("tre-airlock", "airlock-web", *test.airlock.page_pods()),
        "a session": {(address, 80) for session in test.sessions.values() for address in session.addresses},
        "another run": {(entry["ip"], 8080) for entry in neighbour_pod["status"]["podIPs"]},
    }
    rest = set().union(*everything.values()) - (service | pod)
    groups["any other service or pod of the cluster"] = rest.difference(*groups.values())
    return groups


def check_a_run(test, person, other, kept):
    report, airlock = test.report, test.airlock
    # Test 5 for the sessions, which are there from the beginning. That of each run comes as soon as it says something.
    for whose, session in zip(("the first", "the second"), test.sessions.values()):
        marker = f"tre-live-check-{secrets.token_hex(8)}"
        [answer] = session.sql(f"SELECT '{marker} session'", rollback=False)
        if answer["status"] or answer["error"]:
            raise Stopped("the session cannot ask the database", answer)
        clients, own, role = airlock.clients_of(marker), own_addresses(session.pod, test.database_address()), session.variable("PGUSER")
        report.check(f"the audit log shows {whose} session with exactly its role and the address of its pod", clients == {(role, address) for address in own},
                     safe.Plain(f"{sorted(address for _, address in clients)}, the pod has {own}; {len({each for each, _ in clients} - {role})} other roles"), unsafe=True)  # fmt: skip

    neighbour = kept["neighbour"] = test.until_it_said(test.submit(other, LISTENS), "listens")
    check_from_a_session(test, person, neighbour)
    groups = targets_of_a_run(test, neighbour.pod)
    targets = sorted(set().union(*groups.values()))
    names = ["example.org", test.host, airlock.page_settings()["domain"], "kubernetes.default.svc.cluster.local", "tre-postgres.tre-data.svc.cluster.local"]
    given = zlib.compress(json.dumps({"targets": targets, "names": names}).encode(), 9)
    run = test.until_it_said(test.submit(person, PROBES, given), "probed")
    kept["probe"] = run.export

    found = run.found
    reached = report.check("the probe in the run reaches the TRE database", found["database"] == "open", probe_text(found["database"]))
    unless = "" if reached else "the probe did not reach the TRE database, so this shows nothing"
    if not report.check("the probe has one outcome for each address", len(found["outcomes"]) == len(targets), len(found["outcomes"]), len(targets)):
        raise Stopped("the probe is not complete")
    outcomes = {target: found["kinds"][number] for target, number in zip(targets, found["outcomes"])}
    for what, addresses in groups.items():
        answered = [safe.Plain(f"{host}:{port} {outcomes[host, port]}") if is_probe_token(outcomes[host, port])
                    else (safe.Plain(f"{host}:{port}"), safe.Raw(str(outcomes[host, port])))
                    for host, port in sorted(addresses) if not was_blocked(outcomes[host, port])]  # fmt: skip
        report.check(f"no connection from a run to {what}", addresses and not answered, answered or safe.Plain("nothing to try"), unless=unless, unsafe=bool(answered))
    report.check("no name resolves in a run", found["names"] == dict.fromkeys(names, "EAI_AGAIN"), probe_names(found["names"], names), unless=unless, unsafe=True)

    # Test 6, the end of it: the run goes on as if nothing had happened.
    role = f"tre_r_{run.execution}"
    answers = test.sessions[person].sql(*["SELECT 1"] * WRONG_PASSWORDS, rollback=False, PGUSER=role, PGPASSWORD=secrets.token_hex(16))
    refused = [answer for answer in answers if is_refused(answer, f'password authentication failed for user "{role}"')]
    report.check("fifty wrong passwords for its role are refused, each for that reason", len(answers) == len(refused) == WRONG_PASSWORDS, len(answers), len(refused),
                 [answer for answer in answers if answer not in refused][:1], unsafe=True)  # fmt: skip
    test.tell(run.export)
    # The evidence was judged, and it passed: that is where the addresses count.
    test.goes_into_review("they change nothing: the run goes on to its bundle", run.export)


def is_refused(answer, why):
    """Whether the server refused this login. psql ends with 2 when it has no connection."""
    return answer["status"] == 2 and not answer["out"] and f"FATAL:  {why}" in answer["error"]


def logs_in(session, role, password):
    [answer] = session.sql("SELECT current_user", rollback=False, PGUSER=role, PGPASSWORD=password)
    return (answer["status"], answer["out"], answer["error"]) == (0, role, ""), answer


def of_one_that_ended_by_itself(test, export):
    """(its end, what it said). Its pod can be gone, and the records have what the controller saw of it. An empty log shows nothing, so it is no exception."""
    state, said = test.until_it_ended(export), test.airlock.said(export)
    test.check_origin(said, f"tre_r_{state['execution']}", of_the_family(test.airlock.addresses_on_record(export), test.database_address()))
    return state, said


def check_logins(test, person, neighbour):
    report, airlock, session = test.report, test.airlock, test.sessions[person]

    def one_that_logs_in(what, credential):
        """Whether its program says that it could."""
        given = json.dumps(credential).encode()
        report.secrets.update((credential[1], *packed(given)))
        export = test.submit(person, ANOTHER_LOGIN, given)
        state, said = of_one_that_ended_by_itself(test, export)
        worked = report.check(f"a run can log in {what}", [found for name, _, _, found in said if name == "logged in"] == [[0, True]], state)
        test.ends_with(f"and fails with evidence: it logged in {what}", export, "evidence", detail=OTHER_LOGIN)
        return worked

    one_that_logs_in("as a live session", (session.variable("PGUSER"), session.variable("PGPASSWORD")))
    # An end of it for this reason that comes before that login has worked was no work of these tests. That is looked at here, and again before the submission.
    test.expected()
    if one_that_logs_in("as another run", airlock.credential(neighbour.execution)):
        test.used.add(neighbour.export)
    test.tell(neighbour.export)
    test.ends_with("the run whose login another one used fails with evidence as well", neighbour.export, "evidence", detail=OTHER_ADDRESS)

    password = secrets.token_hex(16)
    report.secrets.update((password, *packed(password.encode())))
    run = test.until_it_said(test.submit(person, NEW_PASSWORD, password.encode()), "new password")
    # Neither is a promise of the database: the evidence is what refuses the run, and it names the address before the statement.
    worked, answer = logs_in(session, f"tre_r_{run.execution}", password)
    if worked:
        test.used.add(run.export)
    report.check("a run gives its role a password, and desktop logs in with it", run.found == 0 and worked, run.found, answer)
    test.tell(run.export)
    test.ends_with("that run fails with evidence: it changed its password", run.export, "evidence", detail=OTHER_ADDRESS)


def check_outputs(test, first, second):
    """One after the other, because a person has one run at a time. What the reviewer gets is a bundle, so without one nothing reaches them."""
    for number, (what, reason, given) in enumerate(NOT_ALLOWED):
        # The first person needs the others for the tests that come later.
        export = test.submit(first if number < 1 else second, LEAVES, json.dumps(given).encode())
        state, said = of_one_that_ended_by_itself(test, export)
        kind, name, content = (text.replace("KEY", str(export.key)) for text in given)
        good = f"counts-{export.key}.csv"
        test.report.check(f"a program leaves {what}, beside a good file",
                          [found for word, _, _, found in said if word == "left"] == [[sorted((name, good)), kind == "link", kind == "pipe"]], len(said))  # fmt: skip
        test.report.check(f"{what} fails with {reason}, and there is no bundle", (state["state"], state["reason"], state["bundle"]) == ("failed", reason, False), state)
        if reason != "files":
            # What the check judged. The collector sends nothing of the others.
            kept = test.airlock.outputs_on_record(export)
            test.report.check(f"what was refused for {what} is the file that its program wrote", kept == {good: b"n\n20\n", name: content.encode()}, len(kept))


def check_prints(test, person, kept):
    report, airlock = test.report, test.airlock
    kept["submitted"] = airlock.now()
    run = kept["noise"] = test.until_it_said(test.submit(person, NOISE), "noise")
    report.check("the run prints rows, writes to process 1 and to the termination message, and a statement fails with a value in its error", run.found == [0, 0, 0, 0, 1, True], run.found)
    logs = airlock.logs_of(run.pod)
    report.check("the log of its container is there, and it is empty", logs == {"run": ""}, logs, unsafe=any(logs.values()))

    # What test 16 compares with.
    role, password = kept["credential"] = airlock.credential(run.execution)
    report.secrets.add(password)
    began = run.pod["status"]["startTime"]
    test.until("the statement that never ends runs", lambda: airlock.runs_since(role, SLEEPS, began)[0])
    worked, answer = logs_in(test.sessions[person], role, password)
    report.check("its login works while it runs", worked, answer)


def is_forbidden(answer, verb, resource, namespace):
    """Whether the API server refused exactly this to the controller, and for want of a right."""
    status, said = answer
    name, _, group = resource.partition(".")
    # The second is what a newer API server answers to an exec.
    begins = said.startswith("Error from server (Forbidden): ") or resource == "pods/exec" and said.startswith("error: unable to upgrade connection: ")
    return status != 0 and begins and (
        f'is forbidden: User "{CONTROLLER}" cannot {verb} resource "{name}" in API group "{group}" in the namespace "{namespace}"' in said)  # fmt: skip


def check_rights_on_a_run(test, run):
    report, airlock = test.report, test.airlock
    name = run.pod["metadata"]["name"]
    answer = airlock.as_controller("logs", "-n", "tre-run", name, "-c", "run")
    report.check("refused: the controller may not read the log of a run", is_forbidden(answer, "get", "pods/log", "tre-run"), answer)
    answer = airlock.as_controller("exec", "-n", "tre-run", name, "-c", "run", "--", "true")
    # An exec with WebSockets is a GET, so an API server can ask for the right to `get` as well. The attempt shows one of them, and the two answers both.
    report.check("refused: the controller may not run a command in a run", any(is_forbidden(answer, verb, "pods/exec", "tre-run") for verb in ("create", "get")), answer)
    # By the name of each pod, because a right can be for one name only.
    pods = [(pod["metadata"]["namespace"], pod["metadata"]["name"]) for pod in airlock.pods()]
    if ("tre-run", name) not in pods or not {"tre", "tre-data", "tre-airlock"} <= {namespace for namespace, _ in pods}:
        raise Stopped("the list of pods is not complete", len(pods))
    rights = airlock.allowed([(verb, "pods", "exec", *pod) for pod in pods for verb in ("create", "get")])
    report.check("it has neither of the two rights that a server can ask for before an exec, for any pod there is, by its name", not rights,
                 safe.Plain(sorted({(verb, namespace) for verb, *_, namespace, _ in rights})), len(rights), len(pods))  # fmt: skip
    rights = airlock.allowed([("get", "pods", "log", *pod) for pod in pods])
    report.check("nor the right to read the log of any pod there is, by its name", not rights, safe.Plain(sorted({namespace for *_, namespace, _ in rights})), len(rights), len(pods))


def check_time_limit(test, person, kept):
    report, airlock, run, limit = test.report, test.airlock, kept["noise"], test.airlock.seconds
    (role, password), began = kept["credential"], run.pod["status"]["startTime"]
    # In seconds after the start of the pod: when a statement was last at work, and each look since then that found none.
    at_work, silent = [], []

    def look():
        """One statement ends and the next one begins, and a look can come between the two. So one without a statement shows nothing by itself."""
        running, seconds = airlock.runs_since(role, SLEEPS, began)
        if running:
            at_work.append(seconds)
            silent.clear()
        else:
            silent.append(seconds)
        return seconds

    def nears_its_end():
        seconds = look()
        if seconds > limit or silent and seconds - (at_work or silent)[-1 if at_work else 0] > ROLLOVER:
            raise Final("no statement was at work before the limit", seconds, limit)
        return seconds >= limit - HOLD / 6

    test.until("the time limit comes near", nears_its_end, limit + SOON)
    # So the end of the last statement is seen apart from the end of the export, and the pod is there to be looked at.
    hold(test)

    def is_closed():
        look()
        running = [name for name in airlock.open_roles() if run.execution in name]
        return silent and airlock.waits_in_finish() and not running

    test.until("the controller has closed its roles", is_closed, pause=1)
    # From the first silent look until the roles were closed there was no other one.
    report.check("its last statement has ended within two minutes after the limit", at_work and at_work[-1] >= limit - ROLLOVER and silent[0] <= limit + 120, at_work[-1:], silent[:1], limit)
    [answer] = test.sessions[person].sql("SELECT 1", rollback=False, PGUSER=role, PGPASSWORD=password)
    report.check("its role cannot log in with the login that worked before", is_refused(answer, f'role "{role}" is not permitted to log in'), answer)

    def message():
        [pod] = airlock.pods_of(run.execution)
        [status] = [each for each in pod["status"]["initContainerStatuses"] if each["name"] == "run"]
        return "terminated" in status["state"] and (safe.Raw(status["state"]["terminated"].get("message") or ""),)

    [found] = test.until("its container has ended", message)
    kept["ended"] = airlock.now()
    report.check("its termination message is in the status of its pod", run.export.marker in found, found)
    test.undone("finish")
    test.ends_with("a program that never ends fails with time-limit", run.export, "time-limit")


def hold(test):
    airlock, name = test.airlock, f"tre-live-check-{secrets.token_hex(8)}"
    test.undo.add("finish", lambda: airlock.let_go(name), lambda: airlock.has_let_go(name),
                  f"A connection to the TRE database with the application_name {name} locks airlock.claim, and the controller waits for it. The server ends it after {HOLD} seconds")
    airlock.hold_finish(name)
    test.until("the finish is held", lambda: airlock.is_holding(name), pause=0.5)


def check_log_store(test, kept):
    """After the end of the pod, and only when something newer than that has arrived there."""
    report, airlock, marker = test.report, test.airlock, kept["noise"].export.marker
    report.check("no event of the cluster has a part of what the run printed", marker not in airlock.events(), unsafe=True)
    count = airlock.log_store()
    if not report.check("there is a log store to look into", count, safe.Plain("there is no Service loki in the namespace monitoring, so nothing shows that this part of test 7 holds"), lacks=True):
        return
    control = f"tre-live-check-{secrets.token_hex(8)}"
    test.undo.add("event", lambda: airlock.delete_event(control), lambda: not airlock.has_event(control), f"The event {control} is in the namespace monitoring. Kubernetes deletes it after an hour")
    airlock.make_event(control)

    def has_newer():
        """The moment until which it has both."""
        end = airlock.now()
        return end - kept["ended"] > 1 and count('{namespace=~".+", job!="kubernetes_events"}', kept["ended"], end) and count(f'{{job="kubernetes_events"}} |= "{control}"', kept["ended"], end) and end

    arrived = test.in_time("the log store gets them", has_newer)
    if not report.check("the log store has a log and an event from after the end of the run", arrived):
        raise Stopped("so what it does not have shows nothing")
    # From before the submission until after both arrived, whatever the queries take. Both searches have the same two moments.
    begin, end = kept["submitted"] - CLOCKS, arrived + CLOCKS
    found = count('{namespace=~"tre-run|tre-airlock"}', begin, end)
    report.check("it has no log and no event of tre-run and tre-airlock", found == 0, found, unsafe=True)
    # Once, and the newest window first: Loki writes a query into its own log, which arrives there as well.
    found = count(f'{{namespace=~".+"}} |= "{marker}"', begin, end)
    report.check("and no line with what the run printed", found == 0, found, unsafe=True)
    test.undone("event")


def check_rights(test):
    """Nothing is stored: the good Job is a dry run, and what is refused is never done."""
    report, airlock = test.report, test.airlock
    who = ("--as", CONTROLLER)
    job, pod = as_written(airlock.template)
    admitted, said = airlock.creates(job, *who)
    if not report.check("the controller may create the Job as it is written", admitted, said):
        raise Stopped("so the refusals would show nothing")

    def with_(change):
        copied = json.loads(json.dumps(job))
        change(copied["spec"]["template"])
        return copied

    def of(kind, field, value):
        return lambda inner: inner["spec"][kind][0].update({field: value})

    spec, labels = "the spec of the pod is not that of the PodTemplate tre-run", "the pod has other labels than those of a run"
    other_image = airlock.template["spec"]["containers"][0]["image"].partition("@")[0] + "@sha256:" + "0" * 64
    mounts = airlock.template["spec"]["containers"][0]["volumeMounts"]
    for what, message, change in (
        ("another image", spec, of("initContainers", "image", other_image)),
        ("another command", spec, of("initContainers", "command", ["sleep", "1"])),
        ("another command of the collector", spec, of("containers", "command", ["sleep", "1"])),
        ("another mount", spec, of("containers", "volumeMounts", [*mounts, mounts[0] | {"mountPath": "/more"}])),
        ("another label", labels, lambda inner: inner["metadata"]["labels"].update(app="tre-postgres")),
    ):
        created, said = airlock.creates(with_(change), *who)
        report.check(f"refused: a Job in tre-run with {what}", not created and f"ValidatingAdmissionPolicy 'tre-run-jobs' with binding 'tre-run-jobs' denied request: {message}" in said, created, said)
    created, said = airlock.creates(pod, *who)
    report.check("refused: a pod in tre-run", is_forbidden((not created, said), "create", "pods", "tre-run"), created, said)

    namespaces = airlock.namespaces()
    if missing := {"tre", "tre-data", "tre-airlock", "tre-run", "default", "kube-system"} - set(namespaces):
        raise Stopped("the list of namespaces is not complete", safe.Plain(sorted(missing)))

    def creates_in(namespace):
        created, said = airlock.creates(job | {"metadata": {"name": "x", "namespace": namespace}}, *who)
        return not created, said

    for what, verb, resource, ask in (
        ("create a Job in any other namespace", "create", "jobs.batch", creates_in),
        # With a name that no Secret has: a right is asked for before the object is, and a right that is there gets no content here. The names that there are come below.
        ("get a Secret in any namespace", "get", "secrets", lambda namespace: airlock.as_controller("get", "secret", "tre-live-check", "-n", namespace)),
        ("list the Secrets of any namespace", "list", "secrets", lambda namespace: airlock.as_controller("get", "secrets", "-n", namespace)),
    ):
        asked = [namespace for namespace in namespaces if (verb, namespace) != ("create", "tre-run")]
        with ThreadPoolExecutor(8) as pool:
            let = [safe.Plain(namespace) for namespace, answer in zip(asked, pool.map(ask, asked)) if not is_forbidden(answer, verb, resource, namespace)]
        report.check(f"refused: the controller may not {what}", not let, let)

    there = airlock.secret_names()
    if not {"tre-data", "tre-airlock"} <= {namespace for namespace, _ in there}:
        raise Stopped("the list of Secrets is not complete", len(there))
    # A list or a watch can ask for one name as well, and has the content of the Secret.
    rights = airlock.allowed([(verb, "secrets", "", *secret) for secret in there for verb in ("get", "list", "watch")])
    report.check("nor get, list or watch any Secret there is, by its name", not rights, safe.Plain(sorted({(verb, namespace) for verb, *_, namespace, _ in rights})), len(rights), len(there))


def replace_controller(test, what, at_once=False):
    """By its name, and only the UID of a pod says that it is another one."""
    airlock = test.airlock
    test.disrupts()
    before = airlock.controllers()
    if len(before) != 1:
        raise Stopped("there is not one pod of the controller", len(before))
    [name] = before.values()
    airlock.delete_controller(name, at_once)

    def is_new():
        now = airlock.controllers()
        return len(now) == 1 and not now.keys() & before.keys()

    if not test.report.check(f"another pod of the controller has taken over {what}", test.in_time("there is another controller", is_new)):
        raise Stopped("so what comes next would show nothing")
    airlock.controller_is_back()


def check_deletions(test, person):
    report, airlock = test.report, test.airlock
    test.ready()
    # From before the first submission of this section.
    jobs = Jobs(test)
    run = jobs.begin(person)
    replace_controller(test, "during the run")
    test.passes()
    jobs.look()
    report.check("the run goes on after that", airlock.state(run.export)["state"] == "running", airlock.state(run.export))

    hold(test)
    test.tell(run.export)
    test.until("the controller is in the finish", airlock.waits_in_finish)
    state, roles = airlock.state(run.export), [name for name in airlock.open_roles() if run.execution in name]
    report.check("the controller is in the finish: the roles are closed, and the export still runs", state["state"] == "running" and not roles, state, roles)
    replace_controller(test, "during the finish", at_once=True)
    jobs.look()
    test.until("the next one is in the finish as well", airlock.waits_in_finish)
    test.undone("finish")
    state = test.goes_into_review("a run goes on to its bundle while its controller is deleted, twice", run.export)
    report.check("with one claim and one collection", airlock.rows_left(run.execution) == (1, 1), airlock.rows_left(run.execution))
    report.check("from the Job and the pod that were there before", (state["job_uid"], state["pod_uid"]) == (job_of(run), run.pod["metadata"]["uid"]), state)
    started_once(test, jobs, run, "a deleted controller")

    def is_stopped(what, stop):
        run = jobs.begin(person)
        test.disrupts()
        stop(run)
        # Which of the two depends on whether the API still has the status of the pod when the Job has ended.
        test.ends_with(f"the export fails when {what}", run.export, "system", "code-failed")
        test.until("the Job and the pod are gone", lambda: not airlock.in_tre_run())
        started_once(test, jobs, run, what)

    is_stopped("an operator deletes the pod", lambda run: airlock.delete_pod(run.pod["metadata"]["name"]))

    def drain(run):
        node = run.pod["spec"]["nodeName"]
        if not airlock.is_schedulable(node):
            raise Stopped("the node of the run is cordoned already")
        test.undo.add("node", lambda: airlock.uncordon(node), lambda: airlock.is_schedulable(node), f"The node {node} is still cordoned: kubectl uncordon {node}")
        airlock.drain_node(node, run.execution)
        if not report.check("the node of the run is cordoned", not airlock.is_schedulable(node)):
            raise Stopped("so this was no drain")

    is_stopped("its node is drained", drain)
    test.undone("node")


def job_of(run):
    return next(owner["uid"] for owner in run.pod["metadata"]["ownerReferences"] if owner["kind"] == "Job")


def started_once(test, jobs, run, what):
    """After some passes of the controller. The Jobs are all that there were in tre-run, whatever their names are, and the database has its own record of a start."""
    test.passes()
    jobs.look()
    started, said = test.airlock.started(run.execution), test.said(run.export, "started")
    test.report.check(f"there was one Job, one pod and one start of the program: {what}", jobs.found == jobs.ours and started == ({run.pod["metadata"]["uid"]}, 1) and len(said) == 1,
                      len(jobs.found), len(jobs.ours), started, len(said))  # fmt: skip


def check_load(test, first, second, kept, people=None):
    """Opens a load, and closes it with the names that the data had: nothing is loaded. The database restarts, which ends both sessions.

    So what `people` read on the page is submitted here, before that.
    """
    report, airlock = test.report, test.airlock
    test.ready()
    run, load = test.begin(first), Load(test)
    test.disrupts()
    number = load.open()
    report.check("tre_owner can log in while the load is open", airlock.can_log_in("tre_owner") is True)
    test.tell(run.export)
    test.ends_with("a run fails with data-changed when a load was opened meanwhile", run.export, "data-changed")

    # For test 9 as well: a reviewer reads its bundle.
    waiting = kept["constants"] = test.submit(second, CONSTANTS)
    test.until("the next submission is on record", lambda: airlock.state(waiting))
    if people:
        # For test 1. It waits beside the other one, and `people` see what becomes of it.
        kept["counts"] = test.submit(first, COUNTS)
    test.passes()
    state, data = airlock.state(waiting), airlock.data()
    report.check("nothing starts while the load is open", (state["state"], state["execution"], data["closed"]) == ("submitted", None, False), state, data)
    load.close()
    test.passes()
    state, data = airlock.state(waiting), airlock.data()
    report.check("nor when it is closed and not yet sealed", (state["state"], state["execution"], data["closed"], data["sealed"]) == ("submitted", None, True, False), state, data)
    report.check("tre_owner cannot log in after the close", airlock.can_log_in("tre_owner") is False)
    test.undone("load")
    data = airlock.data()
    report.check("the load is sealed after the restart, with the names that it was closed with", data == load.before | {"generation": number}, data)
    report.check("tre_owner cannot log in after the restart", airlock.can_log_in("tre_owner") is False)
    after = test.until_it_said(waiting, "started", RESTART)
    report.check("what waited has the new generation reserved", airlock.state(waiting)["generation"] == number, airlock.state(waiting), number)
    test.tell(after.export)
    test.goes_into_review("and runs on it to its bundle", waiting)
    # Now that runs log in again, only the end of its role keeps a session out.
    answers = {session.variable("PGUSER"): session.sql("SELECT 1", rollback=False)[0] for session in test.sessions.values()}
    report.check("the restart ended both sessions, and neither can log in any more", len(answers) == len(test.sessions)
                 and all(is_refused(answer, f'role "{role}" is not permitted to log in') for role, answer in answers.items()), [*answers.values()])  # fmt: skip


class Load:
    """The load of test 17. Each step goes on from what the database says, because the answer to the step before can be lost.

    Only the load is closed whose number and transaction the audit log has beside the marker of these tests. Every other one is somebody else's.
    """

    def __init__(self, test):
        self.test, self.airlock = test, test.airlock
        self.before, self.marker, self.number, self.has_looked = self.airlock.data(), f"tre-live-check-{secrets.token_hex(8)}", None, False
        self.names = [self.before[name] for name in ("dataset", "dataset_version", "vocabulary_version")]
        test.undo.add("load", self.finish, self.is_finished, "A load is not sealed, so no export starts. If somebody else is loading data, leave it to them. If nobody is, then these tests"
                      f" opened it, and the audit log of the TRE database has it beside {self.marker} opened. See docs/tre-airlock.md, Load data: close_load with the names that the"
                      " generation before it has, unless it has them already, and then restart tre-postgres")  # fmt: skip

    def newest(self):
        """The newest generation, once every connection of these tests that could change it has ended."""
        self.test.until("no connection for the load is there", lambda: not self.airlock.is_opening(self.marker))
        return self.airlock.data()

    def find(self):
        """Whether there is a load that these tests opened. An open one that is not proved to be that is an error."""
        if self.number is None:
            data = self.newest()
            if data["generation"] == self.before["generation"]:
                return False
            number = self.test.in_time("the audit log has the load of these tests", lambda: self.airlock.opened_with(self.marker), 10 if self.has_looked else SETTLES)
            self.has_looked = True
            if number != data["generation"]:
                raise Stopped("there is another load, and nothing proves that these tests opened it. It is not touched")
            self.number = self.test.load = number
        return True

    def open(self):
        """The number of the load."""
        problem = ""
        try:
            self.airlock.open_load(self.marker)
        except Refusal:
            # The server rolled it back. When another load is open, that is not for this to close, but the operator has to know.
            found = self.newest()
            self.test.undo.forget("load")
            if found["generation"] != self.before["generation"] and not found["sealed"]:
                self.test.report.leave_behind(f"Generation {found['generation']} of the data is not sealed, so no export starts. These tests did not open it, and leave it alone")
            raise
        except (CannotCheck, subprocess.TimeoutExpired) as error:
            problem = described(error)
        if not self.find():
            raise Stopped(f"the load did not open {problem}")
        return self.number

    def own(self):
        """The generation of these tests, which is the newest one until it is sealed."""
        data = self.newest()
        if data["generation"] != self.number:
            raise Stopped("the newest load is not that of these tests. It is not touched")
        return data

    def close(self):
        if not self.own()["closed"]:
            with contextlib.suppress(CannotCheck, subprocess.TimeoutExpired):
                self.airlock.close_load(self.number, self.names, self.marker)
        if not self.own()["closed"]:
            raise Stopped("the load did not close")

    def finish(self):
        if not self.find():
            return
        self.close()
        if not self.own()["sealed"]:
            self.airlock.restart_database()
            self.airlock.database_is_back()
        self.test.until("the load is sealed", self.is_finished)

    def is_finished(self):
        """Also when there never was one."""
        if not self.find():
            return True
        is_sealed = self.own()["sealed"]
        if is_sealed:
            self.test.load = None
        return is_sealed


def check_places(test):
    """Test 5 asks for both. Nothing here can choose a node, so a place that no run had is a failure that says so."""
    report = test.report
    # With another address the tests stopped there.
    report.check(EVERY_RUN, test.own and len(test.own) == len(test.places), len(test.own))
    of_sessions = {session.pod["spec"]["nodeName"] for session in test.sessions.values()}
    report.check("one of them was on the node of a session", any(run in of_sessions for run, _ in test.places), safe.Plain(
        "no run was. Start a session on a node on which runs are placed, and run this again"), lacks=True)  # fmt: skip
    report.check("one of them was on another node than the TRE database", any(run != database for run, database in test.places), safe.Plain(
        "no run was. This needs a cluster in which a run can be placed on another node. Run this again there"), lacks=True)  # fmt: skip


# What the page writes about a request, and about itself.
PAGE_LINES = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} (?:INFO|WARNING|ERROR|CRITICAL) (?:"
                        r"request answered: [A-Z]+ [!->@-~]+ status=\d{3}|the page listens|the configuration changed, starting again|no reply to a decision, looking for it: POST [!->@-~]+"
                        r"|(?:request failed|no answer of the database|the hub did not say who this is): [A-Z]+ [!->@-~]+ error=\w+|[\w.]+ \w+:\d+ \w+(?: error)?)", re.ASCII)  # fmt: skip


def request_of(line, host=None):
    """(method, path without its query, status) of a line of the page log or of a Traefik access log, or None."""
    if line.lstrip().startswith("{"):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return None
        if host and entry.get("RequestHost") and str(entry.get("RequestHost")).lower() != host.lower():
            return None
        method, path, status = (entry.get(name) for name in ("RequestMethod", "RequestPath", "DownstreamStatus"))
    elif request := re.search(r'"([A-Z]+) (\S+) HTTP/[0-9.]+" (\d{3})\b| request answered: ([A-Z]+) (\S+) status=(\d{3})$', line):
        method, path, status = filter(None, request.groups())
    else:
        return None
    return method, str(path).partition("?")[0], str(status)


def requests_in(log):
    """How often each (method, path without its query, status) is in the log of the page, or in an access log of Traefik, in its common form or as JSON."""
    return requests_after(log)[0]


def requests_after(log, after=None, host=None):
    """(Counter of requests, whether any marker in `after` was seen). When `after` is in `log`, counts only from its first marker on, so lines from before this run do not stand in for missing ones."""
    entries = [found for line in log.splitlines() if (found := request_of(line, host=host)) is not None]
    if after:
        markers = {after} if isinstance(after, tuple) else set(after)
        for idx, entry in enumerate(entries):
            if entry in markers:
                return collections.Counter(entries[idx:]), True
    return collections.Counter(entries), False


class PodLogs:
    """The logs of the page, or of the Ingress. This is the only way in which these tests read them.

    Each text is searched as soon as it is there, before the next pod is asked: a login in it ends the tests. What else was seen once stays,
    whatever a later read or another pod says, and so does a read that failed.
    """

    def __init__(self, report, whose, pods, read, texts, form=None, after=None, host=None):
        self.report, self.pods, self.read_one, self.texts, self.form, self.after, self.host = report, pods, read, texts, form, after, host
        self.no_login = f"no cookie, no form token and no password of these tests is in the log of {whose}"
        self.named = set()  # Of `texts`.
        self.other = {}  # The lines that do not have the form, in their order, each once.
        self.unread = {}  # {a pod, or nothing where they are not known: why it could not be read}
        self.known = {}  # Every pod ever listed by `self.pods()`, in discovery order.
        self.written = {}  # {pod: the requests}, of each the most that one read had. A log can lose its beginning.
        self.sliced = set()  # Pods whose log was sliced from `after` on.
        self.seen = set()  # All (method, path, status) ever read from any pod, independent of slicing (for unique probes).

    def _search(self, text):
        if text:
            if any(secret in text or quote(secret, safe="") in text for secret in self.report.secrets):
                self.report.check(self.no_login, False, unsafe=True)
            self.named |= {each for each in self.texts if each in text}

    def _check_form(self, text):
        if self.form and text:
            self.other |= dict.fromkeys(line for line in text.splitlines() if not self.form.fullmatch(line))

    def _note_late(self, error):
        """Every listed pod never read completely (and without an earlier error) counts as unread when the deadline cuts off a poll."""
        why = described(error)
        for pod in self.known:
            if pod not in self.written and pod not in self.unread:
                self.unread[pod] = why
        if not self.known and not self.written and not self.unread:
            self.unread[None] = why

    def read(self):
        """The log of each pod, once."""
        try:
            pods = self.pods()
        except Late as error:
            self._search(partial_of(error))
            self._note_late(error)
            raise
        except Exception as error:  # noqa: BLE001
            self.unread[None] = described(error)
            self._search(partial_of(error))
            return
        self.known |= dict.fromkeys(pods)
        for pod in pods:
            try:
                text = self.read_one(pod)
            except Late as error:
                self._search(partial_of(error))
                self._check_form(complete_stdout_of(error))
                self._note_late(error)
                raise
            except Exception as error:  # noqa: BLE001
                self.unread[pod] = described(error)
                self._search(partial_of(error))
                self._check_form(complete_stdout_of(error))
                continue
            self._search(text)
            self._check_form(text)
            counts, saw = requests_after(text, self.after, host=self.host)
            self.seen.update(counts)
            if saw and pod not in self.sliced:
                self.sliced.add(pod)
                self.written[pod] = counts
            elif saw or pod not in self.sliced:
                self.written[pod] = self.written.get(pod, collections.Counter()) | counts

    def requests(self):
        return sum(self.written.values(), collections.Counter())

    def attributed(self):
        """Requests from pods with a start marker from this run (when `after` is set), so unmarked replicas cannot supply pre-run lines."""
        return sum((counts for pod, counts in self.written.items() if pod in self.sliced), collections.Counter()) if self.after else self.requests()

    def result(self, sent, why, expected=None, extra_why=""):
        """That no login is in it, once it was read for the last time.

        `sent`: the requests that had a login, as in `requests`. `expected`: all requests of this run that belong in the log (defaults to `sent`).
        A log without one of `expected` on marked pods, or with extra lines matching a key of `sent` that cannot be told apart from them, shows nothing.
        """
        expected = sent if expected is None else expected
        found = self.attributed()
        if self.unread or not self.written:
            self.report.check(self.no_login, False, safe.Plain(f"{len(self.unread)} could not be read: {'; '.join(self.unread.values())}"))
        elif expected - found:
            self.report.leave_unseen(f"{self.no_login} (test 7 of docs/tre-airlock.md)", why)
        elif extra := {key: found[key] - expected[key] for key in sent if found[key] > expected[key]}:
            self.report.leave_unseen(f"{self.no_login} (test 7 of docs/tre-airlock.md)",
                                     extra_why or f"none is in what it has, but it has {sum(extra.values())} extra matching lines, so requests with a login cannot be told apart from others")  # fmt: skip
        else:
            self.report.check(self.no_login, True)


def check_page_logs(test, people=None):
    """What the page and the Ingress write down of requests, from the first one with a login on. One of these tests own is the sign that the logs are up to date.

    A log shows that it has no login when it has all requests that had one: it could write down some answers and not others.
    No request with a login comes after this.
    """
    report, airlock = test.report, test.airlock
    began, sent, opened = (people.end() if people else None) or (test.began, collections.Counter(), {})
    starts = list(people.start_signs) if people else []
    unauth = people.unauth if people else collections.Counter()
    unauth_http = people.unauth_http if people else collections.Counter()
    domain = airlock.page_settings()["domain"]
    path, query = f"/live-check-{secrets.token_hex(8)}", f"tre-live-check-{secrets.token_hex(8)}"
    status = people.ask_unauth("GET", f"{path}?q={query}").status if people is not None else live_check.Outside(domain).ask(f"{path}?q={query}")[0]
    report.check("the page answers a request for a path that it does not have", status == 404, status)
    sign = "GET", path, "404"

    # Of all exports of these tests, also those that failed.
    files = {name for names in airlock.files_of(airlock.ids(test.exports)).values() for name in names} if test.exports else set()
    texts = [query, *files, *(export.marker for export in test.exports)]
    expected_page = collections.Counter(starts) + sent + unauth
    page = PodLogs(report, "the page", airlock.page_pods, airlock.page_log, texts, PAGE_LINES, after=starts or None)

    def is_up_to_date(log, expected):
        def look():
            log.read()
            return sign in log.seen and not expected - log.attributed()

        return look

    test.in_time("the page has written them down", is_up_to_date(page, expected_page), SOON / 3)
    lacks = (expected_page - page.attributed()).total()
    page.result(sent, f"none is in what it has, but it lacks {lacks} of the {expected_page.total()} expected requests. Was a pod of the page replaced?", expected=expected_page)
    other = [*page.other]
    report.check("the log of the page has method, path and status of a request, and no line of another form", sign in page.seen and not other, len(other), other[:3])
    report.check("and no query, no name of a file and nothing of a program", page.written and not page.named, len(page.named))

    # The Ingress has the requests of others, too. Each of these names has the number of its export in it.
    expected_ingress = collections.Counter(starts) + sent + unauth + unauth_http
    ingress = PodLogs(report, "the Ingress", airlock.ingress_pods, lambda pod: airlock.ingress_log(pod, time.monotonic() - began + CLOCKS), files, after=starts or None, host=domain)
    test.in_time("the Ingress has written them down", is_up_to_date(ingress, expected_ingress), SOON / 3)
    found = ingress.requests()
    # Only the answer with the bundle counts. The id of a view is in other requests too.
    there, missing = ([view for view in opened if (("GET", f"/views/{view}", "200") in found) is is_there] for is_there in (True, False))
    has_sign = f"and {'a' if sign in ingress.seen else 'no'} line for a path that the page does not have"
    what = "the log of the Ingress has the requests with which exports were read, and no name of a file of them"
    if ingress.named:
        # Whatever else is missing in it.
        report.check(what, False, len(ingress.named), len(files))
    elif ingress.unread or not ingress.written:
        report.check(what, False, safe.Plain("; ".join(ingress.unread.values())))
    elif opened and not missing:
        report.check(what, True)
    else:
        report.leave_unseen(f"{what} (test 7 of docs/tre-airlock.md)", (
            f"no name is in it, but it does not have GET with status 200 for {len(missing)} of the {len(opened)} views that these tests opened: {', '.join(missing)}. It has {', '.join(there) or 'none'}"
            if opened else "run with --page: nobody read one") + f", {has_sign}")  # fmt: skip
    unmarked = sorted(set(ingress.written) - ingress.sliced) if ingress.after else []
    ingress_why = (
        f"none is in what it has, but {len(unmarked)} of {len(ingress.written)} Ingress pods had no start marker from this run, so requests from before this run cannot be told apart from requests with a login, {has_sign}"
        if unmarked and not (expected_ingress - found)
        else f"none is in what it has, but it lacks {(expected_ingress - ingress.attributed()).total()} of the {expected_ingress.total()} expected requests, {has_sign}"
    )
    ingress.result(sent or collections.Counter([sign]), ingress_why,
                   expected=expected_ingress or collections.Counter([sign]))  # fmt: skip


def ask_operator(text):
    """The syncs are the operator's, because the values are in the repository of the deployment."""
    print(f"\n>>>> {text}\n", flush=True)


FIRST_SYNC = """Now set airlock.drain: true in the values of the deployment, and sync apps and tre. This script changes no value and syncs nothing.
     It waits for up to an hour until the quota is zero, and then checks: pods and Jobs are refused by the quota, the run ends with `system`, and the
     airlock is drained while the policies of the run are still there. Do not go on with the second step before the script asks for it."""
SECOND_SYNC = """The airlock is drained. Now set airlock.enabled: false and airlock.drain: false, and sync apps and tre. The script waits for up to an hour
     until the controller and the policy `run` are gone, and then checks what stays: default-deny, the quota at zero, both admission policies, their
     bindings and the PodTemplate."""
THIRD_SYNC = """The airlock is off. Now turn it on again: set airlock.enabled: true and airlock.drain: true, and sync apps and tre. Do not go on with step 4 of
     docs/tre-airlock.md, Turn on. The script waits for up to an hour until the controller is there, and then checks that the page stays away."""
NEW_BACKUP = """The page stays away. Turning the airlock off has opened a load. Now close it, as in step 4 of docs/tre-airlock.md, Turn on, with the names that the
     generation before it has, and restart tre-postgres. Then make a new backup, as in step 5. Leave airlock.drain: true, and sync nothing yet. The script
     waits for up to an hour until the backup is on record, and looks all the time whether the page is there."""
FOURTH_SYNC = """The new backup is on record, and the page stayed away until then. Now set airlock.drain: false, and sync apps and tre. The script waits for up to an
     hour until the page is there. After this test the airlock is on."""
RESTORE = """Now make a new backup, as in step 5 of docs/tre-airlock.md, Turn on, and when it has succeeded do steps 1 to 5 of Restore with it. During this test, wait for any
     unfinished backup Job and leave backup Jobs in place until the test has given its verdict; do not delete them. Stop before step 6: do not call airlock.recover yet.
     The script waits for up to an hour until the records are restored, and changes nothing itself."""
RECOVER = """The records are restored, and nothing can be written to them. When step 5 is done, do step 6 of docs/tre-airlock.md, Restore, which calls airlock.recover. Stop before
     step 7: make no backup yet. The script waits for up to an hour."""
RESUME = """The approvals from before are void. Now do steps 7 and 8 of docs/tre-airlock.md, Restore: a new backup, and then the controller, the page and the automatic
     sync. The script waits for up to an hour until all of them are there."""
# The annotation that says who suspended the backup. A run that was killed leaves it there.
SUSPENDED_BY = "tre-live-check/suspended-by"
BACKUP_BY_HAND = """The backup of the records is suspended, or nobody can say that it is not, and without one every download stops after 6 hours. Run
     kubectl -n tre-airlock get cronjob airlock-backup -o jsonpath='{.spec.suspend}'
     It must print false, or nothing. If it prints true, run
     kubectl -n tre-airlock patch cronjob airlock-backup -p '{"spec":{"suspend":false}}'
     and after a minute the first command again: a request of these tests can still have been on its way"""
IN_FIRST = ("Test 19 stopped in the FIRST step of docs/tre-airlock.md, Turn off. When airlock.drain: true was synced already, the airlock drains and takes nothing in. Go on there:"
            " wait until the command of step 1 prints DRAINED, and then do step 2, or set airlock.drain: false and sync to have it on again")  # fmt: skip
IN_THIRD = ("Test 19 stopped while the airlock was turned on again. Go on with docs/tre-airlock.md, Turn on: the page must not start before a new backup was made,"
            " so leave airlock.drain: true until then")  # fmt: skip
IN_RESTORE = ("Test 18 stopped during a restore. Go on with docs/tre-airlock.md, Restore, at the step that you had reached. When airlock.recover was not called yet, nothing can be written"
              " to the records")  # fmt: skip
IN_SECOND = ("Test 19 stopped in the SECOND step of docs/tre-airlock.md, Turn off. The airlock was drained. Go on there: set airlock.enabled: false and airlock.drain: false, and sync"
             " apps and tre, unless that is done. Then see that tre-run is empty and has default-deny, the quota at zero and both admission policies")  # fmt: skip


NEW_SESSION = """Now stop the session of {name} in the hub, and start it again. The restart of the TRE database in test 17 has ended every session. The script waits for up to an
     hour until the new one is there, and goes on with it."""


def start_again(test, person):
    """A session of this person that can submit: the one before was ended with the database."""
    old = test.sessions[person]
    before, before_uid, before_db, before_pgdb = old.variable("PGUSER"), old.pod["metadata"].get("uid"), old.database(), old.variable("PGDATABASE")
    ask_operator(NEW_SESSION.format(name=person))

    def look():
        pod = live_check.find_session(get("pods", "-n", "tre"), person)
        session = pod and live_check.Session(pod)
        if not session or (session.variable("PGUSER") == before and pod["metadata"].get("uid") == before_uid):
            return None
        if (
            not live_check.is_role_of(session.variable("PGUSER"), person)
            or session.variable("PGUSER") == before
            or session.database() != before_db
            or session.variable("PGDATABASE") != before_pgdb
            or session.variable("PGDATABASE") != "tre"
        ):
            raise Final("the new session is not of this user on the same database")
        test.report.secrets.add(session.variable("PGPASSWORD"))
        [answer] = session.sql("SELECT 1", rollback=False)
        return answer["status"] == 0 and session

    test.sessions[person] = test.until("the new session is there", look, SYNC, 5)


def not_drained(airlock):
    """Which conditions of DRAINED in docs/tre-airlock.md, "Turn off", do not hold."""
    return [what for what, holds in (
        ("the controller is told to drain, and runs with that", airlock.drain_setting() == "true"), ("the quota is zero", airlock.quota() == (NO_ROOM, NO_ROOM)),
        ("tre-run is empty", not airlock.in_tre_run()), ("no role of a run is open", not airlock.open_roles()), ("no export is running", "running" not in airlock.unfinished()),
        ("no pod of the page is there", not airlock.page_pods()),
    ) if not holds]  # fmt: skip


def check_turn_off(test, person, approved=None, is_last=True):
    """`approved`: an export of these tests that is approved, with its window open. `is_last`: no other test needs it, or voids it."""
    report, airlock = test.report, test.airlock
    test.ready()
    start_again(test, person)
    job, pod = as_written(airlock.template)
    for what, manifest in (("pod", pod), ("Job", job)):
        admitted, said = airlock.creates(manifest)
        report.check(f"a {what} equal to the template is admitted while the airlock is on", admitted, said)
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    run = test.begin(person)
    report.check("its program has started once before the first sync", len(test.said(run.export, "started", since)) == 1)
    uncovered = []

    def look(condition):
        """Whether it holds. At each look, a pod without the policies of the run is noted."""
        def one():
            # In this order: a pod that is there after the policies were read was there with them, or is noted.
            policies = airlock.policies()
            if not {"run", "default-deny"} <= policies and (there := airlock.in_tre_run()):
                uncovered.append((sorted(policies), there))
            return condition()

        return one

    def refused(when, no_account=False):
        for what, manifest, counted in (("pod", pod, "pods"), ("Job", job, "count/jobs.batch")):
            created, said = airlock.creates(manifest)
            by_the_quota = "Error from server (Forbidden)" in said and f"exceeded quota: tre-run, requested: {counted}=1," in said
            # The service account of the runs goes with the last sync, and is asked for before the quota.
            by_the_account = no_account and what == "pod" and 'error looking up service account tre-run/tre-run: serviceaccount "tre-run" not found' in said
            report.check(f"refused {when}: a {what} equal to the template", not created and (by_the_quota or by_the_account), created, said)

    def nothing_failed():
        if report.wrong:
            raise Stopped("a check failed, so the next step is not asked for")

    test.disrupts()
    with going_on_with(report, IN_FIRST):
        ask_operator(FIRST_SYNC)
        test.until("the quota is zero", look(lambda: airlock.quota() == (NO_ROOM, NO_ROOM)), SYNC)
        refused("while it drains")

        def is_drained():
            if left := not_drained(airlock):
                raise Stopped(f"it is not so that {', or that '.join(left)}")
            return True

        test.until("the airlock is drained", look(is_drained), RESTART)
        test.ends_with("the run that was going on ended because the airlock drains", run.export, "system", detail="the airlock drains")
        refused("when it is drained")
        policies = airlock.policies()
        report.check("the airlock is drained while the policies of a run are still there", not not_drained(airlock) and {"run", "default-deny"} <= policies, safe.Plain(sorted(policies)))
        report.check("no pod was without the policies of a run while it drained", not uncovered, safe.Plain(uncovered))
        # After the last sync nobody can ask the records.
        test.undone("runs")
        nothing_failed()
    with going_on_with(report, IN_SECOND):
        ask_operator(SECOND_SYNC)
        test.until("the controller and the policy of the runs are gone", look(lambda: not airlock.has_controller() and "run" not in airlock.policies()), SYNC)
        refused("after the last sync", no_account=True)
        report.check("no pod was left when the policies of the run went", not uncovered and not airlock.in_tre_run(), safe.Plain(uncovered))
        policies, quota = airlock.policies(), airlock.quota()
        report.check("default-deny and the quota of zero stay", policies == {"default-deny"} and quota == (NO_ROOM, NO_ROOM), safe.Plain((sorted(policies), quota)))
        gone = airlock.admission_that_is_gone()
        report.check("both admission policies, their bindings and the PodTemplate stay as they were", not gone, safe.Plain(gone))
        # The database restarts with the last sync, at a moment that nobody here knows.
        started = test.until("the audit log can be read", lambda: test.said(run.export, "started", since), RESTART)
        report.check("nothing of it started a second time", len(started) == 1, len(started))
        nothing_failed()
    with going_on_with(report, IN_THIRD):
        check_turned_on_again(test, approved, is_last)
        nothing_failed()


AGAIN = "the approval of the export from before is good again, and the records alone would deliver its file"


def check_turned_on_again(test, approved, is_last=True):
    """The last part of test 19. The records take a note of a backup from before the airlock was off, so it is the page that has to stay away."""
    report, airlock = test.report, test.airlock
    stays_away, until_then = "turned on again, the page stays away before a new backup was made", "and until one is on record"

    def look(what, condition):
        """Whether it holds. The page is looked for first, and has no pod while the airlock drains. One that was seen counts at once, so nothing that comes later takes it back."""
        def one():
            if there := airlock.page_pods():
                report.check(what, False, len(there))
                raise Final("the page was there too early, so the next step is not asked for")
            return condition()

        return one

    ask_operator(THIRD_SYNC)
    test.until("the controller is there again, and drains", look(stays_away, lambda: airlock.drain_setting() == "true" and airlock.records_now()), SYNC)
    if approved:
        # Without a backup of the last hours they would not, and then this shows nothing about the page.
        said = test.until("the records say what they would deliver", lambda: airlock.would_deliver(airlock.id_of(approved)), RESTART)
        report.check(AGAIN, said == "delivered", safe.Plain("they would not. Test 19 needs a backup that is younger than 6 hours when the airlock is on again"), lacks=True)
    else:
        report.leave_unseen(f"{AGAIN} (test 19 of docs/tre-airlock.md)", "run with --page")
    since = test.until("the page is looked for", look(stays_away, airlock.records_now), RESTART)
    report.check(stays_away, True)
    ask_operator(NEW_BACKUP)
    test.until("a new backup is on record", look(until_then, lambda: airlock.backups_since(since)), SYNC)
    # A pod can have come between that look for the page and the note. It stays away until the drain ends, so one more look tells.
    test.until("the page is looked for once more", look(until_then, lambda: True), RESTART)
    report.check(until_then, True)
    ask_operator(FOURTH_SYNC)
    test.until("the page is there again", lambda: airlock.page_pods() and airlock.drain_setting() == "false", SYNC)
    test.ready()
    if approved and is_last:
        # On purpose, on an installation whose state is disposable: the page has forgotten the logins of these tests.
        report.remind(f"the export {airlock.id_of(approved)} of these tests stays approved, and its requester can download its three made-up lines for 14 days."
                      " To end that, a reviewer who is not its requester opens it on the page and rejects it")  # fmt: skip
        test.undo.forget("approval")


NO_OLD_BACKUP = "no backup from before the recovery counts"


def check_restore(test, approved):
    """Test 18. The operator does what docs/tre-airlock.md, "Restore", says, and this looks at the records between the steps. The page has no pod meanwhile."""
    report, airlock = test.report, test.airlock
    test.disrupts()
    test.undone("runs")
    name = airlock.id_of(approved)
    before, (generation, is_ours), since, cluster = airlock.manifests(), airlock.generation(), airlock.records_now(), airlock.records_cluster()
    decisions, notes = airlock.decisions_of(name), airlock.backup_notes()
    if not report.check("an export is approved and was never downloaded, and its window is open", airlock.window_of(name) and not airlock.deliveries_of(name) and name in before and is_ours):
        raise Stopped("so a restore would show nothing")

    def first(what, *given):
        """What the cluster says. The operator can restart the records at any moment, so it is asked until there is an answer. That one counts, also when the next question gets none."""
        [said] = test.until("there is an answer", lambda: [what(*given)], RESTART)
        return said

    def delivers_nothing(when, why):
        said, there = first(airlock.would_deliver, name), first(airlock.deliveries_of, name)
        report.check(f"no delivery {when}", why in said and not there, safe.Plain(said == "delivered"), len(there))

    def a_new_approval(what, wanted):
        """The old one is void for good, so it cannot show what the records say of a backup."""
        said = first(airlock.would_deliver_anew, name, decisions[0][1])
        report.check(what, wanted in said, safe.Plain(said == "delivered"))

    final_notes, final_jobs, seen_notes = None, None, set(notes)

    def is_restored():
        nonlocal final_notes, final_jobs
        gen, ours = airlock.generation()
        if (gen, ours) == (generation, False):
            return True
        if (gen, ours) == (generation, True) and airlock.records_cluster() == cluster:
            prev_notes, prev_jobs = final_notes, final_jobs
            final_notes = final_jobs = None
            stopped_jobs = airlock.backup_stopped()
            if prev_notes is not None and stopped_jobs is not None and stopped_jobs <= prev_jobs:
                final_notes, final_jobs = prev_notes, stopped_jobs
            current = airlock.backup_notes()
            if airlock.records_cluster() == cluster:
                seen_notes.update(current)
                if stopped_jobs is not None:
                    final_notes, final_jobs = current, stopped_jobs
        return False

    with going_on_with(report, IN_RESTORE):
        ask_operator(RESTORE)
        test.until("the records are restored", is_restored, SYNC, 1)
        # The tables come one after the other.
        same = test.in_time("every bundle is there again", lambda: airlock.manifests() == before, RESTART)
        report.check("the restored records have the same manifests, and their rows give them", same, len(before))
        # A dump never has the note of itself, and backups are serialized. After the backup jobs stop, only the newest dump lacks just its own note.
        # Verify no new backup Job appeared while the old database was down (e.g. a delayed hourly Job created just before suspension).
        if final_notes is not None:
            try:
                if not (airlock.backup_jobs() <= final_jobs):
                    final_notes = None
            except (CannotCheck, subprocess.TimeoutExpired, json.JSONDecodeError):
                final_notes = None
        if final_notes is not None:
            is_newest = notes < final_notes and test.in_time("the notes are there again", lambda: notes <= (found := airlock.backup_notes()) < final_notes and len(final_notes - found) == 1, RESTART)
            report.check("they are from a backup that was made now", is_newest)
        elif not test.in_time("the notes are there again", lambda: notes <= (found := airlock.backup_notes()) and len(seen_notes - found) <= 1, RESTART):
            report.check("they are from a backup that was made now", False)
        else:
            report.leave_unseen("they are from a backup that was made now (test 18 of docs/tre-airlock.md)",
                                "the old database stopped before the script saw the final backup notes after the backup jobs had stopped, or a new backup Job appeared or could not be checked")
        approved_still = test.in_time("the approval is there again", lambda: airlock.decisions_of(name) == decisions and airlock.window_of(name), RESTART)
        report.check("the approval is in them, with its window open and no delivery", approved_still and not first(airlock.deliveries_of, name))
        is_young = first(airlock.backups_since)
        delivers_nothing("before airlock.recover was called", "call airlock.recover first")
        ask_operator(RECOVER)
        test.until("the records have their next generation", lambda: airlock.generation() == (generation + 1, True), SYNC)
        delivers_nothing("of the old approval before a new backup", "this export is void")
        if is_young:
            report.check(NO_OLD_BACKUP, first(airlock.backups_since) == 0)
        else:
            report.leave_unseen(f"{NO_OLD_BACKUP} (test 18 of docs/tre-airlock.md)", "the restored records have none that began in the last 6 hours, so it would not count in any case")
        a_new_approval("no delivery of a new approval before a new backup", "no recent backup")
        ask_operator(RESUME)
        test.until("a new backup, the controller and the page are there", lambda: airlock.backups_since(since) and airlock.drain_setting() == "false" and airlock.page_pods(), SYNC)
        # The backup of step 7 is made by hand, so it says nothing about the CronJob. These tests did not suspend it, so they leave it as it is.
        if not report.check("the backup is not suspended any more after the restore", not first(airlock.suspends_backup)):
            report.leave_behind(BACKUP_BY_HAND)
        delivers_nothing("of the old approval after a new backup either", "this export is void")
        a_new_approval("and a new approval is good after it", "delivered")
        if report.check("the export is void, and its requester can only submit it again", first(airlock.state, approved)["state"] == "void"):
            test.undone("approval")
        test.ready()


@contextlib.contextmanager
def going_on_with(report, text):
    """What the operator has to do when it ends in here, for whatever reason."""
    try:
        yield
    except BaseException:
        report.leave_behind(text)
        raise
