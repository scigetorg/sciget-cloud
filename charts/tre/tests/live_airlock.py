"""The live tests of the airlock that run programs: 4 to 7, 14 to 17 and 19 of docs/tre-airlock.md.

live_check.py runs them with --airlock, and has the means that both share. A person submits from a
session that runs, as a researcher does, and an operator reads the result from the database of the
records, because there is no page yet. So a program ends either with its real reason, or with
`system` in place of the check.

They change a hub that is in use, so:

- nothing is submitted before the state is the expected one (`not_ready`), and that is asked again before
  each section that deletes, drains or restarts something;
- each step that changes something says before it how it is undone (`Undo`). That runs at the end and after
  any failure, and reads the state itself. What is left behind comes first in the result;
- after an error, or when something is left behind, no further section begins;
- what a test needs and does not find here is a failure (`lacks`). No part of these tests is skipped;
- what they print has no password, code or output in it (safe.py).

`Airlock` is all that this file does with the cluster. The checks come after it, in the order in
which they run: what they prove rests on programs that run beside each other.
"""
import base64
import collections
import contextlib
import datetime
import json
import re
import secrets
import subprocess
import textwrap
import time
import zlib
from concurrent.futures import ThreadPoolExecutor

import live_check
import safe
from live_check import CannotCheck, containers, was_blocked

CONTROLLER = "system:serviceaccount:tre-airlock:airlock-controller"
EXECUTION = "tre-airlock/execution"
NO_CHECK = "this version of the airlock has no check of outputs"
OTHER_LOGIN = "another login came from the address of the run"
OTHER_ADDRESS = "a connection came from another address"
# docs/tre-airlock.md, "Limits": exports of a user in 24 hours.
EXPORTS = 10
# What this needs for the first and for the second person, the last one of them for --turn-off.
NEEDS = 8, 4
# (pods, Jobs) that tre-run may have, while the airlock is on and while it drains.
ROOM, NO_ROOM = ("4", "20"), ("0", "0")
# The time for one step of the controller or of Kubernetes, a restart of the database and a sync by an operator.
SOON, RESTART, SYNC = 180, 600, 3600
# So many passes of the controller in which it does not do what it must not do.
PASSES = 3
WRONG_PASSWORDS = 50
# The first number of the advisory locks that tell a program to go on.
TOLD = 7
# How long the controller can be held in a finish. Then the server ends that by itself.
HOLD = 120
HOLDER = "tre-live-check"

# What every program has. A line of a submission has at most 200 characters. A failed question is
# no answer: a program that is not told goes on waiting.
PRELUDE = '''
import base64, json, os, socket, subprocess, sys, time, zlib
from concurrent.futures import ThreadPoolExecutor
MARKER, KEY = "%s", %d
def ask(sql, **env):
    return subprocess.run(["psql", "-XAtqc", sql], capture_output=True, text=True, env=os.environ | env)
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
def leave():
    with open(os.environ["TRE_OUT"] + "/counts.csv", "w") as file:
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

# Test 7, and then test 16. It says that each thing worked, or the silence of the logs would show nothing.
NOISE = '''
print(f"{MARKER} printed", flush=True)
print(f"{MARKER} printed", file=sys.stderr, flush=True)
rows = subprocess.run(["psql", "-Xc", f"SELECT '{MARKER} row' FROM generate_series(1, 5)"]).returncode
ends = [subprocess.run(["sh", "-c", f"echo {MARKER} written > {path}"]).returncode
        for path in ("/proc/1/fd/1", "/proc/1/fd/2", "/dev/termination-log")]
wrong = subprocess.run(["psql", "-Xv", "VERBOSITY=verbose", "-c", f"SELECT '{MARKER} value'::int"], capture_output=True, text=True)
print(wrong.stderr, file=sys.stderr, flush=True)
say("noise", [rows, *ends, wrong.returncode, "ERROR:  22P02:" in wrong.stderr and f"{MARKER} value" in wrong.stderr])
while True:
    ask("SELECT pg_sleep(600)")
'''
SLEEPS = "SELECT pg_sleep(600)"


def program(marker, key, body, given=None):
    """The code of a submission. What is given is packed: it can be long, and a password must not stand in the audit log as it is."""
    lines = ""
    if given is not None:
        packed = base64.b64encode(given).decode()
        lines = "GIVEN = (\n" + "".join(f'    "{line}"\n' for line in textwrap.wrap(packed, 150)) + ")\n"
    code = "import errno\n" + PRELUDE % (marker, key, TOLD) + lines + body.lstrip()
    if len(code) > 32768 or max(map(len, code.split("\n"))) > 200:
        raise Stopped("the program is too long for a submission")
    return code


class Export(collections.namedtuple("Export", "marker key person")):
    """A submission of this script. The marker is in its code, and nowhere else."""


# ------------------------------------------------------- Time, and what is said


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
        return f"{safe.error(problem)} {safe.shown(str(problem))}"
    return ", at ".join(reversed(safe.trace(problem)[-2:])).replace("  ", "")


class Clock:
    """The deadline of what goes on now, by the monotonic clock. Every command gets the rest of it."""

    def __init__(self):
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


def kubectl(*args, stdin=None, timeout=60, check=True):
    """live_check.kubectl within the time that is left. An error has no text of the server or of an argument."""
    done = live_check.kubectl(*args, stdin=stdin, timeout=CLOCK.left(timeout), check=False)
    if check and done.returncode:
        words = [word for before, word in zip(("", *args), args) if before not in ("-n", "-c", "-l", "--as") and re.fullmatch("[a-z][a-z,./-]*", word)]
        raise Stopped(f"kubectl {' '.join(words[:2])} ended with {done.returncode}", done.stderr)
    return done


def get(*args):
    found = json.loads(kubectl("get", *args, "-o", "json").stdout)
    return found["items"] if "items" in found else found


def psql_in(database, *more):
    """The command that asks one of the two databases as its superuser."""
    namespace, pod, name = {"tre": ("tre-data", "tre-postgres-0", "tre"), "records": ("tre-airlock", "airlock-postgres-0", "airlock")}[database]
    return ("-n", namespace, "exec", "-i", pod, "-c", "postgres", "--", "psql", "-U", "postgres", "-d", name, "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-XAtq", *more)


def lines_of(database, sql):
    """What it answers."""
    done = kubectl(*psql_in(database, "-f", "-"), stdin=f"{sql};\n", timeout=120, check=False)
    if done.returncode:
        # 3 is that of psql when the server refused a statement. Any other one can be a lost connection.
        raise (Refusal if done.returncode == 3 else Stopped)(f"the database {database} gave no good answer: status {done.returncode}", done.stderr)
    return done.stdout.splitlines()


def rows_of(database, sql):
    return [json.loads(line) for line in lines_of(database, f"SELECT to_jsonb(found) FROM ({sql}) found")]


def one_of(database, sql):
    [line] = lines_of(database, sql)
    return line


def audit_log_of(marker, since=None):
    return live_check.audit_log_of(marker, since=since, timeout=CLOCK.left(300))


def quoted(text):
    return "'" + text.replace("'", "''") + "'"


class Airlock:
    """What a researcher and an operator do here, and what they see."""

    def __init__(self):
        self.template = get("podtemplates", "tre-run", "-n", "tre-run")["template"]
        self.seconds = self.template["spec"]["activeDeadlineSeconds"]
        self.holder = None

    # The people.

    def exports_left(self, person):
        return EXPORTS - int(one_of("records", f"SELECT count(*) FROM airlock.export WHERE requester = {quoted(person)} AND at > clock_timestamp() - interval '24 hours'"))

    def submit(self, session, export, body, given=None):
        code = program(export.marker, export.key, body, given)
        [answer] = session.sql("INSERT INTO airlock.submission (entrypoint, purpose, code) VALUES"
                               f" ('python3', 'A live test of the airlock', $program${code}$program$)", rollback=False)  # fmt: skip
        if answer["status"] or answer["error"]:
            raise Stopped("the submission failed", answer)

    # The records.

    def state(self, export):
        """{state, execution, generation, reason, detail, job_uid, pod_uid} of this export, or None while it is not on record."""
        found = rows_of("records", "SELECT s.state, x.execution, (x.data->>'generation')::int AS generation, f.reason, f.detail, r.job_uid, r.pod_uid FROM airlock.export e"
                        " JOIN airlock.export_state s USING (id) LEFT JOIN airlock.execution x ON x.export_id = e.id"
                        " LEFT JOIN airlock.failure f ON f.export_id = e.id LEFT JOIN airlock.result r ON r.export_id = e.id"
                        f" WHERE position(convert_to('{export.marker}', 'UTF8') IN e.code) > 0")  # fmt: skip
        if len(found) > 1:
            raise Stopped("one submission is on record more than once")
        return found[0] if found else None

    def unfinished(self):
        """{state: how many exports}, and how many submissions nobody has taken in."""
        found = {row["state"]: row["count"] for row in rows_of("records", "SELECT state, count(*) FROM airlock.export_state WHERE state IN ('submitted', 'running') GROUP BY 1")}
        return found | ({"not taken in": waiting} if (waiting := int(one_of("tre", "SELECT count(*) FROM airlock.submission"))) else {})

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

    def said(self, export, what, since=None):
        """[(address, what a program said)] for each time, from the audit log. The address is that of its connection."""
        found = []
        for role, record in audit_log_of(f"{export.marker} {what} ", since):
            said = re.search(rf" client=(\S+) LOG:  statement: SELECT '{export.marker} {what} ([A-Za-z0-9+/=]*)'", record)
            if said and role.startswith("tre_r_"):
                found.append((said[1], json.loads(base64.b64decode(said[2]))))
        return found

    def session_addresses(self, marker):
        """From which addresses the statement with this marker came."""
        return {match[1] for _, record in audit_log_of(marker) if (match := re.search(r" client=(\S+) ", record))}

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

    def seconds_after(self, moment):
        return float(one_of("tre", f"SELECT extract(epoch FROM clock_timestamp() - ({quoted(moment)}::timestamp AT TIME ZONE 'UTC'))"))

    def passes_since(self, moment):
        """How often the controller has looked for submissions since then, which it does once in each pass."""
        records = audit_log_of("FROM airlock.submission ORDER BY submission.submitted_at")
        # Without the plans, which have the text of the statement as well.
        times = [match[1] for role, record in records if role == "tre_airlock" and " LOG:  statement: " in record and (match := re.match(r"time=(\S+ \S+) UTC ", record))]
        return sum(each > moment for each in times)

    def data(self):
        """The newest generation. `closed`: it has its names. `sealed`: the database has started since."""
        return rows_of("tre", "SELECT generation, dataset, dataset_version, vocabulary_version, data_classification, dataset IS NOT NULL AS closed, sealed_at IS NOT NULL AS sealed,"
                       " to_char(opened_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.MS') AS opened_at"
                       " FROM airlock.dataset ORDER BY generation DESC LIMIT 1")[0]  # fmt: skip

    def classification(self):
        """What the controller compares that of the data with."""
        return json.loads(get("configmaps", "airlock-controller", "-n", "tre-airlock")["data"]["config.json"])["dataClassification"]

    def open_load(self):
        lines_of("tre", "SELECT airlock.open_load()")

    def is_opening(self):
        """Whether the server still works on an earlier `open_load`, or on a `close_load`."""
        return one_of("tre", "SELECT count(*) FROM pg_stat_activity WHERE state <> 'idle' AND pid <> pg_backend_pid() AND query ~ '^SELECT airlock[.](open|close)_load'") != "0"

    def close_load(self, number, names):
        """As docs/tre-airlock.md, "Load data", has it. It works once."""
        lines_of("tre", f"SELECT airlock.close_load({number}, {', '.join(map(quoted, names))})")

    def restart_database(self):
        kubectl("-n", "tre-data", "rollout", "restart", "statefulset/tre-postgres")

    def database_is_back(self):
        kubectl("-n", "tre-data", "rollout", "status", "statefulset/tre-postgres", f"--timeout={RESTART}s", timeout=RESTART + 30)

    def hold_finish(self):
        """Keep the controller from reading airlock.claim. In the finish of a run it does that after it has closed the roles."""
        # No shell in between: what a shell leaves behind in that container would be a child of the server.
        self.holder = subprocess.Popen(["kubectl", *psql_in("tre")], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
        self.holder.stdin.write(f"SET application_name = '{HOLDER}'; SET lock_timeout = '10s'; SET idle_in_transaction_session_timeout = '{HOLD}s';"
                                " BEGIN; LOCK TABLE airlock.claim IN ACCESS EXCLUSIVE MODE;\n")  # fmt: skip
        self.holder.stdin.flush()

    def is_holding(self):
        return one_of("tre", "SELECT count(*) FROM pg_locks JOIN pg_stat_activity USING (pid) WHERE relation = 'airlock.claim'::regclass AND mode = 'AccessExclusiveLock'"
                      f" AND granted AND application_name = '{HOLDER}'") == "1"  # fmt: skip

    def waits_in_finish(self):
        """Whether a controller waits there."""
        return one_of("tre", "SELECT count(*) FROM pg_stat_activity WHERE usename = 'tre_airlock' AND wait_event_type = 'Lock' AND query LIKE 'SELECT pod_uid%FROM airlock.claim WHERE%'") != "0"

    def let_go(self):
        lines_of("tre", f"SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE application_name = '{HOLDER}'")
        if self.holder:
            with contextlib.suppress(OSError):
                self.holder.stdin.close()
            try:
                self.holder.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.holder.kill()
                self.holder.wait(timeout=30)
            self.holder = None

    def open_roles(self):
        """The run roles that can log in or are connected."""
        return lines_of("tre", "SELECT rolname FROM pg_roles WHERE rolname ~ '^tre_[rw]_' AND (rolcanlogin"
                        " OR EXISTS (SELECT FROM pg_stat_activity WHERE usename = rolname))")  # fmt: skip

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
        return given["tre-airlock/reader"], given["tre-airlock/reader-password"]

    def in_tre_run(self):
        """The names of all Jobs and pods there."""
        return [f"{item['kind']} {item['metadata']['name']}" for item in get("jobs,pods", "-n", "tre-run")]

    def started(self, execution):
        """(the UIDs of all Jobs and of all pods that this execution ever had, how often `run` started), from the events, which outlive both."""
        jobs, pods, starts = set(), set(), 0
        for event in get("events", "-n", "tre-run"):
            about = event["involvedObject"]
            if about["kind"] == "Job" and about["name"] == f"run-{execution}":
                jobs.add(about["uid"])
            elif about["kind"] == "Pod" and about["name"].startswith(f"run-{execution}-"):
                pods.add(about["uid"])
                if event["reason"] == "Started" and about.get("fieldPath") == "spec.initContainers{run}":
                    starts += event.get("count") or 1
        return jobs, pods, starts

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

    def creates(self, manifest, *who):
        """(whether the API server would create it, what it says). Nothing is stored."""
        done = kubectl("create", "--dry-run=server", "-f", "-", *who, stdin=json.dumps(manifest), check=False)
        return done.returncode == 0, done.stderr.strip()

    def logs_of(self, pod):
        """{container: what `kubectl logs` has of it}, for those that have started. A log that cannot be read is an error."""
        found = {}
        for kind, container in containers(pod):
            status = next((s for s in pod["status"].get(live_check.CONTAINERS[kind]) or [] if s["name"] == container["name"]), {})
            if {"running", "terminated"} & status.get("state", {}).keys():
                found[container["name"]] = kubectl("-n", "tre-run", "logs", pod["metadata"]["name"], "-c", container["name"]).stdout
        return found

    def events(self):
        return kubectl("get", "events", "-A", "-o", "json").stdout

    def make_event(self, text):
        """An event of its own in `monitoring`, which Kubernetes deletes after an hour like any other."""
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        event = {"apiVersion": "v1", "kind": "Event", "metadata": {"generateName": "tre-live-check-", "namespace": "monitoring"}, "type": "Normal", "reason": "LiveCheck", "message": text,
                 "involvedObject": {"apiVersion": "v1", "kind": "Namespace", "name": "monitoring", "namespace": "monitoring"}, "source": {"component": "tre-live-check"},
                 "firstTimestamp": now, "lastTimestamp": now, "count": 1}  # fmt: skip
        kubectl("create", "-f", "-", stdin=json.dumps(event))

    def log_store(self):
        """A function that counts the lines of the last seconds in Loki, or None when it is not in the cluster."""
        if not any(s["metadata"]["name"] == "loki" for s in get("services", "-A") if s["metadata"]["namespace"] == "monitoring"):
            return None

        def count(query, seconds=3600):
            path = "/api/v1/namespaces/monitoring/services/loki:3100/proxy/loki/api/v1/query"
            answer = json.loads(kubectl("get", "--raw", f"{path}?query={live_check.quote(f'sum(count_over_time({query}[{seconds}s]))', safe='')}").stdout)
            if answer.get("status") != "success":
                raise Stopped("Loki did not answer the query")
            return sum(int(found["value"][1]) for found in answer["data"]["result"])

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
        container = live_check.airlock_controller() or {}
        said = [entry.get("value") for entry in container.get("env") or [] if entry["name"] == "AIRLOCK_DRAIN"]
        status = kubectl("-n", "tre-airlock", "rollout", "status", "deployment/airlock-controller", "--timeout=1s", check=False)
        return said[0] if len(said) == 1 and said[0] in ("true", "false") and status.returncode == 0 else None

    def admission_that_is_gone(self):
        """Of both policies, their bindings and the PodTemplate, those that are not there as before."""
        gone = [f"{kind} {name}" for kind in ("validatingadmissionpolicies", "validatingadmissionpolicybindings") for name in ("tre-run-jobs", "tre-run-pods")
                if name not in {found["metadata"]["name"] for found in get(f"{kind}.admissionregistration.k8s.io")}]  # fmt: skip
        return gone + ["the PodTemplate"] * (not any(found["metadata"]["name"] == "tre-run" and found["template"] == self.template for found in get("podtemplates", "-n", "tre-run")))

    def has_controller(self):
        return live_check.airlock_controller() is not None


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


class Run(collections.namedtuple("Run", "export execution address found pod")):
    """A run whose program has said something: from which address, and what. The pod is as it was then."""


UNFINISHED = ("submitted", "running")


class Undo:
    """What puts back what these tests change. An entry is there before the step that it undoes, whose answer can be lost."""

    # The first one lets the controller go on, which the others need.
    ORDER = "finish", "load", "node", "runs"

    def __init__(self, report):
        self.report, self.entries = report, {}

    def add(self, name, do, is_done, by_hand):
        self.entries[self.ORDER.index(name)] = (do, is_done, by_hand)

    def forget(self, name):
        self.entries.pop(self.ORDER.index(name), None)

    def run(self, name):
        """Whether it is undone, which the state says and not the command."""
        place = self.ORDER.index(name)
        if place not in self.entries:
            return True
        do, is_done, by_hand = self.entries.pop(place)
        for pause in (2, 5, 0):
            try:
                if not is_done():
                    do()
                if is_done():
                    return True
                problem = "it is not undone"
            except Exception as error:  # noqa: BLE001
                problem = described(error)
            time.sleep(pause)
        self.report.leave_behind(f"{by_hand} ({problem})")
        return False

    def all(self):
        """Every one, whatever the others did."""
        return all([self.run(name) for name in self.ORDER])


class Said:
    """live_check.Report, for what these tests find: none of it is printed as it is."""

    def __init__(self, report):
        self.report = report
        self.secrets, self.failures, self.section, self.skip, self.leave_behind = report.secrets, report.failures, report.section, report.skip, report.leave_behind

    def check(self, what, passed, *found, unless=""):
        return self.report.check(what, passed, safe.shown(found[0] if len(found) == 1 else found) if found else "", unless=unless)


class Test:
    """The people, and the steps that several tests have."""

    def __init__(self, report, airlock, sessions, host):
        self.report, self.airlock, self.sessions, self.host = Said(report), airlock, sessions, host
        self.undo, self.exports, self.seen, self.stopped = Undo(report), [], [], False

    def section(self, title, work):
        """After one that did not come to its end no other one begins, and what there is to undo is undone at once."""
        if self.stopped:
            self.report.skip(title, "the tests stopped before it")
            return
        self.stopped = True
        with self.report.section(title):
            try:
                work()
                self.stopped = False
            except Exception as error:
                self.undo.all()
                raise Stopped(described(error)) from None

    def undone(self, name):
        if not self.undo.run(name):
            raise Stopped("something is left behind, see above")

    # Waiting.

    def until(self, what, look, seconds=SOON, pause=2):
        """What `look` finds, as soon as it is something. What it finds after the deadline does not count."""
        with CLOCK.within(seconds):
            while True:
                found, problem = None, ""
                try:
                    found = look()
                except Final:
                    raise
                except (CannotCheck, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
                    # A connection to the cluster can be lost, and the database restarts in one of the tests.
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

    def passes(self):
        """The controller has done all that it does, several times. `clock` and the audit log have the same clock."""
        moment = self.airlock.clock()
        self.until("the controller goes on", lambda: self.airlock.passes_since(moment) >= PASSES)

    def ready(self):
        """Nothing is deleted, drained or restarted in another state than the one that these tests began with."""
        def look():
            wrong = [what for what, (is_so, _) in state_of(self.airlock).items() if not is_so]
            if wrong:
                raise Stopped(f"it is not so that {', or that '.join(wrong)}")
            return True

        # What the run before this left is removed a little after its end.
        self.until("the airlock is as it was before the tests", look)

    # Runs.

    def submit(self, person, body, given=None):
        export = Export(f"tre-live-check-{secrets.token_hex(8)}", secrets.randbelow(2**31), person)
        self.exports.append(export)
        self.undo.add("runs", self.end_runs, self.no_run_is_left, "Exports of these tests still wait or run. Each run ends at the deadline of its reservation by itself."
                      " Until then nobody can use their part of the quota. To end one now, delete its pod in tre-run")  # fmt: skip
        self.airlock.submit(self.sessions[person], export, body, given)
        return export

    def until_it_said(self, export, what, seconds=SOON):
        """The Run, as soon as its program got there. Where each of them ran is kept for test 5."""
        def look():
            state = self.airlock.state(export)
            if state and state["state"] not in UNFINISHED:
                raise Final("the export ended before its program got there", what, state)
            said = state and state["execution"] and self.airlock.said(export, what)
            if not said:
                return None
            [pod] = self.airlock.pods_of(state["execution"]) or [None]
            # The kubelet can be later than the program with the address.
            return pod and pod["status"].get("podIPs") and Run(export, state["execution"], *said[0], pod)

        run = self.until("a program gets to where it says something", look, seconds)
        self.seen.append((self.airlock.where(run.pod), run.address, own_addresses(run.pod, self.database_address())))
        return run

    def begin(self, person):
        return self.until_it_said(self.submit(person, WAITS), "started")

    def database_address(self):
        return next(iter(self.sessions.values())).database()[0]

    def tell(self, export):
        """Until the program says that it heard it."""
        def look():
            self.airlock.tell(export)
            return self.airlock.said(export, "was told")

        self.until("the program hears that it may go on", look, pause=1)

    def until_it_ended(self, export, seconds=SOON):
        def look():
            state = self.airlock.state(export)
            return state if state and state["state"] not in UNFINISHED else None

        return self.until("the export ends", look, seconds)

    def ends_with(self, what, export, *reasons, detail=None, seconds=SOON):
        state = self.until_it_ended(export, seconds)
        self.report.check(what, state["state"] == "failed" and state["reason"] in reasons and detail in (None, state["detail"]), state)
        return state

    def left_over(self):
        """What of the submissions of these tests is not at its end. One that never arrived is not among them."""
        return [export for export in self.exports if not self.airlock.is_over(export)]

    def no_run_is_left(self):
        return not self.left_over() and not self.airlock.in_tre_run()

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


def own_addresses(pod, database):
    """Those of the family in which it reaches the database. A pod can have one of each."""
    return [entry["ip"] for entry in pod["status"]["podIPs"] if (":" in entry["ip"]) == (":" in database)]


def state_of(airlock):
    """{what has to be so before anything is submitted: (whether it is, what there is)}"""
    data, drain, quota = airlock.data(), airlock.drain_setting(), airlock.quota()
    unfinished, there, roles = airlock.unfinished(), airlock.in_tre_run(), airlock.open_roles()
    return {
        "the controller is told not to drain, and runs with that": (drain == "false", safe.Plain(drain)),
        "the data is sealed, and of the classification that the controller expects": (data["sealed"] and data["data_classification"] == airlock.classification(), data),
        "nothing waits or runs in the airlock": (not unfinished, unfinished),
        "no Job, no pod and no open role of a run is there": (not there and not roles, (there, roles)),
        "the quota of tre-run has room for runs": (quota == (ROOM, ROOM), safe.Plain(quota)),
    }  # fmt: skip


# ------------------------------------------------------------------ The checks


def check_airlock(report, airlock, sessions, host, turn_off=False):
    """`sessions` has the running sessions of two people: {name: live_check.Session}."""
    first, second = sessions
    test = Test(report, airlock, sessions, host)
    kept = {}  # The runs that more than one section needs.
    sections = [
        ("The state before the first submission", lambda: check_state(test, dict(zip(sessions, (NEEDS[0], NEEDS[1] - (not turn_off)))))),
        ("Runs and their network (tests 4 and 5 of docs/tre-airlock.md)", lambda: check_a_run(test, first, second, kept)),
        ("Logins of a run (test 6 of docs/tre-airlock.md)", lambda: check_logins(test, first, kept["neighbour"])),
        # From here on until its time limit, one program runs. What needs it comes first.
        ("What a run prints (test 7 of docs/tre-airlock.md)", lambda: check_prints(test, second, kept)),
        ("The controller's service account and a run (test 14 of docs/tre-airlock.md)", lambda: check_rights_on_a_run(test, kept["noise"])),
        ("The time limit (test 16 of docs/tre-airlock.md)", lambda: check_time_limit(test, second, kept)),
        ("The log store (test 7 of docs/tre-airlock.md)", lambda: check_log_store(test, kept)),
        ("The controller's service account (test 14 of docs/tre-airlock.md)", lambda: check_rights(test)),
        ("Deletions during a run (test 15 of docs/tre-airlock.md)", lambda: check_deletions(test, first)),
        ("A load during a run (test 17 of docs/tre-airlock.md)", lambda: check_load(test, first, second)),
        ("Where the runs were (test 5 of docs/tre-airlock.md)", lambda: check_places(test)),
    ]  # fmt: skip
    if turn_off:
        sections.append(("Turning the airlock off during a run (test 19 of docs/tre-airlock.md)", lambda: check_turn_off(test, second)))

    def work():
        for title, section in sections:
            test.section(title, section)

    live_check.with_cleanup(work, test.undo.all)


def check_state(test, needs):
    left = {person: test.airlock.exports_left(person) for person in needs}
    enough = test.report.check("both people have exports left for these tests", all(left[person] >= count for person, count in needs.items()),
                               safe.Plain(f"left {[*left.values()]}, needed {[*needs.values()]}, of {EXPORTS} in 24 hours"))  # fmt: skip
    if not all([enough, *(test.report.check(what, *found) for what, found in state_of(test.airlock).items())]):
        raise Stopped("nothing was submitted, because the state is not the one that these tests need")


def targets_of_a_run(test, neighbour_pod):
    """{what no run may reach: {(address, port)}}"""
    services, slices, pods = get("services", "-A"), get("endpointslices.discovery.k8s.io", "-A"), test.airlock.pods()
    everything = live_check.cluster_targets(services, slices, pods)
    service, pod = live_check.database_addresses(services, slices, pods)

    def of(namespace, *names):
        return set().union(*(everything.get((namespace, name), ()) for name in names))

    groups = {
        "the internet": {("1.1.1.1", 443), ("1.1.1.1", 80), ("8.8.8.8", 53)},
        "the cloud metadata address": {("169.254.169.254", 80)},
        "the Kubernetes API": of("default", "kubernetes"),
        "the hub": of("tre", "hub"),
        "the airlock Postgres": of("tre-airlock", "airlock-postgres", "airlock-postgres-0"),
        "a session": {(address, 80) for session in test.sessions.values() for address in session.addresses},
        "another run": {(entry["ip"], 8080) for entry in neighbour_pod["status"]["podIPs"]},
    }
    rest = set().union(*everything.values()) - (service | pod)
    groups["any other service or pod of the cluster"] = rest.difference(*groups.values())
    return groups


def check_a_run(test, person, other, kept):
    report, airlock = test.report, test.airlock
    neighbour = kept["neighbour"] = test.until_it_said(test.submit(other, LISTENS), "listens")
    groups = targets_of_a_run(test, neighbour.pod)
    targets = sorted(set().union(*groups.values()))
    names = ["example.org", test.host, "kubernetes.default.svc.cluster.local", "tre-postgres.tre-data.svc.cluster.local"]
    given = zlib.compress(json.dumps({"targets": targets, "names": names}).encode(), 9)
    run = test.until_it_said(test.submit(person, PROBES, given), "probed")

    found = run.found
    reached = report.check("the probe in the run reaches the TRE database", found["database"] == "open", safe.Plain(found["database"]))
    unless = "" if reached else "the probe did not reach the TRE database, so this shows nothing"
    if not report.check("the probe has one outcome for each address", len(found["outcomes"]) == len(targets), len(found["outcomes"]), len(targets)):
        raise Stopped("the probe is not complete")
    outcomes = {target: found["kinds"][number] for target, number in zip(targets, found["outcomes"])}
    for what, addresses in groups.items():
        answered = [f"{host}:{port} {outcomes[host, port]}" for host, port in sorted(addresses) if not was_blocked(outcomes[host, port])]
        report.check(f"no connection from a run to {what}", addresses and not answered, safe.Plain(answered or "nothing to try"), unless=unless)
    report.check("no name resolves in a run", found["names"] == dict.fromkeys(names, "EAI_AGAIN"), safe.Plain(found["names"]), unless=unless)

    # Test 5. What the log says of a session has the same source.
    own = own_addresses(run.pod, test.database_address())
    report.check("the audit log shows the run with exactly the address of its pod", [run.address] == own, safe.Plain(f"{run.address}, the pod has {own}"))
    for whose, session in zip(("the first", "the second"), test.sessions.values()):
        marker = f"tre-live-check-{secrets.token_hex(8)}"
        [answer] = session.sql(f"SELECT '{marker} session'", rollback=False)
        if answer["status"] or answer["error"]:
            raise Stopped("the session cannot ask the database", answer)
        clients, own = airlock.session_addresses(marker), own_addresses(session.pod, test.database_address())
        report.check(f"and {whose} session with exactly its own", clients == set(own), safe.Plain(f"{sorted(clients)}, the pod has {own}"))

    # Test 6, the end of it: the run goes on as if nothing had happened.
    role = f"tre_r_{run.execution}"
    answers = test.sessions[person].sql(*["SELECT 1"] * WRONG_PASSWORDS, rollback=False, PGUSER=role, PGPASSWORD=secrets.token_hex(16))
    refused = [answer for answer in answers if is_refused(answer, f'password authentication failed for user "{role}"')]
    report.check("fifty wrong passwords for its role are refused, each for that reason", len(answers) == len(refused) == WRONG_PASSWORDS, len(answers), len(refused),
                 [answer for answer in answers if answer not in refused][:1])  # fmt: skip
    test.tell(run.export)
    # The evidence was judged, and it passed: that is where the addresses count.
    test.ends_with("they change nothing: the run goes on to where the check will be", run.export, "system", detail=NO_CHECK)


def is_refused(answer, why):
    """Whether the server refused this login. psql ends with 2 when it has no connection."""
    return answer["status"] == 2 and not answer["out"] and f"FATAL:  {why}" in answer["error"]


def logs_in(session, role, password):
    [answer] = session.sql("SELECT current_user", rollback=False, PGUSER=role, PGPASSWORD=password)
    return (answer["status"], answer["out"], answer["error"]) == (0, role, ""), answer


def check_logins(test, person, neighbour):
    report, airlock, session = test.report, test.airlock, test.sessions[person]

    def one_that_logs_in(what, credential):
        report.secrets.add(credential[1])
        export = test.submit(person, ANOTHER_LOGIN, json.dumps(credential).encode())
        state = test.until_it_ended(export)
        report.check(f"a run can log in {what}", [said for _, said in airlock.said(export, "logged in")] == [[0, True]], state)
        test.ends_with(f"and fails with evidence: it logged in {what}", export, "evidence", detail=OTHER_LOGIN)

    one_that_logs_in("as a live session", (session.variable("PGUSER"), session.variable("PGPASSWORD")))
    one_that_logs_in("as another run", airlock.credential(neighbour.execution))
    test.tell(neighbour.export)
    test.ends_with("the run whose login another one used fails with evidence as well", neighbour.export, "evidence", detail=OTHER_ADDRESS)

    password = secrets.token_hex(16)
    report.secrets.add(password)
    run = test.until_it_said(test.submit(person, NEW_PASSWORD, password.encode()), "new password")
    # Neither is a promise of the database: the evidence is what refuses the run, and it names the address before the statement.
    worked, answer = logs_in(session, f"tre_r_{run.execution}", password)
    report.check("a run gives its role a password, and desktop logs in with it", run.found == 0 and worked, run.found, answer)
    test.tell(run.export)
    test.ends_with("that run fails with evidence: it changed its password", run.export, "evidence", detail=OTHER_ADDRESS)


def check_prints(test, person, kept):
    report, airlock = test.report, test.airlock
    run = kept["noise"] = test.until_it_said(test.submit(person, NOISE), "noise")
    report.check("the run prints rows, writes to process 1 and to the termination message, and a statement fails with a value in its error", run.found == [0, 0, 0, 0, 1, True], run.found)
    logs = airlock.logs_of(run.pod)
    report.check("the log of its container is there, and it is empty", logs == {"run": ""}, logs)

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
    # An exec with WebSockets is a GET, so an API server can ask for the right to `get` as well.
    report.check("refused: the controller may not run a command in a run", any(is_forbidden(answer, verb, "pods/exec", "tre-run") for verb in ("create", "get")), answer)


def check_time_limit(test, person, kept):
    report, airlock, run, limit = test.report, test.airlock, kept["noise"], test.airlock.seconds
    (role, password), began = kept["credential"], run.pod["status"]["startTime"]

    def nears_its_end():
        running, seconds = airlock.runs_since(role, SLEEPS, began)
        if not running or seconds > limit:
            raise Final("the statement had ended before its limit", running, seconds)
        return seconds >= limit - HOLD / 6

    test.until("the time limit comes near", nears_its_end, limit + SOON)
    # So the end of the statement is seen apart from the end of the export, and the pod is there to be looked at.
    hold(test)

    def is_gone():
        running, seconds = airlock.runs_since(role, SLEEPS, began)
        return None if running else (seconds,)

    [seconds] = test.until("the statement ends", is_gone, pause=1)
    report.check("its last statement has ended within two minutes after the limit", limit <= seconds <= limit + 120, seconds, limit)

    def is_closed():
        running = [name for name in airlock.open_roles() if run.execution in name]
        return airlock.waits_in_finish() and not running

    test.until("the controller has closed its roles", is_closed)
    [answer] = test.sessions[person].sql("SELECT 1", rollback=False, PGUSER=role, PGPASSWORD=password)
    report.check("its role cannot log in with the login that worked before", is_refused(answer, f'role "{role}" is not permitted to log in'), answer)

    def message():
        [pod] = airlock.pods_of(run.execution)
        [status] = [each for each in pod["status"]["initContainerStatuses"] if each["name"] == "run"]
        return "terminated" in status["state"] and (status["state"]["terminated"].get("message") or "",)

    [found] = test.until("its container has ended", message)
    kept["ended"] = airlock.clock()
    report.check("its termination message is in the status of its pod", run.export.marker in found, found)
    test.undone("finish")
    test.ends_with("a program that never ends fails with time-limit", run.export, "time-limit")


def hold(test):
    airlock = test.airlock
    test.undo.add("finish", airlock.let_go, lambda: not airlock.is_holding(),
                  f"A connection to the TRE database with the application_name {HOLDER} locks airlock.claim, and the controller waits for it. The server ends it after {HOLD} seconds")
    airlock.hold_finish()
    test.until("the finish is held", airlock.is_holding, pause=0.5)


def check_log_store(test, kept):
    """After the end of the pod, and only when something newer than that has arrived there."""
    report, airlock, marker = test.report, test.airlock, kept["noise"].export.marker
    report.check("no event of the cluster has a part of what the run printed", marker not in airlock.events())
    count = airlock.log_store()
    if not report.check("there is a log store to look into", count, safe.Plain("there is no Service loki in the namespace monitoring, so nothing shows that this part of test 7 holds")):
        return
    control = f"tre-live-check-{secrets.token_hex(8)}"
    airlock.make_event(control)

    def has_newer():
        since = int(airlock.seconds_after(kept["ended"]))
        return since > 0 and count('{namespace=~".+", job!="kubernetes_events"}', since) and count(f'{{job="kubernetes_events"}} |= "{control}"', since)

    if not report.check("the log store has a log and an event from after the end of the run", test.in_time("the log store gets them", has_newer)):
        raise Stopped("so what it does not have shows nothing")
    found = count('{namespace=~"tre-run|tre-airlock"}')
    report.check("it has no log and no event of tre-run and tre-airlock", found == 0, found)
    # Once: Loki writes a query into its own log, which arrives there as well.
    found = count(f'{{namespace=~".+"}} |= "{marker}"')
    report.check("and no line with what the run printed", found == 0, found)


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
        # The name does not matter: a right is asked for before the object is.
        ("get a Secret in any namespace", "get", "secrets", lambda namespace: airlock.as_controller("get", "secret", "tre-airlock-secrets", "-n", namespace)),
        ("list the Secrets of any namespace", "list", "secrets", lambda namespace: airlock.as_controller("get", "secrets", "-n", namespace)),
    ):
        asked = [namespace for namespace in namespaces if (verb, namespace) != ("create", "tre-run")]
        with ThreadPoolExecutor(8) as pool:
            let = [safe.Plain(namespace) for namespace, answer in zip(asked, pool.map(ask, asked)) if not is_forbidden(answer, verb, resource, namespace)]
        report.check(f"refused: the controller may not {what}", not let, let)


def replace_controller(test, what, at_once=False):
    """By its name, and only the UID of a pod says that it is another one."""
    airlock = test.airlock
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
    run = test.begin(person)
    replace_controller(test, "during the run")
    test.passes()
    report.check("the run goes on after that", airlock.state(run.export)["state"] == "running", airlock.state(run.export))

    hold(test)
    test.tell(run.export)
    test.until("the controller is in the finish", airlock.waits_in_finish)
    state, roles = airlock.state(run.export), [name for name in airlock.open_roles() if run.execution in name]
    report.check("the controller is in the finish: the roles are closed, and the export still runs", state["state"] == "running" and not roles, state, roles)
    replace_controller(test, "during the finish", at_once=True)
    test.until("the next one is in the finish as well", airlock.waits_in_finish)
    test.undone("finish")
    state = test.ends_with("a run goes on while its controller is deleted, twice", run.export, "system", detail=NO_CHECK)
    report.check("with one claim and one collection", airlock.rows_left(run.execution) == (1, 1), airlock.rows_left(run.execution))
    report.check("from the Job and the pod that were there before", (state["job_uid"], state["pod_uid"]) == (job_of(run), run.pod["metadata"]["uid"]), state)
    started_once(test, run, "a deleted controller")

    def is_stopped(what, stop):
        run = test.begin(person)
        stop(run)
        # Which of the two depends on whether the API still has the status of the pod when the Job has ended.
        test.ends_with(f"the export fails when {what}", run.export, "system", "code-failed")
        test.until("the Job and the pod are gone", lambda: not airlock.in_tre_run())
        started_once(test, run, what)

    is_stopped("an operator deletes the pod", lambda run: airlock.delete_pod(run.pod["metadata"]["name"]))

    def drain(run):
        node = run.pod["spec"]["nodeName"]
        if not airlock.is_schedulable(node):
            raise Stopped("the node of the run is cordoned already")
        test.undo.add("node", lambda: airlock.uncordon(node), lambda: airlock.is_schedulable(node), f"The node {node} is still cordoned: kubectl uncordon {node}")
        airlock.drain_node(node, run.execution)

    is_stopped("its node is drained", drain)
    test.undone("node")


def job_of(run):
    return next(owner["uid"] for owner in run.pod["metadata"]["ownerReferences"] if owner["kind"] == "Job")


def started_once(test, run, what):
    """After some passes of the controller, by what Kubernetes and the database each have on record."""
    test.passes()
    started, said = test.airlock.started(run.execution), test.airlock.said(run.export, "started")
    test.report.check(f"there was one Job, one pod and one start of the program: {what}", started == ({job_of(run)}, {run.pod["metadata"]["uid"]}, 1) and len(said) == 1, started, len(said))


def check_load(test, first, second):
    """Opens a load, and closes it with the names that the data had: nothing is loaded. The database restarts."""
    report, airlock = test.report, test.airlock
    test.ready()
    run, load = test.begin(first), Load(test)
    number = load.open()
    report.check("tre_owner can log in while the load is open", airlock.can_log_in("tre_owner") is True)
    test.tell(run.export)
    test.ends_with("a run fails with data-changed when a load was opened meanwhile", run.export, "data-changed")

    waiting = test.submit(second, WAITS)
    test.until("the next submission is on record", lambda: airlock.state(waiting))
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
    report.check("the load is sealed after the restart, with the names that it was closed with", data == load.before | {"generation": number, "opened_at": data["opened_at"]}, data)
    report.check("tre_owner cannot log in after the restart", airlock.can_log_in("tre_owner") is False)
    after = test.until_it_said(waiting, "started", RESTART)
    report.check("what waited has the new generation reserved", airlock.state(waiting)["generation"] == number, airlock.state(waiting), number)
    test.tell(after.export)
    test.ends_with("and runs on it to where the check will be", waiting, "system", detail=NO_CHECK)


class Load:
    """The load of test 17. Each step goes on from what the database says, because the answer to the step before can be lost."""

    def __init__(self, test):
        self.test, self.airlock = test, test.airlock
        self.before, self.moment = self.airlock.data(), self.airlock.clock()
        self.names = [self.before[name] for name in ("dataset", "dataset_version", "vocabulary_version")]
        test.undo.add("load", self.finish, self.is_finished, "The load of these tests is not sealed, so no export starts. See docs/tre-airlock.md, Load data: close_load with the"
                      " names that the generation before it has, unless it has them already, and then restart tre-postgres")  # fmt: skip

    def newest(self):
        """The newest generation, once no call works on it any more."""
        self.test.until("no call for a load is under way", lambda: not self.airlock.is_opening())
        return self.airlock.data()

    def is_ours(self, data):
        """There can be one open load at a time, and before this one there was none."""
        return data["generation"] > self.before["generation"] and data["opened_at"] >= self.moment

    def open(self):
        """The number of the load."""
        problem = ""
        try:
            self.airlock.open_load()
        except Refusal:
            # Another load is open, which is not for this to close.
            self.test.undo.forget("load")
            raise
        except (CannotCheck, subprocess.TimeoutExpired) as error:
            problem = described(error)
        data = self.newest()
        if not self.is_ours(data) or data["closed"]:
            raise Stopped(f"the load did not open {problem}")
        return data["generation"]

    def close(self):
        data = self.newest()
        if self.is_ours(data) and not data["closed"]:
            with contextlib.suppress(CannotCheck, subprocess.TimeoutExpired):
                self.airlock.close_load(data["generation"], self.names)
        if not self.newest()["closed"]:
            raise Stopped("the load did not close")

    def finish(self):
        self.close()
        if not self.newest()["sealed"]:
            self.airlock.restart_database()
            self.airlock.database_is_back()
        self.test.until("the load is sealed", self.is_finished)

    def is_finished(self):
        return self.newest()["sealed"]


def check_places(test):
    """Test 5 asks for both. Nothing here can choose a node, so a place that no run had is a failure that says so."""
    report = test.report
    report.check("every run was in the audit log with exactly the address of its pod", test.seen and all([address] == own for _, address, own in test.seen), safe.Plain(test.seen))
    of_sessions = {session.pod["spec"]["nodeName"] for session in test.sessions.values()}
    report.check("one of them was on the node of a session", any(run in of_sessions for (run, _), *_ in test.seen), safe.Plain(
        "no run was. Start a session on a node on which runs are placed, and run this again"))  # fmt: skip
    report.check("one of them was on another node than the TRE database", any(run != database for (run, database), *_ in test.seen), safe.Plain(
        "no run was. This needs a cluster in which a run can be placed on another node. Run this again there"))  # fmt: skip


def ask_operator(text):
    """The syncs are the operator's, because the values are in the repository of the deployment."""
    print(f"\n>>>> {text}\n", flush=True)


FIRST_SYNC = """Now set airlock.drain: true in the values of the deployment, and sync apps and tre. This script changes no value and syncs nothing.
     It waits for up to an hour until the quota is zero, and then checks: pods and Jobs are refused by the quota, the run ends with `system`, and the
     airlock is drained while the policies of the run are still there. Do not go on with the second step before the script asks for it."""
SECOND_SYNC = """The airlock is drained. Now set airlock.enabled: false and airlock.drain: false, and sync apps and tre. The script waits for up to an hour
     until the controller and the policy `run` are gone, and then checks what stays: default-deny, the quota at zero, both admission policies, their
     bindings and the PodTemplate. After this test the airlock is off."""
IN_FIRST = ("Test 19 stopped in the FIRST step of docs/tre-airlock.md, Turn off. When airlock.drain: true was synced already, the airlock drains and takes nothing in. Go on there:"
            " wait until the command of step 1 prints DRAINED, and then do step 2, or set airlock.drain: false and sync to have it on again")  # fmt: skip
IN_SECOND = ("Test 19 stopped in the SECOND step of docs/tre-airlock.md, Turn off. The airlock was drained. Go on there: set airlock.enabled: false and airlock.drain: false, and sync"
             " apps and tre, unless that is done. Then see that tre-run is empty and has default-deny, the quota at zero and both admission policies")  # fmt: skip


def not_drained(airlock):
    """Which conditions of DRAINED in docs/tre-airlock.md, "Turn off", do not hold. The page does not exist yet."""
    return [what for what, holds in (
        ("the controller is told to drain, and runs with that", airlock.drain_setting() == "true"), ("the quota is zero", airlock.quota() == (NO_ROOM, NO_ROOM)),
        ("tre-run is empty", not airlock.in_tre_run()), ("no role of a run is open", not airlock.open_roles()), ("no export is running", "running" not in airlock.unfinished()),
    ) if not holds]  # fmt: skip


def check_turn_off(test, person):
    report, airlock = test.report, test.airlock
    test.ready()
    before = len(report.failures)
    job, pod = as_written(airlock.template)
    for what, manifest in (("pod", pod), ("Job", job)):
        admitted, said = airlock.creates(manifest)
        report.check(f"a {what} equal to the template is admitted while the airlock is on", admitted, said)
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    run = test.begin(person)
    report.check("its program has started once before the first sync", len(airlock.said(run.export, "started", since)) == 1)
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
        if len(report.failures) > before:
            raise Stopped("a check of this step failed, so the next step is not asked for")

    nothing_failed()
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
        started = test.until("the audit log can be read", lambda: airlock.said(run.export, "started", since), RESTART)
        report.check("nothing of it started a second time", len(started) == 1, len(started))
        nothing_failed()


@contextlib.contextmanager
def going_on_with(report, text):
    """What the operator has to do when it ends in here, for whatever reason."""
    try:
        yield
    except BaseException:
        report.leave_behind(text)
        raise
