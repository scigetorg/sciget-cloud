"""The live tests of the airlock that run programs: 4 to 7, 14 to 17 and 19 of docs/tre-airlock.md.

live_check.py runs them with --airlock, and has the means that both share. A person submits from a
session that runs, as a researcher does, and an operator reads the result from the database of the
records, because there is no page yet. So a program ends either with its real reason, or with
`system` in place of the check.

`Airlock` is all that this file does with the cluster. The checks come after it, in the order in
which they run: what they prove rests on programs that run beside each other.
"""
import base64
import collections
import contextlib
import json
import re
import secrets
import textwrap
import time
import zlib

import live_check
from live_check import CannotCheck, containers, get, has_labels, kubectl, was_blocked

CONTROLLER = "system:serviceaccount:tre-airlock:airlock-controller"
EXECUTION = "tre-airlock/execution"
RUN = {"app": "tre-run"}
NO_CHECK = "this version of the airlock has no check of outputs"
OTHER_LOGIN = "another login came from the address of the run"
OTHER_ADDRESS = "a connection came from another address"
# docs/tre-airlock.md, "Limits": exports of a user in 24 hours.
EXPORTS = 10
# What this needs for the first and for the second person.
NEEDS = 8, 4
# The time for one step of the controller or of Kubernetes, a restart of the database and a sync by an operator.
SOON, RESTART, SYNC = 180, 600, 3600
# Three passes of the controller, in which it does not do what it must not do.
PASSES = 35
WRONG_PASSWORDS = 50
# The first number of the advisory locks that tell a program to go on.
TOLD = 7

# What every program has. A line of a submission has at most 200 characters.
PRELUDE = '''
import base64, json, os, socket, subprocess, sys, time, zlib
from concurrent.futures import ThreadPoolExecutor
MARKER, KEY = "%s", %d
def ask(sql, **env):
    return subprocess.run(["psql", "-XAtqc", sql], capture_output=True, text=True, env=os.environ | env)
def say(what, found=None):
    text = base64.b64encode(json.dumps(found).encode()).decode()
    ask(f"SELECT '{MARKER} {what} {text}'")
def until_told():
    query = f"SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = %d AND objid = {KEY}"
    while ask(query).stdout.strip() == "0":
        time.sleep(1)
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

PROBES = '''
given = json.loads(zlib.decompress(base64.b64decode(GIVEN)))
def connects(target):
    try:
        socket.create_connection(target, 4).close()
        return "open"
    except TimeoutError:
        return "timeout"
    except OSError as error:
        return errno.errorcode.get(error.errno, repr(error))
def resolves(name):
    try:
        return repr(socket.getaddrinfo(name, 80)[0][4])
    except socket.gaierror as error:
        return "EAI_AGAIN" if error.errno == socket.EAI_AGAIN else repr(error)
with ThreadPoolExecutor(32) as pool:
    outcomes = list(pool.map(connects, given["targets"]))
say("probed", {"tried": len(outcomes), "database": connects((os.environ["PGHOST"], int(os.environ["PGPORT"]))),
               "not blocked": [[n, o] for n, o in enumerate(outcomes) if o != "timeout"],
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
say("logged in", ask("SELECT current_user", PGUSER=user, PGPASSWORD=password).stdout.strip() == user)
leave()
'''

NEW_PASSWORD = '''
new = base64.b64decode(GIVEN).decode()
done = ask(f"ALTER ROLE CURRENT_USER PASSWORD '{new}'")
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
failed = subprocess.run(["psql", "-Xc", f"SELECT '{MARKER} value'::int"]).returncode
say("noise", [rows, *ends, failed])
while True:
    ask("SELECT pg_sleep(600)")
'''


def program(marker, key, body, given=None):
    """The code of a submission. What is given is packed: it can be long, and a password must not stand in the audit log as it is."""
    lines = ""
    if given is not None:
        packed = base64.b64encode(given).decode()
        lines = "GIVEN = (\n" + "".join(f'    "{line}"\n' for line in textwrap.wrap(packed, 150)) + ")\n"
    code = "import errno\n" + PRELUDE % (marker, key, TOLD) + lines + body.lstrip()
    if len(code) > 32768 or max(map(len, code.split("\n"))) > 200:
        raise CannotCheck("the program is too long for a submission")
    return code


class Export(collections.namedtuple("Export", "marker key person")):
    """A submission of this script. The marker is in its code, and nowhere else."""


def lines_of(database, sql):
    """What one of the two databases answers to its superuser."""
    namespace, pod, name = {"tre": ("tre-data", "tre-postgres-0", "tre"), "records": ("tre-airlock", "airlock-postgres-0", "airlock")}[database]
    done = kubectl("-n", namespace, "exec", "-i", pod, "-c", "postgres", "--", "psql", "-U", "postgres", "-d", name,
                   "-v", "ON_ERROR_STOP=1", "-XAtqf", "-", stdin=f"{sql};\n", timeout=120, check=False)  # fmt: skip
    if done.returncode:
        # Not the DETAIL, which can have a row.
        why = [line for line in done.stderr.splitlines() if "ERROR:" in line or "FATAL:" in line]
        raise CannotCheck(f"the database {name} did not answer: status {done.returncode} {why[:1]}")
    return done.stdout.splitlines()


def rows_of(database, sql):
    return [json.loads(line) for line in lines_of(database, f"SELECT to_jsonb(found) FROM ({sql}) found")]


def items(*args):
    return json.loads(kubectl("get", *args, "-o", "json").stdout)["items"]


class Airlock:
    """What a researcher and an operator do here, and what they see."""

    def __init__(self):
        self.template = get("podtemplates", "tre-run", "-n", "tre-run")["template"]
        self.seconds = self.template["spec"]["activeDeadlineSeconds"]

    # The people.

    def exports_left(self, person):
        [used] = lines_of("records", f"SELECT count(*) FROM airlock.export WHERE requester = {quoted(person)} AND at > clock_timestamp() - interval '24 hours'")
        return EXPORTS - int(used)

    def submit(self, session, person, body, given=None):
        export = Export(f"tre-live-check-{secrets.token_hex(8)}", secrets.randbelow(1 << 31), person)
        code = program(export.marker, export.key, body, given)
        [answer] = session.sql("INSERT INTO airlock.submission (entrypoint, purpose, code) VALUES"
                               f" ('python3', 'A live test of the airlock', $program${code}$program$)", rollback=False)  # fmt: skip
        if answer["status"] or answer["error"]:
            raise CannotCheck(f"the submission failed: SQLSTATE {live_check.sql_state(answer['error'])}")
        return export

    # The records.

    def state(self, export):
        """{state, execution, reason, detail, job_uid, pod_uid} of this export, or None while it is not on record."""
        found = rows_of("records", "SELECT s.state, x.execution, f.reason, f.detail, r.job_uid, r.pod_uid FROM airlock.export e"
                        " JOIN airlock.export_state s USING (id) LEFT JOIN airlock.execution x ON x.export_id = e.id"
                        " LEFT JOIN airlock.failure f ON f.export_id = e.id LEFT JOIN airlock.result r ON r.export_id = e.id"
                        f" WHERE position(convert_to('{export.marker}', 'UTF8') IN e.code) > 0")  # fmt: skip
        if len(found) > 1:
            raise CannotCheck("one submission is on record more than once")
        return found[0] if found else None

    def running(self):
        return int(lines_of("records", "SELECT count(*) FROM airlock.export_state WHERE state IN ('submitted', 'running')")[0])

    # The TRE database.

    def rows_left(self, execution):
        """How many claims and collections the execution has."""
        [counts] = lines_of("tre", f"SELECT (SELECT count(*) FROM airlock.claim WHERE reader_role = 'tre_r_{execution}'),"
                            f" (SELECT count(*) FROM airlock.collection WHERE writer_role = 'tre_w_{execution}')")  # fmt: skip
        return tuple(map(int, counts.split("|")))

    def said(self, export, what):
        """[(address, what a program said)] for each time, from the audit log. The address is that of its connection."""
        found = []
        for role, record in live_check.audit_log_of(f"{export.marker} {what} "):
            said = re.search(rf" client=(\S+) LOG:  statement: SELECT '{export.marker} {what} ([A-Za-z0-9+/=]*)'", record)
            if said and role.startswith("tre_r_"):
                found.append((said[1], json.loads(base64.b64decode(said[2]))))
        return found

    def tell(self, export):
        """Let the program go on. The lock ends with this connection."""
        lines_of("tre", f"SELECT pg_advisory_lock({TOLD}, {export.key}); SELECT pg_sleep(5)")

    def can_log_in(self, role):
        """None when there is no such role."""
        found = lines_of("tre", f"SELECT rolcanlogin FROM pg_roles WHERE rolname = '{role}'")
        return found[0] == "t" if found else None

    def is_connected(self, role):
        return lines_of("tre", f"SELECT count(*) FROM pg_stat_activity WHERE usename = '{role}'") != ["0"]

    def seconds_since(self, moment):
        """By the clock of the database."""
        return float(lines_of("tre", f"SELECT extract(epoch FROM clock_timestamp() - {quoted(moment)}::timestamptz)")[0])

    def data(self):
        return rows_of("tre", "SELECT generation, dataset, dataset_version, vocabulary_version, sealed_at IS NOT NULL AS sealed"
                       " FROM airlock.dataset ORDER BY generation DESC LIMIT 1")[0]  # fmt: skip

    def open_load(self):
        return int(lines_of("tre", "SELECT airlock.open_load()")[0])

    def close_load(self, number, names):
        """As docs/tre-airlock.md, "Load data", has it, and until the database is back."""
        lines_of("tre", f"SELECT airlock.close_load({number}, {', '.join(map(quoted, names))})")
        kubectl("-n", "tre-data", "rollout", "restart", "statefulset/tre-postgres")
        kubectl("-n", "tre-data", "rollout", "status", "statefulset/tre-postgres", f"--timeout={RESTART}s", timeout=RESTART + 30)

    # Kubernetes.

    def pods_of(self, execution):
        return items("pods", "-n", "tre-run", "-l", f"{EXECUTION}={execution}")

    def credential(self, execution):
        """(role, password) of the reader of a run, which only the cluster's administrator can read. Never printed."""
        [pod] = self.pods_of(execution)
        given = pod["metadata"]["annotations"]
        return given["tre-airlock/reader"], given["tre-airlock/reader-password"]

    def in_tre_run(self):
        """The names of all Jobs and pods there."""
        return [f"{item['kind']} {item['metadata']['name']}" for item in items("jobs,pods", "-n", "tre-run")]

    def delete_controller(self, at_once=False):
        """And wait for the next one."""
        force = ("--grace-period=0", "--force") if at_once else ()
        kubectl("-n", "tre-airlock", "delete", "pod", "-l", "app=airlock-controller", "--wait=true", *force, timeout=120)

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
        """What `kubectl logs` has of both containers, for those that have started."""
        text = ""
        for kind, container in containers(pod):
            status = next((s for s in pod["status"].get(live_check.CONTAINERS[kind]) or [] if s["name"] == container["name"]), {})
            if {"running", "terminated"} & status.get("state", {}).keys():
                text += kubectl("-n", "tre-run", "logs", pod["metadata"]["name"], "-c", container["name"]).stdout
        return text

    def events(self):
        return kubectl("get", "events", "-A", "-o", "json").stdout

    def log_store(self):
        """A function that counts the lines of the last hour in Loki, or None when it is not in the cluster."""
        if not any(s["metadata"]["name"] == "loki" for s in get("services", "-n", "monitoring")):
            return None

        def count(query):
            path = "/api/v1/namespaces/monitoring/services/loki:3100/proxy/loki/api/v1/query"
            answer = json.loads(kubectl("get", "--raw", f"{path}?query={live_check.quote(f'sum(count_over_time({query}[1h]))', safe='')}").stdout)
            if answer.get("status") != "success":
                raise CannotCheck("Loki did not answer the query")
            return sum(int(found["value"][1]) for found in answer["data"]["result"])

        return count

    def quota(self):
        """(spec, status) of the pods and the Jobs that tre-run may have."""
        found = get("resourcequotas", "tre-run", "-n", "tre-run")
        return tuple(tuple(part.get("hard", {}).get(name) for name in ("pods", "count/jobs.batch")) for part in (found["spec"], found.get("status", {})))

    def open_policies(self):
        """The policies of tre-run."""
        return {p["metadata"]["name"] for p in get("ciliumnetworkpolicies.cilium.io", "-n", "tre-run")}

    def has_controller(self):
        return live_check.airlock_controller() is not None

    def drains(self):
        """Whether the controller that runs now was told to."""
        container = live_check.airlock_controller() or {}
        if ["true"] != [entry.get("value") for entry in container.get("env") or [] if entry["name"] == "AIRLOCK_DRAIN"]:
            return False
        status = kubectl("-n", "tre-airlock", "rollout", "status", "deployment/airlock-controller", "--timeout=1s", check=False)
        return status.returncode == 0

    def open_roles(self):
        """The run roles that can log in or are connected."""
        return lines_of("tre", "SELECT rolname FROM pg_roles WHERE rolname ~ '^tre_[rw]_' AND (rolcanlogin"
                        " OR EXISTS (SELECT FROM pg_stat_activity WHERE usename = rolname))")  # fmt: skip


def quoted(text):
    return "'" + text.replace("'", "''") + "'"


def as_written(template, execution="0" * 32):
    """The Job of a run, as the controller writes it, and its pod. Neither has a secret or a program in it."""
    names = ("code", "database", "entrypoint", "generation", "reader", "reader-password", "writer", "writer-password")
    inner = {"labels": template["metadata"]["labels"] | {EXECUTION: execution}, "annotations": {f"tre-airlock/{name}": "x" for name in names}}
    metadata = {"name": f"run-{execution}", "namespace": "tre-run"}
    spec = {"backoffLimit": 0, "completions": 1, "parallelism": 1, "activeDeadlineSeconds": template["spec"]["activeDeadlineSeconds"] + 900,
            "template": {"metadata": inner, "spec": template["spec"]}}  # fmt: skip
    return ({"apiVersion": "batch/v1", "kind": "Job", "metadata": metadata, "spec": spec},
            {"apiVersion": "v1", "kind": "Pod", "metadata": metadata | inner, "spec": template["spec"]})  # fmt: skip


class Test:
    """The two people, and the steps that several tests have."""

    def __init__(self, report, airlock, sessions, host):
        self.report, self.airlock, self.sessions, self.host = report, airlock, sessions, host

    def submit(self, person, body, given=None):
        return self.airlock.submit(self.sessions[person], person, body, given)

    def until(self, what, look, seconds=SOON, pause=2):
        """What `look` finds, as soon as it is something."""
        began = time.monotonic()
        while not (found := look()):
            if time.monotonic() - began > seconds:
                raise CannotCheck(f"{what}: not within {seconds} seconds")
            time.sleep(pause)
        return found

    def until_it_said(self, export, what, seconds=SOON):
        """(the execution, the address, what it said) once the program runs and got there."""
        def look():
            state = self.airlock.state(export)
            if state and state["state"] not in ("submitted", "running"):
                raise CannotCheck(f"the export ended before its program said {what!r}: {state['reason']}, {state['detail']}")
            said = state and state["execution"] and self.airlock.said(export, what)
            return said and (state["execution"], *said[0])

        return self.until(f"the program says {what!r}", look, seconds)

    def until_it_ended(self, export, seconds=SOON):
        def look():
            state = self.airlock.state(export)
            return state if state and state["state"] not in ("submitted", "running") else None

        return self.until("the export ends", look, seconds)

    def ends_with(self, what, export, *reasons, detail=None, seconds=SOON):
        state = self.until_it_ended(export, seconds)
        self.report.check(what, state["state"] == "failed" and state["reason"] in reasons and detail in (None, state["detail"]), state)
        return state


# ------------------------------------------------------------------ The checks


def check_airlock(report, airlock, sessions, host, turn_off=False):
    """`sessions` has the running sessions of two people: {name: live_check.Session}."""
    first, second = sessions
    test = Test(report, airlock, sessions, host)
    needs = dict(zip(sessions, (NEEDS[0], NEEDS[1] - (not turn_off))))
    left = {person: airlock.exports_left(person) for person in sessions}
    if not report.check(f"both people have exports left for these tests ({' and '.join(map(str, needs.values()))} of {EXPORTS} in 24 hours)",
                        all(left[person] >= count for person, count in needs.items()), left):  # fmt: skip
        return
    if not report.check("nobody else uses the airlock now", airlock.running() == 0, "an export waits or runs"):
        return

    neighbour = test.submit(second, LISTENS)
    with report.section("Runs and their network (tests 4 and 5 of docs/tre-airlock.md)"):
        check_a_run(test, first, neighbour)
    with report.section("Logins of a run (test 6 of docs/tre-airlock.md)"):
        check_logins(test, first, neighbour)
    noise = test.submit(second, NOISE)
    with report.section("What a run prints (test 7 of docs/tre-airlock.md)"):
        check_silence(test, noise)
    with report.section("The controller's service account (test 14 of docs/tre-airlock.md)"):
        check_rights(test)
    with report.section("Deletions during a run (test 15 of docs/tre-airlock.md)"):
        check_deletions(test, first)
    with report.section("The time limit (test 16 of docs/tre-airlock.md)"):
        check_time_limit(test, first, noise)
    with report.section("A load during a run (test 17 of docs/tre-airlock.md)"):
        check_load(test, first, second)
    if turn_off:
        with report.section("Turning the airlock off during a run (test 19 of docs/tre-airlock.md)"):
            check_turn_off(test, second)


def targets_of_a_run(test, neighbour_pod):
    """{what no run may reach: {(address, port)}}"""
    services, slices, pods = get("services", "-A"), get("endpointslices.discovery.k8s.io", "-A"), get("pods", "-A")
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


def check_a_run(test, person, neighbour):
    report, airlock = test.report, test.airlock
    execution, _, _ = test.until_it_said(neighbour, "listens")
    [neighbour_pod] = airlock.pods_of(execution)
    groups = targets_of_a_run(test, neighbour_pod)
    targets = sorted(set().union(*groups.values()))
    names = ["example.org", test.host, "kubernetes.default.svc.cluster.local", "tre-postgres.tre-data.svc.cluster.local"]
    given = zlib.compress(json.dumps({"targets": targets, "names": names}).encode(), 9)
    export = test.submit(person, PROBES, given)
    execution, address, found = test.until_it_said(export, "probed")
    [pod] = airlock.pods_of(execution)

    reached = report.check("the probe in the run reaches the TRE database", found["database"] == "open", found["database"])
    unless = "" if reached else "the probe did not reach the TRE database, so this shows nothing"
    outcomes = {tuple(targets[number]): outcome for number, outcome in found["not blocked"]}
    for what, addresses in groups.items():
        answered = {f"{host}:{port}": outcomes[host, port] for host, port in addresses if not was_blocked(outcomes.get((host, port), "timeout"))}
        report.check(f"no connection from a run to {what} ({len(addresses)} tried)", addresses and found["tried"] == len(targets) and not answered,
                     answered or "nothing to try", unless=unless)  # fmt: skip
    report.check("no name resolves in a run", found["names"] == dict.fromkeys(names, "EAI_AGAIN"), found["names"], unless=unless)

    # Test 5. What the log says of a session has the same source.
    own = [entry["ip"] for entry in pod["status"]["podIPs"]]
    report.check("the audit log shows the run with exactly the address of its pod", [address] == own, f"{address}, the pod has {own}")
    session, marker = test.sessions[person], f"tre-live-check-{secrets.token_hex(8)}"
    [answer] = session.sql(f"SELECT '{marker} session'", rollback=False)
    if answer["status"] or answer["error"]:
        raise CannotCheck("the session cannot ask the database")
    clients = {match[1] for _, record in live_check.audit_log_of(marker) if (match := re.search(r" client=(\S+) ", record))}
    report.check("and the session with its own", len(clients) == 1 and clients <= set(session.addresses), f"{sorted(clients)}, the pod has {session.addresses}")
    nodes = {each["metadata"]["name"]: each["spec"].get("nodeName") for each in get("pods", "-A")}
    run, desktop, database = pod["spec"]["nodeName"], nodes.get(session.name), nodes.get("tre-postgres-0")
    for what, seen in (("a run and a session on one node", run == desktop), ("a run whose database is on another node", run != database)):
        if seen:
            report.check(f"this was seen with {what}", True)
        else:
            report.skip(f"the addresses are right with {what}", "the scheduler did not place them so this time")

    # Test 6, the end of it: the run goes on as if nothing had happened.
    role = f"tre_r_{execution}"
    refused = session.sql(*["SELECT 1"] * WRONG_PASSWORDS, rollback=False, PGUSER=role, PGPASSWORD=secrets.token_hex(16))
    report.check(f"{WRONG_PASSWORDS} wrong passwords for its role are refused",
                 all("password authentication failed" in answer["error"] and not answer["out"] for answer in refused), refused[-1])  # fmt: skip
    airlock.tell(export)
    # The evidence was judged, and it passed: that is where the addresses count.
    test.ends_with("they change nothing: the run goes on to where the check will be", export, "system", detail=NO_CHECK)


def check_logins(test, person, neighbour):
    report, airlock, session = test.report, test.airlock, test.sessions[person]

    def logs_in(what, credential, detail):
        report.secrets.add(credential[1])
        export = test.submit(person, ANOTHER_LOGIN, json.dumps(credential).encode())
        state = test.until_it_ended(export)
        report.check(f"a run can log in {what}", [said for _, said in airlock.said(export, "logged in")] == [True], state)
        test.ends_with(f"and fails with evidence: it logged in {what}", export, "evidence", detail=detail)

    logs_in("as a live session", (session.variable("PGUSER"), session.variable("PGPASSWORD")), OTHER_LOGIN)
    logs_in("as another run", airlock.credential(airlock.state(neighbour)["execution"]), OTHER_LOGIN)
    airlock.tell(neighbour)
    test.ends_with("the run whose login another one used fails with evidence as well", neighbour, "evidence", detail=OTHER_ADDRESS)

    password = secrets.token_hex(16)
    report.secrets.add(password)
    export = test.submit(person, NEW_PASSWORD, password.encode())
    execution, _, status = test.until_it_said(export, "new password")
    [answer] = session.sql("SELECT current_user", rollback=False, PGUSER=f"tre_r_{execution}", PGPASSWORD=password)
    # Neither is a promise of the database: the evidence is what refuses the run.
    if report.check("a run gives its role a password, and desktop logs in with it", (status, answer["out"]) == (0, f"tre_r_{execution}"), answer):
        airlock.tell(export)
        test.ends_with("that run fails with evidence", export, "evidence")
    else:
        airlock.tell(export)


def check_silence(test, export):
    report, airlock = test.report, test.airlock
    execution, _, ends = test.until_it_said(export, "noise")
    if not report.check("the run prints rows, writes to process 1 and to the termination message, and a statement fails", ends == [0, 0, 0, 0, 1], ends):
        return
    [pod] = airlock.pods_of(execution)
    logs = airlock.logs_of(pod)
    report.check("the logs of its pod are empty", logs == "", f"{len(logs)} characters")
    report.check("no event of the cluster has a part of it", export.marker not in airlock.events())
    count = airlock.log_store()
    if not count:
        report.skip("the log store has nothing of the airlock", "there is no Loki in the namespace monitoring")
        return
    if not report.check("the log store has lines of the last hour", count('{namespace=~".+"}') > 0):
        return
    found = count('{namespace=~"tre-run|tre-airlock"}')
    report.check("the log store has no log and no event of tre-run and tre-airlock", found == 0, f"{found} lines in the last hour")
    found = count(f'{{namespace=~".+"}} |= "{export.marker}"')
    report.check("and no line with what the run printed", found == 0, f"{found} lines")


def check_rights(test):
    """Nothing is stored: the good Job is a dry run, and what is refused is never done."""
    report, airlock = test.report, test.airlock
    who = ("--as", CONTROLLER)
    job, pod = as_written(airlock.template)
    admitted, said = airlock.creates(job, *who)
    if not report.check("the controller may create the Job as it is written", admitted, said):
        return

    def with_(change):
        copied = json.loads(json.dumps(job))
        change(copied["spec"]["template"])
        return copied

    def of(kind, field, value):
        return lambda inner: inner["spec"][kind][0].update({field: value})

    other_image = airlock.template["spec"]["containers"][0]["image"].partition("@")[0] + "@sha256:" + "0" * 64
    mounts = airlock.template["spec"]["containers"][0]["volumeMounts"]
    for what, change in {
        "another image": of("initContainers", "image", other_image),
        "another command": of("initContainers", "command", ["sleep", "1"]),
        "another command of the collector": of("containers", "command", ["sleep", "1"]),
        "another mount": of("containers", "volumeMounts", [*mounts, mounts[0] | {"mountPath": "/more"}]),
        "another label": lambda inner: inner["metadata"]["labels"].update(app="tre-postgres"),
    }.items():
        created, said = airlock.creates(with_(change), *who)
        report.check(f"refused: a Job in tre-run with {what}", not created and "ValidatingAdmissionPolicy 'tre-run-jobs'" in said, said or "it was admitted")
    for namespace in ("tre", "tre-data", "tre-airlock", "default"):
        created, said = airlock.creates(job | {"metadata": {"name": "x", "namespace": namespace}}, *who)
        report.check(f"refused: a Job in {namespace}", not created and 'cannot create resource "jobs"' in said, said or "it was admitted")
    created, said = airlock.creates(pod, *who)
    report.check("refused: a pod in tre-run", not created and 'cannot create resource "pods"' in said, said or "it was admitted")

    names = [name.partition(" ")[2] for name in airlock.in_tre_run() if name.startswith("Pod ")]
    if not report.check("a run is there to ask about", names):
        return
    for what, resource, args in (
        ("read a Secret", 'cannot get resource "secrets"', ("get", "secret", "-n", "tre-airlock", "tre-airlock-secrets")),
        ("list the Secrets of tre-run", 'cannot list resource "secrets"', ("get", "secrets", "-n", "tre-run")),
        ("read the log of a run", 'cannot get resource "pods/log"', ("logs", "-n", "tre-run", names[0], "-c", "run")),
        # With another API server the same request has another verb.
        ("run a command in a run", 'resource "pods/exec"', ("exec", "-n", "tre-run", names[0], "-c", "run", "--", "true")),
    ):  # fmt: skip
        status, said = airlock.as_controller(*args)
        report.check(f"refused: the controller may not {what}", status != 0 and resource in said, said[-300:] if status else "it was let through")


def check_deletions(test, person):
    report, airlock = test.report, test.airlock

    export = test.submit(person, WAITS)
    execution, _, _ = test.until_it_said(export, "started")
    [pod] = airlock.pods_of(execution)
    airlock.delete_controller()
    airlock.controller_is_back()
    airlock.tell(export)
    test.until("the run is collected", lambda: airlock.rows_left(execution)[1], pause=0.1)
    airlock.delete_controller(at_once=True)
    if airlock.state(export)["state"] != "running":
        report.skip("the controller was deleted during the finish", "the run had ended by then")
    airlock.controller_is_back()
    state = test.ends_with("a run goes on while its controller is deleted, twice", export, "system", detail=NO_CHECK)
    report.check("with one claim and one collection", airlock.rows_left(execution) == (1, 1), airlock.rows_left(execution))
    job = next(owner["uid"] for owner in pod["metadata"]["ownerReferences"] if owner["kind"] == "Job")
    report.check("from the one Job and the one pod that were there before", (state["job_uid"], state["pod_uid"]) == (job, pod["metadata"]["uid"]), state)
    started = airlock.said(export, "started")
    report.check("and its program started once", len(started) == 1, len(started))

    def is_stopped(what, stop):
        export = test.submit(person, WAITS)
        execution, _, _ = test.until_it_said(export, "started")
        [pod] = airlock.pods_of(execution)
        stop(pod, execution)
        # Which of the two depends on whether the API still has the status of the pod when the Job has ended.
        test.ends_with(f"the export fails when {what}", export, "system", "code-failed")
        test.until("the pod is gone", lambda: not airlock.pods_of(execution))
        time.sleep(PASSES)
        again = airlock.said(export, "started")
        report.check(f"and nothing starts a second time after {what}", len(again) == 1 and not airlock.pods_of(execution) and airlock.rows_left(execution)[0] == 1, len(again))

    is_stopped("an operator deletes the pod", lambda pod, _: airlock.delete_pod(pod["metadata"]["name"]))

    def drain(pod, execution):
        node = pod["spec"]["nodeName"]
        if not airlock.is_schedulable(node):
            raise CannotCheck("the node of the run is cordoned already")
        live_check.with_cleanup(lambda: airlock.drain_node(node, execution), lambda: airlock.uncordon(node))

    is_stopped("its node is drained", drain)


def check_time_limit(test, person, export):
    report, airlock = test.report, test.airlock
    state = airlock.state(export)
    execution = state["execution"]
    role, credential = f"tre_r_{execution}", None
    if state["state"] == "running":
        report.check("the program that never ends has its statement", airlock.is_connected(role))
        credential = airlock.credential(execution)
        [pod] = airlock.pods_of(execution)
        began = pod["status"]["startTime"]
    test.ends_with(f"a program that never ends fails with time-limit, after {airlock.seconds} s", export, "time-limit", seconds=airlock.seconds + SOON)
    if not credential:
        report.skip("its role cannot log in, and its last statement has ended within two minutes", "the run had ended before this could look")
        return
    report.secrets.add(credential[1])
    test.until("the last statement ends", lambda: not airlock.is_connected(role))
    late = airlock.seconds_since(began) - airlock.seconds
    report.check("its last statement has ended within two minutes", late <= 120, f"{late:.0f} s after the limit")
    [answer] = test.sessions[person].sql("SELECT 1", rollback=False, PGUSER=role, PGPASSWORD=credential[1])
    report.check("its role cannot log in", airlock.can_log_in(role) is not True and re.search("not permitted to log in|password authentication failed", answer["error"])
                 and not answer["out"], answer)  # fmt: skip


def check_load(test, first, second):
    """Opens a load, and closes it with the names that the data had: nothing is loaded. The database restarts."""
    report, airlock = test.report, test.airlock
    before = airlock.data()
    if not before["sealed"]:
        raise CannotCheck("a load is open already")
    names = [before[name] for name in ("dataset", "dataset_version", "vocabulary_version")]
    export = test.submit(first, WAITS)
    test.until_it_said(export, "started")
    opened = []

    def work():
        opened.append(airlock.open_load())
        report.check("tre_owner can log in while the load is open", airlock.can_log_in("tre_owner") is True)
        airlock.tell(export)
        test.ends_with("a run fails with data-changed when a load was opened meanwhile", export, "data-changed")
        waiting = test.submit(second, WAITS)
        test.until("the next submission is on record", lambda: airlock.state(waiting))
        time.sleep(PASSES)
        state = airlock.state(waiting)
        report.check("nothing starts until the load is sealed", (state["state"], state["execution"]) == ("submitted", None), state)
        close()
        report.check("the load is sealed after the restart", airlock.data() == before | {"generation": number(), "sealed": True}, airlock.data())
        report.check("tre_owner cannot log in any more", airlock.can_log_in("tre_owner") is False)
        test.until_it_said(waiting, "started")
        airlock.tell(waiting)
        test.ends_with("what waited runs on the new generation", waiting, "system", detail=NO_CHECK)

    def number():
        return opened[0]

    def close():
        airlock.close_load(number(), names)
        opened.append("closed")

    def cleanup():
        if len(opened) == 1:
            report.check("the load of this test was closed", not live_check.attempt(close), f"close generation {number()} by hand, see docs/tre-airlock.md, Load data")

    live_check.with_cleanup(work, cleanup)


def ask_operator(text):
    """The syncs are the operator's, because the values are in the repository of the deployment."""
    print(f"\n>>>> {text}\n", flush=True)


def check_turn_off(test, person):
    report, airlock = test.report, test.airlock
    job, pod = as_written(airlock.template)
    admitted, said = airlock.creates(pod)
    if not report.check("a pod equal to the template is admitted while the airlock is on", admitted, said):
        return
    export = test.submit(person, WAITS)
    execution, _, _ = test.until_it_said(export, "started")
    uncovered = []

    def look(condition):
        """Whether it holds. At each look, a pod without the policies of the run is noted."""
        def one():
            # In this order: a pod that is there after the policies were read was there with them, or is noted.
            policies = airlock.open_policies()
            if not {"run", "default-deny"} <= policies and airlock.in_tre_run():
                uncovered.append(sorted(policies))
            return condition()

        return one

    def refused(when):
        for what, manifest, counted in (("pod", pod, "pods"), ("Job", job, "count/jobs.batch")):
            created, said = airlock.creates(manifest)
            by_the_quota = f"exceeded quota: tre-run, requested: {counted}=1" in said
            # After the last sync a pod by itself does not even have its service account.
            no_account = what == "pod" and 'serviceaccount "tre-run" not found' in said
            report.check(f"refused {when}: a {what} equal to the template", not created and (by_the_quota or no_account), said or "it was admitted")

    ask_operator("Now set airlock.drain: true, and sync apps and tre. This goes on by itself.")
    zero = (("0", "0"), ("0", "0"))
    test.until("the quota is zero", look(lambda: airlock.quota() == zero), SYNC)
    refused("while it drains")
    test.until("the airlock is drained", look(lambda: airlock.drains() and not airlock.in_tre_run() and not airlock.open_roles()), SOON * 2)
    test.ends_with("the run that was going on ended with system", export, "system", detail="the airlock drains")
    refused("when it is drained")
    ask_operator("Now set airlock.enabled: false and airlock.drain: false, and sync apps and tre. This goes on by itself.")
    test.until("the last sync is over", look(lambda: not airlock.has_controller() and "run" not in airlock.open_policies()), SYNC)
    refused("after the last sync")
    report.check("no pod was left when the policies of the run went", not uncovered and not airlock.in_tre_run(), uncovered)

    def started():
        """The database restarts with the last sync, at a moment that nobody here knows."""
        try:
            return airlock.said(export, "started")
        except CannotCheck:
            return None

    report.check("nothing of it started a second time", len(test.until("the audit log can be read", started, RESTART)) == 1)
