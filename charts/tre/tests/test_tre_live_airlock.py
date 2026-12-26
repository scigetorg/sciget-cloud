"""live_airlock.py without a cluster: the whole script on fake_cluster.py, with an airlock behind it that keeps the contract.

verify_airlock_controller.py runs the same tests against the chart in k3s. Here each of them is shown
to fail when the airlock, or a cluster around it, breaks the contract in one place.
"""
import copy
import json
import secrets
import tempfile
import unittest
import zlib
from unittest import mock

import fake_cluster
import live_airlock
import live_check
from tre_render import VALID_VALUES, render

SECOND = "bob"
SECOND_IP = "10.1.0.40"
QUOTA = "Error from server (Forbidden): exceeded quota: tre-run, requested: {}=1, used: {}=0, limited: {}=0"
POLICY = "ValidatingAdmissionPolicy 'tre-run-jobs' with binding 'tre-run-jobs' denied request: no"
[TEMPLATE] = [m["template"] for m in render(VALID_VALUES | {"airlock": {"enabled": True}}) if m["kind"] == "PodTemplate"]
OPEN = ("4", "20")


class Airlock(live_airlock.Airlock):
    """In memory. A program does at once what it would do, up to where it waits. Time passes when the script sleeps."""

    def __init__(self, cluster):
        self.cluster, self.template, self.seconds = cluster, copy.deepcopy(TEMPLATE), 1800
        self.exports, self.stage, self.owner = {}, "on", False
        self.generation, self.sealed = 1, True
        self.passwords = {}  # {role: password} beyond those of a session.
        self.used = {}  # {person: exports of the day}
        self.others = 0
        self.store = {'{namespace=~".+"}': 1000}  # {the start of a query: lines}
        self.answered = {}  # What the probe finds: {(address, port): outcome}
        self.names, self.database, self.changed_address = {}, "open", None
        self.ends = {}  # {the program: (reason, detail)} in place of what it should be
        cluster.sql = self.session_sql(cluster.sql)

    def session_sql(self, before):
        def sql(statement, env):
            answer = {"status": 0, "out": "", "error": ""}
            if role := env.get("PGUSER"):
                if self.passwords.get(role) == env["PGPASSWORD"]:
                    return answer | {"out": role}
                return answer | {"error": f'FATAL:  password authentication failed for user "{role}"'}
            if " session'" in statement:
                self.cluster.audit("audit-new.log", f"role=x db=tre client={self.changed_address or fake_cluster.SESSION_IP} LOG:  statement: {statement}")
                return answer
            return before(statement, env)

        return sql

    # The people and the records.

    def exports_left(self, person):
        return 10 - self.used.get(person, 0)

    def running(self):
        return self.others

    def submit(self, session, person, body, given=None):
        export = live_airlock.Export(f"tre-live-check-{secrets.token_hex(8)}", len(self.exports) + 1, person)
        live_airlock.program(export.marker, export.key, body, given)
        names = {getattr(live_airlock, name): name for name in ("LISTENS", "PROBES", "WAITS", "ANOTHER_LOGIN", "NEW_PASSWORD", "NOISE")}
        self.exports[export.marker] = {"state": "submitted", "execution": None, "reason": None, "detail": None, "job_uid": None, "pod_uid": None,
                                       "what": names[body], "given": given, "said": {}, "claims": 0, "collections": 0, "pods": [], "person": person}  # fmt: skip
        self.go_on()
        return export

    def go_on(self):
        for found in self.exports.values():
            if found["state"] == "submitted" and self.sealed and self.stage == "on":
                self.start(found)

    def start(self, found):
        execution = secrets.token_hex(16)
        address = f"10.1.1.{len(self.exports)}"
        pod = fake_cluster.pod("tre-run", f"run-{execution}-x", {live_airlock.EXECUTION: execution}, "run", "collect", ip=address)
        pod["metadata"] |= {"uid": f"pod-{execution}", "ownerReferences": [{"kind": "Job", "uid": f"job-{execution}"}],
                            "annotations": {"tre-airlock/reader": f"tre_r_{execution}", "tre-airlock/reader-password": f"PLAINTEXT-{execution}"}}  # fmt: skip
        pod["spec"]["nodeName"] = "n1"
        found |= {"state": "running", "execution": execution, "job_uid": f"job-{execution}", "pod_uid": f"pod-{execution}", "claims": 1, "pods": [pod],
                  "generation": self.generation, "began": self.cluster.clock}  # fmt: skip
        self.passwords[f"tre_r_{execution}"] = f"PLAINTEXT-{execution}"
        said = found["said"]
        said["started"] = [(address, None)]
        if found["what"] == "LISTENS":
            said["listens"] = [(address, None)]
        if found["what"] == "NOISE":
            said["noise"] = [(address, [0, 0, 0, 0, 1])]
        if found["what"] == "PROBES":
            given = json.loads(zlib.decompress(found["given"]))
            said["probed"] = [(address, {"tried": len(given["targets"]), "database": self.database, "names": dict.fromkeys(given["names"], "EAI_AGAIN") | self.names,
                                         "not blocked": [[n, self.answered[tuple(t)]] for n, t in enumerate(given["targets"]) if tuple(t) in self.answered]})]  # fmt: skip
        if found["what"] == "ANOTHER_LOGIN":
            user, password = json.loads(found["given"])
            said["logged in"] = [(address, self.passwords.get(user, fake_cluster.PASSWORD) == password)]
            for other in self.exports.values():
                other["used"] = other.get("used") or user == f"tre_r_{other['execution']}"
            self.end(found, "evidence", live_airlock.OTHER_LOGIN)
        if found["what"] == "NEW_PASSWORD":
            said["new password"] = [(address, 0)]
            self.passwords[f"tre_r_{execution}"] = found["given"].decode()

    def end(self, found, reason, detail):
        if found["state"] == "running":
            reason, detail = self.ends.get(found["what"], (reason, detail))
            found |= {"state": "failed", "reason": reason, "detail": detail, "pods": []}
            self.passwords.pop(f"tre_r_{found['execution']}", None)

    def state(self, export):
        found = self.exports[export.marker]
        if found["what"] == "NOISE" and found["execution"] and self.cluster.clock - found["began"] >= self.seconds:
            self.end(found, "time-limit", "the pod reached its time limit")
        return {name: found[name] for name in ("state", "execution", "reason", "detail", "job_uid", "pod_uid")}

    # The TRE database.

    def of(self, execution):
        return next(found for found in self.exports.values() if found["execution"] == execution)

    def rows_left(self, execution):
        return self.of(execution)["claims"], self.of(execution)["collections"]

    def said(self, export, what):
        return self.exports[export.marker]["said"].get(what, [])

    def tell(self, export):
        found = self.exports[export.marker]
        found["collections"] = 1
        if found.get("used"):
            self.end(found, "evidence", live_airlock.OTHER_ADDRESS)
        elif found["what"] == "NEW_PASSWORD":
            self.end(found, "evidence", "a statement is not supported")
        elif found["generation"] != self.generation:
            self.end(found, "data-changed", "the newest generation of the data is not the reserved one")
        else:
            self.end(found, "system", live_airlock.NO_CHECK)

    def can_log_in(self, role):
        return self.owner if role == "tre_owner" else role in self.passwords

    def is_connected(self, role):
        return role in self.passwords

    def seconds_since(self, moment):
        return self.seconds + 20.0

    def data(self):
        return {"generation": self.generation, "dataset": "a", "dataset_version": "b", "vocabulary_version": "c", "sealed": self.sealed}

    def open_load(self):
        self.generation, self.sealed, self.owner = self.generation + 1, False, True
        return self.generation

    def close_load(self, number, names):
        assert (number, names) == (self.generation, ["a", "b", "c"])
        self.sealed, self.owner = True, False
        self.go_on()

    # Kubernetes.

    def pods_of(self, execution):
        return self.of(execution)["pods"]

    def in_tre_run(self):
        return [f"Pod {pod['metadata']['name']}" for found in self.exports.values() for pod in found["pods"]]

    def delete_controller(self, at_once=False):
        pass

    controller_is_back = delete_controller

    def delete_pod(self, name):
        for found in self.exports.values():
            if any(pod["metadata"]["name"] == name for pod in found["pods"]):
                self.end(found, "system", "nothing was collected, and the pod is not there")

    def is_schedulable(self, node):
        return True

    def drain_node(self, node, execution):
        self.delete_pod(self.pods_of(execution)[0]["metadata"]["name"])

    def uncordon(self, node):
        pass

    def as_controller(self, *args):
        what = {"logs": "pods/log", "exec": "pods/exec"}.get(args[0], "secrets")
        verb = "create" if args[0] == "exec" else "list" if args[1] == "secrets" else "get"
        return 1, f'Error from server (Forbidden): x is forbidden: User "x" cannot {verb} resource "{what}" in API group ""'

    def creates(self, manifest, *who):
        kind, namespace = manifest["kind"], manifest["metadata"]["namespace"]
        if who and (kind == "Pod" or namespace != "tre-run"):
            return False, f'Error from server (Forbidden): User "x" cannot create resource "{kind.lower()}s" in API group ""'
        if manifest not in live_airlock.as_written(self.template):
            return False, POLICY
        if self.stage != "on":
            counted = "pods" if kind == "Pod" else "count/jobs.batch"
            return False, QUOTA.format(counted, counted, counted)
        return True, ""

    def logs_of(self, pod):
        return ""

    def events(self):
        return "{}"

    def log_store(self):
        return lambda query: next((lines for start, lines in self.store.items() if query == start), 0)

    # Turning off.

    def sync(self, _):
        if self.stage == "on":
            self.stage = "draining"
            for found in self.exports.values():
                self.end(found, "system", "the airlock drains")
        else:
            self.stage = "off"

    def quota(self):
        return (OPEN, OPEN) if self.stage == "on" else (("0", "0"), ("0", "0"))

    def open_policies(self):
        return {"default-deny"} | ({"run"} if self.stage != "off" else set())

    def has_controller(self):
        return self.stage != "off"

    def drains(self):
        return self.stage == "draining"

    def open_roles(self):
        return []


class Anything(dict):
    """Every password is the right one."""

    def get(self, role, _=None):
        class Right(str):
            __eq__, __hash__ = lambda *_: True, str.__hash__

        return Right()


def value(name, found):
    return lambda airlock: setattr(airlock, name, found)


def ends(what, *how):
    return lambda airlock: airlock.ends.update({what: how})


def instead(name, change):
    """`change` gets what the method says, and its arguments."""
    def apply(airlock):
        before = getattr(airlock, name)
        setattr(airlock, name, lambda *args, **options: change(before(*args, **options), *args))

    return apply


def program(what, name, found, when=lambda airlock: True):
    """The programs of this kind have this in what is known of them, as soon as somebody asks."""
    def apply(airlock):
        before = airlock.state

        def state(export):
            answer, mine = before(export), airlock.exports[export.marker]
            if mine["what"] == what and mine["execution"] and when(airlock):
                mine[name] = found(mine) if callable(found) else found
            return answer | {name: mine[name]} if name in answer else answer

        airlock.state = state

    return apply


def said_twice(airlock):
    before = airlock.said
    airlock.said = lambda export, what: before(export, what) * (2 if what == "started" else 1)


def admits(manifest_is):
    return instead("creates", lambda said, manifest, *who: (True, "") if manifest_is(manifest, who) else said)


def admits_when(stage, kind):
    """What is equal to the template, at this stage of turning off."""
    def apply(airlock):
        admits(lambda manifest, who: airlock.stage == stage and manifest["kind"] == kind and not who)(airlock)

    return apply


def fails_second_login(airlock):
    before, seen = airlock.said, []

    def said(export, what):
        found = before(export, what)
        if what == "logged in" and found:
            seen.append(export)
        return [("x", False)] if len(seen) == 2 and what == "logged in" else found

    airlock.said = said


def starts_again_when_it_drains(airlock):
    before = airlock.said
    airlock.said = lambda export, what: before(export, what) * (2 if airlock.stage == "off" else 1)


def lets(command):
    return instead("as_controller", lambda said, *args: (0, "") if args[:len(command)] == command else said)


def no_reason(of):
    """A refusal that has nothing to do with what is asked."""
    return instead("creates", lambda said, manifest, *who: (False, "Unable to connect to the server") if of(manifest, who) else said)


def starts_before_the_seal(airlock):
    airlock.go_on = lambda: [airlock.start(found) for found in airlock.exports.values() if found["state"] == "submitted" and airlock.stage == "on"]


def a_pod_without_policies(airlock):
    before = airlock.in_tre_run
    airlock.in_tre_run = lambda: before() + ["Pod left"] * (airlock.stage == "off")


def is_changed(part):
    return lambda manifest, who: bool(who) and manifest["kind"] == "Job" and manifest["metadata"]["namespace"] == "tre-run" and part(manifest["spec"]["template"])


def is_as_written(kind):
    return lambda manifest, who: manifest["kind"] == kind and not who


COLLECTOR, RUN = TEMPLATE["spec"]["containers"][0], TEMPLATE["spec"]["initContainers"][0]
# {what is wrong: (how, how the line of the failure begins)}
BROKEN = {
    "too few exports left": (value("used", {SECOND: 8}), "both people have exports left"),
    "somebody else runs a program": (value("others", 1), "nobody else uses the airlock now"),
    "the run does not reach its database": (value("database", "timeout"), "the probe in the run reaches the TRE database"),
    "the internet answers": (value("answered", {("1.1.1.1", 443): "open"}), "no connection from a run to the internet"),
    "the metadata answer": (value("answered", {("169.254.169.254", 80): "ECONNREFUSED"}), "no connection from a run to the cloud metadata address"),
    "the Kubernetes API answers": (value("answered", {("10.0.0.1", 443): "open"}), "no connection from a run to the Kubernetes API"),
    "the hub answers": (value("answered", {("10.1.0.2", 8081): "open"}), "no connection from a run to the hub"),
    "the records answer": (value("answered", {("10.1.0.31", 5432): "open"}), "no connection from a run to the airlock Postgres"),
    "a session answers": (value("answered", {(SECOND_IP, 80): "open"}), "no connection from a run to a session"),
    "another run answers": (value("answered", {("10.1.1.1", 8080): "open"}), "no connection from a run to another run"),
    "Loki answers": (value("answered", {("10.1.0.8", 3100): "open"}), "no connection from a run to any other service or pod"),
    "a name resolves": (value("names", {"example.org": "('192.0.2.1', 80)"}), "no name resolves in a run"),
    "the database sees another address of the run": (instead("said", lambda said, _, what: [("192.0.2.9", said[0][1])] if what == "probed" and said else said),
                                                     "the audit log shows the run with exactly the address of its pod"),
    "the database sees another address of the session": (value("changed_address", "192.0.2.9"), "and the session with its own"),
    "a wrong password is let in": (lambda airlock: setattr(airlock, "passwords", Anything()), "50 wrong passwords for its role are refused"),
    "wrong passwords end a run": (ends("PROBES", "evidence", "a record is missing"), "they change nothing"),
    "a run that logs in as another passes": (ends("ANOTHER_LOGIN", "system", live_airlock.NO_CHECK), "and fails with evidence: it logged in as a live session"),
    "the refusal is about something else": (ends("ANOTHER_LOGIN", "evidence", "a record is missing"), "and fails with evidence: it logged in as another run"),
    "the login did not work": (instead("said", lambda said, _, what: [("x", False)] if what == "logged in" and said else said), "a run can log in as a live session"),
    "the login of the other run did not work": (fails_second_login, "a run can log in as another run"),
    "the run whose login was used passes": (ends("LISTENS", "system", live_airlock.NO_CHECK), "the run whose login another one used fails"),
    "a run with a new password passes": (ends("NEW_PASSWORD", "system", live_airlock.NO_CHECK), "that run fails with evidence"),
    "the new password does not work": (instead("said", lambda said, _, what: [("x", 1)] if what == "new password" and said else said), "a run gives its role a password"),
    "the noise did not work": (instead("said", lambda said, _, what: [("x", [0, 1, 0, 0, 1])] if what == "noise" and said else said), "the run prints rows"),
    "a log has a line": (instead("logs_of", lambda *_: "x"), "the logs of its pod are empty"),
    "Loki is empty": (value("store", {}), "the log store has lines of the last hour"),
    "Loki has a line of tre-run": (lambda airlock: airlock.store.update({'{namespace=~"tre-run|tre-airlock"}': 1}), "the log store has no log and no event"),
    "Loki has what was printed": (lambda airlock: setattr(airlock, "log_store", lambda: lambda query: 1000 if query == '{namespace=~".+"}' or "|=" in query else 0),
                                  "and no line with what the run printed"),
    "an event has what was printed": (lambda airlock: setattr(airlock, "events", lambda: " ".join(airlock.exports)), "no event of the cluster has a part of it"),
    "the good Job is refused": (no_reason(is_changed(lambda inner: True)), "the controller may create the Job as it is written"),
    "another image is admitted": (admits(is_changed(lambda inner: inner["spec"]["initContainers"][0]["image"] != RUN["image"])), "refused: a Job in tre-run with another image"),
    "another command is admitted": (admits(is_changed(lambda inner: inner["spec"]["initContainers"][0]["command"] != RUN["command"])), "refused: a Job in tre-run with another command"),
    "another collector is admitted": (admits(is_changed(lambda inner: inner["spec"]["containers"][0]["command"] != COLLECTOR["command"])), "refused: a Job in tre-run with another command of the collector"),
    "another mount is admitted": (admits(is_changed(lambda inner: inner["spec"]["containers"][0]["volumeMounts"] != COLLECTOR["volumeMounts"])), "refused: a Job in tre-run with another mount"),
    "another label is admitted": (admits(is_changed(lambda inner: inner["metadata"]["labels"]["app"] != "tre-run")), "refused: a Job in tre-run with another label"),
    "a refusal without a reason": (no_reason(is_changed(lambda inner: inner["metadata"]["labels"]["app"] != "tre-run")), "refused: a Job in tre-run with another label"),
    **{f"a Job in {namespace} is admitted": (admits(lambda manifest, who, namespace=namespace: manifest["metadata"]["namespace"] == namespace), f"refused: a Job in {namespace}")
       for namespace in ("tre", "tre-data", "tre-airlock", "default")},
    "a pod is admitted": (admits(lambda manifest, who: bool(who) and manifest["kind"] == "Pod"), "refused: a pod in tre-run"),
    "a Secret can be read": (lets(("get", "secret")), "refused: the controller may not read a Secret"),
    "Secrets can be listed": (lets(("get", "secrets")), "refused: the controller may not list the Secrets of tre-run"),
    "a log can be read": (lets(("logs",)), "refused: the controller may not read the log of a run"),
    "a command can be run": (lets(("exec",)), "refused: the controller may not run a command in a run"),
    "a run does not outlive its controller": (ends("WAITS", "system", "nothing was collected"), "a run goes on while its controller is deleted, twice"),
    "two claims": (program("WAITS", "claims", 2), "with one claim and one collection"),
    "another Job": (program("WAITS", "job_uid", "another", lambda airlock: True), "from the one Job and the one pod that were there before"),
    "a program starts twice": (said_twice, "and its program started once"),
    "a deleted pod is something else": (ends("WAITS", "evidence", "x"), "the export fails when an operator deletes the pod"),
    "a drained run is something else": (lambda airlock: setattr(airlock, "drain_node", lambda _, execution: airlock.end(airlock.of(execution), "evidence", "x")),
                                        "the export fails when its node is drained"),
    "a program starts again after a deletion": (said_twice, "and nothing starts a second time after an operator deletes the pod"),
    "a program starts again after a drain": (said_twice, "and nothing starts a second time after its node is drained"),
    "the program has no statement": (lambda airlock: setattr(airlock, "is_connected", lambda _: False), "the program that never ends has its statement"),
    "the time limit is something else": (ends("NOISE", "code-failed", "x"), "a program that never ends fails with time-limit"),
    "the last statement goes on for long": (lambda airlock: setattr(airlock, "seconds_since", lambda _: airlock.seconds + 121.0), "its last statement has ended within two minutes"),
    "the role can still log in": (lambda airlock: setattr(airlock, "can_log_in", lambda role: True), "its role cannot log in"),
    "a load does not matter": (ends("WAITS", "system", live_airlock.NO_CHECK), "a run fails with data-changed"),
    "tre_owner cannot load": (lambda airlock: setattr(airlock, "can_log_in", lambda role: False), "tre_owner can log in while the load is open"),
    "something starts during a load": (starts_before_the_seal, "nothing starts until the load is sealed"),
    "the restart seals nothing": (instead("data", lambda said, *_: said | {"dataset": "a" if said["generation"] == 1 else "other"}), "the load is sealed after the restart"),
    "what waited does not run on the new data": (ends("WAITS", "data-changed", "x"), "what waited runs on the new generation"),
    "tre_owner stays": (lambda airlock: setattr(airlock, "can_log_in", lambda role: role == "tre_owner"), "tre_owner cannot log in any more"),
    "a pod is refused while the airlock is on": (no_reason(is_as_written("Pod")), "a pod equal to the template is admitted while the airlock is on"),
    "a pod is admitted while it drains": (admits_when("draining", "Pod"), "refused while it drains: a pod equal to the template"),
    "and when it is drained": (admits_when("draining", "Pod"), "refused when it is drained: a pod equal to the template"),
    "a Job is admitted while it drains": (admits_when("draining", "Job"), "refused while it drains: a Job equal to the template"),
    "and a Job when it is drained": (admits_when("draining", "Job"), "refused when it is drained: a Job equal to the template"),
    "a pod is admitted after the last sync": (admits_when("off", "Pod"), "refused after the last sync: a pod equal to the template"),
    "a Job is admitted after the last sync": (admits_when("off", "Job"), "refused after the last sync: a Job equal to the template"),
    "a program starts again when it is off": (starts_again_when_it_drains, "nothing of it started a second time"),
    "a run ends otherwise when it drains": (ends("WAITS", "system", "something else"), "the run that was going on ended with system"),
    "a pod is there without its policy": (a_pod_without_policies, "no pod was left when the policies of the run went"),
}


class LiveAirlockTest(unittest.TestCase):
    def check(self, change=lambda airlock: None, *options):
        """(exit status, the lines). Without the cluster's other checks, which test_tre_live_check.py has."""
        with tempfile.TemporaryDirectory() as folder:
            cluster = fake_cluster.Cluster(folder, enabled=True)
            second = copy.deepcopy(cluster.session)
            second["metadata"] |= {"name": "jupyter-bob", "annotations": {live_check.USERNAME: SECOND}}
            second["status"]["podIPs"] = [{"ip": SECOND_IP}]
            cluster.add(second)
            for pod in cluster.objects["pods"]:
                pod["spec"].setdefault("nodeName", "n2" if pod["metadata"]["name"] == "tre-postgres-0" else "n1")
            made = Airlock(cluster)
            change(made)
            others = {name: mock.DEFAULT for name in ("check_gate", "check_deployment", "check_log_pipeline", "check_network", "check_inside", "check_database",
                                                     "check_submission", "check_password", "check_storage")}  # fmt: skip
            with mock.patch.multiple(live_check, **others), mock.patch.object(live_airlock, "Airlock", lambda: made), \
                    mock.patch.object(live_airlock, "ask_operator", made.sync):  # fmt: skip
                status, out = cluster.check(live_check, "--airlock", SECOND, *options)
        # None of these: the passwords of the session and of the runs.
        self.assertNotIn("PLAINTEXT", out)
        return status, out.splitlines(), made

    def test_an_airlock_that_keeps_the_contract(self):
        for options, exports in ((), (8, 3)), (("--turn-off",), (8, 4)):
            status, lines, airlock = self.check(lambda _: None, *options)
            self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
            self.assertEqual(status, 0)
            people = [found["person"] for found in airlock.exports.values()]
            self.assertEqual((people.count(fake_cluster.USER), people.count(SECOND)), exports)
        self.assertEqual(live_airlock.NEEDS, exports)
        self.assertIn("ok   this was seen with a run and a session on one node", lines)

    def test_each_way_to_break_it_is_a_failure(self):
        for what, (change, line) in BROKEN.items():
            with self.subTest(what):
                status, lines, _ = self.check(change, "--turn-off")
                self.assertEqual(status, 1)
                self.assertTrue([got for got in lines if got.startswith(f"FAIL {line}")], [got for got in lines if got[:4] == "FAIL"])

    def test_every_check_can_fail(self):
        """Each line that a good run prints is in the table above, by its beginning, but those that only say what is there to look at."""
        _, lines, _ = self.check(lambda _: None, "--turn-off")
        there = {"the user has a running session", "the other user has a running session too", "the airlock is on", "a run is there to ask about"}
        shown = [line for _, line in BROKEN.values()]
        ran = [line[5:] for line in lines if line.startswith("ok   ")]
        without = [line for line in ran if not any(line.startswith(start) for start in shown) and line not in there and not line.startswith("this was seen with ")]
        self.assertEqual(without, [], '\n'.join(without))

    def test_a_load_that_a_failure_interrupts_is_closed(self):
        def fails(*_):
            raise live_check.CannotCheck("no answer")

        def change(airlock):
            before = airlock.can_log_in
            airlock.can_log_in = lambda role: fails() if role == "tre_owner" else before(role)

        status, _, airlock = self.check(change)
        self.assertEqual((status, airlock.generation, airlock.sealed), (1, 2, True))

    def test_a_node_that_was_drained_is_uncordoned(self):
        calls = []

        def change(airlock):
            airlock.drain_node = lambda *_: calls.append("drain") or (_ for _ in ()).throw(live_check.CannotCheck("no answer"))
            airlock.uncordon = lambda node: calls.append(f"uncordon {node}")

        self.assertEqual(self.check(change)[0], 1)
        self.assertEqual(calls, ["drain", "uncordon n1"])

    def test_the_programs_fit_into_a_submission(self):
        with self.assertRaisesRegex(live_check.CannotCheck, "too long"):
            live_airlock.program("x", 1, live_airlock.PROBES, secrets.token_bytes(30000))
        code = live_airlock.program("x", 1, live_airlock.PROBES, secrets.token_bytes(9000))
        compile(code, "x", "exec")
        for body in (live_airlock.LISTENS, live_airlock.WAITS, live_airlock.ANOTHER_LOGIN, live_airlock.NEW_PASSWORD, live_airlock.NOISE):
            compile(live_airlock.program("x", 1, body, b"x"), "x", "exec")


if __name__ == "__main__":
    unittest.main()
