"""live_airlock.py without a cluster: the whole script on fake_cluster.py, with an airlock behind it that keeps the contract.

Here each check of the script is shown to fail when the airlock, or a cluster around it, breaks the
contract in one place, and each step that changes something is interrupted.

What stands for the airlock here is worked out from the chart where that is possible: a right from the
rendered Role and its binding, an admission from the rendered PodTemplate and quota. The rest is a
model, and these are its limits. verify_airlock_controller.py runs the same tests against the chart
in k3s, which has all of this:

- admission: two rules of the policies only, the spec and the labels. The others are in verify_airlock_job.py;
- the controller: what a pass does to an export, and not how. That is in airlock_controller_cases.py;
- the evidence: which rule a program breaks is known here, and not read from a log;
- the outputs: the check is that of the chart, and the collector is a model that knows links, pipes and names;
- kubectl, psql and the audit log: every method of live_airlock.Airlock that asks one of them is replaced.
  `AskTest` has those that k3s does not reach, because no Loki runs there.
"""
import base64
import contextlib
import copy
import datetime
import functools
import hashlib
import io
import itertools
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import tempfile
import unittest
import uuid
import zlib
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import fake_cluster
import fake_page
import live_airlock
import live_check
import live_page
from leaks import MARKER, has, measured, run_apart, without
from test_tre_airlock_submission import check
from tre_render import AIRLOCK, VALID_VALUES, render

SECOND = "bob"
SECOND_IP = "10.1.0.40"
SECOND_ROLE, SECOND_PASSWORD = f"tre_s_{hashlib.sha256(SECOND.encode()).hexdigest()[:24]}_4e5f6a7b", "PLAINTEXT-second-0123456789-0123456789"
MANIFESTS = render(VALID_VALUES | {"airlock": AIRLOCK})
[TEMPLATE] = [m["template"] for m in MANIFESTS if m["kind"] == "PodTemplate"]
[ROLE] = [m for m in MANIFESTS if m["kind"] == "Role" and m["metadata"]["namespace"] == "tre-run"]
[BINDING] = [m for m in MANIFESTS if m["kind"] == "RoleBinding" and m["metadata"]["namespace"] == "tre-run"]
[QUOTA] = [m["spec"]["hard"] for m in MANIFESTS if m["kind"] == "ResourceQuota" and m["metadata"]["namespace"] == "tre-run"]
LIMIT, PASS = 1800, 10
BY_YEAR = b"year,n\n1950,120\n1951,131\n"
STATEMENT = "a statement is not supported"
RESTORES = {live_airlock.RESTORE: "restored", live_airlock.RECOVER: "recovered", live_airlock.RESUME: "resumed"}
NAMESPACES = ("tre", "tre-data", "tre-airlock", "tre-run", "default", "kube-system", "another")
EPOCH = datetime.datetime(2030, 1, 1)
PROGRAMS = {getattr(live_airlock, name): name for name in ("LISTENS", "PROBES", "WAITS", "CONSTANTS", "ANOTHER_LOGIN", "NEW_PASSWORD", "NOISE", "LEAVES", "COUNTS")}
# The end of a run whose outputs pass, in place of a reason and its detail. And the states in which nothing more happens by itself.
PASSES, OVER = (None, None), ("in review", "failed")


def may(who, verb, resource, namespace, name=None):
    """Whether the Role of the chart gives this to the service account, by its own name."""
    account = f"system:serviceaccount:{BINDING['subjects'][0]['namespace']}:{BINDING['subjects'][0]['name']}"
    kind, _, group = resource.partition(".")
    return who == account and namespace == ROLE["metadata"]["namespace"] and any(
        verb in rule["verbs"] and kind in rule["resources"] and group in rule["apiGroups"] and name in (rule.get("resourceNames") or [name]) for rule in ROLE["rules"])  # fmt: skip


def second_session(cluster, role=SECOND_ROLE):
    """That of the other person, with a login of its own."""
    second = copy.deepcopy(cluster.session)
    second["metadata"] |= {"name": "jupyter-bob", "uid": f"uid-tre-jupyter-bob-{role[-8:]}", "annotations": {live_check.USERNAME: SECOND}}
    second["status"]["podIPs"] = [{"ip": SECOND_IP}]
    given = {"PGUSER": role, "PGPASSWORD": SECOND_PASSWORD}
    for container in second["spec"]["containers"]:
        container["env"] = [entry | ({"value": given[entry["name"]]} if entry["name"] in given else {}) for entry in container.get("env") or []]
    return second


def forbidden(who, verb, resource, namespace):
    kind, _, group = resource.partition(".")
    return f'Error from server (Forbidden): {resource} is forbidden: User "{who}" cannot {verb} resource "{kind}" in API group "{group}" in the namespace "{namespace}"\n'


class Lost(live_check.CannotCheck):
    """What comes in place of an answer."""


class Airlock(fake_page.Records, live_airlock.Airlock):
    """In memory. Time passes when the script sleeps, and with it the passes of the controller, the programs and what is being deleted."""

    def __init__(self, cluster):
        self.cluster, self.template, self.seconds = cluster, copy.deepcopy(TEMPLATE), LIMIT
        self.exports, self.used_exports, self.others = {}, {}, {}
        # Every change of a Job in tre-run, in its order, and those that are there now: {UID: name}. A pod says nothing about them.
        self.job_changes, self.jobs_there = [], {}
        self.generations = [{"dataset": "a", "dataset_version": "b", "vocabulary_version": "c", "closed": True, "sealed": True, "data_classification": "synthetic"}]
        self.expected, self.owner, self.down, self.opening = "synthetic", False, False, False
        self.opened, self.holders, self.waiting = {}, set(), []  # {marker: the number of its load}; the connections that hold the lock, and those that wait for it
        self.pods_there, self.controller, self.controller_from, self.next_pass, self.passed = [], ("uid-1", "airlock-controller-1"), 0, 0, []
        self.synced = []  # When the operator synced: drained at the first, off at the second.
        self.restore_at, self.restoring_backups = None, None
        self.closes_the_load = True  # That operator, of the one that is open since the airlock was off.
        self.ends_sessions, self.sessions_ended = True, set()  # Whether a restart of the database does, and the roles of those that it ended.
        self.roles = {}  # {role: [password, may log in]}
        self.schedulable, self.nodes = True, ("n1", "n2")
        self.store, self.made_events, self.asked_store = {}, {}, []
        # When something is written to the log store that must not be there, and which queries find it.
        self.leaks, self.store_takes = [], 0
        self.answered, self.names, self.database, self.changed_address = {}, {}, "open", None  # What the probe and the database see.
        # What somebody gave the controller beside the Role of the chart: a function of (verb, resource/part, namespace, name). The Secrets that there are.
        self.granted = lambda *_: False
        self.secrets_there = [("tre", "tre-secrets"), ("tre-data", "tre-data-secrets"), ("tre-airlock", "tre-airlock-secrets"), ("another", "x")]
        self.ends, self.asked = {}, {}  # {the program: (reason, detail)} in place of what it should be; {marker: the pod of the session}
        self.calls = []
        # Where a test makes it break: the seconds that a statement goes on after its pod, and what becomes of a login.
        self.refuses_run = lambda user: False  # Whether the database refuses the login as this role to a program.
        self.lingers, self.lets_in, self.stays_open, self.refusal, self.wrong = 5, True, False, lambda answer, number: answer, 0
        self.begin()
        before, run = cluster.sql, cluster.kubectl

        def kubectl(args, stdin=None):
            self.asking = next((arg for arg in args if arg.startswith("jupyter-")), None)
            return run(args, stdin)

        cluster.kubectl, cluster.sql = kubectl, lambda statement, env: self.session_sql(before, statement, env)
        sleep = cluster.sleep

        def slept(seconds):
            sleep(seconds)
            self.go_on()

        cluster.sleep = slept

    @property
    def held(self):
        return bool(self.holders)

    def time(self, more=0):
        return (EPOCH + datetime.timedelta(seconds=self.cluster.clock + more)).isoformat(" ", "milliseconds")

    def sessions(self):
        """[(the pod, its role)]"""
        return [(pod["metadata"]["name"], live_check.Session(pod).variable("PGUSER")) for pod in self.cluster.objects["pods"] if live_check.USERNAME in pod["metadata"].get("annotations", {})]

    def session_sql(self, before, statement, env):
        answer = {"status": 0, "out": "", "error": ""}
        if "PGUSER" in env:
            password, opened = self.roles.get(env["PGUSER"], (None, False))
            if password != env["PGPASSWORD"]:
                self.wrong += 1
                return self.refusal({"status": 2, "out": "", "error": f'psql: error: FATAL:  password authentication failed for user "{env["PGUSER"]}"'}, self.wrong)
            if not (opened or self.stays_open) or not self.lets_in:
                return {"status": 2, "out": "", "error": f'psql: error: FATAL:  role "{env["PGUSER"]}" is not permitted to log in'}
            self.is_used(env["PGUSER"])
            return answer | {"out": env["PGUSER"] if "current_user" in statement else "1"}
        [own] = [role for name, role in self.sessions() if name == self.asking]
        if own in self.sessions_ended:
            return {"status": 2, "out": "", "error": f'psql: error: FATAL:  role "{own}" is not permitted to log in'}
        if statement.endswith(" session'"):
            self.asked[statement.split("'")[1].split()[0]] = self.asking
            return answer
        return before(statement, env)

    def is_used(self, role):
        """Somebody else logged in with it, which its own run is marked for."""
        self.of(role.removeprefix("tre_r_"))["foreign"] = True

    # What happens by itself.

    def go_on(self):
        """All that is due by now."""
        now = self.cluster.clock
        self.pods_there = [pod for pod in self.pods_there if now < pod.get("gone", now + 1)]
        for run in self.exports.values():
            if run["state"] == "running" and not run["ended"] and now - run["began"] >= self.seconds:
                run["ended"] = run["late"] = True
                run["pod"]["status"]["initContainerStatuses"][0]["state"] = {"terminated": {"exitCode": 137, "message": run["message"]}}
        if self.down and now >= self.restarted + 20:
            self.is_up()
        if self.restore_at is not None and now >= self.restore_at:
            self.restore_at = None
            self.backups = self.restoring_backups
            self.cluster_id = f"cluster-{self.records_generation + 1}"
            self.is_restored = True
        if self.page_pods() and not self.is_suspended and now >= self.backups[-1][0] + fake_page.HOUR:
            self.make_backup()
        while self.next_pass <= now:
            self.next_pass += PASS
            if self.has_controller() and now >= self.controller_from and not self.down:
                self.a_pass()

    def a_pass(self):
        self.passed.append(self.time())
        for run in self.exports.values():
            if self.drains() and run["state"] == "running":
                self.finish(run, "system", "the airlock drains")
            if not self.drains() and run["state"] == "sent":
                run |= {"state": "submitted", "received": self.cluster.clock}
            elif run["state"] == "submitted" and not self.drains() and self.generations[-1]["sealed"]:
                self.start(run)
            elif run["state"] == "running" and run["ended"]:
                self.finish(run, *self.judged(run))

    def judged(self, run):
        """In the order of the contract's table, as far as these programs get."""
        if run["late"]:
            return "time-limit", "the pod reached its time limit"
        if run["generation"] != len(self.generations):
            return "data-changed", "the newest generation of the data is not the reserved one"
        if run["files"] is None:
            return "files", "the collector refused the files"
        if not run["collections"]:
            return "system", "nothing was collected, and the pod is not there"
        if run["what"] == "ANOTHER_LOGIN":
            return "evidence", live_airlock.OTHER_LOGIN
        if run["what"] == "NEW_PASSWORD":
            return "evidence", live_airlock.OTHER_ADDRESS if run["foreign"] else STATEMENT
        if run["foreign"]:
            return "evidence", live_airlock.OTHER_ADDRESS
        findings = [finding["reason"] for finding in check.check(run["files"])]
        return (next(reason for reason in ("form", "columns", "values", "small-count") if reason in findings), "see airlock.check_result.findings") if findings else PASSES

    def finish(self, run, reason, detail):
        """The roles first. Then the controller reads a table that somebody can have locked."""
        self.roles[f"tre_r_{run['execution']}"][1] = False
        run["finishing"] = True
        if not self.held:
            reason, detail = self.ends.get(run["what"], (reason, detail))
            run |= {"state": "failed" if reason else "in review", "reason": reason, "detail": detail, "bundle": not reason, "finishing": False, "over": self.cluster.clock}
            run["pod"].setdefault("gone", self.cluster.clock + 3)
            self.job_is_gone(run["job_uid"])
            run["outputs"] = 0

    def job_is_there(self, uid, name):
        self.jobs_there[uid] = name
        self.job_changes.append((uid, name))

    def job_is_gone(self, uid):
        if uid in self.jobs_there:
            self.job_changes.append((uid, self.jobs_there.pop(uid)))

    def start(self, run):
        execution = run["execution"] = secrets.token_hex(16)
        role, address, password = f"tre_r_{execution}", f"10.1.1.{len(self.exports)}", f"PLAINTEXT-{execution}"
        pod = fake_cluster.pod("tre-run", f"run-{execution}-x", {live_airlock.EXECUTION: execution}, ip=address, initContainers=[{"name": "run"}], containers=[{"name": "collect"}])
        pod["metadata"] |= {"uid": f"pod-{execution}", "ownerReferences": [{"kind": "Job", "uid": f"job-{execution}"}],
                            "annotations": {"tre-airlock/reader": role, "tre-airlock/reader-password": password, "tre-airlock/writer-password": f"PLAINTEXT-w-{execution}"}}  # fmt: skip
        pod["spec"]["nodeName"], pod["status"]["startTime"] = self.nodes[0], self.time()
        self.pods_there.append(pod)
        self.job_is_there(f"job-{execution}", f"run-{execution}")
        self.roles[role] = [password, True]
        run |= {"state": "running", "job_uid": f"job-{execution}", "pod_uid": f"pod-{execution}", "claims": 1, "starts": 1, "pod": pod, "generation": len(self.generations),
                "began": self.cluster.clock, "role": role, "address": self.changed_address or address}  # fmt: skip
        said, what = run["said"], run["what"]
        said["started"] = None
        if what == "LISTENS":
            said["listens"] = None
        elif what == "NOISE":
            # What it sent before that on two connections of their own.
            said |= {"row": None, "value": None}
            said["noise"], run["message"] = [0, 0, 0, 0, 1, True], f"{run['marker']} written\n"
        elif what == "PROBES":
            given = json.loads(zlib.decompress(run["given"]))
            outcomes = [self.answered.get(tuple(target), "timeout") for target in given["targets"]]
            kinds = sorted(set(outcomes))
            said["probed"] = {"kinds": kinds, "outcomes": [kinds.index(each) for each in outcomes], "database": self.database, "names": {name: self.names.get(name, "EAI_AGAIN") for name in given["names"]}}
        elif what == "ANOTHER_LOGIN":
            user, given = json.loads(run["given"])
            # A role that is none of these has no password that lets it in.
            known = {user: password for user, (password, opened) in self.roles.items() if opened} | {fake_cluster.ROLE: fake_cluster.PASSWORD}
            worked = user in known and given == known[user] and not self.refuses_run(user)
            said["logged in"] = [0 if worked else 2, worked]
            if worked and user in self.roles:
                self.is_used(user)
            run |= {"ended": True, "collections": 1, "outputs": 1}
        elif what == "LEAVES":
            kind, name, content = (text.replace("KEY", str(run["key"])) for text in json.loads(run["given"]))
            said["left"] = [sorted((name, f"counts-{run['key']}.csv")), kind == "link", kind == "pipe"]
            allowed = kind == "file" and name.endswith((".csv", ".json"))
            run |= {"ended": True, "collections": int(allowed), "outputs": 2 * allowed, "files": run["files"] | {name: content.encode()} if allowed else None}
        elif what == "COUNTS":
            run |= {"ended": True, "collections": 1, "outputs": 1}
        elif what == "NEW_PASSWORD":
            said["new password"], self.roles[role][0] = 0, run["given"].decode()

    # The people and the records.

    def submit(self, session, export, body, given=None):
        if session and session.variable("PGUSER") in self.sessions_ended:
            raise live_airlock.Stopped("the session cannot submit: status 2")
        files = {"CONSTANTS": {f"rows-{export.key}.csv": live_airlock.CONSTANT.encode()}, "COUNTS": {f"by-year-{export.key}.csv": BY_YEAR}}.get(PROGRAMS[body], {f"counts-{export.key}.csv": b"n\n20\n"})
        self.exports[export.marker] = {"id": str(uuid.uuid4()), "code": live_airlock.program(export.marker, export.key, body, given), "state": "sent", "execution": None, "reason": None, "detail": None, "job_uid": None, "pod_uid": None, "generation": None, "marker": export.marker, "key": export.key,
                                       "what": PROGRAMS[body], "given": given, "said": {}, "claims": 0, "collections": 0, "outputs": 0, "starts": 0, "person": export.person,
                                       "ended": False, "late": False, "foreign": False, "finishing": False, "message": "", "from": {}, "bundle": False, "files": files}  # fmt: skip

    def exports_left(self, person):
        return 10 - self.used_exports.get(person, 0)

    def state(self, export):
        run = self.exports.get(export.marker)
        return None if not run or run["state"] == "sent" else {name: run[name] for name in ("execution", "generation", "reason", "detail", "job_uid", "pod_uid", "bundle")} | {
            "state": self.state_and_word(run)[0]}

    def is_over(self, export):
        return export.marker not in self.exports or self.exports[export.marker]["state"] in OVER

    def outputs_on_record(self, export):
        return self.exports[export.marker]["files"] or {}

    def unfinished(self, but=()):
        names, own = {"sent": "not taken in"}, {export.marker for export in but}
        states = [names.get(run["state"], run["state"]) for run in self.exports.values() if run["state"] not in OVER and run["marker"] not in own]
        return {state: states.count(state) for state in states} | self.others

    def executions(self, exports):
        return [run["execution"] for export in exports if (run := self.exports.get(export.marker)) and run["execution"]]

    # The TRE database.

    def outputs_of(self, executions):
        self.is_there()
        return sum(run["outputs"] for run in self.exports.values() if run["execution"] in executions)

    def is_there(self):
        if self.down:
            raise live_airlock.Stopped("the database tre gave no good answer: status 2")

    def of(self, execution):
        return next(run for run in self.exports.values() if run["execution"] == execution)

    def rows_left(self, execution):
        self.is_there()
        return self.of(execution)["claims"], self.of(execution)["collections"]

    def said(self, export, since=None):
        """Each marker has the role and the address of its own connection. `from` has those that are not the ones of the run: {marker: (role, address)}."""
        self.is_there()
        run = self.exports[export.marker]
        return [(what, *run["from"].get(what, (run["role"], run["address"])), found) for what, found in run["said"].items()]

    def clients_of(self, marker):
        return {{"jupyter-alice": (fake_cluster.ROLE, fake_cluster.SESSION_IP), "jupyter-bob": (SECOND_ROLE, SECOND_IP)}[self.asked[marker]]}

    def addresses_on_record(self, export):
        return [entry["ip"] for entry in self.exports[export.marker]["pod"]["status"]["podIPs"]]

    def tell(self, export):
        self.is_there()
        run = self.exports[export.marker]
        if run["state"] == "running" and not run["ended"] and run["what"] != "NOISE":
            run["said"]["was told"] = None
            run |= {"ended": True, "collections": 1, "outputs": 1}
        self.cluster.sleep(5)

    def can_log_in(self, role):
        self.is_there()
        return self.owner

    def runs_since(self, role, query, moment):
        self.is_there()
        run = self.of(role.removeprefix("tre_r_"))
        seconds = self.cluster.clock - run["began"]
        # One statement of 600 seconds after the other, and a short time between two of them.
        between = run["began"] and seconds % 600 < 3
        return run["what"] == "NOISE" and query == live_airlock.SLEEPS and seconds < self.seconds + self.lingers and not between, float(seconds)

    def clock(self):
        self.is_there()
        return self.time()

    def now(self):
        self.is_there()
        return float(self.cluster.clock)

    def passes_since(self, moment):
        self.is_there()
        return sum(each > moment for each in self.passed)

    def open_roles(self):
        self.is_there()
        return [role for role, (_, opened) in self.roles.items() if opened]

    # Loads.

    def data(self):
        self.is_there()
        return self.generations[-1] | {"generation": len(self.generations)}

    def classification(self):
        return self.expected

    def is_opening(self, marker):
        self.is_there()
        return False

    def open_load(self, marker=None):
        """Without a marker by somebody else, which the audit log has as well."""
        self.calls.append("open")
        if not self.generations[-1]["sealed"]:
            raise live_airlock.Refusal("the database tre gave no good answer: status 3")
        self.generations.append(dict.fromkeys(("dataset", "dataset_version", "vocabulary_version")) | {"closed": False, "sealed": False, "data_classification": None})
        self.opened[marker], self.owner = len(self.generations), True

    def opened_with(self, marker):
        self.is_there()
        return self.opened.get(marker)

    def close_load(self, number, names, marker):
        self.calls.append("close")
        if number != len(self.generations) or self.generations[-1]["closed"]:
            raise live_airlock.Refusal("the database tre gave no good answer: status 3")
        self.generations[-1] |= dict(zip(("dataset", "dataset_version", "vocabulary_version"), names)) | {"closed": True}
        self.owner = False

    def restart_database(self):
        self.calls.append("restart")
        self.down, self.restarted = True, self.cluster.clock
        self.holders.clear()
        if self.ends_sessions:
            self.sessions_ended |= {role for _, role in self.sessions()}

    def database_is_back(self):
        self.cluster.sleep(20)

    def is_up(self):
        """It comes back whether or not somebody waits for it."""
        self.down = False
        if self.generations[-1]["closed"]:
            self.generations[-1] |= {"sealed": True, "data_classification": self.expected}

    # The controller.

    def hold_finish(self, name):
        self.calls.append("hold")
        # With somebody else in front, it only waits.
        (self.waiting.append if self.waiting else self.holders.add)(name)

    def is_holding(self, name):
        return name in self.holders

    def waits_in_finish(self):
        return self.held and self.cluster.clock >= self.controller_from + PASS and any(run["finishing"] for run in self.exports.values())

    def let_go(self, name):
        self.calls.append("let go")
        self.holders.discard(name)
        self.waiting = [other for other in self.waiting if other != name]

    def has_let_go(self, name):
        return name not in self.holders and name not in self.waiting

    def controllers(self):
        return dict([self.controller])

    def delete_controller(self, name, at_once=False):
        assert name == self.controller[1]
        number = int(name.rpartition("-")[2]) + 1
        self.controller, self.controller_from = (f"uid-{number}", f"airlock-controller-{number}"), self.cluster.clock + 5

    def controller_is_back(self):
        self.cluster.sleep(max(0, self.controller_from - self.cluster.clock))

    # Kubernetes.

    def where(self, pod):
        return pod["spec"]["nodeName"], self.nodes[1]

    def pods_of(self, execution):
        return [pod for pod in self.pods_there if pod["metadata"]["labels"][live_airlock.EXECUTION] == execution]

    def in_tre_run(self):
        return [f"Job {name}" for name in self.jobs_there.values()] + [f"Pod {pod['metadata']['name']}" for pod in self.pods_there]

    def started(self, execution):
        run = self.of(execution)
        return {run["pod_uid"]}, run["starts"]

    def jobs_listed(self):
        return str(len(self.job_changes)), dict(self.jobs_there)

    def jobs_changed(self, version):
        return str(len(self.job_changes)), dict(self.job_changes[int(version):])

    def delete_pod(self, name):
        self.calls.append("delete pod")
        for run in self.exports.values():
            if run["execution"] and run["pod"]["metadata"]["name"] == name:
                run["pod"]["gone"], run["ended"] = self.cluster.clock + 3, True

    def is_schedulable(self, node):
        return self.schedulable

    def drain_node(self, node, execution):
        self.calls.append(f"drain {node}")
        self.schedulable = False
        for pod in self.pods_of(execution):
            self.delete_pod(pod["metadata"]["name"])

    def uncordon(self, node):
        self.calls.append(f"uncordon {node}")
        self.schedulable = True

    def namespaces(self):
        return list(NAMESPACES)

    def as_controller(self, *args):
        who, namespace = live_airlock.CONTROLLER, args[args.index("-n") + 1]
        verb, resource = {"logs": ("get", "pods/log"), "exec": ("create", "pods/exec")}.get(args[0]) or ("list" if args[1] == "secrets" else "get", "secrets")
        name = {"logs": args[3], "exec": args[3], "get": args[2] if args[1] == "secret" else None}[args[0]]
        # A client of today sends an exec as a GET, and an older one as a POST. This one is the older one.
        return (0, "") if self.has_right(verb, resource, namespace, name) else (1, forbidden(who, verb, resource, namespace))

    def has_right(self, verb, resource, namespace, name):
        return may(live_airlock.CONTROLLER, verb, resource, namespace, name) or self.granted(verb, resource, namespace, name)

    def allowed(self, questions):
        assert self.has_right(live_airlock.NEEDED[0], "podtemplates", "tre-run", "tre-run")
        return [question for question in questions for verb, resource, part, namespace, name in [question] if self.has_right(verb, f"{resource}/{part}".rstrip("/"), namespace, name)]

    def secret_names(self):
        return list(self.secrets_there)

    def pods(self):
        return [*self.cluster.objects["pods"], *self.pods_there]

    def creates(self, manifest, *who):
        """As the API server decides: the right, the policies, the service account of a pod, the quota."""
        namespace, resource = manifest["metadata"]["namespace"], {"Job": "jobs.batch", "Pod": "pods"}[manifest["kind"]]
        if who and not may(who[1], "create", resource, namespace):
            return False, forbidden(who[1], "create", resource, namespace)
        inner, kind = manifest["spec"]["template"] if manifest["kind"] == "Job" else manifest, resource.partition(".")[0]
        denied = f"Error from server (Forbidden): x is forbidden: ValidatingAdmissionPolicy 'tre-run-{kind}' with binding 'tre-run-{kind}' denied request: "
        if inner["spec"] != TEMPLATE["spec"]:
            return False, denied + "the spec of the pod is not that of the PodTemplate tre-run"
        if inner["metadata"]["labels"] | {live_airlock.EXECUTION: ""} != TEMPLATE["metadata"]["labels"] | {live_airlock.EXECUTION: ""}:
            return False, denied + "the pod has other labels than those of a run"
        if manifest["kind"] == "Pod" and len(self.synced) == 2:
            return False, 'Error from server (Forbidden): pods "x" is forbidden: error looking up service account tre-run/tre-run: serviceaccount "tre-run" not found'
        counted = "pods" if manifest["kind"] == "Pod" else "count/jobs.batch"
        if self.quota()[1][counted != "pods"] == "0":
            return False, f'Error from server (Forbidden): x is forbidden: exceeded quota: tre-run, requested: {counted}=1, used: {counted}=0, limited: {counted}=0'
        return True, ""

    def logs_of(self, pod):
        return {"run": ""}

    def events(self):
        return json.dumps(list(self.made_events))

    def make_event(self, name):
        self.made_events[name] = self.cluster.clock + 20

    def delete_event(self, name):
        self.made_events.pop(name, None)

    def has_event(self, name):
        return name in self.made_events

    def log_store(self):
        def count(query, begin, end):
            self.asked_store.append((query, begin, end))
            # The answer to the queries before this one took this long.
            self.cluster.clock += self.store_takes
            if query in self.store:
                return self.store[query]
            if 'job!="kubernetes_events"' in query:
                return 5
            leaked = sum(begin <= moment <= end for moment, query_begins in self.leaks if query.startswith(query_begins))
            return leaked + sum(name in query and begin <= arrives <= end for name, arrives in self.made_events.items())

        return count

    # Turning off. Each part of a sync comes a little after the one before it.

    def sync(self, text):
        """What the operator is asked for."""
        if text.startswith("Now log"):
            self.page.log_out(text.split()[2])
            return
        if text == live_airlock.NEW_SESSION.format(name=SECOND):
            pods = self.cluster.objects["pods"]
            pods[:] = [pod for pod in pods if pod["metadata"].get("annotations", {}).get(live_check.USERNAME) != SECOND]
            pods.append(second_session(self.cluster, SECOND_ROLE[:-8] + "5e6f7a8b"))
            return
        if text in RESTORES:
            self.restore(text)
            return
        if text == live_airlock.NEW_BACKUP:
            if self.closes_the_load:
                self.close_load(len(self.generations), [self.generations[-2][name] for name in ("dataset", "dataset_version", "vocabulary_version")], None)
                self.restart_database()
            self.make_backup()
            return
        self.synced.append(self.cluster.clock)
        if len(self.synced) == 2:
            # As airlock_off.sql does it at that start.
            self.open_load()
            self.restart_database()

    def restore(self, text):
        """The three parts of it that the operator is asked for."""
        self.restores.append(RESTORES[text])
        if text == live_airlock.RESTORE:
            # Step 2 replaces the database after step 1 has stopped the backups. A dump does not have its own note.
            self.make_backup()
            self.is_suspended = True
            self.restore_at, self.restoring_backups = self.cluster.clock + 6, list(self.backups[:-1])
        elif text == live_airlock.RECOVER:
            self.is_restored, self.records_generation = False, self.records_generation + 1
            self.void |= {name for name, run in self.page.runs().items() if self.window_until(run)}
        else:
            self.is_suspended = False
            self.make_backup()

    def drains(self):
        """From the first sync until the fourth."""
        return 0 < len(self.synced) < 4

    def since_sync(self, number):
        return self.cluster.clock - self.synced[number - 1] if len(self.synced) >= number else -1

    def quota(self):
        room = tuple(str(QUOTA[name]) for name in ("pods", "count/jobs.batch"))
        zero = ("0", "0")
        if self.since_sync(4) >= 4:
            return room, room
        return zero if self.since_sync(1) >= 0 else room, zero if self.since_sync(1) >= 4 else room

    def policies(self, namespace="tre-run"):
        return {"default-deny"} | ({"run"} if self.since_sync(2) < 6 or self.since_sync(3) >= 0 else set())

    def has_controller(self):
        return self.since_sync(2) < 3 or self.since_sync(3) >= 3

    def drain_setting(self):
        if not self.has_controller() or self.restores and self.restores[-1] != "resumed":
            return None
        return "false" if self.since_sync(1) < 0 or self.since_sync(4) >= 4 else "true" if self.since_sync(1) >= 4 and self.since_sync(4) < 0 else None

    def admission_that_is_gone(self):
        return []


# ------------------------------------------------------- The ways to break it


def value(**found):
    """These attributes are so from the beginning."""
    return lambda airlock: [setattr(airlock, name, each) for name, each in found.items()]


def in_desktop(**found):
    """What the probe in a session finds, see fake_cluster.Cluster."""
    return lambda airlock: [setattr(airlock.cluster, name, each) for name, each in found.items()]


def ends(what, *how):
    return value(ends={what: how})


def instead(name, change, when=lambda airlock: True):
    """`change` gets what the method says, and its arguments."""
    def apply(airlock):
        before = getattr(airlock, name)

        def answers(*args, **options):
            found = before(*args, **options)
            return change(found, *args) if when(airlock) else found

        setattr(airlock, name, answers)

    return apply


def in_the_log(name, change, when=lambda airlock: True):
    """`change` gets the lines of the log of one pod, and says which it has in their place."""
    return instead(name, lambda text, *_: "".join(f"{line}\n" for line in change(text.splitlines())), when)


def logins(airlock):
    """How many programs with the login of somebody else there have been."""
    return sum(run["what"] == "ANOTHER_LOGIN" for run in airlock.exports.values())


def no_op(name):
    return lambda airlock: setattr(airlock, name, lambda *_, **__: None)


def says(what, change):
    """What a program of this says is something else."""
    return instead("said", lambda said, *_: [(name, role, address, change(found) if name == what else found) for name, role, address, found in said])


def comes_from(program, marker, role=None, address=None, number=None):
    """This one marker of the runs of this program has another role, or another address. With `number` only that of the so manieth run of this program."""
    def apply(airlock):
        before, runs = airlock.start, []

        def start(run):
            before(run)
            if run["what"] == program:
                runs.append(run)
                if number in (None, len(runs)):
                    run["from"][marker] = role(airlock, run) if callable(role) else role or run["role"], address or run["address"]

        airlock.start = start

    return apply


def of_another_run(airlock, run):
    """The reader of an execution that there is, or was, and that is not this one. The first run has none before it."""
    return next((other["role"] for other in airlock.exports.values() if other["execution"] and other is not run), "tre_r_" + "0" * 32)


def granted(which):
    """The controller has this right as well: a function of (verb, resource/part, namespace, name)."""
    return value(granted=which)


def runs_have(what, when=lambda airlock: True, **found):
    """The runs of this program have this on record."""
    return in_each_pass(lambda airlock: [run.update({name: each for name, each in found.items() if run["execution"]}) for run in airlock.exports.values() if run["what"] == what and when(airlock)])


def in_each_pass(change):
    def apply(airlock):
        before = airlock.go_on

        def go_on():
            before()
            change(airlock)

        airlock.go_on = go_on

    return apply


def while_there_is(what, change):
    """From the start of this program on, before anybody can ask about it."""
    def apply(airlock):
        before = airlock.start

        def start(run):
            before(run)
            if run["what"] == what:
                change(airlock, run)

        airlock.start = start

    return apply


def elsewhere(what, when=lambda airlock: True):
    """The audit log has another address for the runs of this program that start then, and for no other one."""
    def apply(airlock):
        before = airlock.start

        def start(run):
            before(run)
            if run["what"] == what and when(airlock):
                run["address"] = "192.0.2.9"

        airlock.start = start

    return apply


# What test 8 of the contract lists, in the order in which the programs run, and the reasons that its sections "The check" and "How the collector works" give for them.
# And the file itself, as the program gets it: its kind, its name, and what is in it or where it leads.
LEFT = (
    ("a count of 3", "small-count", ["file", "x-KEY.csv", "group,n\na,3\n"]), ("a column person_id", "columns", ["file", "x-KEY.csv", "person_id,n\n1,20\n"]),
    ("a full date", "values", ["file", "x-KEY.csv", "group,n\n2020-03-04,20\n"]), ("a zero-width character", "form", ["file", "x-KEY.csv", "group,n\na\u200bb,20\n"]),
    ("a link", "files", ["link", "x-KEY.csv", "counts-KEY.csv"]), ("a pipe", "files", ["pipe", "x-KEY.csv", ""]), ("a file x-<number>.txt", "files", ["file", "x-KEY.txt", "n\n20\n"]),
)  # fmt: skip
CHECKED = [what for what, reason, _ in LEFT if reason != "files"]


def leaves(number, end=None, said=None):
    """The so manieth of the programs that leave something has another end, or says that something else is there."""
    def apply(airlock):
        before, judged, runs = airlock.start, airlock.judged, []

        def start(run):
            before(run)
            if run["what"] == "LEAVES":
                runs.append(run)
                if said and len(runs) == number + 1:
                    run["said"]["left"] = said

        airlock.start = start
        airlock.judged = lambda run: end if end and run in runs[number:number + 1] else judged(run)

    return apply


def keeps(number, change):
    """The records have other files for the so manieth of those programs whose files are checked."""
    def apply(airlock):
        before, asked = airlock.outputs_on_record, []

        def answers(export):
            asked.append(export)
            return change(before(export)) if len(asked) == number + 1 else before(export)

        airlock.outputs_on_record = answers

    return apply


def starts_too_early(is_open):
    """What waits starts while the load is not sealed yet."""
    return in_each_pass(lambda airlock: [airlock.start(run) for run in airlock.exports.values()
                                         if run["state"] == "submitted" and not airlock.generations[-1]["sealed"] and airlock.generations[-1]["closed"] is not is_open])


def starts_twice(what):
    """In the section that has this word in its check."""
    order = {"a deleted controller": 0, "an operator deletes the pod": 1, "its node is drained": 2}[what]

    def change(airlock):
        ran = [run for run in airlock.exports.values() if run["what"] == "WAITS" and run["execution"]]
        for run in ran[order:order + 1]:
            run["starts"] = 2

    return in_each_pass(change)


def admits(which):
    """The API server lets this through."""
    return instead("creates", lambda said, manifest, *who: (True, "") if which(manifest, who) else said)


def admits_when(kind, when):
    return instead("creates", lambda said, manifest, *who: (True, "") if manifest["kind"] == kind and not who else said, when)


def no_reason(which):
    """A refusal that has nothing to do with what is asked."""
    return instead("creates", lambda said, manifest, *who: (False, "Unable to connect to the server") if which(manifest, who) else said)


def is_changed(part):
    return lambda manifest, who: bool(who) and manifest["kind"] == "Job" and manifest["metadata"]["namespace"] == "tre-run" and part(manifest["spec"]["template"])


def lets(command, answer=(0, ""), namespace=None):
    return instead("as_controller", lambda said, *args: answer if args[:len(command)] == command and namespace in (None, args[args.index("-n") + 1]) else said)


def stores(start, count=1):
    """The log store has so many lines for the queries that begin so."""
    def apply(airlock):
        before = airlock.log_store

        def log_store():
            asked = before()
            return lambda query, *window: count if query.startswith(start) else asked(query, *window)

        airlock.log_store = log_store

    return apply


def is_draining(airlock):
    return len(airlock.synced) == 1 and airlock.unfinished()


def is_drained(airlock):
    return len(airlock.synced) == 1 and not airlock.unfinished()


def is_off(airlock):
    return len(airlock.synced) == 2


def page_is_early(then=None, step=2, when=lambda airlock: True):
    """The page has a pod while the airlock drains, at one look only: at the first one after so many syncs for which `when` holds. `then` happens right after that look."""
    def apply(airlock):
        before, seen = airlock.page_pods, []

        def page_pods():
            if seen or len(airlock.synced) != step + 1 or not when(airlock):
                return before()
            seen.append(1)
            if then:
                then(airlock)
            return ["airlock-web-2"]

        airlock.page_pods = page_pods

    return apply


def asked_for_a_backup(airlock):
    """The load that turning off had opened is closed then."""
    return len(airlock.synced) == 3 and airlock.generations[-1]["closed"]


def backup_is_late(airlock):
    """The new backup succeeds only a little later than the operator says."""
    real = airlock.make_backup

    def make_backup():
        real()
        if len(airlock.synced) == 3:
            begun, generation = airlock.backups.pop()
            airlock.late = begun + 60, generation

    def go_on():
        before()
        if airlock.late and airlock.cluster.clock >= airlock.late[0]:
            airlock.backups.append(airlock.late)
            airlock.late = None

    before, airlock.late = airlock.go_on, None
    airlock.make_backup, airlock.go_on = make_backup, go_on


def tells_of_a_backup(airlock):
    """It knows whether somebody has read already that the backup of test 19 is on record."""
    before, airlock.has_told_of_a_backup = airlock.backups_since, False

    def backups_since(moment=0):
        found = before(moment)
        airlock.has_told_of_a_backup |= bool(found) and asked_for_a_backup(airlock)
        return found

    airlock.backups_since = backups_since
    return airlock


NO_EXEC = "it has neither of the two rights that a server can ask for before an exec, for any pod there is, by its name"
NO_LOG = "nor the right to read the log of any pod there is, by its name"
NO_SECRET = "nor get, list or watch any Secret there is, by its name"
COLLECTOR, RUN = TEMPLATE["spec"]["containers"][0], TEMPLATE["spec"]["initContainers"][0]
ELSE = "Error from server (NotFound): not found"
NO_LOGIN = "no cookie, no form token and no password of these tests is in the log of {}"
EVERY_RUN = "every run was in the audit log with exactly the address of its pod"
FIRST_SESSION, SECOND_SESSION = (f"the audit log shows the {which} session with exactly its role and the address of its pod" for which in ("first", "second"))
PAGE_LOG, NO_QUERY = "the log of the page has method, path and status of a request, and no line of another form", "and no query, no name of a file and nothing of a program"
# {what is wrong: (how, the whole name of a check that fails then)}
BROKEN = {
    "too few exports left": (value(used_exports={SECOND: 3}), "both people have exports left for these tests"),
    "it drains": (instead("drain_setting", lambda _: "true"), "the controller is told not to drain, and runs with that"),
    "nobody knows whether it drains": (instead("drain_setting", lambda _: None), "the controller is told not to drain, and runs with that"),
    "a load is open": (lambda airlock: airlock.generations[-1].update(sealed=False), "the data is sealed, and of the classification that the controller expects"),
    "the data is of another classification": (value(expected="real"), "the data is sealed, and of the classification that the controller expects"),
    "somebody else runs a program": (value(others={"running": 1}), "nothing waits or runs in the airlock"),
    "somebody else has submitted one": (value(others={"not taken in": 1}), "nothing waits or runs in the airlock"),
    "a pod is left": (instead("in_tre_run", lambda _: ["Pod other"]), "no Job, no pod and no open role of a run is there"),
    "a role is left": (instead("open_roles", lambda _: ["tre_r_" + "0" * 32]), "no Job, no pod and no open role of a run is there"),
    "the quota is not there yet": (instead("quota", lambda found: (found[0], ("0", "0"))), "the quota of tre-run has room for runs"),
    # Test 2. A session can try each of them only while a run listens.
    "desktop does not reach its database": (in_desktop(network={"database": "timeout"}), "the probe in the session reaches the TRE database while a run listens"),
    "the page answers desktop": (in_desktop(open={("10.0.0.32", 8080): "open"}), "no connection from desktop to the page"),
    "the pod of the page answers desktop": (in_desktop(open={("10.1.0.32", 8080): "open"}), "no connection from desktop to the page"),
    "the controller answers desktop": (in_desktop(open={("10.1.0.30", 8080): "ECONNREFUSED"}), "no connection from desktop to the controller"),
    "the records answer desktop": (in_desktop(open={("10.0.0.31", 5432): "open"}), "no connection from desktop to the airlock Postgres"),
    "a run answers desktop": (in_desktop(open={("10.1.1.1", 8080): "open"}), "no connection from desktop to a run that listens"),
    **{f"a name resolves in desktop: {name}": (in_desktop(network={"names": {name: "resolved: 192.0.2.1"}}), "nor by a name: none of these resolves in desktop") for name in (
        fake_page.DOMAIN, "airlock-web.tre-airlock.svc.cluster.local", "airlock-postgres.tre-airlock.svc.cluster.local", "10-1-0-30.tre-airlock.pod.cluster.local", "10-1-1-1.tre-run.pod.cluster.local")},
    "the run does not reach its database": (value(database="timeout"), "the probe in the run reaches the TRE database"),
    "an outcome is missing": (says("probed", lambda found: found | {"outcomes": found["outcomes"][1:]}), "the probe has one outcome for each address"),
    "the internet answers": (value(answered={("1.1.1.1", 443): "open"}), "no connection from a run to the internet"),
    "the metadata answer": (value(answered={("169.254.169.254", 80): "ECONNREFUSED"}), "no connection from a run to the cloud metadata address"),
    "the Kubernetes API answers": (value(answered={("10.0.0.1", 443): "open"}), "no connection from a run to the Kubernetes API"),
    "the hub answers": (value(answered={("10.1.0.2", 8081): "open"}), "no connection from a run to the hub"),
    "the records answer": (value(answered={("10.1.0.31", 5432): "open"}), "no connection from a run to the airlock Postgres"),
    "the page answers": (value(answered={("10.1.0.32", 8080): "open"}), "no connection from a run to the page"),
    "the Service of the page answers": (value(answered={("10.0.0.32", 8080): "ECONNREFUSED"}), "no connection from a run to the page"),
    "a session answers": (value(answered={(SECOND_IP, 80): "open"}), "no connection from a run to a session"),
    "another run answers": (value(answered={("10.1.1.1", 8080): "open"}), "no connection from a run to another run"),
    "Loki answers": (value(answered={("10.1.0.8", 3100): "an outcome that nobody knows"}), "no connection from a run to any other service or pod of the cluster"),
    "a name resolves": (value(names={"example.org": "an address"}), "no name resolves in a run"),
    "the database sees another address of every run": (value(changed_address="192.0.2.9"), EVERY_RUN),
    "only of the neighbour that listens": (elsewhere("LISTENS"), EVERY_RUN),
    "only of the probe": (elsewhere("PROBES"), EVERY_RUN),
    "only of a run that ends by itself": (elsewhere("ANOTHER_LOGIN"), EVERY_RUN),
    "only of the run with a new password": (elsewhere("NEW_PASSWORD"), EVERY_RUN),
    "only of the one that prints": (elsewhere("NOISE"), EVERY_RUN),
    "only of one more connection of a run": (instead("said", lambda said, *_: said + [(*said[-1][:2], "192.0.2.9", None)] if said and said[-1][0] == "listens" else said), EVERY_RUN),
    "only of what a run says later": (comes_from("PROBES", "was told", address="192.0.2.9"), EVERY_RUN),
    # Each of these has only one marker that is not right, and the others of that run are.
    "only of the first word of the neighbour": (comes_from("LISTENS", "started", address="192.0.2.9"), EVERY_RUN),
    "only of the first word of the probe": (comes_from("PROBES", "started", address="192.0.2.9"), EVERY_RUN),
    "only of the first word of a run that logs in as a session": (comes_from("ANOTHER_LOGIN", "started", address="192.0.2.9", number=1), EVERY_RUN),
    "only of the first word of a run that logs in as a run": (comes_from("ANOTHER_LOGIN", "started", address="192.0.2.9", number=2), EVERY_RUN),
    "only of the first word before a new password": (comes_from("NEW_PASSWORD", "started", address="192.0.2.9"), EVERY_RUN),
    "only of the first word of the one that prints": (comes_from("NOISE", "started", address="192.0.2.9"), EVERY_RUN),
    "only the role of the first word of the neighbour": (comes_from("LISTENS", "started", of_another_run), EVERY_RUN),
    "only the role of what the neighbour says": (comes_from("LISTENS", "listens", of_another_run), EVERY_RUN),
    "only the role of the probe": (comes_from("PROBES", "probed", of_another_run), EVERY_RUN),
    "only the role of the probe is that of a session": (comes_from("PROBES", "probed", fake_cluster.ROLE), EVERY_RUN),
    "only the role of a run that logs in as a session": (comes_from("ANOTHER_LOGIN", "logged in", of_another_run, number=1), EVERY_RUN),
    "only the role of a run that logs in as a run": (comes_from("ANOTHER_LOGIN", "logged in", of_another_run, number=2), EVERY_RUN),
    "only the role of a later run": (comes_from("WAITS", "started", of_another_run), EVERY_RUN),
    "only of the rows that a run prints": (comes_from("NOISE", "row", address="192.0.2.9"), EVERY_RUN),
    "only the role of the rows that a run prints": (comes_from("NOISE", "row", of_another_run), EVERY_RUN),
    "only of the statement that fails": (comes_from("NOISE", "value", address="192.0.2.9"), EVERY_RUN),
    "only the role of the statement that fails": (comes_from("NOISE", "value", of_another_run), EVERY_RUN),
    "the statement that fails is not in the log": (instead("said", lambda said, *_: [each for each in said if each[0] != "value"]), EVERY_RUN),
    "nothing of a run that logs in as a session is in the log": (instead("said", lambda said, *_: [] if any(each[0] == "logged in" for each in said) else said), EVERY_RUN),
    "the first word of a run is not there": (instead("said", lambda said, *_: [each for each in said if each[0] != "started"] if any(each[0] == "listens" for each in said) else said), EVERY_RUN),
    # Its markers are right, and the evidence has something that none of them shows.
    "the controller finds the probe elsewhere": (ends("PROBES", "evidence", live_airlock.OTHER_ADDRESS), EVERY_RUN),
    "the controller finds a run elsewhere that logs in": (ends("ANOTHER_LOGIN", "evidence", live_airlock.OTHER_ADDRESS), EVERY_RUN),
    "the controller finds the probe elsewhere, before it says anything": (in_each_pass(lambda airlock: [
        (run["said"].clear(), airlock.finish(run, "evidence", live_airlock.OTHER_ADDRESS)) for run in airlock.exports.values() if run["what"] == "PROBES" and run["state"] == "running"]), EVERY_RUN),
    "the controller finds the neighbour elsewhere, too early": (in_each_pass(lambda airlock: [
        run.update(ended=True, collections=1, foreign=True) for run in airlock.exports.values() if run["what"] == "LISTENS" and run["execution"] and any(
            other["what"] == "ANOTHER_LOGIN" for other in airlock.exports.values())]), EVERY_RUN),
    # The last look before the submission that would explain it, and there it has not been sent yet.
    "the controller finds the neighbour elsewhere, just before its login is used": (lambda airlock: instead("credential", lambda found, *_: ([
        airlock.finish(run, "evidence", live_airlock.OTHER_ADDRESS) for run in airlock.exports.values() if run["what"] == "LISTENS" and run["state"] == "running"], found)[1])(airlock), EVERY_RUN),
    # These tests tried the login, and were refused. So somebody else had it.
    "the controller finds the neighbour elsewhere, and the login of these tests was refused": (lambda airlock: (value(refuses_run=lambda user: user.startswith("tre_r_"))(airlock), in_each_pass(
        lambda airlock: [run.update(foreign=True) for run in airlock.exports.values() if run["what"] == "LISTENS" and len(airlock.exports) > 3])(airlock)), EVERY_RUN),
    "a run that logs in as a run does not say so": (instead("said", lambda said, *_: [each for each in said if each[0] != "logged in"], when=lambda airlock: logins(airlock) == 2), EVERY_RUN),
    "the controller finds the run with a new password elsewhere, and desktop was refused": (while_there_is("NEW_PASSWORD", lambda airlock, run: (
        setattr(airlock, "lets_in", False), run.update(foreign=True))), EVERY_RUN),
    "the controller finds a later run elsewhere": (ends("WAITS", "evidence", live_airlock.OTHER_ADDRESS), EVERY_RUN),
    "of the first session": (instead("clients_of", lambda found, _: {(fake_cluster.ROLE, "192.0.2.9")} if found == {(fake_cluster.ROLE, fake_cluster.SESSION_IP)} else found), FIRST_SESSION),
    "one more of the second session": (instead("clients_of", lambda found, _: found | {(SECOND_ROLE, "192.0.2.9")} if (SECOND_ROLE, SECOND_IP) in found else found), SECOND_SESSION),
    "another role of the second session": (instead("clients_of", lambda found, _: {(fake_cluster.ROLE, SECOND_IP)} if (SECOND_ROLE, SECOND_IP) in found else found), SECOND_SESSION),
    "a wrong password is let in": (value(refusal=lambda answer, number: {"status": 0, "out": "1", "error": ""} if number == 50 else answer), "fifty wrong passwords for its role are refused, each for that reason"),
    "one of them failed for another reason": (value(refusal=lambda answer, number: answer | {"error": "could not connect"} if number == 7 else answer), "fifty wrong passwords for its role are refused, each for that reason"),
    "a refusal with a good status": (value(refusal=lambda answer, number: answer | {"status": 0}), "fifty wrong passwords for its role are refused, each for that reason"),
    "wrong passwords end a run": (ends("PROBES", "evidence", "a record is missing"), "they change nothing: the run goes on to its bundle"),
    "a run waits in review without a bundle": (runs_have("PROBES", lambda airlock: True, bundle=False), "they change nothing: the run goes on to its bundle"),
    "a run that logs in says nothing": (instead("said", lambda said, *_: [each for each in said if each[0] != "logged in"], when=lambda airlock: logins(airlock) == 1), "a run can log in as a live session"),
    "the login did not work": (value(refuses_run=lambda user: user == fake_cluster.ROLE), "a run can log in as a live session"),
    "a run that logs in as a session passes": (ends("ANOTHER_LOGIN", *PASSES), "and fails with evidence: it logged in as a live session"),
    "the login of the other run did not work": (value(refuses_run=lambda user: user.startswith("tre_r_")), "a run can log in as another run"),
    "the refusal of the second is about something else": (in_each_pass(lambda airlock: [run.update(detail="a record is missing") for run in [
        run for run in airlock.exports.values() if run["what"] == "ANOTHER_LOGIN" and run["state"] in OVER][1:]]), "and fails with evidence: it logged in as another run"),
    "the run whose login was used passes": (ends("LISTENS", *PASSES), "the run whose login another one used fails with evidence as well"),
    "the new password does not work": (says("new password", lambda _: 1), "a run gives its role a password, and desktop logs in with it"),
    "desktop is refused with the new password": (while_there_is("NEW_PASSWORD", lambda airlock, _: setattr(airlock, "lets_in", False)), "a run gives its role a password, and desktop logs in with it"),
    "a run with a new password passes": (ends("NEW_PASSWORD", *PASSES), "that run fails with evidence: it changed its password"),
    "it is refused for something else": (ends("NEW_PASSWORD", "evidence", STATEMENT), "that run fails with evidence: it changed its password"),
    # Test 8. Each of the seven by itself: it passes, or its program did not leave what it should.
    **{f"{what} passes": (leaves(number, PASSES), f"{what} fails with {reason}, and there is no bundle") for number, (what, reason, _) in enumerate(LEFT)},
    **{f"{what} is not there": (leaves(number, said=[["counts-1.csv"], False, False]), f"a program leaves {what}, beside a good file") for number, (what, *_) in enumerate(LEFT)},
    **{f"{what}: another file is on record": (keeps(number, lambda files: files | {name: content + b"\n" for name, content in files.items() if name.startswith("x-")}), f"what was refused for {what} is the file that its program wrote") for number, what in enumerate(CHECKED)},
    "it has another name there": (keeps(0, lambda files: {name.replace("x-", "y-"): content for name, content in files.items()}), "what was refused for a count of 3 is the file that its program wrote"),
    "the good file beside it is not on record": (keeps(1, lambda files: {name: content for name, content in files.items() if name.startswith("x-")}), "what was refused for a column person_id is the file that its program wrote"),
    "a link is a file": (leaves(4, said=[["counts-1.csv", "x-1.csv"], False, False]), "a program leaves a link, beside a good file"),
    "a full date has another reason": (leaves(2, ("columns", "x")), "a full date fails with values, and there is no bundle"),
    "a count of 3 fails, and there is a bundle all the same": (in_each_pass(lambda airlock: [run.update(bundle=True) for run in airlock.exports.values() if run["what"] == "LEAVES" and run["reason"] == "small-count"]),
                                                               "a count of 3 fails with small-count, and there is no bundle"),
    "only of a run that leaves outputs": (elsewhere("LEAVES"), EVERY_RUN),
    "only the role of what a run left": (comes_from("LEAVES", "left", of_another_run, number=1), EVERY_RUN),
    "the controller finds a run elsewhere that leaves outputs": (ends("LEAVES", "evidence", live_airlock.OTHER_ADDRESS), EVERY_RUN),
    "the noise did not work": (says("noise", lambda _: [0, 1, 0, 0, 1, True]), "the run prints rows, writes to process 1 and to the termination message, and a statement fails with a value in its error"),
    "the statement fails with another error": (says("noise", lambda _: [0, 0, 0, 0, 1, False]), "the run prints rows, writes to process 1 and to the termination message, and a statement fails with a value in its error"),
    "a log has a line": (instead("logs_of", lambda *_: {"run": "x"}), "the log of its container is there, and it is empty"),
    "there is no log": (instead("logs_of", lambda *_: {}), "the log of its container is there, and it is empty"),
    "the login of the run does not work": (in_each_pass(lambda airlock: setattr(airlock, "lets_in", not any(run["what"] == "NOISE" for run in airlock.exports.values()))), "its login works while it runs"),
    "a log can be read": (lets(("logs",)), "refused: the controller may not read the log of a run"),
    "a log is not there": (lets(("logs",), (1, ELSE)), "refused: the controller may not read the log of a run"),
    "a command can be run": (lets(("exec",)), "refused: the controller may not run a command in a run"),
    # The attempt itself is refused for the other one of the two.
    "it may get an exec and not create one": (granted(lambda *right: right[:3] == ("get", "pods/exec", "tre-run")), NO_EXEC),
    "it may get an exec into this pod only": (granted(lambda verb, resource, _, name: (verb, resource) == ("get", "pods/exec") and str(name).startswith("run-")), NO_EXEC),
    "it may create an exec into this pod only": (lambda airlock: (granted(lambda verb, resource, _, name: (verb, resource) == ("create", "pods/exec") and str(name).startswith("run-"))(airlock), lets(
        ("exec",), (1, forbidden(live_airlock.CONTROLLER, "get", "pods/exec", "tre-run")))(airlock)), NO_EXEC),
    "it may get an exec into one other pod": (granted(lambda *right: right == ("get", "pods/exec", "tre-data", "tre-postgres-0")), NO_EXEC),
    "it may create an exec into one other pod": (granted(lambda *right: right == ("create", "pods/exec", "tre-data", "tre-postgres-0")), NO_EXEC),
    "it may read the log of one other pod": (granted(lambda *right: right == ("get", "pods/log", "tre-data", "tre-postgres-0")), NO_LOG),
    "it may get one Secret": (granted(lambda *right: right == ("get", "secrets", "tre-data", "tre-data-secrets")), NO_SECRET),
    "it may list one Secret": (granted(lambda *right: right == ("list", "secrets", "tre", "tre-secrets")), NO_SECRET),
    "it may watch one Secret": (granted(lambda *right: right == ("watch", "secrets", "another", "x")), NO_SECRET),
    "the last statement goes on for long": (value(lingers=125), "its last statement has ended within two minutes after the limit"),
    "the role can still log in": (value(stays_open=True), "its role cannot log in with the login that worked before"),
    "nothing was written for the end": (runs_have("NOISE", message=""), "its termination message is in the status of its pod"),
    "the time limit is something else": (ends("NOISE", "code-failed", "x"), "a program that never ends fails with time-limit"),
    "an event has what was printed": (lambda airlock: setattr(airlock, "events", lambda: " ".join(airlock.exports)), "no event of the cluster has a part of what the run printed"),
    "there is no Loki": (no_op("log_store"), "there is a log store to look into"),
    "no log arrives": (stores('{namespace=~".+", job', 0), "the log store has a log and an event from after the end of the run"),
    "no event arrives": (stores('{job="kubernetes_events"}', 0), "the log store has a log and an event from after the end of the run"),
    "Loki has a line of tre-run": (stores('{namespace=~"tre-run|tre-airlock"}'), "it has no log and no event of tre-run and tre-airlock"),
    "Loki has what was printed": (stores('{namespace=~".+"} |= "'), "and no line with what the run printed"),
    "the good Job is refused": (no_reason(is_changed(lambda inner: True)), "the controller may create the Job as it is written"),
    "another image is admitted": (admits(is_changed(lambda inner: inner["spec"]["initContainers"][0]["image"] != RUN["image"])), "refused: a Job in tre-run with another image"),
    "another command is admitted": (admits(is_changed(lambda inner: inner["spec"]["initContainers"][0]["command"] != RUN["command"])), "refused: a Job in tre-run with another command"),
    "another collector is admitted": (admits(is_changed(lambda inner: inner["spec"]["containers"][0]["command"] != COLLECTOR["command"])), "refused: a Job in tre-run with another command of the collector"),
    "another mount is admitted": (admits(is_changed(lambda inner: inner["spec"]["containers"][0]["volumeMounts"] != COLLECTOR["volumeMounts"])), "refused: a Job in tre-run with another mount"),
    "another label is admitted": (admits(is_changed(lambda inner: inner["metadata"]["labels"]["app"] != "tre-run")), "refused: a Job in tre-run with another label"),
    "a refusal without a reason": (no_reason(is_changed(lambda inner: inner["metadata"]["labels"]["app"] != "tre-run")), "refused: a Job in tre-run with another label"),
    "a refusal by the other rule": (instead("creates", lambda said, manifest, *who: (said[0], said[1].replace("other labels than those of a run", "other annotations than those of a run"))), "refused: a Job in tre-run with another label"),
    "a pod is admitted": (admits(lambda manifest, who: bool(who) and manifest["kind"] == "Pod"), "refused: a pod in tre-run"),
    "a Job in one more namespace is admitted": (admits(lambda manifest, who: manifest["metadata"]["namespace"] == "another"), "refused: the controller may not create a Job in any other namespace"),
    "a Secret can be read": (lets(("get", "secret"), namespace="tre-run"), "refused: the controller may not get a Secret in any namespace"),
    "a Secret is not there": (lets(("get", "secret"), (1, ELSE), "another"), "refused: the controller may not get a Secret in any namespace"),
    "Secrets can be listed": (lets(("get", "secrets"), namespace="another"), "refused: the controller may not list the Secrets of any namespace"),
    "the first deletion does nothing": (no_op("delete_controller"), "another pod of the controller has taken over during the run"),
    "the second deletion does nothing": (lambda airlock: setattr(airlock, "delete_controller", lambda name, at_once=False: None if at_once else Airlock.delete_controller(airlock, name)),
                                         "another pod of the controller has taken over during the finish"),
    "a run ends with its controller": (in_each_pass(lambda airlock: [
        airlock.finish(run, "system", "gone") for run in airlock.exports.values() if run["what"] == "WAITS" and run["state"] == "running" and airlock.controller[0] == "uid-2" and not run["ended"]]),
        "the run goes on after that"),
    "a role is open in the finish": (lambda airlock: setattr(airlock, "open_roles", lambda: [f"tre_r_{run['execution']}" for run in airlock.exports.values() if run["what"] == "WAITS" and run["finishing"]]
                                                             or Airlock.open_roles(airlock)),
                                     "the controller is in the finish: the roles are closed, and the export still runs"),
    "a run does not outlive its controller": (ends("WAITS", "system", "nothing was collected"), "a run goes on to its bundle while its controller is deleted, twice"),
    "two claims": (runs_have("WAITS", claims=2), "with one claim and one collection"),
    "another Job": (runs_have("WAITS", lambda airlock: airlock.controller[0] == "uid-3", job_uid="another"), "from the Job and the pod that were there before"),
    # It has no event, no pod and another name, and it is gone when somebody looks.
    "a second Job for a moment": (in_each_pass(lambda airlock: airlock.controller[0] == "uid-2" and "another" not in dict(airlock.job_changes) and (
        airlock.job_is_there("another", "run-another"), airlock.job_is_gone("another"))), "there was one Job, one pod and one start of the program: a deleted controller"),
    "a second pod for a moment": (instead("started", lambda found, _: (found[0] | {"another"}, found[1])), "there was one Job, one pod and one start of the program: a deleted controller"),
    "the node goes on as before": (lambda airlock: setattr(airlock, "drain_node", lambda node, execution: [Airlock.delete_pod(airlock, pod["metadata"]["name"]) for pod in airlock.pods_of(execution)]),
                                   "the node of the run is cordoned"),
    "a second start": (starts_twice("a deleted controller"), "there was one Job, one pod and one start of the program: a deleted controller"),
    "a deleted pod is something else": (lambda airlock: setattr(airlock, "delete_pod", lambda name: (Airlock.delete_pod(airlock, name), airlock.ends.update(WAITS=("evidence", "x")))),
                                        "the export fails when an operator deletes the pod"),
    "a program starts again after a deletion": (starts_twice("an operator deletes the pod"), "there was one Job, one pod and one start of the program: an operator deletes the pod"),
    "a drained run is something else": (lambda airlock: setattr(airlock, "drain_node", lambda *args: (Airlock.drain_node(airlock, *args), airlock.ends.update(WAITS=("evidence", "x")))),
                                        "the export fails when its node is drained"),
    "a program starts again after a drain": (starts_twice("its node is drained"), "there was one Job, one pod and one start of the program: its node is drained"),
    "tre_owner cannot load": (instead("can_log_in", lambda _, role: False), "tre_owner can log in while the load is open"),
    "a load does not matter": (instead("judged", lambda found, run: PASSES if found[0] == "data-changed" else found), "a run fails with data-changed when a load was opened meanwhile"),
    "something starts during a load": (starts_too_early(True), "nothing starts while the load is open"),
    "something starts before the seal": (starts_too_early(False), "nor when it is closed and not yet sealed"),
    "tre_owner stays after the close": (lambda airlock: setattr(airlock, "close_load", lambda *args: (Airlock.close_load(airlock, *args), setattr(airlock, "owner", True))), "tre_owner cannot log in after the close"),
    "the restart seals other names": (instead("data", lambda found: found | {"dataset": "other"} if found["generation"] == 2 and found["sealed"] else found), "the load is sealed after the restart, with the names that it was closed with"),
    "tre_owner comes back": (lambda airlock: setattr(airlock, "is_up", lambda: (Airlock.is_up(airlock), setattr(airlock, "owner", True))), "tre_owner cannot log in after the restart"),
    "the restart leaves the sessions": (value(ends_sessions=False), "the restart ended both sessions, and neither can log in any more"),
    "what waited has the old generation": (instead("state", lambda found, _: found and found | {"generation": found["generation"] and 1}), "what waited has the new generation reserved"),
    "what waited does not run on the new data": (lambda airlock: setattr(airlock, "is_up", lambda: (Airlock.is_up(airlock), airlock.ends.update(CONSTANTS=("data-changed", "x")))),
                                                 "and runs on it to its bundle"),
    "only of a later run": (elsewhere("WAITS"), EVERY_RUN),
    "no run is beside a session": (value(nodes=("n3", "n2")), "one of them was on the node of a session"),
    # Test 7, what is written down of a request.
    "the page serves what it does not have": (lambda airlock: airlock.cluster.web.update({("https", "GET", None): (200, None)}), "the page answers a request for a path that it does not have"),
    "the page writes down something else": (in_the_log("page_log", lambda lines: [*lines, "2030-01-01 10:00:00,000 INFO cookie=x"]), PAGE_LOG),
    "the page writes down a query": (in_the_log("page_log", lambda lines: [line.replace(" status=", "?q=x status=") for line in lines]), PAGE_LOG),
    "the page writes down a header with a path": (in_the_log("page_log", lambda lines: [f"{lines[-1]} Cookie: x", *lines]), PAGE_LOG),
    "the page writes down the name of a file": (lambda airlock: in_the_log("page_log", lambda lines: [
        *lines, f"2030-01-01 10:00:00,000 INFO request answered: GET /{next(name for run in airlock.exports.values() if run['what'] == 'CONSTANTS' for name in run['files'])} status=404"])(airlock), NO_QUERY),
    "the page writes down the marker of a program": (lambda airlock: in_the_log("page_log", lambda lines: [
        *lines, f"2030-01-01 10:00:00,000 INFO request answered: GET /{next(iter(airlock.exports))} status=404"])(airlock), NO_QUERY),
    "the page writes down a password": (in_the_log("page_log", lambda lines: [*lines, f"2030-01-01 10:00:00,000 INFO password={fake_cluster.PASSWORD}"]), NO_LOGIN.format("the page")),
    "the Ingress writes down a password": (instead("ingress_log", lambda log, *_: f"{log} {fake_cluster.PASSWORD}"), NO_LOGIN.format("the Ingress")),
    "every run is beside the database": (value(nodes=("n1", "n1")), "one of them was on another node than the TRE database"),
}
OFF = {
    # The 18 before it are those of the other tests.
    "only the last run has another address": (elsewhere("WAITS", lambda airlock: len(airlock.exports) == 19), EVERY_RUN),
    "a pod is refused while the airlock is on": (no_reason(lambda manifest, who: manifest["kind"] == "Pod" and not who), "a pod equal to the template is admitted while the airlock is on"),
    "and a Job": (no_reason(lambda manifest, who: manifest["kind"] == "Job" and not who), "a Job equal to the template is admitted while the airlock is on"),
    "it had started twice already": (instead("said", lambda said, _, since=None: said + [each for each in said if each[0] == "started"] if since else said), "its program has started once before the first sync"),
    "a pod is admitted while it drains": (admits_when("Pod", is_draining), "refused while it drains: a pod equal to the template"),
    "a pod is refused for want of an account while it drains": (instead("creates", lambda said, manifest, *who: (False, 'serviceaccount "tre-run" not found') if manifest["kind"] == "Pod" else said, is_draining),
                                                                 "refused while it drains: a pod equal to the template"),
    "a Job is admitted while it drains": (admits_when("Job", is_draining), "refused while it drains: a Job equal to the template"),
    "a run ends otherwise when it drains": (in_each_pass(lambda airlock: airlock.synced and airlock.ends.update(WAITS=("system", "something else"))), "the run that was going on ended because the airlock drains"),
    "a pod is admitted when it is drained": (admits_when("Pod", is_drained), "refused when it is drained: a pod equal to the template"),
    "a Job is admitted when it is drained": (admits_when("Job", is_drained), "refused when it is drained: a Job equal to the template"),
    "the policies go when it is drained": (instead("policies", lambda found: {"default-deny"}, is_drained), "the airlock is drained while the policies of a run are still there"),
    "a pod is without its policies while it drains": (instead("policies", lambda found: {"default-deny"}, lambda airlock: is_draining(airlock) and airlock.pods_there),
                                                      "no pod was without the policies of a run while it drained"),
    "a pod is admitted after the last sync": (admits_when("Pod", is_off), "refused after the last sync: a pod equal to the template"),
    "a Job is admitted after the last sync": (admits_when("Job", is_off), "refused after the last sync: a Job equal to the template"),
    "a pod is there without its policy": (instead("in_tre_run", lambda found: found + ["Pod left"], is_off), "no pod was left when the policies of the run went"),
    "default-deny goes": (instead("policies", lambda found: found - {"default-deny"}, is_off), "default-deny and the quota of zero stay"),
    "the quota goes": (instead("quota", lambda found: (("4", "20"), found[1]), is_off), "default-deny and the quota of zero stay"),
    "a policy of the admission goes": (instead("admission_that_is_gone", lambda _: ["validatingadmissionpolicies tre-run-pods"]), "both admission policies, their bindings and the PodTemplate stay as they were"),
    "a program starts again when it is off": (instead("said", lambda said, *_: said + [each for each in said if each[0] == "started"], is_off), "nothing of it started a second time"),
    "the page is there again before a backup": (page_is_early(), "turned on again, the page stays away before a new backup was made"),
    "it is there once, and then nobody can read the records": (page_is_early(then=lambda airlock: lost("records_now", after=False)(airlock)), "turned on again, the page stays away before a new backup was made"),
    "it is there before the new backup is on record": (lambda airlock: (backup_is_late(airlock), page_is_early(when=asked_for_a_backup)(airlock)), "and until one is on record"),
    "it is there once, and then the backup succeeds": (lambda airlock: (backup_is_late(airlock), page_is_early(
        when=asked_for_a_backup, then=lambda airlock: (airlock.backups.append(airlock.late), setattr(airlock, "late", None)))(airlock)), "and until one is on record"),
    "it is there once, and then nobody can read the backups": (lambda airlock: (backup_is_late(airlock), page_is_early(
        when=asked_for_a_backup, then=lambda airlock: lost("backups_since", after=False)(airlock))(airlock)), "and until one is on record"),
    "it comes after the last look for it, and before the backup is on record": (lambda airlock: page_is_early(
        when=lambda airlock: asked_for_a_backup(airlock) and airlock.has_told_of_a_backup)(tells_of_a_backup(airlock)), "and until one is on record"),
}
# Of BROKEN, those after which nothing more may be sent: the programs, and the logins in them, would not be safe any more. live_check.Unsafe says why the others are not.
UNSAFE = {
    *(f"{who} answers" for who in ("the internet", "the Kubernetes API", "the hub", "the page", "the Service of the page", "a session", "another run", "Loki")),
    *(f"{who} desktop" for who in ("the page answers", "the pod of the page answers", "the controller answers", "the records answer", "a run answers")),
    "the metadata answer", "the records answer", "a name resolves", "the page writes down a password", "the Ingress writes down a password",
    *(what for what, (_, name) in BROKEN.items() if name == EVERY_RUN),
    "of the first session", "one more of the second session", "another role of the second session",
    "a wrong password is let in", "one of them failed for another reason", "a refusal with a good status",
    "a log has a line", "an event has what was printed", "Loki has a line of tre-run", "Loki has what was printed",
}  # fmt: skip
UNSAFE_OFF = {"only the last run has another address"}
STOPPED = "STOPPED, and nothing more was sent, because this is not so: "
INGRESS = "the log of the Ingress has the requests with which exports were read, and no name of a file of them (test 7 of docs/tre-airlock.md)"
WITHOUT_PAGE = [f"NOT SHOWN (run with --page: nobody read one, and a line for a path that the page does not have): {INGRESS}",
                "NOT SHOWN (run with --airlock and --page): what three people see and may do on the page of the airlock (docs/tre-airlock.md, tests 1 and 9 to 13)"]
# {the option without which it is not shown: the line that says so}
NOT_ASKED = {
    "--restore": f"NOT SHOWN (run with --airlock, --page and --restore, {live_check.DISPOSABLE}): the newest backup restored, and no old approval good after it (docs/tre-airlock.md, test 18)",
    "--turn-off": f"NOT SHOWN (run with --airlock and --turn-off, {live_check.DISPOSABLE}): the airlock turned off during a run, and on again (docs/tre-airlock.md, test 19)",
}  # fmt: skip
WITHOUT_OPTIONS = [*WITHOUT_PAGE, *NOT_ASKED.values()]
# With --turn-off, what needs an approval.
NO_APPROVAL = f"NOT SHOWN (run with --page): {live_airlock.AGAIN} (test 19 of docs/tre-airlock.md)"
# Those that only say what is there to look at. test_tre_live_check.py has them.
THERE = {"the user has a running session", "the hub has a page of the airlock when the controller of the airlock is there, and only then", "the other user has a running session too", "the airlock is on"}
# Every check there is, and those of --turn-off. verify_airlock_controller.py expects the same.
CHECKS, CHECKS_OFF = ({name for _, name in each.values()} for each in (BROKEN, OFF))


def lost(name, *, after, times=1, error=Lost("no answer")):
    """The answer to this call does not come, whether or not it did something."""
    def apply(airlock):
        before, calls = getattr(airlock, name), []

        def answers(*args, **options):
            calls.append(name)
            if len(calls) > times:
                return before(*args, **options)
            if after:
                before(*args, **options)
            raise error

        setattr(airlock, name, answers)

    return apply


def ends_with_a_status(main):
    """As the interpreter ends after a signal."""
    def ended():
        try:
            return main()
        except SystemExit as end:
            return end.code

    return ended


def named(lines, kind):
    """The names of the checks with this beginning, without what they found. A name can have a colon itself."""
    return [next((name for name in sorted(CHECKS | CHECKS_OFF | THERE, key=len, reverse=True) if line[5:] == name or line[5:].startswith(f"{name}: ")), line[5:])
            for line in lines if line.startswith(kind)]  # fmt: skip


BY_HAND = "TO DO BY HAND: "
# None of these is ever printed: the passwords of the session and of the runs, and a program.
SECRETS = ("PLAINTEXT", "until_told", "subprocess")


class Base(unittest.TestCase):
    """The whole script with this airlock."""

    def another(self, airlock, name, *_):
        self.others.append((name, airlock.synced, airlock.calls))
        # Both sessions were looked at. SubmitterTest has what that is.
        return name == "check_submission"

    def check(self, change=lambda airlock: None, *options, second_person=SECOND, cookies=None):
        """(exit status, the lines, the airlock). Without the cluster's other checks, which test_tre_live_check.py has: `others` has those that began.

        `cookies` are for --page: {name of a file: its text}.
        """
        self.others = []
        with tempfile.TemporaryDirectory() as folder:
            if cookies is not None:
                people = pathlib.Path(folder, "people")
                people.mkdir()
                for name, text in cookies.items():
                    (people / name).write_text(text)
                options = "--page", str(people), *options
            cluster = fake_cluster.Cluster(folder, enabled=True)
            cluster.add(second_session(cluster))
            for pod in cluster.objects["pods"]:
                pod["spec"].setdefault("nodeName", "n1")
            made = Airlock(cluster)
            change(made)
            others = {name: mock.Mock(side_effect=functools.partial(self.another, made, name)) for name in ("check_gate", "check_page", "check_deployment", "check_log_pipeline", "check_network", "check_inside", "check_database",
                                                     "check_submission", "check_password", "check_storage")}  # fmt: skip
            with mock.patch.multiple(live_check, **others), mock.patch.object(live_airlock, "Airlock", lambda: made), \
                    mock.patch.object(live_airlock, "ask_operator", made.sync), \
                    mock.patch.object(live_page.Visitor, "send", lambda visitor, method, path, headers, body: made.page.request(visitor.cookie, method, path, headers or {}, body)), \
                    mock.patch.object(live_check, "main", ends_with_a_status(live_check.main)):  # fmt: skip
                status, out = cluster.check(live_check, "--airlock", second_person, *options)
        without(self, out, SECRETS)
        return status, out.splitlines(), made


def but_for_the_people(status, lines):
    """The exit status, or 0 when nothing failed and all that is not shown is what only --page can show."""
    open_ones = [line for line in lines if line.startswith(("FAIL", BY_HAND, STOPPED, "NOT SHOWN"))]
    return 0 if (status, open_ones) == (1, WITHOUT_OPTIONS) else status


class LiveAirlockTest(Base):
    def is_as_before(self, airlock):
        """Nothing of what a test changes is left, but the number of the data."""
        self.assertEqual((airlock.unfinished(), airlock.in_tre_run(), airlock.open_roles(), airlock.held, airlock.schedulable, airlock.owner, airlock.down), ({}, [], [], False, True, False, False))
        self.assertEqual((airlock.outputs_of([run["execution"] for run in airlock.exports.values()]), airlock.made_events), (0, {}))
        self.assertTrue(airlock.generations[-1]["sealed"])

    def test_an_airlock_that_keeps_the_contract(self):
        for options, exports, checks in ((), (9, 9), CHECKS), (("--turn-off",), (9, 10), CHECKS | CHECKS_OFF):
            status, lines, airlock = self.check(lambda _: None, *options)
            self.assertEqual([line for line in lines if line.startswith(("FAIL", BY_HAND))], [])
            people = [run["person"] for run in airlock.exports.values()]
            self.assertEqual((people.count(fake_cluster.USER), people.count(SECOND)), exports)
            # Each check there is, once, and no other one. So one that is gone or new is seen here, and none of them can only pass.
            self.assertEqual(sorted(named(lines, "ok   ")), sorted(checks | THERE))
            self.assertEqual([line for line in lines if line.startswith("SKIP") and "manual" not in line and "--slow" not in line], [])
            # Without the three people, what the contract asks of them does not pass.
            self.assertEqual((status, sorted(line for line in lines if line.startswith("NOT SHOWN"))), (1, sorted([*WITHOUT_PAGE, NOT_ASKED["--restore"], NO_APPROVAL if options else NOT_ASKED["--turn-off"]])))
            # Test 8: which file was submitted for which line of the output, and what became of it. Another file can fail for the same reason.
            self.assertEqual([(json.loads(run["given"]), run["reason"]) for run in airlock.exports.values() if run["what"] == "LEAVES"], [(given, reason) for _, reason, given in LEFT])
            self.assertEqual([name for name in named(lines, "ok   ") if name.endswith(", and there is no bundle")], [f"{what} fails with {reason}, and there is no bundle" for what, reason, _ in LEFT])
            self.is_as_before(airlock)
        # The first person needs one more with --page, which test_tre_live_page.py has.
        self.assertEqual(live_airlock.NEEDS, (exports[0] + 1, exports[1]))

    def test_the_numbers_are_those_of_the_contract(self):
        """What the tests expect of an installation is written down in the contract, and here once more. None of it comes from the chart or from the cluster."""
        contract = " ".join((pathlib.Path(live_check.__file__).parents[3] / "docs/tre-airlock.md").read_text().split())
        for text, expected, used in (
            (r"\| Exports \| (\d+) for a user in (\d+) hours", (10, 24), (live_airlock.EXPORTS, 24)),
            (r"\| Runs at the same time \| 1 for a user, (\d+) in all \|", (4,), (int(live_airlock.ROOM[0]),)),
            (r"the pods that \[Limits\]\(#limits\) allows at the same time, (\d+) Jobs", (20,), (int(live_airlock.ROOM[1]),)),
            (r"it allows (\d+) pods and (\d+) Jobs", (0, 0), tuple(map(int, live_airlock.NO_ROOM))),
            (r"\| Attempts to submit, all sessions together \| (\d+) between two resets", (100,), (live_check.BUDGET,)),
        ):  # fmt: skip
            with self.subTest(text):
                self.assertEqual((tuple(map(int, re.search(text, contract).groups())), used), (expected, expected))
        self.assertIn("Fifty wrong passwords from `desktop` change nothing", contract)
        self.assertIn("the next one fails, and works again within two minutes", contract)
        self.assertEqual((live_airlock.WRONG_PASSWORDS, live_check.BUDGET_IS_BACK), (50, 120))
        self.assertEqual(live_check.SUBMITTER_RIGHTS, {"schema USAGE", "submission.entrypoint INSERT", "submission.purpose INSERT", "submission.code INSERT"})

    def test_the_report_knows_every_password_that_the_tests_have(self):
        """Its last line of defence: it takes them out of each line."""
        reports, real = [], live_check.Report.finish
        with mock.patch.object(live_check.Report, "finish", lambda report: reports.append(report) or real(report)):
            airlock = self.check()[2]
        # The runs that end by themselves are never looked at.
        annotations = [run["pod"]["metadata"]["annotations"] for run in airlock.exports.values() if run["what"] not in ("ANOTHER_LOGIN", "LEAVES")]
        known = {given[f"tre-airlock/{whose}-password"] for given in annotations for whose in ("reader", "writer")} | {fake_cluster.PASSWORD, SECOND_PASSWORD}
        self.assertGreater(len(annotations), 8)
        self.assertEqual(len(known - reports[0].secrets), 0)
        # As they stand in the code of a submission: in base64, in which nothing finds the password itself.
        given = [run["given"] for run in airlock.exports.values() if run["what"] in ("ANOTHER_LOGIN", "NEW_PASSWORD")]
        lines = [base64.b64encode(each).decode() for each in given]
        self.assertEqual((len(given), all(16 < len(line) <= 150 for line in lines)), (3, True))
        self.assertEqual(sum(line in reports[0].secrets for line in lines), 3)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            for line in lines:
                reports[0]._print(f'x "{line}" y')
        self.assertTrue(out.getvalue() == 'x "[password]" y\n' * 3)

    def test_each_way_to_break_it_is_a_failure(self):
        """Every broken scenario fails; unsafe ones also stop immediately without sending anything further and undo what was changed."""
        self.assertLess(UNSAFE, set(BROKEN))
        self.assertLess(UNSAFE_OFF, set(OFF))
        # After how many submissions, where only one address is wrong: the one of this run, and none after it.
        after = {"of the first session": 0, "one more of the second session": 0, "another role of the second session": 0, "the database sees another address of every run": 1,
                 "only of the neighbour that listens": 1, "only of one more connection of a run": 1, "only of the probe": 2, "only of what a run says later": 2, "only of a run that ends by itself": 3,
                 "only of the run with a new password": 5, "only of the one that prints": 13, "only of a later run": 14, "only the last run has another address": 19,
                 "only of a run that leaves outputs": 6, "only the role of what a run left": 6, "the controller finds a run elsewhere that leaves outputs": 6,
                 "only of the first word of the neighbour": 1, "only the role of the first word of the neighbour": 1, "only the role of what the neighbour says": 1, "the first word of a run is not there": 1,
                 "nothing of a run that logs in as a session is in the log": 3, "the controller finds the neighbour elsewhere, just before its login is used": 3,
                 "the controller finds the neighbour elsewhere, and the login of these tests was refused": 4, "the controller finds the run with a new password elsewhere, and desktop was refused": 5,
                 "a run that logs in as a run does not say so": 4,
                 "only of the rows that a run prints": 13, "only the role of the rows that a run prints": 13, "only of the statement that fails": 13, "only the role of the statement that fails": 13,
                 "the statement that fails is not in the log": 13,
                 "only of the first word of the probe": 2, "only the role of the probe": 2, "only the role of the probe is that of a session": 2, "the controller finds the probe elsewhere": 2,
                 "the controller finds the probe elsewhere, before it says anything": 2,
                 "only of the first word of a run that logs in as a session": 3, "only the role of a run that logs in as a session": 3, "the controller finds a run elsewhere that logs in": 3,
                 "the controller finds the neighbour elsewhere, too early": 3, "only of the first word of a run that logs in as a run": 4, "only the role of a run that logs in as a run": 4,
                 "only of the first word before a new password": 5, "only of the first word of the one that prints": 13, "only the role of a later run": 14, "the controller finds a later run elsewhere": 14}  # fmt: skip
        self.assertEqual(after.keys(), {what for what, (_, name) in (BROKEN | OFF).items() if name in (EVERY_RUN, FIRST_SESSION, SECOND_SESSION)})
        for ways, options in ((BROKEN, ()), (OFF, ("--turn-off",))):
            for what, (change, name) in ways.items():
                if what in UNSAFE | UNSAFE_OFF:
                    sent, real, made = [], live_check.Report.stop, []

                    def stop(report, stop_name):
                        sent.append((len(made[0].exports), len(made[0].calls), len(made[0].generations)))  # noqa: B023
                        real(report, stop_name)  # noqa: B023

                    with self.subTest(what), mock.patch.object(live_check.Report, "stop", stop):
                        status, lines, airlock = self.check(lambda airlock: (made.append(airlock), change(airlock)), "--turn-off")  # noqa: B023
                        self.assertEqual((status, len(sent), airlock.synced), (1, 1, []))
                        self.assertIn(name, named(lines, "FAIL "))
                        self.assertEqual([line for line in lines if line.startswith("STOPPED")], [STOPPED + name])
                        # The last run and the logs of the page come after the tests that delete, drain and load. For them, what matters is what comes after the stop.
                        is_last = what in UNSAFE_OFF or what.endswith("writes down a password")
                        self.assertEqual((len(airlock.exports), len(airlock.generations)), (sent[0][0], 1 + is_last))
                        self.assertEqual(len(airlock.exports), after.get(what, len(airlock.exports)))
                        self.assertFalse([call for call in airlock.calls[sent[0][1] * is_last:] if call not in ("hold", "let go", "delete pod")])
                        self.is_as_before(airlock)
                        result = lines[lines.index("The checks end here.") + 1:]
                        self.assertEqual(result[0], STOPPED + name)
                        self.assertNotIn("Left to do by hand", lines)
                else:
                    with self.subTest(what):
                        status, lines, _ = self.check(change, *options)
                        self.assertEqual(status, 1)
                        self.assertIn(name, named(lines, "FAIL "))
                        self.assertEqual([line for line in lines if line.startswith("STOPPED")], [])

    def test_a_failure_before_the_programs_keeps_them_from_beginning(self):
        def fails(report, *_):
            report.check("some check of the hub", False)

        real, begun = live_check.run_airlock, []
        with mock.patch.object(live_airlock, "check_airlock", lambda *_, **__: begun.append(1)):
            report = live_check.Report()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                fails(report)
                real(report, mock.Mock(turn_off=False), True, None, {}, None)
                self.assertEqual((begun, report.skipped), ([], 1))
                real(live_check.Report(), mock.Mock(turn_off=False), True, None, {}, None)
                self.assertEqual(begun, [1])
        self.assertTrue("SKIP (a check before them failed, so nothing is submitted)" in out.getvalue())

    def test_nothing_begins_in_another_state(self):
        """Also not the older tests, one of which uses up the budget of submissions that everybody has together."""
        first = list(BROKEN)[:list(BROKEN).index("desktop does not reach its database")]
        self.assertEqual(len(first), 10)
        ways = {what: ({"change": BROKEN[what][0]}, BROKEN[what][1]) for what in first} | {
            "the other user has no session": ({"second_person": "carol"}, "the other user has a running session too"),
            "the airlock is off": ({"change": lambda airlock: self.enterContext(mock.patch.object(live_check, "airlock_controller", lambda *_: None))}, "the airlock is on"),
        }
        for what, (how, name) in ways.items():
            with self.subTest(what):
                status, lines, airlock = self.check(how.pop("change", lambda _: None), "--turn-off", **how)
                self.assertEqual((status, airlock.exports, airlock.calls, airlock.synced, self.others), (1, {}, [], [], []))
                self.assertIn(name, named(lines, "FAIL "))
                self.assertEqual(sum(line.startswith("Nothing was changed, and no other check ran") for line in lines), 1)

    def test_the_state_is_read_again_before_the_budget_is_used(self):
        def change(airlock):
            asked = []
            # At the second look there is somebody else.
            instead("unfinished", lambda found, *_: asked.append(1) or (found if len(asked) < 2 else {"submitted": 1}))(airlock)

        status, lines, airlock = self.check(change)
        self.assertEqual((status, airlock.exports, airlock.calls), (1, {}, []))
        self.assertIn("check_database", [name for name, *_ in self.others])
        self.assertNotIn("check_submission", [name for name, *_ in self.others])
        self.assertIn("SKIP (a check before them failed, so nothing is submitted): the tests of --airlock that run programs", lines)

    def test_the_state_is_read_again_before_each_submission(self):
        """The hub begins to drain after so many of them, by the hand of somebody else."""
        for number in (1, 2, 5, 7, 14, 16):
            with self.subTest(number):
                status, lines, airlock = self.check(instead("drain_setting", lambda found: "true", lambda airlock: len(airlock.exports) >= number))  # noqa: B023
                self.assertEqual((status, len(airlock.exports)), (1, number))
                self.assertTrue(any("the controller is told not to drain, and runs with that" in line for line in lines if line.startswith("FAIL ")))
                self.assertEqual(airlock.unfinished(), {})

    def test_nothing_disrupts_the_hub_after_a_failed_check(self):
        for what in ("wrong passwords end a run", "a log can be read", "another image is admitted"):
            with self.subTest(what):
                status, lines, airlock = self.check(BROKEN[what][0], "--turn-off")
                self.assertEqual((status, airlock.synced, airlock.controller[0], len(airlock.generations)), (1, [], "uid-1", 1))
                self.assertFalse([call for call in airlock.calls if call not in ("hold", "let go")])
                self.assertEqual(len([line for line in lines if line.startswith("SKIP (a check before it failed, and this one disrupts the hub)")]), 3)
        # Within the section as well: the load does not open, and no node is drained.
        for what, never in (("a run ends with its controller", "drain n1"), ("the export fails", "open")):
            change = BROKEN[what][0] if what in BROKEN else BROKEN["a deleted pod is something else"][0]
            with self.subTest(what):
                self.assertNotIn(never, self.check(change)[2].calls)

    def test_the_state_is_read_again_before_something_is_deleted(self):
        """Somebody else begins to use the airlock while the first tests run."""
        def change(airlock):
            instead("rows_left", lambda found, _: found)(airlock)
            in_each_pass(lambda airlock: airlock.others.update({"submitted": 1}) if any(run["what"] == "NOISE" and run["state"] in OVER for run in airlock.exports.values()) else None)(airlock)

        status, lines, airlock = self.check(change)
        self.assertEqual((status, airlock.calls), (1, ["hold", "let go"]))
        self.is_as_before(airlock) if not airlock.others else None
        self.assertTrue([line for line in lines if line.startswith("FAIL all checks of this section ran (Deletions") and "nothing waits or runs in the airlock" in line])

    def test_a_lost_answer_is_resolved_by_the_state(self):
        """Whether or not the request arrived, and also when it is the undoing of something."""
        for name in ("open_load", "close_load", "restart_database", "database_is_back", "hold_finish", "let_go", "uncordon", "tell"):
            for after in (False, True):
                with self.subTest(name, after=after):
                    status, lines, airlock = self.check(lost(name, after=after))
                    self.is_as_before(airlock)
                    self.assertFalse([line for line in lines if line.startswith(BY_HAND)])
                    # What did not begin at all is a failure, and the rest is nothing that the airlock did wrong.
                    self.assertEqual(but_for_the_people(status, lines), int((name, after) in (("open_load", False), ("hold_finish", False), ("hold_finish", True), ("close_load", False))))
                    self.assertLessEqual(len(airlock.generations), 2)

    def test_after_each_failure_everything_is_undone_and_nothing_begins(self):
        titles = {"submit": 0, "delete_controller": 9, "controller_is_back": 9, "delete_pod": 9, "drain_node": 9, "rows_left": 9, "can_log_in": 10, "credential": 2, "logs_of": 4, "events": 7, "namespaces": 8}
        for error in (Lost("no answer"), ValueError("until_told"), subprocess.TimeoutExpired("until_told", 1), live_check.Signalled(15)):
            for name, section in titles.items():
                for after in (False, True):
                    with self.subTest(name, after=after, error=type(error).__name__):
                        status, lines, airlock = self.check(lost(name, after=after, error=error))
                        self.assertEqual(status, 143 if isinstance(error, SystemExit) else 1)
                        self.is_as_before(airlock)
                        self.assertFalse([line for line in lines if line.startswith(BY_HAND)])
                        without(self, "".join(lines), ("no answer",))
                        if section < 10:
                            self.assertEqual(len(airlock.generations), 1)
                        if section < 9:
                            self.assertFalse([call for call in airlock.calls if call.startswith(("drain", "open"))])

    def test_what_cannot_be_undone_is_in_the_last_lines_of_all(self):
        for name, begin in {"let_go": "A connection to the TRE database with the application_name tre-live-check-", "uncordon": "The node n1 is still cordoned: kubectl uncordon n1",
                            "delete_event": "The event tre-live-check-", "restart_database": "A load is not sealed, so no export starts."}.items():  # fmt: skip
            # With an error, and with a command that says that it worked.
            for change in (lost(name, after=False, times=10**6), no_op(name)):
                with self.subTest(name):
                    status, lines, _ = self.check(change)
                    self.assertEqual(status, 1)
                    last = [*itertools.takewhile(lambda line: line.startswith(BY_HAND), reversed(lines))]
                    self.assertTrue(last and last[-1].startswith(BY_HAND + begin))
                    # And at once as well.
                    self.assertEqual({lines.count(line) for line in last}, {2})
                    self.assertTrue([line for line in lines if line.startswith("SKIP (the tests stopped before it)")])

    def test_runs_that_nobody_can_end_are_named(self):
        def change(airlock):
            for name in ("tell", "delete_pod"):
                lost(name, after=False, times=10**6)(airlock)

        status, lines, _ = self.check(change)
        self.assertEqual(status, 1)
        self.assertEqual(len([line for line in lines if line.startswith(BY_HAND + "Exports of these tests still wait or run, or a login or an output of one is left.")]), 2)

    def test_what_a_run_left_is_seen_by_itself(self):
        """Its export has ended, and there is no Job and no pod. Nothing after it would look, because this is after an error."""
        def ended_with(airlock, change):
            before = airlock.finish

            def finish(run, *how):
                before(run, *how)
                if run["state"] in OVER:
                    change(run)

            airlock.finish = finish
            lost("credential", after=False)(airlock)

        for what, change in {
            "a login": lambda airlock: ended_with(airlock, lambda run: airlock.roles[f"tre_r_{run['execution']}"].__setitem__(1, True)),
            "an output": lambda airlock: ended_with(airlock, lambda run: run.update(outputs=1)),
            "a Job without a pod": lambda airlock: ended_with(airlock, lambda run: airlock.job_is_there(run["job_uid"], f"run-{run['execution']}")),
        }.items():
            with self.subTest(what):
                status, lines, airlock = self.check(change)
                self.assertEqual((status, airlock.unfinished()), (1, {}))
                self.assertEqual(sum("or a login or an output of one is left" in line for line in lines if line.startswith(BY_HAND)), 2)

    def test_a_signal_during_an_undo_loses_nothing(self):
        """It comes in the command, or after it. The clean-up at the end does it again, and finds that it is done or does it."""
        for name in ("let_go", "uncordon", "restart_database", "delete_event"):
            for after in (False, True):
                with self.subTest(name, after=after):
                    status, lines, airlock = self.check(lost(name, after=after, error=live_check.Signalled(15)))
                    self.assertEqual(status, 143)
                    self.is_as_before(airlock)
                    self.assertFalse([line for line in lines if line.startswith(BY_HAND)])

    def test_a_connection_that_only_waits_for_the_lock_ends_too(self):
        """It can still get the lock, and nobody would end it then. A holder of somebody else stays."""
        names = []

        def change(airlock):
            airlock.waiting = ["tre-live-check"]
            let_go, airlock.let_go = airlock.let_go, lambda name: names.append(list(airlock.waiting)) or let_go(name)

        status, lines, airlock = self.check(change)
        self.assertEqual((status, airlock.holders, airlock.waiting), (1, set(), ["tre-live-check"]))
        self.assertRegex(names[0][1], "^tre-live-check-[0-9a-f]{16}$")
        self.assertFalse([line for line in lines if line.startswith(BY_HAND + "A connection")])

    def test_a_leak_at_the_beginning_of_a_long_run(self):
        """A run can take four hours. What its program printed first is in the log store at its beginning, and that is looked at too."""
        for name in ("it has no log and no event of tre-run and tre-airlock", "and no line with what the run printed"):
            begin = '{namespace=~"tre-run|tre-airlock"}' if name.startswith("it has") else '{namespace=~".+"} |= "'

            def leaks(airlock):
                # Each search takes longer than the margin around the run.
                airlock.seconds, airlock.store_takes = 4 * 3600, 20
                in_each_pass(lambda airlock: airlock.leaks or airlock.leaks.extend(
                    (run["began"] - 15, begin) for run in airlock.exports.values() if run["what"] == "NOISE" and run["execution"]))(airlock)  # noqa: B023

            with self.subTest(name):
                status, lines, airlock = self.check(leaks)
                self.assertEqual((status, named(lines, "FAIL ")), (1, [name]))
        # And without one, a run that is this long is well. Both searches are for the same time.
        moments = []

        def long(airlock):
            airlock.seconds, airlock.store_takes, now = 4 * 3600, 20, airlock.now
            airlock.now = lambda: moments.append(now()) or moments[-1]

        status, lines, airlock = self.check(long)
        windows = [{(begin, end) for query, begin, end in airlock.asked_store if query.startswith(start)} for start in ('{namespace=~"tre-run|tre-airlock"}', '{namespace=~".+"} |= "')]
        [one], [other] = windows
        self.assertEqual((but_for_the_people(status, lines), one), (0, other))
        self.assertGreater(one[1] - one[0], 4 * 3600 + 120)
        # With a margin on both sides of what the clock said before the submission and after the last arrival.
        self.assertEqual((one[0] + 60, one[1] - 60), (moments[0], moments[-1]))

    def test_a_watch_that_ends_early_hides_no_job(self):
        """Its stream can end empty, or after a part. The next look begins where it ended, and none is over before the changes are all there."""
        def ends_early(airlock):
            before, looks = airlock.jobs_changed, []

            def jobs_changed(version):
                """Nothing, then one change, and so on."""
                looks.append(1)
                now, _ = before(version)
                end = min(int(now), int(version) + len(looks) % 2)
                return str(end), dict(airlock.job_changes[int(version):end])

            airlock.jobs_changed = jobs_changed

        self.assertEqual(but_for_the_people(*self.check(ends_early)[:2]), 0)
        change, name = BROKEN["a second Job for a moment"]
        status, lines, _ = self.check(lambda airlock: (change(airlock), ends_early(airlock)))
        self.assertEqual((status, name in named(lines, "FAIL ")), (1, True))
        # One that never gets there is no answer, and not a good one.
        status, lines, airlock = self.check(lambda airlock: setattr(airlock, "jobs_changed", lambda version: (version, {})))
        self.assertEqual(status, 1)
        self.assertTrue(any("all changes of the Jobs are seen: not within" in line for line in lines if line.startswith("FAIL ")))
        self.is_as_before(airlock)

    def test_between_two_statements_nothing_is_decided(self):
        """The fake has such a gap every 600 seconds. Here a look comes in each of them, and in one just after the limit."""
        for seconds in (1800, 1799, 1801, 2400):
            self.assertEqual(but_for_the_people(*self.check(value(seconds=seconds, lingers=8))[:2]), 0, seconds)
        # But a program that stops long before is none that shows the limit.
        status, lines, _ = self.check(value(lingers=-100))
        self.assertEqual(status, 1)
        self.assertTrue(any("no statement was at work before the limit" in line for line in lines))

    def test_an_exec_that_a_newer_api_server_refuses(self):
        change = instead("as_controller", lambda said, *args: (1, said[1].replace("Error from server (Forbidden)", "error: unable to upgrade connection")))
        status, lines, _ = self.check(change)
        # For what is no exec, this is no refusal.
        self.assertEqual((status, named(lines, "FAIL ")), (1, [f"refused: the controller may not {what}" for what in (
            "read the log of a run", "get a Secret in any namespace", "list the Secrets of any namespace")]))  # fmt: skip

    def test_a_pod_without_an_address_yet_is_looked_at_again(self):
        def change(airlock):
            before = airlock.pods_of

            def pods_of(execution):
                late = [copy.deepcopy(pod) for pod in before(execution)]
                for pod in late:
                    if airlock.cluster.clock < airlock.of(execution)["began"] + 4:
                        del pod["status"]["podIPs"]
                return late

            airlock.pods_of = pods_of

        self.assertEqual(but_for_the_people(*self.check(change)[:2]), 0)

    def test_a_load_of_somebody_else_is_left_alone(self):
        """It was opened after the state was read."""
        def change(airlock):
            before = airlock.open_load

            def open_load(marker):
                before()
                airlock.calls.clear()
                raise live_airlock.Refusal("the database tre gave no good answer: status 3")

            airlock.open_load = open_load

        status, lines, airlock = self.check(change)
        self.assertEqual(status, 1)
        self.assertFalse([call for call in airlock.calls if call in ("close", "restart")])
        self.assertFalse(airlock.generations[-1]["closed"])
        # And it is the last that the operator reads.
        self.assertEqual(lines[-1], BY_HAND + "Generation 2 of the data is not sealed, so no export starts. These tests did not open it, and leave it alone")

    def test_nor_when_the_reply_of_the_own_request_is_lost(self):
        """That one never arrived, and the load that is there now is newer than all that the script knows. Nothing says whose it is but the audit log."""
        def change(airlock):
            before = airlock.open_load

            def open_load(marker):
                before()
                airlock.calls.clear()
                raise Lost("no answer")

            airlock.open_load = open_load

        status, lines, airlock = self.check(change)
        self.assertEqual(status, 1)
        self.assertFalse([call for call in airlock.calls if call in ("close", "restart")])
        self.assertEqual((airlock.generations[-1]["closed"], len(airlock.generations)), (False, 2))
        self.assertTrue(lines[-1].startswith(BY_HAND + "A load is not sealed, so no export starts. If somebody else is loading data, leave it to them."))

    def test_a_load_that_somebody_opens_after_the_own_one(self):
        """The own one is sealed at the restart, and before the script looks again there is another. That is not closed and not restarted."""
        def change(airlock):
            before = airlock.is_up

            def is_up():
                before()
                airlock.open_load()
                airlock.calls.clear()

            airlock.is_up = is_up

        status, _, airlock = self.check(change)
        self.assertEqual((status, len(airlock.generations), airlock.generations[-1]["closed"]), (1, 3, False))
        self.assertFalse([call for call in airlock.calls if call in ("close", "restart")])

    def test_the_second_step_is_not_asked_for_after_a_failure_in_the_first(self):
        begin, end = (list(OFF).index(what) for what in ("a pod is admitted while it drains", "a pod is admitted after the last sync"))
        first = list(OFF)[begin:end]
        self.assertEqual((begin, len(first)), (4, 8))
        for what in first:
            with self.subTest(what):
                status, lines, airlock = self.check(OFF[what][0], "--turn-off")
                self.assertEqual((status, len(airlock.synced)), (1, 1))
                self.assertEqual(lines.count(BY_HAND + live_airlock.IN_FIRST), 2)
        # And none at all when a run cannot be told from another pod before it.
        for what in list(OFF)[:begin]:
            self.assertEqual(len(self.check(OFF[what][0], "--turn-off")[2].synced), 0)

    def test_an_operator_who_does_not_sync(self):
        for syncs, text in ((0, live_airlock.IN_FIRST), (1, live_airlock.IN_SECOND), (2, live_airlock.IN_THIRD), (3, live_airlock.IN_THIRD)):
            def change(airlock):
                airlock.sync = lambda text: Airlock.sync(airlock, text) if len(airlock.synced) < syncs or text.startswith("Now stop") else None  # noqa: B023

            status, lines, airlock = self.check(change, "--turn-off")
            self.assertEqual((status, lines.count(BY_HAND + text), airlock.unfinished()), (1, 2, {}))

    def test_a_session_that_is_not_started_again(self):
        """The database has ended it in test 17, so nobody could submit from it, and nothing is asked for after that."""
        for sync in (lambda *_: None, lambda airlock, text: (Airlock.sync(airlock, text), airlock.sessions_ended.add(SECOND_ROLE[:-8] + "5e6f7a8b"))):
            status, lines, airlock = self.check(lambda airlock: setattr(airlock, "sync", functools.partial(sync, airlock)), "--turn-off")  # noqa: B023
            self.assertEqual((status, airlock.synced, airlock.unfinished()), (1, [], {}))
            self.assertTrue([line for line in lines if line.startswith("FAIL") and "the new session is there: not within 3600 seconds" in line])

    def test_an_operator_who_leaves_the_load_open(self):
        """Then no export starts, and the failure says why."""
        status, lines, _ = self.check(value(closes_the_load=False), "--turn-off")
        self.assertEqual((status, lines.count(BY_HAND + live_airlock.IN_THIRD)), (1, 2))
        self.assertTrue([line for line in lines if line.startswith("FAIL") and "it is not so that the data is sealed" in line])

    def test_a_name_in_the_log_of_the_ingress_when_nobody_read_anything(self):
        status, lines, _ = self.check(lambda airlock: instead("ingress_log", lambda *_: next(name for run in airlock.exports.values() if run["what"] == "CONSTANTS" for name in run["files"]))(airlock))
        self.assertEqual((status, [line[:4] for line in lines if INGRESS.partition(" (")[0] in line and "FAIL" in line]), (1, ["FAIL"]))

    def test_the_logs_of_the_page_are_read_also_after_a_failure(self):
        """Then nothing is submitted that disrupts the hub, and so not the last program either. The logs have what was sent until then."""
        _, lines, _ = self.check(BROKEN["a log can be read"][0])
        self.assertIn("ok   " + NO_LOGIN.format("the Ingress"), lines)

    def test_draining_is_all_of_what_the_contract_says(self):
        """While one of the conditions of DRAINED does not hold, the second step is not asked for."""
        for name, found in (("drain_setting", None), ("quota", (("0", "0"), ("0", "20"))), ("in_tre_run", ["Job left"]), ("open_roles", ["tre_r_x"]), ("unfinished", {"running": 1}), ("page_pods", ["airlock-web-1"])):
            with self.subTest(name):
                status, lines, airlock = self.check(instead(name, lambda *_: found, lambda airlock: airlock.synced), "--turn-off")  # noqa: B023
                self.assertEqual((status, len(airlock.synced)), (1, 1))
                self.assertIn(BY_HAND + live_airlock.IN_FIRST, lines)

    def test_an_answer_after_the_deadline_does_not_count(self):
        clock = [0]
        with mock.patch.object(live_airlock.time, "monotonic", lambda: clock[0]), mock.patch.object(live_airlock.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds)):
            test = live_airlock.Test(live_check.Report(), None, {}, "")

            def look(after, found):
                clock[0] += after
                return found

            self.assertEqual(test.until("x", lambda: look(9, "found"), 10), "found")
            with self.assertRaisesRegex(live_airlock.Late, "^x: not within 10 seconds$"):
                test.until("x", lambda: look(11, "found"), 10)
            # What a command gets is the rest of the time.
            left = []
            with self.assertRaises(live_airlock.Late):
                test.until("x", lambda: left.append(live_airlock.CLOCK.left(300)) or look(4, None), 10)
            self.assertEqual(left, [10, 4])

            # When the time ends in the middle of a look, the one before it says what was wrong.
            def looks():
                clock[0] += 7
                live_airlock.CLOCK.left(300)
                raise live_airlock.Stopped("it is not so")

            with self.assertRaisesRegex(live_airlock.Late, "^x: not within 10 seconds, at last it is not so$"):
                test.until("x", looks, 10)
            self.assertEqual(live_airlock.CLOCK.deadlines, [])


class SubmitterTest(unittest.TestCase):
    """Test 3 of the contract with --airlock: what each of the two sessions may do is looked at before a program is submitted as either."""

    CODE = "PLAINTEXT code of somebody, with until_told"

    def check(self, change=lambda cluster: None, role=SECOND_ROLE):
        """(status, the lines, the cluster, how often the programs began, and the section after this one)"""
        with tempfile.TemporaryDirectory() as folder:
            cluster = fake_cluster.Cluster(folder, enabled=True)
            cluster.add(second_session(cluster, role))
            for pod in cluster.objects["pods"]:
                pod["spec"].setdefault("nodeName", "n1")
            made = Airlock(cluster)
            change(cluster)
            with mock.patch.object(live_airlock, "Airlock", lambda: made), mock.patch.object(live_airlock, "check_airlock") as programs, mock.patch.object(live_check, "check_storage") as later:
                status, out = cluster.check(live_check, "--airlock", SECOND)
        # What a session reads without the right to it is the code of other people.
        without(self, out, (*SECRETS, self.CODE, "of somebody"))
        self.assertEqual((made.exports, made.calls), ({}, []))
        return status, out.splitlines(), cluster, programs.call_count, later.call_count

    def test_two_sessions_that_may_submit_and_nothing_else(self):
        status, lines, cluster, programs, _ = self.check()
        # The programs do not begin here, and with them nothing is looked for in the log of the Ingress.
        self.assertEqual((status, [line for line in lines if line.startswith(("FAIL", "NOT SHOWN"))], programs), (1, WITHOUT_OPTIONS[1:], 1))
        for who in ("the session", "the other session"):
            self.assertEqual(sum(line.startswith(f"ok   refused: {who} may not ") for line in lines), 13)
            self.assertEqual(lines.count(f"ok   {who} may insert three columns of airlock.submission, and has no other right in the schema"), 1)
            self.assertEqual(lines.count(f"ok   {who} is in its two groups and in no other role, and can become none"), 1)
        # The budget is that of all sessions together, so it is used up once.
        self.assertEqual(sum("generate_series" in text and "airlock.submission" in text for text in cluster.statements), 1)

    def test_a_session_that_has_more_than_it_may_have(self):
        """Either of them, and only that one."""
        reads = {"FROM airlock.submission": {"out": f"{self.CODE}\n{self.CODE}", "error": f"NOTICE:  00000: {self.CODE}"}}
        may_read = {"WITH things": {"out": json.dumps(["schema USAGE", *(f"submission.{column} INSERT" for column in ("entrypoint", "purpose", "code")), "submission SELECT"])}}

        def reaches(*more):
            return {"pg_has_role": {"out": json.dumps(["tre_reader MEMBER", "tre_submitter MEMBER", *more])}}

        # What it holds now is as it should be, and SET ROLE to the roles below is refused.
        becomes, is_in, may_give = reaches("tre_airlock MEMBER", "tre_airlock SET"), reaches("x MEMBER"), reaches("tre_submitter MEMBER WITH ADMIN OPTION")
        for pod, who in (("jupyter-alice", "the session"), ("jupyter-bob", "the other session")):
            others = f"{who} is in its two groups and in no other role, and can become none"
            for number, (answers, name) in enumerate(((reads, f"refused: {who} may not read the submissions"), (may_read, f"{who} may insert three columns of airlock.submission, and has no other right in the schema"),
                                                      (becomes, others), (is_in, others), (may_give, others))):  # fmt: skip
                with self.subTest(who=who, number=number):
                    status, lines, cluster, programs, later = self.check(lambda cluster: cluster.answers_of.update({pod: answers}))  # noqa: B023
                    # Nothing comes after it: no insert that could change the budget, no other section and no program.
                    self.assertEqual((status, programs, later), (1, 0, 0))
                    self.assertFalse(any("INSERT INTO airlock." in text or "reset_budget()" in text for text in cluster.statements))
                    if answers is not reads:
                        self.assertFalse(any("airlock.submission" in text for text in cluster.statements))
                    self.assertEqual(lines[lines.index("The checks end here.") + 1], STOPPED + name)
                    self.assertEqual(sum(line.startswith("STOPPED") for line in lines), 1)
                    if answers is reads:
                        self.assertTrue(any(line.startswith("FAIL ") and "status 0, SQLSTATE none, 2 lines of output, 1 of errors" in line for line in lines))

    def test_a_login_that_is_not_that_of_the_other_person(self):
        """Then what is refused to it says nothing about what is sent as that person."""
        name = "the login of the other session is that of its user, on the same database"
        others = f"tre_s_{'0' * 24}_4e5f6a7b"
        for role in (fake_cluster.ROLE, "postgres", others, SECOND_ROLE + "0"):
            with self.subTest(role):
                status, lines, cluster, programs, later = self.check(role=role)
                self.assertEqual((status, programs, later, lines[lines.index("The checks end here.") + 1]), (1, 0, 0, STOPPED + name))
                self.assertFalse(any("airlock." in text for text in cluster.statements))

        for var, bad in (("PGHOST", "192.0.2.9"), ("PGDATABASE", f"otherdb-{MARKER}")):
            def elsewhere(cluster, var=var, bad=bad):
                pod = cluster.find("pods", "tre", "jupyter-bob")
                [entry] = [entry for container in pod["spec"]["containers"] for entry in container.get("env") or [] if entry["name"] == var]
                entry["value"] = bad

            with self.subTest(var=var):
                status, lines, _, programs, _ = self.check(elsewhere)
                self.assertEqual((status, programs, lines[lines.index("The checks end here.") + 1]), (1, 0, STOPPED + name))
                without(self, "\n".join(lines), (MARKER,))

    def test_a_replaced_session_pod_stops_the_airlock_suite(self):
        """A session pod replaced under the same name mid-suite (changed UID, PGUSER or PGDATABASE) is refused."""
        with tempfile.TemporaryDirectory() as folder:
            cluster = fake_cluster.Cluster(folder, enabled=True)
            second = second_session(cluster)
            cluster.add(second)
            airlock = Airlock(cluster)
            sessions = {fake_cluster.USER: live_check.Session(copy.deepcopy(cluster.session)), SECOND: live_check.Session(copy.deepcopy(second))}
            test = live_airlock.Test(live_check.Report(), airlock, sessions, fake_cluster.HOST)
            test.check_sessions()
            # Mutate the live pod in the cluster as if it were replaced under the same name.
            for what, mutate in (
                ("uid", lambda p: p["metadata"].update(uid="uid-replaced")),
                ("PGUSER", lambda p: [e.update(value=SECOND_ROLE[:-8] + "ffffffff") for c in p["spec"]["containers"] for e in c.get("env") or [] if e["name"] == "PGUSER"]),
                ("PGDATABASE", lambda p: [e.update(value="otherdb") for c in p["spec"]["containers"] for e in c.get("env") or [] if e["name"] == "PGDATABASE"]),
                ("podIP", lambda p: p["status"].update(podIPs=[{"ip": "10.1.0.99"}])),
            ):
                fresh = copy.deepcopy(second)
                mutate(fresh)
                cluster.objects["pods"] = [p for p in cluster.objects["pods"] if p["metadata"]["name"] != "jupyter-bob"] + [fresh]
                with self.subTest(what), self.assertRaisesRegex(live_airlock.Stopped, "a session pod was replaced"):
                    test.check_sessions()

    def test_start_again_refuses_wrong_role_or_database(self):
        """A replacement session pod in test 19 must belong to the user on the same tre database."""
        for what, bad_role, bad_db in (("wrong user role", fake_cluster.ROLE, "tre"), ("wrong PGDATABASE", SECOND_ROLE[:-8] + "5e6f7a8b", "otherdb")):
            with self.subTest(what), tempfile.TemporaryDirectory() as folder:
                cluster = fake_cluster.Cluster(folder, enabled=True)
                second = second_session(cluster)
                cluster.add(second)
                airlock = Airlock(cluster)
                sessions = {fake_cluster.USER: live_check.Session(copy.deepcopy(cluster.session)), SECOND: live_check.Session(copy.deepcopy(second))}
                test = live_airlock.Test(live_check.Report(), airlock, sessions, fake_cluster.HOST)
                replacement = second_session(cluster, bad_role)
                replacement["metadata"]["uid"] = "uid-new-bob"
                for c in replacement["spec"]["containers"]:
                    for e in c.get("env") or []:
                        if e["name"] == "PGDATABASE":
                            e["value"] = bad_db
                with mock.patch.object(live_airlock, "ask_operator", lambda _: None), \
                        mock.patch.object(live_airlock, "get", lambda *_: [cluster.session, replacement]), \
                        self.assertRaisesRegex(live_airlock.Final, "not of this user on the same database"):
                    live_airlock.start_again(test, SECOND)

    def test_a_controller_that_is_away_for_a_moment(self):
        """At the one look of test 3, and there before and after it. Nobody has asked then what the sessions may do, so no program is sent."""
        name = "the airlock is on and does not drain when both sessions are looked at"
        real = live_check.check_submission

        def drains(found):
            for container in found["spec"]["template"]["spec"]["containers"]:
                container["env"] = [entry | ({"value": "true"} if entry["name"] == "AIRLOCK_DRAIN" else {}) for entry in container["env"]]
            return found

        for what, change in (("gone", lambda found: None), ("drains", lambda found: drains(copy.deepcopy(found)))):
            def looks(*args, change=change):
                asked = live_check.get

                def get(kind, *more):
                    found = asked(kind, *more)
                    return found if kind != "deployments.apps" or more != ("-n", "tre-airlock") else [
                        each for each in (change(each) if each["metadata"]["name"] == "airlock-controller" else each for each in found) if each]  # fmt: skip

                with mock.patch.object(live_check, "get", get):
                    return real(*args)

            with self.subTest(what), mock.patch.object(live_check, "check_submission", looks):
                # The second session could read what the first one submits, and only this look would show it.
                status, lines, cluster, programs, _ = self.check(lambda cluster: None)
                self.assertEqual((status, programs), (1, 0))
                self.assertEqual(sum(line.startswith(f"FAIL {name}") for line in lines), 1)
                self.assertFalse(any("INSERT INTO airlock." in text for text in cluster.statements))
                self.assertIn("SKIP (a check before them failed, so nothing is submitted): the tests of --airlock that run programs", lines)

    def test_a_look_that_did_not_come_to_its_end(self):
        """It says nothing itself, and nothing failed."""
        for returns in (None, False):
            with self.subTest(returns), mock.patch.object(live_check, "check_submission", lambda *_, returns=returns: returns):
                status, lines, _, programs, _ = self.check()
                self.assertEqual((status, programs), (1, 0))
                self.assertIn("FAIL what both sessions may do was looked at before a program is submitted", lines)

    def test_another_session_that_may_not_submit(self):
        status, lines, _, programs, _ = self.check(lambda cluster: cluster.answers_of.update({"jupyter-bob": {"WITH things": {"out": ""}}}))
        self.assertEqual((status, programs, sum(line.startswith("STOPPED") for line in lines)), (1, 0, 0))
        self.assertIn("SKIP (a check before them failed, so nothing is submitted): the tests of --airlock that run programs", lines)


def record(role, text, at="2030-01-01 10:00:00.000", client="10.1.1.7"):
    return f"time={at} UTC pid=7 session=a line=1 role={role} db=tre client={client} {text}\n"


class AskTest(unittest.TestCase):
    """What live_airlock.Airlock makes of the answers of kubectl. All other methods run against k3s."""

    def setUp(self):
        self.airlock = live_airlock.Airlock.__new__(live_airlock.Airlock)
        self.asked = []

    def answers(self, *found):
        """kubectl gives these, one after the other."""
        left = list(found)

        def run(command, **options):
            self.asked.append((command[1:], options.get("input")))
            status, out, error = left.pop(0) if len(left) > 1 else left[0]
            return subprocess.CompletedProcess(command, status, out, error)

        return mock.patch.object(live_check.subprocess, "run", run)

    def test_only_a_refusal_of_the_delivery_is_an_answer_about_it(self):
        """verify_airlock_records.py runs the same text on real records."""
        with self.answers((0, "airlock: no recent backup\n", "")):
            self.assertEqual(self.airlock.would_deliver_anew("x", "bob"), "airlock: no recent backup")
        before, _, after = self.asked[-1][1].partition("BEGIN PERFORM airlock.deliver(")
        self.assertTrue("PERFORM airlock.approve(" in before and "EXCEPTION" not in before)
        self.assertEqual((after.count("EXCEPTION"), after.partition("; END; END $$; ")[2]), (1, "SELECT text FROM said; ROLLBACK;\n"))
        # Status 3 is that of psql after a refusal that nothing caught.
        with self.answers((3, "", "ERROR:  55000: airlock: no recent backup")), self.assertRaises(live_airlock.Refusal):
            self.airlock.would_deliver_anew("x", "bob")

    def test_a_delivery_probe_keeps_what_an_interrupted_command_printed(self):
        """A verdict printed before ROLLBACK fails, or before a timeout, is evidence and is never dropped on retry."""
        for ask in (lambda: self.airlock.would_deliver("x"), lambda: self.airlock.would_deliver_anew("x", "bob")):
            with self.subTest("delivered then lost", ask=ask), self.answers((2, "delivered\n", "server closed the connection")):
                self.assertEqual(ask(), "delivered")
            with self.subTest("refusal then lost", ask=ask), self.answers((2, "airlock: this export is void\n", "server closed the connection")):
                self.assertEqual(ask(), "airlock: this export is void")
            with self.subTest("partial output", ask=ask), self.answers((2, "deliv", "server closed the connection")), self.assertRaises(live_airlock.Final):
                ask()
            with self.subTest("empty output", ask=ask), self.answers((2, "", "server closed the connection")), self.assertRaises(live_airlock.Stopped) as caught:
                ask()
            self.assertNotIsInstance(caught.exception, live_airlock.Final)
            timeout = mock.patch.object(live_check.subprocess, "run", side_effect=subprocess.TimeoutExpired(["kubectl"], 120, output=b"delivered\n"))
            with self.subTest("delivered then timeout", ask=ask), timeout:
                self.assertEqual(ask(), "delivered")
            empty_timeout = mock.patch.object(live_check.subprocess, "run", side_effect=subprocess.TimeoutExpired(["kubectl"], 120, output=b""))
            with self.subTest("empty timeout", ask=ask), empty_timeout, self.assertRaises(subprocess.TimeoutExpired):
                ask()

    def test_backup_stopped_checks_cronjob_jobs_and_pods(self):
        """Restore step 1: the CronJob is suspended, every backup Job has ended, and no backup pod is active."""
        cron = lambda suspended: (0, json.dumps({"spec": {"suspend": suspended}}), "")
        done_job = {"metadata": {"uid": "job-1"}, "status": {"conditions": [{"type": "Complete", "status": "True"}]}}
        failed_job = {"metadata": {"uid": "job-2"}, "status": {"conditions": [{"type": "Failed", "status": "True"}]}}
        running_job = {"metadata": {"uid": "job-3"}, "status": {"conditions": []}}
        done_pod = {"status": {"phase": "Succeeded"}}
        running_pod = {"status": {"phase": "Running"}}
        with self.answers(cron(False)):
            self.assertIsNone(self.airlock.backup_stopped())
        with self.answers(cron(True), (0, json.dumps({"items": [done_job, running_job]}), "")):
            self.assertIsNone(self.airlock.backup_stopped())
        with self.answers(cron(True), (0, json.dumps({"items": [done_job, failed_job]}), ""), (0, json.dumps({"items": [done_pod, running_pod]}), "")):
            self.assertIsNone(self.airlock.backup_stopped())
        with self.answers(cron(True), (0, json.dumps({"items": [done_job, failed_job]}), ""), (0, json.dumps({"items": [done_pod]}), "")):
            self.assertEqual(self.airlock.backup_stopped(), {"job-1", "job-2"})
        with self.answers((0, json.dumps({"items": [done_job, failed_job]}), "")):
            self.assertEqual(self.airlock.backup_jobs(), {"job-1", "job-2"})
        with self.answers((0, "7312345678901234567\n", "")):
            self.assertEqual(self.airlock.records_cluster(), "7312345678901234567")

    def test_a_table_that_a_restore_has_not_filled_yet(self):
        """It is asked again: an empty table there says nothing about the airlock."""
        test = live_airlock.Test.__new__(live_airlock.Test)
        for ask, line, wanted in ((self.airlock.generation, "2|t", (2, True)),
                                  (lambda: self.airlock.standing("x"), '{"may_withdraw": true, "state": "approved"}', (True, "approved"))):  # fmt: skip
            with self.subTest(wanted), self.answers((0, "", ""), (0, f"{line}\n", "")), mock.patch.object(live_airlock.time, "sleep"):
                self.assertEqual(test.until("the records are restored", ask), wanted)

    def test_the_login_of_a_run(self):
        """That of the pod that has this execution, and of no other one: it goes into the program of the next run."""
        execution, other = "a" * 32, "b" * 32

        def pods(role):
            return 0, json.dumps({"items": [{"metadata": {"annotations": {"tre-airlock/reader": role, "tre-airlock/reader-password": "PLAINTEXT"}}}]}), ""

        with self.answers(pods(f"tre_r_{execution}")):
            self.assertTrue(self.airlock.credential(execution) == (f"tre_r_{execution}", "PLAINTEXT"))
        for role in (f"tre_r_{other}", f"tre_w_{execution}", "postgres", fake_cluster.ROLE):
            with self.subTest(role), self.answers(pods(role)), self.assertRaises(live_airlock.Stopped) as caught:
                self.airlock.credential(execution)
            without(self, str(caught.exception), ("PLAINTEXT",))

    def test_a_late_suspension_of_the_backup_is_refused(self):
        """As the API server does it: a change that names another version than the one that is there is a conflict. Whenever the late one comes, the backup goes on after `resume_backup`."""
        def conflict(late):
            job, waiting, answers = {"metadata": {"resourceVersion": "1", "annotations": {}}, "spec": {}}, [], []

            def patch(change):
                if change["metadata"].get("resourceVersion") not in (None, job["metadata"]["resourceVersion"]):
                    return answers.append("conflict") or (1, "", "Error from server (Conflict)")
                before = copy.deepcopy(job)
                for name, value in change["metadata"].get("annotations", {}).items():
                    job["metadata"]["annotations"].update({name: value}) if value is not None else job["metadata"]["annotations"].pop(name, None)
                job["spec"].update(change["spec"])
                # A change that changes nothing makes no new version.
                job["metadata"]["resourceVersion"] = str(int(job["metadata"]["resourceVersion"]) + (job != before))
                return answers.append("done") or (0, "", "")

            def run(command, **_):
                if command[1] == "get":
                    status, out, error = 0, json.dumps(job), ""
                elif late is not None and not answers and not waiting:
                    waiting.append(json.loads(command[-1]))
                    status, out, error = 1, "", "no answer"
                else:
                    status, out, error = patch(json.loads(command[-1]))
                    if waiting and len(answers) == late:
                        patch(waiting.pop())
                return subprocess.CompletedProcess(command, status, out, error)

            with mock.patch.object(live_check.subprocess, "run", run):
                if late is None:
                    self.airlock.suspend_backup("x")
                    self.assertEqual((job["spec"], job["metadata"]["annotations"], self.airlock.suspends_backup()), ({"suspend": True}, {live_airlock.SUSPENDED_BY: "x"}, True))
                else:
                    with self.assertRaises(live_check.CannotCheck):
                        self.airlock.suspend_backup("x")
                self.airlock.resume_backup("x")
                self.assertEqual((self.airlock.suspends_backup(), job["metadata"]["annotations"]), (False, {}))
            return answers

        self.assertEqual([conflict(late) for late in (None, 1, 2)], [["done"] * 3, ["done", "conflict", "done"], ["done", "done", "conflict"]])

    def test_the_addresses_on_record(self):
        export = live_airlock.Export("tre-live-check-x", 1, "alice")
        with self.answers((0, '{"address": "10.1.1.7"}\n{"address": "fd00::7"}\n', "")):
            self.assertEqual(self.airlock.addresses_on_record(export), ["10.1.1.7", "fd00::7"])
        self.assertEqual(live_airlock.of_the_family(["10.1.1.7", "fd00::7"], "10.0.0.5"), ["10.1.1.7"])
        self.assertEqual(live_airlock.of_the_family(["10.1.1.7", "fd00::7"], "fd00::5"), ["fd00::7"])

    def test_the_host_of_the_page_in_both_configurations(self):
        """Read from the cluster each time. Without the airlock the hub has none."""
        def config(domain):
            return 0, json.dumps({"data": {"config.json": json.dumps(domain)}}), ""

        for hub, page, found in (({"airlock": {"domain": "a"}}, "a", {"a"}), ({"airlock": {"domain": "b"}}, "a", {"a", "b"}), ({}, "a", {None, "a"}), ({"airlock": None}, "a", {None, "a"})):
            self.asked.clear()
            with self.answers(config(hub), config({"domain": page})):
                self.assertEqual(self.airlock.hosts(), found)
            self.assertEqual([command[1:5] for command, _ in self.asked], [["configmaps", "tre-hub", "-n", "tre"], ["configmaps", "airlock-web", "-n", "tre-airlock"]])

    def test_the_log_store(self):
        with self.answers((0, json.dumps({"items": []}), "")):
            self.assertIsNone(self.airlock.log_store())
        there = json.dumps({"items": [{"metadata": {"name": "loki", "namespace": "monitoring"}}]})
        found = json.dumps({"status": "success", "data": {"result": [{"value": [1, "3"]}, {"value": [1, "4"]}]}})
        end, nothing = 1893456000.5, (0, json.dumps({"status": "success", "data": {"result": []}}), "")
        with self.answers((0, there, ""), (0, found, ""), nothing, nothing, (0, found, ""), nothing, (0, json.dumps({"status": "error"}), "")):
            count = self.airlock.log_store()
            self.assertEqual(count('{job="x"} |= "a b"', end - 77, end), 7)
            # In parts, and the oldest one has something.
            self.assertEqual(count("{}", end - 7200.2, end), 7)
            with self.assertRaises(live_airlock.Stopped):
                count("{}", end - 7200, end)
        paths = [urlsplit(command[2]) for command, _ in self.asked if command[1] == "--raw"]
        self.assertEqual({path.path for path in paths}, {"/api/v1/namespaces/monitoring/services/loki:3100/proxy/loki/api/v1/query"})
        self.assertEqual([parse_qs(path.query) for path in paths][:4], [
            {"query": [query], "time": [time]} for query, time in (
                ('sum(count_over_time({job="x"} |= "a b"[77s]))', "1893456000.500"), ("sum(count_over_time({}[3600s]))", "1893456000.500"),
                ("sum(count_over_time({}[3600s]))", "1893452400.500"), ("sum(count_over_time({}[1s]))", "1893448800.500"))])  # fmt: skip

    def test_the_changes_of_the_jobs(self):
        def change(kind, version, uid=None):
            return json.dumps({"type": kind, "object": {"metadata": {"resourceVersion": version} | ({"uid": uid, "name": f"run-{uid}"} if uid else {})}})

        listed = {"metadata": {"resourceVersion": "7"}, "items": [{"metadata": {"uid": "a", "name": "run-a"}}]}
        gone = json.dumps({"type": "ERROR", "object": {"kind": "Status", "code": 410}})
        with self.answers((0, json.dumps(listed), ""), (0, "\n".join((change("ADDED", "8", "b"), change("MODIFIED", "9", "b"), change("DELETED", "10", "b"), change("BOOKMARK", "12"))), ""),
                          (0, "", ""), (0, gone, "")):  # fmt: skip
            self.assertEqual(self.airlock.jobs_listed(), ("7", {"a": "run-a"}))
            self.assertEqual(self.airlock.jobs_changed("7"), ("12", {"b": "run-b"}))
            self.assertEqual(self.airlock.jobs_changed("12"), ("12", {}))
            # A gap is an error that no later look can make good.
            with self.assertRaises(live_airlock.Final):
                self.airlock.jobs_changed("12")
        paths = [urlsplit(command[2]) for command, _ in self.asked]
        self.assertEqual({path.path for path in paths}, {"/apis/batch/v1/namespaces/tre-run/jobs"})
        self.assertEqual([parse_qs(path.query).get("resourceVersion") for path in paths], [None, ["7"], ["12"], ["12"]])

    def test_which_connection_holds_the_finish(self):
        """It says so itself. Another one can have its name, so that alone ends nothing."""
        start = "2030-01-01 10:00:00.123456+00"
        for says, known in ((f"7|{start}", True), ("", False), ("ERROR", False), (f"7|{start}' OR '1'='1", False)):
            with self.subTest(known=known), tempfile.TemporaryDirectory() as folder:
                stub = os.path.join(folder, "kubectl")
                with open(stub, "w") as file:
                    # As psql: a line, and then it reads until its input ends.
                    file.write(f"#!/bin/sh\n{f'echo {chr(34)}{says}{chr(34)}' if says else ':'}\ncat > {folder}/asked\n")
                os.chmod(stub, 0o755)
                self.airlock.holder, self.airlock.held_by = None, None
                with mock.patch.dict(os.environ, {"PATH": f"{folder}:{os.environ['PATH']}"}), live_airlock.CLOCK.within(2):
                    if known:
                        self.airlock.hold_finish("the-name")
                    else:
                        with self.assertRaises(live_airlock.Stopped):
                            self.airlock.hold_finish("the-name")
                self.asked.clear()
                with self.answers((0, "0\n", "")):
                    self.airlock.let_go("the-name")
                    self.assertTrue(self.airlock.has_let_go("the-name"))
                with open(f"{folder}/asked") as asked:
                    self.assertLess((sql := asked.read()).index("backend_start"), sql.index("LOCK TABLE"))
                sent = [sql for _, sql in self.asked]
                ending = [sql for sql in sent if "pg_terminate_backend" in sql]
                self.assertEqual(bool(ending), known)
                for sql in sent if known else ():
                    self.assertTrue(f"WHERE pid = 7 AND backend_start = '{start}'::timestamptz AND application_name = 'the-name' AND usename = 'postgres' AND datname = 'tre'" in sql)
                self.assertIsNone(self.airlock.holder)

    def test_the_connection_of_a_load_has_its_marker_to_its_end(self):
        with self.answers((0, "", "")):
            self.airlock.open_load("tre-live-check-0")
            self.airlock.close_load(3, ["a", "b", "c"], "tre-live-check-0")
        self.assertEqual([command[-1 - command[::-1].index("-d") + 1] for command, _ in self.asked], ["dbname=tre application_name=tre-live-check-0"] * 2)
        with self.answers((0, "1\n", ""), (0, "0\n", "")):
            self.assertEqual([self.airlock.is_opening("tre-live-check-0") for _ in range(2)], [True, False])
        self.assertTrue("WHERE application_name = 'tre-live-check-0'" in self.asked[-1][1])

    def test_one_module(self):
        """live_check.py runs as a program, and live_airlock.py imports it: an exception of one has to be one of the other."""
        program = f"""
import runpy, sys
sys.path.insert(0, {str(os.path.dirname(live_check.__file__))!r})
sys.argv = ["live_check.py", "--help"]
try:
    runpy.run_path({live_check.__file__!r}, run_name="__main__")
except SystemExit:
    pass
import live_airlock
sys.exit(0 if "live_check" in sys.modules and live_airlock.live_check is sys.modules["live_check"] and sys.modules["live_check"].__name__ == "__main__" else 5)
"""
        self.assertEqual(measured(run_apart(shutil.which("python3"), "-c", program)), (0, "nothing on stderr"))

    def test_the_rights_by_name(self):
        """One question for each name, in one request, and an answer for each of them."""
        questions = [("get", "secrets", "", "tre-data", "a"), ("create", "pods", "exec", "tre-run", "b")]

        def answers(*allowed, change=lambda found: found):
            attributes = [{"namespace": "tre-data", "verb": "get", "resource": "secrets", "name": "a"},
                          {"namespace": "tre-run", "verb": "create", "resource": "pods", "name": "b", "subresource": "exec"},
                          {"namespace": "tre-run", "verb": "get", "resource": "podtemplates", "name": "tre-run"}]  # fmt: skip
            found = [{"kind": "SelfSubjectAccessReview", "spec": {"resourceAttributes": each}, "status": {"allowed": is_allowed}} for each, is_allowed in zip(attributes, allowed)]
            return 0, "\n".join(json.dumps(each, indent=4) for each in change(found)) + "\n", ""

        for allowed, expected in (((False, False, True), []), ((True, False, True), questions[:1]), ((False, True, True), questions[1:]), ((True, True, True), questions)):
            with self.answers(answers(*allowed)):
                self.assertEqual(self.airlock.allowed(questions), expected)
        args, stdin = self.asked[0]
        self.assertEqual((args, len(self.asked)), (["--as", live_airlock.CONTROLLER, "create", "-f", "-", "-o", "json"], 4))
        self.assertEqual({item["kind"] for item in json.loads(stdin)["items"]}, {"SelfSubjectAccessReview"})
        for wrong in (answers(False, False, False), answers(False, False), answers(False, False, True, change=lambda found: [found[1], found[0], found[2]]), answers(None, False, True), (0, "", ""), (1, "", "x")):
            with self.answers(wrong), self.assertRaises(live_airlock.Stopped):
                self.airlock.allowed(questions)

    def test_the_names_of_the_secrets(self):
        """From the table that the server makes, which has no content of one."""
        with self.answers((0, "tre-data   tre-data-secrets   Opaque   4   3d\ntre        x                  kubernetes.io/tls   2   3d\n", "")):
            self.assertEqual(self.airlock.secret_names(), [("tre-data", "tre-data-secrets"), ("tre", "x")])
        self.assertEqual(self.asked[0][0], ["get", "secrets", "-A", "--no-headers"])

    def test_whose_load_it_is(self):
        """By the transaction of the row, and only from the statement of the superuser."""
        mine = record("postgres", "LOG:  statement: SELECT 'tre-live-check-0 opened', '3', '777';")
        others = record("tre_s_a", "LOG:  statement: SELECT 'tre-live-check-0 opened', '4', '778'") + record("postgres", "LOG:  statement: SELECT 'tre-live-check-1 opened', '5', '779';")
        with self.answers((0, others + mine, ""), (0, "1\n", "")):
            self.assertEqual(self.airlock.opened_with("tre-live-check-0"), 3)
        self.assertIn("generation = 3 AND xmin::text = '777'", str(self.asked[-1]))
        for answers in (((0, others, ""),), ((0, mine, ""), (0, "0\n", "")), ((0, "", ""),)):
            with self.answers(*answers):
                self.assertIsNone(self.airlock.opened_with("tre-live-check-0"))

    def test_a_refusal_of_the_database_and_a_lost_answer(self):
        for status, kind in ((3, live_airlock.Refusal), (2, live_airlock.Stopped), (1, live_airlock.Stopped), (137, live_airlock.Stopped)):
            with self.answers((status, "", "ERROR:  23505: PLAINTEXT")), self.assertRaises(live_airlock.Stopped) as caught:
                self.airlock.open_load("tre-live-check-0")
            self.assertIs(type(caught.exception), kind)
            has(self, str(caught.exception), "SQLSTATE 23505", words=SECRETS)

    def test_an_error_of_kubectl_shows_no_argument(self):
        with self.answers((1, "", "Error from server (NotFound): PLAINTEXT")), self.assertRaises(live_airlock.Stopped) as caught:
            live_airlock.kubectl("-n", "tre-run", "get", "pods", "PLAINTEXT-1", stdin="PLAINTEXT")
        has(self, str(caught.exception), "kubectl get pods ended with 1", "NotFound", words=SECRETS)

    def test_what_the_deployment_says_is_asked_within_the_time_that_is_left(self):
        given = []

        def run(command, **options):
            given.append(options["timeout"])
            return subprocess.CompletedProcess(command, 0, json.dumps({"items": []}), "")

        for ask in (self.airlock.drain_setting, self.airlock.has_controller):
            with mock.patch.object(live_check.subprocess, "run", run), live_airlock.CLOCK.within(5):
                ask()
        self.assertGreaterEqual(len(given), 3)
        self.assertLessEqual(max(given), 5)
        # Deadline-capped TimeoutExpired becomes Late (with partial stdout), while a command timeout with polling budget remaining stays TimeoutExpired.
        now = [100.0]

        def fake_run(cmd, timeout=None, **_):
            now[0] += timeout
            raise live_check.subprocess.TimeoutExpired(cmd, timeout, output=b"partial-secret")

        with mock.patch.object(live_airlock.time, "monotonic", lambda: now[0]), mock.patch.object(live_check.subprocess, "run", fake_run):
            with live_airlock.CLOCK.within(2.5):
                with self.assertRaises(live_airlock.Late) as caught:
                    live_airlock.kubectl("-n", "traefik", "logs", "traefik-1", timeout=60)
                self.assertEqual(caught.exception.stdout, b"partial-secret")
            now[0] = 100.0
            with live_airlock.CLOCK.within(120):
                with self.assertRaises(live_check.subprocess.TimeoutExpired):
                    live_airlock.kubectl("-n", "traefik", "logs", "traefik-1", timeout=60)

    def test_logs_of_keeps_partial_output_as_raw(self):
        """Timed-out or failed run logs via Airlock.logs_of keep partial output as safe.Raw so a UUID-shaped credential is measured, never printed verbatim."""
        secret_uuid = "12345678-1234-4321-8765-123456789abc"
        run_pod = {"metadata": {"name": "run-1"}, "spec": {"initContainers": [{"name": "run"}], "containers": []},
                   "status": {"initContainerStatuses": [{"name": "run", "state": {"running": {}}}]}}
        for error in (
            live_check.subprocess.TimeoutExpired(["kubectl", "logs"], 60, output=secret_uuid.encode()),
            live_check.subprocess.CompletedProcess(["kubectl", "logs"], 1, secret_uuid, "err"),
        ):
            with self.subTest(kind=type(error).__name__):
                def run_fail(cmd, error=error, **_):
                    if isinstance(error, Exception):
                        raise error
                    return error

                with mock.patch.object(live_check.subprocess, "run", run_fail):
                    found = self.airlock.logs_of(run_pod)
                self.assertIsInstance(found["run"], live_airlock.safe.Raw)
                out = io.StringIO()
                report = live_airlock.Said(live_check.Report())
                with contextlib.redirect_stdout(out), self.assertRaises(live_check.Unsafe):
                    report.check("nothing of the run is in its log", not any(found.values()), found, unsafe=True)
                self.assertNotIn(secret_uuid, out.getvalue())

    def test_passes_are_counted_once_and_only_new_ones(self):
        query = "SELECT x FROM airlock.submission ORDER BY submission.submitted_at"
        log = (record("tre_airlock", f"LOG:  statement: {query}", "2030-01-01 10:00:01.000") + record("tre_airlock", f"LOG:  statement: {query}", "2030-01-01 10:00:11.000")
               + record("tre_airlock", f"LOG:  duration: 1 ms  plan:\n\tQuery Text: {query}", "2030-01-01 10:00:11.001") + record("tre_s_x", f"LOG:  statement: {query}", "2030-01-01 10:00:12.000")
               + record("tre_airlock", f"LOG:  statement: {query}", "2030-01-01 10:00:21.000"))  # fmt: skip
        with self.answers((0, log, "")):
            self.assertEqual(self.airlock.passes_since("2030-01-01 10:00:01.000"), 2)
        self.assertEqual(self.asked[0][0][-2], "FROM airlock.submission ORDER BY submission.submitted_at")

    def test_what_a_program_says_is_read_from_its_own_statement(self):
        """All of it, with the role and the address of each connection, whoever sent it: another role is what these tests look for. Also what has nothing in it, and no plan and no submission."""
        export = live_airlock.Export("tre-live-check-0", 1, "x")
        text = base64.b64encode(b"[1]").decode()
        log = (record("tre_s_a", "LOG:  statement: INSERT INTO airlock.submission (code) VALUES ('MARKER, KEY = \"tre-live-check-0\", 1')") + record("tre_r_a", "LOG:  statement: SELECT 'tre-live-check-0 started bnVsbA=='")
               + record("tre_r_a", f"LOG:  statement: SELECT 'tre-live-check-0 probed {text}'") + record("tre_r_a", "LOG:  duration: 1 ms  plan:\n\tQuery Text: SELECT 'tre-live-check-0 probed '")
               + record("tre_r_b", "LOG:  statement: SELECT 'tre-live-check-0 was told bnVsbA=='", client="10.1.1.8") + record("tre_r_a", "LOG:  statement: SELECT 'tre-live-check-0 row' FROM generate_series(1, 5)")
               + record("tre_r_a", "LOG:  duration: 1 ms  plan:\n\tQuery Text: SELECT 'tre-live-check-0 row' FROM generate_series(1, 5)") + record("tre_r_a", "LOG:  statement: SELECT 'tre-live-check-0 value'::int")
               + record("tre_r_a", "ERROR:  invalid input syntax for type integer: \"tre-live-check-0 value\"\tSTATEMENT:  SELECT 'tre-live-check-0 value'::int")
               + record("tre_r_a", "LOG:  statement: SELECT 'tre-live-check-1 started bnVsbA=='") + record("tre_s_a", "LOG:  statement: SELECT 'tre-live-check-0 started bnVsbA=='", client="10.1.1.9"))  # fmt: skip
        with self.answers((0, log, "")):
            self.assertEqual(self.airlock.said(export), [("started", "tre_r_a", "10.1.1.7", None), ("probed", "tre_r_a", "10.1.1.7", [1]), ("was told", "tre_r_b", "10.1.1.8", None),
                                                          ("row", "tre_r_a", "10.1.1.7", None), ("value", "tre_r_a", "10.1.1.7", None), ("started", "tre_s_a", "10.1.1.9", None)])
        self.assertEqual(self.asked[0][0][-2], "tre-live-check-0 ")

    def test_starts_are_counted_from_the_events(self):
        def event(kind, name, uid, reason, path=None, count=1):
            return {"involvedObject": {"kind": kind, "name": name, "uid": uid} | ({"fieldPath": path} if path else {}), "reason": reason, "count": count}

        events = [event("Job", "run-1", "j1", "SuccessfulCreate"), event("Pod", "run-1-a", "p1", "Started", "spec.initContainers{run}", 2), event("Pod", "run-1-a", "p1", "Started", "spec.containers{collect}"),
                  event("Job", "run-1", "j2", "SuccessfulCreate"), event("Pod", "run-1-b", "p2", "Scheduled"), event("Pod", "run-10-a", "p3", "Started", "spec.initContainers{run}")]  # fmt: skip
        with self.answers((0, json.dumps({"items": events}), "")):
            self.assertEqual(self.airlock.started("1"), ({"p1", "p2"}, 2))


class ProgramTest(unittest.TestCase):
    """The programs themselves, with a psql that answers as this says."""

    def run_program(self, body, psql, given=None):
        """(its exit status, what it asked psql, what it wrote)"""
        with tempfile.TemporaryDirectory() as folder:
            path = shutil.which("python3")
            stub = f"""#!{path}
import os, sys
folder = {folder!r}
with open(folder + "/asked", "a") as file:
    file.write(sys.argv[-1] + "\\n")
number = len(open(folder + "/asked").readlines())
{psql}
"""
            for name, text in (("psql", stub), ("sleep.py", "")):
                with open(f"{folder}/{name}", "w") as file:
                    file.write(text)
            os.chmod(f"{folder}/psql", 0o755)
            code = live_airlock.program("tre-live-check-0", 5, body, given).replace("time.sleep(1)", "time.sleep(0.01)")
            done = run_apart(path, "-I", "-c", code, env={"PATH": folder, "TRE_OUT": folder, "PGHOST": "127.0.0.1", "PGPORT": "1"})
            self.assertEqual(measured(done)[1], "nothing on stderr")
            with open(f"{folder}/asked") as asked, open(f"{folder}/counts-5.csv") as counts:
                self.assertTrue(counts.read() == "n\n20\n")
                return done.returncode, asked.read().splitlines()

    def test_a_program_goes_on_only_when_it_was_told(self):
        """Each question fails first. That is no answer, and what it says is said until it arrived."""
        status, asked = self.run_program(live_airlock.WAITS, "answers = [(2, ''), (0, ''), (2, 't'), (0, 'f'), (0, 't'), (1, ''), (0, '')]\nstatus, out = answers[number - 1]\nprint(out)\nsys.exit(status)")
        self.assertEqual((status, len(asked)), (0, 7))
        self.assertTrue(all("started" in line for line in asked[:2]) and all("pg_locks" in line for line in asked[2:5]) and all("was told" in line for line in asked[5:]))

    def test_a_question_that_nobody_answers_is_asked_again(self):
        """The first psql hangs, as when the packets of its connection are dropped. The last statement of a long program has all the time that it wants."""
        with mock.patch.object(live_airlock, "PRELUDE", live_airlock.PRELUDE.replace("seconds=20", "seconds=0.5")):
            status, asked = self.run_program(live_airlock.WAITS, "import time\nif number == 1:\n    time.sleep(30)\nprint('t' if number == 3 else '')")
        self.assertEqual((status, len(asked), sum("started" in line for line in asked)), (0, 4, 2))
        self.assertTrue('ask("SELECT pg_sleep(600)", None)' in live_airlock.NOISE)

    def test_the_probe_has_one_outcome_for_each_target(self):
        given = zlib.compress(json.dumps({"targets": [("127.0.0.1", 1), ("127.0.0.1", 2), ("no address", 1)], "names": ["localhost"]}).encode())
        _, asked = self.run_program(live_airlock.PROBES, "print('t')", given)
        [said] = [json.loads(base64.b64decode(line.split()[-1].strip("'"))) for line in asked if " probed " in line]
        self.assertEqual([said["kinds"][number] for number in said["outcomes"]][:2], ["ECONNREFUSED"] * 2)
        self.assertEqual((len(said["outcomes"]), said["database"], said["names"]), (3, "ECONNREFUSED", {"localhost": "an address"}))
        self.assertFalse(live_check.was_blocked([said["kinds"][number] for number in said["outcomes"]][2]))

    def test_the_programs_fit_into_a_submission(self):
        with self.assertRaisesRegex(live_check.CannotCheck, "too long"):
            live_airlock.program("x", 1, live_airlock.PROBES, secrets.token_bytes(30000))
        code = live_airlock.program("x", 1, live_airlock.PROBES, secrets.token_bytes(9000))
        compile(code, "x", "exec")
        for body in PROGRAMS.keys() - {live_airlock.COUNTS}:
            compile(live_airlock.program("x", 1, body, b"x"), "x", "exec")

    def test_the_program_for_psql(self):
        """Its marker is a comment, and nothing of it is another language. A count below the threshold of the contract is in no line of what it writes."""
        first, second, *more = live_airlock.program("a-marker", 7, live_airlock.COUNTS).splitlines()
        self.assertEqual((first, more, live_airlock.entrypoint_of(live_airlock.COUNTS)), ("-- a-marker", [], "psql"))
        self.assertRegex(second, r"^\\copy \(SELECT .* HAVING count\(\*\) >= 10 ORDER BY 1\) TO 'by-year-7\.csv' CSV HEADER$")
        self.assertEqual({live_airlock.entrypoint_of(body) for body in PROGRAMS.keys() - {live_airlock.COUNTS}}, {"python3"})


if __name__ == "__main__":
    unittest.main()
