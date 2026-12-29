"""Runs from their reservation to their end, with the shipped controller and both databases.

verify_airlock_controller.py runs this beside the databases, as verify_airlock_tre_db.py runs
airlock_run_cases.py. Kubernetes is in memory here: its Jobs change only when a case says so, so that
a pass can be stopped before each single step. The test of the same name has a real API server too.

The controller logs in over another network than the pods, because the evidence counts every login
from the address of a pod.
"""
import contextlib
import copy
import datetime
import functools
import hashlib
import itertools
import json
import logging
import os
import pathlib
import re
import sys
import threading
import time
import uuid
from unittest import mock

import airlock_run_cases as base
from airlock_run_cases import LOGINS, PASSWORDS, RECORDS, SAID, WAIT, check, login, now, one, rows

# airlock_run_cases.py has made the modules of the chart importable.
import airlock_check  # isort: skip
import airlock_controller  # isort: skip
import airlock_evidence  # isort: skip
import airlock_execution  # isort: skip
import airlock_kubernetes  # isort: skip
import airlock_runs  # isort: skip
import psycopg2  # isort: skip
import safe  # isort: skip
import tre_db  # isort: skip
from airlock_kubernetes import NoAnswer, spec_sha256  # isort: skip

TEMPLATE = json.loads(pathlib.Path("/files/template.json").read_text())
PEOPLE = [f"person-{number}" for number in range(600)]
CLASS = "synthetic-and-open-only"
SETTINGS = base.SETTINGS | {"allowedUsers": PEOPLE, "dataClassification": CLASS, "tre": base.SETTINGS["tre"] | {"host": "tre-for-the-controller"}}
CODE = "SELECT 'CODE-MARKER'"
IN_REVIEW = "in review", None, None
# What a run writes here unless a case says something else: the check has nothing against it, and it has the marker of all outputs.
GOOD = {"counts.csv": f"label,n\n{base.OUTPUT},20\n".encode()}
CHECKER = pathlib.Path("/files/airlock_check.py")
# In the name of each file and column that the check sees below, and in no line of the log.
NAMED = "zanzibar"
NO_POD = "nothing was collected, and the pod is not there"
CUT = "its roles had been closed before, and nothing was collected"
STEPS = {"template", "jobs", "job", "pods", "create_job", "delete_job"}

people = iter(PEOPLE)


class Killed(BaseException):
    """The process ends here: no `except Exception` of the controller sees it."""


class Broken(BaseException):
    """The test itself does not hold. No `except Exception` of the controller, or of a case, takes it for a stop. Its text is a fixed one."""

    is_safe = True


# Where the programs of the chart are, for the names of the steps.
PROGRAMS = {"airlock_controller.py", "airlock_execution.py", "airlock_runs.py", "airlock_evidence.py", "tre_db.py"}


class Steps:
    """Names each request that a controller sends to a database or to Kubernetes, and stops it at one of them.

    `killed`: before the request, and the process is gone. `unanswered`: the request is not sent, and that is
    an error. `lost`: it is sent, and that is an error too, because the reply is lost. `the lock`: just before
    it the connection with the lock ends, another controller makes a whole pass, and then this one goes on.

    `stopped` only when it has happened: a reply can be lost only when there was one, and the lock is gone only when
    the other controller has made its whole pass.

    A step is (the functions of the chart that lead to it and how the request begins, the how manieth of these).
    So what the chart asks at another place, or anew, is a step of its own.
    """

    def __init__(self, how=None, at=None, takes_over=None):
        self.how, self.at, self.taken, self.stopped, self.takes_over = how, at, [], False, takes_over

    def take(self, what, do, lose, error):
        frame, names = sys._getframe(1), []
        while frame:
            if pathlib.Path(frame.f_code.co_filename).name in PROGRAMS and frame.f_code.co_name not in ("run_once", "__enter__", "<module>"):
                names.append(frame.f_code.co_name)
            frame = frame.f_back
        what = f"{'/'.join(reversed(names)) or 'run_once'}: {what}"
        step = what, sum(what == other for other, _ in self.taken) + 1
        self.taken.append(step)
        if step != self.at:
            return do()
        if self.how == "killed":
            self.stopped = True
            raise Killed
        if self.how == "the lock":
            self.takes_over()
            self.stopped = True
            return do()
        if self.how == "lost":
            try:
                do()
            except (psycopg2.Error, NoAnswer) as problem:
                # An error is a reply as well, but only what is asked again until it is there may have one.
                if not any(polls in what for polls in POLLING):
                    raise Broken("a request whose reply should be lost was refused") from problem
        lose()
        self.stopped = True
        raise error


steps = Steps()


class Cursor(psycopg2.extensions.cursor):
    def execute(self, sql, values=None):
        text = sql if isinstance(sql, str) else sql.as_string(self.connection)
        what = re.sub("[0-9a-f]{32}", "<id>", " ".join(text.split()[:4]))
        return steps.take(what, lambda: super(Cursor, self).execute(sql, values), self.connection.close, psycopg2.OperationalError("lost"))

    def _unknown(self, *_, **__):
        raise Broken("the controller asks a database in a way that these cases do not see")

    executemany = callproc = copy_from = copy_to = copy_expert = _unknown


class Connection(psycopg2.extensions.connection):
    """A rollback is no step: what it would undo is undone without it as well."""

    def __init__(self, *args, **options):
        super().__init__(*args, **options)
        self.cursor_factory = Cursor

    def commit(self):
        return steps.take("COMMIT", super().commit, self.close, psycopg2.OperationalError("lost"))


class Cluster:
    """tre-run, with what the Job controller, the garbage collector and the kubelet do when a case asks.

    Its answers have the form that the client asks of a real one. It has no quota, no policy, no Role, no list
    in parts and no other namespace: whether a Job is admitted, and whether the controller may ask at all,
    shows in k3s only, in `the_role`, `the_quota`, `stopped_in_the_middle` and the live tests of
    verify_airlock_controller.py. What the client makes of an answer is in test_tre_airlock_execution.py.
    """

    def __init__(self):
        self.spec, self.all_jobs, self.all_pods = copy.deepcopy(TEMPLATE), {}, {}
        # How often a Job was asked for, the names of those that arrived, the calls that get no answer, and whether a case made an object that no server has.
        self.asked, self.posted, self.down, self.odd = 0, [], set(), False

    def _ask(self, what, do):
        if what in self.down:
            raise NoAnswer("503")
        return steps.take(what, do, lambda: None, NoAnswer("lost"))

    # As airlock_kubernetes.Kubernetes

    def template(self):
        return self._ask("template", lambda: self._read(as_listed("tre-run", template=self.spec) | {"kind": "PodTemplate", "apiVersion": "v1"}, lambda client: client.template()))

    def jobs(self):
        self.collects_garbage()
        listed = [{"metadata": {"name": name, "namespace": "tre-run"}} for name in self.all_jobs]
        return self._ask("jobs", lambda: self._read({"kind": "PartialObjectMetadataList", "apiVersion": "meta.k8s.io/v1", "metadata": {}, "items": listed}, lambda client: client.jobs()))

    def job(self, execution):
        return self._ask("job", lambda: self._read(self.all_jobs[f"run-{execution}"], lambda client: client.job(execution)) if f"run-{execution}" in self.all_jobs else None)

    def pods(self, execution):
        return self._ask("pods", lambda: self._read(
            {"kind": "PodList", "apiVersion": "v1", "metadata": {}, "items": [pod.found for pod in self.all_pods.values() if pod.execution == execution]}, lambda client: client.pods(execution)))  # fmt: skip

    def _read(self, found, read):
        """What the client of the chart makes of this object. A case says so when it is one that the client must not take."""
        try:
            return read(Reads(found))
        except NoAnswer:
            if self.odd:
                raise
            raise Broken("the stand-in for Kubernetes answers in another form than a server") from None

    def create_job(self, job):
        self.asked += 1
        given = {job["spec"]["template"]["metadata"]["annotations"][f"tre-airlock/{name}-password"] for name in ("reader", "writer")}
        if len(given) != 2 or not given <= PASSWORDS:
            raise Broken("the passwords of a Job are not those that were noted when its roles were made")
        self._ask("create_job", lambda: self.arrives(job))

    def delete_job(self, name):
        self._ask("delete_job", lambda: self.gone(name))

    # What happens to it

    def arrives(self, job):
        name = job["metadata"]["name"]
        if name in self.all_jobs:
            raise NoAnswer("409 AlreadyExists")
        if job["spec"]["template"]["spec"] != self.spec["spec"]:
            raise NoAnswer("422 Invalid")
        self.posted.append(name)
        self.all_jobs[name] = copy.deepcopy(job) | {"metadata": job["metadata"] | {"uid": str(uuid.uuid4())}, "status": {}}

    def gone(self, name):
        """The Job at once, and its pods later."""
        self.all_jobs.pop(name, None)
        for pod in self.all_pods.values():
            if f"run-{pod.execution}" == name:
                pod.found["metadata"]["deletionTimestamp"] = stamp()

    def collects_garbage(self):
        self.all_pods = {key: pod for key, pod in self.all_pods.items() if "deletionTimestamp" not in pod.found["metadata"]}

    def job_ends(self, name):
        self.all_jobs[name]["status"] = {"conditions": [{"type": "Failed", "status": "True"}]}

    def launch(self, export=None):
        """The pod of the Job of this export, or of the only Job."""
        [name] = [f"run-{execution_of(export)}"] if export else self.all_jobs
        pod = Pod(self, self.all_jobs[name])
        self.all_pods[pod.pod] = pod
        return pod


class Reads(airlock_kubernetes.Kubernetes):
    """The client of the chart, with this in place of each answer of a server."""

    def __init__(self, found):
        self.found = found

    def _ask(self, *_, room=0, **__):
        return copy.deepcopy(self.found), room


def as_listed(name, **parts):
    return {"metadata": {"name": name, "namespace": "tre-run", "uid": str(uuid.uuid4())}} | parts


def stamp(moment=None):
    """As Kubernetes writes it."""
    return (moment or now()).strftime("%Y-%m-%dT%H:%M:%SZ")


class Pod(base.Run):
    """The pod of a run, with the launcher and the collector as they behave towards the database."""

    def __init__(self, cluster, job):
        inner = copy.deepcopy(job["spec"]["template"])
        self.cluster, self.annotations = cluster, {name.removeprefix("tre-airlock/"): value for name, value in inner["metadata"]["annotations"].items()}
        self.execution, self.pod, self.connections = inner["metadata"]["labels"]["tre-airlock/execution"], str(uuid.uuid4()), 0
        self.reader, self.writer = self.annotations["reader"], self.annotations["writer"]
        self.passwords = self.annotations["reader-password"], self.annotations["writer-password"]
        owner = {"apiVersion": "batch/v1", "kind": "Job", "name": job["metadata"]["name"], "uid": job["metadata"]["uid"]}
        self.found = {
            "metadata": inner["metadata"] | {"uid": self.pod, "name": f"{job['metadata']['name']}-x", "namespace": "tre-run", "ownerReferences": [owner]}, "spec": inner["spec"] | {"nodeName": "node"},
            "status": {"phase": "Pending", "startTime": stamp(), "podIPs": [{"ip": base.ADDRESS}], "initContainerStatuses": [], "containerStatuses": []},
        }  # fmt: skip
        self.state("run", running={})
        self.state("collect", waiting={})

    def state(self, name, **state):
        kind = "initContainerStatuses" if name == "run" else "containerStatuses"
        self.found["status"][kind] = [{"name": name, "restartCount": 0, "state": state}]

    def ends(self, name, status):
        self.state(name, terminated={"exitCode": status, "startedAt": stamp(), "finishedAt": stamp()})
        if name == "collect" or status:
            self.found["status"]["phase"] = "Failed"
            if f"run-{self.execution}" in self.cluster.all_jobs:
                self.cluster.job_ends(f"run-{self.execution}")

    def starts(self, code=None):
        """The launcher claims, with the hash of what the pod has."""
        code = self.annotations["code"] if code is None else code
        with contextlib.closing(self.read()) as own:
            rows(f"SELECT airlock.start_run('{self.pod}', {self.annotations['generation']}, '{self.annotations['entrypoint']}', '{hashlib.sha256(code.encode()).hexdigest()}')", connection=own)
        return self

    def sends(self, *statements):
        with contextlib.closing(self.read()) as own:
            for statement in statements:
                rows(statement, connection=own)
        return self

    def writes(self, outputs=GOOD):
        """`run` has ended well, and the collector sends the files."""
        self.ends("run", 0)
        self.state("collect", running={})
        self.collects(outputs)
        return self

    def whole(self, outputs=GOOD):
        return self.starts().sends(self.annotations["code"]).writes(outputs)


# The records


def submit(code=CODE, person=None):
    """An export that waits, of a person who has no other one."""
    return one("SELECT airlock.take_in(gen_random_uuid(), %s, %s, now(), 'psql', 'Counts by year for the report', %s, NULL)::text", person or next(people),
               f"tre_s_{'0' * 24}_{'0' * 8}", psycopg2.Binary(code.encode()), connection=RECORDS)  # fmt: skip


def state(export):
    """state, reason and detail."""
    [found] = rows("SELECT s.state, s.word, f.detail FROM airlock.export_state s LEFT JOIN airlock.failure f ON f.export_id = s.id WHERE s.id = %s", export, connection=RECORDS)
    return found


def execution_of(export):
    found = rows("SELECT execution FROM airlock.execution WHERE export_id = %s", export, connection=RECORDS)
    return found[0][0] if found else None


def result(export):
    names = ("job_uid", "pod_uid", "pod_addresses", "exit_code", "started_at", "finished_at", "data_after", "log")
    found = rows(f"SELECT {', '.join(name + ('::text' if name.endswith('uid') or name == 'pod_addresses' else '') for name in names)} FROM airlock.result WHERE export_id = %s",
                 export, connection=RECORDS)  # fmt: skip
    return dict(zip(names, found[0])) if found else None


def deadline_passes(export):
    """The only change of a record in these cases, by the superuser: time cannot be waited for."""
    rows("ALTER TABLE airlock.execution DISABLE TRIGGER append_only", connection=RECORDS)
    rows("UPDATE airlock.execution SET deadline = clock_timestamp() WHERE export_id = %s", export, connection=RECORDS)
    rows("ALTER TABLE airlock.execution ENABLE TRIGGER append_only", connection=RECORDS)


# Independent of airlock_runs.IS_OPEN so a defect in the production predicate cannot hide from this check.
ROLE_IS_OPEN = "(rolcanlogin OR EXISTS (SELECT 1 FROM pg_stat_activity WHERE usename = rolname))"


def left(execution):
    """What there is of a run in the TRE database: open roles, and rows."""
    roles = [role for [role] in rows(f"SELECT rolname FROM pg_roles WHERE rolname ~ %s AND {ROLE_IS_OPEN}", f"^tre_[rw]_{execution}$")]
    counts = [one(f"SELECT count(*) FROM airlock.{table} WHERE {column} = %s", prefix + execution)
              for table, column, prefix in (("claim", "reader_role", "tre_r_"), ("collection", "writer_role", "tre_w_"), ("output", "writer_role", "tre_w_"))]  # fmt: skip
    return roles, *counts


def roles_ever(execution):
    return one("SELECT count(*) FROM pg_roles WHERE rolname IN (%s, %s)", f"tre_r_{execution}", f"tre_w_{execution}")


@contextlib.contextmanager
def load():
    """A load that is open here and sealed afterwards. The restart in between is that of the operator."""
    number = one("SELECT airlock.open_load()")
    try:
        yield number
    finally:
        rows("SELECT airlock.close_load(%s, 'data', '1', 'words 1')", number)
        rows("UPDATE airlock.dataset SET sealed_at = clock_timestamp(), data_classification = %s WHERE generation = %s", CLASS, number)


# The controllers


def new(cluster, drain=False, **settings):
    return airlock_controller.Controller(SETTINGS | settings, {name: os.environ[name] for name in airlock_controller.PASSWORDS}, drain, cluster)


@contextlib.contextmanager
def at_work(cluster=None, **options):
    """(the controller that holds the lock, its Kubernetes)"""
    controller = new(cluster or Cluster(), **options)
    try:
        yield controller, controller.kubernetes
    finally:
        controller.close()


def passes(controller, count=1):
    for _ in range(count):
        if not controller.run_once():
            raise safe.Failed("another controller has the lock")


def loses_the_lock(controller):
    if not one("SELECT pg_terminate_backend(%s, 5000)", controller.records.get_backend_pid(), connection=RECORDS):
        raise safe.Failed("the connection with the lock did not end")


def cannot_log_in(what, role, password):
    """The server says so of this role, and takes another login over the same way."""
    login("tre_broker", os.environ["TRE_BROKER_PASSWORD"]).close()
    try:
        login(role, password).close()
        said = "it was let in"
    except psycopg2.OperationalError as error:
        said = str(error)
    check(f"{what}: its launcher cannot log in", f'FATAL:  role "{role}" is not permitted to log in' in said, said)


def ends_with(what, export, reason, detail):
    found = state(export)
    check(f"{what}: {reason}, {detail}", found == ("failed", reason, detail), found)


def waits_for_review(what, export):
    found = state(export), one("SELECT count(*) FROM airlock.bundle WHERE export_id = %s", export, connection=RECORDS)
    check(f"{what}: it waits in review, with a bundle", found == (IN_REVIEW, 1), found)


def checked(export):
    """What the records have of the outputs and of the check: ([(number, name, content)], the hash of the program that checked, the findings)."""
    outputs = [(number, name, bytes(content)) for number, name, content in rows("SELECT number, name, content FROM airlock.output WHERE export_id = %s ORDER BY number", export, connection=RECORDS)]
    [(checker, findings)] = rows("SELECT checker_sha256, findings FROM airlock.check_result WHERE export_id = %s", export, connection=RECORDS)
    return outputs, bytes(checker), findings


@contextlib.contextmanager
def seen_by_the_check():
    """[{name: bytes}] of each call of the check, as they were at that moment. It is the real one that answers."""
    real, seen = airlock_check.check, []

    def noted(files):
        seen.append({name: bytes(content) for name, content in files.items()})
        return real(files)

    with mock.patch.object(airlock_check, "check", noted):
        yield seen


def cleaned_up(what, cluster, export, claims=1, collections=1):
    execution = execution_of(export)
    found = left(execution), [name for name in cluster.all_jobs if name.endswith(execution)]
    check(f"{what}: no role is open, no Job and no output is left, and the claim and the collection stay", found == (([], claims, collections, 0), []), found)


# The cases


def a_good_run():
    export = submit()
    with at_work() as (controller, cluster):
        passes(controller)
        execution = execution_of(export)
        [audit_file, image, data, template, seconds] = rows(
            "SELECT audit_file, image, data, template_sha256, extract(epoch FROM deadline - at)::integer FROM airlock.execution WHERE export_id = %s", export, connection=RECORDS)[0]
        check("the reservation has the file of the log, the image of `run`, the newest generation, the hash of the template and the deadline",
              audit_file == one("SELECT pg_current_logfile()").rsplit("/", 1)[-1] and image == TEMPLATE["spec"]["initContainers"][0]["image"] and bytes(template) == spec_sha256(TEMPLATE["spec"])
              and data == {"generation": base.newest(), "dataset": "data", "dataset_version": "1", "vocabulary_version": "words 1", "data_classification": CLASS}
              and abs(seconds - TEMPLATE["spec"]["activeDeadlineSeconds"] - 900) <= 5, (audit_file, image, data, seconds))  # fmt: skip
        log = b"".join(path.read_bytes() for path in sorted(base.AUDIT.glob("audit-*.log")) if path.name >= audit_file).decode()
        check("the log has the first mark, and after it the two roles",
              0 < log.find(f"statement: SELECT 'airlock begin {execution}'") < log.find(f'CREATE ROLE "tre_r_{execution}"'), execution)  # fmt: skip
        annotations = cluster.all_jobs[f"run-{execution}"]["spec"]["template"]["metadata"]["annotations"]
        # As the server itself says, and not as the controller found it.
        address = one("SELECT host(inet_server_addr())", connection=controller.tre)
        check("the Job has the eight annotations", {name: value for name, value in annotations.items() if "password" not in name} == {
            "tre-airlock/database": address, "tre-airlock/generation": str(base.newest()), "tre-airlock/entrypoint": "psql", "tre-airlock/code": CODE,
            "tre-airlock/reader": f"tre_r_{execution}", "tre-airlock/writer": f"tre_w_{execution}"} and len(annotations) == 8)  # fmt: skip
        [limits] = rows("SELECT rolconnlimit, extract(epoch FROM rolvaliduntil)::bigint, rolconfig FROM pg_roles WHERE rolname = %s", f"tre_r_{execution}")
        until = one("SELECT extract(epoch FROM deadline)::bigint FROM airlock.execution WHERE export_id = %s", export, connection=RECORDS)
        check("the reader has the limits of a session and the deadline of the reservation",
              limits[0] == 5 and abs(limits[1] - until) <= 1 and {"statement_timeout=5min", "temp_file_limit=1GB"} <= set(limits[2]), limits)  # fmt: skip
        passes(controller, 2)
        check("while its pod waits for a node nothing changes, and no second Job is asked for", (state(export)[0], len(cluster.posted), len(cluster.all_jobs)) == ("running", 1, 1))
        pod = cluster.launch()
        pod.starts().sends(CODE, "SELECT count(*) FROM cdm.person")
        passes(controller)
        check("nor while the program runs", state(export)[0] == "running" and len(left(execution)[0]) == 2, state(export))
        # The order of the bytes is not that of a dictionary, which has `ab` before `a_c`. And one file has what a reader of tables would not
        # give back: a character of more than one byte, quotes that no cell needs, both ends of a line and none at the end.
        files = {f"{NAMED}-ab.csv": "gender,age_mean,n\r\n\"männlich\",41.5,20\nx,,0".encode(), f"{NAMED}-a_c.json": b'[{"year": 2020, "n": 1200}, {"year": null, "n": 11}]'}
        pod.writes(files)
        with seen_by_the_check() as seen:
            passes(controller)
        waits_for_review("a good run", export)
        check("the check saw every byte of both files, once", seen == [files], len(seen))
        cleaned_up("a good run", cluster, export)
        found = result(export)
        check("the records keep the Job, the pod, its address, its status, its times and the data",
              (found["pod_uid"], found["pod_addresses"], found["exit_code"], found["data_after"]) == (pod.pod, f"{{{base.ADDRESS}}}", 0, data)
              and found["job_uid"] == pod.found["metadata"]["ownerReferences"][0]["uid"] and found["started_at"] <= found["finished_at"], found | {"log": "..."})  # fmt: skip
        judged = airlock_evidence.judge(bytes(found["log"]), execution, [base.ADDRESS], pod.pod)
        check("and the evidence, which gives the statements of the program", [statement.text for statement in judged] == [CODE, "SELECT count(*) FROM cdm.person"], judged)
        a_bundle(export, files)
        passes(controller, 2)
        check("what waits in review stays as it is", (state(export), len(cluster.posted)) == (IN_REVIEW, 1), state(export))
        check("and the bundle as well", one("SELECT count(*) FROM airlock.bundle WHERE export_id = %s", export, connection=RECORDS) == 1)


def a_bundle(export, files):
    """What a reviewer will read is what the collector sent, byte for byte, and the manifest names it by its hashes."""
    ordered = [(number, name, files[name]) for number, name in enumerate(sorted(files, key=str.encode), 1)]
    outputs, checker, findings = checked(export)
    check("the records keep each file as it was sent, in the order of the bytes of the names", outputs == ordered, len(outputs))
    program = hashlib.sha256(CHECKER.read_bytes()).hexdigest()
    check("and the hash of the program that checked them, which found nothing", (checker.hex(), findings) == (program, []), findings)
    [(manifest, as_stored)] = rows("SELECT manifest, encode(airlock.bundle_sha256(export_id), 'hex') FROM airlock.bundle WHERE export_id = %s", export, connection=RECORDS)
    told = json.loads(manifest)
    check("the manifest names the export, the run, the program that checked and each file", (told["export"]["id"], told["execution"]["execution"], told["checker_sha256"], told["outputs"]) == (
        export, execution_of(export), program, [{"number": number, "name": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()} for number, name, content in ordered]))  # fmt: skip
    check("and the stored bytes still give it", as_stored == hashlib.sha256(manifest.encode()).hexdigest())


def what_the_check_finds():
    """Each reason of the check: the first one in the order of the contract ends the export, and all findings and the files are on record."""
    # The names of a count, of a period and of no kind.
    n, year, person = (f"{NAMED}_{name}" for name in ("n", "year", "person_id"))
    small, column, value, broken = ({"reason": reason, "column": name} for reason, name in (("small-count", n), ("columns", person), ("values", year), ("form", "")))
    a, b, c, b_json = (f"{NAMED}-{name}" for name in ("a.csv", "b.csv", "c.csv", "b.json"))
    good, bad = f"{n}\n11\n", f"{n}\n\u200b20\n"
    for reason, texts, found in (
        ("small-count", {a: f"{n}\n3\n"}, [(a, small)]), ("columns", {a: f"{person},{n}\n1,20\n"}, [(a, column)]),
        ("values", {a: f"{year},{n}\n2020-03-04,20\n"}, [(a, value)]), ("form", {a: bad}, [(a, broken)]),
        # Without its space it would pass.
        ("values", {a: f"{year}\r\n 2020"}, [(a, value)]),
        # The files that pass are on record as well, and the finding that decides is not the first one.
        ("values", {a: f"{n}\n3\n", b: good, c: f"{year},{n}\n2020-03-04,5\n"}, [(a, small), (c, small), (c, value)]),
        ("columns", {a: f"{year}\n2020-03-04\n", b: f"{n},{person}\n3,1\n"}, [(a, value), (b, column), (b, small)]),
        ("form", {a: f"{n},{person}\n3,1\n", b_json: "[" * 200000}, [(a, column), (a, small), (b_json, broken)]),
    ):  # fmt: skip
        files = {name: text.encode() for name, text in texts.items()}
        what, export = f"a run whose files are refused with {reason}, with {', '.join(files)}", submit()
        with at_work() as (controller, cluster):
            passes(controller)
            cluster.launch().whole(files)
            with seen_by_the_check() as seen:
                passes(controller)
            ends_with(what, export, reason, "see airlock.check_result.findings")
            check(f"{what}: the check saw every byte of them, once", seen == [files], len(seen))
            outputs, checker, findings = checked(export)
            check(f"{what}: all of them are on record", sorted((each["file"], each["reason"], each.get("column", "")) for each in findings)
                  == sorted((file, each["reason"], each["column"]) for file, each in found), findings)  # fmt: skip
            check(f"{what}: with the files and the hash of the program", (outputs, checker) == (
                [(number, name, files[name]) for number, name in enumerate(sorted(files), 1)], hashlib.sha256(CHECKER.read_bytes()).digest()), len(outputs))
            check(f"{what}: and no bundle", not rows("SELECT 1 FROM airlock.bundle WHERE export_id = %s", export, connection=RECORDS))
            cleaned_up(what, cluster, export)
    # The stack of a thread is smaller than that of the process.
    said = []
    thread = threading.Thread(target=lambda: said.append(airlock_check.check({"a.json": b"[" * 200000})))
    thread.start()
    thread.join(30)
    check("200,000 brackets are no table in a thread either", [finding["reason"] for [finding] in said] == ["form"], said)


def a_lost_reply():
    """The export has its bundle, and the controller does not know. The next pass reads the records, and asks for no second one."""
    for what, files, expected in (("a bundle", GOOD, IN_REVIEW), ("a refusal by the check", {"a.csv": b"n\n3\n"}, ("failed", "small-count", "see airlock.check_result.findings"))):
        export = submit()
        with at_work() as (controller, cluster):
            passes(controller)
            cluster.launch().whole(files)
            real, calls = controller.executions._check, []

            def no_reply(*args, real=real, calls=calls):
                calls.append(1)
                real(*args)
                raise psycopg2.OperationalError("lost")

            controller.executions._check = no_reply
            error = raised(controller.run_once)
            before = checked(export), rows("SELECT manifest, at FROM airlock.bundle WHERE export_id = %s", export, connection=RECORDS)
            check(f"{what} whose reply is lost ends the pass, and is on record", isinstance(error, psycopg2.OperationalError) and state(export) == expected, (type(error).__name__, state(export)))
            check(f"{what}: the Job and the outputs are still there", (len(cluster.all_jobs), left(execution_of(export))) == (1, ([], 1, 1, 1)), left(execution_of(export)))
            # As run_forever does.
            controller.close()
            passes(controller, 2)
            after = checked(export), rows("SELECT manifest, at FROM airlock.bundle WHERE export_id = %s", export, connection=RECORDS)
            check(f"{what}: the next pass asks for no other end, and changes nothing", len(calls) == 1 and state(export) == expected and before == after, (len(calls), state(export)))
            cleaned_up(what, cluster, export)


def refused_by_the_records():
    """A result that the function does not take ends nothing. The run is held until its deadline, and keeps no other one."""
    export = submit()
    with at_work() as (controller, cluster):
        passes(controller)
        pod = cluster.launch().whole()
        # The only thing that is not complete, and nothing before the function looks at it.
        pod.found["status"]["initContainerStatuses"][0]["state"]["terminated"]["startedAt"] = None
        said = raised(controller.run_once)
        check("a result that is not complete is refused, and the run is held", isinstance(said, psycopg2.Error) and state(export)[0] == "running", (type(said).__name__, state(export)))
        check("nothing of it is on record", result(export) is None and not rows("SELECT 1 FROM airlock.check_result WHERE export_id = %s", export, connection=RECORDS))
        # As run_forever does. The other one begins after the logins of the first, because all pods have one address here.
        controller.close()
        other = submit()
        raised(lambda: passes(controller))
        controller.close()
        check("the next export starts all the same", state(other)[0] == "running", state(other))
        cluster.launch(other).whole()
        passes(controller)
        waits_for_review("and comes to its end beside the one that is held", other)
        check("which is still held", state(export)[0] == "running" and f"run-{execution_of(export)}" in cluster.all_jobs, state(export))
        deadline_passes(export)
        passes(controller)
        ends_with("a run that the records did not take ends with its deadline", export, "system", "the deadline of the reservation has passed")
        cleaned_up("a run that the records did not take", cluster, export)


def reasons():
    """Each line of the table, with what the databases and the pod really show then."""
    def runs(what, reason, detail, happens, claims=1, collections=0, kept=None):
        export = submit()
        with at_work() as (controller, cluster):
            passes(controller)
            pod = cluster.launch()
            happens(pod, cluster, export)
            passes(controller)
            ends_with(what, export, reason, detail)
            cleaned_up(what, cluster, export, claims, collections)
            found = result(export)
            if kept:
                check(f"{what}: the records keep {kept}", found["pod_uid"] == pod.pod and (found["log"] is not None) == (kept == "the evidence"), found["log"] is None)
            return found

    def fails(pod, *_):
        pod.starts().sends(CODE).ends("run", 3)

    def too_long(pod, *_):
        fails(pod)
        pod.found["status"]["reason"] = "DeadlineExceeded"

    def started_long_ago(pod, *_):
        pod.whole()
        pod.found["status"]["startTime"] = stamp(now() - datetime.timedelta(seconds=pod.found["spec"]["activeDeadlineSeconds"] + 5))

    def nothing_allowed(pod, *_):
        pod.starts().ends("run", 0)
        pod.ends("collect", 3)

    def another_error(pod, *_):
        pod.starts().ends("run", 0)
        pod.ends("collect", 1)

    def no_claim(pod, *_):
        pod.ends("run", 2)

    def deleted(pod, cluster, _):
        pod.starts()
        cluster.all_pods.clear()
        cluster.job_ends(f"run-{pod.execution}")

    def job_deleted(pod, cluster, _):
        pod.starts()
        cluster.gone(f"run-{pod.execution}")

    def late(pod, _, export):
        pod.starts()
        deadline_passes(export)

    found = runs("a program that fails", "code-failed", "the program ended with another status than 0", fails, kept="no evidence")
    check("its status is on record", found["exit_code"] == 3, found["exit_code"])
    runs("a pod at its limit", "time-limit", "the pod reached its time limit", too_long)
    runs("a pod that started too long ago, whose outputs are there", "time-limit", "the pod reached its time limit", started_long_ago, collections=1, kept="the evidence")
    runs("files that are not allowed", "files", "the collector refused the files", nothing_allowed)
    runs("another error of the collector", "system", "nothing was collected", another_error)
    runs("a launcher that did not claim", "system", "nothing was collected", no_claim, claims=0)
    runs("a pod that an operator deleted", "system", NO_POD, deleted)
    runs("a Job that is gone", "system", NO_POD, job_deleted)
    runs("a run past the deadline of its reservation", "system", "the deadline of the reservation has passed", late)

    with contextlib.ExitStack() as stack:
        runs("a load that was opened while the program ran", "data-changed", "the newest generation of the data is not the reserved one",
             lambda pod, *_: (pod.starts().sends(CODE), stack.enter_context(load()), pod.writes()), collections=1, kept="the evidence")  # fmt: skip

    def refused(statement):
        def happens(pod, *_):
            pod.starts().sends(statement).writes()
        return happens

    runs("a statement that is not supported", "evidence", "a statement is not supported", refused("PREPARE x AS SELECT 1"), collections=1, kept="the evidence")
    runs("more than 4 MiB of records", "evidence", "run_log: more than 4194304 bytes of records", refused(f"SELECT length('{'x' * 4200000}')"), collections=1, kept="no evidence")

    def strange(pod, *_):
        pod.starts().sends(CODE)
        login("tre_broker", os.environ["TRE_BROKER_PASSWORD"]).close()
        pod.writes()

    runs("another login from the address of the pod", "evidence", "another login came from the address of the run", strange, collections=1, kept="the evidence")
    with mock.patch.object(airlock_execution, "READING", "1ms"):
        runs("a reading that takes too long", "evidence", "the evidence cannot be read: QueryCanceled", lambda pod, *_: pod.whole(), collections=1, kept="no evidence")


def the_time_for_evidence():
    """A connection whose last record is late, and one whose end never comes."""
    real = airlock_execution.Executions._read_log

    def cut(evidence):
        """Without the last record of the collector."""
        return b"".join(line for line in evidence.splitlines(keepends=True) if b"disconnection" not in line or b"role=tre_w_" not in line)

    # The second one has to use up its time. The first one has more than three readings take on a slow machine.
    for what, late, detail, trying in (("comes at the third reading", 2, None, WAIT), ("never comes", 10**9, "a connection has no end", 2)):
        asked, export = [], submit()
        with at_work() as (controller, cluster), mock.patch.object(airlock_execution, "TRYING_SECONDS", trying):
            def reads(*args):
                asked.append(time.monotonic())
                evidence = real(*args)
                return cut(evidence) if len(asked) <= late else evidence  # noqa: B023

            controller.executions._read_log = reads
            passes(controller)
            cluster.launch().whole()
            begun = time.monotonic()
            passes(controller)
            took = time.monotonic() - begun
            if detail:
                ends_with(f"the end of a connection {what}", export, "evidence", detail)
            else:
                waits_for_review(f"the end of a connection {what}", export)
            check(f"the end of a connection {what}: it is read again, and not for ever", (len(asked) == 3) if late == 2 else (len(asked) > 1 and took < 20), (len(asked), took))
            check("no reading begins after the time for it", asked[-1] - asked[0] < trying, asked[-1] - asked[0])
            log = b"".join(path.read_bytes() for path in base.AUDIT.glob("audit-*.log"))
            marks = re.findall(rb"LOG:  statement: SELECT 'airlock end %s ([0-9a-f]{32})'" % execution_of(export).encode(), log)
            check("each time after a new end mark", len(marks) == len(set(marks)) == len(asked), (len(marks), len(set(marks)), len(asked)))
            check("and the evidence that was read is on record", result(export)["log"] is not None)


def what_ran():
    """The pod or the claim is not what was reserved."""
    other = submit("SELECT 'the code of another export'")
    [others] = rows("SELECT convert_from(code, 'UTF8') FROM airlock.export WHERE id = %s", other, connection=RECORDS)[0]
    rows("SELECT airlock.fail(%s, 'system', 'a test', NULL)", other, connection=RECORDS)

    def another_code(pod, cluster):
        pod.starts(others).sends(others).writes()

    def another_code_everywhere(pod, cluster):
        for found in (pod.found, cluster.all_jobs[f"run-{pod.execution}"]["spec"]["template"]):
            found["metadata"]["annotations"]["tre-airlock/code"] = others
        another_code(pod, cluster)

    def another_image(pod, cluster):
        pod.found["spec"]["initContainers"][0]["image"] = "other"
        pod.whole()

    def two_pods(pod, cluster):
        cluster.all_pods["second"] = copy.copy(pod)
        cluster.all_pods["second"].found = copy.deepcopy(pod.found) | {"metadata": pod.found["metadata"] | {"uid": str(uuid.uuid4())}}
        pod.whole()

    def fewer_outputs(pod, cluster):
        pod.whole()
        rows("DELETE FROM airlock.output WHERE writer_role = %s", pod.writer)

    def restarted(pod, cluster):
        pod.whole().found["status"]["containerStatuses"][0]["restartCount"] = 1

    def second_reading(change):
        """The API shows this only from the second look on."""
        def happens(pod, cluster):
            pod.whole()
            real, looks = cluster.pods, []

            def pods(execution):
                looks.append(1)
                if len(looks) == 2:
                    change(pod)
                return real(execution)

            cluster.pods = pods
        return happens

    def during_the_count(change):
        """After the evidence, and before the second look."""
        def happens(pod, cluster):
            pod.whole()
            real = airlock_execution.Executions._outputs

            def outputs(*args):
                change(pod)
                return real(*args)

            cluster.controller.executions._outputs = outputs
        return happens

    for what, field, happens, kept in (
        ("the code of another export, with its own right hash in the claim", "the code in the claim", another_code, True),
        ("the same in the annotations of the Job and the pod", "the annotations of the pod in the Job", another_code_everywhere, True),
        ("another image", "the spec of the pod", another_image, True), ("a second pod", "the number of pods", two_pods, False),
        ("an output that is gone", "the number of outputs", fewer_outputs, True), ("a container that was restarted", "the restarts of the containers", restarted, False),
        ("a collector that ended during the reading", "the state of collect", second_reading(lambda pod: pod.ends("collect", 1)), False),
        ("a collector that ended while the outputs were counted", "the state of collect", during_the_count(lambda pod: pod.ends("collect", 1)), False),
        ("another address after the reading", "the addresses of the pod", second_reading(lambda pod: pod.found["status"].update(podIPs=[{"ip": "192.0.2.9"}])), False),
        ("a pod that is deleted during the reading", "the deletion of the pod", second_reading(lambda pod: pod.found["metadata"].update(deletionTimestamp=stamp())), False),
    ):  # fmt: skip
        export = submit()
        with at_work() as (controller, cluster):
            cluster.controller = controller
            passes(controller)
            happens(cluster.launch(), cluster)
            passes(controller)
            ends_with(what, export, "system", f"what ran is not what was reserved: {field}")
            check(f"{what}: the evidence is {'kept' if kept else 'thrown away or not read'}", (result(export)["log"] is not None) == kept)
            cleaned_up(what, cluster, export)


def without_an_answer():
    """Kubernetes, the records or the TRE database are down. Nothing is concluded before the deadline."""
    collected = "a run with a collection"
    for call in ("job", "pods", "job and pods in the second reading"):
        export = submit()
        with at_work() as (controller, cluster):
            passes(controller)
            cluster.launch().whole()
            if "second" in call:
                real = cluster.pods
                cluster.pods = lambda execution: [cluster.down.add("job"), real(execution)][1]  # noqa: B023
            else:
                cluster.down = {call}
            passes(controller, 2)
            check(f"{collected} is held while Kubernetes has no answer to {call}", state(export)[0] == "running" and result(export) is None, state(export))
            check("its roles are closed all the same, and its rows and its Job stay", (left(execution_of(export)), len(cluster.all_jobs)) == (([], 1, 1, 1), 1), left(execution_of(export)))
            if "second" in call:
                cluster.pods = real
            cluster.down = set()
            passes(controller)
            waits_for_review(f"and it goes on after that ({call})", export)

    # Until the deadline.
    export = submit()
    with at_work() as (controller, cluster):
        passes(controller)
        cluster.launch().whole()
        cluster.down = STEPS
        passes(controller)
        check("a run is held without Kubernetes", state(export)[0] == "running")
        deadline_passes(export)
        passes(controller)
        ends_with("when the deadline has passed first", export, "system", "the deadline of the reservation has passed, and Kubernetes gave no answer about the Job and the pods")
        found = result(export)
        check("the result says that nothing was seen of the Job", found["job_uid"] is None and found["pod_uid"] is None and found["data_after"]["generation"] == base.newest(), found)
        check("its Job is still there", len(cluster.all_jobs) == 1)
        cluster.down = set()
        passes(controller)
        cleaned_up("the sweep deletes it when Kubernetes is back", cluster, export)

    # A program that failed, and then a pass that closed the roles and got no further. The next one cannot tell any more whether the code did it.
    export = submit()
    with at_work() as (controller, cluster):
        passes(controller)
        cluster.launch().starts().ends("run", 1)
        cluster.down = {"pods"}
        passes(controller)
        check("a program that failed is held as well", (state(export)[0], left(execution_of(export))[0]) == ("running", []), state(export))
        cluster.down = set()
        passes(controller)
        ends_with("and is no failure of the code after that", export, "system", CUT)
        cleaned_up("a run that was held after its program failed", cluster, export, 1, 0)

    # An object with a value that the records would refuse is no answer, and keeps nothing from its end.
    for how in ("deadline", "drain"):
        export = submit()
        with at_work() as (controller, cluster):
            passes(controller)
            pod = cluster.launch().starts()
            pod.ends("run", 1)
            cluster.odd, cluster.all_jobs[f"run-{pod.execution}"]["metadata"]["uid"] = True, ""
            pod.found["status"]["startTime"] = "yesterday"
            passes(controller, 2)
            check(f"a Job and a pod with odd values, before the {how}: the run is held", state(export)[0] == "running", state(export))
            if how == "deadline":
                deadline_passes(export)
                passes(controller)
        if how == "drain":
            with at_work(cluster, drain=True) as (controller, _):
                passes(controller)
        ends_with(f"and it ends with the {how}", export, "system", f"{'the deadline of the reservation has passed' if how == 'deadline' else 'the airlock drains'}, and Kubernetes gave no answer about the Job and the pods")
        cleaned_up(f"a run with odd values, after the {how}", cluster, export, 1, 0)

    # One of the two answers is there. What it says stays, and the detail names the other one.
    for call, about, seen in (("pods", "the pods", "job_uid"), ("job", "the Job", "pod_uid")):
        export = submit()
        with at_work() as (controller, cluster):
            passes(controller)
            pod = cluster.launch().whole()
            uids = {"job_uid": pod.found["metadata"]["ownerReferences"][0]["uid"], "pod_uid": pod.pod}
            deadline_passes(export)
            cluster.down = {call}
            passes(controller)
            ends_with(f"past the deadline and without an answer to {call}", export, "system", f"the deadline of the reservation has passed, and Kubernetes gave no answer about {about}")
            found = result(export)
            check("what the other answer said is on record", {name: found[name] for name in uids} == {name: uid if name == seen else None for name, uid in uids.items()}, found | {"log": "..."})
            cluster.down = set()
            passes(controller)
            cleaned_up("and its Job goes", cluster, export)

    # A run that waits for its pod is not over because nobody answers.
    waits = submit()
    with at_work() as (controller, cluster):
        passes(controller)
        cluster.down = STEPS
        new_one = submit()
        passes(controller, 2)
        check("while Kubernetes is down no run ends, and none is reserved", (state(waits)[0], len(left(execution_of(waits))[0]), state(new_one)[0]) == ("running", 2, "submitted"), state(new_one))
        cluster.down = set()
        passes(controller)
        check("and both go on after that", [state(export)[0] for export in (waits, new_one)] == ["running", "running"] and len(cluster.all_jobs) == 2)

        # The TRE database.
        def connect(name, *others, real=controller.connect):
            if name == "tre":
                raise psycopg2.OperationalError("it is down")
            return real(name, *others)

        deadline_passes(waits)
        controller.connect = connect
        controller.close()
        said = base.error(controller.run_once)
        check("without the TRE database a pass ends with an error", said is not None, said)
        ends_with("but a run past its deadline ends", waits, "system", "the deadline of the reservation has passed, without the TRE database")
        check("and the other one is held", state(new_one)[0] == "running", state(new_one))
        del controller.connect
        controller.close()
        passes(controller)
        cleaned_up("the sweep closes its roles and deletes its Job when the database is back", cluster, waits, 0, 0)
        cluster.launch(new_one).whole()
        passes(controller)
        waits_for_review("and the other one goes on to its end", new_one)


def turns():
    """The limits, the order, and one that is held beside others."""
    with at_work() as (controller, cluster):
        first, *others = [submit(person=person) for person in ("person-0", "person-0", *itertools.islice(people, 5))]
        passes(controller)
        running = [export for export in (first, *others) if state(export)[0] == "running"]
        check("four run, the oldest first, and one for each person", running == [first, *others[1:4]], running)
        passes(controller)
        check("a fifth waits", len(cluster.all_jobs) == 4 and len(cluster.posted) == 4)
        pods = {export: cluster.launch(export).whole() for export in running}
        # The oldest one is held: its pod cannot be asked about.
        real, held = cluster.pods, pods[first].execution

        def answers(execution):
            if execution == held:
                raise NoAnswer("503")
            return real(execution)

        cluster.pods = answers
        ended = []
        for _ in range(4):
            passes(controller)
            # All pods have one address here, so the logins of the others are in the evidence of each, and refuse it.
            ended.append([export for export in running if state(export)[0] == "failed"])
        check("a pass ends one run at most, and one that is held does not keep the turn", list(map(len, ended)) == [0, 1, 2, 3], list(map(len, ended)))
        check("as soon as there is room, the next ones start", [state(export)[0] for export in others] == ["submitted", "failed", "failed", "failed", "running", "running"], [state(export)[0] for export in others])
        cluster.pods = real
        passes(controller)
        ends_with("the one that was held ends", first, "evidence", "another login came from the address of the run")
        passes(controller)
        check("and only then the same person gets the next run", state(others[0])[0] == "running", state(others[0]))
        for export in (others[0], *others[4:]):
            cluster.gone(f"run-{execution_of(export)}")
        passes(controller, 3)
        check("nothing is left", not cluster.all_jobs and not rows("SELECT 1 FROM airlock.export_state WHERE state IN ('submitted', 'running')", connection=RECORDS))


class OtherAudit(psycopg2.extensions.connection):
    """Its server says something else about the file of its log."""

    instead = None

    def cursor(self, *args, **options):
        return super().cursor(*args, cursor_factory=OtherAuditCursor, **options)


class OtherAuditCursor(psycopg2.extensions.cursor):
    def execute(self, sql, values=None):
        return super().execute(sql.replace("pg_current_logfile()", OtherAudit.instead) if OtherAudit.instead and isinstance(sql, str) else sql, values)


def waiting():
    """What keeps an export waiting leaves no trace: it has room for one execution."""
    export = submit()
    with at_work(dataClassification="another class") as (controller, cluster):
        passes(controller)
        check("no run starts on data of another class than the chart permits", state(export)[0] == "submitted" and not cluster.posted)
    with load() as number, at_work() as (controller, cluster):
        passes(controller)
        check("nor while a load is open", state(export)[0] == "submitted")
        rows("SELECT airlock.close_load(%s, 'data', '1', 'words 1')", number)
        passes(controller)
        rows("UPDATE airlock.dataset SET data_classification = %s WHERE generation = %s", CLASS, number)
        passes(controller)
        check("nor before it is sealed, also with its class", state(export)[0] == "submitted")
        rows("UPDATE airlock.dataset SET dataset = NULL, dataset_version = NULL, vocabulary_version = NULL WHERE generation = %s", number)
    with at_work() as (controller, cluster):
        for what, patch in (
            ("without an answer about the template", mock.patch.object(cluster, "down", {"template"})),
            ("without the address of the database", mock.patch.object(controller.executions, "database", "nobody.invalid")),
        ):  # fmt: skip
            with patch:
                passes(controller)
            check(f"nor {what}", state(export)[0] == "submitted" and execution_of(export) is None)
        # A PodTemplate that is not the one of the chart keeps new runs from starting, and those that are there end in the same pass.
        image = TEMPLATE["spec"]["initContainers"][0]
        for what, containers in (("without its container", []), ("with a second one", [image, image]), ("whose image has no digest", [image | {"image": "example.org/tools:1"}])):
            rows("SELECT airlock.fail(%s, 'system', 'a test', NULL)", export, connection=RECORDS)
            runs = submit()
            passes(controller)
            export = submit()
            cluster.launch(runs).whole()
            cluster.odd, cluster.spec["spec"]["initContainers"] = True, containers
            passes(controller)
            check(f"nor from a PodTemplate {what}", state(export)[0] == "submitted" and execution_of(export) is None, state(export))
            waits_for_review("while a run that was there ends all the same", runs)
            cluster.odd, cluster.spec = False, copy.deepcopy(TEMPLATE)
        controller.close()
        # What is wrong with the audit log keeps new runs from starting, and those that are there end in the same pass.
        with mock.patch.object(airlock_controller, "connect", functools.partial(tre_db.connect, connection_factory=OtherAudit)):
            for what, instead in (("while the audit log has no file", "NULL::text"), ("nor when its file has another name", "'x.log'"), ("nor when that is an error", "(1 / 0)::text")):
                OtherAudit.instead = None
                rows("SELECT airlock.fail(%s, 'system', 'a test', NULL)", export, connection=RECORDS)
                runs = submit()
                passes(controller)
                export = submit()
                cluster.launch(runs).whole()
                OtherAudit.instead = instead
                lines = len(SAID.lines)
                passes(controller)
                check(f"nor {what}" if not what.startswith("nor") else what, state(export)[0] == "submitted" and execution_of(export) is None)
                waits_for_review("while a run that was there ends", runs)
                check("and the log says why nothing starts", any("nothing more is started, trying again: the " in line for line in SAID.lines[lines:]), SAID.lines[lines:])
            controller.close()
        posted = len(cluster.posted)
        passes(controller)
        check("and then it starts", state(export)[0] == "running" and len(cluster.posted) == posted + 1)
        cluster.gone(cluster.posted[-1])
        passes(controller)
    gone = submit(person="person-1")
    with at_work(allowedUsers=[person for person in PEOPLE if person != "person-1"]) as (controller, cluster):
        passes(controller)
        check("an export of a person who is not in the list fails and never runs", state(gone)[:2] == ("failed", "system") and not cluster.posted, state(gone))


def raised(action):
    try:
        action()
    except Exception as error:
        return error
    return None


def a_lost_lock():
    """A proof that fails after `reserve`, before the roles and before the Job, with and without a load after it."""
    for number, before in ((1, "the roles"), (2, "the Job")):
        for loads in (False, True):
            what = f"the lock is lost before {before}" + (", and a load is opened" if loads else "")
            export = submit()
            cluster = Cluster()
            with contextlib.ExitStack() as stack, at_work(cluster) as (first, _), contextlib.closing(new(cluster)) as second:
                real, proofs = first.executions.start, []

                def start(records, tre, prove, real=real, first=first, number=number, proofs=proofs):
                    def proof(cursor):
                        proofs.append(1)
                        if len(proofs) == number:
                            loses_the_lock(first)
                        prove(cursor)

                    real(records, tre, proof)

                first.executions.start = start
                known = len(PASSWORDS)
                error = raised(first.run_once)
                execution = execution_of(export)
                check(f"{what}: the pass ends at the proof", isinstance(error, psycopg2.OperationalError) and len(proofs) == number, (type(error).__name__, len(proofs)))
                check(f"{what}: {'no role' if number == 1 else 'both roles'} and no Job", (roles_ever(execution), cluster.posted) == ([0, 2][number - 1], []), roles_ever(execution))
                check(f"{what}: the password of each role is noted, without a Job that has it", len(PASSWORDS) - known == [0, 2][number - 1] and not cluster.asked, len(PASSWORDS) - known)
                if loads:
                    stack.enter_context(load())
                passes(second)
                ends_with(f"{what}: the next holder ends the export", export, *(
                    ("data-changed", "the newest generation of the data is not the reserved one") if loads else ("system", NO_POD)))  # fmt: skip
                check(f"{what}: the former one does not get the lock", first.close() or not first.run_once())
                passes(second, 2)
                check(f"{what}: no role or Job came later", (left(execution)[0], roles_ever(execution), cluster.posted) == ([], [0, 2][number - 1], []), left(execution))


def a_run_that_begins_during_a_sweep():
    """Its Job can be in the list of the sweep, and its roles can be closed again. The records say that it runs."""
    export, cluster = submit(), Cluster()
    with at_work(cluster) as (controller, _):
        real = cluster.jobs

        def jobs():
            cluster.jobs = real
            # On a connection of its own: the sweep can have a transaction on the other one.
            with contextlib.closing(controller.connect("tre")) as own, own.cursor() as tre, controller.records.cursor() as records:
                controller.executions.start(records, tre, controller.prove_lock)
                controller.executions._close(execution_of(export), tre)
            return real()

        cluster.jobs = jobs
        passes(controller)
        check("a sweep keeps the Job of a run that began while it asked for the Jobs",
              (state(export)[0], list(cluster.all_jobs), left(execution_of(export))[0]) == ("running", [f"run-{execution_of(export)}"], []), (state(export), list(cluster.all_jobs)))  # fmt: skip
        cluster.gone(f"run-{execution_of(export)}")
        passes(controller)


@contextlib.contextmanager
def on_its_way(what, control=True):
    """A controller that lost the lock after its last proof, and whose request for the Job arrives when the case says so.

    Yields (the export, the cluster, the next controller, the annotations of the Job, `arrives`).
    """
    export, cluster = submit(), Cluster()
    asked, may_arrive, jobs, ended = threading.Event(), threading.Event(), [], []

    class Slow:
        """The Kubernetes of the former holder: its request takes long."""

        def __getattr__(self, name):
            return getattr(cluster, name)

        def create_job(self, job):
            jobs.append(job)
            asked.set()
            if not may_arrive.wait(60):
                raise safe.Failed("nobody let the request for the Job arrive")
            cluster.create_job(job)

    with at_work(Slow()) as (first, _), contextlib.closing(new(cluster)) as second:
        former = threading.Thread(target=lambda: ended.append(raised(first.run_once)), daemon=True)
        former.start()

        def arrives():
            check(f"{what}: until it arrives there is no Job", not cluster.posted and not cluster.all_jobs and former.is_alive(), cluster.posted)
            may_arrive.set()
            former.join(30)
            check(f"{what}: then there is one, and the pass of the former holder ends with an error",
                  list(cluster.all_jobs) == [f"run-{execution_of(export)}"] and len(ended) == 1 and isinstance(ended[0], psycopg2.Error), (cluster.posted, ended))  # fmt: skip

        try:
            check(f"{what}: it is on its way", asked.wait(30))
            check(f"{what}: another controller waits for the lock", not second.run_once() and len(left(execution_of(export))[0]) == 2)
            given = {name.removeprefix("tre-airlock/"): value for name, value in jobs[0]["spec"]["template"]["metadata"]["annotations"].items()}
            if control:
                # Before the roles are closed this login works, so what refuses it later is the close. The evidence of a run counts it.
                login(given["reader"], given["reader-password"]).close()
            loses_the_lock(first)
            yield export, cluster, second, given, arrives
        finally:
            may_arrive.set()
            former.join(30)


def a_late_request():
    """The lock is lost after the last proof, and the request for the Job arrives after the next holder has ended the export."""
    for loads in (False, True):
        what = "a request for the Job that is late" + (", after a load" if loads else "")
        with contextlib.ExitStack() as stack, on_its_way(what) as (export, cluster, second, given, arrives):
            if loads:
                stack.enter_context(load())
            passes(second)
            ends_with(f"{what}: the next holder finds no Job", export, *(
                ("data-changed", "the newest generation of the data is not the reserved one") if loads else ("system", NO_POD)))  # fmt: skip
            check(f"{what}: and has closed the roles", left(execution_of(export))[0] == [])
            arrives()
            cannot_log_in(what, given["reader"], given["reader-password"])
            cluster.launch()
            passes(second)
            cleaned_up(f"{what}: the sweep deletes it", cluster, export, 0, 0)
            check(f"{what}: once was asked for it", len(cluster.posted) == 1 and state(export)[0] == "failed")


def a_job_that_arrives_after_it_was_not_found():
    """Between the first look, which says that there is none, and the end of the export."""
    came_late = "system", "the Job came after there was none, and its roles were closed"

    def first_look(cluster, then):
        """The first answer about the Job is that there is none, and then this happens."""
        def job(execution):
            del cluster.job
            answer = cluster.job(execution)
            then()
            return answer

        cluster.job = job

    def runs(what, then, reason, detail, claims, collections, before_the_look=None):
        """`then`: between the first look and the close. `before_the_look`: between the close and the second look."""
        with on_its_way(what, control=not collections) as (export, cluster, second, given, arrives):
            if then:
                first_look(cluster, lambda: (arrives(), then(cluster.launch())))
            if before_the_look:
                real = second.executions._close

                def close(*args):
                    closed = real(*args)
                    arrives()
                    before_the_look(given)
                    return closed

                second.executions._close = close
            passes(second)
            if reason:
                ends_with(what, export, reason, detail)
            else:
                waits_for_review(what, export)
            found = result(export)
            check(f"{what}: the Job that came is on record", found["job_uid"] is not None, found | {"log": "..."})
            passes(second)
            cleaned_up(what, cluster, export, claims, collections)
            check(f"{what}: once was asked for it", len(cluster.posted) == 1)

    runs("a Job that comes after there was none, and after the close", None, *came_late, 0, 0,
         before_the_look=lambda given: cannot_log_in("a Job that comes after the close", given["reader"], given["reader-password"]))  # fmt: skip
    runs("a Job that comes before the close, and claims", lambda pod: pod.starts().sends(CODE), *came_late, 1, 0)
    runs("one whose program fails before the close", lambda pod: pod.starts().ends("run", 1), *came_late, 1, 0)
    runs("one that is collected before the close", lambda pod: pod.whole(), None, None, 1, 1)

    # The program is at work when the roles close.
    connections = []
    runs("one whose program is connected at the close", lambda pod: connections.append(pod.starts().read()), *came_late, 1, 0)
    check("its connection is ended", isinstance(raised(lambda: rows("SELECT 1", connection=connections[0])), psycopg2.Error))

    # The controller is gone after the close. The next one finds a reader that is closed already.
    what = "a Job that comes before the close, whose controller is gone after it"
    with on_its_way(what) as (export, cluster, second, _, arrives):
        first_look(cluster, lambda: (arrives(), cluster.launch().starts()))
        with mock.patch.object(second.executions, "_look", side_effect=Killed), contextlib.suppress(Killed):
            second.run_once()
        check(f"{what}: the export runs on with closed roles", state(export)[0] == "running" and left(execution_of(export)) == ([], 1, 0, 0), left(execution_of(export)))
        second.close()
        [pod] = cluster.all_pods.values()
        with at_work(cluster) as (third, _):
            passes(third)
            check(f"{what}: it is held while its Job goes on", state(export)[0] == "running", state(export))
            pod.ends("run", 1)
            passes(third)
            ends_with(what, export, "system", CUT)
            cleaned_up(what, cluster, export, 1, 0)

    # The controller is gone after the first answer, before the close. For the next one it is a Job like any other.
    what = "a Job that comes after a controller found none and was gone before the close"
    with on_its_way(what, control=False) as (export, cluster, second, _, arrives):
        def is_gone():
            raise Killed

        first_look(cluster, is_gone)
        gone = False
        try:
            second.run_once()
        except Killed:
            gone = True
        check(f"{what}: both roles are open", gone and state(export)[0] == "running" and len(left(execution_of(export))[0]) == 2, left(execution_of(export)))
        second.close()
        arrives()
        with at_work(cluster) as (third, _):
            passes(third, 2)
            check(f"{what}: the run goes on", state(export)[0] == "running" and len(left(execution_of(export))[0]) == 2, state(export))
            cluster.launch().whole()
            passes(third)
            waits_for_review(what, export)
            cleaned_up(what, cluster, export)
            passes(third)
            check(f"{what}: once was asked for it", len(cluster.posted) == 1 and not cluster.all_jobs)


def a_run_whose_roles_a_controller_closed():
    """It drained, and was gone after it had closed them. The next one does not drain, and finds what the run did after that."""
    too_late, changed = "the deadline of the reservation has passed", "the newest generation of the data is not the reserved one"
    limit = "the pod reached its time limit"

    def drop(execution):
        for role in (f"tre_r_{execution}", f"tre_w_{execution}"):
            rows(f'DROP OWNED BY "{role}"')
            rows(f'DROP ROLE "{role}"')

    def runs(what, then, reason, detail, claims=1, collections=0, before=lambda pod: pod.starts(), pod_comes=True, also=()):
        """`before`: what the run did until its roles were closed. `then`: what there was after that. `also`: "load", "deadline" or "no roles"."""
        export, cluster = submit(), Cluster()
        with contextlib.ExitStack() as stack:
            with at_work(cluster) as (first, _):
                passes(first)
                pod = cluster.launch() if pod_comes else None
                if pod:
                    before(pod)
            execution = execution_of(export)
            with at_work(cluster, drain=True) as (second, _):
                gone = False
                with mock.patch.object(second.executions, "_look", side_effect=Killed):
                    try:
                        second.run_once()
                    except Killed:
                        gone = True
            check(f"{what}: the controller is gone, the export runs on, and its roles are closed", gone and state(export)[0] == "running" and left(execution)[0] == [], left(execution))
            if "load" in also:
                stack.enter_context(load())
            if "no roles" in also:
                drop(execution)
            then(pod, cluster)
            if "deadline" in also:
                deadline_passes(export)
            with at_work(cluster) as (third, _):
                passes(third)
                if reason:
                    ends_with(what, export, reason, detail)
                else:
                    waits_for_review(what, export)
                passes(third)
                cleaned_up(what, cluster, export, claims, collections)
                check(f"{what}: once was asked for it", len(cluster.posted) == 1)

    def fails(pod, _):
        pod.ends("run", 1)

    def at_its_limit(pod, _):
        fails(pod, _)
        # Both, as in a real one: what Kubernetes says, and the clock.
        pod.found["status"] |= {"reason": "DeadlineExceeded", "startTime": stamp(now() - datetime.timedelta(seconds=pod.found["spec"]["activeDeadlineSeconds"] + 5))}

    def pod_is_gone(pod, cluster):
        cluster.all_pods.clear()
        cluster.job_ends(f"run-{pod.execution}")

    def nothing(*_):
        pass

    by_a_controller = "system", CUT
    runs("roles closed by a drain that did not end, and a program that fails", fails, *by_a_controller)
    runs("the same, and the pod reaches its limit", at_its_limit, *by_a_controller)
    runs("the same, and a load is opened", fails, *by_a_controller, also=("load",))
    runs("the same, with both", at_its_limit, *by_a_controller, also=("load",))
    runs("the same, before the claim", lambda pod, _: pod.ends("run", 2), *by_a_controller, claims=0, before=nothing)
    runs("the same, and the pod is gone", pod_is_gone, *by_a_controller)
    runs("the same, and the Job is gone before it had a pod", lambda _, cluster: cluster.all_jobs.clear(), *by_a_controller, claims=0, pod_comes=False, also=("load",))
    runs("the same, and the roles are gone as well", at_its_limit, *by_a_controller, also=("load", "no roles"))
    runs("the same, but it was collected before", nothing, None, None, collections=1, before=lambda pod: pod.whole())
    runs("the same, collected before, and a load is opened", nothing, "data-changed", changed, collections=1, before=lambda pod: pod.whole(), also=("load",))
    # From the deadline on the reaper closes every role, so the table goes on as if nobody had closed them.
    runs("closed roles past the deadline, and the pod reached its limit", at_its_limit, "time-limit", limit, also=("deadline", "load"))
    runs("closed roles past the deadline, and a load was opened", fails, "data-changed", changed, also=("deadline", "load"))
    runs("closed roles past the deadline", fails, "system", too_late, also=("deadline",))
    runs("roles that are gone past the deadline", at_its_limit, "time-limit", limit, also=("deadline", "no roles"))

    # A reservation that never got roles was not closed by anybody.
    what = "a reservation without roles, and a load"
    export, cluster = submit(), Cluster()
    with at_work(cluster) as (first, _), mock.patch.object(airlock_execution, "open_run", side_effect=Killed), contextlib.suppress(Killed):
        first.run_once()
    check(f"{what}: it never had any", state(export)[0] == "running" and roles_ever(execution_of(export)) == 0)
    with load(), at_work(cluster) as (second, _):
        passes(second)
        ends_with(what, export, "data-changed", changed)


# What server.sh puts there when research logins may come, and takes away before it ends them all.
DOOR = pathlib.Path("/var/run/postgresql/pg_hba_sessions.conf")


def door_is_open():
    """The server has read the door (open_door() moves it into place, runs look_at_door, and only then sends SIGHUP)."""
    try:
        airlock_execution.lets_runs_in(SETTINGS["tre"])
    except NoAnswer:
        return False
    return True


def grows_the_catalogs(connection, pod):
    """Rolled back each time, as somebody would who hides it, until server.sh ends every session and every run. `pod`: one of these."""
    with contextlib.suppress(psycopg2.OperationalError, psycopg2.InterfaceError):
        rows("SELECT length(set_config('search_path', (SELECT string_agg(md5(n::text), '') FROM generate_series(1, 120000) AS n), false))", connection=connection)
        until = time.monotonic() + WAIT
        while pod.left()[0] == "open" and time.monotonic() < until:
            rows("BEGIN;" + "ALTER ROLE CURRENT_USER SET search_path FROM CURRENT;" * 10 + "ROLLBACK", connection=connection)
    if not base.later(lambda: pod.left()[:2] == ("closed", "closed")):
        raise safe.Failed("the shared catalogs grew, and nobody closed the roles of the run")


def a_cleanup_of_the_shared_catalogs():
    """It ends every session and every run, by the real server.sh, and here one of the runs has caused it."""
    exports, cluster = [submit() for _ in range(3)], Cluster()
    with at_work(cluster) as (controller, _):
        passes(controller)
        grower, careless, writer = pods = [cluster.launch(export).starts() for export in exports]
        # The collector of the third is in the middle of its transaction.
        for pod in (careless, writer):
            pod.ends("run", 0)
            pod.state("collect", running={})
        with contextlib.closing(writer.write()) as collecting, contextlib.closing(grower.read()) as growing:
            rows(f"BEGIN; INSERT INTO airlock.collection (pod_uid, files) VALUES ('{writer.pod}', 1); INSERT INTO airlock.output (name, content) VALUES ('counts.csv', 'x')", connection=collecting)
            grows_the_catalogs(growing, grower)
            check("a cleanup of the shared catalogs ends the run that made them grow", growing.closed or base.error(lambda: rows("SELECT 1", connection=growing)) is not None)
            check("and the collector of another one, before its commit", base.error(lambda: rows("COMMIT", connection=collecting)) is not None)
        # One after the other, in random order.
        check("the roles of all three are closed", base.later(lambda: all(pod.left()[:2] == ("closed", "closed") for pod in pods)), [pod.left() for pod in pods])
        check("research logins are let in again", base.later(DOOR.exists))
        # The file is there before the server has read it: open_door() runs look_at_door before sending SIGHUP.
        check("the server has read the door", base.later(door_is_open))
        passes(controller)
        check("nothing is judged while the pods run on", [state(export)[0] for export in exports] == ["running"] * 3, [state(export) for export in exports])
        # The program of the second one took no notice and ended well.
        for pod in (careless, writer):
            base.not_let_in("the collector after a cleanup", f'role "{pod.writer}" is not permitted to log in', pod.write)
            pod.ends("collect", 2)
        grower.ends("run", 2)
        passes(controller, 3)
        for what, export in zip(("the run that made the catalogs grow", "one whose program ended well after that", "one whose collector was at work"), exports):
            ends_with(what, export, "system", CUT)
            cleaned_up(what, cluster, export, 1, 0)

        # Now somebody holds a lock on one of the catalogs, so no try of the cleanup succeeds and nobody is let in.
        collected = submit()
        passes(controller)
        pod = cluster.launch(collected).whole()
        with contextlib.closing(base.superuser("/var/run/postgresql", "tre")) as holder, contextlib.closing(base.superuser("/var/run/postgresql", "tre")) as growing:
            rows("BEGIN; LOCK TABLE pg_shdescription IN SHARE UPDATE EXCLUSIVE MODE", connection=holder)
            grows_the_catalogs(growing, pod)
            passes(controller)
            waits_for_review("a run that was collected before the cleanup", collected)
            cleaned_up("and it", cluster, collected)
            meanwhile = submit()
            passes(controller, 2)
            check("an export that arrives during a cleanup waits, because its run could not log in", state(meanwhile)[0] == "submitted" and not DOOR.exists(), state(meanwhile))
            base.not_let_in("a run during a cleanup", "pg_hba.conf rejects connection", pod.read)
        check("when that transaction has ended, they are let in again", base.later(DOOR.exists))
        # The file is there a moment before the server has read it.
        base.later(lambda: passes(controller) or state(meanwhile)[0] == "running")
        cluster.launch(meanwhile).whole()
        passes(controller)
        waits_for_review("and what waited runs", meanwhile)


def the_collector():
    """Around its COMMIT, and with a status that the API shows late or in time."""
    export = submit()
    with at_work() as (controller, cluster):
        passes(controller)
        pod = cluster.launch().starts().sends(CODE)
        pod.ends("run", 0)
        pod.state("collect", running={})
        with contextlib.closing(pod.write()) as own, own.cursor() as cursor:
            cursor.execute("BEGIN")
            cursor.execute(f"INSERT INTO airlock.collection (pod_uid, files) VALUES ('{pod.pod}', 1)")
            cursor.copy_expert("COPY airlock.output (name, content) FROM STDIN", base._Lines(["a.csv\tn\\n20\n"]))
            passes(controller, 2)
            check("before the COMMIT of the collector the run goes on", state(export)[0] == "running" and len(left(pod.execution)[0]) == 2)
            cursor.execute("COMMIT")
            passes(controller, 2)
            check("and after it while the connection is there", state(export)[0] == "running" and left(pod.execution)[1:] == (1, 1, 1) and len(left(pod.execution)[0]) == 2)
        passes(controller)
        waits_for_review("a pause before and after the COMMIT", export)

    # The connection is lost before the COMMIT.
    export = submit()
    with at_work() as (controller, cluster):
        passes(controller)
        pod = cluster.launch().starts()
        pod.ends("run", 0)
        with contextlib.closing(pod.write()) as own, own.cursor() as cursor:
            cursor.execute("BEGIN")
            cursor.execute(f"INSERT INTO airlock.collection (pod_uid, files) VALUES ('{pod.pod}', 1)")
        pod.ends("collect", 1)
        passes(controller)
        ends_with("a collector that ended before the COMMIT", export, "system", "nothing was collected")

    for shown in (False, True):
        export = submit()
        with at_work() as (controller, cluster):
            passes(controller)
            pod = cluster.launch().whole()
            if shown:
                pod.ends("collect", 1)
            passes(controller)
            if shown:
                ends_with("a collector that ended after its COMMIT, that the API shows", export, "system", "what ran is not what was reserved: the state of collect")
            else:
                waits_for_review("a collector that ended after its COMMIT, that the API still shows as running", export)


def after_a_crash():
    """Each state in which a controller can leave a run, and what the next one makes of it."""
    # A reservation without roles and Job.
    export, cluster = submit(), Cluster()
    with at_work(cluster) as (first, _):
        with mock.patch.object(airlock_execution, "open_run", side_effect=Killed), contextlib.suppress(Killed):
            first.run_once()
    check("killed after `reserve`: reserved, and no Job", state(export)[0] == "running" and not cluster.posted)
    with at_work(cluster) as (second, _):
        passes(second)
    ends_with("a reservation without a Job", export, "system", NO_POD)

    # Killed between the request for the Job and any note of it, before the claim.
    export, cluster = submit(), Cluster()
    with at_work(cluster) as (first, _):
        real = cluster.create_job
        cluster.create_job = lambda job: real(job) or (_ for _ in ()).throw(Killed)
        with contextlib.suppress(Killed):
            first.run_once()
        cluster.create_job = real
    with at_work(cluster) as (second, _):
        passes(second, 2)
        check("a Job without a claim goes on", state(export)[0] == "running" and len(left(execution_of(export))[0]) == 2 and len(cluster.posted) == 1)
        pod = cluster.launch()
        # The next one is killed with a finished run, whose reason is not on record.
        pod.whole()
        second.executions._check = mock.Mock(side_effect=Killed)
        with contextlib.suppress(Killed):
            second.run_once()
    check("a finished run whose end is not on record has its Job and its outputs", (state(export)[0], len(cluster.all_jobs), left(pod.execution)) == ("running", 1, ([], 1, 1, 1)), left(pod.execution))
    with at_work(cluster) as (third, _):
        third.executions._remove = mock.Mock(side_effect=Killed)
        with contextlib.suppress(Killed):
            third.run_once()
    waits_for_review("the next one reads all of it again", export)
    check("killed after `finish`: the Job and the outputs are there", (len(cluster.all_jobs), left(pod.execution)) == (1, ([], 1, 1, 1)))
    with at_work(cluster) as (fourth, _):
        passes(fourth)
    cleaned_up("and the sweep of the next one cleans up", cluster, export)


# How a run ends whose controller was stopped once, by where that was. The test says it here, and
# asks nothing of the run to find out. ((state, reason, detail), claims, collections, Jobs that arrived)
STARTED = IN_REVIEW, 1, 1, 1
NEVER_STARTED = ("failed", "system", NO_POD), 0, 0, 0
# Its request arrives after the next holder has ended the export.
CAME_LATE = ("failed", "system", NO_POD), 0, 0, 1
# A program that the evidence refuses, for the one step that a run which ends well does not have.
REFUSED = "PREPARE x AS SELECT 1"
IS_REFUSED = ("failed", "evidence", "a statement is not supported"), 1, 1, 1
FAIL = "SELECT airlock.fail(%s, %s, %s,"
RESERVE = "_start: SELECT airlock.reserve(%s, %s, %s,"
CREATE = "_start: create_job"
# What a whole run asks at least, by the functions and the words that these steps begin with or have in them.
WANTED = (
    "SELECT pg_try_advisory_lock(%s)", "take_in: SELECT airlock.take_in(%s, %s,", "take_in: DELETE FROM airlock.submission WHERE", "SELECT airlock.reset_budget()", "start: template",
    "SELECT pg_current_logfile()", RESERVE, "SELECT 'airlock begin <id>'", "open_run", CREATE, "sweep: jobs", "_is_over: job", "_close/close_role", "_look: job", "_look: pods",
    "_read_log: SELECT 'airlock end <id>", "SELECT airlock.run_log(%s, %s, %s,", "_outputs: SELECT name, content", "SELECT airlock.finish(%s, %s, %s,", "_remove: delete_job",
    "_remove: DELETE FROM airlock.output WHERE", "prove_lock: SELECT 1", "end_former_holder", "sweep: COMMIT",
)  # fmt: skip
# And what a sweep asks at least when a run has ended whose Job and outputs are still there.
WANTED_IN_A_SWEEP = ("sweep: jobs", "sweep/open_roles", "sweep/running_executions", "sweep/delete_jobs/<genexpr>/there_is", "sweep/delete_jobs: delete_job", "sweep: SELECT DISTINCT writer_role::text",
                     "sweep: DELETE FROM airlock.output WHERE", "sweep: COMMIT")  # fmt: skip
# These ask again until something has happened, so another run can take fewer of them.
POLLING = ("disable_role", "_read_log", "end_by")


def expected_after(how, at, trace):
    """What must have become of the export, by the place of this step in a run that nothing stopped."""
    place = trace.index(at)
    [reserve], [create] = ([number for number, (what, _) in enumerate(trace) if what.endswith(wanted)] for wanted in (RESERVE, CREATE))
    # A request whose answer alone was lost has done its work.
    done = how == "lost"
    if place < reserve or place == reserve and not done:
        return STARTED
    if place < create or place == create and not done:
        return CAME_LATE if place == create and how == "the lock" else NEVER_STARTED
    return STARTED


def one_stop(how, at, trace=None, only_the_sweep=False, code=CODE):
    """An export from its submission to the end of the sweep, with one stop at this step of its controller, or with none. Returns the steps.

    `only_the_sweep`: the export has just ended, and the controller that ended it is gone. The steps are those of the next one, in its first pass.
    """
    global steps
    person, cluster = next(people), Cluster()
    # As the session writes it. Nothing has seen it yet.
    rows("INSERT INTO airlock.submission (session_role, entrypoint, purpose, code) VALUES (%s, 'psql', 'Counts by year for the report', %s)", f"{tre_db.role_prefix(person)}_0123abcd", code)
    controllers, passes_after = [], 0
    with mock.patch.object(airlock_controller, "connect", functools.partial(tre_db.connect, connection_factory=Connection)):

        def takes_over():
            """The lock is gone, and another controller has it and makes one pass, while the one before it does not know."""
            global steps
            mine, steps = steps, Steps()
            try:
                if controllers[0].records:
                    loses_the_lock(controllers[0])
                controllers.append(new(cluster))
                passes(controllers[-1])
            except Exception as problem:
                raise Broken("the other controller did not take over") from problem
            finally:
                steps = mine

        def ended():
            return rows("SELECT 1 FROM airlock.export_state WHERE requester = %s AND state IN ('in review', 'failed')", person, connection=RECORDS)

        if only_the_sweep:
            with contextlib.closing(new(cluster)) as first:
                passes(first)
                pod = cluster.launch().whole()
                first.executions._remove = mock.Mock(side_effect=Killed)
                with contextlib.suppress(Killed):
                    first.run_once()
            if not ended() or (len(cluster.all_jobs), left(pod.execution)) != (1, ([], 1, 1, 1)):
                raise Broken("the run that ended has left nothing to sweep")
        controllers.append(new(cluster))
        stop = steps = Steps(how, at, takes_over)
        try:
            # One that needs more passes does not come to its end.
            for _ in range(10):
                before = stop.stopped
                try:
                    controllers[-1].run_once()
                except Killed:
                    controllers.append(new(cluster))
                except Exception as problem:
                    if before or not stop.stopped:
                        raise Broken("a pass ended with an error that is not that of the stop") from problem
                    # As run_forever does.
                    controllers[-1].close()
                if only_the_sweep and not at:
                    break
                for former in controllers[:-1]:
                    former.close()
                for name, job in cluster.all_jobs.items():
                    if not any(f"run-{pod.execution}" == name for pod in cluster.all_pods.values()):
                        cluster.all_pods[name] = Pod(cluster, job)
                        with contextlib.suppress(psycopg2.OperationalError):
                            cluster.all_pods[name].whole()
                # Two more, for what the one that ended it could not remove.
                passes_after += bool(ended())
                if passes_after == 3:
                    break
        finally:
            steps = Steps()
            for controller in controllers:
                controller.close()
    if at:
        end, claims, collections, arrived = IS_REFUSED if code == REFUSED else STARTED if only_the_sweep else expected_after(how, at, trace)
        found = {
            "exports": rows("SELECT s.state, s.word, f.detail FROM airlock.export_state s LEFT JOIN airlock.failure f ON f.export_id = s.id WHERE s.requester = %s", person, connection=RECORDS),
            "reservations, results and bundles": rows("SELECT count(DISTINCT x.execution), count(DISTINCT r.export_id), count(DISTINCT b.export_id) FROM airlock.export e"
                                                      " LEFT JOIN airlock.execution x ON x.export_id = e.id LEFT JOIN airlock.result r ON r.export_id = e.id"
                                                      " LEFT JOIN airlock.bundle b ON b.export_id = e.id WHERE e.requester = %s", person, connection=RECORDS),
            "Jobs asked for, that arrived, and left": (cluster.asked <= 1, len(cluster.posted), len(cluster.all_jobs)),
            "submissions, claims, collections and outputs": rows("SELECT (SELECT count(*) FROM airlock.submission), (SELECT count(*) FROM airlock.claim), (SELECT count(*) FROM airlock.collection),"
                                                                 " (SELECT count(*) FROM airlock.output)"),
            "open roles": rows("SELECT rolname FROM pg_roles WHERE rolname ~ '^tre_[rw]_' AND (rolcanlogin OR EXISTS (SELECT FROM pg_stat_activity WHERE usename = rolname))"),
        }  # fmt: skip
        expected = {
            "exports": [end], "reservations, results and bundles": [(1, 1, int(end == IN_REVIEW))], "Jobs asked for, that arrived, and left": (True, arrived, 0),
            "submissions, claims, collections and outputs": [(0, claims, collections, 0)], "open roles": [],
        }  # fmt: skip
        if found != expected:
            check(f"{how} at {at[0]}, number {at[1]}{', in a sweep with work' if only_the_sweep else ''}", False, {name: found[name] for name in found if found[name] != expected[name]})
    # So that what is counted next time is of one run.
    rows("DELETE FROM airlock.claim")
    rows("DELETE FROM airlock.collection")
    return stop


def every_step(how):
    """The run ends as this test says wherever its controller is stopped once, and leaves nothing."""
    # For the speed: no server crashes here, and a reading of the evidence begins with the file that was in use.
    rows("ALTER DATABASE tre SET synchronous_commit = off")
    rows("ALTER DATABASE airlock SET synchronous_commit = off", connection=RECORDS)
    # The wait for a late login is a matter of airlock_run_cases.py.
    with mock.patch.object(tre_db, "SETTLE_SECONDS", 0.01), mock.patch.object(airlock_execution, "AGAIN_SECONDS", 0.05):
        for only_the_sweep, whole, wanted_steps, right in (
            (False, "a whole run", WANTED, "a run ends as it should"), (True, "a sweep after the end of a run", WANTED_IN_A_SWEEP, "and nothing is left of a run that had ended"),
        ):  # fmt: skip
            trace, stopped, bad = one_stop(how, None, only_the_sweep=only_the_sweep).taken, set(), len(base.failures)
            absent = [wanted for wanted in wanted_steps if not any(wanted in what for what, _ in trace)]
            check(f"{whole} has the steps that it must have, among {len(trace)}", not absent, [safe.Plain(wanted) for wanted in absent])
            for number, step in enumerate(trace):
                if one_stop(how, step, trace, only_the_sweep).stopped:
                    stopped.add(step)
                if number % 10 == 0:
                    rows("SELECT pg_rotate_logfile()")
                    # More runs than the budget has begin here within the minute after which the controller sets it back.
                    rows("SELECT setval(pg_get_serial_sequence('airlock.submission', 'budget'), 1, false)")
            missing = [step for step in trace if step not in stopped and not (step[1] > 1 and any(polls in step[0] for polls in POLLING))]
            check(f"{right}, {HOW[how]} each of {len(trace)} steps", not missing and len(base.failures) == bad, [safe.Plain(f"{what}, number {number}") for what, number in missing])
        # A run that ends well does not have this one. What comes after it is the same.
        bad, [step] = len(base.failures), [step for step in one_stop(how, None, code=REFUSED).taken if FAIL in step[0]]
        stopped = one_stop(how, step, code=REFUSED).stopped
        check(f"and one that is refused ends as it should, {HOW[how]} `fail`", stopped and len(base.failures) == bad, stopped)


HOW = {"killed": "with its controller killed before", "unanswered": "with an error in place of", "lost": "with the reply lost of", "the lock": "with the lock lost before"}


def killed():
    every_step("killed")


def unanswered():
    every_step("unanswered")


def lost():
    every_step("lost")


def lock():
    every_step("the lock")


def draining():
    """Every run ends with `system`, whatever it does, and what waits stays."""
    cluster = Cluster()
    exports = [submit() for _ in range(5)]
    with at_work(cluster) as (controller, _):
        passes(controller)
        check("four run and one waits", [state(export)[0] for export in exports] == ["running"] * 4 + ["submitted"])
    pending, runs, collected, failed, waits = exports
    pod = cluster.launch(runs).starts()
    cluster.launch(collected).whole()
    cluster.launch(failed).starts().ends("run", 1)
    with contextlib.closing(pod.read()) as own, at_work(cluster, drain=True) as (controller, _):
        cluster.down = {"job", "pods"}
        passes(controller)
        ended = [state(export) for export in exports]
        check("draining ends all of them with `system` in one pass, also without an answer about their Jobs",
              ended == [("failed", "system", "the airlock drains, and Kubernetes gave no answer about the Job and the pods")] * 4 + [("submitted", None, None)], ended)  # fmt: skip
        check("the connection of a program is ended", isinstance(raised(lambda: rows("SELECT 1", connection=own)), psycopg2.Error))
        for export, rows_left in ((pending, (0, 0)), (runs, (1, 0)), (collected, (1, 1)), (failed, (1, 0))):
            cleaned_up("a run that was drained", cluster, export, *rows_left)
        passes(controller, 2)
        check("nothing starts while it drains", state(waits)[0] == "submitted" and len(cluster.posted) == 4)
    cluster.down = set()
    with at_work(cluster) as (controller, _):
        passes(controller)
        check("and what waited runs when it is on again", state(waits)[0] == "running" and len(cluster.posted) == 5)
        cluster.launch(waits).starts()
    with at_work(cluster, drain=True) as (controller, _):
        passes(controller)
        found = result(waits)
        check("the detail says nothing about answers when there were some", state(waits)[2] == "the airlock drains", state(waits))
        check("what was seen of a run that was drained is on record", found["job_uid"] and found["pod_uid"] and found["data_after"] and found["log"] is None, found)


def the_sweep_of_jobs():
    cluster = Cluster()
    on = submit()
    with at_work(cluster) as (controller, _):
        passes(controller)
        [mine] = cluster.all_jobs
        pod = cluster.launch().starts()
        unknown = copy.deepcopy(cluster.all_jobs[mine])
        cluster.all_jobs |= {f"run-{'0' * 32}": unknown, "by-hand": unknown, on: unknown, pod.execution: unknown, f"run-run-{pod.execution}": unknown}
        rows("INSERT INTO airlock.output VALUES ('tre_w_x', 'x', 'x')")
        cluster.down = {"jobs"}
        passes(controller)
        check("without a list of the Jobs the sweep of the rows goes on", len(cluster.all_jobs) == 6 and one("SELECT count(*) FROM airlock.output") == 0)
        cluster.down = {"delete_job"}
        passes(controller)
        check("the same when a Job cannot be deleted", len(cluster.all_jobs) == 6 and state(on)[0] == "running")
        cluster.down = set()
        # One that cannot be deleted, between others.
        stuck, real, lines = "by-hand", cluster.delete_job, len(SAID.lines)
        check("the one that cannot be deleted is not the last one", list(cluster.all_jobs).index(stuck) == 2, len(cluster.all_jobs))

        def delete_job(name):
            if name == stuck:
                raise NoAnswer("500 InternalError")
            real(name)

        cluster.delete_job = delete_job
        for _ in range(2):
            passes(controller)
            check("one Job that cannot be deleted keeps no other one", set(cluster.all_jobs) == {mine, stuck} and state(on)[0] == "running", len(cluster.all_jobs))
        said = [line for line in SAID.lines[lines:] if "could not be deleted" in line or "Job not deleted" in line]
        check("each pass logs the failure, and at its end that there is one", said == [
            "ERROR Job not deleted: name=by-hand answer=500 InternalError", "ERROR pass ended with Jobs that could not be deleted, the next one tries again: jobs=1"] * 2, said)
        cluster.delete_job = real
        passes(controller)
        check("every Job goes that is not that of a running execution", list(cluster.all_jobs) == [mine] and state(on)[0] == "running", list(cluster.all_jobs))

        # A role that cannot be closed now: somebody holds its row.
        rows("SELECT airlock.fail(%s, 'system', 'a test', '{}')", on, connection=RECORDS)
        with contextlib.closing(base.superuser("/var/run/postgresql", "tre")) as holder:
            holder.autocommit = False
            rows(f"ALTER ROLE {pod.reader} CONNECTION LIMIT 5", connection=holder)
            with mock.patch.object(tre_db, "LOCK_SECONDS", 1):
                passes(controller)
            check("a Job stays while a role of its run is open", list(cluster.all_jobs) == [mine] and left(pod.execution)[0] == [pod.reader], left(pod.execution)[0])
        passes(controller)
        cleaned_up("and goes after that", cluster, on, 1, 0)


def nothing_is_told():
    text = "\n".join(SAID.lines)
    found = [word for word in ("MARKER", "SELECT", "it is down", "Counts by year", "Traceback", NAMED, "2020-03-04", "findings") if word in text]
    check(f"no code, purpose, SQL, finding, name of a file or column, or text of an error is in the {len(SAID.lines)} lines that these cases logged", not found and len(SAID.lines) > 5, len(found))
    # Also of the runs that had roles and never a Job.
    forbidden = PASSWORDS | LOGINS
    check(f"and none of {len(forbidden)} passwords", len(PASSWORDS) > 1 and len(LOGINS) == 3 and not any(password in text for password in forbidden))
    ends = [line for line in SAID.lines if "run ended" in line]
    check(f"each of {len(ends)} lines about the end of a run has the reason and nothing of the detail",
          ends and all(re.fullmatch(r"INFO run ended: export=[0-9a-f-]{36} execution=[0-9a-f]{32} state=(in review|failed reason=[a-z-]+)", line) for line in ends), ends[:1])  # fmt: skip
    told = [re.search(r"export=(\S+) .*state=(in review|failed)(?: reason=(\S+))?$", line) for line in ends]
    wrong = [line[2] for line in told if line and state(line[1])[:2] != (line[2], line[3])]
    check("and it is the end that is on record", all(told) and not wrong, wrong[:3])
    details = "\n".join(detail for [detail] in rows("SELECT detail FROM airlock.failure", connection=RECORDS))
    check("nor in the details on record", details and not any(password in details for password in forbidden) and "MARKER" not in details)


PARTS = {
    "ends": (a_good_run, what_the_check_finds, a_lost_reply, refused_by_the_records, the_time_for_evidence, reasons, what_ran),
    "outages": (without_an_answer, turns, waiting, the_sweep_of_jobs, draining),
    "handoffs": (a_lost_lock, a_run_that_begins_during_a_sweep, a_late_request, a_job_that_arrives_after_it_was_not_found, a_run_whose_roles_a_controller_closed,
                 a_cleanup_of_the_shared_catalogs, the_collector, after_a_crash),
    "killed": (killed,), "unanswered": (unanswered,), "lost": (lost,), "lock": (lock,),
}  # fmt: skip


def main():
    safe.catch_all()
    logging.getLogger("airlock").setLevel(logging.INFO)
    for case in (*PARTS[sys.argv[1]], nothing_is_told):
        begun = time.monotonic()
        try:
            case()
        except (Exception, Broken) as problem:
            safe.failed(problem)
            check(f"{case.__name__} ended early", False, problem)
        safe.write(f"     {case.__name__}: {time.monotonic() - begun:.1f} s")
    raise SystemExit(1 if base.failures else 0)


if __name__ == "__main__":
    main()
