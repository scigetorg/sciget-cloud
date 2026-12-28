"""The executions of the airlock: how one starts, when it is over, and with which reason it ends.

Contract: docs/tre-airlock.md, "One execution" and "The controller". The records say what should
exist, and every step here can be the last one before a crash. So nothing is remembered between two
passes but whose turn it is, and what is over is read again from its beginning.

Only for the controller that holds the lock. It logs ids, states and reasons.
"""

import base64
import collections
import hashlib
import json
import logging
import pathlib
import re
import secrets
import socket
import time

import airlock_check
import psycopg2
from airlock_evidence import NotYet, Refused, judge
from airlock_kubernetes import EXTRA_SECONDS, JOB_PREFIX, PREFIX, NoAnswer, job_manifest, spec_sha256
from airlock_runs import IS_OPEN, READER, WRITER, close_role, open_run, there_is, transactions
from tre_db import READER_ROLE, connect

MOST_RUNS = 4
# For one reading of the evidence, and for trying until it is complete.
READING = "120s"
TRYING_SECONDS = 30
AGAIN_SECONDS = 0.5
AUDIT_FILE = re.compile(r"audit-\d{8}T\d{6}\.log", re.ASCII)
NOT_ALLOWED = 3
NO_JOB = "there is no Job"
DATA = ("generation", "dataset", "dataset_version", "vocabulary_version", "data_classification")
# Those of the annotations that are no secret.
OPEN_ANNOTATIONS = ("database", "generation", "reader", "writer", "entrypoint", "code")

# Of the program that decides, as it was when this process began.
CHECKER_SHA256 = hashlib.sha256(pathlib.Path(airlock_check.__file__).read_bytes()).digest()

log = logging.getLogger("airlock")


def newest_data(tre):
    """The newest generation as the records keep it, and whether it is sealed."""
    tre.execute(f"SELECT {', '.join(DATA)}, sealed_at IS NOT NULL FROM airlock.dataset ORDER BY generation DESC LIMIT 1")
    *values, sealed = tre.fetchone()
    return dict(zip(DATA, values)), sealed


def addresses_of(host):
    try:
        return [found[4][0] for found in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
    except OSError as error:
        raise NoAnswer(type(error).__name__) from None


def lets_runs_in(where):
    """An error unless the TRE database would ask the role of a run for its password.

    While it cleans up its shared catalogs, which is after each start of it, its rules refuse every such role. The group
    of the readers falls under the same rule. It has no password, so nobody ever logs in with this.
    """
    try:
        connect(**where, user=READER_ROLE, password="", application_name="airlock-controller").close()
        said = ""
    except psycopg2.OperationalError as error:
        said = str(error)
    if "no password supplied" not in said:
        raise NoAnswer("the TRE database lets no run in, or did not say so")


# What the API says of a pod


def container(pod, kind, name):
    """The status of this container, or {}."""
    return next((status for status in pod.get("status", {}).get(kind, []) if status["name"] == name), {})


def ended(pod, kind, name):
    """How this container ended, or {}."""
    return container(pod, kind, name).get("state", {}).get("terminated") or {}


def run_of(pod):
    return ended(pod, "initContainerStatuses", "run")


def addresses(pod):
    return [found["ip"] for found in pod.get("status", {}).get("podIPs", [])]


def job_has_ended(job):
    return any(condition["type"] in ("Complete", "Failed") and condition["status"] == "True" for condition in job.get("status", {}).get("conditions", []))


# What was asked of the API about a run. `unknown` says what it did not answer, or None.
Look = collections.namedtuple("Look", "job pods unknown", defaults=(None,))


def pod_of(pods, claim):
    """The pod that this is about: the one that has the claim, or else the only one."""
    if claim:
        return next((pod for pod in pods if pod["metadata"]["uid"] == claim["pod_uid"]), None)
    return pods[0] if len(pods) == 1 else None


def not_as_held(pod):
    """The first thing that a pod does not have whose outputs were collected and which nobody touched since, or None."""
    statuses = [*pod.get("status", {}).get("initContainerStatuses", []), *pod.get("status", {}).get("containerStatuses", [])]
    return next((what for what, holds in (
        ("the deletion of the pod", "deletionTimestamp" not in pod["metadata"]),
        ("the addresses of the pod", addresses(pod)),
        ("the exit status of run", run_of(pod).get("exitCode") == 0),
        ("the state of collect", "running" in container(pod, "containerStatuses", "collect").get("state", {})),
        ("the restarts of the containers", all(status["restartCount"] == 0 for status in statuses)),
    ) if not holds), None)  # fmt: skip


def changed_meanwhile(first, second):
    """What differs between two looks, the first one with one pod, or None."""
    job, [pod], _ = first
    job_after, pods_after, _ = second
    if not job or not job_after or job["metadata"]["uid"] != job_after["metadata"]["uid"]:
        return "the Job in the second reading"
    if len(pods_after) != 1 or pods_after[0]["metadata"]["uid"] != pod["metadata"]["uid"]:
        return "the pod in the second reading"
    if addresses(pods_after[0]) != addresses(pod):
        return "the addresses of the pod"
    return not_as_held(pods_after[0])


def not_as_reserved(reserved, databases, job, pods, claim, collection, outputs):
    """The first thing that is not what was reserved, by its name, or None. The records do not keep the address."""
    if not job:
        return "the Job"
    if len(pods) != 1:
        return "the number of pods"
    [pod], template = pods, job["spec"]["template"]
    owners = [(owner["kind"], owner["name"], owner["uid"]) for owner in pod["metadata"].get("ownerReferences", [])]
    execution = reserved["execution"]
    meant = {"generation": str(reserved["data"]["generation"]), "reader": READER + execution, "writer": WRITER + execution,
             "entrypoint": reserved["entrypoint"], "code": reserved["code"]}  # fmt: skip

    def as_meant(metadata):
        has = {name: metadata.get("annotations", {}).get(PREFIX + name) for name in OPEN_ANNOTATIONS}
        return has.pop("database") in databases and has == meant

    return next((what for what, holds in (
        ("the owner of the pod", owners == [("Job", JOB_PREFIX + execution, job["metadata"]["uid"])]),
        ("the claim", claim),
        ("the pod in the claim", claim and claim["pod_uid"] == pod["metadata"]["uid"]),
        ("the pod in the collection", collection["pod_uid"] == pod["metadata"]["uid"]),
        ("the spec of the pod in the Job", spec_sha256(template["spec"]) == reserved["template_sha256"]),
        ("the spec of the pod", spec_sha256(pod["spec"]) == reserved["template_sha256"]),
        ("the annotations of the pod in the Job", as_meant(template["metadata"])),
        ("the annotations of the pod", as_meant(pod["metadata"])),
        ("the generation in the claim", claim and claim["generation"] == reserved["data"]["generation"]),
        ("the entrypoint in the claim", claim and claim["entrypoint"] == reserved["entrypoint"]),
        ("the code in the claim", claim and claim["code_sha256"] == hashlib.sha256(reserved["code"].encode()).hexdigest()),
        ("the number of outputs", outputs == collection["files"]),
    ) if not holds), None)  # fmt: skip


def reason_of(pod, too_long, same_data, late, cut, claim, collection, difference, refusal):
    """(reason, detail) of the first line of the contract's table that fits, or None. `cut`: how a controller or the database ended the run before it was over, or None."""
    pod = pod or {}
    # First: what the run did after that says nothing about it. Past the deadline the reaper closes every role, so that a role is closed means nothing then.
    if cut and not collection and not late:
        return "system", cut
    if too_long or pod.get("status", {}).get("reason") == "DeadlineExceeded":
        return "time-limit", "the pod reached its time limit"
    if not same_data:
        return "data-changed", "the newest generation of the data is not the reserved one"
    if late:
        return "system", "the deadline of the reservation has passed"
    if not collection:
        if claim and run_of(pod).get("exitCode", 0) != 0:
            return "code-failed", "the program ended with another status than 0"
        if ended(pod, "containerStatuses", "collect").get("exitCode") == NOT_ALLOWED:
            return "files", "the collector refused the files"
        return "system", "nothing was collected" if pod else "nothing was collected, and the pod is not there"
    if difference:
        return "system", f"what ran is not what was reserved: {difference}"
    if refusal:
        return "evidence", refusal
    return None


class Executions:
    def __init__(self, settings, kubernetes):
        self.limits = {name: settings[name] for name in ("connectionLimit", "statementTimeout", "tempFileLimit")}
        self.classification = settings["dataClassification"]
        self.where, self.database = settings["tre"], settings["tre"]["host"]
        self.kubernetes = kubernetes
        # When each run was last tried to be finished, so that one that is held does not keep the turn.
        self.tried = {}

    def start(self, records, tre, prove_lock):
        """Start what waits, oldest first, while there is room."""
        while True:
            records.execute(
                "WITH running AS MATERIALIZED (SELECT requester FROM airlock.export_state WHERE state = 'running')"
                " SELECT id::text FROM airlock.export_state WHERE state = 'submitted' AND requester NOT IN (SELECT requester FROM running)"
                " AND (SELECT count(*) FROM running) < %s ORDER BY received_at, id LIMIT 1", (MOST_RUNS,))
            waiting = records.fetchone()
            if not waiting:
                return
            data, sealed = newest_data(tre)
            if not sealed or data["data_classification"] != self.classification:
                return
            self._start(waiting[0], data, records, tre, prove_lock)

    @staticmethod
    def _audit_file(tre):
        """The file that the evidence of a new run begins in. Without one nothing starts, and what runs still ends."""
        try:
            tre.execute("SELECT pg_current_logfile()")
        except psycopg2.Error as error:
            if tre.connection.closed:
                raise
            raise NoAnswer(f"the file of the audit log: {type(error).__name__}") from None
        file = (tre.fetchone()[0] or "").rpartition("/")[2]
        if not AUDIT_FILE.fullmatch(file):
            raise NoAnswer("the audit log has no file, or one with another name")
        return file

    def _start(self, export, data, records, tre, prove_lock):
        # All that can fail without a trace comes before the reservation: an export has room for one.
        template = self.kubernetes.template()
        database = addresses_of(self.database)[0]
        audit_file = self._audit_file(tre)
        lets_runs_in(self.where)
        execution, spec = secrets.token_hex(16), template["spec"]
        run = spec["initContainers"][0]
        records.execute(
            "SELECT airlock.reserve(%s, %s, %s, %s, %s, %s, clock_timestamp() + make_interval(secs => %s))",
            (export, execution, audit_file, run["image"], json.dumps(data), spec_sha256(spec), spec["activeDeadlineSeconds"] + EXTRA_SECONDS))
        log.info("run reserved: export=%s execution=%s", export, execution)
        records.execute(
            "SELECT x.deadline, e.entrypoint, convert_from(e.code, 'UTF8') FROM airlock.execution x JOIN airlock.export e ON e.id = x.export_id"
            " WHERE x.execution = %s", (execution,))
        deadline, entrypoint, code = records.fetchone()
        tre.execute(f"SELECT 'airlock begin {execution}'")
        # Who has lost the lock makes nothing of its reservation: the next holder ends the export.
        prove_lock(records)
        with transactions(tre.connection):
            reader_password, writer_password = open_run(tre, execution, deadline, self.limits)
            tre.connection.commit()
        job = job_manifest(template, execution, {
            "database": database, "generation": str(data["generation"]), "entrypoint": entrypoint, "code": code,
            "reader": READER + execution, "reader-password": reader_password, "writer": WRITER + execution, "writer-password": writer_password,
        })  # fmt: skip
        prove_lock(records)
        try:
            self.kubernetes.create_job(job)
            log.info("run started: execution=%s", execution)
        except NoAnswer as error:
            # Never again. Whether there is a Job shows when somebody looks for it.
            log.error("the request for the Job got no good answer: execution=%s answer=%s", execution, error)

    def _running(self, records):
        """(execution, export, whether its deadline has passed), first the one that was not tried for the longest time."""
        records.execute(
            "SELECT x.execution, x.export_id::text, clock_timestamp() >= x.deadline FROM airlock.execution x"
            " JOIN airlock.export_state s ON s.id = x.export_id WHERE s.state = 'running' ORDER BY x.at, x.execution")
        found = records.fetchall()
        self.tried = {execution: self.tried[execution] for execution, _, _ in found if execution in self.tried}
        return sorted(found, key=lambda run: self.tried.get(run[0], 0))

    def finish(self, records, tre):
        """End at most one run that is over."""
        for execution, export, late in self._running(records):
            missing = False
            try:
                if not late:
                    over = self._is_over(execution, tre)
                    if not over:
                        continue
                    missing = over == NO_JOB
            except NoAnswer as error:
                log.warning("no answer whether this run is over: execution=%s answer=%s", execution, error)
                continue
            self.tried[execution] = max(self.tried.values(), default=0) + 1
            try:
                self._finish(execution, export, late, missing, records, tre)
            except NoAnswer as error:
                log.warning("run held without an answer: execution=%s answer=%s", execution, error)
            return

    def _is_over(self, execution, tre):
        """Why it is over, or None. That there is no Job is believed only when it is still so behind closed roles."""
        tre.execute(
            "SELECT EXISTS (SELECT FROM airlock.collection WHERE writer_role = %(role)s)"
            " AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE usename = %(role)s)", {"role": WRITER + execution})
        if tre.fetchone()[0]:
            return "it is collected"
        job = self.kubernetes.job(execution)
        if job is None:
            return NO_JOB
        return "its Job has ended" if job_has_ended(job) else None

    def _close(self, execution, tre):
        """Whether both roles are closed now, and whether the reader was "open" until then, "closed" or "gone"."""
        roles = [READER + execution, WRITER + execution]
        with transactions(tre.connection):
            tre.execute("SELECT CASE WHEN rolcanlogin THEN 'open' ELSE 'closed' END FROM pg_roles WHERE rolname = %s", (roles[0],))
            [reader] = tre.fetchone() or ["gone"]
            tre.connection.commit()
            for role in roles:
                close_role(tre, role, "the run is over")
            return not any(there_is(tre, role, IS_OPEN) for role in roles), reader

    def _look(self, execution, late):
        """Without an answer the run is held, but not beyond its deadline. Then what one of them said counts by itself."""
        job, pods, unknown = None, [], []
        try:
            job = self.kubernetes.job(execution)
        except NoAnswer:
            if not late:
                raise
            unknown.append("the Job")
        try:
            pods = self.kubernetes.pods(execution)
        except NoAnswer:
            if not late:
                raise
            unknown.append("the pods")
        return Look(job, pods, " and ".join(unknown) or None)

    def _databases(self, late):
        """The addresses that a run could have been given, in the same way."""
        try:
            return addresses_of(self.database)
        except NoAnswer:
            if not late:
                raise
            return []

    def _finish(self, execution, export, late, missing, records, tre):
        """Each step makes the next one trustworthy, see the contract.

        `missing`: there was no Job when this began. One that is there now came too late: its roles were closed under it.
        A reader that was closed before is what a controller leaves that stopped after this step, here or in an earlier pass, and what the
        database leaves that has cleaned up its shared catalogs. Without one it is the same, if there is anything else of a run. If not, the
        controller stopped before it made the roles.
        """
        closed, reader = self._close(execution, tre)
        if not closed:
            log.error("run held, its roles are not closed: execution=%s", execution)
            return
        first = job, pods, unknown = self._look(execution, late)
        claim, collection = self._rows(execution, tre)
        data_after, _ = newest_data(tre)
        reserved = self._reserved(execution, records)
        pod = pod_of(pods, claim)

        evidence = refusal = difference = None
        outputs = {}
        if collection and job and pod and len(pods) == 1:
            difference = not_as_held(pod)
            if not difference:
                evidence, refusal = self._evidence(execution, reserved["audit_file"], pod, tre)
                outputs = self._outputs(execution, tre)
                # Last, so that what is read above was read while the pod was held.
                second = self._look(execution, late)
                difference, unknown = changed_meanwhile(first, second), unknown or second.unknown
                if difference:
                    evidence = None
        if collection and not difference:
            difference = not_as_reserved(reserved, self._databases(late), job, pods, claim, collection, len(outputs))

        # Only now, so that the time which the evidence took counts as well.
        status = pod.get("status", {}) if pod else {}
        records.execute(
            "SELECT now >= x.deadline, COALESCE(now >= %s::timestamptz + make_interval(secs => %s), false)"
            " FROM airlock.execution x, (SELECT clock_timestamp() AS now OFFSET 0) clock WHERE x.execution = %s",
            (status.get("startTime"), pod["spec"].get("activeDeadlineSeconds") if pod else None, execution))
        late, too_long = records.fetchone()
        cut = None
        if missing and job:
            cut = "the Job came after there was none, and its roles were closed"
        elif reader == "closed" or reader == "gone" and (job or pods or claim):
            cut = "its roles had been closed before, and nothing was collected"
        failure = reason_of(
            pod, too_long, data_after["generation"] == reserved["data"]["generation"], late, cut, claim, collection, difference, refusal)
        found = seen(job, pod, data_after, evidence)
        if failure:
            reason, detail = failure
            self._fail(export, execution, reason, detail + no_answer_about(unknown), found, records)
        else:
            self._check(export, execution, found, outputs, records)
        self._remove(execution, tre)

    @staticmethod
    def _outputs(execution, tre):
        """{name: bytes}"""
        tre.execute("SELECT name, content FROM airlock.output WHERE writer_role = %s", (WRITER + execution,))
        return {name: bytes(content) for name, content in tre.fetchall()}

    @staticmethod
    def _rows(execution, tre):
        """The claim and the collection of this execution, each by the name of its own role, or None."""
        found = []
        for table, column, role, names in (
            ("claim", "reader_role", READER, ("generation", "entrypoint", "code_sha256")), ("collection", "writer_role", WRITER, ("files",)),
        ):
            tre.execute(f"SELECT pod_uid::text, {', '.join(names)} FROM airlock.{table} WHERE {column} = %s", (role + execution,))
            row = tre.fetchone()
            found.append(dict(zip(("pod_uid", *names), row)) if row else None)
        return found

    @staticmethod
    def _reserved(execution, records):
        records.execute(
            "SELECT x.audit_file, x.data, x.template_sha256, e.entrypoint, convert_from(e.code, 'UTF8')"
            " FROM airlock.execution x JOIN airlock.export e ON e.id = x.export_id WHERE x.execution = %s", (execution,))
        audit_file, data, template, entrypoint, code = records.fetchone()
        return {"execution": execution, "audit_file": audit_file, "data": data, "template_sha256": bytes(template), "entrypoint": entrypoint, "code": code}

    def _evidence(self, execution, audit_file, pod, tre):
        """(the bytes or None, why they do not count or None). A lost connection is an error."""
        limit = time.monotonic() + TRYING_SECONDS
        while True:
            evidence, again = None, False
            try:
                evidence = self._read_log(execution, audit_file, addresses(pod), tre)
                judge(evidence, execution, addresses(pod), pod["metadata"]["uid"])
                return evidence, None
            except Refused as error:
                again, refusal = isinstance(error, NotYet), str(error)
            except psycopg2.Error as error:
                if tre.connection.closed:
                    raise
                again = isinstance(error, psycopg2.errors.NoDataFound)
                # Of another error only the type: its text can have a part of a record.
                text = error.diag.message_primary or ""
                refusal = text if text.startswith("run_log: ") else f"the evidence cannot be read: {type(error).__name__}"
            # No reading begins after the time for it.
            if not again or time.monotonic() + AGAIN_SECONDS >= limit:
                return evidence, refusal
            time.sleep(AGAIN_SECONDS)
            # That can have taken longer than it was asked to.
            if time.monotonic() >= limit:
                return evidence, refusal

    @staticmethod
    def _read_log(execution, audit_file, pod_addresses, tre):
        mark = secrets.token_hex(16)
        tre.execute(f"SELECT 'airlock end {execution} {mark}'")
        with transactions(tre.connection):
            tre.execute("SELECT set_config('statement_timeout', %s, true)", (READING,))
            tre.execute("SELECT airlock.run_log(%s, %s, %s, %s::inet[])", (execution, audit_file, mark, pod_addresses))
            return "".join(f"{line}\n" for [line] in tre.fetchall()).encode()

    @staticmethod
    def _fail(export, execution, reason, detail, found, records):
        records.execute("SELECT airlock.fail(%s, %s, %s, %s)", (export, reason, detail, json.dumps(found)))
        log.info("run ended: export=%s execution=%s state=failed reason=%s", export, execution, reason)

    @staticmethod
    def _check(export, execution, found, outputs, records):
        """The end of a run that nothing speaks against. The records decide what the findings mean: a bundle, or a failure and its reason."""
        files = [{"name": name, "content": base64.b64encode(content).decode()} for name, content in outputs.items()]
        records.execute("SELECT airlock.finish(%s, %s, %s, %s, %s)", (
            export, json.dumps(found), json.dumps(files), CHECKER_SHA256, json.dumps(airlock_check.check(outputs))))
        [reason] = records.fetchone()
        log.info("run ended: export=%s execution=%s state=%s", export, execution, f"failed reason={reason}" if reason else "in review")

    def _remove(self, execution, tre):
        """What the run left. If this does not come to its end, the sweep does it."""
        try:
            self.kubernetes.delete_job(JOB_PREFIX + execution)
        except NoAnswer as error:
            log.warning("Job not deleted, the sweep tries again: execution=%s answer=%s", execution, error)
        tre.execute("DELETE FROM airlock.output WHERE writer_role = %s", (WRITER + execution,))

    def drain(self, records, tre):
        """End every run, whatever it does."""
        for execution, export, _ in self._running(records):
            closed, _ = self._close(execution, tre)
            if not closed:
                log.error("run not ended, its roles are not closed: execution=%s", execution)
                continue
            job, pods, unknown = self._look(execution, late=True)
            claim, _ = self._rows(execution, tre)
            data_after, _ = newest_data(tre)
            self._fail(export, execution, "system", "the airlock drains" + no_answer_about(unknown), seen(job, pod_of(pods, claim), data_after), records)
            self._remove(execution, tre)

    def give_up(self, records):
        """End the runs past their deadline while the TRE database is gone. Their roles have expired."""
        for execution, export, late in self._running(records):
            if late:
                self._fail(export, execution, "system", "the deadline of the reservation has passed, without the TRE database", {}, records)


def no_answer_about(unknown):
    """What the detail says when something is not on record because nobody answered, and not because it was not there."""
    return f", and Kubernetes gave no answer about {unknown}" if unknown else ""


def seen(job, pod, data_after, evidence=None):
    """What the records keep of a run, with the names of airlock.result."""
    found = {"data_after": data_after, "job_uid": job and job["metadata"]["uid"], "log": evidence and base64.b64encode(evidence).decode()}
    if pod:
        run = run_of(pod)
        found |= {"pod_uid": pod["metadata"]["uid"], "pod_addresses": addresses(pod), "exit_code": run.get("exitCode"),
                  "started_at": run.get("startedAt"), "finished_at": run.get("finishedAt")}  # fmt: skip
    return found
