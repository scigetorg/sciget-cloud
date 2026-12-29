"""How a run ends, and what is asked of the Kubernetes API: the pure parts of units 4c and 5 of docs/tre-airlock.md.

verify_airlock_controller.py runs programs with it, on a real API server and both databases.
"""
import contextlib
import copy
import hashlib
import http.client
import http.server
import json
import pathlib
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

import leaks
from test_tre_airlock_submission import CONTRACT, execution, kubernetes, runs

EXECUTION = "0123456789abcdef" * 2
POD, JOB, OTHER = ("00000000-0000-0000-0000-00000000000%d" % number for number in (1, 2, 3))
SPEC = {"activeDeadlineSeconds": 600, "initContainers": [{"name": "run", "image": "x"}], "containers": [{"name": "collect"}]}
# By sha256sum, of {"activeDeadlineSeconds":600,"containers":[{"name":"collect"}],"initContainers":[{"image":"x","name":"run"}]}
SPEC_SHA256 = "ba017a2a986e6140748394aae9da8e1f349fcff91bd377b77eb61699455e0418"
CODE = "SELECT $(1);\n"
# The limits of the contract for what is asked of Kubernetes, and not those of the client: a client with others is wrong.
BYTES, ITEMS, PARTS, SECONDS = 4_194_304, 1000, 100, 10
CODE_SHA256 = "adbfedbd78f0b5deac27b0df038afa905da9ae4e5ab466dee0c32f7a4f06b6a1"
ANNOTATIONS = {
    "database": "10.0.0.1", "generation": "3", "reader": f"tre_r_{EXECUTION}", "reader-password": leaks.MARKER, "writer": f"tre_w_{EXECUTION}", "writer-password": leaks.MARKER,
    "entrypoint": "psql", "code": CODE,
}  # fmt: skip


def change(found, *path, to=None):
    """A copy with another value at this place, or without it."""
    copied = copy.deepcopy(found)
    inner = copied
    for key in path[:-1]:
        inner = inner[key]
    if to is None:
        del inner[path[-1]]
    else:
        inner[path[-1]] = to
    return copied


def world():
    """What the controller finds after a good run."""
    job = kubernetes.job_manifest({"metadata": {"labels": {"app": "tre-run"}}, "spec": SPEC}, EXECUTION, ANNOTATIONS)
    job["metadata"]["uid"] = JOB
    pod = {
        "metadata": {**copy.deepcopy(job["spec"]["template"]["metadata"]), "uid": POD, "ownerReferences": [{"kind": "Job", "name": f"run-{EXECUTION}", "uid": JOB}]},
        "spec": copy.deepcopy(SPEC) | {"nodeName": "here"},
        "status": {
            "startTime": "2026-01-01T00:00:00Z", "podIPs": [{"ip": "10.0.0.7"}],
            "initContainerStatuses": [{"name": "run", "restartCount": 0, "state": {"terminated": {"exitCode": 0, "startedAt": "2026-01-01T00:00:01Z", "finishedAt": "2026-01-01T00:00:02Z"}}}],
            "containerStatuses": [{"name": "collect", "restartCount": 0, "state": {"running": {}}}],
        },
    }  # fmt: skip
    return {
        "reserved": {"execution": EXECUTION, "data": {"generation": 3}, "template_sha256": bytes.fromhex(SPEC_SHA256), "entrypoint": "psql", "code": CODE},
        "databases": ["10.0.0.1"], "job": job, "pods": [pod],
        "claim": {"pod_uid": POD, "generation": 3, "entrypoint": "psql", "code_sha256": CODE_SHA256},
        "collection": {"pod_uid": POD, "files": 2}, "outputs": 2,
    }  # fmt: skip


def look(job, pods):
    return execution.Look(job, pods)


class WhatRanTest(unittest.TestCase):
    def test_a_good_run_is_what_was_reserved(self):
        self.assertIsNone(execution.not_as_reserved(**world()))
        self.assertIsNone(execution.not_as_held(*world()["pods"]))
        # Two readings are never the same objects, and the second one has more of what changes by itself.
        first, second = world(), world()
        second["pods"][0]["metadata"]["resourceVersion"] = second["job"]["metadata"]["resourceVersion"] = "2"
        self.assertIsNone(execution.changed_meanwhile(look(first["job"], first["pods"]), look(second["job"], second["pods"])))

    def test_each_difference_is_named(self):
        good = world()
        annotations = ("metadata", "annotations")
        cases = [
            ("the Job", good | {"job": None}), ("the number of pods", good | {"pods": []}), ("the number of pods", good | {"pods": good["pods"] * 2}),
            ("the claim", good | {"claim": None}), ("the number of outputs", good | {"outputs": 1}), ("the number of outputs", good | {"outputs": 3}),
            ("the owner of the pod", change(good, "pods", 0, "metadata", "ownerReferences")),
            ("the owner of the pod", change(good, "pods", 0, "metadata", "ownerReferences", 0, "uid", to=OTHER)),
            ("the owner of the pod", change(good, "pods", 0, "metadata", "ownerReferences", 0, "kind", to="ReplicaSet")),
            ("the owner of the pod", change(good, "pods", 0, "metadata", "ownerReferences", to=good["pods"][0]["metadata"]["ownerReferences"] * 2)),
            ("the owner of the pod", change(good, "job", "metadata", "uid", to=OTHER)),
            ("the pod in the claim", change(good, "claim", "pod_uid", to=OTHER)), ("the pod in the collection", change(good, "collection", "pod_uid", to=OTHER)),
            ("the spec of the pod", change(good, "pods", 0, "spec", "containers", 0, "image", to="other")),
            ("the spec of the pod", change(good, "pods", 0, "spec", "hostNetwork", to=True)),
            ("the spec of the pod in the Job", change(good, "job", "spec", "template", "spec", "activeDeadlineSeconds", to=601)),
            ("the generation in the claim", change(good, "claim", "generation", to=2)), ("the entrypoint in the claim", change(good, "claim", "entrypoint", to="python3")),
            ("the code in the claim", change(good, "claim", "code_sha256", to=hashlib.sha256(b"SELECT 1").hexdigest())),
        ]  # fmt: skip
        for name in execution.OPEN_ANNOTATIONS:
            for to in (None, "other"):
                cases += [("the annotations of the pod", change(good, "pods", 0, *annotations, f"tre-airlock/{name}", to=to)),
                          ("the annotations of the pod in the Job", change(good, "job", "spec", "template", *annotations, f"tre-airlock/{name}", to=to))]  # fmt: skip
        for expected, found in cases:
            # The hash in the claim and the annotation belong to each other, so that both wrong is no way around.
            self.assertEqual(execution.not_as_reserved(**found), expected)
        named = {expected for expected, _ in cases}
        source = (pathlib.Path(execution.__file__)).read_text()
        body = source[source.index("def not_as_reserved"):source.index("def reason_of")]
        self.assertEqual(named, set(re.findall(r'(?:return |\()"(the [^"]+)"', body)), "a comparison without a case")

    def test_the_code_of_somebody_else_with_its_own_right_hash(self):
        """The claim has the hash of what ran, and the pod shows the same code. Only the export on record says no."""
        other = "SELECT 'another export'"
        found = change(world(), "claim", "code_sha256", to=hashlib.sha256(other.encode()).hexdigest())
        found = change(found, "pods", 0, "metadata", "annotations", "tre-airlock/code", to=other)
        found = change(found, "job", "spec", "template", "metadata", "annotations", "tre-airlock/code", to=other)
        self.assertEqual(execution.not_as_reserved(**found), "the annotations of the pod in the Job")

    def test_no_secret_is_compared_and_no_value_is_named(self):
        self.assertEqual(set(ANNOTATIONS) - set(execution.OPEN_ANNOTATIONS), {"reader-password", "writer-password"})
        self.assertEqual({f"`{name}`" for name in ANNOTATIONS} - set(re.findall(r"`[\w-]+`", CONTRACT[CONTRACT.index("**What differs between runs is in annotations**"):][:400])), set())

    def test_a_pod_that_is_held_since_its_collection(self):
        [pod] = world()["pods"]
        status = ("status", "containerStatuses", 0)
        cases = [
            ("the deletion of the pod", change(pod, "metadata", "deletionTimestamp", to="2026-01-01T00:00:00Z")),
            ("the addresses of the pod", change(pod, "status", "podIPs")), ("the addresses of the pod", change(pod, "status", "podIPs", to=[])),
            ("the exit status of run", change(pod, "status", "initContainerStatuses", 0, "state", "terminated", "exitCode", to=1)),
            ("the exit status of run", change(pod, "status", "initContainerStatuses", 0, "state", to={"running": {}})), ("the exit status of run", change(pod, "status", "initContainerStatuses")),
            ("the state of collect", change(pod, *status, "state", to={"terminated": {"exitCode": 0}})), ("the state of collect", change(pod, "status", "containerStatuses")),
            ("the restarts of the containers", change(pod, *status, "restartCount", to=1)), ("the restarts of the containers", change(pod, "status", "initContainerStatuses", 0, "restartCount", to=1)),
        ]  # fmt: skip
        for expected, found in cases:
            self.assertEqual(execution.not_as_held(found), expected)

    def test_the_second_reading(self):
        job, [pod] = world()["job"], world()["pods"]
        for expected, after in (
            ("the Job in the second reading", (None, [pod])), ("the Job in the second reading", (change(job, "metadata", "uid", to=OTHER), [pod])),
            ("the pod in the second reading", (job, [])), ("the pod in the second reading", (job, [pod, pod])),
            ("the pod in the second reading", (job, [change(pod, "metadata", "uid", to=OTHER)])),
            ("the addresses of the pod", (job, [change(pod, "status", "podIPs", 0, "ip", to="10.0.0.8")])),
            ("the state of collect", (job, [change(pod, "status", "containerStatuses", 0, "state", to={"terminated": {"exitCode": 1}})])),
        ):  # fmt: skip
            self.assertEqual(execution.changed_meanwhile(look(job, [pod]), look(*after)), expected)


class ReasonTest(unittest.TestCase):
    def test_the_first_line_that_fits_decides(self):
        """From the last line of the contract's table to the first: each one is added to those below it."""
        table = CONTRACT[CONTRACT.index("| What was seen | Reason |"):CONTRACT.index("The time limit is read from the pod")]
        documented = re.findall(r"^\| .+ \| `([\w-]+)`", table, re.M)
        [good] = world()["pods"]
        failed = change(good, "status", "initContainerStatuses", 0, "state", "terminated", "exitCode", to=1)
        refused = change(good, "status", "containerStatuses", 0, "state", to={"terminated": {"exitCode": 3}})
        both = change(refused, "status", "initContainerStatuses", 0, "state", "terminated", "exitCode", to=1)
        given = {"pod": good, "too_long": False, "same_data": True, "late": False, "cut": None, "claim": {"pod_uid": POD}, "collection": {"pod_uid": POD}, "difference": None, "refusal": None}

        def reason(**changes):
            given.update(changes)
            return execution.reason_of(**given)[0]

        # The check decides about it.
        self.assertIsNone(execution.reason_of(**given))
        found = [reason(refusal="x"), reason(difference="x"), reason(collection=None), reason(pod=refused), reason(pod=both),
                 reason(late=True), reason(same_data=False), reason(too_long=True), reason(late=False, cut="the Job came after there was none"), reason(cut="its roles had been closed before")]
        self.assertEqual(found[::-1], documented)
        self.assertEqual(found, ["evidence", "system", "system", "files", "code-failed", "system", "data-changed", "time-limit", "system", "system"])
        given.update(too_long=False, cut=None, pod=change(failed, "status", "reason", to="DeadlineExceeded"))
        self.assertEqual(reason(), "time-limit")

    def test_a_run_that_a_controller_ended(self):
        """Before the deadline of its reservation that comes before all that the run did after it. From the deadline on every role is closed, and it says nothing."""
        [good] = world()["pods"]
        failed = change(good, "status", "initContainerStatuses", 0, "state", "terminated", "exitCode", to=1)
        cut, claim = "its roles had been closed before, and nothing was collected", {"pod_uid": POD}
        for pod in (None, good, failed, change(failed, "status", "reason", to="DeadlineExceeded")):
            for too_long in (False, True):
                for same_data in (False, True):
                    of_the_table = "time-limit" if too_long or pod and "reason" in pod["status"] else "data-changed" if not same_data else "system"
                    with self.subTest(too_long=too_long, same_data=same_data, pod=pod and list(pod["status"])):
                        self.assertEqual(execution.reason_of(pod, too_long, same_data, False, cut, claim, None, None, None), ("system", cut))
                        # With the deadline passed, or a collection, it is as if nobody had closed anything.
                        for late, collection in ((True, None), (True, claim), (False, claim)):
                            found = execution.reason_of(pod, too_long, same_data, late, cut, claim, collection, None, None)
                            self.assertEqual(found, execution.reason_of(pod, too_long, same_data, late, None, claim, collection, None, None))
                            # A good collection in time goes on to the check, where the table has nothing against it.
                            self.assertEqual(found and found[0], None if of_the_table == "system" and collection and not late else of_the_table)

    def test_what_is_no_failure_of_the_code(self):
        """Without a claim the code did not start. With one that is not there yet, or a pod that is gone, nobody knows its status."""
        [good] = world()["pods"]
        failed = change(good, "status", "initContainerStatuses", 0, "state", "terminated", "exitCode", to=1)
        running = change(good, "status", "initContainerStatuses", 0, "state", to={"running": {}})
        for pod, claim in ((failed, None), (running, {"pod_uid": POD}), (None, {"pod_uid": POD}), (good, {"pod_uid": POD})):
            self.assertEqual(execution.reason_of(pod, False, True, False, None, claim, None, None, None)[0], "system")

    def test_only_status_3_is_about_the_files(self):
        """The collector ends with another one when it is killed, starts a second time or loses the database."""
        [good] = world()["pods"]
        for status, expected in ((3, "files"), (0, "system"), (1, "system"), (2, "system"), (137, "system")):
            pod = change(good, "status", "containerStatuses", 0, "state", to={"terminated": {"exitCode": status}})
            self.assertEqual(execution.reason_of(pod, False, True, False, None, {"pod_uid": POD}, None, None, None)[0], expected, status)

    def test_a_job_that_came_too_late(self):
        """The controller closed the roles under it, so what its program did is not the fault of the code. What was collected counts all the same."""
        [good] = world()["pods"]
        failed = change(good, "status", "initContainerStatuses", 0, "state", "terminated", "exitCode", to=1)
        given = {"too_long": False, "same_data": True, "late": False, "cut": "the Job came after there was none, and its roles were closed", "claim": {"pod_uid": POD}, "difference": None, "refusal": None}
        self.assertEqual(execution.reason_of(pod=failed, collection=None, **given), ("system", "the Job came after there was none, and its roles were closed"))
        self.assertIsNone(execution.reason_of(pod=good, collection={"pod_uid": POD}, **given))

    def test_what_nobody_answered_is_named(self):
        """Past the deadline. The Job that was seen stays, and the detail tells no answer from an answer that says no."""
        job = world()["job"]
        for jobs, pods, expected, detail in (
            (job, kubernetes.NoAnswer("503"), (job, [], "the pods"), ", and Kubernetes gave no answer about the pods"),
            (kubernetes.NoAnswer("503"), [], (None, [], "the Job"), ", and Kubernetes gave no answer about the Job"),
            (kubernetes.NoAnswer("503"), kubernetes.NoAnswer("503"), (None, [], "the Job and the pods"), ", and Kubernetes gave no answer about the Job and the pods"),
            (None, [], (None, [], None), ""), (job, [], (job, [], None), ""),
        ):  # fmt: skip
            asked = mock.Mock(job=mock.Mock(side_effect=[jobs] * 2), pods=mock.Mock(side_effect=[pods] * 2))
            executions = mock.Mock(kubernetes=asked)
            found = execution.Executions._look(executions, EXECUTION, True)
            self.assertEqual((found, execution.no_answer_about(found.unknown)), (expected, detail))
            if found.unknown:
                with self.assertRaises(kubernetes.NoAnswer):
                    execution.Executions._look(executions, EXECUTION, False)

    def test_no_reading_begins_after_the_time_for_it(self):
        """Also when the wait before it took longer than it was asked to."""
        for wakes_after, readings in ((0.5, 4), (60, 1)):
            clock = [0.0]
            executions = mock.Mock(_read_log=mock.Mock(side_effect=execution.NotYet("a connection has no end")))
            with mock.patch.object(execution, "time", mock.Mock(monotonic=lambda: clock[0], sleep=lambda _: clock.__setitem__(0, clock[0] + wakes_after))), mock.patch.object(execution, "TRYING_SECONDS", 2):  # noqa: B023
                self.assertEqual(execution.Executions._evidence(executions, EXECUTION, "x", world()["pods"][0], None), (None, "a connection has no end"))
            self.assertEqual(executions._read_log.call_count, readings)

    def test_the_pod_that_it_is_about(self):
        first, second = ({"metadata": {"uid": uid}} for uid in (POD, OTHER))
        for pods, claim, expected in (
            ([], None, None), ([first], None, first), ([first, second], None, None), ([first, second], POD, first), ([second, first], POD, first), ([second], POD, None),
        ):  # fmt: skip
            self.assertEqual(execution.pod_of(pods, claim and {"pod_uid": claim}), expected)

    def test_a_job_that_has_ended(self):
        for conditions, expected in (
            ([], False), ([{"type": "Failed", "status": "True"}], True), ([{"type": "Complete", "status": "True"}], True), ([{"type": "Failed", "status": "False"}], False),
            ([{"type": "FailureTarget", "status": "True"}], False), ([{"type": "Suspended", "status": "True"}], False),
        ):  # fmt: skip
            self.assertEqual(execution.job_has_ended({"status": {"conditions": conditions}}), expected, conditions)
        self.assertFalse(execution.job_has_ended({}))

    def test_what_the_records_keep(self):
        job, [pod] = world()["job"], world()["pods"]
        self.assertEqual(execution.seen(job, pod, {"generation": 3}, b"log\n"), {
            "job_uid": JOB, "pod_uid": POD, "pod_addresses": ["10.0.0.7"], "exit_code": 0, "data_after": {"generation": 3}, "log": "bG9nCg==",
            "started_at": "2026-01-01T00:00:01Z", "finished_at": "2026-01-01T00:00:02Z",
        })  # fmt: skip
        self.assertEqual(execution.seen(None, None, {}), {"job_uid": None, "data_after": {}, "log": None})
        self.assertEqual(execution.seen(job, {"metadata": {"uid": POD}}, {})["pod_addresses"], [])

    def test_the_numbers_are_those_of_the_contract(self):
        [(reading, trying)] = re.findall(r"records for one run, (\d+) seconds for one reading, (\d+) seconds of trying until it is complete", CONTRACT)
        self.assertEqual((execution.READING, execution.TRYING_SECONDS), (f"{reading}s", int(trying)))
        self.assertEqual(int(re.search(r"\| (\d+) seconds more, from the reservation, for a pod that never starts \|", CONTRACT)[1]), kubernetes.EXTRA_SECONDS)
        self.assertIn(f"ended with status {execution.NOT_ALLOWED} | `files`", CONTRACT)
        self.assertEqual((runs.READER, runs.WRITER), ("tre_r_", "tre_w_"))


class JobTest(unittest.TestCase):
    def test_the_job(self):
        template = {"metadata": {"labels": {"app": "tre-run"}}, "spec": SPEC}
        found = kubernetes.job_manifest(template, EXECUTION, ANNOTATIONS)
        expected = {
            "apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": f"run-{EXECUTION}", "namespace": "tre-run"},
            "spec": {"backoffLimit": 0, "completions": 1, "parallelism": 1, "activeDeadlineSeconds": 1500, "template": {
                "metadata": {"labels": {"app": "tre-run", "tre-airlock/execution": EXECUTION}, "annotations": {f"tre-airlock/{name}": value for name, value in ANNOTATIONS.items()}},
                "spec": SPEC,
            }},
        }
        found_ann = found["spec"]["template"]["metadata"]["annotations"]
        expected_ann = expected["spec"]["template"]["metadata"]["annotations"]
        self.assertEqual(set(found_ann), set(expected_ann))
        wrong = [key for key in expected_ann if found_ann[key] != expected_ann[key]]
        self.assertEqual(wrong, [])
        self.assertEqual(change(found, "spec", "template", "metadata", "annotations"), change(expected, "spec", "template", "metadata", "annotations"))
        self.assertEqual(template["metadata"], {"labels": {"app": "tre-run"}})

    def test_the_hash_of_a_spec(self):
        """Of the JSON with sorted keys and no spaces, without the field that the scheduler sets."""
        expected = hashlib.sha256(b'{"a":[1,{"b":"\\u00e9","c":true}],"z":"x"}').digest()
        self.assertEqual(kubernetes.spec_sha256({"z": "x", "a": [1, {"c": True, "b": "é"}]}), expected)
        self.assertEqual(kubernetes.spec_sha256({"nodeName": "n", "z": "x", "a": [1, {"c": True, "b": "é"}]}), expected)
        self.assertNotEqual(kubernetes.spec_sha256({"z": "x", "a": [1, {"c": True, "b": "é", "nodeName": "n"}]}), expected)


# What a server sends, by hand and not with the code that reads it.


VERSIONS = {"Job": "batch/v1", "Pod": "v1", "PodTemplate": "v1", "PodList": "v1", "JobList": "batch/v1", "PartialObjectMetadataList": "meta.k8s.io/v1"}
IMAGE = "example.org/tools:1@sha256:" + "a" * 64
BAD_TIMES = ("", "x", "2026-13-01T00:00:00Z", "2026-01-01 00:00:00", "2026-01-01T00:00:00+99:00", "infinity", "0000-01-01T00:00:00Z", 1)
A_SPEC = {"activeDeadlineSeconds": 600, "initContainers": [{"name": "run", "image": IMAGE}], "containers": [{"name": "collect", "image": IMAGE}]}


def as_the_server(kind, name, metadata=None, **parts):
    return {"kind": kind, "apiVersion": VERSIONS[kind], "metadata": {"name": name, "namespace": "tre-run", "uid": OTHER, "creationTimestamp": "2026-01-01T00:00:00Z"} | (metadata or {})} | parts


def a_job():
    template = {"metadata": {"labels": {"app": "tre-run"}, "annotations": {"x": leaks.MARKER}, "creationTimestamp": None}, "spec": SPEC}
    return as_the_server("Job", f"run-{EXECUTION}", spec={"template": template}, status={})


def a_list(kind, *items):
    return {"kind": kind, "apiVersion": VERSIONS[kind], "metadata": {"resourceVersion": "1"}, "items": list(items)}


def names(*names):
    return a_list("PartialObjectMetadataList", *({"metadata": {"name": name, "namespace": "tre-run"}} for name in names))


class Api(http.server.BaseHTTPRequestHandler):
    """Keeps each request, and answers what the test says."""

    protocol_version = "HTTP/1.1"
    # Else each answer waits 40 ms for the client.
    disable_nagle_algorithm = True

    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.seen.append((self.command, self.path, self.headers["Accept"], self.headers["Authorization"], json.loads(body) if body else None))
        status, answer = self.server.answers.pop(0) if self.server.answers else self.server.answer
        if status is None:
            # Taken, and no answer.
            self.server.stop.wait(20)
            self.close_connection = True
            return
        self.send_response(status)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    do_GET = do_POST = do_DELETE = handle_any

    def log_message(self, *_):
        pass


class KubernetesTest(unittest.TestCase):
    JOBS = "/apis/batch/v1/namespaces/tre-run/jobs"

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.account = pathlib.Path(directory.name)
        for name in ("ca", "other"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=x", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-keyout", cls.account / f"{name}.key", "-out", cls.account / f"{name}.crt"], check=True, capture_output=True)  # fmt: skip

    def setUp(self):
        (self.account / "token").write_text("first\n")
        self.server = self.serve("ca")
        self.asked = kubernetes.Kubernetes("127.0.0.1", str(self.server.server_port), self.account)

    def serve(self, name):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
        server.daemon_threads = True
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(self.account / f"{name}.crt", self.account / f"{name}.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.seen, server.answer, server.answers, server.stop = [], (200, b"{}"), [], threading.Event()
        server.handle_error = lambda *_: None
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.stop.set)
        return server

    def answers(self, status, found):
        self.server.answer = status, json.dumps(found).encode()

    def test_each_request(self):
        name, everything = f"run-{EXECUTION}", "application/json"
        pod = as_the_server("Pod", f"{name}-x", metadata={"labels": {"tre-airlock/execution": EXECUTION}}, spec={})
        template = {"metadata": {"labels": {"app": "tre-run"}}, "spec": A_SPEC}
        job, gone = a_job(), {"kind": "Status", "status": "Success", "details": {"name": name, "group": "batch", "kind": "jobs", "uid": JOB}}
        for answer, call, expected, request in (
            (as_the_server("PodTemplate", "tre-run", template=template), self.asked.template, template, ("GET", "/api/v1/namespaces/tre-run/podtemplates/tre-run", everything, None)),
            (names(name, "by-hand"), self.asked.jobs, [name, "by-hand"], ("GET", self.JOBS, "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1", None)),
            (job, lambda: self.asked.job(EXECUTION), job, ("GET", f"{self.JOBS}/{name}", everything, None)),
            (a_list("PodList", pod), lambda: self.asked.pods(EXECUTION), [pod], ("GET", f"/api/v1/namespaces/tre-run/pods?labelSelector=tre-airlock%2Fexecution%3D{EXECUTION}", everything, None)),
            (job, lambda: self.asked.create_job({"kind": "Job", "metadata": {"name": name}}), None, ("POST", self.JOBS, everything, {"kind": "Job", "metadata": {"name": name}})),
            # At once, or as soon as its finalizers are gone.
            *((said, lambda: self.asked.delete_job(name), None, ("DELETE", f"{self.JOBS}/{name}", everything, {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"}))
              for said in (gone, job)),
        ):  # fmt: skip
            with self.subTest(request=request[:2]):
                self.server.seen.clear()
                self.answers(201 if request[0] == "POST" else 200, answer)
                self.assertTrue(call() == expected, f"unexpected answer for {request[:2]}")
                [(method, path, accept, authorization, body)] = self.server.seen
                self.assertEqual((method, path, accept, body), request)
                self.assertTrue(authorization == "Bearer first", "unexpected authorization header")

    def test_an_answer_that_is_not_what_was_asked_for(self):
        """It says nothing. Least of all that something is not there."""
        name = f"run-{EXECUTION}"
        pod = as_the_server("Pod", f"{name}-x", metadata={"labels": {"tre-airlock/execution": EXECUTION}}, spec={}, status={"podIPs": [{"ip": "10.0.0.7"}], "containerStatuses": [
            {"name": "collect", "restartCount": 0, "state": {"terminated": {"exitCode": 0, "startedAt": None, "finishedAt": None}}}]})  # fmt: skip
        template = as_the_server("PodTemplate", "tre-run", template={"metadata": {"labels": {}}, "spec": A_SPEC})
        run, status = A_SPEC["initContainers"][0], ("status", "containerStatuses", 0)
        nothing = (None, [], {}, leaks.MARKER, 1, True, {"kind": "Status", "status": "Success"}, {"kind": "Status", "status": "Failure", "reason": "NotFound", "details": {"name": name, "kind": "jobs"}})
        jobs = [*nothing, change(a_job(), "kind", to="Pod"), change(a_job(), "kind"), change(a_job(), "metadata", "name", to="run-other"), change(a_job(), "metadata", "namespace", to="tre"),
                change(a_job(), "metadata", "uid"), change(a_job(), "spec", "template"), change(a_job(), "spec", to="x"), a_job() | {"status": None}, a_job() | {"status": {"conditions": [{}]}}, a_job() | {"apiVersion": "v1"}, change(a_job(), "apiVersion"),
                *(change(a_job(), "metadata", "uid", to=uid) for uid in ("", "x", "ABCDEF00-0000-0000-0000-000000000003", OTHER + "\n", "0" * 32, 1))]  # fmt: skip
        lists = [*nothing, {"kind": "PodList", "metadata": {}}, a_list("PodList") | {"items": None}, a_list("PodList") | {"items": {}}, a_list("PodList") | {"items": "x"}, a_list("JobList"),
                 {"kind": "PodList", "items": []}, *(a_list("PodList", other) for other in (
                     1, change(pod, "metadata", "uid"), change(pod, "metadata", "namespace", to="tre"), change(pod, "status", "podIPs", 0, "ip"), change(pod, "status", to=[]),
                     change(pod, "status", "containerStatuses", 0, "restartCount", to="0"), change(pod, "status", "containerStatuses", 0, "restartCount", to=True),
                     change(pod, "status", "containerStatuses", 0, "state", "terminated", "exitCode"), change(pod, "metadata", "uid", to=""), change(pod, "metadata", "name", to="a\nb"),
                     *(change(pod, "status", "podIPs", 0, "ip", to=ip) for ip in ("", "10.0.0", "10.0.0.7/32", "fe80::1%eth0", 7)),
                     *(change(pod, *status, "state", "terminated", where, to=when) for where in ("startedAt", "finishedAt") for when in BAD_TIMES),
                     *(pod | {"status": {"startTime": when}} for when in (*BAD_TIMES, None)), change(pod, "metadata", "deletionTimestamp", to="x"),
                     change(pod, *status, "state", "terminated", "exitCode", to=2**31), change(pod, *status, "restartCount", to=-1),
                     *(pod | {"spec": {"activeDeadlineSeconds": seconds}} for seconds in (0, -1, 2**31, 10**400, 600.0, True, "600", None))))]  # fmt: skip
        of_names = [*nothing, {"kind": "PartialObjectMetadataList", "metadata": {}}, names() | {"items": {}}, names() | {"kind": "JobList"}, change(names(name), "items", 0, "metadata", "name"),
                    *(change(names(name), "items", 0, "metadata", "name", to=bad) for bad in ("", "a\nrun started: execution=x", "\ud800", "A", "a/b", "..", "a" * 254, "a\n")), names() | {"apiVersion": "v1"},
                    change(names(name), "items", 0, "metadata", "namespace", to="tre")]  # fmt: skip
        for call_index, (call, wrong) in enumerate((
            (lambda: self.asked.job(EXECUTION), jobs), (lambda: self.asked.create_job({"metadata": {"name": name}}), jobs), (lambda: self.asked.delete_job(name), jobs),
            (lambda: self.asked.pods(EXECUTION), lists), (self.asked.jobs, of_names),
            (self.asked.template, [*nothing, change(template, "metadata", "name", to="other"), change(template, "template", "spec", "activeDeadlineSeconds"), change(template, "template", "metadata", "labels"),
                                  *(change(template, "template", "spec", "initContainers", to=wrong) for wrong in (
                                      [], [run, run], [run | {"name": "other"}], [{"name": "run"}], [run | {"image": "example.org/tools:1"}], [run | {"image": IMAGE + "0"}], [run | {"image": "é" + IMAGE}])),
                                  *(change(template, "template", "spec", "activeDeadlineSeconds", to=wrong) for wrong in (0, -1, 2**31, True, "600"))]),
        )):  # fmt: skip
            for case, found in enumerate(wrong):
                self.answers(200, found)
                with self.subTest(call=call_index, case=case):
                    with self.assertRaises(kubernetes.NoAnswer) as raised:
                        call()
                    leaks.without(self, str(raised.exception))
                    self.assertRegex(str(raised.exception), "^not a [A-Za-z]+ as it was asked for$")
        self.answers(200, a_list("PodList", pod))
        self.assertEqual(self.asked.pods(EXECUTION), [pod])
        for other in (change(pod, "metadata", "labels", "tre-airlock/execution", to="0" * 32), change(pod, "metadata", "labels")):
            self.answers(200, a_list("PodList", other))
            with self.assertRaisesRegex(kubernetes.NoAnswer, "^pods of another execution$"):
                self.asked.pods(EXECUTION)

    def test_an_empty_list(self):
        """Kubernetes 1.30 and 1.37 write null where a list of names is empty."""
        for empty in (None, []):
            self.answers(200, names() | {"items": empty})
            self.assertEqual(self.asked.jobs(), [])
        self.answers(200, a_list("PodList"))
        self.assertEqual(self.asked.pods(EXECUTION), [])
        # Only as the whole answer. In a part of a list it would hide the others.
        null = names() | {"items": None}
        for answers in ([null | {"metadata": {"continue": "1"}}, names()], [names("a") | {"metadata": {"continue": "1"}}, null]):
            self.server.answers = [(200, json.dumps(answer).encode()) for answer in answers]
            with self.assertRaisesRegex(kubernetes.NoAnswer, "^not a PartialObjectMetadataList as it was asked for$"):
                self.asked.jobs()

    def test_a_list_with_another_status_than_200(self):
        """An empty one says that something is not there, and 206 that it is not all of it. Each part by itself has to have 200, and what else succeeds keeps its status."""
        self.assertIn("is said by a list**: a response with status 200 that is the whole list", CONTRACT)
        jobs, pods = (self.asked.jobs, names()), (lambda: self.asked.pods(EXECUTION), a_list("PodList"))
        for number, (call, empty) in enumerate((jobs, pods)):
            first = (200, json.dumps(empty | {"metadata": {"continue": "1"}}).encode())
            for status in (201, 202, 203, 206, 226, 299):
                last = (status, json.dumps(empty).encode())
                for answers in ([last], [first, last], [(status, first[1]), (200, last[1])]):
                    with self.subTest(list=number, status=status, parts=len(answers)), self.assertRaisesRegex(kubernetes.NoAnswer, f"^{status} another reason$"):
                        self.server.answers = answers
                        call()
        self.server.answers = []
        for status, call in ((201, "create"), (202, "create"), (200, "delete"), (202, "delete")):
            self.answers(status, a_job())
            self.calls()[call]()

    def test_the_limits_are_those_of_the_contract(self):
        for text, value in ((r"with more than (\d+) MiB in all its parts", BYTES // 2**20), (r"with more than (\d+) items", ITEMS), (r"whose (\d+)th part says", PARTS),
                            (r"on a connection of its own, with (\d+) seconds for the connection", SECONDS)):  # fmt: skip
            self.assertEqual(int(re.search(text, CONTRACT)[1]), value, text)

    def test_a_list_that_is_too_long(self):
        """Nothing of it counts, also when each part by itself is short."""
        def parts(*sizes, note=""):
            """So many names in each part."""
            return [(200, json.dumps(names(*(f"a{number}-{item}" for item in range(size))) | {"metadata": {"continue": str(number)} if number < len(sizes) else {}, "note": note}).encode())
                    for number, size in enumerate(sizes, 1)]  # fmt: skip

        self.server.answers = parts(600, 400)
        self.assertEqual(len(self.asked.jobs()), ITEMS)
        third = "x" * (BYTES // 3)
        self.server.answers = parts(1, 1, note=third)
        self.assertEqual(len(self.asked.jobs()), 2)
        for answers, error in (
            (parts(1001), "a list that is too long"), (parts(600, 401), "a list that is too long"), (parts(*[100] * 11), "a list that is too long"),
            (parts(1, note=third * 3), "an answer that is too long"), (parts(1, 1, 1, note=third), "an answer that is too long"),
        ):  # fmt: skip
            self.server.answers = answers
            with self.assertRaisesRegex(kubernetes.NoAnswer, f"^{error}$"):
                self.asked.jobs()

    def test_the_last_byte_that_there_is_room_for(self):
        """In one answer, and in the parts of a list together."""
        def of_length(found, length):
            """This object in exactly so many bytes."""
            short = json.dumps(found | {"note": ""})
            return 200, (short[:-2] + "x" * (length - len(short)) + short[-2:]).encode()

        first, last = names("a") | {"metadata": {"continue": "1"}}, names("b")
        for more, whole in ((0, True), (1, False)):
            for call, wanted, answers in (
                (lambda: self.asked.job(EXECUTION), a_job(), [of_length(a_job(), BYTES + more)]),
                (self.asked.jobs, ["b"], [of_length(last, BYTES + more)]),
                (self.asked.jobs, ["a", "b"], [of_length(first, BYTES // 2), of_length(last, BYTES // 2 + more)]),
                (self.asked.jobs, ["a", "b"], [of_length(first, BYTES - 1000), of_length(last, 1000 + more)]),
            ):  # fmt: skip
                with self.subTest(more=more, answers=len(answers), wanted=len(wanted)):
                    self.assertEqual(sum(len(body) for _, body in answers), BYTES + more)
                    self.server.answers = answers
                    if whole:
                        found = call()
                        self.assertTrue(found == wanted or {name: value for name, value in found.items() if name != "note"} == wanted)
                    else:
                        with self.assertRaisesRegex(kubernetes.NoAnswer, "^an answer that is too long$"):
                            call()

    def test_an_answer_that_is_too_long(self):
        """It is not read to its end, whatever it is, and of an error it is not either."""
        for status in (200, 404, 500):
            self.server.answer = status, json.dumps(a_job() | {"note": "x" * BYTES}).encode()
            for name, call in self.calls().items():
                with self.subTest(status=status, call=name):
                    with self.assertRaises(kubernetes.NoAnswer) as raised:
                        call()
                    leaks.without(self, str(raised.exception))
                    self.assertEqual(str(raised.exception), "an answer that is too long")

    def test_a_token_that_cannot_be_sent_back(self):
        """JSON can have half of a pair, which has no form in UTF-8."""
        self.answers(200, names("a") | {"metadata": {"continue": "\ud800"}})
        with self.assertRaisesRegex(kubernetes.NoAnswer, "^a text that cannot be sent back$"):
            self.asked.jobs()

    def test_a_list_in_parts(self):
        """Each request is the first one with the token of the answer before it. One part that does not come is no answer to the whole."""
        def part(name, more):
            return names(name) | {"metadata": {"continue": more} if more else {}}

        self.server.answers = [(200, json.dumps(part(*each)).encode()) for each in (("a", "x/=&1"), ("b", "2"), ("c", None))]
        self.assertEqual(self.asked.jobs(), ["a", "b", "c"])
        self.assertEqual([seen[1:3] for seen in self.server.seen], [(self.JOBS + query, kubernetes.NAMES_ONLY) for query in ("", "?continue=x%2F%3D%261", "?continue=2")])
        self.server.seen.clear()
        self.server.answers = [(200, json.dumps(a_list("PodList") | {"metadata": {"continue": "1"}}).encode()), (200, json.dumps(a_list("PodList")).encode())]
        self.assertEqual(self.asked.pods(EXECUTION), [])
        self.assertEqual([seen[1].partition("?")[2] for seen in self.server.seen], [f"labelSelector=tre-airlock%2Fexecution%3D{EXECUTION}" + more for more in ("", "&continue=1")])
        # As many parts as there may be, and one more. The last one has no token.
        for number, whole in ((PARTS - 1, True), (PARTS, True), (PARTS + 1, False)):
            self.server.seen.clear()
            self.server.answers = [(200, json.dumps(part("a", str(place) if place < number else None)).encode()) for place in range(1, number + 1)]
            if whole:
                self.assertEqual(len(self.asked.jobs()), number)
            else:
                with self.assertRaisesRegex(kubernetes.NoAnswer, "^a list without an end$"):
                    self.asked.jobs()
            self.assertEqual(len(self.server.seen), min(number, PARTS))
        expired = json.dumps({"kind": "Status", "reason": "Expired", "message": leaks.MARKER}).encode()
        for case, (answers, error) in enumerate((
            ([(200, json.dumps(part("a", "1")).encode()), (410, expired)], "410 Expired"),
            ([(200, json.dumps(part("a", "1")).encode())] * 2, "a list without an end"),
            ([(200, json.dumps(part("a", str(number))).encode()) for number in range(200)], "a list without an end"),
        )):  # fmt: skip
            self.server.answers = answers
            with self.subTest(case=case):
                with self.assertRaises(kubernetes.NoAnswer) as raised:
                    self.asked.jobs()
                leaks.without(self, str(raised.exception))
                self.assertEqual(str(raised.exception), error)

    def test_the_token_is_read_anew(self):
        self.answers(200, names())
        self.asked.jobs()
        (self.account / "token").write_text("second")
        self.asked.jobs()
        self.assertTrue([seen[3] for seen in self.server.seen] == ["Bearer first", "Bearer second"], "token was not re-read")

    def calls(self):
        return {"template": self.asked.template, "jobs": self.asked.jobs, "job": lambda: self.asked.job(EXECUTION), "pods": lambda: self.asked.pods(EXECUTION),
                "create": lambda: self.asked.create_job({"metadata": {"name": f"run-{EXECUTION}"}, leaks.MARKER: leaks.MARKER}), "delete": lambda: self.asked.delete_job(f"run-{EXECUTION}")}  # fmt: skip

    def test_that_it_is_not_there_is_an_answer(self):
        """Only if the server says so of this very object. The other 404 are those of a path that it does not know, or of a proxy."""
        name = f"run-{EXECUTION}"

        def not_found(name, resource, **others):
            return {"kind": "Status", "status": "Failure", "reason": "NotFound", "details": {"name": name, "kind": resource}, "message": leaks.MARKER, "code": 404} | others

        def without(answer, field):
            return {key: value for key, value in answer.items() if key != field}

        said = not_found(name, "jobs")
        for case, answer in enumerate((said, without(said, "code"), without(said, "status"), said | {"details": {"name": name, "group": "batch", "kind": "jobs"}})):
            self.answers(404, answer)
            self.assertTrue(self.asked.job(EXECUTION) is None, f"case {case}: job() returned a value")
            self.assertTrue(self.asked.delete_job(name) is None, f"case {case}: delete_job() returned a value")
        for call in (self.asked.jobs, self.asked.template, lambda: self.asked.pods(EXECUTION), self.calls()["create"]):
            with self.assertRaises(kubernetes.NoAnswer):
                call()
        self.answers(404, not_found("tre-run", "podtemplates"))
        with self.assertRaises(kubernetes.NoAnswer) as raised:
            self.asked.template()
        leaks.without(self, str(raised.exception))
        self.assertTrue(str(raised.exception) == "there is no PodTemplate", "unexpected template 404 message")
        for case, (status, answer) in enumerate((
            (404, not_found("another", "jobs")), (404, not_found(None, "jobs")), (404, not_found(name, "pods")), (404, not_found(name, None)), (404, not_found(name, "jobs", kind="Other")),
            (404, not_found(name, "jobs", reason=leaks.MARKER)), (404, not_found(name, "jobs", details=None)), (404, {}),
            # The rest of it says something else.
            *((404, not_found(name, "jobs", details={"name": name, "kind": "jobs", "group": group})) for group in ("other.example", "", ["batch"])),
            *((404, not_found(name, "jobs", **{field: value})) for field, value in (("status", "Success"), ("status", None), ("code", 200), ("code", "404"), ("code", None))), (404, [1]), (404, None), (410, not_found(name, "jobs", reason="Gone")),
        )):  # fmt: skip
            self.answers(status, answer)
            for call_name, call in self.calls().items():
                with self.subTest(case=case, call=call_name):
                    with self.assertRaises(kubernetes.NoAnswer) as raised:
                        call()
                    leaks.without(self, str(raised.exception))

    def test_the_table_of_a_404(self):
        """Each field left out, right, wrong, null and of another type, alone and with every other field left out that can be."""
        for call, name, resource, group in ((lambda: self.asked.job(EXECUTION), f"run-{EXECUTION}", "jobs", "batch"), (lambda: self.asked.delete_job(f"run-{EXECUTION}"), f"run-{EXECUTION}", "jobs", "batch"),
                                            (self.asked.template, "tre-run", "podtemplates", "")):  # fmt: skip
            # {the field: (its one good value, whether it can be left out)}
            fields = {("kind",): ("Status", False), ("reason",): ("NotFound", False), ("apiVersion",): ("v1", True), ("status",): ("Failure", True), ("code",): (404, True),
                      ("details", "kind"): (resource, False), ("details", "name"): (name, False), ("details", "group"): (group, True)}  # fmt: skip
            others = {str: ("", "another", "Success", "batch", "apps"), int: (0, 200, 400, 405, 410, -404)}
            whole = {"kind": "Status", "reason": "NotFound", "apiVersion": "v1", "status": "Failure", "code": 404, "details": {"kind": resource, "name": name, "group": group}, "metadata": {}, "message": leaks.MARKER}
            least = {"kind": "Status", "reason": "NotFound", "details": {"kind": resource, "name": name}}

            def says_so(answer, call=call, resource=resource):
                self.answers(404, answer)
                problem_text = None
                try:
                    found = call()
                except kubernetes.NoAnswer as problem:
                    problem_text = str(problem)
                if problem_text is not None:
                    leaks.without(self, problem_text)
                    return resource == "podtemplates" and problem_text == "there is no PodTemplate"
                self.assertTrue(found is None, f"404 for {resource} returned a value")
                return True

            self.assertTrue(says_so(whole) and says_so(least))
            for (*outer, last), (right, optional) in fields.items():
                for base in (whole, least):
                    def with_(value, base=base, outer=outer, last=last):
                        answer = copy.deepcopy(base)
                        (answer["details"] if outer else answer)[last] = value
                        return answer

                    with self.subTest(field=(*outer, last), of=resource, least=base is least):
                        self.assertTrue(says_so(with_(right)))
                        left_out = with_(right)
                        del (left_out["details"] if outer else left_out)[last]
                        self.assertEqual(says_so(left_out), optional)
                        wrong = [value for value in others[type(right)] if value != right] + [str(right) + " "]
                        for value in (*wrong, None, True, False, [right], {last: right}, 404.0 if right == 404 else 7, "404" if right == 404 else 404):
                            self.assertFalse(says_so(with_(value)), type(value))
            for details in (None, [], "x", 1, {}, [least["details"]]):
                self.assertFalse(says_so(whole | {"details": details}))

    def test_what_was_deleted_at_once(self):
        """The same for the answer to a deletion, which comes with 200."""
        name = f"run-{EXECUTION}"
        gone = {"kind": "Status", "apiVersion": "v1", "status": "Success", "details": {"name": name, "group": "batch", "kind": "jobs", "uid": JOB}}
        self.answers(200, gone)
        self.assertIsNone(self.asked.delete_job(name))
        for wrong in (gone | {"status": "Failure"}, gone | {"status": None}, change(gone, "status"), gone | {"code": 404}, gone | {"code": None}, gone | {"apiVersion": "v2"}, change(gone, "details", "group", to="apps"),
                      gone | {"details": gone["details"] | {"group": None}}, change(gone, "details", "name"), change(gone, "details", "kind", to="pods"), change(gone, "details")):  # fmt: skip
            self.answers(200, wrong)
            with self.assertRaises(kubernetes.NoAnswer):
                self.asked.delete_job(name)

    def test_a_key_twice(self):
        """Nobody can say which one counts, at any depth and in any answer, also when both have the same value."""
        name = f"run-{EXECUTION}"
        absent = json.dumps({"kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404, "details": {"name": name, "kind": "jobs", "group": "batch"}})
        job, listed, pods = json.dumps(a_job()), json.dumps(names("a")), json.dumps(a_list("PodList"))
        template = json.dumps(as_the_server("PodTemplate", "tre-run", template={"metadata": {"labels": {"app": "tre-run"}}, "spec": A_SPEC}))
        for status, answer, call in ((404, absent, lambda: self.asked.job(EXECUTION)), (404, absent, lambda: self.asked.delete_job(name)), (200, job, lambda: self.asked.job(EXECUTION)), (200, listed, self.asked.jobs),
                                     (200, pods, lambda: self.asked.pods(EXECUTION)), (200, template, self.asked.template), (201, job, self.calls()["create"]), (200, job, lambda: self.asked.delete_job(name))):  # fmt: skip
            self.server.answer = status, answer.encode()
            call()
            for place, key in ((match.start(), match[1]) for match in re.finditer(r'"([^"]+)": ', answer)):
                for value in ('"Success"', "null", None):
                    # Before the one that is there, which is the one that counts in Python. None: the same value.
                    value = value or json.dumps(json.JSONDecoder().raw_decode(answer, place + len(key) + 4)[0])
                    self.server.answer = status, f'{answer[:place]}"{key}": {value}, {answer[place:]}'.encode()
                    with self.subTest(status=status, key=key, place=place):
                        with self.assertRaises(kubernetes.NoAnswer) as raised:
                            call()
                        leaks.without(self, str(raised.exception))
                        self.assertEqual(str(raised.exception), "ValueError")

    def test_every_other_status_is_no_answer_and_nothing_is_sent_twice(self):
        for case, (status, reason, said) in enumerate((
            (401, "Unauthorized", "401 Unauthorized"), (403, "Forbidden", "403 Forbidden"), (409, "AlreadyExists", "409 AlreadyExists"), (429, "TooManyRequests", "429 TooManyRequests"),
            (500, "InternalError", "500 InternalError"), (503, leaks.MARKER, "503 another reason"), (503, f"{leaks.MARKER} 1", "503 another reason"), (503, [leaks.MARKER], "503 another reason"), (302, "Found", "302 another reason"),
        )):  # fmt: skip
            self.answers(status, {"kind": "Status", "reason": reason, "message": leaks.MARKER, "details": {"name": f"run-{EXECUTION}", "kind": "jobs"}})
            for name, call in self.calls().items():
                with self.subTest(case=case, status=status, call=name):
                    self.server.seen.clear()
                    with self.assertRaises(kubernetes.NoAnswer) as raised:
                        call()
                    leaks.without(self, str(raised.exception))
                    self.assertEqual(str(raised.exception), said)
                    self.assertIsNone(raised.exception.__cause__)
                    self.assertEqual(len(self.server.seen), 1)

    def test_an_answer_that_is_no_json(self):
        self.server.answer = 200, leaks.MARKER.encode()
        for name, call in self.calls().items():
            with self.subTest(call=name):
                with self.assertRaises(kubernetes.NoAnswer) as raised:
                    call()
                leaks.without(self, str(raised.exception))
                self.assertEqual(str(raised.exception), "JSONDecodeError")

    def test_how_long_a_request_waits(self):
        """The time that each connection has when it is opened, which the requests on it keep. The test below shows that a wait ends with it."""
        self.answers(200, names())
        given, connect = [], http.client.HTTPSConnection.connect

        def opened(connection):
            given.append(connection.timeout)
            connect(connection)
            self.assertEqual(connection.sock.gettimeout(), SECONDS)

        with mock.patch.object(http.client.HTTPSConnection, "connect", opened):
            for number, call in enumerate(self.calls().values(), 1):
                with contextlib.suppress(kubernetes.NoAnswer):
                    call()
                self.assertEqual(given, [SECONDS] * number)

    def test_a_request_without_an_answer_ends_and_is_not_sent_again(self):
        self.server.answer = None, b""
        with mock.patch.object(kubernetes, "SECONDS", 0.5):
            begun = time.monotonic()
            with self.assertRaisesRegex(kubernetes.NoAnswer, "^TimeoutError$"):
                self.asked.create_job({"metadata": {"name": "x"}})
            self.assertLess(time.monotonic() - begun, 10)
        self.assertEqual([seen[0] for seen in self.server.seen], ["POST"])

    def test_a_server_that_is_not_there_or_is_another(self):
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        with self.assertRaisesRegex(kubernetes.NoAnswer, "^ConnectionRefusedError$"):
            kubernetes.Kubernetes("127.0.0.1", port, self.account).jobs()
        other = self.serve("other")
        with self.assertRaisesRegex(kubernetes.NoAnswer, "^SSLCertVerificationError$"):
            kubernetes.Kubernetes("127.0.0.1", other.server_port, self.account).jobs()
        self.assertEqual(other.seen, [])
        (self.account / "token").unlink()
        with self.assertRaisesRegex(kubernetes.NoAnswer, "^FileNotFoundError$"):
            self.asked.jobs()


if __name__ == "__main__":
    unittest.main()
