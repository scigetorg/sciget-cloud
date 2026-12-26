"""How a run ends, and what is asked of the Kubernetes API: the pure parts of unit 4c of docs/tre-airlock.md.

verify_airlock_controller.py runs programs with it, on a real API server and both databases.
"""
import copy
import hashlib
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

from test_tre_airlock_submission import CONTRACT, execution, kubernetes, runs

EXECUTION = "0123456789abcdef" * 2
POD, JOB, OTHER = ("00000000-0000-0000-0000-00000000000%d" % number for number in (1, 2, 3))
SPEC = {"activeDeadlineSeconds": 600, "initContainers": [{"name": "run", "image": "x"}], "containers": [{"name": "collect"}]}
CODE = "SELECT $(1);\n"
ANNOTATIONS = {
    "database": "10.0.0.1", "generation": "3", "reader": f"tre_r_{EXECUTION}", "reader-password": "SECRET", "writer": f"tre_w_{EXECUTION}", "writer-password": "SECRET",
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
        "reserved": {"execution": EXECUTION, "data": {"generation": 3}, "template_sha256": kubernetes.spec_sha256(SPEC), "entrypoint": "psql", "code": CODE},
        "databases": ["10.0.0.1"], "job": job, "pods": [pod],
        "claim": {"pod_uid": POD, "generation": 3, "entrypoint": "psql", "code_sha256": hashlib.sha256(CODE.encode()).hexdigest()},
        "collection": {"pod_uid": POD, "files": 2}, "outputs": 2,
    }  # fmt: skip


class WhatRanTest(unittest.TestCase):
    def test_a_good_run_is_what_was_reserved(self):
        self.assertIsNone(execution.not_as_reserved(**world()))
        [pod], job = world()["pods"], world()["job"]
        self.assertIsNone(execution.not_as_held(pod))
        self.assertIsNone(execution.changed_meanwhile((job, [pod]), (job, [pod])))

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
            self.assertEqual(execution.changed_meanwhile((job, [pod]), after), expected)


class ReasonTest(unittest.TestCase):
    def test_the_first_line_that_fits_decides(self):
        """From the last line of the contract's table to the first: each one is added to those below it."""
        table = CONTRACT[CONTRACT.index("| What was seen | Reason |"):CONTRACT.index("The time limit is read from the pod")]
        documented = re.findall(r"^\| .+ \| `([\w-]+)`", table, re.M)
        [good] = world()["pods"]
        failed = change(good, "status", "initContainerStatuses", 0, "state", "terminated", "exitCode", to=1)
        refused = change(good, "status", "containerStatuses", 0, "state", to={"terminated": {"exitCode": 3}})
        both = change(refused, "status", "initContainerStatuses", 0, "state", "terminated", "exitCode", to=1)
        given = {"pod": good, "too_long": False, "same_data": True, "late": False, "claim": {"pod_uid": POD}, "collection": {"pod_uid": POD}, "difference": None, "refusal": None}

        def reason(**changes):
            given.update(changes)
            return execution.reason_of(**given)[0]

        self.assertEqual(execution.reason_of(**given), ("system", "this version of the airlock has no check of outputs"))
        found = [reason(refusal="x"), reason(difference="x"), reason(collection=None), reason(pod=refused), reason(pod=both), reason(late=True), reason(same_data=False), reason(too_long=True)]
        self.assertEqual(found[::-1], documented)
        self.assertEqual(found, ["evidence", "system", "system", "files", "code-failed", "system", "data-changed", "time-limit"])
        given.update(too_long=False, pod=change(failed, "status", "reason", to="DeadlineExceeded"))
        self.assertEqual(reason(), "time-limit")

    def test_what_is_no_failure_of_the_code(self):
        """Without a claim the code did not start. With one that is not there yet, or a pod that is gone, nobody knows its status."""
        [good] = world()["pods"]
        failed = change(good, "status", "initContainerStatuses", 0, "state", "terminated", "exitCode", to=1)
        running = change(good, "status", "initContainerStatuses", 0, "state", to={"running": {}})
        for pod, claim in ((failed, None), (running, {"pod_uid": POD}), (None, {"pod_uid": POD}), (good, {"pod_uid": POD})):
            self.assertEqual(execution.reason_of(pod, False, True, False, claim, None, None, None)[0], "system")

    def test_only_status_3_is_about_the_files(self):
        """The collector ends with another one when it is killed, starts a second time or loses the database."""
        [good] = world()["pods"]
        for status, expected in ((3, "files"), (0, "system"), (1, "system"), (2, "system"), (137, "system")):
            pod = change(good, "status", "containerStatuses", 0, "state", to={"terminated": {"exitCode": status}})
            self.assertEqual(execution.reason_of(pod, False, True, False, {"pod_uid": POD}, None, None, None)[0], expected, status)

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
        self.assertEqual(kubernetes.job_manifest(template, EXECUTION, ANNOTATIONS), {
            "apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": f"run-{EXECUTION}", "namespace": "tre-run"},
            "spec": {"backoffLimit": 0, "completions": 1, "parallelism": 1, "activeDeadlineSeconds": 1500, "template": {
                "metadata": {"labels": {"app": "tre-run", "tre-airlock/execution": EXECUTION}, "annotations": {f"tre-airlock/{name}": value for name, value in ANNOTATIONS.items()}},
                "spec": SPEC,
            }},
        })  # fmt: skip
        self.assertEqual(template["metadata"], {"labels": {"app": "tre-run"}})

    def test_the_hash_of_a_spec(self):
        """Of the JSON with sorted keys and no spaces, without the field that the scheduler sets."""
        expected = hashlib.sha256(b'{"a":[1,{"b":"\\u00e9","c":true}],"z":"x"}').digest()
        self.assertEqual(kubernetes.spec_sha256({"z": "x", "a": [1, {"c": True, "b": "é"}]}), expected)
        self.assertEqual(kubernetes.spec_sha256({"nodeName": "n", "z": "x", "a": [1, {"c": True, "b": "é"}]}), expected)
        self.assertNotEqual(kubernetes.spec_sha256({"z": "x", "a": [1, {"c": True, "b": "é", "nodeName": "n"}]}), expected)


class Api(http.server.BaseHTTPRequestHandler):
    """Keeps each request, and answers what the test says."""

    protocol_version = "HTTP/1.1"

    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.seen.append((self.command, self.path, self.headers["Accept"], self.headers["Authorization"], json.loads(body) if body else None))
        status, answer = self.server.answer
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
        server.seen, server.answer, server.stop = [], (200, b"{}"), threading.Event()
        server.handle_error = lambda *_: None
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.stop.set)
        return server

    def answers(self, status, found, reason=None, name=None):
        if reason:
            found = {"kind": "Status", "message": "SECRET in the text", "reason": reason, "details": {"name": name}}
        self.server.answer = status, json.dumps(found).encode()

    def test_each_request(self):
        name = f"run-{EXECUTION}"
        everything = "application/json"
        for answer, call, expected, request in (
            ({"template": {"spec": SPEC}}, lambda: self.asked.template(), {"spec": SPEC}, ("GET", "/api/v1/namespaces/tre-run/podtemplates/tre-run", everything, None)),
            ({"items": [{"metadata": {"name": name}}]}, lambda: self.asked.jobs(), [name], ("GET", self.JOBS, "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1", None)),
            ({"kind": "Job"}, lambda: self.asked.job(EXECUTION), {"kind": "Job"}, ("GET", f"{self.JOBS}/{name}", everything, None)),
            ({"items": [1]}, lambda: self.asked.pods(EXECUTION), [1], ("GET", f"/api/v1/namespaces/tre-run/pods?labelSelector=tre-airlock%2Fexecution%3D{EXECUTION}", everything, None)),
            ({}, lambda: self.asked.create_job({"kind": "Job"}), None, ("POST", self.JOBS, everything, {"kind": "Job"})),
            ({}, lambda: self.asked.delete_job(name), None, ("DELETE", f"{self.JOBS}/{name}", everything, {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"})),
        ):  # fmt: skip
            with self.subTest(request=request[:2]):
                self.server.seen.clear()
                self.answers(200, answer)
                self.assertEqual(call(), expected)
                [(method, path, accept, authorization, body)] = self.server.seen
                self.assertEqual((method, path, accept, body), request)
                self.assertEqual(authorization, "Bearer first")

    def test_an_empty_list(self):
        """Kubernetes 1.30 and 1.37 write null where a list of names is empty. What is no list says nothing."""
        for call in (self.asked.jobs, lambda: self.asked.pods(EXECUTION)):
            for empty in (None, []):
                self.answers(200, {"items": empty})
                self.assertEqual(call(), [])
            self.answers(200, {})
            with self.assertRaises(KeyError):
                call()

    def test_the_token_is_read_anew(self):
        self.answers(200, {"items": []})
        self.asked.jobs()
        (self.account / "token").write_text("second")
        self.asked.jobs()
        self.assertEqual([seen[3] for seen in self.server.seen], ["Bearer first", "Bearer second"])

    def calls(self):
        return {"template": self.asked.template, "jobs": self.asked.jobs, "job": lambda: self.asked.job(EXECUTION), "pods": lambda: self.asked.pods(EXECUTION),
                "create": lambda: self.asked.create_job({"SECRET": "SECRET"}), "delete": lambda: self.asked.delete_job(f"run-{EXECUTION}")}  # fmt: skip

    def test_that_it_is_not_there_is_an_answer(self):
        """Only if the server says so of this Job. The other 404 are those of a path that it does not know, or of a proxy."""
        self.answers(404, {}, "NotFound", f"run-{EXECUTION}")
        self.assertIsNone(self.asked.job(EXECUTION))
        self.assertIsNone(self.asked.delete_job(f"run-{EXECUTION}"))
        self.answers(404, {}, "NotFound", "tre-run")
        with self.assertRaisesRegex(kubernetes.NoAnswer, "^there is no PodTemplate$"):
            self.asked.template()
        for answer in ((404, {}, "NotFound", "another"), (404, {}, "NotFound", None), (404, {}), (404, [1]), (410, {}, "Gone", f"run-{EXECUTION}")):
            self.answers(*answer)
            for name, call in self.calls().items():
                with self.subTest(answer=answer, call=name), self.assertRaises(kubernetes.NoAnswer):
                    call()

    def test_every_other_status_is_no_answer_and_nothing_is_sent_twice(self):
        for status, reason in ((401, "Unauthorized"), (403, "Forbidden"), (409, "AlreadyExists"), (429, "TooManyRequests"), (500, "InternalError"), (503, "SECRET 1"), (302, "Found")):
            self.answers(status, {}, reason, f"run-{EXECUTION}")
            for name, call in self.calls().items():
                with self.subTest(status=status, call=name):
                    self.server.seen.clear()
                    with self.assertRaises(kubernetes.NoAnswer) as raised:
                        call()
                    self.assertEqual(str(raised.exception), f"{status} {reason}" if status != 503 else "503")
                    self.assertIsNone(raised.exception.__cause__)
                    self.assertEqual(len(self.server.seen), 1)

    def test_an_answer_that_is_no_json(self):
        self.server.answer = 200, b"SECRET"
        for call in self.calls().values():
            with self.assertRaisesRegex(kubernetes.NoAnswer, "^JSONDecodeError$"):
                call()

    def test_a_request_without_an_answer_ends_and_is_not_sent_again(self):
        self.server.answer = None, b""
        with mock.patch.object(kubernetes, "SECONDS", 0.5):
            begun = time.monotonic()
            with self.assertRaisesRegex(kubernetes.NoAnswer, "^TimeoutError$"):
                self.asked.create_job({})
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
