"""What the airlock's controller asks of the Kubernetes API, with the rights of its Role in tre-run.

Contract: docs/tre-airlock.md, "Kubernetes permissions" and "One execution". Each request goes out
once, on a connection of its own, and nothing here sends one again. A Job has the code of a
submission and two passwords, so an error has the status of an answer, and never its text.
"""

import hashlib
import http.client
import json
import pathlib
import re
import ssl
from urllib.parse import quote

ACCOUNT = pathlib.Path("/var/run/secrets/kubernetes.io/serviceaccount")
# For the connection, and for each wait on it.
SECONDS = 10
NAMESPACE = TEMPLATE = APP = "tre-run"
JOB_PREFIX = "run-"
PREFIX = "tre-airlock/"
EXECUTION_LABEL = PREFIX + "execution"
JOBS = f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs"
PODS = f"/api/v1/namespaces/{NAMESPACE}/pods"
# The names of the Jobs, without their content.
NAMES_ONLY = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
# What a pod that never starts gets on top of the time of a pod, from the reservation.
EXTRA_SECONDS = 900


class NoAnswer(Exception):
    """The request may have been carried out or not. That something is not there is an answer."""


class NotThere(Exception):
    pass


class Kubernetes:
    def __init__(self, host, port, account=ACCOUNT):
        self.host, self.port, self.account = host, int(port), account

    def _ask(self, method, path, body=None, accept="application/json"):
        try:
            connection = http.client.HTTPSConnection(
                self.host, self.port, timeout=SECONDS, context=ssl.create_default_context(cafile=str(self.account / "ca.crt")))
            # Read anew: the kubelet replaces the token before it expires.
            headers = {"Authorization": f"Bearer {(self.account / 'token').read_text().strip()}", "Accept": accept, "Content-Type": "application/json"}
            try:
                connection.request(method, path, None if body is None else json.dumps(body), headers)
                answer = connection.getresponse()
                status, found = answer.status, json.loads(answer.read())
            finally:
                connection.close()
        except (OSError, http.client.HTTPException, ValueError) as error:
            raise NoAnswer(type(error).__name__) from None
        if 200 <= status < 300:
            return found
        reason = str(found.get("reason")) if isinstance(found, dict) else ""
        # Not every 404: the server says the same of a path that it does not know.
        if status == 404 and reason == "NotFound" and (found.get("details") or {}).get("name") == path.rpartition("/")[2]:
            raise NotThere
        raise NoAnswer(f"{status} {reason if re.fullmatch('[A-Za-z]{1,40}', reason) else ''}".strip())

    def template(self):
        """The metadata and the spec of the pod of every run."""
        try:
            return self._ask("GET", f"/api/v1/namespaces/{NAMESPACE}/podtemplates/{TEMPLATE}")["template"]
        except NotThere:
            raise NoAnswer("there is no PodTemplate") from None

    def _list(self, path, **options):
        """The server writes `null` for an empty list of names. A list that is not in the answer at all is an error."""
        return self._ask("GET", path, **options)["items"] or []

    def jobs(self):
        """The names of all Jobs."""
        return [item["metadata"]["name"] for item in self._list(JOBS, accept=NAMES_ONLY)]

    def job(self, execution):
        try:
            return self._ask("GET", f"{JOBS}/{JOB_PREFIX}{execution}")
        except NotThere:
            return None

    def pods(self, execution):
        """Every pod with the label of this execution, whoever made it."""
        return self._list(f"{PODS}?labelSelector={quote(f'{EXECUTION_LABEL}={execution}', safe='')}")

    def create_job(self, job):
        self._ask("POST", JOBS, job)

    def delete_job(self, name):
        """And its pod, which the API's default for a Job would leave behind."""
        try:
            self._ask("DELETE", f"{JOBS}/{name}", {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"})
        except NotThere:
            pass


def job_manifest(template, execution, annotations):
    """The one form that the admission policies let through."""
    labels = template["metadata"]["labels"] | {EXECUTION_LABEL: execution}
    metadata = {"labels": labels, "annotations": {PREFIX + name: value for name, value in annotations.items()}}
    return {
        "apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": JOB_PREFIX + execution, "namespace": NAMESPACE},
        "spec": {"backoffLimit": 0, "completions": 1, "parallelism": 1, "activeDeadlineSeconds": template["spec"]["activeDeadlineSeconds"] + EXTRA_SECONDS,
                 "template": {"metadata": metadata, "spec": template["spec"]}},
    }  # fmt: skip


def spec_sha256(spec):
    """The hash of a pod's spec. The scheduler adds `nodeName` to that of the template, and nobody anything else."""
    spec = {name: value for name, value in spec.items() if name != "nodeName"}
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).digest()
