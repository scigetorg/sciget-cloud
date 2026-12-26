"""What the airlock's controller asks of the Kubernetes API, with the rights of its Role in tre-run.

Contract: docs/tre-airlock.md, "Kubernetes permissions" and "One execution". Each request goes out
once, on a connection of its own, and nothing here sends one again. A Job has the code of a
submission and two passwords, so an error has the status of an answer and a reason of REASONS,
and never its text.

An answer counts only when it is what was asked for: an object of this kind, with this name, in
tre-run, and with each field that the controller reads in the form that it reads it in. Everything
else is no answer, and never says that something is not there.
"""

import hashlib
import http.client
import json
import pathlib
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
TEMPLATES = f"/api/v1/namespaces/{NAMESPACE}/podtemplates"
# The names of the Jobs, without their content.
NAMES_ONLY = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
# What a pod that never starts gets on top of the time of a pod, from the reservation.
EXTRA_SECONDS = 900
# An API server that gives a list in more parts than this has something else in mind.
MOST_PARTS = 100
# The reasons of the API that are named in an error. Every other one is "another reason".
REASONS = {
    "AlreadyExists", "BadRequest", "Conflict", "Expired", "Forbidden", "Gone", "InternalError", "Invalid", "MethodNotAllowed", "NotAcceptable", "NotFound",
    "RequestEntityTooLarge", "ServerTimeout", "ServiceUnavailable", "Timeout", "TooManyRequests", "Unauthorized", "UnsupportedMediaType",
}  # fmt: skip

# The form of what is read. {name: form}, with "?" before the name of a field that can be left out, [form
# of each item], a type, or a tuple of types.
OBJECT = {"name": str, "namespace": str, "uid": str}
WHEN = (str, type(None))
STATUS_OF_A_CONTAINER = {"name": str, "restartCount": int, "?state": {
    "?waiting": dict, "?running": dict, "?terminated": {"exitCode": int, "?startedAt": WHEN, "?finishedAt": WHEN}}}  # fmt: skip
OF_A_RUN = {"?labels": dict, "?annotations": dict}
JOB = {
    "metadata": OBJECT, "spec": {"template": {"metadata": OF_A_RUN, "spec": dict}}, "?status": {"?conditions": [{"type": str, "status": str}]},
}  # fmt: skip
POD = {
    "metadata": OBJECT | OF_A_RUN | {"?ownerReferences": [{"kind": str, "name": str, "uid": str}], "?deletionTimestamp": str}, "spec": {"?activeDeadlineSeconds": int},
    "?status": {"?reason": str, "?startTime": str, "?podIPs": [{"ip": str}], "?initContainerStatuses": [STATUS_OF_A_CONTAINER], "?containerStatuses": [STATUS_OF_A_CONTAINER]},
}  # fmt: skip
POD_TEMPLATE = {"metadata": OBJECT, "template": {"metadata": {"labels": dict}, "spec": {"activeDeadlineSeconds": int, "initContainers": [{"image": str}]}}}
A_NAME = {"metadata": {"name": str, "namespace": str}}


class NoAnswer(Exception):
    """The request may have been carried out or not. That something is not there is an answer."""


class NotThere(Exception):
    pass


def fits(found, form):
    """Whether what the API gave has this form. It can have more fields."""
    if isinstance(form, dict):
        return isinstance(found, dict) and all(
            fits(found[name.lstrip("?")], inner) if name.lstrip("?") in found else name.startswith("?") for name, inner in form.items())
    if isinstance(form, list):
        return isinstance(found, list) and all(fits(item, form[0]) for item in found)
    return isinstance(found, form) and not (form is int and isinstance(found, bool))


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
        except (OSError, http.client.HTTPException, ValueError, RecursionError) as error:
            raise NoAnswer(type(error).__name__) from None
        if 200 <= status < 300:
            return found
        reason = found.get("reason") if isinstance(found, dict) and found.get("kind") == "Status" else None
        if status == 404 and reason == "NotFound" and isinstance(found.get("details"), dict):
            raise NotThere(found["details"].get("kind"), found["details"].get("name"))
        raise NoAnswer(f"{status} {reason if isinstance(reason, str) and reason in REASONS else 'another reason'}")

    def _object(self, method, path, kind, name, form, *body):
        """This object. NotThere only if the server says so of this very one: it says the same of a path that it does not know."""
        resource = path.rpartition("/")[2]
        try:
            found = self._ask(method, path if method == "POST" else f"{path}/{quote(name, safe='')}", *body)
        except NotThere as said:
            if method != "POST" and said.args == (resource, name):
                raise
            raise NoAnswer("404 of something else") from None
        # What was deleted at once is not in the answer.
        if method == "DELETE" and fits(found, {"kind": str, "status": str, "details": {"name": str, "kind": str}}) and (
                found["kind"], found["status"], found["details"]["name"], found["details"]["kind"]) == ("Status", "Success", name, resource):  # fmt: skip
            return None
        if fits(found, {"kind": str} | form) and (found["kind"], found["metadata"]["name"], found["metadata"]["namespace"]) == (kind, name, NAMESPACE):
            return found
        raise NoAnswer(f"not a {kind} as it was asked for")

    def _list(self, path, kind, form, query="", accept="application/json"):
        """All of it, also when the server gives it in parts. It writes `null` for an empty list of names only."""
        items, following, seen = [], "", set()
        while True:
            options = "&".join(filter(None, (query, following and f"continue={quote(following, safe='')}")))
            try:
                found = self._ask("GET", f"{path}?{options}" if options else path, accept=accept)
            except NotThere:
                raise NoAnswer("404 of something else") from None
            if accept == NAMES_ONLY and fits(found, {"items": type(None)}):
                found["items"] = []
            if not fits(found, {"kind": str, "metadata": {"?continue": str}, "items": [form]}) or found["kind"] != kind or any(
                    item["metadata"]["namespace"] != NAMESPACE for item in found["items"]):  # fmt: skip
                raise NoAnswer(f"not a {kind} as it was asked for")
            items += found["items"]
            following = found["metadata"].get("continue", "")
            if not following:
                return items
            if following in seen or len(seen) == MOST_PARTS:
                raise NoAnswer("a list without an end")
            seen.add(following)

    def template(self):
        """The metadata and the spec of the pod of every run."""
        try:
            return self._object("GET", TEMPLATES, "PodTemplate", TEMPLATE, POD_TEMPLATE)["template"]
        except NotThere:
            raise NoAnswer("there is no PodTemplate") from None

    def jobs(self):
        """The names of all Jobs."""
        return [item["metadata"]["name"] for item in self._list(JOBS, "PartialObjectMetadataList", A_NAME, accept=NAMES_ONLY)]

    def job(self, execution):
        try:
            return self._object("GET", JOBS, "Job", JOB_PREFIX + execution, JOB)
        except NotThere:
            return None

    def pods(self, execution):
        """Every pod with the label of this execution, whoever made it."""
        found = self._list(PODS, "PodList", POD, f"labelSelector={quote(f'{EXECUTION_LABEL}={execution}', safe='')}")
        if any(pod["metadata"].get("labels", {}).get(EXECUTION_LABEL) != execution for pod in found):
            raise NoAnswer("pods of another execution")
        return found

    def create_job(self, job):
        self._object("POST", JOBS, "Job", job["metadata"]["name"], JOB, job)

    def delete_job(self, name):
        """And its pod, which the API's default for a Job would leave behind."""
        try:
            self._object("DELETE", JOBS, "Job", name, JOB, {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"})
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
