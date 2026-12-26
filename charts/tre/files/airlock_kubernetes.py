"""What the airlock's controller asks of the Kubernetes API, with the rights of its Role in tre-run.

Contract: docs/tre-airlock.md, "Kubernetes permissions" and "One execution". Each request goes out
once, on a connection of its own, and nothing here sends one again. A Job has the code of a
submission and two passwords, so an error has the status of an answer and a reason of REASONS,
and never its text.

An answer counts only when it is what was asked for: an object of this kind, with this name, in
tre-run, and with each field that the controller reads in the form that it reads it in. Everything
else is no answer, and never says that something is not there. What goes on from here into a database,
a path or a log is a UUID, a time, an address, a number or a name that Kubernetes itself would accept.
"""

import datetime
import hashlib
import http.client
import ipaddress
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
TEMPLATES = f"/api/v1/namespaces/{NAMESPACE}/podtemplates"
# The names of the Jobs, without their content.
NAMES_ONLY = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
# What a pod that never starts gets on top of the time of a pod, from the reservation.
EXTRA_SECONDS = 900
# Of one answer, and of all parts of a list together. A pod has the code of a submission, at most 32 KiB
# and six times that in JSON, and beside it not much more than 10 KiB.
MOST_BYTES = 4 * 2**20
# Of a list, in all its parts. The quota has room for 20 Jobs, and a Job of a run has one pod. Pods that have
# ended count for no quota, so there is much more room for these.
MOST_ITEMS = 1000
MOST_PARTS = 100
# The reasons of the API that are named in an error. Every other one is "another reason".
REASONS = {
    "AlreadyExists", "BadRequest", "Conflict", "Expired", "Forbidden", "Gone", "InternalError", "Invalid", "MethodNotAllowed", "NotAcceptable", "NotFound",
    "RequestEntityTooLarge", "ServerTimeout", "ServiceUnavailable", "Timeout", "TooManyRequests", "Unauthorized", "UnsupportedMediaType",
}  # fmt: skip


def is_number(found):
    """One that a column of Postgres and an interval have room for. True is an int as well."""
    return type(found) is int and -(2**31) <= found < 2**31


def is_time(found):
    try:
        return bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z", found, re.ASCII)) and bool(datetime.datetime.fromisoformat(found[:19]))
    except (TypeError, ValueError):
        return False


def is_time_or_null(found):
    return found is None or is_time(found)


def is_address(found):
    """Not one with a zone, which Python takes and Postgres does not."""
    try:
        return isinstance(found, str) and "%" not in found and bool(ipaddress.ip_address(found))
    except ValueError:
        return False


# The form of what is read. {name: form}, with "?" before the name of a field that can be left out, [form
# of each item], a type, a pattern of the whole text, or a function that says whether it is one.
A_UID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
A_KUBERNETES_NAME = re.compile(r"(?=.{1,253}\Z)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*")
BY_DIGEST = re.compile(r"[!-~]+@sha256:[0-9a-f]{64}")
OBJECT = {"name": A_KUBERNETES_NAME, "namespace": A_KUBERNETES_NAME, "uid": A_UID}
STATUS_OF_A_CONTAINER = {"name": str, "restartCount": is_number, "?state": {
    "?waiting": dict, "?running": dict, "?terminated": {"exitCode": is_number, "?startedAt": is_time_or_null, "?finishedAt": is_time_or_null}}}  # fmt: skip
OF_A_RUN = {"?labels": dict, "?annotations": dict}
JOB = {
    "metadata": OBJECT, "spec": {"template": {"metadata": OF_A_RUN, "spec": dict}}, "?status": {"?conditions": [{"type": str, "status": str}]},
}  # fmt: skip
POD = {
    "metadata": OBJECT | OF_A_RUN | {"?ownerReferences": [{"kind": str, "name": str, "uid": str}], "?deletionTimestamp": is_time}, "spec": {"?activeDeadlineSeconds": is_number},
    "?status": {"?reason": str, "?startTime": is_time, "?podIPs": [{"ip": is_address}], "?initContainerStatuses": [STATUS_OF_A_CONTAINER], "?containerStatuses": [STATUS_OF_A_CONTAINER]},
}  # fmt: skip
POD_TEMPLATE = {"metadata": OBJECT, "template": {"metadata": {"labels": dict}, "spec": {"activeDeadlineSeconds": is_number, "initContainers": [{"name": re.compile("run"), "image": BY_DIGEST}]}}}
A_NAME = {"metadata": {"name": A_KUBERNETES_NAME, "namespace": A_KUBERNETES_NAME}}
# The apiVersion of what is asked for, and the group in which a 404 has to look for it.
VERSIONS = {"Job": "batch/v1", "PodTemplate": "v1", "PodList": "v1", "PartialObjectMetadataList": "meta.k8s.io/v1"}
GROUPS = {"jobs": "batch", "podtemplates": ""}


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
    if isinstance(form, re.Pattern):
        return isinstance(found, str) and bool(form.fullmatch(found))
    return isinstance(found, form) if isinstance(form, type) else form(found)


def is_a(found, kind, form):
    return fits(found, {"kind": str, "apiVersion": str} | form) and (found["kind"], found["apiVersion"]) == (kind, VERSIONS[kind])


def in_a_path(text):
    """As one part of a path or of a query."""
    try:
        return quote(text, safe="")
    except UnicodeEncodeError:
        raise NoAnswer("a text that cannot be sent back") from None


class Kubernetes:
    def __init__(self, host, port, account=ACCOUNT):
        self.host, self.port, self.account = host, int(port), account

    def _ask(self, method, path, body=None, accept="application/json", room=MOST_BYTES):
        """The answer, and how many bytes it leaves of this room."""
        try:
            connection = http.client.HTTPSConnection(
                self.host, self.port, timeout=SECONDS, context=ssl.create_default_context(cafile=str(self.account / "ca.crt")))
            # Read anew: the kubelet replaces the token before it expires.
            headers = {"Authorization": f"Bearer {(self.account / 'token').read_text().strip()}", "Accept": accept, "Content-Type": "application/json"}
            try:
                connection.request(method, path, None if body is None else json.dumps(body), headers)
                answer = connection.getresponse()
                status, text = answer.status, answer.read(room + 1)
                if len(text) > room:
                    raise NoAnswer("an answer that is too long")
                found = json.loads(text)
            finally:
                connection.close()
        except (OSError, http.client.HTTPException, ValueError, RecursionError) as error:
            raise NoAnswer(type(error).__name__) from None
        if 200 <= status < 300:
            return found, room - len(text)
        reason = found.get("reason") if isinstance(found, dict) and found.get("kind") == "Status" else None
        # Nothing in it may say something else than that this one thing is not there.
        if (status == 404 and reason == "NotFound" and found.get("status", "Failure") == "Failure" and found.get("code", 404) == 404
                and isinstance(found.get("details"), dict)):  # fmt: skip
            details = found["details"]
            raise NotThere(details.get("kind"), details.get("name"), details.get("group"))
        raise NoAnswer(f"{status} {reason if isinstance(reason, str) and reason in REASONS else 'another reason'}")

    def _object(self, method, path, kind, name, form, *body):
        """This object. NotThere only if the server says so of this very one: it says the same of a path that it does not know."""
        resource = path.rpartition("/")[2]
        try:
            found, _ = self._ask(method, path if method == "POST" else f"{path}/{in_a_path(name)}", *body)
        except NotThere as said:
            if method != "POST" and said.args in ((resource, name, GROUPS[resource]), (resource, name, None)):
                raise
            raise NoAnswer("404 of something else") from None
        # What was deleted at once is not in the answer.
        if method == "DELETE" and fits(found, {"kind": str, "status": str, "details": {"name": str, "kind": str, "?group": str}}) and (
                found["kind"], found["status"], found["details"]["name"], found["details"]["kind"], found["details"].get("group", GROUPS[resource])) == (
                    "Status", "Success", name, resource, GROUPS[resource]):  # fmt: skip
            return None
        if is_a(found, kind, form) and (found["metadata"]["name"], found["metadata"]["namespace"]) == (name, NAMESPACE):
            return found
        raise NoAnswer(f"not a {kind} as it was asked for")

    def _list(self, path, kind, form, query="", accept="application/json"):
        """All of it, also when the server gives it in parts, or no answer."""
        items, following, seen, room = [], "", set(), MOST_BYTES
        while True:
            options = "&".join(filter(None, (query, following and f"continue={in_a_path(following)}")))
            try:
                found, room = self._ask("GET", f"{path}?{options}" if options else path, accept=accept, room=room)
            except NotThere:
                raise NoAnswer("404 of something else") from None
            # The server writes this where a list of names only is empty. In a part of a list it is none.
            if accept == NAMES_ONLY and not seen and fits(found, {"items": type(None), "metadata": dict}) and not found["metadata"].get("continue"):
                found["items"] = []
            if not is_a(found, kind, {"metadata": {"?continue": str}, "items": [form]}) or any(
                    item["metadata"]["namespace"] != NAMESPACE for item in found["items"]):  # fmt: skip
                raise NoAnswer(f"not a {kind} as it was asked for")
            items += found["items"]
            if len(items) > MOST_ITEMS:
                raise NoAnswer("a list that is too long")
            following = found["metadata"].get("continue", "")
            if not following:
                return items
            if following in seen or len(seen) == MOST_PARTS:
                raise NoAnswer("a list without an end")
            seen.add(following)

    def template(self):
        """The metadata and the spec of the pod of every run. The records keep the image of `run`, its one init container."""
        try:
            found = self._object("GET", TEMPLATES, "PodTemplate", TEMPLATE, POD_TEMPLATE)["template"]
        except NotThere:
            raise NoAnswer("there is no PodTemplate") from None
        if len(found["spec"]["initContainers"]) != 1 or found["spec"]["activeDeadlineSeconds"] < 1:
            raise NoAnswer("not a PodTemplate as it was asked for")
        return found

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
