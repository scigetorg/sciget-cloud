#!/usr/bin/env python3
"""Integration check: a run of the airlock in k3s with Cilium, its pod, its two programs and what admits it.

Applies what the chart renders, asks a real API server for the Job as it is written, for that
with each field changed, added or left out, and for the same in a pod, and expects that only the
one form is admitted. Then it runs programs, good and bad ones, against the chart's TRE database
with the generated test data, and reads their evidence with the chart's parser.

The Jobs start with the chart's Role, and the quota is the test's own, because more of them run at
the same time than the chart allows. The pod of the controller only sleeps here, and makes the roles
of each run with the chart's code when the test asks. There are no records.
verify_airlock_controller.py has the controller at work.

Runs the oldest and the newest supported version side by side, as verify_airlock_frame.py does.
Needs Docker and Helm. Contract: docs/tre-airlock.md, units 4b and 4c.
"""
import base64
import contextlib
import copy
import hashlib
import json
import queue
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import safe
import yaml
from docker_postgres import clean_up, docker
from test_tre_hub_files import FILES
from tre_render import AIRLOCK, VALID_VALUES, render
from verify_airlock_frame import BUSYBOX, VERSIONS, cluster, decoded_json_strings, expect_refused, has_authorization, logins_of, made_by_others, pod, probe, quota_of, secret_forms, start, within

sys.path.insert(0, str(FILES))
import airlock_evidence

CONTROLLER = "system:serviceaccount:tre-airlock:airlock-controller"
QUOTA = {"pods": "30", "count/jobs.batch": "30", "secrets": "0", "persistentvolumeclaims": "0"}
# Small, so that many runs fit on one node.
RESOURCES = {"requests": {"cpu": "10m", "memory": "64Mi"}, "limits": {"cpu": "1", "memory": "512Mi", "ephemeral-storage": "200Mi"}}
SECONDS = 600
# A psql beside the Python of the hub's image. The real session image is built for each commit
# by its own workflow, so there is none with a digest that this test could name.
STAND_IN = """
FROM {postgres} AS postgres
FROM {hub}
COPY --from=postgres /usr/lib/postgresql/16/bin/psql /usr/local/bin/
COPY --from=postgres /usr/lib/*-linux-gnu/libpq.so.5* /usr/local/lib/
USER root
RUN ldconfig && mkdir -p /opt/conda/bin && ln -s "$(command -v python3)" /opt/conda/bin/python3
USER jovyan
"""
# In code, outputs and errors of the runs: nowhere in a log of Kubernetes or in an event.
MARKER = f"MARKER{secrets.token_hex(8)}"
# Every password that was made here: nowhere in a log of Kubernetes or in an event either.
# {execution: both passwords of its run}, and those of the databases.
PASSWORDS, LOGINS = {}, set()

# With the chart's modules, in the pod of the controller.
AS_CONTROLLER = """
import datetime, json, os, sys, time, uuid
sys.path.insert(0, "/etc/airlock-controller")
import airlock_runs, psycopg2
tre = psycopg2.connect(host="tre-postgres.tre-data.svc.cluster.local", dbname="tre", user="tre_airlock",
                       password=os.environ["TRE_AIRLOCK_PASSWORD"], sslmode="require", channel_binding="require", connect_timeout=30)
tre.autocommit = True
cursor = tre.cursor()

def begin(execution):
    limits = {"connectionLimit": 5, "statementTimeout": "5min", "tempFileLimit": "1GB"}
    with airlock_runs.transactions(tre), tre.cursor() as own:
        passwords = airlock_runs.open_run(own, execution, datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30), limits)
        tre.commit()
    cursor.execute("SELECT pg_current_logfile()")
    [[file]] = cursor.fetchall()
    cursor.execute(f"SELECT 'airlock begin {execution}'")
    return *passwords, file.rsplit("/", 1)[-1]

def evidence(execution, file, addresses):
    mark, deadline = uuid.uuid4().hex, time.monotonic() + 30
    cursor.execute(f"SELECT 'airlock end {execution} {mark}'")
    while True:
        try:
            cursor.execute("SELECT airlock.run_log(%s, %s, %s, %s::inet[])", (execution, file, mark, addresses))
            return "".join(line + "\\n" for [line] in cursor.fetchall())
        except psycopg2.errors.NoDataFound:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)

what, *given = json.load(sys.stdin)
print(json.dumps({"begin": begin, "evidence": evidence}[what](*given)))
"""


def stand_in(hub, postgres, archive):
    """Build the image into `archive`, and return its name there."""
    name = f"tre-run-stand-in:{uuid.uuid4().hex[:8]}"
    try:
        docker("build", "-q", "-t", name, "-", input=STAND_IN.format(hub=hub, postgres=postgres))
        docker("save", "-o", archive, name)
    finally:
        clean_up(["rmi", "-f", name])
    return f"docker.io/library/{name}"


def import_image(k3s, archive, name):
    """Give the node the image, and return its name with a digest."""
    def ctr(*args, **options):
        return docker("exec", "-i", k3s.name, "ctr", "-n", "k8s.io", "images", *args, **options)

    with open(archive, "rb") as opened:
        ctr("import", "-", stdin=opened)
    [digest] = {part for line in ctr("ls").splitlines() if line.startswith(f"{name} ") for part in line.split() if part.startswith("sha256:")}
    ctr("tag", name, f"stand-in.invalid/session@{digest}")
    return f"stand-in.invalid/session@{digest}"


def expect(what, holds, found=""):
    if not holds:
        raise safe.Failed(what, *([] if isinstance(found, str) and not found else [found]))


def denied(k3s, manifest, reason, deadline=None):
    """Whether the API server refuses it for this reason. A command that fails for another one says nothing."""
    status, output = k3s.run("kubectl", "create", "--dry-run=server", "-f", "-", stdin=yaml.safe_dump(manifest), deadline=deadline)
    return status != 0 and reason in output


def template(k3s, *who):
    return json.loads(k3s.kubectl("-n", "tre-run", "get", "podtemplate", "tre-run", "-o", "json", *who))["template"]


def annotations(**changes):
    names = ("database", "generation", "reader", "reader-password", "writer", "writer-password", "entrypoint", "code")
    return {f"tre-airlock/{name}": changes.get(name.replace("-", "_"), "x") for name in names}


def job(spec, execution="0" * 32, **given):
    """The Job of a run, as the controller will write it."""
    metadata = {"labels": {"app": "tre-run", "tre-airlock/execution": execution}, "annotations": annotations(**given)}
    return {
        "apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": f"run-{execution}", "namespace": "tre-run"},
        "spec": {"backoffLimit": 0, "completions": 1, "parallelism": 1, "activeDeadlineSeconds": SECONDS + 900,
                 "template": {"metadata": metadata, "spec": spec}},
    }  # fmt: skip


def as_pod(manifest, name="direct"):
    """The pod of a Job, created directly, with a name that says nothing about its execution."""
    inner = manifest["spec"]["template"]
    metadata = {"name": name, "namespace": "tre-run"} | copy.deepcopy(inner.get("metadata", {}))
    return {"apiVersion": "v1", "kind": "Pod", "metadata": metadata, "spec": inner["spec"]}


def is_gone(k3s, name, *who):
    """Whether the API server says so of this Job. Not whether kubectl failed."""
    status, output = k3s.run("kubectl", "-n", "tre-run", "get", "job", name, *who)
    return status != 0 and f'jobs.batch "{name}" not found' in output


# What is admitted

NO_EXECUTION = ("", "x", "0" * 31, "0" * 33, "g" + "0" * 31, "A" * 32, "0" * 30 + ".0")
# Another value that the API takes, where a longer text would be none.
OTHER = {
    "Never": "OnFailure", "IfNotPresent": "Always", "None": "ClusterFirst", "ALL": "CHOWN", "RuntimeDefault": "Unconfined", "Memory": "HugePages",
    "NoExecute": "NoSchedule", "Exists": "Equal", "127.0.0.1": "127.0.0.2", "PreemptLowerPriority": "Never", "metadata.uid": "metadata.name", "File": "FallbackToLogsOnError",
}  # fmt: skip


def another(value):
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if re.fullmatch(r"\d+(m|[KMG]i)?", value):
        return f"1{value}"
    if value.startswith("metadata.annotations"):
        return value.replace("tre-airlock/", "tre-airlock/x")
    return OTHER.get(value, value + "x")


def changed(spec):
    """(what, the spec with it) for each field and each item of a list: with another value, and left out."""
    def walk(node, path):
        for key in list(node) if isinstance(node, dict) else range(len(node)):
            place = (*path, key)
            yield f"without {place}", place, None
            if isinstance(node[key], (dict, list)):
                yield from walk(node[key], place)
            else:
                yield f"another {place}", place, another(node[key])

    for what, place, value in walk(spec, ()):
        copied = copy.deepcopy(spec)
        node = copied
        for key in place[:-1]:
            node = node[key]
        if value is None:
            del node[place[-1]]
        else:
            node[place[-1]] = value
        yield what, copied


def extended(spec):
    """(what, the spec with it) for what somebody could add to the pod."""
    [run], [collect] = spec["initContainers"], spec["containers"]
    [out, *_] = run["volumeMounts"]
    more = {"name": "more", "image": run["image"], "command": ["sleep", "600"], "resources": collect["resources"], "securityContext": collect["securityContext"]}
    secret = {"secretKeyRef": {"name": "x", "key": "x", "optional": True}}
    writer = {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.annotations['tre-airlock/writer-password']"}}
    probe = {"exec": {"command": ["true"]}}
    everywhere = {
        "hostNetwork": True, "hostPID": True, "hostIPC": True, "shareProcessNamespace": True, "runtimeClassName": "tre-test", "schedulerName": "other", "nodeName": "other",
        "hostname": "other", "subdomain": "other", "setHostnameAsFQDN": True, "hostAliases": [{"ip": "192.0.2.1", "hostnames": ["x"]}], "priorityClassName": "system-node-critical",
        "affinity": {"nodeAffinity": {}}, "imagePullSecrets": [{"name": "x"}], "readinessGates": [{"conditionType": "x.example/y"}], "schedulingGates": [{"name": "x.example/y"}],
        "topologySpreadConstraints": [{"maxSkew": 1, "topologyKey": "x", "whenUnsatisfiable": "ScheduleAnyway", "labelSelector": {}}], "nodeSelector": {"x": "y"}, "os": {"name": "linux"},
        "serviceAccount": "other", "containers": [collect, more], "initContainers": [run, more],
        "tolerations": [*spec["tolerations"], {"operator": "Exists"}], "dnsConfig": spec["dnsConfig"] | {"searches": ["x"]},
    }  # fmt: skip
    yield from ((f"with {name}", spec | {name: value}) for name, value in everywhere.items())
    yield "with the containers in the other order", spec | {"containers": [run], "initContainers": [collect]}
    for name, value in {
        "fsGroup": 100, "supplementalGroups": [0], "fsGroupChangePolicy": "Always", "sysctls": [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}],
        "seLinuxOptions": {"level": "s0"}, "appArmorProfile": {"type": "Unconfined"},
    }.items():  # fmt: skip
        yield f"with {name} for the pod", spec | {"securityContext": spec["securityContext"] | {name: value}}
    for name, source in {
        "hostPath": {"path": "/"}, "secret": {"secretName": "x"}, "configMap": {"name": "x"}, "persistentVolumeClaim": {"claimName": "x"}, "emptyDir": {},
        "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}, "downwardAPI": {"items": []},
    }.items():  # fmt: skip
        yield f"with a volume {name}", spec | {"volumes": [*spec["volumes"], {"name": "more", name: source}]}
    for kind, container in (("initContainers", run), ("containers", collect)):
        fields = {
            "args": ["x"], "workingDir": "/tmp", "ports": [{"containerPort": 80}], "envFrom": [{"secretRef": {"name": "x"}}], "stdin": True, "tty": True,
            "env": [*container["env"], {"name": "MORE", "value": "x"}], "terminationMessagePath": "/out/x.csv", "terminationMessagePolicy": "FallbackToLogsOnError",
            "volumeMounts": [*container["volumeMounts"], out | {"mountPath": "/more"}], "resizePolicy": [{"resourceName": "cpu", "restartPolicy": "NotRequired"}],
        }  # fmt: skip
        if kind == "initContainers":
            fields["restartPolicy"] = "Always"
        else:
            fields |= {"lifecycle": {"postStart": probe}, "livenessProbe": probe, "readinessProbe": probe, "startupProbe": probe}
        cases = {f"with {name}": {name: value} for name, value in fields.items()}
        cases |= {f"with a Secret in {name}": {"env": [*container["env"], {"name": name, "valueFrom": secret}]} for name in ("MORE", "PGPASSWORD")}
        cases["with the password of the writer"] = {"env": [*container["env"], {"name": "MORE", "valueFrom": writer}]}
        for name, value in {
            "privileged": True, "runAsUser": 0, "runAsNonRoot": False, "runAsGroup": 0, "procMount": "Default", "seccompProfile": {"type": "Unconfined"},
            "capabilities": {"add": ["SYS_ADMIN"], "drop": ["ALL"]}, "appArmorProfile": {"type": "Unconfined"},
        }.items():  # fmt: skip
            more_rights = {"allowPrivilegeEscalation": True} if name in ("privileged", "capabilities") else {}
            cases[f"with {name} in its securityContext"] = {"securityContext": container["securityContext"] | more_rights | {name: value}}
        yield from ((f"{container['name']} {what}", spec | {kind: [container | change]}) for what, change in cases.items())


def other_metadata(manifest):
    """(what, the Job with it) for the annotations and labels of the pod."""
    def with_(kind, change):
        copied = copy.deepcopy(manifest)
        change(copied["spec"]["template"]["metadata"][kind])
        return copied

    for name in annotations():
        yield f"without the annotation {name}", with_("annotations", lambda found, name=name: found.pop(name))
    for name in ("tre-airlock/more", "x", "container.apparmor.security.beta.kubernetes.io/run", "kubernetes.io/egress-bandwidth", "k8s.v1.cni.cncf.io/networks"):
        value = "unconfined" if "apparmor" in name else "1M"
        yield f"with the annotation {name}", with_("annotations", lambda found, name=name, value=value: found.update({name: value}))
    yield "with a name in place of another", with_("annotations", lambda found: (found.pop("tre-airlock/code"), found.update(code="x")))
    for name in ("app", "tre-airlock/execution"):
        yield f"without the label {name}", with_("labels", lambda found, name=name: found.pop(name))
    yield "with another app", with_("labels", lambda found: found.update(app="tre-postgres"))
    for name in ("x", "tre-airlock/more", "app.kubernetes.io/name", "io.cilium.k8s.policy.name"):
        yield f"with the label {name}", with_("labels", lambda found, name=name: found.update({name: "x"}))
    for execution in NO_EXECUTION:
        named = with_("labels", lambda found, execution=execution: found.update({"tre-airlock/execution": execution}))
        # The Job has the name that belongs to it, so that only the form of the label is wrong.
        yield f"for the execution {execution!r}", named | {"metadata": named["metadata"] | {"name": f"run-{execution}"}}
    for finalizers in (["x.example/y"], ["foregroundDeletion"], ["batch.kubernetes.io/job-tracking", "x.example/y"]):
        held_back = copy.deepcopy(manifest)
        held_back["spec"]["template"]["metadata"]["finalizers"] = finalizers
        yield f"its pod with the finalizers {finalizers}", held_back
    empty = copy.deepcopy(manifest)
    del empty["spec"]["template"]["metadata"]
    yield "without metadata of the pod", empty


def other_jobs(manifest):
    """(what, the Job with it) for the fields of the Job itself."""
    own = {
        "backoffLimit": 1, "completions": 2, "parallelism": 2, "activeDeadlineSeconds": SECONDS, "ttlSecondsAfterFinished": 0, "suspend": True, "podReplacementPolicy": "Failed",
        "podFailurePolicy": {"rules": [{"action": "Ignore", "onPodConditions": [{"type": "DisruptionTarget"}]}]}, "managedBy": "x.example/y",
    }  # fmt: skip
    for name, value in own.items():
        yield f"the Job with {name}", manifest | {"spec": manifest["spec"] | {name: value}}
    for name in ("backoffLimit", "completions", "parallelism", "activeDeadlineSeconds"):
        yield f"the Job without {name}", manifest | {"spec": {key: value for key, value in manifest["spec"].items() if key != name}}
    yield "the Job with parallelism 0", manifest | {"spec": manifest["spec"] | {"parallelism": 0}}
    yield "an indexed Job", manifest | {"spec": manifest["spec"] | {"completionMode": "Indexed"}}
    yield "an indexed Job with a limit for each index", manifest | {"spec": manifest["spec"] | {"completionMode": "Indexed", "backoffLimitPerIndex": 0, "maxFailedIndexes": 1}}
    yield "an indexed Job with successPolicy", manifest | {
        "spec": manifest["spec"] | {"completionMode": "Indexed", "successPolicy": {"rules": [{"succeededCount": 1}]}}}  # fmt: skip
    for finalizer in ("x.example/y", "foregroundDeletion", "orphan", "batch.kubernetes.io/job-tracking"):
        yield f"the Job with the finalizer {finalizer}", manifest | {"metadata": manifest["metadata"] | {"finalizers": [finalizer]}}
    tracked = copy.deepcopy(manifest)
    tracked["spec"]["template"]["metadata"]["finalizers"] = ["batch.kubernetes.io/job-tracking"]
    yield "its pod with the finalizer that the Job controller adds", tracked
    for name in ("run-" + "f" * 32, "0" * 32, "run", "export-1"):
        yield f"the Job with the name {name}", manifest | {"metadata": manifest["metadata"] | {"name": name}}
    chosen = copy.deepcopy(manifest)
    chosen["spec"] |= {"manualSelector": True, "selector": {"matchLabels": {"app": "tre-run"}}}
    yield "the Job with manualSelector", chosen


def dry_run(k3s, manifests, *who):
    """{name: the object that the API would store, or why it refuses}, in one call for each fifty."""
    def ask(some):
        # JSON, because YAML has words that kubectl reads as another type than PyYAML does.
        text = "\n".join(map(json.dumps, some))
        result = safe.raw(subprocess.run(["docker", "exec", "-i", k3s.name, "kubectl", "create", "--dry-run=server", "-o", "json", "-f", "-", *who],
                                input=text, text=True, capture_output=True, check=False, timeout=120))  # fmt: skip
        names = [m["metadata"]["name"] for m in some]
        answers, refused, place, decoder = [], False, 0, json.JSONDecoder()
        while (place := next((at for at in range(place, len(result.stdout)) if not result.stdout[at].isspace()), None)) is not None:
            stored, place = decoder.raw_decode(result.stdout, place)
            answers += [(item["metadata"]["name"], item) for item in (stored["items"] if stored["kind"] == "List" else [stored])]
        # Each refusal names its object first, and can have more than one line.
        for refusal in re.split(r"^(?=Error from server|The (?:Pod|Job) )", result.stderr, flags=re.M):
            if refusal.startswith(("Error from server", "The ")):
                refused = True
                answers.append((next((name for name in re.findall(r'"([^"]*)"', refusal) if name in names), "nobody"), safe.Raw(refusal)))
        expect("each object got one answer", sorted(name for name, _ in answers) == sorted(names), [
            (name, sum(name == other for other, _ in answers)) for name in {*names, *(name for name, _ in answers)} if [other for other, _ in answers].count(name) != 1])  # fmt: skip
        expect("kubectl ends with an error if one was refused, and only then", result.returncode == int(refused), (result.returncode, refused))
        return dict(answers)

    pieces = [manifests[at:at + 50] for at in range(0, len(manifests), 50)]
    with ThreadPoolExecutor(4) as pool:
        return {name: answer for found in pool.map(ask, pieces) for name, answer in found.items()}


def only_the_form_is_admitted(k3s):
    """Returns how many objects each policy refused."""
    inner = template(k3s)
    good = job(inner["spec"])
    # Pod Security refuses many of these as well, and comes first. Here the policies are on their own.
    k3s.kubectl("label", "--overwrite", "namespace", "tre-run", "pod-security.kubernetes.io/enforce=privileged")
    others = [
        {"apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass", "metadata": {"name": "tre-test"}, "handler": "runc"},
        *({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": "tre-run"}} for name in ("tre-runx", "other")),
    ]  # fmt: skip
    k3s.apply(others)
    counts = {}
    try:
        specs = [*changed(inner["spec"]), *extended(inner["spec"])]
        of_the_pod = [(what, job(spec)) for what, spec in specs] + list(other_metadata(good))
        for kind, cases, who in (
            ("jobs", [(what, for_execution(manifest, number)) for number, (what, manifest) in enumerate(of_the_pod + list(other_jobs(good)), 1)], ("--as", CONTROLLER)),
            ("pods", [(what, as_pod(manifest, f"direct-{number}")) for number, (what, manifest) in enumerate(of_the_pod)], ()),
        ):  # fmt: skip
            written = as_pod(good) if kind == "pods" else good
            named = {manifest["metadata"]["name"]: what for what, manifest in cases}
            answers = dry_run(k3s, [written, *(manifest for _, manifest in cases)], *who)
            stored = answers.pop(written["metadata"]["name"])
            expect(f"{kind}: the form as written is admitted", isinstance(stored, dict), stored)
            stored_spec = as_stored(stored)
            expect(f"{kind}: and stored as the template has it", stored_spec[-1] == inner["spec"], stored_spec)
            refused = f"denied the request: ValidatingAdmissionPolicy 'tre-run-{kind}' with binding 'tre-run-{kind}' denied request: "
            by_policy, by_the_label = 0, set()
            for name, answer in answers.items():
                what = f"{kind}: {named[name]}"
                if named[name].startswith("for the execution") and refused.partition("denied the request: ")[2] + "the pod has other labels" in str(answer):
                    by_the_label.add(named[name])
                if isinstance(answer, dict):
                    # Left out, and the API filled in what the template has. Or a field that this version does not know.
                    expect(what, as_stored(answer) == stored_spec, "it was admitted")
                elif refused.partition("denied the request: ")[2] in answer:
                    by_policy += 1
                else:
                    # What no namespace admits.
                    expect(what, " is invalid: " in answer or "priority admission controller computed" in answer, answer)
            # A Job has the name of its execution, and the API takes neither an empty end nor capital letters there.
            expected = {f"for the execution {execution!r}" for execution in NO_EXECUTION if kind == "pods" or execution not in ("", "A" * 32)}
            expect(f"{kind}: the policy refuses each label that names no execution", by_the_label == expected, expected ^ by_the_label)
            counts[kind] = by_policy
        # As the Job controller creates it.
        tracked = as_pod(good)
        tracked["metadata"]["finalizers"] = ["batch.kubernetes.io/job-tracking"]
        [stored] = dry_run(k3s, [tracked]).values()
        expect("a pod with the finalizer of the Job controller is admitted", isinstance(stored, dict), stored)
    finally:
        k3s.kubectl("label", "--overwrite", "namespace", "tre-run", "pod-security.kubernetes.io/enforce=restricted")
        k3s.kubectl("delete", "-f", "-", stdin=yaml.safe_dump_all(others))
    return counts


def for_execution(manifest, number):
    """The Job for an execution of its own, unless its name is what is wrong with it."""
    was, now = "0" * 32, f"{number:032x}"
    if manifest["metadata"]["name"] != f"run-{was}":
        return manifest
    copied = copy.deepcopy(manifest)
    copied["metadata"]["name"] = f"run-{now}"
    labels = copied["spec"]["template"].get("metadata", {}).get("labels", {})
    if labels.get("tre-airlock/execution") == was:
        labels["tre-airlock/execution"] = now
    return copied


def as_stored(stored):
    """What the policies are about, of an object that the API would store. The same for each execution."""
    def about(metadata):
        labels = {name: value for name, value in metadata.get("labels", {}).items() if not name.endswith(("controller-uid", "job-name"))}
        execution = labels.pop("tre-airlock/execution", "")
        fits = bool(re.fullmatch("[0-9a-f]{32}", execution)) and (stored["kind"] == "Pod" or stored["metadata"]["name"] == f"run-{execution}")
        return fits, labels, metadata.get("annotations"), metadata.get("finalizers")

    if stored["kind"] == "Pod":
        return about(stored["metadata"]), stored["spec"]
    own = {name: value for name, value in stored["spec"].items() if name not in ("template", "selector")}
    inner = stored["spec"]["template"]
    return own, stored["metadata"].get("finalizers"), about(inner["metadata"]), inner["spec"]


def nothing_can_be_changed(k3s, name, uid):
    """Of a Job and its pod while the pod runs, by a cluster administrator. Both keep what they were."""
    path = f"/api/v1/namespaces/tre-run/pods/{name}"
    [owner] = json.loads(k3s.kubectl("get", "--raw", path))["metadata"]["ownerReferences"]
    was = k3s.kubectl("get", "--raw", path)
    spec = json.loads(was)["spec"]
    more = {"name": "more", "image": BUSYBOX, "command": ["sleep", "600"], "securityContext": spec["containers"][0]["securityContext"]}
    ephemeral = json.dumps(json.loads(was) | {"spec": spec | {"ephemeralContainers": [more]}})
    of_the_spec, of_a_finalizer = "the spec cannot be changed", "a finalizer can only be removed"
    tracking = "batch.kubernetes.io/job-tracking"
    expect("the pod has the finalizer of the Job controller", json.loads(was)["metadata"].get("finalizers") == [tracking])

    def finalizers(*names):
        return json.dumps({"metadata": {"finalizers": names}})

    refusals = {
        "an ephemeral container": (["replace", "--raw", f"{path}/ephemeralcontainers", "-f", "-"], ephemeral, of_the_spec),
        "the image": (["patch", "pod", name, "--type=json", "-p", json.dumps([{"op": "replace", "path": "/spec/containers/0/image", "value": BUSYBOX}])], None, of_the_spec),
        "the deadline": (["patch", "pod", name, "-p", '{"spec":{"activeDeadlineSeconds":60}}'], None, of_the_spec),
        "a toleration": (["patch", "pod", name, "--type=json", "-p", '[{"op":"add","path":"/spec/tolerations/-","value":{"operator":"Exists"}}]'], None, of_the_spec),
        "a label": (["label", "pod", name, "x=y"], None, "the labels and annotations cannot be changed"),
        "the app": (["label", "--overwrite", "pod", name, "app=tre-postgres"], None, "the labels and annotations cannot be changed"),
        "the code": (["annotate", "--overwrite", "pod", name, "tre-airlock/code=x"], None, "the labels and annotations cannot be changed"),
        "a finalizer more": (["patch", "pod", name, "--type=merge", "-p", finalizers(tracking, "x.example/y")], None, of_a_finalizer),
        "a finalizer for another": (["patch", "pod", name, "--type=merge", "-p", finalizers("foregroundDeletion")], None, of_a_finalizer),
        "a finalizer of the Job": (["patch", "job", owner["name"], "--type=merge", "-p", finalizers("x.example/y")], None, of_a_finalizer),
        "a built-in finalizer of the Job": (["patch", "job", owner["name"], "--type=merge", "-p", finalizers("foregroundDeletion")], None, of_a_finalizer),
        "the number of pods": (["patch", "job", owner["name"], "-p", '{"spec":{"parallelism":2}}'], None, of_the_spec),
        "the Job to a suspended one": (["patch", "job", owner["name"], "-p", '{"spec":{"suspend":true}}'], None, of_the_spec),
        "the deadline of the Job": (["patch", "job", owner["name"], "-p", '{"spec":{"activeDeadlineSeconds":60}}'], None, of_the_spec),
        "the end of the Job": (["patch", "job", owner["name"], "-p", '{"spec":{"ttlSecondsAfterFinished":0}}'], None, of_the_spec),
    }  # fmt: skip
    if "resize" in {resource["name"].partition("/")[2] for resource in json.loads(k3s.kubectl("get", "--raw", "/api/v1"))["resources"] if resource["name"].startswith("pods/")}:
        more = {"spec": {"containers": [{"name": "collect", "resources": {"requests": {"cpu": "90m"}}}]}}
        refusals["the resources"] = (["patch", "pod", name, "--subresource=resize", "-p", json.dumps(more)], None, of_the_spec)
    for what, (command, given, reason) in refusals.items():
        status, output = k3s.run("kubectl", "-n", "tre-run", *command, stdin=given)
        kind = "jobs" if "ob" in what or what == "the number of pods" else "pods"
        expect(f"a change of {what} is refused", status != 0 and f"ValidatingAdmissionPolicy 'tre-run-{kind}'" in output and reason in output, output)
    now = json.loads(k3s.kubectl("get", "--raw", path))
    expect("the pod is the same", (now["metadata"]["uid"], now["spec"]) == (uid, spec))
    return len(refusals)


# The runs

def controller(k3s, what, *given):
    """One of the two calls of AS_CONTROLLER. What it returns and what it fails with can have a password."""
    # Its role may have four connections.
    with CONNECTIONS[k3s.name]:
        result = safe.raw(subprocess.run(["docker", "exec", "-i", k3s.name, "kubectl", "-n", "tre-airlock", "exec", "-i", "deploy/airlock-controller", "--", "python3", "-c", AS_CONTROLLER],
                                input=json.dumps([what, *given]), text=True, capture_output=True, check=False, timeout=90))  # fmt: skip
    expect(f"the controller's {what}", result.returncode == 0, result.stderr)
    return json.loads(result.stdout)


def sql(k3s, statement):
    """The lines of the answer, as the superuser of the TRE database. Without what kubectl says beside it."""
    result = safe.raw(subprocess.run(["docker", "exec", k3s.name, "kubectl", "-n", "tre-data", "exec", "tre-postgres-0", "-c", "postgres", "--",
                             "psql", "-h", "/var/run/postgresql", "-U", "postgres", "-d", "tre", "-v", "ON_ERROR_STOP=1", "-XqAtc", statement],
                            text=True, capture_output=True, check=False, timeout=60))  # fmt: skip
    expect("the TRE database answers", result.returncode == 0, result.stderr)
    return result.stdout.splitlines()


@contextlib.contextmanager
def held(k3s, statement):
    """The locks of a statement, in a transaction that is undone at the end, whatever happens."""
    session = subprocess.Popen(["docker", "exec", "-i", k3s.name, "kubectl", "-n", "tre-data", "exec", "-i", "tre-postgres-0", "-c", "postgres", "--",
                                "psql", "-h", "/var/run/postgresql", "-U", "postgres", "-d", "tre", "-v", "ON_ERROR_STOP=1", "-XqAt"],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)  # fmt: skip
    said = queue.Queue()
    threading.Thread(target=lambda: [said.put(safe.Raw(line)) for line in session.stdout], daemon=True).start()
    try:
        # The lock ends by itself, too, should this process be killed.
        session.stdin.write(f"SET idle_in_transaction_session_timeout = '2min'; BEGIN; {statement}; SELECT 'it is held';\n")
        session.stdin.flush()
        # kubectl can say something as well.
        while "it is held" not in said.get(timeout=30):
            pass
        yield
    finally:
        with contextlib.suppress(BrokenPipeError):
            session.stdin.write("ROLLBACK;\n")
            session.stdin.close()
        try:
            session.wait(timeout=30)
        finally:
            session.kill()


def measured_pod(pod):
    """Keep every container termination message measured through to safe.Failed."""
    for kind in ("initContainerStatuses", "containerStatuses"):
        for status in (pod.get("status") or {}).get(kind) or ():
            for slot in ("state", "lastState"):
                terminated = (status.get(slot) or {}).get("terminated")
                if isinstance(terminated, dict) and isinstance(terminated.get("message"), str):
                    terminated["message"] = safe.Raw(terminated["message"])
    return pod


class Run:
    """One execution: its roles, its Job, and what became of its pod. A second Job, with the same roles, is one for another execution."""

    def __init__(self, k3s, entrypoint, code, **changes):
        self.k3s, self.code = k3s, code
        self.execution = uuid.uuid4().hex
        self.reader, self.writer = "tre_r_" + self.execution, "tre_w_" + self.execution
        reader_password, writer_password, self.file = controller(k3s, "begin", self.execution)
        PASSWORDS[self.execution] = {reader_password, writer_password}
        self.given = {
            "database": DATABASE[k3s.name], "generation": "1", "reader": self.reader, "reader_password": reader_password,
            "writer": self.writer, "writer_password": writer_password, "entrypoint": entrypoint, "code": code,
        } | changes  # fmt: skip
        self.names = []

    def start(self):
        """With the rights of the controller, as every call about a Job below."""
        execution = uuid.uuid4().hex if self.names else self.execution
        manifest = job(template(self.k3s, "--as", CONTROLLER)["spec"], execution, **self.given)
        self.names.append(manifest["metadata"]["name"])
        self.k3s.kubectl("create", "-f", "-", "--as", CONTROLLER, stdin=json.dumps(manifest))
        return self

    def pod(self, deadline=None):
        listed = json.loads(self.k3s.kubectl("-n", "tre-run", "get", "pods", "-l", f"batch.kubernetes.io/job-name={self.names[-1]}", "-o", "json", "--as", CONTROLLER,
                                             deadline=deadline))["items"]  # fmt: skip
        expect("a Job has at most one pod", len(listed) <= 1, len(listed))
        return measured_pod(listed[0]) if listed else None

    def ended(self):
        """(exit status of `run`, that of `collect`), None for one that did not start or has not ended."""
        found = self.pod()
        statuses = {status["name"]: status for kind in ("initContainerStatuses", "containerStatuses") for status in found["status"].get(kind, [])}
        expect("nothing was started again", all(status["restartCount"] == 0 for status in statuses.values()), statuses)
        return tuple(statuses.get(name, {}).get("state", {}).get("terminated", {}).get("exitCode") for name in ("run", "collect"))

    def until(self, what, condition, seconds=150):
        deadline = within(seconds)
        while not condition():
            expect(f"{what}, within {seconds} seconds", time.monotonic() < deadline, (self.pod() or {}).get("status"))
            time.sleep(0.5)
        return self

    def until_over(self):
        self.until("the pod is over", lambda: (self.pod() or {}).get("status", {}).get("phase") in ("Failed", "Succeeded"))
        return self.ended()

    def until_collected(self):
        """The row is there, and the collector is not there any more for the database, but its pod is."""
        def is_there():
            expect("the pod goes on", (self.pod() or {}).get("status", {}).get("phase") not in ("Failed", "Succeeded"), self.ended())
            return self.left()[1:] == (1, 1) and self.connections(self.writer) == 0

        self.until("the outputs are there", lambda: self.pod() and is_there())
        # The kubelet can report the start of the collector after the database has its rows. One that has ended is no late report, and fails below.
        self.until("the kubelet reports that the collector has started", lambda: self.has_started("collect"), seconds=60)
        self.expect_waiting()
        return self

    def expect_waiting(self):
        [collect] = self.pod()["status"]["containerStatuses"]
        expect("the collector waits", self.ended() == (0, None) and "running" in collect["state"], (self.ended(), collect))

    def answers(self, path=""):
        """Whether a program with LISTENS does, to the node, which reaches each of its pods."""
        address = self.pod()["status"].get("podIP")
        return bool(address) and self.k3s.run("wget", "-q", "-T", "5", "-O", "-", f"http://{address}:8080/{path}") == (0, "it listens")

    def until_it_listens(self):
        return self.until("the program listens", lambda: self.pod() and self.answers(), seconds=150)

    def waits_for_a_lock(self, role):
        self.until(f"{role[:6]} waits for the lock", lambda: sql(self.k3s, f"SELECT count(*) FROM pg_stat_activity WHERE usename = '{role}' AND wait_event_type = 'Lock'") == ["1"])
        # What `until_collected` waits for the end of.
        expect("a role that is connected is counted", self.connections(role) == 1)

    def left(self):
        """How many rows there are: of the claim, of the collection, and whether there are outputs."""
        return tuple(map(int, sql(self.k3s, f"SELECT count(*) FROM airlock.claim WHERE reader_role = '{self.reader}'; SELECT count(*) FROM airlock.collection WHERE writer_role = '{self.writer}';"
                                  f" SELECT count(DISTINCT writer_role) FROM airlock.output WHERE writer_role = '{self.writer}'")))  # fmt: skip

    def connections(self, role):
        """An answer without a line is an error here."""
        [number] = sql(self.k3s, f"SELECT count(*) FROM pg_stat_activity WHERE usename = '{role}'")
        return int(number)

    def outputs(self):
        rows = sql(self.k3s, f"SELECT name, encode(content, 'hex') FROM airlock.output WHERE writer_role = '{self.writer}'")
        return {name: bytes.fromhex(content) for name, content in (row.split("|") for row in rows)}

    def evidence(self):
        found = self.pod()
        return controller(self.k3s, "evidence", self.execution, self.file, [entry["ip"] for entry in found["status"]["podIPs"]])

    def judge(self):
        found = self.pod()
        return airlock_evidence.judge(self.evidence().encode(), self.execution, [entry["ip"] for entry in found["status"]["podIPs"]], found["metadata"]["uid"])

    def kill(self, container):
        """As the node does for a container that has too much memory. Nobody can catch this."""
        status, listed = self.k3s.run("crictl", "ps", "-q", "--name", f"^{container}$", "--label", f"io.kubernetes.pod.uid={self.pod()['metadata']['uid']}")
        expect("the node lists its containers", status == 0, listed)
        [found] = listed.split()
        status, output = self.k3s.run("crictl", "--timeout", "30s", "stop", "--timeout", "0", found)
        expect("the container is killed", status == 0, output)

    def logs(self):
        """Of both containers, as an administrator."""
        name = self.pod()["metadata"]["name"]
        return safe.Raw("".join(self.k3s.kubectl("-n", "tre-run", "logs", name, "-c", container) for container, status in zip(("run", "collect"), self.ended())
                                if container == "run" or self.has_started(container)))  # fmt: skip

    def has_started(self, container):
        kind = "initContainerStatuses" if container == "run" else "containerStatuses"
        return any(status["name"] == container and "waiting" not in status["state"] for status in self.pod()["status"].get(kind, []))

    def delete(self):
        """As the controller does it. The collector ignores the first signal, and the pod is gone all the same."""
        for name in self.names:
            self.k3s.kubectl("-n", "tre-run", "delete", "job", name, "--cascade=background", "--wait=false", "--as", CONTROLLER)
        self.until_gone()

    def until_gone(self):
        selected = f"batch.kubernetes.io/job-name in ({','.join(self.names)})"
        self.until("the pods are gone", lambda: not json.loads(self.k3s.kubectl(
            "-n", "tre-run", "get", "pods", "-l", selected, "-o", "json", "--as", CONTROLLER))["items"], seconds=60)  # fmt: skip
        for name in self.names:
            self.until("the Job is gone", lambda: is_gone(self.k3s, name, "--as", CONTROLLER), seconds=60)  # noqa: B023


# {name of the cluster: the address of the TRE database}, and who may use the login of the controller there.
DATABASE, CONNECTIONS = {}, {}

# The controller gives the code to the pod in a variable, and this has every form that
# Kubernetes or a shell could replace. It ends without a line feed.
AWKWARD = """import json, os, hashlib
# $(PGPASSWORD) $$(PGPASSWORD) $(TRE_CODE) $$ $PGHOST ${PGHOST} `id` $((1+1)) %s %% \\ \\n \t é €
text = "'single' \\"double\\" $(PGUSER)"
own = open("/tmp/code", "rb").read()
json.dump({"text": text, "sha256": hashlib.sha256(own).hexdigest()}, open(os.environ["TRE_OUT"] + "/code.json", "w"))"""

LOOKS_AROUND = """
import glob, json, os, socket, subprocess
def connects(host, port):
    try:
        socket.create_connection((host, port), 3).close()
        return True
    except OSError:
        return False
def writes(directory):
    try:
        open(directory + "/probe", "w").close()
        os.remove(directory + "/probe")
        return True
    except OSError:
        return False
def resolves(name):
    try:
        return bool(socket.getaddrinfo(name, 80))
    except OSError:
        return False
status = dict(line.split(":", 1) for line in open("/proc/self/status").read().splitlines())
found = {
    "variables": sorted(os.environ), "ids": [os.getuid(), os.getgid(), sorted(os.getgroups())], "process": os.getpid(),
    "rights": {name: status[name].strip() for name in ("CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp")},
    "token": os.path.exists("/var/run/secrets"), "writes": [name for name in WRITES if writes(name)],
    "processes": sorted(int(path[6:]) for path in glob.glob("/proc/[0-9]*")), "connects": [list(target) for target in TARGETS if connects(*target)],
    "resolves": [name for name in ("kubernetes.default.svc.cluster.local", "tre-postgres.tre-data.svc.cluster.local", "example.org") if resolves(name)],
    "streams": [os.readlink(f"/proc/1/fd/{number}") for number in (0, 1, 2)],
}
json.dump(found, open("/out/found.json", "w"))
"""

# A program that goes on until the test tells it to end, and says so to whoever connects.
LISTENS = """
import socket
def until_told():
    with socket.create_server(("", 8080)) as server:
        while True:
            with server.accept()[0] as asked:
                asked.settimeout(5)
                try:
                    said = asked.recv(1000)
                    asked.sendall(b"HTTP/1.0 200 OK\\r\\n\\r\\nit listens")
                except OSError:
                    continue
                if said.startswith(b"GET /end "):
                    return
"""

NOISE = f"""
import json, os, subprocess, sys
print("{MARKER} said", flush=True)
print("{MARKER} said", file=sys.stderr, flush=True)
ends = [subprocess.run(["sh", "-c", f"echo {MARKER} > {{path}}"]).returncode for path in ("/proc/1/fd/1", "/proc/1/fd/2", "/dev/termination-log", "/dev/stdout")]
ends.append(subprocess.run(["psql", "-X", "-c", "SELECT '{MARKER}'::int"]).returncode)
json.dump(["{MARKER}", *ends], open("/out/x.json", "w"))
"""

# {what a program leaves: how}. The collector refuses each with status 3 and does not log in.
NOT_ALLOWED = {
    "no file": "",
    "eleven files": "for n in range(11): write(f'{n}.csv')",
    "a thousand files": "for n in range(1000): write(f'{n}.csv')",
    "another ending": "write('x.txt')",
    "a capital letter": "write('X.csv')",
    "a hidden file": "write('.x.csv')",
    "a line feed at the end of a name": "write('x.csv\\n')",
    "a tab in a name": "write('x\\ty.csv')",
    "a name of 65 characters": "write('x' * 65 + '.csv')",
    "a name that is no text": "write(b'\\xff.csv')",
    "a good one and a bad one": "write('a.csv'); write('b')",
    "a link to a file": "os.symlink('/etc/passwd', '/out/x.csv')",
    "a link to another output": "write('a.csv'); os.symlink('a.csv', '/out/x.csv')",
    "a second name of another output": "write('a.csv'); os.link('/out/a.csv', '/out/x.csv')",
    "a pipe": "os.mkfifo('/out/x.csv')",
    "a socket": "import socket; socket.socket(socket.AF_UNIX).bind('/out/x.csv')",
    "a directory": "os.mkdir('/out/x.csv')",
    "a file without read permission": "write('x.csv'); os.chmod('/out/x.csv', 0)",
    "an empty file": "write('a.csv'); write('x.csv', '')",
    "a byte too much": "write('x.csv', 'x' * 262145)",
    "a byte too much in two files": "write('a.csv', 'x' * 262144); write('b.csv')",
    "a file with a hole": "os.truncate(os.open('/out/x.csv', os.O_CREAT | os.O_WRONLY), 1 << 40)",
}
LEAVES = """import os
def write(name, content="x"):
    path = b"/out/" + name if isinstance(name, bytes) else "/out/" + name
    with open(path, "w") as opened:
        opened.write(content)
"""


def as_written(k3s):
    """An export as a researcher writes it, to its evidence, and what holds for its pod."""
    code = "\\copy (SELECT gender_concept_id, count(*) AS n FROM cdm.person GROUP BY 1 ORDER BY 1) TO 'counts.csv' CSV HEADER\nSELECT count(*) FROM cdm.person;\n"
    run = Run(k3s, "psql", code).start().until_collected()
    expect("the outputs are those of the program", run.outputs() == {"counts.csv": b"gender_concept_id,n\n8507,500\n8532,500\n"}, run.outputs())
    found = run.pod()
    expect("the evidence has the statements of the program, from the address of the pod", [(s.text, s.rows) for s in run.judge()] == [
        ("COPY  ( SELECT gender_concept_id, count ( * ) AS n FROM cdm.person GROUP BY 1 ORDER BY 1 ) TO STDOUT CSV HEADER", 2), ("SELECT count(*) FROM cdm.person;", 1)], run.judge())  # fmt: skip

    def sha256(spec):
        return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    spec = dict(found["spec"])
    expect("the pod is on a node", bool(spec.pop("nodeName", None)))
    expect("the spec of the pod gives the hash of the template", sha256(spec) == sha256(template(k3s)["spec"]), spec)
    [claim] = sql(k3s, f"SELECT pod_uid, generation, entrypoint, code_sha256 FROM airlock.claim WHERE reader_role = '{run.reader}'")
    expect("the claim names the pod and what it runs", claim == f"{found['metadata']['uid']}|1|psql|{hashlib.sha256(code.encode()).hexdigest()}", claim)
    changes = nothing_can_be_changed(k3s, found["metadata"]["name"], found["metadata"]["uid"])
    run.expect_waiting()
    run.delete()
    return changes


def awkward_code(k3s):
    for code in (AWKWARD, "#" + "é" * 16361 + "\nopen('/out/x.csv', 'w').write('x')"):
        run = Run(k3s, "python3", code).start().until_collected()
        sha256 = hashlib.sha256(code.encode()).hexdigest()
        [claimed] = sql(k3s, f"SELECT code_sha256 FROM airlock.claim WHERE reader_role = '{run.reader}'")
        expect("the claim has the hash of the code", claimed == sha256, claimed)
        if code is AWKWARD:
            found = json.loads(run.outputs()["code.json"])
            expect("the code arrives byte for byte", found == {"text": "'single' \"double\" $(PGUSER)", "sha256": sha256}, found)
        expect("the evidence of a program without a statement is empty", run.judge() == [], run.judge())
        run.delete()


def surroundings(k3s):
    """What the submitted code finds: nothing but its database."""
    def service(namespace, name):
        return k3s.kubectl("-n", namespace, "get", "service", name, "-o", "jsonpath={.spec.clusterIP}")

    node = json.loads(k3s.kubectl("get", "nodes", "-o", "json"))["items"][0]["status"]["addresses"][0]["address"]
    database = [[DATABASE[k3s.name], 5432], [k3s.address("tre-postgres-0", "tre-data"), 5432]]
    others = [[service("default", "kubernetes"), 443], [node, 6443], [node, 10250], [service("kube-system", "kube-dns"), 53], [k3s.address("outside", "outside"), 8080]]
    for host, port in others:
        k3s.kubectl("-n", "outside", "exec", "outside", "--", "nc", "-z", "-w", "5", host, str(port))
    code = f"TARGETS = {json.dumps(database + others)}\nWRITES = ['/', '/etc', '/usr/local/bin', '/dev', '/tmp', '/home/jovyan', '/out']" + LOOKS_AROUND
    run = Run(k3s, "python3", code).start().until_collected()
    found = json.loads(run.outputs()["found.json"])
    variables = set(found.pop("variables"))
    expect("the code has its login and the place for its outputs", {"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGSSLMODE", "PGCHANNELBINDING", "TRE_OUT"} <= variables, variables)
    # The kubelet writes the address of the Kubernetes API into every container, also without service links.
    variables -= {name for name in variables if re.fullmatch(r"KUBERNETES_(SERVICE_HOST|SERVICE_PORT(_HTTPS)?|PORT(_443_TCP(_(PROTO|PORT|ADDR))?)?)", name)}
    mine = {name for name in variables if name.startswith(("TRE_", "JUPYTERHUB_", "KUBERNETES_", "CONFIGPROXY_")) or "TOKEN" in name or "_SERVICE_" in name or "_PORT" in name}
    expect("and nothing of the launcher or of a hub", mine == {"TRE_OUT"}, mine)
    none = "0" * 16
    expect("the code has no right and reaches its database only", found == {
        "ids": [1000, 100, [100]], "process": 1, "rights": {"CapPrm": none, "CapEff": none, "CapBnd": none, "CapAmb": none, "NoNewPrivs": "1", "Seccomp": "2"},
        "token": False, "writes": ["/tmp", "/home/jovyan", "/out"], "processes": [1], "connects": database, "resolves": [], "streams": ["/dev/null"] * 3,
    }, found)  # fmt: skip
    [collect] = run.pod()["spec"]["containers"]
    reads = {entry["name"]: entry["valueFrom"]["fieldRef"]["fieldPath"] for entry in collect["env"] if "valueFrom" in entry}
    expect("the collector gets no text of the submission", len(reads) > 2 and not any(name in path for path in reads.values() for name in ("code", "reader", "entrypoint")), reads)
    run.delete()


def nobody_reaches_a_run(k3s):
    run = Run(k3s, "python3", LISTENS + "until_told()\nopen('/out/x.csv', 'w').write('x')").start().until_it_listens()

    def from_outside(address):
        return probe(k3s, "outside", "outside", "wget", "-q", "-T", "3", "-O", "/dev/null", f"http://{address}:8080/hostname")

    expect("the probe of the pod outside works, for its own server", from_outside(k3s.address("outside", "outside")))
    expect("a pod outside does not reach it", not from_outside(run.pod()["status"]["podIP"]))
    expect("while it listens", run.answers("end"))
    run.until_collected().delete()


def silence(k3s):
    run = Run(k3s, "python3", NOISE).start().until_collected()
    expect("each write worked, and psql ended with the error of its statement", {name: json.loads(text) for name, text in run.outputs().items()} == {
        "x.json": [MARKER, 0, 0, 0, 0, 1]}, run.outputs())  # fmt: skip
    [ended] = run.pod()["status"]["initContainerStatuses"]
    terminated = ended["state"].get("terminated") or {}
    expect("the termination message is in the status of the pod", safe.Raw(terminated.get("message") or "") == f"{MARKER}\n", ended)
    logs = run.logs()
    expect("both logs are empty", logs == "", logs)
    refused = Run(k3s, "psql", f"SELECT '{MARKER}'::int;").start()
    status = refused.until_over()
    expect("psql ends with the failure of a statement, and nothing is collected", status == (3, None) and refused.left() == (1, 0, 0), (status, refused.left()))
    expect("its log is empty", refused.logs() == "", refused.logs())
    for one in (run, refused):
        one.delete()


def not_allowed(k3s, what):
    run = Run(k3s, "python3", LEAVES + NOT_ALLOWED[what]).start()
    status = run.until_over()
    expect(f"{what}: the collector ends with status 3", status == (0, 3), status)
    expect(f"{what}: nothing arrives", run.left() == (1, 0, 0), run.left())
    expect(f"{what}: nobody logged in as the writer", f"role={run.reader} " in (evidence := run.evidence()) and f"role={run.writer} " not in evidence)
    expect(f"{what}: the logs are empty", run.logs() == "", run.logs())
    run.delete()


def exact_limits(k3s):
    code = LEAVES + "for n in range(9): write(f'{n}.json', f'{n}')\nwrite('a' + '_-' * 31 + 'z.csv', 'x' * (262144 - 9))\nos.chmod('/out/0.json', 0o400)"
    run = Run(k3s, "python3", code).start().until_collected()
    found = run.outputs()
    expect("ten files of 256 KiB together arrive as they are", found == {f"{n}.json": f"{n}".encode() for n in range(9)} | {"a" + "_-" * 31 + "z.csv": b"x" * (262144 - 9)},
           {name: len(content) for name, content in found.items()})  # fmt: skip
    run.judge()
    run.delete()
    every = bytes(range(256))
    run = Run(k3s, "python3", f"open('/out/x.csv', 'wb').write({every!r})").start().until_collected()
    expect("and every byte", run.outputs() == {"x.csv": every}, run.outputs())
    run.judge()
    run.delete()


def second_start(k3s):
    """Kubernetes can start a program twice, and a lost answer can make the controller create a Job twice."""
    said = f"SELECT 'a second {uuid.uuid4().hex}'"
    run = Run(k3s, "python3", f"import subprocess\nsubprocess.run(['psql', '-Xc', {said!r}], check=True)\nopen('/out/x.csv', 'w').write('first')").start().until_collected()
    first, collected, evidence = run.outputs(), sql(k3s, f"SELECT * FROM airlock.collection WHERE writer_role = '{run.writer}'"), run.evidence()
    expect("the program ran", evidence.count(f"LOG:  statement: {said}\n") == 1)
    status, output = k3s.run("kubectl", "create", "-f", "-", "--as", CONTROLLER, stdin=json.dumps(job(template(k3s)["spec"], run.execution, **run.given)))
    expect("there is no second Job for an execution", status != 0 and "already exists" in output, output)
    run.start()
    status = run.until_over()
    expect("a second start of `run` ends with its claim", status[0] not in (0, None) and status[1] is None, status)
    log = k3s.kubectl("-n", "tre-data", "exec", "tre-postgres-0", "-c", "postgres", "--", "sh", "-c", f"cat /var/log/tre-audit/audit-*.log | grep -cF \"statement: {said}\"")
    expect("and the program does not run again", "1" in log.splitlines(), log)

    other = Run(k3s, "python3", "open('/out/y.csv', 'w').write('second')", writer=run.writer, writer_password=run.given["writer_password"]).start()
    status = other.until_over()
    expect("a second start of `collect` ends with another status than 3", status[0] == 0 and status[1] not in (0, 3, None), status)
    expect("its log is empty", other.logs() == "", other.logs())
    expect("what the first one sent stays", (run.outputs(), sql(k3s, f"SELECT * FROM airlock.collection WHERE writer_role = '{run.writer}'")) == (first, collected), run.outputs())
    for one in (run, other):
        one.delete()


def another_generation(k3s):
    run = Run(k3s, "python3", "open('/out/x.csv', 'w').write('x')", generation="2").start()
    status = run.until_over()
    expect("a run on other data ends before the program", status[0] not in (0, None) and status[1] is None and run.left() == (0, 0, 0), (status, run.left()))
    run.delete()


def failures(k3s):
    for code, expected in (("import sys; open('/out/x.csv', 'w').write('x'); sys.exit(7)", 7), ("import os, signal; os.kill(os.getpid(), signal.SIGKILL); os._exit(9)", 9)):
        run = Run(k3s, "python3", code).start()
        status = run.until_over()
        # A signal from inside does not reach process 1.
        expect("a program that fails is not collected", status == (expected, None) and run.left() == (1, 0, 0), (status, run.left()))
        run.delete()


def a_process_that_stays_behind(k3s):
    """It ends with the first one, and cannot change a file under the collector."""
    mark = f"behind-{uuid.uuid4().hex}"
    behind = (f"import subprocess\nopen('/out/x.csv', 'w').write('first')\nsubprocess.Popen(['sh', '-c', 'until [ -e /tmp/end ]; do sleep 0.1; done; sleep 1;"
              f" while :; do echo later > /out/x.csv; echo later > /out/y.csv; sleep 0.1; done', '{mark}'], start_new_session=True)\n"
              "until_told()\nopen('/tmp/end', 'w').close()\n")  # fmt: skip

    def is_left():
        status, processes = k3s.run("ps", "-o", "args")
        expect("the node lists its processes", status == 0 and "k3s" in processes, processes)
        return mark in processes

    run = Run(k3s, "python3", LISTENS + behind).start().until_it_listens()
    expect("the process runs beside the program", is_left())
    expect("the program is told to end", run.answers("end"))
    run.until_collected()
    expect("the process is gone while the collector is there", not is_left())
    expect("the outputs are those of the program", run.outputs() == {"x.csv": b"first"}, run.outputs())
    run.delete()


def killed_launcher(k3s):
    code = "import subprocess\nopen('/out/x.csv', 'w').write('x')\nsubprocess.run(['psql', '-Xc', 'SELECT pg_sleep(200)'])"
    run = Run(k3s, "python3", code)
    with held(k3s, f"INSERT INTO airlock.claim VALUES ('{run.reader}', gen_random_uuid(), 1, 'psql', 'x')"):
        run.start().waits_for_a_lock(run.reader)
        run.kill("run")
        status = run.until_over()
        expect("a launcher that is killed before its claim starts nothing", status == (137, None) and run.left() == (0, 0, 0), (status, run.left()))
    run.delete()
    run = Run(k3s, "python3", code).start()
    run.until("the program runs", lambda: sql(k3s, f"SELECT count(*) FROM pg_stat_activity WHERE usename = '{run.reader}' AND wait_event = 'PgSleep'") == ["1"])
    run.kill("run")
    status = run.until_over()
    expect("a program that is killed is not collected", status == (137, None) and run.left() == (1, 0, 0), (status, run.left()))
    run.delete()


def killed_collector(k3s):
    """At each of its steps: all or nothing, and no second try."""
    code = "open('/out/x.csv', 'w').write('x')"
    before = "INSERT INTO airlock.collection VALUES ('{}', gen_random_uuid(), 1)"
    between = "INSERT INTO airlock.output VALUES ('{}', 'x.csv', 'x')"
    for place, statement, end, expected in (
        ("before its row", before, "kill", 137), ("between its row and the outputs", between, "kill", 137), ("which loses its connection there", between, "terminate", 1),
    ):  # fmt: skip
        run = Run(k3s, "python3", code)
        with held(k3s, statement.format(run.writer)):
            run.start().waits_for_a_lock(run.writer)
            if end == "kill":
                run.kill("collect")
            else:
                sql(k3s, f"SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = '{run.writer}'")
            status = run.until_over()
        run.until("its connection is gone", lambda: sql(k3s, f"SELECT count(*) FROM pg_stat_activity WHERE usename = '{run.writer}'") == ["0"], seconds=30)  # noqa: B023
        expect(f"a collector {place} leaves nothing", status == (0, expected) and run.left() == (1, 0, 0), (status, run.left()))
        logins = run.evidence().count(f"connection authorized: user={run.writer} ")
        expect("and does not try again", logins == 1, logins)
        expect("its log is empty", run.logs() == "", run.logs())
        run.delete()
    run = Run(k3s, "python3", code).start().until_collected()
    run.kill("collect")
    status = run.until_over()
    expect("what was committed stays", status == (0, 137) and run.outputs() == {"x.csv": b"x"}, (status, run.outputs()))
    run.judge()
    run.delete()


def every_way_to_delete(k3s):
    """The API server and the garbage collector set and remove finalizers of a Job, and the Job controller that of its pod."""
    code = "open('/out/x.csv', 'w').write('x')"
    for way in ("foreground", "orphan"):
        run = Run(k3s, "python3", code).start().until_collected()
        [name], pod_name = run.names, run.pod()["metadata"]["name"]
        k3s.kubectl("-n", "tre-run", "delete", "job", name, f"--cascade={way}", "--wait=false")
        run.until(f"the Job is gone, {way}", lambda: is_gone(k3s, name), seconds=60)  # noqa: B023
        if way == "orphan":
            run.until("the pod has no finalizer any more", lambda: "finalizers" not in run.pod()["metadata"], seconds=60)  # noqa: B023
            expect("the pod is left, without an owner", "ownerReferences" not in run.pod()["metadata"] and run.ended() == (0, None), run.ended())
            k3s.kubectl("-n", "tre-run", "delete", "pod", pod_name, "--wait=false")
        run.until_gone()


def check_no_leak(what, text, passwords):
    decoded = decoded_json_strings(text)
    haystack = f"{text}\n{decoded}" if decoded else text
    code = sum(word in haystack or base64.b64encode(word.encode()).decode() in haystack for word in (MARKER, "airlock.start_run"))
    known = sum(any(form in haystack for form in secret_forms(password)) for password in passwords)
    auth = int(has_authorization(text))
    expect(f"{what} has no password and no code", not code and not known and not auth,
           {safe.Plain("parts of code"): code, safe.Plain("passwords"): known, safe.Plain("authorization headers"): auth})


def nothing_was_said(k3s):
    """Not to Kubernetes: no event in any namespace and no line of the node's log has a password, code or output of a run."""
    events = k3s.kubectl("get", "events", "-A", "-o", "json")
    items = json.loads(events).get("items") or []
    expect("there are events of the runs", any(
        (item.get("metadata") or {}).get("namespace") == "tre-run" and item.get("reason") == "Started"
        for item in items
    ))
    log = docker("logs", k3s.name)
    passwords = LOGINS.union(*PASSWORDS.values())
    expect("and a log of the node, and passwords to look for, two of each run and those of the databases",
           len(log) > 10000 and len(PASSWORDS) > 1 and len(LOGINS) > 6 and len(passwords) == len(LOGINS) + 2 * len(PASSWORDS), (len(log), len(PASSWORDS), len(LOGINS)))  # fmt: skip
    for what, text in (("an event", events), ("the log of the node", log)):
        check_no_leak(what, text, passwords)


def verify(image, cilium, archive, session):
    def wave(m):
        return int(m["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0))

    def rendered(session_image):
        # The nodeSelector is a part of the pod as well.
        values = VALID_VALUES | {
            "image": session_image, "airlock": AIRLOCK | {"drain": True, "run": {"maxSeconds": SECONDS, "resources": RESOURCES}},
            "session": {"nodeSelector": {"kubernetes.io/os": "linux"}}, "dataClassification": "synthetic-and-open-only", "postgres": {"testFixture": True},
        }  # fmt: skip
        # Without cert-manager, the hub and the records.
        return [m for m in sorted(render(values), key=wave) if m["kind"] not in ("Issuer", "Certificate") and (
            m["metadata"].get("namespace") in ("tre-data", "tre-run") or m["metadata"]["name"] in ("tre-data", "tre-run", "tre-airlock", "airlock-controller")
            or (m["metadata"].get("namespace"), m["metadata"]["name"]) == ("tre-airlock", "default-deny")
            or m["kind"].startswith("Validating"))]  # fmt: skip

    def outside(name):
        return pod(name, "outside")

    with cluster(image, cilium) as k3s, ThreadPoolExecutor(12) as pool:
        manifests = rendered(import_image(k3s, archive, session))
        k3s.apply([m for m in manifests if m["kind"] == "Namespace"])
        k3s.kubectl("create", "namespace", "outside")
        [postgres] = [m for m in manifests if m["kind"] == "StatefulSet"]
        others = made_by_others(postgres["spec"]["template"]["spec"]["containers"][0]["image"])
        LOGINS.update(logins_of(others))
        k3s.apply([outside("outside"), *others])
        for m in manifests:
            if m["kind"] == "Deployment":
                m["spec"]["template"]["spec"]["containers"][0]["command"] = ["sleep", "infinity"]
        starting = pool.submit(start, k3s, manifests)

        # While the airlock drains, the quota refuses even the pod as written, and the Job of the controller itself.
        somebody = pod("x", "tre-run")
        in_a_job = {"apiVersion": "batch/v1", "kind": "Job", "metadata": somebody["metadata"], "spec": {"template": {"spec": somebody["spec"]}}}
        for kind, manifest in (("pods", somebody), ("jobs", in_a_job)):
            k3s.until(f"the policy for {kind} is in force", lambda deadline: denied(k3s, manifest, f"ValidatingAdmissionPolicy 'tre-run-{kind}'", deadline))  # noqa: B023
        shipped = quota_of(manifests)
        expect("the quota has no room for a pod or a Job", (shipped["pods"], shipped["count/jobs.batch"]) == ("0", "0"), shipped)
        k3s.expect_quota(shipped)
        written = job(template(k3s)["spec"])
        status, output = k3s.run("kubectl", "create", "-f", "-", "--as", CONTROLLER, stdin=yaml.safe_dump(written))
        expect("the Job of the controller is refused", status != 0 and "exceeded quota: tre-run, requested: count/jobs.batch=1" in output, output)
        expect_refused(k3s, as_pod(written), "exceeded quota: tre-run, requested: pods=1")

        k3s.kubectl("-n", "tre-run", "patch", "quota", "tre-run", "--type=merge", "-p", json.dumps({"spec": {"hard": dict.fromkeys(shipped) | QUOTA}}))
        k3s.expect_quota(QUOTA)
        # What a policy cannot refuse, because no object is stored.
        for verb, resource, *part in (
            ("create", "pods"), ("patch", "pods"), ("patch", "jobs.batch"), ("get", "secrets"), ("create", "secrets"), ("update", "podtemplates"), ("get", "pods", "log"),
            ("create", "pods", "exec"), ("create", "pods", "attach"), ("create", "pods", "portforward"), ("update", "pods", "ephemeralcontainers"), ("patch", "pods", "resize"),
        ):  # fmt: skip
            status, output = k3s.run("kubectl", "-n", "tre-run", "auth", "can-i", verb, resource, *(f"--subresource={name}" for name in part), "--as", CONTROLLER)
            expect(f"the controller cannot {verb} {resource} {part}", status != 0 and output.splitlines()[-1:] == ["no"], output)
        k3s.apply([{"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "of-somebody", "namespace": "tre-run"}, "template": template(k3s)}])
        status, output = k3s.run("kubectl", "-n", "tre-run", "get", "podtemplate", "of-somebody", "--as", CONTROLLER)
        expect("the controller reads no other template", status != 0 and 'podtemplates "of-somebody" is forbidden' in output, output)
        refused = only_the_form_is_admitted(k3s)
        for kind in ("jobs", "pods"):
            # A comparison that the API server cannot check for its types would show here.
            policy = json.loads(k3s.kubectl("get", "validatingadmissionpolicy", f"tre-run-{kind}", "-o", "json"))
            expect("the API server has no objection to a policy", policy["status"].get("typeChecking", {}) == {}, policy["status"])
        # A pod that somebody else makes, for a cluster administrator.
        k3s.apply([{"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {"name": "of-somebody", "namespace": "tre-run"}, "spec": {
            "selector": {"matchLabels": {"app": "tre-run"}}, "template": {"metadata": {"labels": {"app": "tre-run"}}, "spec": {
                name: value for name, value in pod("x", "tre-run")["spec"].items() if name != "restartPolicy"}}}}])  # fmt: skip
        k3s.until("the pod of a ReplicaSet is refused", lambda deadline: "ValidatingAdmissionPolicy 'tre-run-pods'" in k3s.kubectl(
            "-n", "tre-run", "get", "replicaset", "of-somebody", "-o", "json", deadline=deadline), seconds=60)  # fmt: skip
        k3s.kubectl("-n", "tre-run", "delete", "replicaset", "of-somebody")

        starting.result()
        CONNECTIONS[k3s.name] = threading.BoundedSemaphore(3)
        DATABASE[k3s.name] = k3s.kubectl("-n", "tre-data", "get", "service", "tre-postgres", "-o", "jsonpath={.spec.clusterIP}")
        # As a cloud has it. Newer versions copy these labels to a pod when it gets its node.
        k3s.kubectl("label", "nodes", "--all", "topology.kubernetes.io/zone=zone-1", "topology.kubernetes.io/region=region-1")
        parts = [as_written, awkward_code, surroundings, nobody_reaches_a_run, every_way_to_delete, silence, exact_limits, second_start, another_generation, failures, a_process_that_stays_behind, killed_launcher, killed_collector]
        running = [pool.submit(part, k3s) for part in parts] + [pool.submit(not_allowed, k3s, what) for what in NOT_ALLOWED]
        errors = [error for error in (run.exception() for run in running) if error]
        if errors:
            raise ExceptionGroup(f"{len(errors)} parts failed", errors)
        nothing_was_said(k3s)

        # After an upgrade of the chart that changes the template, the form before it is refused.
        k3s.kubectl("-n", "tre-run", "patch", "podtemplate", "tre-run", "-p", json.dumps({"template": {"spec": {"activeDeadlineSeconds": SECONDS + 1}}}))
        after = job(template(k3s)["spec"])
        for before, now, kind in ((written, after, "jobs"), (as_pod(written), as_pod(after), "pods")):
            reason = f"ValidatingAdmissionPolicy 'tre-run-{kind}' with binding 'tre-run-{kind}' denied request: the spec of the pod is not that of the PodTemplate"
            k3s.until("the form before is refused", lambda deadline: denied(k3s, before, reason, deadline), seconds=30)  # noqa: B023
            k3s.kubectl("create", "--dry-run=server", "-f", "-", stdin=yaml.safe_dump(now))
        # Without the template, not even the pod as written.
        k3s.kubectl("-n", "tre-run", "delete", "podtemplate", "tre-run")
        for manifest in (after, as_pod(after)):
            k3s.until("nothing is admitted without the template", lambda deadline: denied(k3s, manifest, "no params found", deadline), seconds=30)  # noqa: B023
    return (f"OK: {image.partition('@')[0]} with Cilium {cilium}: only a run as written is admitted ({refused['jobs']} other Jobs, {refused['pods']} other pods and"
            f" {running[0].result()} changes refused by the policies), and {len(running)} parts of runs hold.")  # fmt: skip


def main():
    safe.catch_all()
    images = [m["spec"]["template"]["spec"]["containers"][0]["image"] for m in render(VALID_VALUES) if (m["kind"], m["metadata"]["name"]) in (("Deployment", "hub"), ("StatefulSet", "tre-postgres"))]
    [postgres] = [image for image in images if "postgres" in image]
    [hub] = [image for image in images if image != postgres]
    failed = 0
    with tempfile.NamedTemporaryFile() as archive, ThreadPoolExecutor(len(VERSIONS)) as pool:
        session = stand_in(hub, postgres, archive.name)
        runs = [pool.submit(verify, *versions, archive.name, session) for versions in VERSIONS]
        # Both are over then, and make no more passwords.
        errors = [run.exception() for run in runs]
        for versions, run, error in zip(VERSIONS, runs, errors):
            if error:
                failed = 1
                safe.write(f"FAIL: {' with Cilium '.join(versions)}", *safe.trace(error))
            else:
                safe.write(run.result())
    return failed


if __name__ == "__main__":
    raise SystemExit(main())
