#!/usr/bin/env python3
"""Integration check: the frame of the airlock in k3s with Cilium, and what runs in it.

Applies what the chart renders for the airlock and asks a real API server and a
real Cilium: no Job and no pod is admitted to `tre-run` but a run as it is written, and not
even that while the airlock drains and after it was turned off (verify_airlock_job.py has the
rest of that). No pod of the two namespaces connects to anything or is reached, but one in
`tre-run` to the TRE database while the airlock is on. The database of the records starts
and gets a backup, and only the backup and the controller reach it. The controller takes a
submission from the TRE database into the records, and reaches nothing else but the API of
Kubernetes. No run starts here, because a load is open. Then it drains the airlock and turns
it off, as Argo CD would, and asks the same again, and on again, with the records that stayed.
Last it deletes the default denies, and what was refused must work, or the refusals
above showed nothing.

Runs the oldest and the newest supported version side by side, each in one
container. Needs Docker and Helm. Contract: docs/tre-airlock.md, units 1 to 3, 4b and 4c.
"""
import base64
import contextlib
import json
import re
import secrets
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import live_check
import safe
import yaml
from docker_postgres import clean_up, docker
from test_tre_hub_files import tre_db
from tre_render import AIRLOCK, VALID_VALUES, render

# (k3s, the Cilium that runs in it). docs/tre-hub.md asks for Cilium 1.19 or later.
VERSIONS = (
    ("rancher/k3s:v1.30.14-k3s2@sha256:5f02ba89b28861574b1677d91943b57f55f5fe0b451d539f83e650c8925fd9a2", "1.19.12"),
    ("rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a", "1.20.6"),
)
BUSYBOX = "busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
NAMESPACES = ("tre-airlock", "tre-run")
# Without the parts of Cilium that enforce nothing here.
CILIUM = "operator.replicas=1,ipam.mode=kubernetes,envoy.enabled=false,hubble.enabled=false"


# How kubectl on the node says that it had no connection to the API server there, in its own words or in those of its HTTP client.
# A certificate that is not trusted, another address and every answer of a server are something else.
TRANSPORT = (r"(?:dial tcp 127\.0\.0\.1:6443: (?:connect: connection refused|i/o timeout)|net/http: TLS handshake timeout"
             r"|read tcp 127\.0\.0\.1:\d+->127\.0\.0\.1:6443: read: connection reset by peer)")
# Seconds between two tries of the first apply.
PAUSE = 2
NOT_CONNECTED = re.compile(
    rf"Unable to connect to the server: {TRANSPORT}"
    r"|The connection to the server 127\.0\.0\.1:6443 was refused - did you specify the right host or port\?"
    r'|error: error validating "STDIN": error validating data: failed to download openapi: Get "https://127\.0\.0\.1:6443/[^"\s]*": '
    rf"{TRANSPORT}; if you choose to ignore these errors, turn validation off with --validate=false"
    rf'|(?:error|unable to recognize "STDIN"): (?:Get|Patch) "https://127\.0\.0\.1:6443/[^"\s]*": {TRANSPORT}', re.ASCII)
# What may stand beside it: that an object was applied, a warning, and the line that the client library logs about each try.
NO_ERROR = re.compile(rf'[a-z0-9./-]+ serverside-applied|Warning: .*|E\d{{4}} [\d:.]+ +\d+ memcache\.go:\d+\] .*Get \\?"https://127\.0\.0\.1:6443/[^"\s]*": {TRANSPORT}"?', re.ASCII)


def had_no_connection(output):
    """Whether that is all that went wrong. Each object can have an error of its own, and a second apply would hide the others."""
    errors = [line for line in map(str.strip, output.splitlines()) if line and not NO_ERROR.fullmatch(line)]
    return bool(errors) and all(NOT_CONNECTED.fullmatch(line) for line in errors)


# What a command said is a class of its own, see safe.Raw, and can be a part of a manifest.
yaml.SafeDumper.add_multi_representer(str, yaml.representer.SafeRepresenter.represent_str)


def within(seconds):
    return time.monotonic() + seconds


def quota_of(manifests):
    [quota] = [m for m in manifests if m["kind"] == "ResourceQuota"]
    return quota["spec"]["hard"]


def pod(name, namespace):
    """A web server that Pod Security `restricted` admits, so that a refusal has another reason."""
    return {
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "automountServiceAccountToken": False, "terminationGracePeriodSeconds": 0, "restartPolicy": "Never",
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": "web", "image": BUSYBOX, "command": ["httpd", "-f", "-p", "8080", "-h", "/etc"],
                "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
            }],
        },
    }  # fmt: skip


def verb_of(args):
    """What a kubectl command does, and to which kind of object."""
    words = [word for before, word in zip(("", *args), args) if before not in ("-n", "-c", "-l", "--as") and not word.startswith("-")]
    return " ".join(word for word in words[:2] if re.fullmatch("[a-z,./-]{2,40}", word))


class Cluster:
    def __init__(self, name):
        self.name = name

    def run(self, *args, stdin=None, deadline=None):
        """(exit status, output) of a command on the node. As timeout(1), 124 if it does not end in time. After the deadline none begins."""
        left = (deadline or within(60)) - time.monotonic()
        if left <= 0:
            return 124, "the time for it was over before it began"
        try:
            result = safe.raw(subprocess.run(["docker", "exec", "-i", self.name, *args], input=stdin, text=True, check=False,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=left))  # fmt: skip
        except subprocess.TimeoutExpired as stalled:
            return 124, f"no answer within {stalled.timeout:.0f} seconds"
        return result.returncode, result.stdout

    def table(self, *args, deadline=None):
        """What `kubectl get` has of these, which are names, phases, counts and ages. Any other answer is an error, and only measured."""
        status, output = self.run("kubectl", "get", *args, deadline=deadline)
        return safe.Plain(f"\n{output}") if status == 0 and output.startswith(("NAMESPACE ", "NAME ")) else output

    def kubectl(self, *args, stdin=None, deadline=None):
        status, output = self.run("kubectl", *args, stdin=stdin, deadline=deadline)
        if status:
            # An argument can be SQL or a patch.
            raise safe.Failed(f"kubectl {verb_of(args)} ended with {status}", output)
        return output

    def apply(self, manifests):
        """As Argo CD does with ServerSideApply=true."""
        self.kubectl("apply", "--server-side", "--force-conflicts", "-f", "-", stdin=yaml.safe_dump_all(manifests))

    def first_apply(self, manifests, tries=5, seconds=240):
        """Wait until the API server answers, and apply. On a busy machine it can answer once and not a moment later.

        So this one apply is sent again when kubectl had no connection, and for no other reason. The same objects twice are the
        same as once. No other command of these scripts is sent again. All of it, with the pauses, ends at one deadline.
        """
        deadline = within(seconds)
        for number in range(1, tries + 1):
            self.until("the API server answers", lambda end: self.run("kubectl", "get", "--raw", "/readyz", deadline=end)[0] == 0, deadline=deadline)
            status, output = self.run("kubectl", "apply", "--server-side", "-f", "-", stdin=manifests, deadline=min(deadline, within(60)))
            if not status:
                return
            if number == tries or time.monotonic() + PAUSE >= deadline or not had_no_connection(output):
                raise safe.Failed(f"the first kubectl apply ended with {status}", output)
            safe.write(f"     the first apply had no connection to the API server, and is sent again: {number} of {tries} were sent")
            time.sleep(PAUSE)

    def until(self, what, condition, seconds=240, deadline=None):
        """`condition` gets the deadline, for the commands that it runs. One that fails is tried again."""
        began, failure, bounded = time.monotonic(), None, deadline is not None
        deadline = deadline if bounded else began + seconds
        while time.monotonic() < deadline:
            try:
                if condition(deadline):
                    return
                failure = None
            except AssertionError as error:
                failure = error
            time.sleep(min(1, max(0, deadline - time.monotonic())))
        # The table has names, phases and restarts only. With an explicit deadline (such as first_apply), no command runs after it.
        extra = () if bounded else (self.table("pods", "-A"),)
        raise safe.Failed(f"{what}: not within {deadline - began:.0f} seconds", failure, *extra)

    def address(self, name, namespace, deadline=None):
        return json.loads(self.kubectl("-n", namespace, "get", "pod", name, "-o", "json", deadline=deadline))["status"]["podIP"]

    def expect_quota(self, hard):
        """The API server compares with the status, which a controller fills in."""
        def holds(deadline):
            quota = json.loads(self.kubectl("-n", "tre-run", "get", "quota", "tre-run", "-o", "json", deadline=deadline))
            return quota["spec"]["hard"] == hard == quota.get("status", {}).get("hard")

        self.until(f"the quota {hard} is in force", holds, seconds=60)


@contextlib.contextmanager
def cluster(image, cilium, *server):
    """k3s with this Cilium in one container. `server` are more arguments for `k3s server`."""
    name =f"tre-frame-{uuid.uuid4().hex[:8]}"
    manifests = safe.raw(subprocess.run(
        ["helm", "template", "cilium", "cilium", "--repo", "https://helm.cilium.io", "--version", cilium, "-n", "kube-system",
         "--set", CILIUM], text=True, capture_output=True, check=True, timeout=120,
    )).stdout  # fmt: skip
    try:
        docker("run", "-d", "--name", name, "--privileged", "--tmpfs", "/run", "--tmpfs", "/var/run", image, "server",
               "--flannel-backend=none", "--disable-network-policy", "--disable=traefik,servicelb,metrics-server", *server,
               timeout=300)  # fmt: skip
        k3s = Cluster(name)
        # Cilium's pods mount these and pass on what they mount below.
        status, output = k3s.run("sh", "-ec", "mount --make-rshared /; mount -t bpf bpf /sys/fs/bpf; mount --make-rshared /sys/fs/bpf")
        if status:
            raise safe.Failed(f"the mounts for Cilium ended with {status}", output)
        k3s.first_apply(manifests)
        k3s.until("Cilium knows its policies",
                  lambda deadline: k3s.run("kubectl", "get", "crd", "ciliumnetworkpolicies.cilium.io", deadline=deadline)[0] == 0)  # fmt: skip
        k3s.kubectl("-n", "kube-system", "rollout", "status", "ds/cilium", "deploy/coredns", "--timeout=240s", deadline=within(250))
        yield k3s
    finally:
        clean_up(["rm", "-fv", name])


def expect_refused(k3s, manifest, reason):
    status, output = k3s.run("kubectl", "create", "-f", "-", stdin=yaml.safe_dump(manifest))
    if status == 0 or reason not in output:
        raise safe.Failed(f"{manifest['kind']} in {manifest['metadata']['namespace']}: expected {reason!r}, got {status}", output)


def as_written():
    """The Job of a run, and its pod created directly, from what the chart renders."""
    manifests = render(VALID_VALUES | {"airlock": AIRLOCK})
    [template] = [m["template"] for m in manifests if m["kind"] == "PodTemplate"]
    names = ("database", "generation", "reader", "reader-password", "writer", "writer-password", "entrypoint", "code")
    inner = {"labels": template["metadata"]["labels"] | {"tre-airlock/execution": "0" * 32}, "annotations": {f"tre-airlock/{name}": "x" for name in names}}
    metadata = {"name": "run-" + "0" * 32, "namespace": "tre-run"}
    limits = {"backoffLimit": 0, "completions": 1, "parallelism": 1, "activeDeadlineSeconds": template["spec"]["activeDeadlineSeconds"] + 900}
    return [
        {"apiVersion": "batch/v1", "kind": "Job", "metadata": metadata, "spec": limits | {"template": {"metadata": inner, "spec": template["spec"]}}},
        {"apiVersion": "v1", "kind": "Pod", "metadata": metadata | inner, "spec": template["spec"]},
    ]  # fmt: skip


def nothing_is_admitted(k3s, hard, policies=False):
    """With the admission policies, the quota refuses only what they let through. While the airlock is on that is a run as it is written."""
    k3s.expect_quota(hard)
    metadata = {"name": "refused", "namespace": "tre-run"}
    direct = pod("refused", "tre-run")
    # The quota has totals, so a pod without these would be refused for that.
    small = {"cpu": "1m", "memory": "1Mi", "ephemeral-storage": "1Mi"}
    direct["spec"]["containers"][0]["resources"] = {"requests": small, "limits": small}
    others = [{"apiVersion": "batch/v1", "kind": "Job", "metadata": metadata, "spec": {"template": {"spec": direct["spec"]}}}, direct]
    for manifest, kind, counted in zip(others, ("jobs", "pods"), ("count/jobs.batch", "pods")):
        by_policy = f"ValidatingAdmissionPolicy 'tre-run-{kind}' with binding 'tre-run-{kind}' denied request: "
        if policies:
            def in_force(deadline):
                status, output = k3s.run("kubectl", "create", "--dry-run=server", "-f", "-", stdin=yaml.safe_dump(manifest), deadline=deadline)  # noqa: B023
                return status != 0 and by_policy in output  # noqa: B023

            k3s.until(f"the policy for {kind} is in force", in_force, seconds=60)
        expect_refused(k3s, manifest, by_policy if policies else f"exceeded quota: tre-run, requested: {counted}=1")
    if policies:
        job, direct = as_written()
        if hard["pods"] == "0":
            expect_refused(k3s, job, "exceeded quota: tre-run, requested: count/jobs.batch=1")
            there = "serviceaccount/tre-run\n" in k3s.kubectl("-n", "tre-run", "get", "serviceaccounts", "-o", "name")
            expect_refused(k3s, direct, "exceeded quota: tre-run, requested: pods=1" if there else 'serviceaccount "tre-run" not found')
        else:
            k3s.kubectl("create", "--dry-run=server", "-f", "-", stdin=yaml.safe_dump_all([job, direct]))
    expect_refused(k3s, {"apiVersion": "v1", "kind": "Secret", "metadata": metadata}, "exceeded quota: tre-run, requested: secrets=1")
    claim = {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Mi"}}}
    expect_refused(k3s, {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": metadata, "spec": claim},
                   "exceeded quota: tre-run, requested: persistentvolumeclaims=1")  # fmt: skip
    for namespace in NAMESPACES:
        plain = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "refused", "namespace": namespace},
                 "spec": {"containers": [{"name": "x", "image": BUSYBOX}]}}  # fmt: skip
        expect_refused(k3s, plain, 'violates PodSecurity "restricted:latest"')


# How the program of a probe ends when nothing lets it through: (status, a part of what it says, the least seconds).
# The packets are dropped, so each waits. busybox's nc says nothing, and one that is refused ends at once.
CLOSED = {"wget": [(1, "timed out", 2)], "nslookup": [(143, "", 4), (1, "timed out", 2)], "nc": [(1, "", 2)], "bash": [(124, "", 3)]}
PROBE = """
began=$(cut -d. -f1 /proc/uptime); found=$("$@" 2>&1 </dev/null); status=$?
echo "probe $status $(( $(cut -d. -f1 /proc/uptime) - began ))"; echo "$found" | tail -n 3
"""


def how_it_went(what, output, program):
    """Whether the program of a probe connected.

    Every way to end that is not in CLOSED is an error of this test: a program that is not there, one
    that did not wait, or a target that refuses. None of these says that a policy is in force.
    """
    output = safe.Raw(output)
    said = re.search(r"^probe (\d+) (\d+)$", output, re.M)
    if not said:
        raise safe.Failed(f"{what}: the pod did not say how it went", output)
    status, seconds, more = int(said[1]), int(said[2]), safe.Raw(output[said.end():])
    if status and not any(status == expected and text in more and seconds >= least for expected, text, least in CLOSED[program]):
        raise safe.Failed(f"{what}: the probe ended with {status} after {seconds} s, which says nothing about a policy", more)
    return status == 0


def probe(k3s, namespace, name, *command, deadline=None):
    """Whether this connects, from a pod. `command` can begin with timeout(1)."""
    program = command[2] if command[0] == "timeout" else command[0]
    # Bash for the image of Postgres, which has no nc.
    output = k3s.kubectl("-n", namespace, "exec", name, "--", "bash" if program == "bash" else "sh", "-c", PROBE, "sh", *command, deadline=deadline)
    return how_it_went(f"{program} from {namespace}/{name}", output, program)


def connections(k3s, deadline=None):
    """{what: whether it works} for each way into and out of the probes, and for the same from outside of them."""
    everywhere = {"outside": "outside"} | dict.fromkeys(NAMESPACES, "probe")
    addresses = {namespace: k3s.address(name, namespace, deadline) for namespace, name in everywhere.items()}
    api = k3s.kubectl("get", "service", "kubernetes", "-o", "jsonpath={.spec.clusterIP}", deadline=deadline)
    tries = {
        (source, target): ["wget", "-q", "-T", "3", "-O", "/dev/null", f"http://{address}:8080/hostname"]
        for source in everywhere for target, address in addresses.items() if source != target
    }  # fmt: skip
    for source in everywhere:
        tries[source, "a name"] = ["timeout", "5", "nslookup", "kubernetes.default.svc.cluster.local"]
        tries[source, "the API server"] = ["nc", "-w", "3", api, "443"]

    def works(attempt):
        (source, _), command = attempt
        return probe(k3s, source, everywhere[source], *command, deadline=deadline)

    with ThreadPoolExecutor(4) as pool:
        found = dict(zip(tries, pool.map(works, tries.items())))
    # Cilium lets the node reach its own pods, so this shows that each probe listens.
    for namespace, address in addresses.items():
        found["the node", namespace] = k3s.run("wget", "-q", "-T", "3", "-O", "/dev/null", f"http://{address}:8080/hostname",
                                               deadline=deadline)[0] == 0  # fmt: skip
    return found


def expect_sealed(k3s):
    found = connections(k3s)
    controls = {("the node", namespace) for namespace in ("outside", *NAMESPACES)} | {("outside", "a name"), ("outside", "the API server")}
    working = {attempt for attempt, works in found.items() if works}
    if working != controls:
        raise safe.Failed(f"open: {sorted(working - controls)}; controls that failed: {sorted(controls - working)}")


def made_by_others(postgres_image):
    """What a cluster has besides the chart: a storage class, the Secrets of the operator, and those of cert-manager."""
    certificate = docker(
        "run", "--rm", "--entrypoint", "bash", postgres_image, "-ec",
        "cd /tmp; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=postgres"
        " -keyout tls.key -out tls.crt 2>/dev/null; cat tls.key tls.crt",
    )  # fmt: skip
    key, end, certificate = certificate.partition("-----END PRIVATE KEY-----\n")

    def secret(namespace, name, data):
        return {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": namespace}, "stringData": data}

    shared = {"postgres-airlock-password": secrets.token_hex(32)}
    certificate = {"tls.key": key + end, "tls.crt": certificate}

    return [
        {"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": VALID_VALUES["storageClassName"]},
         "provisioner": "rancher.io/local-path", "volumeBindingMode": "WaitForFirstConsumer"},
        secret("tre-airlock", "tre-airlock-secrets", shared | {name: secrets.token_hex(32) for name in ("controller-password", "web-password", "backup-password", "airlock-api-token")}),
        secret("tre-airlock", "airlock-postgres-tls", certificate),
        secret("tre-data", "tre-data-secrets", shared | {f"postgres-{role}-password": secrets.token_hex(32) for role in ("superuser", "owner", "broker")}),
        secret("tre-data", "tre-postgres-tls", certificate),
    ]  # fmt: skip


# An HTTP Authorization header (Bearer, token, Basic) — plain or JSON-escaped — or a raw JWT Bearer token.
AUTHORIZATION = re.compile(
    r'(?:^|[\s{"\',]|\\[nrt"\'])authorization(?:\\?["\'])?\s*[:=]\s*(?:\\?["\'])?(?:bearer|token|basic)\s+\S+|\bbearer\s+eyj[a-z0-9_-]+\.[a-z0-9_-]+',
    re.IGNORECASE | re.ASCII,
)


def decoded_json_strings(text):
    """If `text` is JSON (such as `kubectl get events -o json`), return all decoded string values joined by newlines."""
    stripped = text.lstrip()
    if not stripped or stripped[0] not in "{[":
        return ""
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return ""
    found, stack = [], [parsed]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict):
            stack.extend(item.values())
            stack.extend(key for key in item if isinstance(key, str))
        elif isinstance(item, list):
            stack.extend(item)
    return "\n".join(found)


def has_authorization(text):
    if AUTHORIZATION.search(text):
        return True
    decoded = decoded_json_strings(text)
    return bool(decoded and AUTHORIZATION.search(decoded))


def logins_of(manifests):
    """What is secret in the Secrets among these: one distinct source credential per Secret entry (excluding tls.crt)."""
    given = [item for m in manifests if m["kind"] == "Secret" for item in m["stringData"].items()]
    return {value for name, value in given if name != "tls.crt"}


def secret_forms(secret):
    """Searchable forms of one credential: raw, base64 of the full value, and for a PEM key its twice-base64 form and first body line (raw and base64)."""
    encoded = base64.b64encode(secret.encode()).decode()
    forms = [secret, encoded]
    if secret.startswith("-----BEGIN "):
        forms.append(base64.b64encode(encoded.encode()).decode())
        lines = secret.splitlines()
        if len(lines) > 1 and lines[1]:
            forms.append(lines[1])
            forms.append(base64.b64encode(lines[1].encode()).decode())
    return tuple(forms)


def start(k3s, manifests):
    k3s.apply(manifests)
    for m in manifests:
        if m["kind"] in ("StatefulSet", "Deployment"):
            k3s.kubectl("-n", m["metadata"]["namespace"], "rollout", "status", f"{m['kind'].lower()}/{m['metadata']['name']}", "--timeout=300s",
                        deadline=within(310))  # fmt: skip


def psql(k3s, database, sql):
    """As the superuser of one of the two servers, in its pod."""
    namespace, name = {"tre": ("tre-data", "tre-postgres-0"), "airlock": ("tre-airlock", "airlock-postgres-0")}[database]
    return k3s.kubectl("-n", namespace, "exec", name, "-c", "postgres", "--", "psql", "-h", "/var/run/postgresql", "-U", "postgres",
                       "-d", database, "-v", "ON_ERROR_STOP=1", "-XqAtc", sql).split()  # fmt: skip


def a_submission_arrives(k3s, code):
    """As a session of an allowed user writes it. The controller finds both servers by name."""
    person = VALID_VALUES["allowedUsers"][0]
    psql(k3s, "tre", "INSERT INTO airlock.submission (session_role, entrypoint, purpose, code)"
         f" VALUES ('{tre_db.role_prefix(person)}_0123abcd', 'psql', 'Counts by year for a test', '{code}')")  # fmt: skip
    k3s.until("the submission is on record", lambda deadline: psql(
        k3s, "airlock", f"SELECT state || ' ' || requester FROM airlock.export JOIN airlock.export_state USING (id, requester) WHERE code = '{code}'"
    ) == ["submitted", person], seconds=60)  # fmt: skip
    k3s.until("and gone from the TRE database", lambda deadline: psql(k3s, "tre", "SELECT count(*) FROM airlock.submission") == ["0"], seconds=30)


def records_work(k3s):
    """A backup that an operator starts is kept, and nobody else but the controller gets in, who gets nowhere else.

    Returns the hash of that backup.
    """
    job = f"by-hand-{uuid.uuid4().hex[:6]}"
    k3s.kubectl("-n", "tre-airlock", "create", "job", job, "--from=cronjob/airlock-backup")
    selected = ["-n", "tre-airlock", "get", "jobs,pods", "-l", "app=airlock-backup", "-o", "name"]

    def ended(deadline):
        status = json.loads(k3s.kubectl("-n", "tre-airlock", "get", "job", job, "-o", "json", deadline=deadline)).get("status", {})
        ends.update({condition["type"] for condition in status.get("conditions", []) if condition["status"] == "True"} & {"Complete", "Failed"})
        return ends

    ends = set()
    k3s.until("the backup ends", ended, seconds=180)
    log = k3s.kubectl("-n", "tre-airlock", "logs", f"job/{job}")
    recorded = re.search(r"^airlock-\w+-([0-9a-f]{64})\.dump is on record", log, re.M)
    if ends != {"Complete"} or not recorded:
        raise safe.Failed(f"the backup ended as {ends}", log)
    listed = k3s.kubectl(*selected)
    if f"job.batch/{job}\n" not in listed or f"pod/{job}-" not in listed:
        raise safe.Failed("a backup that an operator started is missing in the lists of the restore", safe.Plain(listed))

    # The probe of the namespace, the pod outside, and one with the labels of each client of the records.
    clients = {"as-backup": "airlock-backup", "as-controller": "airlock-controller"}
    for name, label in clients.items():
        client = pod(name, "tre-airlock")
        client["metadata"]["labels"] = {"app": label}
        k3s.apply([client])
    for name in clients:
        k3s.kubectl("-n", "tre-airlock", "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=120s", deadline=within(130))
    server, inside = k3s.address("airlock-postgres-0", "tre-airlock"), k3s.address("probe", "tre-airlock")
    data, outside, controller = k3s.address("tre-postgres-0", "tre-data"), k3s.address("outside", "outside"), k3s.address("as-controller", "tre-airlock")

    def service(namespace, name):
        return k3s.kubectl("-n", namespace, "get", "service", name, "-o", "jsonpath={.spec.clusterIP}")

    api, address, data_address = service("default", "kubernetes"), service("tre-airlock", "airlock-postgres"), service("tre-data", "tre-postgres")
    open_ = {("tre-airlock", "as-backup", server, "5432"), ("tre-airlock", "as-backup", address, "5432"),
             ("tre-airlock", "as-controller", server, "5432"), ("tre-airlock", "as-controller", address, "5432"),
             ("tre-airlock", "as-controller", data, "5432"), ("tre-airlock", "as-controller", data_address, "5432"),
             ("tre-airlock", "as-controller", api, "443"),
             ("tre-airlock", "airlock-postgres-0", "127.0.0.1", "5432")}  # fmt: skip
    closed = {
        ("tre-airlock", "probe", server, "5432"), ("outside", "outside", server, "5432"), ("outside", "outside", address, "5432"),
        ("tre-airlock", "probe", data, "5432"), ("outside", "outside", data, "5432"), ("tre-airlock", "as-backup", data, "5432"),
        ("tre-airlock", "as-backup", inside, "8080"), ("tre-airlock", "as-backup", api, "443"),
        ("tre-airlock", "as-controller", inside, "8080"), ("tre-airlock", "as-controller", outside, "8080"),
        ("tre-airlock", "probe", controller, "8080"), ("outside", "outside", controller, "8080"),
        ("tre-airlock", "airlock-postgres-0", inside, "8080"), ("tre-airlock", "airlock-postgres-0", api, "443"),
        ("tre-data", "tre-postgres-0", controller, "8080"),
    }  # fmt: skip

    def connects(attempt):
        namespace, name, target, port = attempt
        return probe(k3s, namespace, name, *(("timeout", "4", "bash", "-c", f"exec 3<>/dev/tcp/{target}/{port}") if "postgres" in name else ("nc", "-w", "3", target, port)))

    attempts = sorted(open_ | closed)
    with ThreadPoolExecutor(4) as pool:
        found = {attempt for attempt, works in zip(attempts, pool.map(connects, attempts)) if works}
    if found != open_:
        raise safe.Failed(f"the ways of the airlock: open {sorted(found - open_)}, closed {sorted(open_ - found)}")
    k3s.kubectl("-n", "tre-airlock", "delete", "pod", *clients)
    return recorded[1]


def claims(k3s):
    listed = json.loads(k3s.kubectl("-n", "tre-airlock", "get", "pvc", "-o", "json"))["items"]
    return {claim["metadata"]["name"]: (claim["metadata"]["uid"], claim["spec"].get("volumeName")) for claim in listed}


def reaches_the_tre_database(k3s):
    """Whether the probe of tre-run does, at the address of the pod and at that of the Service."""
    addresses = [k3s.address("tre-postgres-0", "tre-data"), k3s.kubectl("-n", "tre-data", "get", "service", "tre-postgres", "-o", "jsonpath={.spec.clusterIP}")]
    found = [probe(k3s, "tre-run", "probe", "nc", "-w", "3", address, "5432") for address in addresses]
    if len(set(found)) != 1:
        raise safe.Failed("the probe of tre-run reaches the TRE database at one of its addresses only", found)
    return found[0]


def turn_off(k3s, manifests, others):
    """Argo CD deletes what is no longer rendered, unless it says Prune=false, and applies the others."""
    for m in reversed(manifests):
        options = m["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-options", "").split(",")
        if "Prune=false" not in options:
            k3s.kubectl("delete", m["kind"], m["metadata"]["name"], "-n", m["metadata"].get("namespace", "default"), "--timeout=150s",
                        deadline=within(160))  # fmt: skip
    k3s.until("the pods of the airlock are gone", lambda deadline: "airlock-" not in k3s.kubectl(
        "-n", "tre-airlock", "get", "pods", "-o", "name", deadline=deadline), seconds=150)  # fmt: skip
    start(k3s, others)
    if psql(k3s, "tre", "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'tre_airlock'") != ["f"]:
        raise safe.Failed("the login of the controller is still there")


def label_is_dated(k3s):
    """What live test 20 rests on: from when on a namespace has its label, by what the API server writes down."""
    def since():
        return live_check.label_since(json.loads(k3s.kubectl("get", "namespace", "dated", "-o", "json", "--show-managed-fields")), live_check.ENFORCE)

    def set_by(who, *change):
        # The times have whole seconds.
        time.sleep(1.1)
        k3s.kubectl("label", "namespace", "dated", "--overwrite", f"--field-manager={who}", *change)
        return since()

    label = live_check.ENFORCE
    k3s.kubectl("create", "namespace", "dated")
    none, first = since(), set_by("one", f"{label}=restricted")
    same, other, weaker = set_by("two", f"{label}=restricted", "a=b"), set_by("three", "c=d"), set_by("two", f"{label}=baseline")
    again, gone = set_by("one", f"{label}=restricted"), set_by("one", f"{label}-")
    k3s.kubectl("delete", "namespace", "dated", "--wait=false")
    if not (none is None and first == same == other and first < weaker < again and gone is None):
        raise safe.Failed("the time of a label is not that of its last change", *(str(each) for each in (none, first, same, other, weaker, again, gone)))


def verify(image, cilium):
    def place(m):
        return m["kind"], m["metadata"].get("namespace"), m["metadata"]["name"]

    def wave(m):
        return int(m["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0))

    # There is no cert-manager here.
    on, draining, off = ([m for m in sorted(render(VALID_VALUES | {"airlock": airlock}), key=wave) if m["kind"] not in ("Issuer", "Certificate")]
                         for airlock in (AIRLOCK, AIRLOCK | {"drain": True}, {"enabled": False}))  # fmt: skip
    before, room, no_room = {place(m) for m in off}, quota_of(on), quota_of(draining)
    added = [m for m in on if place(m) not in before]
    frame = [m for m in added if m["kind"] in ("Namespace", "ResourceQuota") or m["metadata"]["name"] == "default-deny"]
    records = [m for m in added if m not in frame]
    closed = [m for m in draining if place(m) in {place(m) for m in frame}]
    # The TRE database, which gets another peer and another bootstrap.
    data, data_off = ([m for m in manifests if "tre-data" in place(m)] for manifests in (on, off))
    [postgres_image] = {m["spec"]["template"]["spec"]["containers"][0]["image"] for m in records if m["kind"] == "StatefulSet"}
    with cluster(image, cilium) as k3s:
        k3s.apply([*(m for m in data if m["kind"] == "Namespace"), *closed])
        nothing_is_admitted(k3s, no_room)

        # The probes. The one in tre-run needs a quota of the test's own, which the chart's then replaces.
        label_is_dated(k3s)
        k3s.kubectl("create", "namespace", "outside")
        k3s.kubectl("-n", "tre-run", "patch", "quota", "tre-run", "--type=merge", "-p", json.dumps({"spec": {"hard": dict.fromkeys(no_room) | {"pods": "1"}}}))
        k3s.expect_quota({"pods": "1"})
        k3s.apply([pod("outside", "outside"), *(pod("probe", namespace) for namespace in NAMESPACES)])
        for namespace, name in (("outside", "outside"), *((namespace, "probe") for namespace in NAMESPACES)):
            k3s.kubectl("-n", namespace, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=120s", deadline=within(130))
        k3s.apply(closed)
        nothing_is_admitted(k3s, no_room)
        expect_sealed(k3s)

        k3s.apply(made_by_others(postgres_image))
        start(k3s, [*data, *frame, *records])
        a_submission_arrives(k3s, "SELECT 1")
        backup = records_work(k3s)
        expect_sealed(k3s)
        nothing_is_admitted(k3s, room, policies=True)
        if not reaches_the_tre_database(k3s):
            raise safe.Failed("a pod of tre-run does not reach the TRE database")
        volumes = claims(k3s)
        if set(volumes) != {"airlock-postgres-data", "airlock-backup"}:
            raise safe.Failed("not the two claims", volumes)

        # The two steps of the guide. The quota of the first one stays.
        start(k3s, [m for m in draining if place(m) not in before])
        nothing_is_admitted(k3s, no_room, policies=True)
        turn_off(k3s, [*frame, *records], data_off)
        nothing_is_admitted(k3s, no_room, policies=True)
        expect_sealed(k3s)
        if reaches_the_tre_database(k3s):
            raise safe.Failed("a pod of tre-run reaches the TRE database with the airlock off")
        start(k3s, [*data, *frame, *records])
        kept = psql(k3s, "airlock", "SELECT encode(sha256, 'hex') FROM airlock.backup")
        if backup not in kept:
            raise safe.Failed("the note of the backup is gone", backup, kept)
        a_submission_arrives(k3s, "SELECT 2")
        if claims(k3s) != volumes:
            raise safe.Failed("the volumes did not stay", volumes, claims(k3s))

        for namespace in NAMESPACES:
            k3s.kubectl("-n", namespace, "delete", "ciliumnetworkpolicy", "default-deny")
        # It is for every pod of the namespace, so it denies the rest by itself.
        k3s.kubectl("-n", "tre-run", "delete", "ciliumnetworkpolicy", "run")
        k3s.until("all connections work without the default denies", lambda deadline: all(connections(k3s, deadline).values()), seconds=60)
    return f"OK: the frame of the airlock holds, a submission arrives and the records stay in {image.partition('@')[0]} with Cilium {cilium}, on, off and on again."


def main():
    safe.catch_all()
    with ThreadPoolExecutor(len(VERSIONS)) as pool:
        runs = [pool.submit(verify, *versions) for versions in VERSIONS]
    failed = 0
    for versions, run in zip(VERSIONS, runs):
        if error := run.exception():
            failed = 1
            safe.write(f"FAIL: {' with Cilium '.join(versions)}", *safe.trace(error))
        else:
            safe.write(run.result())
    return failed


if __name__ == "__main__":
    raise SystemExit(main())
