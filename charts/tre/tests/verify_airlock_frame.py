#!/usr/bin/env python3
"""Integration check: the frame of the airlock in k3s with Cilium, and what runs in it.

Applies what the chart renders for the airlock and asks a real API server and a
real Cilium: no Job and no pod is admitted to `tre-run`, and no pod of the two
namespaces connects to anything or is reached. The database of the records starts
and gets a backup, and only the backup reaches it. Then it turns the airlock off, as
Argo CD would, and asks the same again, and on again, with the records that stayed.
Last it deletes the default denies, and what was refused must work, or the refusals
above showed nothing.

Runs the oldest and the newest supported version side by side, each in one
container. Needs Docker and Helm. Contract: docs/tre-airlock.md, units 1 and 2.
"""
import contextlib
import json
import re
import secrets
import subprocess
import sys
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor

import yaml
from docker_postgres import docker
from tre_render import VALID_VALUES, render

# (k3s, the Cilium that runs in it). docs/tre-hub.md asks for Cilium 1.19 or later.
VERSIONS = (
    ("rancher/k3s:v1.30.14-k3s2@sha256:5f02ba89b28861574b1677d91943b57f55f5fe0b451d539f83e650c8925fd9a2", "1.19.12"),
    ("rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a", "1.20.6"),
)
BUSYBOX = "busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
NAMESPACES = ("tre-airlock", "tre-run")
# Without the parts of Cilium that enforce nothing here.
CILIUM = "operator.replicas=1,ipam.mode=kubernetes,envoy.enabled=false,hubble.enabled=false"

# What the quota of tre-run must hold.
NOTHING = {"pods": "0", "count/jobs.batch": "0", "secrets": "0", "persistentvolumeclaims": "0"}


def within(seconds):
    return time.monotonic() + seconds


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


class Cluster:
    def __init__(self, name):
        self.name = name

    def run(self, *args, stdin=None, deadline=None):
        """(exit status, output) of a command on the node. As timeout(1), 124 if it does not end in time."""
        deadline = deadline or within(60)
        try:
            result = subprocess.run(["docker", "exec", "-i", self.name, *args], input=stdin, text=True, check=False,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=max(0, deadline - time.monotonic()))  # fmt: skip
        except subprocess.TimeoutExpired as stalled:
            return 124, f"no answer within {stalled.timeout:.0f} seconds"
        return result.returncode, result.stdout

    def kubectl(self, *args, stdin=None, deadline=None):
        status, output = self.run("kubectl", *args, stdin=stdin, deadline=deadline)
        if status:
            raise AssertionError(f"kubectl {' '.join(args)}: {output}")
        return output

    def apply(self, manifests):
        """As Argo CD does with ServerSideApply=true."""
        self.kubectl("apply", "--server-side", "--force-conflicts", "-f", "-", stdin=yaml.safe_dump_all(manifests))

    def until(self, what, condition, seconds=240):
        """`condition` gets the deadline, for the commands that it runs. One that fails is tried again."""
        deadline, failure = within(seconds), ""
        while time.monotonic() < deadline:
            try:
                if condition(deadline):
                    return
                failure = ""
            except AssertionError as error:
                failure = f"{error}\n"
            time.sleep(1)
        raise AssertionError(f"{what}: not within {seconds} seconds\n{failure}{self.run('kubectl', 'get', 'pods', '-A')[1]}")

    def address(self, name, namespace, deadline=None):
        return json.loads(self.kubectl("-n", namespace, "get", "pod", name, "-o", "json", deadline=deadline))["status"]["podIP"]

    def expect_quota(self, hard):
        """The API server compares with the status, which a controller fills in."""
        def holds(deadline):
            quota = json.loads(self.kubectl("-n", "tre-run", "get", "quota", "tre-run", "-o", "json", deadline=deadline))
            return quota["spec"]["hard"] == hard == quota.get("status", {}).get("hard")

        self.until(f"the quota {hard} is in force", holds, seconds=60)


@contextlib.contextmanager
def cluster(image, cilium):
    name = f"tre-frame-{uuid.uuid4().hex[:8]}"
    manifests = subprocess.run(
        ["helm", "template", "cilium", "cilium", "--repo", "https://helm.cilium.io", "--version", cilium, "-n", "kube-system",
         "--set", CILIUM], text=True, capture_output=True, check=True, timeout=120,
    ).stdout  # fmt: skip
    try:
        docker("run", "-d", "--name", name, "--privileged", "--tmpfs", "/run", "--tmpfs", "/var/run", image, "server",
               "--flannel-backend=none", "--disable-network-policy", "--disable=traefik,servicelb,metrics-server",
               timeout=300)  # fmt: skip
        k3s = Cluster(name)
        # Cilium's pods mount these and pass on what they mount below.
        k3s.run("sh", "-ec", "mount --make-rshared /; mount -t bpf bpf /sys/fs/bpf; mount --make-rshared /sys/fs/bpf")
        k3s.until("the API server answers", lambda deadline: k3s.run("kubectl", "get", "--raw", "/readyz", deadline=deadline)[0] == 0)
        k3s.kubectl("apply", "--server-side", "-f", "-", stdin=manifests)
        k3s.until("Cilium knows its policies",
                  lambda deadline: k3s.run("kubectl", "get", "crd", "ciliumnetworkpolicies.cilium.io", deadline=deadline)[0] == 0)  # fmt: skip
        k3s.kubectl("-n", "kube-system", "rollout", "status", "ds/cilium", "deploy/coredns", "--timeout=240s", deadline=within(250))
        yield k3s
    finally:
        # Python keeps an earlier failure as the context of this one, and main() prints both.
        removal = subprocess.run(["docker", "rm", "-fv", name], text=True, capture_output=True, check=False, timeout=60)
        if removal.returncode:
            raise AssertionError(f"docker did not remove the container {name}: {removal.stderr}")


def expect_refused(k3s, manifest, reason):
    status, output = k3s.run("kubectl", "create", "-f", "-", stdin=yaml.safe_dump(manifest))
    if status == 0 or reason not in output:
        raise AssertionError(f"{manifest['kind']} in {manifest['metadata']['namespace']}: expected {reason!r}, got {output}")


def nothing_is_admitted(k3s):
    k3s.expect_quota(NOTHING)
    metadata = {"name": "refused", "namespace": "tre-run"}
    template = {"spec": pod("x", "tre-run")["spec"]}
    expect_refused(k3s, pod("refused", "tre-run"), "exceeded quota: tre-run, requested: pods=1")
    expect_refused(k3s, {"apiVersion": "batch/v1", "kind": "Job", "metadata": metadata, "spec": {"template": template}},
                   "exceeded quota: tre-run, requested: count/jobs.batch=1")  # fmt: skip
    expect_refused(k3s, {"apiVersion": "v1", "kind": "Secret", "metadata": metadata}, "exceeded quota: tre-run, requested: secrets=1")
    claim = {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Mi"}}}
    expect_refused(k3s, {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": metadata, "spec": claim},
                   "exceeded quota: tre-run, requested: persistentvolumeclaims=1")  # fmt: skip
    for namespace in NAMESPACES:
        plain = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "refused", "namespace": namespace},
                 "spec": {"containers": [{"name": "x", "image": BUSYBOX}]}}  # fmt: skip
        expect_refused(k3s, plain, 'violates PodSecurity "restricted:latest"')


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
        tries[source, "the API server"] = ["timeout", "3", "nc", "-w", "3", api, "443"]

    def works(attempt):
        (source, _), command = attempt
        # The shell in the pod says how it went. An exec that fails says nothing about the network,
        # and kubectl can write warnings beside the answer.
        output = k3s.kubectl("-n", source, "exec", everywhere[source], "--", "sh", "-c",
                             'if "$@" >/dev/null 2>&1; then echo probe-connected; else echo probe-refused; fi', "sh", *command,
                             deadline=deadline)  # fmt: skip
        connected, refused = "probe-connected" in output, "probe-refused" in output
        if connected == refused:
            raise AssertionError(f"{attempt}: the pod did not say whether it connected: {output!r}")
        return connected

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
        raise AssertionError(f"open: {sorted(working - controls)}; controls that failed: {sorted(controls - working)}")


def made_by_others(postgres_image):
    """What a cluster has besides the chart: a storage class, the Secret of the operator, and that of cert-manager."""
    certificate = docker(
        "run", "--rm", "--entrypoint", "bash", postgres_image, "-ec",
        "cd /tmp; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=airlock-postgres"
        " -keyout tls.key -out tls.crt 2>/dev/null; cat tls.key tls.crt",
    )  # fmt: skip
    key, end, certificate = certificate.partition("-----END PRIVATE KEY-----\n")

    def secret(name, data):
        return {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": "tre-airlock"}, "stringData": data}

    return [
        {"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": VALID_VALUES["storageClassName"]},
         "provisioner": "rancher.io/local-path", "volumeBindingMode": "WaitForFirstConsumer"},
        secret("tre-airlock-secrets", {f"{role}-password": secrets.token_hex(32) for role in ("controller", "web", "backup")}),
        secret("airlock-postgres-tls", {"tls.key": key + end, "tls.crt": certificate}),
    ]  # fmt: skip


def start_records(k3s, records):
    k3s.apply(records)
    k3s.kubectl("-n", "tre-airlock", "rollout", "status", "statefulset/airlock-postgres", "--timeout=300s", deadline=within(310))


def records_work(k3s, records):
    """The database starts as the chart has it, a backup that an operator starts is kept, and nobody else gets in.

    Returns the hash of that backup.
    """
    start_records(k3s, records)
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
        raise AssertionError(f"the backup ended as {ends}: {log}")
    listed = k3s.kubectl(*selected)
    if f"job.batch/{job}\n" not in listed or f"pod/{job}-" not in listed:
        raise AssertionError(f"a backup that an operator started is missing in the lists of the restore: {listed}")

    # The probe of the namespace, the pod outside, and one with the labels of the backup.
    backup = pod("as-backup", "tre-airlock")
    backup["metadata"]["labels"] = {"app": "airlock-backup"}
    k3s.apply([backup])
    k3s.kubectl("-n", "tre-airlock", "wait", "--for=condition=Ready", "pod/as-backup", "--timeout=120s", deadline=within(130))
    server, probe = k3s.address("airlock-postgres-0", "tre-airlock"), k3s.address("probe", "tre-airlock")
    api = k3s.kubectl("get", "service", "kubernetes", "-o", "jsonpath={.spec.clusterIP}")
    [service] = [m for m in records if m["kind"] == "Service"]
    address = k3s.kubectl("-n", "tre-airlock", "get", "service", service["metadata"]["name"], "-o", "jsonpath={.spec.clusterIP}")
    open_ = {("tre-airlock", "as-backup", server, "5432"), ("tre-airlock", "as-backup", address, "5432"),
             ("tre-airlock", "airlock-postgres-0", "127.0.0.1", "5432")}  # fmt: skip
    closed = {
        ("tre-airlock", "probe", server, "5432"), ("outside", "outside", server, "5432"), ("outside", "outside", address, "5432"),
        ("tre-airlock", "as-backup", probe, "8080"), ("tre-airlock", "as-backup", api, "443"),
        ("tre-airlock", "airlock-postgres-0", probe, "8080"), ("tre-airlock", "airlock-postgres-0", api, "443"),
    }  # fmt: skip
    found = set()
    for namespace, name, target, port in open_ | closed:
        # Bash for the image of Postgres, which has no nc.
        command = f"exec 3<>/dev/tcp/{target}/{port}" if name == "airlock-postgres-0" else f"nc -w 3 {target} {port} </dev/null"
        shell = "bash" if name == "airlock-postgres-0" else "sh"
        output = k3s.kubectl("-n", namespace, "exec", name, "--", shell, "-c",
                             f"if timeout 4 {shell} -c '{command}' >/dev/null 2>&1; then echo probe-connected; else echo probe-refused; fi")  # fmt: skip
        if "probe-connected" in output:
            found.add((namespace, name, target, port))
        elif "probe-refused" not in output:
            raise AssertionError(f"{name} did not say whether it connected: {output!r}")
    if found != open_:
        raise AssertionError(f"the way to the records: open {sorted(found - open_)}, closed {sorted(open_ - found)}")
    k3s.kubectl("-n", "tre-airlock", "delete", "pod", "as-backup")
    return recorded[1]


def claims(k3s):
    listed = json.loads(k3s.kubectl("-n", "tre-airlock", "get", "pvc", "-o", "json"))["items"]
    return {claim["metadata"]["name"]: (claim["metadata"]["uid"], claim["spec"].get("volumeName")) for claim in listed}


def turn_off(k3s, manifests):
    """Argo CD deletes what is no longer rendered, unless it says Prune=false."""
    for m in reversed(manifests):
        options = m["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-options", "").split(",")
        if "Prune=false" not in options:
            k3s.kubectl("delete", m["kind"], m["metadata"]["name"], "-n", m["metadata"].get("namespace", "default"), "--timeout=150s",
                        deadline=within(160))  # fmt: skip
    k3s.until("the pods of the airlock are gone", lambda deadline: "airlock-" not in k3s.kubectl(
        "-n", "tre-airlock", "get", "pods", "-o", "name", deadline=deadline), seconds=150)  # fmt: skip


def verify(image, cilium):
    on = render(VALID_VALUES | {"airlock": {"enabled": True}})
    off = render(VALID_VALUES)
    added = [m for m in on if m not in off]
    added.sort(key=lambda m: int(m["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0)))
    frame = [m for m in added if m["kind"] in ("Namespace", "ResourceQuota") or m["metadata"]["name"] == "default-deny"]
    # There is no cert-manager here.
    records = [m for m in added if m not in frame and m["kind"] not in ("Issuer", "Certificate")]
    [postgres_image] = {m["spec"]["template"]["spec"]["containers"][0]["image"] for m in records if m["kind"] == "StatefulSet"}
    with cluster(image, cilium) as k3s:
        k3s.apply(frame)
        nothing_is_admitted(k3s)

        # The probes. The one in tre-run needs a quota of the test's own, which the chart's then replaces.
        k3s.kubectl("create", "namespace", "outside")
        k3s.kubectl("-n", "tre-run", "patch", "quota", "tre-run", "--type=merge", "-p", '{"spec":{"hard":{"pods":"1"}}}')
        k3s.expect_quota(NOTHING | {"pods": "1"})
        k3s.apply([pod("outside", "outside"), *(pod("probe", namespace) for namespace in NAMESPACES)])
        for namespace, name in (("outside", "outside"), *((namespace, "probe") for namespace in NAMESPACES)):
            k3s.kubectl("-n", namespace, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=120s", deadline=within(130))
        k3s.apply(frame)
        nothing_is_admitted(k3s)
        expect_sealed(k3s)

        k3s.apply(made_by_others(postgres_image))
        backup = records_work(k3s, records)
        expect_sealed(k3s)
        volumes = claims(k3s)
        if set(volumes) != {"airlock-postgres-data", "airlock-backup"}:
            raise AssertionError(f"not the two claims: {volumes}")

        turn_off(k3s, [*frame, *records])
        nothing_is_admitted(k3s)
        expect_sealed(k3s)
        start_records(k3s, records)
        kept = k3s.kubectl("-n", "tre-airlock", "exec", "airlock-postgres-0", "-c", "postgres", "--", "psql", "-h", "/var/run/postgresql",
                           "-U", "postgres", "-d", "airlock", "-XAtc", "SELECT encode(sha256, 'hex') FROM airlock.backup")  # fmt: skip
        if backup not in kept.split():
            raise AssertionError(f"the note of the backup {backup} is gone: {kept}")
        if claims(k3s) != volumes:
            raise AssertionError(f"the volumes did not stay: {volumes} before, {claims(k3s)} after")

        for namespace in NAMESPACES:
            k3s.kubectl("-n", namespace, "delete", "ciliumnetworkpolicy", "default-deny")
        k3s.until("all connections work without the default denies", lambda deadline: all(connections(k3s, deadline).values()), seconds=60)
    return f"OK: the frame of the airlock holds and its records stay in {image.partition('@')[0]} with Cilium {cilium}, on, off and on again."


def main():
    with ThreadPoolExecutor(len(VERSIONS)) as pool:
        runs = [pool.submit(verify, *versions) for versions in VERSIONS]
    failed = 0
    for versions, run in zip(VERSIONS, runs):
        if error := run.exception():
            failed = 1
            print(f"FAIL: {' with Cilium '.join(versions)}", file=sys.stderr)
            traceback.print_exception(error)
        else:
            print(run.result())
    return failed


if __name__ == "__main__":
    raise SystemExit(main())
