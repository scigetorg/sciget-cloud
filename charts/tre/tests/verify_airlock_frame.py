#!/usr/bin/env python3
"""Integration check: the frame of the airlock in k3s with Cilium.

Applies what the chart renders for the airlock and asks a real API server and a
real Cilium: no Job and no pod is admitted to `tre-run`, and no pod of the two
namespaces connects to anything or is reached. Then it turns the airlock off, as
Argo CD would, and asks the same again. Last it deletes the default denies, and
what was refused must work, or the refusals above showed nothing.

Runs the oldest and the newest supported version side by side, each in one
container. Needs Docker and Helm. Contract: docs/tre-airlock.md, unit 1.
"""
import contextlib
import json
import subprocess
import sys
import time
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

    def run(self, *args, stdin=None):
        """(exit status, output) of a command on the node."""
        result = subprocess.run(["docker", "exec", "-i", self.name, *args], input=stdin, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)  # fmt: skip
        return result.returncode, result.stdout

    def kubectl(self, *args, stdin=None):
        status, output = self.run("kubectl", *args, stdin=stdin)
        if status:
            raise AssertionError(f"kubectl {' '.join(args)}: {output}")
        return output

    def apply(self, manifests):
        """As Argo CD does with ServerSideApply=true."""
        self.kubectl("apply", "--server-side", "--force-conflicts", "-f", "-", stdin=yaml.safe_dump_all(manifests))

    def until(self, what, condition, seconds=240):
        deadline = time.monotonic() + seconds
        while not condition():
            if time.monotonic() > deadline:
                raise AssertionError(f"{what}: not within {seconds} seconds\n{self.run('kubectl', 'get', 'pods', '-A')[1]}")
            time.sleep(1)

    def address(self, name, namespace):
        return json.loads(self.kubectl("-n", namespace, "get", "pod", name, "-o", "json"))["status"]["podIP"]

    def quota_is_in_force(self):
        """The API server compares with the status, which a controller fills in."""
        quota = json.loads(self.kubectl("-n", "tre-run", "get", "quota", "tre-run", "-o", "json"))
        return quota.get("status", {}).get("hard") == quota["spec"]["hard"]


@contextlib.contextmanager
def cluster(image, cilium):
    name = f"tre-frame-{uuid.uuid4().hex[:8]}"
    manifests = subprocess.run(
        ["helm", "template", "cilium", "cilium", "--repo", "https://helm.cilium.io", "--version", cilium, "-n", "kube-system",
         "--set", CILIUM], text=True, capture_output=True, check=True,
    ).stdout  # fmt: skip
    try:
        docker("run", "-d", "--name", name, "--privileged", "--tmpfs", "/run", "--tmpfs", "/var/run", image, "server",
               "--flannel-backend=none", "--disable-network-policy", "--disable=traefik,servicelb,metrics-server,local-storage")
        k3s = Cluster(name)
        # Cilium's pods mount these and pass on what they mount below.
        k3s.run("sh", "-ec", "mount --make-rshared /; mount -t bpf bpf /sys/fs/bpf; mount --make-rshared /sys/fs/bpf")
        k3s.until("the API server answers", lambda: k3s.run("kubectl", "get", "--raw", "/readyz")[0] == 0)
        k3s.kubectl("apply", "--server-side", "-f", "-", stdin=manifests)
        k3s.until("Cilium knows its policies",
                  lambda: k3s.run("kubectl", "get", "crd", "ciliumnetworkpolicies.cilium.io")[0] == 0)  # fmt: skip
        k3s.kubectl("-n", "kube-system", "rollout", "status", "ds/cilium", "deploy/coredns", "--timeout=240s")
        yield k3s
    finally:
        subprocess.run(["docker", "rm", "-fv", name], capture_output=True, check=False)


def expect_refused(k3s, manifest, reason):
    status, output = k3s.run("kubectl", "create", "-f", "-", stdin=yaml.safe_dump(manifest))
    if status == 0 or reason not in output:
        raise AssertionError(f"{manifest['kind']} in {manifest['metadata']['namespace']}: expected {reason!r}, got {output}")


def nothing_is_admitted(k3s):
    k3s.until("the quota is in force", k3s.quota_is_in_force, seconds=60)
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


def connections(k3s):
    """{what: whether it works} for each way into and out of the probes, and for the same from outside of them."""
    everywhere = {"outside": "outside"} | dict.fromkeys(NAMESPACES, "probe")
    addresses = {namespace: k3s.address(name, namespace) for namespace, name in everywhere.items()}
    api = k3s.kubectl("get", "service", "kubernetes", "-o", "jsonpath={.spec.clusterIP}")
    tries = {
        (source, target): ["wget", "-q", "-T", "3", "-O", "/dev/null", f"http://{address}:8080/hostname"]
        for source in everywhere for target, address in addresses.items() if source != target
    }  # fmt: skip
    for source in everywhere:
        tries[source, "a name"] = ["timeout", "5", "nslookup", "kubernetes.default.svc.cluster.local"]
        tries[source, "the API server"] = ["timeout", "3", "nc", "-w", "3", api, "443"]

    def works(attempt):
        (source, _), command = attempt
        return k3s.run("kubectl", "-n", source, "exec", everywhere[source], "--", *command)[0] == 0

    with ThreadPoolExecutor(4) as pool:
        found = dict(zip(tries, pool.map(works, tries.items())))
    # Cilium lets the node reach its own pods, so this shows that each probe listens.
    for namespace, address in addresses.items():
        found["the node", namespace] = k3s.run("wget", "-q", "-T", "3", "-O", "/dev/null", f"http://{address}:8080/hostname")[0] == 0
    return found


def expect_sealed(k3s):
    found = connections(k3s)
    controls = {("the node", namespace) for namespace in ("outside", *NAMESPACES)} | {("outside", "a name"), ("outside", "the API server")}
    working = {attempt for attempt, works in found.items() if works}
    if working != controls:
        raise AssertionError(f"open: {sorted(working - controls)}; controls that failed: {sorted(controls - working)}")


def verify(image, cilium):
    on = render(VALID_VALUES | {"airlock": {"enabled": True}})
    off = render(VALID_VALUES)
    frame = [m for m in on if m not in off]
    frame.sort(key=lambda m: int(m["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"]))
    with cluster(image, cilium) as k3s:
        k3s.apply(frame)
        nothing_is_admitted(k3s)

        # The probes. The one in tre-run needs a quota of the test's own, which the chart's then replaces.
        k3s.kubectl("create", "namespace", "outside")
        k3s.kubectl("-n", "tre-run", "patch", "quota", "tre-run", "--type=merge", "-p", '{"spec":{"hard":{"pods":"1"}}}')
        k3s.until("the quota of the test is in force", k3s.quota_is_in_force, seconds=60)
        k3s.apply([pod("outside", "outside"), *(pod("probe", namespace) for namespace in NAMESPACES)])
        for namespace, name in (("outside", "outside"), *((namespace, "probe") for namespace in NAMESPACES)):
            k3s.kubectl("-n", namespace, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=120s")
        k3s.apply(frame)
        nothing_is_admitted(k3s)
        expect_sealed(k3s)

        # Turned off: Argo CD deletes what is no longer rendered, unless it says Prune=false.
        for m in frame:
            options = m["metadata"]["annotations"].get("argocd.argoproj.io/sync-options", "").split(",")
            if "Prune=false" not in options:
                k3s.kubectl("delete", m["kind"], m["metadata"]["name"], "-n", m["metadata"].get("namespace", "default"))
        nothing_is_admitted(k3s)
        expect_sealed(k3s)

        for namespace in NAMESPACES:
            k3s.kubectl("-n", namespace, "delete", "ciliumnetworkpolicy", "default-deny")
        k3s.until("all connections work without the default denies", lambda: all(connections(k3s).values()), seconds=60)
    return f"OK: the frame of the airlock holds in {image.partition('@')[0]} with Cilium {cilium}, turned on and turned off."


def main():
    with ThreadPoolExecutor(len(VERSIONS)) as pool:
        runs = [pool.submit(verify, *versions) for versions in VERSIONS]
    failed = 0
    for versions, run in zip(VERSIONS, runs):
        if error := run.exception():
            failed = 1
            print(f"FAIL: {' with Cilium '.join(versions)}: {error}", file=sys.stderr)
        else:
            print(run.result())
    return failed


if __name__ == "__main__":
    raise SystemExit(main())
