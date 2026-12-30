#!/usr/bin/env python3
"""Send claims to the policy of charts/tre-storage on a real API server, and the two
commands of the runbook in docs/tre-volume-encryption.md that destroy something.

Starts the cluster of images/cryptbridge-csi/verify_policies.py: k3s without a kubelet,
in an unprivileged container. No pod runs and no disk exists. Needs docker, helm and
`helm dep build` of this chart, and takes about half a minute.
"""

import json
import secrets
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "images/cryptbridge-csi"))
from verify_policies import K3S_IMAGE, NS, Cluster, same, wait  # noqa: E402

OUTER, BACKING, KEYS = "tre-luks", "tre-luks-backing", "tre-storage-keys"
TRE = ("tre", "tre-data", "tre-airlock")
LEGACY, STATUS = "volume.beta.kubernetes.io/storage-class", "--subresource=status"
ONLY_TRE, ONLY_DRIVER = "Only claims in the namespaces of the TRE", "Only the encryption driver"
# With the group, RBAC allows everything, so that only the policy can refuse.
CONTROLLER, NODE = (
    (f"--as=system:serviceaccount:{NS}:cryptbridge-{name}", "--as-group=system:masters") for name in ("controller", "node"))


def render():
    values = {
        "volumeType": "example-type", "availabilityZone": "example-zone",
        "keys": {name: secrets.token_hex(32) for name in TRE},
        "cryptbridge-csi": {"image": {"digest": "sha256:" + "a" * 64}, "node": {"maxVolumes": 8}},
    }
    return subprocess.run(
        ["helm", "template", "tre-storage", str(ROOT / "charts/tre-storage"), "--namespace", NS, "--include-crds",
         "--kube-version", "1.37.4", "-f", "-"],
        input=json.dumps(values), check=True, capture_output=True, text=True).stdout


def claim(name, storage_class=None, legacy=None):
    spec = {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}
    if storage_class is not None:
        spec["storageClassName"] = storage_class
    return {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "spec": spec,
            "metadata": {"name": name, "annotations": {LEGACY: legacy} if legacy else {}}}


def run(cluster):
    failed = 0

    def expect(label, result, refusal=None):
        """refusal is part of the expected message; None expects success."""
        nonlocal failed
        ok = result.returncode == 0 if refusal is None else result.returncode != 0 and refusal in result.stdout
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {label}" + ("" if ok else f": {result.stdout.strip()[-400:]}"))

    def create(namespace, obj, *user, dry=True):
        return cluster.kubectl("-n", namespace, "create", *(["--dry-run=server"] if dry else []), *user, "-f", "-", stdin=obj)

    def patch(namespace, name, change, *args):
        return cluster.kubectl("-n", namespace, "patch", "pvc", name, "--type=merge", "-p", json.dumps(change), *args)

    def note(value):
        return {"metadata": {"annotations": {"example.org/note": value}}}

    # A policy needs a moment to take effect.
    wait("policy active", lambda: ONLY_TRE in create("default", claim("probe", OUTER)).stdout)

    for namespace in TRE:
        expect(f"{namespace} may use {OUTER}", create(namespace, claim("a", OUTER)))
        expect(f"{namespace} may use {OUTER} by annotation", create(namespace, claim("a", legacy=OUTER)))
        expect(f"{namespace} may not use {BACKING}", create(namespace, claim("a", BACKING)), ONLY_DRIVER)
    for namespace in ("default", NS, KEYS):
        expect(f"{namespace} may not use {OUTER}", create(namespace, claim("a", OUTER)), ONLY_TRE)
        expect(f"{namespace} may not use {OUTER} by annotation", create(namespace, claim("a", legacy=OUTER)), ONLY_TRE)
    expect("a volume name is no way around", create("default", {**claim("a", OUTER), "spec": {
        **claim("a", OUTER)["spec"], "volumeName": "some-volume"}}), ONLY_TRE)
    expect("another class is not affected", create("default", claim("a", "other")))
    expect("a claim without a class is not affected", create("default", claim("a")))

    expect(f"an administrator may not use {BACKING}", create(NS, claim("a", BACKING)), ONLY_DRIVER)
    expect("nor by annotation", create(NS, claim("a", legacy=BACKING)), ONLY_DRIVER)
    expect("nor may the node plugin", create(NS, claim("a", BACKING), *NODE), ONLY_DRIVER)
    expect("nor the controller elsewhere", create("default", claim("a", BACKING), *CONTROLLER), ONLY_DRIVER)

    # A claim without a class can get one later.
    for namespace, storage_class, refusal in (("default", OUTER, ONLY_TRE), ("default", BACKING, ONLY_DRIVER),
                                              ("tre-data", BACKING, ONLY_DRIVER), (NS, BACKING, ONLY_DRIVER)):
        name = f"late-{storage_class}"
        cluster.must("-n", namespace, "create", "-f", "-", stdin=claim(name))
        expect(f"{namespace} may not assign {storage_class} later",
               patch(namespace, name, {"spec": {"storageClassName": storage_class}}), refusal)
        expect("nor by annotation through the status", patch(
            namespace, name, {"metadata": {"annotations": {LEGACY: storage_class}}}, STATUS), refusal)
        expect("other changes of the claim pass", patch(namespace, name, note("1")))
        expect("and of its status", patch(namespace, name, note("2"), STATUS))
    cluster.must("-n", "tre", "create", "-f", "-", stdin=claim("late"))
    expect(f"tre may assign {OUTER} later", patch("tre", "late", {"spec": {"storageClassName": OUTER}}))
    expect("others may change that claim", patch("tre", "late", note("1")))

    expect("the controller creates a backing claim", create(NS, claim("backing", BACKING), *CONTROLLER, dry=False))
    expect("others may change it", patch(NS, "backing", note("1")))
    expect("and its status", patch(NS, "backing", note("2"), STATUS))
    for storage_class, refusal in ((OUTER, ONLY_TRE), (BACKING, ONLY_DRIVER)):
        expect(f"a claim for {storage_class} from before the policy stays unusable",
               patch("default", f"old-{storage_class}", note("1")), refusal)

    # Compliant with the Pod Security level, so that the quota is what refuses it.
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "reader"}, "spec": {
        "securityContext": {"runAsNonRoot": True, "runAsUser": 999, "seccompProfile": {"type": "RuntimeDefault"}},
        "automountServiceAccountToken": False,
        "containers": [{"name": "c", "image": "none.invalid/none", "securityContext": {
            "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}}]}}
    wait("quota active", lambda: cluster.kubectl(
        "-n", KEYS, "get", "quota", "no-pods", "-o", "jsonpath={.status.hard.pods}").stdout == "0")
    wait("service account", lambda: cluster.kubectl("-n", KEYS, "get", "serviceaccount", "default").returncode == 0)
    expect("no pod in the namespace of the keys", create(KEYS, pod, dry=False), "exceeded quota: no-pods")
    expect("nobody changes a key", cluster.kubectl(
        "-n", KEYS, "patch", "secret", "tre", "--type=merge", "-p", '{"data": {"passphrase": "b3RoZXI="}}'), "immutable")

    # `reclaim` and `delete_uid` of the runbook.
    def reclaim(uid):
        change = {"metadata": {"uid": uid}, "spec": {"persistentVolumeReclaimPolicy": "Retain"}}
        return cluster.kubectl("patch", "pv", "volume", "--type=merge", "-p", json.dumps(change))

    def delete(uid):
        options = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}}
        return cluster.kubectl("delete", "--raw", "/api/v1/namespaces/tre/persistentvolumeclaims/late", "-f", "-", stdin=options)

    cluster.must("create", "-f", "-", stdin={
        "apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": "volume"}, "spec": {
            "capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"], "storageClassName": "other",
            "persistentVolumeReclaimPolicy": "Delete", "csi": {"driver": "example.org", "volumeHandle": "disk"}}})
    other = str(uuid.uuid4())
    expect("a volume with another UID stays as it is", same(
        reclaim(other).returncode != 0 and cluster.get("pv", "volume")["spec"]["persistentVolumeReclaimPolicy"] == "Delete"))
    expect("the volume with this UID changes", reclaim(cluster.get("pv", "volume")["metadata"]["uid"]))
    expect("a claim with another UID stays", delete(other), "UID in the precondition")
    expect("the claim with this UID goes", delete(json.loads(
        cluster.must("-n", "tre", "get", "pvc", "late", "-o", "json"))["metadata"]["uid"]))
    return failed


def main():
    name = f"tre-storage-admission-{uuid.uuid4().hex[:8]}"
    chart = render()
    subprocess.run(
        ["docker", "run", "--detach", "--rm", "--name", name, "--memory=2g", "--tmpfs=/run", K3S_IMAGE, "server", "--disable-agent",
         "--disable=traefik,servicelb,metrics-server,local-storage,coredns", "--disable-helm-controller"],
        check=True, stdout=subprocess.DEVNULL, timeout=300,
    )
    try:
        cluster = Cluster(name)
        wait("API server", lambda: cluster.kubectl("get", "--raw=/readyz").returncode == 0, 120)
        wait("default namespace", lambda: cluster.kubectl("get", "namespace", "default").returncode == 0)
        for namespace in TRE:
            cluster.must("create", "namespace", namespace)
        for storage_class in (OUTER, BACKING):
            cluster.must("-n", "default", "create", "-f", "-", stdin=claim(f"old-{storage_class}", storage_class))
        # Not Cluster.must, whose errors could have a key.
        apply = subprocess.run(["docker", "exec", "-i", name, "kubectl", "-n", NS, "apply", "-f", "-"],
                               input=chart, text=True, capture_output=True, timeout=120, check=False)
        if apply.returncode:
            raise RuntimeError(f"chart: {apply.stderr[-1500:]}")
        failed = run(cluster)
    finally:
        subprocess.run(["docker", "rm", "--force", "--volumes", name], stdout=subprocess.DEVNULL, timeout=60, check=False)
    print(f"{failed} checks failed" if failed else "all checks passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
