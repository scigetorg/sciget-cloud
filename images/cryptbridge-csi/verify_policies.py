#!/usr/bin/env python3
"""Check the chart's CRD rules, RBAC and admission policies on a real API server.

Starts k3s without a kubelet in an unprivileged container, installs the chart from
src/ and sends requests with real tokens: of the controller, and of node pods bound
to two nodes. No pod runs. Needs docker and helm, and takes about half a minute.
"""

import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

K3S_IMAGE = "rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a"
CHART = Path(__file__).parent / "src/charts/cryptbridge-csi"
NS, GROUP = "cryptbridge-system", "cryptbridge.csi.local"
ID = "cb-" + "0" * 32
# Lets the policies answer where RBAC alone would already refuse.
WIDE_RBAC = [
    {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "wide", "namespace": NS},
     "rules": [{"apiGroups": [GROUP], "resources": ["*"], "verbs": ["*"]}]},
    {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "wide", "namespace": NS},
     "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "wide"},
     "subjects": [{"kind": "ServiceAccount", "name": "cryptbridge-node", "namespace": NS}]},
]


class Cluster:
    def __init__(self, container):
        self.container = container

    def kubectl(self, *args, user="admin", stdin=None):
        config = [] if user == "admin" else [f"--kubeconfig=/tmp/{user}"]
        text = None if stdin is None else json.dumps(stdin)
        return subprocess.run(
            ["docker", "exec", "-i", self.container, "kubectl", *config, "-n", NS, *args],
            input=text or "", text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False,
        )

    def must(self, *args, **kwargs):
        res = self.kubectl(*args, **kwargs)
        if res.returncode:
            raise RuntimeError(f"kubectl {' '.join(args[:3])}: {res.stdout[-600:]}")
        return res.stdout

    def get(self, kind, name):
        return json.loads(self.must("get", kind, name, "-o", "json"))

    def login(self, user, account, pod=None):
        bound = ["--bound-object-kind=Pod", f"--bound-object-name={pod}"] if pod else []
        token = self.must("create", "token", account, *bound).strip()
        config = {
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u"}}],
            "clusters": [{"name": "c", "cluster": {"server": "https://127.0.0.1:6443", "insecure-skip-tls-verify": True}}],
            "users": [{"name": "u", "user": {"token": token}}],
        }
        subprocess.run(["docker", "exec", "-i", self.container, "sh", "-c", f"cat > /tmp/{user}"],
                       input=json.dumps(config), text=True, check=True, timeout=30)


def wait(label, check, seconds=60):
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() > deadline:
            raise TimeoutError(label)
        time.sleep(0.5)


def node_pod(node, name, account):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS},
            "spec": {"nodeName": node, "serviceAccountName": account,
                     "containers": [{"name": "c", "image": "none.invalid/none"}]}}


def pvc(name, **annotations):
    return {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": name, "namespace": NS, "annotations": {f"{GROUP}/{k}": v for k, v in annotations.items()}},
            "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "none", "resources": {"requests": {"storage": "1Gi"}}}}


def run(cluster):
    failed = 0

    def expect(label, result, refusal=None):
        """refusal is part of the expected message; None expects success."""
        nonlocal failed
        ok = result.returncode == 0 if refusal is None else result.returncode != 0 and refusal in result.stdout
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {label}" + ("" if ok else f": {result.stdout.strip()[-400:]}"))

    def put(user, status=None, spec=None, meta=None, drop=False):
        """Replace the record as user. A None value removes a field."""
        obj = cluster.get("cryptvolume", ID)
        for part, change in (("status", status), ("spec", spec), ("metadata", meta)):
            for key, value in (change or {}).items():
                obj.setdefault(part, {})[key] = value
                if value is None:
                    del obj[part][key]
        if drop:
            obj.pop("status")
        sub = ["--subresource=status"] if status is not None or drop else []
        return cluster.kubectl("replace", *sub, "-f", "-", user=user, stdin=obj)

    record = {"apiVersion": f"{GROUP}/v1alpha1", "kind": "CryptVolume",
              "metadata": {"name": ID, "namespace": NS, "finalizers": [f"{GROUP}/storage"]},
              "spec": {"name": "pvc-1", "baseClass": "base", "mode": "Filesystem", "fs": "ext4", "bytes": 1 << 30, "uuid": str(uuid.uuid4())}}
    provisioned = {"pvcUID": "claim", "pv": "pv", "pvUID": "volume", "driver": "base", "handle": "disk", "bytes": 1 << 30}
    expect("controller creates a record", cluster.kubectl("create", "-f", "-", user="controller", stdin=record))

    # A policy needs a moment to take effect. This write is harmless if it passes.
    not_assigned = "not assigned to the node"
    wait("policies active", lambda: not_assigned in put("node-a", {"stage": "staging"}).stdout)
    put("controller", {"stage": None})
    other = {**record, "metadata": {**record["metadata"], "name": "cb-" + "1" * 32}}
    by_controller = "Only the controller may create a record or change its spec"
    expect("an administrator cannot create a record", cluster.kubectl("create", "-f", "-", stdin=other), by_controller)
    elsewhere = {**other, "metadata": {"name": other["metadata"]["name"], "namespace": "default"}}
    expect("another namespace is not affected", cluster.kubectl("create", "-n", "default", "-f", "-", stdin=elsewhere))

    expect("node cannot touch an unassigned volume", put("node-a", {"stage": "staging"}), not_assigned)
    expect("node cannot assign a volume to itself", put("node-a", {"node": "node-a", "epoch": 1}), not_assigned)
    expect("controller assigns the volume to node-b", put("controller", {"node": "node-b", "epoch": 1}))
    expect("node-a cannot change a volume of node-b", put("node-a", {"stage": "staging"}), not_assigned)
    expect("a token without a node cannot change a status", put("node-unbound", {"stage": "staging"}), not_assigned)
    expect("node-b stages its volume", put("node-b", {"stage": "staging", "path": "/p", "init": "started"}))
    expect("node-b finishes the initialization", put("node-b", {"stage": "staged", "init": "ready", "fsInit": "ready"}))

    # The volume is not provisioned yet, so that the policy answers and not the CRD.
    for field in controller_fields():
        value = {"bytes": 2 << 30, "epoch": 2}.get(field, "other")
        for user in ("node-b", "admin"):
            expect(f"{user} cannot change status.{field}", put(user, {field: value}), "Only the controller may change this")
    for field in ("detaching", "helperLost"):
        expect(f"node-b cannot change status.{field}", put("node-b", {field: True}), "may change only stage, path, init and fsInit")
    expect("controller records the backing volume", put("controller", provisioned))
    expect("node-b has no RBAC for the spec", put("node-b", spec={"bytes": 2 << 30}), "cannot update resource")
    before = cluster.get("cryptvolume", ID)
    expect("a status write with another spec and no finalizer passes",
           put("node-b", {"path": "/q"}, spec={"bytes": 2 << 30}, meta={"finalizers": []}))
    after = cluster.get("cryptvolume", ID)
    expect("but it changes only the status", same(after["status"].get("path") == "/q" and after["spec"] == before["spec"]
           and after["metadata"]["finalizers"] == before["metadata"]["finalizers"]))
    cluster.must("apply", "-f", "-", stdin={"apiVersion": "v1", "kind": "List", "items": WIDE_RBAC})
    # Policy, not RBAC: "may change only the status".
    only_status = "may change only the status"
    wait("RBAC active", lambda: only_status in put("node-b", spec={"bytes": 2 << 30}).stdout)
    expect("node-b cannot change the spec", put("node-b", spec={"bytes": 2 << 30}), only_status)
    expect("node-b cannot create a record", cluster.kubectl("create", "-f", "-", user="node-b", stdin=other), only_status)
    expect("node-b cannot drop the finalizer", put("node-b", meta={"finalizers": []}), only_status)
    expect("node-b cannot delete a record", cluster.kubectl("delete", "cryptvolume", ID, "--wait=false", user="node-b"), only_status)
    expect("an administrator cannot change the spec", put("admin", spec={"bytes": 2 << 30}), by_controller)

    # The rules of the CRD bind everybody. No policy applies to the controller.
    for field in ("init", "fsInit"):
        for value in ("started", None):
            expect(f"nobody rolls status.{field} back to {value}", put("controller", {field: value}), "cannot go back")
    expect("nobody lowers the epoch", put("controller", {"epoch": 0}), "cannot go back")
    for field in identity_fields():
        for value in ("other", None):
            expect(f"nobody changes status.{field} to {value}", put("controller", {field: value}), "immutable")
    expect("nobody drops the status", put("controller", drop=True), "Status cannot be dropped")

    # The recovery steps of the README.
    def patch(status, **metadata):
        return cluster.kubectl("patch", "cryptvolume", ID, "--subresource=status", "--type=merge",
                               "-p", json.dumps({"metadata": metadata, "status": status}))

    expect("an administrator releases the volume of a dead node", patch({"stage": None, "path": None, "detaching": True}))
    expect("controller reports a lost helper pod", put("controller", {"helperLost": True, "detaching": None, "stage": "staged"}))
    expect("an administrator clears the report", patch({"helperLost": None}))

    version = cluster.get("cryptvolume", ID)["metadata"]["resourceVersion"]
    expect("node-b clears its stage", put("node-b", {"stage": None, "path": None}))
    expect("controller detaches", put("controller", {"node": None}))
    expect("a release that began before the detach is refused",
           patch({"stage": None, "path": None, "detaching": True}, resourceVersion=version), "Conflict")
    expect("node-b may repeat its last write", put("node-b", {}))
    expect("node-b lost its access", put("node-b", {"stage": "staging"}), not_assigned)
    expect("controller cannot delete a record", cluster.kubectl("delete", "cryptvolume", ID, "--wait=false", user="controller"), "cannot delete resource")

    tie, keep = "Only the controller may create a backing PVC", "holds an encrypted volume"
    volume_uid = cluster.get("cryptvolume", ID)["metadata"]["uid"]
    tied = {"volume-uid": volume_uid}
    expect("nobody else creates a tied PVC", cluster.kubectl("create", "-f", "-", stdin=pvc("other", **tied)), tie)
    expect("nobody else takes the name of a backing PVC", cluster.kubectl("create", "-f", "-", stdin=pvc(ID)), tie)
    expect("an unrelated PVC is allowed", cluster.kubectl("create", "-f", "-", stdin=pvc("unrelated")))
    expect("nobody else ties an existing PVC", cluster.kubectl("annotate", "pvc", "unrelated", f"{GROUP}/volume-uid={volume_uid}"), tie)
    claim = cluster.get("pvc", "unrelated")
    claim["metadata"].setdefault("annotations", {})[f"{GROUP}/volume-uid"] = volume_uid
    expect("nor through its status", cluster.kubectl("replace", "--subresource=status", "-f", "-", stdin=claim), tie)
    expect("an unrelated PVC can go", cluster.kubectl("delete", "pvc", "unrelated", "--wait=false"))
    expect("controller creates the backing PVC", cluster.kubectl("create", "-f", "-", user="controller", stdin=pvc(ID, **tied)))
    expect("controller cannot delete it", cluster.kubectl("delete", "pvc", ID, "--wait=false", user="controller"), "cannot delete resource")
    expect("controller cannot delete a PV", cluster.kubectl("delete", "pv", "any", user="controller"), "cannot delete resource")
    for verb in ("get", "create", "update", "patch", "delete"):
        for kind in ("pvc", "pv"):
            can = cluster.kubectl("auth", "can-i", verb, kind, user="node-b")
            expect(f"node-b may not {verb} a {kind}", same(can.returncode == 1 and "no" in can.stdout.splitlines()))
    expect("nobody else unties it", cluster.kubectl("annotate", "pvc", ID, f"{GROUP}/volume-uid-"), tie)
    expect("nobody else deletes it", cluster.kubectl("delete", "pvc", ID, "--wait=false"), keep)
    expect("nobody else deletes it in bulk", cluster.kubectl("delete", "--raw", f"/api/v1/namespaces/{NS}/persistentvolumeclaims"), keep)
    cluster.must("annotate", "pvc", ID, f"{GROUP}/allow-delete=yes")
    expect("a wrong confirmation does not count", cluster.kubectl("delete", "pvc", ID, "--wait=false"), keep)
    cluster.must("create", "-f", "-", stdin={
        "apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": "disk"},
        "spec": {"capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"], "csi": {"driver": "base", "volumeHandle": "disk"}}})
    for kind, name in (("pv", "disk"), ("pvc", ID), ("cryptvolume", ID)):
        for field, refusal in (("uid", "uid"), ("resourceVersion", "Conflict")):
            change = json.dumps({"metadata": {field: "1", "finalizers": None, "annotations": {"changed": "yes"}}})
            expect(f"a patch with the {field} of another {kind} is refused",
                   cluster.kubectl("patch", kind, name, "--type=merge", "-p", change), refusal)
    uid = cluster.get("pvc", ID)["metadata"]["uid"]
    cluster.must("annotate", "--overwrite", "pvc", ID, f"{GROUP}/allow-delete={uid}")
    expect("a confirmed deletion passes", cluster.kubectl("delete", "pvc", ID, "--wait=false"))

    helper = node_pod("node-a", "helper", "cryptbridge-helper")
    keep, delete = "keeps an encrypted volume attached", ("delete", "pod", "helper", "--wait=false")
    expect("controller creates a helper pod", cluster.kubectl("create", "-f", "-", user="controller", stdin=helper))
    expect("nobody else deletes it", cluster.kubectl(*delete), keep)
    expect("nobody else deletes it by force", cluster.kubectl(*delete, "--force"), keep)
    expect("nobody else deletes it in bulk", cluster.kubectl("delete", "--raw", f"/api/v1/namespaces/{NS}/pods"), keep)
    expect("controller deletes it", cluster.kubectl(*delete, user="controller"))
    expect("a deletion that has begun can finish", cluster.kubectl(*delete, "--force"))
    cluster.must("create", "-f", "-", user="controller", stdin=helper)
    uid = cluster.get("pod", "helper")["metadata"]["uid"]
    cluster.must("annotate", "pod", "helper", f"{GROUP}/allow-delete={uid}")
    expect("a confirmed deletion of a helper passes", cluster.kubectl(*delete, "--force", "--grace-period=0"))
    expect("an administrator removes the finalizer of a record", put("admin", meta={"finalizers": []}))
    expect("an administrator deletes a record", cluster.kubectl("delete", "cryptvolume", ID))
    return failed


def status_fields():
    """The status fields of the CRD, so that a new field is not forgotten here."""
    crd = subprocess.run(["helm", "show", "crds", str(CHART)], check=True, capture_output=True, text=True).stdout
    status = crd.split("            status:\n", 1)[1].split("x-kubernetes-validations", 1)[0]
    return [line.split(":")[0].strip() for line in status.splitlines() if line.startswith(" " * 16) and ":" in line]


def controller_fields():
    return [f for f in status_fields() if f not in ("stage", "path", "init", "fsInit", "detaching", "helperLost")]


def identity_fields():
    return [f for f in controller_fields() if f not in ("bytes", "node", "epoch", "helperUID")]


def same(ok):
    return subprocess.CompletedProcess([], 0 if ok else 1, stdout="differs")


def main():
    name = f"cryptbridge-policies-{uuid.uuid4().hex[:8]}"
    chart = subprocess.run(
        ["helm", "template", "cryptbridge", str(CHART), "--namespace", NS, "--include-crds"],
        check=True, capture_output=True, text=True,
    ).stdout
    subprocess.run(
        ["docker", "run", "--detach", "--rm", "--name", name, "--memory=2g", "--tmpfs=/run", K3S_IMAGE, "server", "--disable-agent",
         "--disable=traefik,servicelb,metrics-server,local-storage,coredns", "--disable-helm-controller"],
        check=True, stdout=subprocess.DEVNULL, timeout=300,
    )
    try:
        cluster = Cluster(name)
        wait("API server", lambda: cluster.kubectl("get", "--raw=/readyz").returncode == 0, 120)
        cluster.must("create", "namespace", NS)
        apply = subprocess.run(["docker", "exec", "-i", name, "kubectl", "-n", NS, "apply", "-f", "-"],
                               input=chart, text=True, capture_output=True, timeout=120, check=False)
        if apply.returncode:
            raise RuntimeError(f"chart: {apply.stderr[-1500:]}")
        for node in ("node-a", "node-b"):
            cluster.must("create", "-f", "-", stdin={"apiVersion": "v1", "kind": "Node", "metadata": {"name": node}})
            cluster.must("create", "-f", "-", stdin=node_pod(node, f"plugin-{node}", "cryptbridge-node"))
            cluster.login(node, "cryptbridge-node", f"plugin-{node}")
        cluster.login("node-unbound", "cryptbridge-node")
        cluster.login("controller", "cryptbridge-controller")
        cluster.must("wait", "--for=condition=Established", f"crd/cryptvolumes.{GROUP}", "--timeout=60s")
        failed = run(cluster)
    finally:
        subprocess.run(["docker", "rm", "--force", "--volumes", name], stdout=subprocess.DEVNULL, timeout=60, check=False)
    print(f"{failed} checks failed" if failed else "all checks passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
