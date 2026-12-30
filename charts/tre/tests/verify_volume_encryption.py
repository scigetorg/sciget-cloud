#!/usr/bin/env python3
"""Live proof of CryptBridge CSI LUKS2/dm-crypt encryption in disposable k3s.

REQUIRES A PRIVILEGED DOCKER CONTAINER AND KERNEL dm_crypt SUPPORT.
Must run on a host where NO OTHER PROOF RUNS AT THE SAME TIME.
Not wired into CI (see .github/workflows/ci.yml).

Every container image named in this script is pinned by immutable `@sha256:`
digest (including k3s's `--pause-image` launch flag; k3s runs with unused
add-ons disabled and images are not re-checked at runtime).

Evaluates our build of CryptBridge CSI (`images/cryptbridge-csi/src`), given as a
local Docker image with `--image`, with the Helm chart of the same source tree,
rendered by the local `helm`. The chart runs with its defaults, except for the
image, helper CPU 50m, and a `tre-luks` class. The cluster is a
disposable k3s over loop-backed `hostpath.csi.k8s.io` block volumes.

OpenStack Cinder, OpenStack Magnum, multi-node failover/fencing, and volume
expansion are NOT tested here.

Checks performed (real dm-crypt only; fails closed if dm_crypt is absent):
  1. Active dm-crypt LUKS2 mapping under the pod's `/data` mount, traced from
     `/proc/self/mountinfo` -> `/dev/mapper/<cb-id>` -> slave loop whose
     `BACK-MAJ:MIN` and `BACK-INO` match the host backing file while live.
  2. After detach, raw backing bytes contain zero occurrences of the marker
     and parse as a valid LUKS2 header (`aes-xts-plain64`, 512-bit, 16 MiB
     offset, matching UUID).
  3. Wrong passphrase and missing Secret are refused (`FailedMount` Pod-UID
     events; pods sampled `Pending` with no start observed in available status).
  4. Restoring the right passphrase mounts the volume and reads the marker back.
  5. Damaged LUKS2 header (first 4 MiB zeroed while `status.init=ready`) is
     refused without reformatting (full-file and `[16 MiB:]` SHA-256 unchanged).
  6. Manual offline recovery of an intact copy with `losetup`, `cryptsetup
     open`, and `mount -o ro` after k3s removal reads the exact marker.

  7. The API server refuses to clear `status.init`/`fsInit`. With those CRD rules
     removed, as after a restored older control plane, a record without them and a
     record of another disk are both refused, and the disk SHA-256 is unchanged. The
     checks of the disposal stop at the record of another disk.
  8. `kubectl drain` waits for the helper pod of a mounted volume and finishes after
     the workload is gone. Nobody but the controller deletes the active helper pod.
     After a confirmed deletion, the record is marked, an event names it, the open
     volume keeps working with the same mapping, no helper replaces it, and new pods
     are refused until the mark is cleared. Then the next pod reads the marker.
     The release of one volume refuses while a pod uses the claim, while the mapper is
     open, while the path is mounted, for a PV that is not of the record, and after a
     detach during its checks. It clears a record that this script wrote; no node is
     restarted.
  9. With Delete on the outer PV, deleting the claim deletes nothing of the backing
     volume. The disposal removes everything, also for a volume whose claim exists. Its
     steps run in order in one shell. The record goes only after the disk. The steps
     stop if one of the objects has another UID.

Steps 8 and 9 run the commands of `images/cryptbridge-csi/README.md` as they stand there.
The steps for a dead node are not run, because this cluster has only one node.

`images/cryptbridge-csi/verify_policies.py` checks the limits per account and node.

Cleanup removes only containers created by this run (by returned container ID
or verified per-run ownership label) and its temp directory. The manual
recovery step closes only the host dm mapping it opened and detaches only the
host loop device it attached; no other host loop devices or dm mappings are
detached. After teardown, the inventory check detects new host `losetup` and
`dmsetup` entries compared to baseline (not full equality, so removals of
unrelated devices are not checked), reporting any new entries and failing the
run.

Design document: docs/tre-volume-encryption.md.
"""

import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import secrets
import shlex
import string
import subprocess
import tempfile
import textwrap
import time
import uuid

import yaml

K3S_IMAGE = "rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a"
PAUSE_IMAGE = "registry.k8s.io/pause:3.10@sha256:7c38f24774e3cbd906d2d33c38354ccf787635581c122965132c9bd309754d4a"
CRYPTBRIDGE_IMAGE = ""  # --image
CHART = pathlib.Path(__file__).parents[3] / "images/cryptbridge-csi/src/charts/cryptbridge-csi"
README = CHART.parents[2] / "README.md"
PROVISIONER_IMAGE = "registry.k8s.io/sig-storage/csi-provisioner:v6.3.0@sha256:a4b0b1a37605b7b04a293e136edf7006ec1786a8eb3f4e5a945f81d667dcc371"
ATTACHER_IMAGE = "registry.k8s.io/sig-storage/csi-attacher:v4.12.0@sha256:b9dc9a714a484ccdeeb6f86d88d4db9b7a5ecfc5a55da6db3a60bb3fa33c278a"
REGISTRAR_IMAGE = "registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.17.0@sha256:f9de845b170155199f2a2a3f9531cf13d78e31235e9db6b6582a8b0db0a50dad"
HOSTPATH_IMAGE = "registry.k8s.io/sig-storage/hostpathplugin:v1.15.0@sha256:9b8161ab9cba444982ac32cba5f88c8a2efa50489ca9cdedadb685dd0b68ad60"
BUSYBOX_IMAGE = "busybox:1.37@sha256:aa0fa572d0630601cc88d8f42cd617c4703cef2448bef4a1dbfdcd7c64c39e8a"

DRIVER_NS, KEY_NS, BACKING_NS, WORKLOAD_NS = "cryptbridge-system", "tre-storage-keys", "csi-hostpath", "tre-data"
SECRET_NAME, PVC_NAME = "tre-luks-key", "tre-proof-data"
CB_DRIVER, HP_DRIVER = "cryptbridge.csi.local", "hostpath.csi.k8s.io"
LUKS_HEADER_BYTES = 16 * 1024 * 1024
EXPECTED_BACKING_BYTES = 64 * 1024 * 1024 + LUKS_HEADER_BYTES

MANIFESTS_YAML = string.Template("""\
{apiVersion: v1, kind: Namespace, metadata: {name: $BACKING_NS}}
---
{apiVersion: v1, kind: Namespace, metadata: {name: $DRIVER_NS}}
---
{apiVersion: v1, kind: Namespace, metadata: {name: $KEY_NS, labels: {pod-security.kubernetes.io/enforce: restricted}}}
---
{apiVersion: v1, kind: Namespace, metadata: {name: $WORKLOAD_NS, labels: {pod-security.kubernetes.io/enforce: restricted}}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: csi-hostpath, namespace: $BACKING_NS}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: csi-hostpath-role}
rules:
  - {apiGroups: [""], resources: [persistentvolumes], verbs: [get, list, watch, create, update, patch, delete]}
  - {apiGroups: [""], resources: [persistentvolumeclaims, persistentvolumeclaims/status], verbs: [get, list, watch, update, patch]}
  - {apiGroups: [""], resources: [nodes, pods], verbs: [get, list, watch]}
  - {apiGroups: [""], resources: [events], verbs: [get, list, watch, create, update, patch]}
  - {apiGroups: [storage.k8s.io], resources: [storageclasses, csinodes, csidrivers], verbs: [get, list, watch]}
  - {apiGroups: [storage.k8s.io], resources: [volumeattachments, volumeattachments/status], verbs: [get, list, watch, update, patch]}
  - {apiGroups: [coordination.k8s.io], resources: [leases], verbs: [get, list, watch, create, update, patch, delete]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: csi-hostpath-binding}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: csi-hostpath-role}, subjects: [{kind: ServiceAccount, name: csi-hostpath, namespace: $BACKING_NS}]}
---
{apiVersion: storage.k8s.io/v1, kind: CSIDriver, metadata: {name: $HP_DRIVER}, spec: {attachRequired: true, podInfoOnMount: false, volumeLifecycleModes: [Persistent]}}
---
{apiVersion: storage.k8s.io/v1, kind: StorageClass, metadata: {name: csi-hostpath-block}, provisioner: $HP_DRIVER, reclaimPolicy: Delete, volumeBindingMode: Immediate, allowVolumeExpansion: true}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: csi-hostpathplugin, namespace: $BACKING_NS}
spec:
  selector: {matchLabels: {app: csi-hostpathplugin}}
  template:
    metadata: {labels: {app: csi-hostpathplugin}}
    spec:
      serviceAccountName: csi-hostpath
      containers:
        - name: hostpath
          image: $HOSTPATH_IMAGE
          imagePullPolicy: IfNotPresent
          args: [--drivername=$HP_DRIVER, --v=3, --endpoint=unix:///csi/csi.sock, --nodeid=$$(NODE_NAME), --statedir=/csi-data-dir, --enable-attach=true, --enable-volume-expansion=true]
          env: [{name: NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}]
          securityContext: {privileged: true}
          volumeMounts: [{name: socket-dir, mountPath: /csi}, {name: mountpoint-dir, mountPath: /var/lib/kubelet/pods, mountPropagation: Bidirectional}, {name: plugins-dir, mountPath: /var/lib/kubelet/plugins, mountPropagation: Bidirectional}, {name: csi-data-dir, mountPath: /csi-data-dir, mountPropagation: Bidirectional}, {name: dev-dir, mountPath: /dev}]
        - {name: registrar, image: $REGISTRAR_IMAGE, imagePullPolicy: IfNotPresent, args: [--csi-address=/csi/csi.sock, --kubelet-registration-path=/var/lib/kubelet/plugins/$HP_DRIVER/csi.sock], volumeMounts: [{name: socket-dir, mountPath: /csi}, {name: registration-dir, mountPath: /registration}]}
        - {name: provisioner, image: $PROVISIONER_IMAGE, imagePullPolicy: IfNotPresent, args: [--csi-address=/csi/csi.sock, --timeout=60s], volumeMounts: [{name: socket-dir, mountPath: /csi}]}
        - {name: attacher, image: $ATTACHER_IMAGE, imagePullPolicy: IfNotPresent, args: [--csi-address=/csi/csi.sock, --timeout=60s], volumeMounts: [{name: socket-dir, mountPath: /csi}]}
      volumes: [{name: socket-dir, hostPath: {path: /var/lib/kubelet/plugins/$HP_DRIVER, type: DirectoryOrCreate}}, {name: registration-dir, hostPath: {path: /var/lib/kubelet/plugins_registry, type: DirectoryOrCreate}}, {name: mountpoint-dir, hostPath: {path: /var/lib/kubelet/pods, type: DirectoryOrCreate}}, {name: plugins-dir, hostPath: {path: /var/lib/kubelet/plugins, type: DirectoryOrCreate}}, {name: csi-data-dir, hostPath: {path: /var/lib/csi-hostpath-data, type: DirectoryOrCreate}}, {name: dev-dir, hostPath: {path: /dev, type: Directory}}]
""")


def render_chart(image: str) -> str:
    repository, _, tag = image.rpartition(":")
    require(bool(repository) and "/" not in tag, "--image must be <repository>:<tag>")
    values = {
        "image": {"repository": repository, "tag": tag, "digest": ""},
        "helper": {"cpu": "50m"},
        "storageClass": {
            "enabled": True, "name": "tre-luks", "baseStorageClass": "csi-hostpath-block",
            "secretName": SECRET_NAME, "secretNamespace": KEY_NS,
        },
    }
    res = subprocess.run(
        ["helm", "template", "cryptbridge", str(CHART), "--namespace", DRIVER_NS, "--include-crds", "--values", "-"],
        input=json.dumps(values), text=True, capture_output=True, timeout=60, check=False,
    )
    require(res.returncode == 0, f"helm template failed: {res.stderr[-600:]}")
    return res.stdout


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"FAIL: {msg}")


def k3s_exec(container: str, *args: str, stdin: str | None = None, check: bool = True, timeout: int = 120, redact: bool = False):
    cmd = ["docker", "exec"] + (["-i"] if stdin is not None else []) + [container, *args]
    res = subprocess.run(
        cmd, input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
        text=True, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"k3s {' '.join(args[:4])} failed (rc={res.returncode}): {'<redacted>' if redact else res.stdout[-600:]}")
    return res


def wait_until(label: str, fn, timeout: int = 240, interval: float = 2.0):
    deadline, last = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except Exception as err:
            last = err
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for {label} (last={last})")


def apply_yaml(container: str, docs, *, namespace: str | None = None, redact: bool = False) -> None:
    text = docs if isinstance(docs, str) else yaml.safe_dump_all(docs)
    k3s_exec(container, "kubectl", *(["-n", namespace] if namespace else []), "apply", "-f", "-", stdin=text, redact=redact)


def patch_record(container: str, cb_id: str, status: dict, check: bool = True):
    """Change the status as the controller, to which only the rules of the CRD apply."""
    return k3s_exec(
        container, "kubectl", f"--as=system:serviceaccount:{DRIVER_NS}:cryptbridge-controller", "-n", DRIVER_NS, "patch", "cryptvolume", cb_id, "--subresource=status",
        "--type=merge", "-p", json.dumps({"status": status}), check=check,
    )


def readme_commands(heading: str, **names: str) -> list[str]:
    """The command blocks of one README section, with its <placeholders> filled in."""
    section = re.split(r"^#{2,3} ", README.read_text().split(f"# {heading}\n", 1)[1], maxsplit=1, flags=re.MULTILINE)[0]
    blocks = [textwrap.dedent(block) for block in re.findall(r"^ *```bash\n(.*?)^ *```", section, re.MULTILINE | re.DOTALL)]
    for placeholder, value in names.items():
        blocks = [block.replace(f"<{placeholder.replace('_', ' ')}>", shlex.quote(value)) for block in blocks]
    require(bool(blocks) and not any(re.search(r"<[A-Za-z ]+>", block) for block in blocks), f"README section {heading!r}: no commands, or an unknown placeholder")
    return blocks


def run_shell(container: str, script: str, check: bool = True):
    return k3s_exec(container, "sh", "-eu", stdin=script, check=check, timeout=300)


def stops_at(container: str, script: str, reason: str) -> None:
    """Require that the script stops at a command that names the reason."""
    res = run_shell(container, f"set -x\n{script}", check=False)
    require(res.returncode != 0 and reason in "\n".join(res.stdout.splitlines()[-4:]), f"commands of the README did not stop at {reason!r}: {res.stdout[-400:]}")


class OperatorShell:
    """One `sh -eu`, as the README asks for. It ends at the first command that fails."""

    def __init__(self, container: str):
        self.process = subprocess.Popen(
            ["docker", "exec", "-i", container, "timeout", "900", "sh", "-eu"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.stdin.close()
        self.process.wait(timeout=60)
        self.process.stdout.close()

    def run(self, block: str) -> str:
        self.process.stdin.write(f"{block}\necho BLOCK-DONE\n")
        self.process.stdin.flush()
        output = ""
        for line in self.process.stdout:
            if line == "BLOCK-DONE\n":
                return output
            output += line
        raise RuntimeError(f"FAIL: the shell ended in a README block: {output[-600:]}")


def get_json(container: str, *args: str) -> dict:
    return json.loads(k3s_exec(container, "kubectl", "get", *args, "-o", "json").stdout)


def path_absent(path: pathlib.Path) -> bool:
    """Require accessible parent directory; treat only FileNotFoundError from lstat as absent."""
    os.lstat(path.parent)
    try:
        path.lstat()
        return False
    except FileNotFoundError:
        return True


def secret_doc(passphrase: str) -> dict:
    return {
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": SECRET_NAME, "namespace": KEY_NS},
        "type": "Opaque",
        "data": {"passphrase": base64.b64encode(passphrase.encode()).decode()},
    }


def restricted_pod(name: str, command: str) -> dict:
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": WORKLOAD_NS},
        "spec": {
            "automountServiceAccountToken": False, "restartPolicy": "Never", "terminationGracePeriodSeconds": 2,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 999, "runAsGroup": 999, "fsGroup": 999, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": "app", "image": BUSYBOX_IMAGE, "imagePullPolicy": "IfNotPresent",
                "command": ["sh", "-ec", command],
                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                "volumeMounts": [{"name": "data", "mountPath": "/data"}],
            }],
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": PVC_NAME}}],
        },
    }


def wait_detached(container: str, cb_id: str, outer_pv: str, backing_pv: str, node_pod: str) -> None:
    def _done() -> bool:
        st = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id).get("status", {})
        if st.get("node") or st.get("stage"):
            return False
        if any(va.get("spec", {}).get("source", {}).get("persistentVolumeName") in (outer_pv, backing_pv) for va in get_json(container, "volumeattachments").get("items", [])):
            return False
        if get_json(container, "-n", DRIVER_NS, "pods", "-l", f"{CB_DRIVER}/volume={cb_id}").get("items", []):
            return False
        dm = k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "dmsetup", "ls", check=True)
        names = {ln.strip().split()[0] for ln in dm.stdout.splitlines() if ln.strip() and ln.strip() != "No devices found"}
        return cb_id not in names

    wait_until(f"{cb_id} detached", _done, timeout=180)


def load_local_image(container: str, image: str) -> None:
    with subprocess.Popen(["docker", "save", image], stdout=subprocess.PIPE) as save:
        load = subprocess.run(["docker", "exec", "-i", container, "ctr", "-n", "k8s.io", "images", "import", "-"], stdin=save.stdout, capture_output=True, text=True, timeout=180, check=False)
    require(save.returncode == 0 and load.returncode == 0, f"loading {image} into k3s failed: {load.stderr[-300:]}")


def find_pod_event(container: str, pod_uid: str, reason: str, *substrings: str) -> dict | None:
    for ev in get_json(container, "-n", WORKLOAD_NS, "events", "--field-selector", f"involvedObject.uid={pod_uid}").get("items", []):
        if ev.get("reason") == reason and all(s in ev.get("message", "") for s in substrings):
            return ev
    return None


def assert_pod_pending(pod: dict, label: str) -> None:
    require(pod.get("status", {}).get("phase") == "Pending", f"{label}: phase is not Pending")
    for cs in pod.get("status", {}).get("containerStatuses") or []:
        state = cs.get("state") or {}
        require(cs.get("started") is not True and cs.get("restartCount", 0) == 0 and "running" not in state and "terminated" not in state and not cs.get("lastState"), f"{label}: container started")


def remove_owned_container(cid: str) -> None:
    res = subprocess.run(["docker", "rm", "-fv", cid], text=True, capture_output=True, timeout=60, check=False)
    require(res.returncode == 0, f"docker rm -fv {cid[:12]} failed (rc={res.returncode}): {res.stderr[-300:]}")


def create_owned_container(name: str, run_id: str, create_args: list[str], timeout: int = 180) -> str:
    """Refuse if name already exists; create with per-run label and return container ID."""
    existing = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name=^/{name}$", "--format", "{{.ID}}"],
        text=True, capture_output=True, timeout=30, check=False,
    )
    require(existing.returncode == 0, f"docker ps check for {name} failed: {existing.stderr[-300:]}")
    require(not existing.stdout.strip(), f"container {name} already exists; refusing to touch it")
    try:
        res = subprocess.run(
            ["docker", "create", "--pull=missing", "--name", name, "--label", f"tre-proof-run={run_id}", *create_args],
            text=True, capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as err:
        insp = subprocess.run(
            ["docker", "inspect", "--format", '{{.Id}} {{index .Config.Labels "tre-proof-run"}}', name],
            text=True, capture_output=True, timeout=30, check=False,
        )
        if insp.returncode == 0:
            parts = insp.stdout.strip().split(None, 1)
            if len(parts) == 2 and parts[1] == run_id:
                remove_owned_container(parts[0])
                raise RuntimeError(f"docker create {name} timed out; removed verified run-owned container {parts[0][:12]}") from err
        raise RuntimeError(f"docker create {name} timed out with unverified ownership; left untouched") from err
    require(res.returncode == 0, f"docker create {name} failed (rc={res.returncode}): {res.stderr[-300:]}")
    cid = res.stdout.strip()
    require(bool(cid), f"docker create {name} returned empty container ID")
    return cid


def run_owned_container(name: str, run_id: str, create_args: list[str], *, stdin: str | None = None, timeout: int = 120):
    cid = create_owned_container(name, run_id, create_args, timeout=timeout)
    try:
        cmd = ["docker", "start", "-a"] + (["-i"] if stdin is not None else []) + [cid]
        return subprocess.run(
            cmd, input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
            text=True, capture_output=True, timeout=timeout, check=False,
        )
    finally:
        remove_owned_container(cid)


def host_device_inventory(run_id: str, tag: str) -> tuple[set[str], set[str]]:
    res = run_owned_container(
        f"tre-inv-{tag}-{run_id}", run_id,
        ["--privileged", "-v", "/dev:/dev", "--entrypoint", "/bin/sh", CRYPTBRIDGE_IMAGE, "-ec",
         "echo '===LOSETUP==='; losetup -l -n -O NAME,BACK-MAJ:MIN,BACK-INO,BACK-FILE; echo '===DMSETUP==='; dmsetup ls"],
        timeout=60,
    )
    require(res.returncode == 0, f"host device inventory failed (rc={res.returncode}): {res.stderr[-300:]}")
    loops, dms, sec = set(), set(), ""
    for line in res.stdout.splitlines():
        s = line.strip()
        if s in ("===LOSETUP===", "===DMSETUP==="):
            sec = s
        elif s and s != "No devices found":
            (loops if sec == "===LOSETUP===" else dms).add(s if sec == "===LOSETUP===" else s.split()[0])
    return loops, dms


def manual_cryptsetup_recovery(backing_file: pathlib.Path, passphrase: str, expected_marker: str, expected_uuid: str, run_id: str) -> None:
    dm_name = f"tre-manual-{run_id}"
    script = (
        f"set -eu\ndm={shlex.quote(dm_name)}\nloop=''\nopened=0\nmounted=0\n"
        'cleanup() {\n'
        '  if [ "$mounted" = 1 ]; then umount /mnt 2>/dev/null || true; fi\n'
        '  if [ "$opened" = 1 ]; then cryptsetup close "$dm" 2>/dev/null || true; fi\n'
        '  if [ -n "$loop" ]; then losetup -d "$loop" 2>/dev/null || true; fi\n'
        '}\n'
        "trap cleanup EXIT\n"
        "cryptsetup isLuks /work/backing.img\n"
        f'[ "$(cryptsetup luksUUID /work/backing.img)" = {shlex.quote(expected_uuid)} ]\n'
        '[ ! -e "/dev/mapper/$dm" ]\n'
        'if dmsetup info "$dm" >/dev/null 2>&1; then echo "mapper already exists" >&2; exit 1; fi\n'
        'loop=$(losetup --find --show /work/backing.img)\n'
        'cryptsetup open --type=luks2 --key-file=- "$loop" "$dm"\n'
        "opened=1\n"
        'mkdir -p /mnt\n'
        'mount -o ro "/dev/mapper/$dm" /mnt\n'
        "mounted=1\n"
        "cat /mnt/marker.txt\n"
        "umount /mnt; mounted=0\n"
        'cryptsetup close "$dm"; opened=0\n'
        'losetup -d "$loop"; loop=""\n'
        "trap - EXIT\n"
    )
    res = run_owned_container(
        f"tre-manual-recover-{run_id}", run_id,
        ["-i", "--privileged", "-v", f"{backing_file}:/work/backing.img:ro", "-v", "/dev:/dev", "--entrypoint", "/bin/sh", CRYPTBRIDGE_IMAGE, "-c", script],
        stdin=passphrase, timeout=120,
    )
    require(res.returncode == 0, f"manual cryptsetup recovery failed (rc={res.returncode}): {res.stderr[-400:]}")
    require(res.stdout.strip() == expected_marker, "manual cryptsetup recovery marker mismatch")


def claim_doc(name: str) -> dict:
    return {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": name, "namespace": WORKLOAD_NS},
        "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "tre-luks", "resources": {"requests": {"storage": "64Mi"}}},
    }


def run_proof(image: str) -> int:
    global CRYPTBRIDGE_IMAGE
    CRYPTBRIDGE_IMAGE = image
    chart = render_chart(image)
    tmpdir = os.environ.get("TMPDIR")
    require(bool(tmpdir) and tmpdir != "/tmp", "TMPDIR must be set to a non-/tmp directory")
    require(pathlib.Path("/sys/module/dm_crypt").is_dir(), "/sys/module/dm_crypt not loaded; refusing plaintext fallback")

    run_id = uuid.uuid4().hex[:8]
    container = f"tre-cb-proof-{run_id}"
    passphrase = base64.b64encode(secrets.token_bytes(32)).decode()
    wrong_passphrase = base64.b64encode(secrets.token_bytes(32)).decode()
    marker = f"TRE-CRYPTBRIDGE-PROOF-{secrets.token_hex(16)}"
    print(f"info CryptBridge image={image}, chart={CHART.name} from the source tree (hostpath loop block; Cinder/Magnum/expansion NOT tested)")
    print(f"info passphrase: base64 random 32-byte key (len={len(passphrase)}); marker len={len(marker)}")

    base_loops, base_dms = host_device_inventory(run_id, "before")
    manifests = MANIFESTS_YAML.substitute(
        BACKING_NS=BACKING_NS, HP_DRIVER=HP_DRIVER, HOSTPATH_IMAGE=HOSTPATH_IMAGE,
        REGISTRAR_IMAGE=REGISTRAR_IMAGE, PROVISIONER_IMAGE=PROVISIONER_IMAGE, ATTACHER_IMAGE=ATTACHER_IMAGE,
        DRIVER_NS=DRIVER_NS, KEY_NS=KEY_NS, WORKLOAD_NS=WORKLOAD_NS,
    )

    with tempfile.TemporaryDirectory(prefix=f"tre-cb-proof-{run_id}-", dir=tmpdir) as tmp:
        work = pathlib.Path(tmp)
        backing_dir = work / "hostpath-data"
        backing_dir.mkdir(mode=0o755)
        main_err: BaseException | None = None
        cleanup_errors: list[str] = []
        k3s_cid, k3s_api_ready, k3s_removed, recovery_copy, luks_uuid, backing_pv_name = "", False, False, None, "", ""

        try:
            try:
                try:
                    k3s_cid = create_owned_container(
                        container, run_id,
                        ["--privileged", "--tmpfs", "/run", "--tmpfs", "/var/run",
                         "-v", f"{backing_dir}:/var/lib/csi-hostpath-data", K3S_IMAGE, "server",
                         "--disable=traefik,servicelb,metrics-server,local-storage,coredns", "--disable-helm-controller",
                         f"--pause-image={PAUSE_IMAGE}"],
                        timeout=180,
                    )
                    start_res = subprocess.run(["docker", "start", k3s_cid], text=True, capture_output=True, timeout=60, check=False)
                    require(start_res.returncode == 0, f"docker start {k3s_cid[:12]} failed: {start_res.stderr[-300:]}")
                    container = k3s_cid
                    k3s_exec(
                        container, "sh", "-ec",
                        "mkdir -p /run/udev /var/lib/cryptbridge /var/lib/csi-hostpath-data; mount --make-rshared /; "
                        "mount --bind /var/lib/cryptbridge /var/lib/cryptbridge; mount --make-rshared /var/lib/cryptbridge; "
                        "mount --bind /var/lib/csi-hostpath-data /var/lib/csi-hostpath-data; mount --make-rshared /var/lib/csi-hostpath-data",
                    )
                    wait_until("k3s API", lambda: k3s_exec(container, "kubectl", "get", "--raw", "/readyz", check=False).returncode == 0, timeout=180)
                    k3s_api_ready = True
                    k3s_exec(container, "sh", "-ec", "mount --make-rshared /var/lib/kubelet 2>/dev/null || true")
                    wait_until("k3s Ready", lambda: any(c["type"] == "Ready" and c["status"] == "True" for n in get_json(container, "nodes").get("items", []) for c in n.get("status", {}).get("conditions", [])), timeout=120)
                    load_local_image(container, image)
                    apply_yaml(container, manifests)
                    apply_yaml(container, chart, namespace=DRIVER_NS)
                    apply_yaml(container, [secret_doc(passphrase)], redact=True)
                    k3s_exec(container, "kubectl", "-n", BACKING_NS, "rollout", "status", "ds/csi-hostpathplugin", "--timeout=180s", timeout=190)
                    k3s_exec(container, "kubectl", "-n", DRIVER_NS, "rollout", "status", "deploy/cryptbridge-controller", "--timeout=180s", timeout=190)
                    k3s_exec(container, "kubectl", "-n", DRIVER_NS, "rollout", "status", "ds/cryptbridge-node", "--timeout=180s", timeout=190)
                    wait_until("CSI drivers registered", lambda: {d.get("name") for i in get_json(container, "csinodes").get("items", []) for d in i.get("spec", {}).get("drivers") or []} >= {HP_DRIVER, CB_DRIVER}, timeout=90)

                    apply_yaml(container, [claim_doc(PVC_NAME)])
                    wait_until("PVC Bound", lambda: get_json(container, "-n", WORKLOAD_NS, "pvc", PVC_NAME).get("status", {}).get("phase") == "Bound", timeout=180)
                    outer_pv_name = get_json(container, "-n", WORKLOAD_NS, "pvc", PVC_NAME)["spec"]["volumeName"]
                    outer_pv = get_json(container, "pv", outer_pv_name)
                    require(outer_pv["spec"]["csi"]["driver"] == CB_DRIVER, "outer PV driver mismatch")
                    cb_id = outer_pv["spec"]["csi"]["volumeHandle"]
                    cv = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)
                    luks_uuid, backing_pv_name = cv["spec"]["uuid"], cv["status"]["pv"]
                    backing_pv = get_json(container, "pv", backing_pv_name)
                    require(backing_pv["spec"]["csi"]["driver"] == HP_DRIVER, "backing PV driver mismatch")
                    backing_handle = backing_pv["spec"]["csi"]["volumeHandle"]
                    backing_file = backing_dir / backing_handle

                    # 1. Live dm-crypt LUKS2 mapping matched by slave loop BACK-MAJ:MIN and BACK-INO.
                    apply_yaml(container, [restricted_pod("writer", f"printf '%s\\n' {shlex.quote(marker)} > /data/marker.txt && sync && sleep 300")])
                    wait_until("writer Ready", lambda: any(c["type"] == "Ready" and c["status"] == "True" for c in get_json(container, "-n", WORKLOAD_NS, "pod", "writer").get("status", {}).get("conditions", [])), timeout=180)
                    wait_until("marker written", lambda: k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "exec", "writer", "--", "cat", "/data/marker.txt", check=False).stdout.strip() == marker, timeout=60)
                    cv_live = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)
                    require(cv_live["status"].get("init") == "ready" and cv_live["status"].get("fsInit") == "ready", "CryptVolume init/fsInit not ready")
                    writer_dev = k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "exec", "writer", "--", "sh", "-ec", "awk '$5 == \"/data\" {print $3; exit}' /proc/self/mountinfo").stdout.strip()
                    node_pod = get_json(container, "-n", DRIVER_NS, "pods", "-l", "app=cryptbridge-node")["items"][0]["metadata"]["name"]
                    trace_cmd = (
                        f"set -eu; cb={shlex.quote(cb_id)}; exp=/var/lib/cryptbridge/exports/{shlex.quote(cb_id)}/{cv_live['status']['epoch']}/device; "
                        'hex_to_mm() { h=$(stat -L -c "%t:%T" "$1"); printf "%d:%d" "0x${h%:*}" "0x${h#*:}"; }; '
                        'm_mm=$(hex_to_mm "/dev/mapper/$cb"); dm_uuid=$(cat "/sys/dev/block/$m_mm/dm/uuid"); '
                        'slave=$(ls "/sys/dev/block/$m_mm/slaves"); s_mm=$(cat "/sys/dev/block/$m_mm/slaves/$slave/dev"); '
                        'e_mm=$(hex_to_mm "$exp"); '
                        'printf "MAPPER=%s\\nDM_UUID=%s\\nSLAVE=%s\\nSLAVE_MM=%s\\nEXPORT_MM=%s\\n" "$m_mm" "$dm_uuid" "$slave" "$s_mm" "$e_mm"'
                    )
                    trace = dict(ln.split("=", 1) for ln in k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "sh", "-ec", trace_cmd).stdout.strip().splitlines() if "=" in ln)
                    require(writer_dev == trace.get("MAPPER"), f"writer /data {writer_dev!r} != mapper {trace.get('MAPPER')!r}")
                    require(trace.get("DM_UUID") == f"CRYPT-LUKS2-{luks_uuid.replace('-', '')}-{cb_id}", f"dm/uuid mismatch: {trace.get('DM_UUID')!r}")
                    require(trace.get("SLAVE_MM") == trace.get("EXPORT_MM"), f"slave {trace.get('SLAVE_MM')} != export {trace.get('EXPORT_MM')}")
                    loop_info = json.loads(k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "losetup", "-J", "-O", "BACK-MAJ:MIN,BACK-INO,BACK-FILE", f"/dev/{trace['SLAVE']}").stdout)["loopdevices"][0]
                    loop_maj, loop_min = (int(x.strip()) for x in str(loop_info["back-maj:min"]).split(":"))
                    loop_ino, loop_path = int(loop_info["back-ino"]), str(loop_info["back-file"])
                    live_st = backing_file.lstat()
                    require(live_st.st_size == EXPECTED_BACKING_BYTES, f"live backing size {live_st.st_size} != {EXPECTED_BACKING_BYTES}")
                    require((loop_maj, loop_min, int(loop_ino)) == (os.major(live_st.st_dev), os.minor(live_st.st_dev), live_st.st_ino), f"loop backing ({loop_maj}:{loop_min} ino={loop_ino}) != host file ({os.major(live_st.st_dev)}:{os.minor(live_st.st_dev)} ino={live_st.st_ino})")
                    cs_status = k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "cryptsetup", "status", cb_id).stdout
                    require("type:    LUKS2" in cs_status and "aes-xts-plain64" in cs_status and "512 bits" in cs_status, f"unexpected cryptsetup status: {cs_status}")
                    dm_status = k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "dmsetup", "status", cb_id).stdout
                    require(" crypt " in dm_status or dm_status.strip().endswith(" crypt"), f"unexpected dmsetup status: {dm_status}")
                    print(f"ok   live dm-crypt LUKS2 mapping active: writer /data ({writer_dev}) -> /dev/mapper/{cb_id} (aes-xts-plain64 512-bit, dm/uuid match) -> {trace['SLAVE']} (BACK-MAJ:MIN={loop_maj}:{loop_min} BACK-INO={loop_ino} matches host backing file, loop path {loop_path})")

                    # 2. Detach, verify marker absent from raw bytes and valid LUKS2 header.
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "writer", "--wait=true", "--timeout=90s")
                    wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                    detach_st = backing_file.lstat()
                    require((detach_st.st_dev, detach_st.st_ino, detach_st.st_size) == (live_st.st_dev, live_st.st_ino, EXPECTED_BACKING_BYTES), "backing file identity changed after detach")
                    raw_bytes = backing_file.read_bytes()
                    require(raw_bytes[:6] == b"LUKS\xba\xbe" and marker.encode() not in raw_bytes, "backing file missing LUKS2 magic or contains plaintext marker")
                    dump_res = run_owned_container(
                        f"tre-dump-{run_id}", run_id,
                        ["-v", f"{backing_file}:/work/backing.img:ro", "--entrypoint", "/bin/sh", CRYPTBRIDGE_IMAGE, "-ec",
                         "cryptsetup luksUUID /work/backing.img; echo '===JSON==='; cryptsetup luksDump --dump-json-metadata /work/backing.img"],
                        timeout=60,
                    )
                    require(dump_res.returncode == 0, f"luksDump failed (rc={dump_res.returncode}): {dump_res.stderr[-300:]}")
                    got_uuid, json_part = dump_res.stdout.split("===JSON===", 1)
                    require(got_uuid.strip() == luks_uuid, f"luksUUID {got_uuid.strip()!r} != {luks_uuid!r}")
                    meta = json.loads(json_part)
                    seg0 = (meta.get("segments") or {}).get("0") or {}
                    require(len(meta.get("segments") or {}) == 1 and seg0.get("offset") == str(LUKS_HEADER_BYTES) and seg0.get("encryption") == "aes-xts-plain64", f"unexpected LUKS2 segment: {seg0}")
                    require(any(ks.get("key_size") == 64 for ks in (meta.get("keyslots") or {}).values()), "missing 512-bit LUKS2 keyslot")
                    print(f"ok   detached (CR node/stage cleared, helper + outer/backing VAs absent, dmsetup ls exit 0 without {cb_id}); same backing file (ino={detach_st.st_ino}, {len(raw_bytes)} bytes) has valid LUKS2 header (uuid match, aes-xts-plain64, 512-bit, offset={LUKS_HEADER_BYTES}) and zero occurrences of marker")

                    # 3. Wrong passphrase and missing Secret refused.
                    apply_yaml(container, [secret_doc(wrong_passphrase)], redact=True)
                    apply_yaml(container, [restricted_pod("wrong-key", "cat /data/marker.txt")])
                    wrong_uid = get_json(container, "-n", WORKLOAD_NS, "pod", "wrong-key")["metadata"]["uid"]
                    wait_until("wrong passphrase FailedMount", lambda: find_pod_event(container, wrong_uid, "FailedMount", "cannot unlock") is not None, timeout=120)
                    assert_pod_pending(get_json(container, "-n", WORKLOAD_NS, "pod", "wrong-key"), "wrong-key")
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "wrong-key", "--force", "--grace-period=0")
                    wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)

                    k3s_exec(container, "kubectl", "-n", KEY_NS, "delete", "secret", SECRET_NAME, redact=True)
                    apply_yaml(container, [restricted_pod("missing-key", "cat /data/marker.txt")])
                    missing_uid = get_json(container, "-n", WORKLOAD_NS, "pod", "missing-key")["metadata"]["uid"]
                    wait_until("missing Secret FailedMount", lambda: find_pod_event(container, missing_uid, "FailedMount", SECRET_NAME, "not found") is not None, timeout=120)
                    assert_pod_pending(get_json(container, "-n", WORKLOAD_NS, "pod", "missing-key"), "missing-key")
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "missing-key", "--force", "--grace-period=0")
                    wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                    print(f"ok   wrong passphrase ('cannot unlock') and missing Secret ('{SECRET_NAME}' 'not found') refused (Pod-UID FailedMount; pods sampled Pending with no start observed in available statuses)")

                    # 4. Right passphrase recovers marker.
                    apply_yaml(container, [secret_doc(passphrase)], redact=True)
                    apply_yaml(container, [restricted_pod("reader", "cat /data/marker.txt")])
                    wait_until("reader Succeeded", lambda: get_json(container, "-n", WORKLOAD_NS, "pod", "reader").get("status", {}).get("phase") == "Succeeded", timeout=180)
                    require(k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "logs", "reader").stdout.strip() == marker, "marker mismatch after restore")
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "reader", "--wait=true", "--timeout=90s")
                    wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                    print("ok   restored right passphrase mounted volume and read exact marker back")

                    # 8. The helper pod is protected, and its loss is reported.
                    def pod_ready(name: str) -> bool:
                        return any(c["type"] == "Ready" and c["status"] == "True" for c in get_json(container, "-n", WORKLOAD_NS, "pod", name).get("status", {}).get("conditions", []))

                    def helpers() -> list[str]:
                        return [p["metadata"]["name"] for p in get_json(container, "-n", DRIVER_NS, "pods", "-l", f"{CB_DRIVER}/volume={cb_id}")["items"]]

                    apply_yaml(container, [restricted_pod("drained", "sleep 600")])
                    wait_until("drained Ready", lambda: pod_ready("drained"), timeout=180)
                    k8s_node = get_json(container, "nodes")["items"][0]["metadata"]["name"]
                    with subprocess.Popen(
                        ["docker", "exec", container, "kubectl", "drain", k8s_node, "--ignore-daemonsets", "--delete-emptydir-data", f"--pod-selector={CB_DRIVER}/helper", "--timeout=170s"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                    ) as drain:
                        time.sleep(15)
                        waiting = drain.poll() is None and len(helpers()) == 1
                        k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "drained", "--wait=true", "--timeout=90s")
                        drain_out = drain.communicate(timeout=200)[0]
                    k3s_exec(container, "kubectl", "uncordon", k8s_node)
                    require(waiting and "disruption budget" in drain_out, f"drain did not wait for the helper pod: {drain_out[-400:]}")
                    require(drain.returncode == 0, f"drain did not finish: {drain_out[-400:]}")
                    wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                    print("ok   kubectl drain waited for the budget of the helper pod while the volume was mounted, and finished after the workload was gone")

                    apply_yaml(container, [restricted_pod("helper-loss", "sleep 600")])
                    wait_until("helper-loss Ready", lambda: pod_ready("helper-loss"), timeout=180)
                    helper = helpers()[0]
                    refused = k3s_exec(container, "kubectl", "-n", DRIVER_NS, "delete", "pod", helper, "--wait=false", check=False)
                    require(refused.returncode != 0 and "keeps an encrypted volume attached" in refused.stdout, f"helper deletion was not refused: {refused.stdout[-300:]}")

                    def write() -> bool:
                        return k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "exec", "helper-loss", "--", "dd", "if=/dev/zero", "of=/data/late", "bs=4k", "count=1", "conv=fsync", check=False).returncode == 0

                    def mapping() -> str:
                        return k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "dmsetup", "table", cb_id, redact=True).stdout

                    def record() -> dict:
                        return get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)

                    require(write(), "cannot write before the helper is lost")
                    before_loss = mapping()
                    run_shell(container, "\n".join(readme_commands("Delete a helper pod by hand", namespace=DRIVER_NS, helper_pod=helper)))
                    wait_until("status.helperLost", lambda: record()["status"].get("helperLost") is True, timeout=60)
                    time.sleep(12)  # Two rounds of the controller.
                    events = [e for e in get_json(container, "-n", DRIVER_NS, "events", "--field-selector", f"involvedObject.uid={record()['metadata']['uid']}")["items"] if e["reason"] == "HelperPodLost"]
                    require(len(events) == 1 and helper in events[0]["message"], f"expected one HelperPodLost event, got {len(events)}")
                    require(helpers() == [], "a helper pod replaced the one whose UID is recorded")
                    require(record()["status"].get("stage") == "staged" and mapping() == before_loss and write(), "the driver touched the open volume")
                    [release] = readme_commands("Release one volume after a restart of its node", namespace_of_the_driver=DRIVER_NS, namespace_of_the_claim=WORKLOAD_NS, name_of_the_claim=PVC_NAME)
                    no_pod_check = "\n".join(ln for ln in release.splitlines() if not ln.startswith(("claims=", 'case " $claims "')))
                    stops_at(container, release, "a pod uses the claim")
                    stops_at(container, no_pod_check, "the volume is open")
                    require(record()["status"].get("stage") == "staged" and not record()["status"].get("detaching"), "a refused release changed the record")
                    lost = "helper pod of this volume was lost"
                    apply_yaml(container, [restricted_pod("late", "cat /data/marker.txt")])
                    late_uid = get_json(container, "-n", WORKLOAD_NS, "pod", "late")["metadata"]["uid"]
                    wait_until("publish refusal", lambda: find_pod_event(container, late_uid, "FailedMount", lost) is not None, timeout=120)
                    assert_pod_pending(get_json(container, "-n", WORKLOAD_NS, "pod", "late"), "late")
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "late", "helper-loss", "--wait=true", "--timeout=90s")
                    wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                    apply_yaml(container, [restricted_pod("reader", "cat /data/marker.txt")])
                    reader_uid = get_json(container, "-n", WORKLOAD_NS, "pod", "reader")["metadata"]["uid"]
                    wait_until("stage refusal", lambda: find_pod_event(container, reader_uid, "FailedMount", lost) is not None, timeout=120)
                    assert_pod_pending(get_json(container, "-n", WORKLOAD_NS, "pod", "reader"), "reader")
                    run_shell(container, "\n".join(readme_commands("When the helper pod is lost", namespace=DRIVER_NS, volume_ID=cb_id)))
                    wait_until("reader after loss Succeeded", lambda: get_json(container, "-n", WORKLOAD_NS, "pod", "reader").get("status", {}).get("phase") == "Succeeded", timeout=180)
                    require(k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "logs", "reader").stdout.strip() == marker, "marker mismatch after helper loss")
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "reader", "--wait=true", "--timeout=90s")
                    wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                    print("ok   deleting the active helper pod was refused; after a confirmed deletion the record was marked with one event, no helper replaced it, the open volume kept its mapping and accepted a synced write, and new pods were refused until the mark was cleared; then the marker was read")

                    # What a restarted node leaves behind: a record of an open volume without a
                    # helper pod. The recorded UID keeps the controller from making another one.
                    gone = "/var/lib/kubelet/tre-proof-gone"
                    left_behind = {"node": k8s_node, "stage": "staged", "path": gone, "helperUID": "gone", "helperLost": True}
                    detach_done = {"node": None, "stage": None, "path": None, "helperUID": None, "detaching": None, "helperLost": None}

                    def on_node(script: str) -> None:
                        k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "sh", "-ec", script)

                    stops_at(container, release, "nothing to release")
                    patch_record(container, cb_id, left_behind)
                    for opened, closed in (
                        (f"dmsetup create {cb_id} --notable --noudevsync", f"dmsetup remove --noudevsync {cb_id}"),
                        (f"mkdir {gone}; mount -t tmpfs none {gone}", f"umount {gone}; rmdir {gone}"),
                    ):
                        on_node(opened)
                        try:
                            stops_at(container, release, "the volume is open")
                        finally:
                            on_node(closed)
                    require(record()["status"].get("stage") == "staged" and not record()["status"].get("detaching"), "a refused release changed the record")

                    # The detach completes between the checks and the patch.
                    patch_line = 'kubectl -n "$namespace" patch cryptvolume'
                    require(release.count(patch_line) == 1, "the release does not have one patch")
                    detach = f"kubectl --as=system:serviceaccount:{DRIVER_NS}:cryptbridge-controller -n {DRIVER_NS} patch cryptvolume {cb_id} --subresource=status --type=merge -p {shlex.quote(json.dumps({'status': detach_done}))}"
                    stops_at(container, release.replace(patch_line, f"{detach}\n{patch_line}"), "Conflict")
                    require(not any(record()["status"].get(field) for field in detach_done), "a late release changed the record of a detached volume")
                    stops_at(container, release, "nothing to release")

                    patch_record(container, cb_id, left_behind)
                    run_shell(container, release)
                    released = record()["status"]
                    require(not released.get("stage") and not released.get("path") and released.get("detaching") is True, "the release did not clear the record")
                    patch_record(container, cb_id, detach_done)
                    wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                    print("ok   the README's release of one volume refused while a pod used the claim, with only a mapper, with only a mount, and after a detach during its checks (Conflict), and cleared the record of a volume that was not open")

                    def disposal(claim: str) -> list[str]:
                        blocks = readme_commands("Dispose of a volume", namespace_of_the_driver=DRIVER_NS, namespace_of_the_claim=WORKLOAD_NS, name_of_the_claim=claim)
                        require(len(blocks) == 3, "the disposal does not have the three command blocks of steps 2, 4 and 6")
                        return blocks

                    # A bound PV with the handle of this volume, once of another driver, once another PV.
                    for name, csi_driver, reason in (("tre-proof-driver", "other.csi.test", "other.csi.test"), ("tre-proof-copy", CB_DRIVER, "tre-proof-copy")):
                        claim = claim_doc(name)
                        claim["spec"].update(storageClassName="", volumeName=name)
                        apply_yaml(container, [
                            {"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": name}, "spec": {
                                "capacity": {"storage": "64Mi"}, "accessModes": ["ReadWriteOnce"], "persistentVolumeReclaimPolicy": "Retain",
                                "claimRef": {"namespace": WORKLOAD_NS, "name": name}, "csi": {"driver": csi_driver, "volumeHandle": cb_id}}},
                            claim,
                        ])
                        wait_until(f"{name} Bound", lambda: get_json(container, "-n", WORKLOAD_NS, "pvc", name).get("status", {}).get("phase") == "Bound", timeout=60)
                        for heading in ("Dispose of a volume", "Release one volume after a restart of its node"):
                            checks = readme_commands(heading, namespace_of_the_driver=DRIVER_NS, namespace_of_the_claim=WORKLOAD_NS, name_of_the_claim=name)[0]
                            stops_at(container, checks, reason)
                        k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pvc", name, "--timeout=60s")
                        k3s_exec(container, "kubectl", "delete", "pv", name, "--timeout=60s")
                    print("ok   release and disposal stopped at a PV of another driver and at another PV, both with the handle of this volume")

                    # 5. Damaged LUKS2 header refused without reformatting (hashes before/after).
                    recovery_copy = work / "offline-recovery.img"
                    recovery_copy.write_bytes(backing_file.read_bytes())
                    k3s_exec(container, "sh", "-ec", f"dd if=/dev/zero of={shlex.quote(f'/var/lib/csi-hostpath-data/{backing_handle}')} bs=1M count=4 conv=notrunc status=none && sync")
                    damaged_before = backing_file.read_bytes()
                    require(damaged_before[:6] == b"\x00" * 6, "header zeroing failed")
                    before_full, before_payload = hashlib.sha256(damaged_before).hexdigest(), hashlib.sha256(damaged_before[LUKS_HEADER_BYTES:]).hexdigest()
                    apply_yaml(container, [restricted_pod("damaged-header", "cat /data/marker.txt")])
                    damaged_uid = get_json(container, "-n", WORKLOAD_NS, "pod", "damaged-header")["metadata"]["uid"]
                    wait_until("damaged header refusal", lambda: find_pod_event(container, damaged_uid, "FailedMount", "LUKS initialization is incomplete; refusing to reformat") is not None, timeout=120)
                    assert_pod_pending(get_json(container, "-n", WORKLOAD_NS, "pod", "damaged-header"), "damaged-header")
                    require(get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)["status"].get("init") == "ready", "status.init changed")
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "damaged-header", "--force", "--grace-period=0")
                    wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                    damaged_after = backing_file.read_bytes()
                    require(hashlib.sha256(damaged_after).hexdigest() == before_full and hashlib.sha256(damaged_after[LUKS_HEADER_BYTES:]).hexdigest() == before_payload, "damaged file or payload changed")
                    print("ok   damaged LUKS2 header refused without reformatting (Pod-UID FailedMount; sampled Pending; status.init=ready; full-file and payload [16MiB:] SHA-256 identical before/after)")

                    # 7. A restored control plane: other fields than the API server would accept.
                    rollback = patch_record(container, cb_id, {"init": None, "fsInit": None}, check=False)
                    require(rollback.returncode != 0 and "cannot go back" in rollback.stdout, f"the API server accepted a rollback of status.init: {rollback.stdout[-300:]}")
                    def disposal_checks(claim: str) -> tuple[bool, str]:
                        res = run_shell(container, disposal(claim)[0], check=False)
                        return res.returncode == 0, res.stdout

                    rules = "/spec/versions/0/schema/openAPIV3Schema/properties/status/x-kubernetes-validations"
                    k3s_exec(container, "kubectl", "patch", "crd", f"cryptvolumes.{CB_DRIVER}", "--type=json", "-p", json.dumps([{"op": "remove", "path": rules}]))
                    for name, status, message in (
                        ("other-disk", {"handle": "00000000-0000-0000-0000-000000000000"}, "not the recorded backing volume"),
                        ("restored-record", {"handle": backing_handle, "init": None, "fsInit": None}, "backing device is not empty"),
                    ):
                        wait_until("CRD without rules", lambda: patch_record(container, cb_id, status, check=False).returncode == 0, timeout=30)
                        apply_yaml(container, [restricted_pod(name, "cat /data/marker.txt")])
                        uid = get_json(container, "-n", WORKLOAD_NS, "pod", name)["metadata"]["uid"]
                        wait_until(f"{name} refusal", lambda: find_pod_event(container, uid, "FailedMount", message) is not None, timeout=120)
                        assert_pod_pending(get_json(container, "-n", WORKLOAD_NS, "pod", name), name)
                        k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", name, "--force", "--grace-period=0")
                        wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                        passed, output = disposal_checks(PVC_NAME)
                        same_disk = status["handle"] == backing_handle
                        require(passed == same_disk and (f"volume at the provider: {backing_handle}" in output) == same_disk, f"{name}: wrong result of the disposal checks: {output[-300:]}")
                    passed, output = disposal_checks("no-such-claim")
                    require(not passed and "volume at the provider" not in output, "the disposal checks passed without a claim")
                    after = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)["status"]
                    require(not after.get("init") and not after.get("fsInit"), "refusal changed status.init or status.fsInit")
                    require(hashlib.sha256(backing_file.read_bytes()).hexdigest() == before_full, "disk changed under a restored record")
                    apply_yaml(container, chart, namespace=DRIVER_NS)
                    print("ok   the API server refused a rollback of status.init; with its rules removed, a record of another disk ('not the recorded backing volume') and one without init/fsInit ('backing device is not empty') were refused (full-file SHA-256 identical); the disposal checks stopped at the record of another disk and at a missing claim")

                    # 9. The driver deletes nothing. The README's disposal removes everything.
                    k3s_exec(container, "kubectl", "patch", "pv", outer_pv_name, "--type=merge", "-p", '{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}')
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pvc", PVC_NAME, "--wait=true", "--timeout=90s")
                    outer_uid = get_json(container, "pv", outer_pv_name)["metadata"]["uid"]
                    wait_until("refused DeleteVolume", lambda: any(e["reason"] == "VolumeFailedDelete" and "the driver deletes no volume" in e["message"] for e in get_json(container, "events", "-A", "--field-selector", f"involvedObject.uid={outer_uid}")["items"]), timeout=120)
                    time.sleep(12)
                    outer_phase = get_json(container, "pv", outer_pv_name)["status"]["phase"]
                    require(outer_phase == "Released", f"outer PV is {outer_phase}, not Released as the README says")
                    kept = get_json(container, "-n", DRIVER_NS, "pvc", cb_id)
                    require(kept["status"]["phase"] == "Bound" and not kept["metadata"].get("deletionTimestamp"), "backing PVC is not Bound")
                    require(get_json(container, "pv", backing_pv_name)["status"]["phase"] == "Bound", "backing PV is not Bound")
                    require(not record()["metadata"].get("deletionTimestamp"), "the record is being deleted")
                    require(hashlib.sha256(backing_file.read_bytes()).hexdigest() == before_full, "disk changed after its claim was deleted")
                    print(f"ok   with Delete on the outer PV, deleting the claim left the outer PV {outer_phase} with VolumeFailedDelete, and backing PV, PVC, record and disk as they were (SHA-256 identical)")

                    def dispose(blocks: list[str], volume: str, handle: str) -> None:
                        """Steps 2 to 6 of the README, in its order and in one shell."""
                        disk = backing_dir / handle
                        with OperatorShell(container) as shell:
                            output = shell.run(blocks[0])
                            require(f"volume at the provider: {handle}\n" in output and not path_absent(disk), f"step 2 does not name the disk {handle}: {output[-300:]}")
                            shell.run(blocks[1])
                            wait_until("backing file absent (lstat)", lambda: path_absent(disk), timeout=30)
                            require(get_json(container, "-n", DRIVER_NS, "cryptvolume", volume)["status"].get("handle") == handle, "the record was gone before step 6")
                            shell.run(blocks[2])

                    def without(blocks: list[str], *names: str) -> list[str]:
                        """Leave out the lines that the README says to leave out."""
                        return ["\n".join(ln for ln in block.splitlines() if not any(name in ln for name in names) or 'case " $attached "' in ln) for block in blocks]

                    def second_volume() -> tuple[str, str, str]:
                        apply_yaml(container, [claim_doc("tre-proof-dispose")])
                        wait_until("second PVC Bound", lambda: get_json(container, "-n", WORKLOAD_NS, "pvc", "tre-proof-dispose").get("status", {}).get("phase") == "Bound", timeout=180)
                        outer = get_json(container, "-n", WORKLOAD_NS, "pvc", "tre-proof-dispose")["spec"]["volumeName"]
                        outer_spec = get_json(container, "pv", outer)["spec"]
                        require(outer_spec["persistentVolumeReclaimPolicy"] == "Retain", "the chart's default class does not retain")
                        volume = outer_spec["csi"]["volumeHandle"]
                        backing = get_json(container, "pv", get_json(container, "-n", DRIVER_NS, "pvc", volume)["spec"]["volumeName"])["spec"]
                        return outer, volume, backing["csi"]["volumeHandle"]

                    def objects() -> list[tuple[str, str]]:
                        return [(o["metadata"]["uid"], o["metadata"]["resourceVersion"]) for o in get_json(container, "-A", "pv,pvc,cryptvolumes")["items"]]

                    # The claim is gone, so the README says to set the PV and to leave out its lines.
                    blocks = without(disposal(PVC_NAME), '$claim"', "$claim_uid")
                    dispose([f"outer={shlex.quote(outer_pv_name)}\n{blocks[0]}", *blocks[1:]], cb_id, backing_handle)
                    _, second_id, second_handle = second_volume()
                    blocks, before = disposal("tre-proof-dispose"), objects()
                    for uid in ("claim_uid", "outer_uid", "pvc_uid", "pv_uid", "record_uid"):
                        stops_at(container, f"{blocks[0]}\n{uid}=replaced\n{blocks[1]}", "replaced")
                    stops_at(container, f"{blocks[0]}\nrecord_uid=replaced\n{blocks[2]}", "replaced")
                    require(objects() == before, "a disposal of replaced objects changed something")
                    dispose(blocks, second_id, second_handle)
                    outer, third_id, third_handle = second_volume()
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pvc", "tre-proof-dispose", "--timeout=60s")
                    k3s_exec(container, "kubectl", "delete", "pv", outer, "--timeout=60s")
                    blocks = without(disposal("tre-proof-dispose"), '$claim"', "$claim_uid", "$outer")
                    dispose([f"outer=none\nid={third_id}\n{blocks[0]}", *blocks[1:]], third_id, third_handle)
                    require(get_json(container, "pv")["items"] == [] and get_json(container, "-n", DRIVER_NS, "cryptvolumes,pvc")["items"] == [], "the disposal left something behind")
                    print("ok   the disposal of the README removed outer PV, backing PVC, backing PV, backing file and, only after the file was gone, the record: with a claim, without it, and without claim and outer PV. It stopped before any change if one of the five UIDs was another one")
                except BaseException as err:
                    main_err = err
            finally:
                if k3s_cid and k3s_api_ready:
                    for label, cmd in (
                        ("pod cleanup", ("kubectl", "-n", WORKLOAD_NS, "delete", "pods", "--all", "--wait=true", "--timeout=60s")),
                        ("pvc cleanup", ("kubectl", "-n", WORKLOAD_NS, "delete", "pvc", "--all", "--wait=true", "--timeout=60s")),
                    ):
                        try:
                            k3s_exec(k3s_cid, *cmd, check=True)
                        except BaseException as err:
                            cleanup_errors.append(f"{label}: {err}")
                    try:
                        # The loop devices of the host are free only after the detach.
                        wait_until("volumes detached", lambda: get_json(k3s_cid, "volumeattachments")["items"] == [], timeout=90)
                    except BaseException as err:
                        cleanup_errors.append(f"detach: {err}")
                if k3s_cid:
                    try:
                        remove_owned_container(k3s_cid)
                        k3s_removed = True
                    except BaseException as err:
                        cleanup_errors.append(f"container cleanup: {err}")

            # 6. Manual offline recovery after k3s removal.
            if main_err is None and k3s_removed and recovery_copy is not None:
                try:
                    manual_cryptsetup_recovery(recovery_copy, passphrase, marker, luks_uuid, run_id)
                    print("ok   after k3s removal, manual cryptsetup + passphrase on intact copy read exact marker")
                except BaseException as err:
                    main_err = err
        finally:
            # Detect new host loop or dm entries vs baseline (not full equality); never detach other host devices.
            try:
                post_loops, post_dms = host_device_inventory(run_id, "after")
                added_loops, added_dms = sorted(post_loops - base_loops), sorted(post_dms - base_dms)
                if added_loops or added_dms:
                    cleanup_errors.append(f"new host devices remain after teardown (not detached): loops={added_loops} dms={added_dms}")
            except BaseException as err:
                cleanup_errors.append(f"final inventory check: {err}")

        if cleanup_errors:
            msg = "; ".join(cleanup_errors)
            raise (RuntimeError(f"{main_err} (cleanup errors: {msg})") if main_err is not None else RuntimeError(f"FAIL: cleanup errors: {msg}"))
        if main_err is not None:
            raise main_err
        print("info host losetup/dmsetup inventory check found no new entries vs baseline after teardown")

    print("PASS all CryptBridge CSI live dm-crypt encryption checks")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Live proof of CryptBridge CSI encryption in disposable k3s.")
    parser.add_argument("--image", required=True, help="local Docker image built from images/cryptbridge-csi/src, as <repository>:<tag>")
    raise SystemExit(run_proof(parser.parse_args().image))
