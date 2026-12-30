#!/usr/bin/env python3
"""Live proof of CryptBridge CSI LUKS2/dm-crypt encryption in disposable k3s.

REQUIRES A PRIVILEGED DOCKER CONTAINER AND KERNEL dm_crypt SUPPORT.
Must run on a host where NO OTHER PROOF RUNS AT THE SAME TIME.
Not wired into CI (see .github/workflows/ci.yml).

Every container image named in this script is pinned by immutable `@sha256:`
digest (including k3s's `--pause-image` launch flag; k3s runs with unused
add-ons disabled and images are not re-checked at runtime).

Evaluates CryptBridge CSI (https://github.com/cryptbridge-csi/cryptbridge-csi)
using the published image referenced by commit
c0b3e12c2359f05d762b8b294258a3405a2f235e (`dev-774bd11@sha256:32cb0dbc...`;
that tag does not resolve in the published git history, so any shared-cluster
trial must use an attested build from reviewed source) with a minimal
hand-written subset of its Helm chart (no resizer/liveness sidecars, selectors,
tolerations, probes, limits, or CRD keep annotation; helper CPU 50m; Delete
reclaim on this throwaway fixture), inside disposable k3s over loop-backed
`hostpath.csi.k8s.io` block volumes.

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

With `--image <local image>` the proof runs a build of `images/cryptbridge-csi/src`
from the local Docker instead of the published upstream image, and also checks:
  7. With the header still damaged and `status.init`/`fsInit` cleared, as in a
     restored older record, the volume is refused and its SHA-256 is unchanged.
     The upstream image would run `luksFormat` here.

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
import secrets
import shlex
import string
import subprocess
import tempfile
import time
import uuid

import yaml

K3S_IMAGE = "rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a"
PAUSE_IMAGE = "registry.k8s.io/pause:3.10@sha256:7c38f24774e3cbd906d2d33c38354ccf787635581c122965132c9bd309754d4a"
CRYPTBRIDGE_COMMIT = "c0b3e12c2359f05d762b8b294258a3405a2f235e"
CRYPTBRIDGE_IMAGE = "docker.io/webberhuang/cryptbridge-csi:dev-774bd11@sha256:32cb0dbc090cc34fdac4fa89de6a7e3ac54fa9e240ee35d039afbdaf04a38617"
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
{apiVersion: v1, kind: ServiceAccount, metadata: {name: cryptbridge-controller, namespace: $DRIVER_NS}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: cryptbridge-node, namespace: $DRIVER_NS}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: cryptbridge-helper, namespace: $DRIVER_NS}, automountServiceAccountToken: false}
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
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cryptbridge-controller}
rules:
  - {apiGroups: [""], resources: [persistentvolumes], verbs: [get, list, watch, create, update, patch, delete]}
  - {apiGroups: [""], resources: [persistentvolumeclaims, persistentvolumeclaims/status], verbs: [get, list, watch, update, patch]}
  - {apiGroups: [""], resources: [nodes], verbs: [get, list, watch]}
  - {apiGroups: [""], resources: [events], verbs: [get, list, watch, create, update, patch]}
  - {apiGroups: [storage.k8s.io], resources: [storageclasses, csidrivers, csinodes], verbs: [get, list, watch]}
  - {apiGroups: [storage.k8s.io], resources: [volumeattachments, volumeattachments/status], verbs: [get, list, watch, update, patch]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: cryptbridge-controller}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cryptbridge-controller}, subjects: [{kind: ServiceAccount, name: cryptbridge-controller, namespace: $DRIVER_NS}]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: cryptbridge-controller, namespace: $DRIVER_NS}
rules:
  - {apiGroups: [$CB_DRIVER], resources: [cryptvolumes], verbs: [get, list, watch, create, update, patch, delete]}
  - {apiGroups: [""], resources: [persistentvolumeclaims, pods], verbs: [get, list, watch, create, update, patch, delete]}
  - {apiGroups: [policy], resources: [poddisruptionbudgets], verbs: [get, list, watch, create, delete]}
  - {apiGroups: [coordination.k8s.io], resources: [leases], verbs: [get, list, watch, create, update, patch, delete]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: cryptbridge-controller, namespace: $DRIVER_NS}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: cryptbridge-controller}, subjects: [{kind: ServiceAccount, name: cryptbridge-controller, namespace: $DRIVER_NS}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: cryptbridge-node, namespace: $DRIVER_NS}, rules: [{apiGroups: [$CB_DRIVER], resources: [cryptvolumes], verbs: [get, update, patch]}, {apiGroups: [""], resources: [pods], verbs: [get]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: cryptbridge-node, namespace: $DRIVER_NS}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: cryptbridge-node}, subjects: [{kind: ServiceAccount, name: cryptbridge-node, namespace: $DRIVER_NS}]}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: cryptvolumes.$CB_DRIVER}
spec:
  group: $CB_DRIVER
  scope: Namespaced
  names: {plural: cryptvolumes, singular: cryptvolume, kind: CryptVolume, shortNames: [cv]}
  versions:
    - name: v1alpha1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          required: [spec]
          properties:
            apiVersion: {type: string}
            kind: {type: string}
            metadata: {type: object}
            spec:
              type: object
              required: [name, baseClass, mode, bytes, uuid]
              properties: {name: {type: string, minLength: 1}, baseClass: {type: string, minLength: 1}, mode: {type: string, enum: [Block, Filesystem]}, fs: {type: string, enum: [ext4, xfs]}, bytes: {type: integer, format: int64, minimum: 4096}, uuid: {type: string, format: uuid}}
            status:
              type: object
              properties: {pvcUID: {type: string}, pv: {type: string}, pvUID: {type: string}, bytes: {type: integer, format: int64}, node: {type: string}, epoch: {type: integer, format: int64}, helperUID: {type: string}, stage: {type: string, enum: [staging, staged]}, path: {type: string}, init: {type: string, enum: [started, ready]}, fsInit: {type: string, enum: [started, ready]}, deleting: {type: boolean}, detaching: {type: boolean}}
---
{apiVersion: storage.k8s.io/v1, kind: CSIDriver, metadata: {name: $HP_DRIVER}, spec: {attachRequired: true, podInfoOnMount: false, volumeLifecycleModes: [Persistent]}}
---
{apiVersion: storage.k8s.io/v1, kind: CSIDriver, metadata: {name: $CB_DRIVER}, spec: {attachRequired: true, podInfoOnMount: false, fsGroupPolicy: File, volumeLifecycleModes: [Persistent]}}
---
{apiVersion: storage.k8s.io/v1, kind: StorageClass, metadata: {name: csi-hostpath-block}, provisioner: $HP_DRIVER, reclaimPolicy: Delete, volumeBindingMode: Immediate, allowVolumeExpansion: true}
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: tre-luks}
provisioner: $CB_DRIVER
reclaimPolicy: Delete
volumeBindingMode: Immediate
allowVolumeExpansion: true
parameters:
  baseStorageClass: csi-hostpath-block
  csi.storage.k8s.io/fstype: ext4
  csi.storage.k8s.io/node-stage-secret-name: $SECRET_NAME
  csi.storage.k8s.io/node-stage-secret-namespace: $KEY_NS
  csi.storage.k8s.io/node-expand-secret-name: $SECRET_NAME
  csi.storage.k8s.io/node-expand-secret-namespace: $KEY_NS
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
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: cryptbridge-controller, namespace: $DRIVER_NS}
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector: {matchLabels: {app: cryptbridge-controller}}
  template:
    metadata: {labels: {app: cryptbridge-controller}}
    spec:
      serviceAccountName: cryptbridge-controller
      securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, fsGroup: 10001}
      containers:
        - {name: driver, image: $CRYPTBRIDGE_IMAGE, imagePullPolicy: IfNotPresent, args: [controller, --driver=$CB_DRIVER, --namespace=$DRIVER_NS, --image=$CRYPTBRIDGE_IMAGE, --root=/var/lib/cryptbridge, --kubelet=/var/lib/kubelet, --helper-cpu=50m, --helper-memory=64Mi], securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}, volumeMounts: [{name: socket, mountPath: /csi}]}
        - {name: provisioner, image: $PROVISIONER_IMAGE, imagePullPolicy: IfNotPresent, args: [--csi-address=/csi/csi.sock, --leader-election, --timeout=120s, --extra-create-metadata], volumeMounts: [{name: socket, mountPath: /csi}]}
        - {name: attacher, image: $ATTACHER_IMAGE, imagePullPolicy: IfNotPresent, args: [--csi-address=/csi/csi.sock, --leader-election, --timeout=120s], volumeMounts: [{name: socket, mountPath: /csi}]}
      volumes: [{name: socket, emptyDir: {}}]
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: cryptbridge-node, namespace: $DRIVER_NS}
spec:
  selector: {matchLabels: {app: cryptbridge-node}}
  template:
    metadata: {labels: {app: cryptbridge-node}}
    spec:
      serviceAccountName: cryptbridge-node
      hostIPC: true
      containers:
        - {name: driver, image: $CRYPTBRIDGE_IMAGE, imagePullPolicy: IfNotPresent, args: [node, --driver=$CB_DRIVER, --namespace=$DRIVER_NS, --root=/var/lib/cryptbridge, --kubelet=/var/lib/kubelet], env: [{name: NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}], securityContext: {privileged: true}, volumeMounts: [{name: socket, mountPath: /csi}, {name: kubelet, mountPath: /var/lib/kubelet, mountPropagation: Bidirectional}, {name: state, mountPath: /var/lib/cryptbridge, mountPropagation: Bidirectional}, {name: dev, mountPath: /dev}, {name: sys, mountPath: /sys, readOnly: true}, {name: udev, mountPath: /run/udev}]}
        - {name: registrar, image: $REGISTRAR_IMAGE, imagePullPolicy: IfNotPresent, args: [--csi-address=/csi/csi.sock, --kubelet-registration-path=/var/lib/kubelet/plugins/$CB_DRIVER/csi.sock], volumeMounts: [{name: socket, mountPath: /csi}, {name: registration, mountPath: /registration}]}
      volumes: [{name: socket, hostPath: {path: /var/lib/kubelet/plugins/$CB_DRIVER, type: DirectoryOrCreate}}, {name: registration, hostPath: {path: /var/lib/kubelet/plugins_registry, type: DirectoryOrCreate}}, {name: kubelet, hostPath: {path: /var/lib/kubelet, type: Directory}}, {name: state, hostPath: {path: /var/lib/cryptbridge, type: DirectoryOrCreate}}, {name: dev, hostPath: {path: /dev, type: Directory}}, {name: sys, hostPath: {path: /sys, type: Directory}}, {name: udev, hostPath: {path: /run/udev, type: DirectoryOrCreate}}]
""")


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


def apply_yaml(container: str, docs, *, redact: bool = False) -> None:
    text = docs if isinstance(docs, str) else yaml.safe_dump_all(docs)
    k3s_exec(container, "kubectl", "apply", "-f", "-", stdin=text, redact=redact)


def get_json(container: str, *args: str) -> dict:
    return json.loads(k3s_exec(container, "kubectl", "get", *args, "-o", "json").stdout)


def resource_absent(container: str, *args: str) -> bool:
    return k3s_exec(container, "kubectl", "get", *args, "--ignore-not-found", "-o", "name", check=True).stdout.strip() == ""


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


def run_proof(local_image: str | None = None) -> int:
    global CRYPTBRIDGE_IMAGE
    CRYPTBRIDGE_IMAGE = local_image or CRYPTBRIDGE_IMAGE
    tmpdir = os.environ.get("TMPDIR")
    require(bool(tmpdir) and tmpdir != "/tmp", "TMPDIR must be set to a non-/tmp directory")
    require(pathlib.Path("/sys/module/dm_crypt").is_dir(), "/sys/module/dm_crypt not loaded; refusing plaintext fallback")

    run_id = uuid.uuid4().hex[:8]
    container = f"tre-cb-proof-{run_id}"
    passphrase = base64.b64encode(secrets.token_bytes(32)).decode()
    wrong_passphrase = base64.b64encode(secrets.token_bytes(32)).decode()
    marker = f"TRE-CRYPTBRIDGE-PROOF-{secrets.token_hex(16)}"
    print(f"info CryptBridge {f'local image={local_image}' if local_image else f'commit={CRYPTBRIDGE_COMMIT}'} (hostpath loop block; Cinder/Magnum/expansion NOT tested)")
    print(f"info passphrase: base64 random 32-byte key (len={len(passphrase)}); marker len={len(marker)}")

    base_loops, base_dms = host_device_inventory(run_id, "before")
    manifests = MANIFESTS_YAML.substitute(
        BACKING_NS=BACKING_NS, HP_DRIVER=HP_DRIVER, HOSTPATH_IMAGE=HOSTPATH_IMAGE,
        REGISTRAR_IMAGE=REGISTRAR_IMAGE, PROVISIONER_IMAGE=PROVISIONER_IMAGE, ATTACHER_IMAGE=ATTACHER_IMAGE,
        DRIVER_NS=DRIVER_NS, KEY_NS=KEY_NS, WORKLOAD_NS=WORKLOAD_NS,
        CB_DRIVER=CB_DRIVER, SECRET_NAME=SECRET_NAME, CRYPTBRIDGE_IMAGE=CRYPTBRIDGE_IMAGE,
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
                    if local_image:
                        load_local_image(container, local_image)
                    apply_yaml(container, manifests)
                    apply_yaml(container, [secret_doc(passphrase)], redact=True)
                    k3s_exec(container, "kubectl", "-n", BACKING_NS, "rollout", "status", "ds/csi-hostpathplugin", "--timeout=180s", timeout=190)
                    k3s_exec(container, "kubectl", "-n", DRIVER_NS, "rollout", "status", "deploy/cryptbridge-controller", "--timeout=180s", timeout=190)
                    k3s_exec(container, "kubectl", "-n", DRIVER_NS, "rollout", "status", "ds/cryptbridge-node", "--timeout=180s", timeout=190)
                    wait_until("CSI drivers registered", lambda: {d.get("name") for i in get_json(container, "csinodes").get("items", []) for d in i.get("spec", {}).get("drivers") or []} >= {HP_DRIVER, CB_DRIVER}, timeout=90)

                    apply_yaml(container, [{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": PVC_NAME, "namespace": WORKLOAD_NS}, "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "tre-luks", "resources": {"requests": {"storage": "64Mi"}}}}])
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

                    # 7. The same disk with an older record that says it was never initialized.
                    if local_image:
                        k3s_exec(container, "kubectl", "-n", DRIVER_NS, "patch", "cryptvolume", cb_id, "--type=merge", "-p", '{"status":{"init":null,"fsInit":null}}')
                        apply_yaml(container, [restricted_pod("restored-record", "cat /data/marker.txt")])
                        restored_uid = get_json(container, "-n", WORKLOAD_NS, "pod", "restored-record")["metadata"]["uid"]
                        wait_until("restored record refusal", lambda: find_pod_event(container, restored_uid, "FailedMount", "backing device is not empty") is not None, timeout=120)
                        assert_pod_pending(get_json(container, "-n", WORKLOAD_NS, "pod", "restored-record"), "restored-record")
                        restored_status = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)["status"]
                        require(not restored_status.get("init") and not restored_status.get("fsInit"), "refusal changed status.init or status.fsInit")
                        k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "restored-record", "--force", "--grace-period=0")
                        wait_detached(container, cb_id, outer_pv_name, backing_pv_name, node_pod)
                        require(hashlib.sha256(backing_file.read_bytes()).hexdigest() == before_full, "disk changed under a restored record")
                        print("ok   cleared status.init/fsInit over the damaged disk refused without formatting (Pod-UID FailedMount 'backing device is not empty'; sampled Pending; fields still empty; full-file SHA-256 identical)")

                    # Delete fixture PVC so hostpathplugin detaches its loop inside k3s before container removal.
                    k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pvc", PVC_NAME, "--wait=true", "--timeout=90s")
                    wait_until("backing PV deleted", lambda: resource_absent(container, "pv", backing_pv_name), timeout=120)
                    wait_until("backing file absent (lstat)", lambda: path_absent(backing_file), timeout=30)
                except BaseException as err:
                    main_err = err
            finally:
                if k3s_cid and k3s_api_ready:
                    for label, cmd in (
                        ("pod cleanup", ("kubectl", "-n", WORKLOAD_NS, "delete", "pods", "--all", "--wait=true", "--timeout=60s")),
                        ("pvc cleanup", ("kubectl", "-n", WORKLOAD_NS, "delete", "pvc", PVC_NAME, "--ignore-not-found", "--wait=true", "--timeout=60s")),
                    ):
                        try:
                            k3s_exec(k3s_cid, *cmd, check=True)
                        except BaseException as err:
                            cleanup_errors.append(f"{label}: {err}")
                    if backing_pv_name:
                        try:
                            wait_until("backing PV cleanup", lambda: resource_absent(k3s_cid, "pv", backing_pv_name), timeout=90)
                        except BaseException as err:
                            cleanup_errors.append(f"backing PV cleanup: {err}")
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
    parser.add_argument("--image", help="local Docker image to test instead of the published upstream image")
    raise SystemExit(run_proof(parser.parse_args().image))
