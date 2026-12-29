#!/usr/bin/env python3
"""Live proof of CryptBridge CSI LUKS2/dm-crypt encryption in disposable k3s.

REQUIRES A PRIVILEGED DOCKER CONTAINER AND KERNEL dm_crypt SUPPORT.
Not wired into CI (see .github/workflows/ci.yml).

Evaluates CryptBridge CSI (https://github.com/cryptbridge-csi/cryptbridge-csi)
using the published image referenced by commit
c0b3e12c2359f05d762b8b294258a3405a2f235e (`dev-774bd11@sha256:32cb0dbc...`;
that tag does not resolve in the published git history, so any shared-cluster
trial must use an attested build from reviewed source) with hand-written
manifests matching its Helm chart, inside a disposable single-container k3s
cluster in Docker layered over loop-backed `hostpath.csi.k8s.io` block volumes.

k3s runs with unused add-ons disabled (traefik, servicelb, metrics-server,
local-storage, coredns, helm-controller) and a digest-pinned `--pause-image`;
every container image observed running in the cluster is checked for `@sha256:`.

OpenStack Cinder, OpenStack Magnum, multi-node failover/fencing, and volume
expansion are NOT tested here (`hostpathplugin` updates metadata/state.json
without growing the underlying loop block device).

Checks performed (real dm-crypt only; fails closed if dm_crypt is absent):
  1. Cluster/driver registration (parsed CSINode JSON) and digest-pin inventory
     across all running pods.
  2. Dynamic provisioning of `tre-data/tre-proof-data` (`restricted` PSS) with
     the encryption Secret in a separate namespace (`tre-storage-keys`, outside
     both `tre-data` and `cryptbridge-system`); verifies outer/backing PV
     drivers, backing PVC/PV UIDs, `volumeMode: Block`, both secret refs, and
     no key Secret in `tre-data`.
  3. Restricted-PSS pod writes a random marker; traces the full active chain
     from `/proc/self/mountinfo` device major:minor -> `/dev/mapper/<cb-id>` ->
     `dm/uuid` matching `CryptVolume.spec.uuid` -> slave major:minor -> helper
     export device -> loop backing file `/csi-data-dir/<backing-handle>` of
     exact 80 MiB size, plus live backing `VolumeAttachment` and tokenless
     helper pod.
  4. Isolation checks: bystander pods without the claim lack `/data/marker.txt`
     and `/dev/mapper/<cb-id>`; `kubectl auth can-i get secret/tre-luks-key -n
     tre-storage-keys` returns `no` for workload, controller, node, and helper
     service accounts; a pod in `other-ns` cannot mount `tre-data`'s PVC.
  5. Full unstage/detach (helper pod absent, backing `VolumeAttachment` absent,
     `dmsetup info <cb-id>` fails confirming kernel mapper gone); raw 80 MiB
     backing file starts with `LUKS\\xba\\xbe`, passes `cryptsetup luksDump`
     matching UUID/cipher/512-bit/16 MiB offset, and contains zero occurrences
     of the random marker.
  6. Wrong passphrase and deleted key Secret fail closed: parsed Pod-UID events
     confirm `FailedMount` with exact cause (`cannot unlock` / `tre-luks-key`
     `not found`), pod stays `Pending` with zero started containers, and full
     detach occurs between attempts. Restoring the key recovers the marker.
  7. Refusal to reformat existing data (LUKS header): after zeroing the first
     4 MiB of the detached backing file while `CryptVolume.status.init=ready`,
     CryptBridge emits `FailedMount` containing `LUKS initialization is
     incomplete; refusing to reformat`, pod stays `Pending` with zero started
     containers, and SHA-256 of both the full damaged file and its payload area
     (`[16 MiB:]`) is byte-for-byte identical before and after.
  8. Manual offline recovery after tearing down k3s: opening an intact copy of
     the detached backing file with `losetup`, `cryptsetup open --type=luks2`,
     and `mount -o ro` (no Kubernetes, no CryptBridge) recovers the marker.
  9. Host `losetup -a` and `dmsetup ls` inventory checked before forced cleanup
     and in independent `finally` steps (including on failure).

Design document: docs/tre-volume-encryption.md.
"""

import base64
import hashlib
import json
import os
import pathlib
import secrets
import shlex
import subprocess
import tempfile
import time
import uuid

import yaml
from docker_postgres import clean_up, docker

# All container images pinned by immutable @sha256: digest.
K3S_IMAGE = (
    "rancher/k3s:v1.37.4-k3s1"
    "@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a"
)
PAUSE_IMAGE = (
    "registry.k8s.io/pause:3.10"
    "@sha256:7c38f24774e3cbd906d2d33c38354ccf787635581c122965132c9bd309754d4a"
)
# Published image referenced by CryptBridge CSI commit
# c0b3e12c2359f05d762b8b294258a3405a2f235e (charts/cryptbridge-csi/values.yaml).
CRYPTBRIDGE_COMMIT = "c0b3e12c2359f05d762b8b294258a3405a2f235e"
CRYPTBRIDGE_IMAGE = (
    "docker.io/webberhuang/cryptbridge-csi:dev-774bd11"
    "@sha256:32cb0dbc090cc34fdac4fa89de6a7e3ac54fa9e240ee35d039afbdaf04a38617"
)
PROVISIONER_IMAGE = (
    "registry.k8s.io/sig-storage/csi-provisioner:v6.3.0"
    "@sha256:a4b0b1a37605b7b04a293e136edf7006ec1786a8eb3f4e5a945f81d667dcc371"
)
ATTACHER_IMAGE = (
    "registry.k8s.io/sig-storage/csi-attacher:v4.12.0"
    "@sha256:b9dc9a714a484ccdeeb6f86d88d4db9b7a5ecfc5a55da6db3a60bb3fa33c278a"
)
RESIZER_IMAGE = (
    "registry.k8s.io/sig-storage/csi-resizer:v2.2.1"
    "@sha256:ea1d25e23479000c7e8eeb92d827df66258df4e482ca054c5e7ce3fc0f5c41a5"
)
REGISTRAR_IMAGE = (
    "registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.17.0"
    "@sha256:f9de845b170155199f2a2a3f9531cf13d78e31235e9db6b6582a8b0db0a50dad"
)
LIVENESS_IMAGE = (
    "registry.k8s.io/sig-storage/livenessprobe:v2.19.0"
    "@sha256:06da0d5b8908072f2e4522692aee8dc119fba7247a9658497e1153992cd777e9"
)
HOSTPATH_IMAGE = (
    "registry.k8s.io/sig-storage/hostpathplugin:v1.15.0"
    "@sha256:9b8161ab9cba444982ac32cba5f88c8a2efa50489ca9cdedadb685dd0b68ad60"
)
BUSYBOX_IMAGE = (
    "busybox:1.37"
    "@sha256:aa0fa572d0630601cc88d8f42cd617c4703cef2448bef4a1dbfdcd7c64c39e8a"
)

DRIVER_NS = "cryptbridge-system"
KEY_NS = "tre-storage-keys"
BACKING_NS = "csi-hostpath"
WORKLOAD_NS = "tre-data"
BYSTANDER_NS = "other-ns"
SECRET_NAME = "tre-luks-key"
PVC_NAME = "tre-proof-data"
CB_DRIVER = "cryptbridge.csi.local"
HP_DRIVER = "hostpath.csi.k8s.io"
EXPECTED_PAYLOAD_BYTES = 64 * 1024 * 1024
LUKS_HEADER_BYTES = 16 * 1024 * 1024
EXPECTED_BACKING_BYTES = EXPECTED_PAYLOAD_BYTES + LUKS_HEADER_BYTES


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"FAIL: {msg}")


def k3s_exec(
    container: str,
    *args: str,
    stdin: str | None = None,
    check: bool = True,
    timeout: int = 120,
    redact_output: bool = False,
):
    cmd = ["docker", "exec"]
    if stdin is not None:
        cmd.append("-i")
    cmd.extend([container, *args])
    res = subprocess.run(
        cmd,
        input=stdin,
        stdin=None if stdin is not None else subprocess.DEVNULL,
        text=True,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        detail = "<redacted>" if redact_output else res.stdout[-600:]
        raise RuntimeError(f"k3s command {' '.join(args[:4])} failed (rc={res.returncode}): {detail}")
    return res


def wait_until(label: str, fn, timeout: int = 240, interval: float = 2.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except Exception as err:
            last = err
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for {label} (last={last})")


def apply_yaml(container: str, docs, *, redact_output: bool = False) -> None:
    text = yaml.safe_dump_all(docs)
    k3s_exec(container, "kubectl", "apply", "-f", "-", stdin=text, redact_output=redact_output)


def get_json(container: str, *args: str) -> dict:
    out = k3s_exec(container, "kubectl", "get", *args, "-o", "json").stdout
    return json.loads(out)


def hostpath_manifests() -> list[dict]:
    """Minimal loop-backed block CSI driver (hostpath.csi.k8s.io) for disposable k3s."""
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": BACKING_NS}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "csi-hostpath", "namespace": BACKING_NS}},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "csi-hostpath-role"},
            "rules": [
                {"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
                {"apiGroups": [""], "resources": ["persistentvolumeclaims", "persistentvolumeclaims/status"], "verbs": ["get", "list", "watch", "update", "patch"]},
                {"apiGroups": [""], "resources": ["nodes", "pods"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": [""], "resources": ["events"], "verbs": ["get", "list", "watch", "create", "update", "patch"]},
                {"apiGroups": ["storage.k8s.io"], "resources": ["storageclasses", "csinodes", "csidrivers"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": ["storage.k8s.io"], "resources": ["volumeattachments", "volumeattachments/status"], "verbs": ["get", "list", "watch", "update", "patch"]},
                {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "csi-hostpath-binding"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "csi-hostpath-role"},
            "subjects": [{"kind": "ServiceAccount", "name": "csi-hostpath", "namespace": BACKING_NS}],
        },
        {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSIDriver",
            "metadata": {"name": HP_DRIVER},
            "spec": {
                "attachRequired": True,
                "podInfoOnMount": False,
                "volumeLifecycleModes": ["Persistent"],
            },
        },
        {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": "csi-hostpath-block"},
            "provisioner": HP_DRIVER,
            "reclaimPolicy": "Retain",
            "volumeBindingMode": "Immediate",
            "allowVolumeExpansion": True,
        },
        {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "csi-hostpathplugin", "namespace": BACKING_NS},
            "spec": {
                "selector": {"matchLabels": {"app": "csi-hostpathplugin"}},
                "template": {
                    "metadata": {"labels": {"app": "csi-hostpathplugin"}},
                    "spec": {
                        "serviceAccountName": "csi-hostpath",
                        "containers": [
                            {
                                "name": "hostpath",
                                "image": HOSTPATH_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": [
                                    "--drivername=" + HP_DRIVER,
                                    "--v=3",
                                    "--endpoint=unix:///csi/csi.sock",
                                    "--nodeid=$(NODE_NAME)",
                                    "--statedir=/csi-data-dir",
                                    "--enable-attach=true",
                                    "--enable-volume-expansion=true",
                                ],
                                "env": [
                                    {"name": "NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
                                ],
                                "securityContext": {"privileged": True},
                                "volumeMounts": [
                                    {"name": "socket-dir", "mountPath": "/csi"},
                                    {"name": "mountpoint-dir", "mountPath": "/var/lib/kubelet/pods", "mountPropagation": "Bidirectional"},
                                    {"name": "plugins-dir", "mountPath": "/var/lib/kubelet/plugins", "mountPropagation": "Bidirectional"},
                                    {"name": "csi-data-dir", "mountPath": "/csi-data-dir", "mountPropagation": "Bidirectional"},
                                    {"name": "dev-dir", "mountPath": "/dev"},
                                ],
                            },
                            {
                                "name": "registrar",
                                "image": REGISTRAR_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": [
                                    "--csi-address=/csi/csi.sock",
                                    f"--kubelet-registration-path=/var/lib/kubelet/plugins/{HP_DRIVER}/csi.sock",
                                ],
                                "volumeMounts": [
                                    {"name": "socket-dir", "mountPath": "/csi"},
                                    {"name": "registration-dir", "mountPath": "/registration"},
                                ],
                            },
                            {
                                "name": "provisioner",
                                "image": PROVISIONER_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": ["--csi-address=/csi/csi.sock", "--timeout=60s"],
                                "volumeMounts": [{"name": "socket-dir", "mountPath": "/csi"}],
                            },
                            {
                                "name": "attacher",
                                "image": ATTACHER_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": ["--csi-address=/csi/csi.sock", "--timeout=60s"],
                                "volumeMounts": [{"name": "socket-dir", "mountPath": "/csi"}],
                            },
                            {
                                "name": "resizer",
                                "image": RESIZER_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": ["--csi-address=/csi/csi.sock", "--timeout=60s"],
                                "volumeMounts": [{"name": "socket-dir", "mountPath": "/csi"}],
                            },
                        ],
                        "volumes": [
                            {"name": "socket-dir", "hostPath": {"path": f"/var/lib/kubelet/plugins/{HP_DRIVER}", "type": "DirectoryOrCreate"}},
                            {"name": "registration-dir", "hostPath": {"path": "/var/lib/kubelet/plugins_registry", "type": "DirectoryOrCreate"}},
                            {"name": "mountpoint-dir", "hostPath": {"path": "/var/lib/kubelet/pods", "type": "DirectoryOrCreate"}},
                            {"name": "plugins-dir", "hostPath": {"path": "/var/lib/kubelet/plugins", "type": "DirectoryOrCreate"}},
                            {"name": "csi-data-dir", "hostPath": {"path": "/var/lib/csi-hostpath-data", "type": "DirectoryOrCreate"}},
                            {"name": "dev-dir", "hostPath": {"path": "/dev", "type": "Directory"}},
                        ],
                    },
                },
            },
        },
    ]


def cryptbridge_manifests() -> list[dict]:
    """Hand-written manifests matching CryptBridge CSI chart at c0b3e12c2359f05d762b8b294258a3405a2f235e."""
    crd = {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": f"cryptvolumes.{CB_DRIVER}"},
        "spec": {
            "group": CB_DRIVER,
            "scope": "Namespaced",
            "names": {"plural": "cryptvolumes", "singular": "cryptvolume", "kind": "CryptVolume", "shortNames": ["cv"]},
            "versions": [{
                "name": "v1alpha1",
                "served": True,
                "storage": True,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "required": ["spec"],
                        "properties": {
                            "apiVersion": {"type": "string"},
                            "kind": {"type": "string"},
                            "metadata": {"type": "object"},
                            "spec": {
                                "type": "object",
                                "required": ["name", "baseClass", "mode", "bytes", "uuid"],
                                "properties": {
                                    "name": {"type": "string", "minLength": 1},
                                    "baseClass": {"type": "string", "minLength": 1},
                                    "mode": {"type": "string", "enum": ["Block", "Filesystem"]},
                                    "fs": {"type": "string", "enum": ["ext4", "xfs"]},
                                    "bytes": {"type": "integer", "format": "int64", "minimum": 4096},
                                    "uuid": {"type": "string", "format": "uuid"},
                                },
                                "x-kubernetes-validations": [
                                    {"rule": "self.name == oldSelf.name && self.baseClass == oldSelf.baseClass && self.mode == oldSelf.mode && self.uuid == oldSelf.uuid", "message": "Volume identity is immutable"},
                                    {"rule": "self.bytes >= oldSelf.bytes", "message": "Volume capacity cannot shrink"},
                                    {"rule": "has(self.fs) == has(oldSelf.fs) && (!has(self.fs) || self.fs == oldSelf.fs)", "message": "Filesystem is immutable"},
                                ],
                            },
                            "status": {
                                "type": "object",
                                "properties": {
                                    "pvcUID": {"type": "string"},
                                    "pv": {"type": "string"},
                                    "pvUID": {"type": "string"},
                                    "bytes": {"type": "integer", "format": "int64"},
                                    "node": {"type": "string"},
                                    "epoch": {"type": "integer", "format": "int64"},
                                    "helperUID": {"type": "string"},
                                    "stage": {"type": "string", "enum": ["staging", "staged"]},
                                    "path": {"type": "string"},
                                    "init": {"type": "string", "enum": ["started", "ready"]},
                                    "fsInit": {"type": "string", "enum": ["started", "ready"]},
                                    "deleting": {"type": "boolean"},
                                    "detaching": {"type": "boolean"},
                                },
                            },
                        },
                    },
                },
            }],
        },
    }
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": DRIVER_NS}},
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": KEY_NS,
                "labels": {
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/warn": "restricted",
                    "pod-security.kubernetes.io/audit": "restricted",
                },
            },
        },
        crd,
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "cryptbridge-controller", "namespace": DRIVER_NS}, "automountServiceAccountToken": True},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "cryptbridge-node", "namespace": DRIVER_NS}, "automountServiceAccountToken": True},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "cryptbridge-helper", "namespace": DRIVER_NS}, "automountServiceAccountToken": False},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "cryptbridge-controller"},
            "rules": [
                {"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
                {"apiGroups": [""], "resources": ["persistentvolumeclaims", "persistentvolumeclaims/status"], "verbs": ["get", "list", "watch", "update", "patch"]},
                {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": [""], "resources": ["events"], "verbs": ["get", "list", "watch", "create", "update", "patch"]},
                {"apiGroups": ["storage.k8s.io"], "resources": ["storageclasses", "csidrivers", "csinodes"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": ["storage.k8s.io"], "resources": ["volumeattachments", "volumeattachments/status"], "verbs": ["get", "list", "watch", "update", "patch"]},
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "cryptbridge-controller"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cryptbridge-controller"},
            "subjects": [{"kind": "ServiceAccount", "name": "cryptbridge-controller", "namespace": DRIVER_NS}],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "cryptbridge-controller", "namespace": DRIVER_NS},
            "rules": [
                {"apiGroups": [CB_DRIVER], "resources": ["cryptvolumes"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
                {"apiGroups": [""], "resources": ["persistentvolumeclaims", "pods"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
                {"apiGroups": ["policy"], "resources": ["poddisruptionbudgets"], "verbs": ["get", "list", "watch", "create", "delete"]},
                {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "cryptbridge-controller", "namespace": DRIVER_NS},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "cryptbridge-controller"},
            "subjects": [{"kind": "ServiceAccount", "name": "cryptbridge-controller", "namespace": DRIVER_NS}],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "cryptbridge-node", "namespace": DRIVER_NS},
            "rules": [
                {"apiGroups": [CB_DRIVER], "resources": ["cryptvolumes"], "verbs": ["get", "update", "patch"]},
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "cryptbridge-node", "namespace": DRIVER_NS},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "cryptbridge-node"},
            "subjects": [{"kind": "ServiceAccount", "name": "cryptbridge-node", "namespace": DRIVER_NS}],
        },
        {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSIDriver",
            "metadata": {"name": CB_DRIVER},
            "spec": {
                "attachRequired": True,
                "podInfoOnMount": False,
                "fsGroupPolicy": "File",
                "volumeLifecycleModes": ["Persistent"],
            },
        },
        {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": "tre-luks"},
            "provisioner": CB_DRIVER,
            "volumeBindingMode": "Immediate",
            "allowVolumeExpansion": True,
            "reclaimPolicy": "Retain",
            "parameters": {
                "baseStorageClass": "csi-hostpath-block",
                "csi.storage.k8s.io/fstype": "ext4",
                # Dedicated key namespace separate from both workload and driver namespaces.
                "csi.storage.k8s.io/node-stage-secret-name": SECRET_NAME,
                "csi.storage.k8s.io/node-stage-secret-namespace": KEY_NS,
                "csi.storage.k8s.io/node-expand-secret-name": SECRET_NAME,
                "csi.storage.k8s.io/node-expand-secret-namespace": KEY_NS,
            },
        },
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "cryptbridge-controller", "namespace": DRIVER_NS},
            "spec": {
                "replicas": 1,
                "strategy": {"type": "Recreate"},
                "selector": {"matchLabels": {"app": "cryptbridge-controller"}},
                "template": {
                    "metadata": {"labels": {"app": "cryptbridge-controller"}},
                    "spec": {
                        "serviceAccountName": "cryptbridge-controller",
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001},
                        "containers": [
                            {
                                "name": "driver",
                                "image": CRYPTBRIDGE_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": [
                                    "controller",
                                    "--driver=" + CB_DRIVER,
                                    "--namespace=" + DRIVER_NS,
                                    "--image=" + CRYPTBRIDGE_IMAGE,
                                    "--root=/var/lib/cryptbridge",
                                    "--kubelet=/var/lib/kubelet",
                                    "--helper-cpu=50m",
                                    "--helper-memory=64Mi",
                                ],
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                                "volumeMounts": [{"name": "socket", "mountPath": "/csi"}],
                            },
                            {
                                "name": "provisioner",
                                "image": PROVISIONER_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": ["--csi-address=/csi/csi.sock", "--leader-election", "--timeout=120s", "--extra-create-metadata"],
                                "volumeMounts": [{"name": "socket", "mountPath": "/csi"}],
                            },
                            {
                                "name": "attacher",
                                "image": ATTACHER_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": ["--csi-address=/csi/csi.sock", "--leader-election", "--timeout=120s"],
                                "volumeMounts": [{"name": "socket", "mountPath": "/csi"}],
                            },
                            {
                                "name": "resizer",
                                "image": RESIZER_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": ["--csi-address=/csi/csi.sock", "--leader-election", "--timeout=120s", "--handle-volume-inuse-error=false"],
                                "volumeMounts": [{"name": "socket", "mountPath": "/csi"}],
                            },
                            {
                                "name": "liveness",
                                "image": LIVENESS_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": ["--csi-address=/csi/csi.sock", "--health-port=9808"],
                                "volumeMounts": [{"name": "socket", "mountPath": "/csi"}],
                            },
                        ],
                        "volumes": [{"name": "socket", "emptyDir": {}}],
                    },
                },
            },
        },
        {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "cryptbridge-node", "namespace": DRIVER_NS},
            "spec": {
                "selector": {"matchLabels": {"app": "cryptbridge-node"}},
                "template": {
                    "metadata": {"labels": {"app": "cryptbridge-node"}},
                    "spec": {
                        "serviceAccountName": "cryptbridge-node",
                        "hostIPC": True,
                        "containers": [
                            {
                                "name": "driver",
                                "image": CRYPTBRIDGE_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": [
                                    "node",
                                    "--driver=" + CB_DRIVER,
                                    "--namespace=" + DRIVER_NS,
                                    "--root=/var/lib/cryptbridge",
                                    "--kubelet=/var/lib/kubelet",
                                ],
                                "env": [
                                    {"name": "NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
                                ],
                                "securityContext": {"privileged": True},
                                "volumeMounts": [
                                    {"name": "socket", "mountPath": "/csi"},
                                    {"name": "kubelet", "mountPath": "/var/lib/kubelet", "mountPropagation": "Bidirectional"},
                                    {"name": "state", "mountPath": "/var/lib/cryptbridge", "mountPropagation": "Bidirectional"},
                                    {"name": "dev", "mountPath": "/dev"},
                                    {"name": "sys", "mountPath": "/sys", "readOnly": True},
                                    {"name": "udev", "mountPath": "/run/udev"},
                                ],
                            },
                            {
                                "name": "registrar",
                                "image": REGISTRAR_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": [
                                    "--csi-address=/csi/csi.sock",
                                    f"--kubelet-registration-path=/var/lib/kubelet/plugins/{CB_DRIVER}/csi.sock",
                                ],
                                "volumeMounts": [
                                    {"name": "socket", "mountPath": "/csi"},
                                    {"name": "registration", "mountPath": "/registration"},
                                ],
                            },
                            {
                                "name": "liveness",
                                "image": LIVENESS_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": ["--csi-address=/csi/csi.sock", "--health-port=9808"],
                                "volumeMounts": [{"name": "socket", "mountPath": "/csi"}],
                            },
                        ],
                        "volumes": [
                            {"name": "socket", "hostPath": {"path": f"/var/lib/kubelet/plugins/{CB_DRIVER}", "type": "DirectoryOrCreate"}},
                            {"name": "registration", "hostPath": {"path": "/var/lib/kubelet/plugins_registry", "type": "DirectoryOrCreate"}},
                            {"name": "kubelet", "hostPath": {"path": "/var/lib/kubelet", "type": "Directory"}},
                            {"name": "state", "hostPath": {"path": "/var/lib/cryptbridge", "type": "DirectoryOrCreate"}},
                            {"name": "dev", "hostPath": {"path": "/dev", "type": "Directory"}},
                            {"name": "sys", "hostPath": {"path": "/sys", "type": "Directory"}},
                            {"name": "udev", "hostPath": {"path": "/run/udev", "type": "DirectoryOrCreate"}},
                        ],
                    },
                },
            },
        },
    ]


def secret_doc(passphrase: str) -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": SECRET_NAME, "namespace": KEY_NS},
        "type": "Opaque",
        "data": {"passphrase": base64.b64encode(passphrase.encode()).decode()},
    }


def restricted_pod(name: str, namespace: str, command: str, mount_claim: str | None = PVC_NAME) -> dict:
    container = {
        "name": "app",
        "image": BUSYBOX_IMAGE,
        "imagePullPolicy": "IfNotPresent",
        "command": ["sh", "-ec", command],
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
    }
    volumes = []
    if mount_claim:
        container["volumeMounts"] = [{"name": "data", "mountPath": "/data"}]
        volumes.append({"name": "data", "persistentVolumeClaim": {"claimName": mount_claim}})
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "automountServiceAccountToken": False,
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 2,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 999,
                "runAsGroup": 999,
                "fsGroup": 999,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [container],
            "volumes": volumes,
        },
    }


def csinode_has_driver(container: str, driver_name: str) -> bool:
    data = get_json(container, "csinodes")
    for item in data.get("items", []):
        for drv in item.get("spec", {}).get("drivers") or []:
            if drv.get("name") == driver_name:
                return True
    return False


def assert_all_cluster_images_pinned(container: str) -> int:
    pods = get_json(container, "pods", "-A").get("items", [])
    checked = 0
    for pod in pods:
        spec = pod.get("spec", {})
        for c in list(spec.get("initContainers") or []) + list(spec.get("containers") or []):
            img = c.get("image", "")
            require("@sha256:" in img, f"unpinned container image in {pod['metadata']['namespace']}/{pod['metadata']['name']}: {img}")
            checked += 1
    require(checked > 0, "no running cluster containers found for image-pin check")
    return checked


def wait_detached(container: str, cb_id: str, backing_pv: str, node_pod: str) -> None:
    def _done() -> bool:
        cv = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)
        st = cv.get("status", {})
        if st.get("node") or st.get("stage"):
            return False
        vas = get_json(container, "volumeattachments").get("items", [])
        for va in vas:
            if va.get("spec", {}).get("source", {}).get("persistentVolumeName") == backing_pv:
                return False
        pods = get_json(container, "-n", DRIVER_NS, "pods", "-l", f"{CB_DRIVER}/volume={cb_id}").get("items", [])
        if pods:
            return False
        dm = k3s_exec(
            container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--",
            "dmsetup", "info", cb_id, check=False,
        )
        return dm.returncode != 0

    wait_until(f"{cb_id} fully unstaged, detached, and kernel mapper closed", _done, timeout=180)


def find_pod_event(container: str, namespace: str, pod_uid: str, reason: str, *required_substrings: str) -> dict | None:
    data = get_json(
        container, "-n", namespace, "events",
        "--field-selector", f"involvedObject.uid={pod_uid}",
    )
    for ev in data.get("items", []):
        if ev.get("reason") != reason:
            continue
        msg = ev.get("message", "")
        if all(sub in msg for sub in required_substrings):
            return ev
    return None


def assert_pod_never_started(pod: dict, label: str) -> None:
    require(pod.get("status", {}).get("phase") == "Pending", f"{label}: phase is not Pending")
    for cs in pod.get("status", {}).get("containerStatuses") or []:
        require(cs.get("started") is not True, f"{label}: container started unexpectedly")
        state = cs.get("state") or {}
        require("running" not in state and "terminated" not in state, f"{label}: container entered running/terminated state")


def host_device_inventory(run_id: str, tag: str) -> tuple[set[str], set[str]]:
    """Return exact (losetup lines, dmsetup mapper names); fails closed on command error."""
    script = (
        "set -eu\n"
        "echo '===LOSETUP==='\n"
        "losetup -l -n -O NAME,BACK-FILE\n"
        "echo '===DMSETUP==='\n"
        "dmsetup ls\n"
    )
    res = subprocess.run(
        [
            "docker", "run", "--rm", "--privileged",
            "--name", f"tre-inv-{tag}-{run_id}",
            "-v", "/dev:/dev",
            "--entrypoint", "/bin/sh",
            CRYPTBRIDGE_IMAGE, "-c", script,
        ],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    require(res.returncode == 0, f"host device inventory failed (rc={res.returncode}): {res.stderr[-300:]}")
    loops: set[str] = set()
    dms: set[str] = set()
    section = ""
    for line in res.stdout.splitlines():
        s = line.strip()
        if s == "===LOSETUP===":
            section = "loop"
            continue
        if s == "===DMSETUP===":
            section = "dm"
            continue
        if not s or s == "No devices found":
            continue
        if section == "loop":
            loops.add(s)
        elif section == "dm":
            dms.add(s.split()[0])
    return loops, dms


def run_owned_leaks(
    loops: set[str],
    dms: set[str],
    base_loops: set[str],
    base_dms: set[str],
    run_id: str,
    work_str: str,
    cb_id: str,
    backing_handle: str,
) -> tuple[list[str], list[str]]:
    leaked_loops = sorted(
        ln for ln in (loops - base_loops)
        if work_str in ln or (backing_handle and backing_handle in ln)
    )
    owned_dms = {f"tre-manual-{run_id}"}
    if cb_id:
        owned_dms.add(cb_id)
    leaked_dms = sorted((dms - base_dms) & owned_dms)
    return leaked_loops, leaked_dms


def manual_cryptsetup_recovery(
    backing_file: pathlib.Path,
    passphrase: str,
    expected_marker: str,
    expected_uuid: str,
    run_id: str,
) -> None:
    """Open the detached raw backing file by hand with cryptsetup, without CryptBridge."""
    dm_name = f"tre-manual-{run_id}"
    cname = f"tre-manual-recover-{run_id}"
    script = (
        "set -eu\n"
        f"dm={shlex.quote(dm_name)}\n"
        "loop=$(losetup --find --show /work/backing.img)\n"
        "cleanup() {\n"
        "  umount /mnt 2>/dev/null || true\n"
        "  cryptsetup close \"$dm\" 2>/dev/null || true\n"
        "  losetup -d \"$loop\" 2>/dev/null || true\n"
        "}\n"
        "trap cleanup EXIT\n"
        "cryptsetup isLuks /work/backing.img\n"
        "got_uuid=$(cryptsetup luksUUID /work/backing.img)\n"
        f"[ \"$got_uuid\" = {shlex.quote(expected_uuid)} ]\n"
        "cryptsetup open --type=luks2 --key-file=- \"$loop\" \"$dm\"\n"
        "mkdir -p /mnt\n"
        "mount -o ro \"/dev/mapper/$dm\" /mnt\n"
        "cat /mnt/marker.txt\n"
        "umount /mnt\n"
        "cryptsetup close \"$dm\"\n"
        "losetup -d \"$loop\"\n"
        "trap - EXIT\n"
    )
    try:
        res = subprocess.run(
            [
                "docker", "run", "--rm", "-i", "--privileged",
                "--name", cname,
                "-v", f"{backing_file}:/work/backing.img:ro",
                "-v", "/dev:/dev",
                "--entrypoint", "/bin/sh",
                CRYPTBRIDGE_IMAGE, "-c", script,
            ],
            input=passphrase,
            text=True,
            capture_output=True,
            timeout=120,
            check=False,
        )
    finally:
        clean_up(["rm", "-fv", cname])
    require(res.returncode == 0, f"manual cryptsetup recovery failed (rc={res.returncode}): {res.stderr[-400:]}")
    require(res.stdout.strip() == expected_marker, "manual cryptsetup recovery marker mismatch")


def cleanup_run_devices(run_id: str, work_str: str, cb_id: str, backing_handle: str) -> None:
    """Targeted cleanup of only dm-crypt mappings and loop devices owned by this run."""
    dm_targets = [f"tre-manual-{run_id}"]
    if cb_id:
        dm_targets.insert(0, cb_id)
    script_lines = ["set -u"]
    for dm in dm_targets:
        q = shlex.quote(dm)
        script_lines.append(f"if dmsetup info {q} >/dev/null 2>&1; then cryptsetup close {q} || dmsetup remove {q}; fi")
    match_tokens = [work_str]
    if backing_handle:
        match_tokens.append(backing_handle)
    cond = " || ".join(f'index($2, "{tok}") > 0' for tok in match_tokens)
    script_lines.append(
        f"for dev in $(losetup -l -n -O NAME,BACK-FILE | awk '{cond} {{print $1}}'); do losetup -d \"$dev\"; done"
    )
    res = subprocess.run(
        [
            "docker", "run", "--rm", "--privileged",
            "--name", f"tre-cleanup-{run_id}",
            "-v", "/dev:/dev",
            "--entrypoint", "/bin/sh",
            CRYPTBRIDGE_IMAGE, "-c", "\n".join(script_lines),
        ],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"targeted device cleanup failed (rc={res.returncode}): {res.stderr[-300:]}")


def run_proof() -> int:
    tmpdir = os.environ.get("TMPDIR")
    if not tmpdir or tmpdir == "/tmp":
        raise RuntimeError("TMPDIR must be set to a non-/tmp directory (for example /storage/home/ubuntu/.tmp)")

    require(
        pathlib.Path("/sys/module/dm_crypt").is_dir(),
        "/sys/module/dm_crypt is not loaded on this host; refusing to run without real dm-crypt",
    )

    run_id = uuid.uuid4().hex[:8]
    container = f"tre-cb-proof-{run_id}"
    passphrase = base64.b64encode(secrets.token_bytes(32)).decode()
    wrong_passphrase = base64.b64encode(secrets.token_bytes(32)).decode()
    marker = f"TRE-CRYPTBRIDGE-PROOF-{secrets.token_hex(16)}"
    print(f"info CryptBridge image referenced by commit={CRYPTBRIDGE_COMMIT} (backing: hostpath.csi.k8s.io loop block; Cinder/Magnum/expansion NOT tested)")
    print(f"info passphrase: base64 random 32-byte key (len={len(passphrase)}); marker len={len(marker)}")

    base_loops, base_dms = host_device_inventory(run_id, "before")
    cb_id = ""
    backing_handle = ""

    with tempfile.TemporaryDirectory(prefix=f"tre-cb-proof-{run_id}-", dir=tmpdir) as tmp:
        work = pathlib.Path(tmp)
        backing_dir = work / "hostpath-data"
        backing_dir.mkdir(mode=0o755)
        main_err: Exception | None = None
        cleanup_errors: list[str] = []

        try:
            try:
                docker(
                    "run", "-d", "--name", container, "--privileged",
                    "--tmpfs", "/run", "--tmpfs", "/var/run",
                    "-v", f"{backing_dir}:/var/lib/csi-hostpath-data",
                    K3S_IMAGE, "server",
                    "--disable=traefik,servicelb,metrics-server,local-storage,coredns",
                    "--disable-helm-controller",
                    f"--pause-image={PAUSE_IMAGE}",
                    timeout=180,
                )
                k3s_exec(
                    container, "sh", "-ec",
                    "mkdir -p /run/udev /var/lib/cryptbridge /var/lib/csi-hostpath-data; "
                    "mount --make-rshared /; "
                    "mount --bind /var/lib/cryptbridge /var/lib/cryptbridge; "
                    "mount --make-rshared /var/lib/cryptbridge; "
                    "mount --bind /var/lib/csi-hostpath-data /var/lib/csi-hostpath-data; "
                    "mount --make-rshared /var/lib/csi-hostpath-data",
                )
                wait_until("k3s API server", lambda: k3s_exec(container, "kubectl", "get", "--raw", "/readyz", check=False).returncode == 0, timeout=180)
                k3s_exec(container, "sh", "-ec", "mount --make-rshared /var/lib/kubelet 2>/dev/null || true")
                wait_until(
                    "k3s node Ready",
                    lambda: any(
                        c["type"] == "Ready" and c["status"] == "True"
                        for n in get_json(container, "nodes").get("items", [])
                        for c in n.get("status", {}).get("conditions", [])
                    ),
                    timeout=120,
                )
                print(f"ok   disposable k3s cluster ready ({container}; add-ons disabled, pause image pinned)")

                # Deploy backing block CSI (hostpath.csi.k8s.io) and CryptBridge CSI.
                apply_yaml(container, hostpath_manifests())
                k3s_exec(container, "kubectl", "-n", BACKING_NS, "rollout", "status", "ds/csi-hostpathplugin", "--timeout=180s", timeout=190)
                wait_until("hostpath CSINode registration", lambda: csinode_has_driver(container, HP_DRIVER), timeout=90)

                apply_yaml(container, cryptbridge_manifests())
                apply_yaml(container, [secret_doc(passphrase)], redact_output=True)
                apply_yaml(container, [
                    {
                        "apiVersion": "v1",
                        "kind": "Namespace",
                        "metadata": {
                            "name": WORKLOAD_NS,
                            "labels": {
                                "pod-security.kubernetes.io/enforce": "restricted",
                                "pod-security.kubernetes.io/warn": "restricted",
                                "pod-security.kubernetes.io/audit": "restricted",
                            },
                        },
                    },
                    {
                        "apiVersion": "v1",
                        "kind": "Namespace",
                        "metadata": {
                            "name": BYSTANDER_NS,
                            "labels": {
                                "pod-security.kubernetes.io/enforce": "restricted",
                                "pod-security.kubernetes.io/warn": "restricted",
                                "pod-security.kubernetes.io/audit": "restricted",
                            },
                        },
                    },
                ])
                k3s_exec(container, "kubectl", "-n", DRIVER_NS, "rollout", "status", "deploy/cryptbridge-controller", "--timeout=180s", timeout=190)
                k3s_exec(container, "kubectl", "-n", DRIVER_NS, "rollout", "status", "ds/cryptbridge-node", "--timeout=180s", timeout=190)
                wait_until("CryptBridge CSINode registration", lambda: csinode_has_driver(container, CB_DRIVER), timeout=90)
                pinned_count = assert_all_cluster_images_pinned(container)
                print(f"ok   {HP_DRIVER} and {CB_DRIVER} registered in CSINode; {pinned_count} running cluster containers all digest-pinned")

                # 2. Dynamic PVC in tre-data (restricted PSS) with key Secret in separate tre-storage-keys namespace.
                apply_yaml(container, [{
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "metadata": {"name": PVC_NAME, "namespace": WORKLOAD_NS},
                    "spec": {
                        "accessModes": ["ReadWriteOnce"],
                        "storageClassName": "tre-luks",
                        "resources": {"requests": {"storage": "64Mi"}},
                    },
                }])
                wait_until(
                    "outer PVC Bound",
                    lambda: get_json(container, "-n", WORKLOAD_NS, "pvc", PVC_NAME).get("status", {}).get("phase") == "Bound",
                    timeout=180,
                )
                outer_pvc = get_json(container, "-n", WORKLOAD_NS, "pvc", PVC_NAME)
                outer_pv = get_json(container, "pv", outer_pvc["spec"]["volumeName"])
                require(outer_pv["spec"]["csi"]["driver"] == CB_DRIVER, "outer PV driver mismatch")
                cb_id = outer_pv["spec"]["csi"]["volumeHandle"]
                cv = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)
                luks_uuid = cv["spec"]["uuid"]
                backing_pv_name = cv["status"]["pv"]
                backing_pv = get_json(container, "pv", backing_pv_name)
                require(backing_pv["spec"]["csi"]["driver"] == HP_DRIVER, "backing PV driver mismatch")
                backing_handle = backing_pv["spec"]["csi"]["volumeHandle"]
                backing_pvc = get_json(container, "-n", DRIVER_NS, "pvc", cb_id)
                require(backing_pvc["spec"]["volumeMode"] == "Block", "backing PVC is not volumeMode: Block")
                require(backing_pvc["metadata"]["uid"] == cv["status"]["pvcUID"], "backing PVC UID mismatch")
                require(backing_pv["metadata"]["uid"] == cv["status"]["pvUID"], "backing PV UID mismatch")
                require(backing_pv["spec"]["persistentVolumeReclaimPolicy"] == "Retain", "backing PV reclaim policy is not Retain")
                require(outer_pv["spec"]["persistentVolumeReclaimPolicy"] == "Retain", "outer PV reclaim policy is not Retain")
                require(
                    outer_pv["spec"]["csi"]["nodeStageSecretRef"] == {"name": SECRET_NAME, "namespace": KEY_NS},
                    "outer PV nodeStageSecretRef mismatch",
                )
                require(
                    outer_pv["spec"]["csi"]["nodeExpandSecretRef"] == {"name": SECRET_NAME, "namespace": KEY_NS},
                    "outer PV nodeExpandSecretRef mismatch",
                )
                tre_secrets = get_json(container, "-n", WORKLOAD_NS, "secrets").get("items", [])
                require(not any(s["metadata"]["name"] == SECRET_NAME for s in tre_secrets), f"{SECRET_NAME} unexpectedly present in {WORKLOAD_NS}")
                print(
                    f"ok   provisioned {WORKLOAD_NS}/{PVC_NAME} -> {cb_id} (both PVs Retain, backing Block PVC/PV UIDs pinned, "
                    f"secret refs -> {KEY_NS}/{SECRET_NAME}, absent from {WORKLOAD_NS})"
                )

                # 3. Writer pod writes marker; trace full live device chain from writer mount to backing file.
                apply_yaml(container, [restricted_pod("writer", WORKLOAD_NS, f"printf '%s\\n' {shlex.quote(marker)} > /data/marker.txt && sync && sleep 300")])
                wait_until(
                    "writer pod Ready",
                    lambda: any(
                        c["type"] == "Ready" and c["status"] == "True"
                        for c in get_json(container, "-n", WORKLOAD_NS, "pod", "writer").get("status", {}).get("conditions", [])
                    ),
                    timeout=180,
                )
                wait_until(
                    "marker written",
                    lambda: k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "exec", "writer", "--", "cat", "/data/marker.txt", check=False).stdout.strip() == marker,
                    timeout=60,
                )
                assert_all_cluster_images_pinned(container)

                cv_live = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)
                require(cv_live["status"].get("init") == "ready" and cv_live["status"].get("fsInit") == "ready", "CryptVolume init/fsInit not ready")
                helper_name = f"{cb_id}-{cv_live['status']['epoch']}"
                helper_pod = get_json(container, "-n", DRIVER_NS, "pod", helper_name)
                require(helper_pod["spec"].get("automountServiceAccountToken") is False, "helper pod automountServiceAccountToken not false")

                # Confirm live backing VolumeAttachment exists and is attached.
                vas = get_json(container, "volumeattachments").get("items", [])
                backing_vas = [
                    va for va in vas
                    if va.get("spec", {}).get("source", {}).get("persistentVolumeName") == backing_pv_name
                    and va.get("status", {}).get("attached") is True
                ]
                require(len(backing_vas) == 1, f"expected 1 attached backing VolumeAttachment for {backing_pv_name}, found {len(backing_vas)}")

                # Trace writer /data mount -> mapper major:minor -> dm/uuid -> slave major:minor -> helper export -> loop backing_file.
                writer_dev = k3s_exec(
                    container, "kubectl", "-n", WORKLOAD_NS, "exec", "writer", "--",
                    "sh", "-ec", "awk '$5 == \"/data\" {print $3; exit}' /proc/self/mountinfo",
                ).stdout.strip()
                node_pod = get_json(container, "-n", DRIVER_NS, "pods", "-l", "app=cryptbridge-node")["items"][0]["metadata"]["name"]
                trace_cmd = (
                    "set -eu\n"
                    f"cb={shlex.quote(cb_id)}\n"
                    f"exp=/var/lib/cryptbridge/exports/{shlex.quote(cb_id)}/{cv_live['status']['epoch']}/device\n"
                    "hex_to_mm() { h=$(stat -L -c '%t:%T' \"$1\"); printf '%d:%d' \"0x${h%:*}\" \"0x${h#*:}\"; }\n"
                    "m_mm=$(hex_to_mm \"/dev/mapper/$cb\")\n"
                    "dm_uuid=$(cat \"/sys/dev/block/$m_mm/dm/uuid\")\n"
                    "slave=$(ls \"/sys/dev/block/$m_mm/slaves\")\n"
                    "s_mm=$(cat \"/sys/dev/block/$m_mm/slaves/$slave/dev\")\n"
                    "e_mm=$(hex_to_mm \"$exp\")\n"
                    "b_file=$(cat \"/sys/block/$slave/loop/backing_file\")\n"
                    "printf 'MAPPER=%s\\nDM_UUID=%s\\nSLAVE=%s\\nSLAVE_MM=%s\\nEXPORT_MM=%s\\nBACKING=%s\\n' "
                    "\"$m_mm\" \"$dm_uuid\" \"$slave\" \"$s_mm\" \"$e_mm\" \"$b_file\"\n"
                )
                trace_out = k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "sh", "-ec", trace_cmd).stdout
                trace = dict(ln.split("=", 1) for ln in trace_out.strip().splitlines() if "=" in ln)
                expected_dm_uuid = f"CRYPT-LUKS2-{luks_uuid.replace('-', '')}-{cb_id}"
                require(writer_dev == trace.get("MAPPER"), f"writer /data dev {writer_dev!r} != mapper {trace.get('MAPPER')!r}")
                require(trace.get("DM_UUID") == expected_dm_uuid, f"dm/uuid mismatch: got {trace.get('DM_UUID')!r}")
                require(trace.get("SLAVE_MM") == trace.get("EXPORT_MM"), f"mapper slave {trace.get('SLAVE_MM')} != helper export {trace.get('EXPORT_MM')}")
                require(backing_handle in trace.get("BACKING", ""), f"loop backing_file {trace.get('BACKING')!r} does not name {backing_handle!r}")

                cs_status = k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "cryptsetup", "status", cb_id).stdout
                require("type:    LUKS2" in cs_status and "aes-xts-plain64" in cs_status and "512 bits" in cs_status, f"unexpected cryptsetup status: {cs_status}")
                dm_status = k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "dmsetup", "status", cb_id).stdout
                require(" crypt " in dm_status or dm_status.strip().endswith(" crypt"), f"unexpected dmsetup status: {dm_status}")
                print(
                    f"ok   traced live chain: writer /data ({writer_dev}) -> /dev/mapper/{cb_id} (LUKS2 aes-xts-plain64 512-bit, dm/uuid match) "
                    f"-> {trace['SLAVE']} ({trace['SLAVE_MM']}) -> helper {helper_name} + attached backing VA -> {backing_handle}"
                )

                # 4. Isolation checks: volumeless pods, real Secret RBAC denial, cross-namespace claim refusal.
                bystander_cmd = f"test ! -e /data/marker.txt && test ! -e /dev/mapper/{shlex.quote(cb_id)} && echo NO_DATA_NO_MAPPER"
                apply_yaml(container, [
                    restricted_pod("bystander-same", WORKLOAD_NS, bystander_cmd, mount_claim=None),
                    restricted_pod("bystander-other", BYSTANDER_NS, bystander_cmd, mount_claim=None),
                ])
                for bns, bname in ((WORKLOAD_NS, "bystander-same"), (BYSTANDER_NS, "bystander-other")):
                    wait_until(
                        f"{bns}/{bname} Succeeded",
                        lambda bns=bns, bname=bname: get_json(container, "-n", bns, "pod", bname).get("status", {}).get("phase") == "Succeeded",
                        timeout=90,
                    )
                    out = k3s_exec(container, "kubectl", "-n", bns, "logs", bname).stdout.strip()
                    require(out == "NO_DATA_NO_MAPPER", f"bystander {bns}/{bname} unexpected output: {out!r}")
                    k3s_exec(container, "kubectl", "-n", bns, "delete", "pod", bname, "--wait=true", "--timeout=60s")

                # Verify RBAC denies Secret read for workload, bystander, controller, node, and helper service accounts.
                for sa in (
                    f"system:serviceaccount:{WORKLOAD_NS}:default",
                    f"system:serviceaccount:{BYSTANDER_NS}:default",
                    f"system:serviceaccount:{DRIVER_NS}:cryptbridge-controller",
                    f"system:serviceaccount:{DRIVER_NS}:cryptbridge-node",
                    f"system:serviceaccount:{DRIVER_NS}:cryptbridge-helper",
                ):
                    res = k3s_exec(
                        container, "kubectl", "auth", "can-i", "get", f"secret/{SECRET_NAME}",
                        "-n", KEY_NS, f"--as={sa}", check=False,
                    )
                    require(res.stdout.strip() == "no", f"RBAC unexpectedly allowed Secret get for {sa}: {res.stdout!r}")

                # Verify a pod in other-ns cannot mount tre-data's claim name.
                apply_yaml(container, [restricted_pod("cross-ns-claim", BYSTANDER_NS, "cat /data/marker.txt", mount_claim=PVC_NAME)])
                cross_uid = get_json(container, "-n", BYSTANDER_NS, "pod", "cross-ns-claim")["metadata"]["uid"]
                wait_until(
                    "cross-ns PVC mount refused",
                    lambda: find_pod_event(container, BYSTANDER_NS, cross_uid, "FailedScheduling", f'persistentvolumeclaim "{PVC_NAME}" not found') is not None,
                    timeout=90,
                )
                assert_pod_never_started(get_json(container, "-n", BYSTANDER_NS, "pod", "cross-ns-claim"), "cross-ns-claim")
                k3s_exec(container, "kubectl", "-n", BYSTANDER_NS, "delete", "pod", "cross-ns-claim", "--force", "--grace-period=0")
                print(
                    f"ok   isolation verified: volumeless pods lack data/mapper; RBAC denies get {KEY_NS}/{SECRET_NAME} "
                    f"for all 5 workload/driver SAs; {BYSTANDER_NS} pod cannot mount {WORKLOAD_NS}/{PVC_NAME}"
                )

                # 5. Delete writer pod, verify full detach (kernel mapper + VA + helper gone), scan exact backing file.
                k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "writer", "--wait=true", "--timeout=90s")
                wait_detached(container, cb_id, backing_pv_name, node_pod)

                backing_file = backing_dir / backing_handle
                require(backing_file.is_file(), f"expected exact backing file {backing_file} not found")
                raw_bytes = backing_file.read_bytes()
                require(len(raw_bytes) == EXPECTED_BACKING_BYTES, f"backing file size {len(raw_bytes)} != {EXPECTED_BACKING_BYTES}")
                require(raw_bytes[:6] == b"LUKS\xba\xbe", "raw backing file missing LUKS2 magic")
                require(marker.encode() not in raw_bytes, "plaintext marker found in raw backing file!")
                dump = subprocess.run(
                    [
                        "docker", "run", "--rm", "-v", f"{backing_file}:/work/backing.img:ro",
                        "--entrypoint", "cryptsetup", CRYPTBRIDGE_IMAGE, "luksDump", "/work/backing.img",
                    ],
                    text=True, capture_output=True, check=True, timeout=60,
                ).stdout
                require("\t2\n" in dump or "Version:        2" in dump, "luksDump did not confirm LUKS2 version 2")
                require("aes-xts-plain64" in dump and "512 bits" in dump and luks_uuid in dump and str(LUKS_HEADER_BYTES) in dump, "luksDump metadata mismatch")
                print(
                    f"ok   unstaged/detached (backing VA, helper pod, kernel mapper all gone); exact backing file "
                    f"{backing_handle} ({len(raw_bytes)} bytes) has LUKS2 header matching UUID and zero occurrences of marker"
                )

                # 6. Wrong passphrase and missing key Secret fail closed (verified by Pod UID, reason, message, zero starts).
                apply_yaml(container, [secret_doc(wrong_passphrase)], redact_output=True)
                apply_yaml(container, [restricted_pod("wrong-key", WORKLOAD_NS, "cat /data/marker.txt")])
                wrong_uid = get_json(container, "-n", WORKLOAD_NS, "pod", "wrong-key")["metadata"]["uid"]
                wait_until(
                    "FailedMount on wrong passphrase",
                    lambda: find_pod_event(container, WORKLOAD_NS, wrong_uid, "FailedMount", "cannot unlock") is not None,
                    timeout=120,
                )
                assert_pod_never_started(get_json(container, "-n", WORKLOAD_NS, "pod", "wrong-key"), "wrong-key")
                k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "wrong-key", "--force", "--grace-period=0")
                wait_detached(container, cb_id, backing_pv_name, node_pod)
                print("ok   wrong passphrase refused (Pod-UID FailedMount: 'cannot unlock'; Pending, 0 starts, fully detached)")

                k3s_exec(container, "kubectl", "-n", KEY_NS, "delete", "secret", SECRET_NAME, redact_output=True)
                apply_yaml(container, [restricted_pod("missing-key", WORKLOAD_NS, "cat /data/marker.txt")])
                missing_uid = get_json(container, "-n", WORKLOAD_NS, "pod", "missing-key")["metadata"]["uid"]
                wait_until(
                    "FailedMount on missing Secret",
                    lambda: find_pod_event(container, WORKLOAD_NS, missing_uid, "FailedMount", SECRET_NAME, "not found") is not None,
                    timeout=120,
                )
                assert_pod_never_started(get_json(container, "-n", WORKLOAD_NS, "pod", "missing-key"), "missing-key")
                k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "missing-key", "--force", "--grace-period=0")
                wait_detached(container, cb_id, backing_pv_name, node_pod)
                print(f"ok   missing Secret refused (Pod-UID FailedMount naming '{SECRET_NAME}' 'not found'; Pending, 0 starts, fully detached)")

                apply_yaml(container, [secret_doc(passphrase)], redact_output=True)
                apply_yaml(container, [restricted_pod("reader", WORKLOAD_NS, "cat /data/marker.txt")])
                wait_until(
                    "reader pod Succeeded",
                    lambda: get_json(container, "-n", WORKLOAD_NS, "pod", "reader").get("status", {}).get("phase") == "Succeeded",
                    timeout=180,
                )
                read_back = k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "logs", "reader").stdout.strip()
                require(read_back == marker, "marker mismatch after key restore")
                k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "reader", "--wait=true", "--timeout=90s")
                wait_detached(container, cb_id, backing_pv_name, node_pod)
                print("ok   restored right passphrase mounted volume and read exact marker back")

                # 7. Damaged LUKS2 header on initialized volume: refuse to reformat + full & payload SHA-256 unchanged.
                recovery_copy = work / "offline-recovery.img"
                recovery_copy.write_bytes(backing_file.read_bytes())

                in_k3s_backing = f"/var/lib/csi-hostpath-data/{backing_handle}"
                k3s_exec(
                    container, "sh", "-ec",
                    f"dd if=/dev/zero of={shlex.quote(in_k3s_backing)} bs=1M count=4 conv=notrunc status=none && sync",
                )
                damaged_before = backing_file.read_bytes()
                require(damaged_before[:6] == b"\x00" * 6, "header zeroing failed")
                before_full_sha = hashlib.sha256(damaged_before).hexdigest()
                before_payload_sha = hashlib.sha256(damaged_before[LUKS_HEADER_BYTES:]).hexdigest()

                apply_yaml(container, [restricted_pod("damaged-header", WORKLOAD_NS, "cat /data/marker.txt")])
                damaged_uid = get_json(container, "-n", WORKLOAD_NS, "pod", "damaged-header")["metadata"]["uid"]
                wait_until(
                    "refusal to reformat damaged header",
                    lambda: find_pod_event(
                        container, WORKLOAD_NS, damaged_uid, "FailedMount",
                        "LUKS initialization is incomplete; refusing to reformat",
                    ) is not None,
                    timeout=120,
                )
                assert_pod_never_started(get_json(container, "-n", WORKLOAD_NS, "pod", "damaged-header"), "damaged-header")
                cv_damaged = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)
                require(cv_damaged["status"].get("init") == "ready", "CryptVolume.status.init changed after damaged header refusal")
                k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "damaged-header", "--force", "--grace-period=0")
                wait_detached(container, cb_id, backing_pv_name, node_pod)

                damaged_after = backing_file.read_bytes()
                after_full_sha = hashlib.sha256(damaged_after).hexdigest()
                after_payload_sha = hashlib.sha256(damaged_after[LUKS_HEADER_BYTES:]).hexdigest()
                require(before_full_sha == after_full_sha, "damaged backing file changed after refusal to reformat")
                require(before_payload_sha == after_payload_sha, "payload area changed after refusal to reformat")
                print(
                    f"ok   damaged LUKS2 header refused (Pod-UID FailedMount: refusing to reformat; status.init=ready; "
                    f"full-file and payload SHA-256 identical before/after)"
                )

                # Verify Retain keeps outer PV and backing PVC on outer PVC delete, then cleanly release fixture so hostpathplugin detaches its loop device before k3s shutdown.
                k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pvc", PVC_NAME, "--wait=true", "--timeout=90s")
                wait_until(
                    "outer PV Released under Retain",
                    lambda: get_json(container, "pv", outer_pv["metadata"]["name"]).get("status", {}).get("phase") == "Released",
                    timeout=60,
                )
                require(
                    k3s_exec(container, "kubectl", "-n", DRIVER_NS, "get", "pvc", cb_id, check=False).returncode == 0,
                    "backing PVC disappeared despite outer Retain",
                )
                k3s_exec(
                    container, "kubectl", "patch", "pv", outer_pv["metadata"]["name"], "--type=merge",
                    "-p", '{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}',
                )
                wait_until(
                    "CryptVolume cleaned after outer Delete",
                    lambda: k3s_exec(container, "kubectl", "-n", DRIVER_NS, "get", "cryptvolume", cb_id, check=False).returncode != 0,
                    timeout=120,
                )
                k3s_exec(
                    container, "kubectl", "patch", "pv", backing_pv_name, "--type=merge",
                    "-p", '{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}',
                )
                wait_until(
                    "backing PV deleted by hostpathplugin",
                    lambda: k3s_exec(container, "kubectl", "get", "pv", backing_pv_name, check=False).returncode != 0,
                    timeout=120,
                )
                print("ok   Retain preserved backing PVC on outer claim delete; fixture PVs then deleted cleanly")
            except Exception as err:
                main_err = err
        finally:
            # Independent cleanup stages so a failure in one never skips the others.
            try:
                k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pods", "--all", "--wait=true", "--timeout=60s", check=False)
            except Exception as err:
                cleanup_errors.append(f"pod cleanup: {err}")
            try:
                clean_up(["rm", "-fv", container])
            except Exception as err:
                cleanup_errors.append(f"container cleanup: {err}")

        # 8. Manual offline recovery on intact copy (only if main run succeeded; runs inside its own cleanup guard).
        if main_err is None:
            try:
                manual_cryptsetup_recovery(recovery_copy, passphrase, marker, luks_uuid, run_id)
                print("ok   manual offline recovery on intact copy with cryptsetup + passphrase (no k3s, no driver) read exact marker")
            except Exception as err:
                main_err = err

        # 9. Inspect host loop/dm inventory BEFORE forced cleanup; fail if normal run leaked anything.
        try:
            pre_loops, pre_dms = host_device_inventory(run_id, "preclean")
            leaked_loops, leaked_dms = run_owned_leaks(pre_loops, pre_dms, base_loops, base_dms, run_id, str(work), cb_id, backing_handle)
            if leaked_loops or leaked_dms:
                if main_err is None:
                    main_err = RuntimeError(f"run leaked host devices before forced cleanup: loops={leaked_loops} dms={leaked_dms}")
                cleanup_run_devices(run_id, str(work), cb_id, backing_handle)
        except Exception as err:
            cleanup_errors.append(f"pre-clean inventory/cleanup: {err}")

        # Always verify final host inventory delta is clean, even after a failure.
        try:
            post_loops, post_dms = host_device_inventory(run_id, "after")
            rem_loops, rem_dms = run_owned_leaks(post_loops, post_dms, base_loops, base_dms, run_id, str(work), cb_id, backing_handle)
            require(not rem_loops and not rem_dms, f"leftover host devices after cleanup: loops={rem_loops} dms={rem_dms}")
        except Exception as err:
            cleanup_errors.append(f"final inventory check: {err}")

        if cleanup_errors:
            msg = "; ".join(cleanup_errors)
            if main_err is not None:
                raise RuntimeError(f"{main_err} (cleanup errors: {msg})") from main_err
            raise RuntimeError(f"FAIL: cleanup errors: {msg}")
        if main_err is not None:
            raise main_err

        print("ok   host losetup and dmsetup inventory delta clean (zero leaks before forced cleanup)")

    print("PASS all CryptBridge CSI live dm-crypt encryption checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_proof())
