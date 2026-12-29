#!/usr/bin/env python3
"""Live proof of CryptBridge CSI LUKS2/dm-crypt encryption in disposable k3s.

REQUIRES A PRIVILEGED DOCKER CONTAINER AND KERNEL dm_crypt SUPPORT.
Not wired into CI (see .github/workflows/ci.yml).

Evaluates CryptBridge CSI (https://github.com/cryptbridge-csi/cryptbridge-csi)
at commit c0b3e12c2359f05d762b8b294258a3405a2f235e using its published
digest-pinned image inside a disposable single-container k3s cluster in Docker,
layered over a loop-backed block CSI StorageClass (hostpath.csi.k8s.io).

OpenStack Cinder and OpenStack Magnum are NOT tested by this script.

Checks performed (all with real dm-crypt; fails closed if dm-crypt cannot load):
  1. Dynamic provisioning of a TRE PVC in `tre-data` (Pod Security `restricted`)
     using a fixed infrastructure Secret in `cryptbridge-system` (no Secrets in
     workload namespaces, no Vault).
  2. Restricted-PSS pod writes a random marker to the encrypted volume; active
     dm-crypt mapping verified (LUKS2, aes-xts-plain64, 512-bit, matching UUID).
  3. A second pod without the claim (in `tre-data` and in a separate namespace)
     cannot read the marker, the key Secret, or the mapper device.
  4. After pod deletion and full CSI unstage/detach (mapper closed, helper pod
     and backing VolumeAttachment removed), the raw backing file on disk starts
     with LUKS2 magic (`LUKS\\xba\\xbe`), matches the CryptVolume UUID, and
     contains zero occurrences of the plaintext marker across all raw bytes.
  5. Wrong passphrase and deleted key Secret both fail closed (`FailedMount`,
     pod remains `Pending`). Restoring the right key recovers the exact marker.
  6. Refusal to reformat existing data (review finding 2): after detaching and
     zeroing the LUKS2 header on the backing file while `CryptVolume.status.init`
     is `ready`, CryptBridge refuses to reformat (`LUKS initialization is
     incomplete; refusing to reformat`) and leaves the backing bytes untouched.
  7. Manual offline recovery without CryptBridge or Kubernetes: opening the
     detached backing file directly with `losetup`, `cryptsetup open`, and
     `mount -o ro` using only the passphrase recovers the exact marker.
  8. Clean teardown verified via `losetup -a` and `dmsetup ls`.

Volume expansion is NOT tested here because `hostpathplugin` does not resize
its loop backing file on disk; expansion must be tested on real Cinder.

Design document: docs/tre-volume-encryption.md.
"""

import base64
import json
import os
import pathlib
import secrets
import shlex
import subprocess
import sys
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
# CryptBridge CSI published image pinned in charts/cryptbridge-csi/values.yaml
# at commit c0b3e12c2359f05d762b8b294258a3405a2f235e.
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
    "@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
)

DRIVER_NS = "cryptbridge-system"
BACKING_NS = "csi-hostpath"
WORKLOAD_NS = "tre-data"
BYSTANDER_NS = "other-ns"
SECRET_NAME = "tre-luks-key"
PVC_NAME = "tre-proof-data"
CB_DRIVER = "cryptbridge.csi.local"
HP_DRIVER = "hostpath.csi.k8s.io"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"FAIL: {msg}")


def k3s_exec(container: str, *args: str, stdin: str | None = None, check: bool = True, timeout: int = 120):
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
        # Never print stdin (may contain a Secret manifest).
        raise RuntimeError(f"k3s command {' '.join(args[:4])} failed (rc={res.returncode}): {res.stdout[-600:]}")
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


def apply_yaml(container: str, docs) -> None:
    text = yaml.safe_dump_all(docs)
    k3s_exec(container, "kubectl", "apply", "-f", "-", stdin=text)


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
            "reclaimPolicy": "Delete",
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
    """CryptBridge CSI v0.1.3 (commit c0b3e12c2359f05d762b8b294258a3405a2f235e) manifests."""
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
                # Fixed infrastructure namespace Secret (no Secrets in workload namespaces).
                "csi.storage.k8s.io/node-stage-secret-name": SECRET_NAME,
                "csi.storage.k8s.io/node-stage-secret-namespace": DRIVER_NS,
                "csi.storage.k8s.io/node-expand-secret-name": SECRET_NAME,
                "csi.storage.k8s.io/node-expand-secret-namespace": DRIVER_NS,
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
        "metadata": {"name": SECRET_NAME, "namespace": DRIVER_NS},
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


def wait_detached(container: str, cb_id: str, backing_pv: str) -> None:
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
        return len(pods) == 0

    wait_until(f"{cb_id} fully unstaged and detached", _done, timeout=180)


def pod_events_contain(container: str, namespace: str, pod_name: str, substring: str) -> bool:
    ev = k3s_exec(
        container, "kubectl", "-n", namespace, "get", "events",
        "--field-selector", f"involvedObject.name={pod_name}", "-o", "json", check=False,
    ).stdout
    return substring in ev


def find_backing_file(backing_dir: pathlib.Path, backing_handle: str) -> pathlib.Path:
    candidates = [p for p in backing_dir.rglob("*") if p.is_file() and backing_handle in p.name]
    if not candidates:
        # hostpathplugin names block backing files <vol-id>.img or <vol-id> under /csi-data-dir
        candidates = sorted(
            (p for p in backing_dir.rglob("*") if p.is_file() and p.stat().st_size >= 32 * 1024 * 1024),
            key=lambda p: p.stat().st_size,
            reverse=True,
        )
    require(len(candidates) == 1, f"expected 1 backing file for {backing_handle}, found {len(candidates)}: {[c.name for c in candidates]}")
    return candidates[0]


def manual_cryptsetup_recovery(backing_file: pathlib.Path, passphrase: str, expected_marker: str, expected_uuid: str, run_id: str) -> None:
    """Open the detached raw backing file by hand with cryptsetup, without CryptBridge."""
    dm_name = f"tre-manual-{run_id}"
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
    res = subprocess.run(
        [
            "docker", "run", "--rm", "-i", "--privileged",
            "--name", f"tre-manual-recover-{run_id}",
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
    require(res.returncode == 0, f"manual cryptsetup recovery failed (rc={res.returncode}): {res.stderr[-400:]}")
    require(res.stdout.strip() == expected_marker, "manual cryptsetup recovery marker mismatch")


def force_cleanup_host_devices(run_id: str, work_str: str, cb_id: str) -> None:
    """Best-effort host cleanup of any dm-crypt mapping or loop device from this run."""
    script = (
        "set -u\n"
        f"for dm in {shlex.quote(cb_id)} {shlex.quote('tre-manual-' + run_id)}; do\n"
        "  if [ -n \"$dm\" ] && [ -e \"/dev/mapper/$dm\" ]; then\n"
        "    cryptsetup close \"$dm\" 2>/dev/null || dmsetup remove \"$dm\" 2>/dev/null || true\n"
        "  fi\n"
        "done\n"
        f"for dev in $(losetup -a | grep -F {shlex.quote(work_str)} | cut -d: -f1); do\n"
        "  losetup -d \"$dev\" 2>/dev/null || true\n"
        "done\n"
    )
    subprocess.run(
        [
            "docker", "run", "--rm", "--privileged",
            "--name", f"tre-cleanup-{run_id}",
            "-v", "/dev:/dev",
            "--entrypoint", "/bin/sh",
            CRYPTBRIDGE_IMAGE, "-c", script,
        ],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )


def check_no_leftovers(run_id: str, work_str: str, cb_id: str) -> None:
    """Confirm no loop devices or dm-crypt mappings from this run remain on the host."""
    script = (
        "set -eu\n"
        "echo '--- losetup ---'\n"
        f"losetup -a | grep -F {shlex.quote(work_str)} || echo 'CLEAN'\n"
        "echo '--- dmsetup ---'\n"
        f"dmsetup ls | grep -E {shlex.quote(cb_id + '|tre-manual-' + run_id)} || echo 'CLEAN'\n"
    )
    res = subprocess.run(
        [
            "docker", "run", "--rm", "--privileged",
            "--name", f"tre-clean-check-{run_id}",
            "-v", "/dev:/dev",
            "--entrypoint", "/bin/sh",
            CRYPTBRIDGE_IMAGE, "-c", script,
        ],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    require(res.returncode == 0, f"leftover check failed: {res.stderr}")
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip() and not ln.startswith("---")]
    require(lines == ["CLEAN", "CLEAN"], f"leftover loop or dm-crypt state detected: {res.stdout!r}")


def run_proof() -> int:
    tmpdir = os.environ.get("TMPDIR")
    if not tmpdir or tmpdir == "/tmp":
        raise RuntimeError("TMPDIR must be set to a non-/tmp directory (for example /storage/home/ubuntu/.tmp)")

    # Fail closed if kernel dm_crypt is not loaded.
    require(
        pathlib.Path("/sys/module/dm_crypt").is_dir(),
        "/sys/module/dm_crypt is not loaded on this host; refusing to run without real dm-crypt",
    )

    run_id = uuid.uuid4().hex[:8]
    container = f"tre-cb-proof-{run_id}"
    passphrase = base64.b64encode(secrets.token_bytes(32)).decode()
    wrong_passphrase = base64.b64encode(secrets.token_bytes(32)).decode()
    marker = f"TRE-CRYPTBRIDGE-PROOF-{secrets.token_hex(16)}"
    print(f"info CryptBridge CSI commit={CRYPTBRIDGE_COMMIT} (backing: hostpath.csi.k8s.io loop block; Cinder NOT tested)")
    print(f"info passphrase: base64 random 32-byte key (len={len(passphrase)}); marker len={len(marker)}")

    cb_id = ""
    with tempfile.TemporaryDirectory(prefix=f"tre-cb-proof-{run_id}-", dir=tmpdir) as tmp:
        work = pathlib.Path(tmp)
        backing_dir = work / "hostpath-data"
        backing_dir.mkdir(mode=0o755)
        try:
            docker(
                "run", "-d", "--name", container, "--privileged",
                "--tmpfs", "/run", "--tmpfs", "/var/run",
                "-v", f"{backing_dir}:/var/lib/csi-hostpath-data",
                K3S_IMAGE, "server",
                "--disable=traefik,servicelb,metrics-server,local-storage",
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
            wait_until("k3s node Ready", lambda: " Ready " in k3s_exec(container, "kubectl", "get", "nodes", check=False).stdout, timeout=120)
            print(f"ok   disposable k3s cluster started ({container})")

            # Deploy backing block CSI (hostpath.csi.k8s.io) and CryptBridge CSI.
            apply_yaml(container, hostpath_manifests())
            k3s_exec(container, "kubectl", "-n", BACKING_NS, "rollout", "status", "ds/csi-hostpathplugin", "--timeout=180s", timeout=190)
            wait_until("hostpath CSINode registration", lambda: HP_DRIVER in k3s_exec(container, "kubectl", "get", "csinode", "-o", "json", check=False).stdout, timeout=90)
            print(f"ok   backing block CSI driver {HP_DRIVER} registered")

            apply_yaml(container, cryptbridge_manifests())
            apply_yaml(container, [
                secret_doc(passphrase),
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
            wait_until("CryptBridge CSINode registration", lambda: CB_DRIVER in k3s_exec(container, "kubectl", "get", "csinode", "-o", "json", check=False).stdout, timeout=90)
            print(f"ok   CryptBridge CSI ({CB_DRIVER}) ready in {DRIVER_NS} with fixed infrastructure Secret")

            # 1. Dynamic PVC in tre-data (restricted PSS).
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
            cb_id = outer_pv["spec"]["csi"]["volumeHandle"]
            cv = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)
            luks_uuid = cv["spec"]["uuid"]
            backing_pv_name = cv["status"]["pv"]
            backing_pv = get_json(container, "pv", backing_pv_name)
            backing_handle = backing_pv["spec"]["csi"]["volumeHandle"]
            backing_pvc = get_json(container, "-n", DRIVER_NS, "pvc", cb_id)
            require(backing_pvc["spec"]["volumeMode"] == "Block", "backing PVC is not volumeMode: Block")
            require(
                outer_pv["spec"]["csi"]["nodeStageSecretRef"] == {"name": SECRET_NAME, "namespace": DRIVER_NS},
                "outer PV nodeStageSecretRef mismatch",
            )
            require(
                outer_pv["spec"]["csi"]["nodeExpandSecretRef"] == {"name": SECRET_NAME, "namespace": DRIVER_NS},
                "outer PV nodeExpandSecretRef mismatch",
            )
            print(f"ok   dynamically provisioned {PVC_NAME} -> {cb_id} (backing Block PVC in {DRIVER_NS}, luks_uuid={luks_uuid})")

            # 2. Writer pod writes random marker; verify real dm-crypt mapping & helper pod.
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
            cv_live = get_json(container, "-n", DRIVER_NS, "cryptvolume", cb_id)
            require(cv_live["status"].get("init") == "ready" and cv_live["status"].get("fsInit") == "ready", "CryptVolume init/fsInit not ready")
            helper_name = f"{cb_id}-{cv_live['status']['epoch']}"
            helper_pod = get_json(container, "-n", DRIVER_NS, "pod", helper_name)
            require(helper_pod["spec"].get("automountServiceAccountToken") is False, "helper pod automountServiceAccountToken not false")
            node_pod = get_json(container, "-n", DRIVER_NS, "pods", "-l", "app=cryptbridge-node")["items"][0]["metadata"]["name"]
            cs_status = k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "cryptsetup", "status", cb_id).stdout
            require("type:    LUKS2" in cs_status and "aes-xts-plain64" in cs_status and "512 bits" in cs_status, f"unexpected cryptsetup status: {cs_status}")
            dm_status = k3s_exec(container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--", "dmsetup", "status", cb_id).stdout
            require(" crypt " in dm_status or dm_status.strip().endswith(" crypt"), f"unexpected dmsetup status: {dm_status}")
            print(f"ok   restricted-PSS pod wrote marker; active dm-crypt LUKS2 aes-xts-plain64 512-bit mapping + helper pod {helper_name} verified")

            # 3. Second pod without the claim (same namespace and other namespace) cannot read it.
            bystander_cmd = (
                f"test ! -e /data/marker.txt && "
                f"test ! -e /dev/mapper/{shlex.quote(cb_id)} && "
                f"test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token && "
                f"echo ISOLATED"
            )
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
                require(out == "ISOLATED", f"bystander {bns}/{bname} unexpected output: {out!r}")
                k3s_exec(container, "kubectl", "-n", bns, "delete", "pod", bname, "--wait=true", "--timeout=60s")
            print("ok   second pods without the claim (same and separate namespace) cannot read data, mapper, or key")

            # 4. Delete writer pod, wait for full unstage + detach, scan raw backing bytes.
            k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "writer", "--wait=true", "--timeout=90s")
            wait_detached(container, cb_id, backing_pv_name)
            mapper_gone = k3s_exec(
                container, "kubectl", "-n", DRIVER_NS, "exec", node_pod, "-c", "driver", "--",
                "sh", "-c", f"test ! -e /dev/mapper/{shlex.quote(cb_id)}", check=False,
            )
            require(mapper_gone.returncode == 0, f"/dev/mapper/{cb_id} still exists after detach")

            backing_file = find_backing_file(backing_dir, backing_handle)
            raw_bytes = backing_file.read_bytes()
            require(raw_bytes[:6] == b"LUKS\xba\xbe", "raw backing file missing LUKS2 magic")
            require(marker.encode() not in raw_bytes, "plaintext marker found in raw backing file!")
            dump = subprocess.run(
                [
                    "docker", "run", "--rm", "-v", f"{backing_file}:/work/backing.img:ro",
                    "--entrypoint", "cryptsetup", CRYPTBRIDGE_IMAGE, "luksDump", "/work/backing.img",
                ],
                text=True, capture_output=True, check=True, timeout=60,
            ).stdout
            require(
                "Version:       \t2" in dump or "Version:        2" in dump or "LUKS2" in dump or "\t2\n" in dump,
                f"luksDump did not confirm LUKS2: {dump[:300]}",
            )
            require("aes-xts-plain64" in dump and "512 bits" in dump and luks_uuid in dump, "luksDump cipher/key/uuid mismatch")
            print(f"ok   detached raw backing file ({len(raw_bytes)} bytes): LUKS2 header verified, zero occurrences of marker")

            # 5. Wrong key and missing key fail closed; right key recovers exact marker.
            apply_yaml(container, [secret_doc(wrong_passphrase), restricted_pod("wrong-key", WORKLOAD_NS, "cat /data/marker.txt")])
            wait_until("FailedMount on wrong passphrase", lambda: pod_events_contain(container, WORKLOAD_NS, "wrong-key", "cannot unlock"), timeout=120)
            require(get_json(container, "-n", WORKLOAD_NS, "pod", "wrong-key")["status"]["phase"] == "Pending", "wrong-key pod did not stay Pending")
            k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "wrong-key", "--force", "--grace-period=0")
            wait_detached(container, cb_id, backing_pv_name)
            print("ok   wrong passphrase refused unlock (FailedMount: cannot unlock; pod stayed Pending)")

            k3s_exec(container, "kubectl", "-n", DRIVER_NS, "delete", "secret", SECRET_NAME)
            apply_yaml(container, [restricted_pod("missing-key", WORKLOAD_NS, "cat /data/marker.txt")])
            wait_until("FailedMount on missing Secret", lambda: pod_events_contain(container, WORKLOAD_NS, "missing-key", "not found"), timeout=120)
            require(get_json(container, "-n", WORKLOAD_NS, "pod", "missing-key")["status"]["phase"] == "Pending", "missing-key pod did not stay Pending")
            k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "missing-key", "--force", "--grace-period=0")
            wait_detached(container, cb_id, backing_pv_name)
            print("ok   missing key Secret refused mount (FailedMount: not found; pod stayed Pending)")

            apply_yaml(container, [secret_doc(passphrase), restricted_pod("reader", WORKLOAD_NS, "cat /data/marker.txt")])
            wait_until(
                "reader pod Succeeded",
                lambda: get_json(container, "-n", WORKLOAD_NS, "pod", "reader").get("status", {}).get("phase") == "Succeeded",
                timeout=180,
            )
            read_back = k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "logs", "reader").stdout.strip()
            require(read_back == marker, "marker mismatch after key restore")
            k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "reader", "--wait=true", "--timeout=90s")
            wait_detached(container, cb_id, backing_pv_name)
            print("ok   restored right passphrase mounted volume and read exact marker back")

            # 6. Finding 2: save an intact copy for offline recovery, then damage LUKS header on the live backing file.
            recovery_copy = work / "offline-recovery.img"
            recovery_copy.write_bytes(backing_file.read_bytes())

            in_k3s_backing = f"/var/lib/csi-hostpath-data/{backing_file.name}"
            k3s_exec(
                container, "sh", "-ec",
                f"dd if=/dev/zero of={shlex.quote(in_k3s_backing)} bs=1M count=4 conv=notrunc status=none && sync",
            )
            require(backing_file.read_bytes()[:6] == b"\x00" * 6, "header zeroing failed")

            apply_yaml(container, [restricted_pod("damaged-header", WORKLOAD_NS, "cat /data/marker.txt")])
            wait_until(
                "refusal to reformat damaged header",
                lambda: pod_events_contain(container, WORKLOAD_NS, "damaged-header", "refusing to reformat"),
                timeout=120,
            )
            require(get_json(container, "-n", WORKLOAD_NS, "pod", "damaged-header")["status"]["phase"] == "Pending", "damaged-header pod did not stay Pending")
            k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pod", "damaged-header", "--force", "--grace-period=0")
            wait_detached(container, cb_id, backing_pv_name)
            require(backing_file.read_bytes()[:6] == b"\x00" * 6, "backing header was overwritten despite refusing to reformat!")
            print("ok   damaged LUKS2 header on existing volume refused to reformat (data untouched)")

            # Tear down k3s completely BEFORE manual offline recovery to prove driver independence.
            k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pvc", PVC_NAME, "--wait=true", "--timeout=90s")
        finally:
            try:
                k3s_exec(container, "kubectl", "-n", WORKLOAD_NS, "delete", "pods", "--all", "--wait=true", "--timeout=60s", check=False)
            except Exception:
                pass
            clean_up(["rm", "-fv", container])
            force_cleanup_host_devices(run_id, str(work), cb_id)

        # 8. Manual offline recovery with cryptsetup and passphrase only (no k3s, no CryptBridge).
        manual_cryptsetup_recovery(recovery_copy, passphrase, marker, luks_uuid, run_id)
        print("ok   manual offline recovery with cryptsetup + passphrase (no k3s, no driver) read exact marker")

        # 9. Verify zero loop devices or dm-crypt mappings remain on the host.
        check_no_leftovers(run_id, str(work), cb_id or f"cb-none-{run_id}")
        print("ok   losetup -a and dmsetup ls confirm zero leftover loop devices or dm-crypt mappings")

    print("PASS all CryptBridge CSI live dm-crypt encryption checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_proof())
