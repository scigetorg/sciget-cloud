#!/usr/bin/env python3
"""Proof of LUKS2/dm-crypt CSI volume encryption in a disposable k3s cluster.

Deploys a minimal CSI node driver (luks.csi.sciget.org) in a single-container
k3s cluster in Docker, backed by a loop file under $TMPDIR, with the master key
in a separate namespace (tre-storage/luks-master-key) delivered to kubelet via
PV.spec.csi.nodeStageSecretRef. Workload pods run in tre-data under Pod Security
`restricted` with no access to tre-storage or the key Secret.

Full mode (default, requires dm_crypt already loaded on the host kernel):
  1. Unprivileged pod in tre-data writes a random marker to the encrypted PVC.
  2. Raw backing file on disk starts with LUKS2 magic and omits the marker.
  3. Pod is deleted (unstage closes dm-crypt), rescheduled, and reads the marker.
  4. Replacing or deleting the key Secret causes FailedMount; pod never starts.
  5. Restoring the key Secret allows a rescheduled pod to read the marker again.

Mode --without-dm-crypt (for shared hosts where dm_crypt is not loaded and
loading kernel modules is forbidden): runs the same disposable k3s cluster,
CSI driver, nodeStageSecretRef delivery, restricted-PSS pods, reschedule,
wrong-key/missing-key FailedMount checks, real LUKS2 luksFormat, HKDF-SHA256
passphrase verification (--test-passphrase), and keyslot rotation, while
skipping dm-crypt activation and asserting /proc/modules is unchanged.

Design document: docs/tre-volume-encryption.md.
"""

import argparse
import base64
import contextlib
import hashlib
import hmac
import json
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid

import yaml
from docker_postgres import clean_up, docker

K3S_IMAGE = "rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a"
PYTHON_IMAGE = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
REGISTRAR_IMAGE = "registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.13.0@sha256:d7138bcc3aa5f267403d45ad4292c95397e421ea17a0035888850f424c7de25d"
BUSYBOX_IMAGE = "busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
CSI_PROTO_URL = "https://raw.githubusercontent.com/container-storage-interface/spec/v1.9.0/csi.proto"
CSI_PROTO_SHA256 = "0b625eff0484fa61a1ddb06570a71c118e6af3b8f73e4d860f43d477412e4d55"
DRIVER_NAME = "luks.csi.sciget.org"
HKDF_INFO = b"sciget-tre-luks-v1"

DRIVER_DOCKERFILE = f"""\
FROM {PYTHON_IMAGE} AS stubs
ADD --checksum=sha256:{CSI_PROTO_SHA256} {CSI_PROTO_URL} /src/csi.proto
RUN pip install --no-cache-dir grpcio-tools==1.66.2 \\
    && mkdir /out \\
    && python -m grpc_tools.protoc -I /src --python_out=/out --grpc_python_out=/out /src/csi.proto

FROM {PYTHON_IMAGE}
RUN apt-get update \\
    && apt-get install -y --no-install-recommends cryptsetup-bin e2fsprogs util-linux \\
    && rm -rf /var/lib/apt/lists/* \\
    && pip install --no-cache-dir grpcio==1.66.2 protobuf==5.27.2
COPY --from=stubs /out/ /app/
COPY driver.py /app/
WORKDIR /app
ENTRYPOINT ["python", "/app/driver.py"]
"""

DRIVER_SOURCE = r'''"""Minimal LUKS2 CSI node plugin for the volume-encryption proof."""
from concurrent import futures
import hashlib
import hmac
import logging
import os
import re
import subprocess
import uuid

import grpc
import csi_pb2
import csi_pb2_grpc

log = logging.getLogger("luks-csi-proof")
HKDF_INFO = b"sciget-tre-luks-v1"
VOL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes = HKDF_INFO, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, prev, counter = b"", b"", 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm += prev
        counter += 1
    return okm[:length]


def run(argv, *, stdin_bytes=None, check=True):
    res = subprocess.run(argv, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and res.returncode != 0:
        msg = res.stderr.decode(errors="replace").strip()[-300:]
        raise RuntimeError(f"{argv[0]} exited {res.returncode}: {msg}")
    return res


def is_mounted(path: str) -> bool:
    return run(["mountpoint", "-q", path], check=False).returncode == 0


def ensure_loop(backing: str) -> str:
    out = run(["losetup", "-j", backing, "-n", "-O", "NAME"], check=False).stdout.decode().split()
    if out:
        return out[0]
    return run(["losetup", "--find", "--show", backing]).stdout.decode().strip()


def detach_loops(backing: str) -> None:
    for dev in run(["losetup", "-j", backing, "-n", "-O", "NAME"], check=False).stdout.decode().split():
        run(["losetup", "-d", dev], check=False)


class Node(csi_pb2_grpc.NodeServicer):
    def __init__(self, node_id: str, backing_dir: str, use_dm_crypt: bool):
        self.node_id = node_id
        self.backing_dir = backing_dir
        self.use_dm_crypt = use_dm_crypt

    def NodeGetInfo(self, request, context):
        return csi_pb2.NodeGetInfoResponse(node_id=self.node_id)

    def NodeGetCapabilities(self, request, context):
        return csi_pb2.NodeGetCapabilitiesResponse(capabilities=[
            csi_pb2.NodeServiceCapability(
                rpc=csi_pb2.NodeServiceCapability.RPC(
                    type=csi_pb2.NodeServiceCapability.RPC.STAGE_UNSTAGE_VOLUME
                )
            )
        ])

    def NodeStageVolume(self, request, context):
        vol = request.volume_id
        if not VOL_RE.fullmatch(vol):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "invalid volume_id")
        master_hex = request.secrets.get("master-key", "").strip()
        if not master_hex:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "missing master-key in nodeStageSecretRef")
        try:
            master_key = bytes.fromhex(master_hex)
        except ValueError:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "master-key must be hex")
        if len(master_key) < 32:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "master-key must be at least 32 bytes")

        staging = request.staging_target_path
        os.makedirs(staging, exist_ok=True)
        if is_mounted(staging):
            return csi_pb2.NodeStageVolumeResponse()

        backing = os.path.join(self.backing_dir, f"{vol}.img")
        if not os.path.exists(backing):
            context.abort(grpc.StatusCode.NOT_FOUND, f"backing file missing for {vol}")

        # In --without-dm-crypt mode, keep the LUKS2 header check on a dedicated file
        # so cryptsetup never triggers host kernel module loading via dm-crypt.
        luks_target = backing if self.use_dm_crypt else os.path.join(self.backing_dir, f"{vol}.luks")
        if not self.use_dm_crypt and not os.path.exists(luks_target):
            with open(luks_target, "wb") as handle:
                handle.truncate(32 * 1024 * 1024)

        is_luks = run(["cryptsetup", "isLuks", luks_target], check=False).returncode == 0
        if not is_luks:
            vol_uuid = str(uuid.uuid4())
            passphrase = hkdf_sha256(master_key, vol_uuid.encode())
            run([
                "cryptsetup", "luksFormat", "--type", "luks2",
                "--cipher", "aes-xts-plain64", "--key-size", "512",
                "--hash", "sha256", "--pbkdf", "pbkdf2",
                "--pbkdf-force-iterations", "1000",
                "--uuid", vol_uuid, "--batch-mode", "--key-file=-",
                luks_target,
            ], stdin_bytes=passphrase)
            log.info("formatted LUKS2 container for %s (uuid=%s)", vol, vol_uuid)
        else:
            vol_uuid = run(["cryptsetup", "luksUUID", luks_target]).stdout.decode().strip()
            passphrase = hkdf_sha256(master_key, vol_uuid.encode())

        if self.use_dm_crypt:
            loop_dev = ensure_loop(backing)
            dm_name = f"luks-{vol}"
            mapper = f"/dev/mapper/{dm_name}"
            if not os.path.exists(mapper):
                opened = run(
                    ["cryptsetup", "open", "--type", "luks2", "--key-file=-", loop_dev, dm_name],
                    stdin_bytes=passphrase, check=False,
                )
                if opened.returncode != 0:
                    detach_loops(backing)
                    msg = opened.stderr.decode(errors="replace").strip()[-200:]
                    context.abort(grpc.StatusCode.PERMISSION_DENIED, f"LUKS open failed: {msg}")
            block_dev = mapper
        else:
            checked = run(
                ["cryptsetup", "open", "--test-passphrase", "--key-file=-", luks_target],
                stdin_bytes=passphrase, check=False,
            )
            if checked.returncode != 0:
                msg = checked.stderr.decode(errors="replace").strip()[-200:]
                context.abort(grpc.StatusCode.PERMISSION_DENIED, f"LUKS key check failed: {msg}")
            block_dev = ensure_loop(backing)

        if not run(["blkid", "-o", "value", "-s", "TYPE", block_dev], check=False).stdout.strip():
            run(["mkfs.ext4", "-q", "-F", "-m", "0", block_dev])
        run(["mount", "-t", "ext4", block_dev, staging])
        log.info("staged %s at %s (dm_crypt=%s)", vol, staging, self.use_dm_crypt)
        return csi_pb2.NodeStageVolumeResponse()

    def NodeUnstageVolume(self, request, context):
        vol = request.volume_id
        staging = request.staging_target_path
        if is_mounted(staging):
            run(["umount", staging])
        if self.use_dm_crypt:
            dm_name = f"luks-{vol}"
            if os.path.exists(f"/dev/mapper/{dm_name}"):
                run(["cryptsetup", "close", dm_name])
        backing = os.path.join(self.backing_dir, f"{vol}.img")
        detach_loops(backing)
        log.info("unstaged %s", vol)
        return csi_pb2.NodeUnstageVolumeResponse()

    def NodePublishVolume(self, request, context):
        target = request.target_path
        os.makedirs(target, exist_ok=True)
        if not is_mounted(target):
            run(["mount", "--bind", request.staging_target_path, target])
        return csi_pb2.NodePublishVolumeResponse()

    def NodeUnpublishVolume(self, request, context):
        target = request.target_path
        if is_mounted(target):
            run(["umount", target])
        return csi_pb2.NodeUnpublishVolumeResponse()


class Identity(csi_pb2_grpc.IdentityServicer):
    def __init__(self, name: str):
        self.name = name

    def GetPluginInfo(self, request, context):
        return csi_pb2.GetPluginInfoResponse(name=self.name, vendor_version="proof-1")

    def GetPluginCapabilities(self, request, context):
        return csi_pb2.GetPluginCapabilitiesResponse()

    def Probe(self, request, context):
        return csi_pb2.ProbeResponse()


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    endpoint = os.environ.get("CSI_ENDPOINT", "unix:///csi/csi.sock")
    sock = endpoint.removeprefix("unix://")
    if os.path.exists(sock):
        os.unlink(sock)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    csi_pb2_grpc.add_IdentityServicer_to_server(Identity(os.environ["DRIVER_NAME"]), server)
    csi_pb2_grpc.add_NodeServicer_to_server(
        Node(
            os.environ["NODE_NAME"],
            os.environ["BACKING_DIR"],
            os.environ.get("USE_DM_CRYPT", "1") == "1",
        ),
        server,
    )
    server.add_insecure_port(endpoint)
    server.start()
    log.info("listening on %s", endpoint)
    server.wait_for_termination()


if __name__ == "__main__":
    main()
'''


def loaded_modules():
    return sorted(line.split()[0] for line in pathlib.Path("/proc/modules").read_text().splitlines() if line.strip())


def hkdf_sha256(ikm: bytes, salt: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, prev, counter = b"", b"", 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + HKDF_INFO + bytes([counter]), hashlib.sha256).digest()
        okm += prev
        counter += 1
    return okm[:length]


def k3s_exec(container, *args, stdin=None, check=True, timeout=120):
    res = subprocess.run(
        ["docker", "exec", "-i", container, *args],
        input=stdin, text=True, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"command {' '.join(args[:4])} failed (rc={res.returncode}): {res.stdout[-500:]}")
    return res


def wait_until(label, fn, timeout=180, interval=1.0):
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


def apply_yaml(container, docs):
    text = yaml.safe_dump_all(docs)
    k3s_exec(container, "kubectl", "apply", "-f", "-", stdin=text)


def secret_doc(master_hex: str):
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "luks-master-key", "namespace": "tre-storage"},
        "type": "Opaque",
        "data": {"master-key": base64.b64encode(master_hex.encode()).decode()},
    }


def restricted_pod(name: str, command):
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "tre-data"},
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
            "containers": [{
                "name": "app",
                "image": BUSYBOX_IMAGE,
                "imagePullPolicy": "IfNotPresent",
                "command": ["sh", "-ec", command],
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                },
                "volumeMounts": [{"name": "data", "mountPath": "/data"}],
            }],
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "tre-proof-data"}}],
        },
    }


def base_manifests(driver_image: str, master_hex: str, use_dm_crypt: bool):
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "tre-storage"}},
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "tre-data",
                "labels": {
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/warn": "restricted",
                    "pod-security.kubernetes.io/audit": "restricted",
                },
            },
        },
        secret_doc(master_hex),
        {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSIDriver",
            "metadata": {"name": DRIVER_NAME},
            "spec": {
                "attachRequired": False,
                "fsGroupPolicy": "File",
                "volumeLifecycleModes": ["Persistent"],
            },
        },
        {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": "tre-luks"},
            "provisioner": DRIVER_NAME,
            "reclaimPolicy": "Retain",
            "volumeBindingMode": "Immediate",
            "parameters": {
                "csi.storage.k8s.io/node-stage-secret-name": "luks-master-key",
                "csi.storage.k8s.io/node-stage-secret-namespace": "tre-storage",
            },
        },
        {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "luks-csi-node", "namespace": "tre-storage"},
            "spec": {
                "selector": {"matchLabels": {"app": "luks-csi-node"}},
                "template": {
                    "metadata": {"labels": {"app": "luks-csi-node"}},
                    "spec": {
                        "automountServiceAccountToken": False,
                        "containers": [
                            {
                                "name": "driver",
                                "image": driver_image,
                                "imagePullPolicy": "Never",
                                "securityContext": {"privileged": True},
                                "env": [
                                    {"name": "DRIVER_NAME", "value": DRIVER_NAME},
                                    {"name": "BACKING_DIR", "value": "/var/lib/luks-proof"},
                                    {"name": "USE_DM_CRYPT", "value": "1" if use_dm_crypt else "0"},
                                    {"name": "NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
                                ],
                                "volumeMounts": [
                                    {"name": "plugin", "mountPath": "/csi"},
                                    {"name": "kubelet", "mountPath": "/var/lib/kubelet", "mountPropagation": "Bidirectional"},
                                    {"name": "dev", "mountPath": "/dev"},
                                    {"name": "backing", "mountPath": "/var/lib/luks-proof"},
                                ],
                            },
                            {
                                "name": "registrar",
                                "image": REGISTRAR_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": [
                                    "--csi-address=/csi/csi.sock",
                                    f"--kubelet-registration-path=/var/lib/kubelet/plugins/{DRIVER_NAME}/csi.sock",
                                ],
                                "volumeMounts": [
                                    {"name": "plugin", "mountPath": "/csi"},
                                    {"name": "registration", "mountPath": "/registration"},
                                ],
                            },
                        ],
                        "volumes": [
                            {"name": "plugin", "hostPath": {"path": f"/var/lib/kubelet/plugins/{DRIVER_NAME}", "type": "DirectoryOrCreate"}},
                            {"name": "registration", "hostPath": {"path": "/var/lib/kubelet/plugins_registry", "type": "Directory"}},
                            {"name": "kubelet", "hostPath": {"path": "/var/lib/kubelet", "type": "Directory"}},
                            {"name": "dev", "hostPath": {"path": "/dev", "type": "Directory"}},
                            {"name": "backing", "hostPath": {"path": "/var/lib/luks-proof", "type": "Directory"}},
                        ],
                    },
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": {"name": "tre-proof-pv"},
            "spec": {
                "capacity": {"storage": "64Mi"},
                "accessModes": ["ReadWriteOnce"],
                "persistentVolumeReclaimPolicy": "Retain",
                "storageClassName": "tre-luks",
                "csi": {
                    "driver": DRIVER_NAME,
                    "volumeHandle": "tre-proof-vol",
                    "fsType": "ext4",
                    "nodeStageSecretRef": {"name": "luks-master-key", "namespace": "tre-storage"},
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "tre-proof-data", "namespace": "tre-data"},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": "tre-luks",
                "volumeName": "tre-proof-pv",
                "resources": {"requests": {"storage": "64Mi"}},
            },
        },
    ]


def verify_luks2_keyslot_rotation(luks_file: pathlib.Path, master_hex: str, work: pathlib.Path) -> None:
    """Prove LUKS2 keyslot rotation works in place without re-encrypting data."""
    copy = work / "rotation-check.luks"
    copy.write_bytes(luks_file.read_bytes())
    vol_uuid = subprocess.run(
        ["cryptsetup", "luksUUID", str(copy)], check=True, text=True, capture_output=True,
    ).stdout.strip()
    old_pass = hkdf_sha256(bytes.fromhex(master_hex), vol_uuid.encode())
    new_master = secrets.token_bytes(32)
    new_pass = hkdf_sha256(new_master, vol_uuid.encode())

    with tempfile.NamedTemporaryFile(prefix="luks-old-", dir=work) as f_old, tempfile.NamedTemporaryFile(prefix="luks-new-", dir=work) as f_new:
        f_old.write(old_pass)
        f_old.flush()
        f_new.write(new_pass)
        f_new.flush()
        subprocess.run(
            ["cryptsetup", "luksAddKey", "--disable-locks", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
             "--batch-mode", "--key-file", f_old.name, str(copy), f_new.name],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["cryptsetup", "luksKillSlot", "--disable-locks", "--batch-mode", "--key-file", f_new.name, str(copy), "0"],
            check=True, capture_output=True,
        )
        old_rc = subprocess.run(
            ["cryptsetup", "open", "--test-passphrase", "--key-file", f_old.name, str(copy)],
            check=False, capture_output=True,
        ).returncode
        new_rc = subprocess.run(
            ["cryptsetup", "open", "--test-passphrase", "--key-file", f_new.name, str(copy)],
            check=False, capture_output=True,
        ).returncode
    if old_rc == 0 or new_rc != 0:
        raise AssertionError(f"keyslot rotation check failed: old_rc={old_rc}, new_rc={new_rc}")
    print(f"ok   LUKS2 keyslot rotation: old master key rejected (rc={old_rc}), new master key accepted (rc={new_rc})")


def import_image_to_k3s(container: str, image_ref: str) -> None:
    save = subprocess.Popen(["docker", "save", image_ref], stdout=subprocess.PIPE)
    imp = subprocess.Popen(
        ["docker", "exec", "-i", container, "ctr", "images", "import", "-"],
        stdin=save.stdout, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    save.stdout.close()
    out, _ = imp.communicate(timeout=180)
    save_rc = save.wait(timeout=30)
    if save_rc != 0 or imp.returncode != 0:
        raise RuntimeError(f"image import failed for {image_ref}: save={save_rc} import={imp.returncode} {out.decode(errors='replace')[-300:]}")


@contextlib.contextmanager
def build_driver_image(work: pathlib.Path, tag: str):
    ctx = work / "driver-build"
    ctx.mkdir()
    (ctx / "Dockerfile").write_text(DRIVER_DOCKERFILE)
    (ctx / "driver.py").write_text(DRIVER_SOURCE)
    docker("build", "-q", "-t", tag, str(ctx), timeout=300)
    try:
        yield tag
    finally:
        clean_up(["rmi", "-f", tag])


def run_proof(use_dm_crypt: bool) -> int:
    mods_before = loaded_modules()
    run_id = uuid.uuid4().hex[:8]
    container = f"tre-luks-proof-{run_id}"
    driver_tag = f"local/tre-luks-csi-proof:{run_id}"
    master_hex = secrets.token_hex(32)
    wrong_hex = secrets.token_hex(32)
    marker = f"TRE-LUKS-PROOF-MARKER-{secrets.token_hex(12)}"

    with tempfile.TemporaryDirectory(prefix=f"tre-luks-proof-{run_id}-") as tmp:
        work = pathlib.Path(tmp)
        backing_dir = work / "backing"
        backing_dir.mkdir(mode=0o755)
        backing_file = backing_dir / "tre-proof-vol.img"
        with open(backing_file, "wb") as handle:
            handle.truncate(64 * 1024 * 1024)

        with build_driver_image(work, driver_tag):
            try:
                docker(
                    "run", "-d", "--name", container, "--privileged",
                    "--tmpfs", "/run", "--tmpfs", "/var/run",
                    "-v", f"{backing_dir}:/var/lib/luks-proof",
                    K3S_IMAGE, "server",
                    "--disable=traefik,servicelb,metrics-server,local-storage",
                    timeout=180,
                )
                k3s_exec(container, "sh", "-ec", "mount --make-rshared /")
                wait_until("k3s API server", lambda: k3s_exec(container, "kubectl", "get", "--raw", "/readyz", check=False).returncode == 0, timeout=180)
                k3s_exec(container, "sh", "-ec", "mount --make-rshared /; mount --make-rshared /var/lib/kubelet 2>/dev/null || true")
                wait_until("k3s node Ready", lambda: " Ready " in k3s_exec(container, "kubectl", "get", "nodes", check=False).stdout, timeout=120)
                print(f"ok   disposable k3s cluster started ({container})")

                for img in (driver_tag, REGISTRAR_IMAGE, BUSYBOX_IMAGE):
                    import_image_to_k3s(container, img)

                apply_yaml(container, base_manifests(driver_tag, master_hex, use_dm_crypt))
                k3s_exec(container, "kubectl", "-n", "tre-storage", "rollout", "status", "ds/luks-csi-node", "--timeout=120s", timeout=130)
                wait_until(
                    "CSI driver registered on CSINode",
                    lambda: DRIVER_NAME in k3s_exec(container, "kubectl", "get", "csinode", "-o", "json", check=False).stdout,
                    timeout=90,
                )
                print(f"ok   CSI driver {DRIVER_NAME} registered in tre-storage (automountServiceAccountToken=false)")

                # 1. Write marker from a restricted-PSS pod in tre-data.
                apply_yaml(container, [restricted_pod("writer", f"printf '%s\\n' '{marker}' > /data/marker.txt && sync")])
                wait_until(
                    "writer pod Succeeded",
                    lambda: k3s_exec(container, "kubectl", "-n", "tre-data", "get", "pod", "writer", "-o", "jsonpath={.status.phase}", check=False).stdout == "Succeeded",
                    timeout=120,
                )
                print("ok   restricted-PSS pod in tre-data wrote marker to CSI volume")

                # 2. Delete writer and wait for unstage (dm-crypt closed / loop detached).
                k3s_exec(container, "kubectl", "-n", "tre-data", "delete", "pod", "writer", "--wait=true", "--timeout=60s")
                wait_until(
                    "NodeUnstageVolume completed",
                    lambda: "unstaged tre-proof-vol" in k3s_exec(container, "kubectl", "-n", "tre-storage", "logs", "ds/luks-csi-node", "-c", "driver", check=False).stdout,
                    timeout=60,
                )
                print("ok   writer pod deleted and CSI NodeUnstageVolume closed the volume")

                # 3. Inspect raw backing file / LUKS2 header on disk.
                luks_path = backing_file if use_dm_crypt else backing_dir / "tre-proof-vol.luks"
                raw_luks = luks_path.read_bytes()
                assert raw_luks[:6] == b"LUKS\xba\xbe", "LUKS2 magic missing on disk"
                dump = subprocess.run(["cryptsetup", "luksDump", str(luks_path)], check=True, text=True, capture_output=True).stdout
                assert "Version:" in dump and "aes-xts-plain64" in dump and "512 bits" in dump, dump
                print("ok   on-disk LUKS2 header verified (magic LUKS\\xba\\xbe, aes-xts-plain64, 512-bit key)")

                if use_dm_crypt:
                    raw_backing = backing_file.read_bytes()
                    assert marker.encode() not in raw_backing, "plaintext marker found in raw backing file!"
                    print("ok   raw backing file scan: marker absent from all 64 MiB of backing storage")
                else:
                    print("SKIP dm-crypt block mapping and raw backing-file ciphertext scan (dm_crypt module not loaded on host)")

                # 4. Reschedule a new pod and read the marker back.
                apply_yaml(container, [restricted_pod("reader", "cat /data/marker.txt")])
                wait_until(
                    "reader pod Succeeded",
                    lambda: k3s_exec(container, "kubectl", "-n", "tre-data", "get", "pod", "reader", "-o", "jsonpath={.status.phase}", check=False).stdout == "Succeeded",
                    timeout=120,
                )
                read_back = k3s_exec(container, "kubectl", "-n", "tre-data", "logs", "reader").stdout.strip()
                assert read_back == marker, f"marker mismatch after reschedule: got {read_back!r}"
                print("ok   rescheduled pod in tre-data read exact marker back from volume")
                k3s_exec(container, "kubectl", "-n", "tre-data", "delete", "pod", "reader", "--wait=true", "--timeout=60s")
                wait_until(
                    "second NodeUnstageVolume",
                    lambda: k3s_exec(container, "kubectl", "-n", "tre-storage", "logs", "ds/luks-csi-node", "-c", "driver", check=False).stdout.count("unstaged tre-proof-vol") >= 2,
                    timeout=60,
                )

                # 5. Wrong key in tre-storage/luks-master-key refuses to open the volume.
                apply_yaml(container, [secret_doc(wrong_hex), restricted_pod("wrong-key", "cat /data/marker.txt")])
                def wrong_key_failed():
                    ev = k3s_exec(container, "kubectl", "-n", "tre-data", "get", "events", "--field-selector", "involvedObject.name=wrong-key,reason=FailedMount", "-o", "json", check=False).stdout
                    return "No key available with this passphrase" in ev or "PermissionDenied" in ev
                wait_until("FailedMount on wrong key", wrong_key_failed, timeout=90)
                phase = k3s_exec(container, "kubectl", "-n", "tre-data", "get", "pod", "wrong-key", "-o", "jsonpath={.status.phase}").stdout
                assert phase == "Pending", f"wrong-key pod unexpectedly entered phase {phase}"
                print("ok   wrong master key in tre-storage Secret refused volume open (FailedMount: No key available with this passphrase)")
                k3s_exec(container, "kubectl", "-n", "tre-data", "delete", "pod", "wrong-key", "--force", "--grace-period=0")

                # 6. Missing key Secret refuses to mount the volume.
                k3s_exec(container, "kubectl", "-n", "tre-storage", "delete", "secret", "luks-master-key")
                apply_yaml(container, [restricted_pod("missing-key", "cat /data/marker.txt")])
                def missing_key_failed():
                    ev = k3s_exec(container, "kubectl", "-n", "tre-data", "get", "events", "--field-selector", "involvedObject.name=missing-key,reason=FailedMount", "-o", "json", check=False).stdout
                    return "not found" in ev
                wait_until("FailedMount on missing Secret", missing_key_failed, timeout=90)
                phase = k3s_exec(container, "kubectl", "-n", "tre-data", "get", "pod", "missing-key", "-o", "jsonpath={.status.phase}").stdout
                assert phase == "Pending", f"missing-key pod unexpectedly entered phase {phase}"
                print("ok   deleted key Secret refused volume mount (FailedMount: secret not found)")
                k3s_exec(container, "kubectl", "-n", "tre-data", "delete", "pod", "missing-key", "--force", "--grace-period=0")

                # 7. Restore right key Secret and verify recovery.
                apply_yaml(container, [secret_doc(master_hex), restricted_pod("recovered", "cat /data/marker.txt")])
                wait_until(
                    "recovered pod Succeeded",
                    lambda: k3s_exec(container, "kubectl", "-n", "tre-data", "get", "pod", "recovered", "-o", "jsonpath={.status.phase}", check=False).stdout == "Succeeded",
                    timeout=120,
                )
                recovered = k3s_exec(container, "kubectl", "-n", "tre-data", "logs", "recovered").stdout.strip()
                assert recovered == marker, "marker mismatch after key restore"
                print("ok   restored master key recovered volume and read exact marker back")
                k3s_exec(container, "kubectl", "-n", "tre-data", "delete", "pod", "recovered", "--wait=true", "--timeout=60s")
                wait_until(
                    "third NodeUnstageVolume",
                    lambda: k3s_exec(container, "kubectl", "-n", "tre-storage", "logs", "ds/luks-csi-node", "-c", "driver", check=False).stdout.count("unstaged tre-proof-vol") >= 3,
                    timeout=60,
                )

                # 8. LUKS2 keyslot rotation check (in-place master key rotation without re-encrypting data).
                verify_luks2_keyslot_rotation(luks_path, master_hex, work)
            finally:
                clean_up(["rm", "-fv", container])

    mods_after = loaded_modules()
    if not use_dm_crypt:
        added = sorted(set(mods_after) - set(mods_before))
        assert not added, f"host kernel modules changed unexpectedly: {added}"
        print("ok   host /proc/modules unchanged (zero kernel modules loaded)")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--without-dm-crypt",
        action="store_true",
        help="Run the k3s CSI + LUKS2 userspace checks without loading or calling dm-crypt (for shared hosts without dm_crypt loaded).",
    )
    args = parser.parse_args(argv)
    dm_crypt_loaded = pathlib.Path("/sys/module/dm_crypt").is_dir()
    if not dm_crypt_loaded and not args.without_dm_crypt:
        sys.stderr.write(textwrap.dedent("""\
            FAIL: /sys/module/dm_crypt is not loaded on this host.
            Calling `cryptsetup open` in a privileged container would trigger kernel
            request_module("dm-crypt") and load dm_crypt on the host kernel.
            Load dm_crypt on a dedicated test host to run the full proof, or pass
            --without-dm-crypt to verify the k3s CSI Secret-delivery, pod reschedule,
            LUKS2 formatting, passphrase rejection, and keyslot rotation without dm-crypt.
        """))
        return 2
    return run_proof(use_dm_crypt=not args.without_dm_crypt)


if __name__ == "__main__":
    raise SystemExit(main())
