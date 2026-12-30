#!/usr/bin/env python3
"""Exercise CryptBridge against an explicitly selected lab cluster.

Creates only resources labelled with this run's ID. Keeps failed resources for
diagnosis unless --cleanup is used with the run ID printed at startup.
"""
import argparse
import base64
import json
import secrets
import shlex
import subprocess
import time


class Lab:
    def __init__(self, args):
        self.args = args
        self.run = args.run or "cb-e2e-" + time.strftime("%m%d%H%M%S")
        self.ns = self.run
        self.labels = {"cryptbridge.csi.local/test": self.run}
        self.key = base64.b64encode(secrets.token_bytes(32)).decode()
        self.k = ["kubectl", "--kubeconfig", args.kubeconfig, "--request-timeout=30s"]
        self.image = args.image or self.get("deployment", "cryptbridge-controller", args.driver_namespace)[
            "spec"]["template"]["spec"]["containers"][0]["image"]

        nodes = json.loads(self.call("get", "nodes", "-o", "json").stdout)["items"]
        self.nodes = sorted(n["metadata"]["name"] for n in nodes if any(
            c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"]))
        self.node = self.nodes[0]

    def call(self, *args, data=None, check=True):
        result = subprocess.run(self.k + list(args), input=data, capture_output=True, text=True)
        if check and result.returncode:
            # Do not print submitted objects: a Secret can be among them.
            raise RuntimeError(f"kubectl {args[0]} failed: {result.stderr.strip()}")
        return result

    def get(self, kind, name, ns=None):
        flags = ["-n", ns] if ns else []
        return json.loads(self.call(*flags, "get", kind, name, "-o", "json").stdout)

    def apply(self, obj):
        obj.setdefault("metadata", {}).setdefault("labels", {}).update(self.labels)
        self.call("apply", "-f", "-", data=json.dumps(obj))

    def wait(self, desc, fn, timeout=360):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if fn():
                print("PASS", desc, flush=True)
                return
            time.sleep(2)
        raise RuntimeError("timed out: " + desc)

    def absent(self, kind, name, ns=None):
        flags = ["-n", ns] if ns else []
        return self.call(*flags, "get", kind, name, "--ignore-not-found", "-o", "name").stdout == ""

    def delete(self, kind, name, ns=None):
        flags = ["-n", ns] if ns else []
        self.call(*flags, "delete", kind, name, "--ignore-not-found", "--wait=false")

    def exec(self, pod, command, ns=None, container=None):
        flags = ["-c", container] if container else []
        return self.call("-n", ns or self.ns, "exec", pod, *flags, "--", "sh", "-ec", command).stdout.strip()

    def set_key(self, key):
        self.apply({"apiVersion": "v1", "kind": "Secret", "metadata": {
            "name": "key", "namespace": self.ns}, "stringData": {"passphrase": key}})

    def setup(self):
        self.apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": self.ns}})
        self.set_key(self.key)
        for fs in ("ext4", "xfs", "block", "retain", "single"):
            self.apply({"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
                        "metadata": {"name": self.run + "-" + fs, "annotations": {
                            "cdi.harvesterhci.io/storageProfileVolumeModeAccessModes":
                                '{"Block":["ReadWriteOnce"],"Filesystem":["ReadWriteOnce"]}',
                            "cdi.harvesterhci.io/storageProfileCloneStrategy": "copy"}},
                        "provisioner": "cryptbridge.csi.local", "volumeBindingMode": "Immediate",
                        "allowVolumeExpansion": True, "reclaimPolicy": "Retain" if fs == "retain" else "Delete",
                        "parameters": {"baseStorageClass": self.args.base_class,
                                       "csi.storage.k8s.io/fstype": "xfs" if fs == "xfs" else "ext4",
                                       "csi.storage.k8s.io/node-stage-secret-name": "key",
                                       "csi.storage.k8s.io/node-stage-secret-namespace": "${pvc.namespace}",
                                       "csi.storage.k8s.io/node-expand-secret-name": "key",
                                       "csi.storage.k8s.io/node-expand-secret-namespace": "${pvc.namespace}"}})

    def claim(self, name):
        self.apply({"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {
            "name": name, "namespace": self.ns}, "spec": {
                "storageClassName": self.run + "-" + name, "accessModes": ["ReadWriteOncePod" if name == "single" else "ReadWriteOnce"],
                "volumeMode": "Block" if name == "block" else "Filesystem",
                "resources": {"requests": {"storage": "384Mi"}}}})
        self.wait(name + " provisioned", lambda: self.get("pvc", name, self.ns).get("status", {}).get("phase") == "Bound")
        pvc = self.get("pvc", name, self.ns)
        pv = self.get("pv", pvc["spec"]["volumeName"])
        return pv["metadata"]["name"], pv["spec"]["csi"]["volumeHandle"]

    def pod(self, claim, name=None, node=None, schedule=False):
        name = name or claim
        container = {"name": "app", "image": self.image,
                     "command": ["sh", "-c", "trap 'exit 0' TERM; while :; do sleep 5 & wait $!; done"],
                     "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"memory": "64Mi"}}}
        if claim == "block":
            container["volumeDevices"] = [{"name": "data", "devicePath": "/dev/data"}]
        else:
            container["securityContext"] = {"runAsUser": 1000, "runAsGroup": 1000}
            container["command"] = ["sh", "-ec", "trap 'exit 0' TERM; i=0; "
                                    "while :; do i=$((i+1)); echo $i > /data/.live; mv /data/.live /data/live; "
                                    "sync /data/live; sleep 1 & wait $!; done"]
            container["volumeMounts"] = [{"name": "data", "mountPath": "/data"}]
        if name != claim:
            container["command"] = ["sh", "-c", "sleep 3600"]
        spec = {"securityContext": {"fsGroup": 1000}, "terminationGracePeriodSeconds": 10,
                "containers": [container],
                "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": claim}}]}
        if not schedule:
            spec["nodeName"] = node or self.node
        if schedule and node:
            spec["nodeSelector"] = {"cryptbridge.csi.local/node": node}
        self.apply({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": self.ns},
                    "spec": spec})

    def ready(self, name):
        pod = self.get("pod", name, self.ns)
        return any(c["type"] == "Ready" and c["status"] == "True" for c in pod.get("status", {}).get("conditions", []))

    def record(self, ident):
        return self.get("cryptvolume", ident, self.args.driver_namespace)

    def detached(self, ident):
        return not self.record(ident).get("status", {}).get("node")

    def node_pod(self, ident):
        items = json.loads(self.call("-n", self.args.driver_namespace, "get", "pods", "-l", "app=cryptbridge-node", "-o", "json").stdout)["items"]
        return next(p["metadata"]["name"] for p in items if not p["metadata"].get("deletionTimestamp")
                    and p["spec"]["nodeName"] == self.record(ident)["status"]["node"])

    def check_data(self, name):
        command = "head -c 23 /dev/data" if name == "block" else "cat /data/proof /data/block"
        expected = "cryptbridge-known-data!" if name == "block" else "proof-survives\nuser-file-block-survives"
        got = self.exec(name, command)
        assert got == expected, (name, "data changed", got)

    def check_crypto(self, ident):
        vol = self.record(ident)
        root = f"/var/lib/cryptbridge/exports/{ident}/{vol['status']['epoch']}/device"
        node = self.node_pod(ident)
        self.exec(node, "cryptsetup isLuks " + shlex.quote(root), self.args.driver_namespace, "driver")
        got = self.exec(node, "cryptsetup luksUUID " + shlex.quote(root), self.args.driver_namespace, "driver")
        assert got == vol["spec"]["uuid"], "LUKS UUID differs"
        raw = self.exec(node, "dd if=" + shlex.quote(root) + " bs=1 skip=16777216 count=23 status=none | base64",
                        self.args.driver_namespace, "driver")
        assert raw != base64.b64encode(b"cryptbridge-known-data!").decode(), "backing bytes contain plaintext"
        print("PASS LUKS identity and backing ciphertext", flush=True)

    def restart_plugins(self):
        for kind, name in (("deployment", "cryptbridge-controller"), ("daemonset", "cryptbridge-node")):
            self.call("-n", self.args.driver_namespace, "rollout", "restart", kind + "/" + name)
            self.call("-n", self.args.driver_namespace, "rollout", "status", kind + "/" + name, "--timeout=180s")
        print("PASS controller and node restart", flush=True)

    def helper_restart(self, ident):
        vol = self.record(ident)
        helper = ident + "-" + str(vol["status"]["epoch"])
        before = self.get("pod", helper, self.args.driver_namespace)["status"]["containerStatuses"][0]["restartCount"]
        self.exec(helper, "kill -TERM 1", self.args.driver_namespace)
        def restarted():
            pod = self.get("pod", helper, self.args.driver_namespace)
            states = pod.get("status", {}).get("containerStatuses", [])
            return states and states[0]["restartCount"] > before and states[0]["ready"]
        self.wait("helper process restart", restarted)
        eviction = {"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {
            "name": helper, "namespace": self.args.driver_namespace}}
        result = self.call("create", "--raw", f"/api/v1/namespaces/{self.args.driver_namespace}/pods/{helper}/eviction",
                           "-f", "-", data=json.dumps(eviction), check=False)
        assert result.returncode and "disruption budget" in result.stderr.lower(), "helper eviction was not blocked"
        print("PASS helper disruption protection", flush=True)

    def event(self, name, text):
        uid = self.get("pod", name, self.ns)["metadata"]["uid"]
        events = json.loads(self.call("-n", self.ns, "get", "events", "--field-selector",
                                     "involvedObject.uid=" + uid, "-o", "json").stdout)
        return any(text in e.get("message", "") for e in events["items"])

    def wrong_key(self, ident):
        self.delete("pod", "ext4", self.ns)
        self.wait("ext4 detached", lambda: self.detached(ident))
        self.delete("secret", "key", self.ns)
        self.pod("ext4")
        self.wait("missing Secret rejected", lambda: self.event("ext4", 'secrets "key" not found'))
        assert not self.ready("ext4"), "workload mounted without its Secret"
        self.set_key("deliberately-incorrect-key")
        self.wait("incorrect key rejected", lambda: self.event("ext4", "cannot unlock"))
        assert not self.ready("ext4"), "workload mounted with incorrect key"
        self.set_key(self.key)
        self.wait("correct key remount", lambda: self.ready("ext4"), 600)
        self.check_data("ext4")

    def expand(self, name):
        self.call("-n", self.ns, "patch", "pvc", name, "--type=merge", "-p", json.dumps({"spec": {"resources": {"requests": {"storage": "512Mi"}}}}))
        def expanded():
            pvc = self.get("pvc", name, self.ns)
            return pvc.get("status", {}).get("capacity", {}).get("storage") == "512Mi" and not pvc.get("status", {}).get("conditions")
        self.wait(name + " expanded", expanded)

    def exercise(self, name):
        pv, ident = self.claim(name)
        self.pod(name)
        self.wait(name + " mounted", lambda: self.ready(name))
        if name == "block":
            self.exec(name, "printf 'cryptbridge-known-data!' | dd of=/dev/data bs=1 conv=fsync,notrunc status=none")
        else:
            self.exec(name, "printf 'proof-survives\\n' > /data/proof; printf 'user-file-block-survives' > /data/block; sync")
        self.check_data(name)
        self.check_crypto(ident)
        before = self.exec(name, "cat /data/live") if name != "block" else None
        self.expand(name)
        self.check_data(name)
        if before is not None:
            self.wait(name + " writes continue after expansion",
                      lambda: int(self.exec(name, "cat /data/live")) > int(before))
        if name == "block":
            assert self.exec(name, "blockdev --getsize64 /dev/data") == str(512*1024*1024)
        if name == "ext4":
            self.restart_plugins()
            self.check_data(name)
            self.helper_restart(ident)
            self.check_data(name)
            self.pod(name, "second")
            self.wait("same-node second consumer", lambda: self.ready("second"))
            self.delete("pod", "second", self.ns)
            self.wait("second consumer removed", lambda: self.absent("pod", "second", self.ns))
            self.check_data(name)
            self.wrong_key(ident)
        self.delete("pod", name, self.ns)
        self.wait(name + " detached", lambda: self.detached(ident))
        target = self.nodes[1] if len(self.nodes) > 1 else self.node
        self.pod(name, node=target)
        self.wait(name + " reattached on " + target, lambda: self.ready(name))
        self.check_data(name)
        self.delete("pod", name, self.ns)
        self.wait(name + " final detach", lambda: self.detached(ident))
        self.delete("pvc", name, self.ns)
        self.wait(name + " outer PV deleted", lambda: self.absent("pv", pv))
        self.wait(name + " backing resources deleted", lambda: self.absent("cryptvolume", ident, self.args.driver_namespace))
        self.clean_device(ident)

    def single(self):
        pv, ident = self.claim("single")
        self.pod("single")
        self.wait("ReadWriteOncePod mounted", lambda: self.ready("single"))
        self.pod("single", "blocked")
        self.wait("second ReadWriteOncePod consumer rejected",
                  lambda: self.event("blocked", "published mounts") or
                  self.event("blocked", "ReadWriteOncePod"))
        assert not self.ready("blocked"), "second exclusive consumer mounted"
        self.delete("pod", "blocked", self.ns)
        self.delete("pod", "single", self.ns)
        self.wait("ReadWriteOncePod detached", lambda: self.detached(ident))
        self.delete("pvc", "single", self.ns)
        self.wait("ReadWriteOncePod PV deleted", lambda: self.absent("pv", pv))
        self.wait("ReadWriteOncePod backing deleted",
                  lambda: self.absent("cryptvolume", ident, self.args.driver_namespace))
        self.clean_device(ident)

    def clean_device(self, ident):
        pods = json.loads(self.call("-n", self.args.driver_namespace, "get", "pods", "-l",
                                    "app=cryptbridge-node", "-o", "json").stdout)["items"]
        for pod in pods:
            command = "test ! -e /dev/mapper/" + shlex.quote(ident)
            command += "; ! grep -F " + shlex.quote("/exports/" + ident + "/") + " /proc/self/mountinfo"
            self.exec(pod["metadata"]["name"], command, self.args.driver_namespace, "driver")
        print("PASS mapper and export mounts removed on every node", flush=True)

    def retain(self):
        pv, ident = self.claim("retain")
        self.delete("pvc", "retain", self.ns)
        self.wait("retained PVC released", lambda: self.get("pv", pv).get("status", {}).get("phase") == "Released")
        assert self.record(ident)["status"]["pvcUID"], "record was lost"
        assert self.get("pvc", ident, self.args.driver_namespace), "backing PVC was lost"
        print("PASS outer Retain preserves backing storage", flush=True)
        self.call("patch", "pv", pv, "--type=merge", "-p", '{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}')
        self.wait("retained test volume cleaned", lambda: self.absent("pv", pv))
        self.wait("retained backing record cleaned", lambda: self.absent("cryptvolume", ident, self.args.driver_namespace))

    def cleanup(self):
        # A failed test can have a mounted volume. Let CSI perform ordered teardown.
        self.call("-n", self.ns, "delete", "pods", "-l", "cryptbridge.csi.local/test=" + self.run,
                  "--ignore-not-found", "--wait=true", "--timeout=180s")
        self.call("-n", self.ns, "delete", "pvc", "-l", "cryptbridge.csi.local/test=" + self.run,
                  "--ignore-not-found", "--wait=true", "--timeout=180s")
        self.call("delete", "storageclasses", "-l", "cryptbridge.csi.local/test=" + self.run, "--ignore-not-found")
        self.delete("namespace", self.ns)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--base-class", default="longhorn")
    parser.add_argument("--driver-namespace", default="cryptbridge-system")
    parser.add_argument("--image")
    parser.add_argument("--run")
    parser.add_argument("--cleanup", action="store_true")
    args = parser.parse_args()
    if args.cleanup and not args.run:
        parser.error("--cleanup requires an explicit --run")
    lab = Lab(args)
    print("Run:", lab.run, flush=True)
    if args.cleanup:
        lab.cleanup()
        return
    lab.setup()
    for name in ("ext4", "xfs", "block"):
        lab.exercise(name)
    lab.single()
    lab.retain()
    lab.cleanup()
    print("PASS integration scenarios, nodes=" + str(len(lab.nodes)), flush=True)
    print("NOT RUN destructive node-loss and infrastructure fencing", flush=True)


if __name__ == "__main__":
    main()
