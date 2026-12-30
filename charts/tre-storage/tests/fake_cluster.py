#!/usr/bin/env python3
"""kubectl, argocd and openstack for test_runbook.py: the commands of the runbook on a cluster in a JSON file.

An unknown command fails, so the runbook cannot use one that the test does not know.
"""
import fnmatch
import json
import os
import pathlib
import re
import sys

STATE = pathlib.Path(os.environ.get("FAKE_STATE", ""))
world = {}
name, args = pathlib.Path(sys.argv[0]).name, sys.argv[1:]
line = " ".join([name, *args])


def done(text="", change=None):
    if change:
        world["changes"].append(change)
    STATE.write_text(json.dumps(world))
    print(text, end="\n" if text else "")
    sys.exit()


def refuse(text):
    STATE.write_text(json.dumps(world))
    sys.exit(f"Error from server: {text}")


def listing(items):
    done(json.dumps({"kind": "List", "items": items}))


def find(kind, key):
    for item in world[kind]:
        meta = item["metadata"]
        if key == (meta["name"] if kind == "pv" else f"{meta['namespace']}/{meta['name']}"):
            return item
    refuse(f"{kind} {key} not found")


def make(world, namespace, claim, disk, storage_class="old", driver="cinder.csi.openstack.org"):
    """A bound claim, its volume, and its disk with the ID `disk`."""
    uid, volume = f"uid-{disk}", f"pvc-{disk}"
    handle = disk if storage_class != "tre-luks" else f"cb-{disk}"
    world["pvc"].append({"metadata": {"namespace": namespace, "name": claim, "uid": uid, "annotations": {}},
                         "spec": {"storageClassName": storage_class, "volumeName": volume}, "status": {"phase": "Bound"}})
    world["pv"].append({"metadata": {"name": volume, "uid": f"pv-{disk}"}, "status": {"phase": "Bound"}, "spec": {
        "claimRef": {"namespace": namespace, "name": claim, "uid": uid}, "persistentVolumeReclaimPolicy": "Delete",
        "csi": {"driver": driver, "volumeHandle": handle}}})
    world["disks"].append({"ID": disk, "Name": volume, "Status": "available"})
    if storage_class == "tre-luks":
        world["records"].append({"metadata": {"name": handle}, "spec": {"uuid": f"luks-{disk}"},
                                 "status": {"init": "ready", "fsInit": "ready", "pv": f"backing-{disk}", "handle": disk}})


def main():
    world.update(json.loads(STATE.read_text()))
    world["calls"].append(line)
    for pattern in world["fail"]:
        if fnmatch.fnmatch(line, pattern):
            refuse("forbidden")
    if name == "openstack":
        if args[:2] == ["volume", "list"]:
            done(json.dumps(world["disks"]))
        found = re.fullmatch(r"openstack volume (snapshot|backup) list --volume (\S+) -f value -c ID", line)
        done("\n".join(world["copies"].get(f"{found[1]} {found[2]}", [])))
    if name == "argocd":
        assert args == ["app", "sync", "tre"], line
        for number, claim in enumerate(world["new"]):
            make(world, *claim.split("/"), f"{number:08d}-0000-0000-0000-000000000000", "tre-luks", "cryptbridge.csi.local")
        done(change=line)
    lists = {"get pvc -A -o json": "pvc", "get pv -o json": "pv", "get pods -A -o json": "pods",
             "get volumeattachments -o json": "attachments", "-n cryptbridge-system get cryptvolumes -o json": "records"}
    command = " ".join(args)
    if command in lists:
        listing(world[lists[command]])
    if command == "-n argo get application tre -o json":
        done(json.dumps(world["app"]))
    if command == "-n tre get pods -l component=hub -o name" or "rollout status" in command:
        done()
    if " scale " in command:
        done(change=line)
    if command == "-n tre delete pod -l component=singleuser-server":
        world["pods"] = [pod for pod in world["pods"] if not pod["metadata"]["name"].startswith("jupyter-")]
        done(change=line)
    if args[:2] == ["get", "pv"]:
        volume = find("pv", args[2])
        assert args[3:] == ["-o", "jsonpath={.metadata.uid} {.spec.persistentVolumeReclaimPolicy}"], line
        done(f"{volume['metadata']['uid']} {volume['spec']['persistentVolumeReclaimPolicy']}")
    if args[:2] == ["patch", "pv"]:
        volume, patch = find("pv", args[2]), json.loads(args[5])
        if patch["metadata"]["uid"] != volume["metadata"]["uid"]:
            refuse("the UID in the precondition differs")
        policy = volume["spec"]["persistentVolumeReclaimPolicy"] = patch["spec"]["persistentVolumeReclaimPolicy"]
        if policy == "Delete" and volume["status"]["phase"] == "Released":
            world["pv"].remove(volume)
            world["disks"] = [disk for disk in world["disks"] if disk["ID"] != volume["spec"]["csi"]["volumeHandle"]]
        done(change=f"{policy} {args[2]}")
    if args[:2] == ["delete", "--raw"]:
        namespace, claim = re.fullmatch("/api/v1/namespaces/([^/]+)/persistentvolumeclaims/([^/]+)", args[2]).groups()
        item = find("pvc", f"{namespace}/{claim}")
        assert args[3] == "-f"
        if json.loads(pathlib.Path(args[4]).read_text())["preconditions"]["uid"] != item["metadata"]["uid"]:
            refuse("the UID in the precondition differs")
        world["pvc"].remove(item)
        find("pv", item["spec"]["volumeName"])["status"]["phase"] = "Released"
        done(change=f"delete {namespace}/{claim}")
    refuse(f"the test does not know: {line}")


if __name__ == "__main__":
    main()
