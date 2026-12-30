#!/usr/bin/env python3
"""Check local backing topology, node-only expansion, and network-backed regression."""
import argparse
import time

from integration import Lab


def check_affinity(lab, pv, node):
    terms = lab.get("pv", pv)["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"]
    assert len(terms) == 1, terms
    assert terms[0]["matchExpressions"] == [{
        "key": "cryptbridge.csi.local/node", "operator": "In", "values": [node]}], terms
    print("PASS outer PV preserves backing accessibility on " + node, flush=True)


def reject_node(lab):
    node = next(name for name in lab.nodes if name != lab.node)
    lab.pod("block", "wrong", node=node, schedule=True)
    lab.wait("scheduler rejects incompatible node", lambda:
             lab.event("wrong", "volume node affinity") or lab.event("wrong", "PersistentVolume's node affinity"))
    assert not lab.get("pod", "wrong", lab.ns)["spec"].get("nodeName")
    lab.delete("pod", "wrong", lab.ns)
    lab.wait("incompatible pod removed", lambda: lab.absent("pod", "wrong", lab.ns))


def exercise_local(lab, name):
    pv, ident = lab.claim(name)
    check_affinity(lab, pv, lab.node)
    lab.pod(name, schedule=True)
    lab.wait(name + " scheduled and mounted", lambda: lab.ready(name))
    assert lab.get("pod", name, lab.ns)["spec"]["nodeName"] == lab.node
    if name == "block":
        lab.exec(name, "printf 'cryptbridge-known-data!' | dd of=/dev/data bs=1 conv=fsync,notrunc status=none")
        reject_node(lab)
    else:
        lab.exec(name, "printf 'proof-survives\\n' > /data/proof; printf 'user-file-block-survives' > /data/block; sync")
    lab.check_data(name)
    lab.check_crypto(ident)
    lab.expand(name)
    lab.check_data(name)
    if name == "block":
        assert lab.exec(name, "blockdev --getsize64 /dev/data") == str(512 * 1024 * 1024)
    lab.delete("pod", name, lab.ns)
    lab.wait(name + " local detach", lambda: lab.detached(ident))
    lab.pod(name, schedule=True)
    lab.wait(name + " local reattach", lambda: lab.ready(name))
    assert lab.get("pod", name, lab.ns)["spec"]["nodeName"] == lab.node
    lab.check_data(name)
    lab.delete("pod", name, lab.ns)
    lab.wait(name + " final detach", lambda: lab.detached(ident))
    lab.delete("pvc", name, lab.ns)
    lab.wait(name + " outer PV deleted", lambda: lab.absent("pv", pv))
    lab.wait(name + " backing resources deleted", lambda: lab.absent("cryptvolume", ident, lab.args.driver_namespace))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--base-class", default="lvm")
    parser.add_argument("--node", required=True)
    parser.add_argument("--network-class", default="longhorn")
    parser.add_argument("--driver-namespace", default="cryptbridge-system")
    parser.add_argument("--image")
    parser.add_argument("--run", default="cb-topology-" + time.strftime("%m%d%H%M%S"))
    args = parser.parse_args()
    lab = Lab(args)
    lab.node = args.node
    print("Run:", lab.run, flush=True)
    lab.setup()
    for name in ("block", "ext4"):
        exercise_local(lab, name)
    lab.cleanup()
    args.base_class, args.run = args.network_class, args.run + "-network"
    lab = Lab(args)
    print("Run:", lab.run, flush=True)
    lab.setup()
    lab.exercise("block")
    lab.cleanup()
    print("PASS local topology and expansion; network backend remains portable", flush=True)


if __name__ == "__main__":
    main()
