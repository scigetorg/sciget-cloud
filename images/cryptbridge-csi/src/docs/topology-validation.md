# Topology and LVM validation

Completed on 2026-11-30 using `/home/webber/.kube/ipxe.yaml`.

| Item | Tested value |
|---|---|
| Cluster | Three amd64 Harvester nodes, Kubernetes `v1.36.6+rke2r1` |
| Local backend | `rancher/harvester-lvm-csi-plugin:v1.9.1`, `dm-thin`, VG `vg1` on `harvester-node-1` |
| Network backend | Longhorn `v1.13.0`, v1 engine |
| Driver image | `docker.io/webberhuang/cryptbridge-csi:dev-topology-007274b1` |
| Chart | `cryptbridge-csi-0.1.1.tgz` |

The deployed driver image is pinned to:

```text
sha256:bd6294c73684796396b44df3754e825bed3eb9465b5577b0b6a241a2ff14ed94
```

## Behavior

CryptBridge now accepts backing StorageClasses with topology restrictions and
backing PVs with required node affinity. Its [topology implementation](../internal/driver/topology.go)
evaluates the native selector against cluster nodes and returns eligible nodes
through CSI topology. The external provisioner adds equivalent accessibility
constraints to the outer PV, so the scheduler places the workload correctly
without modifying its Pod spec. Attachment checks the backing affinity again
before reserving ownership or creating a helper.

Unrestricted backing volumes remain accessible across nodes, including future
nodes. Restricted outer PVs record matching nodes at provisioning time; adding
another matching node does not automatically update an existing outer PV.
Backing StorageClasses still require `Immediate` binding.

The `lvm` StorageClass was deleted and recreated with
`allowVolumeExpansion: true`. Its node restriction, `vg1`, `dm-thin` parameters,
reclaim policy, and CDI annotations were preserved. The saved
[base class example](../examples/lvm/lvm.yaml) contains this configuration.
The LVM resizer reports node-only expansion support; live expansion through
CryptBridge succeeded for both raw block and ext4.

## Executed checks

| Check | Result |
|---|---|
| `go test -race ./...` and `go vet ./...` | Passed |
| Topology validation, label/field selector semantics, incompatible attachment, and attachment after StorageClass deletion | Passed unit checks |
| Helm lint, chart packaging, Python compilation, and diff whitespace checks | Passed |
| LVM raw block and ext4 provisioned without a workload node pin | Scheduler selected `harvester-node-1` |
| Outer PV accessibility | Restricted to the node allowed by the backing PV |
| Workload requesting an incompatible node | Rejected by the scheduler's PV affinity check |
| LUKS identity and backing ciphertext | Passed for block and ext4 |
| Expansion from 384 MiB to 512 MiB | Passed for block and ext4; data preserved |
| Local detach and reattach | Passed for block and ext4; data preserved |
| Longhorn block regression | Encryption, expansion, and transfer from node 0 to node 1 passed |
| Test cleanup | Test namespaces, classes, PVCs, PVs, volume records, helpers, and mappings removed |

The complete cluster run is saved in [topology.log](test-results/topology.log).
Reproduce it with the [topology suite](../tests/topology.py):

```sh
python3 tests/topology.py --kubeconfig /path/to/ipxe.yaml \
  --base-class lvm --node harvester-node-1 --network-class longhorn
```

The controller and all three node plugins remain healthy on the tested image.
The user's `default/encrypted-block` example remains running on
`harvester-node-1` with a bound 1 GiB PVC. Read-only inspection inside that pod
confirmed the stack `dm-crypt -> LVM logical volume -> /dev/vdb` and an active
LUKS2 mapping using `aes-xts-plain64`.

The [original validation report](validation.md) records the broader v0.1.0
baseline. This run covers the topology change and LVM support; it does not add
node-loss or fencing coverage.
