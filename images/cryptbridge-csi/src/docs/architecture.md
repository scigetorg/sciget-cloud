# Architecture

For source-level walkthroughs and more diagrams, see the
[implementation guide](implementation/README.md).

```mermaid
flowchart LR
    W[Workload PVC] --> C[CryptBridge CSI]
    C --> B[Backing block PVC]
    B --> D[Base CSI driver]
    D --> H[Helper pod: /dev/base]
    H --> E[Private host device export]
    E --> L[LUKS2 / dm-crypt]
    L --> F[Filesystem or decrypted block]
    F --> W
```

The controller creates a `CryptVolume` record and a backing block PVC with a
deterministic name. Kubernetes provisions the PVC using `baseStorageClass`.
The record pins PVC/PV UIDs, which prevents adopting a replacement volume after
an accidental deletion. Binding rejects non-CSI PVs and devices that do not
satisfy the backing-capacity requirement.

The node plugin reports `cryptbridge.csi.local/node` through `NodeGetInfo`.
For a backing PV with required node affinity, the controller evaluates that
selector against Kubernetes nodes and returns matching nodes in
`CreateVolumeResponse.accessible_topology`. The external provisioner writes
the corresponding node affinity into the outer PV. Kubernetes then schedules
the workload on an eligible node without changing the workload's Pod spec.
An unrestricted backing PV remains unrestricted, including for future nodes.

Attachment also checks the selected node against the current backing PV affinity
before reserving ownership or creating a helper. Node selectors retain Kubernetes
AND/OR, label-expression, and field-selector semantics. An affinity with no
matching nodes fails provisioning rather than silently becoming unrestricted.
Restricted outer PVs enumerate eligible nodes at provisioning time; adding a
new matching node later does not automatically update an existing outer PV.
This follows the Kubernetes [CSI topology flow](https://kubernetes-csi.github.io/docs/topology.html).

`ControllerPublishVolume` reserves a single node and attachment generation in
the record. The helper is scheduled onto that node and consumes the backing PVC
through the standard `volumeDevices` interface. It bind-mounts `/dev/base` into
`/var/lib/cryptbridge/exports/<volume>/<generation>/device`. A sibling JSON file
records the volume, PVC, helper, node, generation, and device identities.

The node plugin checks both the live helper and this handoff. It does not inspect
the base driver's private kubelet paths or call its CSI socket. `NodeStageVolume`
records initialization intent, verifies or formats LUKS2, verifies the supplied
passphrase, opens the mapper, and prepares a filesystem or block staging mount.
`NodePublishVolume` binds the prepared object into the workload target.

The cryptsetup policy is LUKS2, AES-XTS with a 512-bit key, 4 KiB sectors, a 16 MiB
data offset, Argon2id, a 64 MiB PBKDF memory budget, and one PBKDF worker. Commands
use argument arrays and standard input for passphrases. No shell interprets keys.

Filesystem format/mount and resize operations use Kubernetes `mount-utils`.
The mapper size is capped to granted payload capacity even if the backing driver
rounds allocations upward. Expansion first grows the backing PVC, waits for its
PV capacity, then waits for the actual node device to grow before resizing the
mapper and filesystem.

## Durable state

`CryptVolume.spec` contains immutable provisioning identity and a monotonically
increasing requested capacity. Its `status` field contains backing identities,
confirmed capacity, attachment ownership, and initialization progress. Both are
updated transactionally through the main custom-resource endpoint; there is no
separate status subresource. Kubernetes resource versions detect conflicting
updates. The controller runs as one replica using a Recreate deployment strategy.

Per-volume host file locks serialize node operations across container restarts.
Actual mounts and device-mapper state remain authoritative. Unstage checks kernel
mount information for outstanding consumers before closing a mapper.

Cleanup is ordered: workload bind mounts, staging mount, dm-crypt mapping, helper
export, helper pod, base attachment, backing PVC, then volume record. A volume
record finalizer prevents accidental garbage collection during this process.
Controller retries and a bounded reconciliation loop repair helper creation and
complete requested deletion. They never infer permission to detach from a timeout.
The controller's backing VA check does not confirm node-side or export-mount
cleanup; see the [detach guarantees](implementation/lifecycle.md#what-the-attachment-check-guarantees)
for the current limits, including skip-attach backends.

## Backend contract

- Fresh, empty raw block volumes; no prepopulated images or restored data.
- A registered CSI driver and an expandable Immediate-binding StorageClass.
- Backing PV node affinity may restrict accessibility to a subset of nodes.
- Backing `WaitForFirstConsumer` classes are unsupported because the backing
  PVC must bind before the attachment helper can be created.
- Exclusive single-node use, with attachment and expansion working for a raw
  block PVC held by a long-lived helper pod.
- Backend reclaim policy controls what happens after deletion of the backing PVC.

Supporting another backend requires exercising the integration suite against it.
Generic Kubernetes APIs make the implementation independent of Longhorn, but
they do not establish compatibility with every driver without testing.
