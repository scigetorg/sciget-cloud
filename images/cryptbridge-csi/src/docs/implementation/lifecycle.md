# Volume lifecycle

[Implementation guide](README.md) · [Architecture](architecture.md) ·
[Device handoff](device-handoff.md) · [Topology](topology.md)

CSI calls coordinate Kubernetes objects and node-local mounts. A CryptVolume
record preserves progress so retries can verify existing work rather than
assuming every request starts from an empty device.

## Provision and attach

```mermaid
sequenceDiagram
    participant P as Outer provisioner
    participant C as CB controller
    participant API as Kubernetes API
    participant B as Base provisioner
    participant A as Outer attacher
    P->>C: CreateVolume<br/>(name, capacity, capabilities, base class)
    C->>API: Create or load CryptVolume
    C->>API: Create or verify backing block PVC
    API->>B: Backing PVC provisioning
    B->>API: Bind backing PV
    C->>API: Verify binding and pin PVC/PV UIDs<br/>Record confirmed capacity
    C->>C: Translate backing PV affinity<br/>into CSI topology
    C-->>P: Volume ID, payload capacity,<br/>accessible topology
    P->>API: Create outer PV and bind application PVC
    Note over API,A: Scheduler selects application node<br/>Kubernetes requests attachment
    A->>C: ControllerPublishVolume(volume ID, node ID)
    C->>API: Check access and record node and epoch<br/>on new attachment
    C->>API: Create helper and PDB<br/>Wait for helper readiness
    C-->>A: Success with epoch in PublishContext
    Note over C,A: Kubelet can now stage and publish the outer volume
```

[CreateVolume](../../internal/driver/controller.go#L18) validates the request,
derives the stable volume ID, and serializes controller operations for that ID.
The backing claim requests payload capacity plus the 16 MiB LUKS header.
Completion requires a compatible bound CSI block PV with enough capacity.
[recordPV](../../internal/driver/pvc.go#L140) stores its name, UID, and confirmed
payload capacity in the CR.

| Progress | Relevant durable fields |
| --- | --- |
| Provisioned | `spec` identity, `status.pvcUID`, `status.pv`, `status.pvUID`, `status.bytes` |
| Attached | `status.node`, `status.epoch`, `status.helperUID` |
| Staging | `status.stage: staging`, `status.path`; initialization markers as needed |
| Staged | `status.stage: staged`, `status.init: ready`; `status.fsInit: ready` for a filesystem |
| Detaching | `status.detaching: true`; node ownership stays recorded until completion |
| Deleting | `status.deleting: true`; record remains until backing cleanup completes |

These are progress fields, not one exclusive phase enum. Initialization markers
remain after detach. A new attachment increments the epoch; retries of the same
attachment preserve it.

## Expansion

```mermaid
flowchart TB
    PVC["Application increases outer PVC request"]
    PVC --> Controller["ControllerExpandVolume records larger spec.bytes"]
    Controller --> Backing["Increase backing PVC request: payload plus header"]
    Backing --> PV["Wait for backing PV capacity; confirm status.bytes"]
    PV --> Required["Return NodeExpansionRequired = true"]
    Required --> Node["NodeExpandVolume waits for actual backing device growth"]
    Node --> Mapper["Verify LUKS and mapper; resize decrypted payload"]
    Mapper --> Mode{"Filesystem volume?"}
    Mode -->|"Yes"| FS["Grow mounted filesystem"]
    Mode -->|"No"| Done["Expanded volume available"]
    FS --> Done
```

The [controller path](../../internal/driver/controller.go#L137) treats the backing
PV capacity as confirmation, not merely the new PVC request. The
[node path](../../internal/driver/expand.go#L34) independently checks the exported
device size before growing the mapper and, for filesystem mode, the filesystem.
Backing allocation rounding does not increase the advertised decrypted payload.
Expansion preserves existing data and does not authorize shrinking the volume.

## Unpublish, unstage, and detach

```mermaid
flowchart TB
    Unpublish["NodeUnpublishVolume removes workload bind mounts"]
    Unpublish --> Unstage["NodeUnstageVolume checks outstanding consumers"]
    Unstage --> Close["Unmount staging and close dm-crypt mapper"]
    Close --> Clear["Clear status.stage and status.path"]
    Clear --> Detach["ControllerUnpublishVolume sets detaching intent"]
    Detach --> Helper["Request helper deletion with UID precondition"]
    Helper --> Absent["Wait until helper Pod is absent"]
    Absent --> VA["Wait until no backing PV VolumeAttachment remains on old node"]
    VA --> Finish["Remove helper PDB; clear node, helper UID, and detaching flag"]
```

[unpublish](../../internal/driver/mount.go#L59) verifies mounted target ownership
before unmounting. [unstage](../../internal/driver/stage.go#L190) checks kernel
mount information for remaining consumers, verifies mapper identity, unmounts
staging, closes the mapper, and only then clears staging state. It preserves a
user file named `block` inside a filesystem instead of treating it as the raw
block staging file.

[startDetach](../../internal/driver/attach.go#L225) rejects the controller detach
while `status.stage` is nonempty. [releaseHelper](../../internal/driver/attach.go#L257)
deletes the recorded helper, waits for its absence, checks backing attachments,
and removes the PDB before attachment ownership is cleared. The helper normally
removes `ready.json` and its device export mount during graceful termination.

### What the attachment check guarantees

CryptBridge's outer `CSIDriver` requires attachment. The backing driver's setting
is independent: Kubernetes skips its controller attachment when
`attachRequired: false`, as described in the
[skip-attach documentation](https://kubernetes-csi.github.io/docs/skip-attach.html).

| Backing driver | Current detach handling |
| --- | --- |
| `attachRequired: true`, such as Longhorn | Wait for helper absence and disappearance of a VA matching the backing PV and old node |
| `attachRequired: false`, such as the LVM configuration | Normally no backing VA exists, so that scan passes after the helper is absent |

[backingDetached](../../internal/driver/attach.go#L293) queries the **backing** PV,
not the outer PV, and waits for the matching object to disappear regardless of
its `status.attached` value. Its guarantee is only that no such VA remains.

The controller does not independently confirm removal of the helper export mount
or completion of the base driver's node-side teardown. A helper crash, failed
unmount, or forced Pod deletion can therefore require additional node cleanup.
There is no implemented node acknowledgement for export teardown. The normal
ordered path is protected by the staging guard, but Pod/VA absence alone is not
a fencing guarantee. Node-loss recovery remains an
[operator procedure](../recovery.md#node-loss).

## Delete and retain

`DeleteVolume` first requires that attachment and staging ownership are clear,
then records deletion intent. [deleteBacking](../../internal/driver/pvc.go#L207)
deletes the pinned backing PVC and waits for it to disappear. With backing PV
reclaim policy `Delete`, cleanup also waits for the pinned PV to disappear;
with `Retain`, ciphertext remains under the base driver's policy. Finally, the
driver removes the CryptVolume finalizer and record.

An outer PV with `Retain` does not trigger the normal `DeleteVolume` path, so its
record and backing claim remain. See [retention](../recovery.md#retain-and-delete)
for the distinction between outer and backing reclaim policies.

## Retries and reconciliation

Controller operations use an in-process per-volume lock. Node operations use
host file locks under the state root, and CR updates use resource-version conflict
retries through [Store.Change](../../internal/driver/store.go#L110). Those checks
complement pinned identities and mount/device validation.

The controller starts [reconcile](../../internal/driver/controller.go#L231) when
its gRPC server starts. Every five seconds it scans records, skips a volume with
an active controller lock, and bounds each attempt to four seconds. It resumes
requested backing deletion and retries helper setup for recorded attachments.
It refuses replacement of a missing or changed helper while staging is active.

A timed-out RPC can leave recorded intent that later retries or reconciliation
continue. Validation failures do not automatically create an asynchronous job.
Pending detach is completed by a retried `ControllerUnpublishVolume`; the
reconciliation loop currently skips `status.detaching` records.
