# Device handoff

[Implementation guide](README.md) · [Architecture](architecture.md) ·
[Topology](topology.md) · [Volume lifecycle](lifecycle.md)

The handoff has three parts: kubelet publishes the backing block device into a
helper pod, the helper exports a bind mount through a hostPath, and the node
plugin opens the encrypted device and publishes the decrypted result.

## Attachment and export

```mermaid
sequenceDiagram
    participant A as Outer attacher
    participant C as CB controller
    participant S as API / scheduler
    participant K as Kubelet
    participant B as Base CSI
    participant H as Helper
    participant N as CB node plugin
    A->>C: ControllerPublishVolume<br/>(volume ID, node ID)
    C->>C: Check backing PV access<br/>Reserve node and epoch
    C->>S: Create helper Pod<br/>with selected-node affinity
    S->>K: Schedule helper on selected node
    K->>B: Publish backing raw block PVC
    B-->>K: Backing device ready
    K->>H: Start container with /dev/base
    H->>H: Bind /dev/base to /export/device<br/>Write ready.json
    Note over H,N: Bidirectional mount propagation<br/>through shared hostPath
    K->>S: Report helper Pod Ready
    S-->>C: Observe Pod readiness
    C-->>A: Success with attachment epoch
    K->>N: NodeStageVolume<br/>(epoch, Secret, staging path)
    N->>N: Validate export and open LUKS<br/>Prepare staging
    K->>N: NodePublishVolume<br/>(staging path, workload target)
    N->>N: Bind prepared filesystem<br/>or block to target
```

The base driver's normal Kubernetes integration performs any required controller
attachment and node staging/publication. The diagram summarizes those operations
as publishing the backing PVC; their exact calls depend on the base driver's
capabilities.

[ControllerPublishVolume](../../internal/driver/attach.go#L25) records the selected
node and epoch, creates a PDB and helper through
[ensureHelper](../../internal/driver/attach.go#L104), then waits for Pod readiness.
The helper is created during this RPC. The controller's reconciliation loop can
retry interrupted helper setup; it is not the only creation path.

The helper uses `volumeDevices` to receive its backing PVC at `/dev/base`.
Its required node affinity matches the selected node's `metadata.name`, while
the scheduler still handles the pod. See
[helperContainer](../../internal/driver/helper_pod.go#L60) and
[helperAffinity](../../internal/driver/helper_pod.go#L35).

## Crossing mount namespaces

Let `V` be the CryptVolume name and `E` its current attachment epoch.
The helper's hostPath is `/var/lib/cryptbridge/exports/V/E`, mounted at `/export`.
The node plugin mounts the host's complete `/var/lib/cryptbridge` at that same
absolute path inside its container.

```mermaid
flowchart LR
    subgraph helper["Helper mount namespace"]
        Base["/dev/base"] -->|"Bind mount"| Local["/export/device"]
    end
    subgraph host["Host mount namespace"]
        Shared["/var/lib/cryptbridge/exports/V/E/device"]
    end
    subgraph plugin["Node plugin mount namespace"]
        Seen["/var/lib/cryptbridge/exports/V/E/device"]
    end
    Local -->|"Propagate to host"| Shared
    Shared -->|"Propagate into node plugin"| Seen
```

Both mounts use `mountPropagation: Bidirectional`. This carries the nested device
bind mount across the container/host mount namespaces. A shared directory alone
would expose metadata files but would not reliably expose a mount created only
inside another container. This uses Kubernetes's
[mount propagation behavior](https://kubernetes.io/docs/concepts/storage/volumes/#mount-propagation).

| Location | Contents or role |
| --- | --- |
| Helper `/dev/base` | Raw backing device supplied by kubelet |
| Helper `/export/device` | Bind mount of that same device |
| Host/node plugin `/var/lib/cryptbridge/exports/V/E/device` | The propagated backing device export |
| Export directory `ready.json` | Volume, CR UID, backing PVC UID, pod UID, node, epoch, and current major/minor numbers |
| Export directory `.lock` | Helper process lock for this export |
| Node plugin `/dev/mapper/V` | Decrypted dm-crypt block device |

The hostPath uses `DirectoryOrCreate`. Each node running the DaemonSet has its
own local state root; the per-volume/epoch export directory is created on the
node where that helper runs. These directories are not shared between nodes,
and old empty directories can remain. Volume data stays on the backing device.

Source: [helperVolumes](../../internal/driver/helper_pod.go#L94),
[RunHelper](../../internal/driver/helper.go#L26), and the
[node chart](../../charts/cryptbridge-csi/templates/node.yaml).

## Validating the handoff

Before opening the exported device,
[backingDevice](../../internal/driver/node.go#L40) checks the live helper's
readiness, UID, and node. [CheckExport](../../internal/driver/helper.go#L62)
requires the device bind mount to exist and its major/minor numbers to match
`ready.json`. The node plugin then compares the record's volume name, CR UID,
PVC UID, helper UID, node, and epoch against the current attachment.

Major/minor numbers describe the current device instance. They can change after
a reboot; every helper process start reads `/dev/base` again before publishing
its metadata. They are not used as a permanent storage identity. LUKS UUID and
mapper checks provide additional identity checks when opening the volume.

The epoch is also returned in `ControllerPublishVolume`'s `PublishContext`.
[loadStage](../../internal/driver/stage.go#L18) rejects a staging request for a
different epoch. If a recorded active helper disappears or its Pod UID changes,
the controller refuses to replace it while staging state remains active.

## From encrypted device to application path

```mermaid
flowchart TB
    Export["Exported backing device: LUKS header and ciphertext"]
    Export -->|"Verify or initialize LUKS2; unlock with Secret"| Mapper["/dev/mapper/V: decrypted payload"]
    Mapper -->|"Filesystem mode"| FS["Format if new; mount ext4/XFS at staging path"]
    Mapper -->|"Block mode"| Block["Bind device at staging path/block"]
    FS -->|"NodePublishVolume: bind mount"| FSTarget["Kubelet filesystem target"]
    Block -->|"NodePublishVolume: bind mount"| BlockTarget["Kubelet block target"]
    FSTarget --> AppFS["Application volumeMount, e.g. /data"]
    BlockTarget --> AppBlock["Application volumeDevice, e.g. /dev/data"]
```

[stage](../../internal/driver/stage.go#L32) checks the Secret and device capacity,
records staging intent, then verifies or initializes LUKS2 and opens the mapper.
The backing allocation includes 16 MiB for the LUKS header. The mapper exposes
only the granted payload size, even if the backing driver rounded allocation up.

An existing LUKS header must match the CR's UUID and expected layout. A key error
does not permit reformatting, and recorded initialization intent prevents blindly
formatting an incomplete volume again. Existing mappers must match the expected
LUKS identity and backing device. See
[initCrypt](../../internal/driver/device.go#L84) and
[checkMapper](../../internal/driver/device.go#L167).

[mountData](../../internal/driver/stage.go#L128) prepares filesystem or block
staging. [publish](../../internal/driver/mount.go#L30) validates that source and
bind-mounts it into kubelet's requested target. Kubelet then exposes that target
at the application's declared path. CryptBridge uses the staging/target paths
from CSI requests rather than discovering the base driver's private paths.
