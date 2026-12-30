# Architecture

[Implementation guide](README.md) · [Device handoff](device-handoff.md) ·
[Topology](topology.md) · [Volume lifecycle](lifecycle.md)

CryptBridge presents one CSI driver to Kubernetes and consumes another driver's
storage through ordinary PVCs. The controller manages Kubernetes objects; the
node plugin opens dm-crypt and publishes the decrypted volume to the workload.
CryptBridge does not call the base driver's CSI socket directly.

## Components and their connections

```mermaid
flowchart TB
    subgraph control["Kubernetes control path"]
        Claim["Application PVC"]
        Provisioner["CryptBridge external-provisioner"]
        Controller["CryptBridge controller"]
        Record["CryptVolume CR"]
        Backing["Backing raw block PVC"]
        Base["Base CSI provisioning and attachment"]
        Attacher["CryptBridge external-attacher"]
    end
    subgraph node["Selected worker node"]
        Kubelet["Kubelet"]
        Plugin["CryptBridge node plugin"]
        Helper["Helper pod: /dev/base"]
        Export["Host export directory"]
        Mapper["dm-crypt mapper"]
        Data["Filesystem or raw block staging"]
        Workload["Application container"]
    end
    Claim --> Provisioner
    Provisioner -->|"CreateVolume"| Controller
    Controller --> Record
    Controller --> Backing
    Backing --> Base
    Attacher -->|"ControllerPublishVolume"| Controller
    Controller -->|"Create helper pod on selected node"| Helper
    Kubelet -->|"NodeStage / NodePublish"| Plugin
    Base -->|"Device published by kubelet"| Helper
    Helper -->|"Bind mount and identity metadata"| Export
    Export -->|"Validated device"| Plugin
    Plugin -->|"Open and manage"| Mapper
    Mapper --> Data
    Data -->|"Published through kubelet"| Workload
```

These arrows show API calls and preparation dependencies. Application I/O goes
through the kernel's filesystem/block and dm-crypt layers; it is not proxied
through the controller or helper process. The backing device stores the LUKS
header and encrypted payload.

## What Helm installs

| Resource | Responsibility |
| --- | --- |
| `cryptbridge-controller` Deployment | One driver process exposing Identity and Controller gRPC services, plus the reconciliation loop |
| Controller sidecars | `external-provisioner`, `external-attacher`, `external-resizer`, and `livenessprobe` |
| `cryptbridge-node` DaemonSet | One privileged node driver per selected node, implementing Identity and Node gRPC services |
| Node sidecars | `node-driver-registrar` for kubelet registration and `livenessprobe` for health checks |
| `CSIDriver` | Declares persistent volumes, `attachRequired: true`, and `fsGroupPolicy: File` |
| `CryptVolume` CRD | Durable provisioning, attachment, and initialization records |
| Service accounts and RBAC | Controller/node API access and a helper account without an API token |
| Optional StorageClass | References an existing base class and the workload's encryption Secret |

See the [controller template](../../charts/cryptbridge-csi/templates/controller.yaml),
[node template](../../charts/cryptbridge-csi/templates/node.yaml),
[driver template](../../charts/cryptbridge-csi/templates/driver.yaml), and
[RBAC template](../../charts/cryptbridge-csi/templates/rbac.yaml).

The same CryptBridge image runs in three modes: `controller`, `node`, and
`helper`. Helm installs the first two. The controller creates helper pods on
demand during attachment, as described in [device handoff](device-handoff.md).
Helm does not create a helper for every volume or create encryption Secrets.

The controller Deployment uses one replica and the `Recreate` strategy.
Controller locks are local to that process; the implementation does not provide
distributed controller locking. Sidecar leader election does not change that
driver constraint.

## Two PVCs and two PVs

The outer StorageClass has `provisioner: cryptbridge.csi.local` and a
`baseStorageClass` parameter. Backend-specific parameters remain in that base
StorageClass. CryptBridge creates its backing claim with that class, `Block`
volume mode, and `ReadWriteOnce`, even when the outer volume is a filesystem.

| Object or field | Identity and purpose |
| --- | --- |
| Outer PVC | Application namespace; names the requested CryptBridge StorageClass |
| Outer PV | `spec.csi.driver` is CryptBridge; `spec.csi.volumeHandle` is the CryptVolume name |
| `CryptVolume` | Driver namespace; name is `cb-` plus the first 32 hexadecimal characters of SHA-256 of `CreateVolume.name` |
| `CryptVolume.spec.name` | Original CSI creation name, commonly the outer provisioner's `pvc-<UID>` name |
| Backing PVC | Driver namespace; has the same name as the CryptVolume |
| Backing PV | Separate PV created by the base provisioner; its name and UID are pinned in CR status |
| Helper pod | Driver namespace; name is `<CryptVolume name>-<epoch>` |

The name transformation is in [volumeID](../../internal/driver/validate.go#L18).
The record layout is in [store.go](../../internal/driver/store.go#L26), and the
backing claim is built by [backingPVC](../../internal/driver/pvc.go#L63).
The controller validates ownership and pins PVC/PV UIDs so that a replacement
object with the same name is not silently accepted as the original storage.

## Data and key ownership

The application sees plaintext through the decrypted mapper. The backing CSI
driver sees a block volume containing LUKS metadata and ciphertext. The helper
keeps that backing device available and exports its mount to the node plugin.

The outer StorageClass's stage/expand Secret references use `${pvc.namespace}`
in the examples. Kubernetes resolves this to the outer PVC namespace and passes
the `passphrase` to the node driver's staging and expansion calls. The controller
and helper do not receive the encryption key; neither has Secret-reading RBAC.
The privileged node plugin is part of the trusted storage boundary.

The [node Secret check](../../internal/driver/node.go#L61) requires a nonempty
`passphrase`. [Cryptsetup execution](../../internal/driver/device.go#L27) passes
key bytes on standard input. The LUKS UUID in the CR is a storage identity, not
the encryption key.
