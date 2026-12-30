# Implementation guide

This directory explains how the current driver connects Kubernetes storage APIs,
backing devices, and dm-crypt. The diagrams describe the implemented paths;
failure-handling limits are called out alongside those paths.

| Document | What it explains |
| --- | --- |
| [Architecture](architecture.md) | Components, Helm resources, volume identities, and key ownership |
| [Device handoff](device-handoff.md) | Backing PVC to helper pod, host mount propagation, and workload filesystem/block publication |
| [Topology](topology.md) | Backing PV affinity, CSI topology, scheduler placement, and attachment checks |
| [Volume lifecycle](lifecycle.md) | Provisioning, expansion, detach, deletion, retries, and cleanup limits |

For a first read, follow the documents in that order. Mermaid diagrams are
embedded in the Markdown and render on GitHub or in a Mermaid-enabled preview.

## Terms and defaults

| Term | Meaning |
| --- | --- |
| Outer PVC/PV | Storage requested by the application through CryptBridge |
| Backing PVC/PV | Raw block storage provisioned through the base CSI driver |
| `CryptVolume` | Namespaced CR containing provisioning identity and lifecycle state |
| Helper | One dynamically created pod per attached volume and attachment epoch |
| Node plugin | The `cryptbridge-node` DaemonSet implementing node CSI calls |
| Epoch | Attachment generation recorded in the CR and device export |

Examples use the default driver name `cryptbridge.csi.local`, driver namespace
`cryptbridge-system`, state root `/var/lib/cryptbridge`, and kubelet root
`/var/lib/kubelet`. These are chart settings, not required application paths.
An application uses its own `volumeMounts` or `volumeDevices` path.

Installation instructions are in the [project README](../../README.md).
The existing [architecture overview](../architecture.md),
[recovery procedures](../recovery.md), and
[topology validation results](../topology-validation.md) provide related context.
