# Affinity and topology

[Implementation guide](README.md) · [Architecture](architecture.md) ·
[Device handoff](device-handoff.md) · [Volume lifecycle](lifecycle.md)

CryptBridge translates backing PV accessibility into CSI topology so the
scheduler can place the application on a node that can use the backing device.
The required node affinity of the bound backing PV is the source of truth.

## From backing affinity to workload scheduling

```mermaid
flowchart TB
    Base["Base StorageClass provisions backing PVC/PV"]
    Base --> Required{"Backing PV has required node affinity?"}
    Required -->|"No"| Unrestricted["Return no accessible-topology restriction"]
    Required -->|"Yes"| Match["Match selector against current Kubernetes Nodes"]
    Match --> Intersect["Intersect with requested requisite topology"]
    Intersect --> Any{"Any matching nodes?"}
    Any -->|"No"| Error["CreateVolume: ResourceExhausted"]
    Any -->|"Yes"| Response["Return CryptBridge topology segments for eligible nodes"]
    Response --> Outer["External-provisioner writes outer PV node affinity"]
    Outer --> Scheduler["Scheduler places application on an eligible node"]
    Scheduler --> Attach["ControllerPublishVolume receives selected node ID"]
    Attach --> Check["Recheck current backing PV affinity before reserving node"]
    Check --> Helper["Helper affinity selects that same node"]
```

The driver advertises `VOLUME_ACCESSIBILITY_CONSTRAINTS` in
[GetPluginCapabilities](../../internal/driver/driver.go#L170).
[NodeGetInfo](../../internal/driver/node.go#L181) reports one topology segment:

```yaml
cryptbridge.csi.local/node: harvester-node-1
```

Kubelet uses this information for Node topology labels and the CSINode record.
The external provisioner uses returned accessible topology when constructing
the outer PV's affinity. This follows the Kubernetes
[CSI topology flow](https://kubernetes-csi.github.io/docs/topology.html).

## How eligible nodes are calculated

[volumeTopology](../../internal/driver/topology.go#L83) loads the pinned backing
PV and builds a native Kubernetes selector from `spec.nodeAffinity.required`.
For a restricted PV it lists Kubernetes Nodes, evaluates the selector, and
keeps nodes allowed by the request's `requisite` segments. Results are sorted
and returned as CryptBridge's own per-node segments.

| Input | Current handling |
| --- | --- |
| Required selector terms | OR between terms; AND between requirements inside a term |
| Label expressions and supported node fields | Evaluated by Kubernetes's `nodeaffinity` helper |
| Invalid required selector | `FailedPrecondition` |
| Selector with no eligible nodes after request filtering | `ResourceExhausted` |
| No required backing PV affinity | No returned topology restriction; future nodes stay eligible |
| Request `requisite` | Hard filter when enumerating nodes for a restricted PV |
| Request `preferred` | Validated, but not used to rank the returned node list |

CryptBridge translates accessibility into node names; it does not copy arbitrary
backing labels into the outer PV or modify the application's Pod affinity.
The helper's node affinity is a separate restriction that keeps the helper on
the node selected for the outer volume.

## Example: a local LVM volume

Suppose a node's name and `kubernetes.io/hostname` label are both
`harvester-node-1`. A backing LVM PV might contain:

```yaml
# Backing PV
spec:
  nodeAffinity:
    required:
      nodeSelectorTerms:
        - matchExpressions:
            - key: kubernetes.io/hostname
              operator: In
              values: [harvester-node-1]
```

CryptBridge returns the segment `cryptbridge.csi.local/node=harvester-node-1`.
The external provisioner can express that result on the outer PV as:

```yaml
# Outer CryptBridge PV
spec:
  nodeAffinity:
    required:
      nodeSelectorTerms:
        - matchExpressions:
            - key: cryptbridge.csi.local/node
              operator: In
              values: [harvester-node-1]
```

The scheduler applies that PV restriction together with the application's own
constraints. A pod explicitly targeting an incompatible node cannot gain access
by changing its affinity: [startAttach](../../internal/driver/attach.go#L59)
calls [checkAccess](../../internal/driver/topology.go#L71) against the current
backing PV before storing ownership or creating the helper.

A network-backed PV without required affinity produces no restriction, so
CryptBridge does not freeze its accessibility to the current node list.
This depends on the base driver accurately reporting its PV accessibility.

## Binding constraints and current limits

The base class must use `Immediate` binding and allow expansion; see
[baseClass](../../internal/driver/controller.go#L71). Topology restrictions on
that class are allowed. Once provisioned, the resulting backing PV affinity
determines accessibility.

Backing `WaitForFirstConsumer` is currently unsupported because the controller
waits for the backing PVC to bind inside `CreateVolume`, but creates its first
consumer only during `ControllerPublishVolume`:

```mermaid
flowchart LR
    Create["CreateVolume waits for backing PVC binding"]
    Consumer["Binding waits for a backing PVC consumer"]
    Helper["Helper creation waits for outer attachment"]
    Create --> Consumer --> Helper --> Create
```

Restricted outer PVs contain a snapshot of eligible node names at provisioning
time. Adding a matching node later does not automatically update an existing
outer PV. The list operation does not add a Node readiness or node-plugin
registration filter; deploy the node plugin on the nodes intended to serve
volumes. Attachment checks can reject access after affinity changes, but do not
rewrite the already-created outer PV.

See [topology tests](../../internal/driver/topology_test.go) and
[lab validation](../topology-validation.md) for selector, placement, expansion,
and reattachment coverage.
