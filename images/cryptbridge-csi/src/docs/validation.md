# Validation

This report records the original v0.1.0 baseline. See
[topology and LVM validation](topology-validation.md) for the topology-enabled
driver and local-storage checks.

Completed on 2026-11-30 using `/home/webber/.kube/ipxe.yaml`.

| Item | Tested value |
|---|---|
| Cluster | Three amd64 Harvester nodes; workload transfer from node 0 to node 1 |
| Kubernetes | `v1.36.6+rke2r1` |
| Longhorn | `v1.13.0`, v1 engine |
| Base StorageClass | Existing `longhorn`: immediate binding, three replicas, expansion |
| Runtime source commit | `462ab1aac3d3c9a313bca51c94e8ec477b794803` |
| Driver image | `docker.io/webberhuang/cryptbridge-csi:v0.1.0` |
| Chart | `cryptbridge-csi-0.1.0.tgz` |

The release image digest is:

```text
sha256:f4d39eed6ec3bd6ff0b119b6fa0cc50c4cff8814cc061195f1425aa55595ec2e
```

The packaged chart was installed with this digest before the final integration
run. The `dev-462ab1a` and `v0.1.0` tags identify the same tested image. Later source
commits add test coverage, validation records, and the chart's default digest;
the runtime implementation remains the source revision above.

## Executed checks

| Check | Result |
|---|---|
| `go test -race ./...`, `go vet ./...`, formatting | Passed |
| CSI Unix-socket identity, invalid requests, create retry, unsupported snapshots | Passed |
| Concurrent attachment to two nodes; optimistic-concurrency conflict retry | Passed; one attachment wins and concurrent state is preserved |
| Cancellation, backing identity, capacity, active-volume cleanup, retention | Passed unit checks |
| Real loop-device LUKS2 initialization, open, wrong key, UUID and mapper identity | Passed |
| Fixed payload size, growth, refusal to shrink an existing mapping | Passed |
| Existing filesystem signature and ambiguous initialization rejection | Passed |
| Stale export-device metadata rejection | Passed |
| Helm lint, CRD API validation, packaged-chart install | Passed |
| Image startup, cryptsetup, filesystem tools, pinned upstream sidecars | Passed |
| Non-root ext4 and XFS workloads with `fsGroup` | Passed |
| ext4/XFS expansion from 384 MiB to 512 MiB during repeated writes | Passed |
| Raw block, exact mapped capacity, persistence and expansion | Passed |
| LUKS UUID and backing ciphertext checks | Passed; raw-block known plaintext differs at its backing payload offset |
| Controller, node-plugin and helper container restarts with an active filesystem | Passed |
| Helper eviction through the eviction API | Blocked by its PDB as intended |
| Two allowed same-node consumers | Passed |
| Missing Secret, incorrect key, restoration of original key | Passed without data loss or reformatting |
| Orderly cross-node reattachment for ext4, XFS and raw block | Passed with preserved data |
| `ReadWriteOncePod` second consumer | Rejected while the first consumer remained mounted |
| Outer PV `Retain` | Preserved the backing PVC and CryptVolume |
| Delete and detach cleanup | No remaining test PVCs, PVs, records, helpers, PDBs, mappers or exported-device mounts |
| Kubernetes Secret-read permissions for controller/node/helper service accounts | Denied; key delivery uses kubelet's CSI Secret references |
| Kubelet `NodeGetVolumeStats` | Observed successful RPC |

The unit checks are recorded in [unit.log](test-results/unit.log), real-device
checks in [device.log](test-results/device.log), and the complete final cluster
run in [integration.log](test-results/integration.log).

The controller and node DaemonSet remain installed in `cryptbridge-system` on
`ipxe.yaml`. All test-owned namespaces, StorageClasses and storage were removed.
The earlier test deployment and storage on `95.yaml` were also removed when the
validation cluster changed.

## Coverage limits

Destructive node-loss and infrastructure fencing tests were not run on this shared
lab. Recovery after fencing remains an operator procedure; see
[recovery](recovery.md). Helper restart testing used graceful process termination,
not a host power cut. Tests do not establish compatibility with other backing
CSI drivers, ARM, older Kubernetes versions, or unsupported topology modes.
This is a v0.1 implementation with targeted CSI contract tests, not a CSI
conformance certification.

## Reproduce

```sh
make test lint
make image VERSION=dev-local
make integration KUBECONFIG=/path/to/lab.yaml BASE_CLASS=longhorn
```

Integration tests require an installed driver. The opt-in `make device-test`
requires a privileged Linux environment with loop-device and dm-crypt support;
it allocates only its own disposable sparse file and loop device.
