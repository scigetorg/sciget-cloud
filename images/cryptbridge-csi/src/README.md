# CryptBridge CSI

CryptBridge adds LUKS2 encryption over a compatible Kubernetes block CSI driver.
Workloads request an ordinary PVC and receive an ext4/XFS filesystem or a decrypted
raw block device. The backing CSI driver stores ciphertext and handles its own
provisioning, replication, and transport.

Development image: `docker.io/webberhuang/cryptbridge-csi:dev-774bd11`.

The initial implementation targets Linux amd64 and Kubernetes 1.36 or newer.
Backends must provide fresh, empty raw block volumes, immediate binding, and
expansion. Longhorn's v1 engine and Harvester's local LVM driver are supported.
When a backing PV has node affinity, CryptBridge exposes matching nodes through
CSI topology so Kubernetes schedules the workload on compatible nodes. RWX,
snapshots, clones, imports, key rotation, Windows, and backing classes using
`WaitForFirstConsumer` are not implemented.

## Community

CryptBridge CSI is an independent open-source project hosted at
[cryptbridge-csi/cryptbridge-csi](https://github.com/cryptbridge-csi/cryptbridge-csi)
and led by [Webber Huang](MAINTAINERS.md). Contributions from individuals and
organizations are welcome. See [Contributing](CONTRIBUTING.md) for development,
[Maintainers](MAINTAINERS.md) for project responsibilities, and
[Security](SECURITY.md) for private vulnerability reporting.

## Install

The chart deploys a controller, node DaemonSet, pinned standard CSI sidecars, RBAC,
and the `CryptVolume` CRD. The node plugin needs device-mapper/dm-crypt support in
the host kernel, privileged containers, host IPC, and bidirectional mount
propagation. Cryptsetup and filesystem utilities are included in the image.

The example below uses the `default` namespace for the workload and its encryption
Secret. Create `cryptbridge-key` with a `passphrase` entry before applying the
workload. Helm installs the driver; you supply and preserve the encryption Secret.

```sh
helm upgrade --install cryptbridge charts/cryptbridge-csi \
  --namespace cryptbridge-system --create-namespace

openssl rand -base64 32 | kubectl -n default create secret generic cryptbridge-key \
  --from-file=passphrase=/dev/stdin
kubectl apply -f examples/lh/sc-base-lh.yaml
kubectl -n default apply -f examples/lh/filesystem-base-lh.yaml
kubectl -n default get pod,pvc encrypted-fs-base-lh
```

The workload manifests omit `metadata.namespace`, so `kubectl -n` selects their
namespace. To use another namespace, create it first and replace `-n default` in
all commands above. The example StorageClass resolves `${pvc.namespace}` to the
workload PVC's namespace for both staging and expansion Secrets.

If the pod stays in `ContainerCreating` with `NodeStageSecretRef ... not found`,
check that `cryptbridge-key` exists in the PVC's namespace and contains
`passphrase`. Kubelet retries after the Secret becomes available. For an already
initialized volume, restore its original Secret value instead of generating a
new one.

Set `baseStorageClass` in the example to your existing backing StorageClass.
The filesystem example uses the existing `longhorn` class in the Harvester lab.
The [base Longhorn class](examples/lh/longhorn.yaml) is also provided for a lab
without that class; it uses the v1 engine and three replicas. Install the
corresponding backing CSI driver before using either set of examples.
The outer `cb-base-lh`
StorageClass carries CDI annotations declaring Block/Filesystem ReadWriteOnce
support and copy-based cloning. These let Harvester accept the class; they are
inert on ordinary Kubernetes clusters. Change
`csi.storage.k8s.io/fstype` to `xfs` in a separate StorageClass for XFS.

Both backends have matching examples with distinct Pod and PVC names:

| Backend | Base class | CryptBridge class | Filesystem | Raw block |
|---|---|---|---|---|
| Longhorn | [longhorn.yaml](examples/lh/longhorn.yaml) | [sc-base-lh.yaml](examples/lh/sc-base-lh.yaml) | [filesystem-base-lh.yaml](examples/lh/filesystem-base-lh.yaml) | [block-base-lh.yaml](examples/lh/block-base-lh.yaml) |
| LVM | [lvm.yaml](examples/lvm/lvm.yaml) | [sc-base-lvm.yaml](examples/lvm/sc-base-lvm.yaml) | [filesystem-base-lvm.yaml](examples/lvm/filesystem-base-lvm.yaml) | [block-base-lvm.yaml](examples/lvm/block-base-lvm.yaml) |

Use [the LVM raw block example](examples/lvm/block-base-lvm.yaml) for
`volumeMode: Block`. The [base LVM class](examples/lvm/lvm.yaml) expects `vg1` to
already exist on `harvester-node-1`; adjust the VG and node for your lab.
After the same Secret setup, apply the base class, wrapper class, and workload:

```sh
kubectl apply -f examples/lvm/lvm.yaml
kubectl apply -f examples/lvm/sc-base-lvm.yaml
kubectl -n default apply -f examples/lvm/block-base-lvm.yaml
```

To try the other modes after the corresponding wrapper class exists:

```sh
kubectl -n default apply -f examples/lvm/filesystem-base-lvm.yaml
kubectl -n default apply -f examples/lh/block-base-lh.yaml
```

Both block examples are privileged debug pods with access to the node's devices
and device-mapper controls. They use Ubuntu and install `lsblk`, `dmsetup`, and
`cryptsetup` at startup, requiring access to Ubuntu package repositories. Use
ordinary, unprivileged containers for application workloads.

Inspect the raw block mapping after the tools are ready:

```sh
kubectl -n default wait --for=condition=Ready pod/encrypted-block-base-lvm --timeout=300s
kubectl -n default exec -it encrypted-block-base-lvm -- sh

# Inside the container: find the mapper that serves this PVC.
lsblk -s -o NAME,KNAME,TYPE,MAJ:MIN,SIZE /dev/data
dev=$(lsblk -dnro MAJ:MIN /dev/data)
name=$(cat "/sys/dev/block/$dev/dm/name")
dmsetup info "$name"
dmsetup status "$name"
cryptsetup status "$name"
```

Expect `TYPE=crypt` in `lsblk`, a `crypt` target in `dmsetup status`, and
`type: LUKS2` with `cipher: aes-xts-plain64` in `cryptsetup status`. `/dev/data`
exposes the decrypted payload; its backing device contains the LUKS header and
encrypted data. `cryptsetup isLuks /dev/data` therefore does not check the backing
header. The commands above inspect the active mapping without reading key values
or changing volume data.

Use `encrypted-block-base-lh` in these commands for the Longhorn block example.
To update an existing example pod's permissions or mounts, recreate only that
pod; the PVC and its data stay in place:

```sh
kubectl -n default delete pod encrypted-block-base-lvm
kubectl -n default apply -f examples/lvm/block-base-lvm.yaml
```

Older examples used the names `encrypted-block` and `encrypted-fs`. The new
manifests create separate claims with backend suffixes; they do not reuse the
older PVCs or their data.

The driver supports single-node writer modes, including ReadWriteOncePod. It does
not provide a shared filesystem or enable VM live migration.

The chart pins the release image by digest. Set `image.digest=sha256:...` to
select another digest, or clear `image.digest` when overriding `image.tag`. Registry,
tag, pull Secret, kubelet root, state directory, resource limits, and scheduling
settings are configurable in [values.yaml](charts/cryptbridge-csi/values.yaml).
One installation per cluster is supported; run the controller with one replica.

## Keys and data

The `passphrase` Secret is supplied by Kubernetes to `NodeStageVolume` and
`NodeExpandVolume`. The controller and attachment helper do not receive it. The
driver passes its exact bytes to cryptsetup through standard input and does not
log request bodies or key material. Each LUKS volume gets its own randomly
generated volume key, even if several volumes use one passphrase Secret.

Back up Secrets and CryptVolume records independently of Helm. Kubernetes Secrets
require appropriate API access controls and encryption at rest in the cluster.
Losing a key or its LUKS header can make the volume unrecoverable. Editing a Secret
does not rotate a volume's passphrase: restore the original value to unlock it.

The encryption boundary is the backing block device. Workloads and privileged
node administrators can access decrypted data while it is mapped. Discards are
not enabled on the dm-crypt mapping.

The backing request includes a 16 MiB LUKS header; the decrypted device exposes
the requested payload capacity, rounded to 4 KiB. Filesystem metadata consumes
part of that capacity, as with ordinary filesystem PVCs.

## Operation

```sh
kubectl -n cryptbridge-system get cryptvolumes
kubectl -n cryptbridge-system logs deployment/cryptbridge-controller -c driver
kubectl -n cryptbridge-system logs daemonset/cryptbridge-node -c driver
kubectl -n default patch pvc encrypted-fs-base-lh --type merge \
  -p '{"spec":{"resources":{"requests":{"storage":"2Gi"}}}}'
```

Each attached volume has one helper pod in `cryptbridge-system`. Its PDB prevents
voluntary eviction while the workload is using storage. Remove consuming workloads
first when draining a node; CryptBridge then closes the mapper and removes the
helper. Directly deleting helper pods bypasses this protection and can interrupt
storage. Container restarts keep the backing PVC attached.

Backing credentials referenced by a base StorageClass must be available in the
namespace its templates resolve to. `${pvc.namespace}` in the **base** class is
`cryptbridge-system`; the same token in the **outer** class is the workload's
namespace. CryptBridge does not copy Secrets between namespaces.

See [architecture](docs/architecture.md) and [recovery](docs/recovery.md) for
attachment ordering, restart recovery, retention, and node-loss handling.
The [implementation guide](docs/implementation/README.md) covers device handoff,
topology, Helm components, and volume lifecycle with architecture and flow diagrams.

## Build and test

```sh
make test lint build chart
make image VERSION=dev-local
make push VERSION=dev-local
make integration KUBECONFIG=/path/to/kubeconfig.yaml
```

The default image repository is `docker.io/webberhuang/cryptbridge-csi`.
`make image` builds locally; `make push` builds and pushes to that repository
using your Docker credentials. Override `IMAGE` to use your own repository:

```sh
make push IMAGE=docker.io/YOUR_NAMESPACE/cryptbridge-csi VERSION=dev-local
```

GitHub CI runs tests and builds the binary, chart, and Docker image. It does not
push images to a registry.

For a node-restricted LVM backend, run the topology suite. It verifies scheduler
placement, incompatible-node rejection, block/ext4 encryption and expansion,
same-node reattachment, and a Longhorn block-volume regression:

```sh
python3 tests/topology.py --kubeconfig /path/to/kubeconfig.yaml \
  --base-class lvm --node harvester-node-1 --network-class longhorn
```

The integration command uses the explicitly supplied cluster and the `longhorn` base
class by default. It creates a labelled test namespace and StorageClasses, runs
filesystem/block, cross-node reattachment, and recovery scenarios, and removes its test resources on
success. Failed resources remain available for diagnosis. Clean a failed run
using the printed run ID:

```sh
python3 tests/integration.py --kubeconfig /path/to/kubeconfig.yaml \
  --cleanup --run cb-e2e-EXACT-RUN-ID
```

The opt-in `make device-test` requires a privileged Linux environment and creates
only its own sparse file and loop device. It never selects an existing disk.
See [topology and LVM validation](docs/topology-validation.md) for the latest
cluster results and [validation](docs/validation.md) for the original baseline.

## Uninstall

Delete workloads and allow their volumes to unstage before removing the chart.
Delete or deliberately retain their PVCs, then run `helm uninstall cryptbridge
-n cryptbridge-system`. Helm leaves the CRD, CryptVolume records, backing PVCs,
and operator-managed keys in place. Keep the namespace while any retained volume
exists. Removing the driver while volumes are active prevents normal CSI cleanup.
