# Proposal: TRE volume encryption in software

Status: design proposal for owner review. This document changes nothing in
`charts/tre`, its values, or the contracts in `docs/tre-hub.md` and
`docs/tre-airlock.md`.

## Context

The TRE contract in `docs/tre-hub.md` requires an encrypted `StorageClass` that
enforces the size of each claim on a file system or block device of its own, and
enforces `flock` between pods on the same node. Every persistent volume of
`charts/tre` uses the single value `storageClassName`:

| Claim | Namespace | Contents | Default size |
|---|---|---|---|
| `tre-postgres-data` | `tre-data` | OMOP CDM data, vocabularies, write-ahead log, shared catalogs | 50Gi |
| `tre-postgres-audit` | `tre-data` | Full SQL audit logs (`log_statement=all`, `auto_explain`), including researcher-typed values | 50Gi |
| `tre-postgres-temp` | `tre-data` | PostgreSQL temporary sort/join spill files (`base/pgsql_tmp`) and `pg_notify` queue | 25Gi |
| `claim-<user>` | `tre` | Researcher workspace mounted into `desktop` | 20Gi |
| `hub-db-dir` | `tre` | TRE JupyterHub SQLite database (accounts, sessions, tokens) | 1Gi |
| `airlock-postgres-data` | `tre-airlock` | Export records, submitted code, SQL evidence, unreleased outputs | 20Gi |
| `airlock-backup` | `tre-airlock` | Hourly `pg_dump` archives of the airlock records | 80Gi |

On the real deployment, the cluster runs on OpenStack Magnum with OpenStack
Cinder CSI (`cinder.csi.openstack.org`). A `StorageClass` for provider-side
encrypted Cinder volumes exists there, but Cinder refuses that volume type for
the project, so all TRE volumes currently sit on the unencrypted `standard`
class. This proposal compares realistic ways to encrypt those volumes in
software without waiting for the storage provider, recommends the smallest
design that preserves the sealed chart contract, and reports a proof in a
disposable k3s cluster.

## Comparison of options

### Option (a): LUKS2 and dm-crypt under the filesystem

Linux `dm-crypt` with LUKS2 encrypts an entire block device at the kernel block
layer using AES-256-XTS (`aes-xts-plain64`, 512-bit key) with AES-NI hardware
acceleration. Two deployment patterns exist, plus two filesystem-level
alternatives worth contrasting.

- **Variant (a1): Thin LUKS2 CSI wrapper over any block `StorageClass`
  (`luks-csi`).** A small purpose-built CSI driver (following the same pattern
  as `images/home-image-csi` in this repository) runs in a dedicated
  infrastructure namespace (`tre-storage`) and exposes an encrypted
  `StorageClass` (`tre-luks`). Its unprivileged controller creates a backing
  `volumeMode: Block` PVC on the cluster's existing block `StorageClass` (such
  as Cinder `standard`) and attaches it to the scheduled worker node using a
  standard Kubernetes `VolumeAttachment`. Its privileged node DaemonSet invokes
  the underlying CSI node socket in block mode to obtain the raw block device,
  opens or formats LUKS2 using `cryptsetup`, mounts `ext4` with multi-mount
  protection (`-O mmp`), and bind-mounts the filesystem into the workload pod.
  Kubelet passes the master key Secret to `NodeStageVolume` over the local CSI
  socket using Kubernetes's native `csi.storage.k8s.io/node-stage-secret-name`
  mechanism.
- **Variant (a2): Privileged helper per workload pod (initContainer or
  sidecar).** Workload pods would mount a `volumeMode: Block` PVC and run a
  privileged container to call `cryptsetup open` and `mount`. This fails the TRE
  contract: `tre-data` and `tre-airlock` enforce Pod Security `restricted`,
  session pods in `tre` must stay unprivileged, the encryption key would have to
  live in `tre` (where `tre-hub` can mount any Secret in the namespace) as well
  as `tre-data` and `tre-airlock`, force-deleted pods could leak open mapper
  devices, and `charts/tre` would require invasive changes to every StatefulSet
  and `tre_spawner.py`.
- **Filesystem-level alternatives (`fscrypt` and `gocryptfs`) and loop-over-NFS
  (`home-image-csi`).** Linux `fscrypt` (ext4 native directory encryption) and
  `gocryptfs` (FUSE overlay) encrypt file contents and names, but leave
  filesystem metadata (directory tree, file count, approximate file sizes,
  timestamps, and journal metadata) visible on the raw block device. `gocryptfs`
  also adds FUSE context-switch overhead and page-cache double-buffering on
  PostgreSQL random I/O and `fsync`, and introduces POSIX `flock` risk where
  `tre-postgres` explicitly depends on `flock`. Reusing `images/home-image-csi`
  with LUKS inside sparse loop files on `home-nfs` would put all TRE databases,
  audit logs, and workspaces onto a single NFS server pod on one Cinder volume,
  creating a single point of failure and shared backing-space exhaustion risk.

Documentation:
- Linux kernel `dm-crypt`: https://docs.kernel.org/admin-guide/device-mapper/dm-crypt.html
- `cryptsetup` / LUKS2: https://gitlab.com/cryptsetup/cryptsetup
- Kubernetes CSI secrets in `StorageClass`: https://kubernetes-csi.github.io/docs/secrets-and-credentials-storage-class.html
- Kubernetes CSI volume expansion: https://kubernetes-csi.github.io/docs/volume-expansion.html
- Kubernetes CSI driver deployment: https://kubernetes-csi.github.io/docs/deploying.html
- Linux kernel `fscrypt`: https://docs.kernel.org/filesystems/fscrypt.html
- `gocryptfs`: https://github.com/rfjakob/gocryptfs

### Option (b): An existing encrypting CSI driver or StorageClass feature on any block storage

Upstream Kubernetes does not provide a generic, driver-independent encryption
feature in `StorageClass`: encryption is left to each CSI driver. OpenStack
`cinder-csi-plugin` delegates encryption exclusively to OpenStack Cinder volume
types and has no client-side LUKS implementation. Forking the cluster's
Magnum-managed `cinder-csi-plugin` would tie the platform to OpenStack and put
all non-TRE cluster volumes at risk on upgrades.

Several third-party CSI projects implement LUKS or block encryption in software,
but none is a lightweight wrapper over an existing cloud block `StorageClass`:

- **Longhorn** encrypts volumes with LUKS/`dm-crypt` using a Kubernetes Secret
  referenced in the `StorageClass` (`encrypted: "true"`). However, Longhorn does
  not wrap Cinder PVCs one-to-one. It builds a replicated distributed block
  storage system on node-local disks (`/var/lib/longhorn`). On OpenStack Magnum,
  where worker VMs are replaced on upgrades and autoscaling (`docs/storage.md`),
  running Longhorn safely requires dedicated non-ephemeral storage nodes with
  attached persistent Cinder disks, `open-iscsi` (`iscsid`) plus `dm_crypt` and
  `cryptsetup` on nodes, 2x to 3x storage multiplication if replicated, and a
  large control plane (manager, instance managers, replicas, engine images,
  CRDs, webhooks).
- **Piraeus Datastore (LINSTOR)** adds a `luks` layer (`layerList: "drbd luks
  storage"`) unlocked by a cluster-wide master passphrase Secret
  (`linstorPassphraseSecret`). Like Longhorn, it is a full storage system
  requiring LVM or ZFS storage pools on nodes, the DRBD kernel module for
  replication, `dm_crypt`, and `cryptsetup`.
- **Rook-Ceph (`ceph-csi` RBD)** supports per-PV LUKS encryption (`encrypted:
  "true"`, `encryptionKMSID`) with Kubernetes Secrets or HashiCorp Vault, but
  requires operating a full Ceph cluster (monitors, managers, OSDs on attached
  disks) inside Kubernetes.
- **OpenEBS Replicated PV Mayastor** encrypts `DiskPool` resources using AES-XTS
  keys in a Kubernetes Secret inside its SPDK data plane (no `dm_crypt` module
  needed), but requires dedicated CPU cores, hugepages, raw node disks, and
  NVMe-oF support, which does not fit small autoscaling Magnum worker nodes.
- **Standalone LUKS CSI drivers** such as `Algonomia/lukscryptwalker-csi` and
  `metal-stack/csi-driver-lvm` encrypt node-local storage (or FUSE-backed S3),
  so volumes cannot follow pods across nodes when Magnum replaces a worker VM.
  Provider drivers with built-in node-side LUKS (`hetznercloud/csi-driver`,
  `cloudscale-ch/csi-cloudscale`) only work on their own clouds.

Documentation:
- Longhorn volume encryption: https://longhorn.io/docs/latest/advanced-resources/security/volume-encryption/
- Piraeus Datastore `LinstorCluster` reference: https://piraeus.io/docs/stable/reference/linstorcluster/
- LINBIT LINSTOR user guide: https://linbit.com/drbd-user-guide/linstor-guide-1_0-en/
- Rook-Ceph RBD block storage encryption: https://rook.io/docs/rook/latest/Storage-Configuration/Block-Storage-RBD/block-storage/
- OpenEBS Mayastor disk-pool encryption: https://openebs.io/docs/user-guides/replicated-storage-user-guide/replicated-pv-mayastor/advanced-operations/encryption
- OpenStack Cinder CSI plugin: https://github.com/kubernetes/cloud-provider-openstack/blob/master/docs/cinder-csi-plugin/using-cinder-csi-plugin.md
- `Algonomia/lukscryptwalker-csi`: https://github.com/Algonomia/lukscryptwalker-csi
- `metal-stack/csi-driver-lvm`: https://github.com/metal-stack/csi-driver-lvm
- `hetznercloud/csi-driver`: https://github.com/hetznercloud/csi-driver
- `cloudscale-ch/csi-cloudscale`: https://github.com/cloudscale-ch/csi-cloudscale

### Option (c): Application-layer encryption for the databases only

Upstream PostgreSQL 16 has no built-in Transparent Data Encryption (TDE). Its
official documentation recommends OS or block-level encryption such as
`dm-crypt`/LUKS for data at rest, or `pgcrypto` for individual columns. Column
encryption with `pgcrypto` breaks standard OMOP CDM schemas, indexes, joins, and
researcher SQL.

Percona's `pg_tde` extension adds table-level (`tde_heap`) and WAL encryption to
Percona Server for PostgreSQL (requiring a patched PostgreSQL server build
rather than the stock `postgres:16-bookworm` image). Even with `pg_tde` 2.0:

1. **PostgreSQL temporary spill files (`base/pgsql_tmp`) are not encrypted**, as
   documented in `pg_tde`'s official limitations. Large sorts and hash joins
   spill clinical rows in plaintext onto `tre-postgres-temp`.
2. **Audit logs (`tre-postgres-audit`) are not encrypted.** Those logs contain
   every researcher query and literal value.
3. **Researcher workspaces (`claim-<user>`), the hub SQLite database
   (`hub-db-dir`), and airlock `pg_dump` backups (`airlock-backup`) are not
   encrypted.**
4. **`charts/tre` would have to be opened and rewritten** to replace the stock
   PostgreSQL image, add keyring or KMS plumbing and new secrets in `tre-data`
   and `tre-airlock`, alter `bootstrap.sh` to enforce `USING tde_heap`, and add
   custom dump encryption to `airlock/backup.sh`.

Documentation:
- PostgreSQL 16 encryption options: https://www.postgresql.org/docs/16/encryption-options.html
- Percona `pg_tde` overview: https://docs.percona.com/pg-tde/index.html
- Percona `pg_tde` what it encrypts: https://docs.percona.com/pg-tde/index/tde-encrypts.html
- Percona `pg_tde` limitations: https://docs.percona.com/pg-tde/index/tde-limitations.html
- Percona `pg_tde` WAL encryption: https://docs.percona.com/pg-tde/wal-encryption.html

### Option (d): Staying with provider-side encryption and waiting for the provider

OpenStack Cinder supports encrypted volume types backed by OpenStack Barbican
for key management and Nova/`os-brick` (`LuksEncryptor`) for front-end
encryption on the compute host before blocks reach the storage array. Kubernetes
selects that volume type through the Cinder CSI `StorageClass` `parameters.type`
field.

Once enabled by the cloud operator, this requires nothing inside the Kubernetes
cluster (no privileged DaemonSets, no `dm_crypt` module in worker VMs, no extra
CSI driver, and zero changes to `charts/tre`). Node failure, pod rescheduling,
online resize, and Cinder snapshots work natively.

Two limitations make this insufficient on its own today:

1. Cinder currently refuses the encrypted volume type for the deployment's
   project, with no guaranteed date for enabling it. Real clinical data cannot
   be loaded while TRE volumes remain unencrypted.
2. Under provider-side encryption, OpenStack Barbican and compute administrators
   hold the volume keys. Software encryption inside Kubernetes keeps the key
   material under the cluster operator's control instead of the cloud storage
   provider's.

Documentation:
- OpenStack Cinder volume encryption: https://docs.openstack.org/cinder/latest/configuration/block-storage/volume-encryption.html
- OpenStack Cinder CSI plugin: https://github.com/kubernetes/cloud-provider-openstack/blob/master/docs/cinder-csi-plugin/using-cinder-csi-plugin.md

### Side-by-side summary

| Criterion | (a1) Thin LUKS2 CSI wrapper (`luks-csi`) | (a2) Privileged helper in workload pods | (b) Longhorn (representative existing encrypting CSI) | (c) Database TDE (`pg_tde`) | (d) Provider-side Cinder + Barbican |
|---|---|---|---|---|---|
| Readable by storage backend, detached volume, or snapshot attacker | Ciphertext and unencrypted LUKS2 header (UUID, cipher, keyslot metadata) only. Covers all 7 TRE volumes. | Same as (a1) for data on disk, if all 7 volumes are converted to block helpers. | Ciphertext and LUKS header only. Covers all 7 TRE volumes. | Ciphertext for tables/WAL only. Plaintext for temp spill files, audit logs, workspaces, hub DB, and backups. | Ciphertext at the storage array once enabled. Cloud/Barbican admins hold keys. Unencrypted today while blocked. |
| Where the key lives and who can read it | Master key in `tre-storage/luks-master-key` (from fleet SOPS or external Secret). Readable by cluster admins, API server/etcd, and kubelet on nodes with a mounted TRE PV (via `nodeStageSecretRef`). Unreachable from `tre`, `tre-data`, `tre-airlock`, and `luks-csi` controller. | Secret must be readable in `tre`, `tre-data`, and `tre-airlock`, exposing it to `tre-hub` and workload namespaces. | Kubernetes Secret in `longhorn-system` (or external KMS). Readable by cluster admins, etcd, and Longhorn manager/CSI pods. | Keyring file or Vault/KMIP token mounted into Postgres pods in `tre-data` and `tre-airlock`. | OpenStack Barbican (per-volume keys). Readable by OpenStack Barbican/Nova/Cinder admins. |
| Cluster requirements | Privileged node DaemonSet (`cryptsetup` bundled in image), `dm_crypt` kernel module on worker nodes, host `/dev` and `/var/lib/kubelet` access. Unprivileged controller. | Privileged containers inside every TRE pod; breaks `restricted` Pod Security in `tre-data` and `tre-airlock` and session isolation in `tre`. | Privileged DaemonSets, `dm_crypt`, `cryptsetup`, `open-iscsi` (`iscsid`) on nodes, dedicated persistent node disks or 2x to 3x replication, large CRD/controller footprint. | Custom Percona PostgreSQL image, KMS/keyring infrastructure, no privileged pods or host modules. | None inside Kubernetes. Requires OpenStack Barbican and an enabled encrypted Cinder volume type. |
| Node failure, pod reschedule, resize, backup | Reattaches via Cinder `VolumeAttachment` on new node (ext4 MMP protects against split-brain). Online resize via backing PVC resize, `cryptsetup resize`, `resize2fs`. Cinder snapshots and `airlock-backup` PVC stay encrypted. | Force-deleted pods can leave stuck dm-crypt mappings on nodes. Online resize requires custom signaling inside workload pods. | Rebuilds/reattaches replicas across storage nodes; fragile if Magnum recycles worker VMs. Supports resize and encrypted S3/NFS backups. | Standard Cinder reschedule and resize. Encrypted WAL requires `pg_tde_archive_decrypt` / `pg_tde_restore_encrypt` and breaks standard WAL inspection tools. | Native Cinder detach/attach, online resize, and Cinder snapshots. |
| Additions to sealed `charts/tre` | None. Only sets existing `storageClassName: tre-luks`. | Large: alters Postgres StatefulSets, `tre_spawner.py`, Pod Security labels, secrets, and `_guards.tpl`. | None. Only sets existing `storageClassName: longhorn-encrypted`. | Large: replaces stock Postgres image, adds KMS secrets/config, alters `bootstrap.sh`, `backup.sh`, and guards. | None. Only sets existing `storageClassName`. |

## Recommendation

Adopt **Option (a1): a thin LUKS2/`dm-crypt` CSI wrapper (`luks-csi`)** deployed
as a small standalone chart outside `charts/tre`, layering software encryption
over the cluster's existing block `StorageClass` (OpenStack Cinder `standard` on
the current deployment).

This is the smallest design that meets every requirement of `docs/tre-hub.md`
and `docs/tre-airlock.md`:

- **Encrypts all seven TRE volume types** (CDM data, audit logs, temporary
  files, researcher workspaces, hub SQLite DB, airlock records, and airlock
  backups) at the block layer, including all filesystem metadata.
- **Keeps `charts/tre` completely sealed.** Zero template, value, guard,
  `CiliumNetworkPolicy`, Pod Security, or `jupyterhub.*` changes are needed in
  `charts/tre`. The operator sets `tre.storageClassName: tre-luks`.
- **Preserves Cinder's block durability and Magnum autoscaling.** Each encrypted
  TRE PVC maps one-to-one to a `volumeMode: Block` backing PVC on Cinder
  `standard`, so volumes follow pods across worker node replacements without
  running a distributed storage system (Longhorn, Ceph, or LINSTOR) inside the
  cluster.
- **Matches existing repository architecture.** `sciget-cloud` already maintains
  a small, digest-pinned Python CSI driver (`images/home-image-csi`, ~345 lines)
  with unit tests and smoke tests.
- **Reversible later.** If OpenStack enables encrypted Cinder volume types in
  the future and the owner prefers provider-managed encryption, moving back is a
  PVC migration and a one-line change to `tre.storageClassName`.

### Architecture and chart layout

```text
  Workload Pod (tre / tre-data / tre-airlock, unprivileged, restricted PSS)
       |  mounts PVC (storageClassName: tre-luks)
       v
  kubelet --(CSI unix socket + nodeStageSecretRef from tre-storage/luks-master-key)-->
  luks-csi-node (DaemonSet in tre-storage, privileged, automountServiceAccountToken=false)
       |  1. calls underlying CSI node socket in Block mode -> raw block device
       |  2. reads LUKS2 UUID (or formats LUKS2 on first use), derives key via HKDF-SHA256
       |  3. cryptsetup open (aes-xts-plain64, 512-bit) -> /dev/mapper/luks-<vol>
       |  4. mkfs.ext4 -O mmp (on first use) -> mount -> bind-mount into pod
       v
  Underlying block device (attached to node via VolumeAttachment created by
  unprivileged luks-csi-controller for backing volumeMode: Block PVC in tre-storage)
```

What is added in the implementation PR (nothing added in this proposal PR):

| Location | Change |
|---|---|
| `charts/tre` | None. Existing `storageClassName` is used as-is. |
| `images/luks-csi` | New digest-pinned image (`python:3.12-slim` + `cryptsetup-bin` + `e2fsprogs` + `util-linux` + `grpcio` + `csi.proto` v1.9.0 pinned by SHA-256). Contains both controller and node entrypoints (~350 to 500 lines total) plus unit tests. |
| `charts/luks-csi` | New Helm chart deploying namespace `tre-storage` (`Prune=false,Delete=false`), `CSIDriver` `luks.csi.sciget.org` (`attachRequired: true`, `fsGroupPolicy: File`), `StorageClass` `tre-luks` (`WaitForFirstConsumer`, `Retain`, `allowVolumeExpansion: true`), unprivileged Controller Deployment (with digest-pinned `csi-provisioner`, `csi-attacher`, `csi-resizer`), privileged Node DaemonSet (with digest-pinned `csi-node-driver-registrar`, `automountServiceAccountToken: false`), least-privilege RBAC, and `sops-guard.yml`. |
| `charts/apps` | New optional `luksCsi` template (`charts/apps/templates/luks-csi.yml`), strictly secret-free, forwarding either `useSecretsFile: true` (`$config/<cluster>/secrets/luks-csi.yaml`) or `useExistingSecrets: true`. |
| `charts/argo` | When `projects.enabled` is on, allow destination namespace `tre-storage` and cluster resources `CSIDriver`, `StorageClass`, `PersistentVolume`, and `VolumeAttachment` for the infrastructure/workloads project. |
| `docs/tre-hub.md` | Note under manual checks that when `storageClassName` uses `luks-csi`, an operator can verify encryption directly via `cryptsetup isLuks` and `dmsetup status` on the backing block device instead of relying only on the storage provider. |

### Proposed values

In the private fleet repository's cluster `server.yaml` (passed through
`charts/apps`, with no secrets in `apps`):

```yaml
luksCsi:
  enabled: true
  image: ghcr.io/scigetorg/luks-csi@sha256:<digest>
  storageClassName: tre-luks
  backingStorageClass: standard
  backingCsiSocket: /var/lib/kubelet/plugins/cinder.csi.openstack.org/csi.sock
  allowedNamespaces:
    - tre
    - tre-data
    - tre-airlock
  nodeSelector: {}
  # Set exactly one of useSecretsFile or useExistingSecrets:
  useSecretsFile: true
  useExistingSecrets: false

tre:
  storageClassName: tre-luks
```

Chart defaults in `charts/luks-csi/values.yaml` stay fail-closed and
infrastructure-agnostic: empty `image`, empty `backingStorageClass`, empty
`backingCsiSocket`, empty `nodeSelector`, `useExistingSecrets: false`, and
`secrets: {}` (the chart refuses to render unless required fields and digest
pinning pass, and refuses to render if `sops:` is still present undecrypted).

### Key origin, derivation, rotation, and recovery

- **Where the key comes from.** The 32-byte random master key (`openssl rand
  -hex 32`) is never stored in `sciget-cloud` and never in `charts/apps`. It
  lives either in the private fleet repository's SOPS-encrypted
  `secrets/luks-csi.yaml` (under `secrets.masterKey`, rendered into
  `tre-storage/luks-master-key` via `helm-secrets`), or in a pre-existing
  Kubernetes Secret `tre-storage/luks-master-key` created out of band when
  `useExistingSecrets: true`. This matches the exact two-mode secret contract of
  `charts/tre`.
- **How the key reaches the node.** The `StorageClass` sets
  `csi.storage.k8s.io/node-stage-secret-name: luks-master-key` and
  `csi.storage.k8s.io/node-stage-secret-namespace: tre-storage`. When a PV is
  provisioned, `csi-provisioner` records `nodeStageSecretRef` on the PV. When a
  pod mounts that PV, kubelet fetches the Secret under Kubernetes's
  `NodeAuthorizer` (which grants a node read access only to Secrets referenced
  by PVs bound to pods on that node) and passes it to `luks-csi-node` over the
  node-local CSI Unix socket. Neither `luks-csi-controller` nor `luks-csi-node`
  has Kubernetes RBAC to read Secrets, and `luks-csi-node` runs with
  `automountServiceAccountToken: false`.
- **Per-volume keys without a key database.** When formatting a new backing
  block device (only after confirming `blkid` is empty, so existing unencrypted
  data is never overwritten), the node driver generates a random UUID, derives a
  256-bit passphrase with `HKDF-SHA256(ikm=master_key, salt=uuid,
  info="sciget-tre-luks-v1")`, and runs `cryptsetup luksFormat --type luks2
  --cipher aes-xts-plain64 --key-size 512 --hash sha256 --pbkdf pbkdf2
  --pbkdf-force-iterations 1000 --uuid <uuid> --batch-mode --key-file=-`.
  `cryptsetup` itself generates a fresh random 512-bit AES-XTS volume key per
  volume and wraps it in LUKS2 keyslot 0 under that derived passphrase. Because
  the input passphrase is already full-entropy 256-bit key material from HKDF,
  fast PBKDF avoids CPU and memory spikes during concurrent pod starts without
  weakening security. On every subsequent open, the driver reads the UUID from
  the unencrypted LUKS2 header (`cryptsetup luksUUID`), re-derives the
  passphrase, and passes it to `cryptsetup open` over stdin (never in process
  arguments, environment variables, or temporary files).
- **Snapshots and offline disaster recovery.** Because the HKDF salt is stored
  in the LUKS2 header's UUID rather than tied to a Kubernetes PV name, a Cinder
  snapshot or a detached Cinder volume can be opened on any Linux host or new
  cluster with only the single master key and the 10-line HKDF derivation.
- **In-place master key rotation.** `luks-csi` accepts an optional
  `previous-master-key` entry in `tre-storage/luks-master-key`. When a volume
  fails to open with `master-key`, the driver tries `previous-master-key`, adds
  a new LUKS2 keyslot for `master-key` (`cryptsetup luksAddKey`), and removes
  the old slot (`cryptsetup luksKillSlot`) without re-encrypting the volume
  data. Once all volumes have rotated, the operator removes
  `previous-master-key`.
- **Offline key backup.** Losing the master key permanently destroys every
  encrypted TRE volume. The operator must keep an encrypted offline copy of the
  master key (for example alongside the SOPS age/KMS recovery key) before
  loading data.
- **Volume size note.** A LUKS2 header reserves 16 MiB at the start of the block
  device. On a 50 GiB Cinder volume, usable ext4 space is about 49.98 GiB, which
  satisfies step 8 of `docs/tre-hub.md` ("A little less is normal"). Online
  volume expansion grows the backing Cinder PVC (`ControllerExpandVolume`), then
  runs `cryptsetup resize` and `resize2fs` (`NodeExpandVolume`).

### Operator steps to enable on a new TRE

1. Confirm worker nodes have the `dm_crypt` kernel module available (`modprobe
   -n dm_crypt` or `/lib/modules/$(uname -r)/kernel/drivers/md/dm-crypt*`;
   `cryptsetup` itself is bundled inside `images/luks-csi` and does not need to
   be installed on the host OS).
2. Confirm Kubernetes etcd encryption at rest is enabled on the cluster control
   plane, because `tre-storage/luks-master-key` is stored as a Kubernetes
   Secret.
3. Generate the master key (`openssl rand -hex 32`), back it up offline, and
   store it either in the fleet repository's SOPS file `secrets/luks-csi.yaml`
   or (with `useExistingSecrets: true`) as `tre-storage/luks-master-key` after
   creating the `tre-storage` namespace via ArgoCD.
4. Enable `luksCsi` in the cluster's `server.yaml` and sync `apps`, `argo`, and
   `luks-csi`. Verify `kubectl get csidriver luks.csi.sciget.org` and `kubectl
   get sc tre-luks` succeed and `ds/luks-csi-node` is Ready on TRE nodes.
5. Set `tre.storageClassName: tre-luks` and enable `tre` following
   `docs/tre-hub.md`.
6. Verify encryption live: confirm `df -h` in `tre-postgres-0` shows three
   distinct filesystems (`data`, `base/pgsql_tmp`, `audit`), confirm the backing
   PVCs in `tre-storage` are `volumeMode: Block` on `standard`, and confirm on a
   worker node that `cryptsetup isLuks` succeeds on the backing block device and
   `dmsetup status` shows active `crypt` targets for the mounted volumes.

### Migrating existing unencrypted TRE volumes

LUKS2 cannot safely encrypt a live, mounted filesystem in place without
downtime, and Kubernetes PVCs have an immutable `storageClassName`. Migration
therefore creates new PVCs on `tre-luks`, copies files offline, swaps claims,
and deletes the old unencrypted Cinder volumes:

1. Announce a maintenance window so researchers save work in their workspaces.
   Pause ArgoCD auto-sync on `tre` (`appAutoSync.tre: false` or pause in ArgoCD)
   so ArgoCD does not restart workloads mid-copy.
2. Deploy `luks-csi` and verify `StorageClass` `tre-luks` works with a test PVC.
3. Stop workloads cleanly so no process holds any volume open:
   - Stop all running research sessions in `tre` and scale `deploy/hub` to 0.
   - Scale `statefulset/tre-postgres` in `tre-data` to 0.
   - If the airlock is enabled, follow `docs/tre-airlock.md` drain first,
     suspend `cronjob/airlock-backup`, and scale `statefulset/airlock-postgres`
     to 0.
4. For each stateful PVC to preserve (`tre-postgres-data`, `tre-postgres-audit`,
   `hub-db-dir`, each researcher `claim-<user>`, and if airlock is enabled
   `airlock-postgres-data` and `airlock-backup`):
   - Create a temporary target PVC `<name>-enc` in the same namespace with
     `storageClassName: tre-luks` and the same size.
   - Run a one-shot copy pod (running as UID 999 for Postgres volumes or UID
     1000 for workspaces, under the namespace's Pod Security level) mounting the
     old PVC read-only and the new PVC read-write, and copy with `tar` or `cp
     -a` preserving ownership, permissions, and timestamps. Verify file counts
     and checksums (for PostgreSQL data volumes, run a startup/read check or
     `pg_checksums` if enabled).
   - Delete the old PVC (recording its underlying Cinder volume ID first), then
     rebind the new PV (`claimRef` cleared after `Retain`) to a recreated PVC
     with the original name `<name>` and `storageClassName: tre-luks`.
   - `tre-postgres-temp` holds only ephemeral sort files and `pg_notify`, so it
     does not need data copied: delete and recreate it on `tre-luks`.
5. Update `tre.storageClassName: tre-luks` in `server.yaml`, re-enable ArgoCD
   sync on `tre`, and verify `tre-postgres`, `hub`, airlock pods, and a test
   researcher session start cleanly and pass `charts/tre/tests/live_check.py`.
6. Once verified, securely delete the old unencrypted Cinder volumes (and any
   unencrypted Cinder snapshots) in OpenStack so plaintext data does not remain
   on the storage backend.

### Threat model boundaries

Software LUKS2/`dm-crypt` encryption **protects against**:

- Compromise of the OpenStack storage backend (Ceph/SAN/Cinder hosts), physical
  disk disposal, or unauthorized access to a detached Cinder volume or Cinder
  volume snapshot.
- Other OpenStack tenants or storage administrators who lack access to the
  Kubernetes cluster's master key.
- Cross-namespace access to TRE volumes or keys from `tre`, `tre-data`,
  `tre-airlock`, or non-TRE platform namespaces.

Software LUKS2/`dm-crypt` encryption **does not protect against**:

- **A root user or privileged container on a worker node while a volume is
  open.** While mounted, `/dev/mapper/luks-<vol>` exposes plaintext to host root
  and the volume's XTS key resides in kernel memory. (Host root and cluster
  administrators are already inside the TRE trust boundary in
  `docs/tre-hub.md`.)
- **A cloud hypervisor administrator inspecting live worker VM memory** while a
  volume is mounted.
- **Compromise of cluster administrators, the Kubernetes API server, or an
  unencrypted etcd store**, which would expose `tre-storage/luks-master-key`.
- **A researcher exfiltrating data through the pixel stream** or other accepted
  risks listed in `docs/tre-hub.md` and `docs/tre-airlock.md`.
- **Plaintext copies extracted through an open mount**, such as an operator
  copying audit logs or `airlock-backup` dumps off-cluster with `kubectl exec`
  and `tar`. Off-cluster archives must still be encrypted separately (for
  example with `age` or encrypted object storage).
- **Loss of the master key**, which makes all encrypted volumes unrecoverable.

## Proof on a disposable cluster

`charts/tre/tests/verify_volume_encryption.py` is a self-contained proof script
that starts a disposable single-container k3s cluster in Docker
(`rancher/k3s:v1.37.4-k3s1`, pinned by digest), builds and imports a minimal
`luks.csi.sciget.org` CSI node driver image (`python:3.12-slim` +
`cryptsetup-bin` + `e2fsprogs` + `util-linux` + `csi.proto` v1.9.0 pinned by
SHA-256), registers it with kubelet via `csi-node-driver-registrar`, places the
master key in `tre-storage/luks-master-key`, and mounts a loop-backed volume in
a `tre-data` namespace enforcing `pod-security.kubernetes.io/enforce:
restricted`.

### What could not run on this shared host

On this shared host (Linux `7.0.0-48-generic`), `dm-crypt.ko.zst` exists on disk
at `/lib/modules/7.0.0-48-generic/kernel/drivers/md/dm-crypt.ko.zst`, but
`dm_crypt` is **not loaded** (`/sys/module/dm_crypt` does not exist and
`dm_crypt` is absent from `/proc/modules`), and `/dev/kvm` / QEMU are not
present. Because Docker containers share the host kernel and
`/proc/sys/kernel/modules_disabled` is `0`, calling `cryptsetup open` inside a
privileged container would trigger Linux kernel `request_module("dm-crypt")` and
load `dm_crypt` onto the shared host kernel, which is forbidden on this host.

Running `python3 charts/tre/tests/verify_volume_encryption.py` without flags on
this host therefore stopped cleanly at preflight with exit code `2`:

```text
FAIL: /sys/module/dm_crypt is not loaded on this host.
Calling `cryptsetup open` in a privileged container would trigger kernel
request_module("dm-crypt") and load dm_crypt on the host kernel.
```

Because `dm_crypt` could not be loaded on this host, two steps remain to be run
on a dedicated host (or cluster node) with `dm_crypt` loaded:

1. Opening the LUKS2 container via `dm-crypt` (`/dev/mapper/luks-tre-proof-vol`)
   and formatting/mounting ext4 on top of the mapped device.
2. Scanning the raw 64 MiB backing file after a pod writes the marker to confirm
   zero occurrences of the plaintext marker in the backing bytes.

### What was verified live on this host

Running `python3 charts/tre/tests/verify_volume_encryption.py --without-dm-crypt`
verified every other layer live in a real disposable k3s cluster in Docker while
asserting `/proc/modules` did not change (zero host kernel modules loaded):

- A disposable k3s cluster (`rancher/k3s:v1.37.4-k3s1`) started in Docker and
  registered `luks.csi.sciget.org` in `tre-storage` with
  `automountServiceAccountToken: false`.
- An unprivileged pod in `tre-data` under `pod-security.kubernetes.io/enforce:
  restricted` (UID 999, `fsGroup: 999`, `readOnlyRootFilesystem: true`,
  `drop: [ALL]`, `RuntimeDefault` seccomp, `automountServiceAccountToken:
  false`) mounted the CSI PVC (`nodeStageSecretRef:
  tre-storage/luks-master-key`) and wrote a random marker to `/data/marker.txt`.
- Deleting the pod triggered CSI `NodeUnstageVolume`, closing the volume cleanly.
- Inspecting the on-disk LUKS2 container confirmed the `LUKS\xba\xbe` magic
  bytes and `cryptsetup luksDump` reported LUKS2, `aes-xts-plain64`, and a
  512-bit key.
- A rescheduled pod in `tre-data` mounted the same PVC and read the exact marker
  back.
- Replacing `tre-storage/luks-master-key` with a different 32-byte key caused
  kubelet to fail mounting a new pod (`FailedMount: No key available with this
  passphrase`), and the pod remained `Pending`.
- Deleting `tre-storage/luks-master-key` caused kubelet to fail mounting a new
  pod (`FailedMount: secret "luks-master-key" not found`), and the pod remained
  `Pending`.
- Restoring the original master key allowed a new rescheduled pod to mount the
  volume and read the exact marker back.
- In-place LUKS2 keyslot rotation (`cryptsetup luksAddKey` for a new HKDF-derived
  master key followed by `cryptsetup luksKillSlot 0`) rejected the old master
  key (`rc=2`) and accepted the new master key (`rc=0`) without re-encrypting
  data.
- Diffing `/proc/modules` before and after confirmed zero kernel modules were
  loaded on the host.

To run the full end-to-end proof (including `dm-crypt` mapping and the raw
backing-file plaintext scan) on a dedicated host where `dm_crypt` is loaded:

```bash
python3 charts/tre/tests/verify_volume_encryption.py
```

## Decisions for the owner

Before any implementation PR is opened, the owner should confirm:

1. **Direction:** Proceed with the thin LUKS2 CSI wrapper (`charts/luks-csi` +
   `images/luks-csi`), adopt a heavier off-the-shelf storage stack such as
   Longhorn, or wait for OpenStack to enable encrypted Cinder volume types for
   the project.
2. **Scope of the `StorageClass`:** Restrict `luks-csi` to TRE namespaces only
   (`allowedNamespaces: [tre, tre-data, tre-airlock]`), or allow any namespace
   in the cluster to claim `tre-luks` volumes.
3. **Key custody and etcd encryption:** Confirm how the master key will be
   backed up offline and verify that Kubernetes etcd encryption at rest is
   enabled on the target cluster before storing `tre-storage/luks-master-key`.
4. **Full `dm-crypt` proof:** Run `python3
   charts/tre/tests/verify_volume_encryption.py` on a dedicated host or worker
   node with `dm_crypt` loaded before starting the implementation PR.
5. **Migration window:** Whether to encrypt only a fresh deployment or run the
   offline PVC migration procedure on existing TRE volumes, and whether existing
   data is still synthetic-only (allowing clean recreation instead of copy).
