# Proposal: TRE volume encryption in software

Status: revised proposal after security review of #89. Changes nothing under
`charts/tre` except the standalone proof script
`charts/tre/tests/verify_volume_encryption.py` (not wired into CI). The sealed
contracts in `docs/tre-hub.md` and `docs/tre-airlock.md` stay unchanged.

## Decision

The OpenStack provider offers no encrypted Cinder volume type for this project,
so the TRE will encrypt its volumes in software inside the cluster at the block
layer (`dm-crypt` / LUKS2). Every persistent volume of `charts/tre` uses the
single existing value `tre.storageClassName`:

| Claim | Namespace | Contents | Default size |
|---|---|---|---|
| `tre-postgres-data` | `tre-data` | OMOP CDM, vocabularies, WAL, shared catalogs | 50Gi |
| `tre-postgres-audit` | `tre-data` | Full SQL audit logs (`log_statement=all`, `auto_explain`) | 50Gi |
| `tre-postgres-temp` | `tre-data` | PostgreSQL temp spill files (`base/pgsql_tmp`) and `pg_notify` | 25Gi |
| `claim-<user>` | `tre` | Researcher workspace mounted into `desktop` | 20Gi |
| `hub-db-dir` | `tre` | TRE JupyterHub SQLite database | 1Gi |
| `airlock-postgres-data` | `tre-airlock` | Export records, submitted code, SQL evidence, outputs | 20Gi |
| `airlock-backup` | `tre-airlock` | Hourly `pg_dump` archives of airlock records | 80Gi |

**Recommendation: adopt CryptBridge CSI**
(`https://github.com/cryptbridge-csi/cryptbridge-csi`) at commit
`c0b3e12c2359f05d762b8b294258a3405a2f235e`, **subject to passing the Magnum and
Cinder qualification tests listed below before sensitive data**.

Why adopt CryptBridge CSI instead of building a custom driver:

- It is the only open-source LUKS2-over-PVC CSI wrapper evaluated that has an
  unambiguous OSI license (`Apache-2.0`), uses Kubernetes Secrets directly (no
  HashiCorp Vault), prevents reformatting already-initialized volumes via a
  durable CRD state machine, owns backing attachments via a Kubernetes helper
  Pod + PDB, and implements volume expansion with `nodeExpandSecretRef`.
- Maintaining a custom privileged CSI controller/node driver carries a large
  long-term burden (reconciliation, finalizers, attachment races, resize,
  upgrades, security patches) without a named storage maintainer. Building our
  own minimal driver should be authorized only if Cinder qualification uncovers
  a blocking gap in CryptBridge (for example Kubernetes version skew, Cinder
  online resize, or zoned PV topology under Magnum autoscaling).

Known caveats of CryptBridge CSI at `c0b3e12c` that the owner must accept or
resolve before production use:

1. **Pre-release maturity:** v0.1-stage, single lead maintainer, 0 published
   GitHub releases/tags (pinned dev image digest `sha256:32cb0dbc...`).
2. **No key rotation:** editing the passphrase Secret breaks unlock; rotating a
   passphrase requires an offline procedure or volume recreation.
3. **Kubernetes version and backing-class constraints:** the chart declares
   `kubeVersion: ">=1.36.0-0"` (Go client `v0.36.3`), requires an
   `Immediate`-binding expandable backing CSI block `StorageClass`, and is
   unqualified on OpenStack Cinder.
4. **Autoscaling topology caveat:** if backing Cinder PVs carry zone
   `nodeAffinity`, CryptBridge's `topology.go` expands that selector into an
   explicit list of existing node hostnames on the outer PV; new Magnum worker
   nodes added later would not match existing outer PVs (unrestricted single-zone
   backing PVs remain unrestricted).

## Evaluation of existing LUKS2-over-PVC CSI drivers

All three directly relevant open-source wrappers were audited from source at a
named commit (not from READMEs alone).

### Candidate ranking

1. **CryptBridge CSI** (`cryptbridge-csi/cryptbridge-csi` @ `c0b3e12c2359f05d762b8b294258a3405a2f235e`, 2026-12-03) — **Adopt (pending Cinder qualification).** Meets the Secret-based, anti-reformat, attachment-ownership, and expansion requirements; passed live `dm-crypt` verification in disposable k3s.
2. **NFCS Go CSI** (`nfcs-secure-k8s/k8s-luks-csi-go` @ `64a3376e7c344a05c7d741c48d2866dd747f533a`, 2026-07-16) — **Reject.** Hardcoded to HashiCorp Vault (`https://` required), no `LICENSE` file in repo, swallows every `cryptsetup isLuks` error and reformats existing volumes, hardcodes backing PVC size to `1Gi` (`internal/app/backing.go:39`), separates default staging/backing namespaces across a cross-namespace PVC mount (`luks-csi-staging` vs `luks-csi-backing`), leaves Cinder discovery unimplemented (`internal/device/cinder.go:18`), lacks expansion, and leaves key rotation unwired (`internal/luks/luks.go:93`).
3. **NFCS Python CSI** (`nfcs-secure-k8s/k8s-block-storage-luks-csi-config` @ `f20b7abcdfa4a5c16dfdba0cc8aebe723decf69c`, 2026-12-22) — **Reject.** No license anywhere in repo, hardcoded to HashiCorp Vault (defaults to plaintext `http://`), grants a shared Vault role across all tenants to every node, formats on any non-zero `cryptsetup isLuks` exit, grants the node DaemonSet a cluster-wide `ClusterRole` to create/delete pods in all namespaces, defaults backing PVCs and non-`restricted` pause pods into workload namespaces, uses lazy unmount / `dmsetup remove --force`, truncates backing PVC names at 63 chars with collision risk (`SECURITY.md` M6), writes old keys to temp files during rotation (`luks.py:113`), and lacks expansion.

### Source-verified comparison

| Criterion | 1. CryptBridge CSI (`c0b3e12c`) | 2. NFCS Go CSI (`64a3376e`) | 3. NFCS Python CSI (`f20b7abc`) |
|---|---|---|---|
| Licence | Apache-2.0 (`LICENSE` present) | README says Apache 2.0; **no `LICENSE` file** | **None** (no `LICENSE` file or header) |
| Key source | Kubernetes Secret via CSI `nodeStageSecretRef` and `nodeExpandSecretRef` (`passphrase`); **no Vault** | HashiCorp Vault KV v2 only (`VAULT_ADDR` `https://` mandatory); tenant AppRole `roleId`/`secretId` in workload-namespace Secret | HashiCorp Vault KV v2 only (defaults to `http://`); shared K8s SA JWT auth (`luks-csi-role`) |
| Who can read key (per node / per volume) | Kubelet on nodes mounting a PV (via `NodeAuthorizer`), API/etcd, admins, Secret writers. No Secret RBAC on controller, node, or helper. Fixed Secret shares passphrase across PVs; per-namespace/per-PVC Secret narrows per-node scope | Vault admins, controller (`VAULT_TOKEN` across tenants), any node staging a tenant PV (via AppRole Secret in workload ns). `mlock`'d zeroed buffers + `/dev/fd/3` pipe | **Every node** has standing Vault access to `secret/data/tenants/*` (all tenants, all volumes). Python `bytes` not zeroed; rotation writes old key to `/tmp` |
| Format decision & existing-data safety (finding 2) | **Safe:** durable `CryptVolume` CRD (`spec.uuid` immutable via CEL, monotonic `status.init`/`fsInit`), per-volume host `flock`. Refuses unexpected signatures and refuses to reformat if header/FS is missing after `init` started | **Unsafe:** `IsLUKS()` swallows all errors (`err == nil, nil`) and calls `cryptsetup luksFormat --batch-mode`; `MakeFS()` runs `mkfs.ext4` on any non-zero `blkid` | **Unsafe:** `is_luks()` treats any non-zero exit as unformatted and runs `luksFormat --batch-mode` + `mkfs.ext4 -F`; 63-char backing PVC truncation collides |
| Attachment ownership (finding 6) | Dedicated `cryptbridge-helper` Pod (`automountServiceAccountToken: false`) + PDB in `cryptbridge-system` consuming backing block PVC via `volumeDevices`; kubelet/attach-detach owns backing VA | `pause` staging Pod, but defaults put Pod in `luks-csi-staging` and PVC in `luks-csi-backing` (invalid cross-ns mount); Cinder resolver unimplemented | `pause` staging Pod in backing PVC's namespace (defaults to workload ns, breaking `restricted` PSS) + kubelet internal publish path; node has cluster-wide pod create/delete |
| Backing class needs | Registered `CSIDriver`, `volumeMode: Block`, **`Immediate` binding**, **`allowVolumeExpansion: true`** | `volumeMode: Block`, `Immediate` binding; ignores requested capacity (`1Gi` hardcoded); no expansion | `volumeMode: Block`, `Immediate` binding; no expansion |
| Kubernetes versions | Chart `>=1.36.0-0` (`k8s.io/* v0.36.3`, CEL CRD validation); Linux amd64 | README 1.27+ (`k8s.io/* v0.31.0`) | README 1.28+ |
| Privileges & namespace | Own ns `cryptbridge-system`. Unprivileged controller; `privileged: true` + `hostIPC: true` node DS (no Secret RBAC); `privileged: true` helper pods (`automountServiceAccountToken: false`) | `luks-csi` + `luks-csi-backing` + `luks-csi-staging` (`baseline`). Unprivileged controller; `privileged: true` + `IPC_LOCK` node DS; unprivileged `pause` pod | Defaults to `kube-system`. `privileged: true` node DS, no seccomp, cluster-wide `pods` create/delete ClusterRole, optional AppArmor loader DS |
| Expansion | **Yes:** controller grows backing PVC (+16 MiB); node uses `nodeExpandSecretRef`, checks device size, runs `cryptsetup resize` + `ResizeFs` | **No** | **No** |
| Key rotation | **No** (editing Secret breaks unlock) | **Incomplete** (`AddKey` `/dev/fd/4` deferred; not wired into `node.go`) | Partial (`luksAddKey`/`luksRemoveKey` on next mount for `ver - 1` only; writes old key to `/tmp`) |
| Recovery without driver | Standard LUKS2 (`aes-xts-plain64`, 512-bit, 4 KiB sectors, 16 MiB offset, Argon2id): `cryptsetup open --type=luks2 --key-file=<passphrase>` + `mount` | Standard LUKS2 with raw 32-byte key retrieved from Vault | Standard LUKS2 with raw hex key retrieved from Vault |
| Maintenance & releases | Active (last commit 2026-12-03), single maintainer, **0 releases/tags**, pinned dev image | Last commit 2026-07-16, **0 releases/tags**, placeholder `sha256:REPLACE_AT_RELEASE` | Active (last commit 2026-12-22), **0 releases/tags**, no published image (`pullPolicy: Never`) |

### Other projects found and ruled out

- **`nfcs-secure-k8s/k8s-block-storage-luks-operator-config`**: Kopf CRD
  operator requiring Vault, running `privileged: true` init containers inside
  workload pods (installing `cryptsetup` via `apk`), hardcoding `/dev/vdc`, with
  no unmount handler and no license. Breaks TRE `restricted` PSS and sealed
  chart.
- **`Algonomia/lukscryptwalker-csi`** (`v1.5.3`) and
  **`metal-stack/csi-driver-lvm`** (MIT, `v0.10.0`): Mature LUKS2 CSI drivers,
  but backed by **node-local** storage / local LVM (or FUSE S3), not a portable
  cloud block `StorageClass`. Volumes cannot follow pods when Magnum replaces
  worker VMs.
- **Longhorn, Piraeus (LINSTOR), Rook-Ceph, OpenEBS Mayastor**: Full distributed
  storage systems requiring node-local disk pools, replication, or dedicated
  storage nodes rather than wrapping Cinder PVCs 1:1. External Ceph RBD LUKS
  requires separate authorized RBD access that a Cinder project does not imply.
- **`hetznercloud/csi-driver`, `cloudscale-ch/csi-cloudscale`**: Client-side
  LUKS coupled to their own cloud APIs.
- **Confidential Containers (`caa-csi-block`)**: Requires Confidential Computing
  TEE + Key Broker Service (KBS), not standard Magnum VMs.
- **Database TDE (`pg_tde`)**: Unsuitable alone — Percona documents that
  PostgreSQL temporary spill files (`base/pgsql_tmp`) are not encrypted, nor are
  audit logs, workspaces, hub SQLite DB, or airlock backups, and it would break
  the sealed `charts/tre` contract.

## Threat model (finding 3)

**Covered:** passive reads of encrypted TRE payload sectors on initialized
storage media — compromise of the OpenStack storage backend (Ceph/SAN/Cinder
hosts), retired physical disks, detached Cinder volumes, Cinder snapshots, or
other OpenStack tenants lacking the Kubernetes key.

**Not covered:**

- **Active backend tampering and rollback.** LUKS2 with `aes-xts-plain64`
  provides confidentiality only — no integrity authentication, freshness, or
  rollback protection (NIST SP 800-38E). An active storage backend can silently
  corrupt ciphertext or roll back a volume to an earlier snapshot of the same
  volume. CryptBridge does bind each volume's expected LUKS2 UUID in the
  out-of-band `CryptVolume.spec.uuid` record and checks it in `checkHeader`,
  which blocks blindly substituting a *different* TRE volume encrypted under the
  same passphrase, but does not detect same-volume rollback or sector flipping.
  If active backend tampering must be defended against, `dm-integrity`/AEAD plus
  external freshness verification would be required.
- **Traffic and side-channel metadata:** volume sizes, allocation timing, and
  block I/O access patterns remain visible to the storage backend.
- **Live node/hypervisor and control-plane adversaries:** host root or a
  privileged container on a worker node while a volume is mapped (XTS volume key
  resides in kernel memory and `/dev/mapper/<id>` exposes plaintext), a cloud
  hypervisor reading live worker VM memory, or an adversary who compromises
  control-plane disks, etcd, cluster admin credentials, or recovery backups.
- **Old plaintext media and off-cluster copies:** prior unencrypted Cinder
  volumes/snapshots until provider-confirmed disposal, and plaintext exports
  copied through an open mount (`kubectl exec ... tar`), which must be encrypted
  separately off-cluster.
- **Accepted TRE risks:** screen/pixel exfiltration and intra-TRE signalling
  already documented in `docs/tre-hub.md` and `docs/tre-airlock.md`.

## Key custody and trust boundary (finding 4)

All CryptBridge pods (`cryptbridge-controller`, `cryptbridge-node`, and
`cryptbridge-helper`) run in their own namespace (`cryptbridge-system`), outside
all four TRE namespaces (`tre` enforces `baseline` and warns/audits `restricted`
because the session gateway runs as UID 0 for `NET_BIND_SERVICE`; `tre-data`,
`tre-airlock`, and `tre-run` enforce `restricted`).

The outer `StorageClass` (`tre-luks`) delivers the passphrase via Kubernetes CSI
`nodeStageSecretRef` and `nodeExpandSecretRef` pointing at a fixed
infrastructure namespace (`cryptbridge-system`), never a workload namespace.
Neither `cryptbridge-controller`, `cryptbridge-node`, nor `cryptbridge-helper`
has RBAC to read Secrets, and `cryptbridge-helper` sets
`automountServiceAccountToken: false`.

**Who actually holds the key:**

- **Every eligible worker node** scheduled with a pod using a `tre-luks` PV:
  Kubernetes `NodeAuthorizer` grants kubelet read access to `nodeStageSecretRef`
  and `nodeExpandSecretRef` along the `pod -> PVC -> PV` graph (access can occur
  before mount completes). A compromised node plugin or worker root can retain
  the passphrase and decrypt any volume sharing that Secret long after unmount.
- **Scope trade-off (shared vs per-namespace/per-claim Secret):**
  - One shared Secret (`cryptbridge-system/tre-luks-key`) is simplest, but
    exposes every TRE volume's passphrase to any worker node that mounts even
    one TRE volume (for example a single researcher workspace).
  - Using `csi.storage.k8s.io/node-stage-secret-name: tre-key-${pvc.namespace}`
    (and matching `node-expand-secret-name`) with fixed
    `secret-namespace: cryptbridge-system` isolates `tre-data`, `tre-airlock`,
    and `tre` passphrases across nodes via `NodeAuthorizer` while still working
    for dynamic `claim-<user>` workspaces. Per-claim Secrets
    (`tre-key-${pvc.namespace}-${pvc.name}`) further isolate individual fixed
    PVCs if desired. The owner must choose the granularity before deployment.
- **Control plane and GitOps pipeline:** Kubernetes API server and etcd (etcd
  encryption at rest is mandatory, though it does not isolate API/etcd
  authorities), cluster admins, anyone with Secret or workload write access in
  `cryptbridge-system`, recovery operators, and offline key backups. If the
  Secret is rendered from SOPS via ArgoCD (`helm-secrets`), **ArgoCD
  repo-server, ArgoCD Redis plaintext caches/API, and SOPS decryptors** are
  inside key custody; use an out-of-band external Secret (`useExistingSecrets`)
  if ArgoCD components must be excluded.
- **Required cluster guardrails:** enforce TRE-only use of `StorageClass`
  `tre-luks` on PVC creation and rebinding via admission control
  (`ValidatingAdmissionPolicy` or Kyverno/Gatekeeper restricting to `tre`,
  `tre-data`, `tre-airlock`), restrict PV edits, raw backing PVCs in
  `cryptbridge-system`, and privileged scheduling, and do not grant the ArgoCD
  `workloads` project cluster-wide `PersistentVolume` or `VolumeAttachment`
  write access merely because CryptBridge's runtime controller uses them.

## First use and refusal to reformat (finding 2)

Probing a block device with `blkid` or `cryptsetup isLuks` alone is unsafe:
ambiguous signatures, I/O errors, or damaged LUKS headers return empty/non-zero
and cause naive drivers (including both NFCS drivers) to overwrite live data.

CryptBridge avoids this with a durable per-volume state machine in its
`CryptVolume` CRD (`cryptbridge.csi.local/v1alpha1`):

1. `CreateVolume` generates a random `spec.uuid` (immutable via CRD CEL
   validation) and pins the backing `pvcUID` and `pvUID`.
2. `NodeStageVolume` acquires a per-volume host `flock`. If `GetDiskFormat` sees
   `crypto_LUKS`, it verifies exact UUID (`vol.Spec.UUID`), offset (`16 MiB`),
   and cipher (`aes-xts-plain64`) and never reformats. Any other non-empty
   signature is refused (`FailedPrecondition`).
3. If `GetDiskFormat` returns empty, CryptBridge checks `vol.Status.Init`. If
   `Init` is already `"started"` or `"ready"`, it **fails closed**
   (`LUKS initialization is incomplete; refusing to reformat`). Only when
   `Init == ""` does it atomically record `status.init = "started"` (with
   optimistic concurrency via `Store.Change`) before calling
   `cryptsetup luksFormat --uuid=<spec.uuid>`.
4. An identical `status.fsInit` (`"" -> "started" -> "ready"`) state machine
   guards `mkfs` on the decrypted mapper device.

Operators must never clear `status.init` or `status.fsInit` on a volume that may
contain data, and the backing Cinder class must supply fresh, empty raw block
volumes on first allocation.

## Rotation and offline recovery (finding 5)

**Volume keys vs passphrases:** `cryptsetup luksFormat` generates an
independent random 512-bit AES-XTS **volume key** per volume and wraps it in
LUKS2 keyslot 0 under the Secret's passphrase. Rewrapping a keyslot
(`luksAddKey` + `luksKillSlot`) changes only the passphrase; **the underlying
volume key does not change**. As documented in `cryptsetup-luksheaderbackup(8)`,
an old header backup plus the old passphrase still decrypts ciphertext written
*after* passphrase rewrapping. Therefore:

- **Routine passphrase rotation** (no compromise suspected) only rewraps
  keyslots. **Compromise recovery** (suspected exposure of a key, header, or
  node memory) requires provisioning new volumes with fresh volume keys and
  copying data offline.
- **CryptBridge v0.1 (`c0b3e12c`) does not implement automatic rotation.**
  Editing the Kubernetes Secret does not rewrap keyslots and prevents remounts;
  removing a Secret does not revoke an already-mounted volume. Until upstream
  adds rotation (or if rotation is needed), passphrase rewrapping must be a
  planned offline maintenance procedure that tracks actual slot IDs, verifies
  unlock with the new slot before retiring the old slot, handles crashes mid-run
  (reconciling if the new key already opens), covers long-mounted, inactive
  (`claim-<user>`), and retained volumes, and retains versioned offline
  passphrase backups for pre- and post-rotation snapshots.
- **Offline recovery without CryptBridge:** because CryptBridge uses standard
  LUKS2 with the exact Secret `passphrase` bytes (no custom KDF or proprietary
  metadata), any detached backing Cinder volume or snapshot can be opened on any
  Linux host with `cryptsetup open --type=luks2 --key-file=<passphrase-file>
  <block-device> <name>` and `mount`, without CryptBridge or its `CryptVolume`
  CRD. Offline key backups must be versioned and tested against both pre- and
  post-rotation backups.

## Attachment ownership and node loss (finding 6)

CryptBridge does not create bare `VolumeAttachment` objects without a pod
consumer. On `ControllerPublishVolume`, the controller reserves `status.node`
and increments `status.epoch`, creates a `PodDisruptionBudget` (`minAvailable:
1`) and a dedicated helper Pod (`<vol>-<epoch>`) in `cryptbridge-system` pinned
to that node, and mounts the backing `volumeMode: Block` PVC into that helper
via standard Kubernetes `volumeDevices` (`/dev/base`).

- **Attachment lifecycle:** kubelet and the upstream attach/detach controller
  own the backing `VolumeAttachment` for the helper Pod's lifetime, so
  controller-manager restarts never treat the backing attachment as dangling.
- **Device handoff:** the helper bind-mounts `/dev/base` into
  `/var/lib/cryptbridge/exports/<vol>/<epoch>/device` and writes `ready.json`
  (volume, PVC, helper Pod UID, node, epoch, device major:minor);
  `cryptbridge-node` verifies the live helper Pod UID and export metadata before
  calling `cryptsetup`.
- **Drain and node loss:** `ext4` MMP is not relied on for fencing, and
  CryptBridge intentionally refuses automatic forced transfer on node loss.
  During node drain, evict TRE workload pods first so CryptBridge unstages,
  closes the mapper, and removes the helper and its PDB. On unrecoverable node
  loss, the operator must fence the dead node at the OpenStack/Nova/Cinder layer
  first, verify the old helper and backing `VolumeAttachment` are gone, and only
  then clear `status.stage` and `status.path` on that `CryptVolume`
  (`docs/recovery.md`).
- **Backing StorageClass:** CryptBridge requires `Immediate` binding and
  `allowVolumeExpansion: true` on the backing class; on OpenStack Magnum, create
  or select an `Immediate`-binding Cinder `StorageClass` if the cluster's
  `standard` class uses `WaitForFirstConsumer`.

## Migration of existing volumes (finding 8)

If existing TRE volumes hold only synthetic test data
(`dataClassification: synthetic-and-open-only`), prefer clean recreation on
`tre-luks` rather than copying old PVCs.

If existing volumes must be preserved via offline migration:

1. **Drain the airlock first (if enabled), while both databases are still up**
   so the mandatory `DRAINED` check (`docs/tre-airlock.md`, "Turn off") can
   query both `tre-postgres` and `airlock-postgres`: set `airlock.drain: true`,
   sync, confirm `DRAINED` (`quota: 0 0 0 0`, no `airlock-web` pod, no `tre-run`
   Jobs/pods, no open run roles, no `running` exports). Suspend
   `cronjob/airlock-backup` and verify every `airlock-backup` Job is `Complete`
   or `Failed` with zero active or retryable pods (`docs/tre-airlock.md`,
   "Restore").
2. Pause ArgoCD auto-sync on `tre` (`appAutoSync.tre: false`).
3. **Protect sources and take a rehearsed backup first:** set and verify
   `persistentVolumeReclaimPolicy: Retain` on every existing source PV before
   deleting any PVC; take and verify a recoverable backup of both databases and
   airlock records.
4. Stop all research sessions, scale `deploy/hub`, `statefulset/tre-postgres`,
   and `statefulset/airlock-postgres` to `0`.
5. For each stateful PVC to preserve (`tre-postgres-data`, `tre-postgres-audit`,
   `hub-db-dir`, each researcher `claim-<user>`, `airlock-postgres-data`,
   `airlock-backup`), create a temporary target PVC `<name>-enc` on `tre-luks`,
   copy files offline with a namespace-compliant copy pod (UID 999 for Postgres,
   UID 1000 for workspaces), verify file counts/checksums, and cleanly delete
   the copy pod so the volume unstages. (`tre-postgres-temp` holds only
   ephemeral files and can be recreated directly on `tre-luks`.)
6. **Prebind both sides before releasing any claim** (never leave a PV with an
   empty `claimRef` where another claim could bind it and receive its key):
   - Confirm `persistentVolumeReclaimPolicy: Retain` on the new `tre-luks` PV.
   - Delete the temporary `<name>-enc` PVC deliberately and wait for the new PV
     to enter `Released`.
   - Patch the new PV's `spec.claimRef` to reserve it strictly for the target
     `namespace` and `name` (`<ns>/<name>`, omitting `uid` and
     `resourceVersion`).
   - Delete the old PVC `<name>` (its source PV stays retained), recreate PVC
     `<name>` on `tre-luks` with `spec.volumeName: <new-pv>` and preserved
     `Prune=false,Delete=false` annotations, and verify PV UID, `volumeHandle`,
     and claim UID all match before starting workloads.
7. Update `tre.storageClassName: tre-luks`, re-enable ArgoCD sync, start
   workloads, verify `live_check.py`, verify the restored airlock generation,
   and run a fresh `airlock-backup` before setting `airlock.drain: false`.
8. Retain source PVs and rollback backups until acceptance. After acceptance,
   delete the old unencrypted Cinder volumes and snapshots and **obtain
   provider-side disposal/expiry evidence** (deletion alone does not establish
   secure erasure).

## Live proof on disposable k3s (finding 1)

`charts/tre/tests/verify_volume_encryption.py` runs a real `dm-crypt` / LUKS2
proof of CryptBridge CSI (`c0b3e12c2359f05d762b8b294258a3405a2f235e`, published
digest `sha256:32cb0dbc...`) in a disposable single-container k3s cluster
(`rancher/k3s:v1.37.4-k3s1`, every container image pinned by `@sha256:` digest)
using a loop-backed block CSI backing class (`hostpath.csi.k8s.io`). The script
requires a privileged Docker container and loaded kernel `dm_crypt`, has no
plaintext fallback, uses explicit failure checks (not `assert`), and is not
wired into CI.

**Plainly NOT tested here:** OpenStack Cinder, OpenStack Magnum, multi-node
failover/fencing, and volume expansion (`hostpathplugin` updates expansion size
only in memory without resizing its loop backing file on disk; CryptBridge
rightly refused with `backing capacity is not ready`).

**Verified live with real `dm-crypt` on this host (`dm_crypt` loaded):**

- Dynamic provisioning of `tre-data/tre-proof-data` (`tre-luks`) using a fixed
  infrastructure Secret (`cryptbridge-system/tre-luks-key`, no Secrets in
  `tre-data`), creating a backing `volumeMode: Block` PVC and `CryptVolume`
  record in `cryptbridge-system`.
- Unprivileged `restricted`-PSS pod in `tre-data` (UID 999, `fsGroup: 999`,
  `readOnlyRootFilesystem: true`, `drop: [ALL]`, `RuntimeDefault` seccomp,
  `automountServiceAccountToken: false`) wrote a random marker to
  `/data/marker.txt`; active `/dev/mapper/<cb-id>` verified as LUKS2
  `aes-xts-plain64` 512-bit (`cryptsetup status` and `dmsetup status`) backed by
  helper Pod `<cb-id>-1` (`automountServiceAccountToken: false`).
- Second `restricted`-PSS pods without the claim (both in `tre-data` and in a
  separate namespace) could not read the marker, the mapper device, or any key
  Secret.
- After deleting the writer pod and waiting for full unstage/detach (mapper
  closed, helper Pod and backing `VolumeAttachment` removed), the raw 80 MiB
  backing file on disk started with `LUKS\xba\xbe`, passed `cryptsetup luksDump`
  matching `CryptVolume.spec.uuid`, and contained **zero occurrences** of the
  random marker across all raw bytes.
- Replacing `tre-luks-key` with a wrong passphrase (`FailedMount: cannot
  unlock`) and deleting `tre-luks-key` (`FailedMount: not found`) both failed
  closed with the pod remaining `Pending`. Restoring the original passphrase
  recovered the exact marker.
- Zeroing the first 4 MiB (LUKS2 header) of the detached backing file while
  `CryptVolume.status.init` was `ready` caused CryptBridge to refuse mounting
  (`LUKS initialization is incomplete; refusing to reformat`), leaving the pod
  `Pending` and the backing bytes untouched.
- After tearing down k3s completely, opening an intact copy of the detached
  backing file manually with `losetup`, `cryptsetup open --type=luks2
  --key-file=-`, and `mount -o ro` (no Kubernetes, no CryptBridge) recovered the
  exact marker.
- Teardown verified zero leftover loop devices (`losetup -a`) and zero leftover
  dm-crypt mappings (`dmsetup ls`).

## Required tests on the real Magnum and Cinder cluster

Before deploying CryptBridge CSI for sensitive data (and before lifting the
synthetic-only guard in `charts/tre/templates/_guards.tpl`), run a synthetic
multi-node trial on the real Magnum/Cinder cluster covering:

1. **Kubernetes version & Cinder `Immediate` block class:** confirm CryptBridge
   runs cleanly on the target Magnum Kubernetes version (check `kubeVersion`
   `>=1.36` constraint) over an `Immediate`-binding expandable Cinder
   `StorageClass`, and check whether Cinder backing PVs carry zone
   `nodeAffinity` that pins outer PVs to current node names across Magnum
   autoscaling.
2. **All seven TRE claim types:** provision and trace every TRE mount (including
   inactive `claim-<user>` workspaces and disabled-but-retained airlock volumes)
   to its exact `/dev/mapper/<cb-id>` device and Cinder volume ID; verify
   `df -h` shows three separate filesystems for `tre-postgres`, same-node
   `flock`, PostgreSQL crash/restart recovery, and airlock backup/restore.
3. **Raw Cinder media & snapshot scan:** detach Cinder volumes and take Cinder
   snapshots containing known markers; scan raw bytes on an isolated host to
   confirm LUKS2 headers and zero plaintext markers, then recover offline in a
   clean cluster without CryptBridge.
4. **Online and offline Cinder expansion:** grow an attached and a detached
   `tre-luks` PVC end-to-end (Cinder volume extend -> kernel block device
   rescan -> `cryptsetup resize` via `nodeExpandSecretRef` -> `resize2fs`) and
   verify usable capacity accounts for both the 16 MiB LUKS2 header and ext4
   overhead.
5. **Failure, restart, drain, and fencing drills:** controller-manager restart
   (confirm backing `VolumeAttachment` stays attached), worker drain (evict TRE
   pods before helper pods), forced pod removal, concurrent retry during
   format/resize, and fenced node loss following `docs/recovery.md`.
6. **Negative isolation and admission checks:** confirm non-TRE namespaces are
   denied `tre-luks` by admission policy, cross-namespace rebinding is blocked,
   and wrong/missing Secrets fail closed after teardown.
7. **Existing TRE release gates:** preserve all hub manual tests,
   `docs/tre-airlock.md` pre-real-data requirements (linked live results,
   encrypted inter-node traffic, off-cluster restore, dedicated IdP, core/log
   restrictions, and written custodian sign-off).
