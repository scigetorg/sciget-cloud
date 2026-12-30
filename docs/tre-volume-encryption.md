# TRE volume encryption in software

Status: agreed after security reviews of #89 and #105, with the
[owner decisions](#owner-decisions) below. `charts/tre-storage` installs the driver.
Its [procedure](#operator-procedure) is at the end. The sealed `charts/tre` and its
contracts, `docs/tre-hub.md` and `docs/tre-airlock.md`, stay unchanged.

## Owner decisions

These override everything else on this page.

1. **We build the driver in this repository.** See [Source and image](#source-and-image).
2. **The cluster `play-australia` is the test cluster.** The whole qualification runs
   there, destructive tests included. There is no second cluster. The consequence:
   **destructive drills run beside the other workloads of that cluster.** So each drill
   names [what it may touch](#what-a-drill-may-touch).
3. **All seven TRE volumes may be destroyed** and made again on the encrypted class.
   Nothing on them is kept, the audit log and the airlock's records included. So the
   [preserving migration](#appendix-preserving-migration-not-used) is not used.

## Decision

The OpenStack provider offers no encrypted Cinder volume type for this project,
so the TRE must encrypt its volumes in software inside the cluster at the block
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

**Recommendation:** **CryptBridge CSI**
(`https://github.com/cryptbridge-csi/cryptbridge-csi`, audited at commit
`c0b3e12c2359f05d762b8b294258a3405a2f235e`) is **not fit for confidential data
as published, and its development image (`dev-774bd11@sha256:32cb0dbc...`, whose
tag does not resolve in the published git history) must not run on the shared
cluster.** Rather than writing a driver from scratch, use CryptBridge CSI as the
base for an **owned, locally built, reviewed derivative with the patches listed
below**, and qualify that build on the test cluster before any sensitive-data use.

Why patch CryptBridge instead of building greenfield:
- It already implements the hardest parts cleanly under `Apache-2.0`: Kubernetes
  Secret delivery without Vault (`nodeStageSecretRef` and
  `nodeExpandSecretRef`), helper-Pod-owned backing attachments, LUKS2 UUID
  binding and header verification, and volume expansion plumbing.
- A greenfield driver inherits the same lifecycle, fencing, reconciliation, and
  on-call obligations. Building a custom driver (or maintaining a Cinder CSI
  fork with node-side encryption) is warranted only if Cinder qualification
  shows helper-Pod scheduling cannot work on Magnum, and only with a named
  storage maintainer.

## Evaluation of existing LUKS2-over-PVC CSI drivers

All three open-source wrappers were audited from source at a named commit.

1. **CryptBridge CSI** (`cryptbridge-csi/cryptbridge-csi` @ `c0b3e12c2359f05d762b8b294258a3405a2f235e`, 2026-12-03) — **Base for a patched, locally built derivative.** Only candidate with an `Apache-2.0` `LICENSE` file, native Kubernetes Secret delivery (no Vault), LUKS2 header guard, helper-Pod backing attachment, and expansion. Requires the patches below before use; 0 releases/tags, single author across 7 commits (repo 29 days old at review).
2. **NFCS Go CSI** (`nfcs-secure-k8s/k8s-luks-csi-go` @ `64a3376e7c344a05c7d741c48d2866dd747f533a`, 2026-07-16) — **Reject.** Hardcoded to HashiCorp Vault (`https://`), no `LICENSE` file (README states Apache 2.0), `IsLUKS()` returns `false, nil` on error (`internal/luks/luks.go:114-119`) and its caller invokes `Format` (`internal/node/node.go:121-136`), hardcodes backing PVC size to `1Gi` (`internal/app/backing.go:39`), defaults staging/backing into different namespaces across an invalid cross-namespace PVC mount, leaves Cinder auto-discovery unimplemented (`internal/device/cinder.go:7-21`), lacks expansion, and leaves rotation unwired (`internal/luks/luks.go:93`).
3. **NFCS Python CSI** (`nfcs-secure-k8s/k8s-block-storage-luks-csi-config` @ `f20b7abcdfa4a5c16dfdba0cc8aebe723decf69c`, 2026-12-22) — **Reject.** No license anywhere, hardcoded to Vault (defaults to `http://`), shares one Vault Kubernetes-auth role across controller and node (effective scope depends on the deployed Vault policy, defaulting in README to `secret/data/tenants/*`), caller formats on any non-zero `is_luks` exit (`luks_csi_driver/node.py:157-163`), grants the node DaemonSet cluster-wide `pods` create/delete, picks backing PVC namespace as `backingNamespace` -> workload metadata -> operator namespace (`controller.py:70-74`, defaulting into workload namespaces with non-`restricted` pause pods when unset), uses lazy unmount / `dmsetup remove --force`, truncates backing PVC names at 63 chars with collision risk (`SECURITY.md` M6), writes old keys to temp files (`luks.py:109-110`), and lacks expansion.

| Criterion | 1. CryptBridge CSI (`c0b3e12c`) | 2. NFCS Go CSI (`64a3376e`) | 3. NFCS Python CSI (`f20b7abc`) |
|---|---|---|---|
| Licence | Apache-2.0 (`LICENSE` present) | README says Apache 2.0; no `LICENSE` file | None |
| Key source | Kubernetes Secret via `nodeStageSecretRef` + `nodeExpandSecretRef` (`passphrase`); no Vault | HashiCorp Vault KV v2 only (`https://`); AppRole Secret in workload ns | HashiCorp Vault KV v2 only (defaults to `http://`); shared K8s SA JWT |
| Format safety | LUKS2 header guarded via CRD `status.init`; **filesystem still vulnerable** via second probe in `FormatAndMount` (`stage.go:149`) | Unsafe: `IsLUKS()` returns `false, nil` on error and caller formats; `MakeFS()` formats on any non-zero `blkid` | Unsafe: caller formats on any non-zero `is_luks` exit; 63-char PVC name collisions |
| Attachment ownership | Helper Pod (`automountServiceAccountToken: false`) + PDB consuming backing block PVC via `volumeDevices` | `pause` Pod, but default namespaces split Pod and PVC; Cinder auto-discovery unimplemented | `pause` Pod in backing PVC's ns (defaults to workload ns unless `backingNamespace` set); cluster-wide pod RBAC |
| Backing class needs | Registered `CSIDriver`, `volumeMode: Block`, **`Immediate` binding**, **`allowVolumeExpansion: true`** | `volumeMode: Block`, `Immediate` binding; `1Gi` hardcoded; no expansion | `volumeMode: Block`, `Immediate` binding; no expansion |
| Kubernetes versions | Chart `>=1.36.0-0` (`k8s.io/* v0.36.3`, Linux amd64) | README 1.27+ (`k8s.io/* v0.31.0`) | README 1.28+ |
| Expansion | Implemented (controller + node via `nodeExpandSecretRef`) | No | No |
| Key rotation | No | Incomplete (`/dev/fd/4` unwired) | Partial (`ver - 1` only; temp file) |
| Offline recovery | Standard LUKS2 (`cryptsetup open --type=luks2 --key-file=<passphrase>` + `mount`) | Standard LUKS2 with raw 32-byte Vault key | Standard LUKS2 with raw hex Vault key |
| Maintenance & releases | 7 commits, 1 author, 0 releases/tags, dev image tag absent from git history | 0 releases/tags, placeholder digest | 0 releases/tags, no published image |

**Ruled out:** `k8s-block-storage-luks-operator-config` (Vault, privileged init
containers in workload pods, hardcoded `/dev/vdc`, no license);
`Algonomia/lukscryptwalker-csi` (`v1.5.3`, local storage / async S3 cache) and
`metal-stack/csi-driver-lvm` (`v0.10.0`, node-local LVM) — neither provides
portable volumes across Magnum worker replacements; Longhorn, Piraeus/LINSTOR,
Rook-Ceph, OpenEBS Mayastor (full distributed storage systems rather than 1:1
Cinder wrappers; external Ceph RBD requires separate authorized RBD access);
`hetznercloud/csi-driver` and `cloudscale-ch/csi-cloudscale` (cloud-specific);
Confidential Containers `caa-csi-block` (requires TEE + KBS); and database-only
`pg_tde` (Percona documents that temporary spill files are unencrypted, nor are
audit logs, workspaces, hub SQLite, or airlock backups).

## Source and image

The source is in this repository, in `images/cryptbridge-csi/src/`: the upstream
tree at the audited commit with patches 1 to 5 and the driver part of patch 6
below. For patch 2 the driver checks the disk instead of using a restore gate or
an epoch. The README states the design of each patch and what it leaves open.
`images/cryptbridge-csi/verify_upstream.py` compares it with that commit on
GitHub and fails on a difference that `images/cryptbridge-csi/DEVIATIONS` does
not list. `.github/workflows/cryptbridge-csi-image.yml` tests the source, builds
the image, and on `main` publishes it with a signed provenance attestation.
[The README beside the source](../images/cryptbridge-csi/README.md) has the
commands. The image must not hold sensitive data before it has passed the
[required tests on Magnum and Cinder](#required-tests-on-magnum-and-cinder).

## What must change in the driver before use

All citations below refer to CryptBridge CSI at commit
`c0b3e12c2359f05d762b8b294258a3405a2f235e`:

1. **Eliminate the second probe and forced `mkfs` on initialized filesystems**
   (`internal/driver/stage.go:136-187`, `go.mod:14` `k8s.io/mount-utils v0.36.3`).
   *What can go wrong:* `startFS` returns `nil` when `GetDiskFormat` sees an
   existing `ext4`/`xfs` signature even with `status.fsInit == "ready"`, and
   `stage.go:149` then calls `d.mount.FormatAndMount`. On a writable mount,
   `FormatAndMount` runs a second `blkid` probe where exit code `2` becomes
   empty with no error and can invoke forced `mkfs`, wiping an initialized
   volume on a transient or disagreeing probe.
   *Smallest fix:* authorize explicit `mkfs` **only** after a committed
   first-use `status.fsInit: "" -> "started"` transition (never from an aborted
   retry, `store.go:109-132`), preserve no-format behavior on read-only
   requests, reject mismatched signatures, and call mount-only
   (`d.mount.Mount`) for every already-initialized filesystem. Add unit tests
   for disagreeing probes and interrupted initialization proving zero subsequent
   `mkfs` calls.
2. **Prevent stale restored `CryptVolume` records from authorizing first-use
   formatting** (`internal/driver/device.go:84-114`, `stage.go:162-186`).
   *What can go wrong:* a control-plane or etcd restore can reinstate a
   `CryptVolume` with valid UIDs and Cinder handle but an earlier empty
   `status.init` or `status.fsInit` while the backing disk has already been
   initialized and written. An unreadable signature or probe failure can then
   win "first use" again and overwrite live data; CRD CEL rules on the restored
   object cannot detect that the record is older than the disk.
   *Smallest fix:* add an explicit restore/quarantine gate (or cluster
   epoch/generation check) that disables automatic `luksFormat`/`mkfs` on
   restored or uncertain `CryptVolume` records; never restore `CryptVolume` CRs
   from a backup directly into automatic-init service. Reconcile against the
   independent encrypted inventory and, as this proposal's recovery addition
   (upstream documents retention and rejects CSI volume clones in
   `validate.go:27-33`, `docs/recovery.md:44-59`), recover via provider-side
   Cinder clones and verified copy onto fresh encrypted volumes.
3. **Restrict node RBAC and protect `CryptVolume` status and backing PVCs from
   arbitrary mutation/deletion** (`charts/cryptbridge-csi/templates/rbac.yaml:79-86`,
   `crds/cryptvolumes.yaml:33-65`, `internal/driver/controller.go:231-271`,
   `pvc.go:37-47, 68, 80-95, 215-267`, `store.go:95-103, 150-157`).
   *What can go wrong:* `cryptbridge-node` can `update`/`patch` **every**
   `CryptVolume` in the driver namespace, and CRD `status` has no CEL
   immutability/monotonicity rules. Any compromised or buggy node can clear
   `status.init`/`fsInit` (or wipe the optional `status` object), alter backing
   IDs, or set `status.deleting = true` on another node's volume; once
   `status.node` is clear, `controller.go:255-270` and `pvc.go:215-267`
   reconcile `status.deleting`, check backing PVC identity, and **request
   backing PVC deletion first** (`deletePVC`, `pvc.go:218, 230-252`).
   `checkReclaim` (`pvc.go:222, 254-267`) runs **only after the backing PVC is
   already gone** to decide whether the controller may finish removing the CR
   (`store.go:150-157`), so it provides no pre-deletion safeguard regardless of
   outer PV `Retain`. In addition, `pvc.go:68` sets an `OwnerReference` on the
   backing PVC (not immediate GC while the CR finalizer holds,
   `store.go:95-103`, but cascading once the finalizer is removed), and
   `checkPVC` (`pvc.go:80-95`) requires that `OwnerReference`, so simply
   dropping it breaks every backing PVC check.
   *Smallest fix:* use root-level CRD CEL transition rules for `status`
   presence and monotonic/immutable `status` identity and init fields (CRD CEL
   cannot inspect `metadata.finalizers` or the authenticated caller); enforce
   caller-specific write restrictions (blocking node edits to `spec`,
   finalizers, deletion state, and other nodes' volumes) and finalizer
   protection through a validating admission policy/webhook with verified
   caller identity and prior-object context (or a restricted controller API),
   authorizing node updates against authenticated node identity and prior
   `status.node` assignment (since the DaemonSet shares one ServiceAccount);
   keep deletion authorization controller-only outside node-writable status;
   replace `checkPVC`'s `OwnerReference` check with a protected immutable
   CR-UID association verified from creation through first bind before removing
   cascading `OwnerReferences`; and enforce `Retain` at both outer and backing
   layers with a separate disposal workflow.
4. **Verify backing Cinder volume identity and fresh dynamic allocation**
   (`internal/driver/pvc.go:28-95, 114-186`, `helper_pod.go:86-105`,
   `helper.go:42-53, 62-86`, `node.go:40-58`).
   *What can go wrong:* `pvc.go` pins PVC/PV UIDs and checks driver/handle
   non-emptiness, but cannot verify that a pre-existing `Available` block PV is
   empty. `helper` mounts by claim name and `node` checks helper Pod UID and
   `major:minor` device numbers, which does not verify the actual Cinder volume
   ID or rule out every stale/reused device number (and `cryptbridge-node`
   cannot read PVs, nor does `ready.json` carry the Cinder handle).
   *Smallest fix:* restrict the backing class to fresh dynamic allocations (no
   prebinding/import), carry the controller-verified Cinder handle into
   protected `CryptVolume` state, revalidate the block device's Cinder serial /
   `/dev/disk/by-id` identity against that handle before any destructive or open
   step (remembering a matching serial confirms identity only, never freshness),
   and fail closed on missing, ambiguous, or stale identity.
5. **Harden active helper Pods against loss and budget attachment limits**
   (`internal/driver/attach.go:134-150, 178-194`, `helper_pod.go:18-76`,
   `values.yaml:34-36`, `node.go:181-183`).
   *What can go wrong:* PDBs (`minAvailable: 1`) cannot stop involuntary
   eviction, OOM kill, node loss, or direct deletion. The helper container
   already sets equal positive CPU and memory requests and limits
   (`helper_pod.go:60-76`, `values.yaml:34-36`), so it already has `Guaranteed`
   QoS, and a container restart alone need not lose the Pod; however, if the
   Pod itself disappears while `status.helperUID != ""` and `status.stage != ""`,
   `attach.go:139-143` refuses replacement while backing block demand vanishes
   beneath a live `dm-crypt` mapper, risking I/O errors and corruption.
   Separately, `NodeGetInfo` reports no attachment limit (`node.go:181-183`).
   *Smallest fix:* keep the existing `Guaranteed` QoS; add a high priority class
   and admission blocking non-controller helper deletes (with an explicit fenced
   operator recovery path) to reduce loss frequency, plus alerting/fencing on
   unexpected helper loss (`docs/recovery.md`); advertise a configured per-node
   attachment limit while still budgeting unrelated direct Cinder consumers on
   the same workers (a static wrapper limit cannot reserve Cinder slots against
   them).
6. **Attested builds, high-entropy credentials, and rotation path**
   (`internal/driver/device.go:26-45, 111-118, 150-165`, `node.go:61-67`,
   `charts/cryptbridge-csi/values.yaml:2-6`).
   *What can go wrong:* the upstream dev image tag (`dev-774bd11`) cannot be
   traced to the published commit history; `node.go:61-67` checks only that
   `passphrase` is non-empty (so weak or unintended credentials can initialize a
   volume on first mount, which the 512-bit volume key does not rescue); editing
   the Secret breaks unlock (no rotation); and Go `string` passphrases are not
   guaranteed erased.
   *Smallest fix:* establish owned, CI-built, attested images from reviewed
   source first (implement patches 1–4 before any format trial); enforce
   generated high-entropy passphrases backed up and verified before admitting
   writers; and adopt volume recreation with fresh credentials as the simpler
   rotation/compromise-recovery path (mutable buffers cannot erase every CSI
   gRPC string, and online rotation is not needed to qualify recreation).

## Threat model

**Covered:** passive reads of encrypted TRE payload sectors on initialized
media (OpenStack storage backend hosts, detached Cinder volumes, Cinder
snapshots, retired physical disks, other OpenStack tenants without the key).

**Not covered:**
- **Active backend tampering and rollback:** LUKS2 `aes-xts-plain64` provides
  confidentiality only — no integrity authentication, freshness, or rollback
  detection (NIST SP 800-38E). `CryptVolume.spec.uuid` (checked in
  `device.go:121-147`) rejects an unmodified different-UUID image under the same
  passphrase, though the UUID itself is unauthenticated; same-volume rollback
  and sector modification are not detected.
- **Metadata and side channels:** volume sizes, allocation timing, and I/O
  patterns remain visible to the storage backend.
- **Live node, hypervisor, and control-plane adversaries:** host root or
  privileged containers while mapped (XTS key in kernel memory, plaintext at
  `/dev/mapper/<id>`), hypervisor memory inspection, control-plane disks/etcd,
  cluster admins, and recovery backups.
- **Plaintext outside the seven PVCs:** session pods' disk-backed `emptyDir`
  volumes (`x11`, `gateway-run`, `gateway-tmp` in
  `charts/tre/files/tre_spawner.py:87-91, 121-127`), writable container layers,
  host logs, swap (must be off or encrypted), old plaintext media/snapshots
  until provider-confirmed disposal, and plaintext exports copied out of open
  mounts (must be encrypted off-cluster).
- **Accepted TRE risks:** pixel-stream exfiltration and intra-TRE signalling
  (`docs/tre-hub.md`, `docs/tre-airlock.md`).

## Key custody and deletion authority

All CryptBridge components run in `cryptbridge-system`, outside all four TRE
namespaces (`tre` enforces `baseline` and warns/audits `restricted`; `tre-data`,
`tre-airlock`, and `tre-run` enforce `restricted`).

**Separate key namespace:** store high-entropy generated, pre-backed-up
passphrases in a **dedicated protected namespace** (for example
`tre-storage-keys`), **not** in `cryptbridge-system` and **not** in workload
namespaces, and deny workload creation in `tre-storage-keys` (include Secret
writers and anyone permitted to create pods in `tre-storage-keys` in key
custody). `cryptbridge-controller` holds `pods` create/update/delete RBAC in
`cryptbridge-system` (`templates/rbac.yaml:55-56`), and pod creation conveys
Secret access in that namespace.

**Who effectively holds keys and deletion power in the upstream source:**
- **Kubelet on every scheduled worker node:** `templates/driver.yaml:20-30` sets
  both `node-stage-secret-*` and `node-expand-secret-*` StorageClass parameters,
  which `external-provisioner` resolves onto each PV's `nodeStageSecretRef` and
  `nodeExpandSecretRef`. Kubernetes marks both kubelet-visible, and
  `NodeAuthorizer` grants access along `pod -> PVC -> PV` by claim
  `namespace/name` even without a UID match (so reserved and released claim
  names must also be protected). A compromised worker root or node plugin can
  retain the passphrase across unmounts.
- **Shared vs scoped Secrets:** one shared Secret exposes every TRE volume to
  any node mounting a single workspace. Scoping via `secretName` per namespace
  or per claim in `tre-storage-keys` reduces exposure only insofar as workloads
  and their worker nodes stay separated. Note `mount.go:45-57` permits multiple
  same-node RWO consumers, so a namespace allowlist alone does not prevent
  another pod in `tre` from mounting a workspace claim.
- **Infrastructure administrators and control plane:** `cryptbridge-controller`,
  `cryptbridge-node` (`hostIPC: true`, `privileged: true`, `/dev`, `/run/udev`,
  bidirectional kubelet/state mounts), `cryptbridge-helper` (`privileged: true`,
  `automountServiceAccountToken: false`), their deployers, Kubernetes API/etcd
  (etcd encryption at rest is mandatory but does not isolate API/etcd
  authorities), recovery operators, and offline backups. If Secrets are rendered
  from SOPS via ArgoCD, **ArgoCD repo-server, Redis plaintext cache/API, and
  SOPS decryptors** are inside key custody; prefer an independently provisioned
  external Secret if ArgoCD must be excluded.
- **Deletion authority:** our build deletes no PV, PVC or record, and its RBAC does
  not allow it. An operator disposes of a volume by hand. Upstream's
  `cryptbridge-controller` has cluster-wide
  `persistentvolumes` delete/update (`templates/rbac.yaml:13-31`), and upstream's
  `cryptbridge-node` can trigger backing deletion on any `CryptVolume` (see
  patch 3 above). Enforce `Retain` at **both** outer and backing StorageClasses
  (upstream `values.yaml:37-45` defaults to `Delete`), protect namespaces, CRDs,
  finalizers, and raw claims from deletion and GitOps pruning, and restrict `tre-luks`
  via admission to TRE namespaces.
- **Whoever deploys through ArgoCD:** the project `workloads` may write PersistentVolumes,
  StorageClasses, ClusterRoles and their bindings, CRDs, CSIDrivers and validating
  admission policies, but no VolumeAttachments. So its deployers count as cluster
  administrators here. The driver itself is in the platform project.

**Rotation, recovery, and inventory:** LUKS2 generates a random 512-bit volume
key per volume wrapped by the Secret passphrase. Rewrapping a keyslot changes
only the passphrase — an old header backup plus old passphrase still unlocks
newer ciphertext (`cryptsetup-luksheaderbackup(8)`). Compromise recovery
therefore requires creating new volumes and copying data offline. Verify and
back up the intended high-entropy passphrase generation before admitting any
writer (`node.go:61-67` accepts any non-empty string). Maintain an encrypted,
independently recoverable off-cluster inventory of claim/PV/CR UIDs, Cinder
handles, LUKS UUIDs, exact key generations, and protected matching LUKS2 header
backups; define retention/destruction for old headers and keys, never restore
older `CryptVolume` CRs from a control-plane backup directly into automatic
initialization (reconcile against the off-cluster inventory and recover via
provider-side Cinder clones + verified copy to fresh encrypted volumes), and
drill recovery on a clone with both a lost header and a lost cluster. Removing a
Secret never revokes an active mount.

## Rollout plan: create anew on synthetic data

The setting `dataClassification: synthetic-and-open-only` is only a stamp and does not
prove that a volume may be discarded. The owner has decided it for each one:

| Claim | What is lost with it | Decision |
|---|---|---|
| `tre-postgres-data` | Loaded CDM and vocabularies, WAL, shared catalogs | Destroy, load again |
| `tre-postgres-audit` | SQL logs with values that researchers typed (`docs/tre-hub.md`, "Read the audit log") | Destroy |
| `tre-postgres-temp` | Nothing. Postgres empties it at each start | Destroy |
| `claim-<user>`, all of them | Files of each researcher, also of those who have no access any more | Destroy |
| `hub-db-dir` | Accounts, sessions and tokens of the TRE hub. The hub makes them again | Destroy |
| `airlock-postgres-data` | Export records, evidence, decisions, deliveries. The contract deletes none of them, so this is an exception by the owner | Destroy |
| `airlock-backup` | Dumps of these records | Destroy |

The decision covers the volumes that exist now. A volume with other data needs a new one.

Follow the [operator procedure](#operator-procedure):

1. Install the driver on the test cluster and pass the
   [trial](#trial-with-throwaway-claims).
2. Make all seven volumes again and pass the
   [acceptance](#acceptance-after-the-recreation). Then dispose of the old disks.

### Appendix: preserving migration (not used)

Not used, because all volumes [may be destroyed](#owner-decisions). It is here for a
later case in which volumes must be kept. Nobody has rehearsed it, so rehearse it on a
copy first:

1. **Freeze and drain while both databases and the controller are up:** block
   new sessions, loads, and manual Jobs; set `airlock.drain: true`, sync `apps`
   and `tre`, and confirm the complete `DRAINED` check
   (`docs/tre-airlock.md:2033-2053`).
2. **Pause GitOps before manual stops:** pause ArgoCD auto-sync on `tre`
   (`appAutoSync.tre: false`) and confirm sync is idle. Then scale
   `deployment/airlock-controller` (which stays running under `drain: true`) and
   `deployment/airlock-web` to `0`, suspend `cronjob/airlock-backup`, and verify
   every `airlock-backup` Job is `Complete` or `Failed` with zero nonterminal
   pods (`docs/tre-airlock.md:2124-2137`).
3. **Protect sources and back up:** verify `Retain` on every source PV,
   inventory inactive `claim-<user>` workspaces and disabled airlock volumes,
   take and rehearse recoverable backups (both Postgres DBs, hub SQLite, audit,
   workspaces), stop all remaining writers (`hub`, sessions, both Postgres
   StatefulSets), and confirm every volume is unmounted and detached.
4. **Offline copy:** copy read-only sources to freshly created,
   collision-checked `tre-luks` targets in compatible Nova/Cinder zones
   preserving ownership, modes, links, and checksums; verify PostgreSQL startup
   consistency and hub SQLite state. Recreate `tre-postgres-temp` only after
   shutdown.
5. **Two-sided reservation and key references:** Kubernetes
   `external-provisioner` resolves `nodeStageSecretRef` and
   `nodeExpandSecretRef` at PV provisioning time. Rebinding a PV created for a
   temporary `<name>-enc` claim leaves `<name>-enc`'s per-PVC Secret reference
   on that PV — retiring that Secret strands the data. Either use stable unique
   per-volume Secret references (or a namespace Secret) or preserve and
   inventory both actual references and generations. Atomically set the new PV's
   `spec.claimRef` (`namespace` + `name` only, no stale UID, with
   preconditions), exclude competing claim creators, recreate `<name>` with
   `spec.volumeName: <new-pv>` and `Prune=false,Delete=false`, verify both
   bindings, annotations, handles, and UIDs, and remount to confirm access
   before cutover.
6. **Staged reopen, rollback, and disposal:** keep ingress and automation gated
   while restoring in stages; verify generation, records, evidence, and complete
   a fresh recorded `airlock-backup` before setting `drain: false` (for a dump
   restore follow `airlock.recover(...)` + fresh backup per
   `docs/tre-airlock.md:2139-2165`; do not invalidate approvals on a
   byte-identical move). Run full airlock live checks only after undraining the
   test path. Define rollback before new writes and reconciliation after them;
   retain source PVs and rollback copies through acceptance, then obtain
   provider-side disposal/expiry evidence for old plaintext Cinder media and
   snapshots.

## Live proof on disposable k3s

`charts/tre/tests/verify_volume_encryption.py` runs a real `dm-crypt` / LUKS2
proof inside a disposable single-container k3s cluster (`rancher/k3s:v1.37.4-k3s1`)
in Docker layered over loop-backed `hostpath.csi.k8s.io` block volumes. It takes a
local build of `images/cryptbridge-csi/src` with `--image` and installs the Helm
chart of the same source tree with its defaults, except for the image, a helper
CPU of `50m`, and a `tre-luks` class. It requires `helm`, a privileged Docker container, loaded kernel `dm_crypt`, and a host where no other proof runs at the same time; it has no plaintext fallback and is not wired into CI. Every
image named in the script (including k3s's `--pause-image` flag) is pinned by
`@sha256:` digest in source, with unused k3s add-ons disabled; images are not
re-checked at runtime.

**Not tested here:** OpenStack Cinder, OpenStack Magnum, multi-node
failover/fencing, the recovery steps for a dead node, and volume expansion (`hostpathplugin` updates metadata and
persists `state.json` without growing the underlying block device; the script
does not execute a resize step).

**Observed live with real `dm-crypt` on this host (`dm_crypt` loaded):**
- Active `dm-crypt` / LUKS2 mapping under the `restricted`-PSS `writer` pod's
  `/data` mount: traced from `/proc/self/mountinfo` device `major:minor` to
  `/dev/mapper/<cb-id>` (`LUKS2`, `aes-xts-plain64`, 512-bit, `dm/uuid`
  matching `CryptVolume.spec.uuid`) to the slave loop device whose `losetup`
  `BACK-MAJ:MIN` and `BACK-INO` matched the host backing file's `lstat()`
  while live.
- After full detach (CR `node`/`stage` cleared, helper pod and both outer and
  backing `VolumeAttachment` absent, exit-0 `dmsetup ls` without `<cb-id>`),
  the same 80 MiB host backing file (`lstat` device/inode unchanged) started
  with `LUKS\xba\xbe`, parsed via `cryptsetup luksDump --dump-json-metadata`
  and `luksUUID` (matching UUID, single segment at offset `16777216`,
  `aes-xts-plain64`, 512-bit keyslot), and contained zero occurrences of the
  random marker across all raw bytes.
- Wrong-passphrase input (`FailedMount: cannot unlock`) and missing Secret
  (`FailedMount` naming `tre-luks-key` + `not found`) were both refused via
  Pod-UID events with the pods sampled `Pending` (no start observed in
  available statuses) and detached between attempts; restoring the right key
  mounted the volume and recovered the exact marker.
- After zeroing the first 4 MiB of the detached backing file while
  `status.init=ready`, CryptBridge emitted Pod-UID `FailedMount` containing
  `LUKS initialization is incomplete; refusing to reformat` (pod sampled
  `Pending`, `status.init=ready`), and SHA-256 of both the full damaged file
  and its payload area (`[16 MiB:]`) was identical before and after (LUKS
  header check only; filesystem probe disagreement is covered by patch #1).
- `kubectl drain` waited for the helper pod of a mounted volume, and finished after
  the workload pod was gone.
- Deleting the active helper pod as an administrator was refused. After a
  confirmed deletion, the record had `status.helperLost` and one event, no helper
  replaced it, and the open volume kept its mapping and accepted a synced write. New
  pods were refused until the mark was cleared. Then a pod read the exact marker.
- The README's release of one volume stopped while a pod used the claim, with only the
  mapper open, with only the path mounted, and with `Conflict` after a detach during its
  checks. It cleared a record that the script had written. No node was restarted.
- Release and disposal stopped at a PV of another CSI driver, and at another PV, that
  had the handle of the volume.
- The API server refused to clear `status.init`. With those CRD rules removed, a
  record of another disk (`not the recorded backing volume`) and a record without
  `init` and `fsInit` (`backing device is not empty`) were both refused, and the
  disk was unchanged. The checks of the README's disposal stopped at the record of
  another disk, and at a missing claim.
- With `Delete` on the outer PV, deleting the claim deleted nothing: the outer PV
  stayed `Released` with `VolumeFailedDelete`, and backing PV, PVC, record and disk
  were unchanged. The README's disposal then ran in its order and in one shell. It
  named the right disk, and removed all of them. The record was still there when the
  backing file was gone (`FileNotFoundError` from `lstat` under an accessible
  directory). A volume whose claim still existed, and one without claim and outer PV,
  gave the same result. With another UID for one of the five objects, the disposal
  stopped before it changed anything.
- After removing the k3s container, manual offline recovery on an
  intact copy with `losetup`, `cryptsetup open`, and `mount -o ro` (no
  Kubernetes, no CryptBridge) read the exact marker.
- Teardown removes only containers created by the run (by container ID or
  verified per-run ownership label) and its temporary directory; the manual
  recovery step closes only the host dm mapping it opened and detaches only
  the host loop it attached (no sweep of other host devices). After teardown,
  the inventory check detects new host `losetup`/`dmsetup` entries against
  baseline (not full equality) and reported zero new entries.

## Required tests on Magnum and Cinder

**Real cluster facts:** the target cluster runs **Kubernetes v1.37.1 by
OpenStack Magnum** (6 nodes, 3 of them workers) with **OpenStack Cinder CSI**
(`cinder.csi.openstack.org`). **Before `charts/tre-storage` was installed, every Cinder
`StorageClass` there used `WaitForFirstConsumer`**, and all allowed expansion.

- Kubernetes v1.37.1 satisfies CryptBridge's `>=1.36.0-0` chart check.
- **Each of those classes fails `controller.go:79-84`**, which requires
  `Immediate` binding. `charts/tre-storage` therefore adds `tre-luks-backing`: a dedicated, non-default, expandable,
  `Immediate`-binding Cinder `StorageClass` over the working `standard` volume
  type, the only Cinder class there that binds at once (never reuse or prebind existing
  `standard` volumes). Because `Immediate`
  places volumes before pod scheduling, constrain a common accessible
  Nova/Cinder zone so the three Postgres volumes (and any copy pairs) co-locate
  in one zone, and test `topology.go`'s node-hostname snapshot behavior across
  worker node replacements (replacing all named workers can strand a
  topology-restricted PV even inside the same zone).

### What a drill may touch

The drills run [beside the cluster's other workloads](#owner-decisions). For every drill:

- Use trial claims only. They have names that begin with `luks-trial-` and are in
  `tre-data`, because the admission policy allows `tre-luks` only in the TRE namespaces.
- Before the drill, write down the PVs, the `CryptVolume` and the Cinder volume IDs of
  the trial claims, the node, and how to undo the drill. A command that names something
  else is not part of the drill.
- Never touch the class, the PVs or the Cinder volumes of another application, and never
  detach or delete a Cinder volume by hand unless its ID is on that list.

| Drill | May touch | Must not touch |
|---|---|---|
| Loss of a helper pod | Nothing on the cluster. Only [the proof in k3s](#live-proof-on-disposable-k3s) does it, because [the driver's README](../images/cryptbridge-csi/README.md#delete-a-helper-pod-by-hand) allows deleting a helper pod only when no pod uses the volume or the node is fenced | Every helper pod |
| Restart of the driver | The node plugin on one node, or the controller | A node where a volume of the TRE is `staging` |
| Drain, forced loss of a node, fencing | One worker, chosen before. Cordon it and move the other workloads away first. Check that it holds no pod with a local or single-attach volume of another application | The other workers, and the control plane |
| Saturation of attachments | The same cordoned worker | A worker that still runs other pods with volumes. They could not attach theirs |
| Disposal, reclaim policy | Trial claims, their PVs, backing claims and records | Those of all others |
| Wrong key, damaged header, old or missing record, wrong device | A trial claim and a Cinder clone of its volume | The Secrets in `tre-storage-keys`. All volumes of a namespace share one |
| Restart of the control plane | **The whole cluster.** Only in an announced maintenance window, agreed with the owner for that date | |

### Qualification

It has two parts, and each check belongs to one of them. The **trial** comes first and
touches nothing of the TRE. The **acceptance** is about the TRE's own claims, which exist on
the encrypted class only after the recreation. **No real data before both have passed.**
The steps for a lost helper pod, a dead node and the disposal are in
[the driver's README](../images/cryptbridge-csi/README.md).

#### Trial with throwaway claims

On the published, attested image, with claims `luks-trial-*` in `tre-data`:

1. **Nodes and capacity:** all 6 nodes are `amd64` with `dm_crypt`, mount propagation and
   Cinder block support. Budget the attachments and the helpers' resources (`100m` CPU and
   `64 MiB` each) for three Postgres volumes, the hub, the airlock's database and backup and
   the sessions. More trial volumes than `maxVolumesPerNode` on one node: the next pod
   stays `Pending`.
2. **Drains:** cordon, evict the workload, wait for the helper pod and both detachments, and
   drain. The autoscaler does not remove a node with a helper pod.
3. **Encryption:** trace the mount to its mapper and its Cinder volume. The volume ID is the
   `volumeHandle` of the PersistentVolume. This shows `LUKS2`, `aes-xts-plain64` and 512 bits,
   in the pod of the node plugin on the node in `status.node` of the `CryptVolume`:

   ```bash
   kubectl -n cryptbridge-system exec <pod of the node plugin> -c driver -- cryptsetup status <volume ID>
   ```

   Mount read-only, and use `flock` from two pods on one node.
4. **Raw media:** a marker written to the volume is neither on the detached Cinder volume
   nor on a snapshot of it.
5. **Offline recovery** on a Cinder clone, without the cluster: open it with the key from
   the backup, once with its own header and once with a damaged header and a header backup.
6. **Expansion**, online and offline: Cinder extend, GiB rounding, rescan, mapper size, ext4
   space under concurrent writes, over quota, and an interruption at each step.
7. **Faults:** in every case the driver uses only the recorded disk, never formats an
   initialized one again, formats a new one at most once, and preserves the data.
   - It refuses [the unsafe states](../images/cryptbridge-csi/README.md#when-a-volume-is-formatted):
     another disk or UUID, a volume without its record, a damaged header, a disk that is not
     all zeros and has no recognizable LUKS signature while `status.init` and
     `status.fsInit` of its record are empty, and a first format that was interrupted. The
     last one needs [disposal](../images/cryptbridge-csi/README.md#if-a-volume-is-refused).
   - An intact disk whose record has lost these two fields mounts with its data, and is not
     formatted.
   - It may go on after a safe retry. When the driver is restarted while it still reads the
     empty disk, the read starts again and the volume mounts. Two pods on one node can share
     the first use of a volume.
8. **Loss of a node:** fence it, and recover with [the README's
   steps](../images/cryptbridge-csi/README.md#when-a-node-is-dead). They are only for a node
   that stays off. If a node was restarted and `status.stage` of a volume stays set,
   [release that one volume](../images/cryptbridge-csi/README.md#release-one-volume-after-a-restart-of-its-node).
   A restart of the control plane, in the agreed window, changes no volume.
9. **Access:** the refusals of step 6 of [Enable the driver](#enable-the-driver). No pod starts in `tre-storage-keys`.
10. **Disposal:** deleting a claim deletes no disk, with `Retain` and with `Delete` on the
    outer PV. The README's steps then remove the disk at Cinder.
11. **Logs and events** of the driver have neither a key nor data of the trial.

Two things are not tried on the cluster, and [the proof in k3s](#live-proof-on-disposable-k3s)
shows them: a wrong key, because all volumes of a namespace share one immutable Secret, and
the loss of a helper pod, see the table above.

#### Acceptance after the recreation

Before researchers return:

1. **All claims:** each claim of the TRE has the class `tre-luks`, and none with an old class
   is left. Each one in use shows its encryption as in step 3 of the trial.
   `airlock-backup` is mounted only during a backup. If that is too short, its `CryptVolume`
   has `status.init` and `status.fsInit` on `ready`. The identities of each new volume are
   written down.
2. **The TRE database:** three separate file systems, as in step 8 of
   [Enable the hub](tre-hub.md#enable-the-hub). It recovers after its pod was killed.
3. **The hub and a session:** the live tests of [tre-hub.md](tre-hub.md#tests). A file in the
   workspace is there again in the next session.
4. **The airlock:** a new backup, and its [live tests](tre-airlock.md#live-tests). A restore,
   the turn-off drill and tests 18 and 19 are done only on a disposable installation of their
   own, as that page says.
5. **Placement:** the node of the TRE database stays below `maxVolumesPerNode` with all
   sessions.

Before real data, these gates stay closed as well: the separate PR and every gate in
`charts/tre/templates/_guards.tpl`, in [tre-airlock.md](tre-airlock.md#before-real-data) (live
results, encrypted traffic between nodes, a dedicated identity provider, off-cluster copies
of the backups and a restore, written acceptance by the custodian) and in `docs/tre-hub.md`
(core dumps and logs), and the encryption of the off-cluster copies.

## Operator procedure

**This is a procedure for an operator who checks each object by hand.** It is not automated
and not tested as a script. It was carried out once, on the test cluster: see
[the record](#record-of-the-first-run). That run left parts out, and clears no gate for
real data. Go on to a step only when what stands under it as
"before" is true, and stop when a check gives anything else than what is written here.

`charts/tre-storage` installs the driver from `images/cryptbridge-csi/src` and adds what
the TRE needs around it:

| Object | Purpose |
|---|---|
| Namespace `cryptbridge-system` | The driver. Whoever may create a pod here controls all encrypted volumes |
| Namespace `tre-storage-keys` | One Secret for each of `tre`, `tre-data` and `tre-airlock`. A quota admits no pod |
| StorageClass `tre-luks` | The class for `tre.storageClassName`. Keeps the volume when its claim goes |
| StorageClass `tre-luks-backing` | The Cinder disks below. Keeps them as well |
| Admission policy `tre-storage-classes` | Lets only claims in those three namespaces use `tre-luks`, and only the driver use `tre-luks-backing` |

The policy guards against users of a namespace and against mistakes. This procedure treats
everybody who can write PersistentVolumes or change the policies as a trusted administrator.

The automatic sync prunes nothing of this Application. A manual sync with `--prune` still
deletes what has no protection of its own, such as the driver's workloads and RBAC, so do
not use it here. **Keep the Application as long as an encrypted volume exists.** Deleting it
removes the driver and its policies, and then nobody can mount or detach a volume. The
namespaces, keys, classes, `tre-storage-classes` and the records stay.

With `security.logging` on, the driver's logs go to the shared log store. They are meant to
have methods, result codes and the names of volumes and claims, and neither keys nor data,
which the trial checks. The names of workspace claims contain user names, as the log of the
TRE hub does.

### Record of the first run

On 2026-12-30, on the test cluster (Magnum, Kubernetes v1.37.1, Cinder CSI, virtio-blk
disks, synthetic data only), with the image
`sha256:5bf8fc98ec412a2db1c7b5bae0e9e48f2468cb061f584db1b62ed3e4c00201c2` and platform
revision `dc431c4`. An operator with cluster-admin access and access to the provider did
it, and nobody else changed the objects meanwhile.

**This run clears no gate for real data.** Neither the trial nor the acceptance has passed
in full. The operator went on to make the volumes again, and disposed of the old disks,
although the procedure asks for a passed trial before the first and a complete acceptance
before the second. The owner had approved the loss of all seven volumes, and all data was
synthetic. Whoever prepares real data does the open checks first, and follows the
procedure as it is written.

**Enable the driver:** steps 1, 2, 4, 5 and 7, and 3 and 6 with these exceptions:

- Step 3: the keys were generated straight into the SOPS file of the fleet repository. **No
  copy outside the fleet repository existed** during the run. The owner still has to make
  it.
- Step 6: so the keys in the cluster were not compared with such a copy.

ArgoCD synced `tre-storage` by itself, with the chart of the driver as a `file://`
dependency. The CSINode of each of the 6 nodes showed the limit of 7 from
`maxVolumesPerNode`.

**Trial**, with one claim of 2 GiB and one of 20 GiB. It is not passed: the table says
for each check what was shown and what was not.

| Check of the trial | Shown | Not shown |
|---|---|---|
| 1, nodes and capacity | all 6 nodes are `amd64`. Volumes were mounted on each of the 3 workers, and formatted on 2 of them | `dm_crypt`, mount propagation and Cinder block support on the 3 control-plane nodes, the budget of attachments and of the helpers' resources, and more volumes than the limit on one node |
| 2, drains | the eviction of a helper pod whose volume was in use was refused by its PodDisruptionBudget. After the workload was gone, the helper pod, the budget and both attachments were gone within 20 seconds | a cordon and a drain of a node, and what the autoscaler does |
| 3, encryption | `LUKS2`, `aes-xts-plain64`, 512 bits. The `serial` of the disk was the first 20 characters of the Cinder ID in the record. A second pod mounted read-only, and `flock` held across the two pods | |
| 4, raw media | a marker written 2001 times was 2001 times in the mapping and not once on the attached Cinder disk, read on the node | the same on a detached volume and on a snapshot |
| 5, offline recovery | | all of it |
| 6, expansion | online, from 2 to 4 GiB: after 20 seconds the record and the mapping had 4 GiB, the file system 3.9 GiB with its data, the backing claim 4112 MiB and the Cinder disk 5 GiB | offline, over quota, concurrent writes, an interruption. Nobody watched the rescan on the node by itself: the size of the mapping is the only sign of it |
| 7, faults | a restart of the node plugin and of the controller under a mounted volume: the data stayed readable and writable. The volume then moved to another node in 18 seconds, with its data and without a new format. 3 GiB written, read again after a remount with the same checksum | all other cases of check 7: every refusal of an unsafe state, an intact disk whose record has lost its two fields, a restart during the read of the empty disk, and two pods that share the first use |
| 8, loss of a node | | all of it |
| 9, access | the three dry runs of step 6 of "Enable the driver" as written. A pod in `tre-storage-keys` was refused | |
| 10, disposal | with `Retain` on the outer PV: deleting the claim left it `Released` and the Cinder disk `available`. The README's steps then removed both trial disks, once with the claim and once in the form for a claim that is gone. Cinder no longer listed them | `Delete` on the outer PV. Only the proof in k3s has it |
| 11, logs and events | neither a key nor the marker in the logs of the driver and in the events of the cluster. The logs of the node plugin that was restarted for check 7 began after that restart | |

The first mount of the 20 GiB trial volume took about 80 seconds from the attachment to a
running pod.

Two things happened that the checks do not name:

- A search over the raw disk, run by the operator inside the `driver` container, used more
  memory than the container may have. The container was restarted once. The mounted
  volume stayed in use and readable. Do not run memory-hungry commands in that container.
- When the 20 GiB volume was formatted, the kernel logged one refused read beyond the end
  of the new mapping (`Buffer I/O error on dev dm-0 ... async page read`), next to the
  moment when the mapping was set to its size. Nothing else pointed to a fault, and the
  checksum test above was on this volume. If it shows again with a fault beside it,
  look into it.

**Make the volumes again:** steps 1 to 6 for the seven approved claims and no other, with
these exceptions and results:

- Step 1 began without a passed trial, see above.
- The airlock printed `DRAINED` before it was turned off. One export in review and the
  workspace of the tester were lost with the old volumes, as approved.
- `tre.allowedUsers` and the reviewers were the two testers before, and were not changed.
  So step 8 changed only `appAutoSync.tre`, and it was done before the acceptance was
  complete: **the hub was open to the two testers from the cut-over on.**
- After the cut-over the sync of `tre` took 4.5 minutes. The test fixture was not sealed by
  itself, because the airlock was off when the database started, so the open load was
  closed by hand.
- The first mount of `airlock-backup`, 80 GiB, was in the first backup: the whole Job took
  4.5 minutes.
- Step 7 of [Turn on](tre-airlock.md#turn-on), the live tests of the airlock, was not done.
- Step 6: the list is in the fleet repository, encrypted, as `secrets/tre-volumes.yaml`. It
  names the key of each volume by its place in the SOPS file. **No backup of a LUKS header
  was made**, and the list is not yet kept beside a copy of the keys outside the fleet
  repository. Both are open.

**Acceptance.** It is not complete:

| Check of the acceptance | Shown | Not shown |
|---|---|---|
| 1, all claims | seven claims on `tre-luks`, none on another class. The six in use showed the encryption as in check 3 of the trial. The record of `airlock-backup` had `ready` twice | |
| 2, the TRE database | three file systems of 49, 25 and 49 GiB. It came back after a planned restart, on another node | recovery after its pod was killed |
| 3, the hub and a session | `live_check.py --slow` ended `INCOMPLETE`: no check failed and 125 passed. In a browser, the login worked and the desktop showed. A file in the workspace was there in the next session, which started in 20 seconds | the other manual tests of [tre-hub.md](tre-hub.md#tests), which the script prints as `SKIP (manual)`, and everything it prints as `NOT SHOWN` |
| 4, the airlock | a new backup on record. An export from a session ran, was checked and came to `in review`. Two others were refused, one by the collector and one by the check. The page showed for a reviewer | the live tests of the airlock, which need a second and a third account |
| 5, placement | with a limit of 7 and one session, the node of the TRE database held 3 encrypted volumes, those of the database. The session was on another node | the same with all sessions |

**Dispose of the old disks:** all seven, one at a time, before the acceptance was
complete. Each PersistentVolume was `Released` with the identities of the inventory, and
no other one had its handle. None had a snapshot or a backup at Cinder. After each one,
Cinder no longer listed its ID and still listed the seven new disks. The provider was not
asked how its backend clears deleted volumes.

### Enable the driver

1. **Check the image.**
   - Before: `platform.revision` of the cluster names a platform revision that has
     `charts/tre-storage`. The digest is `cryptbridge-csi.image.digest` in its `values.yaml`.
   - Verify: this succeeds for that digest.

     ```bash
     gh attestation verify oci://ghcr.io/scigetorg/sciget-cloud/cryptbridge-csi@<digest> \
       --repo scigetorg/sciget-cloud --source-ref refs/heads/main \
       --signer-workflow scigetorg/sciget-cloud/.github/workflows/cryptbridge-csi-image.yml
     ```

2. **Check that nothing is there yet.** No claim in any namespace names `tre-luks` or
   `tre-luks-backing`, neither in `spec.storageClassName` nor in the annotation
   `volume.beta.kubernetes.io/storage-class`. A claim from before would get its volume, and
   one outside the TRE can probably never finish its deletion. No class has one of these names, the CRD
   `cryptvolumes.cryptbridge.csi.local` does not exist, and `tre-storage-keys` does not
   exist or has no Secret, pod, Role and RoleBinding.

   `cryptbridge-system` does not exist either. If it does, check that its workloads, and
   everybody who may create pods or request tokens of service accounts there, are trusted.
3. **Make the keys.** Generate three, each with `openssl rand -hex 32`, and **put a copy
   where the loss of the cluster and of the fleet repository does not reach it**. Without its
   key a volume cannot be read. Encrypt them with SOPS into `secrets/tre-storage.yaml` of
   the cluster:

   ```yaml
   keys:
     tre: <key 1>
     tre-data: <key 2>
     tre-airlock: <key 3>
   ```

4. **Choose the limit of encrypted volumes for one node.** It is the number of disks that the
   VM can attach, minus what the fullest node has already, its system disk included, minus
   some room. With virtio-blk a VM takes about 25 disks. Do not take the number from the
   CSINode, where the Cinder driver reports 256. The TRE needs three on the node of its
   database, and one for each of the hub, the airlock's database, its backup and each session.
5. **Install.** Add the block `treStorage` to `server.yaml`, as in
   `examples/omop-vre/tre-storage.yaml`, and leave `tre.storageClassName` as it is.
   - Before the sync of `apps`, after which `tre-storage` can sync by itself: the decrypted
     `secrets/tre-storage.yaml` has nothing but the three keys under `keys`. In the
     manifests rendered from it, the driver's image in the controller and in the node plugin
     has the digest of step 1, and so has the controller's argument `--image`, which is the
     image of the helper pods.
   - Sync `argo`, then `apps`, then `tre-storage`. `argo` lets the platform project deploy
     into the two namespaces.
6. **Verify the installation.**
   - The controller and the node plugin on each worker are ready, and run the digest of step 1.
   - The quota `no-pods` in `tre-storage-keys` has `status.hard.pods` 0.
   - Step 2 still finds no claim.
   - A server-side dry run of a claim for `tre-luks` in `default`, and of one for
     `tre-luks-backing` in `tre-data`, is refused by the policy `tre-storage-classes`. One for
     `tre-luks` in `tre-data` passes.
   - Each of the three keys in the cluster equals the one in the backup, not only the one in
     the fleet repository.
7. **Do the [trial](#trial-with-throwaway-claims).** Then dispose of each trial volume as in
   [the driver's README](../images/cryptbridge-csi/README.md#dispose-of-a-volume).
   Nobody else may change the trial's objects meanwhile. Deleting the claim alone leaves the
   disk, because both classes keep it. Afterwards
   `cryptbridge-system` has no `CryptVolume` and no claim.

### Make the volumes again

**This destroys all data of the TRE.** Announce it. Research sessions end, and the TRE is
away until the end. The [owner decision](#rollout-plan-create-anew-on-synthetic-data) covers
the TRE's own volumes and nothing else.

1. **Freeze.**
   - Before: the trial has passed, and no trial volume is left.
   - With the airlock on, do both steps of [Turn off](tre-airlock.md#turn-off), and the second
     only after the first has printed `DRAINED`. Start no backup, no load and no job by hand
     from here on.
   - Set `tre.allowedUsers` to the testers and `appAutoSync.tre: false`, and sync `apps`, then
     `tre`. [A removed researcher can log in](tre-hub.md#add-or-remove-a-researcher) until the
     hub has the new list, so the freeze is complete only when the hub has stopped in step 2.
   - Verify: the Application `tre` has no automatic sync, and no sync is running.
2. **Stop the writers.**
   - Scale `deployment/hub` in `tre` to 0, and wait until its pod is gone.
   - Delete the session pods one by one. Identify each before by its labels
     `app=jupyterhub` and `component=singleuser-server`, its annotation
     `hub.jupyter.org/username` and its claim `claim-<user>`. Leave a pod that does not match
     in all of them, and find out what it is.
   - Scale `statefulset/tre-postgres` in `tre-data` to 0.
   - A completed backup Job that somebody started by hand still has a pod that references
     `airlock-backup`, and turning the airlock off does not remove it. Check that every backup
     Job is `Complete` or `Failed`, as in step 1 of [Restore](tre-airlock.md#restore), and
     remove these Jobs.
   - Verify: no pod in `tre`, `tre-data` and `tre-airlock` references a claim, and no
     `VolumeAttachment` names one of their volumes. A listing that failed proves nothing.
3. **Take the inventory**, only now.
   - For each approved claim, by its exact name, write down: namespace, name and UID of the
     claim, name and UID of its PersistentVolume, the CSI driver, and the volume handle, which
     is the Cinder ID.
   - Verify for each: claim and volume are `Bound` and name each other, `claimRef` with
     namespace, name and UID, and the driver is `cinder.csi.openstack.org`.
   - Verify that no other PersistentVolume of the cluster has the same handle.
   - Every claim of the TRE is in the inventory, the workspaces of former researchers
     included. For one that is not approved, get the owner's decision before you go on.
   - `Released` volumes of older claims and claims that are not the TRE's do not belong to it.
     Leave them alone and report them. They stay in plain text until the owner decides.
4. **Delete the claims.**
   - Set `persistentVolumeReclaimPolicy: Retain` on each volume of the inventory, and read it
     back on all of them before you delete the first claim. **The old disks stay until the
     acceptance.**
   - Compare each claim and its UID with the inventory once more, and delete it.
   - Verify: each volume of the inventory is `Released`, with the same UID. **No claim of the
     TRE with an old class is left.** Otherwise a returning researcher would write to a disk
     in plain text.
5. **Cut over.**
   - Set `tre.storageClassName: tre-luks` and sync `apps`.
   - Before you sync `tre`: compare `allowedUsers` in the Application with the list of the
     testers, name by name, and check that the class is there. This sync opens the hub again.
   - Sync `tre`. It makes the volumes of the hub and of the TRE database, and starts both.
   - **The first mount of each volume takes long**, because the driver reads the whole empty
     disk before it formats it. On the test cluster, a 20 GiB volume took about 80 seconds
     from its attachment to a running pod, and the first backup Job, which mounts the
     80 GiB volume for the first time, took 4.5 minutes in all.
     If that is longer than one attempt of the kubelet, the pod shows `FailedMount` with
     `DeadlineExceeded` meanwhile. Do not restart the node
     plugin, and do not expand a volume before its first mount is done.
   - Do step 8 of [Enable the hub](tre-hub.md#enable-the-hub). If the test fixture is off, load
     the synthetic data as in [Load data](tre-hub.md#load-data). Only then do step 9, because
     its check needs rows in `cdm.person`.
   - With the airlock, do all steps of [Turn on](tre-airlock.md#turn-on), with
     `drain: false` only after the new backup. Its reviewers must be testers too for now.
   - Start a session as a tester. JupyterHub gives up after 5 minutes, but the driver goes on
     with the first mount. If that happens, start the session again. On the test cluster the
     first start of a 20 GiB workspace took 90 seconds.
6. **Write down the new volumes.** Recovery needs this, see
   [the driver's README](../images/cryptbridge-csi/README.md#dispose-of-a-volume) and
   [the inventory](#key-custody-and-deletion-authority). For each volume, with no gap:
   - namespace, name and UID of the claim, and name and UID of its PersistentVolume
   - name and UID of the `CryptVolume`, and its `spec.uuid`, which is the LUKS UUID
   - `status.pvcUID`, `status.pv`, `status.pvUID` and `status.handle` of the record: the backing
     claim, the backing volume and the Cinder ID. They match the objects themselves
   - which backup of the key opens it, by its name and never by the key, and where the backup
     of its LUKS header is

   Keep the list, encrypted, next to the backup of the keys. Add each later volume to it, also
   the workspace of each researcher at the first session.
7. **Accept.** Go through the [acceptance](#acceptance-after-the-recreation).
8. **Reopen.**
   - Before: steps 6 and 7 are complete, and there is still no claim of the TRE with an old
     class.
   - Set `tre.allowedUsers` and the reviewers back, and compare both lists before the sync.
     Set `appAutoSync.tre` back to what it was. Sync `apps`, then `tre`.

### Dispose of the old disks

They still hold everything in plain text. **Disposal cannot be undone.** Do it after the
acceptance, one disk at a time, and only for a handle in the inventory:

1. **Before**, for this disk:
   - Its PersistentVolume is `Released`, with the UID, the handle and the full `claimRef` of
     the inventory.
   - **No other PersistentVolume of the cluster refers to the same handle.** Otherwise do not
     dispose of it.
   - Cinder lists the ID in the cluster's project as `available`. If it is not visible, the
     project or the access is wrong.
   - Its snapshots and backups at Cinder hold the same plain text. The owner approves each ID,
     and it is deleted and gone before the disk.
2. **Dispose:** set `persistentVolumeReclaimPolicy: Delete` on this PersistentVolume. The Cinder
   driver then deletes the disk.
3. **Verify at Cinder, not in Kubernetes:** the ID is gone, while the same listing still shows
   the disks of the new volumes. The PersistentVolume can go before the disk. A disk in
   `error_deleting` needs the provider.

This shows that Cinder has deleted the volumes, not that the media are overwritten. Ask the
provider how the backend clears deleted volumes, and keep the answer with the inventory.

An encrypted volume is disposed of in another way, see
[the driver's README](../images/cryptbridge-csi/README.md#dispose-of-a-volume).

### Replace a key

A key cannot be changed: the Secrets are immutable, and a sync with another key fails. A
volume opens only with the key it was made with. So replacing a key means disposing of every
volume of its namespace, and of what depends on them.

**This page covers it only for a disposable TRE, whose whole state the owner has released
for this replacement**, in the other namespaces too. The decision above covers only the
original volumes. **In every other case stop, and write a procedure that preserves the data
first.**

The keys are exactly these Secrets in `tre-storage-keys`, one for each namespace: `tre`,
`tre-data` and `tre-airlock`.

1. Freeze and stop the TRE as in steps 1 and 2 of [Make the volumes
   again](#make-the-volumes-again).
2. Dispose of **all** encrypted volumes of that namespace as in
   [the driver's README](../images/cryptbridge-csi/README.md#dispose-of-a-volume). It needs
   exclusive control of the claims, volumes and records from its first step to its last. Where
   it says to remove the claim from Git, keeping the automatic sync of `tre` off and not syncing
   it stands in for that, because `charts/tre` has its claims as long as it is enabled. Verify:
   no claim of the namespace has the class `tre-luks`, and no PersistentVolume names the
   Secret in `nodeStageSecretRef` or `nodeExpandSecretRef`.
3. Set `appAutoSync.tre-storage: false` and sync `apps`. Verify that the Application
   `tre-storage` has no automatic sync and that no sync is running. Otherwise ArgoCD could
   bring the old key back.
4. Put the new key into the backup, and then into `secrets/tre-storage.yaml`. Verify that the
   revision that ArgoCD will sync has it.
5. Delete this one Secret, after its name and UID have been checked. Sync `tre-storage`.
   Verify that the key in the cluster equals the one in the backup. Set
   `appAutoSync.tre-storage` back.

The TRE is then set up like a new one, with the steps of its contracts.
