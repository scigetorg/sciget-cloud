# TRE volume encryption in software

Status: agreed after security reviews of #89 and #105, with the
[owner decisions](#owner-decisions) below. `charts/tre-storage` installs the driver.
Its [runbook](#operator-runbook) is at the end. The sealed `charts/tre` and its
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

Follow the [operator runbook](#operator-runbook):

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
- The API server refused to clear `status.init`. With those CRD rules removed, a
  record of another disk (`not the recorded backing volume`) and a record without
  `init` and `fsInit` (`backing device is not empty`) were both refused, and the
  disk was unchanged.
- With `Delete` on the outer PV, deleting the claim deleted nothing: the outer PV
  stayed `Released` with `VolumeFailedDelete`, and backing PV, PVC, record and disk
  were unchanged. The commands of the README's disposal then removed all of them
  (`FileNotFoundError` from `lstat` on the backing path under an accessible
  directory), and also those of a second volume whose claim still existed.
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
OpenStack Magnum** (6 worker nodes) with **OpenStack Cinder CSI**
(`cinder.csi.openstack.org`), where **every existing Cinder `StorageClass` uses
`WaitForFirstConsumer` and allows expansion**.

- Kubernetes v1.37.1 satisfies CryptBridge's `>=1.36.0-0` chart check.
- **Every existing Cinder class fails `controller.go:79-84`**, which requires
  `Immediate` binding. Create a dedicated, non-default, expandable,
  `Immediate`-binding Cinder `StorageClass` over the working `standard` volume
  type (never reuse or prebind existing `standard` volumes). Because `Immediate`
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
| Loss of a helper pod | The helper pod of a trial claim, and the pods that use the claim | The driver's other helper pods |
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

1. **Nodes and capacity:** all 6 workers are `amd64` with `dm_crypt`, mount propagation and
   Cinder block support. Budget the attachments and the helpers' resources (`100m` CPU and
   `64 MiB` each) for three Postgres volumes, the hub, the airlock's database and backup and
   the sessions. More trial volumes than `maxVolumesPerNode` on one node: the next pod
   stays `Pending`.
2. **Drains:** cordon, evict the workload, wait for the helper pod and both detachments, and
   drain. The autoscaler does not remove a node with a helper pod.
3. **Encryption:** trace the mount to its mapper and its Cinder volume. Mount read-only, and
   use `flock` from two pods on one node.
4. **Raw media:** a marker written to the volume is neither on the detached Cinder volume
   nor on a snapshot of it.
5. **Offline recovery** on a Cinder clone, without the cluster: open it with the key from
   the backup, once with its own header and once with a damaged header and a header backup.
6. **Expansion**, online and offline: Cinder extend, GiB rounding, rescan, mapper size, ext4
   space under concurrent writes, over quota, and an interruption at each step.
7. **Faults:** wrong device or UUID, an old and a missing record, a damaged header,
   concurrent first use, failed writes, and a crash of the driver between two steps. Each
   is refused, and none formats an initialized disk.
8. **Loss of the helper pod:** the driver only reports it, with `status.helperLost` and an
   event. The open volume stays, new pods are refused, and the README's steps recover it.
9. **Loss of a node:** fence it, and recover with the README's steps. A restart of the
   control plane, in the agreed window, changes no volume.
10. **Access:** the refusals that the runbook checks. No pod starts in `tre-storage-keys`.
11. **Disposal:** deleting a claim deletes no disk, with `Retain` and with `Delete` on the
    outer PV. The README's steps then remove the disk at Cinder.
12. **Logs and events** of the driver have neither a key nor data of the trial.

A wrong key is not tried on the cluster, because all volumes of a namespace share one
immutable Secret. [The proof in k3s](#live-proof-on-disposable-k3s) shows it.

#### Acceptance after the recreation

Before researchers return:

1. **All claims:** each claim of the TRE has the class `tre-luks`, and `encrypted` of the
   runbook succeeds for each one that is in use. A workspace that does not exist yet is made
   at the first session. The owner has decided about the claims and volumes that were left
   alone.
2. **The TRE database:** three separate file systems, as in step 8 of
   [Enable the hub](tre-hub.md#enable-the-hub). It recovers after its pod was killed.
3. **The hub and a session:** the live tests of [tre-hub.md](tre-hub.md#tests). A file in the
   workspace is there again in the next session.
4. **The airlock:** a backup and a restore, and its
   [live tests](tre-airlock.md#live-tests).
5. **Placement:** the node of the TRE database stays below `maxVolumesPerNode` with all
   sessions.

Before real data, these gates stay closed as well: the separate PR and every gate in
`charts/tre/templates/_guards.tpl`, in [tre-airlock.md](tre-airlock.md#before-real-data) (live
results, encrypted traffic between nodes, a dedicated identity provider, off-cluster copies
of the backups and a restore, written acceptance by the custodian) and in `docs/tre-hub.md`
(core dumps and logs), and the encryption of the off-cluster copies.

## Operator runbook

`charts/tre-storage` installs the driver from `images/cryptbridge-csi/src` and adds what
the TRE needs around it:

| Object | Purpose |
|---|---|
| Namespace `cryptbridge-system` | The driver. Whoever may create a pod here controls all encrypted volumes |
| Namespace `tre-storage-keys` | One Secret for each of `tre`, `tre-data` and `tre-airlock`. A quota admits no pod |
| StorageClass `tre-luks` | The class for `tre.storageClassName`. Keeps the volume when its claim goes |
| StorageClass `tre-luks-backing` | The Cinder disks below. Keeps them as well |
| Admission policy `tre-storage-classes` | Lets only claims in those three namespaces use `tre-luks`, and only the driver use `tre-luks-backing` |

The policy guards against users of a namespace and against mistakes. It does not bind
those who can create PersistentVolumes or change policies. They are cluster
administrators, and can read the keys anyway.

The automatic sync prunes nothing of this Application. A manual sync with `--prune` still
deletes what has no protection of its own, such as the driver's workloads and RBAC, so do
not use it here. **Keep the Application as long as an encrypted volume exists.** Deleting it
removes the driver and its policies, and then nobody can mount or detach a volume. The
namespaces, keys, classes, `tre-storage-classes` and the records stay.

The driver's logs do go to the shared log store. They have methods, result codes and the
names of volumes and claims, and neither keys nor data. The names of workspace claims
contain user names, as the log of the TRE hub does.

The order is: [enable](#enable-the-driver), [trial](#trial), [make the volumes
again](#make-the-volumes-again) with its acceptance, [dispose of the old
disks](#dispose-of-the-old-disks).

### The shell

Use bash, with `kubectl`, `argocd`, `openstack`, `gh` and `jq`. Paste this first, and again
in each new shell:

```bash
# setup
export LC_ALL=C
umask 077
work=$HOME/tre-volumes   # keep it private: its files have user names
mkdir -p "$work"

# The claims of the TRE's namespaces, one per line:
# claim, UID, Bound or unbound, volume, UID of the volume, driver, disk, class
claims() {
  kubectl get pvc -A -o json > pvc.json
  kubectl get pv -o json > pv.json
  jq -rn --slurpfile pvc pvc.json --slurpfile pv pv.json '
    ($pv[0].items | INDEX(.metadata.name)) as $volumes
    | $pvc[0].items[]
    | select(.metadata.namespace | IN("tre", "tre-data", "tre-airlock"))
    | ($volumes[.spec.volumeName // ""] // {}) as $volume
    | [.metadata.namespace + "/" + .metadata.name, .metadata.uid,
       (if .status.phase == "Bound" and $volume.spec.claimRef.uid == .metadata.uid then "Bound" else "unbound" end),
       $volume.metadata.name // "-", $volume.metadata.uid // "-",
       $volume.spec.csi.driver // "-", $volume.spec.csi.volumeHandle // "-",
       .metadata.annotations["volume.beta.kubernetes.io/storage-class"] // .spec.storageClassName // "-"]
    | @tsv' | sort
}

# All claims of the cluster that name one of the two classes.
class_claims() {
  kubectl get pvc -A -o json > pvc.json
  jq -r '.items[]
    | select([.spec.storageClassName, .metadata.annotations["volume.beta.kubernetes.io/storage-class"]]
        | any(. == "tre-luks" or . == "tre-luks-backing"))
    | "claim " + .metadata.namespace + "/" + .metadata.name' pvc.json
}

# Pods with a claim of the TRE, and attachments of its volumes.
in_use() {
  claims > now.tsv
  kubectl get pods -A -o json > pods.json
  kubectl get volumeattachments -o json > attachments.json
  jq -r '.items[]
    | select(.metadata.namespace | IN("tre", "tre-data", "tre-airlock"))
    | select(any(.spec.volumes[]?; .persistentVolumeClaim))
    | "pod " + .metadata.namespace + "/" + .metadata.name' pods.json
  jq -r --rawfile claims now.tsv '
    ($claims | split("\n") | map(split("\t")[3] // empty)) as $volumes
    | .items[].spec | select(.source.persistentVolumeName | IN($volumes[]))
    | "attached " + .source.persistentVolumeName + " to " + .nodeName' attachments.json
}

# until_empty <minutes> <command>: waits until the command succeeds and prints nothing.
until_empty() {
  local end=$((SECONDS + $1 * 60))
  shift
  while true; do
    "$@" > left.txt
    [ -s left.txt ] || return 0
    if [ "$SECONDS" -ge "$end" ]; then echo "STOP, still there:"; cat left.txt; return 1; fi
    sleep 10
  done
}

# idle <application>: it has no automatic sync, and no sync is at work.
idle() {
  kubectl -n argo get application "$1" -o json > app.json
  jq -e '.spec.syncPolicy.automated == null and .operation == null
    and (.status.operationState.phase // "none" | IN("Running", "Terminating") | not)' app.json > idle.txt ||
    { echo "STOP, $1 is not idle"; return 1; }
}

# The claims are those of the inventory and of left-alone.tsv, except the ones deleted since.
unchanged() {
  claims > now.tsv
  awk -F'\t' 'FILENAME == "deleted.txt" { gone[$1]; next } !($2 in gone)' \
    deleted.txt inventory.tsv left-alone.tsv | sort > expected.tsv
  diff expected.tsv now.tsv || { echo "STOP, the claims have changed"; return 1; }
}

# delete_uid <path> <UID>: deletes the object only if it still has this UID.
delete_uid() {
  jq -n --arg uid "$2" '{apiVersion: "v1", kind: "DeleteOptions", preconditions: {uid: $uid}}' > options.json
  kubectl delete --raw "$1" -f options.json > deleted.json
}

# reclaim <volume> <UID> <policy>: sets it only if the volume still has this UID, and checks it.
reclaim() {
  kubectl patch pv "$1" --type=merge \
    -p '{"metadata": {"uid": "'"$2"'"}, "spec": {"persistentVolumeReclaimPolicy": "'"$3"'"}}'
}

# encrypted <namespace>/<claim>: while a pod uses the claim.
encrypted() {
  local volume id node plugin
  volume=$(kubectl -n "${1%%/*}" get pvc "${1#*/}" -o jsonpath='{.spec.volumeName}')
  id=$(kubectl get pv "$volume" -o jsonpath='{.spec.csi.volumeHandle}')
  node=$(kubectl -n cryptbridge-system get cryptvolume "$id" -o jsonpath='{.status.node}')
  [ -n "$node" ] || { echo "STOP, no pod uses $1"; return 1; }
  plugin=$(kubectl -n cryptbridge-system get pod -l app=cryptbridge-node --field-selector "spec.nodeName=$node" -o name)
  kubectl -n cryptbridge-system exec "$plugin" -c driver -- cryptsetup status "$id" > luks.txt
  grep -E 'type: +LUKS2$' luks.txt
  grep -E 'cipher: +aes-xts-plain64$' luks.txt
  grep -E 'keysize: +512 ' luks.txt
  echo "ENCRYPTED $1"
}

kubectl config current-context
```

It prints the context of the cluster that you mean.

**Every block below ends with a line in capitals, such as `STOPPED`. Without that line, do
not go on**, even if there is no message. Find out why, and then run the same block again.
Each block checks again what it relies on. Paste a block as a whole.

### Enable the driver

1. Check the image that the platform revision of this cluster has, with a checkout of this
   repository. A placeholder instead of a digest stops here, and also the sync:

   ```bash
   ( # check the image
     set -euo pipefail
     revision=<platform.revision of the cluster>
     git fetch --tags origin
     git show "$revision:charts/tre-storage/values.yaml" > "$work/values.yaml"
     digest=$(sed -n 's/^    digest: //p' "$work/values.yaml")
     [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
     gh attestation verify "oci://ghcr.io/scigetorg/sciget-cloud/cryptbridge-csi@$digest" \
       --repo scigetorg/sciget-cloud --source-ref refs/heads/main \
       --signer-workflow scigetorg/sciget-cloud/.github/workflows/cryptbridge-csi-image.yml
     echo "IMAGE VERIFIED $digest" )
   ```

2. Check that nothing waits for the names that this creates. A claim from before would get
   its volume, or could never be deleted:

   ```bash
   ( # nothing is there yet
     set -euo pipefail; cd "$work"
     before() {
       class_claims
       kubectl get storageclass tre-luks tre-luks-backing --ignore-not-found -o name
       kubectl get crd cryptvolumes.cryptbridge.csi.local --ignore-not-found -o name
       kubectl -n tre-storage-keys get secrets,pods,roles,rolebindings -o name
     }
     until_empty 0 before
     echo NOTHING THERE )
   ```

3. Generate three keys, each with `openssl rand -hex 32`, and **put a copy where the loss
   of the cluster and of the fleet repository does not reach it**. Without its key a
   volume cannot be read. Encrypt them with SOPS into `secrets/tre-storage.yaml` of the
   cluster:

   ```yaml
   keys:
     tre: <key 1>
     tre-data: <key 2>
     tre-airlock: <key 3>
   ```

4. Choose the limit of encrypted volumes for one node. This counts the attachments that
   each node has now:

   ```bash
   kubectl get volumeattachment -o custom-columns=NODE:.spec.nodeName --no-headers | sort | uniq -c
   ```

   The limit is the number of disks that the VM can attach, minus what the fullest node
   has already, its system disk included, minus some room. With virtio-blk a VM takes
   about 25 disks. Do not take the number from the CSINode, where the Cinder driver
   reports 256. The TRE needs three on the node of its database,
   and one for each of the hub, the airlock's database, its backup and each session.
5. Add the block `treStorage` to `server.yaml`, as in `examples/omop-vre/tre-storage.yaml`.
   Leave `tre.storageClassName` as it is.
6. Sync `argo`, then `apps`, then `tre-storage`. `argo` lets the platform project deploy
   into the two namespaces.
7. Check the installation. No claim may have slipped in, and both refusals must come from
   the policy. This creates nothing:

   ```bash
   ( # check the installation
     set -euo pipefail; cd "$work"
     kubectl -n cryptbridge-system rollout status deployment/cryptbridge-controller --timeout=5m
     kubectl -n cryptbridge-system rollout status daemonset/cryptbridge-node --timeout=5m
     [ "$(kubectl -n tre-storage-keys get quota no-pods -o jsonpath='{.status.hard.pods}')" = 0 ]
     try() { kubectl create --dry-run=server -f - <<EOF
   {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "luks-trial-0", "namespace": "$1"},
    "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "$2", "resources": {"requests": {"storage": "1Gi"}}}}
   EOF
     }
     for wrong in "default tre-luks" "tre-data tre-luks-backing"; do
       if try $wrong > try.txt 2>&1; then echo "STOP, not refused: $wrong"; exit 1; fi
       grep -F tre-storage-classes try.txt
     done
     try tre-data tre-luks
     until_empty 0 class_claims
     echo INSTALLED )
   ```

8. Check that the keys in the cluster are those of the backup. Take them from the backup,
   not from the fleet repository:

   ```bash
   ( # check the keys
     set -euo pipefail
     for name in tre tre-data tre-airlock; do
       read -rsp "Key of $name in the backup: " key < /dev/tty; echo
       stored=$(kubectl -n tre-storage-keys get secret "$name" -o jsonpath='{.data.passphrase}' | base64 -d)
       [ -n "$key" ] && [ "$stored" = "$key" ] || { echo "STOP, $name differs"; exit 1; }
     done
     echo KEYS MATCH )
   ```

### Trial

1. Make a trial volume and a pod that uses it, and check its encryption:

   ```bash
   ( # make a trial volume
     set -euo pipefail; cd "$work"
     kubectl create -f - <<'EOF'
   apiVersion: v1
   kind: PersistentVolumeClaim
   metadata: { name: luks-trial-1, namespace: tre-data }
   spec:
     accessModes: [ReadWriteOnce]
     storageClassName: tre-luks
     resources: { requests: { storage: 1Gi } }
   ---
   apiVersion: v1
   kind: Pod
   metadata: { name: luks-trial-1, namespace: tre-data }
   spec:
     automountServiceAccountToken: false
     securityContext: { runAsNonRoot: true, runAsUser: 999, fsGroup: 999, seccompProfile: { type: RuntimeDefault } }
     containers:
       - name: trial
         image: postgres:16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa
         command: [sleep, "3600"]
         securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
         volumeMounts: [{ name: data, mountPath: /data }]
     volumes: [{ name: data, persistentVolumeClaim: { claimName: luks-trial-1 } }]
   EOF
     kubectl -n tre-data wait --for=condition=Ready --timeout=10m pod/luks-trial-1
     encrypted tre-data/luks-trial-1
     echo TRIAL VOLUME WORKS )
   ```

2. Go through the [trial](#trial-with-throwaway-claims) list of the qualification.
3. Dispose of every trial volume as in
   [the driver's README](../images/cryptbridge-csi/README.md#dispose-of-a-volume).
   Deleting the claim alone leaves the disk, because both classes keep it. This must
   succeed before you go on:

   ```bash
   ( # no trial volume is left
     set -euo pipefail; cd "$work"
     left() { class_claims; kubectl -n cryptbridge-system get cryptvolumes,pvc -o name; }
     until_empty 0 left
     echo NO TRIAL VOLUMES )
   ```

### Make the volumes again

**This destroys all data of the TRE.** Announce it. Research sessions end, and the TRE is
away until the end. If you ever do it again, set `work` to a new directory.

#### 1. Freeze

1. With the airlock on, do both steps of
   [Turn off](tre-airlock.md#turn-off). Do not go on before the first one has printed
   `DRAINED`, and before the pods of the airlock are gone after the second.
2. Set `tre.allowedUsers` to the people who will test, and `appAutoSync.tre: false`. Sync
   `apps`, then `tre`. Nobody else can log in until the acceptance is done, and ArgoCD does
   not start again what you stop. Start no load and no job.

#### 2. Stop

```bash
( # stop the hub, the sessions and the database
  set -euo pipefail; cd "$work"
  idle tre
  kubectl -n tre scale deployment/hub --replicas=0
  hub() { kubectl -n tre get pods -l component=hub -o name; }
  until_empty 5 hub
  kubectl -n tre delete pod -l component=singleuser-server
  kubectl -n tre-data scale statefulset/tre-postgres --replicas=0
  until_empty 15 in_use
  echo STOPPED )
```

If it lists a pod that is none of the TRE's, stop here and ask its owner.

#### 3. Inventory

1. List what is there:

   ```bash
   ( # show all claims
     set -euo pipefail; cd "$work"
     idle tre
     until_empty 0 in_use
     claims > claims.tsv
     column -t claims.tsv
     echo "Released volumes, which stay as they are:"
     jq -r '.items[] | select(.status.phase == "Released")
       | select(.spec.claimRef.namespace | IN("tre", "tre-data", "tre-airlock"))
       | [.spec.claimRef.namespace + "/" + .spec.claimRef.name, .metadata.name, .spec.csi.volumeHandle // "-"]
       | @tsv' pv.json > released.tsv
     cat released.tsv
     echo LISTED )
   ```

2. Write the claims that the owner has approved for destruction into
   `$work/approved.txt`, one `<namespace>/<name>` per line. Take the names from the
   approval, not from the list above.
3. Take the inventory. From now on, only what is in `inventory.tsv` is destroyed:

   ```bash
   ( # take the inventory
     set -euo pipefail; cd "$work"
     idle tre
     until_empty 0 in_use
     touch deleted.txt
     [ ! -s deleted.txt ] || { echo "STOP, the deletion has begun"; exit 1; }
     sort -u approved.txt > approved.sorted
     claims > claims.tsv
     awk -F'\t' 'FILENAME == "approved.sorted" { yes[$1]; next } $1 in yes' approved.sorted claims.tsv > inventory.tsv
     awk -F'\t' 'FILENAME == "approved.sorted" { yes[$1]; next } !($1 in yes)' approved.sorted claims.tsv > left-alone.tsv
     cut -f1 inventory.tsv > found.txt
     diff approved.sorted found.txt || { echo "STOP, an approved claim does not exist"; exit 1; }
     awk -F'\t' '$3 != "Bound" || $6 != "cinder.csi.openstack.org" || length($7) != 36 || $8 == "tre-luks" || seen[$7]++ {
       print "STOP, unexpected: " $0; bad = 1 } END { exit bad || !NR }' inventory.tsv
     awk -F'\t' '$8 == "tre-luks" || $1 ~ /^(tre\/hub-db-dir|tre-data\/tre-postgres-(data|audit|temp)|tre-airlock\/airlock-(postgres-data|backup))$/ {
       print "STOP, the TRE needs this name: " $0; bad = 1 } END { exit bad }' left-alone.tsv
     echo "To be destroyed:"; column -t inventory.tsv
     echo "Left alone:"; column -t left-alone.tsv
     echo INVENTORY TAKEN )
   ```

**What is left alone stays in plain text**: the claims in `left-alone.tsv` and the volumes in
`released.tsv`. An old workspace among them is mounted again, unencrypted, when its
researcher returns. Give both lists to the owner, who decides.

#### 4. Delete the claims

The disks stay for now, so that nothing is lost before the new volumes work.

```bash
( # delete the claims
  set -euo pipefail; cd "$work"
  idle tre
  until_empty 0 in_use
  unchanged
  while IFS=$'\t' read -r claim uid _ volume volume_uid _; do
    reclaim "$volume" "$volume_uid" Retain
    [ "$(kubectl get pv "$volume" -o jsonpath='{.metadata.uid} {.spec.persistentVolumeReclaimPolicy}')" = "$volume_uid Retain" ]
  done < inventory.tsv
  while IFS=$'\t' read -r claim uid _; do
    if grep -Fxq "$uid" deleted.txt; then continue; fi
    delete_uid "/api/v1/namespaces/${claim%%/*}/persistentvolumeclaims/${claim#*/}" "$uid"
    echo "$uid" >> deleted.txt
  done < inventory.tsv
  old_claims() {
    claims > now.tsv
    awk -F'\t' 'FILENAME == "deleted.txt" { old[$1]; next } $2 in old' deleted.txt now.tsv
  }
  until_empty 5 old_claims
  diff left-alone.tsv now.tsv
  echo CLAIMS DELETED )
```

#### 5. Cut over

1. Set `tre.storageClassName: tre-luks` and sync `apps`. Do not sync `tre` yet.
2. Sync `tre`. This makes the volumes of the hub and of the TRE database, and starts both.
   The people it prints must be the testers only:

   ```bash
   ( # cut over
     set -euo pipefail; cd "$work"
     idle tre
     claims > now.tsv
     diff left-alone.tsv now.tsv
     jq '.spec.sources[].helm.values // empty | fromjson' app.json > tre.json
     jq -e '.storageClassName == "tre-luks"' tre.json
     jq -c .allowedUsers tre.json
     argocd app sync tre
     kubectl -n tre-data rollout status statefulset/tre-postgres --timeout=60m
     kubectl -n tre rollout status deployment/hub --timeout=60m
     echo CUT OVER )
   ```

   **The first mount of each volume takes long**, because the driver reads the whole empty
   disk before it formats it: about 2 minutes for 20 GiB and 7 for 80 GiB at 200 MiB/s.
   Meanwhile the pod shows `FailedMount` with `DeadlineExceeded`. Do not restart the node
   plugin, and do not expand a volume before its first mount is done.
3. Check the hub and the database as in steps 8 and 9 of
   [Enable the hub](tre-hub.md#enable-the-hub). Load the data again as in
   [Load data](tre-hub.md#load-data), unless the test fixture is enough.
4. With the airlock, do all steps of [Turn on](tre-airlock.md#turn-on): `enabled: true` and
   `drain: true`, close the load, make a backup, and only then `drain: false`. Its reviewers
   must be testers too for now. The first backup waits for the first mount.
5. Start a session as a tester. JupyterHub gives up after 5 minutes, but the driver goes on
   with the first mount. Then start the session again.

#### 6. Accept

1. Check each volume while the hub, the databases and the session run. Without the
   airlock, leave out its claim:

   ```bash
   ( # check the encryption
     set -euo pipefail; cd "$work"
     for claim in tre/hub-db-dir tre/claim-<tester> tre-airlock/airlock-postgres-data \
         tre-data/tre-postgres-data tre-data/tre-postgres-audit tre-data/tre-postgres-temp; do
       encrypted "$claim"
     done
     echo ALL ENCRYPTED )
   ```

   `airlock-backup` is mounted only during a backup. Start one as in step 5 of
   [Turn on](tre-airlock.md#turn-on), and run `( set -e; cd "$work"; encrypted tre-airlock/airlock-backup )`
   meanwhile.
2. Write down the new volumes. This stops if a claim has another class and is not one of
   those left alone, or if a volume has not been formatted:

   ```bash
   ( # write down the new volumes
     set -euo pipefail; cd "$work"
     claims > now.tsv
     awk -F'\t' 'FILENAME == "left-alone.tsv" { old[$2]; next }
       !($2 in old) && ($3 != "Bound" || $8 != "tre-luks") { print "STOP, unexpected: " $0; bad = 1 }
       END { exit bad }' left-alone.tsv now.tsv
     kubectl -n cryptbridge-system get cryptvolumes -o json > records.json
     jq -nrR --slurpfile records records.json '
       inputs | split("\t") as [$claim, $uid, $bound, $volume, $volume_uid, $driver, $id, $class]
       | select($class == "tre-luks")
       | (first($records[0].items[] | select(.metadata.name == $id)) // error("no record of " + $claim))
       | if .status.init != "ready" or .status.fsInit != "ready" then error("not formatted: " + $claim) else . end
       | [$claim, $uid, $volume, $id, .status.pv, .status.handle, .spec.uuid] | @tsv' now.tsv > new-volumes.tsv
     [ -s new-volumes.tsv ]
     column -t new-volumes.tsv
     echo WRITTEN DOWN )
   ```

   The columns are claim, its UID, volume, record, Cinder volume object, Cinder ID and LUKS
   UUID. Keep the file, encrypted, next to the backup of the keys. Make it again when a
   claim is added.
3. Go through the [acceptance](#acceptance-after-the-recreation) list of the qualification.
4. Set `tre.allowedUsers` and the reviewers back, and remove `appAutoSync.tre`. Sync
   `apps`, then `tre`. The volume of each researcher is made at the first session.

### Dispose of the old disks

They still hold everything in plain text. Do this after the acceptance.
**It cannot be undone.** It touches only the disks in `inventory.tsv`. Paste this first, and
again in each new shell:

```bash
# setup for the old disks
# One line for each disk of the inventory: claim, volume, UID of the volume, disk, state.
# Fails if Cinder does not list the disks of the new volumes, which shows a wrong project.
old_disks() {
  kubectl get pv -o json > pv.json
  openstack volume list -f json > cinder.json
  jq -nrR --slurpfile pv pv.json --slurpfile cinder cinder.json --rawfile new new-volumes.tsv '
    ($pv[0].items | INDEX(.metadata.name)) as $volumes
    | ($cinder[0] | INDEX(.ID)) as $disks
    | ($new | split("\n") | map(select(. != "") | split("\t")[5])) as $known
    | if $known == [] or any($known[]; $disks[.] == null) then error("Cinder does not list the new disks") else . end
    | inputs | split("\t") as [$claim, $uid, $bound, $name, $volume_uid, $driver, $id]
    | $volumes[$name] as $v | $disks[$id] as $d
    | [$claim, $name, $volume_uid, $id,
       if $v == null and $d == null then "gone"
       elif $v.metadata.uid == $volume_uid and $v.status.phase == "Released" and $v.spec.claimRef.uid == $uid
         and $v.spec.csi.driver == $driver and $v.spec.csi.volumeHandle == $id and $d.Status == "available"
       then "disposable"
       else "unexpected: volume \($v.status.phase // "gone"), disk \($d.Status // "gone")" end]
    | @tsv' inventory.tsv
}

# Stops unless each disk can be disposed of, or is gone since an earlier run.
disposable() {
  old_disks > old.tsv
  awk -F'\t' '$5 != "disposable" && $5 != "gone" { print "STOP, " $0; bad = 1 } END { exit bad || !NR }' old.tsv
}

# The snapshots and backups of the old disks.
copies() {
  awk -F'\t' '$5 == "disposable" { print $4 }' old.tsv > disks.txt
  while read -r disk; do
    openstack volume snapshot list --volume "$disk" -f value -c ID < /dev/null > ids.txt
    sed "s/^/snapshot of $disk: /" ids.txt
    openstack volume backup list --volume "$disk" -f value -c ID < /dev/null > ids.txt
    sed "s/^/backup of $disk: /" ids.txt
  done < disks.txt
}
```

1. Look at the disks. This changes nothing. Each line must end with `disposable`:

   ```bash
   ( # look at the old disks
     set -euo pipefail; cd "$work"
     disposable
     column -t old.tsv
     until_empty 0 copies
     echo CAN BE DISPOSED OF )
   ```

   If it lists snapshots or backups, they hold the same plain text. Have the owner approve
   each ID, delete it with `openstack volume snapshot delete <ID>` or
   `openstack volume backup delete <ID>`, and run the block again.
2. Let the Cinder driver delete the disks. The block waits until Cinder, and not only
   Kubernetes, has none of them any more:

   ```bash
   ( # dispose of the old disks
     set -euo pipefail; cd "$work"
     disposable
     until_empty 0 copies
     cp old.tsv dispose.tsv
     while IFS=$'\t' read -r claim volume volume_uid disk state; do
       if [ "$state" = disposable ]; then reclaim "$volume" "$volume_uid" Delete; fi
     done < dispose.tsv
     not_gone() { old_disks > old.tsv; awk -F'\t' '$5 != "gone"' old.tsv; }
     until_empty 30 not_gone
     column -t old.tsv
     echo DISPOSED OF )
   ```

   While a disk is `deleting`, a repeated run stops at once. One in `error_deleting` needs
   the provider.
3. This shows that Cinder has deleted the volumes, not that the media are overwritten. Ask
   the provider how the backend clears deleted volumes, and keep the answer with `old.tsv`.
   Keep `new-volumes.tsv` as said above, and delete the rest of `$work`.

An encrypted volume is disposed of in another way, see
[the driver's README](../images/cryptbridge-csi/README.md#dispose-of-a-volume).

### Replace a key

A key cannot be changed: the Secrets are immutable, and a sync with another key fails. A
volume opens only with the key it was made with. So a new key needs new volumes.

1. Freeze and stop the TRE as above, and dispose of **all** encrypted volumes of that
   namespace as in the driver's README. This destroys their data.
2. Put the new key into the backup and then into `secrets/tre-storage.yaml`, but do not
   sync `tre-storage`. Set `appAutoSync.tre-storage: false` and sync `apps`. Otherwise
   ArgoCD could bring the old key back.
3. Delete the old Secret:

   ```bash
   ( # delete the old key
     set -euo pipefail; cd "$work"
     name=<tre, tre-data or tre-airlock>
     idle tre
     idle tre-storage
     users() {
       claims > now.tsv
       awk -F'\t' -v name="$name" '$8 == "tre-luks" && index($1, name "/") == 1' now.tsv
       jq -r --arg name "$name" '.items[]
         | select([.spec.csi.nodeStageSecretRef, .spec.csi.nodeExpandSecretRef]
             | any(.namespace == "tre-storage-keys" and .name == $name)) | .metadata.name' pv.json
     }
     until_empty 0 users
     uid=$(kubectl -n tre-storage-keys get secret "$name" -o jsonpath='{.metadata.uid}')
     delete_uid "/api/v1/namespaces/tre-storage-keys/secrets/$name" "$uid"
     old_key() { kubectl -n tre-storage-keys get secret "$name" --ignore-not-found -o name; }
     until_empty 1 old_key
     echo OLD KEY DELETED )
   ```

4. Run `argocd app sync tre-storage`, and then the block "check the keys" of
   [Enable the driver](#enable-the-driver). It must print `KEYS MATCH`.
5. Remove `appAutoSync.tre-storage` and `appAutoSync.tre`, and sync `apps`. ArgoCD makes
   the volumes again. Check them as in [Accept](#6-accept).
