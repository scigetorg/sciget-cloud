# Proposal: TRE volume encryption in software

Status: revised proposal after security reviews of #89 and #105. Changes
nothing under `charts/tre` except the standalone proof script
`charts/tre/tests/verify_volume_encryption.py` (not wired into CI). The sealed
contracts in `docs/tre-hub.md` and `docs/tre-airlock.md` stay unchanged.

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
below**, and qualify that build on a dedicated disposable Magnum/Cinder cluster
before any shared-cluster or sensitive-data use.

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
commands. The image must not be deployed before it has passed the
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
  finalizers, and raw claims from deletion and GitOps pruning, restrict `tre-luks`
  via admission to TRE namespaces, and do not grant the ArgoCD `workloads`
  project cluster-wide PV/VolumeAttachment write access.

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

The `dataClassification: synthetic-and-open-only` setting is only a stamp
(`docs/tre-hub.md:361-362`, `charts/tre/templates/_guards.tpl:364-366, 399-402`)
and **does not prove that every existing volume may be discarded**:
- `tre-postgres-audit` holds researcher-typed SQL statements and values
  (`docs/tre-hub.md:326-332`).
- `claim-<user>` researcher workspaces persist after a user is removed from
  `allowedUsers` until explicitly deleted (`docs/tre-hub.md:660-661`).
- `airlock-postgres-data` and `airlock-backup` hold export records, audit
  evidence, decisions, deliveries, and dumps that the airlock contract requires
  keeping (`docs/tre-airlock.md:1933`: "Keeping records — nothing is deleted";
  `docs/tre-airlock.md:2055-2071`: `Turn off` preserves both volumes with
  `Prune=false,Delete=false` and drops only pending submissions).

Clean recreation is therefore the primary rollout plan **only after** the
disposable Magnum/Cinder qualification succeeds (touching no existing `standard`
disk) **and** the owner freezes writes, inventories all existing claims
(including inactive workspaces and disabled airlock volumes), and records an
**explicit per-volume discard decision for every claim**:

| Claim | What may be in it | Contract retention note & required owner check |
|---|---|---|
| `tre-postgres-data` | Loaded CDM/vocabularies, WAL, shared catalogs | Confirm only replaceable synthetic/fixture data; OK to destroy or must preserve |
| `tre-postgres-audit` | Full SQL logs with researcher-typed values (`docs/tre-hub.md:326-332`) | Audit trail; archive off-cluster or explicitly approve discard |
| `tre-postgres-temp` | Ephemeral spill files and `pg_notify` queue | Recreated empty at Postgres start; confirm safe after shutdown |
| `claim-<user>` (all active & inactive) | Researcher files and code (`docs/tre-hub.md:660-661`) | Persists after access removal; inventory every claim and confirm discard or export |
| `hub-db-dir` | TRE JupyterHub SQLite accounts, sessions, tokens | Confirm state may be recreated from config |
| `airlock-postgres-data` | Export records, evidence, decisions, deliveries (`docs/tre-airlock.md:1933, 2055-2071`) | Contract keeps records ("nothing is deleted"); explicitly approve discard or preserve |
| `airlock-backup` | Hourly `pg_dump` archives of airlock records (`docs/tre-airlock.md:2055-2071`) | Contract keeps backups on `Turn off`; explicitly approve discard or preserve |

If there is any doubt about any volume, **block and use the preserving
migration path below**. Deleting a PVC bound to an existing PV with
`reclaimPolicy: Delete` triggers asynchronous backend reclamation — neither
ArgoCD's `Prune=false,Delete=false` nor the new `tre-luks` class's `Retain`
stops it once started, and because provider deletion can lag or fail, PVC
disappearance does not by itself prove Cinder disposal. Set and verify `Retain`
on every source PV before deleting any claim to keep or decide later, and
obtain provider-side Cinder disposal confirmation separately for destroyed
volumes.

Steps once the disposable qualification passes and every discarded volume is
approved:

1. Deploy the patched, locally built CryptBridge derivative on a **disposable**
   cluster first and pass the qualification checklist below. Only after that,
   deploy it to the target cluster in `cryptbridge-system` with keys in
   `tre-storage-keys`, `Retain` at both outer and backing layers, and TRE-only
   admission on `tre-luks`.
2. Freeze writes, inventory all existing claims/PVs (recording original UIDs,
   Cinder handles, and each PV's actual reclaim policy), and set `Retain` on
   any source PV that must not be deleted immediately.
3. Drain and turn off the airlock (`docs/tre-airlock.md:2033-2071`, noting
   `Turn off` drops pending submissions), pause ArgoCD auto-sync on `tre` and
   confirm sync is idle, stop all TRE workloads cleanly, verify unmount/detach,
   and delete only the approved PVCs.
4. Switch `tre.storageClassName: tre-luks`, re-enable sync, and bring up fresh
   volumes following `docs/tre-hub.md` and `docs/tre-airlock.md` ("Turn on":
   `drain: true`, seal data generation, complete a verified `airlock-backup`
   Job, then `drain: false`).

### Appendix: preserving migration (unrehearsed)

Only if existing volumes must be preserved instead of recreated (unrehearsed;
must be rehearsed end-to-end on a disposable copy first):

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

**Separate destructive drills from the shared cluster:** never run helper loss,
forced node loss, fencing, `Delete` reclaim checks, or control-plane restarts on
the shared cluster alongside existing volumes. Run all destructive drills on a
**dedicated disposable Magnum cluster** with throwaway claims, separate
credentials, and a rollback plan.

Qualification checklist on the patched, attested build before sensitive data:

1. **Node eligibility, capacity, and drains:** verify all 6 workers (`amd64`,
   `dm_crypt`, bidirectional mount propagation, Cinder block support). Budget
   Cinder/Nova attachment limits, CSINode limits, and helper resources (`100m`
   CPU / `64 MiB` each: 3 Postgres + hub + airlock DB + active backup +
   workspaces + migration headroom); test attachment saturation. Because helpers
   set `safe-to-evict: false` and tolerate `not-ready`/`unreachable`
   indefinitely (`helper_pod.go:18-57`), test cordon -> evict TRE workloads ->
   wait for helper/PDB/both detachments -> drain and autoscaler scale-in.
2. **All seven TRE claim types & live trace:** trace every mount (including
   inactive workspaces and disabled-but-retained airlock claims) to its mapper
   and Cinder volume ID; verify three separate `df -h` filesystems on
   `tre-postgres`, same-node `flock`, read-only mounts, PostgreSQL crash
   recovery, airlock backup/restore, and zero credential leakage in events/logs.
3. **Raw media, snapshots, and offline recovery:** scan detached Cinder volumes
   and Cinder snapshots for test markers; test whole-cluster loss recovery and
   damaged-header recovery on a clone using protected header backups across key
   generations.
4. **Cinder online and offline expansion:** verify provider online Cinder extend
   support, GiB rounding, node device rescan, mapper cap (`device.go:210-231`),
   ext4 free space under concurrent writes, detached growth on remount,
   over-quota rejection, stale geometry, missing `nodeExpandSecretRef`, and
   interruption at each boundary.
5. **Fault injection & isolation (disposable cluster for destructive items):**
   disagreeing `blkid` probes (zero `mkfs` after init), stale helper/epoch,
   wrong device/UUID, stale (restored) and missing CR state, concurrent first
   use, failed writes, crash between durable transitions, helper loss, fenced
   node loss (`docs/recovery.md`), both reclaim policies on disposable media,
   role and same-namespace RWO access denials, TRE-only admission/binding
   denials, and rotation interruption.
6. **Existing TRE release gates:** keep the separate real-data PR and every gate
   in `charts/tre/templates/_guards.tpl:399-402`,
   `docs/tre-airlock.md:1909-1933` (linked live results, encrypted inter-node
   traffic, dedicated IdP, off-cluster backup copy and restore, written
   custodian acceptance), and `docs/tre-hub.md:458-468` (core/log controls),
   plus encryption of off-cluster backup copies.
