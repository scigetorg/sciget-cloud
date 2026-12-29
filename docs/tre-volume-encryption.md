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
2. **NFCS Go CSI** (`nfcs-secure-k8s/k8s-luks-csi-go` @ `64a3376e7c344a05c7d741c48d2866dd747f533a`, 2026-07-16) — **Reject.** Hardcoded to HashiCorp Vault (`https://`), no `LICENSE` file (README states Apache 2.0), `IsLUKS()` swallows all errors and calls `luksFormat --batch-mode` (`internal/luks/luks.go:114-119`, `internal/node/node.go:121-136`), hardcodes backing PVC size to `1Gi` (`internal/app/backing.go:39`), defaults staging/backing into different namespaces across an invalid cross-namespace PVC mount, leaves Cinder discovery unimplemented (`internal/device/cinder.go:7-21`), lacks expansion, and leaves rotation unwired (`internal/luks/luks.go:93`).
3. **NFCS Python CSI** (`nfcs-secure-k8s/k8s-block-storage-luks-csi-config` @ `f20b7abcdfa4a5c16dfdba0cc8aebe723decf69c`, 2026-12-22) — **Reject.** No license anywhere, hardcoded to Vault (defaults to `http://`), gives every node standing Vault access to `secret/data/tenants/*`, formats on any non-zero `isLuks` exit (`luks_csi_driver/node.py:157-163`), grants the node DaemonSet cluster-wide `pods` create/delete, puts backing PVCs and non-`restricted` pause pods in workload namespaces, uses lazy unmount / `dmsetup remove --force`, truncates backing PVC names at 63 chars with collision risk (`SECURITY.md` M6), writes old keys to temp files (`luks.py:113`), and lacks expansion.

| Criterion | 1. CryptBridge CSI (`c0b3e12c`) | 2. NFCS Go CSI (`64a3376e`) | 3. NFCS Python CSI (`f20b7abc`) |
|---|---|---|---|
| Licence | Apache-2.0 (`LICENSE` present) | README says Apache 2.0; no `LICENSE` file | None |
| Key source | Kubernetes Secret via `nodeStageSecretRef` + `nodeExpandSecretRef` (`passphrase`); no Vault | HashiCorp Vault KV v2 only (`https://`); AppRole Secret in workload ns | HashiCorp Vault KV v2 only (defaults to `http://`); shared K8s SA JWT |
| Format safety | LUKS2 header guarded via CRD `status.init`; **filesystem still vulnerable** via second probe in `FormatAndMount` (`stage.go:149`) | Unsafe: `IsLUKS()` swallows errors and formats; `MakeFS()` formats on any non-zero `blkid` | Unsafe: `is_luks()` formats on any non-zero exit; 63-char PVC name collisions |
| Attachment ownership | Helper Pod (`automountServiceAccountToken: false`) + PDB consuming backing block PVC via `volumeDevices` | `pause` Pod, but default namespaces split Pod and PVC; Cinder unimplemented | `pause` Pod in workload ns (breaks `restricted` PSS); cluster-wide pod RBAC |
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

## What must change in the driver before use

All citations below refer to CryptBridge CSI at commit
`c0b3e12c2359f05d762b8b294258a3405a2f235e`:

1. **Eliminate the second probe and forced `mkfs` on initialized filesystems**
   (`internal/driver/stage.go:136-187`, `go.mod:14` `k8s.io/mount-utils v0.36.3`).
   *What can go wrong:* `startFS` returns `nil` when `GetDiskFormat` sees an
   existing `ext4`/`xfs` signature even with `status.fsInit == "ready"`, and
   `stage.go:149` then calls `d.mount.FormatAndMount`. `FormatAndMount` runs a
   second `blkid` probe where exit code `2` becomes empty with no error and
   invokes forced `mkfs`, silently wiping an initialized volume on a transient
   or disagreeing probe.
   *Smallest fix:* authorize explicit `mkfs` **only** in the branch that won the
   first-use `status.fsInit: "" -> "started"` transition; call mount-only
   (`d.mount.Mount`) for every already-initialized filesystem. Add unit tests
   for disagreeing probes and interrupted initialization proving zero subsequent
   `mkfs` calls.
2. **Restrict node RBAC and protect `CryptVolume` status and backing PVCs from
   arbitrary mutation/deletion** (`charts/cryptbridge-csi/templates/rbac.yaml:79-86`,
   `crds/cryptvolumes.yaml:33-65`, `internal/driver/controller.go:231-271`,
   `pvc.go:63-75, 207-266`, `store.go:150-157`).
   *What can go wrong:* `cryptbridge-node` can `update`/`patch` **every**
   `CryptVolume` in the driver namespace, and CRD `status` has no CEL
   immutability/monotonicity rules. Any compromised or buggy node can clear
   `status.init`/`fsInit`, alter backing IDs, or set `status.deleting = true` on
   another node's volume; `controller.go:255-270` reconciles `status.deleting`,
   deletes the backing PVC, and removes finalizers regardless of outer PV
   `Retain`. In addition, `pvc.go:66` sets an `OwnerReference` from the backing
   PVC to the `CryptVolume`, so CR deletion cascades to the backing PVC.
   *Smallest fix:* enforce monotonic/immutable `status` identity and init fields
   via CRD CEL rules, separate deletion intent from node-writable status, scope
   node updates (via admission or a node-scoped API) to staging fields of
   volumes assigned to that node (`status.node == node`), remove cascading
   `OwnerReferences` on backing PVCs, and enforce `Retain` at both outer and
   backing layers with a separate disposal workflow.
3. **Verify backing Cinder volume identity and fresh dynamic allocation**
   (`internal/driver/pvc.go:28-95, 114-186`, `helper_pod.go:86-105`,
   `helper.go:42-53, 62-86`, `node.go:40-58`).
   *What can go wrong:* `pvc.go` pins PVC/PV UIDs and checks driver/handle
   non-emptiness, but cannot verify that a pre-existing `Available` block PV is
   empty. `helper` mounts by claim name and `node` checks helper Pod UID and
   `major:minor` device numbers, which does not verify the actual Cinder volume
   ID or rule out every stale/reused device number.
   *Smallest fix:* restrict the backing class to fresh dynamic allocations (no
   prebinding/import), confirm the block device's Cinder serial /
   `/dev/disk/by-id` identity matches `pv.Spec.CSI.VolumeHandle` before any
   destructive or open step, and fail closed on mismatch.
4. **Harden active helper Pods and advertise attachment limits**
   (`internal/driver/attach.go:134-150, 178-194`, `helper_pod.go:18-57`,
   `node.go:181-183`).
   *What can go wrong:* PDBs (`minAvailable: 1`) cannot stop involuntary
   eviction, OOM kill, node loss, or direct deletion. When an active helper
   disappears while `status.stage != ""`, `attach.go:139-143` refuses
   replacement while backing block demand disappears beneath a live `dm-crypt`
   mapper, causing I/O errors and possible corruption. Separately,
   `NodeGetInfo` reports no attachment limit (`node.go:181-183`), so pods can be
   scheduled onto a worker that has already hit its Cinder/Nova attachment cap.
   *Smallest fix:* protect helpers with `Guaranteed` QoS, a high priority class,
   and admission blocking non-controller helper deletes; advertise a configured
   per-node attachment limit matching Cinder/Nova headroom; and treat any
   unexpected helper loss as a fenced storage incident (`docs/recovery.md`).
5. **Add audited key rotation, key-buffer hygiene, and attested builds**
   (`internal/driver/device.go:26-45, 111-118, 150-165`, `charts/cryptbridge-csi/values.yaml:2-6`).
   *What can go wrong:* editing the Secret breaks unlock (no dual-slot rotation),
   Go `string` passphrases are not explicitly zeroed, and the upstream dev image
   tag (`dev-774bd11`) cannot be traced to the published commit history.
   *Smallest fix:* build from our own reviewed commit in CI and pin by attested
   digest; zero mutable passphrase buffers where practical; and either implement
   slot-tracked rotation (verify new slot before retiring old, reconcile crashes
   mid-rotation, cover inactive and retained volumes) or document volume
   recreation as the required rotation/compromise-recovery path.

## Threat model

**Covered:** passive reads of encrypted TRE payload sectors on initialized
media (OpenStack storage backend hosts, detached Cinder volumes, Cinder
snapshots, retired physical disks, other OpenStack tenants without the key).

**Not covered:**
- **Active backend tampering and rollback:** LUKS2 `aes-xts-plain64` provides
  confidentiality only — no integrity authentication, freshness, or rollback
  detection (NIST SP 800-38E). `CryptVolume.spec.uuid` (checked in
  `device.go:121-147`) rejects substituting a *different* TRE image under the
  same passphrase, though the UUID itself is unauthenticated; same-volume
  rollback and sector modification are not detected.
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

**Separate key namespace:** store passphrases in a **dedicated protected
namespace** (for example `tre-storage-keys`), **not** in `cryptbridge-system`
and **not** in workload namespaces. `cryptbridge-controller` holds `pods`
create/update/delete RBAC in `cryptbridge-system` (`templates/rbac.yaml:53-54`),
and pod creation conveys Secret access in that namespace.

**Who effectively holds keys and deletion power in the upstream source:**
- **Kubelet on every scheduled worker node:** `templates/driver.yaml:20-30` sets
  both `nodeStageSecretRef` and `nodeExpandSecretRef`; Kubernetes marks both
  kubelet-visible, and `NodeAuthorizer` grants access along `pod -> PVC -> PV`
  by claim `namespace/name` even without a UID match (so reserved and released
  claim names must also be protected). A compromised worker root or node plugin
  can retain the passphrase across unmounts.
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
- **Deletion authority:** `cryptbridge-controller` has cluster-wide
  `persistentvolumes` delete/update (`templates/rbac.yaml:13-31`), and upstream
  `cryptbridge-node` can trigger backing deletion on any `CryptVolume` (see
  patch 2 above). Enforce `Retain` at **both** outer and backing StorageClasses
  (upstream `values.yaml:37-45` defaults to `Delete`), protect namespaces, CRDs,
  finalizers, and raw claims from deletion and GitOps pruning, restrict `tre-luks`
  via admission to TRE namespaces, and do not grant the ArgoCD `workloads`
  project cluster-wide PV/VolumeAttachment write access.

**Rotation, recovery, and inventory:** LUKS2 generates a random 512-bit volume
key per volume wrapped by the Secret passphrase. Rewrapping a keyslot changes
only the passphrase — an old header backup plus old passphrase still unlocks
newer ciphertext (`cryptsetup-luksheaderbackup(8)`). Compromise recovery
therefore requires creating new volumes and copying data offline. Maintain an
encrypted, independently recoverable off-cluster inventory of claim/PV/CR UIDs,
Cinder handles, LUKS UUIDs, exact key generations, and protected matching LUKS2
header backups; define retention/destruction for old headers and keys, and drill
recovery on a clone with both a lost header and a lost cluster. Removing a
Secret never revokes an active mount.

## Rollout plan: create anew on synthetic data

Because the current TRE deployment holds only synthetic test data
(`dataClassification: synthetic-and-open-only`), the primary plan is **clean
recreation on a fresh encrypted deployment** after owner acceptance that
existing synthetic records are discarded:

1. Deploy the patched, locally built CryptBridge derivative in a dedicated
   namespace (`cryptbridge-system`) with keys in `tre-storage-keys`, `Retain`
   at both outer and backing layers, and TRE-only admission on `tre-luks`.
2. Verify all Magnum/Cinder qualification tests below on a disposable cluster
   first.
3. Drain and turn off the airlock (`docs/tre-airlock.md`, "Turn off"), pause
   ArgoCD auto-sync on `tre`, stop TRE workloads, remove old synthetic PVCs
   (retaining or disposing of old Cinder volumes per provider policy), switch
   `tre.storageClassName: tre-luks`, and bring up fresh volumes following
   `docs/tre-hub.md` and `docs/tre-airlock.md` ("Turn on": `drain: true`, seal
   data generation, complete a verified `airlock-backup` Job, then
   `drain: false`).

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
in Docker layered over loop-backed `hostpath.csi.k8s.io` block volumes, using
the published CryptBridge image referenced by commit
`c0b3e12c2359f05d762b8b294258a3405a2f235e` (`dev-774bd11@sha256:32cb0dbc...`,
tag absent from published git history) and hand-written manifests matching its
chart. It requires a privileged Docker container and loaded kernel `dm_crypt`,
has no plaintext fallback, and is not wired into CI. Unused k3s add-ons
(`traefik`, `servicelb`, `metrics-server`, `local-storage`, `coredns`,
`helm-controller`) are disabled and `--pause-image` is digest-pinned; the script
inventories every running container in the cluster and asserts `@sha256:` on
all of them.

**Not tested here:** OpenStack Cinder, OpenStack Magnum, multi-node
failover/fencing, and volume expansion (`hostpathplugin` updates metadata and
persists `state.json` without growing the underlying block device; the script
does not execute a resize step).

**Observed live with real `dm-crypt` on this host (`dm_crypt` loaded):**
- k3s cluster started with add-ons disabled and pause image pinned; parsed
  `CSINode` JSON confirmed `hostpath.csi.k8s.io` and `cryptbridge.csi.local`
  registered; all 13 running cluster containers carried `@sha256:` digests.
- Dynamic provisioning of `tre-data/tre-proof-data` (`restricted` PSS) with
  `Retain` at both layers and the encryption Secret in separate namespace
  `tre-storage-keys`; verified outer/backing PV drivers, backing Block PVC/PV
  UIDs matching `CryptVolume`, both secret refs pointing at
  `tre-storage-keys/tre-luks-key`, and absence of that Secret in `tre-data`.
- `restricted`-PSS writer pod wrote a random marker; traced the live chain
  from `writer`'s `/proc/self/mountinfo` device `major:minor` to
  `/dev/mapper/<cb-id>` (`LUKS2`, `aes-xts-plain64`, 512-bit, `dm/uuid`
  matching `CryptVolume.spec.uuid`) to slave loop `major:minor` to helper
  export device (tokenless helper pod + attached backing `VolumeAttachment`) to
  the exact 80 MiB backing file.
- Isolation verified: volumeless bystander pods in `tre-data` and `other-ns`
  lacked `/data/marker.txt` and `/dev/mapper/<cb-id>`; `kubectl auth can-i get
  secret/tre-luks-key -n tre-storage-keys` returned `no` for all 5 tested
  service accounts (both workload defaults, controller, node, helper); a pod in
  `other-ns` could not mount `tre-data/tre-proof-data`.
- Full detach confirmed (backing `VolumeAttachment`, helper pod, and kernel
  `dmsetup info <cb-id>` all gone); exact 80 MiB backing file started with
  `LUKS\xba\xbe`, passed `cryptsetup luksDump` matching UUID/cipher/offset, and
  contained zero occurrences of the marker across all raw bytes.
- Wrong passphrase (`FailedMount: cannot unlock`) and missing Secret
  (`FailedMount` naming `tre-luks-key` `not found`) both verified via parsed
  Pod-UID events with `Pending`, zero started containers, and full detach
  between attempts; restoring the right key recovered the exact marker.
- After zeroing the first 4 MiB of the detached backing file while
  `status.init=ready`, CryptBridge emitted Pod-UID `FailedMount` containing
  `LUKS initialization is incomplete; refusing to reformat` (`Pending`, zero
  starts), and SHA-256 of both the full damaged file and its payload area
  (`[16 MiB:]`) was byte-for-byte identical before and after.
- Outer PVC deletion under `Retain` left outer PV `Released` and backing PVC
  intact; fixture PVs were then deleted cleanly, k3s was torn down, and manual
  offline recovery of an intact copy with `losetup`, `cryptsetup open`, and
  `mount -o ro` (no Kubernetes, no CryptBridge) read the exact marker.
- Host `losetup` and `dmsetup` inventory delta matched baseline with zero leaks
  before forced cleanup.

## Required tests on Magnum and Cinder

**Real cluster facts:** the target cluster runs **Kubernetes v1.37.1 by
OpenStack Magnum** (6 worker nodes) with **OpenStack Cinder CSI**
(`cinder.csi.openstack.org`), where **every existing Cinder `StorageClass` uses
`WaitForFirstConsumer` and allows expansion**.

- Kubernetes v1.37.1 satisfies CryptBridge's `>=1.36.0-0` chart check.
- **Every existing Cinder class fails `controller.go:75`**, which requires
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
   wrong device/UUID, lost CR state, concurrent first use, failed writes, crash
   between durable transitions, helper loss, fenced node loss (`docs/recovery.md`),
   both reclaim policies on disposable media, role and same-namespace RWO access
   denials, TRE-only admission/binding denials, and rotation interruption.
6. **Existing TRE release gates:** keep the separate real-data PR and every gate
   in `charts/tre/templates/_guards.tpl:399-402` and
   `docs/tre-airlock.md:1909-1933` (linked live results, encrypted inter-node
   traffic, dedicated IdP, off-cluster encrypted backups/restore, core/log
   restrictions, and written custodian acceptance).
