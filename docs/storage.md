# Storage

## Persistent volumes

This branch runs on a Nectar OpenStack Magnum cluster. Every persistent
volume uses the Cinder `standard` storage class, so volumes live on Cinder
block storage rather than on node-local disks. Magnum replaces nodes on
upgrades and autoscaling, and Cinder volumes reattach to whichever node runs
the pod.

- JupyterHub user home PVCs use `standard`. Their size is set by
  `resources.storage` in `config/config.yaml`.
- The JupyterHub database PVC, Loki, the optional `jupyter-analytics`
  Prometheus, and the optional CVMFS Squid cache also use `standard`.
- The main Prometheus PVC uses the cluster default storage class.
  `monitoring.prometheus.retentionSize` in `config/config.yaml` caps the TSDB
  below the PVC size so time-based retention cannot fill the volume.
- Cinder volumes are `ReadWriteOnce`. A home PVC can attach to only one node at
  a time.
- JupyterHub can automatically expand nearly full user home PVCs by `20Gi`, up
  to the configured default cap of `500Gi`; see
  `docs/jupyterhub-home-autoresize.md`.

## Home NFS pilot

Selected users keep their home as a sparse disk image on one in-cluster NFS
server instead of a fixed Cinder volume. A CSI node driver mounts the image
for the notebook pod. Existing Cinder homes
stay untouched. A nightly job copies every image to a second Cinder volume with
tiered daily/weekly/monthly retention. See `docs/home-nfs.md`.

## JupyterHub Database Backups

When `jupyter.hubDbBackup.enabled` is `true`, `charts/jupyter` provisions a
separate `Prune=false,Delete=false` PVC (`hub-db-backup`) and nightly CronJob
(`hub-db-backup`) that copies `jupyterhub.sqlite` and `user-approval.sqlite3`
from `hub-db-dir` using SQLite's online backup API, verifies each copy with
`PRAGMA integrity_check`, and retains tiered daily/weekly/monthly versions
(default `7` daily, `4` weekly, `3` monthly).

List, verify, or restore Hub DB backups with `scripts/restore_hub_db_backup.sh`.
Because ArgoCD runs with `selfHeal: true`, pause automated sync on `apps` and
`jupyter` before scaling `deploy/hub` to `0`, then re-enable `apps` afterwards:

```bash
scripts/restore_hub_db_backup.sh --list
scripts/restore_hub_db_backup.sh --verify

# Pause ArgoCD auto-sync so selfHeal does not restart deploy/hub mid-restore:
kubectl -n argo patch app apps    --type=merge -p '{"spec":{"syncPolicy":{"automated":null}}}'
kubectl -n argo patch app jupyter --type=merge -p '{"spec":{"syncPolicy":{"automated":null}}}'
kubectl -n jupyter scale deploy/hub --replicas=0
kubectl -n jupyter wait --for=delete pod -l app=jupyterhub,component=hub --timeout=120s

scripts/restore_hub_db_backup.sh [<version>]

# Bring the Hub back and re-enable ArgoCD auto-sync:
kubectl -n jupyter scale deploy/hub --replicas=1
kubectl -n argo patch app apps --type=merge -p '{"spec":{"syncPolicy":{"automated":{"prune":true,"selfHeal":true}}}}'
```

## CVMFS Storage

The CVMFS PVC is created by `charts/mounts` using the `cvmfs` storage class. Dynamic provisioning is provided by the CVMFS CSI driver.

See `docs/cvmfs.md` for CVMFS probe and proxy details.

## OpenNeuro Bucket Mount

The OpenNeuro bucket mount is optional and disabled by default. Enable it in
`config/config.yaml` only on clusters that should install the S3 CSI driver and
mount the public `openneuro.org` bucket into Jupyter single-user pods.

```yaml
openneuro:
  enabled: true
```

What the setting means:

- `enabled`: turns the public OpenNeuro bucket mount on or off for all
  notebook pods.

Keep the operator-facing config surface intentionally small. The chart defaults own the implementation details:

- claim/PV name: `openneuro`
- mount path in notebooks: `/data/openneuro`
- bucket name: `openneuro.org`
- volume handle: `openneuro`
- advertised PVC size: `100Gi`

When enabled, the mounts chart creates a static read-only PV/PVC in the
`jupyter` namespace and JupyterHub attaches it to notebook pods at
`/data/openneuro`.

## Group-Scoped Shared Project Workspaces

Opt-in per-project shared PVCs (`sharedWorkspaces`) mount pre-created operator
PVCs strictly under `/shared/<slug>` based on server-side JupyterHub group
membership (`readOnly: true` by default). See
[`docs/microscopy-vre.md`](microscopy-vre.md) for the configuration schema,
the shared UID 1000 POSIX boundary, and revocation requirements.

## Alerts

Storage alerts are defined in `config/alerts.yaml`:

- `PodFSFull`: PVC usage.
- `JupyterHomePVCResizeMaxed`: a user PVC is still over the resize threshold but has reached the automatic resize cap.
- `JupyterHomePVCResizeFailures`: the Hub failed to check or patch a user PVC for automatic resize.
- `NodeFSLowSpace` and `NodeFSLowInodes`: a node filesystem is low on space or inodes.
