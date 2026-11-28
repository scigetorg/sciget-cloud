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
stay untouched. A nightly job copies every image to a second Cinder volume and
keeps two versions. See `docs/home-nfs.md`.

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

## Alerts

Storage alerts are defined in `config/alerts.yaml`:

- `PodFSFull`: PVC usage.
- `JupyterHomePVCResizeMaxed`: a user PVC is still over the resize threshold but has reached the automatic resize cap.
- `JupyterHomePVCResizeFailures`: the Hub failed to check or patch a user PVC for automatic resize.
- `NodeFSLowSpace` and `NodeFSLowInodes`: a node filesystem is low on space or inodes.
