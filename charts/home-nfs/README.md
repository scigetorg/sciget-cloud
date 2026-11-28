# home-nfs

Pilot NFS server for JupyterHub home directories. See `docs/home-nfs.md`.

`mounted-files/quota-enforcer-config.py` is copied unchanged from the 2i2c
`jupyterhub-home-nfs` chart v1.2.0. The nfs-server, enforce-xfs-quota,
auto-xfs-resizer and metrics-exporter containers follow that chart's
deployment.
