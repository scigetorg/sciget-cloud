# SciGet Cloud

Open-source GitOps Kubernetes platform for deploying multi-user scientific
computing, microscopy (WEBKNOSSOS), CVMFS software distribution, and
JupyterHub desktop environments across Kubernetes infrastructures.

Using a hosted workspace? [Start a session, find a workshop and return to your work](docs/getting-started.md).

## Architecture

SciGet Cloud separates **reusable platform charts** (`scigetorg/sciget-cloud`,
single `main` branch + semantic release tags) from **per-cluster deployment
configuration and SOPS-encrypted secrets** (kept in a separate private fleet
repository such as `scigetorg/sciget-deployments`).

- **No branch-per-environment drift:** Every cluster pins an immutable commit
  or release tag (`platform.revision`) of `sciget-cloud` and supplies its own
  directory (`clusters/<name>/`) via ArgoCD multi-source Applications.
- **Zero plaintext secrets in ArgoCD Application CRs:** `apps` loads only
  non-secret configuration. Secret-bearing charts (`jupyter`, `monitoring`,
  `argo`) read least-privilege per-app SOPS-encrypted files directly via
  `helm-secrets` wrapper mode (`HELM_SECRETS_WRAPPER_ENABLED=true`,
  `HELM_SECRETS_ALLOWED_BACKENDS=sops`), enforced by render-time SOPS guards.
- **Fail-closed defaults:** Chart defaults disable public ArgoCD ingress,
  disable ArgoCD local `admin`, default JupyterHub to `allow_all: false`,
  pin container images by `@sha256:` digest, restrict CVMFS Squid ACLs against
  `CONNECT` and private/metadata IPs, and require explicit CNI/storage settings.

## Repository Layout

- `charts/argo`: ArgoCD + cert-manager + scoped `AppProject` definitions +
  hardened `repo-server` Dockerfile (`helm-secrets` + `sops`).
- `charts/apps`: ArgoCD App-of-Apps definitions.
- `charts/jupyter`: JupyterHub, dual/OIDC/GitHub auth, user approval, home
  storage integration, node readiness, and WEBKNOSSOS OAuth.
- `charts/home-nfs`: In-cluster NFS home pool with sparse ext4 image CSI driver
  and daily reflink backups.
- `charts/mounts`: CVMFS CSI, smarter-device-manager, CVMFS Squid cache + usage
  stats, CVMFS probe, LXCFS DaemonSet, optional OpenNeuro S3 mount.
- `charts/monitoring`: Prometheus, long-retention JupyterHub analytics
  Prometheus, Alertmanager, Grafana, Loki, Alloy, and dashboards.
- `charts/security`: Security Profiles Operator AppArmor/Seccomp profiles,
  CryptoNetPol overlays, and optional `cryptnono` / DNS filtering.
- `charts/webknossos`: Self-hosted WEBKNOSSOS 3D microscopy platform with
  JupyterHub SSO bridge and PostgreSQL backups.
- `images/`: Container image definitions (`argo`, `home-image-csi`, `ai-ready`,
  `lxcfs`).
- `examples/`: Sanitized multi-infrastructure configuration templates
  (`openstack-magnum`, `k3s-generic`).

## Quick Start

See `examples/` and `docs/install.md` for creating your private fleet
configuration repository, generating a per-cluster `age` keypair, and
bootstrapping ArgoCD out-of-band.

## License & Attribution

Licensed under Apache-2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
Derived from Neurodesk NeuroCloud and integrating upstream open-source projects
including 2i2c `jupyterhub-home-nfs`, Zero to JupyterHub, ArgoCD, and
WEBKNOSSOS.
