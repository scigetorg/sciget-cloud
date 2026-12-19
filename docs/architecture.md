# Architecture

NeuroCloud is deployed as a set of Helm charts under `charts/`, roughly aligned to Kubernetes namespaces.

## Chart Layout

- `charts/argo`: ArgoCD bootstrap, cert-manager, repo credentials, SOPS key secret, and optional CoreDNS override. The `traefik` Argo app installs the ingress controller.
- `charts/apps`: app-of-apps chart that renders ArgoCD `Application` resources for every managed chart.
- `charts/jupyter`: JupyterHub, ingress/certs, user approval hooks, branding, and node sysctl helper.
- `charts/monitoring`: Prometheus, long-retention JupyterHub analytics Prometheus, Alertmanager, Grafana, Loki, and Alloy.
- `charts/security`: AppArmor/Seccomp resources, DNS filter config, and metrics resources.
- `charts/mounts`: CVMFS CSI, smarter-device-manager, CVMFS health probe, optional Squid proxy, and an optional OpenNeuro S3 mount.

## App-Of-Apps Model

ArgoCD deploys the platform using an app-of-apps pattern:

- `charts/argo` installs ArgoCD itself, cert-manager, repository credentials, and the SOPS key secret.
- `charts/apps` creates ArgoCD `Application` resources for Argo, itself, and each child chart.

The `apps` chart is self-referential. After it is installed, ArgoCD manages updates to the generated Application resources.

## Value Layering

Value layering is recursive:

1. Argo loads per-cluster values from the private fleet repo (`$config/<clusterPath>/...`), and secret-bearing child charts decrypt `$config/<clusterPath>/secrets/*.yaml` via `helm-secrets` wrapper mode.
2. The generated Applications pass merged values into child charts.
3. Child charts consume the relevant values and render Kubernetes resources.

Each environment/server is expected to use its own branch. The branch is selected in `config/server.yaml` via `repo.branch`.

## Config Mirror

`charts/apps/config/` mirrors `config/`. This is required because ArgoCD resolves `valueFiles` relative to the chart path when rendering child Applications.

When modifying files in `config/`, keep the matching files under `charts/apps/config/` in sync.

## Key Runtime Toggles

- `config/config.yaml`: global runtime toggles for security, logging, resources, image, CVMFS proxy, optional OpenNeuro mounting, and related behavior.
- `config/server.yaml`: domain, repo branch, OAuth IDs, CVMFS server, Traefik traffic policy, and optional DNS override.
- `config/org.yaml`: organization-level settings such as admins, SMTP sender/login
  email, optional Alertmanager recipient override (`alertEmail`), and Grafana
  org scope.
- `config/alerts.yaml`: alert rule inputs and templates.
- `config/secrets.yaml`: SOPS-encrypted secrets.

## JupyterHub Access Defaults

The main/default JupyterHub chart uses GitHub OAuth with `allow_all: false` and
`allow_existing_users: true`. This lets pre-created Hub users log in after
GitHub authentication without opening the cluster to every GitHub account.
Play-server branches may override this with `allow_all: true` for open access.
