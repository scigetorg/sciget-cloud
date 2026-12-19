# Install And Bootstrap

This repository contains operator-oriented bootstrap scripts and runbooks. Do
not run remote SSH or destructive cluster setup commands automatically unless
that is the explicit task.

## Cluster Setup

This branch runs on the Nectar OpenStack Magnum cluster `example-cluster` (project
example-project, example-zone). Magnum provisions the nodes, the Kubernetes control
plane, and the worker groups. Notebooks use the autoscaled `app-worker-200g`
group with `r3.xxlarge` workers and 200 GiB `ardc` boot volumes. These boot
volumes hold the container image cache. WEBKNOSSOS uses `app-worker`.

Magnum replaces nodes on upgrades and autoscaling. Set boot volume size and
node labels in Magnum so replacement workers inherit them.

Persistent volumes use the Cinder `standard` storage class; see
`docs/storage.md`.

## Connect To The Cluster

Only the Nectar account that created the cluster can download its kubeconfig:

```bash
openstack coe cluster config microscopy --dir ~/.kube/cluster
export KUBECONFIG=~/.kube/cluster/config
kubectl get nodes -o wide
```

Before making changes, confirm that the returned node names start with
`cluster-`. `install.sh` refuses to continue otherwise.

For common inspection commands, see `docs/runbooks/operator-maintenance.md`.

## Local Tooling

Required local tooling:

- Helm
- SOPS version `3.12.2`
- age
- `helm-secrets` plugin version `4.7.6`

Example plugin install:

```bash
helm plugin install https://github.com/jkroepke/helm-secrets.git --version 4.7.6
```

## OAuth And Webhook Setup

JupyterHub logs users in through AAF (production federation, AAF Central).
Grafana logs operators in through GitHub. Register one client for each:

| Application | Where to register | Homepage URL | Redirect / callback URL |
| --- | --- | --- | --- |
| JupyterHub | AAF Federation Manager, OIDC client | `https://play.example.org/` | `https://play.example.org/hub/oauth_callback` |
| Grafana | GitHub **Organization settings -> Developer settings -> OAuth Apps** | `https://play.example.org/grafana/` | `https://play.example.org/grafana/login/github` |

Copy each non-secret Client ID into the matching entry in
`config/server.yaml` (`OAuth.client_id` for AAF, `GrafanaGH.client_id` for
GitHub). Store the client secrets only in the SOPS file:

```bash
export SOPS_AGE_KEY_FILE=keys.txt
scripts/edit_secret.sh
```

Update `OAuth.client_secret` for JupyterHub and
`GrafanaGH.client_secret` for Grafana. Do not paste either secret into
`config/server.yaml`, shell history, a commit message, or an issue.
`install.sh` checks that `config/secrets.yaml` decrypts before touching the
cluster.

Grafana login is additionally restricted by `GrafanaGH.allowed_organizations`
in `config/org.yaml`; this branch permits members of `neurodesk` and
`scigetorg`. Do not add the NeuroDesk Core Team ID as a second restriction here:
Grafana requires a user to satisfy both the organization and team filters when
both are configured, and `scigetorg` currently has no GitHub teams. JupyterHub
accepts any AAF identity; the optional manual approval step
(`userApproval.enabled`) is currently off.

Create a GitHub webhook for the repository:

- Payload URL: `https://play.example.org/argo/api/webhook`
- Content type: `application/json`
- Secret: use the decrypted webhook secret from `config/secrets.yaml`

Adjust `DOMAIN` in these examples for the target environment.

## Server Configuration

Add `config/server.yaml` for the target environment. Example:

```yaml
repo: { url: https://github.com/NeuroDesk/neurocloud, branch: BRANCH }

global: { domain: DOMAIN }

OAuth: { client_id: JUPYTER_OAUTH_CLIENTID }
GrafanaGH: { client_id: GRAFANA_OAUTH_CLIENTID }

cvmfsServer: "http://cvmfs-jetstream.neurodesk.org/cvmfs/@fqrn@;http://s1fnal-cvmfs.openhtc.io/cvmfs/@fqrn@;http://s1osggoc-cvmfs.openhtc.io/cvmfs/@fqrn@;http://s1bnl-cvmfs.openhtc.io/cvmfs/@fqrn@"
```

Make sure `repo.branch` matches the branch for the environment.

## Secrets Setup

Add the private age key to `keys.txt`, then use the repo helper:

```bash
export SOPS_AGE_KEY_FILE=keys.txt
scripts/edit_secret.sh
```

Do not commit `keys.txt` or plaintext secrets. See `docs/secrets.md` for the full secrets workflow.

## Bootstrap ArgoCD

Install ArgoCD and the app-of-apps chart with the rerunnable bootstrap:

```bash
export KUBECONFIG=~/.kube/cluster/config SOPS_AGE_KEY_FILE=keys.txt
./install.sh
```

By default, public ArgoCD ingress (`argo.ingressEnabled`) and the built-in `admin` account (`argo.adminEnabled`) are disabled. Access ArgoCD via port-forward or SSO/OIDC:

```bash
kubectl -n argo port-forward svc/argo-argocd-server 8080:80
```

## Access Control

By default, JupyterHub fails closed (`Authenticator.allow_all: false`, `allow_existing_users: true`). Configure your OAuth/OIDC provider and optional `userApproval` gate in your private fleet repository before opening the cluster.
