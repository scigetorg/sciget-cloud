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
both are configured, and `scigetorg` currently has no GitHub teams. Review
JupyterHub admission independently for each provider before enabling login.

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

With AAF login enabled, the [approval service](jupyterhub-user-approval.md)
exempts AAF identities from manual approval. Setting `OAuth.allow_all: true`
admits all authenticated AAF identities subject to blocks. For restricted
access, review existing Hub accounts and use explicit user or group rules with
`allow_all: false`. Check that the provider actually returns the required
claims. Review `allow_existing_users` when revoking access. Test admission,
denial and revocation for each provider and any downstream sessions in staging.

### Public OAuth configuration

Before upgrading, render the app-of-apps with the fleet's non-secret values
and compare the provider keys against this list. Unsupported keys fail the
render so an access rule cannot disappear silently. A legacy `client_secret`
key is omitted from both the Application and the rollout checksum. Store
credentials only in the child chart's encrypted values or an external Secret.
The chart derives each callback URL from the public domain.

| Section | Accepted public settings |
| --- | --- |
| Both `OAuth` and `GitHubOAuth` | `client_id`, `login_service`, `username_claim`, `auth_state_groups_key`, `authorize_url`, `token_url`, `userdata_url`, `userdata_token_method` (header only), `auth_refresh_age` |
| Lists on both | `scope`, `allowed_scopes`, `allowed_groups`, `allowed_users` |
| Booleans on both | `allow_all`, `allow_existing_users`, `enable_pkce`, `basic_auth`, `enable_auth_state`, `manage_groups`, `refresh_pre_spawn`, `refresh_pre_stop`, `userdata_from_id_token`, `validate_server_cert` (true only) |
| `OAuth` only | `claim_groups_key`, `tls_verify` (true only) |
| `GitHubOAuth` only | `github_url`, `github_api`, `allowed_organizations`, `populate_teams_in_auth_state` |

Use HTTPS endpoint URLs without credentials, queries or fragments. Keep
request headers, tokens and arbitrary provider parameters out of these fields.
The separate [ORCID configuration](orcid-auth.md) has its own rules.

The Hub requires HTTPS at the browser. Verify a fresh login issues a Secure,
SameSite=Lax `_xsrf` cookie scoped to `/hub/`. It remains readable by Hub
JavaScript. Check that sign-in responses have `no-store`, `nosniff` and
`same-origin` referrer policy, and complete consent, callback, session checks
and a workspace launch. Check notebook server cookies separately.

### Hub support and accessibility

Set `jupyter.branding.supportUrl` and `jupyter.branding.supportLabel` in the
private fleet values to give users a help link on sign-in, Home and error
pages. Use an HTTPS help page or a `mailto:` address. Helm rejects invalid
URLs. Leave the URL empty to show guidance under a keyboard-accessible
help disclosure. Check that a configured destination works before signing in.

For an offline check, install the repository's JupyterHub test dependencies
and Playwright, run `python3 -m playwright install --only-shell chromium`, then run
`python3 charts/jupyter/tests/verify_interface.py`. The test uses the installed
Hub templates and JavaScript with simulated API responses. After a rollout,
check the configured sign-in methods and a real workspace separately.

### Notebook images and isolation

For the optional release picker, pin the base image and record each reviewed
release digest in the private fleet. Replace both placeholders with the
64 lowercase hexadecimal digits of the corresponding registry manifest.

```yaml
notebookImages:
  desktop:
    displayName: Desktop
    default: true
    kubespawnerOverride:
      image: registry.example.org/research/desktop:v2@sha256:<base-digest>
    githubReleases:
      repo: example/desktop
      digests:
        v1: "sha256:<reviewed-digest>"
```

The picker lists only published releases in the digest map and keeps the
base image as the recommended choice. Drafts are excluded. Prereleases
require `includePrereleases: true`. The optional `limit` selects the newest
1 to 100 eligible releases before matching digests. Without a digest map the
picker keeps the static choices and skips the GitHub lookup. Remove legacy
`manualTag` settings. Free-text tags are disabled for all accounts. Running
servers keep their current images. A saved choice that is no longer available
may require reselection at the next launch. Check the resulting pod image and
the runtime image ID for each supported architecture.

Review the effective seccomp profile on running notebooks. When
`security.seccomp` is disabled the chart leaves that decision to the runtime.
Use the [staged seccomp rollout](argocd-applications.md) to install and verify
the profile on every eligible node before switching to
`security.seccompProfile: notebook`. Exercise CPU, GPU and Apptainer workflows,
then recycle test pods and verify enforcement. Review per-user browser origins
and egress controls separately from AppArmor and capability removal.
