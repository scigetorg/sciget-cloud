# AGENTS.md

## Repository Overview

`scigetorg/sciget-cloud` is the public open-source platform repository for
SciGet Cloud. It uses a single `main` branch + release tags (`v1.x.y`).
Cluster-specific configurations, personal admin lists, floating IPs, and
SOPS-encrypted secrets belong in a separate private fleet repository (e.g.,
`scigetorg/sciget-deployments`), **never** in this repository.

## Safety Rules

- **Never commit production secrets, SOPS files, personal emails, or internal
  cluster IPs/hostnames** to this repository.
- **Keep `apps` secret-free:** `charts/apps` must never read SOPS files or
  inline plaintext secrets into ArgoCD `Application` CRs. Secret-bearing child
  charts (`jupyter`, `monitoring`, `argo`, `omop`, `data2evidence`, `tre`, `tre-storage`) consume
  per-app encrypted files via `helm-secrets` wrapper mode (or pre-existing
  external Secrets) and must keep their `sops-guard.yml` templates.
- **Keep stateful resources prune-protected:** Preserve
  `argocd.argoproj.io/sync-options: Prune=false` on stateful `Application` CRs
  and `Prune=false,Delete=false` on `jupyter` Namespace, `hub.db.pvc`, and
  `home-nfs` PVCs/StorageClass. Never gate `jupyter` Application on a secret
  token.
- **Keep defaults fail-closed and infrastructure-agnostic:**
  - `charts/argo`: `server.ingress.enabled: false`, `admin.enabled: false`,
    `legacySopsKeySecret: false`, `legacyRepoSecret: false`.
  - `charts/jupyter`: `Authenticator.allow_all: false`,
    `allow_existing_users: true`, empty default `nodeSelector: {}`, no
    hardcoded AAF/OIDC endpoints in chart defaults.
  - `charts/mounts`: Keep `http_access deny CONNECT` and private/metadata IP
    denies **above** `http_access allow Clients` in `squid-configmap.yaml`.
    Preserve `OnDelete` strategy on CVMFS nodeplugin and `lxcfs` DaemonSet.
  - `charts/home-nfs`: Keep `cni` gated; fail closed on non-Cilium CNIs unless
    explicit `allowCidrs` are configured.
- **Keep `charts/tre` sealed.** `docs/tre-hub.md` is its contract, and
  `docs/tre-airlock.md` for the airlock:
  - Add no option for a feature the contract does not list, and keep the locked
    `jupyterhub.*` digest in `_guards.tpl`. Recompute it only for a reviewed
    change to those values. Nothing of the airlock comes before the unit of its
    "Order of delivery" that first uses it.
  - Keep every `CiliumNetworkPolicy` row as the contract's Network table has it.
    Only the gate reaches the hub proxy's public port. Only the hub proxy and
    the hub reach a session's port 80. Sessions reach only the TRE database.
  - Keep hub tokens, service-account tokens and `JUPYTERHUB_*` variables out of
    session pods, and the X11 volume read-only in `desktop`.
  - Keep session pods and all pods of `tre-data`, `tre-airlock` and `tre-run`
    out of the Alloy log pipeline.
- **Pin container images by immutable `@sha256:` digest**, especially for
  privileged DaemonSets, init containers, and `charts/argo/Dockerfile`
  downloads.
- **Preserve `zz-node-readiness.py` fail-open and Cluster-Autoscaler-safe
  behavior** and run `charts/jupyter/tests/test_node_readiness.py` before
  changing it.

## Validation

Run before committing chart or script changes:

```bash
helm dep up charts/argo
helm dep up charts/jupyter
helm dep up charts/monitoring
helm dep up charts/mounts
helm dep up charts/tre
helm dep up charts/tre-storage

python3 -m unittest discover -s charts/jupyter/tests -p 'test_*.py'
python3 -m unittest discover -s charts/monitoring/tests -p 'test_*.py'
python3 -m unittest discover -s charts/mounts/tests -p 'test_*.py'
python3 -m unittest discover -s charts/security/tests -p 'test_*.py'
python3 -m unittest discover -s charts/webknossos/tests -p 'test_*.py'
python3 -m unittest discover -s charts/openmetadata/tests -p 'test_*.py'
python3 -m unittest discover -s charts/omop/tests -p 'test_*.py'
python3 -m unittest discover -s charts/data2evidence/tests -p 'test_*.py'
python3 -m unittest discover -s charts/tre/tests -p 'test_*.py'
python3 -m unittest discover -s charts/tre-storage/tests -p 'test_*.py'
python3 -m unittest discover -s images/home-image-csi -p 'test_*.py'
python3 -m unittest discover -s images/cryptbridge-csi -p 'test_*.py'
python3 images/cryptbridge-csi/verify_upstream.py  # needs network
python3 -m unittest discover -s tests -p 'test_*.py'
```

### Live Deployment Verification

- After deploying chart or image changes to a cluster, verify the full end-to-end user flow live (never stop at unit tests, `helm template`, static diff reviews, first-hop `302` redirects, pod readiness, or empty-state error screens):
  - **Auth/SSO changes:** Walk the full post-callback chain (callback route, token/OTC redemption, `/me` or session check, authenticated API calls, and rendered logged-in UI with no login modal), and confirm unauthenticated protected routes still fail closed (`401`).
  - **Data-backed web apps:** Confirm backing databases/PVCs are populated and real report/data views render cleanly in a browser (zero crashes, zero CSP/MIME errors)—or explicitly surface missing data and confirm with the user before claiming the fix works.
  - **Multi-agent reviews:** Delegated plans and diff reviews do not replace running live end-to-end verification against the deployed environment yourself.
