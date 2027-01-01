# OpenMetadata on SciGet Cloud (`play.example.org`)

This guide covers deploying [OpenMetadata](https://open-metadata.org/) alongside
JupyterHub on a SciGet Cloud cluster via `charts/openmetadata`.

## Architecture

OpenMetadata is a multi-service platform (Java 21 Dropwizard server,
Elasticsearch 9.x, and PostgreSQL 15) designed to run as a shared metadata,
discovery, and lineage catalog across users rather than inside individual
ephemeral notebook sessions.

- **Root host behind Traefik:** OpenMetadata is served at `/` of its own host
  (e.g. `openmetadata.example.org`).
- **JupyterHub SSO via OIDC broker (`openmetadata-jh-auth`):** OpenMetadata's
  `custom-oidc` confidential client authenticates against a minimal in-cluster
  OIDC broker (`charts/openmetadata/files/jh_oidc_bridge.py`) backed by
  JupyterHub's OAuth2 provider (`service-openmetadata`). Users need Hub
  approval and an eligible verified email identity. The broker stores no
  OpenMetadata admin credentials.
- **Identity & privilege isolation:** `AUTHORIZER_ADMIN_PRINCIPALS` is forced
  to `[]` and `AUTHENTICATION_EMAIL_CLAIM=email` enables email-first resolution.
  Admin privileges are granted exclusively via full email addresses in
  `auth.adminEmails`. Institutional accounts keep `sub = "aaf:<email>"` and
  cannot claim the reserved synthetic domain. GitHub and ORCID usernames
  produce synthetic, unverified addresses. The broker explains the restriction
  before issuing an authorization code.
- **Token lifecycle:** The broker issues short-lived RS256 ID tokens (default
  15 min) paired with rotating opaque refresh tokens that re-verify
  `/hub/api/user` on every renewal and revoke the entire token family on replay.
- **Desktop integration:** When `openmetadata.enabled` and
  `openmetadata.ingress.enabled` are true, `charts/apps/templates/jupyter.yml`
  injects `SCIDESKTOP_OPENMETADATA_URL` into singleuser pods, enabling the
  **OpenMetadata** launcher tile inside `datadesktop` (ignored by other
  `scidesktop` flavours; not added to JupyterHub's top navigation bar).

## Prerequisites before enabling

1. **DNS A record:** Point `openmetadata.example.org` at the cluster's Traefik
   load balancer IP before enabling `ingress.enabled: true` so Let's Encrypt
   HTTP-01 validation succeeds immediately.
2. **Capacity on target node group:** Confirm allocatable CPU/RAM headroom on
   the configured `nodeSelector` pool (~2.6 CPU / ~7.1 GiB steady-state requests
   and ~6.5 CPU / ~12.3 GiB limits across `openmetadata`, `elasticsearch`,
   `postgres`, and `openmetadata-jh-auth`) plus Cinder/storage quota for the
   PVCs (`50 GiB` + `20 GiB` backup PVC by default).
3. **Host `vm.max_map_count`:** By default `elasticsearch.allowMmap: false` so
   single-node Elasticsearch starts on standard worker nodes without privileged
   sysctl changes. If nodes are configured with `vm.max_map_count >= 1048576`,
   set `elasticsearch.allowMmap: true` for better search performance.
4. **External Kubernetes Secrets (required BEFORE enabling):** Apply both
   `openmetadata/openmetadata-secrets` and `jupyter/openmetadata-oauth-secret`
   before pushing `openmetadata.enabled: true` + `jupyterhubAuth.enabled: true`.
   If `jupyter/openmetadata-oauth-secret` is missing when ArgoCD syncs the Hub,
   the JupyterHub `hub` pod will fail to start.

   Required keys in `openmetadata/openmetadata-secrets`:
   - `postgres-admin-password` — PostgreSQL bootstrap superuser (`postgres`) password
   - `postgres-password` — PostgreSQL non-superuser application role (`openmetadata_user`) password
   - `fernet-key` — 32-byte URL-safe base64 Fernet key (NEVER use the upstream default; losing it renders encrypted entity secrets unrecoverable)
   - `rsa-private-key-der` / `rsa-public-key-der` — matching RSA-2048+ PKCS#8 / X.509 DER keypair for OpenMetadata's internal bot/PAT JWTs
   - `oidc-signing-key-pem` — independent unencrypted standard RSA-2048+ PEM private key for the OIDC broker
   - `oidc-client-secret` — shared secret between OpenMetadata server and `openmetadata-jh-auth`
   - `jh-oauth-client-secret` — shared secret between `openmetadata-jh-auth` and JupyterHub (`jupyter/openmetadata-oauth-secret` key `client-secret`)
   - `jh-bridge-state-secret` — HMAC secret for signing browser OAuth state cookies

   Example key generation commands (run on a trusted operator workstation):

   ```bash
   # 1. OpenMetadata internal JWT RSA-2048 PKCS#8 + X.509 DER keypair (base64 for secrets YAML)
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out om_priv.pem
   openssl pkcs8 -topk8 -nocrypt -in om_priv.pem -outform DER | base64 -w0   # -> rsa-private-key-der-b64
   openssl pkey -in om_priv.pem -pubout -outform DER | base64 -w0           # -> rsa-public-key-der-b64
   rm -f om_priv.pem

   # 2. Independent OIDC broker signing key (standard RSA PEM)
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048             # -> oidc-signing-key-pem

   # 3. 32-byte URL-safe base64 Fernet key
   python3 -c 'import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())'
   ```

   All four auth secrets (`oidc-client-secret`, `jh-oauth-client-secret`,
   `jh-bridge-state-secret`, and signing keys) must be independently generated.

## Operational notes

- **Secret rotation:** Deployments read secrets via environment variables and
  mounted Secret volumes without a Secret hash annotation. After updating
  `openmetadata/openmetadata-secrets` or `jupyter/openmetadata-oauth-secret`,
  restart affected deployments together (`kubectl -n openmetadata rollout restart deploy/openmetadata deploy/openmetadata-jh-auth` and `kubectl -n jupyter rollout restart deploy/hub`).
- **Broker restarts:** Refresh sessions live in `openmetadata-jh-auth` memory, so
  restarting the broker requires users to re-authenticate via JupyterHub at their
  next ID-token renewal (≤15 min by default).
- **Safe shutdown / disable:** Because the `openmetadata` ArgoCD Application uses
  `Prune=false`, always disable `openmetadata.ingress.enabled: false` and let
  ArgoCD sync (removing the public Ingress and rotating to default-deny) before
  setting `openmetadata.enabled: false`.
- **NetworkPolicies:** Policies target the named workload pods (`openmetadata`,
  `openmetadata-jh-auth`, `openmetadata-postgres`, `openmetadata-elasticsearch`,
  `openmetadata-postgres-backup`) rather than a namespace-wide default-deny so
  cert-manager's ephemeral HTTP-01 solver pod can answer ACME challenges.

## Safe two-step rollout

### Step 1: Private bootstrap (`ingress.enabled: false`)

1. Apply secrets out of band (via your fleet repo's
   `scripts/apply_openmetadata_secrets.sh`).
2. Enable the chart with `ingress.enabled: false` and `jupyterhubAuth.enabled: false`
   first. ArgoCD creates the `openmetadata` namespace, provisions retained PVCs
   (`Prune=false,Delete=false`), runs `./bootstrap/openmetadata-ops.sh migrate`,
   and keeps `openmetadata` default-deny for cluster ingress.
3. Verify health over port-forward:
   ```bash
   kubectl -n openmetadata port-forward svc/openmetadata 8585:8585
   curl -fsS http://127.0.0.1:8585/api/v1/system/health
   ```

### Step 2: Publish HTTPS ingress + JupyterHub SSO

1. Confirm DNS for `openmetadata.example.org` resolves to Traefik and that
   `jupyter/openmetadata-oauth-secret` exists.
2. Set `ingress.enabled: true`, `jupyterhubAuth.enabled: true`, and
   `auth.adminEmails` to your operator email(s).
3. With an approved institutional account, follow the callback through token
   exchange, the session check and authenticated API requests. Open an existing
   catalog entry, verify ID-token refresh across `idTokenTtlSeconds` and
   check that only `auth.adminEmails` receive admin privileges.
4. Verify anonymous protected API requests return 401. Test an excluded
   domain and a username-only login. Expect a 403 page linking back to the
   Hub without an authorization code. Unapproved users must remain blocked.

### Diagnose a denied sign-in

Hub approval alone does not grant catalog access. The pinned
[OpenMetadata 2.1.1 identity check](https://github.com/open-metadata/OpenMetadata/blob/69b4f4211cb35ae92d48a50c3f1d3da073520db7/openmetadata-service/src/main/java/org/openmetadata/service/security/SecurityUtil.java#L300-L319)
rejects an unverified address. An address generated from a GitHub or ORCID
username and an address typed into a Hub access request do not establish
ownership. Use an already approved institutional sign-in if available.
Never mark a generated address verified or merge accounts based on email alone.

For a denied institutional user, check the approved Hub identity, the
configured `allowProvisionDomains`, self-registration policy and the existing
catalog account's subject binding. A different sign-in method can identify
a different person. Confirm ownership with the account administrator before
any account repair. Keep codes, tokens and user details out of support logs.

## Backups and recovery

When `postgresBackup.enabled: true`, a daily CronJob (`45 16 * * *`, staggered
30 min after WEBKNOSSOS) runs `pg_dump --format=custom`, verifies the full
payload with `pg_restore --file=/dev/null`, publishes atomically, and prunes
expired dumps only after the new dump succeeds.

Elasticsearch indices are rebuildable from PostgreSQL via OpenMetadata's
reindex operation (`./bootstrap/openmetadata-ops.sh reindex --force`). Always
preserve `fernet-key`, `rsa-private-key-der`, `rsa-public-key-der`, and
`oidc-signing-key-pem` alongside your encrypted fleet secrets.
