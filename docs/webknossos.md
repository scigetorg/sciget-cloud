# WEBKNOSSOS on Play Australia (`play.example.org`)

This guide covers deploying [WEBKNOSSOS](https://github.com/scalableminds/webknossos)
alongside JupyterHub on the Play Australia SciGet cluster (`sciget-play-australia`).

## Why a standalone ArgoCD application

WEBKNOSSOS is a multi-service web platform (Play/Scala JVM backend + datastore +
tracingstore, PostgreSQL, Redis, and FossilDB) that expects to be served at `/`
of its own hostname and recommends 4+ CPUs and 16 GiB RAM. Running it as its own
ArgoCD-managed service (`charts/webknossos`) next to JupyterHub gives users native
browser WebGL performance and persistent team annotation storage, while keeping
single-user notebook pods lightweight. Notebook users interact with the server
programmatically via the `webknossos` Python CLI/library container.

## Prerequisites before enabling

1. **DNS A record**: Point `webknossos.example.org` at the cluster's
   Traefik Octavia floating IP (`203.0.113.10`, matching `traefik.loadBalancerIP`
   in `config/server.yaml`) before enabling public ingress so Let's Encrypt HTTP-01
   validation succeeds immediately.
2. **Capacity on `default-worker`**: Ensure the `default-worker` node group has
   headroom for the service pods (~3.1 CPU / ~10.25 GiB requests; ~8.5 CPU / ~25 GiB
   limits across `webknossos`, `postgres`, `fossildb`, and `redis`) and Cinder
   volume quota for the four PVCs (`290 GiB` total by default).
3. **Durable external Secret (required)**: The chart requires a separately managed
   Kubernetes Secret (`webknossos.existingSecret`, configured as `webknossos-secrets`
   in `config/server.yaml`) so ArgoCD syncs or temporary disable/re-enable cycles
   never regenerate credentials out from under the retained PostgreSQL PVC.
   Create the namespace and Secret before enabling the ArgoCD application:

   ```bash
   kubectl create namespace webknossos --dry-run=client -o yaml | kubectl apply -f -
   kubectl -n webknossos create secret generic webknossos-secrets \
     --from-literal=postgres-password="$(openssl rand -hex 24)" \
     --from-literal=play-http-secret="$(openssl rand -hex 32)" \
     --from-literal=silhouette-signer-secret="$(openssl rand -hex 32)" \
     --from-literal=datastore-key="$(openssl rand -hex 24)" \
     --from-literal=tracingstore-key="$(openssl rand -hex 24)"
   ```

   Sensitive values are injected via environment variables referenced from a
   mounted `application.local.conf` HOCON overlay rather than JVM command-line
   arguments.

## Enabling and onboarding safely (two-step procedure)

WEBKNOSSOS allows the first account created on a fresh instance to claim
organization administrator privileges. Keep public ingress **disabled** until
initial admin onboarding is complete.

### Step 1: Bootstrap privately (`ingress.enabled: false`)

In `config/server.yaml` (mirrored automatically via the `charts/apps/config`
symlink), set `webknossos.enabled: true` while keeping `ingress.enabled: false`:

```yaml
webknossos:
  enabled: true
  domain: webknossos.example.org
  existingSecret: webknossos-secrets
  ingress:
    enabled: false
```

Commit and push to `sciget-play-australia`. ArgoCD will provision the four Cinder
PVCs (`Prune=false,Delete=false`), start PostgreSQL, Redis, and FossilDB with
namespace-scoped `NetworkPolicy` isolation (restricting TCP 5432, 6379, and 7155
to `app: webknossos` pods only, and applying a default-deny ingress
`NetworkPolicy` to `app: webknossos` pods while `ingress.enabled: false` so no
other cluster workload can reach the initial onboarding endpoint), run the
idempotent `ensure-and-migrate-db` initContainer (`dbtool.js ensure-db` followed
by `dbtool.js apply-evolutions`), and bring up the `webknossos` pod once
`/api/buildinfo` reports healthy.

Before opening public ingress:

1. Verify `/webknossos/binaryData` is writable under UID/GID 1000:
   ```bash
   kubectl -n webknossos exec deploy/webknossos -- sh -c \
     'touch /webknossos/binaryData/.write-check && rm /webknossos/binaryData/.write-check'
   ```
2. Complete initial organization/admin onboarding over a private port-forward
   (open `http://localhost:9000` in your browser):
   ```bash
   kubectl -n webknossos port-forward svc/webknossos 9000:9000
   ```

### Step 2: Publish HTTPS ingress (`ingress.enabled: true`)

If `webknossos.jupyterhubAuth.enabled` is `true`, **complete the secrets and bridge account
setup in [Required secrets and one-time bridge account setup](#required-secrets-and-one-time-bridge-account-setup)
first** (before setting `webknossos.ingress.enabled: true`). Enabling ingress when
`jupyterhubAuth.enabled: true` wires `webknossos-oauth-secret` into the JupyterHub `hub`
Deployment as a required Secret reference and starts `webknossos-jh-auth` against
`webknossos-secrets`; missing secrets will prevent the replacement Hub or bridge pod from
starting.

Once the initial administrator account, organization, public registration setting, and
(if enabled) JupyterHub OAuth2 secrets and bridge account are in place, flip
`webknossos.ingress.enabled` to `true` in `config/server.yaml`, commit, and push. This creates
the cert-manager Let's Encrypt `Issuer`/`Certificate`, publishes the Traefik `Ingress` at
`https://webknossos.example.org`, and sets
`silhouette.cookieAuthenticator.secureCookie=true`.

### Framing and emergency sign-in

The default Traefik ingress requires the `traefik.io/v1alpha1` Middleware CRD.
It appends a middleware that sets `X-Frame-Options: DENY` and
`X-Content-Type-Options: nosniff` across the single-page application. This
preserves the native Content Security Policy and the bridge's response headers.
The separate exact-root SSO landing page already denies framing.

Check for existing dataset embeds before upgrading. For a different ingress
controller or an approved embedding policy, first enforce equivalent protection
at the edge. Restrict CSP `frame-ancestors` to reviewed origins where embedding
is necessary, retain the application's other directives and prevent framing of
sign-in. Then set `webknossos.ingress.externalBrowserSecurity: true` in the
private fleet. Verify the effective headers on `/`, `/dashboard`, `/auth/login`
and the SSO bridge, and complete a normal SSO login in staging.

Frame denial leaves the local password form reachable. Treat emergency sign-in
as a separate access decision. Assign named custodians, keep a unique password
in the approved vault, and restrict the form and its credential submission
endpoint together through an administrator gateway with MFA where practical.
Apply throttling and alerting at a trusted edge. Test recovery with SSO
unavailable before enforcing restrictions. Rotate the password and revoke
local sessions after emergency use. When removing a Hub user's access, also
review any active WEBKNOSSOS sessions.

## Linking JupyterHub accounts (OAuth2 login bridge)

Play Australia JupyterHub authenticates users via AAF Central (`username_claim: email`)
and exposes a built-in OAuth2 provider. Rather than forking WEBKNOSSOS or purchasing an
Enterprise OIDC certificate, `webknossos.jupyterhubAuth.enabled: true` deploys a lightweight
stdlib-only Python login bridge (`webknossos-jh-auth`) alongside unmodified
`scalableminds/webknossos`:

1. Users click the **WEBKNOSSOS** launcher tile inside `microdesktop` (enabled via
   `SCIDESKTOP_WEBKNOSSOS_URL`, ignored by other `scidesktop` flavours; not added to
   JupyterHub's top navigation bar), which opens
   `https://webknossos.example.org/jh-auth/login`.
2. The bridge sets an HMAC-signed `__Host-wk_jh_oauth_state` (`Path=/; HttpOnly; Secure; SameSite=Lax`)
   cookie and redirects to `https://play.example.org/hub/api/oauth2/authorize` as
   confidential client `service-webknossos` (`oauth_no_confirm: true`, minimal scopes).
3. On callback (`/jh-auth/callback`), the bridge exchanges the code in-cluster against
   `http://hub.jupyter.svc.cluster.local:8081/hub/api/oauth2/token` and reads the authenticated
   username from `/hub/api/user`:
   - Email-based AAF usernames (e.g. `alice.researcher@example.org`) are validated directly.
   - When `jupyterhubAuth.usernameEmailDomain` is configured (e.g. `github.sciget.org`),
     non-email GitHub logins (e.g. `example-admin`) are mapped deterministically to
     `<username>@<usernameEmailDomain>`. Direct email usernames in that synthetic domain are
     rejected (`403`) so AAF and GitHub account namespaces remain strictly disjoint.
   - When `userApproval.enabled: true` on JupyterHub, `/hub/api/oauth2/authorize` also enforces
     approval status so unapproved GitHub users cannot authorize external services such as
     WEBKNOSSOS before an administrator approves their account.
4. Using a dedicated non-human WEBKNOSSOS superuser service account (`jh-sso-bridge@sciget.org`)
   and forwarding the browser's Silhouette fingerprint headers (`User-Agent`, `Accept-Language`,
   `Accept-Charset`), the bridge checks `/api/users` in `Scigetorg`:
   - If the account does not exist yet, it calls `POST /api/auth/createUserInOrganization/Scigetorg`
     with `autoActivate: true` and no password (creating a password-less SSO user).
   - If the account exists and is deactivated (`isActive: false`), or is privileged (`isAdmin` /
     `isOrganizationOwner` / `isSuperUser`) without being explicitly listed in
     `jupyterhubAuth.allowPrivilegedEmails`, login is rejected (`403`).
   - Otherwise it calls `GET /api/auth/switch?to=<email>`, immediately revokes the stateless
     bridge superuser cookie server-side via `POST /api/auth/logoutEverywhere`, verifies the
     minted `id` cookie via `GET /api/user` (confirming matching email, organization `Scigetorg`,
     active status, and browser fingerprint), and redirects to `/dashboard`.

> **Note on identifier stability**: Play Australia JupyterHub authenticates via AAF Central
> (`username_claim: email`) and approved GitHub accounts (mapped to `@github.sciget.org`).
> Privileged WEBKNOSSOS accounts therefore require explicit opt-in via
> `jupyterhubAuth.allowPrivilegedEmails` so institutional email reassignment or GitHub username
> changes cannot grant admin access automatically.

### Required secrets and one-time bridge account setup

1. Create the shared OAuth client secret in the `jupyter` namespace and add the three bridge
   keys (`jh-oauth-client-secret`, `jh-bridge-state-secret`, `jh-bridge-wk-password`) to
   `webknossos-secrets` in the `webknossos` namespace:

   ```bash
   export OAUTH_SECRET="$(openssl rand -hex 32)"
   export STATE_SECRET="$(openssl rand -hex 32)"
   export BRIDGE_PW="$(openssl rand -base64 32 | tr -d '\n')"

   kubectl -n jupyter create secret generic webknossos-oauth-secret \
     --from-literal=client-secret="$OAUTH_SECRET"

   kubectl -n webknossos patch secret webknossos-secrets --type=merge -p "$(python3 -c '
   import base64, json, os
   print(json.dumps({"data": {
     "jh-oauth-client-secret": base64.b64encode(os.environ["OAUTH_SECRET"].encode()).decode(),
     "jh-bridge-state-secret": base64.b64encode(os.environ["STATE_SECRET"].encode()).decode(),
     "jh-bridge-wk-password": base64.b64encode(os.environ["BRIDGE_PW"].encode()).decode(),
   }}))
   ')"
   unset OAUTH_SECRET STATE_SECRET BRIDGE_PW
   ```

2. Create the dedicated WEBKNOSSOS service account (`jh-sso-bridge@sciget.org`) in `Scigetorg`
   with its password set to the exact value stored in `jh-bridge-wk-password`, and grant it
   `isAdmin = true`, `isunlisted = true`, and `issuperuser = true`. Retrieve the stored
   password when needed via:

   ```bash
   kubectl -n webknossos get secret webknossos-secrets \
     -o jsonpath='{.data.jh-bridge-wk-password}' | base64 -d
   ```

   Create the account using either:
   - **Admin invite path (recommended when no superuser exists yet)**: invite
     `jh-sso-bridge@sciget.org` from the WEBKNOSSOS admin UI (**Users → Invite**) and
     complete the invite registration using the stored `jh-bridge-wk-password` (or register
     directly at `/register` during private bootstrap before setting
     `disablePublicRegistration: true`).
   - **Superuser API path (requires an existing WEBKNOSSOS superuser)**: call
     `POST /api/auth/createUserInOrganization/Scigetorg` with `"autoActivate": true` and
     `"password"` set to the stored `jh-bridge-wk-password`.

   Then promote the service account in PostgreSQL:

   ```sql
   UPDATE webknossos.multiusers
      SET issuperuser = true, isemailverified = true
    WHERE email = 'jh-sso-bridge@sciget.org';

   UPDATE webknossos.users
      SET isadmin = true, isdeactivated = false, isunlisted = true
    WHERE _multiuser = (
      SELECT _id FROM webknossos.multiusers WHERE email = 'jh-sso-bridge@sciget.org'
    );
   ```

   Complete both steps 1 and 2 **before** enabling `webknossos.ingress.enabled: true` with
   `webknossos.jupyterhubAuth.enabled: true`.

3. Setting `webknossos.disablePublicRegistration: true` disables unauthenticated `/register`
   signups (`features.registerToDefaultOrgaEnabled = false`) while keeping JupyterHub OAuth2
   auto-provisioning and local admin `/auth/login` working.

### Optional SSO landing page at `/` (`jupyterhubAuth.rootLanding`)

By default (`jupyterhubAuth.rootLanding.enabled: false`), visiting `https://webknossos.example.org/`
reaches WEBKNOSSOS directly and displays its upstream local email/password login form. To present
researchers with a SciGet-branded sign-in page at exact `/`, opt in via:

```yaml
webknossos:
  jupyterhubAuth:
    enabled: true
    rootLanding:
      enabled: true
      # Optional; defaults to 1000 (must exceed Traefik's auto-computed PathPrefix("/") priority).
      ingressPriority: 1000
```

When enabled (alongside `ingress.enabled: true` and `jupyterhubAuth.enabled: true`):

- The chart renders a dedicated `Ingress/webknossos-root-landing` for exact `/` (`pathType: Exact`)
  with explicit `traefik.ingress.kubernetes.io/router.priority` (default `"1000"`). Separating it
  from `Ingress/webknossos` is required because Traefik's default rule-length priority ranks
  `PathPrefix("/")` above `Path("/")`. All other paths (`/auth/*`, `/api/*`, `/dashboard`,
  `/datasets`, `/assets/*`, `/jh-auth/*`) continue routing as before, and unauthenticated API
  requests still return `401` from WEBKNOSSOS directly.
- Unauthenticated visitors to `/` see a static sign-in card with a primary **Sign in with
  SciGetHub** action (`/jh-auth/login`) and a secondary **Local admin sign-in** link
  (`/auth/login`) for break-glass local access. The page never auto-redirects to `/jh-auth/login`,
  so normal WEBKNOSSOS logout (which clears the session cookie and navigates to `/`) lands cleanly
  on the sign-in screen without a re-login loop. **"Log out everywhere"** in WEBKNOSSOS 26.12.1
  invalidates all sessions server-side and navigates directly to `/auth/login` (and any other tab
  that later visits `/` with a revoked session cookie fails `/api/user` and also lands on the
  sign-in page).
- Already-signed-in visitors to `/` (SSO users and local admins alike) are verified server-side
  against internal WEBKNOSSOS `GET /api/user` using only the WEBKNOSSOS session cookie (`id`) and
  browser Silhouette fingerprint headers (never reading, logging, or forwarding the bridge's
  `__Host-wk_jh_oauth_state` cookie) and redirected (`302`) to `/dashboard`. Invalid, expired,
  revoked, or unverifiable cookies fail closed to the sign-in page.

### Team and dataset provisioning

The JupyterHub OAuth2 bridge is strictly **auth-only**: it provisions activated password-less
accounts in `jupyterhubAuth.organizationId` without granting team memberships or enabling
`sampleOrganization` (`sampleOrganization.enabled: false`, `disablePublicRegistration: true`).
After researchers sign in for the first time (or by pre-creating teams), organization
administrators assign team memberships and dataset access permissions in WEBKNOSSOS under
**Admin → Teams** and **Datasets → Sharing**.

## Production operations: backups, volume retention, and alerts

- **PersistentVolume reclaim policy (`Retain`)**: StorageClass `standard` defaults to
  `reclaimPolicy: Delete`. After the PVCs bind, patch every `webknossos` PersistentVolume to
  `Retain` so an accidental namespace or PVC deletion cannot destroy Cinder volumes:
  ```bash
  for pv in $(kubectl get pv -o jsonpath='{range .items[?(@.spec.claimRef.namespace=="webknossos")]}{.metadata.name}{"\n"}{end}'); do
    kubectl patch pv "$pv" -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}'
  done
  ```
- **Daily PostgreSQL backups (`postgresBackup.enabled: true`)**: Runs `CronJob/webknossos-postgres-backup`
  daily (`15 16 * * *` UTC / 02:15 AEST), prunes abandoned `.tmp` files and dumps older than
  `retentionDays` (default 14) before dumping, writes a compressed custom-format dump to the
  retained `webknossos-postgres-backup` PVC, and verifies the full payload via
  `pg_restore --file=/dev/null` before promoting it. Trigger an ad-hoc backup with:
  ```bash
  kubectl -n webknossos create job --from=cronjob/webknossos-postgres-backup manual-backup-$(date +%s)
  ```
  To restore a dump into PostgreSQL safely without ArgoCD self-heal restarting WEBKNOSSOS mid-restore:
  1. Pause automated sync on both `apps` and `webknossos` ArgoCD Applications so ArgoCD does
     not re-enable self-heal or scale `deploy/webknossos` back up while restoring, then scale
     `deploy/webknossos` to `0` and wait for the pod to terminate:
     ```bash
     kubectl -n argo patch app apps --type=merge -p '{"spec":{"syncPolicy":{"automated":null}}}'
     kubectl -n argo patch app webknossos --type=merge -p '{"spec":{"syncPolicy":{"automated":null}}}'
     kubectl -n webknossos scale deploy/webknossos --replicas=0
     kubectl -n webknossos wait --for=delete pod -l app=webknossos --timeout=120s
     ```
  2. Run a one-off restore pod labeled `app=webknossos-postgres-backup` (explicitly allowed by
     `NetworkPolicy/webknossos-postgres-ingress` to reach `postgres:5432`) mounting
     `webknossos-postgres-backup` and injecting `PGPASSWORD` from `webknossos-secrets`, and run:
     ```bash
     pg_restore --clean --if-exists --no-owner --no-privileges \
       -h postgres -U postgres -d webknossos /backups/<file>.dump
     ```
  3. Delete the restore pod, re-enable automated sync on `apps` (which restores `webknossos`
     auto-sync and scales `deploy/webknossos` back to `1`), and verify `deploy/webknossos`
     starts cleanly:
     ```bash
     kubectl -n argo patch app apps --type=merge -p '{"spec":{"syncPolicy":{"automated":{"prune":true,"selfHeal":true}}}}'
     ```
- **Monitoring alerts (`config/alerts.yaml`)**: `monitor-custom-alerts` tracks
  `WebknossosDeploymentUnavailable`, `WebknossosPodCrashLooping`, `WebknossosPVCLowSpace`
  (<15% free on any `webknossos` PVC), `WebknossosPostgresBackupFailed`, and
  `WebknossosPostgresBackupStale` (>36h without a successful backup).
- **External secret backup**: Keep an offline backup of `webknossos/webknossos-secrets` and
  `jupyter/webknossos-oauth-secret` in your password manager / SOPS vault so a rebuild can
  reattach the retained PVCs cleanly.

## Note on OpenID Connect (OIDC) SSO

The stock open-source `scalableminds/webknossos` image ships a default
`CERTIFICATE` environment variable with `openIdConnectEnabled: false`. Enabling
native WEBKNOSSOS OIDC SSO requires an entitled certificate (or custom build with OIDC
enabled), `-Dfeatures.openIdConnectEnabled=true`, and callback URL
`https://webknossos.example.org/api/auth/oidc/callback`. Native OIDC
configuration is therefore intentionally omitted in favor of the JupyterHub OAuth2 bridge
above.

## Automated image updates (Renovate)

[`renovate.json`](../renovate.json) is scoped exclusively to
`charts/webknossos/values.yaml` (via `includePaths` and
`enabledManagers: ["custom.regex"]`, leaving other charts and GitHub Actions
workflows untouched) and runs via the organization Renovate GitHub App weekly
before 6am Monday `Australia/Brisbane` with a Dependency Dashboard issue:

- **`scalableminds/webknossos`**: Tracks CalVer release tags (`YY.MM.PATCH`) only,
  ignoring Docker Hub branch/PR builds and zero-padded patch tags, and refreshes
  the `@sha256` digest automatically. Database evolutions run automatically on
  startup via the `ensure-and-migrate-db` initContainer.
- **`scalableminds/fossildb`**: Intentionally excluded from independent Renovate
  bumps so it stays paired with WEBKNOSSOS. CI runs
  `scripts/check_webknossos_pairing.py` against upstream
  `scalableminds/webknossos` `tools/hosting/docker-compose.yml` and Docker Hub
  manifest digests (use `--skip-digest-check` for offline fixture runs) and fails
  any PR where `images.fossildb` or either `@sha256` digest diverges, prompting
  maintainers to update both pins together.
- **`postgres:15-bookworm`, `redis:7`, and `python:3.12-slim`**: Held on their
  pinned tag series (major/minor/patch tag bumps disabled so PostgreSQL never
  jumps major versions against retained PVCs) with grouped digest refreshes.

### Upgrading existing clusters from `postgres:15-bullseye` to `postgres:15-bookworm`

`postgres:15-bullseye` stopped receiving Docker Hub updates in July 2025; the
chart now pins `postgres:15-bookworm` (same PostgreSQL 15 on-disk format, UID/GID
`999`). Because Debian Bullseye (`glibc 2.31`) → Bookworm (`glibc 2.36`) updates
OS collation definitions, keep WEBKNOSSOS and other database clients stopped
from before the PostgreSQL rollout until all databases are reindexed and
verified (otherwise `ensure-and-migrate-db` or live writes can run against
Bullseye-collated text indexes):

1. **Record sync policies, pause Argo CD auto-sync (wait for idle), and quiesce WEBKNOSSOS**:
   Record each Application's current `spec.syncPolicy.automated` setting (since
   `apps` and `webknossos` can have independent `appAutoSync` policies), pause
   both inside a guarded subshell, wait until neither Application has a queued
   `.operation` or a `Running` `.status.operationState.phase`, re-read and
   confirm BOTH Applications are idle AND still have empty `automated` policies,
   then scale `deploy/webknossos` to `0` and fail closed if any pod remains:
   ```bash
   # Record original policies before pausing (keep output for Step 5):
   kubectl -n argo get app apps webknossos -o jsonpath='{range .items[*]}{.metadata.name}: automated={.spec.syncPolicy.automated}{"\n"}{end}'

   bash -euo pipefail <<'EOF'
   kubectl -n argo patch app apps --type=merge -p '{"spec":{"syncPolicy":{"automated":null}}}'
   kubectl -n argo patch app webknossos --type=merge -p '{"spec":{"syncPolicy":{"automated":null}}}'
   for app in apps webknossos; do
     for _ in $(seq 1 60); do
       op="$(kubectl -n argo get app "$app" -o jsonpath='{.operation}')"
       phase="$(kubectl -n argo get app "$app" -o jsonpath='{.status.operationState.phase}')"
       if [ -z "$op" ] && [ "$phase" != "Running" ]; then
         break
       fi
       sleep 2
     done
     op="$(kubectl -n argo get app "$app" -o jsonpath='{.operation}')"
     phase="$(kubectl -n argo get app "$app" -o jsonpath='{.status.operationState.phase}')"
     auto="$(kubectl -n argo get app "$app" -o jsonpath='{.spec.syncPolicy.automated}')"
     if [ -n "$op" ] || [ "$phase" = "Running" ] || [ -n "$auto" ]; then
       echo "ABORT: $app not safely paused (op=${op:+set} phase=$phase automated=${auto:-none})" >&2
       exit 1
     fi
   done
   kubectl -n webknossos scale deploy/webknossos --replicas=0
   kubectl -n webknossos wait --for=delete pod -l app=webknossos --timeout=120s || true
   remaining="$(kubectl -n webknossos get pods -l app=webknossos -o name)"
   if [ -n "$remaining" ]; then
     echo "ABORT: webknossos pods still present: $remaining" >&2
     exit 1
   fi
   EOF
   ```
2. **Take and verify a fresh logical backup**:
   - If `postgresBackup.enabled: true`, record `cronjob/webknossos-postgres-backup`'s
     original `spec.suspend` value, then inside a guarded subshell suspend the
     CronJob, read back `spec.suspend=true`, verify no CronJob-owned Job is
     non-terminal (neither `Complete=True` nor `Failed=True`, catching even newly
     created Jobs before a pod starts) and no `app=webknossos-postgres-backup`
     pod is active, then trigger and wait on the specific manual Job:
     ```bash
     # Record original suspend state (keep output for Step 5):
     kubectl -n webknossos get cronjob webknossos-postgres-backup -o jsonpath='orig_suspend={.spec.suspend}{"\n"}'

     bash -euo pipefail <<'EOF'
     kubectl -n webknossos patch cronjob webknossos-postgres-backup -p '{"spec":{"suspend":true}}'
     suspended="$(kubectl -n webknossos get cronjob webknossos-postgres-backup -o jsonpath='{.spec.suspend}')"
     if [ "$suspended" != "true" ]; then
       echo "ABORT: cronjob/webknossos-postgres-backup is not suspended (spec.suspend=${suspended})" >&2
       exit 1
     fi
     cron_uid="$(kubectl -n webknossos get cronjob webknossos-postgres-backup -o jsonpath='{.metadata.uid}')"
     unfinished_jobs="$(kubectl -n webknossos get jobs -o json | python3 -c '
     import json, sys
     uid = sys.argv[1]
     data = json.load(sys.stdin)
     out = []
     for j in data.get("items", []):
         owners = [r.get("uid") for r in j.get("metadata", {}).get("ownerReferences", [])]
         if uid not in owners:
             continue
         conds = {c.get("type"): c.get("status") for c in j.get("status", {}).get("conditions", [])}
         if conds.get("Complete") != "True" and conds.get("Failed") != "True":
             out.append(j["metadata"]["name"])
     print(" ".join(out))
     ' "$cron_uid")"
     active_pods="$(kubectl -n webknossos get pods -l app=webknossos-postgres-backup --field-selector=status.phase!=Succeeded,status.phase!=Failed -o name)"
     if [ -n "$unfinished_jobs" ] || [ -n "$active_pods" ]; then
       echo "ABORT: wait for active backup job/pods to finish first (jobs=${unfinished_jobs:-none} pods=${active_pods:-none})" >&2
       exit 1
     fi
     job="pre-bookworm-$(date +%s)"
     kubectl -n webknossos create job --from=cronjob/webknossos-postgres-backup "$job"
     kubectl -n webknossos wait --for=condition=complete "job/${job}" --timeout=600s
     EOF
     ```
   - Otherwise (`postgresBackup.enabled: false`, the chart default), stream and
     verify a one-off dump directly from `deploy/postgres`:
     ```bash
     bash -euo pipefail <<'EOF'
     kubectl -n webknossos exec deploy/postgres -- \
       pg_dump -Fc -U postgres webknossos > webknossos-pre-bookworm.dump
     kubectl -n webknossos exec -i deploy/postgres -- \
       pg_restore --file=/dev/null < webknossos-pre-bookworm.dump
     EOF
     ```
3. **Roll out `postgres:15-bookworm` directly and verify Bookworm is running**:
   Update `deploy/postgres` directly to the exact pinned
   `postgres:15-bookworm@sha256:...` value from `charts/webknossos/values.yaml`
   (matching the chart pin ensures Step 5's Argo CD sync makes no further change
   to `deploy/postgres`), wait for rollout, and fail closed unless the running
   pod uses the target image and reports Debian 12 (Bookworm):
   ```bash
   # Copy the exact images.postgres pin from charts/webknossos/values.yaml at your target release:
   TARGET_PG_IMAGE="postgres:15-bookworm@sha256:<digest-from-values.yaml>"
   bash -euo pipefail -s "$TARGET_PG_IMAGE" <<'EOF'
   target="$1"
   if [[ ! "$target" =~ ^postgres:15-bookworm@sha256:[a-f0-9]{64}$ ]]; then
     echo "ABORT: set TARGET_PG_IMAGE to the exact postgres:15-bookworm@sha256:<64-hex> pin" >&2
     exit 1
   fi
   kubectl -n webknossos set image deploy/postgres "postgres=${target}"
   kubectl -n webknossos rollout status deploy/postgres --timeout=180s
   live_image="$(kubectl -n webknossos get pod -l app=webknossos-postgres -o jsonpath='{.items[0].spec.containers[0].image}')"
   if [ "$live_image" != "$target" ]; then
     echo "ABORT: expected image ${target}, running ${live_image}" >&2
     exit 1
   fi
   deb_ver="$(kubectl -n webknossos exec deploy/postgres -- cat /etc/debian_version)"
   if [[ ! "$deb_ver" =~ ^12\. ]]; then
     echo "ABORT: expected Debian 12 (Bookworm), found ${deb_ver}" >&2
     exit 1
   fi
   echo "Verified Postgres running ${live_image} on Debian ${deb_ver}"
   EOF
   ```
4. **Reindex every connectable database, refresh collation versions, and verify**:
   Run inside a subshell (`bash -euo pipefail`) so any error stops immediately
   without closing an interactive SSH session (`template0` is skipped
   automatically because `datallowconn` is `false`):
   ```bash
   bash -euo pipefail <<'EOF'
   dbs="$(kubectl -n webknossos exec deploy/postgres -- \
     psql -v ON_ERROR_STOP=1 -U postgres -d postgres -Atc \
       "SELECT datname FROM pg_database WHERE datallowconn ORDER BY datname;")"
   while IFS= read -r db; do
     [ -n "$db" ] || continue
     kubectl -n webknossos exec deploy/postgres -- \
       psql -v ON_ERROR_STOP=1 -U postgres -d "$db" \
         -c "REINDEX DATABASE \"$db\";" \
         -c "ALTER DATABASE \"$db\" REFRESH COLLATION VERSION;"
   done <<< "$dbs"
   mismatches="$(kubectl -n webknossos exec deploy/postgres -- \
     psql -v ON_ERROR_STOP=1 -U postgres -d postgres -Atc \
       "SELECT datname FROM pg_database WHERE datallowconn AND datcollversion IS DISTINCT FROM pg_database_collation_actual_version(oid);")"
   if [ -n "$mismatches" ]; then
     echo "ABORT: collation mismatches remain: $mismatches" >&2
     exit 1
   fi
   EOF
   ```
5. **Bump `platform.revision`, sync parent first, restore backup CronJob, and verify WEBKNOSSOS**:
   Update `platform.revision` in your fleet repository to the release containing
   this change, and update or remove any cluster-level `webknossos.images.postgres`
   override in the same fleet commit (otherwise `charts/apps` passes the old
   `15-bullseye` override through and rolls PostgreSQL back after reindexing).
   Always reconcile **`apps` first** so `app/webknossos`'s live
   `spec.source.targetRevision` advances to the new revision *before*
   `webknossos` syncs (syncing `webknossos` early would roll PostgreSQL back to
   `15-bullseye`):
   - If `apps` had automated sync in Step 1, restore it (if `appAutoSync.webknossos`
     is also `true`, `apps` sync restores `webknossos`'s automated sync too; if
     `appAutoSync.webknossos` is `false`, wait until `app/webknossos`
     `.spec.source.targetRevision` matches the new `platform.revision`, then
     sync `webknossos` manually).
   - If `apps` had manual sync in Step 1, sync `apps` manually first, confirm
     `app/webknossos` `.spec.source.targetRevision` updated to the new
     `platform.revision`, then sync `webknossos` manually (or restore its
     recorded `automated` policy if `appAutoSync.webknossos` is `true`).
   - Because the CronJob manifest omits `spec.suspend` and Argo CD uses
     ServerSideApply, explicitly restore `cronjob/webknossos-postgres-backup`
     `spec.suspend` to the Step 2 `orig_suspend` value (`false` normally) when
     `postgresBackup.enabled: true`.
   - Repeat the status check until `app/webknossos` is `Synced`/`Healthy` and
     `.status.sync.revision` matches the target commit SHA (when
     `platform.revision` is a release tag, compare against the commit SHA that
     the tag resolves to), confirm `deploy/postgres` still runs `TARGET_PG_IMAGE`,
     and wait for 1 available WEBKNOSSOS replica:
   ```bash
   # If apps had automated sync enabled in Step 1:
   kubectl -n argo patch app apps --type=merge -p '{"spec":{"syncPolicy":{"automated":{"prune":true,"selfHeal":true}}}}'

   # Wait until app/webknossos spec.source.targetRevision reflects the new platform.revision
   # (required before running any manual sync of webknossos):
   kubectl -n argo get app webknossos -o jsonpath='targetRev={.spec.source.targetRevision} sync={.status.sync.status} health={.status.health.status} resolvedRev={.status.sync.revision} automated={.spec.syncPolicy.automated}{"\n"}'

   # If postgresBackup.enabled: true, restore the Step 2 orig_suspend value (normally false) and verify:
   ORIG_SUSPEND="false"  # set to true if Step 2 recorded orig_suspend=true
   kubectl -n webknossos patch cronjob webknossos-postgres-backup -p "{\"spec\":{\"suspend\":${ORIG_SUSPEND}}}"
   kubectl -n webknossos get cronjob webknossos-postgres-backup -o jsonpath='suspend={.spec.suspend}{"\n"}'

   # Confirm deploy/postgres was not reverted by a fleet image override, and WEBKNOSSOS is available:
   kubectl -n webknossos get deploy postgres -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'
   kubectl -n webknossos wait --for=jsonpath='{.status.availableReplicas}'=1 deploy/webknossos --timeout=300s
   ```

After merging a WEBKNOSSOS update PR and tagging a new `sciget-cloud` release, bump
`platform.revision` in your fleet deployment repository to roll it out.

## Validation

```bash
helm lint charts/webknossos --set domain=webknossos.example.org --set email=admin@neurodesk.org --set existingSecret=webknossos-secrets

helm template webknossos charts/webknossos -n webknossos \
  --set domain=webknossos.example.org \
  --set email=admin@neurodesk.org \
  --set existingSecret=webknossos-secrets \
  --set ingress.enabled=true >/tmp/webknossos.yaml

helm template apps charts/apps -n argo \
  -f config/config.yaml -f config/org.yaml -f config/server.yaml -f config/alerts.yaml \
  --set webknossos.enabled=true -s templates/webknossos.yml >/tmp/apps-webknossos.yaml
```

## Licensing note

WEBKNOSSOS is licensed under **AGPL-3.0**. Running unmodified upstream container
images (`scalableminds/webknossos` and `scalableminds/fossildb`) complies with
AGPL-3.0; if you fork or modify WEBKNOSSOS itself, publish the corresponding
source under AGPL-3.0.
