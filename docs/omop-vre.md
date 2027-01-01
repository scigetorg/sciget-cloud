# OMOP Virtual Research Environment (VRE) on SciGet Cloud

This guide covers deploying the shared OMOP VRE services alongside JupyterHub
and SciDesktop (`omopdesktop` / `datadesktop`) on SciGet Cloud via
`charts/omop`, optional `charts/data2evidence`, `charts/mounts`, and
`charts/jupyter`.

> **Data classification (Phase 1):** This deployment is designed exclusively for
> **synthetic and open data** (such as the open-access 100-patient MIMIC-IV demo
> in OMOP format, Eunomia, CSIRO Synthea synthetic Queensland data, and the
> approved low-fidelity Queensland synthetic dataset). Do not load real or
> sensitive clinical data into a Phase 1 training deployment.

## Architecture

Per-user OMOP tools (`whiterabbit` 1.0.0, `usagi` 1.4.3, `synthea` 4.0.0, `dbt`
1.12.8, `ohdsihades` 1.23.0, `postgresanalytics`, `rstudio`) run as
NeuroContainers inside each user's ephemeral `scidesktop` session. Long-lived
multi-user web applications, shared databases, and shared reference storage run
centrally in dedicated cluster namespaces:

```mermaid
flowchart LR
  subgraph Users["Browser & SciDesktop Sessions (namespace: jupyter)"]
    Browser["User Browser"]
    Desktop["omopdesktop / datadesktop Pod\n(WhiteRabbit, Usagi, Synthea, dbt, HADES)"]
    RO["Shared Read-Only Mounts\n/data/omop/{usagi-index,etl-source,jdbc-drivers}"]
    Desktop --- RO
  end

  subgraph Edge["Traefik Ingress (TLS / HTTP-01)"]
    Traefik["omop.example.org"]
  end

  subgraph OMOP["Shared OMOP Services (namespace: omop)"]
    Auth["omop-jh-auth\n(OIDC Broker + Ares ForwardAuth)"]
    Atlas["omop-atlas3\n(/atlas/)"]
    WebAPI["omop-webapi\n(/WebAPI/)"]
    Ares["omop-ares\n(/ares/)"]
    WebAPIDB["omop-webapi-postgres\n(WebAPI metadata & users)"]
    CDMDB["omop-cdm-postgres\n(OMOP CDM v5.5 synthetic DB)"]
  end

  subgraph D2E["Optional Low-Code Pathway (namespace: data2evidence)"]
    Trex["d2e-trex (v0.19-beta, experimental)"]
    D2EDB["d2e-postgres"]
  end

  Browser -->|HTTPS| Traefik
  Traefik -->|"/jh-auth/{authorize,callback,ares-login}"| Auth
  Traefik -->|"/atlas/"| Atlas
  Traefik -->|"/WebAPI/"| WebAPI
  Traefik -->|"/ares/ (ForwardAuth -> /verify)"| Ares
  Atlas --> WebAPI
  WebAPI --> WebAPIDB
  WebAPI -->|omop_webapi| CDMDB
  WebAPI -.->|split-horizon OIDC| Auth
  Auth -->|OAuth2 /hub/api/user| Hub["JupyterHub (jupyter/hub:8081)"]
  Desktop -->|TCP 5432 read-only omop_reader| CDMDB
  Trex --> D2EDB
  Trex -.->|optional shared CDM| CDMDB
```

### Key architectural choices

1. **Two isolated PostgreSQL instances (`omop-webapi-postgres` vs `omop-cdm-postgres`):**
   - `omop-webapi-postgres` holds WebAPI users, roles, sessions, and `source_daimon`
     credentials. Its NetworkPolicy allows ingress **only** from `omop-webapi`,
     bootstrap Jobs, and the backup CronJob. Notebook pods can never reach it.
   - `omop-cdm-postgres` holds the shared OMOP CDM v5.5 database (`omop_cdm`,
     schemas `cdm`, `vocab`, `results`, `scratch`) with `REVOKE TEMP ON DATABASE`
     from `PUBLIC` and four least-privilege roles:
     - `omop_etl`: schema owner for operator seeding, DDL, and ETL jobs only.
     - `omop_webapi`: read-only on `cdm`/`vocab`, write on `results`/`scratch`
       (with `temp_file_limit` and connection caps; note `statement_timeout` is a
       session default that a role can raise via `SET statement_timeout`, so pair
       with monitoring/watchdog if untrusted queries are expected).
     - `omop_d2e` (created when `cdmPostgres.allowData2Evidence: true`):
       read-only on `cdm`/`vocab` with its own isolated `d2e` schema so
       Data2Evidence never shares credentials or sessions with WebAPI.
     - `omop_reader`: read-only via PostgreSQL `GRANT`/`REVOKE` (no `INSERT`,
       `UPDATE`, `DELETE`, `CREATE`, or `TEMP` grants; `default_transaction_read_only = on`
       is only a convenience safeguard) on `cdm` and `vocab` (excluding `results`
       by default unless `cdmPostgres.allowReaderResults: true`). Because
       PostgreSQL allows ordinary roles to run `ALTER ROLE CURRENT_USER PASSWORD`
       and inspect sibling sessions under the same login, shared `omop_reader`
       is intended for trusted synthetic-data training cohorts only—use
       per-user roles or a credential broker if stricter multi-tenant isolation
       is required. On shared multi-domain clusters, set
       `cdmPostgres.jupyterPodLabels` to restrict DB NetworkPolicy reachability
       to OMOP-labelled notebook pods.
2. **Single dedicated host (`omop.<global.domain>`):**
   - ATLAS 3 (`/atlas/`), WebAPI 3 (`/WebAPI/`), Ares (`/ares/`), and the
     JupyterHub OIDC broker (`/jh-auth/`) share one dedicated hostname (never
     the JupyterHub root host).
   - Separate Ingress objects (`omop-jh-auth`, `omop`, `omop-ares`) ensure
     Traefik's `ForwardAuth` middleware protects `/ares/` without wrapping
     `/jh-auth/callback` or `/jh-auth/ares-login`.
   - WebAPI 3.0.2 uses native split-horizon discovery
     (`SECURITY_AUTH_OIDC_URL` = public issuer, `SECURITY_AUTH_OIDC_INTERNALURL`
     = ClusterIP `http://omop-jh-auth:8080/jh-auth`), keeping `/token`,
     `/.well-known/*`, and `/verify` off public Ingress by default.
   - WebAPI 3.0.2 exchanges OIDC logins into a short-lived One-Time Code (OTC)
     redirect (`?code=<uuid>`) rather than placing a JWT in URL fragments/logs.
3. **Training-pathway feature toggles (Broadsea/ATLAS 3, Data2Evidence, or both):**
   - `omop.enabled`: deploys `charts/omop` (with per-component toggles
     `cdmPostgres.enabled`, `atlas.enabled`, `ares.enabled`).
   - `data2evidence.externalUrl`: recommended today when hosting Data2Evidence
     via the official `d2e` CLI on a dedicated VM—injects
     `SCIDESKTOP_DATA2EVIDENCE_URL` into user desktops without running beta
     containers inside Kubernetes.
   - `data2evidence.enabled`: experimental opt-in `charts/data2evidence` chart
     targeting Data2Evidence `v0.19.0-beta` (Trex-native IdP, excluding legacy
     Logto and Docker-socket dataflow workers). Public Ingress is hard-blocked
     until `experimental.acknowledgeBetaPublicIngress: true` is explicitly set
     after private port-forward verification.
4. **Shared read-only storage mounts (`charts/mounts` + `charts/jupyter`):**
   - `omopStorage.vocabularies` -> `OMOP_VOCAB_DIR=/omop/vocabularies`
   - `omopStorage.usagiIndex` -> `USAGI_INDEX_DIR=/data/omop/usagi-index`
   - `omopStorage.etlData` -> `OMOP_ETL_DATA_DIR=/data/omop/etl-source`
   - `omopStorage.jdbcDrivers` -> `WHITERABBIT_EXTRA_JDBC_DIR=/data/omop/jdbc-drivers`
   - `omopStorage.agentAssets` -> `OMOP_AGENT_ASSETS_DIR=/omop/agent-assets`
     (strict RO mount, owned `0:0`, `go-w`; `39-omop-runtime.sh` auto-discovers
     `omop-config.toml` or validates an explicit `oaConfigPath` `.toml` inside
     this directory; pair with opt-in `omop.agents.enabled: true` +
     `groundworkersTransport: stdio` + optional `groundworkersVersion` when
     enabling the Phase 2 Groundworkers stdio MCP pilot—default OFF)
   - `omopStorage.scigetCatalog` -> optional `omop-sciget-catalog` ROX PVC
     consumed by `jupyter.offlineScigetCatalog` for `egressLockdown` sessions
   - Always mounted `readOnly: true` (enforcing `ST_RDONLY` as required by
     `omopdesktop`'s `39-omop-runtime.sh`). Multi-node clusters MUST back these
     with NFS (`nfs.server`/`nfs.path`), S3 CSI (`s3.bucketName`, which
     automatically enables `aws-mountpoint-s3-csi-driver` via `charts/apps`),
     an RWX/ROX StorageClass, or a pre-provisioned `existingClaim`
     (`createPvc: false`). Single-node RWO block storage (such as Cinder
     `standard`) cannot be attached across multiple notebook nodes.
   - For clusters without an external NFS appliance or S3 bucket, enable
     `omop.sharedNfs.enabled: true` (with a fixed unused `sharedNfs.clusterIP`)
     to run an in-cluster read-only NFSv4 Ganesha server (`Only_Numeric_Owners = true`,
     `Graceless = true`, `Access_Type = RO`, `Root_Squash`, `nfs-server`
     mounting `/export` read-only, node-only `CiliumNetworkPolicy` on TCP 2049,
     and zero egress—always enforced regardless of `networkPolicy.enabled`)
     backed by a retained `omop-shared-nfs-data` PVC. Because Ganesha sets
     `Pseudo = /` over `/export`, wire `omopStorage` paths relative to `/` (never
     `/export/...`) and do **not** enable `writerPvc` against this read-only
     export:
     ```yaml
     omopStorage:
       onlyForImages: ["ghcr.io/scigetorg/omopdesktop"]
       vocabularies:
         enabled: true
         nfs: { server: 172.24.20.50, path: /vocabularies }   # not /export/vocabularies
       usagiIndex:
         enabled: true
         nfs: { server: 172.24.20.50, path: /usagi-index }
       etlData:
         enabled: true
         nfs: { server: 172.24.20.50, path: /etl-source }
       jdbcDrivers:
         enabled: true
         nfs: { server: 172.24.20.50, path: /jdbc-drivers }
     ```
     To seed or update data, run a root operator Job in namespace `omop`
     co-located on the same node via `podAffinity` (`app: omop-shared-nfs`)
     mounting `omop-shared-nfs-data` directly, and ensure all published files
     are owned by `0:0` and world-readable (`chmod -R a+rX`, no symlinks under
     `/jdbc-drivers`) so `Root_Squash` and `39-omop-runtime.sh` checks pass.
   - For external NFS-backed mounts (`nfs.server`/`nfs.path`), set `writerPvc.enabled: true`
     to provision a separate read-write producer PV/PVC on the same NFS export in
     namespace `omop` (`<claimName>-rw`, never in `jupyter`, requires
     `omop.enabled: true`) for operator staging Jobs (`usagi-build-index`, Athena
     vocabulary or ETL dataset sync).
   - On multi-domain clusters, set `omopStorage.onlyForImages` (for example
     `["ghcr.io/scigetorg/omopdesktop"]`) so a missing OMOP PVC never blocks
     non-OMOP users from spawning, and mount env vars are injected only into
     matching OMOP pods.
5. **Scoped `0600` `PGPASSFILE` & `omop-runtime` env contract:**
   - When `omop.cdmPostgres.allowJupyterNotebooks: true` and
     `jupyterCredentialsSecretName` is set, the `omop-mounts` KubeSpawner hook
     delivers the read-only `omop_reader` credential via a hardened non-root
     `omop-pgpass-init` initContainer writing a `0600` memory-backed
     `PGPASSFILE=/run/omop-pgpass/pgpass` (mounted `readOnly: true` on the
     `notebook` container, with zero `PGPASSWORD` env var leakage; relies on
     the singleuser pod's `fsGroup: 100` so the `0440` Secret volume is readable
     by the initContainer). `omopdesktop`'s
     `39-omop-runtime.sh` automatically propagates `APPTAINERENV_PGPASSFILE` and
     binds the file `:ro` into Apptainer NeuroContainers (`ohdsihades`, `dbt`,
     `postgresanalytics`).
   - On multi-domain clusters, set both `omop.cdmPostgres.onlyForImages` and
     `omop.cdmPostgres.jupyterPodLabels` (e.g. `omop-access: "true"`) so only
     matching OMOP pods receive DB credentials, pod labels, and NetworkPolicy
     reachability to `omop-cdm-postgres:5432`.
   - `charts/apps/templates/jupyter.yml` also injects `WEBAPI_URL`,
     `OMOP_CDM_VERSION`, and optional `SCIDESKTOP_HECATE_URL` /
     `SCIDESKTOP_SHINY_URL` alongside `SCIDESKTOP_ATLAS_URL`,
     `SCIDESKTOP_ARES_URL`, and `SCIDESKTOP_DATA2EVIDENCE_URL`.

## Secrets setup (SOPS wrapper mode OR external Secret)

`charts/apps/templates/omop.yml` and `charts/apps/templates/data2evidence.yml`
never inline plaintext secrets into ArgoCD `Application` CRs. Choose **exactly
one** secret source (setting both or neither fails Helm render):

- **Mode A (SOPS / `helm-secrets` wrapper mode):** Set `useSecretsFile: true`
  and leave `existingSecret: ""`. Encrypt `clusters/<name>/secrets/omop.yaml`
  in your private fleet repository with SOPS. `charts/omop/templates/sops-guard.yml`
  aborts rendering if an undecrypted `sops:` block reaches Helm.
- **Mode B (Externally managed Secret):** Set `existingSecret: omop-secrets`
  and leave `useSecretsFile: false` (default). Apply Secrets out of band before
  enabling the chart.

### Required Secret keys

1. **Namespace `omop` (`omop-secrets`):**
   - CDM DB (`cdmPostgres.enabled`): `cdm-postgres-admin-password`,
     `cdm-etl-password`, `cdm-webapi-password`, `cdm-reader-password`
   - WebAPI/ATLAS (`atlas.enabled`): `webapi-postgres-admin-password`,
     `webapi-admin-password`, `webapi-app-password`, `webapi-jwt-secret`
     (>= 32 random bytes; never use WebAPI's upstream dev default)
   - JupyterHub OIDC/ForwardAuth (`jupyterhubAuth.enabled`):
     `jh-oauth-client-secret`, `jh-bridge-state-secret`, `oidc-client-secret`,
     `oidc-signing-key-pem` (unencrypted RSA-2048+ PEM private key; all four
     secrets must be distinct)
2. **Namespace `jupyter` (`omop-oauth-secret`):**
   - Key `client-secret` matching `omop/omop-secrets` key `jh-oauth-client-secret`.
   - **Ordering requirement:** Apply `jupyter/omop-oauth-secret` **before**
     enabling `omop.jupyterhubAuth.enabled: true`, otherwise the JupyterHub Hub
     pod will fail to start (matching `webknossos` and `openmetadata` OAuth
     behavior—do not enable `omop.jupyterhubAuth.enabled` in git until the
     Secret is present in `jupyter`).
3. **Namespace `jupyter` (optional `omop-cdm-reader-secret`):**
   - Key `cdm-reader-password` matching `omop/omop-secrets` key
     `cdm-reader-password` (referenced with `optional: true` so a missing secret
     never blocks notebook spawns).

Generate signing keys and random secrets on a trusted operator workstation:

```bash
# RS256 OIDC broker signing key (standard RSA-2048+ PEM)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048

# Random 32-byte secrets (run separately for each password/secret key)
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

### Secret rotation on existing PVCs

PostgreSQL entrypoint scripts (`/docker-entrypoint-initdb.d/`) run only on an
empty PVC. When rotating database passwords on existing volumes:
1. Update the Secret(s) (`omop/omop-secrets`, `jupyter/omop-cdm-reader-secret`,
   `data2evidence/data2evidence-secrets`).
2. For `omop-cdm-postgres`, bump `cdmPostgres.bootstrapJob.revision` with
   `bootstrapJob.enabled: true` (idempotently runs `ALTER ROLE ... PASSWORD`)
   and bump `atlas.sourceRegisterJob.revision` if `cdm-webapi-password` rotated.
3. For `omop-webapi-postgres` and `d2e-postgres`, apply `ALTER ROLE ... PASSWORD`
   via `kubectl exec` as `postgres`, then roll affected Deployments
   (`omop-webapi`, `omop-jh-auth`, `d2e-trex`, `jupyter/hub`).

## Safe two-step rollout

### Step 1: Private bootstrap (`ingress.enabled: false`, `ares.ingress.enabled: false`)

1. Ensure `charts/argo` has synced the updated `workloads` `AppProject`
   (including `omop` and `data2evidence` destinations).
2. Provision Secrets in `omop` (and `jupyter/omop-oauth-secret` before Step 2).
3. Enable `omop.enabled: true` with `ingress.enabled: false` and
   `ares.ingress.enabled: false`. All workload NetworkPolicies default-deny
   cluster ingress.
4. Verify WebAPI and ATLAS privately over `kubectl port-forward`:
   ```bash
   kubectl -n omop port-forward svc/omop-webapi 8080:8080
   curl -fsS http://127.0.0.1:8080/WebAPI/info
   ```
5. Load OMOP CDM v5.5 DDL + synthetic training data (MIMIC-IV demo in OMOP or
   Eunomia) as `omop_etl`, run `cdmPostgres.bootstrapJob.enabled: true` (if
   reconciling roles on an existing PVC), and run
   `atlas.sourceRegisterJob.enabled: true` to register `OMOP_CDM_V55` in WebAPI.

### Step 2: Publish HTTPS ingress + JupyterHub SSO

1. Point DNS A record for `omop.example.org` at the Traefik LoadBalancer IP.
2. Confirm `jupyter/omop-oauth-secret` exists in namespace `jupyter`.
3. Set `omop.ingress.enabled: true`, `omop.ares.ingress.enabled: true`,
   `omop.jupyterhubAuth.enabled: true`, and `omop.auth.adminLogins` using exact
   namespaced principals (`aaf:<email>` or `github:<username>`).
4. Verify:
   - Unauthenticated `GET https://omop.example.org/WebAPI/source/sources` fails
     closed (`401`).
   - Unauthenticated `GET https://omop.example.org/ares/` redirects to
     `/jh-auth/ares-login`, and XHR requests (`Accept: application/json`) receive
     `401`.
   - ATLAS 3 OIDC sign-in works for AAF and approved GitHub users, rejects
     unapproved/revoked Hub users, and isolates user cohorts/concept sets when
     `auth.defaultGlobalReadPermissions: false`.
   - With a signed-in Hub session and no ATLAS session, open
     `https://omop.example.org/atlas/#/cohorts`. Confirm the browser returns
     to the cohort list without a provider click. Check that the one-time
     code exchange, `/WebAPI/user/me`, and cohort request succeed. Repeat
     after the ATLAS session expires and check that explicit logout leaves
     the tab signed out.

When JupyterHub SSO is enabled, Caddy adds a same-origin script to the ATLAS
HTML shell. On a WebAPI `401`, it starts sign-in only if WebAPI lists OpenID
as the sole provider. ATLAS handles the callback and restores the route saved
in the tab's session storage. Automatic attempts are limited to one per minute
per tab. Failed callbacks leave manual sign-in available. Database login and
the SciDesktop launch URL are unchanged.

### Browser checks for image upgrades

The chart adds local styles to the ATLAS and Ares pages and keyboard support
to the Strategus sidebar through `htmlHeader`. These depend on the
markup in the pinned images. After an upgrade, check a desktop and a narrow
phone viewport with a signed-in account.

- In ATLAS, open the navigation and account menus with the keyboard. A long
  account name should wrap within the header.
- In Ares, open a populated network overview. The source and release controls
  should stay visible. Only wide tables should need horizontal scrolling.
  Run `ARES_BROWSER_CHECK=1 bash images/ares/smoke.sh <ares-image-ref>` from
  the repository root for a local check with empty and sample report data.
- In the Strategus viewer, Tab should skip a closed sidebar. Open it with
  the keyboard, select a report, then press Escape from the mobile menu.
  Focus should return to the menu button.

## Building shared reference assets, repeatable operator Jobs & benchmarking

- **Idempotent CDM DDL / vocabulary / fixture seeding (`cdmPostgres.seedJob`):**
  Runs as `omop_etl` (`cdm-etl-password`), creates pinned OMOP CDM v5.5 DDL via
  `CommonDataModel::executeDdl`, canonicalizes all 13 CDM v5.5 vocabulary
  tables (including `pack_content`, `concept_metadata`, and
  `concept_relationship_metadata`) into `vocab` with read-compatible views in
  `cdm` (reconciling existing PVCs safely), optionally loads Athena TSV
  vocabularies (`dataset: vocab-from-shared-nfs` or `vocab-from-pvc`, enforcing
  an optional `vocabularyAllowlist` across `VOCABULARY.csv`, `CONCEPT.csv`, and
  loaded tables), the pre-baked offline Eunomia `GiBleed` fixture
  (`dataset: eunomia-gibleed`, zero internet egress), or any manifest-verified
  synthetic CSV bundle (`dataset: cdm-csv-from-pvc` requiring `manifest.json`
  with `classification: "synthetic-and-open-only"`, SHA-256 checksums, atomic
  `psql \copy`, and v5.3->v5.5 column mapping for MIMIC-IV demo OMOP). Builds
  standard OMOP vocabulary PK/B-tree and `pg_trgm` GIN search indexes
  (`idx_concept_name_trgm`, `idx_concept_code_trgm`,
  `idx_concept_synonym_name_trgm`), syncs `cdm_source.vocabulary_version` and
  `cdm_version_concept_id` from `vocab`, and records `seed_revision`,
  `seed_completed`, and `loaded_vocabularies` in `cdm.sciget_vre_metadata`.
  Bump `cdmPostgres.seedJob.revision` to re-run. See
  [Visit linkage and vocabulary integrity](#visit-linkage-and-vocabulary-integrity).
- **Per-learner ETL teaching workflow (`dbt-synthea`, `ETL-Synthea`):**
  Keep the central `omop-cdm-postgres` database read-only (`omop_reader`) for
  notebook pods. Stage raw ETL teaching source CSVs, prebuilt read-only
  `vocab.duckdb`, and offline `dbt-synthea`/`dqdbt` packages under
  `omopStorage.etlData` (`/data/omop/etl-source`), and have learners write into
  isolated per-user targets inside their desktop session (local DuckDB for
  `dbt-synthea`, or user-space loopback PostgreSQL via `postgresanalytics` on
  `127.0.0.1:5433` for `ETL-Synthea`, WhiteRabbit scans, and DQD).
- **Repeatable Usagi index builder (`usagiIndexJob`):**
  Air-gapped Job (`ingress: []`, `egress: []`) using digest-pinned
  `ghcr.io/neurodesk/usagi:1.4.3`. Builds the Usagi BerkeleyDB/Lucene index
  into a sibling staging directory, smoke-tests it with
  `usagi-build-index --search`, applies `0:0` + `a+rX,go-w`, and swaps entries
  in-place into `omop-shared-nfs-data:/export/usagi-index` (`useSharedNfs: true`)
  or an external NFS `writerPvc` (`useSharedNfs: false`) without replacing the
  mounted directory inode. Download only licensed/approved vocabularies from
  Athena (confirm licensing with Adelaide University for SNOMED CT-AU, AMT,
  ICD-10-AM/ACHI).
- **Repeatable ETL vocabulary DuckDB builder (`etlAssetsJob`):**
  Air-gapped Job (`ingress: []`, `egress: []`) reusing digest-pinned
  `images.ohdsihades` to build a read-only `vocab.duckdb` from staged Athena
  vocabularies (`useSharedNfs: true` -> `/export/etl-source/vocab.duckdb`, or
  external `vocabPvcName` + `etlDataPvcName`). Enforces optional
  `vocabularyAllowlist`, preserves string code columns (such as leading-zero
  `concept_code`) as `VARCHAR`, runs `CHECKPOINT`, smoke-tests in `read_only`
  mode, sets `0:0` / `0444`, and publishes atomically without replacing the
  mounted directory inode.
- **Repeatable Groundworkers agent assets Job & governed LLM egress (`agentAssetsJob`, `jupyter.egressLockdown.llmEgress`):**
  Air-gapped `agentAssetsJob` (`ingress: []`, `egress: []`) stages a read-only
  `oa-configurator` `StackConfig` `omop-config.toml` (`0:0`, `0444`, without
  passwords—using session `PGPASSFILE`) into
  `omop-shared-nfs-data:/export/agent-assets/` (or an external writer PVC) for
  the opt-in Phase 2 Groundworkers stdio MCP pilot; bump
  `agentAssetsJob.revision` after config changes. When an institution approves
  a specific LLM gateway under `jupyter.egressLockdown`, enable
  `jupyter.egressLockdown.llmEgress` with explicit
  `acknowledgeGovernanceReview: true`, narrow `allowedCidrs` (IPv4 `>= /16`,
  IPv6 `>= /32`), and `requiredPodLabels` matching the labels stamped by
  `omop.cdmPostgres.jupyterPodLabels` (e.g. `omop-access: "true"`, or explicit
  `allowAllSingleuserPods: true`); keep `allowedMirrorCidrs` strictly for
  internal package mirrors.
- **Production Ares reporting Job (`ares.indexerJob` + `omop_ares` role):**
  `charts/omop/values.yaml` pins the compiled Ares SPA image
  (`ghcr.io/scigetorg/sciget-cloud/ares`, built from `images/ares/Dockerfile`)
  and the OTC-patched WebAPI image (`ghcr.io/scigetorg/sciget-cloud/webapi`,
  built from `images/webapi/Dockerfile`). Run Achilles, DataQualityDashboard,
  and AresIndexer via `ares.indexerJob` (inside namespace `omop` with write
  access to `omop-ares-data`). The Job authenticates strictly as `omop_ares`
  (`cdm-ares-password` only; never receives `cdm-etl-password`—seed the CDM via
  `cdmPostgres.seedJob` first) and runs `charts/omop/files/ares_index.R`
  against digest-pinned `images.ohdsihades`. Use `scripts/omop/cdm_compat_probe.R`
  to inspect native v5.5 support when evaluating `ohdsihades` bumps; `ares_index.R`
  defaults `dqdFailurePolicy: fail` so broken DQD runs abort before atomic
  publish and preserve the last good Ares reports. After indexing, initialize
  WebAPI's cohort tables as described in
  [WebAPI results tables and cohort deletion](#webapi-results-tables-and-cohort-deletion),
  apply `/WebAPI/ddl/achilles` as `omop_webapi`, and call
  `/WebAPI/source/refresh`. `omop-ares` mounts `omop-ares-data` read-only at
  `/var/lib/ares-data` and serves it under `/ares/data/` (blocking dot-paths).
- **Opt-in shared `OhdsiShinyModules` results viewer (`omop.shiny`):**
  For personal development, learners can launch local `ohdsi-shiny` inside
  `omopdesktop`. To publish curated aggregate study results to authenticated
  users at `https://<domain>/shiny/`, enable `omop.shiny.enabled: true` and
  `omop.shiny.ingress.enabled: true` (reuses digest-pinned `images.ohdsihades`,
  mounts operator-approved results read-only via `resultsPvcName`, denies
  egress by default unless `connectResultsDb: true` with the read-only
  `omop_shiny` role, and fails closed behind JupyterHub ForwardAuth). Mutually
  exclusive with external `omop.shinyUrl`. Because `omop.shiny` shares origin
  `domain` with ATLAS/WebAPI, keep `shiny.resultsPvcName` strictly
  operator-write-only (never user-writable).
- **Measured OMOP CDM v5.5 compatibility (`ohdsihades:1.23.0` / `R 4.6.2`):**
  Verified via `scripts/omop/cdm_compat_probe.R` and live PostgreSQL 16 seeding:
  - `CommonDataModel 1.1.0`: native `5.3`, `5.4`, `5.5` (including `pack_content`, `concept_metadata`, `concept_relationship_metadata`).
  - `DataQualityDashboard 2.9.1`: native `5.2`, `5.3`, `5.4`, `5.5` CSV check definitions (`dqdCdmVersion: auto` selects `5.5`).
  - `Achilles 1.7.2`: runs via `5.4` compatibility adapter (`achillesCdmVersion: auto` selects `5.4` until upstream adds native `5.5`).
  - `Eunomia 2.2.0`: pre-baked `/opt/ohdsi/eunomia/GiBleed_5.5.sqlite` bundled offline.
  - `ATLAS 3.0.2` / `WebAPI 3.0.2`: compatible with v5.5 schemas (`cdm`, `vocab`, `results`, `scratch`).
- **Job upgrade note:** Kubernetes Job pod templates are immutable; clusters
  that already hold `omop-cdm-seed-1`, `omop-ares-indexer-1`, or
  `omop-webapi-source-register-1` must bump their `*.revision` in fleet config
  before syncing updated Job specs.
- **Namespace default-deny NetworkPolicy:**
  When `networkPolicy.enabled=true` (default), `omop-default-deny` blocks all
  ingress and egress for pods in namespace `omop` unless explicitly selected by
  a workload policy (including `omop-acme-http01-solver` for cert-manager
  HTTP-01 renewal). Ad-hoc operator pods launched directly inside `omop` will
  have no DNS or egress; use the chart's dedicated Jobs
  (`cdmPostgres.bootstrapJob`, `cdmPostgres.seedJob`, `atlas.sourceRegisterJob`,
  `ares.indexerJob`, `usagiIndexJob`) or `kubectl port-forward` for maintenance.
- **WebAPI vocabulary search benchmark (`scripts/omop/bench_vocab_search.py`):**
  Before benchmarking, run with `--smoke-test`, the registered `--source-key`
  and the authenticated session supplied via the existing token environment
  variable. This checks anonymous denial and requires hits for both aspirin
  and diabetes. In ATLAS, repeat both searches after SSO and inspect concept
  details. The SSO helper resolves the demo placeholder only when WebAPI
  returns one vocabulary-capable source. Explicit source selections stay intact.

  Benchmarks WebAPI `/vocabulary/<sourceKey>/search` (or direct PostgreSQL
  `pg_trgm` queries) across workshop concurrency levels and evaluates the
  `p95 > 2000 ms` trigger before deciding whether Solr or Hecate is needed:
  ```bash
  WEBAPI_BEARER_TOKEN="<jwt>" python3 scripts/omop/bench_vocab_search.py \
    --base-url https://omop.example.org/WebAPI \
    --source-key OMOP_CDM_V55 \
    --concurrency 1,5,10,25 --requests-per-worker 10
  ```
- **Offline `sciget` catalog mirror (`jupyter.offlineScigetCatalog`):**
  For `egressLockdown` sessions (where singleuser pods cannot reach
  `apps-catalog.scigetorg.workers.dev`), build a flat offline mirror with
  `scripts/omop/sync_sciget_catalog_mirror.py`:
  ```bash
  python3 scripts/omop/sync_sciget_catalog_mirror.py \
    --domains omop,datascience \
    --output-configmap /tmp/omop-sciget-catalog.yaml
  kubectl apply -f /tmp/omop-sciget-catalog.yaml
  ```
  Then enable `jupyter.offlineScigetCatalog` (`existingConfigMap: omop-sciget-catalog`
  or `existingClaim: omop-sciget-catalog` backed by `omop-shared-nfs:/sciget-catalog`).
  On multi-domain clusters, set `jupyter.offlineScigetCatalog.onlyForImages`
  (e.g. `["ghcr.io/scigetorg/omopdesktop"]`) so non-OMOP desktop profiles keep
  their own `/etc/sciget/catalogs.json`.
  The KubeSpawner hook mounts the catalog read-only at
  `/etc/sciget/offline-catalog` and overrides `/etc/sciget/catalogs.json` via
  `subPath` so `sciget refresh`, `sciget find`, and CVMFS container launches
  work with zero pod egress.

## WebAPI results tables and cohort deletion

When a user deletes a cohort, WebAPI 3.0.2 removes its rows from the results
schema in one batch. That batch also deletes from `heracles_results`,
`heracles_results_dist` and `heracles_heel_results`, which
`/WebAPI/ddl/results` stopped creating in 3.x. If one of them is missing,
PostgreSQL rolls back the whole batch. WebAPI logs `Error deleting results for
cohort` and still reports the job as `COMPLETED`. The CDM init script creates
the three tables, with the DDL from WebAPI 2.15.1, owned by `omop_webapi`.

**New deployment.** The init script runs on the empty volume. After WebAPI
starts, run `kubectl -n omop port-forward svc/omop-webapi 8080:8080` in a
separate terminal. Wait for the forwarding message. In a private working
directory, use an authenticated WebAPI token to generate the remaining DDL
and apply it as `omop_webapi`. This example assumes the default schema names.

```bash
set -euo pipefail
printf 'Authorization: Bearer %s\n' "${WEBAPI_BEARER_TOKEN:?}" | curl -fsS -H @- \
  'http://127.0.0.1:8080/WebAPI/ddl/results?dialect=postgresql&schema=results&vocabSchema=vocab&initConceptHierarchy=true' \
  > results.sql
sed -E -e '/heracles_periods/Id' -e 's/^CREATE INDEX /CREATE INDEX IF NOT EXISTS /' results.sql |
  kubectl -n omop exec -i deploy/omop-cdm-postgres -- \
    psql -X -1 -v ON_ERROR_STOP=1 -U postgres -d omop_cdm -c 'SET ROLE omop_webapi' -f -
```

Stop the port forward when finished. The filter skips index creation for
`heracles_periods`, a table that WebAPI 3 neither creates nor uses.
To repeat the command later, set
`initConceptHierarchy=false`. Otherwise it truncates and rebuilds
`results.concept_hierarchy`.

**Existing database.** Do not rerun the seed Job or the command above. Set
`cdmPostgres.bootstrapJob.enabled: true` and bump
`cdmPostgres.bootstrapJob.revision`. The Job creates only what is missing and
keeps existing tables and rows. It also reapplies the chart's roles, grants and
passwords from the current Secret, as on every run. WebAPI and PostgreSQL do not
restart.

Rows left by earlier deletions stay in place. To list cohort ids for review,
compare `SELECT DISTINCT cohort_definition_id FROM results.cohort` in `omop_cdm`
with `SELECT id FROM webapi.cohort_definition` in the WebAPI database.

Verify that the cohort's rows are gone even when the job reports success.
To test this path against the pinned images, run
`OMOP_DOCKER_TESTS=1 python3 -m unittest charts/omop/tests/test_omop_cohort_cleanup.py`.

## Phase 1 egress lockdown & download-blocking boundaries

Per the OMOP VRE briefing, downloads are blocked until Phase 2 security
controls (local transfer agents, provenance tracking, perimeter governance)
arrive in early 2027. Be explicit about what Phase 1 Kubernetes controls do and
do **not** enforce:

- **`jupyter.egressLockdown.enabled: true` (enforced by CNI NetworkPolicy):**
  - Requires a NetworkPolicy-enforcing CNI (`cilium` or `calico`; fails closed
    otherwise).
  - Omits `charts/security/assets/cryptonetpol/NetworkPolicy.yml` and enforces
    `nonPrivateIPs: false`, `privateIPs: false`, `cloudMetadataServer: false`,
    and zero `0.0.0.0/0` egress rules on `singleuser-server` pods.
  - Allows only CoreDNS, Hub/Proxy, `omop-cdm-postgres:5432`, optional Traefik
    HTTPS (`allowTraefik: true` for reaching cluster-hosted ATLAS/Ares from the
    desktop browser—note this also permits reaching other apps exposed on the
    same Traefik instance), and optional internal package mirror CIDRs
    (`allowedMirrorCidrs` for an approved internal CRAN/GitHub mirror—never
    allowlist public GitHub IPs, which are an upload channel).
  - Residual network risk: DNS exfiltration via CoreDNS remains possible unless
    paired with DNS inspection/RPZ in Phase 2.
- **`jupyter.disableDownloadUI.enabled: true` (casual-download UI friction):**
  - Disables JupyterLab file downloads and notebook exports via a read-only
    `page_config.json` mount, optionally blocks raw `/files/` and `/nbconvert/`
    routes (`blockFileRoutes: true`), and exports `SCIDESKTOP_DISABLE_DOWNLOADS=true`
    and `NEURODESKTOP_DISABLE_DOWNLOADS=true`.
  - In `scidesktop`/`omopdesktop` builds that include Selkies download-gating
    (`scigetorg/scidesktop#182`), those variables strip `download` from
    `SELKIES_FILE_TRANSFERS` and lock printing, the Selkies file sidebar, and
    binary clipboard transfers off. Even then, JupyterLab requires
    `/api/contents` to operate, terminals and R/Python kernels print output to
    the browser, and text clipboard or screen capture cannot be prevented by
    pod config alone. Keep Phase 1 strictly limited to synthetic and open data
    until Phase 2 perimeter controls land.

### Scoped training controls

On shared hubs, give the OMOP profile its own image name. Set
`jupyter.disableDownloadUI.onlyForImages` to that repository. An empty list
keeps the legacy hub-wide scope. The hook mounts the Lab policy and sets
desktop transfer flags only in matching pods. Changes take effect on new spawns.

```yaml
jupyter:
  disableDownloadUI:
    enabled: true
    onlyForImages: [ghcr.io/scigetorg/omopdesktop]
    blockFileRoutes: true
omop:
  atlas:
    blockDownloads: true
```

The Lab policy disables file downloads and notebook exports. The optional
server policy rejects raw `/files/` and `/nbconvert/` requests, including inline
files linked through those routes. Both Jupyter server policies rely on normal
config discovery. Images that start Jupyter Server with an explicit
`--config` file, such as the separate AI Ready image, skip the mounted server
config. Do not assume these routes are blocked there. The download policy
sets the complete `ServerApp.extra_services` list. Check for image-specific
services before adding an image to the policy and run the
[desktop release check](omop-vre-workshop.md#check-a-desktop-image).
The ATLAS policy hides the chart and CSV
controls and uses the browser sandbox to block downloads from the page.
Check the browser after sign-in and verify a second desktop profile remains
unaffected. Contents API access, kernels, text clipboard and screenshots can
still transfer information. Use only synthetic and approved open data.

### Verification after an upgrade

Use the [workshop operator guide](omop-vre-workshop.md) to stage a fresh copy
and run the passing, deliberately failing and corrected dbt exercises. For the
low-code pathway follow the [Data2Evidence guide](../charts/data2evidence/README.md)
and run [the portal checks](../scripts/omop/verify_d2e.py) with a researcher
identity. A portal without Prefect can display existing data, but it has no
quality or characterization job history. Check the published reports in Ares.

For ATLAS, start at the home page in a fresh signed-in session with a trainee
account that can read the source and create concept sets. Search for aspirin,
check the record and person counts, create a set for concept 19059056 and
open **Included** without refreshing. Confirm the set appears once and remove
only the test record. Check the source permissions if search returns 403.

The reporting job uses one DQD worker because version 2.9.1 fails during
connection cleanup with multiple workers. The configured worker count still
applies to Achilles. Reindex with a fresh job revision after seeding.
The default `ares.indexerJob.cohortSource: cdm` reads curated CDM cohorts.
On the synthetic GiBleed training instance, choose `training-aspirin` to
report each person's first exposure to concept 19059056. This builds a
temporary cohort for the reporting connection and leaves shared cohort
tables untouched. The expected population is 1,927 distinct people.
Use `none` to disable publication. Choose `results` only when all Ares users
may see summaries of the ATLAS cohorts in that schema. Keep a positive
`smallCellCount` for suppression. A release without eligible cohorts cannot
demonstrate a working drilldown.

The chart pins the patched [Ares image](../images/ares/Dockerfile) by digest.
Check for an older image override in the deployment. When refreshing only
reports on an unchanged dataset with populated Achilles tables, set
`ares.indexerJob.runAchilles: false`. The Data2Evidence count view depends
on those tables and can block their replacement. After a data refresh,
coordinate rebuilding Achilles and the dependent
[counts](../scripts/omop/d2e_counts.sql) before accepting the reports.
Run [the verification script](../scripts/omop/verify_vre_e2e.py) with
`--require-auth --require-dqd` and add `--check-ares-cohorts` when cohorts are
expected. Confirm the newest release in the browser and compare the cohort
size to the distinct subject count. A skipped cohort check still needs a
populated release for acceptance.

### Visit linkage and vocabulary integrity

The bundled GiBleed fixture (Eunomia, CDM 5.5) is incomplete upstream. Its
clinical events carry visit keys, but only 1,037 visits are included. The
missing visits cannot be recovered from the fixture, and the chart never
guesses them.

| Domain | Rows | Linked to a visit of the same person |
| --- | --- | --- |
| Conditions | 65,332 | 551 |
| Drug exposures | 67,707 | 217 |
| Procedures | 37,409 | 517 |
| Measurements | 44,053 | 6 |
| Observations | 1,477 | 157 |

Its vocabulary has 445 concepts and 3 `Maps to` rows. No record type concept is
included in any domain (for example 32020 for conditions), nor are the race and
ethnicity concepts used by `person`. Of 65,690 ancestor rows, 65,104 name a
concept that is absent, so descendant expansion is not usable for teaching.

**Every load is audited.** The seed Job checks visit linkage, person references,
concept coverage and `Maps to` rows inside the load transaction. It logs the
findings and saves them as `integrity_report` in `cdm.sciget_vre_metadata`.
Settings are under `cdmPostgres.seedJob.integrity`:

- `policy: report` (default) logs and loads. `policy: enforce` rolls back the
  load on any blocking finding. GiBleed cannot pass `enforce`.
- `minVisitLinkPercent` (default 90) is the share of rows per event table that
  must link to a visit of the same person.
- `danglingVisitKeys: nullify` sets keys that match no loaded visit to NULL and
  keeps the originals in `cdm.sciget_dangling_visit_keys`. This removes invalid
  references, so the DQD foreign key checks on those fields pass. It does
  **not** link more events. Do not read the higher DQD score as better linkage.

**Audit an existing install.** Set `dataset: integrity-check` and bump
`revision`. The Job runs read-only SQL with no DDL or writes. Alternatively run
`scripts/omop/check_cdm_integrity.sql` with psql as `omop_reader`.

**Existing training installs are never changed on upgrade.** To apply the same
key cleanup, take a backup and run `scripts/omop/reconcile_visit_keys.sql` as
`omop_etl`. It only plans by default, needs the expected person count, refuses
databases not marked `synthetic-and-open-only`, and has a `restore` action.
Rerun `ares.indexerJob` and rebuild any D2E cache afterwards.

**Teach visit-linked analysis** in one of two ways:

- Load a complete synthetic CDM with `dataset: cdm-csv-from-pvc` and
  `policy: enforce`. This repository does not supply such a bundle.
- For a small exercise on GiBleed, run `scripts/omop/training_visit_linked.sql`
  after `training_analysis.sql`. The view `training_analysis.visit_linked_event`
  holds the 1,448 linked events. `within_visit_dates` is false for 288 of them.
  The subset is not random, so do not use it for rates.

**Load the approved vocabulary.** The operator must obtain the Athena files and
confirm the licence terms. None are included here. On a database that already
holds the GiBleed vocabulary, back up, then use `dataset: vocab-from-shared-nfs`
or `vocab-from-pvc` with `force: true` and a new `revision`. This replaces the
vocabulary tables only. Set `force` back to `false` afterwards. Check in the
audit that the concepts used by the clinical data are now present.

**Keep Usagi on the same files.** The seed Job logs a fingerprint of the Athena
files and stores it as `vocab_source_sha256`. Set
`usagiIndexJob.expectedVocabSha256` to that value: the Job then stops before
publishing if its files differ. Each index includes `sciget-vocab-source.txt`
with the fingerprint and counts. The Eunomia dataset is not loaded from Athena
files and has no fingerprint, so compare the counts instead.

### Training exercises and report updates

Run `scripts/omop/training_analysis.sql` with psql as `omop_etl` on a seeded
synthetic database with default schema names. Run
`scripts/omop/check_training_analysis.sql` as `omop_reader`. The
`training_analysis` views expose selected fields, keep only standard valid
primary event concepts and omit orphan periods. Missing demographic, unit or
value concepts become NULL. The original CDM, including source values, stays
available to the same reader for data quality exercises. These views do not
enforce isolation or correct every limitation of the source fixture.

Copy `examples/omop-vre/workshop` to the shared ETL source volume as
`workshop-cdm55`. Follow its README to generate the Rabbit-in-a-Hat custom
target and build the two-table synthetic dbt exercise. The project uses local
DuckDB and built-in dbt tests. It does not install upstream dbt-synthea or dqdbt.

The reporting job resolves CDM version compatibility for Achilles and DQD
(`ares.indexerJob.achillesCdmVersion`, `ares.indexerJob.dqdCdmVersion`).
Achilles 1.7.2 requires the 5.4 SQL branches for analyses 1203 and 1900 on CDM
5.5. Quality failures remain in the report; with the default
`dqdFailurePolicy: fail`, SQL errors, missing output, or exceptions stop
publication before the atomic swap. Ares uses the published Achilles person
summary for the current release and leaves small-cell suppression intact.

Two mutually exclusive in-cluster Shiny report viewer options are supported
(in addition to an external `omop.shinyUrl`):

- **`omop.ares.shiny.enabled: true`** serves the reviewed aggregate report app
  in `charts/omop/files/shiny-app.R` at `/ares/shiny/` as a read-only sidecar
  in `omop-ares`, behind authenticated Ares ingress and network policies, with
  no database credentials.
- **`omop.shiny.enabled: true`** deploys a standalone `OhdsiShinyModules`/DQD
  viewer at `/shiny/` on the pinned `ohdsihades` image behind JupyterHub
  ForwardAuth, with optional read-only `results`-schema DB access via
  `omop_shiny`. Set `omop.shiny.persistence.enabled: true` and
  `omop.shiny.resultsJob.enabled: true` to provision a prune-protected
  `omop-shiny-results` PVC and run the in-cluster `omop-shiny-results-<rev>`
  Strategus job (`charts/omop/files/shiny_strategus.R`, connecting as
  `omop_ares`), which atomically publishes a versioned, data-only SQLite results
  database and `manifest.json` via `current.json` (zero executable code on the
  PVC). The `omop-shiny-script` ConfigMap (`charts/omop/files/run_shiny.R`,
  mounted read-only with a pod rollout checksum) validates `manifest.json` and
  the SQLite database before launching `OhdsiShinyAppBuilder` across 6 tabs
  (`About`, `DataSources`, `Cohorts`, `CohortDiagnostics`, `Characterization`
  including Incidence, and `Estimation`) with sanitized Shiny errors, and by
  default with zero DB credentials and zero egress (unless
  `omop.shiny.connectResultsDb: true` is explicitly opted in). Execution of
  custom operator-staged `app.R` files on an external PVC is disabled by
  default; opt in explicitly with `omop.shiny.allowCustomApp: true` (mutually
  exclusive with `omop.shiny.resultsJob.enabled: true`). Note that the packaged
  `DataQualityDashboard` fallback viewer intentionally renders SQL/error fields
  from `dq-result.json`, so curate DQD JSON before staging if those details
  should not appear in browsers.

The desktop launcher uses the configured URL (`SCIDESKTOP_SHINY_URL`). Both
options share an origin with ATLAS, so never mount user-writable app code.

## Backups and recovery

When `omop.postgresBackup.enabled: true`, the daily `omop-postgres-backup`
CronJob (`15 17 * * *` UTC) dumps both `omop-webapi-postgres` (`webapi`) and
`omop-cdm-postgres` (`omop_cdm`) as the `postgres` superuser in PostgreSQL
custom format (`--format=custom`), verifies every dump end-to-end with
`pg_restore --file=/dev/null`, publishes atomically, and prunes dumps older
than `retentionDays` only after verification succeeds.

> **Off-site durability:** `omop-postgres-backup` stores dumps on a cluster PVC
> (`omop-postgres-backup`). Replicate this volume off-site if you require
> disaster recovery beyond the cluster storage backend.

To inspect or test-restore a backup (mount the `omop-postgres-backup` PVC in an
ephemeral pod, since PostgreSQL pods themselves do not mount `/backups`):

```bash
kubectl -n omop run pg-restore-check --rm -it --restart=Never \
  --image=postgres:16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa \
  --overrides='{"spec":{"containers":[{"name":"pg-restore-check","image":"postgres:16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa","command":["bash","-c","ls -lh /backups && pg_restore --list $(ls -t /backups/omop-webapi-*.dump | head -n1)"],"volumeMounts":[{"name":"b","mountPath":"/backups","readOnly":true}]}],"volumes":[{"name":"b","persistentVolumeClaim":{"claimName":"omop-postgres-backup"}}]}}'
```
