# Data2Evidence training portal

This chart targets the Trex-native portal in the pinned v0.19 beta image.
It uses a dedicated PostgreSQL instance, separate from the shared OMOP CDM.
The default private bootstrap uses native accounts. Enable JupyterHub
federation for the training portal after preparing the dataset.
The chart omits Docker, Prefect workers, external storage and the agent APIs.
Use it only with synthetic data. Background cache builds, ETL flows and
external file storage require separate infrastructure.

## Private bootstrap

1. Configure the final hostname, storage and a pre-existing Secret using
   the key names in [values.yaml](values.yaml), or use an encrypted values
   file. Use distinct random hex strings of at least 32 bytes each for
   passwords and client secrets. Generate the root key from 32 random bytes
   encoded as standard base64. Generate a 4096-bit RSA pair for D2E connection
   registration. Preserve the private key and root key across upgrades.
2. Leave ingress disabled. Run the chart and wait for the dedicated
   database migrations. In the alp database, Trex creates its own
   service credential in trexdb.setting under auth.serviceRoleKey.
   Copy the scalar into the runtime Secret as service-role-key using a
   private pipe. Never log the value. Supply seed-user as a JSON object
   with username and initialPassword for a single operator. Use a unique
   password and remove the seed after provisioning. Restart Trex to pick
   up the new Secret. Apply the upstream release's services/atlas-db-init
   SQL scripts in filename order to this dedicated database after Flyway.
3. For the restricted training option install the OMOP training_analysis
   views first. Run [d2e_training.sql](../../scripts/omop/d2e_training.sql)
   once as a database administrator, supplying reader_password via a secure
   psql input stream. Enable omop.cdmPostgres.allowTrainingPortal and
   data2evidence.cdmDatabase.enabled. Leave allowData2Evidence disabled.
   The apps chart rejects a shared CDM connection with neither route open.
   Register the d2e_training_reader account privately using the portal
   administrator API. Both connection scopes must use the same restricted
   account. Select an existing schema and use d2e_training for both data
   and vocabulary, with d2e_results for results. The schema is a teaching
   subset. Unsupported tables are empty and unavailable columns are NULL.
4. Forward the Service port 33001 privately through an HTTPS proxy with
   the configured hostname. The Service points to the filtered gateway.
   Only operators doing private setup need to forward the Trex pod port
   directly. Verify login, researcher access, a populated query, sign-out
   and rejection of anonymous API calls before enabling public ingress.
   Keep the beta acknowledgement off until these checks pass.

## Sign in with JupyterHub

1. Set the training dataset's token code to `synthetic`. Use a dedicated
   hostname. Prepare the runtime service-role-key during private bootstrap.
2. Create `d2e-hub-auth` in the portal namespace with separate random
   32-byte hex values for `client-secret`, `state-secret`, `subject-key`
   and `oidc-secret`, plus an RSA private key in `signing.pem`. Copy only
   `client-secret` to `d2e-oauth-secret` in the Jupyter namespace. Preserve
   `subject-key` across rotations and restores. It maps each Hub username
   to a stable portal identifier in the reserved `hub.invalid` namespace.
3. Set `data2evidence.jupyterhubAuth.enabled` in the fleet. The apps chart
   registers a separate OAuth client using OMOP's Hub role and groups.
   Trex disables native passwords and registers the local OIDC bridge at
   startup. Only authenticated Hub users get researcher access to the
   synthetic dataset. Signing out returns to Hub home and leaves the
   JupyterHub session active. Sign out of the Hub too on shared devices.
4. Check both a new and returning researcher through the filtered gateway.
   Verify the dataset, a concept search and logout. Confirm password, signup
   and administration endpoints are blocked. Enable ingress and the beta
   acknowledgement only after private verification.

## Publish and verify

Enabling ingress adds the Data2Evidence launcher to new desktop sessions. The
apps chart therefore refuses ingress until the beta acknowledgement and
JupyterHub sign-in are both enabled. Set experimental.allowPublicNativeAuth only
to accept public password login.

Choose one certificate source for a host that trainees' browsers already trust:

| Source | Settings | Needs |
| --- | --- | --- |
| ACME HTTP-01 (default) | tls.issuerName, tls.acmeServer | Public DNS and inbound port 80 |
| Existing cert-manager issuer | tls.issuerKind: ClusterIssuer, tls.issuerName | An issuer that can sign the hostname |
| Existing certificate | tls.existingSecret | A kubernetes.io/tls Secret in this namespace, renewed by the operator |

After publishing, run [verify_d2e.py](../../scripts/omop/verify_d2e.py) from a
trainee network. Add --external for a portal hosted outside this chart.

```bash
python3 scripts/omop/verify_d2e.py --base-url https://d2e.example.org
```

It stops if the certificate is not trusted, then checks the portal, OIDC issuer,
anonymous access, blocked routes and the JupyterHub handoff. Supply a researcher
token in D2E_BEARER_TOKEN with --require-auth to check dataset access as well.
Finish with a signed-in browser session. Open a populated dataset on desktop
and at a phone width. Check the search field, filters, account menu and
dataset cards before and after scrolling. Tab should reach only the visible
copy of the header controls.

With Hub sign-in, the Trex init container adds [the portal layout](files/portal-layout.css)
to a copy of the pinned image's static portal page. It mounts the copy
read-only. Before changing the image, check the page path and closing
`</head>` tag in the new bundle, then repeat the checks above. The native
account setup uses the original page.

This chart can support cohort building and analysis against the prepared
dataset. It does not deploy the Prefect server and worker that upstream uses for
source import, transform and data quality flows. A course that needs those steps
in Data2Evidence needs an external deployment set through
data2evidence.externalUrl.

### Planning a worker deployment

Keep the shared portal restricted. In the pinned release, a transformation
can execute arbitrary Python or R in the worker process. A shared worker
with privileged connections cannot safely run trainee submissions. Isolate
execution and credentials per trainee before exposing those controls. Keep
Prefect and internal database APIs off the public gateway.

Use a separate writable synthetic practice database with its own owner and
the full CDM schema, including `cdm_source` for DQD version detection. Keep
the restricted reader and the shared cohort tables separate. Test CSV
import by comparing source and transformed row counts. Verify the DQD
results and study output files independently of the job status.

The [desktop workshop](../../examples/omop-vre/workshop/README.md) lets
trainees practise a private CSV transformation, dbt checks and a descriptive
study while the portal is restricted. These exercises do not use the
Data2Evidence worker.

## Saving filters and materializing cohorts

Researchers can save a filter and reopen it from **Cohorts**. Sharing can
stay off. The portal stores this exploration separately from cohort membership.

**Materialize** writes membership to the shared synthetic dataset. **All
researchers with access to that dataset can see and delete its materialized
cohorts.** Only enable this when the course permits shared results. Leave the
following migration unapplied for private exploration exercises.

1. Confirm that the registered training dataset uses type `webapi`, the
   `d2e_training` views and the `d2e_results` results schema. Other dataset
   types can fail to list explorations with this table present.
2. Deploy the gateway first. The separate WebAPI **Generate** action needs
   a Prefect worker. This gateway validates the session and returns HTTP 501
   before that action can leave an empty cohort behind.
3. Back up the database. After `d2e_training.sql`, run
   [d2e_cohorts.sql](../../scripts/omop/d2e_cohorts.sql) as the CDM database
   administrator. It uses the existing restricted role and can be rerun.
   It stops if membership rows have no matching definition.
4. Restart Trex so it discovers the table. Save a uniquely named synthetic
   exploration. Reopen it, choose **Materialize** and compare the cohort
   count with the filter. Delete only the test cohort and the test filter.
   If concurrent saves conflict, refresh the list before retrying.

Materialization uses SQL directly. Study execution and the separate Generate
workflow still need worker infrastructure.

## Analysis and Notebooks tabs

The restricted portal hides **Analysis** and **Notebooks** by default.
Researchers can still search **Concepts** and save private filters under
**Cohorts**.

| Tab | Portal flag | Why it cannot work here |
| --- | --- | --- |
| Analysis | `strategus` | It designs Strategus studies and runs them in Prefect. The gateway blocks its API and the chart has no Prefect worker. |
| Notebooks | `notebook` | It lists, creates, imports and saves notebooks through `/system-portal/notebook`. The gateway blocks that API, so no notebook can be opened. |

### Tools available through the OMOP desktop

- Open **Ares** for the Achilles characterization charts and the data quality
  report.
- Open **ATLAS** on the OMOP host to create cohorts and concept sets.
  ATLAS saves its own cohorts and reads the shared CDM. Data2Evidence uses
  the `d2e_training` views, so counts can differ.
- Start the OMOP desktop from JupyterHub and open **JupyterLab** for notebooks.
  With `omop.cdmPostgres.allowJupyterNotebooks` and
  `omop.cdmPostgres.jupyterCredentialsSecretName` set, `PGHOST`, `PGDATABASE`,
  `PGUSER` and `PGPASSFILE` give PostgreSQL clients read-only CDM access.
  Notebooks stay in the researcher's home directory and do not appear here.

Strategus study design and execution, portal notebook sharing, templates and
the portal coding assistant remain unavailable.

The defaults come from [portal-defaults.json](files/portal-defaults.json). A
value saved under **Setup > Feature flags** overrides them. If a tab is still
visible after an upgrade, check for saved overrides through the private Trex
administration interface. The public gateway blocks administrative changes.

## Switch to ATLAS

**Account > Switch to ATLAS** opens `/atlas/` on the portal host. The gateway
does not serve the ATLAS copy bundled with the portal. When `atlasLoginUrl` is
set and `jupyterhubAuth` is enabled, the gateway redirects that one path to the
OMOP ATLAS sign-in page. It drops any query string or fragment and suppresses
the referrer. The apps chart sets `atlasLoginUrl` when the portal and OMOP both
use JupyterHub sign-in and the ATLAS ingress is enabled. It is the same address
as the desktop ATLAS launcher.

Without that setup `/atlas/` returns 403.
Version 0.19 has no chart setting for the button's default. An operator can
switch off **Atlas (experimental)** under **Setup > Feature flags**.

## Account screen and legal pages

For federated JupyterHub sign-in, the broker keeps `sub` and `email` in the
private `<40-hex>@hub.invalid` namespace and sets the OIDC `name` claim to the
deterministic pseudonym `Researcher <digest[:8]>` so the raw Hub username is
never exposed. Trex stores OIDC `name` in `trexdb."user".name` on first sign-in
(preserving existing rows on subsequent logins) and forwards it in Trex OIDC
`name`/`username` claims, which embedded WebAPI uses for concept set authors.

Three items on **Account** are upstream v0.19.0-beta limitations with no chart
config or OIDC claim override:

- **Account Name and Email:** `alp-usermgmt` populates `usermgmt.user.username`
  solely from the token `email` claim (used as the saved-work owner key), and
  the portal **Account** view renders `/d2e/usermgmt/api/me` and
  `idTokenClaims.email` rather than `idTokenClaims.name`. Both fields therefore
  continue to show `<40-hex>@hub.invalid`.
- **Change password / Delete account buttons:** Rendered unconditionally in the
  portal UI without a feature flag or external-IdP gate (tracked upstream as
  `OHDSI/Data2Evidence#3029`).
- **Legal pages (Terms of use, Privacy policy, Imprint):** Loaded only from the
  `portal.config` database table (no environment variable, chart file, or
  separate contact link setting). Without saved entries the card shows "No legal
  pages configured"; an operator can populate them privately under **Setup >
  Platform content & legal texts**.

## Data quality and characterization tabs

Upstream reads both tabs from Prefect run history, which this chart does not
deploy. The gateway confirms the session with Trex and answers that no run
exists, so both tabs report "No job found". Use Ares for the DQD report and
Achilles charts. The gateway does not present Ares results as portal jobs.
When both applications use Hub sign-in and ARES ingress is enabled, the
apps chart sets `aresUrl` and the portal links each empty tab to the
corresponding published report. Quality opens the data quality overview.
Characterization opens the person report. ARES reads its release index after
sign-in and offers a choice when more than one release is available. These
reports cover the full CDM, so a restricted training view may have different
counts. No dataset identifier or portal token is sent in the link.

For a standalone installation set `aresUrl` to the HTTPS root ending in
`/ares/` only after deploying the matching OMOP chart. Leave it empty
when published reports are unavailable. Check the portal links with
`python3 charts/data2evidence/tests/verify_reports.py` using Playwright
and Chromium.

The verifier marks empty run histories as skipped. For a deployment that
provides those jobs, add `--require-runs` and supply a researcher token. Both
latest runs must have completed for every dataset the researcher can see.

The portal's own characterization queries can read existing Achilles results:

1. Run Achilles, for example with the omop chart's ares.indexerJob.
2. As a database administrator, run
   [d2e_characterization.sql](../../scripts/omop/d2e_characterization.sql) on the
   CDM. It copies only the aggregates used by the charts into d2e_results.
   Repeat after every Achilles run.
3. Restart Trex, which does not see tables created after it connected.
4. Query the dataset with a researcher token in D2E_BEARER_TOKEN:

   ```bash
   python3 scripts/omop/verify_d2e.py --base-url https://d2e.example.org \
     --require-auth --characterization-dataset <dataset UUID>
   ```

The last step calls analytics-svc as that researcher. It passes only if the
dataset returns a person count. It expects database code `synthetic` and schemas
d2e_training and d2e_results. Totals describe the full synthetic CDM, so they can
exceed counts from the training subset. This query does not populate the tab.

## Synthetic dataset cache

Use database code `synthetic`. After the dataset is registered, apply
[d2e_counts.sql](../../scripts/omop/d2e_counts.sql) to the synthetic CDM
with the existing Achilles results. Counts use WebAPI's authenticated
source access checks. Only the filtered vocabulary is available.
Set the dataset's patient_count, version and created_date attributes
from the training view count, CDM version and dataset creation date.

For a static training dataset, privately forward the Trex pod's pgwire
port 5433 to loopback and run [d2e_cache.py](../../scripts/omop/d2e_cache.py)
with the dataset UUID. Use psycopg 3, the postgres user and database,
and supply the trex-sql-password through a private libpq password file.
The script copies only the curated schema inside Trex and builds the
concept and synonym full-text indexes. It refuses to replace a populated
cache. Use a new dataset for a new release. This is a snapshot, with no
automatic refresh from the CDM. Keep the cache PVC and its database
registration together when restoring a backup.

The script follows the v0.19.0-beta cache names: hyphens become underscores,
and a UUID that starts with a digit gets a leading underscore. Check this rule
and `TREX_REALTIME_DISABLED` again before changing the pinned Trex image.
