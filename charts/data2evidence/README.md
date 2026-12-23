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
