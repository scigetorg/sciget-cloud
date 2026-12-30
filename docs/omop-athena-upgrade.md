# Full-Athena Vocabulary Upgrade, Isolated Restore Drill, and D2E Legal-Text Runbook

This runbook documents three operator procedures for OMOP VRE clusters deployed
with `charts/omop` and `charts/data2evidence`:

1. [Coordinated full-Athena vocabulary upgrade](#1-coordinated-full-athena-vocabulary-upgrade)
2. [Isolated end-to-end restore drill](#2-isolated-end-to-end-restore-drill)
3. [Data2Evidence legal & platform content administration](#3-data2evidence-legal--platform-content-administration)

> **Data classification & licensing boundary:** Phase 1 clusters are restricted
> to **synthetic and open data**. Operators must download Athena vocabularies
> directly under their own institutional licence agreement and confirm any
> restricted vocabularies against `vocabularyAllowlist` before staging. No
> Athena files or licence credentials are stored in this repository.

---

## 1. Coordinated full-Athena vocabulary upgrade

Moving from the 445-concept Eunomia GiBleed starter vocabulary to a full
Athena release affects PostgreSQL storage, `pg_trgm` GIN indexes, Usagi index
builds, DuckDB ETL assets, Groundworkers `omop-graph` relationship metadata,
Ares/Achilles reports, and Data2Evidence Trex caches. Execute the sequence in
order so all components stay pinned to the exact same `vocab_source_sha256`.

### Step 0: Offline preflight & resource sizing

Before touching the cluster, inspect the staged Athena TSV directory offline
with [`scripts/omop/preflight_athena_upgrade.py`](../scripts/omop/preflight_athena_upgrade.py):

```bash
python3 scripts/omop/preflight_athena_upgrade.py /path/to/staged-athena-tsvs \
  --vocabulary-allowlist "None,SNOMED,RxNorm,LOINC,ICD10CM,Gender,Race,Ethnicity,Visit,Type Concept,Unit,CDM,Vocabulary,Domain,Concept Class,Relationship" \
  --target-seats 50
```

Verify that preflight reports:
- All **9 required Athena TSV files** present with valid OMOP CDM v5.5 tab-delimited headers:
  `CONCEPT.csv`, `VOCABULARY.csv`, `DOMAIN.csv`, `CONCEPT_CLASS.csv`,
  `CONCEPT_RELATIONSHIP.csv`, `RELATIONSHIP.csv`, `CONCEPT_SYNONYM.csv`,
  `CONCEPT_ANCESTOR.csv`, `DRUG_STRENGTH.csv` (plus any optional v5.5 files).
- Zero disallowed vocabularies outside your approved `vocabularyAllowlist`.
- Zero CRLF line endings (convert with `sed -i 's/\r$//'` if flagged before `psql \copy`).
- Record the reported `vocab_source_sha256` (computed identically to
  `charts/omop/files/vocab_fingerprint.sh`).

Review every sizing warning against the modest chart defaults before starting:

| Setting | Chart default | Typical full-Athena requirement | Notes |
| --- | --- | --- | --- |
| `cdmPostgres.persistence.size` | `50Gi` | `100Gi`–`150Gi` | Tables + 15 B-tree indexes + 3 `pg_trgm` GIN indexes + atomic `\copy` WAL/build headroom + CDM/results |
| `cdmPostgres.resources.limits.memory` | `4Gi` | `8Gi`–`16Gi` | Prevents OOM during `pg_trgm` GIN builds and concurrent workshop searches |
| `cdmPostgres.roleLimits.readerConnectionLimit` | `40` | `55` (for 50 seats) | **Existing PVCs require `cdmPostgres.bootstrapJob.enabled=true` + bumped `revision`** so `ALTER ROLE` runs; DB headroom alone does not establish node CPU/RAM/FUSE seat capacity |
| `usagiIndexJob.heap` / `limits.memory` | `2g` / `3Gi` | `8g`–`12g` / `12Gi`–`18Gi` | Full Athena BerkeleyDB + Lucene index build OOMs at `2g` |
| `etlAssetsJob.resources.limits.memory` | `6Gi` | `8Gi`–`16Gi` | DuckDB `vocab.duckdb` load + index build |
| `sharedNfs.size` | `100Gi` | `150Gi`–`200Gi` | Holds staged TSVs + Usagi index (2x swap) + `vocab.duckdb` (2x atomic staging) |
| `data2evidence` Trex PVC / `limits.memory` | `20Gi` / `6Gi` | `40Gi`–`60Gi` / `12Gi`–`16Gi` | `d2e_cache.py` refuses overwrite, so coordinated cutover temporarily holds two dataset caches + DuckDB FTS indexes |

If resizing PVCs, verify your StorageClass supports `allowVolumeExpansion: true`
and resize volumes before starting the seed job.

### Step 1: Take verified backups of all stateful tiers

Trigger on-demand backup jobs from the existing CronJobs and confirm each dump
completes cleanly:

```bash
kubectl -n omop create job --from=cronjob/omop-postgres-backup omop-backup-pre-athena
kubectl -n omop wait --for=condition=complete --timeout=30m job/omop-backup-pre-athena

kubectl -n data2evidence create job --from=cronjob/d2e-postgres-backup d2e-backup-pre-athena
kubectl -n data2evidence wait --for=condition=complete --timeout=30m job/d2e-backup-pre-athena
```

Also capture volume snapshots (or rsync copies onto operator backup storage) of
`omop-shared-nfs-data` and `d2e-trex-data`. Verify dump files exist on
`omop-postgres-backup` and `d2e-postgres-backup` before proceeding.

### Step 2: Run the isolated clone / staging test first

Never run a first-time full-Athena load directly against a live workshop
database. First restore the latest dumps into an isolated staging namespace or
test PostgreSQL instance (see [Section 2](#2-isolated-end-to-end-restore-drill))
and validate:
- `\copy` load duration and peak WAL/disk consumption,
- `pg_trgm` GIN index build time and memory peak,
- `vocabularyAllowlist` enforcement, and
- `cdm_integrity.sql` concept coverage against clinical events.

### Step 3: Stage Athena TSV files and reconcile role limits

1. Copy the verified LF-only Athena TSV files into
   `omop-shared-nfs-data:/export/vocabularies` (via a root operator Job
   co-located with `app: omop-shared-nfs`) or your external `vocabPvcName`.
2. Enforce ownership `0:0` and permissions `chmod -R a+rX,go-w` so Ganesha
   `Root_Squash` serves them read-only without permission errors.
3. Recompute `vocab_fingerprint` on the staged directory and confirm it matches
   the `vocab_source_sha256` from Step 0.
4. If raising `cdmPostgres.roleLimits.readerConnectionLimit` (for example from
   default `40` to `55` for a 50-seat class), set
   `cdmPostgres.bootstrapJob.enabled: true` and bump
   `cdmPostgres.bootstrapJob.revision` in fleet config, sync, and wait for
   `omop-cdm-bootstrap-<rev>` to complete.

### Step 4: Load full Athena vocabulary via `cdmPostgres.seedJob`

1. In your fleet values, configure:
   ```yaml
   omop:
     cdmPostgres:
       seedJob:
         enabled: true
         revision: "<next-rev>"
         dataset: "vocab-from-shared-nfs"   # or "vocab-from-pvc"
         force: true
         vocabularyAllowlist: ["None", "SNOMED", "RxNorm", "..."]
   ```
2. Sync and monitor `omop-cdm-seed-<next-rev>`. The Job atomically truncates
   and `\copy`-loads the vocabulary tables inside a single transaction, enforces
   `vocabularyAllowlist`, runs `cdm_integrity.sql`, records
   `vocab_source_sha256` and `loaded_vocabularies` in
   `cdm.sciget_vre_metadata`, updates `cdm_source.vocabulary_version`, and
   builds all B-tree and `pg_trgm` GIN indexes.
3. **Immediately disable the completed Job and reset `force: false`** in git
   once `omop-cdm-seed-<next-rev>` succeeds (`cdmPostgres.seedJob.enabled: false`
   and `cdmPostgres.seedJob.force: false`). Kubernetes `batch/v1` Job pod
   templates are immutable — never flip `force` while keeping `enabled: true`
   on an already-completed `revision`; use a fresh `revision` with `force: false`
   for any subsequent run.
4. Confirm the logged `vocab_source_sha256` matches Step 0.

### Step 5: Rebuild Usagi index pinned with `expectedVocabSha256`

Configure `usagiIndexJob` with the exact fingerprint from Step 4 and the memory
sizing from Step 0:

```yaml
omop:
  usagiIndexJob:
    enabled: true
    revision: "<next-rev>"
    expectedVocabSha256: "<vocab_source_sha256>"
    heap: "8g"
    resources:
      limits:
        memory: "12Gi"
```

Sync and verify `omop-usagi-index-<next-rev>` completes, passes its smoke
query, and writes `sciget-vocab-source.txt` with the matching
`vocab_source_sha256`.

### Step 6: Rebuild DuckDB ETL asset (`etlAssetsJob`)

Configure `etlAssetsJob` with the same `vocabularyAllowlist`, raised memory
limit from Step 0, and a bumped `revision`:

```yaml
omop:
  etlAssetsJob:
    enabled: true
    revision: "<next-rev>"
    vocabularyAllowlist: ["None", "SNOMED", "RxNorm", "..."]
    resources:
      limits:
        memory: "12Gi"
```

Verify `omop-etl-assets-<next-rev>` passes its read-only DuckDB smoke check and
atomically publishes `/export/etl-source/vocab.duckdb` (`0:0`, `0444`).

### Step 7: Review `omop-graph` relationship classification (Groundworkers)

If the opt-in Groundworkers stdio MCP pilot is enabled, full Athena loads new
rows into `vocab.relationship` beyond the 480 relationships in the starter
fixture.

- **Do not weaken or bypass `scripts/omop/load_graph_classification.py`'s
  `445`/`480` write guard.** That script is intentionally locked to the
  synthetic starter database so it cannot overwrite or misclassify a full-Athena
  vocabulary.
- Instead, before enabling Groundworkers on a full-Athena database, inspect
  `vocab.relationship` against `omop-graph 5.0.0`'s packaged predicate
  classification inside a rolled-back transaction, reconcile any unclassified
  relationships with a reviewed operator migration, and keep `omop_reader`
  strictly read-only on `cdm.relationship_class` and `cdm.relationship_mapping`.

### Step 8: Refresh Ares / Achilles / DQD reports (`ares.indexerJob`)

1. If Data2Evidence previously installed the view
   `d2e_results.achilles_result_concept_count` (via `scripts/omop/d2e_counts.sql`),
   drop that view temporarily as CDM DB admin before replacing Achilles tables
   (otherwise PostgreSQL blocks dropping `results.achilles_result_concept_count`).
2. Bump `ares.indexerJob.revision` (with `runAchilles: true`, `runDqd: true`,
   `dqdFailurePolicy: fail`) and wait for `omop-ares-indexer-<rev>` to succeed.
3. Apply `/WebAPI/ddl/achilles` as `omop_webapi` if required by the release and
   call `GET /WebAPI/source/refresh` with an authenticated WebAPI admin token.

### Step 9: Coordinated Data2Evidence dataset & cache refresh

Because `scripts/omop/d2e_cache.py` refuses to overwrite a populated DuckDB
cache, publish the full-Athena dataset as a **new dataset registration** in
Data2Evidence:

1. **Do not rerun one-time `scripts/omop/d2e_training.sql` on an existing
   database** — it unconditionally creates the `d2e_training_reader` role,
   `d2e_training`/`d2e_results` schemas, and `d2e_results.cohort` table and will
   fail if they already exist. Because `d2e_training.concept`,
   `d2e_training.concept_ancestor`, `d2e_training.concept_relationship`, and
   `d2e_training.concept_synonym` are views over `vocab.*` joined to
   `training_analysis.concept`, they automatically reflect the updated Athena
   vocabulary once loaded:
   - If `training_analysis` view definitions changed, rerun idempotent
     `scripts/omop/training_analysis.sql` as `omop_etl` (uses
     `CREATE OR REPLACE VIEW`).
   - Verify `d2e_training_reader` still holds `USAGE` on `d2e_training` and
     `SELECT` on all views in `d2e_training` (and no `USAGE` on `cdm`, `vocab`,
     or `results`).
   - Recreate `d2e_results.achilles_result_concept_count` as CDM DB
     administrator (`DROP VIEW IF EXISTS d2e_results.achilles_result_concept_count;`
     if still present, then run `scripts/omop/d2e_counts.sql`), and rerun
     idempotent `scripts/omop/d2e_characterization.sql` to refresh the
     aggregate copy tables and `d2e_results.concept_hierarchy` grants.
2. Restart `d2e-trex` so Trex discovers recreated tables:
   ```bash
   kubectl -n data2evidence rollout restart deployment/d2e-trex
   kubectl -n data2evidence rollout status deployment/d2e-trex
   ```
3. Register a new portal dataset pointing to the refreshed schema over a
   private `port-forward` to the Trex pod (`33001`), set `patient_count`,
   `version`, and `created_date`, and note the new dataset UUID.
4. Forward the private Trex pgwire port (`5433`) to loopback and run
   `scripts/omop/d2e_cache.py <new-dataset-uuid>` using a private `PGPASSFILE`
   containing `trex-sql-password` to populate the DuckDB snapshot and build the
   `concept` and `concept_synonym` FTS indexes.
5. Verify the new dataset with a researcher token:
   ```bash
   D2E_BEARER_TOKEN="<token>" python3 scripts/omop/verify_d2e.py \
     --base-url https://d2e.example.org \
     --require-auth --characterization-dataset <new-dataset-uuid>
   ```
6. After validating the new dataset, retire the superseded dataset registration
   and reclaim old DuckDB cache files on `d2e-trex-data`.

### Step 10: Post-upgrade verification & search latency gate

Run all post-upgrade checks before opening the cluster to learners:

1. **WebAPI search smoke test & `p95 <= 2000 ms` concurrency gate** (evaluate
   before considering Solr or Hecate):
   ```bash
   WEBAPI_BEARER_TOKEN="<jwt>" python3 scripts/omop/bench_vocab_search.py \
     --base-url https://omop.example.org/WebAPI \
     --source-key OMOP_CDM_V55 --smoke-test

   WEBAPI_BEARER_TOKEN="<jwt>" python3 scripts/omop/bench_vocab_search.py \
     --base-url https://omop.example.org/WebAPI \
     --source-key OMOP_CDM_V55 \
     --concurrency 1,5,10,25 --requests-per-worker 10 \
     --p95-threshold-ms 2000 --fail-on-threshold
   ```
   Only evaluate Hecate or Solr if `p95 > 2000 ms` persists after confirming
   PostgreSQL `EXPLAIN ANALYZE` uses the `pg_trgm` GIN indexes and adequate
   PostgreSQL memory is allocated.
2. **Workshop reader headroom & concurrency check (full mode):**
   Both `--expect-people` and `--expect-min-concepts` are required in `full`
   mode (the check fails closed before connecting if either is omitted):
   ```bash
   /opt/omop-env/bin/python scripts/omop/check_workshop_readers.py \
     --vocab-mode full --seats 50 --expect-people <expected-person-count> \
     --expect-min-concepts 100000
   # In a quiet window:
   /opt/omop-env/bin/python scripts/omop/check_workshop_readers.py \
     --vocab-mode full --seats 50 --expect-people <expected-person-count> \
     --expect-min-concepts 100000 --exercise
   ```
3. **Groundworkers smoke check & tool-level retrieval benchmark (if pilot enabled):**
   `--min-concepts` is required in `full` mode:
   ```bash
   OMOP_AGENTS_ENABLE=1 OMOP_GROUNDWORKERS_TRANSPORT=stdio \
   OMOP_GROUNDWORKERS_VERSION=0.19.1 \
     /opt/omop-env/bin/python -I scripts/omop/check_groundworkers.py \
       --vocab-mode full --min-concepts 100000

   OMOP_AGENTS_ENABLE=1 OMOP_GROUNDWORKERS_TRANSPORT=stdio \
   OMOP_GROUNDWORKERS_VERSION=0.19.1 \
     /opt/omop-env/bin/python -I scripts/omop/benchmark_groundworkers.py \
       --vocab-mode full --min-concepts 100000
   ```
4. **End-to-end VRE verification:**
   ```bash
   WEBAPI_BEARER_TOKEN="<jwt>" ARES_SESSION_COOKIE="<cookie>" \
     python3 scripts/omop/verify_vre_e2e.py \
       --base-url https://omop.example.org \
       --source-key OMOP_CDM_V55 \
       --require-auth --require-dqd
   ```

---

## 2. Isolated end-to-end restore drill

`omop-postgres-backup` and `d2e-postgres-backup` run `pg_restore --file=/dev/null`
after every dump. That checks archive readability, **not** whether a clean
PostgreSQL 16 instance, roles, grants, WebAPI metadata, Data2Evidence Trex
caches, and shared NFS assets actually come back usable together.

Run this drill in an **isolated scratch namespace** (for example
`omop-restore-drill`) or isolated staging host. Never target live production
PVCs or namespaces during a drill.

### Prerequisites

- Pin the same PostgreSQL image digest as `charts/omop/values.yaml`
  (`postgres:16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa`).
- Identify the newest verified dump pair from `omop-postgres-backup`
  (`omop-cdm-<TS>.dump`, `omop-webapi-<TS>.dump`) and `d2e-postgres-backup`
  (`d2e-alp-<TS>.dump`), plus the corresponding snapshots of
  `omop-shared-nfs-data` and `d2e-trex-data`.
- Confirm secret material required for full recovery is backed up securely off
  cluster: SOPS age key, `d2e` `trex-root-key`, `db-credentials-private-key`,
  and `d2e-hub-auth/subject-key` (losing these breaks encrypted credentials and
  stable federated user identities even when SQL dumps restore cleanly).

### Tier 1: CDM PostgreSQL (`omop-cdm-*.dump`)

`omop-postgres-backup` runs `pg_dump --no-owner --no-privileges`, so restoring
as `postgres` leaves every restored table, view, and sequence owned by
`postgres` without application grants. `01-init-cdm.sh` (`bootstrapJob`)
reconciles grants, default privileges, and `achilles_*` ownership, **not**
general `cdm.*` / `vocab.*` / `results.*` / `d2e_training.*` / `d2e_results.*`
object ownership. Reconcile ownership explicitly before declaring recovery:

1. Start an isolated PostgreSQL 16 instance in the drill namespace with fresh
   storage and run `01-init-cdm.sh` (from `omop-cdm-postgres-init`) with drill
   passwords to recreate extensions (`pg_trgm`), roles (`omop_etl`,
   `omop_webapi`, `omop_reader`, `omop_ares`, `omop_d2e`), and schemas. If the
   restricted D2E training portal is deployed, also create the
   `d2e_training_reader` login role (with a drill password, `NOSUPERUSER
   NOCREATEDB NOCREATEROLE CONNECTION LIMIT 12`, `statement_timeout='60s'`,
   `temp_file_limit='256MB'`, and `GRANT CONNECT, TEMP ON DATABASE omop_cdm`).
2. Restore the dump cleanly as `postgres`:
   ```bash
   pg_restore \
     --host=127.0.0.1 --port=5432 --username=postgres --dbname=omop_cdm \
     --clean --if-exists --no-owner --no-privileges --exit-on-error \
     /backups/omop-cdm-<TS>.dump
   ```
3. Reassign schema and object ownership back to the application roles (schemas,
   tables, views, materialized views, and sequences) before reapplying
   bootstrap grants:
   ```sql
   -- Run as postgres against omop_cdm after pg_restore:
   -- Match charts/omop/templates/cdm-postgres.yaml: omop_etl owns all four core
   -- schemas (omop_webapi receives USAGE, CREATE on results/scratch via 01-init-cdm.sh).
   ALTER SCHEMA cdm OWNER TO omop_etl;
   ALTER SCHEMA vocab OWNER TO omop_etl;
   ALTER SCHEMA results OWNER TO omop_etl;
   ALTER SCHEMA scratch OWNER TO omop_etl;

   DO $$
   DECLARE
     rec RECORD;
     target_owner TEXT;
   BEGIN
     IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'd2e')
        AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omop_d2e') THEN
       ALTER SCHEMA d2e OWNER TO omop_d2e;
     END IF;
     FOR rec IN
       SELECT n.nspname AS sch, c.relname AS obj, c.relkind
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname IN (
         'cdm', 'vocab', 'results', 'scratch',
         'training_analysis', 'training_longitudinal',
         'd2e_training', 'd2e_results', 'd2e'
       )
         AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
     LOOP
       target_owner := CASE
         WHEN rec.sch IN ('cdm', 'vocab', 'training_analysis', 'training_longitudinal', 'd2e_training') THEN 'omop_etl'
         WHEN rec.sch = 'results' AND (rec.obj LIKE 'achilles_%' OR rec.obj = 'dqdashboard_results') THEN 'omop_ares'
         WHEN rec.sch IN ('results', 'scratch') THEN 'omop_webapi'
         WHEN rec.sch = 'd2e' THEN 'omop_d2e'
         WHEN rec.sch = 'd2e_results' AND rec.obj = 'cohort' THEN 'd2e_training_reader'
         ELSE 'omop_etl'
       END;
       IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = target_owner) THEN
         IF rec.relkind = 'S' THEN
           EXECUTE format('ALTER SEQUENCE %I.%I OWNER TO %I', rec.sch, rec.obj, target_owner);
         ELSIF rec.relkind = 'v' THEN
           EXECUTE format('ALTER VIEW %I.%I OWNER TO %I', rec.sch, rec.obj, target_owner);
         ELSIF rec.relkind = 'm' THEN
           EXECUTE format('ALTER MATERIALIZED VIEW %I.%I OWNER TO %I', rec.sch, rec.obj, target_owner);
         ELSE
           EXECUTE format('ALTER TABLE %I.%I OWNER TO %I', rec.sch, rec.obj, target_owner);
         END IF;
       END IF;
     END LOOP;
   END $$;

   -- Reapply training-view and restricted training-portal schema ownership & grants when present:
   DO $$
   BEGIN
     IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'training_analysis') THEN
       ALTER SCHEMA training_analysis OWNER TO omop_etl;
       REVOKE ALL ON SCHEMA training_analysis FROM PUBLIC;
       GRANT USAGE ON SCHEMA training_analysis TO omop_reader;
       GRANT SELECT ON ALL TABLES IN SCHEMA training_analysis TO omop_reader;
     END IF;
     IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'training_longitudinal') THEN
       ALTER SCHEMA training_longitudinal OWNER TO omop_etl;
       REVOKE ALL ON SCHEMA training_longitudinal FROM PUBLIC;
       GRANT USAGE ON SCHEMA training_longitudinal TO omop_reader;
       GRANT SELECT ON ALL TABLES IN SCHEMA training_longitudinal TO omop_reader;
     END IF;
     IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'd2e_training')
        AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'd2e_training_reader') THEN
       ALTER SCHEMA d2e_training OWNER TO omop_etl;
       REVOKE ALL ON SCHEMA d2e_training FROM PUBLIC;
       GRANT USAGE ON SCHEMA d2e_training TO d2e_training_reader;
       GRANT SELECT ON ALL TABLES IN SCHEMA d2e_training TO d2e_training_reader;
     END IF;
     IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'd2e_results')
        AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'd2e_training_reader') THEN
       ALTER SCHEMA d2e_results OWNER TO d2e_training_reader;
       GRANT USAGE, CREATE ON SCHEMA d2e_results TO d2e_training_reader;
       GRANT SELECT ON ALL TABLES IN SCHEMA d2e_results TO d2e_training_reader;
     END IF;
   END $$;
   ```
4. Re-run `01-init-cdm.sh` (matching `cdmPostgres.bootstrapJob`) to reapply all
   role connection limits, `GRANT`/`REVOKE` rules, and `ALTER DEFAULT
   PRIVILEGES`.
5. Run **application-role verification queries** (do not test only as
   `postgres`):
   - As `omop_reader`: run `scripts/omop/check_cdm_integrity.sql`, confirm
     `cdm.person`, `vocab.concept`, `vocab.concept_relationship`, and
     `cdm.sciget_vre_metadata` match the source cluster, verify `pg_trgm` GIN
     indexes (`\di vocab.*trgm*`), and confirm a negative write test fails:
     `CREATE TABLE cdm._drill_write_test (id int);` (must error).
   - As `omop_etl`: verify ownership (`SELECT tableowner FROM pg_tables WHERE
     schemaname = 'cdm' AND tablename = 'person';` returns `omop_etl`; same for
     `vocab.concept`) and confirm `ANALYZE cdm.person;` succeeds.
   - As `omop_webapi`: confirm `SELECT count(*) FROM vocab.concept;` succeeds
     and a rolled-back write in `scratch` succeeds (`BEGIN; CREATE TABLE
     scratch._drill_ok (id int); ROLLBACK;`).
   - As `d2e_training_reader` (when restricted training views are installed):
     confirm `SELECT count(*) FROM d2e_training.person;` and `SELECT count(*)
     FROM d2e_results.cohort;` succeed, and confirm
     `SELECT has_schema_privilege('cdm','USAGE'), has_schema_privilege('vocab','USAGE'), has_schema_privilege('results','USAGE');`
     returns `(false, false, false)`.

### Tier 2: WebAPI PostgreSQL (`omop-webapi-*.dump`)

1. Start an isolated PostgreSQL 16 instance and run `01-init-webapi.sh` (from
   `omop-webapi-postgres-init`) to create `ohdsi_admin_user`, `ohdsi_app_user`,
   and the `webapi` database/schema.
2. Restore the dump as `postgres`:
   ```bash
   pg_restore \
     --host=127.0.0.1 --port=5432 --username=postgres --dbname=webapi \
     --clean --if-exists --no-owner --no-privileges --exit-on-error \
     /backups/omop-webapi-<TS>.dump
   ```
3. Reassign ownership of the `webapi` schema and all restored objects inside it
   to `ohdsi_admin_user`, then re-run `01-init-webapi.sh` so `ohdsi_app_user`
   regains DML and sequence grants:
   ```sql
   ALTER SCHEMA webapi OWNER TO ohdsi_admin_user;
   DO $$
   DECLARE rec RECORD;
   BEGIN
     FOR rec IN
       SELECT c.relname AS obj, c.relkind
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'webapi' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
     LOOP
       IF rec.relkind = 'S' THEN
         EXECUTE format('ALTER SEQUENCE webapi.%I OWNER TO ohdsi_admin_user', rec.obj);
       ELSIF rec.relkind = 'v' THEN
         EXECUTE format('ALTER VIEW webapi.%I OWNER TO ohdsi_admin_user', rec.obj);
       ELSE
         EXECUTE format('ALTER TABLE webapi.%I OWNER TO ohdsi_admin_user', rec.obj);
       END IF;
     END LOOP;
   END $$;
   ```
4. Verify with application roles (not `postgres`):
   - As `ohdsi_admin_user`: confirm `tableowner = 'ohdsi_admin_user'` on
     `webapi.source` and `webapi.flyway_schema_history` (Flyway history matches
     `SPRING_FLYWAY_TABLE=flyway_schema_history` in `charts/omop/templates/webapi.yaml`).
   - As `ohdsi_app_user`: confirm `webapi.source` and `webapi.source_daimon`
     list `OMOP_CDM_V55` with `cdm`, `vocab`, `results`, and `scratch` daimons,
     and compare `webapi.cohort_definition`, `webapi.concept_set`, and
     `webapi.sec_user` row counts against the source instance.

### Tier 3: Data2Evidence PostgreSQL (`d2e-alp-*.dump`) + `d2e-trex-data` PVC

`d2e-postgres` (`alp` database) and `d2e-trex-data` (`/usr/src/data`) are
tightly coupled by dataset UUIDs and encryption keys. Because
`d2e-postgres-backup` also runs `pg_dump --no-owner --no-privileges`, restore
ownership and grants strictly scoped to each role's intended schemas in
`charts/data2evidence/files/trex-env.yaml` (`POSTGRES_MANAGE_CONFIG`).
**Never grant `alp_pg_write_user` or `alp_pg_admin_user` privileges on
`trexdb`** (which holds `trexdb.setting` / `auth.serviceRoleKey` and is accessed
exclusively by Trex core over `DATABASE_URL` as `postgres`):

1. Start an isolated PostgreSQL 16 instance, run `01-init-d2e.sh` (creating
   `d2e_user` and database `alp`), and pre-create `alp_pg_admin_user` and
   `alp_pg_write_user` with drill passwords matching `pg-manager-password` and
   `postgres-password` in the chart Secret.
2. Restore `d2e-alp-<TS>.dump` into `alp` as `postgres`:
   ```bash
   pg_restore \
     --host=127.0.0.1 --port=5432 --username=postgres --dbname=alp \
     --clean --if-exists --no-owner --no-privileges --exit-on-error \
     /backups/d2e-alp-<TS>.dump
   ```
3. Reassign ownership and grants strictly on the 17 `POSTGRES_MANAGE_CONFIG`
   application schemas while keeping `trexdb`, `webapi`, and `webapi_security`
   owned by `postgres` and isolated from `alp_pg_write_user`:
   ```sql
   ALTER DATABASE alp OWNER TO d2e_user;
   GRANT CONNECT ON DATABASE alp TO alp_pg_admin_user, alp_pg_write_user;

   -- Keep trexdb (contains auth.serviceRoleKey) strictly owned by postgres and
   -- inaccessible to non-superuser application roles.
   DO $$
   BEGIN
     IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'trexdb') THEN
       ALTER SCHEMA trexdb OWNER TO postgres;
       REVOKE ALL ON SCHEMA trexdb FROM PUBLIC, d2e_user, alp_pg_admin_user, alp_pg_write_user;
       REVOKE ALL ON ALL TABLES IN SCHEMA trexdb FROM PUBLIC, d2e_user, alp_pg_admin_user, alp_pg_write_user;
       REVOKE ALL ON ALL SEQUENCES IN SCHEMA trexdb FROM PUBLIC, d2e_user, alp_pg_admin_user, alp_pg_write_user;
     END IF;
   END $$;

   -- Scope alp_pg_admin_user, alp_pg_write_user, and d2e_user strictly to the
   -- managed application schemas listed in charts/data2evidence/files/trex-env.yaml.
   DO $$
   DECLARE
     sch TEXT;
     rec RECORD;
   BEGIN
     FOREACH sch IN ARRAY ARRAY[
       'cdw_config', 'jobplugins', 'logto', 'portal', 'public',
       'qe_config', 'terminology', 'usermgmt', 'files_manager',
       'perseus', 'white_rabbit', 'trex', 'storage', 'strategus',
       'notebook', 'network', 'analytics'
     ] LOOP
       IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = sch) THEN
         IF sch <> 'public' THEN
           EXECUTE format('ALTER SCHEMA %I OWNER TO alp_pg_admin_user', sch);
         END IF;
         EXECUTE format('GRANT USAGE, CREATE ON SCHEMA %I TO alp_pg_admin_user', sch);
         EXECUTE format('GRANT USAGE ON SCHEMA %I TO d2e_user, alp_pg_write_user', sch);
         EXECUTE format('GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I TO alp_pg_admin_user', sch);
         EXECUTE format('GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I TO alp_pg_admin_user', sch);
         EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO d2e_user, alp_pg_write_user', sch);
         EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %I TO d2e_user, alp_pg_write_user', sch);
         FOR rec IN
           SELECT c.relname AS obj, c.relkind
           FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = sch AND c.relkind IN ('r', 'p', 'v', 'S')
         LOOP
           IF rec.relkind = 'S' THEN
             EXECUTE format('ALTER SEQUENCE %I.%I OWNER TO alp_pg_admin_user', sch, rec.obj);
           ELSIF rec.relkind = 'v' THEN
             EXECUTE format('ALTER VIEW %I.%I OWNER TO alp_pg_admin_user', sch, rec.obj);
           ELSE
             EXECUTE format('ALTER TABLE %I.%I OWNER TO alp_pg_admin_user', sch, rec.obj);
           END IF;
         END LOOP;
       END IF;
     END LOOP;
   END $$;
   ```
4. Verify application-role access and negative privilege boundaries:
   - As `d2e_user`: confirm `SELECT count(*) FROM portal.config;` succeeds.
   - As `alp_pg_write_user`: confirm `SELECT count(*) FROM portal.config;`
     succeeds **and** confirm `trexdb` isolation:
     ```sql
     SELECT has_schema_privilege('alp_pg_write_user', 'trexdb', 'USAGE'); -- must be false
     SELECT count(*) FROM trexdb.setting;                                  -- must fail with permission denied
     ```
   - As `postgres` (Trex core `DATABASE_URL` role): confirm
     `SELECT count(*) FROM trexdb.setting;` succeeds and registered dataset
     UUIDs in `alp` match the source instance.
5. Restore the matching `d2e-trex-data` PVC snapshot (or mount a clean PVC and
   verify cache rebuild via `scripts/omop/d2e_cache.py <dataset-uuid>` against
   the restored CDM).
6. Start an isolated `d2e-trex` instance pointing at the restored `alp` DB and
   restored `d2e-trex-data` PVC (using the backed-up `trex-root-key` and
   `db-credentials-private-key`), and confirm:
   - `/trex/_internal/health` returns `200`,
   - concept search hits the restored DuckDB FTS cache, and
   - `portal.config` legal texts and feature flags survived intact.

### Tier 4: `omop-shared-nfs-data` Reference Assets

1. Restore the `omop-shared-nfs-data` snapshot (or synced backup archive) into
   an isolated drill PVC / directory.
2. Verify directory structure and permissions:
   - Top-level directories exist: `vocabularies/`, `usagi-index/`,
     `etl-source/`, `jdbc-drivers/`, `agent-assets/`, `sciget-catalog/`.
   - All published files are owned `0:0` and world-readable (`a+rX,go-w`); zero
     symlinks exist under `jdbc-drivers/`.
3. Run the **mode-appropriate** asset parity checks:
   - **Starter / Eunomia baseline (before full Athena load):**
     - Eunomia starter loads record `seed_source_sha256` (the SHA-256 of
       `GiBleed_5.5.sqlite`) in `cdm.sciget_vre_metadata` and have **no**
       Athena `vocab_source_sha256`. Do not fail a starter drill for missing
       `vocab_source_sha256` or empty `/export/vocabularies`.
     - Confirm Tier 1 `cdm.sciget_vre_metadata` holds the expected
       `seed_source_sha256`, `seed_completed`, `data_classification=synthetic-and-open-only`,
       `cdm.person = 2,694`, and `vocab.concept = 445`.
     - Confirm `<restored>/etl-source/workshop-cdm55` (and any staged
       `vocab.duckdb` / `usagi-index`, comparing concept counts if present) is
       readable and intact.
   - **Post-Athena release (after full Athena load):**
     - Run `scripts/omop/preflight_athena_upgrade.py <restored>/vocabularies`
       (or `charts/omop/files/vocab_fingerprint.sh`) and confirm
       `vocab_source_sha256` matches both:
       - `cdm.sciget_vre_metadata` (`vocab_source_sha256`) in Tier 1, and
       - `<restored>/usagi-index/sciget-vocab-source.txt`.
     - Open `<restored>/etl-source/vocab.duckdb` in strict read-only DuckDB
       mode and verify `SELECT COUNT(*) FROM concept` matches Tier 1.
     - Run `usagi-build-index --search <restored>/usagi-index hemorrhage 5` in
       the pinned `images.usagi` container and verify structured hits return.

### Drill acceptance checklist & cleanup

Record in your private operator log (never commit to this public repository):
- Drill date, backup timestamps, elapsed restore time (RTO), and backup age (RPO).
- Row-count parity for Tier 1 (`person`, `concept`, `concept_relationship`),
  Tier 2 (`source`, `cohort_definition`), and Tier 3 (`portal.config`, datasets).
- Application-role checks passed for `omop_reader` (including write denial),
  `omop_etl` (ownership + `ANALYZE`), `omop_webapi`, `ohdsi_admin_user`,
  `ohdsi_app_user`, `d2e_user`, and (when deployed) `d2e_training_reader`.
- Mode-specific parity gate:
  - **Starter / Eunomia:** `seed_source_sha256` + `2,694` people / `445`
    concepts + `omop-shared-nfs-data` permissions/workshop assets.
  - **Post-Athena:** `vocab_source_sha256` match across CDM DB,
    `vocabularies/`, and `usagi-index/`, plus `vocab.duckdb` and Usagi search.
- Tear down the isolated drill namespace and delete temporary drill PVCs.

---

## 3. Data2Evidence legal & platform content administration

In Data2Evidence `v0.19.0-beta`, legal pages (**Terms of use**, **Privacy
policy**, **Imprint**) are stored in the `portal.config` table of the `alp`
database and managed through the Trex portal administration UI. **Do not use a
direct-DB SQL mutation script** to edit `portal.config`: schema/serialization
details belong to Trex, and the public Caddy gateway (`charts/data2evidence/files/Caddyfile`)
intentionally blocks all administrative routes (`403`).

### Why plain HTTP loopback and native passwords fail on a federated deployment

- `charts/data2evidence/files/trex-env.yaml` pins `TREX_OIDC_ISSUER`,
  `TREX_OIDC_LOGIN_URL`, `TREX_OIDC_CLIENT_REDIRECT_URIS`, and `SECURITY_ORIGIN`
  to `https://<domain>` (`PUBLIC_HOST`). Visiting plain `http://127.0.0.1:33001`
  fails OIDC redirect and origin validation.
- When `jupyterhubAuth.enabled: true`, `charts/data2evidence/templates/trex.yaml`
  sets `TREX_NATIVE_PASSWORD_LOGIN_ENABLED="false"` and enables the local OIDC
  broker (`hub-login` on pod loopback port `9081`). Native passwords are only
  accepted during private bootstrap (`jupyterhubAuth.enabled: false`).

### Step 1: Export existing `portal.config` before editing

Capture a read-only backup of the current `portal.config` rows to a private
operator directory (outside git):

```bash
kubectl -n data2evidence exec deploy/d2e-postgres -- \
  psql -X -U postgres -d alp -c "\copy (SELECT * FROM portal.config ORDER BY 1) TO STDOUT WITH (FORMAT csv, HEADER true)" \
  > portal-config-backup-$(date -u +%Y%m%dT%H%M%SZ).csv
```

Also confirm a recent verified `d2e-alp-*.dump` exists on `d2e-postgres-backup`.

### Step 2: Open the private Trex administration UI over HTTPS with the configured hostname

Keep the public Caddy gateway unchanged (never open admin routes on public
ingress). Forward the Trex pod port(s) directly to your operator workstation
and terminate TLS locally for `https://<domain>` (matching `PUBLIC_HOST` in
`trex-env.yaml`):

1. Identify the running `d2e-trex` pod and forward internal ports:
   ```bash
   TREX_POD="$(kubectl -n data2evidence get pod -l app=d2e-trex -o jsonpath='{.items[0].metadata.name}')"
   # If jupyterhubAuth.enabled=false (private bootstrap):
   kubectl -n data2evidence port-forward "pod/${TREX_POD}" 33001:33001

   # If jupyterhubAuth.enabled=true (federated deployment), also forward hub-login (9081):
   kubectl -n data2evidence port-forward "pod/${TREX_POD}" 33001:33001 9081:9081
   ```
2. Run a local private HTTPS reverse proxy on your operator workstation for
   `https://<domain>` (with a locally trusted certificate and temporary
   `/etc/hosts` or browser `--host-resolver-rules` mapping `<domain>` to
   `127.0.0.1`), sending `Host: <domain>` and `X-Forwarded-Proto: https`:
   - Route `/d2e/oauth/token`, `/jh-auth/authorize`, `/jh-auth/callback`, and
     `/d2e-login/` to `127.0.0.1:9081` when `jupyterhubAuth.enabled: true`.
   - Route all other paths (including `/d2e/portal/*`, `/d2e/system-portal/*`,
     `/trex/*`) to `127.0.0.1:33001`.
3. Open `https://<domain>/d2e/portal/` in a private browser window and sign in
   using the auth mode active on your cluster:
   - **Private bootstrap (`jupyterhubAuth.enabled: false`):** sign in with the
     provisioned native operator administrator account.
   - **Federated deployment (`jupyterhubAuth.enabled: true`):** sign in through
     JupyterHub OIDC with an administrator account that has been granted the
     Trex portal administrator role (assigned via Trex's internal role
     administration endpoint using `TREX__SERVICE_ROLE_KEY`; native password
     login stays disabled). If no federated account holds the portal admin role
     yet, grant it privately first or perform this edit during a private
     bootstrap window with `ingress.enabled: false`.

### Step 3: Update legal texts in the UI

1. Navigate to **Setup > Platform content & legal texts**.
2. Populate and save your institutional **Terms of use**, **Privacy policy**,
   and **Imprint** (including your approved institutional contact link/text).
3. Close the local HTTPS proxy, remove any temporary `/etc/hosts` override, and
   stop the `kubectl port-forward` immediately after saving.

### Step 4: Verify persistence across a `d2e-trex` restart

Confirm changes are persisted in `d2e-postgres` (`portal.config`) and survive a
full pod restart:

```bash
kubectl -n data2evidence rollout restart deployment/d2e-trex
kubectl -n data2evidence rollout status deployment/d2e-trex
```

Sign in to the public portal (`https://d2e.example.org/d2e/portal/`) as an
ordinary federated researcher and verify:
- **Account** and legal page links render the configured **Terms of use**,
  **Privacy policy**, and **Imprint** texts (replacing `"No legal pages
  configured"`).
- No browser console, CSP, or `5xx` errors appear.

### Step 5: Confirm public admin routes remain fail-closed (`403`)

Verify that the public Caddy gateway still blocks administrative endpoints and
passes all portal checks:

```bash
# Public admin config write/read routes must stay 403 through the gateway:
curl -sS -o /dev/null -w '%{http_code}\n' -X PUT \
  https://d2e.example.org/d2e/system-portal/config/secret/overview-description
# Expected: 403

curl -sS -o /dev/null -w '%{http_code}\n' \
  https://d2e.example.org/d2e/system-portal/config/list
# Expected: 403

# Full public portal verification:
python3 scripts/omop/verify_d2e.py --base-url https://d2e.example.org
```
