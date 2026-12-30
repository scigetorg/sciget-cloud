# OMOP CDM v5.5 Advanced Offline ETL & CSIRO Queensland Synthea Staging

This document records the technical spike results and operator procedures for:

1. Staging a deterministic, referentially intact 1,000-patient sample of the
   **CSIRO Queensland Synthea** dataset (`doi:10.25919/efcw-bm49`).
2. Running the offline multi-table **OMOP CDM v5.5 `dbt` + `dqdbt`-style ETL**
   module ([`examples/omop-vre/workshop-etl-advanced/`](../examples/omop-vre/workshop-etl-advanced/))
   against pinned `dbt/1.12.8` (`dbt-duckdb 1.12.0`) and the read-only
   `vocab.duckdb` produced by `etlAssetsJob`.

---

## 1. Technical Spike Findings

### 1.1 CSIRO Queensland Synthea (`csiro:61499v1`, DOI `10.25919/efcw-bm49`)

Inspected directly via the CSIRO Data Access Portal v2 API
(`https://data.csiro.au/dap/ws/v2/collections/61499/data`) and S3 byte-range
headers:

- **Licence & attribution:** Publicly downloadable without authentication under
  **Creative Commons Attribution 4.0 International Licence (`CC-BY-4.0`)**.
  > Diouf, Ibrahima; O'Brien, Mitchell; Hassanzadeh, Hamed; Truran, Donna;
  > Ngo, Hoa; Raniga, Parnesh; Bauer, Denis; Hansen, David; Khanna, Sankalp;
  > Reguant Comellas, Roc; Lawley, Michael; & Grimes, John (2024): Australian
  > synthetic healthcare data with Synthea. v1. CSIRO. Data Collection.
  > https://doi.org/10.25919/efcw-bm49
- **Archive layout (2,010 files, 70.20 GiB total):** The collection contains
  **three distinct subsets**—operators must select only `csv/`:
  - `csv/` (**17 files, 15.51 GiB**, dated `2024-02-15`): **117,258 synthetic
    Queensland patients** (Queensland cities/postcodes/LGAs, Queensland
    hospitals such as Alpha/Atherton/Augathella Hospital, `Medicare` and
    `NO_INSURANCE` payers).
  - `300k/fhir/` (**20 `.ndjson.gz` files + 1 metadata JSON, ~51.5 GiB**):
    **Massachusetts** cohort (`"state": "Massachusetts"`, `patientCount: 342876`,
    Synthea `v3.1.0-496-g055bdcfee`)—**not Queensland**. Never stage as
    Queensland data.
  - `fhir/` (**1,972 individual patient FHIR JSON bundles, ~3.2 GiB**):
    Queensland Synthea `master-branch-latest` bundles.
- **CSV schema & omitted tables:**
  - `csv/` uses Synthea v3.x tabular columns: `patients.csv` has 26 columns (no
    `FIPS`), `conditions.csv` has 6 columns (no `SYSTEM`), and `procedures.csv`
    has 9 columns (no `SYSTEM`). By contrast, Synthea 4.0.0 (`synthea-100/csv`)
    adds `FIPS` and `SYSTEM`.
  - **`csv/observations.csv` and `csv/claims_transactions.csv` are absent
    upstream** in `csiro:61499v1`.
  - `csv/sample.csv` (1,488 bytes) is a 10-row R preview file with an unnamed
    row-index column and is ignored.
- **Clinical code systems:** Despite Australian demographics, geography,
  hospitals, and payers, the clinical codes in `csv/` are **standard
  international Synthea vocabularies**—**not** SNOMED CT-AU or AMT:
  - `conditions.csv`, `procedures.csv`, `allergies.csv`: **SNOMED CT**
    (e.g., `65363002` Otitis media, `430193006` Medication Reconciliation).
  - `medications.csv`: **RxNorm** (e.g., `198405` Ibuprofen 100 MG Oral Tablet,
    `313782` Acetaminophen 325 MG Oral Tablet).
  - `immunizations.csv`: **CVX** (e.g., `08` Hep B, `49` Hib).
  Standard Athena `SNOMED`, `RxNorm`, and `CVX` vocabularies map this cohort
  directly without Australian extension vocabularies.
- **Checksums:** CSIRO DAP publishes immutable `dap_id`, `fileSize`, S3
  `x-amz-version-id`, and S3 `ETag` (multipart for files >16 MiB), but does not
  publish SHA-256 digests. [`scripts/omop/stage_csiro_synthea.py`](../scripts/omop/stage_csiro_synthea.py)
  pins all DAP IDs, byte sizes, S3 version IDs, and ETags, embeds verified
  SHA-256 digests for small reference CSVs (`payers.csv`, `organizations.csv`,
  `providers.csv`), enforces hard download byte caps, separates capture-only
  lockfile generation (`--capture-checksums-out`, which never publishes a
  dataset) from staging (`--output-dir`), and fails closed on remote downloads
  unless every requested file has a pinned SHA-256 via `--checksums-file`.

### 1.2 Upstream `OHDSI/dbt-synthea` + `dqdbt` Compatibility

Inspected `https://github.com/OHDSI/dbt-synthea` (`main`) against our pinned
container `ghcr.io/neurodesk/dbt:1.12.8` (`dbt-core 1.12.8`,
`dbt-duckdb 1.12.0`, `duckdb 2.0.1`). Upstream `OHDSI/dbt-synthea` is **not
compatible as-is** for five empirically verified reasons:

1. **OMOP CDM version mismatch:** `models/omop/cdm_source.sql` hardcodes
   `'5.4' AS cdm_version` and `generate_dbt_yaml.py` supports only CDM v5.3 and
   v5.4. SciGet OMOP VRE targets **OMOP CDM v5.5**.
2. **Synthea version & table requirements:** Upstream `README.md` explicitly
   states *"This project currently only supports Synthea v3.0.0"* and requires
   all **18** Synthea CSVs—including `observations.csv` and
   `claims_transactions.csv`, which are absent from CSIRO `csiro:61499v1`. It
   also does not account for Synthea 4.0.0 schema additions (`FIPS`, `SYSTEM`).
3. **Runtime & transitive dbt package constraints:** Upstream pins
   `dbt-core==1.11.11`, `dbt-duckdb==1.10.1`, `duckdb==1.1.1` and requires
   three external dbt Hub packages (`dbt-labs/dbt_utils 1.3.0`,
   `metaplane/dbt_expectations 0.10.8`, `godatadriven/dbt_date 0.13.0`) fetched
   online via `dbt deps`, which is blocked under `egressLockdown`.
4. **Starter vocabulary `INNER JOIN` drops:** Upstream `condition_occurrence.sql`
   and `int__drug_medications.sql` use `INNER JOIN int__source_to_standard_vocab_map`,
   silently dropping ~99–100% of rows when run against the 445-concept starter
   vocabulary and immediately failing `person_completeness` (95%) and
   `concept_record_completeness` (5%).
5. **Single-DuckDB seed model:** Upstream seeds Synthea and vocabulary CSVs
   into one database via `dbt seed` (`seed_source: true`) instead of reading
   external `SYNTHEA_CSV` files and attaching a shared read-only `vocab.duckdb`.

**Decision:** Rather than patching or shipping a broken vendored copy of
`OHDSI/dbt-synthea`, [`examples/omop-vre/workshop-etl-advanced/`](../examples/omop-vre/workshop-etl-advanced/)
implements a clean, self-contained, zero-package, 100%-offline **OMOP CDM v5.5**
dbt project following the same `staging -> intermediate -> omop` architecture
and `dqdbt` quality test taxonomy. It works identically on both Synthea 4.0.0
(`synthea-100/csv`) and the CSIRO Queensland 1,000-patient sample
(`csiro-qld-1000/csv`).

### 1.3 Starter Vocabulary Compatibility (`etlAssetsJob`)

Inspected [`charts/omop/templates/etl-assets-job.yaml`](../charts/omop/templates/etl-assets-job.yaml)
against the 9 starter Athena CSVs staged on `/export/vocabularies`:

- **Required 9 Athena TSVs:** `CONCEPT.csv`, `VOCABULARY.csv`, `DOMAIN.csv`,
  `CONCEPT_CLASS.csv`, `CONCEPT_RELATIONSHIP.csv`, `RELATIONSHIP.csv`,
  `CONCEPT_SYNONYM.csv`, `CONCEPT_ANCESTOR.csv`, `DRUG_STRENGTH.csv` (plus 4
  optional CDM v5.5 / mapping TSVs: `SOURCE_TO_CONCEPT_MAP.csv`,
  `PACK_CONTENT.csv`, `CONCEPT_METADATA.csv`, `CONCEPT_RELATIONSHIP_METADATA.csv`).
- **Type safety & dual-format publication:** `build_vocab_duckdb.R` supplies
  explicit OMOP CDM v5.5 `types = {...}`, `delim = '\t'`, `quote = ''`,
  `nullstr = ''`, and `dateformat = '%Y%m%d'`, so header-only optional/starter
  files and leading-zero `concept_code` strings load cleanly without DuckDB
  auto-detect drift. It runs `CHECKPOINT`, rejects leftover `.wal` files,
  exports every loaded vocabulary table to ZSTD-compressed Parquet files
  (`vocab-parquet/<table_name>.parquet`), validates both `vocab.duckdb`
  (`read_only = TRUE`) and the staged Parquet files (`read_parquet(...)` row
  count parity), enforces `0:0` / `0444`, and publishes atomically to
  `/export/etl-source/vocab.duckdb` and `/export/etl-source/vocab-parquet/`
  with up-front preflight validation, same-filesystem backup, and transactional
  rollback (preserving the `vocab-parquet` directory inode so live NFS readers
  never hit `ESTALE`; concurrent readers spanning a live vocabulary upgrade
  window should re-run once the job completes).
- **Lock-free Parquet reads over read-only NFSv4.2 / S3 CSI:** On read-only
  NFSv4.2 exports (e.g. `nfs-ganesha` with `readOnly: true` `/export`,
  `nfs-ganesha#1364`) or S3 CSI mounts, DuckDB `ATTACH ... (READ_ONLY)` still
  requests a POSIX `fcntl` read lock on `.duckdb` files and fails with
  `Conflicting lock is held in PID 0`. Reading immutable Parquet files via
  `read_parquet(...)` requires no file locks at all, so `workshop.py`
  auto-prefers `vocab-parquet/` (omitting `attach:` from `profiles.yml`) while
  preserving `OMOP_VOCAB_DUCKDB` fallback when `vocab-parquet/` is absent.
  Filesystem-level symlink validation is enforced by the `workshop.py` wrapper
  (direct `dbt` invocation enforces lexical path, glob, and parent-traversal
  checks only).
- **High unmapped concept rate caveat on starter vocabularies:** The starter
  GiBleed vocabulary staged on `/export/vocabularies` has only **445 concepts**
  and **3 `Maps to` rows** (missing most SNOMED CT and RxNorm clinical codes as
  well as standard record type concepts). Accordingly:
  - `condition_occurrence` and `drug_exposure` use `LEFT JOIN` to
    `vocab.duckdb`, preserving every clinical row with `concept_id = 0` when
    unmapped (never silently dropping rows).
  - `etl_mapping_coverage` and `etl_unmapped_concepts` report exact mapped vs.
    unmapped rates and top unmapped codes.
  - `concept_record_completeness` runs at `severity: warn` by default so
    starter-vocab runs succeed while surfacing unmapped rates clearly. Once
    full approved Athena vocabularies are loaded and `etlAssetsJob` is rerun
    (bumping `etlAssetsJob.revision`), learners and instructors can enforce
    hard completeness errors with
    `--vars '{"strict_vocab_completeness": true}'`.

---

## 2. Staging the CSIRO Queensland 1,000-Patient Sample

Never commit bulk CSV datasets to git. Run [`scripts/omop/stage_csiro_synthea.py`](../scripts/omop/stage_csiro_synthea.py)
on an operator host with outbound HTTPS access to `data.csiro.au` and
`s3.data.csiro.au`, using a scratch location under `${TMPDIR:-/var/tmp}` (avoid
small `/tmp` mounts for multi-GiB caches).

### Step 1 — Capture-only lockfile generation (no dataset published)

The core 7 clinical/reference CSVs (`patients`, `organizations`, `providers`,
`payers`, `encounters`, `conditions`, `medications`) total ~4.57 GiB (within
the default 5.0 GiB `--max-total-bytes` cap). Capture-only mode verifies DAP
file IDs, byte sizes, S3 version IDs, and S3 ETags, writes an **unreviewed**
SHA-256 lockfile, and exits without staging a dataset:

```sh
WORK_DIR="${TMPDIR:-/var/tmp}/csiro-qld-work"
mkdir -p "$WORK_DIR"

python3 scripts/omop/stage_csiro_synthea.py \
  --download-dir "$WORK_DIR/raw" \
  --capture-checksums-out "$WORK_DIR/csiro-qld-checksums.json"
```

Inspect and approve `$WORK_DIR/csiro-qld-checksums.json` before using it for
staging.

### Step 2 — Pinned staging & offline resampling

Once the SHA-256 lockfile is reviewed, stage the deterministic 1,000-patient
sample (failing closed if any file is missing from `--checksums-file` or any
SHA-256, DAP ID, byte size, S3 version ID, or S3 ETag drifts):

```sh
python3 scripts/omop/stage_csiro_synthea.py \
  --source-dir "$WORK_DIR/raw" \
  --checksums-file "$WORK_DIR/csiro-qld-checksums.json" \
  --output-dir "$WORK_DIR/csiro-qld-1000" \
  --sample-size 1000 \
  --overwrite \
  --read-only
```

### Step 3 — What the staging script guarantees

- **Deterministic sorted-ID sampling (no RNG):** Sorts `patients.csv` by `Id`
  ascending (UTF-8 lexicographical order) and selects the first 1,000 patients.
- **Complete foreign-key verification:** Re-reads every written `csv/*.csv`
  from disk and verifies unique sorted patient IDs, `providers.ORGANIZATION`,
  `encounters.{PATIENT,ORGANIZATION,PROVIDER,PAYER}`, and same-patient
  `ENCOUNTER` / `PATIENT` / `PAYER` / `SECONDARY_PAYER` FKs across all tables.
- **Governance & provenance artifacts:** Writes CC-BY 4.0 `ATTRIBUTION.md`
  citing `https://doi.org/10.25919/efcw-bm49` and `manifest.json` stamped with
  `"classification": "synthetic-and-open-only"`, per-file SHA-256 digests, and
  row counts. Refuses symlinks at any ancestor or descendant path and writes
  downloads via exclusive `0600` temporary files.

### Step 4 — Gapless atomic publish to shared NFS (with rollback)

Publish `$WORK_DIR/csiro-qld-1000` into
`omop-shared-nfs-data:/export/etl-source/csiro-qld-1000` using a sibling
staging directory, a pre-swap backup copy, and single-syscall per-file `mv -f`
replacements inside the preserved target directory inode (`manifest.json` last).
This preserves both `/export/etl-source` and `/export/etl-source/csiro-qld-1000`
inodes (preventing NFSv4 `ESTALE`), leaves zero gap where the directory is
missing, enforces `0:0` / `a+rX,go-w`, verifies zero symlinks, and restores
the prior bundle automatically if any copy/move fails mid-swap:

```sh
set -euo pipefail
STAGE="$WORK_DIR/csiro-qld-1000"
PARENT=/export/etl-source
NAME=csiro-qld-1000
TARGET="$PARENT/$NAME"
NEW="$PARENT/.$NAME.new.$$"
BACKUP="$PARENT/.$NAME.backup.$$"

if compgen -G "$PARENT/.$NAME.backup"* >/dev/null; then
  echo "ERROR: Existing unrecovered backup found matching $PARENT/.$NAME.backup*; recover or remove it before retrying." >&2
  exit 1
fi
test -z "$(find "$STAGE" -type l)"
test -z "$(find "$TARGET" -type l 2>/dev/null || true)"
if [ -e "$TARGET/csv" ] && { [ ! -d "$TARGET/csv" ] || [ -L "$TARGET/csv" ]; }; then
  echo "ERROR: $TARGET/csv must be a regular directory" >&2
  exit 1
fi
test -z "$(find "$TARGET/csv" -mindepth 1 -type d 2>/dev/null || true)"
for meta in manifest.json ATTRIBUTION.md README.txt; do
  if [ -e "$TARGET/$meta" ] || [ -L "$TARGET/$meta" ]; then
    if [ -L "$TARGET/$meta" ] || [ ! -f "$TARGET/$meta" ]; then
      echo "ERROR: $TARGET/$meta must be a regular file (found directory or symlink)" >&2
      exit 1
    fi
  fi
done

rm -rf "$NEW"
rsync -a --no-links "$STAGE/" "$NEW/"
chown -R 0:0 "$NEW"
chmod -R a+rX,go-w "$NEW"
EXPECTED_CSVS=()
for f in "$NEW"/csv/*.csv; do
  [ -f "$f" ] || continue
  EXPECTED_CSVS+=("$(basename "$f")")
done
mkdir -p "$TARGET/csv"
cp -a "$TARGET" "$BACKUP"

rollback() {
  echo "Swap failed; restoring previous dataset from $BACKUP" >&2
  local failed=0
  for f in "$TARGET"/csv/*.csv; do
    [ -e "$f" ] || continue
    base="$(basename "$f")"
    if [ ! -e "$BACKUP/csv/$base" ]; then
      rm -f "$f" || failed=1
    fi
  done
  for f in "$BACKUP"/csv/*.csv; do
    [ -f "$f" ] || continue
    cp -af "$f" "$TARGET/csv/" || failed=1
  done
  if [ -f "$BACKUP/ATTRIBUTION.md" ]; then
    cp -af "$BACKUP/ATTRIBUTION.md" "$TARGET/ATTRIBUTION.md" || failed=1
  else
    rm -f "$TARGET/ATTRIBUTION.md" || failed=1
  fi
  if [ -f "$BACKUP/manifest.json" ]; then
    cp -af "$BACKUP/manifest.json" "$TARGET/manifest.json" || failed=1
  else
    rm -f "$TARGET/manifest.json" || failed=1
  fi
  rm -rf "$NEW"
  if [ "$failed" -eq 0 ]; then
    rm -rf "$BACKUP"
  else
    echo "ERROR: Rollback incomplete; complete backup preserved at $BACKUP" >&2
  fi
  return 1
}

chown 0:0 "$TARGET" "$TARGET/csv"
chmod 0755 "$TARGET" "$TARGET/csv"
for f in "$NEW"/csv/*.csv; do
  [ -f "$f" ] || continue
  mv -f "$f" "$TARGET/csv/" || { rollback; exit 1; }
done
for f in "$TARGET"/csv/*.csv; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  keep=0
  for exp in "${EXPECTED_CSVS[@]}"; do
    if [ "$exp" = "$base" ]; then
      keep=1
      break
    fi
  done
  if [ "$keep" -eq 0 ]; then
    rm -f "$f" || { rollback; exit 1; }
  fi
done
mv -f "$NEW/ATTRIBUTION.md" "$TARGET/ATTRIBUTION.md" || { rollback; exit 1; }
mv -f "$NEW/manifest.json" "$TARGET/manifest.json" || { rollback; exit 1; }
rm -rf "$NEW" "$BACKUP"
```

If an operator session is killed mid-swap or rollback reports an error,
`/export/etl-source/.csiro-qld-1000.backup.<pid>/` is preserved complete and
intact (because rollback restores via `cp -af`, never `mv`, and retries refuse
to proceed while any `.csiro-qld-1000.backup*` directory exists): remove any
newly introduced CSV in `/export/etl-source/csiro-qld-1000/csv/` that is absent
from the backup's `csv/`, copy all backup files back into
`/export/etl-source/csiro-qld-1000/` (`cp -af`, replacing `manifest.json`
last), verify every SHA-256 entry in `manifest.json` against the files on disk,
and only then remove the `.new.*` and `.backup.*` directories.

---

## 3. Staging & Verifying `workshop-etl-advanced`

1. Stage [`examples/omop-vre/workshop-etl-advanced`](../examples/omop-vre/workshop-etl-advanced)
   to `/export/etl-source/workshop-etl-advanced` (excluding `target/`, `logs/`,
   and `*.duckdb*`) with `0:0`, `a+rX,go-w`, LF line endings, and zero symlinks.
2. Confirm `/export/etl-source/vocab-parquet/` (preferred, lock-free on
   NFSv4.2) and `/export/etl-source/vocab.duckdb` exist (built by
   `etlAssetsJob`).
3. Sign in as an ordinary OMOP desktop trainee and verify in a terminal:

```sh
mkdir ~/omop-etl-advanced &&
cp -r /data/omop/etl-source/workshop-etl-advanced/. ~/omop-etl-advanced/ &&
chmod -R u+rwX,go-rwx ~/omop-etl-advanced &&
cd ~/omop-etl-advanced

module load dbt/1.12.8
python3 workshop.py dbt build
python3 workshop.py check
```

Expected verification outcomes:

- Direct `dbt build --profiles-dir .` fails closed with
  `SYNTHEA_CSV did not reach dbt` (or missing `OMOP_VOCAB_DUCKDB`).
- `python3 workshop.py dbt build` builds all 6 OMOP CDM v5.5 tables (`person`,
  `observation_period`, `visit_occurrence`, `condition_occurrence`,
  `drug_exposure`, `cdm_source`) and both reporting tables
  (`etl_mapping_coverage`, `etl_unmapped_concepts`) offline into
  `workshop_etl_advanced.duckdb` while reading immutable `vocab-parquet/*.parquet`
  lock-free (or attaching `vocab.duckdb` read-only when Parquet is absent or
  `OMOP_VOCAB_DUCKDB` is explicitly set).
- `python3 workshop.py check` passes baseline, catches deliberate temporal
  defects (`visit_dates` and `condition_dates`), passes after restoring clean
  data, and leaves `workshop_etl_advanced.duckdb` and source CSVs untouched.
- Switching `export SYNTHEA_CSV=/data/omop/etl-source/csiro-qld-1000/csv` and
  rerunning `python3 workshop.py dbt build` succeeds identically against the
  Queensland 1,000-patient cohort.
