# OMOP CDM v5.5 Advanced Offline ETL Workshop (`dbt` + `dqdbt`-style tests)

This standalone module builds a 6-table **OMOP CDM v5.5** database in a private,
writable DuckDB file (`workshop_etl_advanced.duckdb`) using:

- Synthetic Synthea CSVs (`patients.csv`, `encounters.csv`, `conditions.csv`,
  `medications.csv`) — works with both Synthea 4.0.0 (`synthea-100/csv`) and
  the CSIRO Queensland 1,000-patient Synthea CSV sample (`csiro-qld-1000/csv`).
- The shared read-only Athena vocabulary built by `etlAssetsJob`: prefers
  lock-free Parquet tables (`vocab-parquet/*.parquet`, avoiding NFSv4.2 / S3
  CSI `fcntl` read-lock errors) and falls back to read-only `vocab.duckdb` on
  local filesystems.
- Zero external dbt packages and zero internet access (`dbt deps` is not needed).

## Start in your home folder

```sh
mkdir ~/omop-etl-advanced &&
cp -r /data/omop/etl-source/workshop-etl-advanced/. ~/omop-etl-advanced/ &&
chmod -R u+rwX,go-rwx ~/omop-etl-advanced &&
cd ~/omop-etl-advanced
```

## Build and test offline

```sh
module load dbt/1.12.8
python3 workshop.py dbt build
```

Always run dbt through `workshop.py`. Desktop containers start with Apptainer
`--cleanenv`, so exported variables (`SYNTHEA_CSV`, `OMOP_VOCAB_PARQUET_DIR`,
`OMOP_VOCAB_DUCKDB`, `OMOP_TARGET_DUCKDB`) do not reach `dbt` unless forwarded
via `APPTAINERENV_*`.

By default, `workshop.py` auto-detects `$OMOP_ETL_DATA_DIR/vocab-parquet`
(lock-free Parquet mode, without attaching `vocab.duckdb`) and falls back to
`$OMOP_ETL_DATA_DIR/vocab.duckdb` only when `$OMOP_ETL_DATA_DIR/vocab-parquet`
does not exist. Set `OMOP_VOCAB_PARQUET_DIR` or `OMOP_VOCAB_DUCKDB` explicitly
to override. Filesystem-level symlink validation is enforced by the
`workshop.py` wrapper (direct `dbt` invocation enforces lexical path, glob, and
parent-traversal checks only).

### What is built

| Layer | Models | Purpose |
| --- | --- | --- |
| `staging/` | `stg_patients`, `stg_encounters`, `stg_conditions`, `stg_medications`, `stg_vocab_*` | Schema normalization across Synthea 3.x / 4.0 CSVs and read-only `vocab-parquet` / `vocab.duckdb` |
| `intermediate/` | `int_person_map`, `int_visit_map`, `int_source_to_standard_vocab_map`, `int_source_to_source_vocab_map` | Deterministic integer IDs and OHDSI `Maps to` concept resolution |
| `omop/` | `person`, `observation_period`, `visit_occurrence`, `condition_occurrence`, `drug_exposure`, `cdm_source` | OMOP CDM v5.5 target tables (unmapped clinical codes mapped to `0`, never silently dropped) |
| `reporting/` | `etl_mapping_coverage`, `etl_unmapped_concepts` | Per-table mapped/unmapped rates and top unmapped source codes |

### `dqdbt`-style data-quality checks

- **Schema & types (`cdmField` / `cdmDatatype`):** `expect_columns_present`, `expect_column_types`
- **Primary, foreign & source keys (`isPrimaryKey` / `isForeignKey` / `isRequired`):** `unique`, `not_null`, `relationships`, `visit_linkage_same_person`, `source_referential_integrity`, `source_to_target_row_counts`
- **Vocabulary conformance (`isStandardValidConcept` / `fkDomain`):** `standard_valid_concept`
- **Completeness (`measurePersonCompleteness` / `standardConceptRecordCompleteness`):** `person_completeness`, `concept_record_completeness`
- **Temporal & plausibility (`plausibleStartBeforeEnd` / `plausibleAfterBirth` / `withinObservationPeriod`):** `observation_period_dates`, `visit_dates` (including timestamp order), `condition_dates`, `drug_dates` (including timestamp order), `nonempty`, `cdm_source_version`

## Starter vocabulary caveat

The starter GiBleed vocabulary staged on `/export/vocabularies` contains only
**445 concepts** and **3 `Maps to` rows**. On that starter `vocab.duckdb`,
`condition_occurrence` and `drug_exposure` legitimately have high unmapped
concept rates (`concept_id = 0`, typically 95–100%), so
`concept_record_completeness` defaults to `severity: warn`.

Inspect coverage after building:

```sh
python3 -c "
import duckdb
con = duckdb.connect('workshop_etl_advanced.duckdb', read_only=True)
print(con.sql('SELECT * FROM etl_mapping_coverage').fetchall())
print(con.sql('SELECT * FROM etl_unmapped_concepts LIMIT 10').fetchall())
"
```

Once full approved Athena vocabularies (SNOMED, RxNorm, Visit, Gender, CDM) are
loaded and rebuilt into `vocab.duckdb`, enforce hard completeness gates with:

```sh
python3 workshop.py dbt build --vars '{"strict_vocab_completeness": true}'
```

## Run against CSIRO Queensland 1,000-patient sample

```sh
export SYNTHEA_CSV=/data/omop/etl-source/csiro-qld-1000/csv
python3 workshop.py dbt build
```

## Automated quality-gate check (including deliberate failures)

```sh
python3 workshop.py check
```

This runs an isolated temporary copy (leaving your `workshop_etl_advanced.duckdb`
and source CSVs untouched) through four passes:

1. `baseline`: 0 failures
2. `bad encounter date`: injects `STOP < START` in `encounters.csv` -> fails only `visit_dates`
3. `bad condition date`: injects `STOP < START` in `conditions.csv` -> fails only `condition_dates`
4. `corrected`: restores clean CSVs -> 0 failures
