# OMOP CDM 5.5 workshop

Copy this directory to your writable home in the OMOP desktop. Start in the copy.
Use only synthetic Synthea CSV files. The shared PostgreSQL database stays read-only.

## Profile and design

Scan the shared Synthea CSV directory in WhiteRabbit. In Rabbit-in-a-Hat 1.0.0,
choose **Edit → Set Target Database → Load Custom…** and open `CDMV5.5.csv`
before mapping fields. The packaged default is 5.4. To create the file from
the current PostgreSQL schema, run the command below with the desktop PG settings.

```sh
psql -Xq -v ON_ERROR_STOP=1 -f rabbit-target.sql > CDMV5.5.csv
```

## Build and test

Run the following with dbt-duckdb. The default input directory is
`/data/omop/etl-source/synthea-100/csv`. Set `SYNTHEA_CSV` to use another Synthea export.

```sh
dbt build --profiles-dir .
```

Inspect `workshop.duckdb` in DuckDB. Compare visit counts by concept, then change
a date in a private copy of the input and rerun to see a failing check.
This exercise covers two tables. Identifiers are deterministic within DuckDB,
not anonymised. Unmapped values use concept 0. Review the assumed EHR visit
provenance and visit mappings before reusing them elsewhere.

## Query standard concepts

Use the desktop PostgreSQL reader for this exercise. The training views omit
source fields and unmatched periods. The original CDM remains available for comparison.

```sql
SELECT count(DISTINCT person_id), count(*)
FROM training_analysis.drug_exposure
WHERE drug_concept_id IN (1112807, 19059056);
```
