# OMOP VRE Workshop — Start Here

This short guide explains how to make your private workshop copy, choose the right
tool for each exercise, generate `CDMV5.5.csv` for Rabbit-in-a-Hat, and keep the
limits of the synthetic starter data in mind.

## 1. Make your own private copy

Never work directly inside the shared read-only directory. Open a desktop terminal
and run the versioned bootstrap script:

```sh
python3 /data/omop/etl-source/workshop-cdm55/bootstrap.py
cd ~/omop-workshop
```

What `bootstrap.py` does:
- Copies the workshop atomically into `~/omop-workshop` with private (`0700`)
  permissions.
- Checks `WORKSHOP_VERSION` and never overwrites an existing copy. If your folder
  lags a newer staged release, it prints both versions and lets you copy into a
  separate folder (for example `--target omop-workshop-v2`).

## 2. Choose your pathway

| Pathway | Best for | Where it runs |
| --- | --- | --- |
| **ATLAS 3** | Searching vocabularies, building concept sets, defining and generating cohorts | Browser (`/atlas/`). Look for read-only `[Demo]` concept sets and cohorts you can inspect and copy into your own workspace. |
| **Ares** | Exploring Achilles characterization and Data Quality Dashboard (DQD) reports across CDM releases | Browser (`/ares/`). Read-only published summaries. |
| **Shiny (`OhdsiShinyModules`)** | Exploring published Strategus / CohortDiagnostics / Characterization aggregate study results (when enabled on your environment) | Browser (`/shiny/` or `/ares/shiny/`). Read-only aggregate results. |
| **Data2Evidence (D2E)** | Optional low-code exploration pathway (when deployed on your environment) | Separate browser URL if configured. Note: batch dataflow workers are not available in every training install; use the desktop notebooks for full ETL and study exercises. |
| **OMOP Desktop (JupyterLab + Terminal)** | Hands-on ETL (WhiteRabbit, Rabbit-in-a-Hat, Usagi, dbt), SQL (`psql` / `psycopg`), HADES & DARWIN EU R studies | Inside your personal desktop session (`~/omop-workshop`). Your home folder persists across restarts; `/tmp` and open terminals do not. |

### Notebooks in this folder

- **`Start here.ipynb`** — Self-contained click-through workshop (data profiling,
  2-table dbt build & negative test, private DuckDB GiBleed copy, reproducible
  aspirin study). Never contacts the shared PostgreSQL database.
- **`Longitudinal exercises.ipynb`** — Read-only SQL exercises against the optional
  shared `training_longitudinal` schema (`event_timeline`, `visit_linked_event`,
  `source_reconciliation`, and `integrity_audit`). If your cluster has not installed
  `training_longitudinal`, the notebook detects that cleanly and explains why.
  The notebook selects **OMOP (Python 3.13)** for its PostgreSQL driver.
  If you have an older copy, use the separate folder option in step 1 to open
  the updated notebook and keep your previous work.
- **`README.md`** — Full terminal walkthrough for dbt, HADES R scripts, and study
  bundle verification.

## 3. Generate `CDMV5.5.csv` for Rabbit-in-a-Hat

Rabbit-in-a-Hat 1.0.0 packages OMOP CDM 5.4 by default. Before mapping fields in
Rabbit-in-a-Hat, generate a CDM 5.5 target schema file from your read-only
PostgreSQL connection and load it via **Edit → Set Target Database → Load Custom…**:

```sh
# Option A: with psql
module load postgresanalytics/18.7.0
psql -Xq -v ON_ERROR_STOP=1 -f rabbit-target.sql > CDMV5.5.csv

# Option B: without psql (uses desktop PG* and PGPASSFILE settings)
/opt/omop-env/bin/python run_sql.py rabbit-target.sql > CDMV5.5.csv
```

## 4. Starter dataset limits (synthetic GiBleed 5.5)

The shared training CDM uses the open **Eunomia GiBleed** synthetic dataset
(2,694 synthetic people). Treat all outputs as **methods training only**, never
clinical or drug-safety evidence:

- **Small vocabulary (445 concepts):** Most `concept_ancestor` rows
  (65,104 of 65,690) point to concepts absent from the starter vocabulary. In
  ATLAS 3, **turn off "Include Descendants"** (`includeDescendants: false`) when
  building concept sets on GiBleed.
- **Incomplete visit linkage:** Upstream GiBleed omits most visits (only 1,037
  visits are present). Across the 215,791 retained clinical events in
  `training_longitudinal`, only **1,160** have verified visit links—not a random
  sample, so do not use visit-linked slices to estimate rates or prevalence.
- **Remaining integrity findings:** Even after removing 2,649 orphan observation
  periods and 187 out-of-period events, **17** blocking integrity findings remain
  in `training_longitudinal` (missing visits, missing type/demographic concepts in
  the starter vocabulary, and broken ancestor rows).
- **Synthetic demographics and privacy discipline:** Age distributions are
  artifacts of the simulator (for example, median age 3 years in the aspirin
  exercise). All workshop notebooks and reports suppress small cells (`< 5`) to
  practise aggregate-only reporting habits.
