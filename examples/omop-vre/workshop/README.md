# OMOP CDM 5.5 workshop

Use only synthetic Synthea CSV files. The shared PostgreSQL database stays read-only.

## Start in your home folder

Open a terminal in the OMOP desktop and copy the workshop to your home folder.
Your home folder is kept between sessions. `/tmp` and open terminals are lost
when your server restarts.

```sh
mkdir ~/omop-workshop &&
cp -r /data/omop/etl-source/workshop-cdm55/. ~/omop-workshop/ &&
chmod -R u+rwX,go-rwx ~/omop-workshop &&
cd ~/omop-workshop
```

If `mkdir` says the folder exists, you already have a copy. Use that one, or choose
a new folder name in all four lines.

If JupyterLab says "Server unavailable or unreachable", reload the page. If your
terminal is gone, open a new one, return to `~/omop-workshop` and load the module
again. Open large desktop applications one at a time, and save your work before
opening the next.

## Choose how to work

- **Click through it.** Open `Start here.ipynb` in your copy and choose
  **Run → Run All Cells**. It builds and tests the tables, then runs the study below
  and shows the results. No coding is needed. `guide.py` holds the code behind it.
- **Work in the terminal.** Follow the sections below. Read and change the code
  yourself.

## Which tool to open

| Task | Use |
| --- | --- |
| HADES or DARWIN EU packages in R | Terminal: `module load ohdsihades/1.23.0`, then `R` or `Rscript` |
| Editing R code, general statistics | RStudio. It is a separate container and does not include the HADES packages. |
| Python with `pyomop` or `psycopg` | A notebook with the **OMOP (Python 3.13)** kernel, not the base Python |
| `psql` | Terminal: `module load postgresanalytics/18.7.0` |
| dbt | Terminal: `module load dbt/1.12.8` |

You can edit a script in RStudio, save it in your home folder and run it with the
HADES `Rscript` in a terminal.

Use the `pyomop` library or command line for the workshop. The desktop
patch in [SciDesktop #190](https://github.com/scigetorg/scidesktop/pull/190)
fixes stdio startup for version 6.5.1. The workshop requires no model access.

## Profile and design

Scan the shared Synthea CSV directory in WhiteRabbit. In Rabbit-in-a-Hat 1.0.0,
choose **Edit → Set Target Database → Load Custom…** and open `CDMV5.5.csv`
before mapping fields. The packaged default is 5.4. To create the file from
the current PostgreSQL schema, run one of these with the desktop PG settings.

```sh
# With psql
module load postgresanalytics/18.7.0
psql -Xq -v ON_ERROR_STOP=1 -f rabbit-target.sql > CDMV5.5.csv

# Without psql
/opt/omop-env/bin/python run_sql.py rabbit-target.sql > CDMV5.5.csv
```

## Build and test

```sh
module load dbt/1.12.8
python3 workshop.py dbt build
```

The default input directory is `/data/omop/etl-source/synthea-100/csv`. A
successful run ends with `Input confirmed in compiled SQL` and the directory used.

Always run dbt through `workshop.py`. Desktop tools run in containers that do
not see variables you `export`, so dbt cannot see `SYNTHEA_CSV` on its own. If
you call `dbt build` directly, it stops and tells you the input is unknown.

Inspect `workshop.duckdb` in DuckDB and compare visit counts by concept. Then
make a check fail using a private copy of the input:

```sh
cp -r /data/omop/etl-source/synthea-100/csv ~/my-synthea
chmod -R u+w ~/my-synthea
export SYNTHEA_CSV=~/my-synthea
```

Edit one row of `~/my-synthea/encounters.csv` so that `STOP` is before `START`,
then run `python3 workshop.py dbt build` again. Only `visit_dates` should fail.
Restore the row and the build should pass.

Instructors can run the same three steps automatically before a class. This
uses a temporary copy and leaves your files alone:

```sh
python3 workshop.py check
```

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

## Analyse a private, writable CDM

Some DARWIN EU functions, such as `PatientProfiles::addAge`, need a schema they
can write to. The shared CDM does not allow that. Create your own copy of the
synthetic GiBleed data instead:

```sh
module load ohdsihades/1.23.0
Rscript private_cdm.R
```

This writes `private-gibleed.duckdb` in the current folder. The expected results are
2,694 people, and 1,927 users (947 male, 980 female) with 4,380 exposures of
aspirin 81 mg. These match the shared training data. The copy uses CDM 5.3, so use the shared
database for exercises about CDM 5.5. To reopen your copy in R:

```r
con <- DBI::dbConnect(duckdb::duckdb(), dbdir = "private-gibleed.duckdb")
cdm <- CDMConnector::cdmFromCon(con, cdmSchema = "main", writeSchema = "main")
```

Close other R sessions using the file first. To start again, delete
`private-gibleed.duckdb` and rerun the script.

## Complete and publish a study

This exercise takes one descriptive study from definition to published report.
It uses your private synthetic database and never contacts the shared one.

**Question.** Who has a first recorded aspirin 81 mg tablet, which listed
conditions start on the same day, and how many people have another record within
365 days? The study describes records. It cannot show why aspirin was recorded,
whether anyone took it or what it caused.

| File in `study/` | Purpose |
| --- | --- |
| `definition.json` | The settings: drug, observation days, follow-up and conditions |
| `cohort.sql` | The cohort rules, with comments |
| `run_study.R` | Runs the rules, checks the counts and publishes the results |
| `report.Rmd` | The report, written from the aggregate tables only |
| `check_bundle.py` | Checks a published bundle without the database |
| `reference/` | The expected results |

### 1. Read the definition

Open `study/definition.json` and `study/cohort.sql`. Before running anything,
write down:

- which date is the index date, and why it is chosen before the other rules
- what a person needs before and after that date to be included
- one group of people these rules leave out

### 2. Run the study

```sh
module load ohdsihades/1.23.0
Rscript private_cdm.R          # skip if you already have private-gibleed.duckdb
Rscript study/run_study.R      # about a minute
```

The study never replaces earlier results. If `study-output/first-aspirin-81mg`
already exists, perhaps from the notebook, use those results or rename the folder
and run again:

```sh
mv study-output/first-aspirin-81mg study-output/first-aspirin-81mg-old
```

The cohort starts with 1,927 people and ends with **1,473**. The run also repeats
the cohort with the DARWIN EU package PatientProfiles and compares every person.
If any check fails, nothing is published.

### 3. Read and check the results

The results are in `study-output/first-aspirin-81mg`. Open `report.html` from the
JupyterLab file browser. Then check the bundle:

```sh
python3 study/check_bundle.py study-output/first-aspirin-81mg
```

It should end with `1473 people, results match the reference`. Find the median age
in the report. What does it tell you about using this dataset for clinical questions?

### 4. Change one rule

```sh
cp study/definition.json study/my-definition.json
```

In your copy, change `study_id` to `no-washout` and `prior_observation_days` to 0.
Add `4094814` (bullet wound) to the condition list. Predict the cohort size, then run:

```sh
Rscript study/run_study.R study/my-definition.json
python3 study/check_bundle.py study-output/no-washout
```

Compare the two reports. Which age group changed, and why only that one? Why is one
condition marked `suppressed`?

### 5. Show that the check works

```sh
cp -r study-output/first-aspirin-81mg study-output/tampered
sed -i 's/1927/1928/' study-output/tampered/attrition.csv
python3 study/check_bundle.py study-output/tampered
```

This must fail with `attrition.csv changed after it was published`. Delete
`study-output/tampered` afterwards.

### 6. Hand it in

Publishing means writing the bundle to `study-output/` in your own workshop folder.
Nothing is uploaded or shared. Show your instructor `report.html` and the output of
the check, with your answers to these questions:

1. Who is in the cohort, and who was excluded?
2. What does the 9.0% describe, and what does it not show?
3. Which limitation matters most for this question?

The bundle holds counts, percentages and age quartiles, but no rows about individual
people. Counts from 1 to 4 are hidden or stop the run. Do not add
`private-gibleed.duckdb` to a bundle. These checks are for synthetic training data
and do not approve the release of real data.
