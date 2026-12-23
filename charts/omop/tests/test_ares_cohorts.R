# Usage: Rscript test_ares_cohorts.R path/to/ares_cohorts.R
# Needs a DISPOSABLE PostgreSQL: PGHOST PGPORT PGDATABASE PGUSER PGPASSWORD.
# All fixtures live in temp tables, so nothing persists.
source(commandArgs(trailingOnly = TRUE)[1])
options(errorReportFileLocation = tempdir())
suppressPackageStartupMessages(library(DatabaseConnector))

conn <- connect(createConnectionDetails(
  dbms = "postgresql",
  server = paste0(Sys.getenv("PGHOST"), "/", Sys.getenv("PGDATABASE")),
  port = as.integer(Sys.getenv("PGPORT", "5432")),
  user = Sys.getenv("PGUSER"), password = Sys.getenv("PGPASSWORD"),
  pathToDriver = Sys.getenv("DATABASECONNECTOR_JAR_FOLDER")
))
run <- function(sql) executeSql(conn, sql, progressBar = FALSE, reportOverallTime = FALSE)

# pg_temp stands in for the CDM schema.
run("
  CREATE TEMP TABLE person (person_id bigint PRIMARY KEY);
  CREATE TEMP TABLE drug_exposure (
    person_id bigint, drug_concept_id int, drug_exposure_start_date date);
  INSERT INTO person VALUES (1), (2), (3), (4), (5);
  INSERT INTO drug_exposure VALUES
    (1, 19059056, '2020-03-01'), (1, 19059056, '2020-01-15'), (1, 19059056, '2020-01-15'),
    (2, 19059056, '2021-06-01'), (2, 19059056, NULL), (2, 1112807, '2019-01-01'),
    (3, 19059056, '2022-02-02'),
    (4, 1112807,  '2020-01-01'),
    (5, 19059056, NULL),
    (99, 19059056, '2020-01-01');")

build <- function(threshold) {
  run("DROP TABLE IF EXISTS pg_temp.ares_cohort;")
  training_aspirin_cohorts(conn, "pg_temp", threshold)
}

one <- build(2)
stopifnot(
  identical(names(one), c("cohort_id", "cohort_name", "cohort_subjects")),
  nrow(one) == 1L, one$cohort_id == 1L, one$cohort_subjects == 3,
  one$cohort_name == "First exposure to Aspirin 81 mg"
)

# Repeats collapse to the earliest date. Orphan 99, wrong-concept 4 and
# undated 5 are absent.
rows <- querySql(conn, "
  SELECT cohort_definition_id, subject_id, cohort_start_date, cohort_end_date
  FROM pg_temp.ares_cohort ORDER BY subject_id;")
names(rows) <- tolower(names(rows))
stopifnot(
  all(rows$cohort_definition_id == 1), identical(as.numeric(rows$subject_id), c(1, 2, 3)),
  identical(as.character(rows$cohort_start_date), c("2020-01-15", "2021-06-01", "2022-02-02")),
  identical(rows$cohort_start_date, rows$cohort_end_date)
)

# Exactly at the threshold is suppressed, with the columns kept.
for (threshold in c(3, 4)) {
  none <- build(threshold)
  stopifnot(nrow(none) == 0L, identical(names(none), names(one)), length(none$cohort_id) == 0L)
}
run("DELETE FROM pg_temp.drug_exposure;")
stopifnot(nrow(build(0)) == 0L)

for (bad in list(NA_integer_, NULL, "5", -1, c(1, 2))) {
  stopifnot(inherits(try(training_aspirin_cohorts(conn, "pg_temp", bad), silent = TRUE), "try-error"))
}
invisible(disconnect(conn))
cat("ares_cohorts: all checks passed\n")
