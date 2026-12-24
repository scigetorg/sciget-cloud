# Run the workshop's descriptive study and publish an aggregate-only bundle.
#
#   module load ohdsihades/1.23.0
#   Rscript private_cdm.R                              # once
#   Rscript study/run_study.R                          # reference study
#   Rscript study/run_study.R study/my-definition.json # your own variant
#
# Input is the private-gibleed.duckdb next to private_cdm.R. Output always goes to
# study-output/<study_id> in the same folder. Neither path can be changed. A folder
# that already exists is never replaced, and nothing is sent over the network.
options(warn = 1, scipen = 999)
Sys.umask("077")
MIN_CELL <- 5L
TABLES <- c("attrition", "characteristics", "age_summary", "index_day_conditions", "repeat_records")
FILES <- c(paste0(TABLES, ".csv"), "checks.csv", "environment.csv", "definition.json",
           "cohort.sql", "report.html", "manifest.csv")

fail <- function(...) stop(..., call. = FALSE)
script <- sub("^--file=", "", grep("^--file=", commandArgs(FALSE), value = TRUE)[1])
if (is.na(script)) fail("Run this file with Rscript.")
study <- dirname(normalizePath(script))
workshop <- dirname(study)

# ---- Where it may read and write --------------------------------------------
home <- normalizePath(Sys.getenv("HOME"), mustWork = TRUE)
if (home == "/" || !startsWith(paste0(workshop, "/"), paste0(home, "/"))) {
  fail("Copy the workshop into your home folder first. This study does not write anywhere else.")
}
db <- file.path(workshop, "private-gibleed.duckdb")
if (!file.exists(db)) fail("Cannot find ", db, ". Run `Rscript private_cdm.R` in ", workshop, " first.")

# ---- Definition --------------------------------------------------------------
args <- commandArgs(trailingOnly = TRUE)
if (length(args) > 1) fail("Usage: Rscript study/run_study.R [definition.json]")
reference_path <- file.path(study, "definition.json")
definition_path <- if (length(args)) args[[1]] else reference_path

read_definition <- function(path) {
  d <- tryCatch(jsonlite::fromJSON(path), error = function(e) fail("Cannot read ", path, ": ", conditionMessage(e)))
  fields <- c("study_id", "title", "index_drug_concept_id", "prior_observation_days",
              "follow_up_days", "index_day_condition_concept_ids")
  if (!is.list(d) || !setequal(names(d), fields)) fail(path, " must have exactly these fields: ", toString(fields))
  whole <- function(field, low, high, max_length = 1) {
    x <- d[[field]]
    if (!is.numeric(x) || !length(x) || length(x) > max_length || anyNA(x) || any(x != round(x)) ||
        any(x < low | x > high) || anyDuplicated(x)) {
      fail(field, " must hold 1 to ", max_length, " different whole numbers from ", low, " to ", high)
    }
    as.integer(x)
  }
  text <- function(field, pattern) {
    x <- d[[field]]
    if (!is.character(x) || length(x) != 1 || !grepl(pattern, x)) fail(field, " must match ", pattern)
    x
  }
  list(
    study_id = text("study_id", "^[a-z0-9][a-z0-9-]{0,39}$"),
    title = text("title", "^[A-Za-z0-9 ,.()-]{1,100}$"),
    index_drug_concept_id = whole("index_drug_concept_id", 1, .Machine$integer.max),
    prior_observation_days = whole("prior_observation_days", 0, 3650),
    follow_up_days = whole("follow_up_days", 1, 3650),
    index_day_condition_concept_ids = whole("index_day_condition_concept_ids", 1, .Machine$integer.max, 10)
  )
}
definition <- read_definition(definition_path)
reference <- read_definition(reference_path)
labels <- c("study_id", "title")
is_reference <- identical(definition[setdiff(names(definition), labels)], reference[setdiff(names(reference), labels)])
if (!is_reference && definition$study_id == reference$study_id) {
  fail("You changed the study, so give it a new study_id. '", reference$study_id, "' is the reference study.")
}

# ---- Where the results go ----------------------------------------------------
is_link <- function(path) !Sys.readlink(path) %in% c(NA, "")
output <- file.path(workshop, "study-output")
target <- file.path(output, definition$study_id)
if (is_link(output)) fail(output, " is a link. Remove the link and run again.")
taken <- function() {
  fail(target, " already exists. This study never replaces or deletes earlier results. ",
       "Rename that folder, or use a new study_id, and run again.")
}
if (is_link(target) || file.exists(target)) taken()

# ---- Work on a temporary copy, so your database is never changed -------------
work <- tempfile("study-")
dir.create(work)
if (!file.copy(db, file.path(work, "cdm.duckdb"))) fail("Cannot copy ", db)
suppressPackageStartupMessages(library(dplyr))
con <- DBI::dbConnect(duckdb::duckdb(shared_home = FALSE), dbdir = file.path(work, "cdm.duckdb"))
ask <- function(sql) DBI::dbGetQuery(con, sql)
count <- function(sql) as.integer(ask(sql)[[1]])

checks <- data.frame(check = character(), observed = character(), expected = character())
check <- function(name, observed, expected) {
  if (!identical(as.character(observed), as.character(expected))) {
    fail("Check failed: ", name, ". Expected ", expected, ", got ", observed, ". Nothing was published.")
  }
  checks[nrow(checks) + 1, ] <<- c(name, as.character(observed), as.character(expected))
}

# ---- Source checks: only the supplied synthetic dataset is accepted ----------
rows <- c(person = 2694L, observation_period = 5343L, drug_exposure = 67707L, condition_occurrence = 65332L)
for (table in names(rows)) {
  check(paste("Source rows in", table), count(paste("SELECT count(*) FROM", table)), rows[[table]])
}
check("Source aspirin 81 mg records", count("SELECT count(*) FROM drug_exposure WHERE drug_concept_id = 19059056"), 4380L)
check("Source people with aspirin 81 mg",
      count("SELECT count(DISTINCT person_id) FROM drug_exposure WHERE drug_concept_id = 19059056"), 1927L)
check("Observation periods without a person, not used",
      count("SELECT count(*) FROM observation_period o ANTI JOIN person p ON p.person_id = o.person_id"), 2649L)

# ---- Cohort ------------------------------------------------------------------
sql <- paste(readLines(file.path(study, "cohort.sql")), collapse = "\n")
for (name in setdiff(names(definition), labels)) {
  sql <- gsub(paste0("@", name, "\\b"), paste(definition[[name]], collapse = ", "), sql)
}
code <- gsub("--[^\n]*", "", sql)
if (grepl("@", code, fixed = TRUE)) fail("cohort.sql has a parameter that the definition does not set.")
for (statement in strsplit(code, ";", fixed = TRUE)[[1]]) {
  if (nzchar(trimws(statement))) invisible(DBI::dbExecute(con, statement))
}
cohort <- ask("SELECT * FROM study_cohort ORDER BY person_id")
n <- nrow(cohort)
if (n < MIN_CELL) fail("Fewer than ", MIN_CELL, " people are eligible. Nothing was published.")

# ---- Check the SQL against a separate DARWIN EU implementation ---------------
cdm <- suppressMessages(CDMConnector::cdmFromCon(con, cdmSchema = "main", writeSchema = "main", cdmName = "private_gibleed"))
second <- cdm$drug_exposure |>
  filter(drug_concept_id == !!definition$index_drug_concept_id) |>
  group_by(person_id) |>
  summarise(index_date = min(drug_exposure_start_date, na.rm = TRUE), .groups = "drop") |>
  PatientProfiles::addDemographics(indexDate = "index_date", ageImposeMonth = FALSE, ageImposeDay = FALSE) |>
  collect() |>
  filter(prior_observation >= definition$prior_observation_days, future_observation >= definition$follow_up_days) |>
  arrange(person_id)
fields <- c("person_id", "index_date", "sex", "age", "prior_observation", "future_observation")
flat <- function(x) as.data.frame(lapply(x, as.character))
mine <- flat(setNames(cohort[c("person_id", "index_date", "sex", "age", "prior_days", "future_days")], fields))
theirs <- flat(second[fields])
check("Cohort people, SQL and PatientProfiles", n, nrow(second))
check("People whose details differ, SQL and PatientProfiles",
      nrow(anti_join(mine, theirs, by = fields)) + nrow(anti_join(theirs, mine, by = fields)), 0L)
later <- cdm$drug_exposure |>
  filter(drug_concept_id == !!definition$index_drug_concept_id) |>
  select(person_id, drug_exposure_start_date) |>
  collect() |>
  inner_join(second[c("person_id", "index_date")], by = "person_id") |>
  mutate(days = as.integer(drug_exposure_start_date - index_date)) |>
  filter(days >= 1, days <= definition$follow_up_days)
check("People with a repeat record, SQL and dplyr", count("SELECT count(*) FROM study_repeat"), n_distinct(later$person_id))

# ---- Aggregate results -------------------------------------------------------
percent <- function(x, total) sprintf("%.1f", 100 * x / total)
# Groups that add up to a published total reveal a hidden cell by subtraction, so
# a small one stops the run. Independent rows, such as conditions, are masked.
no_small <- function(x, what) {
  if (any(x > 0 & x < MIN_CELL)) {
    fail(what, " has a count from 1 to ", MIN_CELL - 1, ". Nothing was published. Choose a broader definition.")
  }
  x
}

steps <- c(
  count("SELECT count(*) FROM study_index"),
  count("SELECT count(*) FROM study_candidate WHERE prior_days IS NOT NULL"),
  count(paste("SELECT count(*) FROM study_candidate WHERE prior_days >=", definition$prior_observation_days)),
  n
)
attrition <- data.frame(
  step = seq_along(steps),
  rule = c("First record of the index drug concept",
           "Index date inside an observation period",
           paste("At least", definition$prior_observation_days, "days observed before the index date"),
           paste("At least", definition$follow_up_days, "days observed after the index date")),
  people = no_small(steps, "Attrition"),
  excluded = no_small(c(0L, -diff(steps)), "Attrition")
)

tally_levels <- function(variable, values, levels) {
  if (anyNA(values) || !all(values %in% levels)) fail(variable, " has a value outside its groups.")
  people <- no_small(as.integer(table(factor(values, levels))), variable)
  data.frame(variable, level = levels, people, denominator = n, percent = percent(people, n))
}
year <- as.integer(format(cohort$index_date, "%Y"))
characteristics <- rbind(
  tally_levels("Sex", cohort$sex, c("Female", "Male", "Other or unknown")),
  tally_levels("Age at index date", as.character(cut(cohort$age, c(0, 5, 10, 18, Inf), right = FALSE,
    labels = c("0 to 4", "5 to 9", "10 to 17", "18 or over"))), c("0 to 4", "5 to 9", "10 to 17", "18 or over")),
  tally_levels("Year of index date", as.character(cut(year, c(0, 1950, 1970, Inf), right = FALSE,
    labels = c("Before 1950", "1950 to 1969", "1970 or later"))), c("Before 1950", "1950 to 1969", "1970 or later"))
)
quartiles <- quantile(cohort$age, c(.25, .5, .75), type = 2, names = FALSE)
age_summary <- data.frame(people = n, lower_quartile = quartiles[1], median = quartiles[2], upper_quartile = quartiles[3])

ids <- definition$index_day_condition_concept_ids
found <- ask("SELECT condition_concept_id, count(*) AS people FROM study_condition GROUP BY 1")
names_found <- ask(paste0("SELECT concept_id, concept_name FROM concept WHERE domain_id = 'Condition' AND concept_id IN (",
                          paste(ids, collapse = ", "), ")"))
if (!all(ids %in% names_found$concept_id)) fail("Not a condition in this vocabulary: ", toString(setdiff(ids, names_found$concept_id)))
people <- as.integer(found$people[match(ids, found$condition_concept_id)])
people[is.na(people)] <- 0L
hide <- (people > 0 & people < MIN_CELL) | (people < n & n - people < MIN_CELL)
index_day_conditions <- data.frame(
  concept_id = ids, concept_name = names_found$concept_name[match(ids, names_found$concept_id)],
  people = ifelse(hide, "suppressed", people), denominator = n, percent = ifelse(hide, "suppressed", percent(people, n))
)

repeated <- cohort$person_id %in% ask("SELECT person_id FROM study_repeat")$person_id
groups <- c("All", intersect(c("Female", "Male", "Other or unknown"), cohort$sex))
repeat_records <- do.call(rbind, lapply(groups, function(group) {
  use <- group == "All" | cohort$sex == group
  yes <- no_small(sum(repeated[use]), "Repeat records")
  no_small(sum(use) - yes, "People without a repeat record")
  data.frame(sex = group, people = yes, denominator = sum(use), percent = percent(yes, sum(use)))
}))

results <- list(attrition = attrition, characteristics = characteristics, age_summary = age_summary,
                index_day_conditions = index_day_conditions, repeat_records = repeat_records)
DBI::dbDisconnect(con, shutdown = TRUE)

# ---- Build the bundle, then move it into place -------------------------------
dir.create(output, showWarnings = FALSE)
stage <- tempfile(".building-", output)
if (!dir.create(stage)) fail("Cannot write in ", output)

publish <- function() {
  on.exit(unlink(c(stage, work), recursive = TRUE))
  save <- function(x, name) write.csv(x, file.path(stage, paste0(name, ".csv")), row.names = FALSE, quote = TRUE, eol = "\n")
  for (name in TABLES) save(results[[name]], name)
  if (is_reference) {
    for (name in TABLES) {
      same <- identical(readLines(file.path(stage, paste0(name, ".csv"))),
                        readLines(file.path(study, "reference", paste0(name, ".csv"))))
      check(paste("Matches the reference:", name), if (same) "same" else "different", "same")
    }
  }
  save(checks, "checks")
  packages <- c("CDMConnector", "PatientProfiles", "dplyr", "duckdb", "rmarkdown")
  save(data.frame(component = c("R", packages),
                  version = c(as.character(getRversion()), vapply(packages, function(p) as.character(packageVersion(p)), ""))),
       "environment")
  writeLines(jsonlite::toJSON(definition, auto_unbox = TRUE, pretty = TRUE), file.path(stage, "definition.json"))
  writeLines(sql, file.path(stage, "cohort.sql"))
  # The report is given the aggregate files only. It never sees the database.
  file.copy(file.path(study, "report.Rmd"), work)
  rmarkdown::render(file.path(work, "report.Rmd"), output_file = "report.html", output_dir = stage, quiet = TRUE,
                    params = list(bundle = stage, reference = is_reference), envir = new.env(parent = globalenv()))
  contents <- setdiff(FILES, "manifest.csv")
  save(data.frame(file = contents, sha256 = vapply(file.path(stage, contents), digest::digest, "", algo = "sha256", file = TRUE)),
       "manifest")
  if (!setequal(list.files(stage, all.files = TRUE, no.. = TRUE), FILES)) fail("Unexpected files in the bundle. Nothing was published.")
  # dir.create fails if anything has appeared here since the first check. Renaming
  # then replaces only that new, empty folder, and fails if it is no longer empty.
  if (!dir.create(target, showWarnings = FALSE)) taken()
  if (!file.rename(stage, target)) fail("Cannot write ", target)
}
publish()

print(attrition, row.names = FALSE)
cat("\nPassed", nrow(checks), "checks.", if (is_reference) "Results match the reference.\n" else
  "This is a modified study, so there are no reference results to match.\n")
cat("Published locally:", target, "\n")
cat("Next: python3 study/check_bundle.py", file.path("study-output", definition$study_id), "\n")
