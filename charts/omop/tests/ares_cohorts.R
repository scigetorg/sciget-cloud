# Unit tests for charts/omop/files/ares_cohorts.R. Needs R with jsonlite only.
source("charts/omop/files/ares_cohorts.R")

# --- Small-cell suppression -------------------------------------------------
stopifnot(
  # Nothing small, nothing hidden.
  identical(keep_partition_cells(c(60, 40), 100, 5), c(TRUE, TRUE)),
  # Hiding only the 3 would leave 100 - 97 = 3, so nothing can be shown.
  identical(keep_partition_cells(c(97, 3), 100, 5), c(FALSE, FALSE)),
  # The next smallest cell absorbs the small one.
  identical(keep_partition_cells(c(80, 17, 3), 100, 5), c(TRUE, FALSE, FALSE)),
  # Two small cells already hide each other once their sum exceeds the threshold.
  identical(keep_partition_cells(c(92, 4, 4), 100, 5), c(TRUE, FALSE, FALSE)),
  # People in no cell at all (unmapped race) are a small cell too.
  identical(keep_partition_cells(c(50, 47), 100, 5), c(TRUE, FALSE)),
  # The threshold is inclusive, as in Achilles.
  identical(keep_partition_cells(c(94, 6), 100, 5), c(TRUE, TRUE)),
  identical(keep_partition_cells(c(95, 5), 100, 5), c(FALSE, FALSE)),
  # A threshold of zero disables suppression.
  identical(keep_partition_cells(c(99, 1), 100, 0), c(TRUE, TRUE))
)
stopifnot(
  # A clinical covariate missing in 1..5 people identifies those people.
  identical(keep_covariates(c(50, 97, 100, 4), rep(102, 4), 100, 5),
            c(TRUE, FALSE, TRUE, FALSE)),
  # Rare clinical covariates are left out, rare demographic groups are not.
  identical(keep_covariates(c(9, 9, 991), c(102, 1, 1), 1000, 5), c(FALSE, TRUE, TRUE))
)

# --- Report formatting ------------------------------------------------------
cohorts <- data.frame(cohort_id = c(7, 100000), cohort_name = c('A "quoted", name', "Second"),
                      cohort_subjects = c(200, 100000))
analysis_ref <- data.frame(
  analysisId = c(1, 8, 102),
  analysisName = c("DemographicsGender", "DemographicsPriorObservationTime", "ConditionOccurrenceLongTerm"),
  domainId = c("Demographics", "Demographics", "Condition"),
  startDay = c(NA, NA, -365), endDay = c(NA, NA, 0)
)
covariate_ref <- data.frame(
  covariateId = c(8507001, 8532001, 1008, 4000102),
  covariateName = c("gender = MALE", "gender = FEMALE", "observation time (days) prior to index", "asthma"),
  analysisId = c(1, 1, 8, 102), conceptId = c(8507, 8532, 0, 4000)
)
covariates <- data.frame(
  cohortDefinitionId = c(7, 7, 7, 100000, 100000),
  covariateId = c(8507001, 8532001, 4000102, 8507001, 8532001),
  sumValue = c(50, 150, 20, 99997, 3)
)
continuous <- data.frame(
  cohortDefinitionId = c(7, 100000), covariateId = 1008, countValue = c(200, 5),
  averageValue = 1000.5, standardDeviation = 3, minValue = 1, p10Value = 2, p25Value = 3,
  medianValue = 4, p75Value = 5, p90Value = 6, maxValue = 100000
)
reports <- format_cohort_reports(cohorts, covariates, continuous, covariate_ref, analysis_ref, 5)
release <- file.path(tempfile("ares_"), "DEMO", "20260101")
dir.create(release, recursive = TRUE)
write_cohort_reports(reports, release)
read_report <- function(name) {
  utils::read.csv(file.path(release, paste0(name, ".csv")), colClasses = "character", check.names = FALSE)
}
for (name in names(COHORT_FILES)) stopifnot(identical(names(read_report(name)), COHORT_FILES[[name]]))

index <- read_report("cohort_index")
stopifnot(identical(index$cohort_id, c("7", "100000")),  # never 1e+05
          identical(index$cohort_subjects, c("200", "100000")),
          index$cohort_name[1] == 'A "quoted", name')

char <- read_report("cohort_characterization")
stopifnot(identical(char$cohort_id, c("7", "7", "7")),  # 99997/3 split fully hidden
          identical(char$mean, c("0.25", "0.75", "0.1")),
          identical(char$concept_id, c("8507", "8532", "4000")),
          identical(char$temporal_choice, c("", "", "T (-365d to 0d)")))

dist <- read_report("cohort_temporal_covariate_distribution")
stopifnot(nrow(dist) == 1, dist$cohort_id == "7", dist$max_value == "100000", dist$mean == "1000.5")
stopifnot(nrow(read_report("cohort_index_event_breakdown")) == 0)

# No cohorts: valid headers, no rows, nothing invented.
empty <- file.path(dirname(release), "20260201")
dir.create(empty)
write_cohort_reports(format_cohort_reports(cohorts[0, ], covariates, continuous, covariate_ref, analysis_ref, 5), empty)
for (name in names(COHORT_FILES)) {
  stopifnot(identical(readLines(file.path(empty, paste0(name, ".csv"))),
                      paste0('"', COHORT_FILES[[name]], '"', collapse = ",")))
}

# --- Release index ----------------------------------------------------------
old <- file.path(dirname(release), "20250101")  # retained from before cohort reports
partial <- file.path(dirname(release), "20250201")
dir.create(old)
dir.create(partial)
invisible(file.copy(file.path(release, "cohort_index.csv"), partial))
index_path <- file.path(dirname(dirname(release)), "index.json")
writeLines(paste0(
  '{"sources":[{"cdm_source_key":"DEMO","cdm_holder":null,"releases":[',
  '{"release_id":"20260201","count_person":2694},{"release_id":"20260101","count_person":123456789},',
  '{"release_id":"20250201"},{"release_id":"20250101"}]},',
  '{"cdm_source_key":"ELSEWHERE","releases":[{"release_id":"20260101"}]}]}'), index_path)
set_cohort_counts(index_path, dirname(release))
result <- jsonlite::read_json(index_path)
stopifnot(
  identical(vapply(result$sources[[1]]$releases, function(r) r$count_cohorts, integer(1)), c(0L, 2L, 0L, 0L)),
  result$sources[[1]]$releases[[2]]$count_person == 123456789,
  "cdm_holder" %in% names(result$sources[[1]]),
  is.null(result$sources[[2]]$releases[[1]]$count_cohorts)
)
unlink(dirname(dirname(release)), recursive = TRUE)
cat("ares_cohorts.R: all checks passed\n")
