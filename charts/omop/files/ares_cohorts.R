# Cohort reports for Ares.
#
# The Ares SPA links every release to cohort_index.csv and three drilldown
# files, but neither Achilles 1.7 nor AresIndexer 0.2 writes them. Build them
# from cohorts that are already materialised in the CDM database, using
# OHDSI FeatureExtraction for the statistics.
#
# Every person counts once, at their earliest cohort entry, so each cell is a
# number of people. Cells of 1..SMALL_CELL_COUNT people are never written, nor is
# anything that would let a reader recover one by subtraction.

COHORT_FILES <- list(
  cohort_index = c("cohort_id", "cohort_name", "cohort_subjects"),
  cohort_characterization = c(
    "cohort_id", "cohort_name", "covariate_name", "concept_id", "analysis_name",
    "domain_id", "temporal_choice", "mean", "sd"
  ),
  cohort_temporal_covariate_distribution = c(
    "cohort_id", "cohort_name", "covariate_name", "mean", "sd", "min_value",
    "p_10_value", "p_25_value", "median_value", "p_75_value", "p_90_value", "max_value"
  ),
  # Needs each cohort's entry-event definition, which this database does not
  # hold. Always published empty rather than guessed from index-day records.
  cohort_index_event_breakdown = c(
    "cohort_id", "concept_id", "concept_name", "domain_field", "vocabulary_id",
    "subject_count", "concept_count"
  )
)

# Demographic analyses whose cells partition the cohort: gender, age group, race
# and ethnicity. Their cells can be recovered from each other and the total.
PARTITION_ANALYSES <- c(1, 3, 4, 5)

# Clinical covariates are limited to the common ones to keep browser CSVs small.
MIN_CLINICAL_MEAN <- 0.01

# Plain digits: write.csv would otherwise render 100000 as 1e+05.
plain <- function(x) {
  out <- format(x, scientific = FALSE, trim = TRUE, digits = 12, drop0trailing = TRUE)
  out[is.na(x)] <- ""
  out
}

empty_cohort_reports <- function() {
  lapply(COHORT_FILES, function(cols) {
    stats::setNames(as.data.frame(rep(list(character(0)), length(cols))), cols)
  })
}

# Which cells of one partition can be published, given the cohort size.
keep_partition_cells <- function(counts, total, threshold) {
  keep <- counts > threshold
  repeat {
    hidden <- total - sum(counts[keep])
    if (!any(keep) || hidden == 0 || hidden > threshold) return(keep)
    # The hidden remainder is itself a small cell: hide the next smallest too.
    keep[which(keep)[which.min(counts[keep])]] <- FALSE
  }
}

# Which rows of one cohort's binary covariates can be published.
keep_covariates <- function(counts, analysis_ids, total, threshold) {
  absent <- total - counts
  keep <- counts > threshold & (absent == 0 | absent > threshold) &
    counts / total >= MIN_CLINICAL_MEAN
  for (id in intersect(PARTITION_ANALYSES, analysis_ids)) {
    i <- which(analysis_ids == id)
    keep[i] <- keep_partition_cells(counts[i], total, threshold)
  }
  keep
}

# `cohorts`: cohort_id, cohort_name, cohort_subjects. The other arguments are
# FeatureExtraction's aggregated covariate tables as data frames.
format_cohort_reports <- function(cohorts, covariates, continuous, covariate_ref,
                                  analysis_ref, threshold) {
  reports <- empty_cohort_reports()
  if (!nrow(cohorts)) return(reports)

  reports$cohort_index <- data.frame(
    cohort_id = plain(cohorts$cohort_id),
    cohort_name = cohorts$cohort_name,
    cohort_subjects = plain(cohorts$cohort_subjects)
  )

  ref <- merge(covariate_ref, analysis_ref, by = "analysisId")
  row_of <- function(df) match(df$cohortDefinitionId, cohorts$cohort_id)

  bin <- merge(covariates, ref, by = "covariateId")
  if (nrow(bin)) {
    at <- row_of(bin)
    keep <- logical(nrow(bin))
    for (i in split(seq_len(nrow(bin)), at)) {
      keep[i] <- keep_covariates(bin$sumValue[i], bin$analysisId[i],
                                 cohorts$cohort_subjects[at[i[1]]], threshold)
    }
    bin <- bin[keep, , drop = FALSE]
    at <- at[keep]
  }
  if (nrow(bin)) {
    p <- bin$sumValue / cohorts$cohort_subjects[at]
    out <- data.frame(
      cohort_id = plain(cohorts$cohort_id[at]),
      cohort_name = cohorts$cohort_name[at],
      covariate_name = bin$covariateName,
      concept_id = plain(bin$conceptId),
      analysis_name = bin$analysisName,
      domain_id = bin$domainId,
      temporal_choice = ifelse(is.na(bin$startDay), "",
                               sprintf("T (%sd to %sd)", bin$startDay, bin$endDay)),
      mean = plain(signif(p, 6)),
      sd = plain(signif(sqrt(p * (1 - p)), 6))
    )
    reports$cohort_characterization <- out[order(at, bin$analysisId, bin$covariateId), ]
  }

  cont <- merge(continuous, ref, by = "covariateId")
  cont <- cont[cont$countValue > threshold, , drop = FALSE]
  if (nrow(cont)) {
    at <- row_of(cont)
    out <- data.frame(
      cohort_id = plain(cohorts$cohort_id[at]),
      cohort_name = cohorts$cohort_name[at],
      covariate_name = cont$covariateName,
      mean = plain(signif(cont$averageValue, 6)),
      sd = plain(signif(cont$standardDeviation, 6)),
      min_value = plain(cont$minValue),
      p_10_value = plain(cont$p10Value),
      p_25_value = plain(cont$p25Value),
      median_value = plain(cont$medianValue),
      p_75_value = plain(cont$p75Value),
      p_90_value = plain(cont$p90Value),
      max_value = plain(cont$maxValue)
    )
    reports$cohort_temporal_covariate_distribution <- out[order(at, cont$covariateId), ]
  }
  reports
}

# Cohorts in `schema` whose members all exist in the current person table and
# number more than `threshold`. Schemas are validated identifiers.
list_publishable_cohorts <- function(conn, schema, cdm_schema, threshold) {
  none <- data.frame(cohort_id = numeric(0), cohort_name = character(0),
                     cohort_subjects = numeric(0))
  query <- function(sql) {
    res <- DatabaseConnector::querySql(conn, sql)
    names(res) <- tolower(names(res))
    res
  }
  cols <- query(sprintf(paste(
    "SELECT table_name, column_name FROM information_schema.columns",
    "WHERE table_schema = '%s' AND table_name IN ('cohort', 'cohort_definition');"
  ), schema))
  has <- function(table, columns) all(columns %in% cols$column_name[cols$table_name == table])
  if (!has("cohort", c("cohort_definition_id", "subject_id", "cohort_start_date", "cohort_end_date"))) {
    cat(sprintf("No %s.cohort table; publishing an empty cohort index.\n", schema))
    return(none)
  }

  found <- query(sprintf(paste(
    "SELECT c.cohort_definition_id AS cohort_id,",
    "COUNT(DISTINCT c.subject_id) AS cohort_subjects,",
    "SUM(CASE WHEN p.person_id IS NULL THEN 1 ELSE 0 END) AS orphans",
    "FROM %s.cohort c LEFT JOIN %s.person p ON p.person_id = c.subject_id",
    "GROUP BY c.cohort_definition_id ORDER BY c.cohort_definition_id;"
  ), schema, cdm_schema))
  # Members missing from person mean the cohort was generated against another load.
  stale <- found$orphans > 0
  small <- !stale & found$cohort_subjects <= threshold
  cat(sprintf(
    "Found %d cohorts in %s.cohort: skipped %d with members absent from %s.person and %d at or below %d people.\n",
    nrow(found), schema, sum(stale), cdm_schema, sum(small), threshold
  ))
  found <- found[!stale & !small, , drop = FALSE]
  if (!nrow(found)) return(none)

  # Names come only from the same schema: ATLAS and CDM cohort IDs are unrelated.
  names_by_id <- character(0)
  if (has("cohort_definition", c("cohort_definition_id", "cohort_definition_name"))) {
    defs <- query(sprintf(paste(
      "SELECT cohort_definition_id AS cohort_id, MIN(cohort_definition_name) AS cohort_name",
      "FROM %s.cohort_definition GROUP BY cohort_definition_id;"
    ), schema))
    names_by_id <- stats::setNames(as.character(defs$cohort_name), plain(defs$cohort_id))
  }
  id <- plain(found$cohort_id)
  label <- unname(names_by_id[id])
  unnamed <- is.na(label) | !nzchar(trimws(label))
  label[unnamed] <- sprintf("Cohort definition %s", id[unnamed])
  data.frame(cohort_id = found$cohort_id, cohort_name = label,
             cohort_subjects = found$cohort_subjects)
}

# Builds #ares_cohort in the session's temp schema for FeatureExtraction.
# The table also exists, populated, when the cohort is suppressed: callers must
# only characterize the returned cohort_id values.
training_aspirin_cohorts <- function(conn, cdm_schema, threshold) {
  if (!is.numeric(threshold) || length(threshold) != 1L || !is.finite(threshold) || threshold < 0) {
    stop("Invalid cohort suppression threshold", call. = FALSE)
  }
  DatabaseConnector::executeSql(conn, sprintf("
    CREATE TEMP TABLE ares_cohort AS
    SELECT 1::int AS cohort_definition_id,
           d.person_id AS subject_id,
           min(d.drug_exposure_start_date) AS cohort_start_date,
           min(d.drug_exposure_start_date) AS cohort_end_date
    FROM %s.drug_exposure d
    JOIN %s.person p ON p.person_id = d.person_id
    WHERE d.drug_concept_id = 19059056
      AND d.drug_exposure_start_date IS NOT NULL
    GROUP BY d.person_id;", cdm_schema, cdm_schema),
    progressBar = FALSE, reportOverallTime = FALSE)
  # pg_temp is explicit so a same-named persistent table can never be counted.
  subjects <- as.numeric(DatabaseConnector::querySql(
    conn, "SELECT count(*) AS n FROM pg_temp.ares_cohort;")[[1]])
  cohorts <- data.frame(
    cohort_id = 1L,
    cohort_name = "First exposure to Aspirin 81 mg",
    cohort_subjects = subjects,
    stringsAsFactors = FALSE
  )
  cohorts[cohorts$cohort_subjects > threshold, , drop = FALSE]
}

build_cohort_reports <- function(connection_details, schema, cdm_schema, scratch_schema, threshold,
                                 training_aspirin = FALSE) {
  conn <- DatabaseConnector::connect(connection_details)
  on.exit(try(DatabaseConnector::disconnect(conn), silent = TRUE))
  if (training_aspirin) {
    cohorts <- training_aspirin_cohorts(conn, cdm_schema, threshold)
  } else {
    cohorts <- list_publishable_cohorts(conn, schema, cdm_schema, threshold)
    if (nrow(cohorts)) {
      DatabaseConnector::executeSql(conn, sprintf(paste(
        "CREATE TEMP TABLE ares_cohort AS",
        "SELECT DISTINCT ON (cohort_definition_id, subject_id)",
        "cohort_definition_id, subject_id, cohort_start_date, cohort_end_date",
        "FROM %s.cohort WHERE cohort_definition_id IN (%s)",
        "ORDER BY cohort_definition_id, subject_id, cohort_start_date, cohort_end_date;"
      ), schema, paste(plain(cohorts$cohort_id), collapse = ", ")),
      progressBar = FALSE, reportOverallTime = FALSE)
    }
  }
  if (!nrow(cohorts)) return(empty_cohort_reports())

  data <- FeatureExtraction::getDbCovariateData(
    connection = conn,
    cdmDatabaseSchema = cdm_schema,
    cohortTable = "#ares_cohort",
    cohortTableIsTemp = TRUE,
    cohortIds = cohorts$cohort_id,
    covariateSettings = FeatureExtraction::createCovariateSettings(
      useDemographicsGender = TRUE,
      useDemographicsAgeGroup = TRUE,
      useDemographicsRace = TRUE,
      useDemographicsEthnicity = TRUE,
      useDemographicsPriorObservationTime = TRUE,
      useDemographicsPostObservationTime = TRUE,
      useDemographicsTimeInCohort = TRUE,
      useConditionOccurrenceLongTerm = TRUE,
      useDrugExposureLongTerm = TRUE,
      useProcedureOccurrenceLongTerm = TRUE,
      longTermStartDays = -365,
      endDays = 0
    ),
    aggregated = TRUE,
    minCharacterizationCount = threshold + 1,
    tempEmulationSchema = scratch_schema
  )
  on.exit(try(Andromeda::close(data), silent = TRUE), add = TRUE)
  tables <- lapply(
    list(covariates = "covariates", continuous = "covariatesContinuous",
         covariate_ref = "covariateRef", analysis_ref = "analysisRef"),
    function(name) as.data.frame(dplyr::collect(data[[name]]))
  )
  do.call(format_cohort_reports, c(list(cohorts = cohorts), tables, list(threshold = threshold)))
}

write_cohort_reports <- function(reports, release_dir) {
  for (name in names(COHORT_FILES)) {
    utils::write.csv(reports[[name]][COHORT_FILES[[name]]],
                     file.path(release_dir, paste0(name, ".csv")), row.names = FALSE, na = "")
  }
}

# Record how many cohorts each release publishes, so the SPA only offers the
# Cohorts report where there is one. Counts what is on disk, including for
# releases retained from before cohort reports existed.
set_cohort_counts <- function(index_path, source_dirs) {
  dir_by_key <- stats::setNames(source_dirs, basename(source_dirs))
  index <- jsonlite::read_json(index_path)
  for (i in seq_along(index$sources)) {
    key <- as.character(index$sources[[i]]$cdm_source_key)
    if (!length(key) || !key %in% names(dir_by_key)) next
    for (j in seq_along(index$sources[[i]]$releases)) {
      release <- as.character(index$sources[[i]]$releases[[j]]$release_id)
      files <- file.path(dir_by_key[[key]], release, paste0(names(COHORT_FILES), ".csv"))
      index$sources[[i]]$releases[[j]]$count_cohorts <-
        if (all(file.exists(files))) nrow(utils::read.csv(files[1])) else 0L
    }
  }
  jsonlite::write_json(index, index_path, auto_unbox = TRUE, null = "null", digits = NA)
}
