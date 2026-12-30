# Shared Strategus results bundle validation for both the publisher Job
# (shiny_strategus.R) and the live read-only viewer (run_shiny.R).
# Keeping both on the exact same validator guarantees the publisher can never
# switch current.json to a SQLite database or source_name the viewer rejects.

SUPPORTED_PRESETS <- c("gibleed-strategus")
MAX_SOURCE_NAME_CHARS <- 200L
MAX_PROTOCOL_LINK_CHARS <- 2048L
DEFAULT_PROTOCOL_LINK <- "https://ohdsi.github.io/Strategus/"
RELEASE_ID_PATTERN <- "^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$"

REQUIRED_STRATEGUS_SCHEMA <- list(
  database_meta_data = c(
    "cdm_source_name", "cdm_source_abbreviation", "cdm_holder", "source_description",
    "source_documentation_reference", "cdm_etl_reference", "source_release_date",
    "cdm_release_date", "cdm_version", "cdm_version_concept_id", "vocabulary_version",
    "database_id", "max_obs_period_end_date"
  ),
  cg_cohort_definition = c("cohort_definition_id", "cohort_name", "json", "sql_command"),
  cg_cohort_count = c("database_id", "cohort_id", "cohort_entries", "cohort_subjects"),
  cg_cohort_generation = c("database_id", "cohort_definition_id", "generation_status"),
  cd_cohort = c("cohort_id", "cohort_name", "json", "sql"),
  cd_database = c("database_id", "database_name"),
  cd_cohort_count = c("database_id", "cohort_id", "cohort_entries", "cohort_subjects"),
  ci_target_def = c("ref_id", "target_cohort_definition_id", "target_name"),
  ci_outcome_def = c("ref_id", "outcome_id", "outcome_cohort_definition_id", "outcome_name"),
  ci_tar_def = c("ref_id", "tar_id", "tar_start_with", "tar_start_offset", "tar_end_with", "tar_end_offset"),
  ci_subgroup_def = c("ref_id", "subgroup_id", "subgroup_name"),
  ci_incidence_summary = c(
    "ref_id", "database_id", "target_cohort_definition_id", "outcome_id", "tar_id",
    "subgroup_id", "persons_at_risk", "person_days", "outcomes",
    "incidence_proportion_p100p", "incidence_rate_p100py"
  ),
  c_target_counts = c("database_id", "setting_id", "characterization_target_id"),
  c_target_settings = c("database_id", "setting_id", "characterization_target_id", "target_id"),
  cm_analysis = c("analysis_id", "description"),
  cm_target_comparator = c("target_comparator_id", "target_id", "comparator_id"),
  cm_target_comparator_outcome = c("target_comparator_id", "outcome_id", "outcome_of_interest"),
  cm_result = c(
    "database_id", "analysis_id", "target_comparator_id", "outcome_id",
    "target_subjects", "comparator_subjects", "target_outcomes", "comparator_outcomes"
  ),
  cm_diagnostics_summary = c("database_id", "analysis_id", "target_comparator_id", "outcome_id")
)

validate_source_name_value <- function(val) {
  if (!is.character(val) || is.list(val) || length(val) != 1L || is.na(val)) {
    return(list(ok = FALSE, reason = "source_name must be a single non-NA string"))
  }
  # Check control characters BEFORE trimming so leading/trailing CR/LF/TAB fail closed.
  if (grepl("[[:cntrl:]]", val)) {
    return(list(ok = FALSE, reason = "source_name contains control characters"))
  }
  trimmed <- trimws(val)
  if (!nzchar(trimmed) || nchar(trimmed, type = "chars") > MAX_SOURCE_NAME_CHARS) {
    return(list(
      ok = FALSE,
      reason = sprintf("source_name must be 1..%d characters", MAX_SOURCE_NAME_CHARS)
    ))
  }
  list(ok = TRUE, value = trimmed)
}

validate_https_url_value <- function(val) {
  if (!is.character(val) || is.list(val) || length(val) != 1L || is.na(val) || !nzchar(val)) {
    return(list(ok = FALSE, reason = "protocol_link must be a non-empty https:// URL string"))
  }
  if (nchar(val, type = "chars") > MAX_PROTOCOL_LINK_CHARS) {
    return(list(
      ok = FALSE,
      reason = sprintf("protocol_link exceeds maximum length (%d chars)", MAX_PROTOCOL_LINK_CHARS)
    ))
  }
  if (grepl("[[:space:]\"'<>`\\\\[:cntrl:]]", val) ||
      !grepl("^https://[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*(:[0-9]{1,5})?([/?#].*)?$", val)) {
    return(list(ok = FALSE, reason = "protocol_link must be a valid https:// URL without embedded credentials"))
  }
  list(ok = TRUE, value = val)
}

validate_strategus_sqlite <- function(sqlite_path) {
  conn <- tryCatch(
    DBI::dbConnect(RSQLite::SQLite(), sqlite_path, flags = RSQLite::SQLITE_RO, synchronous = NULL),
    error = function(e) NULL
  )
  if (is.null(conn)) {
    return(list(ok = FALSE, reason = "results.sqlite cannot be opened as a SQLite database"))
  }
  on.exit(try(DBI::dbDisconnect(conn), silent = TRUE))

  qc <- tryCatch(
    DBI::dbGetQuery(conn, "PRAGMA quick_check;")[[1]],
    error = function(e) NULL
  )
  if (!is.character(qc) || length(qc) != 1L || !identical(tolower(qc), "ok")) {
    return(list(ok = FALSE, reason = "results.sqlite failed SQLite quick_check"))
  }

  tables <- tryCatch(tolower(DBI::dbListTables(conn)), error = function(e) character(0))
  required_tables <- names(REQUIRED_STRATEGUS_SCHEMA)
  missing_tables <- setdiff(required_tables, tables)
  if (length(missing_tables) > 0L) {
    return(list(
      ok = FALSE,
      reason = sprintf("results.sqlite missing required tables: %s", paste(missing_tables, collapse = ", "))
    ))
  }

  table_counts <- list()
  for (tbl in required_tables) {
    actual_cols <- tryCatch(tolower(DBI::dbListFields(conn, tbl)), error = function(e) character(0))
    missing_cols <- setdiff(REQUIRED_STRATEGUS_SCHEMA[[tbl]], actual_cols)
    if (length(missing_cols) > 0L) {
      return(list(
        ok = FALSE,
        reason = sprintf("results.sqlite table %s missing columns: %s", tbl, paste(missing_cols, collapse = ", "))
      ))
    }
    cnt <- tryCatch(
      as.numeric(DBI::dbGetQuery(conn, sprintf('SELECT COUNT(*) AS n FROM "%s";', tbl))[[1]][1]),
      error = function(e) NA_real_
    )
    if (is.na(cnt) || cnt < 1) {
      return(list(ok = FALSE, reason = sprintf("results.sqlite table %s is empty or unreadable", tbl)))
    }
    table_counts[[tbl]] <- as.integer(min(cnt, .Machine$integer.max))
  }

  DBI::dbDisconnect(conn)
  on.exit(NULL)

  # Execute the exact read-only module queries used by all 6 OhdsiShinyModules tabs
  # so any missing column, broken join, or schema drift fails closed before launch/publish.
  cd <- DatabaseConnector::createConnectionDetails(dbms = "sqlite", server = sqlite_path)
  ch <- tryCatch(ResultModelManager::ConnectionHandler$new(cd), error = function(e) NULL)
  if (is.null(ch)) {
    return(list(ok = FALSE, reason = "failed to open ConnectionHandler for results.sqlite"))
  }
  on.exit(try(ch$closeConnection(), silent = TRUE))

  rds <- OhdsiShinyAppBuilder::createDefaultResultDatabaseSettings(
    schema = "main",
    databaseTable = "database_meta_data"
  )

  run_probe <- function(label, fn) {
    res <- tryCatch(suppressWarnings(fn()), error = function(e) e)
    if (inherits(res, "error")) {
      return(list(ok = FALSE, reason = sprintf("module smoke query %s failed: %s", label, conditionMessage(res))))
    }
    if (!is.data.frame(res) || nrow(res) < 1L) {
      return(list(ok = FALSE, reason = sprintf("module smoke query %s returned no rows", label)))
    }
    list(ok = TRUE)
  }

  probes <- list(
    list("DataSources", function() {
      OhdsiReportGenerator::getDatabaseDetails(ch, schema = rds$schema, databaseTable = rds$databaseTable)
    }),
    list("Cohorts", function() {
      OhdsiShinyModules:::getCohortGeneratorCohortCounts(ch, rds)
    }),
    list("CohortDiagnostics", function() {
      ch$queryDb("SELECT c.cohort_id, c.cohort_name, cc.cohort_entries, cc.cohort_subjects, d.database_name FROM main.cd_cohort c JOIN main.cd_cohort_count cc ON cc.cohort_id = c.cohort_id JOIN main.cd_database d ON d.database_id = cc.database_id;")
    }),
    list("Characterization", function() {
      OhdsiReportGenerator::getTargetTable(ch, schema = rds$schema, cgTablePrefix = rds$cgTablePrefix, cTablePrefix = rds$cTablePrefix)
    }),
    list("Incidence", function() {
      OhdsiReportGenerator::getIncidenceRates(ch, schema = rds$schema, ciTablePrefix = rds$incidenceTablePrefix, cgTablePrefix = rds$cgTablePrefix, databaseTable = rds$databaseTable)
    }),
    list("Estimation", function() {
      OhdsiReportGenerator::getCMEstimation(ch, schema = rds$schema, cmTablePrefix = rds$cmTablePrefix, cgTablePrefix = rds$cgTablePrefix, databaseTable = rds$databaseTable)
    })
  )

  for (p in probes) {
    check <- run_probe(p[[1]], p[[2]])
    if (!isTRUE(check$ok)) return(check)
  }

  list(ok = TRUE, table_counts = table_counts)
}
