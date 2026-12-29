#!/usr/bin/env Rscript
# Repeatable, atomic in-cluster OHDSI Strategus + OhdsiShinyModules results
# builder.
#
# Authenticates to omop-cdm-postgres using the dedicated least-privilege
# `omop_ares` reporting role (read-only on cdm/vocab, write on scratch) and
# stages a self-contained SQLite results database + reviewed OhdsiShinyAppBuilder
# app.R into a dot-directory on SHINY_RESULTS_DIR before atomically publishing
# into place. The live omop-shiny Deployment mounts SHINY_RESULTS_DIR read-only
# with zero database credentials and zero network egress.

options(
  errorReportFileLocation = tempdir()
)

Sys.umask("0022")
setwd(tempdir())

suppressPackageStartupMessages({
  library(DatabaseConnector)
  library(CohortGenerator)
  library(Strategus)
})

req_env <- function(name, default = NULL) {
  val <- Sys.getenv(name, unset = "")
  if (!nzchar(val)) {
    if (!is.null(default)) return(default)
    stop(sprintf("Required environment variable %s is empty", name), call. = FALSE)
  }
  val
}

validate_pg_ident <- function(val, label) {
  if (!is.character(val) || length(val) != 1L || nchar(val) == 0L || nchar(val) > 63L ||
      !grepl("^[a-z_][a-z0-9_]*$", val)) {
    stop(sprintf("Invalid PostgreSQL identifier for %s", label), call. = FALSE)
  }
}

html_escape <- function(val) {
  val <- as.character(val)
  val <- gsub("&", "&amp;", val, fixed = TRUE)
  val <- gsub("<", "&lt;", val, fixed = TRUE)
  val <- gsub(">", "&gt;", val, fixed = TRUE)
  val <- gsub("\"", "&quot;", val, fixed = TRUE)
  val <- gsub("'", "&#39;", val, fixed = TRUE)
  val
}

validate_https_url <- function(val, label) {
  if (!is.character(val) || length(val) != 1L || !nzchar(val) ||
      grepl("[[:space:]\"'<>`\\\\[:cntrl:]]", val) ||
      !grepl("^https://[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*(:[0-9]{1,5})?([/?#].*)?$", val)) {
    stop(sprintf("Invalid https:// URL for %s", label), call. = FALSE)
  }
}

build_gibleed_strategus_spec <- function() {
  cohort_def_set <- CohortGenerator::getCohortDefinitionSet(
    settingsFileName = "testdata/Cohorts.csv",
    jsonFolder = "testdata/cohorts",
    sqlFolder = "testdata/sql",
    packageName = "Strategus"
  )
  nco_cohort_set <- CohortGenerator::readCsv(
    file = system.file("testdata/negative_controls_concept_set.csv", package = "Strategus")
  )

  cg_mod <- CohortGeneratorModule$new()
  cohort_shared <- cg_mod$createCohortSharedResourceSpecifications(
    cohortDefinitionSet = cohort_def_set
  )
  nco_shared <- cg_mod$createNegativeControlOutcomeCohortSharedResourceSpecifications(
    negativeControlOutcomeCohortSet = nco_cohort_set,
    occurrenceType = "all",
    detectOnDescendants = TRUE
  )
  cg_spec <- cg_mod$createModuleSpecifications(generateStats = TRUE)

  cd_mod <- CohortDiagnosticsModule$new()
  cd_spec <- cd_mod$createModuleSpecifications(
    runInclusionStatistics = TRUE,
    runIncludedSourceConcepts = TRUE,
    runOrphanConcepts = TRUE,
    runTimeSeries = FALSE,
    runVisitContext = TRUE,
    runBreakdownIndexEvents = TRUE,
    runIncidenceRate = TRUE,
    runCohortRelationship = TRUE,
    runTemporalCohortCharacterization = TRUE
  )

  ci_mod <- CohortIncidenceModule$new()
  ir_design <- CohortIncidence::createIncidenceDesign(
    targetDefs = list(
      CohortIncidence::createCohortRef(id = 1, name = "Celecoxib"),
      CohortIncidence::createCohortRef(id = 2, name = "Diclofenac")
    ),
    outcomeDefs = list(
      CohortIncidence::createOutcomeDef(id = 1, name = "GI bleed", cohortId = 3, cleanWindow = 9999)
    ),
    tars = list(
      CohortIncidence::createTimeAtRiskDef(id = 1, startWith = "start", endWith = "end"),
      CohortIncidence::createTimeAtRiskDef(id = 2, startWith = "start", endWith = "start", endOffset = 365)
    ),
    analysisList = list(
      CohortIncidence::createIncidenceAnalysis(targets = c(1, 2), outcomes = c(1), tars = c(1, 2))
    ),
    strataSettings = CohortIncidence::createStrataSettings(byYear = TRUE, byGender = TRUE)
  )
  ci_spec <- ci_mod$createModuleSpecifications(irDesign = ir_design$toList())

  c_mod <- CharacterizationModule$new()
  study_pop <- Characterization::createStudyPopulationSettings(
    targetIds = c(1, 2),
    minPriorObservation = 365
  )
  char_settings <- Characterization::createCharacterizationSettings(
    targetBaselineSettings = list(
      Characterization::createTargetBaselineSettings(studyPopulationSettings = study_pop)
    ),
    riskFactorSettings = list(
      Characterization::createRiskFactorSettings(
        studyPopulationSettings = study_pop,
        outcomeIds = c(3),
        riskWindowStart = 1,
        startAnchor = "cohort start",
        riskWindowEnd = 365,
        endAnchor = "cohort start"
      )
    ),
    timeToEventSettings = list(
      Characterization::createTimeToEventSettings(
        studyPopulationSettings = study_pop,
        outcomeIds = c(3)
      )
    ),
    dechallengeRechallengeSettings = list(
      Characterization::createDechallengeRechallengeSettings(
        studyPopulationSettings = study_pop,
        outcomeIds = c(3),
        dechallengeStopInterval = 30,
        dechallengeEvaluationWindow = 30
      )
    )
  )
  c_spec <- c_mod$createModuleSpecifications(
    characterizationSettings = char_settings,
    minCharacterizationMean = 0.01
  )

  cm_mod <- CohortMethodModule$new()
  cm_outcomes <- c(
    list(CohortMethod::createOutcome(outcomeId = 3, outcomeOfInterest = TRUE)),
    lapply(nco_cohort_set$cohortId, function(id) {
      CohortMethod::createOutcome(
        outcomeId = id,
        outcomeOfInterest = FALSE,
        trueEffectSize = 1,
        priorOutcomeLookback = 30
      )
    })
  )
  tcos <- CohortMethod::createTargetComparatorOutcomes(
    targetId = 1,
    comparatorId = 2,
    outcomes = cm_outcomes,
    excludedCovariateConceptIds = c(1118084, 1124300)
  )
  covar_settings <- FeatureExtraction::createDefaultCovariateSettings(
    addDescendantsToExclude = TRUE
  )
  get_db_cm_args <- CohortMethod::createGetDbCohortMethodDataArgs(
    washoutPeriod = 183,
    firstExposureOnly = TRUE,
    removeDuplicateSubjects = "remove all",
    maxCohortSize = 100000,
    covariateSettings = covar_settings
  )
  study_pop_args <- CohortMethod::createCreateStudyPopulationArgs(
    minDaysAtRisk = 1,
    riskWindowStart = 0,
    startAnchor = "cohort start",
    riskWindowEnd = 30,
    endAnchor = "cohort end"
  )
  ps_args <- CohortMethod::createCreatePsArgs(
    stopOnError = FALSE,
    control = Cyclops::createControl(cvRepetitions = 1, seed = 1)
  )
  match_args <- CohortMethod::createMatchOnPsArgs(maxRatio = 1)
  outcome_args <- CohortMethod::createFitOutcomeModelArgs(modelType = "cox")
  shared_bal_args <- CohortMethod::createComputeCovariateBalanceArgs()
  bal_args <- CohortMethod::createComputeCovariateBalanceArgs(
    covariateFilter = FeatureExtraction::getDefaultTable1Specifications()
  )
  cm_analyses <- CohortMethod::createCmAnalysesSpecifications(
    cmAnalysisList = list(
      CohortMethod::createCmAnalysis(
        analysisId = 1,
        description = "Unadjusted Cox model",
        getDbCohortMethodDataArgs = get_db_cm_args,
        createStudyPopulationArgs = study_pop_args,
        fitOutcomeModelArgs = outcome_args
      ),
      CohortMethod::createCmAnalysis(
        analysisId = 2,
        description = "1:1 PS-matched Cox model",
        getDbCohortMethodDataArgs = get_db_cm_args,
        createStudyPopulationArgs = study_pop_args,
        createPsArgs = ps_args,
        matchOnPsArgs = match_args,
        computeSharedCovariateBalanceArgs = shared_bal_args,
        computeCovariateBalanceArgs = bal_args,
        fitOutcomeModelArgs = outcome_args
      )
    ),
    targetComparatorOutcomesList = list(tcos)
  )
  cm_spec <- cm_mod$createModuleSpecifications(
    cmAnalysesSpecifications = if (is.environment(cm_analyses)) cm_analyses$toList() else cm_analyses
  )

  createEmptyAnalysisSpecifications() |>
    addSharedResources(cohort_shared) |>
    addSharedResources(nco_shared) |>
    addModuleSpecifications(cg_spec) |>
    addModuleSpecifications(cd_spec) |>
    addModuleSpecifications(ci_spec) |>
    addModuleSpecifications(c_spec) |>
    addModuleSpecifications(cm_spec)
}

render_shiny_app_r <- function(source_name, small_cell, protocol_link) {
  validate_https_url(protocol_link, "PROTOCOL_LINK")
  # OhdsiShinyAppBuilder hardcodes dashboardHeader(titleWidth = 300); keep the
  # header title short so it never clips with an ellipsis, and show the full
  # HTML-escaped CDM source name inside studyDescription instead.
  title_lit <- jsonlite::toJSON("OHDSI Strategus Results", auto_unbox = TRUE)
  desc_lit <- jsonlite::toJSON(
    sprintf(
      paste(
        "Read-only OhdsiShinyModules results viewer for %s.",
        "Displays aggregate Strategus HADES study outputs (Celecoxib vs. Diclofenac",
        "and Gastrointestinal Hemorrhage) across Cohorts, Cohort Diagnostics,",
        "Characterization, Cohort Incidence, and Population-Level Estimation",
        "with small-cell suppression (minCellCount = %d)."
      ),
      html_escape(source_name), small_cell
    ),
    auto_unbox = TRUE
  )
  protocol_link_lit <- jsonlite::toJSON(protocol_link, auto_unbox = TRUE)
  paste(
    "options(errorReportFileLocation = tempdir())",
    "library(OhdsiShinyAppBuilder)",
    "library(OhdsiShinyModules)",
    "",
    "results_dir <- Sys.getenv(\"SHINY_RESULTS_DIR\", \"/var/lib/shiny-results\")",
    "src_sqlite <- file.path(results_dir, \"results.sqlite\")",
    "if (!file.exists(src_sqlite)) {",
    "  stop(sprintf(\"Missing staged Strategus results database at %s\", src_sqlite))",
    "}",
    "",
    "# Copy the read-only SQLite bundle into container-local /tmp so pooled",
    "# connections never contend with a read-only mount or future atomic swaps.",
    "local_sqlite <- tempfile(pattern = \"strategus-results-\", fileext = \".sqlite\")",
    "if (!file.copy(src_sqlite, local_sqlite, overwrite = TRUE)) {",
    "  stop(\"Failed to stage local copy of Strategus results SQLite database\")",
    "}",
    "",
    "connectionDetails <- DatabaseConnector::createConnectionDetails(",
    "  dbms = \"sqlite\",",
    "  server = local_sqlite",
    ")",
    "",
    "config <- initializeModuleConfig() |>",
    "  addModuleConfig(createDefaultAboutConfig()) |>",
    "  addModuleConfig(createDefaultDatasourcesConfig()) |>",
    "  addModuleConfig(createDefaultCohortGeneratorConfig()) |>",
    "  addModuleConfig(createDefaultCohortDiagnosticsConfig()) |>",
    "  addModuleConfig(createDefaultCharacterizationConfig()) |>",
    "  addModuleConfig(createDefaultEstimationConfig())",
    "",
    "resultDatabaseSettings <- createDefaultResultDatabaseSettings(",
    "  schema = \"main\",",
    "  databaseTable = \"database_meta_data\"",
    ")",
    "",
    "createShinyApp(",
    "  config = config,",
    "  connectionDetails = connectionDetails,",
    "  resultDatabaseSettings = resultDatabaseSettings,",
    sprintf("  title = %s,", title_lit),
    sprintf("  studyDescription = %s,", desc_lit),
    sprintf("  protocolLink = %s", protocol_link_lit),
    ")",
    sep = "\n"
  )
}

list_scratch_tables <- function(cd, scratch_schema) {
  conn <- tryCatch(DatabaseConnector::connect(cd), error = function(e) NULL)
  if (is.null(conn)) return(character(0))
  on.exit(try(DatabaseConnector::disconnect(conn), silent = TRUE))
  tryCatch(tolower(DatabaseConnector::getTableNames(conn, databaseSchema = scratch_schema)),
           error = function(e) character(0))
}

drop_scratch_tables <- function(cd, scratch_schema, table_names) {
  if (!length(table_names)) return(invisible(NULL))
  conn <- tryCatch(DatabaseConnector::connect(cd), error = function(e) NULL)
  if (is.null(conn)) return(invisible(NULL))
  on.exit(try(DatabaseConnector::disconnect(conn), silent = TRUE))
  for (tbl in unique(table_names)) {
    if (is.character(tbl) && nzchar(tbl) && grepl("^[a-z_][a-z0-9_]*$", tbl)) {
      try(
        DatabaseConnector::executeSql(
          conn,
          sprintf("DROP TABLE IF EXISTS %s.%s;", scratch_schema, tbl),
          progressBar = FALSE,
          reportOverallTime = FALSE
        ),
        silent = TRUE
      )
    }
  }
  invisible(NULL)
}

main <- function() {
  pg_host        <- req_env("PGHOST", "omop-cdm-postgres")
  pg_port        <- as.integer(req_env("PGPORT", "5432"))
  pg_db          <- req_env("PGDATABASE", "omop_cdm")
  cdm_schema     <- req_env("CDM_SCHEMA", "cdm")
  scratch_schema <- req_env("SCRATCH_SCHEMA", "scratch")
  validate_pg_ident(pg_db, "PGDATABASE")
  validate_pg_ident(cdm_schema, "CDM_SCHEMA")
  validate_pg_ident(scratch_schema, "SCRATCH_SCHEMA")

  pg_user        <- req_env("PGUSER", "omop_ares")
  pg_pw          <- req_env("PGPASSWORD")
  results_dir    <- req_env("SHINY_RESULTS_DIR", "/var/lib/shiny-results")
  source_name    <- req_env("CDM_SOURCE_NAME", "OMOP CDM v5.5 (Synthetic Training)")
  source_key     <- req_env("CDM_SOURCE_KEY", "OMOP_CDM_V55")
  study_preset   <- tolower(req_env("STUDY_PRESET", "gibleed-strategus"))
  small_cell     <- as.integer(req_env("SMALL_CELL_COUNT", "5"))
  num_threads    <- as.integer(req_env("NUM_THREADS", "1"))
  protocol_link  <- req_env("PROTOCOL_LINK", "https://ohdsi.github.io/Strategus/")
  jdbc_dir       <- req_env("DATABASECONNECTOR_JAR_FOLDER", "/opt/ohdsi/jdbc_drivers")

  validate_https_url(protocol_link, "PROTOCOL_LINK")

  if (!identical(study_preset, "gibleed-strategus")) {
    stop(sprintf("Unsupported STUDY_PRESET=%s (expected 'gibleed-strategus')", study_preset), call. = FALSE)
  }
  if (is.na(small_cell) || small_cell < 1L) {
    stop("SMALL_CELL_COUNT must be an integer >= 1", call. = FALSE)
  }
  if (is.na(num_threads) || num_threads < 1L) {
    stop("NUM_THREADS must be an integer >= 1", call. = FALSE)
  }

  cat("=== 1. Connecting as", pg_user, "and verifying seeded CDM ===\n")
  cdm_cd <- createConnectionDetails(
    dbms = "postgresql",
    server = paste0(pg_host, "/", pg_db),
    port = pg_port,
    user = pg_user,
    password = pg_pw,
    pathToDriver = jdbc_dir
  )

  conn <- connect(cdm_cd)
  tryCatch({
    existing_tables <- tolower(getTableNames(conn, databaseSchema = cdm_schema))
    if (!("person" %in% existing_tables)) {
      stop(sprintf(
        "CDM table %s.person does not exist. Run cdmPostgres.seedJob first.",
        cdm_schema
      ), call. = FALSE)
    }
    person_cnt <- as.integer(querySql(conn, sprintf("SELECT COUNT(*) AS cnt FROM %s.person;", cdm_schema))[[1]][1])
    if (is.na(person_cnt) || person_cnt == 0L) {
      stop(sprintf(
        "CDM table %s.person is empty. Load synthetic training data via cdmPostgres.seedJob first.",
        cdm_schema
      ), call. = FALSE)
    }
    cat(sprintf("Verified %s.person (%d rows).\n", cdm_schema, person_cnt))
  }, finally = try(disconnect(conn), silent = TRUE))

  dir.create(results_dir, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  # Sweep stale staging directories left by crashed prior runs (>6h old).
  now_epoch <- as.numeric(Sys.time())
  for (stale in list.files(results_dir, pattern = "^\\.staging-", all.files = TRUE, full.names = TRUE)) {
    mt <- file.info(stale)$mtime
    if (!is.na(mt) && (now_epoch - as.numeric(mt)) > 21600) {
      unlink(stale, recursive = TRUE, force = TRUE)
    }
  }

  staging_root <- tempfile(pattern = ".staging-", tmpdir = results_dir)
  work_root <- tempfile(pattern = "strategus_work_", tmpdir = tempdir())
  dir.create(staging_root, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  dir.create(work_root, recursive = TRUE, showWarnings = FALSE, mode = "0755")

  cohort_table_names <- CohortGenerator::getCohortTableNames(
    cohortTable = "strategus_shiny_cohorts"
  )
  preexisting_scratch <- list_scratch_tables(cdm_cd, scratch_schema)

  tryCatch({
    cat(sprintf("=== 2. Building Strategus analysis specification (preset=%s, minCellCount=%d) ===\n",
                study_preset, small_cell))
    analysis_specs <- build_gibleed_strategus_spec()

    cat(sprintf("=== 3. Executing Strategus against %s.%s (scratch=%s, maxCores=%d) ===\n",
                pg_db, cdm_schema, scratch_schema, num_threads))
    exec_settings <- createCdmExecutionSettings(
      workDatabaseSchema = scratch_schema,
      cdmDatabaseSchema = cdm_schema,
      cohortTableNames = cohort_table_names,
      tempEmulationSchema = scratch_schema,
      workFolder = file.path(work_root, "work"),
      resultsFolder = file.path(work_root, "results"),
      minCellCount = small_cell,
      incremental = FALSE,
      maxCores = num_threads
    )

    t0 <- proc.time()
    Strategus::execute(
      analysisSpecifications = analysis_specs,
      executionSettings = exec_settings,
      connectionDetails = cdm_cd
    )
    cat(sprintf("Strategus::execute completed in %.1fs.\n", (proc.time() - t0)[["elapsed"]]))

    cat("=== 4. Creating and populating SQLite results data model ===\n")
    staged_sqlite <- file.path(staging_root, "results.sqlite")
    res_cd <- createConnectionDetails(dbms = "sqlite", server = staged_sqlite)
    rdm_settings <- createResultsDataModelSettings(
      resultsDatabaseSchema = "main",
      resultsFolder = file.path(work_root, "results")
    )
    Strategus::createResultDataModel(
      analysisSpecifications = analysis_specs,
      resultsDataModelSettings = rdm_settings,
      resultsConnectionDetails = res_cd
    )
    Strategus::uploadResults(
      analysisSpecifications = analysis_specs,
      resultsDataModelSettings = rdm_settings,
      resultsConnectionDetails = res_cd
    )

    cat("=== 5. Compacting and validating staged SQLite results ===\n")
    required_tables <- c(
      "database_meta_data",
      "cg_cohort_count",
      "cd_cohort",
      "ci_incidence_summary",
      "c_target_counts",
      "cm_result"
    )
    table_counts <- list()
    rconn <- connect(res_cd)
    tryCatch({
      executeSql(rconn, "PRAGMA journal_mode=DELETE;", progressBar = FALSE, reportOverallTime = FALSE)
      executeSql(rconn, "VACUUM;", progressBar = FALSE, reportOverallTime = FALSE)
      for (tbl in required_tables) {
        cnt <- as.integer(querySql(rconn, sprintf("SELECT COUNT(*) AS n FROM %s;", tbl))[[1]][1])
        table_counts[[tbl]] <- cnt
        cat(sprintf("  %-24s %d rows\n", tbl, cnt))
        if (is.na(cnt) || cnt < 1L) {
          stop(sprintf("Required Strategus result table %s is empty; aborting before publish", tbl), call. = FALSE)
        }
      }
    }, finally = try(disconnect(rconn), silent = TRUE))

    # Remove any transient SQLite journal files if created.
    for (suffix in c("-journal", "-wal", "-shm")) {
      unlink(paste0(staged_sqlite, suffix), force = TRUE)
    }

    staged_app <- file.path(staging_root, "app.R")
    writeLines(render_shiny_app_r(source_name, small_cell, protocol_link), staged_app)

    staged_manifest <- file.path(staging_root, "manifest.json")
    manifest <- list(
      study_preset = study_preset,
      source_name = source_name,
      source_key = source_key,
      small_cell_count = small_cell,
      protocol_link = protocol_link,
      published_at = format(Sys.time(), "%Y-%m-%dT%H:%M:%SZ", tz = "UTC"),
      sqlite_bytes = file.size(staged_sqlite),
      modules = c("About", "DataSources", "Cohorts", "CohortDiagnostics", "Characterization", "Estimation"),
      table_counts = table_counts
    )
    jsonlite::write_json(manifest, staged_manifest, auto_unbox = TRUE, pretty = TRUE)

    for (f in c(staged_sqlite, staged_app, staged_manifest)) {
      if (!Sys.chmod(f, mode = "0644", use_umask = FALSE)) {
        stop(sprintf("Failed to set permissions on staged file %s", basename(f)), call. = FALSE)
      }
    }

    cat("=== 6. Atomically publishing Strategus results bundle ===\n")
    for (name in c("results.sqlite", "app.R", "manifest.json")) {
      src_f <- file.path(staging_root, name)
      dst_f <- file.path(results_dir, name)
      if (!file.rename(src_f, dst_f)) {
        stop(sprintf("Failed to publish %s into %s", name, results_dir), call. = FALSE)
      }
    }
    cat(sprintf("=== DONE! Published Strategus bundle (%d bytes SQLite) to %s ===\n",
                file.size(file.path(results_dir, "results.sqlite")), results_dir))
  }, finally = {
    created_scratch <- setdiff(list_scratch_tables(cdm_cd, scratch_schema), preexisting_scratch)
    drop_scratch_tables(cdm_cd, scratch_schema, union(unlist(cohort_table_names), created_scratch))
    unlink(staging_root, recursive = TRUE, force = TRUE)
    unlink(work_root, recursive = TRUE, force = TRUE)
  })
}

tryCatch(
  main(),
  error = function(e) {
    message(conditionMessage(e))
    quit(save = "no", status = 1)
  }
)
