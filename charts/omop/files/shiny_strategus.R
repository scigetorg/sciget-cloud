#!/usr/bin/env Rscript
# Repeatable, atomic in-cluster OHDSI Strategus + OhdsiShinyModules results
# builder.
#
# Authenticates to omop-cdm-postgres using the dedicated least-privilege
# `omop_ares` reporting role (read-only on cdm/vocab, write on scratch) and
# stages a self-contained SQLite results database + manifest.json into a
# dot-directory on SHINY_RESULTS_DIR before atomically publishing into place.
# No executable R code is written to the PVC; the live omop-shiny Deployment
# mounts SHINY_RESULTS_DIR read-only and serves the data from its immutable
# ConfigMap script with zero database credentials and zero network egress.

options(
  errorReportFileLocation = tempdir()
)

Sys.umask("0022")
setwd(tempdir())

script_dir <- Sys.getenv("OMOP_SHINY_SCRIPT_DIR", "/scripts")
source(file.path(script_dir, "shiny_bundle_check.R"))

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

validate_source_name <- function(val) {
  res <- validate_source_name_value(val)
  if (!isTRUE(res$ok)) {
    stop(paste0("CDM_SOURCE_NAME: ", res$reason), call. = FALSE)
  }
  res$value
}

validate_https_url <- function(val, label) {
  res <- validate_https_url_value(val)
  if (!isTRUE(res$ok)) {
    stop(sprintf("Invalid https:// URL for %s: %s", label, res$reason), call. = FALSE)
  }
  res$value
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

list_owned_scratch_tables <- function(cd, scratch_schema) {
  validate_pg_ident(scratch_schema, "SCRATCH_SCHEMA")
  conn <- tryCatch(DatabaseConnector::connect(cd), error = function(e) NULL)
  if (is.null(conn)) return(NULL)
  on.exit(try(DatabaseConnector::disconnect(conn), silent = TRUE))
  tryCatch({
    res <- DatabaseConnector::querySql(
      conn,
      sprintf(
        "SELECT tablename FROM pg_tables WHERE schemaname = '%s' AND tableowner = current_user;",
        scratch_schema
      )
    )
    if (!nrow(res)) return(character(0))
    tolower(as.character(res[[1]]))
  }, error = function(e) {
    warning(sprintf("Could not inventory owned tables in %s: %s", scratch_schema, conditionMessage(e)))
    NULL
  })
}

drop_owned_scratch_tables <- function(cd, scratch_schema, table_names) {
  if (!length(table_names)) return(invisible(NULL))
  validate_pg_ident(scratch_schema, "SCRATCH_SCHEMA")
  conn <- tryCatch(DatabaseConnector::connect(cd), error = function(e) NULL)
  if (is.null(conn)) return(invisible(NULL))
  on.exit(try(DatabaseConnector::disconnect(conn), silent = TRUE))
  owned <- tryCatch({
    res <- DatabaseConnector::querySql(
      conn,
      sprintf(
        "SELECT tablename FROM pg_tables WHERE schemaname = '%s' AND tableowner = current_user;",
        scratch_schema
      )
    )
    if (!nrow(res)) character(0) else tolower(as.character(res[[1]]))
  }, error = function(e) character(0))
  targets <- intersect(unique(tolower(table_names)), owned)
  for (tbl in targets) {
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

# Session-scoped PostgreSQL advisory lock key serializing concurrent
# omop-shiny-results Jobs so overlapping runs never drop each other's
# Characterization scratch tables or race on PVC publication.
STRATEGUS_ADVISORY_LOCK_KEY <- "8274619053184201"

acquire_strategus_lock <- function(cd) {
  conn <- DatabaseConnector::connect(cd)
  acquired <- tryCatch({
    res <- DatabaseConnector::querySql(
      conn,
      sprintf("SELECT pg_try_advisory_lock(%s) AS locked;", STRATEGUS_ADVISORY_LOCK_KEY)
    )
    isTRUE(as.logical(res[[1]][1]))
  }, error = function(e) {
    try(DatabaseConnector::disconnect(conn), silent = TRUE)
    stop(sprintf("Failed to acquire Strategus advisory lock: %s", conditionMessage(e)), call. = FALSE)
  })
  if (!acquired) {
    try(DatabaseConnector::disconnect(conn), silent = TRUE)
    stop(
      "Another omop-shiny-results Strategus run already holds the advisory lock; refusing to run concurrently",
      call. = FALSE
    )
  }
  conn
}

release_strategus_lock <- function(lock_conn) {
  if (is.null(lock_conn)) return(invisible(NULL))
  try(
    DatabaseConnector::querySql(
      lock_conn,
      sprintf("SELECT pg_advisory_unlock(%s);", STRATEGUS_ADVISORY_LOCK_KEY)
    ),
    silent = TRUE
  )
  try(DatabaseConnector::disconnect(lock_conn), silent = TRUE)
  invisible(NULL)
}

generate_run_cohort_table <- function() {
  token <- substr(
    digest::digest(paste(Sys.getpid(), format(Sys.time(), "%Y%m%d%H%M%OS6"), stats::runif(1)), algo = "sha256"),
    1, 8
  )
  sprintf("strategus_shiny_%s", token)
}

publish_versioned_bundle <- function(staging_root, results_dir, release_id, keep_releases = 2L) {
  releases_root <- file.path(results_dir, "releases")
  dir.create(releases_root, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  Sys.chmod(releases_root, mode = "0755", use_umask = FALSE)

  release_dir <- file.path(releases_root, release_id)
  if (!Sys.chmod(staging_root, mode = "0755", use_umask = FALSE)) {
    stop("Failed to set permissions on staged release directory", call. = FALSE)
  }
  if (!file.rename(staging_root, release_dir)) {
    stop(sprintf("Failed to publish release directory %s", release_dir), call. = FALSE)
  }

  # Single atomic pointer swap so viewers never observe mixed generations.
  tmp_pointer <- tempfile(pattern = ".current-", tmpdir = results_dir, fileext = ".json")
  on.exit(unlink(tmp_pointer, force = TRUE), add = TRUE)
  jsonlite::write_json(
    list(release = release_id, published_at = format(Sys.time(), "%Y-%m-%dT%H:%M:%SZ", tz = "UTC")),
    tmp_pointer,
    auto_unbox = TRUE,
    pretty = TRUE
  )
  if (!Sys.chmod(tmp_pointer, mode = "0644", use_umask = FALSE)) {
    stop("Failed to set permissions on staged current.json pointer", call. = FALSE)
  }
  pointer_path <- file.path(results_dir, "current.json")
  if (!file.rename(tmp_pointer, pointer_path)) {
    stop(sprintf("Failed to atomically switch %s", pointer_path), call. = FALSE)
  }

  # Prune only publisher-generated release directories after current.json switches,
  # leaving any unrelated operator directories under releases/ untouched.
  existing <- list.dirs(releases_root, full.names = FALSE, recursive = FALSE)
  managed <- sort(existing[grepl(RELEASE_ID_PATTERN, existing)], decreasing = TRUE)
  keep <- unique(c(release_id, head(managed, max(1L, as.integer(keep_releases)))))
  for (old_rel in setdiff(managed, keep)) {
    unlink(file.path(releases_root, old_rel), recursive = TRUE, force = TRUE)
  }
  invisible(release_dir)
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
  source_name    <- validate_source_name(req_env("CDM_SOURCE_NAME", "OMOP CDM v5.5 (Synthetic Training)"))
  source_key     <- req_env("CDM_SOURCE_KEY", "OMOP_CDM_V55")
  study_preset   <- tolower(req_env("STUDY_PRESET", "gibleed-strategus"))
  small_cell     <- as.integer(req_env("SMALL_CELL_COUNT", "5"))
  num_threads    <- as.integer(req_env("NUM_THREADS", "1"))
  protocol_link  <- validate_https_url(req_env("PROTOCOL_LINK", DEFAULT_PROTOCOL_LINK), "PROTOCOL_LINK")
  jdbc_dir       <- req_env("DATABASECONNECTOR_JAR_FOLDER", "/opt/ohdsi/jdbc_drivers")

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

  lock_conn <- acquire_strategus_lock(cdm_cd)
  on.exit(release_strategus_lock(lock_conn), add = TRUE)

  dir.create(results_dir, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  releases_root <- file.path(results_dir, "releases")
  dir.create(releases_root, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  # Sweep stale staging directories left by crashed prior runs (>6h old).
  now_epoch <- as.numeric(Sys.time())
  for (sweep_dir in c(results_dir, releases_root)) {
    for (stale in list.files(sweep_dir, pattern = "^\\.staging-", all.files = TRUE, full.names = TRUE)) {
      mt <- file.info(stale)$mtime
      if (!is.na(mt) && (now_epoch - as.numeric(mt)) > 21600) {
        unlink(stale, recursive = TRUE, force = TRUE)
      }
    }
  }

  staging_root <- tempfile(pattern = ".staging-", tmpdir = releases_root)
  work_root <- tempfile(pattern = "strategus_work_", tmpdir = tempdir())
  dir.create(staging_root, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  dir.create(work_root, recursive = TRUE, showWarnings = FALSE, mode = "0755")

  run_cohort_table <- generate_run_cohort_table()
  cohort_table_names <- CohortGenerator::getCohortTableNames(
    cohortTable = run_cohort_table
  )
  preexisting_scratch <- list_owned_scratch_tables(cdm_cd, scratch_schema)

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

    cat("=== 5. Compacting and validating staged SQLite results with viewer validator ===\n")
    rconn <- connect(res_cd)
    tryCatch({
      executeSql(rconn, "PRAGMA journal_mode=DELETE;", progressBar = FALSE, reportOverallTime = FALSE)
      executeSql(rconn, "VACUUM;", progressBar = FALSE, reportOverallTime = FALSE)
    }, finally = try(disconnect(rconn), silent = TRUE))

    # Remove any transient SQLite journal files if created.
    for (suffix in c("-journal", "-wal", "-shm")) {
      unlink(paste0(staged_sqlite, suffix), force = TRUE)
    }

    db_check <- validate_strategus_sqlite(staged_sqlite)
    if (!isTRUE(db_check$ok)) {
      stop(sprintf("Staged results.sqlite failed viewer validation (%s); aborting before publish", db_check$reason), call. = FALSE)
    }
    table_counts <- db_check$table_counts
    for (tbl in names(table_counts)) {
      cat(sprintf("  %-28s %d rows\n", tbl, table_counts[[tbl]]))
    }

    staged_manifest <- file.path(staging_root, "manifest.json")
    sqlite_sha256 <- tolower(digest::digest(staged_sqlite, file = TRUE, algo = "sha256"))
    manifest <- list(
      study_preset = study_preset,
      source_name = source_name,
      source_key = source_key,
      small_cell_count = small_cell,
      protocol_link = protocol_link,
      published_at = format(Sys.time(), "%Y-%m-%dT%H:%M:%SZ", tz = "UTC"),
      sqlite_bytes = as.numeric(file.size(staged_sqlite)),
      sqlite_sha256 = sqlite_sha256,
      modules = c("About", "DataSources", "Cohorts", "CohortDiagnostics", "Characterization", "Estimation"),
      table_counts = table_counts
    )
    jsonlite::write_json(manifest, staged_manifest, auto_unbox = TRUE, pretty = TRUE)

    for (f in c(staged_sqlite, staged_manifest)) {
      if (!Sys.chmod(f, mode = "0644", use_umask = FALSE)) {
        stop(sprintf("Failed to set permissions on staged file %s", basename(f)), call. = FALSE)
      }
    }

    cat("=== 6. Atomically publishing versioned Strategus data bundle (no executable code) ===\n")
    release_id <- sprintf(
      "%s-%s",
      format(Sys.time(), "%Y%m%dT%H%M%SZ", tz = "UTC"),
      substr(sqlite_sha256, 1, 8)
    )
    release_dir <- publish_versioned_bundle(staging_root, results_dir, release_id)
    cat(sprintf("=== DONE! Published Strategus bundle %s (%d bytes SQLite, sha256=%s) to %s ===\n",
                release_id, file.size(file.path(release_dir, "results.sqlite")), sqlite_sha256, release_dir))
  }, finally = {
    to_drop <- unlist(cohort_table_names)
    if (!is.null(preexisting_scratch)) {
      post_scratch <- list_owned_scratch_tables(cdm_cd, scratch_schema)
      if (!is.null(post_scratch)) {
        created <- setdiff(post_scratch, preexisting_scratch)
        # Only drop newly created omop_ares-owned tables with known Characterization
        # scratch prefixes so an overlapping Ares/Achilles job is never disturbed.
        char_pattern <- "^(target_settings|case_settings|characterization_cohorts|target_attrition|case_attrition|target_count|case_count|outcome_era)_[0-9a-f_]+$"
        to_drop <- union(to_drop, created[grepl(char_pattern, created)])
      }
    }
    drop_owned_scratch_tables(cdm_cd, scratch_schema, to_drop)
    unlink(staging_root, recursive = TRUE, force = TRUE)
    unlink(work_root, recursive = TRUE, force = TRUE)
  })
}

if (!tolower(trimws(Sys.getenv("OMOP_SHINY_LIBRARY_ONLY", "false"))) %in% c("1", "true", "yes")) {
  tryCatch(
    main(),
    error = function(e) {
      message(conditionMessage(e))
      quit(save = "no", status = 1)
    }
  )
}
