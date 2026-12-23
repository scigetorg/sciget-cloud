#!/usr/bin/env Rscript
# Repeatable, atomic in-cluster Achilles + DataQualityDashboard + AresIndexer
# runner.
#
# Authenticates to omop-cdm-postgres using the dedicated least-privilege
# `omop_ares` reporting role (read-only on cdm/vocab, write on results/scratch)
# and stages all outputs into a unique dot-directory on ARES_DATA_DIR before
# atomically publishing into place.
#
# CDM DDL and dataset seeding belong exclusively in `cdmPostgres.seedJob`
# (`omop_etl`); this Job never receives `cdm-etl-password`.

options(
  errorReportFileLocation = tempdir()
)

Sys.umask("0022")
setwd(tempdir())
source("/scripts/ares_checks.R")
source("/scripts/ares_cohorts.R")

suppressPackageStartupMessages({
  library(DBI)
  library(DatabaseConnector)
  library(Achilles)
  library(DataQualityDashboard)
  library(AresIndexer)
})

req_env <- function(name, default = NULL) {
  val <- Sys.getenv(name, unset = "")
  if (!nzchar(val)) {
    if (!is.null(default)) return(default)
    stop(sprintf("Required environment variable %s is empty", name))
  }
  val
}

validate_pg_ident <- function(val, label) {
  if (!is.character(val) || length(val) != 1L || nchar(val) == 0L || nchar(val) > 63L ||
      !grepl("^[a-z_][a-z0-9_]*$", val)) {
    stop(sprintf("Invalid PostgreSQL identifier for %s", label), call. = FALSE)
  }
}

resolve_achilles_cdm_version <- function(target_ver, override_ver) {
  if (nzchar(override_ver) && tolower(override_ver) != "auto") {
    return(override_ver)
  }
  fn_text <- tryCatch(paste(deparse(Achilles::achilles), collapse = "\n"), error = function(e) "")
  has_target <- grepl(paste0('"', target_ver, '"'), fn_text, fixed = TRUE) ||
    grepl(paste0("'", target_ver, "'"), fn_text, fixed = TRUE)
  if (has_target) {
    return(target_ver)
  }
  if (target_ver == "5.5") {
    cat("NOTE: Installed Achilles does not advertise native 5.5; using 5.4 compatibility adapter.\n")
    return("5.4")
  }
  target_ver
}

resolve_dqd_cdm_version <- function(target_ver, override_ver) {
  if (nzchar(override_ver) && tolower(override_ver) != "auto") {
    return(override_ver)
  }
  csv_dir <- system.file("csv", package = "DataQualityDashboard")
  files <- list.files(csv_dir, pattern = "^OMOP_CDMv[0-9]+\\.[0-9]+.*\\.csv$")
  supported <- unique(sub("^OMOP_CDMv([0-9]+\\.[0-9]+).*", "\\1", files))
  if (target_ver %in% supported) {
    return(target_ver)
  }
  if (target_ver == "5.5" && "5.4" %in% supported) {
    cat("NOTE: Installed DataQualityDashboard does not ship v5.5 CSVs; using 5.4 compatibility adapter.\n")
    return("5.4")
  }
  target_ver
}

main <- function() {
  pg_host            <- req_env("PGHOST", "omop-cdm-postgres")
  pg_port            <- as.integer(req_env("PGPORT", "5432"))
  pg_db              <- req_env("PGDATABASE", "omop_cdm")
  cdm_schema         <- req_env("CDM_SCHEMA", "cdm")
  vocab_schema       <- req_env("VOCAB_SCHEMA", "vocab")
  res_schema         <- req_env("RESULTS_SCHEMA", "results")
  scratch_schema     <- req_env("SCRATCH_SCHEMA", "scratch")
  validate_pg_ident(pg_db, "PGDATABASE")
  validate_pg_ident(cdm_schema, "CDM_SCHEMA")
  validate_pg_ident(vocab_schema, "VOCAB_SCHEMA")
  validate_pg_ident(res_schema, "RESULTS_SCHEMA")
  validate_pg_ident(scratch_schema, "SCRATCH_SCHEMA")
  ares_user          <- req_env("PGUSER", "omop_ares")
  ares_pw            <- req_env("PGPASSWORD")
  ares_dir           <- req_env("ARES_DATA_DIR", "/var/lib/ares-data")
  source_name        <- req_env("CDM_SOURCE_NAME", "OMOP CDM v5.5 (Synthetic Training)")
  source_key         <- req_env("CDM_SOURCE_KEY", "OMOP_CDM_V55")
  cdm_version        <- req_env("CDM_VERSION", "5.5")
  achilles_override  <- req_env("ACHILLES_CDM_VERSION", "auto")
  dqd_override       <- req_env("DQD_CDM_VERSION", "auto")
  dqd_failure_policy <- tolower(req_env("DQD_FAILURE_POLICY", "fail"))
  if (!(dqd_failure_policy %in% c("fail", "warn"))) {
    stop(sprintf("Invalid DQD_FAILURE_POLICY=%s (expected 'fail' or 'warn')", dqd_failure_policy))
  }
  run_achilles       <- tolower(req_env("RUN_ACHILLES", "true")) %in% c("1", "true", "yes")
  run_dqd            <- tolower(req_env("RUN_DQD", "true")) %in% c("1", "true", "yes")
  small_cell         <- as.integer(req_env("SMALL_CELL_COUNT", "5"))
  cohort_source      <- req_env("COHORT_SOURCE", "cdm")
  if (!(cohort_source %in% c("cdm", "results", "training-aspirin", "none"))) {
    stop(sprintf("Invalid COHORT_SOURCE=%s (expected 'cdm', 'results', 'training-aspirin' or 'none')", cohort_source))
  }
  num_threads        <- as.integer(req_env("NUM_THREADS", "1"))
  jdbc_dir           <- req_env("DATABASECONNECTOR_JAR_FOLDER", "/opt/ohdsi/jdbc_drivers")

  cat("=== 1. Connecting as", ares_user, "and verifying seeded CDM ===\n")
  ares_cd <- createConnectionDetails(
    dbms = "postgresql",
    server = paste0(pg_host, "/", pg_db),
    port = pg_port,
    user = ares_user,
    password = ares_pw,
    pathToDriver = jdbc_dir
  )

  conn <- connect(ares_cd)
  tryCatch({
    existing_tables <- tolower(getTableNames(conn, databaseSchema = cdm_schema))
    if (!("person" %in% existing_tables)) {
      stop(sprintf(
        "CDM table %s.person does not exist. Run cdmPostgres.seedJob first before running ares.indexerJob.",
        cdm_schema
      ), call. = FALSE)
    }
    person_cnt <- as.integer(querySql(conn, sprintf("SELECT COUNT(*) AS cnt FROM %s.person;", cdm_schema))[[1]][1])
    if (is.na(person_cnt) || person_cnt == 0L) {
      stop(sprintf(
        "CDM table %s.person is empty. Load synthetic training data via cdmPostgres.seedJob before running ares.indexerJob.",
        cdm_schema
      ), call. = FALSE)
    }
    cat(sprintf("Verified %s.person (%d rows).\n", cdm_schema, person_cnt))
  }, finally = try(disconnect(conn), silent = TRUE))

  dir.create(ares_dir, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  # Sweep any stale staging directories left behind by prior crashed runs (>6h old).
  now_epoch <- as.numeric(Sys.time())
  for (stale in list.files(ares_dir, pattern = "^\\.staging-", all.files = TRUE, full.names = TRUE)) {
    mt <- file.info(stale)$mtime
    if (!is.na(mt) && (now_epoch - as.numeric(mt)) > 21600) {
      unlink(stale, recursive = TRUE, force = TRUE)
    }
  }
  staging_root <- tempfile(pattern = ".staging-", tmpdir = ares_dir)
  work_dir <- tempfile(pattern = "ares_work_", tmpdir = tempdir())
  dir.create(staging_root, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  dir.create(work_dir, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  tryCatch({

  achilles_cdm_ver <- resolve_achilles_cdm_version(cdm_version, achilles_override)
  dqd_cdm_ver <- resolve_dqd_cdm_version(cdm_version, dqd_override)
  cat(sprintf(
    "Resolved CDM versions: target=%s, achilles=%s, dqd=%s, dqdFailurePolicy=%s\n",
    cdm_version, achilles_cdm_ver, dqd_cdm_ver, dqd_failure_policy
  ))

  if (run_achilles) {
    cat(sprintf("=== 2. Running Achilles (cdmVersion=%s, smallCellCount=%d, numThreads=%d) ===\n",
                achilles_cdm_ver, small_cell, num_threads))
    Achilles::achilles(
      connectionDetails = ares_cd,
      cdmDatabaseSchema = cdm_schema,
      resultsDatabaseSchema = res_schema,
      scratchDatabaseSchema = scratch_schema,
      vocabDatabaseSchema = vocab_schema,
      tempEmulationSchema = scratch_schema,
      sourceName = source_name,
      cdmVersion = achilles_cdm_ver,
      numThreads = num_threads,
      createIndices = TRUE,
      smallCellCount = small_cell,
      dropScratchTables = TRUE,
      outputFolder = file.path(work_dir, "achilles_out")
    )
  }

  cat("=== 3. Exporting Achilles to Ares format into staging ===\n")
  # Achilles 1.7.2::exportToAres expects uppercase column names from
  # DatabaseConnector::querySql (DatabaseConnector 8.0.0 returns lowercase on PG).
  orig_querySql <- DatabaseConnector::querySql
  upper_querySql <- function(connection, sql,
      errorReportFile = file.path(getOption("errorReportFileLocation", getwd()), "errorReportSql.txt"),
      snakeCaseToCamelCase = FALSE,
      integerAsNumeric = getOption("databaseConnectorIntegerAsNumeric", default = TRUE),
      integer64AsNumeric = getOption("databaseConnectorInteger64AsNumeric", default = TRUE)) {
    res <- orig_querySql(connection, sql, errorReportFile = errorReportFile,
      snakeCaseToCamelCase = snakeCaseToCamelCase,
      integerAsNumeric = integerAsNumeric, integer64AsNumeric = integer64AsNumeric)
    if (!snakeCaseToCamelCase && is.data.frame(res) && ncol(res) > 0) {
      colnames(res) <- toupper(colnames(res))
    }
    res
  }
  utils::assignInNamespace("querySql", upper_querySql, ns = "DatabaseConnector")
  tryCatch({
    Achilles::exportToAres(
      connectionDetails = ares_cd,
      cdmDatabaseSchema = cdm_schema,
      resultsDatabaseSchema = res_schema,
      vocabDatabaseSchema = vocab_schema,
      outputPath = staging_root
    )
  }, finally = utils::assignInNamespace("querySql", orig_querySql, ns = "DatabaseConnector"))

  staged_sources <- list.dirs(staging_root, full.names = TRUE, recursive = FALSE)
  if (length(staged_sources) == 0) stop("Achilles::exportToAres produced no source folders")
  sanitized_key <- gsub(" ", "_", source_key)
  matched <- staged_sources[basename(staged_sources) == sanitized_key]
  staged_source_dir <- if (length(matched) > 0) matched[1] else staged_sources[1]
  actual_source_key <- basename(staged_source_dir)
  release_dirs <- sort(list.dirs(staged_source_dir, full.names = TRUE, recursive = FALSE), decreasing = TRUE)
  if (length(release_dirs) == 0) stop("Achilles::exportToAres produced no release folder")
  staged_release_dir <- release_dirs[1]
  release_key <- basename(staged_release_dir)
  cat(sprintf("Staged release folder: %s/%s\n", actual_source_key, release_key))

  dq_file <- file.path(staged_release_dir, "dq-result.json")
  if (run_dqd) {
    cat(sprintf("=== 4. Running DataQualityDashboard (cdmVersion=%s) ===\n", dqd_cdm_ver))
    dqd_err <- NULL
    tryCatch({
      dqd <- DataQualityDashboard::executeDqChecks(
        connectionDetails = ares_cd,
        cdmDatabaseSchema = cdm_schema,
        resultsDatabaseSchema = res_schema,
        vocabDatabaseSchema = vocab_schema,
        cdmSourceName = source_name,
        # DQD 2.9.1 closes a NULL connection on exit unless it runs single
        # threaded, so every multi-threaded run fails after succeeding.
        numThreads = 1,
        outputFolder = staged_release_dir,
        outputFile = "dq-result.json",
        writeToTable = TRUE,
        writeToCsv = FALSE,
        tablesToExclude = c(
          "CONCEPT", "VOCABULARY", "CONCEPT_ANCESTOR", "CONCEPT_RELATIONSHIP",
          "CONCEPT_CLASS", "CONCEPT_SYNONYM", "RELATIONSHIP", "DOMAIN",
          "PACK_CONTENT", "CONCEPT_METADATA", "CONCEPT_RELATIONSHIP_METADATA",
          "COHORT", "COHORT_DEFINITION"
        ),
        cdmVersion = dqd_cdm_ver
      )
      validate_dqd(dqd$CheckResults, dq_file)
    }, error = function(e) {
      dqd_err <<- conditionMessage(e)
    })

    if (!is.null(dqd_err)) {
      msg <- sprintf("DataQualityDashboard failed: %s", dqd_err)
      if (dqd_failure_policy == "fail") {
        stop(sprintf("%s (aborting before atomic publish to preserve last good Ares reports)", msg), call. = FALSE)
      }
      cat(sprintf("WARNING (DQD_FAILURE_POLICY=warn): %s\n", msg))
    }
  } else {
    reuse_dqd(file.path(ares_dir, actual_source_key, release_key, "dq-result.json"), dq_file)
  }
  require_dqd(dq_file, release_key)

  if (cohort_source != "none") {
    cat(sprintf("=== 5. Building cohort reports (source=%s) ===\n", cohort_source))
    write_cohort_reports(
      build_cohort_reports(
        ares_cd,
        schema = if (cohort_source == "results") res_schema else cdm_schema,
        cdm_schema = cdm_schema,
        scratch_schema = scratch_schema,
        threshold = small_cell,
        training_aspirin = cohort_source == "training-aspirin"
      ),
      staged_release_dir
    )
  }

  # Keep non-JSON/CSV DQD logs out of the served Ares data directory.
  unlink(file.path(staged_release_dir, "errors"), recursive = TRUE, force = TRUE)
  for (lf in list.files(staged_release_dir, pattern = "^log_.*\\.txt$", full.names = TRUE)) {
    unlink(lf, force = TRUE)
  }

  # Preserve prior releases for the same source when building history indexes.
  live_source_dir <- file.path(ares_dir, actual_source_key)
  if (dir.exists(live_source_dir)) {
    for (rel in list.dirs(live_source_dir, full.names = FALSE, recursive = FALSE)) {
      if (nzchar(rel) && rel != release_key && !startsWith(rel, ".")) {
        src_rel <- file.path(live_source_dir, rel)
        dst_rel <- file.path(staged_source_dir, rel)
        dir.create(dst_rel, recursive = TRUE, showWarnings = FALSE, mode = "0755")
        ok <- file.copy(list.files(src_rel, full.names = TRUE), dst_rel, recursive = TRUE)
        if (length(ok) > 0 && !all(ok)) {
          stop(sprintf("Failed to preserve prior release %s", src_rel))
        }
      }
    }
  }

  # Collect all source folders (staged target + untouched sibling sources in live PVC).
  all_source_dirs <- c(staged_source_dir)
  for (entry in list.dirs(ares_dir, full.names = FALSE, recursive = FALSE)) {
    if (!nzchar(entry) || startsWith(entry, ".") || entry %in% c("lost+found", actual_source_key)) {
      next
    }
    candidate <- file.path(ares_dir, entry)
    if (length(list.dirs(candidate, full.names = FALSE, recursive = FALSE)) > 0) {
      all_source_dirs <- c(all_source_dirs, candidate)
    }
  }

  cat("=== 6. Running AresIndexer ===\n")
  # AresIndexer 0.2.0 expects lowercase columns from Achilles::getAnalysisDetails().
  orig_getAnalysisDetails <- Achilles::getAnalysisDetails
  lower_getAnalysisDetails <- function() {
    df <- orig_getAnalysisDetails()
    colnames(df) <- tolower(colnames(df))
    df
  }
  utils::assignInNamespace("getAnalysisDetails", lower_getAnalysisDetails, ns = "Achilles")
  tryCatch({
    AresIndexer::augmentConceptFiles(releaseFolder = staged_release_dir)
    AresIndexer::buildDataQualityHistoryIndex(sourceFolder = staged_source_dir)
    AresIndexer::buildDataSourceHistoryIndex(sourceFolder = staged_source_dir)
    AresIndexer::buildNetworkIndex(sourceFolders = all_source_dirs, outputFolder = staging_root)
    set_person_total(file.path(staging_root, "index.json"), actual_source_key, release_key,
                     file.path(staged_release_dir, "person.json"))
    sync_all_person_totals(file.path(staging_root, "index.json"), all_source_dirs)
    set_cohort_counts(file.path(staging_root, "index.json"), all_source_dirs)
    AresIndexer::buildNetworkUnmappedSourceCodeIndex(sourceFolders = all_source_dirs, outputFolder = staging_root)
    AresIndexer::buildDataQualityIndex(sourceFolders = all_source_dirs, outputFolder = staging_root)
    AresIndexer::buildExportQueryIndex(outputFolder = staging_root)
    perf_frames <- lapply(all_source_dirs, function(sf) {
      tryCatch(AresIndexer::buildNetworkPerformanceIndex(sourceFolder = sf), error = function(e) data.frame())
    })
    perf_frames <- Filter(function(df) is.data.frame(df) && nrow(df) > 0, perf_frames)
    if (length(perf_frames) > 0) {
      perf_df <- do.call(rbind, perf_frames)
      utils::write.csv(perf_df, file.path(staging_root, "network-performance.csv"), row.names = FALSE)
    }
  }, finally = utils::assignInNamespace("getAnalysisDetails", orig_getAnalysisDetails, ns = "Achilles"))

  # Ensure nginx-unprivileged (UID 101 / GID 101) can read every staged file
  # without invoking a shell (avoids shell metacharacter injection on
  # database-derived folder names) and without failing on readable files owned
  # by another UID.
  staged_dirs <- list.dirs(staging_root, full.names = TRUE, recursive = TRUE)
  for (d in staged_dirs) {
    suppressWarnings(try(Sys.chmod(d, mode = "0755", use_umask = FALSE), silent = TRUE))
    if (file.access(d, mode = 5L) != 0L) {
      stop(sprintf("Staged Ares directory is not readable/traversable: %s", basename(d)), call. = FALSE)
    }
  }
  staged_files <- list.files(staging_root, full.names = TRUE, recursive = TRUE)
  for (f in staged_files) {
    if (dir.exists(f)) next
    suppressWarnings(try(Sys.chmod(f, mode = "0644", use_umask = FALSE), silent = TRUE))
    if (file.access(f, mode = 4L) != 0L) {
      stop(sprintf("Staged Ares file is not readable: %s", basename(f)), call. = FALSE)
    }
  }

  # Atomically swap the target release inside live_source_dir without removing
  # live_source_dir itself (preserves history even across crashes).
  dir.create(live_source_dir, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  live_release_dir <- file.path(live_source_dir, release_key)
  backup_release_dir <- tempfile(pattern = paste0(".prev-", release_key, "-"), tmpdir = live_source_dir)
  if (dir.exists(live_release_dir)) {
    if (!file.rename(live_release_dir, backup_release_dir)) {
      stop(sprintf("Failed to move existing release %s aside", live_release_dir))
    }
  }
  if (!file.rename(staged_release_dir, live_release_dir)) {
    if (dir.exists(backup_release_dir)) file.rename(backup_release_dir, live_release_dir)
    stop(sprintf("Failed to move staged release %s into place", live_release_dir))
  }
  if (dir.exists(backup_release_dir)) {
    unlink(backup_release_dir, recursive = TRUE, force = TRUE)
  }

  for (sf in list.files(staged_source_dir, full.names = FALSE)) {
    src_f <- file.path(staged_source_dir, sf)
    if (dir.exists(src_f)) next
    dst_f <- file.path(live_source_dir, sf)
    if (!file.rename(src_f, dst_f)) {
      stop(sprintf("Failed to publish source index file %s", sf))
    }
  }

  for (rf in list.files(staging_root, full.names = FALSE)) {
    src_file <- file.path(staging_root, rf)
    if (dir.exists(src_file)) next
    dst_file <- file.path(ares_dir, rf)
    if (!file.rename(src_file, dst_file)) {
      stop(sprintf("Failed to publish root Ares file %s", rf))
    }
  }

  all_files <- list.files(ares_dir, recursive = TRUE)
  cat(sprintf("=== DONE! Published %d files in %s (%s/%s) ===\n",
              length(all_files), ares_dir, actual_source_key, release_key))
  }, finally = {
    unlink(staging_root, recursive = TRUE, force = TRUE)
    unlink(work_dir, recursive = TRUE, force = TRUE)
  })
}

tryCatch(
  main(),
  error = function(e) {
    message(conditionMessage(e))
    quit(save = "no", status = 1)
  }
)
