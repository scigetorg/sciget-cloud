#!/usr/bin/env Rscript
# Repeatable, atomic in-cluster Achilles + DataQualityDashboard + AresIndexer
# runner (with optional idempotent Eunomia GiBleed OMOP CDM v5.5 seeding when
# SEED_EUNOMIA=true and cdm.person does not yet exist).
#
# Authenticates to omop-cdm-postgres using the dedicated least-privilege
# `omop_ares` reporting role (read-only on cdm/vocab, write on results/scratch)
# and stages all outputs into a unique dot-directory on ARES_DATA_DIR before
# atomically publishing into place.

options(
  error = function() {
    traceback(2)
    quit(save = "no", status = 1)
  },
  errorReportFileLocation = tempdir()
)

Sys.umask("0022")
setwd(tempdir())
source("/scripts/ares_checks.R")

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

main <- function() {
  pg_host        <- req_env("PGHOST", "omop-cdm-postgres")
  pg_port        <- as.integer(req_env("PGPORT", "5432"))
  pg_db          <- req_env("PGDATABASE", "omop_cdm")
  cdm_schema     <- req_env("CDM_SCHEMA", "cdm")
  vocab_schema   <- req_env("VOCAB_SCHEMA", "vocab")
  res_schema     <- req_env("RESULTS_SCHEMA", "results")
  scratch_schema <- req_env("SCRATCH_SCHEMA", "scratch")
  validate_pg_ident(pg_db, "PGDATABASE")
  validate_pg_ident(cdm_schema, "CDM_SCHEMA")
  validate_pg_ident(vocab_schema, "VOCAB_SCHEMA")
  validate_pg_ident(res_schema, "RESULTS_SCHEMA")
  validate_pg_ident(scratch_schema, "SCRATCH_SCHEMA")
  ares_user      <- req_env("PGUSER", "omop_ares")
  ares_pw        <- req_env("PGPASSWORD")
  ares_dir       <- req_env("ARES_DATA_DIR", "/var/lib/ares-data")
  source_name    <- req_env("CDM_SOURCE_NAME", "OMOP CDM v5.5 (Synthetic Training)")
  source_key     <- req_env("CDM_SOURCE_KEY", "OMOP_CDM_V55")
  cdm_version    <- req_env("CDM_VERSION", "5.5")
  run_achilles   <- tolower(req_env("RUN_ACHILLES", "true")) %in% c("1", "true", "yes")
  run_dqd        <- tolower(req_env("RUN_DQD", "true")) %in% c("1", "true", "yes")
  small_cell     <- as.integer(req_env("SMALL_CELL_COUNT", "5"))
  num_threads    <- as.integer(req_env("NUM_THREADS", "1"))
  seed_eunomia   <- tolower(req_env("SEED_EUNOMIA", "false")) %in% c("1", "true", "yes")
  sqlite_path    <- req_env("EUNOMIA_SQLITE", "/opt/ohdsi/eunomia/GiBleed_5.5.sqlite")
  jdbc_dir       <- req_env("DATABASECONNECTOR_JAR_FOLDER", "/opt/ohdsi/jdbc_drivers")

  if (seed_eunomia) {
    suppressPackageStartupMessages({
      library(RSQLite)
      library(CommonDataModel)
    })
    etl_user <- req_env("ETL_USER", "omop_etl")
    etl_pw   <- req_env("ETL_PASSWORD")

    cat("=== 1. Connecting as ETL user to seed OMOP CDM v5.5 (Eunomia GiBleed) ===\n")
    etl_cd <- createConnectionDetails(
      dbms = "postgresql",
      server = paste0(pg_host, "/", pg_db),
      port = pg_port,
      user = etl_user,
      password = etl_pw,
      pathToDriver = jdbc_dir
    )
    conn <- connect(etl_cd)
    tryCatch({
      existing_tables <- tolower(getTableNames(conn, databaseSchema = cdm_schema))
      if (!("person" %in% existing_tables)) {
        cat("Creating OMOP CDM v5.5 DDL in schemas", cdm_schema, "and", vocab_schema, "...\n")
        executeDdl(
          connectionDetails = etl_cd,
          cdmVersion = cdm_version,
          cdmDatabaseSchema = cdm_schema,
          executeDdl = TRUE,
          executePrimaryKey = TRUE,
          executeForeignKey = FALSE
        )

        vocab_tables <- c(
          "concept", "vocabulary", "domain", "concept_class", "concept_relationship",
          "relationship", "concept_synonym", "concept_ancestor", "source_to_concept_map",
          "drug_strength"
        )
        for (vt in vocab_tables) {
          executeSql(conn, sprintf("ALTER TABLE %s.%s SET SCHEMA %s;", cdm_schema, vt, vocab_schema))
          executeSql(conn, sprintf("CREATE OR REPLACE VIEW %s.%s AS SELECT * FROM %s.%s;", cdm_schema, vt, vocab_schema, vt))
        }

        cat("Loading rows from", sqlite_path, "...\n")
        sq <- dbConnect(SQLite(), sqlite_path)
        tryCatch({
          sq_tables <- tolower(dbListTables(sq))
          cdm_tables_now <- tolower(getTableNames(conn, databaseSchema = cdm_schema))
          vocab_tables_now <- tolower(getTableNames(conn, databaseSchema = vocab_schema))

          for (tbl in sq_tables) {
            if (tbl %in% vocab_tables) {
              target_schema <- vocab_schema
              if (!(tbl %in% vocab_tables_now)) next
            } else if (tbl %in% cdm_tables_now) {
              target_schema <- cdm_schema
            } else {
              next
            }
            validate_pg_ident(tbl, "table name")
            df <- dbReadTable(sq, tbl)
            if (nrow(df) == 0) next

            col_info <- querySql(conn, sprintf(
              "SELECT column_name, data_type, character_maximum_length FROM information_schema.columns WHERE table_schema = '%s' AND table_name = '%s'",
              target_schema, tbl
            ))
            names(col_info) <- tolower(names(col_info))
            names(df) <- tolower(names(df))
            keep_cols <- intersect(names(df), col_info$column_name)
            df <- df[, keep_cols, drop = FALSE]

            for (cn in keep_cols) {
              row_idx <- which(col_info$column_name == cn)[1]
              dt <- col_info$data_type[row_idx]
              max_len <- col_info$character_maximum_length[row_idx]
              vals <- df[[cn]]
              if (grepl("timestamp", dt, ignore.case = TRUE) && is.numeric(vals)) {
                df[[cn]] <- as.POSIXct(vals, origin = "1970-01-01", tz = "UTC")
              } else if (dt == "date" && is.numeric(vals)) {
                non_na <- vals[!is.na(vals)]
                if (length(non_na) > 0 && max(abs(non_na)) > 100000) {
                  df[[cn]] <- as.Date(as.POSIXct(vals, origin = "1970-01-01", tz = "UTC"))
                } else {
                  df[[cn]] <- as.Date(vals, origin = "1970-01-01")
                }
              } else if (cn == "measurement_time" && (is.numeric(vals) || is.character(vals))) {
                num_vals <- suppressWarnings(as.numeric(vals))
                has_epoch <- !is.na(num_vals) & abs(num_vals) > 100000
                if (any(has_epoch)) {
                  str_vals <- as.character(vals)
                  str_vals[has_epoch] <- format(as.POSIXct(num_vals[has_epoch], origin = "1970-01-01", tz = "UTC"), "%H:%M:%S")
                  df[[cn]] <- str_vals
                }
              }
              if (!is.na(max_len) && is.character(df[[cn]])) {
                df[[cn]] <- substr(df[[cn]], 1, as.integer(max_len))
              }
            }

            if (tbl == "cdm_source") {
              df$cdm_source_name <- source_name
              df$cdm_source_abbreviation <- substr(source_key, 1, 25)
              df$cdm_version <- paste0("v", cdm_version)
            }

            cat(sprintf("  Inserting %d rows into %s.%s\n", nrow(df), target_schema, tbl))
            insertTable(
              connection = conn,
              databaseSchema = target_schema,
              tableName = tbl,
              data = df,
              dropTableIfExists = FALSE,
              createTable = FALSE,
              progressBar = FALSE
            )
          }
        }, finally = try(dbDisconnect(sq), silent = TRUE))

        executeSql(conn, sprintf("GRANT USAGE ON SCHEMA %s, %s TO omop_webapi, omop_reader, omop_ares;", cdm_schema, vocab_schema))
        executeSql(conn, sprintf("GRANT SELECT ON ALL TABLES IN SCHEMA %s, %s TO omop_webapi, omop_reader, omop_ares;", cdm_schema, vocab_schema))
        executeSql(conn, "ANALYZE;")
      } else {
        cat(sprintf("%s.person already exists; skipping Eunomia seed.\n", cdm_schema))
      }
    }, finally = try(disconnect(conn), silent = TRUE))
  }

  cat("=== 2. Running Achilles + DataQualityDashboard + AresIndexer as", ares_user, "===\n")
  ares_cd <- createConnectionDetails(
    dbms = "postgresql",
    server = paste0(pg_host, "/", pg_db),
    port = pg_port,
    user = ares_user,
    password = ares_pw,
    pathToDriver = jdbc_dir
  )

  dir.create(ares_dir, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  staging_root <- tempfile(pattern = ".staging-", tmpdir = ares_dir)
  work_dir <- tempfile(pattern = "ares_work_", tmpdir = tempdir())
  dir.create(staging_root, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  dir.create(work_dir, recursive = TRUE, showWarnings = FALSE, mode = "0755")
  on.exit({
    unlink(staging_root, recursive = TRUE, force = TRUE)
    unlink(work_dir, recursive = TRUE, force = TRUE)
  }, add = TRUE)

  # Achilles 1.7.2 supports cdmVersion = "5.4" for the v5.4/v5.5 column names
  # (discharged_to_concept_id / admitted_from_source_value).
  achilles_cdm_ver <- if (cdm_version == "5.5") "5.4" else cdm_version

  if (run_achilles) {
    cat(sprintf("Running Achilles (cdmVersion=%s, smallCellCount=%d, numThreads=%d)...\n",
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

  cat("Exporting Achilles to Ares format into staging...\n")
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

  if (run_dqd) {
    cat("Running DataQualityDashboard...\n")
    dqd <- DataQualityDashboard::executeDqChecks(
      connectionDetails = ares_cd,
      cdmDatabaseSchema = cdm_schema,
      resultsDatabaseSchema = res_schema,
      vocabDatabaseSchema = vocab_schema,
      cdmSourceName = source_name,
      numThreads = num_threads,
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
      cdmVersion = cdm_version
    )
    validate_dqd(dqd$CheckResults, file.path(staged_release_dir, "dq-result.json"))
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

  cat("Running AresIndexer...\n")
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
}

main()
