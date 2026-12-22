#!/usr/bin/env Rscript
# Repeatable in-cluster Achilles + DataQualityDashboard + AresIndexer runner
# (with optional idempotent Eunomia GiBleed OMOP CDM v5.5 seeding when
# SEED_EUNOMIA=true and cdm.person does not yet exist).

setwd(tempdir())
options(errorReportFileLocation = tempdir())

suppressPackageStartupMessages({
  library(DBI)
  library(DatabaseConnector)
  library(Achilles)
  library(DataQualityDashboard)
  library(AresIndexer)
})

pg_host      <- Sys.getenv("PGHOST", "omop-cdm-postgres")
pg_port      <- as.integer(Sys.getenv("PGPORT", "5432"))
pg_db        <- Sys.getenv("PGDATABASE", "omop_cdm")
cdm_schema   <- Sys.getenv("CDM_SCHEMA", "cdm")
vocab_schema <- Sys.getenv("VOCAB_SCHEMA", "vocab")
res_schema   <- Sys.getenv("RESULTS_SCHEMA", "results")
webapi_user  <- Sys.getenv("PGUSER", "omop_webapi")
webapi_pw    <- Sys.getenv("PGPASSWORD", "")
ares_dir     <- Sys.getenv("ARES_DATA_DIR", "/var/lib/ares-data")
source_name  <- Sys.getenv("CDM_SOURCE_NAME", "OMOP CDM v5.5 (Synthetic Training)")
source_key   <- Sys.getenv("CDM_SOURCE_KEY", "OMOP_CDM_V55")
seed_eunomia <- tolower(Sys.getenv("SEED_EUNOMIA", "false")) %in% c("1", "true", "yes")
sqlite_path  <- Sys.getenv("EUNOMIA_SQLITE", "/opt/ohdsi/eunomia/GiBleed_5.5.sqlite")

if (seed_eunomia) {
  suppressPackageStartupMessages({
    library(RSQLite)
    library(CommonDataModel)
  })
  etl_user <- Sys.getenv("ETL_USER", "omop_etl")
  etl_pw   <- Sys.getenv("ETL_PASSWORD", "")
  if (!nzchar(etl_pw)) stop("ETL_PASSWORD must be set when SEED_EUNOMIA=true")

  cat("=== 1. Connecting as ETL user to seed OMOP CDM v5.5 (Eunomia GiBleed) ===\n")
  etl_cd <- createConnectionDetails(
    dbms = "postgresql",
    server = paste0(pg_host, "/", pg_db),
    port = pg_port,
    user = etl_user,
    password = etl_pw
  )
  conn <- connect(etl_cd)
  on.exit(try(disconnect(conn), silent = TRUE), add = TRUE)

  existing_tables <- tolower(getTableNames(conn, databaseSchema = cdm_schema))
  if (!("person" %in% existing_tables)) {
    cat("Creating OMOP CDM v5.5 DDL in schemas", cdm_schema, "and", vocab_schema, "...\n")
    executeDdl(
      connectionDetails = etl_cd,
      cdmVersion = "5.5",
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
    on.exit(try(dbDisconnect(sq), silent = TRUE), add = TRUE)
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
        df$cdm_source_abbreviation <- source_key
        df$cdm_version <- "v5.5"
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

    executeSql(conn, sprintf("GRANT USAGE ON SCHEMA %s, %s TO omop_webapi, omop_reader;", cdm_schema, vocab_schema))
    executeSql(conn, sprintf("GRANT SELECT ON ALL TABLES IN SCHEMA %s, %s TO omop_webapi, omop_reader;", cdm_schema, vocab_schema))
    executeSql(conn, "ANALYZE;")
  } else {
    cat(sprintf("%s.person already exists; skipping Eunomia seed.\n", cdm_schema))
  }
  disconnect(conn)
}

cat("=== 2. Running Achilles + DataQualityDashboard + AresIndexer as", webapi_user, "===\n")
web_cd <- createConnectionDetails(
  dbms = "postgresql",
  server = paste0(pg_host, "/", pg_db),
  port = pg_port,
  user = webapi_user,
  password = webapi_pw
)

work_dir <- file.path(tempdir(), "ares_work")
dir.create(work_dir, recursive = TRUE, showWarnings = FALSE)
dir.create(ares_dir, recursive = TRUE, showWarnings = FALSE)

cat("Running Achilles...\n")
# Achilles 1.7.2 supports cdmVersion = "5.4" for the v5.4/v5.5 column names
# (discharged_to_concept_id / admitted_from_source_value).
Achilles::achilles(
  connectionDetails = web_cd,
  cdmDatabaseSchema = cdm_schema,
  resultsDatabaseSchema = res_schema,
  vocabDatabaseSchema = vocab_schema,
  sourceName = source_name,
  cdmVersion = "5.4",
  numThreads = 1,
  createIndices = TRUE,
  smallCellCount = 5,
  outputFolder = file.path(work_dir, "achilles_out")
)

cat("Exporting Achilles to Ares format...\n")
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
Achilles::exportToAres(
  connectionDetails = web_cd,
  cdmDatabaseSchema = cdm_schema,
  resultsDatabaseSchema = res_schema,
  vocabDatabaseSchema = vocab_schema,
  outputPath = ares_dir
)
utils::assignInNamespace("querySql", orig_querySql, ns = "DatabaseConnector")

dirs_in_ares <- list.dirs(ares_dir, full.names = TRUE, recursive = FALSE)
dirs_in_ares <- dirs_in_ares[basename(dirs_in_ares) != "lost+found"]
if (length(dirs_in_ares) == 0) stop("Achilles::exportToAres produced no source folders")

# Pick the source folder matching source_key (or the first exported folder).
sanitized_key <- gsub(" ", "_", source_key)
matched <- dirs_in_ares[basename(dirs_in_ares) == sanitized_key]
actual_source_folder <- if (length(matched) > 0) matched[1] else dirs_in_ares[1]
release_dirs <- sort(list.dirs(actual_source_folder, full.names = TRUE, recursive = FALSE), decreasing = TRUE)
actual_release_folder <- release_dirs[1]
cat("Release folder:", actual_release_folder, "\n")

cat("Running DataQualityDashboard...\n")
tryCatch({
  DataQualityDashboard::executeDqChecks(
    connectionDetails = web_cd,
    cdmDatabaseSchema = cdm_schema,
    resultsDatabaseSchema = res_schema,
    vocabDatabaseSchema = vocab_schema,
    cdmSourceName = source_name,
    numThreads = 1,
    outputFolder = actual_release_folder,
    outputFile = "dq-result.json",
    writeToTable = TRUE,
    tablesToExclude = c(
      "CONCEPT", "VOCABULARY", "CONCEPT_ANCESTOR", "CONCEPT_RELATIONSHIP",
      "CONCEPT_CLASS", "CONCEPT_SYNONYM", "RELATIONSHIP", "DOMAIN",
      "PACK_CONTENT", "CONCEPT_METADATA", "CONCEPT_RELATIONSHIP_METADATA",
      "COHORT", "COHORT_DEFINITION"
    ),
    cdmVersion = "5.4"
  )
}, error = function(e) {
  cat("WARNING: DQD failed (continuing with Achilles Ares index):", conditionMessage(e), "\n")
})

cat("Running AresIndexer...\n")
# AresIndexer 0.2.0 expects lowercase columns from Achilles::getAnalysisDetails().
orig_getAnalysisDetails <- Achilles::getAnalysisDetails
lower_getAnalysisDetails <- function() {
  df <- orig_getAnalysisDetails()
  colnames(df) <- tolower(colnames(df))
  df
}
utils::assignInNamespace("getAnalysisDetails", lower_getAnalysisDetails, ns = "Achilles")
AresIndexer::augmentConceptFiles(releaseFolder = actual_release_folder)
AresIndexer::buildNetworkIndex(sourceFolders = dirs_in_ares, outputFolder = ares_dir)
AresIndexer::buildNetworkUnmappedSourceCodeIndex(sourceFolders = dirs_in_ares, outputFolder = ares_dir)
AresIndexer::buildDataQualityIndex(sourceFolders = dirs_in_ares, outputFolder = ares_dir)
utils::assignInNamespace("getAnalysisDetails", orig_getAnalysisDetails, ns = "Achilles")

# Keep non-JSON/CSV DQD logs out of the served Ares data directory.
unlink(file.path(actual_release_folder, "errors"), recursive = TRUE)
for (lf in list.files(actual_release_folder, pattern = "^log_.*\\.txt$", full.names = TRUE)) {
  unlink(lf)
}

# Make generated files readable by nginx (UID 101 / GID 101).
for (entry in list.files(ares_dir, full.names = TRUE)) {
  if (basename(entry) == "lost+found") next
  system2("chmod", c("-R", "a+rX", entry))
}

all_files <- list.files(ares_dir, recursive = TRUE)
cat(sprintf("=== DONE! Generated %d files in %s ===\n", length(all_files), ares_dir))
