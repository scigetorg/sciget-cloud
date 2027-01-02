#!/usr/bin/env Rscript
# Read-only shared OhdsiShinyModules / DQD results viewer.
#
# Serves Strategus SQLite + manifest.json bundles directly from this read-only
# ConfigMap script (data-only PVC, never executing PVC code). Custom app.R
# execution is disabled by default and requires explicit SHINY_ALLOW_CUSTOM_APP=true.

setwd(tempdir())
# shiny::runApp(appDir = ...) can change getwd() to the read-only PVC mount;
# DatabaseConnector 8.x validates errorReportFileLocation on every querySql() call.
options(
  errorReportFileLocation = tempdir(),
  shiny.sanitize.errors = TRUE
)

script_dir <- Sys.getenv("OMOP_SHINY_SCRIPT_DIR", "/scripts")
source(file.path(script_dir, "shiny_bundle_check.R"))

is_truthy <- function(val) {
  tolower(trimws(as.character(val))) %in% c("1", "true", "yes")
}

is_scalar_string <- function(x) {
  is.character(x) && !is.list(x) && length(x) == 1L && !is.na(x)
}

is_scalar_pos_whole <- function(x, max_val = Inf) {
  is.numeric(x) && !is.list(x) && length(x) == 1L && !is.na(x) &&
    is.finite(x) && x >= 1 && x <= max_val && x == floor(x)
}

parse_and_validate_manifest <- function(manifest_path) {
  raw <- tryCatch(
    jsonlite::read_json(manifest_path, simplifyVector = FALSE),
    error = function(e) NULL
  )
  # JSON object must be a named list (never an unnamed JSON array or scalar).
  if (!is.list(raw) || is.null(names(raw))) {
    return(list(ok = FALSE, reason = "manifest.json is not a JSON object"))
  }

  preset <- raw[["study_preset"]]
  if (!is_scalar_string(preset) || !(preset %in% SUPPORTED_PRESETS)) {
    return(list(ok = FALSE, reason = "unsupported or invalid study_preset in manifest.json"))
  }

  src_check <- validate_source_name_value(raw[["source_name"]])
  if (!isTRUE(src_check$ok)) {
    return(list(ok = FALSE, reason = paste0(src_check$reason, " in manifest.json")))
  }
  source_name <- src_check$value

  small_cell <- raw[["small_cell_count"]]
  if (!is_scalar_pos_whole(small_cell, max_val = .Machine$integer.max)) {
    return(list(ok = FALSE, reason = "small_cell_count in manifest.json must be a positive 32-bit integer"))
  }

  protocol_link <- raw[["protocol_link"]]
  if (is.null(protocol_link)) {
    protocol_link <- DEFAULT_PROTOCOL_LINK
  } else {
    link_check <- validate_https_url_value(protocol_link)
    if (!isTRUE(link_check$ok)) {
      return(list(ok = FALSE, reason = paste0(link_check$reason, " in manifest.json")))
    }
    protocol_link <- link_check$value
  }

  sqlite_bytes <- raw[["sqlite_bytes"]]
  if (!is.null(sqlite_bytes)) {
    if (!is_scalar_pos_whole(sqlite_bytes)) {
      return(list(ok = FALSE, reason = "sqlite_bytes in manifest.json must be a positive integer"))
    }
    sqlite_bytes <- as.numeric(sqlite_bytes)
  }

  sqlite_sha256 <- raw[["sqlite_sha256"]]
  if (!is.null(sqlite_sha256)) {
    if (!is_scalar_string(sqlite_sha256) || !grepl("^[a-f0-9]{64}$", tolower(sqlite_sha256))) {
      return(list(ok = FALSE, reason = "sqlite_sha256 in manifest.json must be a 64-char hex digest"))
    }
    sqlite_sha256 <- tolower(sqlite_sha256)
  }

  list(
    ok = TRUE,
    manifest = list(
      study_preset = preset,
      source_name = source_name,
      small_cell_count = as.integer(small_cell),
      protocol_link = protocol_link,
      sqlite_bytes = sqlite_bytes,
      sqlite_sha256 = sqlite_sha256
    )
  )
}

validate_sqlite_bundle <- function(sqlite_path) {
  validate_strategus_sqlite(sqlite_path)
}

resolve_current_release_dir <- function(results_dir) {
  pointer_path <- file.path(results_dir, "current.json")
  raw <- tryCatch(
    jsonlite::read_json(pointer_path, simplifyVector = FALSE),
    error = function(e) NULL
  )
  if (!is.list(raw) || is.null(names(raw))) {
    return(list(ok = FALSE, reason = "current.json is not a valid JSON object"))
  }
  rel <- raw[["release"]]
  if (!is_scalar_string(rel) || !grepl("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", rel) || grepl("..", rel, fixed = TRUE)) {
    return(list(ok = FALSE, reason = "current.json contains an invalid release identifier"))
  }
  rel_dir <- file.path(results_dir, "releases", rel)
  if (!dir.exists(rel_dir)) {
    return(list(ok = FALSE, reason = sprintf("release directory %s referenced by current.json does not exist", rel)))
  }
  list(ok = TRUE, release_dir = rel_dir, release = rel)
}

stage_validated_strategus_bundle <- function(bundle_dir) {
  sqlite_path <- file.path(bundle_dir, "results.sqlite")
  manifest_path <- file.path(bundle_dir, "manifest.json")

  if (!file.exists(sqlite_path) || !file.exists(manifest_path)) {
    return(list(ok = FALSE, reason = "incomplete Strategus bundle (missing results.sqlite or manifest.json)"))
  }

  manifest_before <- tryCatch(
    paste(readLines(manifest_path, warn = FALSE), collapse = "\n"),
    error = function(e) NULL
  )
  if (is.null(manifest_before)) {
    return(list(ok = FALSE, reason = "unable to read manifest.json"))
  }

  parsed <- parse_and_validate_manifest(manifest_path)
  if (!isTRUE(parsed$ok)) {
    return(parsed)
  }
  m <- parsed$manifest

  local_sqlite <- tempfile(pattern = "strategus-results-", fileext = ".sqlite")
  if (!isTRUE(file.copy(sqlite_path, local_sqlite, overwrite = TRUE))) {
    unlink(local_sqlite, force = TRUE)
    return(list(ok = FALSE, reason = "failed to stage local copy of results.sqlite"))
  }

  actual_size <- as.numeric(file.size(local_sqlite))
  if (is.na(actual_size) || actual_size < 1) {
    unlink(local_sqlite, force = TRUE)
    return(list(ok = FALSE, reason = "staged results.sqlite is empty"))
  }
  if (!is.null(m$sqlite_bytes) && actual_size != m$sqlite_bytes) {
    unlink(local_sqlite, force = TRUE)
    return(list(ok = FALSE, reason = "results.sqlite size does not match manifest.json"))
  }
  if (!is.null(m$sqlite_sha256)) {
    actual_sha <- tolower(digest::digest(local_sqlite, file = TRUE, algo = "sha256"))
    if (!identical(actual_sha, m$sqlite_sha256)) {
      unlink(local_sqlite, force = TRUE)
      return(list(ok = FALSE, reason = "results.sqlite SHA-256 does not match manifest.json"))
    }
  }

  db_check <- validate_sqlite_bundle(local_sqlite)
  if (!isTRUE(db_check$ok)) {
    unlink(local_sqlite, force = TRUE)
    return(db_check)
  }

  manifest_after <- tryCatch(
    paste(readLines(manifest_path, warn = FALSE), collapse = "\n"),
    error = function(e) NULL
  )
  if (!identical(manifest_before, manifest_after)) {
    unlink(local_sqlite, force = TRUE)
    return(list(ok = FALSE, reason = "manifest.json changed while staging results.sqlite"))
  }

  list(ok = TRUE, local_sqlite = local_sqlite, manifest = m)
}

format_study_description <- function(manifest) {
  safe_source_html <- htmltools::htmlEscape(manifest$source_name, attribute = TRUE)
  sprintf(
    paste(
      "Read-only OhdsiShinyModules results viewer for %s.",
      "Displays aggregate Strategus HADES study outputs (Celecoxib vs. Diclofenac",
      "and Gastrointestinal Hemorrhage) across Cohorts, Cohort Diagnostics,",
      "Characterization (including Incidence), and Population-Level Estimation",
      "with small-cell suppression (minCellCount = %d)."
    ),
    safe_source_html,
    manifest$small_cell_count
  )
}

build_strategus_shiny_app <- function(local_sqlite, manifest) {
  # OhdsiShinyAppBuilder hardcodes dashboardHeader(titleWidth = 300); keep the
  # header title short so it never clips with an ellipsis, and show the full
  # HTML-escaped CDM source name inside studyDescription instead.
  app_title <- "OHDSI Strategus Results"
  study_description <- format_study_description(manifest)
  protocol_link <- if (is.null(manifest$protocol_link)) DEFAULT_PROTOCOL_LINK else manifest$protocol_link
  link_check <- validate_https_url_value(protocol_link)
  if (!isTRUE(link_check$ok)) {
    stop(link_check$reason, call. = FALSE)
  }

  connection_details <- DatabaseConnector::createConnectionDetails(
    dbms = "sqlite",
    server = local_sqlite
  )

  config <- OhdsiShinyAppBuilder::initializeModuleConfig() |>
    OhdsiShinyAppBuilder::addModuleConfig(OhdsiShinyAppBuilder::createDefaultAboutConfig()) |>
    OhdsiShinyAppBuilder::addModuleConfig(OhdsiShinyAppBuilder::createDefaultDatasourcesConfig()) |>
    OhdsiShinyAppBuilder::addModuleConfig(OhdsiShinyAppBuilder::createDefaultCohortGeneratorConfig()) |>
    OhdsiShinyAppBuilder::addModuleConfig(OhdsiShinyAppBuilder::createDefaultCohortDiagnosticsConfig()) |>
    OhdsiShinyAppBuilder::addModuleConfig(OhdsiShinyAppBuilder::createDefaultCharacterizationConfig()) |>
    OhdsiShinyAppBuilder::addModuleConfig(OhdsiShinyAppBuilder::createDefaultEstimationConfig())

  result_db_settings <- OhdsiShinyAppBuilder::createDefaultResultDatabaseSettings(
    schema = "main",
    databaseTable = "database_meta_data"
  )

  OhdsiShinyAppBuilder::createShinyApp(
    config = config,
    connectionDetails = connection_details,
    resultDatabaseSettings = result_db_settings,
    title = app_title,
    studyDescription = study_description,
    protocolLink = link_check$value,
    htmlHeader = paste(readLines(file.path(script_dir, "shiny-navigation.html"),
                                 warn = FALSE), collapse = "\n")
  )
}

build_status_app <- function(heading, message_lines) {
  ui <- do.call(
    shiny::fluidPage,
    c(list(shiny::titlePanel(heading)), lapply(message_lines, shiny::p))
  )
  shiny::shinyApp(ui = ui, server = function(input, output, session) {})
}

select_viewer_mode <- function(results_dir, allow_custom_app = FALSE) {
  pointer_path <- file.path(results_dir, "current.json")
  sqlite_path <- file.path(results_dir, "results.sqlite")
  manifest_path <- file.path(results_dir, "manifest.json")
  dq_path <- file.path(results_dir, "dq-result.json")
  app_path <- file.path(results_dir, "app.R")

  # 1 & 2a. Versioned Strategus bundle referenced by atomic current.json pointer.
  if (file.exists(pointer_path)) {
    resolved <- resolve_current_release_dir(results_dir)
    if (!isTRUE(resolved$ok)) {
      return(list(mode = "invalid_bundle", reason = resolved$reason))
    }
    staged <- stage_validated_strategus_bundle(resolved$release_dir)
    if (isTRUE(staged$ok)) {
      return(list(mode = "strategus", staged = staged))
    }
    return(list(mode = "invalid_bundle", reason = staged$reason))
  }

  # 1 & 2b. Legacy flat Strategus bundle (results.sqlite + manifest.json in results_dir).
  if (file.exists(sqlite_path) || file.exists(manifest_path)) {
    staged <- stage_validated_strategus_bundle(results_dir)
    if (isTRUE(staged$ok)) {
      return(list(mode = "strategus", staged = staged))
    }
    return(list(mode = "invalid_bundle", reason = staged$reason))
  }

  # 3. Approved DataQualityDashboard JSON report.
  if (file.exists(dq_path)) {
    return(list(mode = "dqd", dq_path = dq_path))
  }

  # 4. Custom operator-staged app.R only when explicitly opted in.
  if (isTRUE(allow_custom_app) && file.exists(app_path)) {
    return(list(mode = "custom_app", app_dir = results_dir, app_path = app_path))
  }

  # 5. Empty or unconfigured volume -> readiness status page.
  list(mode = "empty")
}

bundle_signature <- function(results_dir, allow_custom_app = FALSE) {
  paths <- c(
    file.path(results_dir, "current.json"),
    file.path(results_dir, "manifest.json"),
    file.path(results_dir, "results.sqlite"),
    file.path(results_dir, "dq-result.json")
  )
  if (isTRUE(allow_custom_app)) {
    paths <- c(paths, file.path(results_dir, "app.R"))
  }
  info <- file.info(paths)
  paste(
    ifelse(is.na(info$mtime), "missing", paste0(as.numeric(info$mtime), ":", info$size)),
    collapse = "|"
  )
}

watch_for_changes <- function(results_dir, allow_custom_app, initial_sig, interval_sec) {
  check <- function() {
    if (!identical(bundle_signature(results_dir, allow_custom_app), initial_sig)) {
      cat("[omop-shiny] Detected updated results bundle on volume; stopping so Kubernetes reloads it.\n")
      shiny::stopApp()
      return(invisible(NULL))
    }
    later::later(check, delay = interval_sec)
  }
  later::later(check, delay = interval_sec)
}

main <- function() {
  port <- as.integer(Sys.getenv("SHINY_PORT", "3838"))
  results_dir <- Sys.getenv("SHINY_RESULTS_DIR", "/var/lib/shiny-results")
  allow_custom_app <- is_truthy(Sys.getenv("SHINY_ALLOW_CUSTOM_APP", "false"))

  initial_sig <- bundle_signature(results_dir, allow_custom_app)
  selection <- select_viewer_mode(results_dir, allow_custom_app = allow_custom_app)

  if (identical(selection$mode, "strategus")) {
    cat(sprintf("[omop-shiny] Launching built-in OhdsiShinyModules viewer for %s on 0.0.0.0:%d\n",
                selection$staged$manifest$source_name, port))
    watch_for_changes(results_dir, allow_custom_app, initial_sig, 30)
    app <- build_strategus_shiny_app(selection$staged$local_sqlite, selection$staged$manifest)
    shiny::runApp(app, host = "0.0.0.0", port = port, launch.browser = FALSE)
  } else if (identical(selection$mode, "invalid_bundle")) {
    cat(sprintf("[omop-shiny] Strategus bundle in %s is incomplete or invalid (%s); serving unavailable status page on 0.0.0.0:%d\n",
                results_dir, selection$reason, port))
    watch_for_changes(results_dir, allow_custom_app, initial_sig, 15)
    app <- build_status_app(
      "SciGet Cloud OMOP Results Viewer (Unavailable)",
      c(
        "The published Strategus results bundle is currently unavailable or being updated.",
        "Reload this page in a moment, or ask the cluster operator to inspect the omop-shiny logs."
      )
    )
    shiny::runApp(app, host = "0.0.0.0", port = port, launch.browser = FALSE)
  } else if (identical(selection$mode, "dqd")) {
    cat(sprintf("[omop-shiny] Launching DataQualityDashboard viewer for %s on 0.0.0.0:%d\n",
                selection$dq_path, port))
    Sys.setenv(jsonPath = selection$dq_path)
    watch_for_changes(results_dir, allow_custom_app, initial_sig, 30)
    shiny::runApp(
      appDir = system.file("shinyApps", package = "DataQualityDashboard"),
      host = "0.0.0.0",
      port = port,
      launch.browser = FALSE
    )
  } else if (identical(selection$mode, "custom_app")) {
    cat(sprintf("[omop-shiny] Launching opted-in custom app %s on 0.0.0.0:%d\n",
                selection$app_path, port))
    watch_for_changes(results_dir, allow_custom_app, initial_sig, 30)
    shiny::runApp(appDir = selection$app_dir, host = "0.0.0.0", port = port, launch.browser = FALSE)
  } else {
    cat(sprintf("[omop-shiny] No staged Strategus bundle or dq-result.json in %s; serving read-only readiness page on 0.0.0.0:%d\n",
                results_dir, port))
    watch_for_changes(results_dir, allow_custom_app, initial_sig, 15)
    app <- build_status_app(
      "SciGet Cloud OMOP Results Viewer (OhdsiShinyModules)",
      c(
        "Authenticated shared results viewer is running.",
        "Enable shiny.resultsJob or stage an approved Strategus bundle (results.sqlite + manifest.json) or dq-result.json on the read-only results volume to publish study results."
      )
    )
    shiny::runApp(app, host = "0.0.0.0", port = port, launch.browser = FALSE)
  }
}

if (!is_truthy(Sys.getenv("OMOP_SHINY_LIBRARY_ONLY", "false"))) {
  main()
}
