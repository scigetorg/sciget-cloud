#!/usr/bin/env Rscript
# Unit tests for charts/omop/files/run_shiny.R and charts/omop/files/shiny_strategus.R:
# dispatch order, exact-key strict scalar manifest validation, full SQLite schema +
# module initialization checks, atomic versioned bundle publication with safe pruning,
# source_name validation parity, studyDescription HTML escaping, custom app opt-in
# gating, and Strategus run isolation helpers.

Sys.setenv(OMOP_SHINY_LIBRARY_ONLY = "true")
repo_root <- getwd()
Sys.setenv(OMOP_SHINY_SCRIPT_DIR = file.path(repo_root, "charts/omop/files"))
source(file.path(repo_root, "charts/omop/files/run_shiny.R"))
source(file.path(repo_root, "charts/omop/files/shiny_strategus.R"))

assert_true <- function(cond, msg) {
  if (!isTRUE(cond)) stop(paste("ASSERTION FAILED:", msg), call. = FALSE)
}

mk_dir <- function(name) {
  d <- file.path(tempdir(), paste0("run_shiny_test_", name, "_", Sys.getpid()))
  unlink(d, recursive = TRUE, force = TRUE)
  dir.create(d, recursive = TRUE, showWarnings = FALSE)
  d
}

# Build a genuine Strategus results SQLite template once via Strategus::createResultDataModel()
# so every module table matches the exact upstream OHDSI schema, then populate 1 valid row
# per required table for module initialization checks.
TEMPLATE_SQLITE <- file.path(tempdir(), sprintf("strategus_schema_template_%d.sqlite", Sys.getpid()))
build_template_sqlite <- function(path) {
  unlink(path, force = TRUE)
  specs <- build_gibleed_strategus_spec()
  res_cd <- DatabaseConnector::createConnectionDetails(dbms = "sqlite", server = path)
  rdm_dir <- file.path(tempdir(), sprintf("rdm_empty_%d", Sys.getpid()))
  dir.create(rdm_dir, recursive = TRUE, showWarnings = FALSE)
  Strategus::createResultDataModel(
    analysisSpecifications = specs,
    resultsDataModelSettings = Strategus::createResultsDataModelSettings(
      resultsDatabaseSchema = "main",
      resultsFolder = rdm_dir
    ),
    resultsConnectionDetails = res_cd
  )
  conn <- DBI::dbConnect(RSQLite::SQLite(), path)
  on.exit(DBI::dbDisconnect(conn))
  DBI::dbExecute(conn, "
    INSERT INTO database_meta_data (
      cdm_source_name, cdm_source_abbreviation, cdm_holder, source_description,
      source_documentation_reference, cdm_etl_reference, source_release_date,
      cdm_release_date, cdm_version, cdm_version_concept_id, vocabulary_version,
      database_id, max_obs_period_end_date
    ) VALUES (
      'Synthetic Test CDM', 'SYNTH_CDM', 'SciGet', 'Synthetic fixture',
      NULL, NULL, '2026-08-25', '2026-08-25', '5.5', 756265, 'v5.0', '1', '2026-08-25'
    );
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cg_cohort_definition (cohort_definition_id, cohort_name, json, sql_command)
    VALUES (1, 'Celecoxib', '{}', 'SELECT 1;'),
           (2, 'Diclofenac', '{}', 'SELECT 1;'),
           (3, 'GI bleed', '{}', 'SELECT 1;');
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cg_cohort_count (database_id, cohort_id, cohort_entries, cohort_subjects)
    VALUES ('1', 1, 100, 100), ('1', 2, 80, 80), ('1', 3, 25, 25);
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cg_cohort_generation (cohort_definition_id, generation_status, database_id)
    VALUES (1, 'COMPLETE', '1'), (2, 'COMPLETE', '1'), (3, 'COMPLETE', '1');
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cd_database (database_id, database_name, description, is_meta_analysis)
    VALUES ('1', 'Synthetic Test CDM', 'Synthetic fixture', 0);
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cd_cohort (cohort_id, cohort_name, sql, json)
    VALUES (1, 'Celecoxib', 'SELECT 1;', '{}');
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cd_cohort_count (cohort_id, cohort_entries, cohort_subjects, database_id)
    VALUES (1, 100, 100, '1');
  ")
  DBI::dbExecute(conn, "
    INSERT INTO ci_target_def (ref_id, target_cohort_definition_id, target_name) VALUES (1, 1, 'Celecoxib');
  ")
  DBI::dbExecute(conn, "
    INSERT INTO ci_outcome_def (ref_id, outcome_id, outcome_cohort_definition_id, outcome_name, clean_window)
    VALUES (1, 1, 3, 'GI bleed', 9999);
  ")
  DBI::dbExecute(conn, "
    INSERT INTO ci_tar_def (ref_id, tar_id, tar_start_with, tar_start_offset, tar_end_with, tar_end_offset)
    VALUES (1, 1, 'start', 0, 'end', 0);
  ")
  DBI::dbExecute(conn, "
    INSERT INTO ci_subgroup_def (ref_id, subgroup_id, subgroup_name) VALUES (1, 0, 'All');
  ")
  DBI::dbExecute(conn, "
    INSERT INTO ci_incidence_summary (
      ref_id, database_id, source_name, target_cohort_definition_id, tar_id, subgroup_id,
      outcome_id, persons_at_risk_pe, persons_at_risk, person_days_pe, person_days,
      person_outcomes_pe, person_outcomes, outcomes_pe, outcomes,
      incidence_proportion_p100p, incidence_rate_p100py
    ) VALUES (1, '1', 'Synthetic Test CDM', 1, 1, 0, 1, 100, 100, 36500, 36500, 10, 10, 10, 10, 10.0, 10.0);
  ")
  DBI::dbExecute(conn, "
    INSERT INTO c_target_settings (setting_id, database_id, characterization_target_id, target_id)
    VALUES ('s1', '1', 1, 1);
  ")
  DBI::dbExecute(conn, "
    INSERT INTO c_target_counts (characterization_target_id, n_events, n_people, database_id, setting_id)
    VALUES (1, 100, 100, '1', 's1');
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cm_analysis (analysis_id, description) VALUES (1, 'Unadjusted Cox model');
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cm_target_comparator (target_comparator_id, target_id, comparator_id)
    VALUES (1001, 1, 2);
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cm_target_comparator_outcome (outcome_id, outcome_of_interest, target_comparator_id)
    VALUES (3, 1, 1001);
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cm_result (
      analysis_id, target_comparator_id, outcome_id, database_id,
      target_subjects, comparator_subjects, target_outcomes, comparator_outcomes
    ) VALUES (1, 1001, 3, '1', 100, 80, 10, 8);
  ")
  DBI::dbExecute(conn, "
    INSERT INTO cm_diagnostics_summary (
      analysis_id, target_comparator_id, outcome_id, database_id, unblind
    ) VALUES (1, 1001, 3, '1', 1);
  ")
  invisible(path)
}
build_template_sqlite(TEMPLATE_SQLITE)

copy_valid_sqlite <- function(dest, drop_table = NULL, empty_table = NULL) {
  unlink(dest, force = TRUE)
  assert_true(file.copy(TEMPLATE_SQLITE, dest, overwrite = TRUE), "copy template sqlite")
  if (!is.null(drop_table) || !is.null(empty_table)) {
    conn <- DBI::dbConnect(RSQLite::SQLite(), dest)
    on.exit(DBI::dbDisconnect(conn))
    if (!is.null(drop_table)) DBI::dbExecute(conn, sprintf('DROP TABLE "%s";', drop_table))
    if (!is.null(empty_table)) DBI::dbExecute(conn, sprintf('DELETE FROM "%s";', empty_table))
  }
  invisible(dest)
}

# 1. Empty volume -> empty mode
d_empty <- mk_dir("empty")
assert_true(identical(select_viewer_mode(d_empty, allow_custom_app = FALSE)$mode, "empty"),
            "empty volume should select empty mode")

# 2. Custom app.R is ignored by default and requires explicit opt-in
d_custom <- mk_dir("custom")
writeLines("stop('should not execute')", file.path(d_custom, "app.R"))
assert_true(identical(select_viewer_mode(d_custom, allow_custom_app = FALSE)$mode, "empty"),
            "custom app.R must be ignored when allow_custom_app=FALSE")
assert_true(identical(select_viewer_mode(d_custom, allow_custom_app = TRUE)$mode, "custom_app"),
            "custom app.R must be selected when allow_custom_app=TRUE")

# 3. DQD JSON fallback works without custom app opt-in
d_dqd <- mk_dir("dqd")
writeLines('{"CheckResults": []}', file.path(d_dqd, "dq-result.json"))
assert_true(identical(select_viewer_mode(d_dqd, allow_custom_app = FALSE)$mode, "dqd"),
            "dq-result.json should select dqd mode")

# 4. Legacy flat Strategus bundle with real Strategus schema + stale app.R -> built-in viewer
d_legacy <- mk_dir("legacy")
legacy_sqlite <- copy_valid_sqlite(file.path(d_legacy, "results.sqlite"))
writeLines("stop('legacy app.R must be ignored')", file.path(d_legacy, "app.R"))
jsonlite::write_json(list(
  study_preset = "gibleed-strategus",
  source_name = "Synthetic Training CDM",
  small_cell_count = 5L,
  sqlite_bytes = as.numeric(file.size(legacy_sqlite))
), file.path(d_legacy, "manifest.json"), auto_unbox = TRUE)
sel_legacy <- select_viewer_mode(d_legacy, allow_custom_app = TRUE)
assert_true(identical(sel_legacy$mode, "strategus"), "valid legacy flat bundle must select built-in viewer")
assert_true(identical(sel_legacy$staged$manifest$protocol_link, DEFAULT_PROTOCOL_LINK),
            "legacy manifest without protocol_link must default to HTTPS Strategus link")

# Exercise real module queries on the staged copy (confirming schema compatibility)
cd_stage <- DatabaseConnector::createConnectionDetails(dbms = "sqlite", server = sel_legacy$staged$local_sqlite)
ch_stage <- ResultModelManager::PooledConnectionHandler$new(cd_stage)
rds <- OhdsiShinyAppBuilder::createDefaultResultDatabaseSettings(schema = "main", databaseTable = "database_meta_data")
assert_true(nrow(OhdsiReportGenerator::getDatabaseDetails(ch_stage, schema = rds$schema, databaseTable = rds$databaseTable)) == 1L,
            "DataSources module query must succeed on validated bundle")
assert_true(nrow(OhdsiShinyModules:::getCohortGeneratorCohortCounts(ch_stage, rds)) == 3L,
            "Cohorts module query must succeed on validated bundle")
assert_true(nrow(ch_stage$queryDb("SELECT * FROM main.cd_cohort")) == 1L,
            "CohortDiagnostics module query must succeed on validated bundle")
assert_true(nrow(OhdsiReportGenerator::getCMEstimation(ch_stage, schema = rds$schema, cmTablePrefix = rds$cmTablePrefix, cgTablePrefix = rds$cgTablePrefix, databaseTable = rds$databaseTable)) == 1L,
            "Estimation module query must succeed on validated bundle")
assert_true(nrow(OhdsiReportGenerator::getIncidenceRates(ch_stage, schema = rds$schema, ciTablePrefix = rds$incidenceTablePrefix, cgTablePrefix = rds$cgTablePrefix, databaseTable = rds$databaseTable)) == 1L,
            "Incidence module query must succeed on validated bundle")
ch_stage$closeConnection()
unlink(sel_legacy$staged$local_sqlite, force = TRUE)

# 5. Corrupt non-SQLite database file -> invalid_bundle
d_corrupt <- mk_dir("corrupt")
corrupt_f <- file.path(d_corrupt, "results.sqlite")
writeLines("not a sqlite database at all", corrupt_f)
jsonlite::write_json(list(
  study_preset = "gibleed-strategus",
  source_name = "Corrupt CDM",
  small_cell_count = 5L,
  sqlite_bytes = as.numeric(file.size(corrupt_f)),
  sqlite_sha256 = tolower(digest::digest(corrupt_f, file = TRUE, algo = "sha256"))
), file.path(d_corrupt, "manifest.json"), auto_unbox = TRUE)
assert_true(identical(select_viewer_mode(d_corrupt, allow_custom_app = TRUE)$mode, "invalid_bundle"),
            "corrupt SQLite file must return invalid_bundle")

# 6. Wrong-column stub SQLite (right table names, missing columns) -> invalid_bundle
d_stub <- mk_dir("stub_schema")
stub_f <- file.path(d_stub, "results.sqlite")
sconn <- DBI::dbConnect(RSQLite::SQLite(), stub_f)
for (tbl in names(REQUIRED_STRATEGUS_SCHEMA)) {
  DBI::dbExecute(sconn, sprintf('CREATE TABLE "%s" (id INTEGER);', tbl))
  DBI::dbExecute(sconn, sprintf('INSERT INTO "%s" VALUES (1);', tbl))
}
DBI::dbDisconnect(sconn)
jsonlite::write_json(list(
  study_preset = "gibleed-strategus",
  source_name = "Stub Schema CDM",
  small_cell_count = 5L,
  sqlite_bytes = as.numeric(file.size(stub_f))
), file.path(d_stub, "manifest.json"), auto_unbox = TRUE)
assert_true(identical(select_viewer_mode(d_stub, allow_custom_app = FALSE)$mode, "invalid_bundle"),
            "SQLite with wrong columns must return invalid_bundle")

# 7. Missing required table or empty required table -> invalid_bundle
d_missing_tbl <- mk_dir("missing_tbl")
miss_f <- copy_valid_sqlite(file.path(d_missing_tbl, "results.sqlite"), drop_table = "cm_result")
jsonlite::write_json(list(
  study_preset = "gibleed-strategus",
  source_name = "Partial CDM",
  small_cell_count = 5L,
  sqlite_bytes = as.numeric(file.size(miss_f))
), file.path(d_missing_tbl, "manifest.json"), auto_unbox = TRUE)
assert_true(identical(select_viewer_mode(d_missing_tbl, allow_custom_app = FALSE)$mode, "invalid_bundle"),
            "SQLite missing required table must return invalid_bundle")

d_empty_tbl <- mk_dir("empty_tbl")
empty_f <- copy_valid_sqlite(file.path(d_empty_tbl, "results.sqlite"), empty_table = "cm_diagnostics_summary")
jsonlite::write_json(list(
  study_preset = "gibleed-strategus",
  source_name = "Empty Table CDM",
  small_cell_count = 5L,
  sqlite_bytes = as.numeric(file.size(empty_f))
), file.path(d_empty_tbl, "manifest.json"), auto_unbox = TRUE)
assert_true(!isTRUE(validate_strategus_sqlite(empty_f)$ok),
            "shared validator (used by publisher) must reject empty cm_diagnostics_summary")
assert_true(identical(select_viewer_mode(d_empty_tbl, allow_custom_app = FALSE)$mode, "invalid_bundle"),
            "viewer must reject empty cm_diagnostics_summary")

# 7b. Targeted missing-table and missing-column regressions for module queries
drop_col_sqlite <- function(dest, table_name, drop_col) {
  copy_valid_sqlite(dest)
  conn <- DBI::dbConnect(RSQLite::SQLite(), dest)
  on.exit(DBI::dbDisconnect(conn))
  cols <- setdiff(DBI::dbListFields(conn, table_name), drop_col)
  col_list <- paste(sprintf('"%s"', cols), collapse = ", ")
  DBI::dbExecute(conn, sprintf('CREATE TABLE "%s__new" AS SELECT %s FROM "%s";', table_name, col_list, table_name))
  DBI::dbExecute(conn, sprintf('DROP TABLE "%s";', table_name))
  DBI::dbExecute(conn, sprintf('ALTER TABLE "%s__new" RENAME TO "%s";', table_name, table_name))
  invisible(dest)
}

for (case in list(
  list(name = "missing_ci_tar_def", fn = function(p) copy_valid_sqlite(p, drop_table = "ci_tar_def")),
  list(name = "missing_person_days", fn = function(p) drop_col_sqlite(p, "ci_incidence_summary", "person_days")),
  list(name = "missing_target_subjects", fn = function(p) drop_col_sqlite(p, "cm_result", "target_subjects"))
)) {
  dc <- mk_dir(case$name)
  sf <- case$fn(file.path(dc, "results.sqlite"))
  jsonlite::write_json(list(
    study_preset = "gibleed-strategus",
    source_name = "Broken Schema CDM",
    small_cell_count = 5L,
    sqlite_bytes = as.numeric(file.size(sf))
  ), file.path(dc, "manifest.json"), auto_unbox = TRUE)
  assert_true(!isTRUE(validate_strategus_sqlite(sf)$ok),
              sprintf("shared validator must reject %s", case$name))
  assert_true(identical(select_viewer_mode(dc, allow_custom_app = FALSE)$mode, "invalid_bundle"),
              sprintf("viewer must reject %s", case$name))
}

# 8. Versioned atomic publication + pruning preserves unrelated directories under releases/
d_ver <- mk_dir("versioned")
unrelated_dir <- file.path(d_ver, "releases", "operator-archive")
dir.create(unrelated_dir, recursive = TRUE, showWarnings = FALSE)
writeLines("keep me", file.path(unrelated_dir, "README.txt"))
for (idx in 1:3) {
  rel_id <- sprintf("20261229T21000%dZ-abcd123%d", idx, idx)
  st <- file.path(d_ver, "releases", paste0(".staging-", idx))
  dir.create(st, recursive = TRUE, showWarnings = FALSE)
  sf <- copy_valid_sqlite(file.path(st, "results.sqlite"))
  jsonlite::write_json(list(
    study_preset = "gibleed-strategus",
    source_name = sprintf("Release %d CDM", idx),
    small_cell_count = 5L,
    sqlite_bytes = as.numeric(file.size(sf)),
    sqlite_sha256 = tolower(digest::digest(sf, file = TRUE, algo = "sha256"))
  ), file.path(st, "manifest.json"), auto_unbox = TRUE)
  publish_versioned_bundle(st, d_ver, rel_id, keep_releases = 2L)
}
assert_true(dir.exists(unrelated_dir) && file.exists(file.path(unrelated_dir, "README.txt")),
            "publish_versioned_bundle must NEVER delete unrelated directories under releases/")
managed_remaining <- list.dirs(file.path(d_ver, "releases"), full.names = FALSE, recursive = FALSE)
managed_remaining <- managed_remaining[grepl(RELEASE_ID_PATTERN, managed_remaining)]
assert_true(length(managed_remaining) == 2L,
            sprintf("expected 2 retained managed releases, got %d", length(managed_remaining)))
sel_ver <- select_viewer_mode(d_ver, allow_custom_app = FALSE)
assert_true(identical(sel_ver$mode, "strategus"), "versioned bundle via current.json must succeed")
assert_true(identical(sel_ver$staged$manifest$source_name, "Release 3 CDM"), "current.json must select latest release")
unlink(sel_ver$staged$local_sqlite, force = TRUE)

# Path traversal and partial-match keys in current.json -> invalid_bundle
jsonlite::write_json(list(release = "../escape"), file.path(d_ver, "current.json"), auto_unbox = TRUE)
assert_true(identical(select_viewer_mode(d_ver, allow_custom_app = TRUE)$mode, "invalid_bundle"),
            "path traversal in current.json must return invalid_bundle")
writeLines('{"release_prev": "20261229T210003Z-abcd1233"}', file.path(d_ver, "current.json"))
assert_true(identical(select_viewer_mode(d_ver, allow_custom_app = TRUE)$mode, "invalid_bundle"),
            "partial-match key release_prev in current.json must be rejected")

# 9. Strict exact-key scalar manifest validation (no R $ partial matching, no arrays, int32 cap, control chars)
d_bad <- mk_dir("bad_manifests")
raw_bad_json <- c(
  '["not", "an", "object"]',
  '{"study_preset_v1": "gibleed-strategus", "source_name": "X", "small_cell_count": 5}',
  '{"study_preset": "gibleed-strategus", "source_name_old": "X", "small_cell_count": 5}',
  '{"study_preset": "gibleed-strategus", "source_name": "X", "small_cell_count_default": 5}',
  '{"study_preset": ["gibleed-strategus"], "source_name": "X", "small_cell_count": 5}',
  '{"study_preset": "gibleed-strategus", "source_name": ["X"], "small_cell_count": 5}',
  '{"study_preset": "gibleed-strategus", "source_name": "X", "small_cell_count": [5]}',
  '{"study_preset": "gibleed-strategus", "source_name": "X", "small_cell_count": 2147483648}',
  '{"study_preset": "gibleed-strategus", "source_name": "\\nLeadingNewline", "small_cell_count": 5}',
  '{"study_preset": "gibleed-strategus", "source_name": "TrailingTab\\t", "small_cell_count": 5}',
  '{"study_preset": "gibleed-strategus", "source_name": "X", "small_cell_count": 0}',
  '{"study_preset": "gibleed-strategus", "source_name": "X", "small_cell_count": 2.5}',
  '{"study_preset": "unknown", "source_name": "X", "small_cell_count": 5}',
  '{"study_preset": "gibleed-strategus", "source_name": "X", "small_cell_count": 5, "sqlite_sha256": "not-hex"}',
  '{"study_preset": "gibleed-strategus", "source_name": "X", "small_cell_count": 5, "protocol_link": "http://ohdsi.org"}',
  '{"study_preset": "gibleed-strategus", "source_name": "X", "small_cell_count": 5, "protocol_link": "javascript:alert(1)"}',
  '{"study_preset": "gibleed-strategus", "source_name": "X", "small_cell_count": 5, "protocol_link": ["https://ohdsi.github.io/Strategus/"]}'
)
for (i in seq_along(raw_bad_json)) {
  mf <- file.path(d_bad, sprintf("bad_%d.json", i))
  writeLines(raw_bad_json[i], mf)
  res <- parse_and_validate_manifest(mf)
  assert_true(!isTRUE(res$ok), sprintf("bad manifest #%d (%s) must be rejected", i, raw_bad_json[i]))
}

# 10. Publisher validate_source_name() and validate_https_url() match viewer rules
assert_true(identical(validate_source_name("  SciGet Synthetic CDM  "), "SciGet Synthetic CDM"),
            "valid source_name should be trimmed and returned")
for (bad_src in list("", "   ", "bad\nline", "\tlead", paste(rep("a", 201), collapse = ""))) {
  rejected <- tryCatch({ validate_source_name(bad_src); FALSE }, error = function(e) TRUE)
  assert_true(rejected, sprintf("publisher must reject invalid source_name %s", deparse1(bad_src)))
}
assert_true(identical(
  validate_https_url("https://study.example.org:8443/protocol?v=1#methods", "PROTOCOL_LINK"),
  "https://study.example.org:8443/protocol?v=1#methods"
), "valid HTTPS protocolLink should pass")
for (bad_url in list(
  "http://ohdsi.org",
  "javascript:alert(1)",
  "data:text/html,hi",
  "//evil.example.org/protocol",
  "",
  "https://",
  "https://user:pass@example.org/protocol",
  "https://example.org/has space",
  'https://example.org/"onclick="x',
  "https://example.org/a\nb",
  paste0("https://example.org/", paste(rep("a", 2040), collapse = ""))
)) {
  rejected <- tryCatch({ validate_https_url(bad_url, "PROTOCOL_LINK"); FALSE }, error = function(e) TRUE)
  assert_true(rejected, sprintf("publisher must reject invalid protocolLink %s", deparse1(bad_url)))
}

# 11. Application-level HTML escaping, short title, and HTTPS protocolLink in build_strategus_shiny_app()
xss_manifest <- list(
  study_preset = "gibleed-strategus",
  source_name = '<img src=x onerror="alert(1)">',
  small_cell_count = 5L,
  protocol_link = "https://study.example.org/protocol?v=1#methods"
)
desc <- format_study_description(xss_manifest)
assert_true(grepl("&lt;img src=x onerror=&quot;alert\\(1\\)&quot;&gt;", desc),
            "format_study_description must HTML-escape source_name")
assert_true(!grepl("<img", desc, fixed = TRUE),
            "format_study_description must never contain raw <img tag")

d_xss <- mk_dir("xss_app")
xss_sqlite <- copy_valid_sqlite(file.path(d_xss, "results.sqlite"))
app_obj <- build_strategus_shiny_app(xss_sqlite, xss_manifest)
assert_true(inherits(app_obj, "shiny.appobj"), "build_strategus_shiny_app must return a shiny.appobj")
ui_html <- as.character(htmltools::renderTags(app_obj$httpHandler(list(
  REQUEST_METHOD = "GET", PATH_INFO = "/", QUERY_STRING = "",
  HTTP_HOST = "localhost", SERVER_NAME = "localhost", SERVER_PORT = "3838",
  rook.url_scheme = "http"
))$content)$html)
assert_true(grepl("OHDSI Strategus Results", ui_html, fixed = TRUE),
            "rendered Shiny UI must contain short OHDSI Strategus Results title")
assert_true(grepl("body:not(.sidebar-open) .main-sidebar", ui_html, fixed = TRUE) &&
              grepl("sidebar.inert = !open", ui_html, fixed = TRUE),
            "the Strategus viewer must keep closed sidebar links out of the Tab order")
assert_true(!grepl("OHDSI Strategus Results —", ui_html, fixed = TRUE),
            "rendered Shiny UI must not append long source_name to dashboardHeader title")
assert_true(grepl("https://study.example.org/protocol?v=1#methods", ui_html, fixed = TRUE),
            "rendered Shiny UI must include validated HTTPS protocolLink")
assert_true(!grepl("http://ohdsi.org", ui_html, fixed = TRUE),
            "rendered Shiny UI must never fall back to cleartext http://ohdsi.org")
assert_true(!grepl("<img src=x", ui_html, fixed = TRUE),
            "rendered Shiny UI must never contain unescaped HTML from source_name")
env_items <- ls(envir = environment(app_obj$serverFuncSource), all.names = TRUE)
for (nm in env_items) {
  val <- get(nm, envir = environment(app_obj$serverFuncSource))
  if (inherits(val, "ConnectionHandler") || inherits(val, "PooledConnectionHandler")) {
    try(val$closeConnection(), silent = TRUE)
  }
}

# 12. Strategus run-specific cohort table name helper & global Shiny options
t1 <- generate_run_cohort_table()
t2 <- generate_run_cohort_table()
assert_true(grepl("^strategus_shiny_[a-f0-9]{8}$", t1), "run cohort table must be valid lowercase PG ident")
assert_true(!identical(t1, t2), "consecutive run cohort table prefixes should differ")
assert_true(isTRUE(getOption("shiny.sanitize.errors")), "shiny.sanitize.errors must be TRUE")
assert_true(identical(getOption("errorReportFileLocation"), tempdir()), "errorReportFileLocation must be tempdir()")

unlink(TEMPLATE_SQLITE, force = TRUE)
cat("ALL run_shiny.R AND shiny_strategus.R UNIT TESTS PASSED\n")
