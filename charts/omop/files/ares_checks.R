# AresIndexer 0.2 sums birth-year cells, which omit small strata. Use only
# the total Achilles already published for this release. Never reconstruct cells.
set_person_total <- function(index_path, source_key, release_id, person_path) {
  summary <- jsonlite::read_json(person_path, simplifyVector = TRUE)$SUMMARY
  count <- summary$ATTRIBUTE_VALUE[summary$ATTRIBUTE_NAME == "Number of persons"]
  if (length(count) != 1L || !grepl("^[0-9]+$", count)) {
    stop("Missing or invalid Achilles person total")
  }
  index <- jsonlite::read_json(index_path)
  i <- which(vapply(index$sources, function(s) identical(s$cdm_source_key, source_key), logical(1)))
  if (length(i) != 1L) stop("Expected one Ares source")
  releases <- index$sources[[i]]$releases
  j <- which(vapply(releases, function(r) identical(as.character(r$release_id), release_id), logical(1)))
  if (length(j) != 1L) stop("Expected one Ares release")
  index$sources[[i]]$releases[[j]]$count_person <- as.numeric(count)
  tmp <- tempfile(".index-", tmpdir = dirname(index_path))
  on.exit(unlink(tmp))
  jsonlite::write_json(index, tmp, auto_unbox = TRUE, null = "null", digits = NA)
  if (!Sys.chmod(tmp, "0644") || !file.rename(tmp, index_path)) stop("Cannot publish Ares index")
}

sync_all_person_totals <- function(index_path, source_dirs) {
  if (!file.exists(index_path)) return(invisible(NULL))
  dir_by_key <- stats::setNames(source_dirs, basename(source_dirs))
  index <- jsonlite::read_json(index_path)
  for (src in index$sources) {
    skey <- as.character(src$cdm_source_key)
    sdir <- dir_by_key[[skey]]
    if (is.null(sdir) || !dir.exists(sdir)) next
    for (rel in src$releases) {
      rid <- as.character(rel$release_id)
      person_path <- file.path(sdir, rid, "person.json")
      if (file.exists(person_path)) {
        set_person_total(index_path, skey, rid, person_path)
      }
    }
  }
  invisible(NULL)
}

validate_dqd <- function(checks, path) {
  if (!is.data.frame(checks) || !nrow(checks) || is.null(checks$isError) ||
      anyNA(checks$isError) || any(checks$isError != 0) || !isTRUE(file.size(path) > 0)) {
    stop("DQD did not produce a complete report free of execution errors")
  }
  cat(sprintf("DQD completed %d checks, %d failed quality thresholds\n",
              nrow(checks), sum(checks$failed == 1, na.rm = TRUE)))
}

# RUN_DQD=false keeps the results this release was last published with. The Ares
# UI shows their own execution date. Results of another release are never reused.
reuse_dqd <- function(published, staged) {
  if (!file.exists(published)) return(invisible(FALSE))
  if (!file.copy(published, staged, overwrite = TRUE)) stop("Cannot reuse the published DQD results")
  cat(sprintf("RUN_DQD=false: reusing published DQD results from %s\n",
              as.character(jsonlite::read_json(staged)$endTimestamp)))
  invisible(TRUE)
}

# AresIndexer 0.2 leaves a release without DQD results out of every index, or
# crashes when it is the only release. Publishing one would replace a good
# release with one nobody can open.
require_dqd <- function(path, release) {
  if (isTRUE(file.size(path) > 0)) return(invisible(NULL))
  stop(sprintf(
    "Release %s has no DQD results and cannot be indexed; aborting before publish to preserve last good Ares reports",
    release
  ), call. = FALSE)
}
