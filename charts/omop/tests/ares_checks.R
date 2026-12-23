source("charts/omop/files/ares_checks.R")
index <- tempfile()
person <- tempfile()
writeLines('{"sources":[{"cdm_source_key":"demo","releases":[{"release_id":"old","count_person":7},{"release_id":"new","count_person":2664}]}]}', index)
writeLines('{"SUMMARY":[{"ATTRIBUTE_NAME":"Number of persons","ATTRIBUTE_VALUE":"2694"}]}', person)
set_person_total(index, "demo", "new", person)
releases <- jsonlite::read_json(index)$sources[[1]]$releases
stopifnot(releases[[1]]$count_person == 7, releases[[2]]$count_person == 2694)
fails <- function(expr) inherits(try(expr, silent = TRUE), "try-error")
stopifnot(fails(set_person_total(index, "wrong", "new", person)),
          fails(set_person_total(index, "demo", "missing", person)))
writeLines('{"SUMMARY":[]}', person)
stopifnot(fails(set_person_total(index, "demo", "new", person)))
validate_dqd(data.frame(isError = 0, failed = 1), index)
stopifnot(fails(validate_dqd(data.frame(isError = 1), index)),
          fails(validate_dqd(data.frame(), index)),
          fails(validate_dqd(data.frame(isError = 0), tempfile())))

# sync_all_person_totals updates both older and current releases and ignores releases absent from index.json
root <- tempfile("ares_sync_")
dir.create(file.path(root, "demo", "20260101"), recursive = TRUE)
dir.create(file.path(root, "demo", "20260201"), recursive = TRUE)
dir.create(file.path(root, "demo", "20260301"), recursive = TRUE)
idx2 <- file.path(root, "index.json")
writeLines('{"sources":[{"cdm_source_key":"demo","releases":[{"release_id":"20260101","count_person":2664},{"release_id":"20260201","count_person":2690}]}]}', idx2)
writeLines('{"SUMMARY":[{"ATTRIBUTE_NAME":"Number of persons","ATTRIBUTE_VALUE":"2694"}]}', file.path(root, "demo", "20260101", "person.json"))
writeLines('{"SUMMARY":[{"ATTRIBUTE_NAME":"Number of persons","ATTRIBUTE_VALUE":"2700"}]}', file.path(root, "demo", "20260201", "person.json"))
writeLines('{"SUMMARY":[{"ATTRIBUTE_NAME":"Number of persons","ATTRIBUTE_VALUE":"2710"}]}', file.path(root, "demo", "20260301", "person.json"))
sync_all_person_totals(idx2, c(file.path(root, "demo")))
rels2 <- jsonlite::read_json(idx2)$sources[[1]]$releases
stopifnot(rels2[[1]]$count_person == 2694, rels2[[2]]$count_person == 2700)
unlink(root, recursive = TRUE, force = TRUE)

# A release is only publishable with DQD results: its own, or (RUN_DQD=false) the
# ones it was last published with.
dqd_dir <- tempfile("ares_dqd_")
dir.create(dqd_dir)
published <- file.path(dqd_dir, "published.json")
staged <- file.path(dqd_dir, "staged.json")
stopifnot(!reuse_dqd(published, staged), !file.exists(staged), fails(require_dqd(staged, "20260101")))
invisible(file.create(staged))
stopifnot(fails(require_dqd(staged, "20260101")))
writeLines('{"endTimestamp":["2026-08-25 01:02:03"],"CheckResults":[]}', published)
stopifnot(reuse_dqd(published, staged), identical(readLines(staged), readLines(published)))
require_dqd(staged, "20260101")
unlink(dqd_dir, recursive = TRUE)
