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
