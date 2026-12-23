# Create a private, writable copy of the synthetic GiBleed CDM for DARWIN EU
# exercises, then check it with the packages that need a write schema.
#
#   module load ohdsihades/1.23.0
#   Rscript private_cdm.R                     # creates private-gibleed.duckdb
#
# The shared PostgreSQL CDM is read-only by design and is not contacted.
args <- commandArgs(trailingOnly = TRUE)
db <- if (length(args)) args[[1]] else "private-gibleed.duckdb"

if (!file.exists(db)) {
  bundled <- CDMConnector::eunomiaDir(datasetName = "GiBleed", cdmVersion = "5.3")
  if (!file.copy(bundled, db)) stop("Cannot write ", db)
}
Sys.chmod(db, "0600")

suppressPackageStartupMessages(library(dplyr))
con <- DBI::dbConnect(duckdb::duckdb(), dbdir = db)
cdm <- CDMConnector::cdmFromCon(
  con, cdmSchema = "main", writeSchema = "main", cdmName = "private_gibleed"
)

aspirin <- cdm$drug_exposure |> filter(drug_concept_id == 19059056)
users <- cdm$person |>
  semi_join(aspirin, by = "person_id") |>
  mutate(cohort_start_date = as.Date("2019-01-01")) |>
  select(person_id, cohort_start_date) |>
  PatientProfiles::addAge(indexDate = "cohort_start_date") |>
  PatientProfiles::addSex() |>
  collect()

cat("Database:", normalizePath(db), "\n")
cat("People:", cdm$person |> tally() |> pull(n), "\n")
cat("Aspirin 81 mg users:", nrow(users), "\n")
cat("Aspirin 81 mg exposures:", aspirin |> tally() |> pull(n), "\n")
print(count(users, sex))
stopifnot(nrow(users) > 0, !anyNA(users$age), !anyNA(users$sex))
DBI::dbDisconnect(con, shutdown = TRUE)
