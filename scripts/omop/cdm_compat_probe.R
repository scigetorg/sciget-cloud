#!/usr/bin/env Rscript
# Probe OMOP CDM version compatibility in the pinned ohdsihades container image.
# Run inside ghcr.io/neurodesk/ohdsihades:<tag>@sha256:... before bumping the
# image or changing CDM version defaults. Outputs machine-readable JSON.

safe_pkg_ver <- function(pkg) {
  tryCatch(as.character(utils::packageVersion(pkg)), error = function(e) NA_character_)
}

cdm_versions <- tryCatch(
  as.character(CommonDataModel::listSupportedVersions()),
  error = function(e) character(0)
)

# Inspect Achilles and DataQualityDashboard supported CDM version lists from
# installed package metadata/resources without touching a live database.
achilles_supports <- function(ver) {
  tryCatch({
    fn_text <- paste(deparse(Achilles::achilles), collapse = "\n")
    grepl(paste0('"', ver, '"'), fn_text, fixed = TRUE) ||
      grepl(paste0("'", ver, "'"), fn_text, fixed = TRUE)
  }, error = function(e) FALSE)
}

dqd_versions <- tryCatch({
  csv_dir <- system.file("csv", package = "DataQualityDashboard")
  files <- list.files(csv_dir, pattern = "^OMOP_CDMv[0-9]+\\.[0-9]+.*\\.csv$")
  unique(sub("^OMOP_CDMv([0-9]+\\.[0-9]+).*", "\\1", files))
}, error = function(e) character(0))

report <- list(
  r_version = paste(R.version$major, R.version$minor, sep = "."),
  packages = list(
    CommonDataModel = safe_pkg_ver("CommonDataModel"),
    DatabaseConnector = safe_pkg_ver("DatabaseConnector"),
    SqlRender = safe_pkg_ver("SqlRender"),
    Achilles = safe_pkg_ver("Achilles"),
    DataQualityDashboard = safe_pkg_ver("DataQualityDashboard"),
    AresIndexer = safe_pkg_ver("AresIndexer"),
    Eunomia = safe_pkg_ver("Eunomia"),
    Strategus = safe_pkg_ver("Strategus"),
    OhdsiShinyModules = safe_pkg_ver("OhdsiShinyModules")
  ),
  common_data_model_supported = cdm_versions,
  achilles_supports_5_4 = achilles_supports("5.4"),
  achilles_supports_5_5 = achilles_supports("5.5"),
  dqd_csv_versions = sort(dqd_versions),
  prebaked_eunomia_5_5 = file.exists("/opt/ohdsi/eunomia/GiBleed_5.5.sqlite")
)

cat(jsonlite::toJSON(report, auto_unbox = TRUE, pretty = TRUE), "\n")
