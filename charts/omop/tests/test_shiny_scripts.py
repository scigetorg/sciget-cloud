"""OMOP Shiny viewer and Strategus builder R script tests."""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
RUN_SHINY_TEST = REPO_ROOT / "charts/omop/tests/test_run_shiny.R"


def _r_has_shiny_test_packages() -> bool:
    if not shutil.which("Rscript"):
        return False
    check = subprocess.run(
        [
            "Rscript",
            "-e",
            'pkgs <- c("jsonlite", "digest", "htmltools", "DBI", "RSQLite", "OhdsiShinyAppBuilder"); '
            "quit(status = if (all(vapply(pkgs, requireNamespace, logical(1), quietly = TRUE))) 0 else 1)",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return check.returncode == 0


@unittest.skipUnless(shutil.which("Rscript"), "Rscript not available on PATH")
class OmopShinyBundleCheckRTest(unittest.TestCase):
    def test_validate_https_url_and_source_name_values(self) -> None:
        r_check = r"""
source("charts/omop/files/shiny_bundle_check.R")
stopifnot(
  is.function(validate_https_url_value),
  is.function(validate_source_name_value),
  identical(DEFAULT_PROTOCOL_LINK, "https://ohdsi.github.io/Strategus/")
)

# Valid HTTPS URLs pass and preserve value.
for (u in c(
  "https://ohdsi.github.io/Strategus/",
  "https://study.example.org:8443/protocol?v=1#methods"
)) {
  res <- validate_https_url_value(u)
  stopifnot(isTRUE(res$ok), identical(res$value, u))
}

# Non-HTTPS, credentialed, whitespace, injection, oversized, or non-scalar URLs fail closed.
bad_urls <- list(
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
  paste0("https://example.org/", paste(rep("a", 2040), collapse = "")),
  list("https://ohdsi.github.io/Strategus/"),
  c("https://a.example.org", "https://b.example.org"),
  NA_character_
)
for (u in bad_urls) {
  if (isTRUE(validate_https_url_value(u)$ok)) {
    stop(sprintf("Expected validate_https_url_value to reject %s", paste(deparse(u), collapse = "")))
  }
}

# Valid source_name is trimmed; blank, control-char, oversized, or non-scalar values fail closed.
ok_src <- validate_source_name_value("  SciGet Synthetic CDM  ")
stopifnot(isTRUE(ok_src$ok), identical(ok_src$value, "SciGet Synthetic CDM"))

bad_sources <- list(
  "",
  "   ",
  "bad\nline",
  "\tlead",
  "trail\r",
  paste(rep("a", 201), collapse = ""),
  list("CDM"),
  c("a", "b"),
  NA_character_
)
for (s in bad_sources) {
  if (isTRUE(validate_source_name_value(s)$ok)) {
    stop(sprintf("Expected validate_source_name_value to reject %s", paste(deparse(s), collapse = "")))
  }
}
"""
        proc = subprocess.run(
            ["Rscript", "-e", r_check],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


@unittest.skipUnless(
    _r_has_shiny_test_packages(),
    "Rscript with OhdsiShinyAppBuilder/RSQLite/digest/htmltools/jsonlite required",
)
class OmopShinyRScriptsTest(unittest.TestCase):
    def test_run_shiny_and_strategus_unit_tests(self) -> None:
        proc = subprocess.run(
            ["Rscript", str(RUN_SHINY_TEST)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("ALL run_shiny.R AND shiny_strategus.R UNIT TESTS PASSED", proc.stdout)


if __name__ == "__main__":
    unittest.main()
