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
