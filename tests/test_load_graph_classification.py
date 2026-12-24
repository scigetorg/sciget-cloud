"""Unit tests for scripts/omop/load_graph_classification.py."""

from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "omop"))

from load_graph_classification import MARKER, align_names, preflight  # noqa: E402


class PreflightTests(unittest.TestCase):
    def check(self, target, tables):
        connection = Mock()
        info = Mock()
        info.one.return_value = target
        connection.execute.side_effect = [info, tables]
        preflight(connection, Mock())

    target = ("omop_cdm", "omop_etl", "synthetic-and-open-only", 445, 480)
    managed = ("r", "omop_etl", MARKER)

    def test_accepts_empty_target_and_managed_pair(self):
        self.check(self.target, [])
        self.check(self.target, [self.managed, self.managed])

    def test_rejects_other_databases_roles_and_datasets(self):
        for i, other in enumerate(("postgres", "postgres", "other", 444, 479)):
            target = list(self.target)
            target[i] = other
            with self.assertRaises(RuntimeError):
                self.check(target, [])

    def test_refuses_existing_unmanaged_tables(self):
        for tables in ([self.managed], [self.managed, ("r", "omop_etl", None)],
                       [self.managed, ("r", "other", MARKER)], [self.managed, ("v", "omop_etl", MARKER)]):
            with self.assertRaises(RuntimeError):
                self.check(self.target, tables)


class AlignNamesTests(unittest.TestCase):
    def align(self, cdm_name, stock_name):
        aligned, changed = align_names({"r": (cdm_name, "rev")}, {"r": stock_name})
        self.assertEqual(aligned["r"][1], "rev")
        return aligned["r"][0], changed

    def test_older_vocabulary_suffix_is_accepted_and_reported(self):
        self.assertEqual(self.align("Has method (SNOMED)", "Has method"), ("Has method", ["r"]))

    def test_identical_name_is_not_reported(self):
        self.assertEqual(self.align("Causes (SNOMED)", "Causes (SNOMED)"), ("Causes (SNOMED)", []))

    def test_real_differences_reach_the_library_check(self):
        for cdm, stock in (
            ("Causes nothing", "Causes"),
            ("Has dose (SNOMED)", "Has method"),
            ("Has method (LOINC)", "Has method (SNOMED)"),
            ("Has method", "Has method (SNOMED)"),
        ):
            with self.subTest(cdm=cdm, stock=stock):
                self.assertEqual(self.align(cdm, stock), (cdm, []))

    def test_relationship_missing_from_the_stock_files_is_kept(self):
        self.assertEqual(align_names({"new": ("New (X)", "old")}, {}), ({"new": ("New (X)", "old")}, []))


if __name__ == "__main__":
    unittest.main()
