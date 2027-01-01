"""Tests for the cache names used by scripts/omop/d2e_cache.py."""

import importlib.util
import pathlib
import re
import unittest


SCRIPT = pathlib.Path(__file__).resolve().parents[3] / "scripts/omop/d2e_cache.py"
SPEC = importlib.util.spec_from_file_location("d2e_cache", SCRIPT)
d2e_cache = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d2e_cache)

TABLES = ("person", "drug_exposure", "concept", "concept_synonym")
CASES = {
    "3f2504e0-4f89-11d3-9a0c-0305e82c3301": "_3f2504e0_4f89_11d3_9a0c_0305e82c3301",
    "ab2504e0-4f89-11d3-9a0c-0305e82c9999": "ab2504e0_4f89_11d3_9a0c_0305e82c9999",
}


class Trex:
    """Answer the script's queries and record the statements it sends."""

    def __init__(self, populated=(), tables=TABLES, person_count=5):
        self.populated = populated
        self.tables = tables
        self.person_count = person_count
        self.statements = []

    def execute(self, statement, prepare):
        self.statements.append(statement)
        self.rows = []
        if statement.startswith("SELECT 1 FROM information_schema"):
            catalog = re.search("table_catalog='([^']+)'", statement)[1]
            self.rows = [(1,)] if catalog in self.populated else []
        elif statement.startswith("SELECT table_name"):
            self.rows = [(name,) for name in self.tables]
        elif statement.startswith("SELECT count"):
            self.rows = [(self.person_count,)]
        return self

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


class CacheNameTest(unittest.TestCase):
    def test_build_writes_only_to_the_portal_catalog(self):
        for dataset_id, cache in CASES.items():
            with self.subTest(dataset_id):
                trex = Trex()
                self.assertEqual(d2e_cache.build_cache(trex, dataset_id), 5)
                created = [s for s in trex.statements if s.startswith("CREATE")]
                self.assertEqual(len(created), 1 + len(TABLES))
                for statement in created:
                    self.assertIn(f' "{cache}".d2e_training', statement)

    def test_build_refuses_a_populated_catalog(self):
        for dataset_id, cache in CASES.items():
            with self.subTest(dataset_id):
                trex = Trex(populated={cache})
                with self.assertRaisesRegex(ValueError, "already populated"):
                    d2e_cache.build_cache(trex, dataset_id)
                self.assertEqual(len(trex.statements), 1)

    def test_index_uses_the_portal_catalog(self):
        for dataset_id, cache in CASES.items():
            with self.subTest(dataset_id):
                trex = Trex()
                d2e_cache.index_cache(trex, dataset_id)
                self.assertEqual(trex.statements[0], f'USE "{cache}"')
                indexed = re.findall(r"create_fts_index\('([^']+)'", "\n".join(trex.statements))
                self.assertEqual(indexed, [f"{cache}.d2e_training.concept",
                                           f"{cache}.d2e_training.concept_synonym"])

    def test_rejects_anything_but_a_uuid(self):
        with self.assertRaises(ValueError):
            d2e_cache.build_cache(Trex(), 'x".main; --')

    def test_build_refuses_missing_required_source_tables(self):
        dataset_id = next(iter(CASES))
        trex = Trex(tables=("person", "concept"))
        with self.assertRaisesRegex(ValueError, "synthetic"):
            d2e_cache.build_cache(trex, dataset_id)
        self.assertNotIn("BEGIN", trex.statements)
        self.assertFalse(any(s.startswith("CREATE") for s in trex.statements))

    def test_build_refuses_unsafe_table_names(self):
        dataset_id = next(iter(CASES))
        for bad_name in ('bad"name', "UpperCase", "person;DROP"):
            with self.subTest(bad_name=bad_name):
                trex = Trex(tables=(*TABLES, bad_name))
                with self.assertRaisesRegex(ValueError, "Unexpected table name"):
                    d2e_cache.build_cache(trex, dataset_id)
                self.assertNotIn("BEGIN", trex.statements)
                self.assertFalse(any(s.startswith("CREATE") for s in trex.statements))

    def test_build_rolls_back_on_empty_person_table(self):
        dataset_id = next(iter(CASES))
        trex = Trex(person_count=0)
        with self.assertRaisesRegex(ValueError, "Empty training dataset"):
            d2e_cache.build_cache(trex, dataset_id)
        self.assertIn("BEGIN", trex.statements)
        self.assertIn("ROLLBACK", trex.statements)
        self.assertEqual(trex.statements[-1], "ROLLBACK")
        self.assertNotIn("COMMIT", trex.statements)


if __name__ == "__main__":
    unittest.main()
