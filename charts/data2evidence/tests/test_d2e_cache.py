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

    def __init__(self, populated=()):
        self.populated = populated
        self.statements = []

    def execute(self, statement, prepare):
        self.statements.append(statement)
        self.rows = []
        if statement.startswith("SELECT 1 FROM information_schema"):
            catalog = re.search("table_catalog='([^']+)'", statement)[1]
            self.rows = [(1,)] if catalog in self.populated else []
        elif statement.startswith("SELECT table_name"):
            self.rows = [(name,) for name in TABLES]
        elif statement.startswith("SELECT count"):
            self.rows = [(5,)]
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


if __name__ == "__main__":
    unittest.main()
