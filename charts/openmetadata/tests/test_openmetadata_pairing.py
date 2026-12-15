"""Unit tests for scripts/check_openmetadata_pairing.py."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_openmetadata_pairing as checker  # noqa: E402

SAMPLE_COMPOSE = """
services:
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:9.3.0
  openmetadata-server:
    image: docker.getcollate.io/openmetadata/server:2.1.1
"""


class OpenMetadataPairingTest(unittest.TestCase):
    def test_extracts_upstream_elasticsearch_tag(self):
        self.assertEqual(
            checker.extract_upstream_elasticsearch_tag(SAMPLE_COMPOSE), "9.3.0"
        )

    def test_real_chart_values_match_expected_format(self):
        values_path = REPO_ROOT / "charts" / "openmetadata" / "values.yaml"
        (om_tag, om_digest), (es_tag, es_digest) = checker.load_chart_pins(values_path)
        self.assertEqual(om_tag, "2.1.1")
        self.assertEqual(es_tag, "9.3.0")
        self.assertTrue(om_digest.startswith("sha256:"))
        self.assertTrue(es_digest.startswith("sha256:"))

    def test_detects_elasticsearch_tag_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "values.yaml"
            p.write_text(
                "images:\n"
                "  openmetadata: openmetadata/server:2.1.1@sha256:" + "a" * 64 + "\n"
                "  elasticsearch: docker.elastic.co/elasticsearch/elasticsearch:8.18.0@sha256:" + "b" * 64 + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                checker.verify_pairing(p, compose_text=SAMPLE_COMPOSE, digest_resolver=None)

    def test_detects_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "values.yaml"
            p.write_text(
                "images:\n"
                "  openmetadata: openmetadata/server:2.1.1@sha256:" + "a" * 64 + "\n"
                "  elasticsearch: docker.elastic.co/elasticsearch/elasticsearch:9.3.0@sha256:" + "b" * 64 + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                checker.verify_pairing(
                    p,
                    compose_text=SAMPLE_COMPOSE,
                    digest_resolver=lambda reg, repo, tag: "sha256:" + "c" * 64,
                )


if __name__ == "__main__":
    unittest.main()
