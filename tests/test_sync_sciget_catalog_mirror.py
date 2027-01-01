"""Unit tests for scripts/omop/sync_sciget_catalog_mirror.py."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "omop"))

import sync_sciget_catalog_mirror as mirror  # noqa: E402


class SyncScigetCatalogMirrorTests(unittest.TestCase):
    def _make_source_tree(self, root: Path) -> None:
        domains = {
            "schemaVersion": 1,
            "domains": {
                "omop": {
                    "title": "omopdesktop",
                    "appJsonUrl": "https://apps-catalog.scigetorg.workers.dev/omop/apps.json",
                    "eessiCatalogUrl": "https://apps-catalog.scigetorg.workers.dev/omop/eessi.json",
                },
                "datascience": {
                    "title": "datadesktop",
                    "appJsonUrl": "https://apps-catalog.scigetorg.workers.dev/datascience/apps.json",
                },
                "ignored": {
                    "title": "neurodesktop",
                    "appJsonUrl": "https://apps-catalog.scigetorg.workers.dev/ignored/apps.json",
                },
            },
        }
        (root / "domains.json").write_text(json.dumps(domains), encoding="utf-8")
        (root / "omop").mkdir()
        (root / "omop" / "apps.json").write_text('{"usagi":{"apps":{"usagi 1.4.3":{"version":"20260101"}}}}', encoding="utf-8")
        (root / "omop" / "eessi.json").write_text('{"schemaVersion":1,"modules":[]}', encoding="utf-8")
        (root / "datascience").mkdir()
        (root / "datascience" / "apps.json").write_text('{"rstudio":{"apps":{"rstudio 4.4":{"version":"20260101"}}}}', encoding="utf-8")

    def test_build_local_dir_and_configmap_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = base / "src"
            src.mkdir()
            self._make_source_tree(src)
            out_dir = base / "out"
            out_cm = base / "cm.yaml"

            rc = mirror.main([
                "--source-dir", str(src),
                "--domains", "omop,datascience",
                "--output-dir", str(out_dir),
                "--output-configmap", str(out_cm),
                "--configmap-name", "omop-sciget-catalog",
                "--namespace", "jupyter",
            ])
            self.assertEqual(rc, 0)

            rewritten = json.loads((out_dir / "domains.json").read_text(encoding="utf-8"))
            self.assertEqual(sorted(rewritten["domains"].keys()), ["datascience", "omop"])
            self.assertEqual(rewritten["domains"]["omop"]["appJsonUrl"], "omop-apps.json")
            self.assertEqual(rewritten["domains"]["omop"]["eessiCatalogUrl"], "omop-eessi.json")
            self.assertEqual(rewritten["domains"]["datascience"]["appJsonUrl"], "datascience-apps.json")
            self.assertTrue((out_dir / "omop-apps.json").is_file())
            self.assertTrue((out_dir / "omop-eessi.json").is_file())
            self.assertTrue((out_dir / "datascience-apps.json").is_file())

            cm_doc = yaml.safe_load(out_cm.read_text(encoding="utf-8"))
            self.assertEqual(cm_doc["kind"], "ConfigMap")
            self.assertEqual(cm_doc["metadata"]["name"], "omop-sciget-catalog")
            self.assertEqual(cm_doc["metadata"]["namespace"], "jupyter")
            self.assertIn("domains.json", cm_doc["data"])
            self.assertIn("omop-apps.json", cm_doc["data"])

    def test_rejects_non_https_upstream_and_oversized_configmap(self) -> None:
        with self.assertRaises(ValueError):
            mirror._read_https_json("http://apps-catalog.example.org/domains.json", timeout=1.0)
        with self.assertRaisesRegex(ValueError, "embedded credentials"):
            mirror._read_https_json("https://u:p@apps-catalog.example.org/domains.json", timeout=1.0)
        with self.assertRaises(ValueError):
            mirror.render_configmap_yaml({"big.json": "x" * (mirror.MAX_CONFIGMAP_BYTES + 1)}, "cm", "jupyter")

    def test_build_offline_bundle_rejects_invalid_or_missing_domains_and_credentialed_url(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            self._make_source_tree(src)

            for bad_domain in ("../evil", "omop/nested", "UPPER", ".hidden"):
                with self.subTest(domain=bad_domain):
                    with self.assertRaisesRegex(ValueError, "Invalid domain name"):
                        mirror.build_offline_bundle([bad_domain], source_dir=str(src))

            with self.assertRaisesRegex(ValueError, "not found in domains.json"):
                mirror.build_offline_bundle(["nonexistent"], source_dir=str(src))

            with self.assertRaisesRegex(ValueError, "embedded credentials"):
                mirror.build_offline_bundle(
                    ["omop"],
                    source_url="https://u:p@apps-catalog.example.org/domains.json",
                )


if __name__ == "__main__":
    unittest.main()
