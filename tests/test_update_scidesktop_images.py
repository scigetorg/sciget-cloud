"""Unit tests for scripts/update_scidesktop_images.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "update_scidesktop_images.py"
SPEC = importlib.util.spec_from_file_location("update_scidesktop_images", SCRIPT_PATH)
assert SPEC and SPEC.loader
mod = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = mod
SPEC.loader.exec_module(mod)


SAMPLE_SERVER_YAML = """\
repo: { url: https://github.com/neurodesk/neurocloud, branch: sciget-play-australia }

global: { domain: play.example.org }

prePullNotebookImages: [ai-ready]

# Preserve this comment.
notebookImages:
  neurodesktop:
    displayName: Neurodesktop (Neuroimaging)
    default: true
    kubespawnerOverride:
      image: ghcr.io/neurodesk/neurodesktop:2026-11-25@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      cmd: [jupyterhub-singleuser]
  ai-ready:
    displayName: AI Ready
    kubespawnerOverride:
      image: ghcr.io/neurodesk/ai-ready:1234567890abcdef
      cmd: [start-ai-ready]
  scidesktop:
    displayName: SciDesktop (All Domains)
    kubespawnerOverride:
      image: ghcr.io/scigetorg/scidesktop:6752607@sha256:1111111111111111111111111111111111111111111111111111111111111111  # shared base
      cmd: null
  genomicsdesktop:
    displayName: GenomicsDesktop (Genomics and Single-cell)
    kubespawnerOverride:
      image: ghcr.io/scigetorg/genomicsdesktop:6752607@sha256:2222222222222222222222222222222222222222222222222222222222222222
      cmd: null

# Unrelated section must not be touched even if it mentions scigetorg.
otherSection:
  image: ghcr.io/scigetorg/scidesktop:0000000@sha256:3333333333333333333333333333333333333333333333333333333333333333
"""


class UpdateSciDesktopImagesTests(unittest.TestCase):
    def test_parse_only_sciget_images_inside_notebook_images(self):
        pinned = mod.parse_sciget_images(SAMPLE_SERVER_YAML)
        self.assertEqual([p.name for p in pinned], ["scidesktop", "genomicsdesktop"])
        self.assertEqual([p.tag for p in pinned], ["6752607", "6752607"])

    def test_resolve_shared_release_skips_incomplete_commits(self):
        digests_by_tag = {
            "e474fd9": {
                "scidesktop": "sha256:" + "a" * 64,
                # genomicsdesktop missing (in-progress CI build)
            },
            "6752607": {
                "scidesktop": "sha256:" + "b" * 64,
                "genomicsdesktop": "sha256:" + "c" * 64,
            },
        }
        resolved = mod.resolve_shared_release(
            ["scidesktop", "genomicsdesktop"],
            ["e474fd9", "6752607"],
            lambda name, tag: digests_by_tag.get(tag, {}).get(name),
        )
        self.assertEqual(
            resolved,
            (
                "6752607",
                {
                    "scidesktop": "sha256:" + "b" * 64,
                    "genomicsdesktop": "sha256:" + "c" * 64,
                },
            ),
        )

    def test_rewrite_preserves_comments_and_other_sections(self):
        new_digests = {
            "scidesktop": "sha256:" + "d" * 64,
            "genomicsdesktop": "sha256:" + "e" * 64,
        }
        updated, changes = mod.rewrite_server_yaml(SAMPLE_SERVER_YAML, "abcdef1", new_digests)
        self.assertEqual(len(changes), 2)
        self.assertIn("# Preserve this comment.", updated)
        self.assertIn(f"ghcr.io/scigetorg/scidesktop:abcdef1@{'sha256:' + 'd' * 64}  # shared base", updated)
        self.assertIn(f"ghcr.io/scigetorg/genomicsdesktop:abcdef1@{'sha256:' + 'e' * 64}", updated)
        # Non-scigetorg images and outside notebookImages remain untouched.
        self.assertIn("ghcr.io/neurodesk/neurodesktop:2026-11-25@sha256:" + "a" * 64, updated)
        self.assertIn("ghcr.io/scigetorg/scidesktop:0000000@sha256:" + "3" * 64, updated)

    def test_rewrite_noop_when_already_current(self):
        current_digests = {
            "scidesktop": "sha256:" + "1" * 64,
            "genomicsdesktop": "sha256:" + "2" * 64,
        }
        updated, changes = mod.rewrite_server_yaml(SAMPLE_SERVER_YAML, "6752607", current_digests)
        self.assertEqual(changes, [])
        self.assertEqual(updated, SAMPLE_SERVER_YAML)


if __name__ == "__main__":
    unittest.main()
