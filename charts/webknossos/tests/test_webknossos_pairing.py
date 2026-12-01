"""Unit tests for scripts/check_webknossos_pairing.py."""

from __future__ import annotations

import http.client
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_webknossos_pairing.py"

_SPEC = importlib.util.spec_from_file_location("check_webknossos_pairing", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
pairing = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pairing)

FAKE_DIGEST_A = "sha256:" + "a" * 64
FAKE_DIGEST_B = "sha256:" + "b" * 64
FAKE_DIGEST_C = "sha256:" + "c" * 64

SAMPLE_COMPOSE = """
services:
  webknossos:
    image: scalableminds/webknossos:${DOCKER_TAG:-26.08.0}
  fossildb:
    image: scalableminds/fossildb:master__529
  postgres:
    image: postgres:15-bullseye
"""


def _stub_resolver(repo: str, tag: str) -> str:
    expected = {
        ("scalableminds/webknossos", "26.11.1"): FAKE_DIGEST_A,
        ("scalableminds/fossildb", "master__529"): FAKE_DIGEST_B,
    }
    return expected[(repo, tag)]


class WebknossosPairingTests(unittest.TestCase):
    def _write_values(self, wk_image: str, fossil_image: str) -> Path:
        tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
        self.addCleanup(lambda: Path(tmp.name).unlink(missing_ok=True))
        tmp.write(
            f"images:\n  webknossos: {wk_image}\n  fossildb: {fossil_image}\n"
        )
        tmp.close()
        return Path(tmp.name)

    def test_matching_pair_and_digests_succeed(self) -> None:
        values = self._write_values(
            f"scalableminds/webknossos:26.11.1@{FAKE_DIGEST_A}",
            f"scalableminds/fossildb:master__529@{FAKE_DIGEST_B}",
        )
        wk_tag, chart_fossil, upstream_fossil = pairing.verify_pairing(
            values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
        )
        self.assertEqual(wk_tag, "26.11.1")
        self.assertEqual(chart_fossil, "master__529")
        self.assertEqual(upstream_fossil, "master__529")

    def test_mismatched_fossildb_tag_fails(self) -> None:
        values = self._write_values(
            f"scalableminds/webknossos:26.11.1@{FAKE_DIGEST_A}",
            f"scalableminds/fossildb:master__566@{FAKE_DIGEST_B}",
        )
        with self.assertRaisesRegex(ValueError, "expects scalableminds/fossildb:master__529"):
            pairing.verify_pairing(
                values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
            )

    def test_matching_fossildb_tag_with_wrong_digest_fails(self) -> None:
        values = self._write_values(
            f"scalableminds/webknossos:26.11.1@{FAKE_DIGEST_A}",
            f"scalableminds/fossildb:master__529@{FAKE_DIGEST_C}",
        )
        with self.assertRaisesRegex(
            ValueError,
            f"images\\.fossildb tag master__529 resolves on Docker Hub to {FAKE_DIGEST_B}",
        ):
            pairing.verify_pairing(
                values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
            )

    def test_matching_webknossos_tag_with_wrong_digest_fails(self) -> None:
        values = self._write_values(
            f"scalableminds/webknossos:26.11.1@{FAKE_DIGEST_C}",
            f"scalableminds/fossildb:master__529@{FAKE_DIGEST_B}",
        )
        with self.assertRaisesRegex(
            ValueError,
            f"images\\.webknossos tag 26\\.11\\.1 resolves on Docker Hub to {FAKE_DIGEST_A}",
        ):
            pairing.verify_pairing(
                values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
            )

    def test_rejects_unpinned_digest(self) -> None:
        values = self._write_values(
            "scalableminds/webknossos:26.11.1",
            f"scalableminds/fossildb:master__529@{FAKE_DIGEST_B}",
        )
        with self.assertRaisesRegex(ValueError, "must be pinned"):
            pairing.verify_pairing(
                values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
            )

    def test_rejects_zero_padded_patch_tag(self) -> None:
        values = self._write_values(
            f"scalableminds/webknossos:26.07.03@{FAKE_DIGEST_A}",
            f"scalableminds/fossildb:master__529@{FAKE_DIGEST_B}",
        )
        with self.assertRaisesRegex(ValueError, "CalVer release format"):
            pairing.verify_pairing(
                values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
            )

    def test_extracts_fossildb_with_optional_digest(self) -> None:
        compose = f"services:\n  fossildb:\n    image: scalableminds/fossildb:master__566@{FAKE_DIGEST_B}\n"
        self.assertEqual(pairing.extract_upstream_fossildb_tag(compose), "master__566")

    def test_rejects_missing_fossildb_in_compose(self) -> None:
        compose = "services:\n  redis:\n    image: redis:7\n"
        with self.assertRaisesRegex(ValueError, "Could not find"):
            pairing.extract_upstream_fossildb_tag(compose)

    def test_real_chart_values_parse_cleanly(self) -> None:
        (wk_tag, wk_digest), (fossil_tag, fossil_digest) = pairing.load_chart_pins(
            REPO_ROOT / "charts" / "webknossos" / "values.yaml"
        )
        self.assertRegex(wk_tag, r"^\d{2}\.\d{2}\.(?:0|[1-9]\d*)$")
        self.assertRegex(wk_digest, r"^sha256:[a-f0-9]{64}$")
        self.assertTrue(fossil_tag)
        self.assertRegex(fossil_digest, r"^sha256:[a-f0-9]{64}$")

    def test_urlopen_retries_remote_disconnected(self) -> None:
        class _FakeResp:
            headers = {"Docker-Content-Digest": FAKE_DIGEST_A}

            def read(self) -> bytes:
                return b"ok"

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        req = pairing.urllib.request.Request("https://example.invalid/test")
        calls = [
            http.client.RemoteDisconnected("closed"),
            http.client.RemoteDisconnected("closed again"),
            _FakeResp(),
        ]
        with mock.patch.object(pairing.urllib.request, "urlopen", side_effect=calls) as mocked, \
             mock.patch.object(pairing.time, "sleep"):
            headers, body = pairing._urlopen_with_retries(req, retries=3)
        self.assertEqual(mocked.call_count, 3)
        self.assertEqual(headers["docker-content-digest"], FAKE_DIGEST_A)
        self.assertEqual(body, b"ok")


if __name__ == "__main__":
    unittest.main()
