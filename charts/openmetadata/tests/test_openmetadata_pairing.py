"""Unit tests for scripts/check_openmetadata_pairing.py."""

from __future__ import annotations

from email.message import Message
import pathlib
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error


REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_openmetadata_pairing as checker  # noqa: E402

FAKE_DIGEST_A = "sha256:" + "a" * 64
FAKE_DIGEST_B = "sha256:" + "b" * 64
FAKE_DIGEST_C = "sha256:" + "c" * 64

SAMPLE_COMPOSE = """
services:
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:9.3.0
  openmetadata-server:
    image: docker.getcollate.io/openmetadata/server:2.1.1
"""


def _stub_resolver(registry: str, repo: str, tag: str) -> str:
    expected = {
        ("registry-1.docker.io", "openmetadata/server", "2.1.1"): FAKE_DIGEST_A,
        ("docker.elastic.co", "elasticsearch/elasticsearch", "9.3.0"): FAKE_DIGEST_B,
    }
    return expected[(registry, repo, tag)]


class OpenMetadataPairingTest(unittest.TestCase):
    def _write_values(self, om_image: str, es_image: str) -> pathlib.Path:
        tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8")
        self.addCleanup(lambda: pathlib.Path(tmp.name).unlink(missing_ok=True))
        tmp.write(
            f"images:\n  openmetadata: {om_image}\n  elasticsearch: {es_image}\n"
        )
        tmp.close()
        return pathlib.Path(tmp.name)

    def test_matching_pair_and_digests_succeed(self):
        values = self._write_values(
            f"openmetadata/server:2.1.1@{FAKE_DIGEST_A}",
            f"docker.elastic.co/elasticsearch/elasticsearch:9.3.0@{FAKE_DIGEST_B}",
        )
        om_tag, chart_es, upstream_es = checker.verify_pairing(
            values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
        )
        self.assertEqual((om_tag, chart_es, upstream_es), ("2.1.1", "9.3.0", "9.3.0"))

    def test_real_chart_values_parse_cleanly(self):
        values_path = REPO_ROOT / "charts" / "openmetadata" / "values.yaml"
        (om_tag, _om_digest), (es_tag, _es_digest) = checker.load_chart_pins(values_path)
        self.assertTrue(om_tag)
        self.assertTrue(es_tag)

    def test_detects_elasticsearch_tag_mismatch(self):
        values = self._write_values(
            f"openmetadata/server:2.1.1@{FAKE_DIGEST_A}",
            f"docker.elastic.co/elasticsearch/elasticsearch:8.18.0@{FAKE_DIGEST_B}",
        )
        with self.assertRaisesRegex(
            ValueError,
            r"expects docker\.elastic\.co/elasticsearch/elasticsearch:9\.3\.0",
        ):
            checker.verify_pairing(values, compose_text=SAMPLE_COMPOSE, digest_resolver=None)

    def test_detects_openmetadata_digest_mismatch(self):
        values = self._write_values(
            f"openmetadata/server:2.1.1@{FAKE_DIGEST_C}",
            f"docker.elastic.co/elasticsearch/elasticsearch:9.3.0@{FAKE_DIGEST_B}",
        )
        with self.assertRaisesRegex(
            ValueError,
            rf"images\.openmetadata tag 2\.1\.1 resolves to {FAKE_DIGEST_A}",
        ):
            checker.verify_pairing(
                values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
            )

    def test_detects_elasticsearch_digest_mismatch(self):
        values = self._write_values(
            f"openmetadata/server:2.1.1@{FAKE_DIGEST_A}",
            f"docker.elastic.co/elasticsearch/elasticsearch:9.3.0@{FAKE_DIGEST_C}",
        )
        with self.assertRaisesRegex(
            ValueError,
            rf"images\.elasticsearch tag 9\.3\.0 resolves to {FAKE_DIGEST_B}",
        ):
            checker.verify_pairing(
                values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
            )

    def test_rejects_unpinned_images(self):
        cases = (
            (
                "openmetadata",
                "openmetadata/server:2.1.1",
                f"docker.elastic.co/elasticsearch/elasticsearch:9.3.0@{FAKE_DIGEST_B}",
            ),
            (
                "elasticsearch",
                f"openmetadata/server:2.1.1@{FAKE_DIGEST_A}",
                "docker.elastic.co/elasticsearch/elasticsearch:9.3.0",
            ),
        )
        for label, om_img, es_img in cases:
            with self.subTest(image=label):
                values = self._write_values(om_img, es_img)
                with self.assertRaisesRegex(ValueError, "must be pinned"):
                    checker.verify_pairing(
                        values, compose_text=SAMPLE_COMPOSE, digest_resolver=_stub_resolver
                    )

    def test_fetch_registry_digest_handles_401_bearer_challenge(self):
        class _FakeResp:
            def __init__(self, headers: dict[str, str], body: bytes):
                self.headers = headers
                self._body = body

            def read(self) -> bytes:
                return self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        challenge_hdrs = Message()
        challenge_hdrs["WWW-Authenticate"] = (
            'Bearer realm="https://auth.example/token",'
            'service="docker.elastic.co",'
            'scope="repository:elasticsearch/elasticsearch:pull"'
        )
        unauthorized = urllib.error.HTTPError(
            "https://docker.elastic.co/v2/elasticsearch/elasticsearch/manifests/9.3.0",
            401,
            "Unauthorized",
            challenge_hdrs,
            None,
        )
        seen_requests: list[tuple[str, str, dict[str, str]]] = []

        def fake_urlopen(req, timeout=20):
            seen_requests.append((req.get_method(), req.full_url, dict(req.header_items())))
            if len(seen_requests) == 1:
                raise unauthorized
            if len(seen_requests) == 2:
                return _FakeResp({}, b'{"token":"bearer-tok-123"}')
            return _FakeResp({"Docker-Content-Digest": FAKE_DIGEST_B}, b"")

        with mock.patch.object(checker.urllib.request, "urlopen", side_effect=fake_urlopen):
            digest = checker.fetch_registry_digest(
                "docker.elastic.co", "elasticsearch/elasticsearch", "9.3.0"
            )

        self.assertEqual(digest, FAKE_DIGEST_B)
        self.assertEqual(len(seen_requests), 3)
        self.assertEqual(seen_requests[0][0], "HEAD")
        self.assertEqual(seen_requests[1][0], "GET")
        self.assertIn("https://auth.example/token?", seen_requests[1][1])
        self.assertIn("service=docker.elastic.co", seen_requests[1][1])
        self.assertIn("scope=repository%3Aelasticsearch%2Felasticsearch%3Apull", seen_requests[1][1])
        self.assertEqual(seen_requests[2][0], "HEAD")
        self.assertEqual(seen_requests[2][2].get("Authorization"), "Bearer bearer-tok-123")


if __name__ == "__main__":
    unittest.main()
