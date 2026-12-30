"""Unit tests for validated optional clowder.url injection in charts/apps."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[1]
APPS_CHART = ROOT / "charts/apps"


def _render_jupyter_values(config: dict) -> tuple[int, dict | None, str]:
    payload = {"global": {"domain": "hub.example.org"}, "email": "ops@example.org", **config}
    with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
        tf.write(yaml.safe_dump(payload))
        tf.flush()
        proc = subprocess.run(
            ["helm", "template", "apps", str(APPS_CHART), "-n", "argo", "-f", tf.name],
            capture_output=True,
            text=True,
            check=False,
        )
    if proc.returncode != 0:
        return proc.returncode, None, proc.stderr
    docs = [d for d in yaml.safe_load_all(proc.stdout) if d]
    jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
    jup_src = next(s for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
    return 0, yaml.safe_load(jup_src["helm"]["values"]), proc.stderr


class ClowderUrlInjectionTest(unittest.TestCase):
    def test_disabled_by_default_and_empty_url(self):
        for cfg in ({}, {"clowder": {}}, {"clowder": {"url": ""}}, {"clowder": {"url": "   "}}):
            with self.subTest(cfg=cfg):
                rc, vals, stderr = _render_jupyter_values(cfg)
                self.assertEqual(rc, 0, stderr)
                extra_env = vals["jupyterhub"]["singleuser"].get("extraEnv") or {}
                self.assertNotIn("SCIDESKTOP_CLOWDER_URL", extra_env)

    def test_valid_https_urls_inject_singleuser_env(self):
        valid_urls = [
            "https://clowder.example.org",
            "https://clowder.example.org/",
            "https://clowder.example.org/clowder",
            "https://clowder.example.org:8443/v2/portal/",
            "https://clowder.example.org:65535/clowder",
        ]
        for url in valid_urls:
            with self.subTest(url=url):
                rc, vals, stderr = _render_jupyter_values({"clowder": {"url": url}})
                self.assertEqual(rc, 0, stderr)
                extra_env = vals["jupyterhub"]["singleuser"]["extraEnv"]
                self.assertEqual(extra_env["SCIDESKTOP_CLOWDER_URL"], url)

    def test_rejects_http_credentials_query_fragment_ports_and_sanitizes_errors(self):
        bad_urls = [
            "http://clowder.example.org",
            "http://clowder.example.org/clowder",
            "https://user:s3cr3t-pass@clowder.example.org",
            "https://user@clowder.example.org/clowder",
            "https://clowder.example.org/clowder?key=secret-tok-999",
            "https://clowder.example.org?a=1",
            "https://clowder.example.org/clowder#frag",
            "https://clowder.example.org#top",
            "https://",
            "https://-bad.example.org",
            "https://clowder.example.org/a/../b",
            "https://clowder.example.org:0/clowder",
            "https://clowder.example.org:65536/clowder",
            "https://clowder.example.org:99999/clowder",
            "ftp://clowder.example.org",
            "clowder.example.org",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                rc, _, stderr = _render_jupyter_values({"clowder": {"url": url}})
                self.assertNotEqual(rc, 0, f"Expected rejection for {url!r}")
                self.assertIn("clowder.url", stderr)
                # Must never echo raw URL or embedded secrets/query strings into fail stderr
                self.assertNotIn("s3cr3t-pass", stderr)
                self.assertNotIn("secret-tok-999", stderr)
                self.assertNotIn("clowder.example.org", stderr)
                if url != "https://":
                    self.assertNotIn(url, stderr)

        # Reject global API key / credential fields and unrecognized keys
        for forbidden_key in ("apiKey", "api_key", "key", "token", "secret", "password"):
            with self.subTest(forbidden_key=forbidden_key):
                rc, _, stderr = _render_jupyter_values(
                    {"clowder": {"url": "https://clowder.example.org", forbidden_key: "nope"}}
                )
                self.assertNotEqual(rc, 0, f"Expected rejection for clowder.{forbidden_key}")
                self.assertIn("forbidden", stderr)

        rc_unk, _, stderr_unk = _render_jupyter_values(
            {"clowder": {"url": "https://clowder.example.org", "unknownField": "x"}}
        )
        self.assertNotEqual(rc_unk, 0)
        self.assertIn("unrecognized key", stderr_unk)


if __name__ == "__main__":
    unittest.main()
