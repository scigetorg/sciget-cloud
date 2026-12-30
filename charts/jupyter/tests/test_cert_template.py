"""Regression tests for charts/jupyter/templates/cert.yml nil-pointer guards and validation."""

from __future__ import annotations

import pathlib
import subprocess
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[3]
CHART = ROOT / "charts/jupyter"


def _render_cert(*extra_args: str) -> tuple[int, str, str]:
    proc = subprocess.run(
        ["helm", "template", "jupyter", str(CHART), "-n", "jupyter", "-s", "templates/cert.yml", *extra_args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


class JupyterCertTemplateTest(unittest.TestCase):
    def test_helm_lint_succeeds_with_defaults(self):
        proc = subprocess.run(
            ["helm", "lint", str(CHART)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("WARNING", proc.stdout)

    def test_default_empty_tls_renders_no_cert_objects(self):
        rc, stdout, stderr = _render_cert()
        # Helm exits non-zero with "could not find template" only if template doesn't exist;
        # when a template renders empty, helm template -s exits non-zero with "no objects"
        # or exits 0 with empty stdout depending on Helm version.
        if rc == 0:
            docs = [d for d in yaml.safe_load_all(stdout) if d]
            self.assertEqual(docs, [])
        else:
            self.assertNotIn("nil pointer", stderr.lower())
            self.assertNotIn("invalid memory address", stderr.lower())

    def test_null_tls_and_disabled_ingress_do_not_panic(self):
        for args in (
            ("--set", "jupyterhub.ingress.tls=null"),
            ("--set", "jupyterhub.ingress.enabled=false", "--set", "jupyterhub.ingress.tls[0].secretName=jupyter-tls"),
            ("--set", "jupyterhub.ingress=null"),
        ):
            rc, stdout, stderr = _render_cert(*args)
            if rc == 0:
                docs = [d for d in yaml.safe_load_all(stdout) if d]
                self.assertEqual(docs, [], f"Expected empty render for {args}")
            else:
                self.assertNotIn("nil pointer", stderr.lower(), stderr)
                self.assertNotIn("invalid memory address", stderr.lower(), stderr)

    def test_enabled_tls_with_domain_renders_issuer_and_certificate(self):
        rc, stdout, stderr = _render_cert(
            "--set", "domain=hub.example.org",
            "--set", "email=ops@example.org",
            "--set", "jupyterhub.ingress.tls[0].secretName=jupyter-tls",
            "--set", "jupyterhub.ingress.tls[0].hosts[0]=hub.example.org",
        )
        self.assertEqual(rc, 0, stderr)
        docs = [d for d in yaml.safe_load_all(stdout) if d]
        by_kind = {d["kind"]: d for d in docs}
        self.assertIn("Issuer", by_kind)
        self.assertIn("Certificate", by_kind)
        self.assertEqual(by_kind["Issuer"]["metadata"]["name"], "letsencrypt")
        self.assertEqual(by_kind["Issuer"]["spec"]["acme"]["email"], "ops@example.org")
        self.assertEqual(by_kind["Certificate"]["metadata"]["name"], "jupyter-tls")
        self.assertEqual(by_kind["Certificate"]["spec"]["secretName"], "jupyter-tls")
        self.assertEqual(by_kind["Certificate"]["spec"]["dnsNames"], ["hub.example.org"])

    def test_enabled_tls_falls_back_to_tls_hosts_when_domain_omitted(self):
        rc, stdout, stderr = _render_cert(
            "--set", "jupyterhub.ingress.tls[0].secretName=custom-tls",
            "--set", "jupyterhub.ingress.tls[0].hosts[0]=alt.example.org",
        )
        self.assertEqual(rc, 0, stderr)
        docs = [d for d in yaml.safe_load_all(stdout) if d]
        cert = next(d for d in docs if d["kind"] == "Certificate")
        self.assertEqual(cert["metadata"]["name"], "custom-tls")
        self.assertEqual(cert["spec"]["dnsNames"], ["alt.example.org"])

    def test_malformed_tls_fails_closed(self):
        malformed_cases = [
            (
                ("--set", "jupyterhub.ingress.tls[0].hosts[0]=hub.example.org"),
                "secretName",
            ),
            (
                ("--set", "jupyterhub.ingress.tls[0].secretName=jupyter-tls"),
                "hosts",
            ),
            (
                ("--set", "jupyterhub.ingress.tls[0].secretName=jupyter-tls", "--set", "jupyterhub.ingress.tls[0].hosts[0]="),
                "hosts",
            ),
            (
                ("--set", "jupyterhub.ingress.tls=not-a-list"),
                ("must be a list", "want array"),
            ),
            (
                ("--set", "jupyterhub.ingress.tls[0]=not-a-map"),
                ("must be a mapping", "can't evaluate field hosts"),
            ),
            (
                ("--set", "jupyterhub.ingress.tls[0].secretName=jupyter-tls", "--set", "jupyterhub.ingress.tls[0].hosts=not-a-list"),
                ("hosts must be a list", "can't iterate over not-a-list"),
            ),
        ]
        for args, expected_msgs in malformed_cases:
            if isinstance(expected_msgs, str):
                expected_msgs = (expected_msgs,)
            with self.subTest(args=args):
                rc, _, stderr = _render_cert(*args)
                self.assertNotEqual(rc, 0, f"Expected failure for {args}")
                self.assertTrue(
                    any(m in stderr for m in expected_msgs),
                    f"Expected one of {expected_msgs!r} in stderr:\n{stderr}",
                )


if __name__ == "__main__":
    unittest.main()
