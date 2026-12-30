"""Regression tests for charts/jupyter/templates/cert.yml nil-pointer guards and validation."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[3]
CHART = ROOT / "charts/jupyter"


def _render_cert(*extra_args: str, values: dict | None = None) -> tuple[int, str, str]:
    if values is not None:
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(yaml.safe_dump(values))
            tf.flush()
            proc = subprocess.run(
                [
                    "helm", "template", "jupyter", str(CHART), "-n", "jupyter",
                    "-s", "templates/cert.yml", "-f", tf.name, *extra_args,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode, proc.stdout, proc.stderr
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
        if rc == 0:
            docs = [d for d in yaml.safe_load_all(stdout) if d]
            self.assertEqual(docs, [])
        else:
            self.assertIn("could not find template", stderr.lower())

    def test_null_tls_and_disabled_ingress_do_not_panic(self):
        for args in (
            ("--set", "jupyterhub.ingress.tls=null"),
            ("--set", "jupyterhub.ingress.enabled=false", "--set", "jupyterhub.ingress.tls[0].secretName=jupyter-tls"),
        ):
            rc, stdout, stderr = _render_cert(*args)
            if rc == 0:
                docs = [d for d in yaml.safe_load_all(stdout) if d]
                self.assertEqual(docs, [], f"Expected empty render for {args}")
            else:
                self.assertIn("could not find template", stderr.lower(), stderr)

        # Removing jupyterhub.ingress entirely is rejected by upstream z2jh schema (no nil-pointer panic)
        rc, stdout, stderr = _render_cert("--set", "jupyterhub.ingress=null")
        if rc == 0:
            self.assertEqual([d for d in yaml.safe_load_all(stdout) if d], [])
        else:
            self.assertTrue(
                any(m in stderr.lower() for m in ("missing property 'ingress'", "could not find template")),
                stderr,
            )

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

    def test_enabled_tls_without_hosts_uses_domain(self):
        rc, stdout, stderr = _render_cert(
            values={
                "domain": "hub.example.org",
                "email": "ops@example.org",
                "jupyterhub": {"ingress": {"enabled": True, "tls": [{"secretName": "jupyter-tls"}]}},
            }
        )
        self.assertEqual(rc, 0, stderr)
        docs = [d for d in yaml.safe_load_all(stdout) if d]
        cert = next(d for d in docs if d["kind"] == "Certificate")
        self.assertEqual(cert["spec"]["dnsNames"], ["hub.example.org"])

    def test_strict_host_validation_rejects_null_empty_and_mismatched_domain(self):
        # Null host entry must fail closed (never render "<nil>")
        rc, _, stderr = _render_cert(
            values={
                "domain": "hub.example.org",
                "jupyterhub": {"ingress": {"enabled": True, "tls": [{"secretName": "jupyter-tls", "hosts": [None]}]}},
            }
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("hosts[0] must be a non-empty string", stderr)

        # Explicit empty hosts list fails closed even when domain is set
        rc2, _, stderr2 = _render_cert(
            values={
                "domain": "hub.example.org",
                "jupyterhub": {"ingress": {"enabled": True, "tls": [{"secretName": "jupyter-tls", "hosts": []}]}},
            }
        )
        self.assertNotEqual(rc2, 0)
        self.assertIn("hosts must be non-empty", stderr2)

        # Differing explicit TLS hosts vs domain fails closed (never silently overwritten by domain)
        rc3, _, stderr3 = _render_cert(
            values={
                "domain": "hub.example.org",
                "jupyterhub": {
                    "ingress": {
                        "enabled": True,
                        "tls": [{"secretName": "jupyter-tls", "hosts": ["other.example.org"]}],
                    }
                },
            }
        )
        self.assertNotEqual(rc3, 0)
        self.assertIn("domain must match jupyterhub.ingress.tls[0].hosts", stderr3)

        # String boolean for ingress.enabled fails closed
        rc4, _, stderr4 = _render_cert(
            values={
                "jupyterhub": {
                    "ingress": {
                        "enabled": "false",
                        "tls": [{"secretName": "jupyter-tls", "hosts": ["hub.example.org"]}],
                    }
                }
            }
        )
        self.assertNotEqual(rc4, 0)
        self.assertTrue(
            any(m in stderr4 for m in ("must be a boolean", "want boolean")),
            stderr4,
        )

    def test_strict_rfc1123_dns_hostname_validation(self):
        # Valid wildcard host succeeds
        rc_ok, stdout_ok, stderr_ok = _render_cert(
            values={
                "jupyterhub": {
                    "ingress": {
                        "enabled": True,
                        "tls": [{"secretName": "wild-tls", "hosts": ["*.example.org"]}],
                    }
                }
            }
        )
        self.assertEqual(rc_ok, 0, stderr_ok)
        cert = next(d for d in yaml.safe_load_all(stdout_ok) if d and d["kind"] == "Certificate")
        self.assertEqual(cert["spec"]["dnsNames"], ["*.example.org"])

        # Invalid DNS hostnames (including whitespace-padded hosts) fail closed
        for bad_host in (
            " hub.example.org",
            "hub.example.org ",
            " https://hub.example.org ",
            "https://hub.example.org",
            "hub..example.org",
            "bad host.example.org",
            "UPPER.example.org",
            "-bad.example.org",
            "hub.example.org:443",
            "a" * 64 + ".example.org",
            ("a" * 50 + ".") * 5 + "example.org",
        ):
            with self.subTest(bad_host=bad_host):
                rc, _, stderr = _render_cert(
                    values={
                        "jupyterhub": {
                            "ingress": {
                                "enabled": True,
                                "tls": [{"secretName": "jupyter-tls", "hosts": [bad_host]}],
                            }
                        }
                    }
                )
                self.assertNotEqual(rc, 0, f"Expected failure for invalid DNS host {bad_host!r}")
                self.assertIn("invalid TLS DNS hostname", stderr)

        # Whitespace-padded domain fails closed
        rc_dom, _, stderr_dom = _render_cert(
            values={
                "domain": " hub.example.org ",
                "jupyterhub": {
                    "ingress": {"enabled": True, "tls": [{"secretName": "jupyter-tls"}]}
                },
            }
        )
        self.assertNotEqual(rc_dom, 0)
        self.assertIn("invalid TLS DNS hostname", stderr_dom)

        # Malformed host in a secondary tls[1] entry fails closed (all tls entries validated!)
        rc_t1, _, stderr_t1 = _render_cert(
            values={
                "domain": "hub.example.org",
                "jupyterhub": {
                    "ingress": {
                        "enabled": True,
                        "tls": [
                            {"secretName": "jupyter-tls", "hosts": ["hub.example.org"]},
                            {"secretName": "extra-tls", "hosts": ["https://bad-second.example.org"]},
                        ],
                    }
                },
            }
        )
        self.assertNotEqual(rc_t1, 0)
        self.assertIn("tls[1].hosts[0]", stderr_t1)

    def test_malformed_tls_fails_closed(self):
        malformed_cases = [
            (
                ("--set", "jupyterhub.ingress.tls[0].hosts[0]=hub.example.org"),
                ("jupyterhub.ingress.tls[0].secretName must be non-empty",),
            ),
            (
                ("--set", "jupyterhub.ingress.tls[0].secretName=jupyter-tls"),
                ("domain or jupyterhub.ingress.tls[0].hosts must be non-empty",),
            ),
            (
                ("--set", "jupyterhub.ingress.tls[0].secretName=jupyter-tls", "--set", "jupyterhub.ingress.tls[0].hosts[0]="),
                ("jupyterhub.ingress.tls[0].hosts[0] must be a non-empty string",),
            ),
            (
                ("--set", "jupyterhub.ingress.tls=not-a-list"),
                ("jupyterhub.ingress.tls must be a list", "want array"),
            ),
            (
                ("--set", "jupyterhub.ingress.tls[0]=not-a-map"),
                ("jupyterhub.ingress.tls[0] must be a mapping", "can't evaluate field hosts"),
            ),
            (
                ("--set", "jupyterhub.ingress.tls[0].secretName=jupyter-tls", "--set", "jupyterhub.ingress.tls[0].hosts=not-a-list"),
                ("jupyterhub.ingress.tls[0].hosts must be a non-empty list", "can't iterate over not-a-list"),
            ),
        ]
        for args, expected_msgs in malformed_cases:
            with self.subTest(args=args):
                rc, _, stderr = _render_cert(*args)
                self.assertNotEqual(rc, 0, f"Expected failure for {args}")
                self.assertTrue(
                    any(m in stderr for m in expected_msgs),
                    f"Expected one of {expected_msgs!r} in stderr:\n{stderr}",
                )


if __name__ == "__main__":
    unittest.main()
