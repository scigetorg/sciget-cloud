"""Unit tests for scripts/omop/verify_d2e.py."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "omop"))

import verify_d2e as verifier  # noqa: E402


class _Portal(BaseHTTPRequestHandler):
    def _send(self, status, body=b"{}", ctype="application/json", **headers):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        self._send(200 if self.server.leaky else 403)

    def do_GET(self):  # noqa: N802
        self.server.seen.append(self.headers.get("Authorization"))
        path = self.path.split("?")[0]
        authorized = self.headers.get("Authorization") == "Bearer good"
        if path == "/d2e/portal/":
            self._send(200, b"<html></html>", "text/html")
        elif path == "/trex/oidc/.well-known/openid-configuration":
            self._send(200, json.dumps({"issuer": self.server.origin}).encode())
        elif path in ("/d2e/usermgmt/api/me", "/d2e/system-portal/dataset/list"):
            allowed = self.server.leaky or authorized
            self._send(200 if allowed else 401, json.dumps([{"id": d} for d in self.server.datasets]).encode())
        elif path.startswith("/d2e/jobplugins/dqd/"):
            if not (self.server.leaky or authorized):
                self._send(401)
            else:
                self._send(self.server.runs_status, self.server.runs_body)
        elif path.endswith("/d2e_training/d2e_results/dashboard"):
            self._send(200 if authorized else 401, json.dumps({"summary": self.server.summary}).encode())
        elif path == "/d2e-login/" and not self.server.leaky:
            self._send(302, b"", Location="/trex/auth/v1/authorize?provider=jupyterhub")
        else:
            self._send(200 if self.server.leaky else 403)

    def log_message(self, *args):
        pass


class VerifyD2ETest(unittest.TestCase):
    def serve(self, *, leaky=False, datasets=("synthetic",), cert=None):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Portal)
        server.leaky, server.datasets, server.seen = leaky, list(datasets), []
        server.summary = [{"ATTRIBUTENAME": "Number of persons", "ATTRIBUTEVALUE": "2694"}]
        server.runs_status = 204
        server.runs_body = b""
        if cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*cert)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        server.origin = f"{'https://localhost' if cert else 'http://127.0.0.1'}:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    @staticmethod
    def failures(results):
        return {r.name for r in results if not r.passed and not r.skipped}

    def test_healthy_anonymous_portal_passes(self):
        results = verifier.run_checks(self.serve().origin)
        self.assertEqual(self.failures(results), set())
        self.assertEqual({r.name for r in results if r.skipped}, {"tls_trusted", "researcher_access"})
        required = verifier.run_checks(self.serve().origin, require_auth=True)
        self.assertEqual(self.failures(required), {"researcher_access"})
        for args in ({"require_runs": True}, {"characterization_dataset": "synthetic"}):
            self.assertEqual(self.failures(verifier.run_checks(self.serve().origin, **args)), {"researcher_access"})

    def test_open_portal_fails_every_access_check(self):
        failed = self.failures(verifier.run_checks(self.serve(leaky=True).origin))
        for name in ("anonymous_me", "anonymous_list", "invalid_token_me", "invalid_token_list",
                     "password_login_blocked", "jupyterhub_sign_in",
                     "blocked /trex/admin/federation/providers"):
            self.assertIn(name, failed)

    def test_external_portal_skips_only_gateway_checks(self):
        results = verifier.run_checks(self.serve(leaky=True).origin, external=True)
        self.assertIn("anonymous_me", self.failures(results))
        self.assertNotIn("jupyterhub_sign_in", {r.name for r in results})

    def test_rejects_plaintext_remote_origins_and_tokens(self):
        with self.assertRaises(ValueError):
            verifier.run_checks("http://d2e.example.org")
        server = self.serve()
        with self.assertRaises(ValueError):
            verifier.run_checks(server.origin, token="good")
        self.assertEqual(server.seen, [])

    @unittest.skipUnless(shutil.which("openssl"), "openssl required for the TLS checks")
    def test_tls_trust_expiry_and_researcher_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = f"{tmp}/cert.pem", f"{tmp}/key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                            "-keyout", key, "-out", cert], check=True, capture_output=True)
            server = self.serve(cert=(cert, key))
            untrusted = verifier.run_checks(server.origin, token="good")
            self.assertEqual([r.name for r in untrusted], ["tls_trusted"])
            self.assertFalse(untrusted[0].passed)
            self.assertEqual(server.seen, [])  # The token never leaves an untrusted connection.

            trusted = ssl.create_default_context(cafile=cert)
            results = verifier.run_checks(server.origin, token="good", ssl_context=trusted)
            self.assertEqual(self.failures(results), set())
            self.assertLessEqual({"researcher_datasets", "data-quality synthetic", "data-characterization synthetic"},
                                 {r.name for r in results})
            tabs = {"data-quality synthetic", "data-characterization synthetic"}
            self.assertEqual({r.name for r in results if r.skipped}, tabs)
            strict = verifier.run_checks(server.origin, token="good", ssl_context=trusted, require_runs=True)
            self.assertEqual(self.failures(strict), tabs)
            server.runs_status = 200
            for state, expected in (("COMPLETED", set()), ("FAILED", tabs), ("RUNNING", tabs)):
                server.runs_body = json.dumps({"state": {"type": state}}).encode()
                strict = verifier.run_checks(server.origin, token="good", ssl_context=trusted, require_runs=True)
                self.assertEqual(self.failures(strict), expected)
            server.runs_body = b""
            server.runs_status = 403
            broken = verifier.run_checks(server.origin, token="good", ssl_context=trusted)
            self.assertEqual(self.failures(broken), {"data-quality synthetic", "data-characterization synthetic"})
            server.runs_status = 204

            dataset = "3f2b8c1e-0d4a-4e6f-9a7b-5c1d2e3f4a5b"
            for summary, expected in ((server.summary, set()), ([], {"characterization_data"})):
                server.summary = summary
                queried = verifier.run_checks(server.origin, token="good", ssl_context=trusted,
                                              characterization_dataset=dataset)
                self.assertEqual(self.failures(queried), expected)
            expiring = verifier.run_checks(server.origin, min_cert_days=60, ssl_context=trusted)
            self.assertEqual(self.failures(expiring), {"tls_trusted"})
            server.datasets = []
            empty = verifier.run_checks(server.origin, token="good", ssl_context=trusted)
            self.assertEqual(self.failures(empty), {"researcher_datasets"})


if __name__ == "__main__":
    unittest.main()
