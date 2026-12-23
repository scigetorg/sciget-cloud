"""Unit tests for scripts/omop/verify_vre_e2e.py."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "omop"))

import verify_vre_e2e as verifier  # noqa: E402


class _MockOmopVreHandler(BaseHTTPRequestHandler):
    valid_token = "jwt-ok"
    valid_cookie = "__Host-omop_ares_session=sess-ok"
    return_empty_vocab = False
    ares_index_payload: dict[str, object] | None = None
    dq_checks_payload: list[dict[str, object]] | None = None

    def _send(self, status: int, body: bytes, ctype: str = "application/json", extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        auth = self.headers.get("Authorization")
        cookie = self.headers.get("Cookie", "")
        accept = self.headers.get("Accept", "")

        if self.path == "/WebAPI/source/sources":
            if auth != f"Bearer {self.valid_token}":
                self._send(401, b'{"error":"unauthorized"}')
                return
            self._send(200, json.dumps([{"sourceKey": "OMOP_CDM_V55"}]).encode())
            return

        if self.path == "/WebAPI/user/me":
            if auth != f"Bearer {self.valid_token}":
                self._send(401, b'{"error":"unauthorized"}')
                return
            self._send(200, json.dumps({"login": "aaf:alice@uni.example.org"}).encode())
            return

        if self.path == "/atlas/":
            self._send(
                200,
                b"<!doctype html><html><body>ATLAS 3</body></html>",
                ctype="text/html",
                extra={"Content-Security-Policy": "default-src 'self'; script-src 'self'"},
            )
            return

        if self.path == "/atlas/config-local.json":
            self._send(200, json.dumps({"userAuthenticationEnabled": True, "enableSkipLogin": False}).encode())
            return

        if self.path in ("/ares/", "/shiny/", "/ares/shiny/"):
            if self.valid_cookie in cookie:
                self._send(200, b"<!doctype html><html><body>OK</body></html>", ctype="text/html")
                return
            if "text/html" in accept:
                target = {
                    "/ares/": "%2Fares%2F",
                    "/shiny/": "%2Fshiny%2F",
                    "/ares/shiny/": "%2Fares%2Fshiny%2F",
                }[self.path]
                self._send(302, b"", ctype="text/plain", extra={"Location": f"https://omop.example.org/jh-auth/ares-login?next={target}"})
                return
            self._send(401, b'{"error":"unauthorized"}')
            return

        if self.path == "/ares/data/index.json":
            if self.valid_cookie not in cookie:
                self._send(401, b'{"error":"unauthorized"}')
                return
            payload = self.ares_index_payload or {
                "sources": [{"cdm_source_key": "OMOP_CDM_V55", "releases": [{"release_id": "20261223"}]}]
            }
            self._send(200, json.dumps(payload).encode())
            return

        if self.path in (
            "/ares/data/OMOP_CDM_V55/20261223/dq-result.json",
            "/ares/data/SCIGET_SYNTHETIC_CDM/20260825/dq-result.json",
        ):
            if self.valid_cookie not in cookie:
                self._send(401, b'{"error":"unauthorized"}')
                return
            checks = self.dq_checks_payload if self.dq_checks_payload is not None else [{"checkName": "cdmTable", "isError": 0}]
            self._send(200, json.dumps({"CheckResults": checks}).encode())
            return

        self._send(404, b'{"error":"not_found"}')

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/WebAPI/vocabulary/OMOP_CDM_V55/search":
            if self.headers.get("Authorization") != f"Bearer {self.valid_token}":
                self._send(401, b'{"error":"unauthorized"}')
                return
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = [] if self.return_empty_vocab else [{"CONCEPT_ID": 192671, "CONCEPT_NAME": "GI hemorrhage"}]
            self._send(200, json.dumps(body).encode())
            return
        self._send(404, b'{"error":"not_found"}')

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class VerifyVreE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        _MockOmopVreHandler.return_empty_vocab = False
        _MockOmopVreHandler.ares_index_payload = None
        _MockOmopVreHandler.dq_checks_payload = None
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockOmopVreHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_full_authenticated_and_unauthenticated_checks_pass(self) -> None:
        buf = io.StringIO()
        with (
            patch.dict(
                "os.environ",
                {
                    "WEBAPI_BEARER_TOKEN": "jwt-ok",
                    "ARES_SESSION_COOKIE": "sess-ok",
                },
            ),
            patch("sys.stdout", buf),
        ):
            rc = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "OMOP_CDM_V55",
                "--check-shiny",
                "--require-auth",
                "--require-dqd",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc, 0, buf.getvalue())
        report = json.loads(buf.getvalue())
        self.assertTrue(report["passed"])
        names = {c["name"] for c in report["checks"]}
        self.assertIn("webapi_unauth_fail_closed", names)
        self.assertIn("shiny_unauth_browser_redirect", names)
        self.assertIn("shiny_auth_html", names)
        self.assertIn("webapi_auth_vocab_search", names)
        self.assertIn("ares_auth_dqd_result", names)

    def test_live_ares_snake_case_schema_and_ares_shiny_path(self) -> None:
        _MockOmopVreHandler.ares_index_payload = {
            "sources": [
                {"cdm_source_key": "OTHER_SOURCE", "releases": [{"release_id": "20250101"}]},
                {"cdm_source_key": "SCIGET_SYNTHETIC_CDM", "releases": [{"release_id": "20260825"}]},
            ]
        }
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": "sess-ok"}),
            patch("sys.stdout", buf),
        ):
            rc = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "SCIGET_SYNTHETIC_CDM",
                "--check-shiny",
                "--shiny-path", "/ares/shiny",
                "--require-dqd",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc, 0, buf.getvalue())
        report = json.loads(buf.getvalue())
        by_name = {c["name"]: c for c in report["checks"]}
        self.assertIn("/ares/shiny/", by_name["shiny_unauth_browser_redirect"]["detail"])
        self.assertIn("/ares/shiny/", by_name["shiny_auth_html"]["detail"])
        self.assertIn("SCIGET_SYNTHETIC_CDM/20260825/dq-result.json", by_name["ares_auth_dqd_result"]["detail"])
        self.assertIn("is_errors=0", by_name["ares_auth_dqd_result"]["detail"])

    def test_legacy_camel_case_ares_index_remains_supported(self) -> None:
        _MockOmopVreHandler.ares_index_payload = {
            "sources": [{"cdmSourceKey": "OMOP_CDM_V55", "releases": [{"releaseId": "20261223"}]}]
        }
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": "sess-ok"}),
            patch("sys.stdout", buf),
        ):
            rc = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "OMOP_CDM_V55",
                "--require-dqd",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc, 0, buf.getvalue())

    def test_dqd_is_error_and_unsafe_index_keys_fail_closed(self) -> None:
        _MockOmopVreHandler.dq_checks_payload = [
            {"checkName": "cdmTable", "isError": 0},
            {"checkName": "brokenSql", "isError": 1},
        ]
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": "sess-ok"}),
            patch("sys.stdout", buf),
        ):
            rc = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "OMOP_CDM_V55",
                "--require-dqd",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc, 1)
        report = json.loads(buf.getvalue())
        by_name = {c["name"]: c for c in report["checks"]}
        self.assertFalse(by_name["ares_auth_dqd_result"]["passed"])
        self.assertIn("is_errors=1", by_name["ares_auth_dqd_result"]["detail"])

        _MockOmopVreHandler.dq_checks_payload = None
        _MockOmopVreHandler.ares_index_payload = {
            "sources": [{"cdm_source_key": "../secret", "releases": [{"release_id": "20261223"}]}]
        }
        buf2 = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": "sess-ok"}),
            patch("sys.stdout", buf2),
        ):
            rc2 = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "OMOP_CDM_V55",
                "--require-dqd",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc2, 1)
        report2 = json.loads(buf2.getvalue())
        by_name2 = {c["name"]: c for c in report2["checks"]}
        self.assertFalse(by_name2["ares_auth_dqd_result"]["passed"])
        self.assertIn("unsafe", by_name2["ares_auth_dqd_result"]["detail"])

    def test_validate_shiny_path_rejects_traversal_and_malformed_paths(self) -> None:
        self.assertEqual(verifier.validate_shiny_path("/ares/shiny"), "/ares/shiny/")
        for bad in ("", "/", "shiny/", "//evil.example/shiny/", "/ares/../shiny/", "/shiny/?a=1", "/shiny/#frag"):
            with self.assertRaises(ValueError, msg=bad):
                verifier.validate_shiny_path(bad)

    def test_empty_vocab_search_fails_verification(self) -> None:
        _MockOmopVreHandler.return_empty_vocab = True
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "jwt-ok", "ARES_SESSION_COOKIE": ""}),
            patch("sys.stdout", buf),
        ):
            rc = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc, 1)
        report = json.loads(buf.getvalue())
        failed = {c["name"] for c in report["checks"] if not c["passed"]}
        self.assertEqual(failed, {"webapi_auth_vocab_search"})

    def test_require_dqd_and_require_auth_fail_when_credentials_missing(self) -> None:
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": ""}),
            patch("sys.stdout", buf),
        ):
            rc = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--require-dqd",
                "--json",
            ])
        self.assertEqual(rc, 1)
        report = json.loads(buf.getvalue())
        failed = {c["name"] for c in report["checks"] if not c["passed"]}
        self.assertEqual(failed, {"ares_auth_credentials"})

        buf2 = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": ""}),
            patch("sys.stdout", buf2),
        ):
            rc2 = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--require-auth",
                "--json",
            ])
        self.assertEqual(rc2, 1)
        report2 = json.loads(buf2.getvalue())
        failed2 = {c["name"] for c in report2["checks"] if not c["passed"]}
        self.assertEqual(failed2, {"webapi_auth_credentials", "ares_auth_credentials"})

    def test_refuses_sending_credentials_over_plaintext_http_by_default(self) -> None:
        with patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "jwt-ok", "ARES_SESSION_COOKIE": ""}):
            with self.assertRaises(ValueError):
                verifier.main(["--base-url", f"http://127.0.0.1:{self.port}"])

    def test_validate_origin_rejects_credentials_and_paths(self) -> None:
        with self.assertRaises(ValueError):
            verifier.validate_origin("https://u:p@omop.example.org")
        with self.assertRaises(ValueError):
            verifier.validate_origin("https://omop.example.org/WebAPI")


if __name__ == "__main__":
    unittest.main()
