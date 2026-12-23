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
    ares_index_payload: object = None
    dq_checks_payload: list[object] | None = None
    user_me_payload: dict[str, object] | None = None
    shiny_returns_ares_spa = False
    redirect_location_override: str | None = None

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
            payload = (
                self.user_me_payload
                if self.user_me_payload is not None
                else {"user": {"id": 1, "login": "aaf:alice@uni.example.org", "name": "Alice"}, "authz": {}}
            )
            self._send(200, json.dumps(payload).encode())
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
                if self.path == "/ares/" or self.shiny_returns_ares_spa:
                    html = b"<!doctype html><html><head><title>Ares</title></head><body>Ares SPA</body></html>"
                else:
                    html = (
                        b'<!doctype html><html><head>'
                        b'<script type="application/shiny-singletons"></script>'
                        b'<script src="shiny-javascript-1.13.0/shiny.min.js"></script>'
                        b'</head><body>Shiny App</body></html>'
                    )
                self._send(200, html, ctype="text/html")
                return
            if "text/html" in accept:
                if self.redirect_location_override is not None:
                    loc = self.redirect_location_override
                else:
                    target = {
                        "/ares/": "%2Fares%2F",
                        "/shiny/": "%2Fshiny%2F",
                        "/ares/shiny/": "%2Fares%2Fshiny%2F",
                    }[self.path]
                    host = self.headers.get("Host") or "127.0.0.1"
                    loc = f"http://{host}/jh-auth/ares-login?next={target}"
                self._send(302, b"", ctype="text/plain", extra={"Location": loc})
                return
            self._send(401, b'{"error":"unauthorized"}')
            return

        if self.path == "/ares/data/index.json":
            if self.valid_cookie not in cookie:
                self._send(401, b'{"error":"unauthorized"}')
                return
            payload = (
                self.ares_index_payload
                if self.ares_index_payload is not None
                else {"sources": [{"cdm_source_key": "OMOP_CDM_V55", "releases": [{"release_id": "20261223"}]}]}
            )
            self._send(200, json.dumps(payload).encode())
            return

        if self.path in (
            "/ares/data/OMOP_CDM_V55/20261223/dq-result.json",
            "/ares/data/SCIGET_SYNTHETIC_CDM/20260825/dq-result.json",
            "/ares/data/SCIGET_SYNTHETIC_CDM/20260901/dq-result.json",
            "/ares/data/LONG_SOURCE_KEY_WITH_OVER/20261223/dq-result.json",
            "/ares/data/LONG_SOURCE_KEY_WITH_OVER_25_CHARS/20261223/dq-result.json",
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
        _MockOmopVreHandler.user_me_payload = None
        _MockOmopVreHandler.shiny_returns_ares_spa = False
        _MockOmopVreHandler.redirect_location_override = None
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
                {
                    "cdm_source_key": "SCIGET_SYNTHETIC_CDM",
                    "releases": [{"release_id": "20260901"}, {"release_id": "20260825"}],
                },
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
        self.assertIn("SCIGET_SYNTHETIC_CDM/20260901/dq-result.json", by_name["ares_auth_dqd_result"]["detail"])
        self.assertIn("is_errors=0", by_name["ares_auth_dqd_result"]["detail"])

    def test_ares_shiny_fallback_to_ares_spa_fails_shiny_auth_check(self) -> None:
        _MockOmopVreHandler.shiny_returns_ares_spa = True
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": "sess-ok"}),
            patch("sys.stdout", buf),
        ):
            rc = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "OMOP_CDM_V55",
                "--check-shiny",
                "--shiny-path", "/ares/shiny/",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc, 1)
        report = json.loads(buf.getvalue())
        by_name = {c["name"]: c for c in report["checks"]}
        self.assertFalse(by_name["shiny_auth_html"]["passed"])
        self.assertIn("shiny_assets=False", by_name["shiny_auth_html"]["detail"])

    def test_dqd_fails_when_source_key_missing_and_supports_override_and_truncation(self) -> None:
        _MockOmopVreHandler.ares_index_payload = {
            "sources": [{"cdm_source_key": "OTHER_SOURCE", "releases": [{"release_id": "20250101"}]}]
        }
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": "sess-ok"}),
            patch("sys.stdout", buf),
        ):
            rc = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "WANTED_SOURCE",
                "--require-dqd",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc, 1)
        report = json.loads(buf.getvalue())
        by_name = {c["name"]: c for c in report["checks"]}
        self.assertFalse(by_name["ares_auth_dqd_result"]["passed"])
        self.assertIn("OTHER_SOURCE", by_name["ares_auth_dqd_result"]["detail"])

        # Exact match wins over 25-char truncated match even when truncated appears first.
        _MockOmopVreHandler.ares_index_payload = {
            "sources": [
                {"cdm_source_key": "LONG_SOURCE_KEY_WITH_OVER", "releases": [{"release_id": "20250101"}]},
                {"cdm_source_key": "LONG_SOURCE_KEY_WITH_OVER_25_CHARS", "releases": [{"release_id": "20261223"}]},
            ]
        }
        buf_exact = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": "sess-ok"}),
            patch("sys.stdout", buf_exact),
        ):
            rc_exact = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "LONG_SOURCE_KEY_WITH_OVER_25_CHARS",
                "--require-dqd",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc_exact, 0, buf_exact.getvalue())
        by_name_exact = {c["name"]: c for c in json.loads(buf_exact.getvalue())["checks"]}
        self.assertIn("LONG_SOURCE_KEY_WITH_OVER_25_CHARS/20261223", by_name_exact["ares_auth_dqd_result"]["detail"])

        # Explicit --ares-source-key override and 25-char truncation match both work.
        _MockOmopVreHandler.ares_index_payload = {
            "sources": [{"cdm_source_key": "LONG_SOURCE_KEY_WITH_OVER", "releases": [{"release_id": "20261223"}]}]
        }
        buf2 = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": "sess-ok"}),
            patch("sys.stdout", buf2),
        ):
            rc2 = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "LONG_SOURCE_KEY_WITH_OVER_25_CHARS",
                "--require-dqd",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc2, 0, buf2.getvalue())

        _MockOmopVreHandler.ares_index_payload = {
            "sources": [{"cdm_source_key": "SCIGET_SYNTHETIC_CDM", "releases": [{"release_id": "20260825"}]}]
        }
        buf3 = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": "sess-ok"}),
            patch("sys.stdout", buf3),
        ):
            rc3 = verifier.main([
                "--base-url", f"http://127.0.0.1:{self.port}",
                "--source-key", "DIFFERENT_WEBAPI_KEY",
                "--ares-source-key", "SCIGET_SYNTHETIC_CDM",
                "--require-dqd",
                "--allow-insecure-http-auth",
                "--json",
            ])
        self.assertEqual(rc3, 0, buf3.getvalue())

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

    def test_dqd_is_error_variants_and_unsafe_release_id_fail_closed(self) -> None:
        # Clean values: False, 0, 0.0, "0", "false".
        self.assertEqual(
            verifier._count_dqd_errors([
                {"isError": False},
                {"isError": 0},
                {"isError": 0.0},
                {"isError": "0"},
                {"isError": "false"},
            ]),
            0,
        )
        # Error / unknown / missing / non-dict values all count as errors.
        bad_rows: list[object] = [
            {"isError": True},
            {"isError": 1},
            {"isError": -1},
            {"isError": float("nan")},
            {"isError": "1"},
            {"isError": "1.0"},
            {"isError": "true"},
            {"isError": "yes"},
            {"isError": "T"},
            {"isError": "NaN"},
            {"isError": None},
            {"isError": []},
            {"checkName": "missingIsError"},
            None,
            "not-a-dict",
        ]
        self.assertEqual(verifier._count_dqd_errors(bad_rows), len(bad_rows))

        _MockOmopVreHandler.dq_checks_payload = [
            {"checkName": "cdmTable", "isError": 0},
            {"checkName": "brokenSql", "isError": None},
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

        # Unsafe release_id on a matching source must fail closed without making a traversal request.
        _MockOmopVreHandler.dq_checks_payload = None
        _MockOmopVreHandler.ares_index_payload = {
            "sources": [{"cdm_source_key": "OMOP_CDM_V55", "releases": [{"release_id": "../../secret"}]}]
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

    def test_malformed_index_and_bad_login_redirects_fail_without_crashing(self) -> None:
        # Malformed top-level JSON list in index.json must fail cleanly with JSON report intact.
        _MockOmopVreHandler.ares_index_payload = ["not", "an", "object"]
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
        self.assertFalse(by_name["ares_auth_index_json"]["passed"])
        self.assertFalse(by_name["ares_auth_dqd_result"]["passed"])

        # Bad redirect host, path, or traversal in next= must fail closed.
        _MockOmopVreHandler.ares_index_payload = None
        for bad_loc in (
            "https://evil.example/jh-auth/ares-login?next=%2Fshiny%2F",
            f"http://127.0.0.1:{self.port}/x/jh-auth/ares-login-evil?next=%2Fshiny%2F",
            f"http://127.0.0.1:{self.port}/jh-auth/ares-login?next=%2Fshiny%2F..%2F..%2Fatlas",
            f"http://127.0.0.1:{self.port}/jh-auth/ares-login?next=%2Fother%2F",
        ):
            _MockOmopVreHandler.redirect_location_override = bad_loc
            buf2 = io.StringIO()
            with (
                patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "", "ARES_SESSION_COOKIE": ""}),
                patch("sys.stdout", buf2),
            ):
                rc2 = verifier.main([
                    "--base-url", f"http://127.0.0.1:{self.port}",
                    "--check-shiny",
                    "--json",
                ])
            self.assertEqual(rc2, 1, bad_loc)
            by_name2 = {c["name"]: c for c in json.loads(buf2.getvalue())["checks"]}
            self.assertFalse(by_name2["shiny_unauth_browser_redirect"]["passed"], bad_loc)

    def test_webapi_user_me_supports_both_nested_v3_and_top_level_login(self) -> None:
        self.assertEqual(verifier._extract_webapi_login({"user": {"id": 1, "login": "stebo85"}}), "stebo85")
        self.assertEqual(verifier._extract_webapi_login({"login": "legacy-user"}), "legacy-user")
        self.assertEqual(verifier._extract_webapi_login({"user": {"login": "   "}}), "")
        self.assertEqual(verifier._extract_webapi_login(["not-a-dict"]), "")
        # HTTPS redirect downgrade to HTTP must be rejected.
        self.assertFalse(
            verifier._is_valid_login_redirect(
                302,
                "http://omop.example.org/jh-auth/ares-login?next=%2Fares%2F",
                expected_scheme="https",
                expected_netloc="omop.example.org",
                expected_next_path="/ares/",
            )
        )
        self.assertTrue(
            verifier._is_valid_login_redirect(
                302,
                "https://omop.example.org/jh-auth/ares-login?next=%2Fares%2F",
                expected_scheme="https",
                expected_netloc="omop.example.org",
                expected_next_path="/ares/",
            )
        )

    def test_validate_shiny_path_rejects_traversal_and_malformed_paths(self) -> None:
        self.assertEqual(verifier.validate_shiny_path("/ares/shiny"), "/ares/shiny/")
        for bad in (
            "",
            "/",
            "shiny/",
            "//evil.example/shiny/",
            "/ares/../shiny/",
            "/ares/%2e%2e/shiny/",
            "/shiny/?a=1",
            "/shiny/#frag",
        ):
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
