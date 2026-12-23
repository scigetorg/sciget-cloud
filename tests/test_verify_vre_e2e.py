"""Unit tests for scripts/omop/verify_vre_e2e.py."""

from __future__ import annotations

import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "omop"))

import verify_vre_e2e as verifier  # noqa: E402


# Output of AresIndexer 0.2.0 buildNetworkIndex, set_person_total (ares_checks.R)
# and set_cohort_counts (ares_cohorts.R) for a demo source. The older CDM release
# had its DQD rerun last, so AresIndexer lists it first.
ARES_INDEX = {"sources": [{
    "releases": [
        {"release_name": "2025-08-25", "release_id": "20250825", "cdm_version": "5.5",
         "vocabulary_version": "v5", "dqd_version": "2.9.1", "count_data_quality_issues": 2,
         "count_data_quality_checks": 4, "dqd_execution_date": "2027-01-05", "count_person": 10,
         "obs_period_start": "2020-01", "obs_period_end": "2021-01", "count_cohorts": 0},
        {"release_name": "2026-08-25", "release_id": "20260825", "cdm_version": "5.5",
         "vocabulary_version": "v5", "dqd_version": "2.9.1", "count_data_quality_issues": 2,
         "count_data_quality_checks": 4, "dqd_execution_date": "2026-12-23", "count_person": 2694,
         "obs_period_start": "2020-01", "obs_period_end": "2021-01", "count_cohorts": 2},
    ],
    "cdm_source_name": "Demo", "cdm_source_abbreviation": "DEMO CDM", "cdm_source_key": "DEMO_CDM",
    "cdm_holder": "h", "source_description": "d", "count_releases": 2,
    "average_update_interval_days": "n/a",
}]}


def _dqd_row(name: str, table: str, **values: object) -> dict[str, object]:
    return {
        "executionTime": "0.1 secs", "queryText": "SELECT 1", "checkName": name, "checkLevel": "TABLE",
        "checkDescription": "demo", "cdmTableName": table, "sqlFile": "x.sql", "category": "Conformance",
        "subcategory": "Relational", "context": "Verification", "checkId": f"{name}_{table}".lower(),
        "failed": 0, "passed": 0, "isError": 0, "notApplicable": 0, "thresholdValue": 0, **values,
    }


# DataQualityDashboard 2.9.1 output: jsonlite wraps top-level scalars in arrays
# and drops NA cells. A missing table is a finding (isError 0) with error text.
DQD_RESULT = {
    "startTimestamp": ["2026-12-23 11:46:28"], "endTimestamp": ["2026-12-23 11:46:28"],
    "executionTime": ["1 secs"], "executionTimeSeconds": [1],
    "CheckResults": [
        _dqd_row("cdmTable", "PERSON", passed=1, numViolatedRows=0, pctViolatedRows=0, numDenominatorRows=10),
        _dqd_row("cdmTable", "DEVICE_EXPOSURE", failed=1, error="relation does not exist"),
        _dqd_row("isRequired", "PERSON", failed=1, numViolatedRows=3, pctViolatedRows=0.3, numDenominatorRows=10),
        _dqd_row("isRequired", "DEVICE_EXPOSURE", notApplicable=1,
                 notApplicableReason="Table DEVICE_EXPOSURE does not exist."),
    ],
    "Metadata": [{"cdmSourceName": "Demo", "cdmSourceAbbreviation": "DEMO CDM", "cdmReleaseDate": "2026-08-25",
                  "cdmVersion": "5.5", "dqdVersion": "2.9.1"}],
    "Overview": {"countTotal": [4], "countPassed": [2], "countErrorFailed": [1], "countThresholdFailed": [1],
                 "countOverallFailed": [2]},
}

# Files written by write_cohort_reports in charts/omop/files/ares_cohorts.R.
COHORT_CSVS = {
    "cohort_index": """\
"cohort_id","cohort_name","cohort_subjects"
"7","A ""quoted"", name","200"
"100000","Second","100000"
""",
    "cohort_characterization": """\
"cohort_id","cohort_name","covariate_name","concept_id","analysis_name","domain_id","temporal_choice","mean","sd"
"7","A ""quoted"", name","gender = MALE","8507","DemographicsGender","Demographics","","0.25","0.433013"
"7","A ""quoted"", name","gender = FEMALE","8532","DemographicsGender","Demographics","","0.75","0.433013"
""",
    "cohort_temporal_covariate_distribution": """\
"cohort_id","cohort_name","covariate_name","mean","sd","min_value","p_10_value","p_25_value","median_value","p_75_value","p_90_value","max_value"
"7","A ""quoted"", name","observation time (days) prior to index","1000.5","3","1","2","3","4","5","6","7"
""",
    "cohort_index_event_breakdown": """\
"cohort_id","concept_id","concept_name","domain_field","vocabulary_id","subject_count","concept_count"
""",
}
LATEST = "/ares/data/DEMO_CDM/20260825/"
# Shared so that each mock request does not reload the system CA store.
TLS = ssl.create_default_context()


class _MockOmopVreHandler(BaseHTTPRequestHandler):
    valid_token = "jwt-ok"
    valid_cookie = "__Host-omop_ares_session=sess-ok"
    return_empty_vocab = False
    ares_index_payload: object = None
    dq_checks_payload: list[object] | None = None
    user_me_payload: dict[str, object] | None = None
    shiny_returns_ares_spa = False
    redirect_location_override: str | None = None
    # Path -> (status, body, extra headers) for everything under /ares/data/.
    ares_files: dict[str, tuple[int, bytes, dict[str, str]]] = {}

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

        if self.path == "/ares/data/index.json" and (self.ares_index_payload is not None or self.dq_checks_payload is not None):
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

        if self.path in self.ares_files:
            if self.valid_cookie not in cookie:
                self._send(401, b'{"error":"unauthorized"}')
                return
            status, body, extra = self.ares_files[self.path]
            self._send(status, body, extra=extra)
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
        _MockOmopVreHandler.ares_files = {}
        self.index = copy.deepcopy(ARES_INDEX)
        self.latest = self.index["sources"][0]["releases"][1]
        self.dqd = copy.deepcopy(DQD_RESULT)
        self.serve("/ares/data/index.json", self.index)
        self.serve(LATEST + "dq-result.json", self.dqd)
        for name, text in COHORT_CSVS.items():
            self.serve(f"{LATEST}{name}.csv", text)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockOmopVreHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def serve(self, path: str, content: object, status: int = 200, **extra: str) -> None:
        body = content if isinstance(content, (bytes, str)) else json.dumps(content)
        _MockOmopVreHandler.ares_files[path] = (status, body.encode() if isinstance(body, str) else body, extra)

    def ares_check(self, name: str, **kwargs: object) -> verifier.CheckResult:
        results = verifier.run_checks(
            f"http://127.0.0.1:{self.port}", source_key=kwargs.pop("source_key", "DEMO_CDM"), ares_cookie="sess-ok",
            allow_insecure_http_auth=True, ssl_context=TLS, **kwargs,
        )
        return next(r for r in results if r.name == name)

    def dqd_check(self, **kwargs: object) -> verifier.CheckResult:
        return self.ares_check("ares_auth_dqd_result", require_dqd=True, **kwargs)

    def cohort_check(self, **kwargs: object) -> verifier.CheckResult:
        return self.ares_check("ares_auth_cohort_reports", check_ares_cohorts=True, **kwargs)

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
                "--check-ares-cohorts",
                "--ares-source-key", "DEMO_CDM",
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
        self.assertIn("ares_auth_cohort_reports", names)
        self.assertNotIn("jwt-ok", buf.getvalue())
        self.assertNotIn("sess-ok", buf.getvalue())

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
        self.assertEqual(verifier._extract_webapi_login({"user": {"id": 1, "login": "alice"}}), "alice")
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
        for url in ("ftp://user:hunter2@omop.example.org", "https://user:hunter2@omop.example.org/x",
                    "https://omop.example.org?token=hunter2", "https://omop.example.org#hunter2"):
            with self.subTest(url=url), self.assertRaises(ValueError) as ctx:
                verifier.validate_origin(url)
            self.assertNotIn("hunter2", str(ctx.exception))

    # --- Release selection ------------------------------------------------

    def test_dqd_uses_newest_release_even_when_listed_last(self) -> None:
        # Only the newest release is served, so an older pick would be a 404.
        result = self.dqd_check()
        self.assertTrue(result.passed, result.detail)
        self.assertIn("DEMO_CDM/20260825/", result.detail)

    def test_newest_release_without_a_report_does_not_fall_back(self) -> None:
        self.serve("/ares/data/DEMO_CDM/20250825/dq-result.json", self.dqd)
        del _MockOmopVreHandler.ares_files[LATEST + "dq-result.json"]
        result = self.dqd_check()
        self.assertFalse(result.passed)
        self.assertIn("20260825/dq-result.json -> HTTP 404", result.detail)

    def test_several_sources_need_an_exact_match(self) -> None:
        other = copy.deepcopy(self.index["sources"][0])
        other["cdm_source_key"] = "OTHER"
        self.index["sources"].insert(0, other)
        self.serve("/ares/data/index.json", self.index)
        self.assertIn("--ares-source-key", self.dqd_check(source_key="MISSING").detail)
        self.assertFalse(self.dqd_check(source_key="MISSING").passed)
        self.assertTrue(self.dqd_check(ares_source_key="DEMO_CDM").passed)
        # --source-key is used when it names one of them.
        other["cdm_source_key"] = "OMOP_CDM_V55"
        self.serve("/ares/data/index.json", self.index)
        self.serve("/ares/data/OMOP_CDM_V55/20260825/dq-result.json", self.dqd)
        self.assertIn("OMOP_CDM_V55/", self.dqd_check(source_key="OMOP_CDM_V55").detail)

    def test_explicit_ares_source_must_exist(self) -> None:
        self.assertFalse(self.dqd_check(ares_source_key="MISSING").passed)

    def test_source_key_is_quoted_as_one_path_segment(self) -> None:
        self.index["sources"][0]["cdm_source_key"] = "DEMO_(v5.5)?x#y"
        self.serve("/ares/data/index.json", self.index)
        self.serve("/ares/data/DEMO_%28v5.5%29%3Fx%23y/20260825/dq-result.json", self.dqd)
        result = self.dqd_check(ares_source_key="DEMO_(v5.5)?x#y")
        self.assertTrue(result.passed, result.detail)

    def test_bad_index_entries_fail_cleanly(self) -> None:
        source = self.index["sources"][0]
        cases = {
            "no releases": {"sources": [{**source, "releases": []}]},
            "invalid newest": {"sources": [{**source, "releases": [*source["releases"], {"release_id": "20261332"}]}]},
            "null release": {"sources": [{**source, "releases": [None]}]},
            "traversal": {"sources": [{**source, "cdm_source_key": "../../WebAPI"}]},
            "dot segment": {"sources": [{**source, "cdm_source_key": ".."}]},
            "null source": {"sources": [None]},
            "no sources": {"sources": []},
            "list document": [],
            "invalid JSON": "<html>",
            "invalid UTF-8": b"\xff\xfe",
        }
        for label, content in cases.items():
            with self.subTest(label):
                self.serve("/ares/data/index.json", content)
                self.assertFalse(self.dqd_check().passed)
                self.assertFalse(self.cohort_check().passed)

    # --- DQD --------------------------------------------------------------

    def test_quality_findings_are_reported_but_pass(self) -> None:
        result = self.dqd_check()
        self.assertTrue(result.passed)
        self.assertIn("checks=4, applicable=3, execution_errors=0, quality_findings=2", result.detail)

    def test_execution_errors_fail_without_echoing_error_text(self) -> None:
        self.dqd["CheckResults"][2].update(failed=0, isError=1, error="deadlock on db-internal-host")
        self.serve(LATEST + "dq-result.json", self.dqd)
        result = self.dqd_check()
        self.assertFalse(result.passed)
        self.assertIn("execution_errors=1, quality_findings=1 (errors in isRequired)", result.detail)
        self.assertNotIn("db-internal-host", result.detail)

    def test_incomplete_dqd_reports_fail(self) -> None:
        row = DQD_RESULT["CheckResults"][0]
        cases = {
            "name only": [{"checkName": "cdmTable"}],
            "no isError": [{k: v for k, v in row.items() if k != "isError"}],
            "null isError": [{**row, "isError": None}],
            "text isError": [{**row, "isError": "0"}],
            "not an object": [row, None],
            "nothing applicable": [{**row, "notApplicable": 1}],
            "empty": [],
            "missing": None,
        }
        for label, checks in cases.items():
            with self.subTest(label):
                self.serve(LATEST + "dq-result.json", {**DQD_RESULT, "CheckResults": checks})
                self.assertFalse(self.dqd_check().passed)
        for content in ("[]", "null", '{"CheckResults": [', b"\xff"):
            with self.subTest(content=content):
                self.serve(LATEST + "dq-result.json", content)
                self.assertFalse(self.dqd_check().passed)

    # --- Cohort reports ---------------------------------------------------

    def test_populated_cohort_reports_pass(self) -> None:
        result = self.cohort_check()
        self.assertTrue(result.passed, result.detail)
        self.assertFalse(result.skipped)
        self.assertIn("cohort_index=2", result.detail)

    def test_missing_cohort_index_is_detected_only_when_asked(self) -> None:
        for name in COHORT_CSVS:
            del _MockOmopVreHandler.ares_files[f"{LATEST}{name}.csv"]
        result = self.cohort_check()
        self.assertFalse(result.passed)
        self.assertIn("DEMO_CDM/20260825: cohort_index.csv: HTTP 404", result.detail)
        self.assertTrue(self.dqd_check().passed)

    def test_valid_reports_without_cohorts_are_a_skip(self) -> None:
        self.latest["count_cohorts"] = 0
        self.serve("/ares/data/index.json", self.index)
        for name, text in COHORT_CSVS.items():
            self.serve(f"{LATEST}{name}.csv", text.splitlines()[0] + "\n")
        result = self.cohort_check()
        self.assertTrue(result.passed, result.detail)
        self.assertTrue(result.skipped)

    def test_indexer_without_cohort_counts_is_supported(self) -> None:
        del self.latest["count_cohorts"]
        self.serve("/ares/data/index.json", self.index)
        self.assertTrue(self.cohort_check().passed)

    def test_suppressed_drilldown_is_a_skip_even_with_a_cohort_index(self) -> None:
        for name in ("cohort_characterization", "cohort_temporal_covariate_distribution"):
            with self.subTest(name):
                self.serve(f"{LATEST}{name}.csv", COHORT_CSVS[name].splitlines()[0] + "\n")
                result = self.cohort_check()
                self.assertTrue(result.passed, result.detail)
                self.assertTrue(result.skipped)
                self.serve(f"{LATEST}{name}.csv", COHORT_CSVS[name])

    def test_broken_cohort_reports_fail(self) -> None:
        index = COHORT_CSVS["cohort_index"]
        header = index.splitlines()[0] + "\n"
        cases = {
            "SPA fallback": ("cohort_index", "<!doctype html><html></html>"),
            "empty file": ("cohort_index", ""),
            "short row": ("cohort_index", header + '"7","Demo"\n'),
            "unclosed quote": ("cohort_index", header + '"7","Demo'),
            "no subjects": ("cohort_index", header + '"7","A","0"\n"100000","B","5"\n'),
            "duplicate ID": ("cohort_index", header + '"7","A","9"\n"7","B","9"\n'),
            "count differs from index.json": ("cohort_index", header + '"7","A","9"\n'),
            "unknown cohort": ("cohort_index_event_breakdown",
                               COHORT_CSVS["cohort_index_event_breakdown"] + '"8","1","x","y","z","9","9"\n'),
            "invalid UTF-8": ("cohort_characterization", b"\xff"),
        }
        for label, (name, content) in cases.items():
            with self.subTest(label):
                self.serve(f"{LATEST}{name}.csv", content)
                result = self.cohort_check()
                self.assertFalse(result.passed)
                self.assertIn(f"{name}.csv", result.detail)
                self.serve(f"{LATEST}{name}.csv", COHORT_CSVS[name])

    def test_cohort_check_requires_a_cookie(self) -> None:
        results = verifier.run_checks(f"http://127.0.0.1:{self.port}", source_key="X", check_ares_cohorts=True)
        failed = [r for r in results if not r.passed]
        self.assertEqual([r.name for r in failed], ["ares_auth_credentials"])
        self.assertIn("--check-ares-cohorts", failed[0].detail)

    # --- Credentials ------------------------------------------------------

    def test_redirects_never_forward_the_cookie(self) -> None:
        seen: list[str] = []

        class Untrusted(_MockOmopVreHandler):
            def do_GET(self) -> None:  # noqa: N802
                seen.append(self.path)
                self._send(200, b"{}")

        other = ThreadingHTTPServer(("127.0.0.1", 0), Untrusted)
        self.addCleanup(other.server_close)
        self.addCleanup(other.shutdown)
        threading.Thread(target=other.serve_forever, args=(0.01,), daemon=True).start()
        target = f"http://127.0.0.1:{other.server_address[1]}/steal"
        self.serve(LATEST + "dq-result.json", "", status=302, Location=target)
        self.serve(LATEST + "cohort_index.csv", "", status=302, Location=target)
        self.assertFalse(self.dqd_check().passed)
        self.assertFalse(self.cohort_check().passed)
        self.assertEqual(seen, [])

    def test_redirect_details_hide_query_values(self) -> None:
        shown = verifier._safe_location("https://u:pw@omop.example.org/jh-auth/ares-login?next=%2Fares%2F&otc=s3cret")
        self.assertEqual(shown, "'https://omop.example.org/jh-auth/ares-login?next=...&otc=...'")

    def test_malformed_credential_is_rejected_without_being_printed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "token")
            path.write_text("s3cret-one\ns3cret-two", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-B", str(REPO_ROOT / "scripts/omop/verify_vre_e2e.py"),
                 "--base-url", "https://omop.invalid", "--token-file", str(path)],
                capture_output=True, text=True, timeout=30,
            )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("error: Credential", proc.stderr)
        self.assertNotIn("s3cret", proc.stdout + proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_protocol_errors_do_not_echo_the_response(self) -> None:
        detail = verifier._error_detail(verifier.HTTPException("s3cret"))
        self.assertNotIn("s3cret", detail)
        with patch.object(verifier, "_http_request", side_effect=verifier.HTTPException("s3cret")):
            results = verifier.run_checks(
                "https://omop.invalid", source_key="X", webapi_token="t", ares_cookie="c",
                check_shiny=True, require_dqd=True, check_ares_cohorts=True,
            )
        self.assertFalse(any(r.passed for r in results))
        self.assertNotIn("s3cret", " ".join(r.detail for r in results))


if __name__ == "__main__":
    unittest.main()
