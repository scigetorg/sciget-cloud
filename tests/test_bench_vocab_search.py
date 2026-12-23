"""Unit tests for scripts/omop/bench_vocab_search.py."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "omop"))

import bench_vocab_search as bench  # noqa: E402


class _MockWebAPIHandler(BaseHTTPRequestHandler):
    expected_token = "test-jwt-123"
    artificial_delay_s = 0.0

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/WebAPI/vocabulary/TEST_CDM/search":
            self.send_response(404)
            self.end_headers()
            return
        if self.headers.get("Authorization") != f"Bearer {self.expected_token}":
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"message":"Unauthorized"}')
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        if self.artificial_delay_s:
            time.sleep(self.artificial_delay_s)
        query = body.get("QUERY", "")
        resp = [{"CONCEPT_ID": 192671, "CONCEPT_NAME": f"Match for {query}"}]
        raw = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class BenchVocabSearchTests(unittest.TestCase):
    def setUp(self) -> None:
        _MockWebAPIHandler.artificial_delay_s = 0.0
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockWebAPIHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_training_smoke_requires_anonymous_denial_and_both_searches(self):
        args = ["--base-url", f"http://127.0.0.1:{self.port}/WebAPI",
                "--source-key", "TEST_CDM", "--smoke-test"]
        with patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": _MockWebAPIHandler.expected_token}):
            self.assertEqual(bench.main(args), 0)
            for failure in [(False, 1, 0, "HTTP 500"), (True, 1, 0, None)]:
                with patch.object(bench, "run_webapi_query", side_effect=[
                    (False, 1, 0, "HTTP 401"), (True, 1, 1, None), failure,
                ]) as query:
                    self.assertEqual(bench.main(args), 1)
                    self.assertEqual([call.args[1] for call in query.call_args_list],
                                     ["aspirin", "aspirin", "diabetes"])

    def test_webapi_benchmark_pass_and_json_output(self) -> None:
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "test-jwt-123"}),
            patch("sys.stdout", buf),
        ):
            rc = bench.main([
                "--base-url", f"http://127.0.0.1:{self.port}/WebAPI",
                "--source-key", "TEST_CDM",
                "--concurrency", "1,4",
                "--requests-per-worker", "3",
                "--warmup", "1",
                "--p95-threshold-ms", "2000",
                "--json",
                "--fail-on-threshold",
            ])
        self.assertEqual(rc, 0)
        report = json.loads(buf.getvalue())
        self.assertEqual(len(report["results"]), 2)
        self.assertEqual(report["results"][0]["ok"], 3)
        self.assertEqual(report["results"][1]["ok"], 12)
        self.assertEqual(report["results"][1]["errors"], 0)
        self.assertEqual(report["results"][1]["status"], "PASS")
        self.assertIn("PASS", report["recommendation"])

    def test_webapi_benchmark_triggers_threshold_and_auth_error(self) -> None:
        _MockWebAPIHandler.artificial_delay_s = 0.03
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "test-jwt-123"}),
            patch("sys.stdout", buf),
        ):
            rc = bench.main([
                "--base-url", f"http://127.0.0.1:{self.port}/WebAPI",
                "--source-key", "TEST_CDM",
                "--concurrency", "2",
                "--requests-per-worker", "2",
                "--warmup", "0",
                "--p95-threshold-ms", "5",
                "--json",
                "--fail-on-threshold",
            ])
        self.assertEqual(rc, 1)
        report = json.loads(buf.getvalue())
        self.assertEqual(report["results"][0]["status"], "TRIGGER_SOLR_HECATE")

        # Unauthorized token fails closed with HTTP 401.
        buf2 = io.StringIO()
        with (
            patch.dict("os.environ", {"WEBAPI_BEARER_TOKEN": "wrong"}),
            patch("sys.stdout", buf2),
        ):
            rc2 = bench.main([
                "--base-url", f"http://127.0.0.1:{self.port}/WebAPI",
                "--source-key", "TEST_CDM",
                "--concurrency", "1",
                "--requests-per-worker", "1",
                "--warmup", "0",
                "--json",
                "--fail-on-threshold",
            ])
        self.assertEqual(rc2, 1)
        report2 = json.loads(buf2.getvalue())
        self.assertEqual(report2["results"][0]["status"], "ERROR")
        self.assertIn("HTTP 401", report2["results"][0]["error_breakdown"])

    def test_rejects_embedded_credentials_in_url(self) -> None:
        with self.assertRaises(ValueError):
            bench.validate_base_url("https://user:pass@omop.example.org/WebAPI")

    def test_postgres_mode_pipes_sql_via_stdin(self) -> None:
        seen: dict[str, object] = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            seen["input"] = kwargs.get("input")
            return type("P", (), {"returncode": 0, "stdout": "12\n", "stderr": ""})()

        with patch("subprocess.run", side_effect=fake_run):
            ok, ms, hits, err = bench.run_postgres_query("psql", "vocab", "hemorrhage", 5.0)
        self.assertTrue(ok)
        self.assertEqual(hits, 12)
        self.assertIsNone(err)
        self.assertNotIn("-c", seen["cmd"])
        self.assertIn("q=hemorrhage", seen["cmd"])
        self.assertIn(":'q'", str(seen["input"]))

    def test_rejects_empty_results_and_invalid_json_shape(self) -> None:
        class _EmptyHandler(BaseHTTPRequestHandler):
            payload = b"[]"

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(self.payload)))
                self.end_headers()
                self.wfile.write(self.payload)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _EmptyHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/WebAPI/vocabulary/TEST_CDM/search"
            ok, _, hits, err = bench.run_webapi_query(url, "hemorrhage", "", 5.0, None, min_hits=1)
            self.assertFalse(ok)
            self.assertEqual(hits, 0)
            self.assertIn("insufficient concept hits", err or "")

            _EmptyHandler.payload = b'{"unexpected": true}'
            ok2, _, _, err2 = bench.run_webapi_query(url, "hemorrhage", "", 5.0, None, min_hits=1)
            self.assertFalse(ok2)
            self.assertIn("Invalid response shape", err2 or "")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
