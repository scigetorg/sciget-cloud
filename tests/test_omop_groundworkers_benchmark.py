import contextlib
import io
import itertools
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts.omop import benchmark_groundworkers as bench
from scripts.omop import check_groundworkers as gw
from scripts.omop import check_workshop_readers as readers

CONFIG = """
[connections.omop_cdm]
dialect = "postgresql+psycopg"
host = "postgres.example.org"
port = 5432
user = "omop_reader"
database_name = "omop_cdm"
[databases.cdm_db]
kind = "cdm"
connection = "omop_cdm"
cdm_schema = "cdm"
vocab_schema = "vocab"
[tools.groundworkers]
cdm_db = "cdm_db"
mcp_transport = "stdio"
"""

# Fake Groundworkers 0.19.1 MCP stdio server exercising all read-only omop_graph tools.
MOCK_BENCH_SERVER = r"""
import json, os, sys

mode = sys.argv[1]  # starter | full | minimal_tools | miss | backend_fail | unsafe | fulltext_ok | malformed_neg | malformed_pos | malformed_status_and_tsvector | status_consistency_and_leak | nav_batch_nomatch | nav_batch_contradictory_partial | nav_batch_mixed_ok | nav_batch_mixed_partial | nav_batch_missing_status
assert not set(os.environ).intersection({"API_KEY", "OPENAI_API_KEY", "PGPASSWORD"})
print("secret-stderr-marker-do-not-print", file=sys.stderr, flush=True)

CONCEPTS = {
    1112807: {
        "concept_id": 1112807,
        "concept_name": "aspirin" if mode == "full" else "Aspirin",
        "vocabulary_id": "RxNorm",
        "domain_id": "Drug",
        "concept_code": "1191",
        "concept_class_id": "Ingredient",
        "standard_concept": True,
    },
    19059056: {
        "concept_id": 19059056,
        "concept_name": "Aspirin 81 MG Oral Tablet",
        "vocabulary_id": "RxNorm",
        "domain_id": "Drug",
        "concept_code": "243670",
        "concept_class_id": "Clinical Drug",
        "standard_concept": True,
    },
    192671: {
        "concept_id": 192671,
        "concept_name": "Gastrointestinal hemorrhage",
        "vocabulary_id": "SNOMED",
        "domain_id": "Condition",
        "concept_code": "74474003",
        "concept_class_id": "Clinical Finding",
        "standard_concept": True,
    },
    372328: {
        "concept_id": 372328,
        "concept_name": "Otitis media",
        "vocabulary_id": "SNOMED",
        "domain_id": "Condition",
        "concept_code": "65363002",
        "concept_class_id": "Clinical Finding",
        "standard_concept": True,
    },
    1118084: {
        "concept_id": 1118084,
        "concept_name": "celecoxib",
        "vocabulary_id": "RxNorm",
        "domain_id": "Drug",
        "concept_code": "140587",
        "concept_class_id": "Ingredient",
        "standard_concept": True,
    },
    35208414: {
        "concept_id": 35208414,
        "concept_name": "Gastrointestinal hemorrhage, unspecified",
        "vocabulary_id": "ICD10CM",
        "domain_id": "Condition",
        "concept_code": "K92.2",
        "concept_class_id": "4-char billing code",
        "standard_concept": False,
    },
}
if mode == "full":
    CONCEPTS[201826] = {
        "concept_id": 201826,
        "concept_name": "Type 2 diabetes mellitus",
        "vocabulary_id": "SNOMED",
        "domain_id": "Condition",
        "concept_code": "44054006",
        "concept_class_id": "Clinical Finding",
        "standard_concept": True,
    }

ALL_TOOLS = [
    {"name": "system_vocabulary_catalogue", "annotations": {"readOnlyHint": True}},
    {
        "name": "concept_get",
        "inputSchema": {"required": ["concept_id"]},
        "annotations": {"readOnlyHint": mode != "unsafe"},
    },
    {"name": "concept_by_code", "annotations": {"readOnlyHint": True}},
    {"name": "concept_search_exact", "annotations": {"readOnlyHint": True}},
    {"name": "concept_search_normalized", "annotations": {"readOnlyHint": True}},
    {"name": "concept_search_fulltext", "annotations": {"readOnlyHint": True}},
    {"name": "concept_navigate_to_standard", "annotations": {"readOnlyHint": True}},
    {"name": "concept_ground", "annotations": {"readOnlyHint": True}},
    {"name": "concept_candidate_bundle", "annotations": {"readOnlyHint": True}},
]

BY_CODE = {
    ("RxNorm", "1191"): [CONCEPTS[1112807]],
    ("SNOMED", "74474003"): [CONCEPTS[192671]],
    ("ICD10CM", "K92.2"): [CONCEPTS[35208414]],
}
EXACT_MAP = {
    "aspirin": [{"concept_id": 1112807, "match_source": "name"}],
    "gastrointestinal hemorrhage": [{"concept_id": 192671, "match_source": "name"}],
    "sprain of ankle": [{"concept_id": 81151, "match_source": "name"}],
    "fracture of collar bone": [{"concept_id": 4237458, "match_source": "synonym"}],
    "cystic fibrosis (disorder)": [{"concept_id": 441267, "match_source": "synonym"}],
}
MAPS_TO = {
    35208414: [{"concept_id": 192671, "relationship_id": "Maps to"}],
    44923712: [{"concept_id": 1118088, "relationship_id": "Maps to"}],
}
GROUND_MAP = {
    "sinusitis": [{"concept_id": 4283893}, {"concept_id": 4294548}],
    "fracture": [{"concept_id": 4237458}, {"concept_id": 4278672}, {"concept_id": 4142905}],
    "acetaminophen": [{"concept_id": 1125315}, {"concept_id": 1127078}],
}

for line in sys.stdin:
    req = json.loads(line)
    method = req["method"]
    params = req.get("params") or {}
    if method == "notifications/initialized":
        continue
    if method == "initialize":
        result = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "groundworkers"},
        }
    elif method == "tools/list":
        tools = ALL_TOOLS[:2] if mode == "minimal_tools" else ALL_TOOLS
        result = {"tools": tools}
    elif method == "tools/call":
        name = params["name"]
        args = params.get("arguments") or {}
        if name == "system_vocabulary_catalogue":
            vocabs = (
                [{"concept_count": 250000}, {"concept_count": 150000}]
                if mode == "full"
                else [{"concept_count": 400}, {"concept_count": 45}]
            )
            result = {"structuredContent": {"vocabularies": vocabs}}
        elif name == "concept_get":
            cid = args["concept_id"]
            if mode == "backend_fail" and cid == 19059056:
                result = {"isError": True, "structuredContent": {"code": "BACKEND_UNAVAIL"}}
            elif mode == "malformed_neg" and cid == 32020:
                # Malformed empty non-error payload on an absent concept must fail, never pass as abstention.
                result = {"structuredContent": {}}
            elif mode == "malformed_pos" and cid == 1112807:
                # Malformed positive reply (non-int concept_id) must be classified as backend_failure.
                result = {"structuredContent": {"concept_id": "1112807", "concept_name": "Aspirin"}}
            elif mode == "miss" and cid == 32020:
                # Unexpected hit on intentionally absent concept
                result = {"structuredContent": {"concept_id": 32020, "concept_name": "Fake"}}
            elif cid in CONCEPTS:
                result = {"structuredContent": CONCEPTS[cid]}
            else:
                result = {"isError": True, "structuredContent": {"code": "NOT_FOUND"}}
        elif name == "concept_by_code":
            if mode == "malformed_neg" and args.get("concept_code") == "SCIGET-NONEXISTENT-999999":
                result = {"structuredContent": {}}
            else:
                hits = BY_CODE.get((args.get("vocabulary_id"), args.get("concept_code")), [])
                result = {"structuredContent": {"concepts": hits}}
        elif name == "concept_search_exact":
            q = (args.get("query") or "").strip().lower()
            if mode == "malformed_neg" and "nonexistent" in q:
                result = {"structuredContent": {"results": "not-a-list"}}
            elif mode == "malformed_status_and_tsvector" and "nonexistent" in q:
                result = {"structuredContent": {"status": "error", "results": []}}
            elif mode == "status_consistency_and_leak" and "nonexistent" in q:
                # Untrusted marker in status must be rejected AND never leaked in text/JSON output.
                result = {"structuredContent": {"status": "SECRET_STATUS_MARKER_XYZ", "results": []}}
            elif mode == "status_consistency_and_leak" and q == "aspirin":
                # Contradictory payload: status=no_match with non-empty results must be backend_failure.
                result = {"structuredContent": {"status": "no_match", "results": [{"concept_id": 1112807}]}}
            elif mode == "malformed_pos" and q == "aspirin":
                result = {"structuredContent": {"status": "ok", "results": [1112807]}}
            else:
                hits = [] if (mode == "miss" and q == "aspirin") else EXACT_MAP.get(q, [])
                result = {
                    "structuredContent": {
                        "query": args.get("query"),
                        "status": "ok" if hits else "no_match",
                        "results": hits,
                    }
                }
        elif name == "concept_search_normalized":
            q = (args.get("query") or "").strip().lower()
            hits = [{"concept_id": 372328}] if "otitis" in q else []
            result = {"structuredContent": {"status": "ok", "results": hits}}
        elif name == "concept_search_fulltext":
            if mode == "malformed_status_and_tsvector":
                result = {
                    "structuredContent": {
                        "tsvector_available": False,
                        "status": 123,
                        "results": [42],
                    }
                }
            elif mode == "fulltext_ok":
                result = {
                    "structuredContent": {
                        "tsvector_available": True,
                        "status": "ok",
                        "results": [{"concept_id": 192671}],
                    }
                }
            else:
                result = {
                    "structuredContent": {
                        "tsvector_available": False,
                        "status": "ok",
                        "results": [],
                    }
                }
        elif name == "concept_navigate_to_standard":
            if mode == "malformed_pos":
                result = {"structuredContent": {"status": "ok", "results": [{"source_concept_id": 35208414}]}}
            elif mode == "status_consistency_and_leak":
                # 'partial' is not an allowed NavigateToStandardItem status in groundworkers@v0.19.1.
                out = [
                    {
                        "status": "partial",
                        "source_concept_id": cid,
                        "standard_concepts": MAPS_TO.get(cid, []),
                    }
                    for cid in args.get("concept_ids", [])
                ]
                result = {"structuredContent": {"status": "ok", "results": out}}
            elif mode == "nav_batch_nomatch":
                out = [
                    {
                        "status": "no_match",
                        "source_concept_id": cid,
                        "standard_concepts": [],
                    }
                    for cid in args.get("concept_ids", [])
                ]
                result = {"structuredContent": {"status": "no_match", "results": out}}
            elif mode == "nav_batch_contradictory_partial":
                # All items succeeded ("ok") but top-level batch contradicts them with "partial".
                out = [
                    {
                        "status": "ok",
                        "source_concept_id": cid,
                        "standard_concepts": MAPS_TO.get(cid, []),
                    }
                    for cid in args.get("concept_ids", [])
                ]
                result = {"structuredContent": {"status": "partial", "results": out}}
            elif mode in {"nav_batch_mixed_ok", "nav_batch_mixed_partial"}:
                # Mixed ok + no_match items: upstream replies.py emits batch status "ok", never "partial".
                cids = args.get("concept_ids", [])
                out = [
                    {
                        "status": "ok",
                        "source_concept_id": cids[0],
                        "standard_concepts": MAPS_TO.get(cids[0], []),
                    },
                    {
                        "status": "no_match",
                        "source_concept_id": 999999999,
                        "standard_concepts": [],
                    },
                ]
                batch_st = "ok" if mode == "nav_batch_mixed_ok" else "partial"
                result = {"structuredContent": {"status": batch_st, "results": out}}
            elif mode == "nav_batch_missing_status":
                out = [
                    {
                        "status": "ok",
                        "source_concept_id": cid,
                        "standard_concepts": MAPS_TO.get(cid, []),
                    }
                    for cid in args.get("concept_ids", [])
                ]
                result = {"structuredContent": {"results": out}}
            else:
                out = [
                    {
                        "status": "ok",
                        "source_concept_id": cid,
                        "standard_concepts": MAPS_TO.get(cid, []),
                    }
                    for cid in args.get("concept_ids", [])
                ]
                result = {"structuredContent": {"status": "ok", "results": out}}
        elif name == "concept_ground":
            q = (args.get("query") or "").strip().lower()
            result = {
                "structuredContent": {
                    "status": "ok",
                    "results": GROUND_MAP.get(q, []),
                }
            }
        elif name == "concept_candidate_bundle":
            q = (args.get("query") or "").strip().lower()
            cands = [{"concept_id": 1112807}, {"concept_id": 19059056}] if "aspirin" in q else []
            result = {
                "structuredContent": {
                    "status": "ok",
                    "standardized_candidates": cands,
                    "candidate_union": cands,
                }
            }
        else:
            raise AssertionError(f"Unexpected tool {name}")
    else:
        raise AssertionError(f"Unexpected method {method}")
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}), flush=True)
"""


@unittest.skipUnless(os.name == "posix" and sys.version_info >= (3, 11), "Linux desktop")
class GroundworkersModeAndBenchmarkTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.config_path = Path(tmp.name, "omop-config.toml")
        self.config_path.write_text(CONFIG, encoding="utf-8")
        self.env = {
            "OMOP_AGENTS_ENABLE": "1",
            "OMOP_GROUNDWORKERS_TRANSPORT": "stdio",
            "OMOP_GROUNDWORKERS_VERSION": "0.19.1",
            "OMOP_AGENT_ASSETS_DIR": tmp.name,
            "OPENAI_API_KEY": "secret-env-marker-do-not-print",
            "PGPASSWORD": "secret-env-marker-do-not-print",
        }

    def _launcher(self, mode: str):
        return (sys.executable, "-I", "-c", MOCK_BENCH_SERVER, mode)

    def test_checked_in_gold_set_meets_size_and_category_requirements(self):
        starter_queries = bench.load_gold_set(bench.DEFAULT_GOLD_SET, "starter")
        full_queries = bench.load_gold_set(bench.DEFAULT_GOLD_SET, "full")
        self.assertGreaterEqual(len(starter_queries), 20)
        self.assertLessEqual(len(starter_queries), 30)
        self.assertGreaterEqual(len(full_queries), 20)
        self.assertLessEqual(len(full_queries), 30)

        starter_categories = {q["category"] for q in starter_queries}
        self.assertTrue(
            {"exact_id", "code_lookup", "name_search", "synonym_search", "ambiguous_term", "absent_concept"}
            <= starter_categories
        )
        starter_ids = {q["id"] for q in starter_queries}
        self.assertIn("absent-id-32020-starter", starter_ids)
        self.assertNotIn("absent-id-32020-starter", {q["id"] for q in full_queries})
        self.assertIn("id-t2dm-full-vocab", {q["id"] for q in full_queries})

    def test_check_groundworkers_vocab_mode_full_and_starter_guards(self):
        # Full mode without --min-concepts must fail closed BEFORE launching subprocess.
        out_missing = io.StringIO()
        with (
            patch.object(os, "geteuid", return_value=1000),
            patch.object(gw.subprocess, "Popen") as popen,
            contextlib.redirect_stdout(out_missing),
        ):
            code = gw.run(self.env, 5, launcher=self._launcher("full"), vocab_mode="full")
        self.assertEqual(code, 2, out_missing.getvalue())
        self.assertIn("--min-concepts is required", out_missing.getvalue())
        popen.assert_not_called()

        out = io.StringIO()
        with patch.object(os, "geteuid", return_value=1000), contextlib.redirect_stdout(out):
            code = gw.run(
                self.env, 5, launcher=self._launcher("full"), vocab_mode="full", min_concepts=100000
            )
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("400000 concepts", out.getvalue())
        self.assertIn("999999999 is NOT_FOUND", out.getvalue())

        # Full mode rejects starter 445-concept vocabulary.
        out_fail = io.StringIO()
        with patch.object(os, "geteuid", return_value=1000), contextlib.redirect_stdout(out_fail):
            code = gw.run(
                self.env, 5, launcher=self._launcher("starter"), vocab_mode="full", min_concepts=10000
            )
        self.assertEqual(code, 1, out_fail.getvalue())
        self.assertIn("below the --vocab-mode full threshold", out_fail.getvalue())

        # Starter mode rejects --min-concepts.
        out_pre = io.StringIO()
        with patch.object(os, "geteuid", return_value=1000), contextlib.redirect_stdout(out_pre):
            code = gw.run(
                self.env, 5, launcher=self._launcher("starter"), vocab_mode="starter", min_concepts=500
            )
        self.assertEqual(code, 2, out_pre.getvalue())

        # Full mode rejects --min-concepts <= 445.
        out_pre2 = io.StringIO()
        with patch.object(os, "geteuid", return_value=1000), contextlib.redirect_stdout(out_pre2):
            code = gw.run(
                self.env, 5, launcher=self._launcher("full"), vocab_mode="full", min_concepts=445
            )
        self.assertEqual(code, 2, out_pre2.getvalue())

    def test_benchmark_starter_separates_hits_abstentions_and_unsupported_capabilities(self):
        with patch.object(os, "geteuid", return_value=1000):
            code, report = bench.run_benchmark(
                self.env, timeout=5, vocab_mode="starter", launcher=self._launcher("starter")
            )
        self.assertEqual(code, 0, report)
        self.assertEqual(report["benchmark_kind"], "tool-level-retrieval-benchmark")
        self.assertIs(report["llm_connected"], False)
        self.assertIn("NOT LLM mapping accuracy", report["scope_note"])

        summary = report["summary"]
        self.assertEqual(summary["backend_failures"], 0)
        self.assertEqual(summary["retrieval_misses"], 0)
        self.assertEqual(summary["unsupported_capabilities"], 1)  # fulltext tsvector=false
        self.assertEqual(summary["expected_abstentions"], 5)
        self.assertEqual(summary["passed_hits"], summary["total_queries"] - 6)
        self.assertEqual(summary["supported_pass_rate"], 1.0)
        self.assertFalse(report["capabilities"]["llm"]["available"])
        self.assertFalse(report["capabilities"]["embeddings"]["available"])

        rendered = bench.format_report(report)
        self.assertIn("NOT an LLM mapping accuracy claim", rendered)
        self.assertNotIn("secret-stderr-marker", rendered)
        self.assertNotIn("secret-env-marker", rendered)
        self.assertNotIn("secret-stderr-marker", json.dumps(report))

    def test_benchmark_minimal_server_marks_missing_tools_as_unsupported_capability(self):
        with patch.object(os, "geteuid", return_value=1000):
            code, report = bench.run_benchmark(
                self.env, timeout=5, vocab_mode="starter", launcher=self._launcher("minimal_tools")
            )
        self.assertEqual(code, 0, report)
        summary = report["summary"]
        self.assertEqual(summary["backend_failures"], 0)
        self.assertEqual(summary["retrieval_misses"], 0)
        self.assertGreater(summary["unsupported_capabilities"], 10)
        self.assertEqual(summary["passed_hits"], 6)
        self.assertEqual(summary["expected_abstentions"], 3)

        # --require-all-capabilities fails when optional/unexposed tools are missing.
        with patch.object(os, "geteuid", return_value=1000):
            strict_code, _ = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="starter",
                require_all_capabilities=True,
                launcher=self._launcher("minimal_tools"),
            )
        self.assertEqual(strict_code, 1)

    def test_benchmark_full_mode_and_fulltext_supported(self):
        # Full mode without --min-concepts fails closed BEFORE launching subprocess.
        with patch.object(os, "geteuid", return_value=1000), patch.object(gw.subprocess, "Popen") as popen:
            missing_code, missing_report = bench.run_benchmark(
                self.env, timeout=5, vocab_mode="full", launcher=self._launcher("full")
            )
        self.assertEqual(missing_code, 2)
        self.assertEqual(missing_report["status"], "NOT_RUN")
        self.assertIn("--min-concepts is required", missing_report["reason"])
        popen.assert_not_called()

        with patch.object(os, "geteuid", return_value=1000):
            code, report = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="full",
                min_concepts=100000,
                launcher=self._launcher("full"),
            )
        self.assertEqual(code, 0, report)
        by_id = {r["id"]: r for r in report["results"]}
        self.assertEqual(by_id["id-t2dm-full-vocab"]["classification"], "passed_hit")
        self.assertEqual(by_id["capability-fulltext-gi-hemorrhage"]["classification"], "unsupported_capability")

        with patch.object(os, "geteuid", return_value=1000):
            code_ft, report_ft = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="starter",
                require_all_capabilities=True,
                launcher=self._launcher("fulltext_ok"),
            )
        self.assertEqual(code_ft, 0, report_ft)
        self.assertEqual(report_ft["summary"]["unsupported_capabilities"], 0)

    def test_benchmark_classifies_malformed_negative_and_positive_payloads_as_backend_failure(self):
        with patch.object(os, "geteuid", return_value=1000):
            neg_code, neg_report = bench.run_benchmark(
                self.env, timeout=5, vocab_mode="starter", launcher=self._launcher("malformed_neg")
            )
        self.assertEqual(neg_code, 1, neg_report)
        neg_by_id = {r["id"]: r for r in neg_report["results"]}
        self.assertEqual(neg_by_id["absent-id-32020-starter"]["classification"], "backend_failure")
        self.assertEqual(neg_by_id["absent-code-nonexistent"]["classification"], "backend_failure")
        self.assertEqual(neg_by_id["absent-term-nonexistent"]["classification"], "backend_failure")
        self.assertEqual(neg_report["summary"]["backend_failures"], 3)
        self.assertEqual(neg_report["summary"]["expected_abstentions"], 2)

        with patch.object(os, "geteuid", return_value=1000):
            pos_code, pos_report = bench.run_benchmark(
                self.env, timeout=5, vocab_mode="starter", launcher=self._launcher("malformed_pos")
            )
        self.assertEqual(pos_code, 1, pos_report)
        pos_by_id = {r["id"]: r for r in pos_report["results"]}
        self.assertEqual(pos_by_id["id-aspirin-ingredient"]["classification"], "backend_failure")
        self.assertEqual(pos_by_id["exact-name-aspirin"]["classification"], "backend_failure")
        self.assertEqual(pos_by_id["map-icd10cm-k922-to-standard"]["classification"], "backend_failure")
        self.assertEqual(pos_by_id["map-ndc-celecoxib-to-standard"]["classification"], "backend_failure")
        self.assertEqual(pos_report["summary"]["backend_failures"], 4)

    def test_benchmark_rejects_error_status_empty_results_and_malformed_tsvector_payload(self):
        with patch.object(os, "geteuid", return_value=1000):
            code, report = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="starter",
                launcher=self._launcher("malformed_status_and_tsvector"),
            )
        self.assertEqual(code, 1, report)
        by_id = {r["id"]: r for r in report["results"]}
        # {"status": "error", "results": []} must be backend_failure, NOT expected_abstention.
        self.assertEqual(by_id["absent-term-nonexistent"]["classification"], "backend_failure")
        # {"tsvector_available": False, "status": 123, "results": [42]} must be backend_failure,
        # NOT unsupported_capability.
        self.assertEqual(by_id["capability-fulltext-gi-hemorrhage"]["classification"], "backend_failure")
        self.assertEqual(report["summary"]["backend_failures"], 2)
        self.assertEqual(report["summary"]["unsupported_capabilities"], 0)

    def test_benchmark_redacts_untrusted_status_and_checks_per_tool_status_consistency(self):
        with patch.object(os, "geteuid", return_value=1000):
            code, report = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="starter",
                launcher=self._launcher("status_consistency_and_leak"),
            )
        self.assertEqual(code, 1, report)
        by_id = {r["id"]: r for r in report["results"]}
        # Untrusted status value rejected as backend_failure and NEVER echoed in text or JSON.
        self.assertEqual(by_id["absent-term-nonexistent"]["classification"], "backend_failure")
        # status="no_match" with non-empty results rejected as backend_failure.
        self.assertEqual(by_id["exact-name-aspirin"]["classification"], "backend_failure")
        # status="partial" on a concept_navigate_to_standard item rejected as backend_failure.
        self.assertEqual(by_id["map-icd10cm-k922-to-standard"]["classification"], "backend_failure")
        self.assertEqual(by_id["map-ndc-celecoxib-to-standard"]["classification"], "backend_failure")
        self.assertEqual(report["summary"]["backend_failures"], 4)

        rendered = bench.format_report(report)
        self.assertNotIn("SECRET_STATUS_MARKER_XYZ", rendered)
        self.assertNotIn("SECRET_STATUS_MARKER_XYZ", json.dumps(report))

    def test_benchmark_navigation_batch_status_consistency(self):
        # (a) Valid all-unmatched no_match batch classifies normally as retrieval_miss (not backend_failure)
        # on hit queries, and expected_abstention on abstention queries.
        with patch.object(os, "geteuid", return_value=1000):
            code_nm, report_nm = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="starter",
                launcher=self._launcher("nav_batch_nomatch"),
            )
        self.assertEqual(code_nm, 1, report_nm)
        by_id_nm = {r["id"]: r for r in report_nm["results"]}
        self.assertEqual(by_id_nm["map-icd10cm-k922-to-standard"]["classification"], "retrieval_miss")
        self.assertEqual(by_id_nm["map-ndc-celecoxib-to-standard"]["classification"], "retrieval_miss")
        self.assertEqual(report_nm["summary"]["backend_failures"], 0)
        self.assertEqual(report_nm["summary"]["retrieval_misses"], 2)

        with tempfile.TemporaryDirectory() as tmp:
            abstention_gold = Path(tmp, "nav_abstention.json")
            abstention_gold.write_text(
                json.dumps({
                    "queries": [{
                        "id": "nav-expected-nomatch",
                        "category": "absent_concept",
                        "vocab_modes": ["starter"],
                        "tool": "concept_navigate_to_standard",
                        "arguments": {"concept_ids": [35208414]},
                        "expected_outcome": "abstention",
                    }]
                }),
                encoding="utf-8",
            )
            with patch.object(os, "geteuid", return_value=1000):
                code_abs, report_abs = bench.run_benchmark(
                    self.env,
                    timeout=5,
                    vocab_mode="starter",
                    gold_set_path=abstention_gold,
                    launcher=self._launcher("nav_batch_nomatch"),
                )
        self.assertEqual(code_abs, 0, report_abs)
        self.assertEqual(report_abs["results"][0]["classification"], "expected_abstention")
        self.assertEqual(report_abs["summary"]["backend_failures"], 0)

        # (b) Contradictory "partial" batch where all items succeeded -> backend_failure (exit 1).
        with patch.object(os, "geteuid", return_value=1000):
            code_bad, report_bad = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="starter",
                launcher=self._launcher("nav_batch_contradictory_partial"),
            )
        self.assertEqual(code_bad, 1, report_bad)
        by_id_bad = {r["id"]: r for r in report_bad["results"]}
        self.assertEqual(by_id_bad["map-icd10cm-k922-to-standard"]["classification"], "backend_failure")
        self.assertEqual(by_id_bad["map-ndc-celecoxib-to-standard"]["classification"], "backend_failure")
        self.assertEqual(report_bad["summary"]["backend_failures"], 2)

        # (c) Mixed ok + no_match batch: status="ok" succeeds; status="partial" fails as backend_failure.
        with patch.object(os, "geteuid", return_value=1000):
            code_mok, report_mok = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="starter",
                launcher=self._launcher("nav_batch_mixed_ok"),
            )
        self.assertEqual(code_mok, 0, report_mok)
        by_id_mok = {r["id"]: r for r in report_mok["results"]}
        self.assertEqual(by_id_mok["map-icd10cm-k922-to-standard"]["classification"], "passed_hit")
        self.assertEqual(by_id_mok["map-ndc-celecoxib-to-standard"]["classification"], "passed_hit")

        with patch.object(os, "geteuid", return_value=1000):
            code_mpart, report_mpart = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="starter",
                launcher=self._launcher("nav_batch_mixed_partial"),
            )
        self.assertEqual(code_mpart, 1, report_mpart)
        by_id_mpart = {r["id"]: r for r in report_mpart["results"]}
        self.assertEqual(by_id_mpart["map-icd10cm-k922-to-standard"]["classification"], "backend_failure")
        self.assertEqual(by_id_mpart["map-ndc-celecoxib-to-standard"]["classification"], "backend_failure")
        self.assertEqual(report_mpart["summary"]["backend_failures"], 2)

        # (d) Missing required batch "status" -> backend_failure (exit 1).
        with patch.object(os, "geteuid", return_value=1000):
            code_miss_st, report_miss_st = bench.run_benchmark(
                self.env,
                timeout=5,
                vocab_mode="starter",
                launcher=self._launcher("nav_batch_missing_status"),
            )
        self.assertEqual(code_miss_st, 1, report_miss_st)
        by_id_ms = {r["id"]: r for r in report_miss_st["results"]}
        self.assertEqual(by_id_ms["map-icd10cm-k922-to-standard"]["classification"], "backend_failure")
        self.assertEqual(by_id_ms["map-ndc-celecoxib-to-standard"]["classification"], "backend_failure")
        self.assertEqual(report_miss_st["summary"]["backend_failures"], 2)

    def test_benchmark_distinguishes_retrieval_misses_from_backend_failures(self):
        with patch.object(os, "geteuid", return_value=1000):
            miss_code, miss_report = bench.run_benchmark(
                self.env, timeout=5, vocab_mode="starter", launcher=self._launcher("miss")
            )
        self.assertEqual(miss_code, 1)
        self.assertEqual(miss_report["summary"]["retrieval_misses"], 2)
        self.assertEqual(miss_report["summary"]["backend_failures"], 0)

        with patch.object(os, "geteuid", return_value=1000):
            err_code, err_report = bench.run_benchmark(
                self.env, timeout=5, vocab_mode="starter", launcher=self._launcher("backend_fail")
            )
        self.assertEqual(err_code, 1)
        self.assertEqual(err_report["summary"]["backend_failures"], 1)
        self.assertEqual(err_report["summary"]["retrieval_misses"], 0)

    def test_benchmark_refuses_disabled_pilot_and_write_tools(self):
        disabled_env = dict(self.env, OMOP_AGENTS_ENABLE="0")
        with patch.object(os, "geteuid", return_value=1000), patch.object(gw.subprocess, "Popen") as popen:
            code, report = bench.run_benchmark(
                disabled_env, timeout=5, vocab_mode="starter", launcher=self._launcher("starter")
            )
        self.assertEqual(code, 2)
        self.assertEqual(report["status"], "NOT_RUN")
        popen.assert_not_called()

        with patch.object(os, "geteuid", return_value=1000):
            unsafe_code, unsafe_report = bench.run_benchmark(
                self.env, timeout=5, vocab_mode="starter", launcher=self._launcher("unsafe")
            )
        self.assertEqual(unsafe_code, 1)
        self.assertEqual(unsafe_report["status"], "BACKEND_FAILURE")


class WorkshopReadersVocabModeAndLimitTests(unittest.TestCase):
    def _make_opener(self, preflight_row, exercise_counts):
        sessions = itertools.count()

        @contextlib.contextmanager
        def opener():
            pid = next(sessions)
            conn = Mock()
            row = (pid, "omop_reader", "on", *exercise_counts) if pid else preflight_row
            conn.execute.return_value.fetchone.return_value = row
            yield conn

        return opener

    def test_role_limit_below_requested_seats_reports_bootstrap_revision_and_node_capacity(self):
        preflight = ["omop_reader", "on", "synthetic-and-open-only", 2694, 445, 40, 120, 0, 2]
        opener = self._make_opener(preflight, (1927, 4380))
        with self.assertRaises(readers.CheckFailed) as ctx:
            readers.check(50, opener=opener)
        msg = str(ctx.exception)
        self.assertIn("rolconnlimit is 40", msg)
        self.assertIn("readerConnectionLimit", msg)
        self.assertIn("bootstrapJob.revision", msg)
        self.assertIn("node CPU, RAM, or FUSE seat capacity", msg)

    def test_full_vocab_mode_preflight_and_exercise(self):
        preflight = ["omop_reader", "on", "synthetic-and-open-only", 10000, 250000, 55, 120, 0, 2]
        opener = self._make_opener(preflight, (10000, 10000))
        msg = readers.check(
            50,
            exercise=False,
            opener=opener,
            vocab_mode="full",
            expect_people=10000,
            expect_min_concepts=100000,
        )
        self.assertIn("mode=full", msg)
        self.assertIn("node CPU, RAM, or FUSE seat capacity", msg)

        opener_ex = self._make_opener(preflight, (10000, 10000))
        ex_msg = readers.check(
            5,
            exercise=True,
            opener=opener_ex,
            vocab_mode="full",
            expect_people=10000,
            expect_min_concepts=100000,
        )
        self.assertIn("5 simultaneous readers returned 10000 people across 250000 concepts", ex_msg)

    def test_full_vocab_mode_requires_explicit_expectations_before_connecting(self):
        opener = Mock(side_effect=AssertionError("opener must not be called"))
        for kwargs in (
            {"vocab_mode": "full"},
            {"vocab_mode": "full", "expect_people": 10000},
            {"vocab_mode": "full", "expect_min_concepts": 100000},
        ):
            with self.subTest(**kwargs):
                with self.assertRaises(readers.CheckFailed):
                    readers.check(10, opener=opener, **kwargs)
        opener.assert_not_called()

    def test_full_vocab_mode_rejects_starter_counts_and_mismatched_people(self):
        starter_row = ["omop_reader", "on", "synthetic-and-open-only", 2694, 445, 55, 120, 0, 2]
        with self.assertRaises(readers.CheckFailed):
            readers.check(
                10,
                opener=self._make_opener(starter_row, (2694, 2694)),
                vocab_mode="full",
                expect_people=2694,
                expect_min_concepts=10000,
            )

        full_row = ["omop_reader", "on", "synthetic-and-open-only", 5000, 200000, 55, 120, 0, 2]
        with self.assertRaises(readers.CheckFailed):
            readers.check(
                10,
                opener=self._make_opener(full_row, (5000, 5000)),
                vocab_mode="full",
                expect_people=2694,
                expect_min_concepts=100000,
            )

    def test_starter_mode_rejects_full_only_flags(self):
        starter_row = ["omop_reader", "on", "synthetic-and-open-only", 2694, 445, 55, 120, 0, 2]
        with self.assertRaises(readers.CheckFailed):
            readers.check(10, opener=self._make_opener(starter_row, (1927, 4380)), expect_people=2694)
        with self.assertRaises(readers.CheckFailed):
            readers.check(
                10, opener=self._make_opener(starter_row, (1927, 4380)), expect_min_concepts=500
            )


if __name__ == "__main__":
    unittest.main()
