#!/usr/bin/env python3
"""Tool-level retrieval benchmark for the local Groundworkers stdio MCP pilot.

IMPORTANT: This is a deterministic/lexical **tool-level retrieval benchmark**
against Groundworkers 0.19.1 over stdio MCP with read-only ``omop_reader``
access and ZERO LLM or embedding credentials. It measures MCP tool discovery,
exact/code/synonym/lexical recall, standard-mapping navigation, and expected
abstentions — NOT end-to-end LLM mapping accuracy.

Run as the session user inside an opted-in OMOP desktop terminal:

    OMOP_AGENTS_ENABLE=1 OMOP_GROUNDWORKERS_TRANSPORT=stdio \
    OMOP_GROUNDWORKERS_VERSION=0.19.1 \
      /opt/omop-env/bin/python -I scripts/omop/benchmark_groundworkers.py

    # After a full Athena vocabulary upgrade (explicit --min-concepts required):
    ... scripts/omop/benchmark_groundworkers.py --vocab-mode full --min-concepts 100000 --json

Reuses the bounded MCP stdio client, secret-stripping environment filter, and
model-free configuration validation from ``scripts/omop/check_groundworkers.py``.
Server stderr, raw error text, configuration values, and environment values are
never printed.

Exit status:
  0: all supported queries passed (passed hits + expected abstentions) with zero
     retrieval misses and zero backend/protocol failures (unless
     --require-all-capabilities is set and an unsupported capability occurred)
  1: one or more retrieval misses, backend/protocol failures, or required
     capability gaps occurred
  2: prerequisite missing (pilot disabled, invalid config, or unreadable gold set)
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Mapping, Sequence

# Support direct execution (`python3 -I scripts/omop/benchmark_groundworkers.py`)
# as well as package imports (`from scripts.omop import benchmark_groundworkers`).
if __package__ in {None, ""}:
    _THIS_DIR = str(Path(__file__).resolve().parent)
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import check_groundworkers as gw
else:
    from . import check_groundworkers as gw

BENCHMARK_KIND = "tool-level-retrieval-benchmark"
SCOPE_NOTE = (
    "Tool-level deterministic/lexical retrieval benchmark over Groundworkers stdio MCP "
    "with read-only omop_reader and no LLM connected. Measures MCP tool availability, "
    "recall, and abstentions — NOT LLM mapping accuracy."
)
DEFAULT_GOLD_SET = (
    Path(__file__).resolve().parents[2]
    / "examples"
    / "omop-vre"
    / "groundworkers-benchmark"
    / "gold_set.json"
)
BENCHMARK_MAX_MESSAGES = 500
VALID_OUTCOMES = ("hit", "abstention")

# Tool families inspected from groundworkers/0.19.1 tools/list metadata.
TOOL_FAMILIES: dict[str, tuple[str, ...]] = {
    "catalogue": ("system_vocabulary_catalogue",),
    "lookup": ("concept_get", "concept_by_code", "concept_list"),
    "lexical_search": (
        "concept_search_exact",
        "concept_search_normalized",
        "concept_ground",
        "concept_candidate_bundle",
    ),
    "fulltext_search": ("concept_search_fulltext",),
    "mapping": ("concept_navigate_to_standard", "concept_map_to_standard"),
    "embeddings": ("embedding_search", "embedding_search_batch", "embedding_neighbours"),
    "llm": ("domain_classify", "text_normalize", "text_disambiguate", "source_plan_assisted"),
}


def load_gold_set(path: Path, vocab_mode: str) -> list[dict[str, Any]]:
    """Load and validate synthetic gold-set queries filtered for ``vocab_mode``."""
    if vocab_mode not in gw.VOCAB_MODES:
        raise gw.Prerequisite(f"Unsupported --vocab-mode {vocab_mode!r}.")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise gw.Prerequisite(f"Could not read gold set {path.name}: {type(exc).__name__}.") from None

    if not isinstance(raw, dict) or not isinstance(raw.get("queries"), list):
        raise gw.Prerequisite("Gold set must be a JSON object with a 'queries' list.")

    selected: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw["queries"]):
        if not isinstance(entry, dict):
            raise gw.Prerequisite(f"Gold set query #{idx} must be an object.")
        qid = entry.get("id")
        tool = entry.get("tool")
        arguments = entry.get("arguments")
        expected_outcome = entry.get("expected_outcome")
        modes = entry.get("vocab_modes", list(gw.VOCAB_MODES))
        if (
            not isinstance(qid, str)
            or not qid.strip()
            or qid in seen_ids
            or not isinstance(tool, str)
            or not tool.strip()
            or not isinstance(arguments, dict)
            or expected_outcome not in VALID_OUTCOMES
            or not isinstance(modes, list)
            or not all(m in gw.VOCAB_MODES for m in modes)
        ):
            raise gw.Prerequisite(f"Gold set query #{idx} has invalid or duplicate metadata.")
        seen_ids.add(qid)
        if vocab_mode in modes:
            selected.append(entry)

    if not selected:
        raise gw.Prerequisite(f"Gold set has no queries applicable to vocab_mode={vocab_mode}.")
    return selected


def _extract_id_list(
    items: Any, *, field_name: str, tool: str
) -> tuple[list[int] | None, str | None]:
    if not isinstance(items, list):
        return None, f"{tool} returned malformed '{field_name}' (expected list)"
    ids: list[int] = []
    for item in items:
        if not isinstance(item, Mapping):
            return None, f"{tool} returned non-object item in '{field_name}'"
        cid = item.get("concept_id")
        if type(cid) is not int or cid <= 0:
            return None, f"{tool} returned invalid concept_id in '{field_name}'"
        if cid not in ids:
            ids.append(cid)
    return ids, None


# Per-tool allowed non-error status literals from groundworkers@v0.19.1
# (search_tools.py, mapping_tools.py, concept_tools.py, resolver_tools.py).
_TOOL_ALLOWED_STATUSES: dict[str, frozenset[str]] = {
    "concept_get": frozenset(),
    "concept_by_code": frozenset(),
    "concept_search_exact": frozenset({"ok", "no_match"}),
    "concept_search_normalized": frozenset({"ok", "no_match"}),
    "concept_search_fulltext": frozenset({"ok", "no_match"}),
    "concept_ground": frozenset({"ok", "no_match", "ambiguous"}),
    "concept_candidate_bundle": frozenset({"ok", "no_match"}),
    "concept_navigate_to_standard": frozenset({"ok", "no_match", "partial"}),
}
_NAVIGATE_ITEM_ALLOWED_STATUSES = frozenset({"ok", "no_match"})
_DEFAULT_ALLOWED_STATUSES = frozenset({"ok", "no_match"})


def _check_status_field(
    tool: str, payload: Mapping[str, Any], allowed: frozenset[str]
) -> str | None:
    """Validate optional 'status' field without echoing untrusted server text."""
    if "status" not in payload:
        return None
    if not allowed:
        return f"{tool} returned an unexpected status field."
    status = payload["status"]
    if not isinstance(status, str):
        return f"{tool} returned a malformed status field."
    if status not in allowed:
        return f"{tool} returned an unexpected or error status."
    return None


def _validate_and_extract(
    tool: str, payload: Mapping[str, Any]
) -> tuple[list[int] | None, str | None]:
    """Validate groundworkers/0.19.1 tool payload schema and extract concept_ids.

    Returns ``(concept_ids, None)`` on a schema-valid payload, or
    ``(None, reason)`` when the payload is malformed, reports an unexpected/error
    status, or contradicts its result list (classified as ``backend_failure`` so
    broken responses can never pass as abstentions or unsupported capabilities).
    """
    allowed_statuses = _TOOL_ALLOWED_STATUSES.get(tool, _DEFAULT_ALLOWED_STATUSES)
    status_err = _check_status_field(tool, payload, allowed_statuses)
    if status_err is not None:
        return None, status_err

    if tool == "concept_get":
        cid = payload.get("concept_id")
        cname = payload.get("concept_name")
        if type(cid) is not int or cid <= 0 or not isinstance(cname, str) or not cname.strip():
            return (
                None,
                "concept_get returned malformed non-error payload (expected integer concept_id "
                "and non-empty concept_name; missing concepts must return NOT_FOUND)",
            )
        return [cid], None

    if tool == "concept_by_code":
        if "concepts" not in payload:
            return None, "concept_by_code returned payload missing 'concepts' list"
        return _extract_id_list(payload["concepts"], field_name="concepts", tool=tool)

    if tool == "concept_navigate_to_standard":
        results = payload.get("results")
        if not isinstance(results, list):
            return None, "concept_navigate_to_standard returned payload missing 'results' list"
        ids: list[int] = []
        item_statuses: set[str] = set()
        for item in results:
            if not isinstance(item, Mapping):
                return None, "concept_navigate_to_standard returned non-object item in 'results'"
            if "status" not in item:
                return None, "concept_navigate_to_standard item missing 'status'"
            item_status_err = _check_status_field(
                f"{tool}.results[]", item, _NAVIGATE_ITEM_ALLOWED_STATUSES
            )
            if item_status_err is not None:
                return None, item_status_err
            item_status = item["status"]
            item_statuses.add(item_status)
            standards = item.get("standard_concepts")
            if not isinstance(standards, list):
                return (
                    None,
                    "concept_navigate_to_standard item missing 'standard_concepts' list",
                )
            item_ids: list[int] = []
            for std in standards:
                if not isinstance(std, Mapping):
                    return (
                        None,
                        "concept_navigate_to_standard returned non-object in 'standard_concepts'",
                    )
                cid = std.get("concept_id")
                if type(cid) is not int or cid <= 0:
                    return (
                        None,
                        "concept_navigate_to_standard returned invalid concept_id in 'standard_concepts'",
                    )
                item_ids.append(cid)
                if cid not in ids:
                    ids.append(cid)
            if item_status == "no_match" and item_ids:
                return (
                    None,
                    "concept_navigate_to_standard item reported no_match with non-empty standard_concepts",
                )
            if item_status == "ok" and not item_ids:
                return (
                    None,
                    "concept_navigate_to_standard item reported ok with empty standard_concepts",
                )
        batch_status = payload.get("status")
        if batch_status is not None:
            if not item_statuses or item_statuses == {"no_match"}:
                if batch_status != "no_match":
                    return (
                        None,
                        "concept_navigate_to_standard batch status contradicts all-unmatched items.",
                    )
            elif item_statuses == {"ok"}:
                if batch_status != "ok":
                    return (
                        None,
                        "concept_navigate_to_standard batch status contradicts all-ok items.",
                    )
            elif batch_status not in {"ok", "partial"}:
                return (
                    None,
                    "concept_navigate_to_standard batch status contradicts mixed item outcomes.",
                )
        return ids, None

    if tool == "concept_candidate_bundle":
        present_keys = [
            key for key in ("standardized_candidates", "candidate_union") if key in payload
        ]
        if not present_keys:
            return (
                None,
                "concept_candidate_bundle returned payload missing 'standardized_candidates' "
                "and 'candidate_union'",
            )
        ids: list[int] = []
        for key in present_keys:
            extracted, err = _extract_id_list(payload[key], field_name=key, tool=tool)
            if err is not None or extracted is None:
                return None, err
            for cid in extracted:
                if cid not in ids:
                    ids.append(cid)
        if payload.get("status") == "no_match" and ids:
            return None, "concept_candidate_bundle reported no_match with non-empty candidates"
        return ids, None

    if tool in {
        "concept_search_exact",
        "concept_search_normalized",
        "concept_search_fulltext",
        "concept_ground",
    }:
        if tool == "concept_search_fulltext" and "tsvector_available" in payload:
            if type(payload["tsvector_available"]) is not bool:
                return None, "concept_search_fulltext returned non-boolean 'tsvector_available'"
        if "results" not in payload:
            return None, f"{tool} returned payload missing 'results' list"
        extracted, err = _extract_id_list(payload["results"], field_name="results", tool=tool)
        if err is not None or extracted is None:
            return None, err
        if payload.get("status") == "no_match" and extracted:
            return None, f"{tool} reported no_match with non-empty results"
        if tool == "concept_search_fulltext" and payload.get("tsvector_available") is False and extracted:
            return (
                None,
                "concept_search_fulltext returned non-empty results with tsvector_available=false",
            )
        return extracted, None

    # Generic fallback for custom gold-set tools: require an explicit list field.
    for key in ("results", "concepts", "items"):
        if key in payload:
            extracted, err = _extract_id_list(payload[key], field_name=key, tool=tool)
            if err is not None or extracted is None:
                return None, err
            if payload.get("status") == "no_match" and extracted:
                return None, f"{tool} reported no_match with non-empty {key}"
            return extracted, None
    return None, f"{tool} returned unrecognized payload shape (missing results/concepts list)"


def _field_mismatches(payload: Mapping[str, Any], expected_fields: Mapping[str, Any]) -> list[str]:
    wrong: list[str] = []
    for key, expected in expected_fields.items():
        actual = payload.get(key)
        if isinstance(expected, str):
            if not isinstance(actual, str) or actual.strip().lower() != expected.strip().lower():
                wrong.append(key)
        elif type(actual) is not type(expected) or actual != expected:
            wrong.append(key)
    return sorted(wrong)


def _summarize_capabilities(tools: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    names = set(tools)
    summary: dict[str, dict[str, Any]] = {}
    for family, members in TOOL_FAMILIES.items():
        present = sorted(m for m in members if m in names)
        summary[family] = {
            "available": bool(present),
            "tools": present,
        }
    return summary


def evaluate_query(
    session: gw.Session,
    available_tools: Mapping[str, Any],
    query: Mapping[str, Any],
) -> dict[str, Any]:
    """Run one gold-set query and classify its outcome strictly."""
    qid = str(query["id"])
    category = str(query.get("category", "uncategorized"))
    tool = str(query["tool"])
    arguments = dict(query["arguments"])
    expected_outcome = str(query["expected_outcome"])
    base = {
        "id": qid,
        "category": category,
        "tool": tool,
        "expected_outcome": expected_outcome,
    }

    if tool not in available_tools:
        return {
            **base,
            "classification": "unsupported_capability",
            "reason": f"tool '{tool}' is not exposed by tools/list",
            "latency_ms": 0.0,
            "returned_count": 0,
        }

    t0 = time.perf_counter()
    try:
        is_error, payload = gw.call_tool(session, tool, arguments)
    except gw.CheckFailed as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            **base,
            "classification": "backend_failure",
            "reason": str(exc),
            "latency_ms": elapsed_ms,
            "returned_count": 0,
        }
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if is_error:
        code = gw.safe_error_code(payload)
        if code == "NOT_FOUND":
            if expected_outcome == "abstention":
                return {
                    **base,
                    "classification": "expected_abstention",
                    "reason": "returned NOT_FOUND as expected",
                    "error_code": "NOT_FOUND",
                    "latency_ms": elapsed_ms,
                    "returned_count": 0,
                }
            return {
                **base,
                "classification": "retrieval_miss",
                "reason": "expected hit but tool returned NOT_FOUND",
                "error_code": "NOT_FOUND",
                "latency_ms": elapsed_ms,
                "returned_count": 0,
            }
        if code == "MISSING_DEPENDENCY":
            return {
                **base,
                "classification": "unsupported_capability",
                "reason": f"tool '{tool}' reported MISSING_DEPENDENCY",
                "error_code": code,
                "latency_ms": elapsed_ms,
                "returned_count": 0,
            }
        return {
            **base,
            "classification": "backend_failure",
            "reason": f"tool '{tool}' failed with code {code}",
            "error_code": code,
            "latency_ms": elapsed_ms,
            "returned_count": 0,
        }

    # Validate all supplied payload fields BEFORE checking optional capability flags
    # (such as tsvector_available=false) so malformed or error-status payloads always
    # classify as backend_failure.
    returned_ids, schema_error = _validate_and_extract(tool, payload)
    if schema_error is not None or returned_ids is None:
        return {
            **base,
            "classification": "backend_failure",
            "reason": schema_error or f"{tool} returned malformed payload",
            "latency_ms": elapsed_ms,
            "returned_count": 0,
        }

    # Special capability check: concept_search_fulltext reports tsvector_available=false
    # when the optional concept_name_tsvector sidecar column is not installed.
    if tool == "concept_search_fulltext" and payload.get("tsvector_available") is False:
        return {
            **base,
            "classification": "unsupported_capability",
            "reason": "concept_search_fulltext reports tsvector_available=false",
            "latency_ms": elapsed_ms,
            "returned_count": 0,
        }

    if expected_outcome == "abstention":
        if tool == "concept_get":
            # A valid non-error concept_get always carries a positive concept_id,
            # so reaching here means the concept was unexpectedly found.
            return {
                **base,
                "classification": "retrieval_miss",
                "reason": f"expected NOT_FOUND abstention but returned concept_id {returned_ids[0]}",
                "returned_concept_ids": returned_ids[:10],
                "latency_ms": elapsed_ms,
                "returned_count": len(returned_ids),
            }
        if not returned_ids:
            return {
                **base,
                "classification": "expected_abstention",
                "reason": "returned 0 hits as expected",
                "latency_ms": elapsed_ms,
                "returned_count": 0,
            }
        return {
            **base,
            "classification": "retrieval_miss",
            "reason": f"expected abstention but returned {len(returned_ids)} concept(s)",
            "returned_concept_ids": returned_ids[:10],
            "latency_ms": elapsed_ms,
            "returned_count": len(returned_ids),
        }

    # expected_outcome == "hit"
    expected_ids = [int(x) for x in query.get("expected_concept_ids", [])]
    acceptable_ids = [int(x) for x in query.get("acceptable_concept_ids", [])]
    min_hits = int(query.get("min_hits", 1))
    expected_fields = query.get("expected_fields") or {}

    missing_required = [cid for cid in expected_ids if cid not in returned_ids]
    matched_acceptable = [cid for cid in returned_ids if cid in acceptable_ids] if acceptable_ids else []
    field_errors = _field_mismatches(payload, expected_fields) if (tool == "concept_get" and expected_fields) else []

    hit_ok = (
        len(returned_ids) >= min_hits
        and not missing_required
        and not field_errors
        and (not acceptable_ids or len(matched_acceptable) >= min_hits)
    )
    if hit_ok:
        rank = None
        if expected_ids:
            rank = returned_ids.index(expected_ids[0]) + 1
        elif matched_acceptable:
            rank = returned_ids.index(matched_acceptable[0]) + 1
        return {
            **base,
            "classification": "passed_hit",
            "reason": f"matched expected concept(s) (rank={rank}, returned={len(returned_ids)})",
            "top_match_rank": rank,
            "returned_count": len(returned_ids),
            "latency_ms": elapsed_ms,
        }

    reasons: list[str] = []
    if len(returned_ids) < min_hits:
        reasons.append(f"returned {len(returned_ids)} < min_hits {min_hits}")
    if missing_required:
        reasons.append(f"missing expected concept_ids {missing_required}")
    if acceptable_ids and len(matched_acceptable) < min_hits:
        reasons.append(f"matched {len(matched_acceptable)} acceptable concept(s) < min_hits {min_hits}")
    if field_errors:
        reasons.append(f"unexpected field values for {', '.join(field_errors)}")
    return {
        **base,
        "classification": "retrieval_miss",
        "reason": "; ".join(reasons) or "did not satisfy hit criteria",
        "returned_count": len(returned_ids),
        "latency_ms": elapsed_ms,
    }


def run_benchmark(
    env: Mapping[str, str],
    *,
    timeout: float = gw.DEFAULT_TIMEOUT,
    vocab_mode: str = "starter",
    min_concepts: int | None = None,
    gold_set_path: Path = DEFAULT_GOLD_SET,
    require_all_capabilities: bool = False,
    launcher: Sequence[str] = (gw.LAUNCHER,),
) -> tuple[int, dict[str, Any]]:
    """Run the tool-level retrieval benchmark and return ``(exit_code, report)``."""
    try:
        if vocab_mode not in gw.VOCAB_MODES:
            raise gw.Prerequisite(f"Unsupported --vocab-mode {vocab_mode!r}.")
        if vocab_mode == "starter" and min_concepts is not None:
            raise gw.Prerequisite("--min-concepts is only valid with --vocab-mode full.")
        if vocab_mode == "full":
            if min_concepts is None:
                raise gw.Prerequisite(
                    f"--min-concepts is required with --vocab-mode full "
                    f"(must be > {gw.STARTER_CONCEPTS})."
                )
            if min_concepts <= gw.STARTER_CONCEPTS:
                raise gw.Prerequisite(
                    f"--min-concepts in full mode must be greater than {gw.STARTER_CONCEPTS}."
                )
            threshold = min_concepts
        else:
            threshold = gw.STARTER_CONCEPTS

        queries = load_gold_set(gold_set_path, vocab_mode)
        gw.check_prerequisites(env, launcher)
    except gw.Prerequisite as exc:
        return 2, {
            "benchmark_kind": BENCHMARK_KIND,
            "llm_connected": False,
            "scope_note": SCOPE_NOTE,
            "status": "NOT_RUN",
            "reason": str(exc),
        }

    try:
        with gw.open_session(
            env, timeout, launcher=launcher, max_messages=BENCHMARK_MAX_MESSAGES
        ) as session:
            server_banner = gw.initialize_session(
                session, client_name="omop-groundworkers-benchmark", client_version="1"
            )
            tools = gw.list_tools(session)
            if not {gw.LOOKUP_TOOL, gw.CATALOGUE_TOOL} <= set(tools):
                raise gw.CheckFailed(
                    f"{gw.LOOKUP_TOOL} or {gw.CATALOGUE_TOOL} is not offered. {gw.BACKEND_HELP}"
                )
            total_concepts, vocab_count = gw.vocabulary_catalogue_counts(session)
            if vocab_mode == "starter" and total_concepts != gw.STARTER_CONCEPTS:
                raise gw.CheckFailed(
                    f"The vocabulary has {total_concepts} concepts, not the {gw.STARTER_CONCEPTS} "
                    "of the synthetic starter set."
                )
            if vocab_mode == "full" and total_concepts < threshold:
                raise gw.CheckFailed(
                    f"The vocabulary has {total_concepts} concepts, below the --vocab-mode full "
                    f"threshold of {threshold}."
                )

            capabilities = _summarize_capabilities(tools)
            results = [evaluate_query(session, tools, query) for query in queries]
    except gw.Prerequisite as exc:
        return 2, {
            "benchmark_kind": BENCHMARK_KIND,
            "llm_connected": False,
            "scope_note": SCOPE_NOTE,
            "status": "NOT_RUN",
            "reason": str(exc),
        }
    except gw.CheckFailed as exc:
        return 1, {
            "benchmark_kind": BENCHMARK_KIND,
            "llm_connected": False,
            "scope_note": SCOPE_NOTE,
            "vocab_mode": vocab_mode,
            "status": "BACKEND_FAILURE",
            "reason": str(exc),
            "summary": {
                "total_queries": len(queries),
                "passed_hits": 0,
                "expected_abstentions": 0,
                "unsupported_capabilities": 0,
                "retrieval_misses": 0,
                "backend_failures": 1,
            },
        }

    counts = {
        "total_queries": len(results),
        "passed_hits": sum(1 for r in results if r["classification"] == "passed_hit"),
        "expected_abstentions": sum(
            1 for r in results if r["classification"] == "expected_abstention"
        ),
        "unsupported_capabilities": sum(
            1 for r in results if r["classification"] == "unsupported_capability"
        ),
        "retrieval_misses": sum(1 for r in results if r["classification"] == "retrieval_miss"),
        "backend_failures": sum(1 for r in results if r["classification"] == "backend_failure"),
    }
    supported_total = counts["total_queries"] - counts["unsupported_capabilities"]
    passed_total = counts["passed_hits"] + counts["expected_abstentions"]
    counts["supported_queries"] = supported_total
    counts["supported_pass_rate"] = (
        round(passed_total / supported_total, 4) if supported_total > 0 else 0.0
    )

    failed = (
        counts["backend_failures"] > 0
        or counts["retrieval_misses"] > 0
        or (require_all_capabilities and counts["unsupported_capabilities"] > 0)
    )
    status = "FAIL" if failed else "PASS"
    report = {
        "benchmark_kind": BENCHMARK_KIND,
        "llm_connected": False,
        "scope_note": SCOPE_NOTE,
        "status": status,
        "vocab_mode": vocab_mode,
        "server": server_banner,
        "vocabulary_catalogue": {
            "total_concepts": total_concepts,
            "vocabulary_count": vocab_count,
        },
        "exposed_tool_count": len(tools),
        "exposed_tools": sorted(tools),
        "capabilities": capabilities,
        "summary": counts,
        "results": results,
    }
    return (1 if failed else 0), report


def format_report(report: Mapping[str, Any]) -> str:
    """Format a human-readable benchmark report with strict outcome separation."""
    status = report.get("status", "UNKNOWN")
    if status == "NOT_RUN":
        return f"NOT RUN  {report.get('reason', 'Prerequisite missing.')}"
    if status == "BACKEND_FAILURE":
        return (
            f"Groundworkers Tool-Level Retrieval Benchmark (LLM connected: no)\n"
            f"FAIL  backend/protocol failure: {report.get('reason', 'Unknown error.')}"
        )

    summary = report["summary"]
    cat = report["vocabulary_catalogue"]
    caps = report["capabilities"]
    lines = [
        "Groundworkers Tool-Level Retrieval Benchmark (NOT an LLM mapping accuracy claim)",
        f"Scope: {report['scope_note']}",
        (
            f"Server: {report['server']} | Mode: {report['vocab_mode']} | "
            f"Vocabulary: {cat['total_concepts']} concepts ({cat['vocabulary_count']} vocabularies) | "
            f"Exposed read-only tools: {report['exposed_tool_count']}"
        ),
        (
            "Capabilities: "
            + ", ".join(
                f"{name}={'yes' if info['available'] else 'no'}"
                for name, info in caps.items()
            )
        ),
        "",
        f"{'Query ID':<34} {'Tool':<28} {'Outcome':<24} {'ms':>7}  Detail",
        "-" * 116,
    ]
    for row in report["results"]:
        lines.append(
            f"{row['id']:<34} {row['tool']:<28} {row['classification']:<24} "
            f"{row['latency_ms']:>7.1f}  {row['reason']}"
        )
    lines.extend([
        "",
        "Summary (strictly separated):",
        f"  Passed hits:              {summary['passed_hits']}",
        f"  Expected abstentions:     {summary['expected_abstentions']}",
        f"  Unsupported capabilities: {summary['unsupported_capabilities']}",
        f"  Retrieval misses:         {summary['retrieval_misses']}",
        f"  Backend/protocol failures:{summary['backend_failures']}",
        f"  Supported pass rate:      {summary['supported_pass_rate'] * 100:.1f}% "
        f"({summary['passed_hits'] + summary['expected_abstentions']}/{summary['supported_queries']})",
        f"Overall status: {status}",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Tool-level retrieval benchmark for the local Groundworkers stdio MCP pilot "
            "(read-only, no LLM connected)."
        )
    )
    parser.add_argument(
        "--vocab-mode",
        choices=gw.VOCAB_MODES,
        default="starter",
        help="vocabulary expectation: strict 445-concept 'starter' (default) or 'full' Athena load",
    )
    parser.add_argument(
        "--min-concepts",
        type=gw._positive_int,
        default=None,
        metavar="N",
        help=f"minimum concept count (required with --vocab-mode full, must be > {gw.STARTER_CONCEPTS})",
    )
    parser.add_argument(
        "--gold-set",
        type=Path,
        default=DEFAULT_GOLD_SET,
        help="path to synthetic gold-set JSON file",
    )
    parser.add_argument(
        "--timeout",
        type=gw._timeout,
        default=gw.DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"limit for the whole conversation (default {gw.DEFAULT_TIMEOUT}, max {gw.MAX_TIMEOUT})",
    )
    parser.add_argument(
        "--require-all-capabilities",
        action="store_true",
        help="exit non-zero if any gold-set query hits an unsupported tool capability",
    )
    parser.add_argument("--json", dest="as_json", action="store_true", help="emit JSON output")
    args = parser.parse_args(argv)

    code, report = run_benchmark(
        os.environ,
        timeout=args.timeout,
        vocab_mode=args.vocab_mode,
        min_concepts=args.min_concepts,
        gold_set_path=args.gold_set,
        require_all_capabilities=args.require_all_capabilities,
    )
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))
    return code


if __name__ == "__main__":
    sys.exit(main())
