#!/usr/bin/env python3
"""Benchmark OMOP WebAPI 3 vocabulary concept search at workshop concurrency.

Measures latency percentiles (p50/p90/p95/p99), throughput, and error rate across
one or more concurrency levels against WebAPI's `/vocabulary/<sourceKey>/search`
endpoint (or optionally direct PostgreSQL `pg_trgm` ILIKE queries via `psql`).

Use this to verify whether PostgreSQL `pg_trgm` GIN indexes satisfy workshop
concurrency targets before introducing Solr or Hecate (trigger: p95 > 2000 ms).

Examples:
  # Benchmark public WebAPI with a Bearer JWT read from WEBAPI_BEARER_TOKEN:
  WEBAPI_BEARER_TOKEN="..." python3 scripts/omop/bench_vocab_search.py \\
    --base-url https://omop.example.org/WebAPI \\
    --source-key SCIGET_SYNTHETIC_CDM \\
    --concurrency 1,5,10,25 --requests-per-worker 10

  # Benchmark direct PostgreSQL pg_trgm search (using PGHOST/PGDATABASE/PGUSER/PGPASSFILE):
  python3 scripts/omop/bench_vocab_search.py \\
    --mode postgres --vocab-schema vocab \\
    --concurrency 1,5,10,25 --requests-per-worker 10 --json
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

DEFAULT_QUERIES: tuple[str, ...] = (
    "hemorrhage",
    "gastrointestinal",
    "diabetes",
    "hypertension",
    "aspirin",
    "acetaminophen",
    "celecoxib",
    "morphine",
    "hemoglobin",
    "pneumonia",
    "esophagitis",
    "allergic rhinitis",
    "vaccine",
    "K92.2",
    "213469",
    "SNOMED",
)


def percentile(values: list[float], pct: float) -> float:
    """Linear-interpolated percentile (0..100) matching standard benchmark reporting."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


def load_queries(path: str | None) -> list[str]:
    if not path:
        return list(DEFAULT_QUERIES)
    lines = [
        line.strip()
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not lines:
        raise ValueError(f"Query file {path!r} contains no queries")
    return lines


def load_bearer_token(token_env: str | None, token_file: str | None) -> str:
    if token_file:
        return Path(token_file).read_text(encoding="utf-8").strip()
    if token_env:
        return os.environ.get(token_env, "").strip()
    return ""


def validate_base_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid --base-url {base_url!r}: must be http(s)://host[/WebAPI]")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("--base-url must not embed credentials; use --token-env or --token-file")
    return cleaned


def run_webapi_query(
    endpoint: str,
    query: str,
    token: str,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
    min_hits: int = 1,
) -> tuple[bool, float, int, str | None]:
    payload = json.dumps({"QUERY": query}).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    req = Request(endpoint, data=payload, headers=headers, method="POST")
    if token:
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    t0 = time.perf_counter()
    try:
        with urlopen(req, timeout=timeout, context=ssl_context) as resp:
            body = resp.read()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if resp.status != 200:
                return False, elapsed_ms, 0, f"HTTP {resp.status}"
            parsed = json.loads(body.decode("utf-8"))
            if not isinstance(parsed, list):
                return False, elapsed_ms, 0, "Invalid response shape (expected JSON array)"
            hits = len(parsed)
            if hits > 0 and not all(
                isinstance(item, dict)
                and ("CONCEPT_ID" in item or "conceptId" in item)
                and bool(item.get("CONCEPT_NAME") or item.get("conceptName"))
                for item in parsed
            ):
                return False, elapsed_ms, 0, "Invalid concept record shape (missing CONCEPT_ID/CONCEPT_NAME)"
            if hits < min_hits:
                return False, elapsed_ms, hits, f"Zero/insufficient concept hits ({hits} < {min_hits})"
            return True, elapsed_ms, hits, None
    except HTTPError as exc:
        exc.close()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return False, elapsed_ms, 0, f"HTTP {exc.code}"
    except (URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return False, elapsed_ms, 0, str(exc)


def run_postgres_query(
    psql_bin: str,
    vocab_schema: str,
    query: str,
    timeout: float,
    min_hits: int = 1,
) -> tuple[bool, float, int, str | None]:
    # Mirrors WebAPI's case-insensitive substring concept search against
    # vocab.concept (accelerated by GIN gin_trgm_ops indexes on lower(concept_name/code)).
    # Pass SQL via stdin so psql substitutes :'q' (psql does not expand variables in -c).
    sql = (
        f"SELECT COUNT(*) FROM ("
        f"SELECT concept_id FROM {vocab_schema}.concept "
        f"WHERE lower(concept_name) LIKE '%' || lower(:'q') || '%' "
        f"OR lower(concept_code) LIKE '%' || lower(:'q') || '%' "
        f"LIMIT 250) t;\n"
    )
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [psql_bin, "-X", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-v", f"q={query}"],
            input=sql,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip().splitlines()[:1]
            return False, elapsed_ms, 0, err[0] if err else f"psql exit {proc.returncode}"
        hits = int(proc.stdout.strip() or "0")
        if hits < min_hits:
            return False, elapsed_ms, hits, f"Zero/insufficient concept hits ({hits} < {min_hits})"
        return True, elapsed_ms, hits, None
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return False, elapsed_ms, 0, str(exc)


def benchmark_level(
    concurrency: int,
    requests_per_worker: int,
    queries: list[str],
    runner: Any,
    p95_threshold_ms: float,
) -> dict[str, Any]:
    total_requests = concurrency * requests_per_worker
    latencies_ms: list[float] = []
    hit_counts: list[int] = []
    errors: dict[str, int] = {}
    ok_count = 0

    def worker(worker_id: int) -> list[tuple[bool, float, int, str | None]]:
        out = []
        for idx in range(requests_per_worker):
            term = queries[(worker_id * requests_per_worker + idx) % len(queries)]
            out.append(runner(term))
        return out

    wall_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(worker, wid) for wid in range(concurrency)]
        for fut in as_completed(futures):
            for ok, ms, hits, err in fut.result():
                latencies_ms.append(ms)
                if ok:
                    ok_count += 1
                    hit_counts.append(hits)
                else:
                    key = err or "unknown error"
                    errors[key] = errors.get(key, 0) + 1
    wall_s = max(time.perf_counter() - wall_start, 1e-6)

    err_count = total_requests - ok_count
    p95_ms = percentile(latencies_ms, 95.0)
    passed = err_count == 0 and p95_ms <= p95_threshold_ms
    return {
        "concurrency": concurrency,
        "requests": total_requests,
        "ok": ok_count,
        "errors": err_count,
        "error_rate": round(err_count / total_requests, 4) if total_requests else 0.0,
        "error_breakdown": errors,
        "wall_seconds": round(wall_s, 3),
        "rps": round(total_requests / wall_s, 2),
        "min_ms": round(min(latencies_ms), 2) if latencies_ms else 0.0,
        "p50_ms": round(percentile(latencies_ms, 50.0), 2),
        "p90_ms": round(percentile(latencies_ms, 90.0), 2),
        "p95_ms": round(p95_ms, 2),
        "p99_ms": round(percentile(latencies_ms, 99.0), 2),
        "max_ms": round(max(latencies_ms), 2) if latencies_ms else 0.0,
        "mean_hits": round(sum(hit_counts) / len(hit_counts), 1) if hit_counts else 0.0,
        "p95_threshold_ms": p95_threshold_ms,
        "status": "PASS" if passed else ("ERROR" if err_count > 0 else "TRIGGER_SOLR_HECATE"),
    }


def parse_concurrency(raw: str) -> list[int]:
    levels = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        val = int(part)
        if val < 1 or val > 512:
            raise ValueError(f"Concurrency level {val} out of range 1..512")
        levels.append(val)
    if not levels:
        raise ValueError("At least one concurrency level must be provided")
    return levels


def format_table(report: dict[str, Any]) -> str:
    lines = [
        f"OMOP Vocabulary Search Benchmark ({report['mode']}: {report['target']})",
        f"p95 threshold: {report['p95_threshold_ms']:.0f} ms (Solr/Hecate trigger)",
        "",
        f"{'Conc':>5} {'Reqs':>6} {'OK':>6} {'Err':>5} {'RPS':>8} {'p50ms':>8} {'p95ms':>8} {'p99ms':>8} {'MaxMs':>8} {'Hits':>6}  Status",
        "-" * 95,
    ]
    for row in report["results"]:
        lines.append(
            f"{row['concurrency']:>5d} {row['requests']:>6d} {row['ok']:>6d} {row['errors']:>5d} "
            f"{row['rps']:>8.2f} {row['p50_ms']:>8.1f} {row['p95_ms']:>8.1f} {row['p99_ms']:>8.1f} "
            f"{row['max_ms']:>8.1f} {row['mean_hits']:>6.1f}  {row['status']}"
        )
        if row["error_breakdown"]:
            lines.append(f"      errors: {row['error_breakdown']}")
    lines.append("")
    lines.append(f"Recommendation: {report['recommendation']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Benchmark OMOP WebAPI concept search at workshop concurrency (pg_trgm vs Solr/Hecate trigger)."
    )
    p.add_argument("--mode", choices=("webapi", "postgres"), default="webapi")
    p.add_argument(
        "--base-url",
        default="http://127.0.0.1:8080/WebAPI",
        help="WebAPI base URL for --mode webapi (e.g. https://omop.example.org/WebAPI)",
    )
    p.add_argument(
        "--source-key",
        default="OMOP_CDM_V55",
        help="WebAPI source_key for /vocabulary/<sourceKey>/search",
    )
    p.add_argument(
        "--token-env",
        default="WEBAPI_BEARER_TOKEN",
        help="Environment variable containing WebAPI Bearer JWT (ignored if empty)",
    )
    p.add_argument("--token-file", default=None, help="File containing WebAPI Bearer JWT")
    p.add_argument("--vocab-schema", default="vocab", help="PostgreSQL vocab schema for --mode postgres")
    p.add_argument("--psql-bin", default="psql", help="psql binary path for --mode postgres")
    p.add_argument("--concurrency", default="1,5,10,20", help="Comma-separated worker counts")
    p.add_argument("--requests-per-worker", type=int, default=10, help="Requests per worker per level")
    p.add_argument("--warmup", type=int, default=3, help="Warmup queries before measuring")
    p.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds")
    p.add_argument(
        "--smoke-test", action="store_true",
        help="Check the anonymous 401 and require authenticated aspirin and diabetes hits on the training WebAPI",
    )
    p.add_argument("--queries-file", default=None, help="Optional newline-delimited search terms file")
    p.add_argument(
        "--p95-threshold-ms",
        type=float,
        default=2000.0,
        help="p95 latency threshold in ms above which Solr/Hecate is recommended (default: 2000)",
    )
    p.add_argument(
        "--min-hits",
        type=int,
        default=1,
        help="Minimum concept hits required per query so empty vocabularies never false-pass (default: 1)",
    )
    p.add_argument("--insecure-skip-verify", action="store_true", help="Skip TLS cert verification (dev only)")
    p.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")
    p.add_argument(
        "--fail-on-threshold",
        action="store_true",
        help="Exit non-zero if any level exceeds p95 threshold or has request errors",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.requests_per_worker < 1:
        raise SystemExit("--requests-per-worker must be >= 1")
    if args.min_hits < 0:
        raise SystemExit("--min-hits must be >= 0")
    levels = parse_concurrency(args.concurrency)
    queries = load_queries(args.queries_file)

    if args.smoke_test and args.mode != "webapi":
        raise SystemExit("--smoke-test requires WebAPI")
    if args.mode == "webapi":
        base_url = validate_base_url(args.base_url)
        source_key = args.source_key.strip()
        if not source_key or "/" in source_key or ".." in source_key:
            raise SystemExit(f"Invalid --source-key: {source_key!r}")
        endpoint = f"{base_url}/vocabulary/{source_key}/search"
        token = load_bearer_token(args.token_env, args.token_file)
        ssl_ctx = ssl._create_unverified_context() if args.insecure_skip_verify else None
        if args.smoke_test:
            if not token:
                raise SystemExit("--smoke-test requires a WebAPI session")
            _, _, _, error = run_webapi_query(endpoint, "aspirin", "", args.timeout, ssl_ctx)
            if error != "HTTP 401":
                print("Expected anonymous search to return HTTP 401", file=sys.stderr)
                return 1
            success = True
            smoke_min_hits = max(1, args.min_hits)
            for term in ("aspirin", "diabetes"):
                ok, _, hits, error = run_webapi_query(
                    endpoint, term, token, args.timeout, ssl_ctx, min_hits=smoke_min_hits
                )
                print(f"{term}: {error or f'{hits} concepts'}")
                success = success and ok and hits >= smoke_min_hits
            return 0 if success else 1
        target = endpoint
        runner = lambda q: run_webapi_query(endpoint, q, token, args.timeout, ssl_ctx, min_hits=args.min_hits)
    else:
        schema = args.vocab_schema.strip()
        if not schema.replace("_", "").isalnum():
            raise SystemExit(f"Invalid --vocab-schema: {schema!r}")
        target = f"postgres:{schema}.concept"
        runner = lambda q: run_postgres_query(args.psql_bin, schema, q, args.timeout, min_hits=args.min_hits)

    for idx in range(max(0, args.warmup)):
        runner(queries[idx % len(queries)])

    results = [
        benchmark_level(c, args.requests_per_worker, queries, runner, args.p95_threshold_ms)
        for c in levels
    ]
    any_err = any(r["errors"] > 0 for r in results)
    any_slow = any(r["p95_ms"] > args.p95_threshold_ms for r in results)
    if any_err:
        recommendation = "INVESTIGATE ERRORS: one or more search requests failed (check auth token / DB limits)."
    elif any_slow:
        recommendation = (
            f"TRIGGER: p95 exceeded {args.p95_threshold_ms:.0f} ms at peak concurrency — "
            "verify pg_trgm GIN indexes are used, then evaluate Solr/Hecate."
        )
    else:
        recommendation = (
            f"PASS: PostgreSQL pg_trgm met p95 <= {args.p95_threshold_ms:.0f} ms across all tested concurrency levels "
            "(Solr/Hecate not needed)."
        )

    report = {
        "mode": args.mode,
        "target": target,
        "p95_threshold_ms": args.p95_threshold_ms,
        "results": results,
        "recommendation": recommendation,
    }
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_table(report))

    if args.fail_on_threshold and (any_err or any_slow):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
