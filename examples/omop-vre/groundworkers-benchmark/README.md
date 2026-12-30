# Groundworkers Tool-Level Retrieval Benchmark Gold Set

This directory contains the reviewed synthetic gold set used by
[`scripts/omop/benchmark_groundworkers.py`](../../../scripts/omop/benchmark_groundworkers.py)
to evaluate the local **Groundworkers `0.19.1` stdio MCP** vocabulary tools inside
an opted-in `omopdesktop` session.

## Scope (NOT an LLM mapping accuracy benchmark)

- This is a **tool-level retrieval benchmark** over Groundworkers' read-only
  `omop_graph` MCP tools (`concept_get`, `concept_by_code`,
  `concept_search_exact`, `concept_search_normalized`,
  `concept_navigate_to_standard`, `concept_ground`, `concept_candidate_bundle`,
  and optional `concept_search_fulltext`).
- No LLM, provider credential, or embedding model is connected. The benchmark
  enforces the same model-free `omop-config.toml` and `omop_reader` read-only
  prerequisites as `scripts/omop/check_groundworkers.py`.
- Results strictly separate:
  1. **Passed hits (`passed_hit`)**: expected concept IDs and fields retrieved.
  2. **Expected abstentions (`expected_abstention`)**: intentionally absent
     concepts (such as `32020` on the starter vocabulary or sentinel
     `999999999`) returning `NOT_FOUND` or zero hits.
  3. **Unsupported tool capabilities (`unsupported_capability`)**: a queried
     tool is not advertised by `tools/list` (for example on a stripped server)
     or reports an unavailable optional backend (for example
     `concept_search_fulltext` reporting `tsvector_available: false`).
  4. **Retrieval misses (`retrieval_miss`)**: a supported tool executed cleanly
     but did not return the expected concept(s) or returned an unexpected hit
     for an absent query.
  5. **Backend/protocol failures (`backend_failure`)**: JSON-RPC, timeout,
     `BACKEND_UNAVAIL`, `QUERY_ERROR`, or malformed responses.

## Usage

Run as the session user inside an opted-in OMOP desktop terminal:

```bash
# Starter 445-concept synthetic GiBleed vocabulary (default):
OMOP_AGENTS_ENABLE=1 OMOP_GROUNDWORKERS_TRANSPORT=stdio \
OMOP_GROUNDWORKERS_VERSION=0.19.1 \
  /opt/omop-env/bin/python -I scripts/omop/benchmark_groundworkers.py

# Full Athena vocabulary load (explicit --min-concepts required; JSON report):
OMOP_AGENTS_ENABLE=1 OMOP_GROUNDWORKERS_TRANSPORT=stdio \
OMOP_GROUNDWORKERS_VERSION=0.19.1 \
  /opt/omop-env/bin/python -I scripts/omop/benchmark_groundworkers.py \
    --vocab-mode full --min-concepts 100000 --json
```
