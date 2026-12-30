#!/usr/bin/env python3
"""Offline preflight verifier and resource estimator for full-Athena OMOP upgrades.

Inspects a staged Athena tab-delimited TSV directory before running
``cdmPostgres.seedJob``, ``usagiIndexJob``, ``etlAssetsJob``, and coordinated
Data2Evidence cache builds.

Checks performed offline (zero network or cluster access required):
  1. Verifies all 9 required Athena TSV files expected by ``seedJob`` and
     ``etlAssetsJob`` (plus validates any of the 4 optional CDM v5.5 files).
  2. Verifies exact tab-delimited header columns and order, counts rows,
     checks for CRLF line endings, and flags empty required files.
  3. Computes ``vocab_source_sha256`` matching ``charts/omop/files/vocab_fingerprint.sh``
     so operators can pin ``usagiIndexJob.expectedVocabSha256``.
  4. Audits distinct ``vocabulary_id`` values against an optional
     ``--vocabulary-allowlist`` (fail-closed, matching ``seedJob`` & ``etlAssetsJob``).
  5. Estimates PostgreSQL storage (tables + B-tree + ``pg_trgm`` GIN indexes +
     WAL/build headroom), Usagi JVM heap/memory, DuckDB ``vocab.duckdb`` size,
     ``omop-shared-nfs-data`` peak usage, and Data2Evidence Trex FTS cache
     disk/memory, warning clearly against modest chart defaults
     (``cdmPostgres`` 50Gi/4Gi, ``usagiIndexJob`` 2Gi/3Gi, ``etlAssetsJob`` 6Gi,
     ``d2e`` Trex 20Gi/6Gi, ``readerConnectionLimit: 40`` vs 50 seats).

Exit status:
  0: all structural and allowlist checks passed (sizing warnings may be printed)
  1: blocking validation error (missing required files, bad headers, disallowed
     vocabularies, empty core files, or sizing warnings with ``--strict-warnings``)
  2: invalid CLI arguments or unreadable directory
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
import math
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

GIB = 1024 ** 3

# Must stay aligned with charts/omop/files/vocab_fingerprint.sh.
FINGERPRINT_FILES: tuple[str, ...] = (
    "CONCEPT.csv",
    "CONCEPT_ANCESTOR.csv",
    "CONCEPT_RELATIONSHIP.csv",
    "CONCEPT_SYNONYM.csv",
    "VOCABULARY.csv",
)

# Exact 9 required Athena TSV files expected by charts/omop seedJob & etlAssetsJob.
REQUIRED_ATHENA_SCHEMAS: dict[str, tuple[str, ...]] = {
    "CONCEPT.csv": (
        "concept_id",
        "concept_name",
        "domain_id",
        "vocabulary_id",
        "concept_class_id",
        "standard_concept",
        "concept_code",
        "valid_start_date",
        "valid_end_date",
        "invalid_reason",
    ),
    "VOCABULARY.csv": (
        "vocabulary_id",
        "vocabulary_name",
        "vocabulary_reference",
        "vocabulary_version",
        "vocabulary_concept_id",
    ),
    "DOMAIN.csv": (
        "domain_id",
        "domain_name",
        "domain_concept_id",
    ),
    "CONCEPT_CLASS.csv": (
        "concept_class_id",
        "concept_class_name",
        "concept_class_concept_id",
    ),
    "CONCEPT_RELATIONSHIP.csv": (
        "concept_id_1",
        "concept_id_2",
        "relationship_id",
        "valid_start_date",
        "valid_end_date",
        "invalid_reason",
    ),
    "RELATIONSHIP.csv": (
        "relationship_id",
        "relationship_name",
        "is_hierarchical",
        "defines_ancestry",
        "reverse_relationship_id",
        "relationship_concept_id",
    ),
    "CONCEPT_SYNONYM.csv": (
        "concept_id",
        "concept_synonym_name",
        "language_concept_id",
    ),
    "CONCEPT_ANCESTOR.csv": (
        "ancestor_concept_id",
        "descendant_concept_id",
        "min_levels_of_separation",
        "max_levels_of_separation",
    ),
    "DRUG_STRENGTH.csv": (
        "drug_concept_id",
        "ingredient_concept_id",
        "amount_value",
        "amount_unit_concept_id",
        "numerator_value",
        "numerator_unit_concept_id",
        "denominator_value",
        "denominator_unit_concept_id",
        "box_size",
        "valid_start_date",
        "valid_end_date",
        "invalid_reason",
    ),
}

# Optional CDM v5.5 Athena files supported by seedJob and etlAssetsJob when present.
OPTIONAL_ATHENA_SCHEMAS: dict[str, tuple[str, ...]] = {
    "SOURCE_TO_CONCEPT_MAP.csv": (
        "source_code",
        "source_concept_id",
        "source_vocabulary_id",
        "source_code_description",
        "target_concept_id",
        "target_vocabulary_id",
        "valid_start_date",
        "valid_end_date",
        "invalid_reason",
    ),
    "PACK_CONTENT.csv": (
        "pack_concept_id",
        "drug_concept_id",
        "amount",
        "box_size",
    ),
    "CONCEPT_METADATA.csv": (
        "concept_id",
        "concept_category",
        "reuse_status",
    ),
    "CONCEPT_RELATIONSHIP_METADATA.csv": (
        "concept_id_1",
        "concept_id_2",
        "relationship_id",
        "relationship_predicate_id",
        "relationship_group",
        "mapping_source",
        "confidence",
        "mapping_tool",
        "mapper",
        "reviewer",
    ),
}

# Core tables that must contain at least one row for a valid vocabulary bundle.
NONEMPTY_CORE_FILES: frozenset[str] = frozenset({
    "CONCEPT.csv",
    "VOCABULARY.csv",
    "DOMAIN.csv",
    "CONCEPT_CLASS.csv",
    "RELATIONSHIP.csv",
})


@dataclass(frozen=True)
class ChartBudget:
    """Configured or default chart limits (defaults match charts/omop & charts/data2evidence)."""

    cdm_pvc_gib: float = 50.0
    cdm_memory_gib: float = 4.0
    usagi_heap_gib: float = 2.0
    usagi_memory_gib: float = 3.0
    etl_memory_gib: float = 6.0
    shared_nfs_gib: float = 100.0
    trex_pvc_gib: float = 20.0
    trex_memory_gib: float = 6.0
    reader_connection_limit: int = 40
    target_seats: int = 50


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_vocab_fingerprint(vocab_dir: Path) -> str:
    """Compute ``vocab_source_sha256`` identically to charts/omop/files/vocab_fingerprint.sh."""
    lines: list[str] = []
    for name in FINGERPRINT_FILES:
        fpath = vocab_dir / name
        if fpath.is_file():
            lines.append(f"{_sha256_file(fpath)}  {name}\n")
        else:
            lines.append(f"missing  {name}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def _inspect_tsv(
    path: Path,
    expected_columns: Sequence[str],
    *,
    extract_vocab_cols: Sequence[int] = (),
    count_standard_col: int | None = None,
    count_maps_to: bool = False,
    extract_none_version: bool = False,
) -> dict[str, Any]:
    """Validate TSV header and stream rows without loading large Athena files into memory."""
    size_bytes = path.stat().st_size
    vocab_ids: set[str] = set()
    standard_concepts = 0
    maps_to_active = 0
    vocabulary_version: str | None = None
    has_crlf = False
    row_count = 0
    malformed_rows = 0

    with path.open("rb") as raw_handle:
        first_line = raw_handle.readline()
        if not first_line:
            return {
                "size_bytes": size_bytes,
                "header_ok": False,
                "header_error": "file is empty (missing header)",
                "row_count": 0,
                "has_crlf": False,
                "malformed_rows": 0,
                "vocab_ids": [],
                "standard_concepts": 0,
                "maps_to_active": 0,
                "vocabulary_version": None,
            }
        if first_line.endswith(b"\r\n"):
            has_crlf = True
        header_text = first_line.decode("utf-8", errors="replace").rstrip("\r\n")
        actual_cols = [col.strip().lower() for col in header_text.split("\t")]
        expected_lower = [col.lower() for col in expected_columns]
        header_ok = actual_cols == expected_lower
        header_error = None
        if not header_ok:
            if "\t" not in header_text and "," in header_text:
                header_error = (
                    "file appears comma-delimited instead of Athena tab-delimited (TSV)"
                )
            else:
                header_error = (
                    f"expected {len(expected_lower)} columns {expected_lower}, "
                    f"found {len(actual_cols)} columns {actual_cols}"
                )

        expected_ncols = len(expected_lower)
        for raw_line in raw_handle:
            if not raw_line or raw_line in {b"\n", b"\r\n"}:
                continue
            if not has_crlf and raw_line.endswith(b"\r\n"):
                has_crlf = True
            row_count += 1
            if not header_ok:
                continue
            parts = raw_line.decode("utf-8", errors="replace").rstrip("\r\n").split("\t")
            if len(parts) != expected_ncols:
                malformed_rows += 1
                continue
            for col_idx in extract_vocab_cols:
                # Preserve exact TSV cell bytes (no .strip()) so preflight matches
                # seedJob's awk/PostgreSQL and etlAssetsJob's DuckDB literal comparison.
                val = parts[col_idx]
                if val:
                    vocab_ids.add(val)
            if count_standard_col is not None and parts[count_standard_col] == "S":
                standard_concepts += 1
            if count_maps_to and parts[2] == "Maps to" and parts[5] == "":
                maps_to_active += 1
            if extract_none_version and parts[0] == "None" and parts[3]:
                vocabulary_version = parts[3]

    return {
        "size_bytes": size_bytes,
        "header_ok": header_ok,
        "header_error": header_error,
        "row_count": row_count,
        "has_crlf": has_crlf,
        "malformed_rows": malformed_rows,
        "vocab_ids": sorted(vocab_ids),
        "standard_concepts": standard_concepts,
        "maps_to_active": maps_to_active,
        "vocabulary_version": vocabulary_version,
    }


def estimate_resources(
    *,
    raw_tsv_bytes: int,
    concept_bytes: int,
    synonym_bytes: int,
    relationship_bytes: int,
    concept_rows: int,
    synonym_rows: int,
    budget: ChartBudget = ChartBudget(),
) -> dict[str, Any]:
    """Estimate PostgreSQL, Usagi, DuckDB, NFS, and Trex requirements vs chart defaults."""
    raw_gib = raw_tsv_bytes / GIB
    concept_syn_gib = (concept_bytes + synonym_bytes) / GIB
    rel_gib = relationship_bytes / GIB

    # PostgreSQL vocab schema sizing:
    # - heap tables (~1.35x TSV bytes for tuple headers/alignment)
    # - 15 B-tree indexes created by seedJob (~1.15x TSV bytes)
    # - 3 pg_trgm GIN indexes on concept_name, concept_code, concept_synonym_name (~2.4x)
    # - peak WAL + sort/index build temp during atomic TRUNCATE + \copy + CREATE INDEX (~1.5x)
    # - base CDM clinical tables + results/Achilles allowance (10 GiB) + 25% safety margin
    pg_heap_gib = raw_gib * 1.35
    pg_btree_gib = raw_gib * 1.15
    pg_trgm_gin_gib = concept_syn_gib * 2.40
    pg_wal_temp_gib = raw_gib * 1.50
    pg_base_cdm_gib = 10.0
    pg_vocab_steady_gib = pg_heap_gib + pg_btree_gib + pg_trgm_gin_gib
    pg_recommended_pvc_gib = max(
        20, math.ceil((pg_vocab_steady_gib + pg_wal_temp_gib + pg_base_cdm_gib) * 1.25)
    )

    if concept_rows >= 5_000_000 or raw_gib >= 8.0:
        pg_recommended_mem_gib = 16
    elif concept_rows >= 1_000_000 or raw_gib >= 2.0:
        pg_recommended_mem_gib = 8
    else:
        pg_recommended_mem_gib = 4

    # Usagi BerkeleyDB + Lucene index builder sizing:
    usagi_heap_gib = max(
        2,
        math.ceil(1.5 + (concept_rows / 1_000_000.0) * 1.2 + (synonym_rows / 2_000_000.0) * 0.5),
    )
    usagi_memory_gib = max(3, math.ceil(usagi_heap_gib * 1.5))
    usagi_index_disk_gib = concept_syn_gib * 1.40 + rel_gib * 0.15

    # DuckDB vocab.duckdb (etlAssetsJob) sizing:
    # Columnar compressed tables + 3 indexes (~0.65x raw TSV); atomic staging needs ~2x on NFS.
    duckdb_size_gib = max(0.05, raw_gib * 0.65)
    etl_recommended_mem_gib = max(4, math.ceil(2.0 + raw_gib * 1.1))

    # Shared NFS peak usage: staged TSVs + Usagi index (2x during swap) + vocab.duckdb (2x staging)
    shared_nfs_peak_gib = math.ceil(
        (raw_gib + usagi_index_disk_gib * 2.0 + duckdb_size_gib * 2.0 + 2.0) * 1.15
    )

    # Data2Evidence Trex embedded DuckDB cache + FTS indexes (d2e_cache.py):
    # Copies curated concept + concept_synonym + clinical tables and builds FTS inverted indexes.
    # d2e_cache.py refuses overwrite (new dataset UUID per release), so cutover needs ~2x cache.
    trex_cache_single_gib = max(0.5, concept_syn_gib * 1.80 + 1.0)
    trex_cache_cutover_gib = trex_cache_single_gib * 2.0
    trex_recommended_pvc_gib = max(20, math.ceil(trex_cache_cutover_gib * 1.35))
    trex_recommended_mem_gib = max(6, math.ceil(2.0 + concept_syn_gib * 2.5))

    warnings: list[dict[str, Any]] = []

    def warn(component: str, setting: str, configured: Any, recommended: Any, message: str) -> None:
        warnings.append({
            "component": component,
            "setting": setting,
            "configured": configured,
            "recommended": recommended,
            "message": message,
        })

    if pg_recommended_pvc_gib > budget.cdm_pvc_gib:
        warn(
            "cdmPostgres",
            "cdmPostgres.persistence.size",
            f"{budget.cdm_pvc_gib:g}Gi",
            f"{pg_recommended_pvc_gib}Gi",
            f"Estimated CDM PostgreSQL storage with pg_trgm GIN indexes and WAL/build headroom "
            f"is {pg_recommended_pvc_gib}Gi, exceeding configured {budget.cdm_pvc_gib:g}Gi "
            "(chart default 50Gi).",
        )
    if pg_recommended_mem_gib > budget.cdm_memory_gib:
        warn(
            "cdmPostgres",
            "cdmPostgres.resources.limits.memory",
            f"{budget.cdm_memory_gib:g}Gi",
            f"{pg_recommended_mem_gib}Gi",
            f"Estimated CDM PostgreSQL memory for full-vocabulary GIN index builds and concurrent "
            f"search is {pg_recommended_mem_gib}Gi, exceeding configured {budget.cdm_memory_gib:g}Gi "
            "(chart default 4Gi).",
        )
    if usagi_heap_gib > budget.usagi_heap_gib:
        warn(
            "usagiIndexJob",
            "usagiIndexJob.heap",
            f"{budget.usagi_heap_gib:g}g",
            f"{usagi_heap_gib}g",
            f"Estimated Usagi JVM heap is {usagi_heap_gib}g, exceeding configured "
            f"{budget.usagi_heap_gib:g}g (chart default 2g).",
        )
    if usagi_memory_gib > budget.usagi_memory_gib:
        warn(
            "usagiIndexJob",
            "usagiIndexJob.resources.limits.memory",
            f"{budget.usagi_memory_gib:g}Gi",
            f"{usagi_memory_gib}Gi",
            f"Estimated Usagi container memory limit is {usagi_memory_gib}Gi, exceeding configured "
            f"{budget.usagi_memory_gib:g}Gi (chart default 3Gi).",
        )
    if etl_recommended_mem_gib > budget.etl_memory_gib:
        warn(
            "etlAssetsJob",
            "etlAssetsJob.resources.limits.memory",
            f"{budget.etl_memory_gib:g}Gi",
            f"{etl_recommended_mem_gib}Gi",
            f"Estimated DuckDB vocab.duckdb build memory is {etl_recommended_mem_gib}Gi, exceeding "
            f"configured {budget.etl_memory_gib:g}Gi (chart default 6Gi).",
        )
    if shared_nfs_peak_gib > budget.shared_nfs_gib:
        warn(
            "sharedNfs",
            "sharedNfs.size",
            f"{budget.shared_nfs_gib:g}Gi",
            f"{shared_nfs_peak_gib}Gi",
            f"Estimated omop-shared-nfs-data peak usage (TSVs + Usagi swap + DuckDB staging) is "
            f"{shared_nfs_peak_gib}Gi, exceeding configured {budget.shared_nfs_gib:g}Gi "
            "(chart default 100Gi).",
        )
    if trex_recommended_pvc_gib > budget.trex_pvc_gib:
        warn(
            "data2evidence",
            "persistence.trex.size",
            f"{budget.trex_pvc_gib:g}Gi",
            f"{trex_recommended_pvc_gib}Gi",
            f"Estimated Data2Evidence Trex PVC size for two-release cutover + FTS indexes is "
            f"{trex_recommended_pvc_gib}Gi, exceeding configured {budget.trex_pvc_gib:g}Gi "
            "(chart default 20Gi).",
        )
    if trex_recommended_mem_gib > budget.trex_memory_gib:
        warn(
            "data2evidence",
            "resources.trex.limits.memory",
            f"{budget.trex_memory_gib:g}Gi",
            f"{trex_recommended_mem_gib}Gi",
            f"Estimated Data2Evidence Trex memory for DuckDB FTS index build is "
            f"{trex_recommended_mem_gib}Gi, exceeding configured {budget.trex_memory_gib:g}Gi "
            "(chart default 6Gi).",
        )
    if budget.reader_connection_limit < budget.target_seats:
        warn(
            "cdmPostgres",
            "cdmPostgres.roleLimits.readerConnectionLimit",
            budget.reader_connection_limit,
            budget.target_seats + 5,
            f"Configured omop_reader connection limit ({budget.reader_connection_limit}, chart "
            f"default 40) is below target workshop seats ({budget.target_seats}). Raise "
            f"cdmPostgres.roleLimits.readerConnectionLimit (e.g. to {budget.target_seats + 5}) "
            "and bump cdmPostgres.bootstrapJob.revision with bootstrapJob.enabled=true on an "
            "existing PVC so ALTER ROLE applies. Verify node CPU/RAM/FUSE seat capacity separately.",
        )

    return {
        "input_sizes": {
            "raw_tsv_gib": round(raw_gib, 3),
            "concept_and_synonym_gib": round(concept_syn_gib, 3),
            "relationship_gib": round(rel_gib, 3),
            "concept_rows": concept_rows,
            "synonym_rows": synonym_rows,
        },
        "postgresql": {
            "heap_gib": round(pg_heap_gib, 2),
            "btree_indexes_gib": round(pg_btree_gib, 2),
            "pg_trgm_gin_gib": round(pg_trgm_gin_gib, 2),
            "wal_and_build_temp_gib": round(pg_wal_temp_gib, 2),
            "base_cdm_and_results_gib": pg_base_cdm_gib,
            "recommended_pvc_gib": pg_recommended_pvc_gib,
            "recommended_memory_gib": pg_recommended_mem_gib,
        },
        "usagi": {
            "recommended_heap_gib": usagi_heap_gib,
            "recommended_memory_gib": usagi_memory_gib,
            "estimated_index_disk_gib": round(usagi_index_disk_gib, 2),
        },
        "duckdb_etl_assets": {
            "estimated_vocab_duckdb_gib": round(duckdb_size_gib, 2),
            "recommended_memory_gib": etl_recommended_mem_gib,
            "estimated_shared_nfs_peak_gib": shared_nfs_peak_gib,
        },
        "d2e_trex": {
            "estimated_single_cache_gib": round(trex_cache_single_gib, 2),
            "estimated_cutover_cache_gib": round(trex_cache_cutover_gib, 2),
            "recommended_pvc_gib": trex_recommended_pvc_gib,
            "recommended_memory_gib": trex_recommended_mem_gib,
        },
        "chart_budget": asdict(budget),
        "warnings": warnings,
    }


def inspect_athena_dir(
    vocab_dir: Path,
    *,
    vocabulary_allowlist: Sequence[str] | None = None,
    budget: ChartBudget = ChartBudget(),
) -> dict[str, Any]:
    """Run all offline Athena TSV checks and resource estimates on ``vocab_dir``."""
    errors: list[str] = []
    structural_warnings: list[str] = []

    if not vocab_dir.is_dir():
        raise FileNotFoundError(f"Athena vocabulary directory not found: {vocab_dir}")

    file_reports: dict[str, dict[str, Any]] = {}
    missing_required: list[str] = []
    vocab_table_ids: set[str] = set()
    concept_table_ids: set[str] = set()
    stcm_vocab_ids: set[str] = set()
    standard_concepts = 0
    maps_to_active = 0
    vocabulary_version: str | None = None
    raw_tsv_bytes = 0

    for fname, schema in REQUIRED_ATHENA_SCHEMAS.items():
        fpath = vocab_dir / fname
        if not fpath.is_file():
            missing_required.append(fname)
            errors.append(f"Missing required Athena file: {fname}")
            file_reports[fname] = {"present": False, "required": True}
            continue
        info = _inspect_tsv(
            fpath,
            schema,
            extract_vocab_cols=(
                (0,) if fname == "VOCABULARY.csv" else ((3,) if fname == "CONCEPT.csv" else ())
            ),
            count_standard_col=5 if fname == "CONCEPT.csv" else None,
            count_maps_to=(fname == "CONCEPT_RELATIONSHIP.csv"),
            extract_none_version=(fname == "VOCABULARY.csv"),
        )
        file_reports[fname] = {"present": True, "required": True, **info}
        raw_tsv_bytes += info["size_bytes"]
        if not info["header_ok"]:
            errors.append(f"{fname}: invalid header ({info['header_error']})")
        if info["has_crlf"]:
            structural_warnings.append(
                f"{fname}: contains CRLF line endings; convert to LF before PostgreSQL \\copy."
            )
        if info["malformed_rows"] > 0:
            errors.append(
                f"{fname}: {info['malformed_rows']} row(s) have a column count mismatch."
            )
        if fname in NONEMPTY_CORE_FILES and info["row_count"] == 0:
            errors.append(f"{fname}: core Athena table has 0 data rows.")
        elif info["row_count"] == 0:
            structural_warnings.append(f"{fname}: required table has 0 data rows.")

        if fname == "VOCABULARY.csv":
            vocab_table_ids.update(info["vocab_ids"])
            vocabulary_version = info["vocabulary_version"]
        elif fname == "CONCEPT.csv":
            concept_table_ids.update(info["vocab_ids"])
            standard_concepts = info["standard_concepts"]
        elif fname == "CONCEPT_RELATIONSHIP.csv":
            maps_to_active = info["maps_to_active"]

    for fname, schema in OPTIONAL_ATHENA_SCHEMAS.items():
        fpath = vocab_dir / fname
        if not fpath.is_file():
            file_reports[fname] = {"present": False, "required": False}
            continue
        info = _inspect_tsv(
            fpath,
            schema,
            extract_vocab_cols=(2, 5) if fname == "SOURCE_TO_CONCEPT_MAP.csv" else (),
        )
        file_reports[fname] = {"present": True, "required": False, **info}
        raw_tsv_bytes += info["size_bytes"]
        if not info["header_ok"]:
            errors.append(f"{fname}: invalid header ({info['header_error']})")
        if info["has_crlf"]:
            structural_warnings.append(
                f"{fname}: contains CRLF line endings; convert to LF before PostgreSQL \\copy."
            )
        if info["malformed_rows"] > 0:
            errors.append(
                f"{fname}: {info['malformed_rows']} row(s) have a column count mismatch."
            )
        if fname == "SOURCE_TO_CONCEPT_MAP.csv":
            stcm_vocab_ids.update(info["vocab_ids"])

    all_present_vocabs = sorted(vocab_table_ids | concept_table_ids | stcm_vocab_ids)
    undeclared_vocabs = sorted(concept_table_ids - vocab_table_ids)
    if undeclared_vocabs and "VOCABULARY.csv" not in missing_required:
        structural_warnings.append(
            f"CONCEPT.csv references vocabulary_id(s) absent from VOCABULARY.csv: "
            f"{', '.join(undeclared_vocabs)}"
        )

    cleaned_allowlist: list[str] = []
    disallowed_vocabs: list[str] = []
    if vocabulary_allowlist is not None:
        # Match seedJob's btrim() on the configured CSV allowlist while comparing
        # TSV vocabulary_id values literally (unstripped).
        cleaned_allowlist = sorted({v.strip() for v in vocabulary_allowlist if v.strip()})
        if not cleaned_allowlist:
            errors.append(
                "Vocabulary allowlist was explicitly provided but contains no vocabulary_id entries; "
                "refusing to disable allowlist enforcement."
            )
            disallowed_vocabs = list(all_present_vocabs)
        else:
            allowed_set = set(cleaned_allowlist)
            disallowed_vocabs = sorted(v for v in all_present_vocabs if v not in allowed_set)
            if disallowed_vocabs:
                errors.append(
                    "Vocabulary allowlist violation — disallowed vocabulary_id(s): "
                    + ", ".join(repr(v) if v != v.strip() else v for v in disallowed_vocabs)
                )

    vocab_sha = compute_vocab_fingerprint(vocab_dir)
    concept_info = file_reports["CONCEPT.csv"]
    synonym_info = file_reports["CONCEPT_SYNONYM.csv"]
    rel_info = file_reports["CONCEPT_RELATIONSHIP.csv"]

    estimates = estimate_resources(
        raw_tsv_bytes=raw_tsv_bytes,
        concept_bytes=int(concept_info.get("size_bytes", 0)),
        synonym_bytes=int(synonym_info.get("size_bytes", 0)),
        relationship_bytes=int(rel_info.get("size_bytes", 0)),
        concept_rows=int(concept_info.get("row_count", 0)),
        synonym_rows=int(synonym_info.get("row_count", 0)),
        budget=budget,
    )

    return {
        "vocab_dir": str(vocab_dir),
        "status": "FAIL" if errors else ("WARN" if (structural_warnings or estimates["warnings"]) else "PASS"),
        "vocab_source_sha256": vocab_sha,
        "vocabulary_version": vocabulary_version,
        "summary": {
            "required_files_present": len(REQUIRED_ATHENA_SCHEMAS) - len(missing_required),
            "required_files_total": len(REQUIRED_ATHENA_SCHEMAS),
            "missing_required_files": missing_required,
            "total_tsv_bytes": raw_tsv_bytes,
            "concepts": int(concept_info.get("row_count", 0)),
            "standard_concepts": standard_concepts,
            "active_maps_to": maps_to_active,
            "relationships": int(rel_info.get("row_count", 0)),
            "synonyms": int(synonym_info.get("row_count", 0)),
            "ancestors": int(file_reports["CONCEPT_ANCESTOR.csv"].get("row_count", 0)),
            "present_vocabularies": all_present_vocabs,
            "vocabulary_allowlist": cleaned_allowlist,
            "disallowed_vocabularies": disallowed_vocabs,
        },
        "files": {
            name: {
                k: v for k, v in rep.items()
                if k not in {"vocab_ids", "standard_concepts", "maps_to_active", "vocabulary_version"}
            }
            for name, rep in file_reports.items()
        },
        "estimates": estimates,
        "errors": errors,
        "structural_warnings": structural_warnings,
    }


def format_report(report: Mapping[str, Any]) -> str:
    """Format a concise operator-ready preflight report."""
    s = report["summary"]
    est = report["estimates"]
    pg = est["postgresql"]
    usagi = est["usagi"]
    duck = est["duckdb_etl_assets"]
    trex = est["d2e_trex"]

    lines = [
        "OMOP Full-Athena Upgrade Preflight Report",
        f"Directory:           {report['vocab_dir']}",
        f"vocab_source_sha256: {report['vocab_source_sha256']}",
        f"Vocabulary version:  {report['vocabulary_version'] or '(not set on None row)'}",
        (
            f"Required files:      {s['required_files_present']}/{s['required_files_total']} | "
            f"Concepts: {s['concepts']:,} ({s['standard_concepts']:,} standard) | "
            f"Active Maps to: {s['active_maps_to']:,}"
        ),
        f"Vocabularies ({len(s['present_vocabularies'])}):   {', '.join(s['present_vocabularies'][:20])}"
        + (" ..." if len(s["present_vocabularies"]) > 20 else ""),
        "",
        "File Checks:",
    ]
    for name, info in report["files"].items():
        if not info["present"]:
            if info["required"]:
                lines.append(f"  MISSING  {name} (REQUIRED)")
            continue
        state = "OK" if info["header_ok"] and info["malformed_rows"] == 0 else "ERR"
        size_mb = info["size_bytes"] / (1024 * 1024)
        lines.append(
            f"  {state:<7}  {name:<34} {info['row_count']:>12,} rows  {size_mb:>8.1f} MiB"
        )

    lines.extend([
        "",
        "Estimated Resource Requirements (vs configured/default chart limits):",
        (
            f"  cdmPostgres PVC:   ~{pg['recommended_pvc_gib']}Gi recommended "
            f"(heap {pg['heap_gib']}Gi + btree {pg['btree_indexes_gib']}Gi + "
            f"pg_trgm GIN {pg['pg_trgm_gin_gib']}Gi + WAL/temp {pg['wal_and_build_temp_gib']}Gi "
            f"+ base {pg['base_cdm_and_results_gib']}Gi + 25% margin) | "
            f"memory: {pg['recommended_memory_gib']}Gi"
        ),
        (
            f"  usagiIndexJob:     heap {usagi['recommended_heap_gib']}g, "
            f"memory limit {usagi['recommended_memory_gib']}Gi, "
            f"index disk ~{usagi['estimated_index_disk_gib']}Gi"
        ),
        (
            f"  etlAssetsJob:      vocab.duckdb ~{duck['estimated_vocab_duckdb_gib']}Gi, "
            f"memory limit {duck['recommended_memory_gib']}Gi, "
            f"sharedNfs peak ~{duck['estimated_shared_nfs_peak_gib']}Gi"
        ),
        (
            f"  d2e Trex cache:    single ~{trex['estimated_single_cache_gib']}Gi, "
            f"2x cutover ~{trex['estimated_cutover_cache_gib']}Gi, "
            f"PVC {trex['recommended_pvc_gib']}Gi, memory limit {trex['recommended_memory_gib']}Gi"
        ),
    ])

    if report["errors"]:
        lines.append("")
        lines.append("Blocking Errors:")
        for err in report["errors"]:
            lines.append(f"  ERROR: {err}")

    if report["structural_warnings"] or est["warnings"]:
        lines.append("")
        lines.append("Warnings:")
        for w in report["structural_warnings"]:
            lines.append(f"  WARN:  {w}")
        for w in est["warnings"]:
            lines.append(f"  WARN:  [{w['setting']}] {w['message']}")

    lines.extend([
        "",
        f"Next step: pin usagiIndexJob.expectedVocabSha256={report['vocab_source_sha256']!r} "
        "after verifying backup and isolated staging load.",
        f"Preflight status: {report['status']}",
    ])
    return "\n".join(lines)


def _parse_allowlist(
    raw_items: Sequence[str] | None, allowlist_file: Path | None
) -> list[str] | None:
    if raw_items is None and allowlist_file is None:
        return None
    values: list[str] = []
    for item in raw_items or ():
        for part in item.split(","):
            part = part.strip()
            if part:
                values.append(part)
    if allowlist_file is not None:
        for line in allowlist_file.read_text(encoding="utf-8").splitlines():
            cleaned = line.strip()
            if cleaned and not cleaned.startswith("#"):
                values.append(cleaned)
    return sorted(set(values))


def build_parser() -> argparse.ArgumentParser:
    defaults = ChartBudget()
    parser = argparse.ArgumentParser(
        description="Offline preflight validator and sizing estimator for full-Athena OMOP upgrades."
    )
    parser.add_argument("vocab_dir", type=Path, help="Path to staged Athena TSV directory")
    parser.add_argument(
        "--vocabulary-allowlist",
        action="append",
        default=None,
        help="Comma-separated or repeated allowed vocabulary_id values (fail-closed; empty list is rejected)",
    )
    parser.add_argument(
        "--vocabulary-allowlist-file",
        type=Path,
        default=None,
        help="Optional newline-delimited file of allowed vocabulary_id values",
    )
    parser.add_argument("--cdm-pvc-gib", type=float, default=defaults.cdm_pvc_gib)
    parser.add_argument("--cdm-mem-gib", type=float, default=defaults.cdm_memory_gib)
    parser.add_argument("--usagi-heap-gib", type=float, default=defaults.usagi_heap_gib)
    parser.add_argument("--usagi-mem-gib", type=float, default=defaults.usagi_memory_gib)
    parser.add_argument("--etl-mem-gib", type=float, default=defaults.etl_memory_gib)
    parser.add_argument("--shared-nfs-gib", type=float, default=defaults.shared_nfs_gib)
    parser.add_argument("--trex-pvc-gib", type=float, default=defaults.trex_pvc_gib)
    parser.add_argument("--trex-mem-gib", type=float, default=defaults.trex_memory_gib)
    parser.add_argument(
        "--reader-connection-limit",
        type=int,
        default=defaults.reader_connection_limit,
        help=f"Configured cdmPostgres.roleLimits.readerConnectionLimit (chart default {defaults.reader_connection_limit})",
    )
    parser.add_argument(
        "--target-seats",
        type=int,
        default=defaults.target_seats,
        help=f"Target concurrent workshop seats (default {defaults.target_seats})",
    )
    parser.add_argument(
        "--strict-warnings",
        action="store_true",
        help="Exit 1 when any sizing or structural warning is raised",
    )
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        allowlist = _parse_allowlist(args.vocabulary_allowlist, args.vocabulary_allowlist_file)
        budget = ChartBudget(
            cdm_pvc_gib=args.cdm_pvc_gib,
            cdm_memory_gib=args.cdm_mem_gib,
            usagi_heap_gib=args.usagi_heap_gib,
            usagi_memory_gib=args.usagi_mem_gib,
            etl_memory_gib=args.etl_mem_gib,
            shared_nfs_gib=args.shared_nfs_gib,
            trex_pvc_gib=args.trex_pvc_gib,
            trex_memory_gib=args.trex_mem_gib,
            reader_connection_limit=args.reader_connection_limit,
            target_seats=args.target_seats,
        )
        report = inspect_athena_dir(
            args.vocab_dir,
            vocabulary_allowlist=allowlist,
            budget=budget,
        )
    except OSError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))

    if report["errors"]:
        return 1
    if args.strict_warnings and (report["structural_warnings"] or report["estimates"]["warnings"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
