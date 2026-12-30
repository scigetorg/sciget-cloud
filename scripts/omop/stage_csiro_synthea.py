#!/usr/bin/env python3
"""Download, verify, and deterministically sample CSIRO Queensland Synthea CSVs.

Dataset:
  CSIRO Data Collection csiro:61499v1
  "Australian synthetic healthcare data with Synthea"
  DOI: https://doi.org/10.25919/efcw-bm49
  Licence: Creative Commons Attribution 4.0 International (CC-BY 4.0)

Important spike-verified facts about csiro:61499v1:
  - The 17 files under `csv/` are the 117,258-patient Queensland cohort
    (Synthea v3.x CSV schema; clinical codes are standard SNOMED CT, RxNorm,
    and CVX rather than SNOMED CT-AU/AMT; `observations.csv` and
    `claims_transactions.csv` are absent upstream; `csv/sample.csv` is an R
    preview file and is ignored).
  - The 20 gzipped NDJSON files under `300k/fhir/` are a Massachusetts cohort
    (342,876 patients), NOT Queensland, and are never downloaded by this tool.
  - CSIRO DAP v2 publishes file IDs, exact byte sizes, and S3 version IDs /
    ETags, but does not publish SHA-256 digests. Remote staging therefore
    fails closed unless every requested file has a pinned SHA-256 (built-in or
    via `--checksums-file`). Capture-only lockfile generation
    (`--capture-checksums-out`) is strictly separated from dataset publication
    and never stages an output bundle.

Never commit staged CSV outputs to git. Stage outputs onto the shared read-only
ETL volume (`/export/etl-source/csiro-qld-1000`) owned by `0:0`, `a+rX,go-w`,
with zero symlinks, using gapless in-place file swaps inside the preserved
directory inode.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from typing import Any
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

CSIRO_COLLECTION_ID = "csiro:61499v1"
CSIRO_DOI = "10.25919/efcw-bm49"
CSIRO_DOI_URL = "https://doi.org/10.25919/efcw-bm49"
CSIRO_DAP_DATA_URL = "https://data.csiro.au/dap/ws/v2/collections/61499/data"
CSIRO_LICENSE_SPDX = "CC-BY-4.0"
CSIRO_LICENSE_NAME = "Creative Commons Attribution 4.0 International Licence"
CSIRO_LICENSE_URL = "https://creativecommons.org/licenses/by/4.0/"
CSIRO_ATTRIBUTION = (
    "Diouf, Ibrahima; O'Brien, Mitchell; Hassanzadeh, Hamed; Truran, Donna; "
    "Ngo, Hoa; Raniga, Parnesh; Bauer, Denis; Hansen, David; Khanna, Sankalp; "
    "Reguant Comellas, Roc; Lawley, Michael; & Grimes, John (2024): "
    "Australian synthetic healthcare data with Synthea. v1. CSIRO. "
    "Data Collection. https://doi.org/10.25919/efcw-bm49"
)

ALLOWED_DOWNLOAD_HOSTS = frozenset({"data.csiro.au", "s3.data.csiro.au"})
CLASSIFICATION = "synthetic-and-open-only"
DEFAULT_SAMPLE_SIZE = 1000
DEFAULT_MAX_FILE_BYTES = 2_500_000_000  # 2.5 GB (> encounters.csv 2.25 GB)
DEFAULT_MAX_TOTAL_BYTES = 5_000_000_000  # 5.0 GB (> core 7 CSVs ~4.57 GB)
STREAM_CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True)
class PinnedRemoteFile:
    remote_name: str
    local_name: str
    dap_id: int
    size_bytes: int
    s3_etag: str
    s3_version_id: str
    sha256: str | None = None


# Pinned from https://data.csiro.au/dap/ws/v2/collections/61499/data (v1).
# Small reference files include verified SHA-256 digests directly; large files
# require operator-pinned SHA-256 values via --checksums-file (fail-closed).
PINNED_FILES: dict[str, PinnedRemoteFile] = {
    "patients.csv": PinnedRemoteFile(
        remote_name="csv/patients.csv",
        local_name="patients.csv",
        dap_id=76162088,
        size_bytes=33_035_562,
        s3_etag="4df76a4bd5298061e2fa1a5279696f98",
        s3_version_id="QTE5NTAxNkMtQ0I5QS0xMUVFLThCMEItMEI1ODAwQkZGN0Iw",
    ),
    "organizations.csv": PinnedRemoteFile(
        remote_name="csv/organizations.csv",
        local_name="organizations.csv",
        dap_id=76162084,
        size_bytes=112_361,
        s3_etag="bf0b2f1fcf24246638af15a2c0429095",
        s3_version_id="OUY1N0Q4NUMtQ0I5QS0xMUVFLTlGQTctRTA4RTAwQkY2NEI0",
        sha256="1f09f139c9cc6dc00c4f683c47b44b5cbdef90280bf8807416e71eef4ae4c8b2",
    ),
    "providers.csv": PinnedRemoteFile(
        remote_name="csv/providers.csv",
        local_name="providers.csv",
        dap_id=76162121,
        size_bytes=143_547,
        s3_etag="6ee8026b9500af4116a399097032aa3f",
        s3_version_id="RDJEMjFBMjYtQ0I5QS0xMUVFLThDQ0QtQUEzMzAwQkM4ODAz",
        sha256="46b40a8e053497794ca3ea7c62ea8ec6c7ab25a3fe29ca00f044fcf26c9d0849",
    ),
    "payers.csv": PinnedRemoteFile(
        remote_name="csv/payers.csv",
        local_name="payers.csv",
        dap_id=76162083,
        size_bytes=604,
        s3_etag="214fa503d0f359dc25fae3baf7ea5e12",
        s3_version_id="QzkzRTNGNkMtQ0I5QS0xMUVFLTlCNjgtMEE3QjAwQzA4RDk2",
        sha256="103bb7cb05be51e0f7c3b7254aabe4936cbe587d2520a6541e60cdb7eaf53066",
    ),
    "encounters.csv": PinnedRemoteFile(
        remote_name="csv/encounters.csv",
        local_name="encounters.csv",
        dap_id=76162082,
        size_bytes=2_252_389_311,
        s3_etag="7bb499499fa6ab8ee3e98740a9c36c83-215",
        s3_version_id="OENCMThGMTgtQ0I5QS0xMUVFLTk5NTEtNzFCNjAwQzU2NjM1",
    ),
    "conditions.csv": PinnedRemoteFile(
        remote_name="csv/conditions.csv",
        local_name="conditions.csv",
        dap_id=76162077,
        size_bytes=549_311_032,
        s3_etag="4c6439630b0b82e8abab77f2ff4bb9c6-53",
        s3_version_id="OEI2MDI4NjgtQ0I5QS0xMUVFLTk0MDEtMUNGMDAwQzNEOTlF",
    ),
    "medications.csv": PinnedRemoteFile(
        remote_name="csv/medications.csv",
        local_name="medications.csv",
        dap_id=76162080,
        size_bytes=1_734_617_207,
        s3_etag="380467f9867f51737d8227a1d9117ba5-166",
        s3_version_id="OUE1MUMwRkMtQ0I5QS0xMUVFLTgzMjEtQkM3MTAwQzVDNUVE",
    ),
    "allergies.csv": PinnedRemoteFile(
        remote_name="csv/allergies.csv",
        local_name="allergies.csv",
        dap_id=76162076,
        size_bytes=15_559_673,
        s3_etag="f9c3847602b3f63ae66a4111657b6295",
        s3_version_id="OEI2RUI4RDgtQ0I5QS0xMUVFLTg3RDMtNDdGRTAwQkZCOUZG",
    ),
    "careplans.csv": PinnedRemoteFile(
        remote_name="csv/careplans.csv",
        local_name="careplans.csv",
        dap_id=76162078,
        size_bytes=75_213_023,
        s3_etag="0564c929dbab48e1fb2a6bb952d7f9f5",
        s3_version_id="OENCMDc4RTQtQ0I5QS0xMUVFLTk0NDItNzNDNzAwQzFDN0JD",
    ),
    "devices.csv": PinnedRemoteFile(
        remote_name="csv/devices.csv",
        local_name="devices.csv",
        dap_id=76162104,
        size_bytes=12_338_866,
        s3_etag="daef79421d24735ba247c29f9927225e",
        s3_version_id="OEI2QzM4RTItQ0I5QS0xMUVFLTlDRUQtQUE4MDAwQzVDNUVE",
    ),
    "immunizations.csv": PinnedRemoteFile(
        remote_name="csv/immunizations.csv",
        local_name="immunizations.csv",
        dap_id=76162116,
        size_bytes=256_949_913,
        s3_etag="973409ecfb6c3f567b6a2f3e5280ea0d-25",
        s3_version_id="OTI2MjZCRUUtQ0I5QS0xMUVFLTg0NjctMERGNTAwQkZGN0Iw",
    ),
    "procedures.csv": PinnedRemoteFile(
        remote_name="csv/procedures.csv",
        local_name="procedures.csv",
        dap_id=76162087,
        size_bytes=2_302_137_015,
        s3_etag="a6a0cfbdf80f2f9bfd7e3b2ce498ed81-220",
        s3_version_id="Q0JDOTFFNzgtQ0I5QS0xMUVFLThENzItQUMxRjAwQzVGM0Y0",
    ),
    "supplies.csv": PinnedRemoteFile(
        remote_name="csv/supplies.csv",
        local_name="supplies.csv",
        dap_id=76162090,
        size_bytes=23_336_187,
        s3_etag="73b9afdf27133f44c5c75773bc74d1d0",
        s3_version_id="RDU0OTQzQzQtQ0I5QS0xMUVFLTkwMDQtNUM5QzAwQzI2MUE5",
    ),
    "payer_transitions.csv": PinnedRemoteFile(
        remote_name="csv/payer_transitions.csv",
        local_name="payer_transitions.csv",
        dap_id=76162085,
        size_bytes=709_156_711,
        s3_etag="0d9f8bcb17aea68910a6158646e93571-68",
        s3_version_id="QTVBNzRBOUUtQ0I5QS0xMUVFLThEMDAtOUFCQzAwQkZCOUZG",
    ),
}

CORE_TABLES: tuple[str, ...] = (
    "patients.csv",
    "organizations.csv",
    "providers.csv",
    "payers.csv",
    "encounters.csv",
    "conditions.csv",
    "medications.csv",
)

OPTIONAL_TABLES: tuple[str, ...] = (
    "allergies.csv",
    "careplans.csv",
    "devices.csv",
    "immunizations.csv",
    "procedures.csv",
    "supplies.csv",
    "payer_transitions.csv",
)

# Minimum required columns per Synthea CSV (compatible with both Synthea v3.x
# CSIRO exports and Synthea v4.0 exports that add FIPS / SYSTEM).
REQUIRED_COLUMNS: dict[str, tuple[str, ...]] = {
    "patients.csv": ("Id", "BIRTHDATE", "DEATHDATE", "RACE", "ETHNICITY", "GENDER", "STATE"),
    "organizations.csv": ("Id", "NAME", "CITY", "STATE"),
    "providers.csv": ("Id", "ORGANIZATION", "NAME", "GENDER", "SPECIALITY"),
    "payers.csv": ("Id", "NAME"),
    "encounters.csv": (
        "Id", "START", "STOP", "PATIENT", "ORGANIZATION", "PROVIDER", "PAYER",
        "ENCOUNTERCLASS", "CODE", "DESCRIPTION",
    ),
    "conditions.csv": ("START", "STOP", "PATIENT", "ENCOUNTER", "CODE", "DESCRIPTION"),
    "medications.csv": (
        "START", "STOP", "PATIENT", "PAYER", "ENCOUNTER", "CODE", "DESCRIPTION", "DISPENSES",
    ),
    "allergies.csv": ("START", "STOP", "PATIENT", "ENCOUNTER", "CODE", "DESCRIPTION"),
    "careplans.csv": ("Id", "START", "STOP", "PATIENT", "ENCOUNTER", "CODE", "DESCRIPTION"),
    "devices.csv": ("START", "STOP", "PATIENT", "ENCOUNTER", "CODE", "DESCRIPTION"),
    "immunizations.csv": ("DATE", "PATIENT", "ENCOUNTER", "CODE", "DESCRIPTION"),
    "procedures.csv": ("START", "STOP", "PATIENT", "ENCOUNTER", "CODE", "DESCRIPTION"),
    "supplies.csv": ("DATE", "PATIENT", "ENCOUNTER", "CODE", "DESCRIPTION", "QUANTITY"),
    "payer_transitions.csv": ("PATIENT", "START_YEAR", "END_YEAR", "PAYER"),
}


def validate_https_url(url: str, allowed_hosts: frozenset[str] = ALLOWED_DOWNLOAD_HOSTS) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"Refusing non-HTTPS URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Refusing URL with embedded credentials: {url!r}")
    host = parsed.hostname.lower()
    if host not in allowed_hosts:
        raise ValueError(f"Refusing download host {host!r} outside allowlist {sorted(allowed_hosts)}")
    return url


class _AllowlistedRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_https(url: str, accept: str | None = None, timeout: float = 60.0):
    validate_https_url(url)
    headers = {"User-Agent": "sciget-cloud-csiro-synthea-stager/1.0"}
    if accept:
        headers["Accept"] = accept
    opener = build_opener(_AllowlistedRedirectHandler())
    return opener.open(Request(url, headers=headers), timeout=timeout)


def assert_no_symlink_ancestors(path: Path) -> None:
    """Refuse '..' traversal segments and symlinks at any raw path component."""
    raw_str = os.fspath(path)
    raw_parts = Path(raw_str).parts
    if ".." in raw_parts:
        raise ValueError(f"Refusing parent-traversal '..' segment in path: {path}")
    if not os.path.isabs(raw_str):
        cwd_parts = Path(os.getcwd()).parts
        if ".." in cwd_parts:
            raise ValueError(f"Refusing parent-traversal '..' in working directory: {os.getcwd()}")
        full_parts = cwd_parts + tuple(p for p in raw_parts if p not in ("", "."))
    else:
        full_parts = tuple(p for p in raw_parts if p not in ("", "."))
    current = Path(full_parts[0])
    if current.is_symlink():
        raise ValueError(f"Refusing symlink component in path {path}: {current}")
    for part in full_parts[1:]:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"Refusing symlink component in path {path}: {current}")


def assert_no_symlinks(root: Path) -> None:
    """Refuse symlinks at root, any ancestor component, or anywhere beneath root."""
    assert_no_symlink_ancestors(root)
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        for name in list(dirnames) + list(filenames):
            p = dp / name
            if p.is_symlink():
                raise ValueError(f"Refusing symlink inside {root}: {p}")


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def load_checksums_file(path: Path) -> dict[str, str]:
    assert_no_symlink_ancestors(path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "files" in raw and isinstance(raw["files"], dict):
        raw = raw["files"]
    if not isinstance(raw, dict):
        raise ValueError(f"Checksum file {path} must be a JSON object mapping filename -> sha256")
    out: dict[str, str] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not isinstance(val, str):
            raise ValueError(f"Invalid checksum entry {key!r}: {val!r}")
        digest = val.strip().lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"Invalid SHA-256 hex digest for {key!r}: {val!r}")
        norm_key = Path(key).name
        out[norm_key] = digest
    if not out:
        raise ValueError(f"Checksum file {path} is empty; refusing to skip SHA-256 verification")
    return out


def resolve_expected_sha256(
    tables: list[str],
    external_checksums: dict[str, str] | None = None,
) -> dict[str, str | None]:
    resolved: dict[str, str | None] = {}
    ext = external_checksums or {}
    for tbl in tables:
        pinned = PINNED_FILES[tbl].sha256
        override = ext.get(tbl)
        if pinned and override and pinned != override:
            raise ValueError(
                f"Checksum conflict for {tbl}: built-in pin {pinned} != checksums-file {override}"
            )
        resolved[tbl] = override or pinned
    return resolved


def download_csiro_csvs(
    tables: list[str],
    dest_dir: Path,
    *,
    expected_sha256: dict[str, str | None],
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    allow_unpinned_capture: bool = False,
    timeout: float = 60.0,
) -> dict[str, dict[str, Any]]:
    """Download pinned CSIRO Queensland CSVs with strict size, version, and SHA-256 checks."""
    missing_pins = [t for t in tables if not expected_sha256.get(t)]
    if missing_pins and not allow_unpinned_capture:
        raise ValueError(
            "Refusing remote download without pinned SHA-256 checksums for: "
            + ", ".join(missing_pins)
            + ". Provide --checksums-file <json>, or run capture-only mode first with "
            "--capture-checksums-out <json> (without --output-dir) and review the lockfile "
            "before staging."
        )

    assert_no_symlink_ancestors(dest_dir)
    planned_total = 0
    for tbl in tables:
        spec = PINNED_FILES[tbl]
        if spec.size_bytes > max_file_bytes:
            raise ValueError(
                f"{tbl} size ({spec.size_bytes} bytes) exceeds --max-file-bytes ({max_file_bytes})"
            )
        planned_total += spec.size_bytes
    if planned_total > max_total_bytes:
        raise ValueError(
            f"Requested files total {planned_total} bytes, exceeding --max-total-bytes ({max_total_bytes})"
        )

    with _open_https(CSIRO_DAP_DATA_URL, accept="application/json", timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"CSIRO DAP metadata request failed with HTTP {resp.status}")
        dap_payload = json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))

    by_remote = {entry["filename"]: entry for entry in dap_payload.get("file", [])}
    dest_dir.mkdir(parents=True, exist_ok=True)
    assert_no_symlinks(dest_dir)

    provenance: dict[str, dict[str, Any]] = {}
    downloaded_total = 0
    for tbl in tables:
        spec = PINNED_FILES[tbl]
        entry = by_remote.get(spec.remote_name)
        if not entry:
            raise RuntimeError(f"Expected file {spec.remote_name!r} missing from {CSIRO_COLLECTION_ID}")
        if int(entry["id"]) != spec.dap_id:
            raise RuntimeError(
                f"DAP file ID drift for {spec.remote_name}: expected {spec.dap_id}, got {entry['id']}"
            )
        if int(entry["fileSize"]) != spec.size_bytes:
            raise RuntimeError(
                f"DAP fileSize drift for {spec.remote_name}: expected {spec.size_bytes}, got {entry['fileSize']}"
            )
        presigned = entry.get("presignedLink", {}).get("href")
        if not presigned:
            raise RuntimeError(f"Missing presignedLink for {spec.remote_name}")

        target_path = dest_dir / tbl
        assert_no_symlink_ancestors(target_path)
        tmp_path: Path | None = None
        h = hashlib.sha256()
        nbytes = 0
        try:
            with _open_https(presigned, timeout=timeout) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"Download {spec.remote_name} returned HTTP {resp.status}")
                got_etag = (resp.headers.get("ETag") or "").strip('"')
                got_ver = resp.headers.get("x-amz-version-id") or ""
                if got_etag != spec.s3_etag:
                    raise RuntimeError(
                        f"S3 ETag mismatch for {spec.remote_name}: expected {spec.s3_etag}, got {got_etag}"
                    )
                if got_ver != spec.s3_version_id:
                    raise RuntimeError(
                        f"S3 version mismatch for {spec.remote_name}: expected {spec.s3_version_id}, got {got_ver}"
                    )
                # Exclusive 0600 temp file (O_CREAT | O_EXCL) avoids predictable .part races.
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=dest_dir,
                    prefix=f".{tbl}.",
                    suffix=".tmp",
                    delete=False,
                ) as out_fh:
                    tmp_path = Path(out_fh.name)
                    os.chmod(tmp_path, 0o600)
                    while True:
                        chunk = resp.read(STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        nbytes += len(chunk)
                        if nbytes > spec.size_bytes or nbytes > max_file_bytes:
                            raise RuntimeError(
                                f"Download of {spec.remote_name} exceeded expected/cap size ({spec.size_bytes} bytes)"
                            )
                        if downloaded_total + nbytes > max_total_bytes:
                            raise RuntimeError(
                                f"Cumulative download exceeded --max-total-bytes ({max_total_bytes})"
                            )
                        h.update(chunk)
                        out_fh.write(chunk)
            if nbytes != spec.size_bytes:
                raise RuntimeError(
                    f"Truncated download for {spec.remote_name}: expected {spec.size_bytes}, got {nbytes}"
                )
            digest = h.hexdigest()
            exp = expected_sha256.get(tbl)
            if exp and digest != exp:
                raise RuntimeError(
                    f"SHA-256 mismatch for {spec.remote_name}: expected {exp}, got {digest}"
                )
            assert tmp_path is not None
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, target_path)
            tmp_path = None
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

        downloaded_total += nbytes
        provenance[tbl] = {
            "remote_name": spec.remote_name,
            "dap_file_id": spec.dap_id,
            "bytes": nbytes,
            "sha256": digest,
            "s3_etag": spec.s3_etag,
            "s3_version_id": spec.s3_version_id,
            "sha256_verified_against_pin": bool(exp),
        }

    return provenance


def _validate_header(path: Path, table_name: str, fieldnames: list[str] | None) -> list[str]:
    if not fieldnames:
        raise ValueError(f"{path} has no CSV header row")
    if len(set(fieldnames)) != len(fieldnames):
        raise ValueError(f"{path} contains duplicate column names: {fieldnames}")
    required = REQUIRED_COLUMNS[table_name]
    missing = [col for col in required if col not in fieldnames]
    if missing:
        raise ValueError(f"{path} is missing required columns {missing} (found: {fieldnames})")
    return list(fieldnames)


def _row_sort_key(table_name: str, row: dict[str, str], fieldnames: list[str]) -> tuple[str, ...]:
    if "Id" in row:
        return (row["Id"],)
    if table_name in ("conditions.csv", "medications.csv", "allergies.csv", "devices.csv", "procedures.csv"):
        return (
            row.get("PATIENT", ""),
            row.get("ENCOUNTER", ""),
            row.get("START", ""),
            row.get("STOP", ""),
            row.get("CODE", ""),
            row.get("DESCRIPTION", ""),
        )
    if table_name in ("immunizations.csv", "supplies.csv"):
        return (
            row.get("PATIENT", ""),
            row.get("ENCOUNTER", ""),
            row.get("DATE", ""),
            row.get("CODE", ""),
            row.get("DESCRIPTION", ""),
        )
    if table_name == "payer_transitions.csv":
        return (
            row.get("PATIENT", ""),
            row.get("START_YEAR", ""),
            row.get("END_YEAR", ""),
            row.get("PAYER", ""),
        )
    return tuple(row.get(col, "") for col in fieldnames)


def _write_csv_sorted(
    dest: Path,
    fieldnames: list[str],
    rows: list[dict[str, str]],
    table_name: str,
) -> int:
    rows.sort(key=lambda r: _row_sort_key(table_name, r, fieldnames))
    with dest.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def verify_staged_fk_integrity(csv_dir: Path, tables: list[str]) -> dict[str, Any]:
    """Re-read staged CSVs from disk and assert complete foreign-key integrity."""
    assert_no_symlinks(csv_dir)

    def read_rows(name: str) -> tuple[list[str], list[dict[str, str]]]:
        p = csv_dir / name
        with p.open("r", newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            hdr = _validate_header(p, name, reader.fieldnames)
            return hdr, list(reader)

    _, patients = read_rows("patients.csv")
    patient_ids: list[str] = []
    patient_set: set[str] = set()
    for row in patients:
        pid = row["Id"].strip()
        if not pid:
            raise ValueError("patients.csv contains blank Id")
        if pid in patient_set:
            raise ValueError(f"patients.csv contains duplicate Id: {pid}")
        patient_ids.append(pid)
        patient_set.add(pid)
    if patient_ids != sorted(patient_ids):
        raise ValueError("patients.csv is not deterministically sorted by Id ascending")

    _, orgs = read_rows("organizations.csv")
    org_set: set[str] = set()
    for row in orgs:
        oid = row["Id"].strip()
        if not oid or oid in org_set:
            raise ValueError(f"organizations.csv invalid/duplicate Id: {oid!r}")
        org_set.add(oid)

    _, providers = read_rows("providers.csv")
    provider_set: set[str] = set()
    for row in providers:
        prid = row["Id"].strip()
        if not prid or prid in provider_set:
            raise ValueError(f"providers.csv invalid/duplicate Id: {prid!r}")
        provider_set.add(prid)
        oid = row["ORGANIZATION"].strip()
        if oid and oid not in org_set:
            raise ValueError(f"providers.csv {prid} references missing ORGANIZATION {oid}")

    _, payers = read_rows("payers.csv")
    payer_set: set[str] = set()
    for row in payers:
        pyid = row["Id"].strip()
        if not pyid or pyid in payer_set:
            raise ValueError(f"payers.csv invalid/duplicate Id: {pyid!r}")
        payer_set.add(pyid)

    _, encounters = read_rows("encounters.csv")
    encounter_patient: dict[str, str] = {}
    for row in encounters:
        eid = row["Id"].strip()
        pid = row["PATIENT"].strip()
        if not eid or eid in encounter_patient:
            raise ValueError(f"encounters.csv invalid/duplicate Id: {eid!r}")
        if pid not in patient_set:
            raise ValueError(f"encounters.csv {eid} references missing PATIENT {pid}")
        oid = row["ORGANIZATION"].strip()
        if oid and oid not in org_set:
            raise ValueError(f"encounters.csv {eid} references missing ORGANIZATION {oid}")
        prid = row["PROVIDER"].strip()
        if prid and prid not in provider_set:
            raise ValueError(f"encounters.csv {eid} references missing PROVIDER {prid}")
        pyid = row["PAYER"].strip()
        if pyid and pyid not in payer_set:
            raise ValueError(f"encounters.csv {eid} references missing PAYER {pyid}")
        encounter_patient[eid] = pid

    event_counts: dict[str, int] = {}
    for tbl in tables:
        if tbl in ("patients.csv", "organizations.csv", "providers.csv", "payers.csv", "encounters.csv"):
            continue
        hdr, rows = read_rows(tbl)
        event_counts[tbl] = len(rows)
        has_encounter = "ENCOUNTER" in hdr
        has_payer = "PAYER" in hdr
        has_secondary_payer = "SECONDARY_PAYER" in hdr
        for idx, row in enumerate(rows, start=1):
            pid = row["PATIENT"].strip()
            if pid not in patient_set:
                raise ValueError(f"{tbl} row {idx} references missing PATIENT {pid}")
            if has_encounter:
                eid = row["ENCOUNTER"].strip()
                if eid:
                    if eid not in encounter_patient:
                        raise ValueError(f"{tbl} row {idx} references missing ENCOUNTER {eid}")
                    if encounter_patient[eid] != pid:
                        raise ValueError(
                            f"{tbl} row {idx} links PATIENT {pid} to ENCOUNTER {eid} "
                            f"owned by {encounter_patient[eid]}"
                        )
            if has_payer:
                pyid = row["PAYER"].strip()
                if pyid and pyid not in payer_set:
                    raise ValueError(f"{tbl} row {idx} references missing PAYER {pyid}")
            if has_secondary_payer:
                spyid = row["SECONDARY_PAYER"].strip()
                if spyid and spyid not in payer_set:
                    raise ValueError(f"{tbl} row {idx} references missing SECONDARY_PAYER {spyid}")

    return {
        "verified": True,
        "patients": len(patient_set),
        "organizations": len(org_set),
        "providers": len(provider_set),
        "payers": len(payer_set),
        "encounters": len(encounter_patient),
        "event_table_rows": event_counts,
        "checks": {
            "patients_unique_sorted_id": True,
            "providers_organization_fk": True,
            "encounters_patient_org_provider_payer_fk": True,
            "events_patient_and_same_patient_encounter_fk": True,
            "events_payer_fk": True,
        },
    }


def render_attribution_md(sample_count: int, total_source_patients: int, tables: list[str]) -> str:
    table_list = "\n".join(f"- `csv/{t}`" for t in tables)
    return (
        "# Attribution and Licence\n\n"
        "This directory contains a deterministic synthetic sample derived from:\n\n"
        f"> {CSIRO_ATTRIBUTION}\n\n"
        f"- **Collection:** `{CSIRO_COLLECTION_ID}`\n"
        f"- **DOI:** {CSIRO_DOI_URL}\n"
        f"- **Licence:** {CSIRO_LICENSE_NAME} (`{CSIRO_LICENSE_SPDX}` — {CSIRO_LICENSE_URL})\n"
        f"- **Classification:** `{CLASSIFICATION}` (100% synthetic data; contains no real patient records)\n\n"
        "## Modifications from Upstream\n\n"
        f"- Deterministically sampled the first **{sample_count}** patients (out of {total_source_patients} "
        "in `csv/patients.csv`) sorted by `Id` ascending (UTF-8 lexicographical order; no RNG).\n"
        "- Filtered clinical and reference CSVs to preserve 100% foreign-key referential integrity "
        "for the sampled patients.\n"
        "- Upstream `csiro:61499v1` omits `csv/observations.csv` and `csv/claims_transactions.csv`; "
        "clinical codes use standard SNOMED CT, RxNorm, and CVX vocabularies.\n\n"
        "## Included Tables\n\n"
        f"{table_list}\n"
    )


def sample_csiro_dataset(
    source_csv_dir: Path,
    output_dir: Path,
    *,
    sample_size: int = DEFAULT_SAMPLE_SIZE,
    tables: list[str] | None = None,
    source_provenance: dict[str, dict[str, Any]] | None = None,
    strict_sample_size: bool = False,
    overwrite: bool = False,
    read_only_files: bool = False,
) -> dict[str, Any]:
    """Deterministically sample sorted-ID patients and emit verified bundle + manifest."""
    if sample_size <= 0:
        raise ValueError(f"sample_size must be positive, got {sample_size}")
    selected_tables = list(tables) if tables is not None else list(CORE_TABLES)
    for req in CORE_TABLES:
        if req not in selected_tables:
            raise ValueError(f"Core table {req!r} is required")

    assert_no_symlinks(source_csv_dir)
    assert_no_symlink_ancestors(output_dir)
    if output_dir.exists():
        assert_no_symlinks(output_dir)
        if not overwrite:
            raise FileExistsError(
                f"Output directory {output_dir} already exists (pass --overwrite to replace)"
            )

    for tbl in selected_tables:
        p = source_csv_dir / tbl
        if not p.is_file() or p.is_symlink():
            raise FileNotFoundError(f"Missing or invalid source CSV: {p}")

    # Step 1: Select first N patients sorted deterministically by Id ascending (no RNG).
    patients_path = source_csv_dir / "patients.csv"
    with patients_path.open("r", newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        patients_header = _validate_header(patients_path, "patients.csv", reader.fieldnames)
        all_patients: list[dict[str, str]] = []
        seen_pids: set[str] = set()
        for row in reader:
            pid = row["Id"].strip()
            if not pid:
                raise ValueError("Source patients.csv contains a blank Id")
            if pid in seen_pids:
                raise ValueError(f"Source patients.csv contains duplicate Id: {pid}")
            seen_pids.add(pid)
            all_patients.append(row)

    total_source_patients = len(all_patients)
    if total_source_patients == 0:
        raise ValueError("Source patients.csv has 0 rows")
    if strict_sample_size and total_source_patients < sample_size:
        raise ValueError(
            f"Source patients.csv has only {total_source_patients} patients (< {sample_size})"
        )

    all_patients.sort(key=lambda r: r["Id"])
    sampled_patients = all_patients[:sample_size]
    selected_patient_ids = {r["Id"] for r in sampled_patients}

    # Prepare sibling staging directory for atomic publish.
    assert_no_symlink_ancestors(output_dir)
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    assert_no_symlink_ancestors(output_dir.parent)
    staging_dir = Path(tempfile.mkdtemp(prefix=f".{output_dir.name}-staging-", dir=output_dir.parent))
    try:
        staged_csv = staging_dir / "csv"
        staged_csv.mkdir(mode=0o755)
        row_counts: dict[str, int] = {}

        row_counts["patients.csv"] = _write_csv_sorted(
            staged_csv / "patients.csv", patients_header, list(sampled_patients), "patients.csv"
        )

        # Step 2: Stream encounters.csv for selected patients.
        enc_path = source_csv_dir / "encounters.csv"
        enc_rows: list[dict[str, str]] = []
        selected_encounters: dict[str, str] = {}
        ref_orgs: set[str] = set()
        ref_providers: set[str] = set()
        ref_payers: set[str] = set()
        with enc_path.open("r", newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            enc_header = _validate_header(enc_path, "encounters.csv", reader.fieldnames)
            for row in reader:
                pid = row["PATIENT"].strip()
                if pid not in selected_patient_ids:
                    continue
                eid = row["Id"].strip()
                if not eid or eid in selected_encounters:
                    raise ValueError(f"Source encounters.csv invalid/duplicate Id: {eid!r}")
                selected_encounters[eid] = pid
                if row["ORGANIZATION"].strip():
                    ref_orgs.add(row["ORGANIZATION"].strip())
                if row["PROVIDER"].strip():
                    ref_providers.add(row["PROVIDER"].strip())
                if row["PAYER"].strip():
                    ref_payers.add(row["PAYER"].strip())
                enc_rows.append(row)

        row_counts["encounters.csv"] = _write_csv_sorted(
            staged_csv / "encounters.csv", enc_header, enc_rows, "encounters.csv"
        )

        # Step 3: Stream event tables for selected patients.
        event_tables = [
            t for t in selected_tables
            if t not in ("patients.csv", "organizations.csv", "providers.csv", "payers.csv", "encounters.csv")
        ]
        for tbl in event_tables:
            src = source_csv_dir / tbl
            kept: list[dict[str, str]] = []
            with src.open("r", newline="", encoding="utf-8-sig") as fh:
                reader = csv.DictReader(fh)
                hdr = _validate_header(src, tbl, reader.fieldnames)
                has_enc = "ENCOUNTER" in hdr
                has_payer = "PAYER" in hdr
                has_secondary_payer = "SECONDARY_PAYER" in hdr
                for row in reader:
                    pid = row["PATIENT"].strip()
                    if pid not in selected_patient_ids:
                        continue
                    if has_enc:
                        eid = row["ENCOUNTER"].strip()
                        if eid and eid not in selected_encounters:
                            raise ValueError(
                                f"Source {tbl} row for patient {pid} references missing encounter {eid}"
                            )
                        if eid and selected_encounters[eid] != pid:
                            raise ValueError(
                                f"Source {tbl} row links patient {pid} to encounter {eid} owned by "
                                f"{selected_encounters[eid]}"
                            )
                    if has_payer and row["PAYER"].strip():
                        ref_payers.add(row["PAYER"].strip())
                    if has_secondary_payer and row["SECONDARY_PAYER"].strip():
                        ref_payers.add(row["SECONDARY_PAYER"].strip())
                    kept.append(row)
            row_counts[tbl] = _write_csv_sorted(staged_csv / tbl, hdr, kept, tbl)

        # Step 4: Filter reference tables (providers -> organizations, payers).
        prov_path = source_csv_dir / "providers.csv"
        prov_rows: list[dict[str, str]] = []
        with prov_path.open("r", newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            prov_header = _validate_header(prov_path, "providers.csv", reader.fieldnames)
            for row in reader:
                if row["Id"].strip() in ref_providers:
                    if row["ORGANIZATION"].strip():
                        ref_orgs.add(row["ORGANIZATION"].strip())
                    prov_rows.append(row)
        row_counts["providers.csv"] = _write_csv_sorted(
            staged_csv / "providers.csv", prov_header, prov_rows, "providers.csv"
        )

        org_path = source_csv_dir / "organizations.csv"
        org_rows: list[dict[str, str]] = []
        with org_path.open("r", newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            org_header = _validate_header(org_path, "organizations.csv", reader.fieldnames)
            for row in reader:
                if row["Id"].strip() in ref_orgs:
                    org_rows.append(row)
        row_counts["organizations.csv"] = _write_csv_sorted(
            staged_csv / "organizations.csv", org_header, org_rows, "organizations.csv"
        )

        payer_path = source_csv_dir / "payers.csv"
        payer_rows: list[dict[str, str]] = []
        with payer_path.open("r", newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            payer_header = _validate_header(payer_path, "payers.csv", reader.fieldnames)
            for row in reader:
                if row["Id"].strip() in ref_payers:
                    payer_rows.append(row)
        row_counts["payers.csv"] = _write_csv_sorted(
            staged_csv / "payers.csv", payer_header, payer_rows, "payers.csv"
        )

        # Step 5: Re-read from disk and verify 100% FK integrity.
        fk_report = verify_staged_fk_integrity(staged_csv, selected_tables)

        # Step 6: Write CC-BY 4.0 ATTRIBUTION.md and manifest.json.
        attr_path = staging_dir / "ATTRIBUTION.md"
        attr_path.write_text(
            render_attribution_md(len(sampled_patients), total_source_patients, selected_tables),
            encoding="utf-8",
        )

        file_entries: list[dict[str, Any]] = []
        for tbl in sorted(selected_tables):
            fp = staged_csv / tbl
            digest, size = sha256_file(fp)
            file_entries.append({
                "path": f"csv/{tbl}",
                "bytes": size,
                "sha256": digest,
                "rows": row_counts[tbl],
            })
        attr_sha, attr_size = sha256_file(attr_path)
        file_entries.append({
            "path": "ATTRIBUTION.md",
            "bytes": attr_size,
            "sha256": attr_sha,
        })

        manifest: dict[str, Any] = {
            "schema_version": 1,
            "classification": CLASSIFICATION,
            "dataset": "csiro-queensland-synthea",
            "source_collection": CSIRO_COLLECTION_ID,
            "source_doi": CSIRO_DOI,
            "source_url": CSIRO_DOI_URL,
            "license": CSIRO_LICENSE_SPDX,
            "license_url": CSIRO_LICENSE_URL,
            "attribution": CSIRO_ATTRIBUTION,
            "sampling": {
                "method": "sorted_patient_id_asc",
                "rng_used": False,
                "requested_patients": sample_size,
                "total_source_patients": total_source_patients,
                "selected_patients": len(sampled_patients),
                "first_patient_id": sampled_patients[0]["Id"],
                "last_patient_id": sampled_patients[-1]["Id"],
            },
            "fk_integrity": fk_report,
            "source_notes": {
                "schema_family": "synthea-v3-csv",
                "code_systems": ["SNOMED", "RxNorm", "CVX"],
                "absent_upstream_tables": ["observations.csv", "claims_transactions.csv"],
                "ignored_upstream_files": ["csv/sample.csv", "300k/fhir/* (Massachusetts)"],
            },
            "files": file_entries,
        }
        if source_provenance:
            manifest["source_files"] = source_provenance

        manifest_path = staging_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")

        assert_no_symlinks(staging_dir)

        file_mode = 0o444 if read_only_files else 0o644
        os.chmod(staging_dir, 0o755)
        os.chmod(staged_csv, 0o755)
        for p in list(staged_csv.iterdir()) + [attr_path, manifest_path]:
            os.chmod(p, file_mode)

        # Transactional gapless publish into output_dir: when updating an existing
        # directory, back up each pre-existing file before replacing it in place
        # (manifest.json last) and roll back completely if any step fails.
        if output_dir.exists():
            _overwrite_directory_with_rollback(staging_dir, output_dir)
            shutil.rmtree(staging_dir, ignore_errors=True)
        else:
            os.replace(staging_dir, output_dir)
        staging_dir = None  # published
        return manifest
    finally:
        if staging_dir is not None and staging_dir.exists():
            for root_p, dirs, files in os.walk(staging_dir):
                os.chmod(root_p, 0o700)
                for fn in files:
                    try:
                        os.chmod(Path(root_p) / fn, stat.S_IWUSR | stat.S_IRUSR)
                    except OSError:
                        pass
            shutil.rmtree(staging_dir, ignore_errors=True)


def _validate_existing_bundle_before_overwrite(output_dir: Path) -> None:
    """Fail closed if output_dir contains symlinks or unexpected directories/files."""
    assert_no_symlinks(output_dir)
    allowed_top = {"csv", "ATTRIBUTION.md", "manifest.json", "README.txt"}
    for entry in sorted(output_dir.iterdir()):
        if entry.is_symlink():
            raise ValueError(f"Refusing to overwrite {output_dir}: symlink present at {entry}")
        if entry.name not in allowed_top:
            raise ValueError(f"Refusing to overwrite {output_dir}: unexpected entry {entry}")
        if entry.name == "csv":
            if not entry.is_dir():
                raise ValueError(f"Refusing to overwrite {output_dir}: {entry} is not a directory")
            for sub in sorted(entry.iterdir()):
                if sub.is_symlink():
                    raise ValueError(f"Refusing to overwrite {output_dir}: symlink present at {sub}")
                if sub.is_dir():
                    raise ValueError(
                        f"Refusing to overwrite {output_dir}: unexpected subdirectory {sub}"
                    )
                if not sub.is_file() or sub.suffix.lower() != ".csv":
                    raise ValueError(
                        f"Refusing to overwrite {output_dir}: unexpected non-CSV file {sub}"
                    )
        elif not entry.is_file():
            raise ValueError(f"Refusing to overwrite {output_dir}: {entry} is not a regular file")


def _restore_file_non_destructive(backup_file: Path, target_file: Path) -> None:
    """Restore target_file from backup_file without consuming backup_file."""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target_file.parent,
            prefix=f".{target_file.name}.rb.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
        shutil.copy2(backup_file, tmp_path)
        os.replace(tmp_path, target_file)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _overwrite_directory_with_rollback(staging_dir: Path, output_dir: Path) -> None:
    """Replace staged bundle files inside output_dir with full rollback on error."""
    _validate_existing_bundle_before_overwrite(output_dir)

    staged_csv = staging_dir / "csv"
    target_csv = output_dir / "csv"
    created_target_csv = not target_csv.exists()

    backup_dir = Path(tempfile.mkdtemp(prefix=f".{output_dir.name}-backup-", dir=output_dir.parent))
    backup_csv = backup_dir / "csv"

    replaced: list[tuple[Path, Path]] = []
    added: list[Path] = []
    removed: list[tuple[Path, Path]] = []
    cleanup_backup = False
    mutated = False

    try:
        # Phase 1: Snapshot EVERY existing bundle file into backup_dir BEFORE any mutation.
        backup_csv.mkdir(mode=0o700)
        if target_csv.exists():
            for existing in sorted(target_csv.iterdir()):
                shutil.copy2(src=existing, dst=backup_csv / existing.name)
        for meta_name in ("ATTRIBUTION.md", "manifest.json", "README.txt"):
            meta_path = output_dir / meta_name
            if meta_path.exists():
                shutil.copy2(src=meta_path, dst=backup_dir / meta_name)

        new_csv_files = sorted(staged_csv.iterdir())
        new_csv_names = {p.name for p in new_csv_files}
        plan: list[tuple[Path, Path, Path]] = [
            (src, target_csv / src.name, backup_csv / src.name) for src in new_csv_files
        ]
        plan.append((staging_dir / "ATTRIBUTION.md", output_dir / "ATTRIBUTION.md", backup_dir / "ATTRIBUTION.md"))
        plan.append((staging_dir / "manifest.json", output_dir / "manifest.json", backup_dir / "manifest.json"))

        # Phase 2: Replace staged files in place (manifest.json last), recording before each write.
        mutated = True
        if created_target_csv:
            target_csv.mkdir(mode=0o755, exist_ok=True)
        for src, dst, bkp in plan:
            if bkp.exists():
                replaced.append((dst, bkp))
            else:
                added.append(dst)
            os.replace(src, dst)

        for existing in sorted(target_csv.iterdir()):
            if existing.name not in new_csv_names:
                bkp_stale = backup_csv / existing.name
                removed.append((existing, bkp_stale))
                existing.unlink()

        os.chmod(target_csv, 0o755)
        os.chmod(output_dir, 0o755)
        cleanup_backup = True
    except BaseException as exc:
        if not mutated:
            cleanup_backup = True
            raise
        rollback_errors: list[str] = []
        try:
            for dst, bkp in reversed(replaced):
                try:
                    _restore_file_non_destructive(bkp, dst)
                except OSError as rb_exc:
                    rollback_errors.append(f"restore {dst}: {rb_exc}")
            for dst in reversed(added):
                try:
                    dst.unlink(missing_ok=True)
                except OSError as rb_exc:
                    rollback_errors.append(f"remove added {dst}: {rb_exc}")
            for orig, bkp_stale in reversed(removed):
                try:
                    if bkp_stale.exists():
                        _restore_file_non_destructive(bkp_stale, orig)
                except OSError as rb_exc:
                    rollback_errors.append(f"restore stale {orig}: {rb_exc}")
            if created_target_csv:
                try:
                    target_csv.rmdir()
                except OSError as rb_exc:
                    rollback_errors.append(f"rmdir {target_csv}: {rb_exc}")
        except BaseException as rb_interrupt:
            print(
                f"ERROR: Rollback of {output_dir} interrupted ({rb_interrupt!r}); "
                f"complete backup preserved at {backup_dir}",
                file=sys.stderr,
            )
            raise RuntimeError(
                f"Overwrite of {output_dir} failed ({exc!r}) and rollback was interrupted "
                f"({rb_interrupt!r}); complete backup preserved at {backup_dir}"
            ) from rb_interrupt

        if rollback_errors:
            print(
                f"ERROR: Rollback of {output_dir} failed; complete backup preserved at {backup_dir}",
                file=sys.stderr,
            )
            raise RuntimeError(
                f"Overwrite of {output_dir} failed ({exc!r}) and rollback failed "
                f"({'; '.join(rollback_errors)}); complete backup preserved at {backup_dir}"
            ) from exc
        # Preserve complete backup_dir on any post-mutation failure or interrupt.
        print(
            f"Rollback of {output_dir} completed after {exc!r}; complete backup preserved at {backup_dir}",
            file=sys.stderr,
        )
        raise
    finally:
        if cleanup_backup:
            for root_p, _, files in os.walk(backup_dir):
                try:
                    os.chmod(root_p, 0o700)
                except OSError:
                    pass
                for fn in files:
                    try:
                        os.chmod(Path(root_p) / fn, stat.S_IWUSR | stat.S_IRUSR)
                    except OSError:
                        pass
            shutil.rmtree(backup_dir, ignore_errors=True)


def render_publish_shell(
    staged_dir: Path,
    nfs_target: str = "/export/etl-source/csiro-qld-1000",
    *,
    chown_root: bool = True,
) -> str:
    """Return a fail-closed, per-file-checked shell publish script with complete rollback."""
    parent = str(Path(nfs_target).parent)
    name = Path(nfs_target).name
    chown_new = 'chown -R 0:0 "$NEW"\n' if chown_root else ""
    chown_tgt = 'chown 0:0 "$TARGET" "$TARGET/csv"\n' if chown_root else ""
    return (
        "set -euo pipefail\n"
        f'STAGE="{staged_dir}"\n'
        f'PARENT="{parent}"\n'
        f'NAME="{name}"\n'
        f'TARGET="{nfs_target}"\n'
        'NEW="$PARENT/.$NAME.new.$$"\n'
        'BACKUP="$PARENT/.$NAME.backup.$$"\n'
        'if compgen -G "$PARENT/.$NAME.backup"* >/dev/null; then\n'
        '  echo "ERROR: Existing unrecovered backup found matching $PARENT/.$NAME.backup*; recover or remove it before retrying." >&2\n'
        "  exit 1\n"
        "fi\n"
        'test -z "$(find "$STAGE" -type l)"\n'
        'test -z "$(find "$TARGET" -type l 2>/dev/null || true)"\n'
        'if [ -e "$TARGET/csv" ] && { [ ! -d "$TARGET/csv" ] || [ -L "$TARGET/csv" ]; }; then\n'
        '  echo "ERROR: $TARGET/csv must be a regular directory" >&2\n'
        "  exit 1\n"
        "fi\n"
        'test -z "$(find "$TARGET/csv" -mindepth 1 -type d 2>/dev/null || true)"\n'
        'for meta in manifest.json ATTRIBUTION.md README.txt; do\n'
        '  if [ -e "$TARGET/$meta" ] || [ -L "$TARGET/$meta" ]; then\n'
        '    if [ -L "$TARGET/$meta" ] || [ ! -f "$TARGET/$meta" ]; then\n'
        '      echo "ERROR: $TARGET/$meta must be a regular file (found directory or symlink)" >&2\n'
        "      exit 1\n"
        "    fi\n"
        "  fi\n"
        "done\n"
        'rm -rf "$NEW"\n'
        'rsync -a --no-links "$STAGE/" "$NEW/"\n'
        f"{chown_new}"
        'chmod -R a+rX,go-w "$NEW"\n'
        "EXPECTED_CSVS=()\n"
        'for f in "$NEW"/csv/*.csv; do\n'
        '  [ -f "$f" ] || continue\n'
        '  EXPECTED_CSVS+=("$(basename "$f")")\n'
        "done\n"
        'mkdir -p "$TARGET/csv"\n'
        'cp -a "$TARGET" "$BACKUP"\n'
        "rollback() {\n"
        '  echo "Swap failed; restoring previous dataset from $BACKUP" >&2\n'
        "  local failed=0\n"
        '  for f in "$TARGET"/csv/*.csv; do\n'
        '    [ -e "$f" ] || continue\n'
        '    base="$(basename "$f")"\n'
        '    if [ ! -e "$BACKUP/csv/$base" ]; then\n'
        '      rm -f "$f" || failed=1\n'
        "    fi\n"
        "  done\n"
        '  for f in "$BACKUP"/csv/*.csv; do\n'
        '    [ -f "$f" ] || continue\n'
        '    cp -af "$f" "$TARGET/csv/" || failed=1\n'
        "  done\n"
        '  if [ -f "$BACKUP/ATTRIBUTION.md" ]; then\n'
        '    cp -af "$BACKUP/ATTRIBUTION.md" "$TARGET/ATTRIBUTION.md" || failed=1\n'
        "  else\n"
        '    rm -f "$TARGET/ATTRIBUTION.md" || failed=1\n'
        "  fi\n"
        '  if [ -f "$BACKUP/manifest.json" ]; then\n'
        '    cp -af "$BACKUP/manifest.json" "$TARGET/manifest.json" || failed=1\n'
        "  else\n"
        '    rm -f "$TARGET/manifest.json" || failed=1\n'
        "  fi\n"
        '  rm -rf "$NEW"\n'
        '  if [ "$failed" -eq 0 ]; then\n'
        '    rm -rf "$BACKUP"\n'
        "  else\n"
        '    echo "ERROR: Rollback incomplete; complete backup preserved at $BACKUP" >&2\n'
        "  fi\n"
        "  return 1\n"
        "}\n"
        f"{chown_tgt}"
        'chmod 0755 "$TARGET" "$TARGET/csv"\n'
        'for f in "$NEW"/csv/*.csv; do\n'
        '  [ -f "$f" ] || continue\n'
        '  mv -f "$f" "$TARGET/csv/" || { rollback; exit 1; }\n'
        "done\n"
        'for f in "$TARGET"/csv/*.csv; do\n'
        '  [ -f "$f" ] || continue\n'
        '  base="$(basename "$f")"\n'
        "  keep=0\n"
        '  for exp in "${EXPECTED_CSVS[@]}"; do\n'
        '    if [ "$exp" = "$base" ]; then\n'
        "      keep=1\n"
        "      break\n"
        "    fi\n"
        "  done\n"
        '  if [ "$keep" -eq 0 ]; then\n'
        '    rm -f "$f" || { rollback; exit 1; }\n'
        "  fi\n"
        "done\n"
        'mv -f "$NEW/ATTRIBUTION.md" "$TARGET/ATTRIBUTION.md" || { rollback; exit 1; }\n'
        'mv -f "$NEW/manifest.json" "$TARGET/manifest.json" || { rollback; exit 1; }\n'
        'rm -rf "$NEW" "$BACKUP"\n'
    )


def atomic_staging_instructions(staged_dir: Path, nfs_target: str = "/export/etl-source/csiro-qld-1000") -> str:
    indented = "\n".join("  " + line for line in render_publish_shell(staged_dir, nfs_target).splitlines())
    return (
        "\nGapless shared-NFS staging instructions (preserves directory inodes, 0:0, a+rX,go-w, no symlinks, with per-file rollback):\n"
        f"{indented}\n"
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Download/verify CSIRO Queensland Synthea CSVs and build a deterministic sorted-ID sample."
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--source-dir",
        type=Path,
        help="Offline directory containing already-downloaded CSIRO csv/*.csv files.",
    )
    src.add_argument(
        "--download-dir",
        type=Path,
        help="Download pinned CSIRO Queensland CSVs into this cache directory (use $TMPDIR for multi-GiB caches).",
    )
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--output-dir",
        type=Path,
        help="Destination directory for sampled csv/, ATTRIBUTION.md, and manifest.json.",
    )
    mode.add_argument(
        "--capture-checksums-out",
        type=Path,
        help=(
            "Capture-only mode (requires --download-dir; never publishes a dataset): "
            "verifies DAP file ID, exact byte size, S3 version ID, and S3 ETag, then "
            "writes an unreviewed SHA-256 lockfile for operator inspection."
        ),
    )
    p.add_argument(
        "--sample-size",
        type=int,
        default=DEFAULT_SAMPLE_SIZE,
        help=f"Number of patients selected by sorted Id ascending (default: {DEFAULT_SAMPLE_SIZE}).",
    )
    p.add_argument(
        "--strict-sample-size",
        action="store_true",
        help="Fail if source patients.csv contains fewer than --sample-size rows.",
    )
    p.add_argument(
        "--include-optional",
        action="store_true",
        help="Also include optional Synthea tables (allergies, careplans, devices, immunizations, procedures, supplies, payer_transitions).",
    )
    p.add_argument(
        "--checksums-file",
        type=Path,
        help="JSON file mapping filename -> SHA-256 hex digest for source verification (must cover every requested table).",
    )
    p.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Per-file download byte cap (default: {DEFAULT_MAX_FILE_BYTES}).",
    )
    p.add_argument(
        "--max-total-bytes",
        type=int,
        default=DEFAULT_MAX_TOTAL_BYTES,
        help=f"Total download byte cap (default: {DEFAULT_MAX_TOTAL_BYTES}).",
    )
    p.add_argument(
        "--overwrite",
        action="store_true",
        help="Atomically update --output-dir in place if it already exists.",
    )
    p.add_argument(
        "--read-only",
        action="store_true",
        help="Mark staged files 0444 (read-only) after verification.",
    )
    return p


def _write_lockfile_atomic(dest: Path, payload: dict[str, Any]) -> None:
    assert_no_symlink_ancestors(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    assert_no_symlink_ancestors(dest.parent)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=dest.parent,
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            os.chmod(tmp_path, 0o600)
            fh.write(json.dumps(payload, indent=2) + "\n")
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, dest)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    tables = list(CORE_TABLES) + (list(OPTIONAL_TABLES) if args.include_optional else [])
    ext_checksums = load_checksums_file(args.checksums_file) if args.checksums_file else None

    if args.capture_checksums_out is not None:
        if args.download_dir is None:
            raise ValueError("--capture-checksums-out requires --download-dir")
        assert_no_symlink_ancestors(args.download_dir)
        assert_no_symlink_ancestors(args.capture_checksums_out)
        expected_sha = resolve_expected_sha256(tables, ext_checksums)
        provenance = download_csiro_csvs(
            tables,
            args.download_dir.resolve(),
            expected_sha256=expected_sha,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
            allow_unpinned_capture=True,
        )
        lock = {
            "collection": CSIRO_COLLECTION_ID,
            "doi": CSIRO_DOI,
            "status": "unreviewed-capture",
            "files": {k: v["sha256"] for k, v in sorted(provenance.items())},
        }
        _write_lockfile_atomic(args.capture_checksums_out, lock)
        print(
            f"Captured unreviewed SHA-256 lockfile at {args.capture_checksums_out}. "
            "No dataset was staged; review the digests and rerun with --checksums-file and --output-dir."
        )
        return 0

    assert args.output_dir is not None
    provenance: dict[str, dict[str, Any]] | None = None
    if args.download_dir is not None:
        assert_no_symlink_ancestors(args.download_dir)
        expected_sha = resolve_expected_sha256(tables, ext_checksums)
        source_dir = args.download_dir.resolve()
        provenance = download_csiro_csvs(
            tables,
            source_dir,
            expected_sha256=expected_sha,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
            allow_unpinned_capture=False,
        )
    else:
        assert args.source_dir is not None
        assert_no_symlink_ancestors(args.source_dir)
        source_dir = args.source_dir.resolve()
        assert_no_symlinks(source_dir)
        if ext_checksums is not None:
            missing_entries = [t for t in tables if t not in ext_checksums]
            if missing_entries:
                raise ValueError(
                    f"Checksum file {args.checksums_file} is incomplete; missing SHA-256 entries for: "
                    + ", ".join(missing_entries)
                )
            provenance = {}
            for tbl in tables:
                exp = ext_checksums[tbl]
                digest, size = sha256_file(source_dir / tbl)
                if digest != exp:
                    raise ValueError(
                        f"Local SHA-256 mismatch for {tbl}: expected {exp}, got {digest}"
                    )
                provenance[tbl] = {
                    "bytes": size,
                    "sha256": digest,
                    "sha256_verified_against_pin": True,
                }

    assert_no_symlink_ancestors(args.output_dir)
    out_dir = args.output_dir.resolve()
    manifest = sample_csiro_dataset(
        source_dir,
        out_dir,
        sample_size=args.sample_size,
        tables=tables,
        source_provenance=provenance,
        strict_sample_size=args.strict_sample_size,
        overwrite=args.overwrite,
        read_only_files=args.read_only,
    )
    print(
        f"Staged {manifest['sampling']['selected_patients']} sorted patients "
        f"({manifest['fk_integrity']['encounters']} encounters) into {out_dir}"
    )
    print(atomic_staging_instructions(out_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
