#!/usr/bin/env python3
"""Idempotent ATLAS 3 / WebAPI 3 demo content seeder for SciGet Cloud OMOP VRE.

Seeds version-controlled teaching concept sets and Circe cohort definitions
from ``examples/omop-vre/atlas-demo/`` into OHDSI WebAPI 3.0.2, shares each
managed entity read-only with a non-admin trainee role (without enabling
``auth.defaultGlobalReadPermissions``), generates the cohorts against the
selected CDM source, and verifies WebAPI person counts against reference
GiBleed 5.5 expectations.

Safety properties:
  - Plan-only by default; requires ``--apply`` to mutate or ``--delete`` to
    remove managed entities.
  - Accepts WebAPI bearer JWT strictly via ``WEBAPI_BEARER_TOKEN`` (or
    ``--token-env``) or ``--token-file``. Never logs or prints credentials,
    redacts bearer/JWT patterns from any server error body, rejects embedded
    URL credentials, and refuses plaintext ``http://`` auth unless
    ``--allow-insecure-http-auth`` is explicitly passed.
  - Identifies managed entities strictly by owner principal (matching
    ``--owner-login`` or ``/WebAPI/user/me``), exact manifest name starting
    with ``[Demo] ``, and a deterministic marker/fingerprint footer in
    ``description``. Ignores trainee copies/renames (which inherit the
    description marker via WebAPI copy) and refuses to overwrite or delete
    any colliding non-managed entity.
  - Normalizes Circe 1.14.2 / WebAPI serialization defaults (such as
    ``DrugTypeExclude: false``) so idempotent reruns make zero mutating
    requests when definitions, per-entity read grants, and fresh cohort
    generations already match.
  - ``--delete`` removes only managed entities (cohorts first, then concept
    sets), verifies WebAPI removal, and prints operator ``psql`` SQL to verify
    ``results.cohort`` cleanup (since WebAPI 3.0.2 can report cleanup jobs
    ``COMPLETED`` even when results-schema deletion rolls back).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

DEFAULT_MANIFEST = (
    Path(__file__).resolve().parents[2] / "examples/omop-vre/atlas-demo/manifest.json"
)
DEFAULT_SHARE_ROLE = "Read-restricted"
MANAGED_MARKER_RE = re.compile(
    r"\[sciget-atlas-demo:id=(?P<slug>[a-z0-9-]+);sha256=(?P<sha256>[0-9a-f]{16})\]"
)
SOURCE_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_AUTH_HDR_RE = re.compile(r"(?i)\bAuthorization\s*[:=]\s*[^\s,;\"']+(?:\s+[^\s,;\"']+)?")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
_HTTP_ERRORS = (OSError, HTTPException, ValueError)
# WebAPI 3.0.2 GenerationStatus enum: ERROR, PENDING, RUNNING, COMPLETE.
# FAILED/STOPPED/ABANDONED are included defensively for compatibility.
_TERMINAL_GEN_STATES = frozenset({"COMPLETE", "ERROR", "FAILED", "STOPPED", "ABANDONED"})
_RUNNING_GEN_STATES = frozenset({"PENDING", "STARTING", "STARTED", "RUNNING", "STOPPING"})
# Spring Batch BatchStatus values returned by /WebAPI/job/execution/{executionId}.
_BATCH_TERMINAL_STATES = frozenset({"STOPPED", "COMPLETED", "FAILED", "ABANDONED"})
_BATCH_ACTIVE_STATES = frozenset({"STARTING", "STARTED", "STOPPING", "UNKNOWN"})

# Known Circe 1.14.2 primitive boolean defaults injected by Jackson Utils.serialize.
_CIRCE_CRITERIA_DEFAULTS: dict[str, dict[str, Any]] = {
    "DrugExposure": {"DrugTypeExclude": False},
    "ConditionOccurrence": {"ConditionTypeExclude": False},
    "ProcedureOccurrence": {"ProcedureTypeExclude": False},
    "Measurement": {"MeasurementTypeExclude": False},
    "Observation": {"ObservationTypeExclude": False},
    "DeviceExposure": {"DeviceTypeExclude": False},
    "VisitOccurrence": {"VisitTypeExclude": False},
    "Death": {"DeathTypeExclude": False},
}


class SeederError(RuntimeError):
    """Operational or safety error whose message is always safe to print."""


class _InvalidCredential(ValueError):
    """Credential format error whose message never contains the secret."""


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_origin(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Invalid --base-url: expected http(s)://host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("--base-url must not embed credentials")
    if parsed.path not in ("", "/") or "?" in cleaned or "#" in cleaned:
        raise ValueError("--base-url must be an origin without path, query or fragment")
    return cleaned


def load_secret(env_name: str | None, file_path: str | None) -> str:
    secret = ""
    if file_path:
        secret = Path(file_path).read_text(encoding="utf-8").strip()
    elif env_name:
        secret = os.environ.get(env_name, "").strip()
    if not all(" " <= char <= "~" for char in secret):
        raise _InvalidCredential("Credential contains line breaks or non-ASCII characters")
    return secret


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _normalize_cs_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize concept set items across manifest and WebAPI /items responses."""
    normalized: list[dict[str, Any]] = []
    for item in items:
        if "concept" in item and isinstance(item["concept"], dict):
            concept_id = int(item["concept"]["CONCEPT_ID"])
        else:
            concept_id = int(item["conceptId"])
        normalized.append(
            {
                "conceptId": concept_id,
                "isExcluded": bool(item.get("isExcluded", False)),
                "includeDescendants": bool(item.get("includeDescendants", False)),
                "includeMapped": bool(item.get("includeMapped", False)),
            }
        )
    normalized.sort(
        key=lambda r: (
            r["conceptId"],
            r["isExcluded"],
            r["includeDescendants"],
            r["includeMapped"],
        )
    )
    return normalized


def _items_to_webapi_payload(items: list[dict[str, Any]]) -> list[dict[str, int]]:
    return [
        {
            "conceptId": int(row["conceptId"]),
            "isExcluded": 1 if row["isExcluded"] else 0,
            "includeDescendants": 1 if row["includeDescendants"] else 0,
            "includeMapped": 1 if row["includeMapped"] else 0,
        }
        for row in _normalize_cs_items(items)
    ]


def _normalize_cohort_expression(expression: Any) -> dict[str, Any]:
    if isinstance(expression, str):
        parsed = json.loads(expression)
    elif isinstance(expression, dict):
        parsed = expression
    else:
        raise SeederError("Cohort expression must be a JSON object or serialized JSON string")
    if not isinstance(parsed, dict):
        raise SeederError("Cohort expression did not decode to a JSON object")
    return parsed


def _canonicalize_circe_node(node: Any, *, key_name: str | None = None) -> Any:
    """Recursively normalize Circe 1.14.2 / Jackson serialization defaults."""
    if isinstance(node, list):
        return [_canonicalize_circe_node(item) for item in node]
    if not isinstance(node, dict):
        return node

    out: dict[str, Any] = {}
    for k, v in node.items():
        if v is None:
            continue
        out[k] = _canonicalize_circe_node(v, key_name=k)

    # Normalize Circe criteria type-exclusion boolean defaults (e.g., DrugTypeExclude=false).
    if key_name in _CIRCE_CRITERIA_DEFAULTS:
        for default_k, default_v in _CIRCE_CRITERIA_DEFAULTS[key_name].items():
            out.setdefault(default_k, default_v)

    # Normalize concept set expression item boolean defaults.
    if "concept" in out and isinstance(out["concept"], dict):
        out["isExcluded"] = bool(out.get("isExcluded", False))
        out["includeDescendants"] = bool(out.get("includeDescendants", False))
        out["includeMapped"] = bool(out.get("includeMapped", False))

    return out


def canonicalize_circe_expression(expression: Any) -> dict[str, Any]:
    """Return a normalized Circe expression for idempotent comparison."""
    parsed = _normalize_cohort_expression(expression)
    norm = _canonicalize_circe_node(parsed)
    assert isinstance(norm, dict)
    norm.setdefault("ConceptSets", [])
    norm.setdefault("InclusionRules", [])
    norm.setdefault("CensoringCriteria", [])
    norm.setdefault("CensorWindow", {})
    return norm


def _assert_no_descendants(items: list[dict[str, Any]], label: str) -> None:
    for item in items:
        if bool(item.get("includeDescendants", False)):
            raise SeederError(
                f"{label} sets includeDescendants=true, which is disallowed on GiBleed 5.5"
            )


def format_managed_description(base_description: str, slug: str, sha256_short: str) -> str:
    cleaned = base_description.strip()
    marker = f"[sciget-atlas-demo:id={slug};sha256={sha256_short}]"
    return f"{cleaned}\n\n{marker}" if cleaned else marker


def parse_managed_marker(description: str | None) -> tuple[str, str] | None:
    """Parse the managed marker ONLY when it is the sole standalone trailing footer line.

    Requires exact ``description == marker`` or ``description.endswith("\\n" + marker)``,
    rejecting inline prose (e.g. ``note [sciget-atlas-demo:...]``), duplicate markers,
    or trailing text after the marker.
    """
    if not isinstance(description, str) or not description:
        return None
    matches = list(MANAGED_MARKER_RE.finditer(description))
    if len(matches) != 1:
        return None
    match = matches[0]
    marker_text = match.group(0)
    if description != marker_text and not description.endswith("\n" + marker_text):
        return None
    return match.group("slug"), match.group("sha256")


def strip_managed_marker(description: str) -> str:
    """Remove the verified standalone trailing managed marker footer to recover base description."""
    match = MANAGED_MARKER_RE.search(description)
    if match is None:
        return description.strip()
    marker_text = match.group(0)
    if description != marker_text and not description.endswith("\n" + marker_text):
        return description.strip()
    return description[: match.start()].strip()


def _extract_owner_login(row: dict[str, Any]) -> str:
    created_by = row.get("createdBy")
    if isinstance(created_by, dict):
        login = created_by.get("login")
        if isinstance(login, str) and login.strip():
            return login.strip().lower()
    elif isinstance(created_by, str) and created_by.strip():
        return created_by.strip().lower()
    return ""


def _parse_timestamp_ms(value: Any) -> int | None:
    """Parse WebAPI epoch-ms, epoch-s, or ISO-8601 timestamp into integer epoch ms."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = int(value)
        return num if num > 0 else None
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        if re.fullmatch(r"\d+", cleaned):
            num = int(cleaned)
            return num if num > 0 else None
        try:
            iso = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000)
        except ValueError:
            return None
    return None


def _fingerprint(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class ConceptSetSpec:
    slug: str
    name: str
    base_description: str
    items: list[dict[str, Any]]
    fingerprint: str
    managed_description: str


@dataclass(frozen=True)
class CohortSpec:
    slug: str
    name: str
    base_description: str
    expression_type: str
    expression: dict[str, Any]
    expected_person_count: int | None
    fingerprint: str
    managed_description: str


@dataclass(frozen=True)
class DemoManifest:
    schema_version: int
    dataset: str
    managed_prefix: str
    concept_sets: list[ConceptSetSpec]
    cohorts: list[CohortSpec]


def load_manifest(manifest_path: Path) -> DemoManifest:
    manifest_dir = manifest_path.resolve().parent
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise SeederError(f"Manifest {manifest_path} must be a JSON object")
    prefix = str(raw.get("managed_prefix") or "")
    if not prefix or not prefix.strip():
        raise SeederError("Manifest must declare a non-empty managed_prefix")
    seen_cs_slugs: set[str] = set()
    seen_cs_names: set[str] = set()
    concept_sets: list[ConceptSetSpec] = []
    for rel in raw.get("concept_sets", []):
        path = (manifest_dir / rel).resolve()
        if not path.is_relative_to(manifest_dir):
            raise SeederError(f"Concept set path escapes manifest directory: {rel!r}")
        doc = json.loads(path.read_text(encoding="utf-8"))
        slug = str(doc["slug"]).strip()
        name = str(doc["name"]).strip()
        base_desc = str(doc.get("description") or "").strip()
        if not re.fullmatch(r"[a-z0-9-]+", slug):
            raise SeederError(f"Invalid concept set slug {slug!r}")
        if not name.startswith(prefix):
            raise SeederError(f"Concept set {name!r} must start with managed prefix {prefix!r}")
        if slug in seen_cs_slugs or name.lower() in seen_cs_names:
            raise SeederError(f"Duplicate concept set slug or name: {slug!r} / {name!r}")
        seen_cs_slugs.add(slug)
        seen_cs_names.add(name.lower())
        raw_items = doc.get("items")
        if not isinstance(raw_items, list) or not raw_items:
            raise SeederError(f"Concept set {slug!r} must contain at least one item")
        _assert_no_descendants(raw_items, f"Concept set {slug!r}")
        norm_items = _normalize_cs_items(raw_items)
        fp = _fingerprint(
            {
                "kind": "concept_set",
                "slug": slug,
                "name": name,
                "description": base_desc,
                "items": norm_items,
            }
        )
        concept_sets.append(
            ConceptSetSpec(
                slug=slug,
                name=name,
                base_description=base_desc,
                items=norm_items,
                fingerprint=fp,
                managed_description=format_managed_description(base_desc, slug, fp),
            )
        )

    seen_cohort_slugs: set[str] = set()
    seen_cohort_names: set[str] = set()
    cohorts: list[CohortSpec] = []
    for rel in raw.get("cohorts", []):
        path = (manifest_dir / rel).resolve()
        if not path.is_relative_to(manifest_dir):
            raise SeederError(f"Cohort path escapes manifest directory: {rel!r}")
        doc = json.loads(path.read_text(encoding="utf-8"))
        slug = str(doc["slug"]).strip()
        name = str(doc["name"]).strip()
        base_desc = str(doc.get("description") or "").strip()
        expr_type = str(doc.get("expressionType") or "SIMPLE_EXPRESSION").strip()
        expr = _normalize_cohort_expression(doc.get("expression"))
        if not re.fullmatch(r"[a-z0-9-]+", slug):
            raise SeederError(f"Invalid cohort slug {slug!r}")
        if not name.startswith(prefix):
            raise SeederError(f"Cohort {name!r} must start with managed prefix {prefix!r}")
        if slug in seen_cohort_slugs or name.lower() in seen_cohort_names:
            raise SeederError(f"Duplicate cohort slug or name: {slug!r} / {name!r}")
        seen_cohort_slugs.add(slug)
        seen_cohort_names.add(name.lower())
        for embedded_cs in expr.get("ConceptSets", []):
            cs_items = (embedded_cs.get("expression") or {}).get("items") or []
            _assert_no_descendants(cs_items, f"Cohort {slug!r} embedded concept set")
        expected = doc.get("expected_person_count")
        if expected is not None:
            expected = int(expected)
            if expected < 0:
                raise SeederError(f"Cohort {slug!r} expected_person_count must be >= 0")
        fp = _fingerprint(
            {
                "kind": "cohort_definition",
                "slug": slug,
                "name": name,
                "description": base_desc,
                "expressionType": expr_type,
                "expression": canonicalize_circe_expression(expr),
            }
        )
        cohorts.append(
            CohortSpec(
                slug=slug,
                name=name,
                base_description=base_desc,
                expression_type=expr_type,
                expression=expr,
                expected_person_count=expected,
                fingerprint=fp,
                managed_description=format_managed_description(base_desc, slug, fp),
            )
        )

    return DemoManifest(
        schema_version=int(raw.get("schema_version", 1)),
        dataset=str(raw.get("dataset") or "unknown"),
        managed_prefix=prefix,
        concept_sets=concept_sets,
        cohorts=cohorts,
    )


def _redact_secrets(text: str, secret: str = "") -> str:
    redacted = text
    if secret:
        redacted = redacted.replace(secret, "[REDACTED]")
        encoded = quote(secret, safe="")
        if encoded and encoded != secret:
            redacted = redacted.replace(encoded, "[REDACTED]")
    redacted = _BEARER_RE.sub("Bearer [REDACTED]", redacted)
    redacted = _AUTH_HDR_RE.sub("Authorization: [REDACTED]", redacted)
    redacted = _JWT_RE.sub("[REDACTED_JWT]", redacted)
    return redacted


def _safe_error_snippet(raw: bytes, *, secret: str = "") -> str:
    if not raw:
        return ""
    snippet = ""
    try:
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict):
            for key in ("payload", "message", "error"):
                val = parsed.get(key)
                if isinstance(val, dict) and isinstance(val.get("message"), str):
                    snippet = val["message"]
                    break
                if isinstance(val, str) and val.strip():
                    snippet = val.strip()
                    break
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass
    if not snippet:
        snippet = raw.decode("utf-8", errors="replace").strip()
    snippet = _redact_secrets(snippet, secret=secret)
    snippet = re.sub(r"[\x00-\x1f\x7f]+", " ", snippet).strip()
    return snippet[:160]


class WebApiClient:
    """Minimal standard-library WebAPI 3 REST client with bearer JWT auth."""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        allow_insecure_http_auth: bool = False,
        timeout: float = 30.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.base_url = validate_origin(base_url)
        if not token:
            raise SeederError(
                "Missing WebAPI bearer token (set WEBAPI_BEARER_TOKEN or pass --token-file)"
            )
        if urlsplit(self.base_url).scheme.lower() == "http" and not allow_insecure_http_auth:
            raise SeederError(
                "Refusing to transmit bearer token over plaintext http:// "
                "(pass --allow-insecure-http-auth only for localhost port-forward or tests)"
            )
        self._token = token
        self.timeout = timeout
        self.ssl_context = ssl_context
        self.write_count = 0

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Any | None = None,
        allow_statuses: tuple[int, ...] = (200, 201, 204),
    ) -> tuple[int, Any]:
        verb = method.upper()
        if verb not in ("GET", "HEAD", "OPTIONS"):
            self.write_count += 1
        handlers: list[Any] = [_NoRedirectHandler()]
        if self.ssl_context is not None:
            handlers.append(HTTPSHandler(context=self.ssl_context))
        opener = build_opener(*handlers)
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
        }
        payload: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode("utf-8")
        req = Request(f"{self.base_url}{path}", data=payload, headers=headers, method=verb)
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                status = resp.status
                raw = resp.read()
        except HTTPError as exc:
            try:
                status = exc.code
                raw = exc.read() if exc.fp else b""
            finally:
                exc.close()
        except _HTTP_ERRORS as exc:
            raise SeederError(
                f"{verb} {path} transport error: {type(exc).__name__}"
            ) from None

        if status not in allow_statuses:
            detail = _safe_error_snippet(raw, secret=self._token)
            raise SeederError(
                f"{verb} {path} returned HTTP {status}"
                + (f": {detail}" if detail else "")
            )
        if not raw:
            return status, None
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, raw.decode("utf-8", errors="replace")

    def redact(self, text: str) -> str:
        """Redact active bearer token, Bearer headers, and JWTs from server-supplied text."""
        cleaned = _redact_secrets(text, secret=self._token)
        return re.sub(r"[\x00-\x1f\x7f]+", " ", cleaned).strip()

    def get_current_user(self) -> str:
        _, data = self.request("GET", "/WebAPI/user/me")
        if isinstance(data, dict):
            if isinstance(data.get("login"), str) and data["login"].strip():
                return data["login"].strip()
            user = data.get("user")
            if (
                isinstance(user, dict)
                and isinstance(user.get("login"), str)
                and user["login"].strip()
            ):
                return user["login"].strip()
        raise SeederError("GET /WebAPI/user/me did not return an authenticated user login")

    def list_sources(self) -> list[dict[str, Any]]:
        _, data = self.request("GET", "/WebAPI/source/sources")
        if not isinstance(data, list):
            raise SeederError("GET /WebAPI/source/sources did not return a JSON list")
        return [s for s in data if isinstance(s, dict)]

    def list_concept_sets(self) -> list[dict[str, Any]]:
        _, data = self.request("GET", "/WebAPI/conceptset")
        if not isinstance(data, list):
            raise SeederError("GET /WebAPI/conceptset did not return a JSON list")
        return [c for c in data if isinstance(c, dict)]

    def get_concept_set(self, entity_id: int) -> tuple[int, Any]:
        return self.request(
            "GET", f"/WebAPI/conceptset/{entity_id}", allow_statuses=(200, 404)
        )

    def get_concept_set_items(self, entity_id: int) -> list[dict[str, Any]]:
        _, data = self.request("GET", f"/WebAPI/conceptset/{entity_id}/items")
        if not isinstance(data, list):
            raise SeederError(f"GET /WebAPI/conceptset/{entity_id}/items did not return a list")
        return [i for i in data if isinstance(i, dict)]

    def create_concept_set(self, name: str, description: str) -> int:
        _, data = self.request(
            "POST",
            "/WebAPI/conceptset",
            body={"name": name, "description": description},
        )
        if not isinstance(data, dict) or data.get("id") is None:
            raise SeederError(f"POST /WebAPI/conceptset for {name!r} returned no id")
        return int(data["id"])

    def update_concept_set(self, entity_id: int, name: str, description: str) -> None:
        self.request(
            "PUT",
            f"/WebAPI/conceptset/{entity_id}",
            body={"id": entity_id, "name": name, "description": description},
        )

    def save_concept_set_items(self, entity_id: int, items: list[dict[str, Any]]) -> None:
        self.request(
            "PUT",
            f"/WebAPI/conceptset/{entity_id}/items",
            body=_items_to_webapi_payload(items),
        )

    def delete_concept_set(self, entity_id: int) -> None:
        self.request("DELETE", f"/WebAPI/conceptset/{entity_id}")

    def list_cohorts(self) -> list[dict[str, Any]]:
        _, data = self.request("GET", "/WebAPI/cohortdefinition")
        if not isinstance(data, list):
            raise SeederError("GET /WebAPI/cohortdefinition did not return a JSON list")
        return [c for c in data if isinstance(c, dict)]

    def get_cohort(self, entity_id: int) -> tuple[int, Any]:
        return self.request(
            "GET", f"/WebAPI/cohortdefinition/{entity_id}", allow_statuses=(200, 404)
        )

    def create_cohort(
        self, name: str, description: str, expression_type: str, expression: dict[str, Any]
    ) -> dict[str, Any]:
        _, data = self.request(
            "POST",
            "/WebAPI/cohortdefinition",
            body={
                "name": name,
                "description": description,
                "expressionType": expression_type,
                "expression": expression,
            },
        )
        if not isinstance(data, dict) or data.get("id") is None:
            raise SeederError(f"POST /WebAPI/cohortdefinition for {name!r} returned no id")
        return data

    def update_cohort(
        self,
        entity_id: int,
        name: str,
        description: str,
        expression_type: str,
        expression: dict[str, Any],
    ) -> dict[str, Any]:
        _, data = self.request(
            "PUT",
            f"/WebAPI/cohortdefinition/{entity_id}",
            body={
                "id": entity_id,
                "name": name,
                "description": description,
                "expressionType": expression_type,
                "expression": expression,
            },
        )
        return data if isinstance(data, dict) else {"id": entity_id}

    def delete_cohort(self, entity_id: int) -> None:
        self.request("DELETE", f"/WebAPI/cohortdefinition/{entity_id}")

    def trigger_cohort_generation(self, entity_id: int, source_key: str) -> Any:
        # WebAPI 3 uses GET /cohortdefinition/{id}/generate/{sourceKey}; this mutates results.
        self.write_count += 1
        _, data = self.request(
            "GET",
            f"/WebAPI/cohortdefinition/{entity_id}/generate/{quote(source_key, safe='')}",
        )
        return data

    def cancel_cohort_generation(self, entity_id: int, source_key: str) -> Any:
        self.write_count += 1
        _, data = self.request(
            "GET",
            f"/WebAPI/cohortdefinition/{entity_id}/cancel/{quote(source_key, safe='')}",
            allow_statuses=(200, 204, 404),
        )
        return data

    def get_cohort_info(self, entity_id: int) -> list[dict[str, Any]]:
        _, data = self.request("GET", f"/WebAPI/cohortdefinition/{entity_id}/info")
        if not isinstance(data, list):
            raise SeederError(
                f"GET /WebAPI/cohortdefinition/{entity_id}/info did not return a JSON list"
            )
        return [row for row in data if isinstance(row, dict)]

    def list_job_executions(
        self, *, job_name: str = "generateCohort", page_index: int = 0, page_size: int = 100
    ) -> tuple[int, dict[str, Any]]:
        qs = urlencode(
            {"jobName": job_name, "pageIndex": page_index, "pageSize": page_size}
        )
        status, data = self.request(
            "GET",
            f"/WebAPI/job/execution?{qs}",
            allow_statuses=(200, 403, 404),
        )
        if status != 200:
            return status, {"content": [], "last": True}
        if isinstance(data, dict) and isinstance(data.get("content"), list):
            return 200, data
        if isinstance(data, list):
            return 200, {"content": data, "last": True}
        raise SeederError("GET /WebAPI/job/execution returned an unexpected JSON shape")

    def get_job_execution(self, execution_id: int) -> tuple[int, dict[str, Any] | None]:
        status, data = self.request(
            "GET",
            f"/WebAPI/job/execution/{execution_id}",
            allow_statuses=(200, 403, 404),
        )
        if status != 200 or not isinstance(data, dict):
            return status, None
        return 200, data

    def suggest_roles(self, role_search: str) -> tuple[int, Any]:
        qs = urlencode({"roleSearch": role_search})
        return self.request(
            "GET",
            f"/WebAPI/permission/access/suggest?{qs}",
            allow_statuses=(200, 403, 404),
        )

    def list_system_roles(self) -> tuple[int, Any]:
        return self.request(
            "GET",
            "/WebAPI/role?include_personal=false",
            allow_statuses=(200, 403, 404),
        )

    def get_entity_access_roles(
        self, entity_type: str, entity_id: int, access_type: str
    ) -> tuple[int, Any]:
        return self.request(
            "GET",
            f"/WebAPI/permission/access/{entity_type}/{entity_id}/{access_type}",
            allow_statuses=(200, 403, 404),
        )

    def grant_entity_read(self, entity_type: str, entity_id: int, role_id: int) -> tuple[int, Any]:
        return self.request(
            "POST",
            f"/WebAPI/permission/access/{entity_type}/{entity_id}/role/{role_id}",
            body={"accessType": "READ"},
            allow_statuses=(200, 201, 204, 403, 404),
        )


def _has_cdm_daimon(source: dict[str, Any]) -> bool:
    daimons = source.get("daimons")
    if not isinstance(daimons, list):
        return False
    return any(
        isinstance(d, dict) and str(d.get("daimonType", "")).upper() == "CDM"
        for d in daimons
    )


def resolve_source(
    sources: list[dict[str, Any]], requested_key: str | None
) -> tuple[str, int]:
    """Select one CDM-capable source key + sourceId from /WebAPI/source/sources."""
    if requested_key is not None and requested_key.strip():
        key = requested_key.strip()
        if not SOURCE_KEY_RE.fullmatch(key):
            raise SeederError(f"Invalid --source-key {key!r}")
        matches = [s for s in sources if s.get("sourceKey") == key]
        if not matches:
            available = [s.get("sourceKey") for s in sources]
            raise SeederError(
                f"Source key {key!r} not found in WebAPI sources {available}"
            )
        src = matches[0]
        if src.get("sourceId") is None:
            raise SeederError(f"Source {key!r} is missing sourceId")
        if not _has_cdm_daimon(src):
            raise SeederError(
                f"Source {key!r} has no CDM daimon (vocabulary-only sources cannot generate cohorts)"
            )
        return key, int(src["sourceId"])

    cdm_sources = [s for s in sources if _has_cdm_daimon(s)]
    if not cdm_sources:
        available = [s.get("sourceKey") for s in sources]
        raise SeederError(
            f"No CDM-capable source found in /WebAPI/source/sources (found non-CDM sources: "
            f"{available}); register a CDM daimon or verify WebAPI source configuration"
        )
    if len(cdm_sources) != 1:
        keys = [s.get("sourceKey") for s in cdm_sources]
        raise SeederError(
            f"Expected exactly 1 CDM source for auto-discovery, found {len(cdm_sources)} "
            f"({keys}); pass --source-key explicitly"
        )
    src = cdm_sources[0]
    key = str(src.get("sourceKey") or "").strip()
    if not key or src.get("sourceId") is None:
        raise SeederError("Discovered WebAPI source is missing sourceKey or sourceId")
    return key, int(src["sourceId"])


def resolve_share_roles(
    client: WebApiClient, role_names: list[str]
) -> dict[str, int]:
    """Resolve system role names to WebAPI role IDs via WebAPI 3 permission/role APIs."""
    resolved: dict[str, int] = {}
    fallback_roles: list[dict[str, Any]] | None = None
    for raw_name in role_names:
        role_name = raw_name.strip()
        if not role_name:
            continue
        status, data = client.suggest_roles(role_name)
        if status == 403:
            raise SeederError(
                f"Permission endpoint GET /WebAPI/permission/access/suggest returned HTTP 403 "
                f"when resolving share role {role_name!r}; run with a WebAPI user holding "
                f"'list' and entity-owner or 'admin:security' permissions"
            )
        roles_list: list[dict[str, Any]] = []
        if status == 200 and isinstance(data, list):
            roles_list = [r for r in data if isinstance(r, dict)]
        elif status == 404:
            if fallback_roles is None:
                r_status, r_data = client.list_system_roles()
                if r_status == 403:
                    raise SeederError(
                        "Role listing endpoint GET /WebAPI/role?include_personal=false "
                        "returned HTTP 403; cannot resolve share roles"
                    )
                if r_status != 200 or not isinstance(r_data, list):
                    raise SeederError(
                        f"Neither /WebAPI/permission/access/suggest nor "
                        f"/WebAPI/role?include_personal=false is available "
                        f"(HTTP {status} / HTTP {r_status}); pass --no-share if "
                        f"entity sharing is managed separately"
                    )
                fallback_roles = [r for r in r_data if isinstance(r, dict)]
            roles_list = fallback_roles

        exact = [
            r
            for r in roles_list
            if isinstance(r.get("name"), str)
            and r["name"].strip().lower() == role_name.lower()
            and r.get("systemRole", True) is not False
        ]
        if len(exact) != 1 or exact[0].get("id") is None:
            available = sorted(
                {
                    str(r.get("name"))
                    for r in roles_list
                    if isinstance(r.get("name"), str) and r.get("systemRole", True) is not False
                }
            )
            raise SeederError(
                f"Could not uniquely resolve WebAPI system role {role_name!r} "
                f"(matches={len(exact)}, candidates={available})"
            )
        resolved[role_name] = int(exact[0]["id"])
    return resolved


def _is_owned_managed_entity(
    row: dict[str, Any],
    *,
    prefix: str,
    owner_login: str,
    expected_names_by_slug: dict[str, str],
    expected_fingerprints_by_slug: dict[str, str] | None = None,
    live_fingerprint_fn=None,
) -> str | None:
    """Return managed slug iff row is owned by owner_login, has exact case-sensitive managed
    name, trailing managed marker, and a valid SHA-256 fingerprint.

    Trainee copies ('COPY OF [Demo] ...'), renamed copies ('[Demo] My exercises'),
    case-renamed copies, entities with trailing notes after the marker, or entities
    with a zeroed/tampered fingerprint are never treated as managed or deleted.
    """
    row_owner = _extract_owner_login(row)
    if not row_owner or row_owner != owner_login.strip().lower():
        return None
    raw_name = row.get("name")
    if not isinstance(raw_name, str) or not raw_name.startswith(prefix):
        return None
    marker = parse_managed_marker(row.get("description"))
    if marker is None:
        return None
    slug, marker_sha = marker
    expected_name = expected_names_by_slug.get(slug)
    if expected_name is None:
        return None
    # Literal exact case-sensitive name match (no .strip(): trailing whitespace is rejected).
    if raw_name != expected_name:
        return None
    if expected_fingerprints_by_slug is not None:
        expected_fp = expected_fingerprints_by_slug.get(slug)
        if marker_sha != expected_fp:
            # Allow legitimately managed entities from an earlier manifest revision only
            # when their marker SHA-256 matches the recomputed live entity fingerprint.
            live_fp = live_fingerprint_fn(slug, row) if live_fingerprint_fn is not None else None
            if not live_fp or marker_sha != live_fp:
                return None
    return slug


def _compute_live_concept_set_fingerprint(
    client: WebApiClient, slug: str, row: dict[str, Any]
) -> str | None:
    entity_id = row.get("id")
    if entity_id is None:
        return None
    items = _normalize_cs_items(client.get_concept_set_items(int(entity_id)))
    base_desc = strip_managed_marker(str(row.get("description") or ""))
    return _fingerprint(
        {
            "kind": "concept_set",
            "slug": slug,
            "name": str(row.get("name") or "").strip(),
            "description": base_desc,
            "items": items,
        }
    )


def _compute_live_cohort_fingerprint(
    client: WebApiClient, slug: str, row: dict[str, Any]
) -> str | None:
    entity_id = row.get("id")
    if entity_id is None:
        return None
    status, full_doc = client.get_cohort(int(entity_id))
    if status != 200 or not isinstance(full_doc, dict):
        return None
    try:
        expr = canonicalize_circe_expression(full_doc.get("expression"))
    except (SeederError, ValueError):
        return None
    base_desc = strip_managed_marker(str(full_doc.get("description") or ""))
    expr_type = str(full_doc.get("expressionType") or "SIMPLE_EXPRESSION").strip()
    return _fingerprint(
        {
            "kind": "cohort_definition",
            "slug": slug,
            "name": str(full_doc.get("name") or "").strip(),
            "description": base_desc,
            "expressionType": expr_type,
            "expression": expr,
        }
    )


def _match_existing(
    existing: list[dict[str, Any]],
    *,
    slug: str,
    name: str,
    fingerprint: str,
    prefix: str,
    owner_login: str,
    kind_label: str,
    live_fingerprint_fn=None,
) -> dict[str, Any] | None:
    """Find the existing managed entity for (slug, name, owner_login) or refuse on collision."""
    expected_map = {slug: name}
    expected_fps = {slug: fingerprint}
    managed_matches: list[dict[str, Any]] = []
    target_name_lower = name.strip().lower()

    for row in existing:
        if (
            _is_owned_managed_entity(
                row,
                prefix=prefix,
                owner_login=owner_login,
                expected_names_by_slug=expected_map,
                expected_fingerprints_by_slug=expected_fps,
                live_fingerprint_fn=live_fingerprint_fn,
            )
            == slug
        ):
            managed_matches.append(row)

    if len(managed_matches) > 1:
        ids = [r.get("id") for r in managed_matches]
        raise SeederError(
            f"Multiple managed {kind_label} entries owned by {owner_login!r} share "
            f"slug {slug!r} (ids={ids}); clean up duplicates before rerunning"
        )

    matched = managed_matches[0] if managed_matches else None

    # Refuse any colliding name (case-insensitive) owned by another user or lacking valid
    # trailing marker / fingerprint.
    for row in existing:
        if matched is not None and row.get("id") == matched.get("id"):
            continue
        row_name = str(row.get("name") or "").strip()
        if row_name.lower() == target_name_lower:
            row_owner = _extract_owner_login(row) or "unknown"
            raise SeederError(
                f"Refusing to overwrite non-managed {kind_label} {row_name!r} "
                f"(id={row.get('id')}, owner={row_owner!r}) colliding with demo {slug!r}"
            )
    return matched


def _find_generation_for_source(
    info_list: list[dict[str, Any]], source_id: int
) -> dict[str, Any] | None:
    for row in info_list:
        row_id = row.get("id")
        if isinstance(row_id, dict) and row_id.get("sourceId") == source_id:
            return row
        if row.get("sourceId") == source_id:
            return row
    return None


def _is_valid_complete_generation(
    gen_info: dict[str, Any] | None,
    *,
    definition_modified_ms: int | None = None,
) -> bool:
    if not isinstance(gen_info, dict):
        return False
    status = str(gen_info.get("status") or "").upper()
    if (
        status != "COMPLETE"
        or gen_info.get("isValid") is False
        or bool(gen_info.get("isCanceled", False))
        or bool(gen_info.get("failMessage"))
        or gen_info.get("personCount") is None
    ):
        return False
    if definition_modified_ms is not None:
        start_ms = _parse_timestamp_ms(gen_info.get("startTime"))
        if start_ms is None or start_ms < definition_modified_ms:
            return False
    return True


def _parse_job_param_int(value: Any) -> int | None:
    """Parse an integer job parameter strictly, rejecting None, booleans, and non-digits."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned and re.fullmatch(r"[0-9]+", cleaned):
            return int(cleaned)
    return None


def _execution_matches_cohort_source(
    exec_doc: dict[str, Any], cohort_id: int, source_id: int
) -> bool:
    inst = exec_doc.get("jobInstance")
    job_name = inst.get("name") if isinstance(inst, dict) else exec_doc.get("jobName")
    if job_name and str(job_name) != "generateCohort":
        return False
    params = exec_doc.get("jobParameters")
    if not isinstance(params, dict):
        return False
    cid = _parse_job_param_int(params.get("cohort_definition_id"))
    sid = _parse_job_param_int(params.get("source_id"))
    return cid == cohort_id and sid == source_id


def _find_active_batch_executions(
    client: WebApiClient,
    cohort_id: int,
    source_id: int,
    *,
    page_size: int = 100,
    max_pages: int = 50,
) -> dict[int, str]:
    """Scan /WebAPI/job/execution using SQL OFFSET pagination and inspect active job details.

    In WebAPI 3.0.2 (JobService.java / JdbcSearchableJobExecutionDao.java):
      - ``pageIndex`` is passed directly as a SQL ``OFFSET`` (NOT a page number), so
        pagination must advance by ``len(rows)`` and stop when ``len(rows) == 0`` or
        ``len(rows) < page_size`` (ignoring inconsistent ``last``/``totalPages``).
      - The list response constructs executions with empty ``jobParameters``, so every
        non-terminal execution must be fetched via ``GET /WebAPI/job/execution/{id}``.
      - Fails closed if the list endpoint fails, any row in ``content`` is malformed,
        detail fetch fails, or a non-terminal execution returns an incomplete/invalid
        HTTP 200 payload (missing ``status`` or null/non-integer ``jobParameters``).
    """
    active: dict[int, str] = {}
    seen_ids: set[int] = set()
    offset = 0

    for _ in range(max_pages):
        status, page = client.list_job_executions(
            job_name="generateCohort", page_index=offset, page_size=page_size
        )
        if status != 200:
            raise SeederError(
                f"GET /WebAPI/job/execution?jobName=generateCohort&pageIndex={offset} "
                f"returned HTTP {status}; cannot verify whether prior cohort generation "
                f"batch jobs have terminated"
            )
        raw_content = page.get("content")
        if not isinstance(raw_content, list):
            raise SeederError(
                f"GET /WebAPI/job/execution?jobName=generateCohort&pageIndex={offset} "
                f"returned non-list content; refusing to assume no active jobs"
            )
        if any(not isinstance(r, dict) for r in raw_content):
            raise SeederError(
                f"GET /WebAPI/job/execution?jobName=generateCohort&pageIndex={offset} "
                f"returned a malformed non-object row in content; refusing to truncate scan"
            )
        rows: list[dict[str, Any]] = raw_content
        if not rows:
            break
        for row in rows:
            list_status = str(row.get("status") or "").strip().upper()
            if list_status in _BATCH_TERMINAL_STATES:
                continue
            exec_id = row.get("executionId")
            if exec_id is None:
                raise SeederError(
                    "GET /WebAPI/job/execution returned a non-terminal execution without executionId"
                )
            eid = int(exec_id)
            if eid in seen_ids:
                continue
            seen_ids.add(eid)
            d_status, detail = client.get_job_execution(eid)
            if d_status != 200 or detail is None:
                raise SeederError(
                    f"GET /WebAPI/job/execution/{eid} returned HTTP {d_status}; cannot inspect "
                    f"jobParameters for active generateCohort execution"
                )
            detail_status = str(detail.get("status") or "").strip().upper()
            if not detail_status:
                raise SeederError(
                    f"GET /WebAPI/job/execution/{eid} returned HTTP 200 without a valid status; "
                    f"refusing to treat incomplete execution detail as terminal"
                )
            if detail_status in _BATCH_TERMINAL_STATES:
                continue
            inst = detail.get("jobInstance")
            job_name = inst.get("name") if isinstance(inst, dict) else detail.get("jobName")
            if job_name and str(job_name) != "generateCohort":
                continue
            params = detail.get("jobParameters")
            cid_param = _parse_job_param_int(params.get("cohort_definition_id")) if isinstance(params, dict) else None
            sid_param = _parse_job_param_int(params.get("source_id")) if isinstance(params, dict) else None
            if cid_param is None or sid_param is None:
                raise SeederError(
                    f"GET /WebAPI/job/execution/{eid} returned HTTP 200 with missing, null, or "
                    f"invalid jobParameters for non-terminal execution (status={detail_status}); "
                    f"refusing to assume it is unrelated"
                )
            if cid_param == cohort_id and sid_param == source_id:
                active[eid] = detail_status

        if len(rows) < page_size:
            break
        offset += len(rows)
    else:
        raise SeederError(
            f"Exceeded {max_pages} pages (offset={offset}) scanning /WebAPI/job/execution for "
            f"active generateCohort jobs; refusing to trigger overlapping generation"
        )

    return active


def _wait_for_cancel_terminal(
    client: WebApiClient,
    *,
    cohort_id: int,
    cohort_name: str,
    source_key: str,
    source_id: int,
    tracked_execution_ids: list[int],
    timeout_seconds: float,
    poll_interval: float,
) -> Any:
    """Wait until both cohort generation info AND every matching Spring Batch execution terminate.

    WebAPI 3.0.2 invalidates cohort_generation_info immediately (status=COMPLETE,
    isValid=false, failMessage='Invalidated by system') while the Spring Batch job
    execution can still be STOPPING. Polling /WebAPI/job/execution/{executionId}
    prevents triggering a replacement generation before the prior execution stops,
    and fails closed if execution details cannot be fetched or are incomplete.
    """
    deadline = time.monotonic() + timeout_seconds
    last_status = "UNKNOWN"
    last_batch_status = "NONE"
    exec_ids: set[int] = set(tracked_execution_ids)

    while True:
        info = _find_generation_for_source(client.get_cohort_info(cohort_id), source_id)
        info_terminal = True
        start_time = None
        if info is not None:
            status = str(info.get("status") or "").upper()
            last_status = status
            start_time = info.get("startTime")
            info_terminal = status in _TERMINAL_GEN_STATES or bool(info.get("isCanceled", False))

        # Re-scan active matching executions so newly-visible STOPPING jobs are never missed.
        active_map = _find_active_batch_executions(client, cohort_id, source_id)
        exec_ids.update(active_map.keys())

        batch_terminal = not active_map
        if active_map:
            last_batch_status = next(iter(active_map.values()))

        for exec_id in sorted(exec_ids):
            b_code, b_doc = client.get_job_execution(exec_id)
            if b_code != 200 or b_doc is None:
                raise SeederError(
                    f"GET /WebAPI/job/execution/{exec_id} returned HTTP {b_code} while waiting "
                    f"for canceled generation of {cohort_name!r} to stop; refusing to treat "
                    f"missing execution details as terminal"
                )
            b_status = str(b_doc.get("status") or "").strip().upper()
            if not b_status:
                raise SeederError(
                    f"GET /WebAPI/job/execution/{exec_id} returned HTTP 200 without a valid "
                    f"status while waiting for canceled generation of {cohort_name!r} to stop"
                )
            if b_status not in _BATCH_TERMINAL_STATES:
                last_batch_status = b_status
                batch_terminal = False

        if info_terminal and batch_terminal:
            return start_time
        if time.monotonic() >= deadline:
            raise SeederError(
                f"Timed out after {timeout_seconds:.1f}s waiting for canceled generation of "
                f"{cohort_name!r} (id={cohort_id}) on {source_key} to stop "
                f"(info_status={last_status}, batch_status={last_batch_status})"
            )
        time.sleep(max(0.0, poll_interval))


def _poll_generation(
    client: WebApiClient,
    *,
    cohort_id: int,
    cohort_name: str,
    source_key: str,
    source_id: int,
    previous_start_time: Any,
    min_start_ms: int | None,
    timeout_seconds: float,
    poll_interval: float,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last_status = "UNKNOWN"
    saw_new_run = previous_start_time is None and min_start_ms is None

    while True:
        info = _find_generation_for_source(client.get_cohort_info(cohort_id), source_id)
        if info is not None:
            status = str(info.get("status") or "").upper()
            start_time = info.get("startTime")
            start_ms = _parse_timestamp_ms(start_time)
            if previous_start_time is not None and start_time != previous_start_time:
                saw_new_run = True
            if min_start_ms is not None and start_ms is not None and start_ms >= min_start_ms:
                if previous_start_time is None or start_time != previous_start_time:
                    saw_new_run = True
            if status in _RUNNING_GEN_STATES:
                saw_new_run = True
            last_status = status
            if saw_new_run and status in _TERMINAL_GEN_STATES:
                if status != "COMPLETE" or info.get("isCanceled") or info.get("failMessage"):
                    raw_msg = info.get("failMessage")
                    msg = (
                        client.redact(str(raw_msg))[:200]
                        if raw_msg
                        else f"status={status}, canceled={info.get('isCanceled')}"
                    )
                    raise SeederError(
                        f"Cohort generation failed for {cohort_name!r} (id={cohort_id}) "
                        f"on {source_key}: {msg}"
                    )
                if info.get("isValid") is False:
                    raise SeederError(
                        f"Cohort generation for {cohort_name!r} (id={cohort_id}) "
                        f"on {source_key} completed with isValid=false"
                    )
                if min_start_ms is not None and (start_ms is None or start_ms < min_start_ms):
                    raise SeederError(
                        f"Cohort generation for {cohort_name!r} (id={cohort_id}) "
                        f"on {source_key} returned stale startTime={start_time!r} "
                        f"older than definition timestamp {min_start_ms}"
                    )
                return info

        if time.monotonic() >= deadline:
            client.cancel_cohort_generation(cohort_id, source_key)
            raise SeederError(
                f"Timed out after {timeout_seconds:.1f}s waiting for cohort {cohort_name!r} "
                f"(id={cohort_id}) generation on {source_key} (last status={last_status}); "
                f"requested cancellation"
            )
        time.sleep(max(0.0, poll_interval))


@dataclass
class EntityReport:
    kind: str
    slug: str
    name: str
    action: str
    entity_id: int | None = None
    fingerprint: str = ""
    share_action: str = "none"
    shared_roles: list[str] = field(default_factory=list)
    generation_action: str = "none"
    person_count: int | None = None
    expected_person_count: int | None = None
    count_matched: bool | None = None
    detail: str = ""


def _ensure_entity_read_grants(
    client: WebApiClient,
    *,
    entity_type: str,
    entity_id: int | None,
    entity_name: str,
    role_ids: dict[str, int],
    apply: bool,
) -> tuple[str, list[str]]:
    if not role_ids:
        return "skipped", []
    if entity_id is None:
        return "would_grant", list(role_ids.keys())

    # Fail closed if any target trainee role already has WRITE access on this demo entity.
    w_status, w_data = client.get_entity_access_roles(entity_type, entity_id, "WRITE")
    if w_status == 403:
        raise SeederError(
            f"GET /WebAPI/permission/access/{entity_type}/{entity_id}/WRITE returned HTTP 403 "
            f"for {entity_name!r}"
        )
    if w_status == 404:
        raise SeederError(
            f"GET /WebAPI/permission/access/{entity_type}/{entity_id}/WRITE returned HTTP 404; "
            f"WebAPI entity access API unavailable"
        )
    existing_write_role_ids = {
        int(r["id"]) for r in (w_data or []) if isinstance(r, dict) and r.get("id") is not None
    }
    writable_shared = [
        rname for rname, rid in role_ids.items() if rid in existing_write_role_ids
    ]
    if writable_shared:
        raise SeederError(
            f"Refusing to leave share role(s) {writable_shared} with WRITE access on "
            f"read-only demo {entity_type} {entity_name!r} (id={entity_id}); revoke WRITE first"
        )

    status, data = client.get_entity_access_roles(entity_type, entity_id, "READ")
    if status == 403:
        raise SeederError(
            f"GET /WebAPI/permission/access/{entity_type}/{entity_id}/READ returned HTTP 403 "
            f"for {entity_name!r}"
        )
    if status == 404:
        raise SeederError(
            f"GET /WebAPI/permission/access/{entity_type}/{entity_id}/READ returned HTTP 404; "
            f"WebAPI entity access API unavailable"
        )
    existing_role_ids = {
        int(r["id"]) for r in (data or []) if isinstance(r, dict) and r.get("id") is not None
    }
    missing = [(rname, rid) for rname, rid in role_ids.items() if rid not in existing_role_ids]
    if not missing:
        return "unchanged", list(role_ids.keys())
    if not apply:
        return "would_grant", [rname for rname, _ in missing]

    granted: list[str] = []
    for role_name, role_id in missing:
        g_status, _ = client.grant_entity_read(entity_type, entity_id, role_id)
        if g_status in (403, 404):
            raise SeederError(
                f"POST /WebAPI/permission/access/{entity_type}/{entity_id}/role/{role_id} "
                f"returned HTTP {g_status} while granting READ to role {role_name!r} on {entity_name!r}"
            )
        granted.append(role_name)
    return "granted", granted


def run_seed(
    client: WebApiClient,
    manifest: DemoManifest,
    *,
    source_key: str | None = None,
    owner_login: str | None = None,
    share_roles: list[str] | None = None,
    apply: bool = False,
    skip_generate: bool = False,
    regenerate: bool = False,
    skip_count_check: bool = False,
    generate_timeout: float = 180.0,
    poll_interval: float = 2.0,
) -> dict[str, Any]:
    """Plan or apply demo concept sets, cohorts, READ grants, and generation."""
    login = client.get_current_user()
    effective_owner = (owner_login.strip() if owner_login else "") or login
    sources = client.list_sources()
    resolved_source_key, resolved_source_id = resolve_source(sources, source_key)
    resolved_roles = resolve_share_roles(client, share_roles or [])

    existing_cs = client.list_concept_sets()
    existing_cohorts = client.list_cohorts()

    # Pre-check collisions across ALL specs before making any writes.
    matched_cs: dict[str, dict[str, Any] | None] = {}
    for spec in manifest.concept_sets:
        matched_cs[spec.slug] = _match_existing(
            existing_cs,
            slug=spec.slug,
            name=spec.name,
            fingerprint=spec.fingerprint,
            prefix=manifest.managed_prefix,
            owner_login=effective_owner,
            kind_label="concept set",
            live_fingerprint_fn=lambda sl, r: _compute_live_concept_set_fingerprint(client, sl, r),
        )
    matched_cohorts: dict[str, dict[str, Any] | None] = {}
    for spec in manifest.cohorts:
        matched_cohorts[spec.slug] = _match_existing(
            existing_cohorts,
            slug=spec.slug,
            name=spec.name,
            fingerprint=spec.fingerprint,
            prefix=manifest.managed_prefix,
            owner_login=effective_owner,
            kind_label="cohort definition",
            live_fingerprint_fn=lambda sl, r: _compute_live_cohort_fingerprint(client, sl, r),
        )

    # Refuse mismatched --owner-login when any entity would be created (WebAPI assigns
    # createdBy to the authenticated /WebAPI/user/me principal, not --owner-login).
    needs_creation = any(v is None for v in matched_cs.values()) or any(
        v is None for v in matched_cohorts.values()
    )
    if needs_creation and effective_owner.lower() != login.lower():
        raise SeederError(
            f"Refusing to create demo entities with --owner-login={effective_owner!r} while "
            f"authenticated as {login!r}: WebAPI assigns ownership to the authenticated user"
        )

    reports: list[EntityReport] = []

    # 1. Concept sets
    for spec in manifest.concept_sets:
        existing = matched_cs[spec.slug]
        if existing is None:
            if not apply:
                share_act, shared = _ensure_entity_read_grants(
                    client,
                    entity_type="CONCEPT_SET",
                    entity_id=None,
                    entity_name=spec.name,
                    role_ids=resolved_roles,
                    apply=False,
                )
                reports.append(
                    EntityReport(
                        kind="concept_set",
                        slug=spec.slug,
                        name=spec.name,
                        action="would_create",
                        fingerprint=spec.fingerprint,
                        share_action=share_act,
                        shared_roles=shared,
                    )
                )
                continue
            cs_id = client.create_concept_set(spec.name, spec.managed_description)
            client.save_concept_set_items(cs_id, spec.items)
            share_act, shared = _ensure_entity_read_grants(
                client,
                entity_type="CONCEPT_SET",
                entity_id=cs_id,
                entity_name=spec.name,
                role_ids=resolved_roles,
                apply=True,
            )
            reports.append(
                EntityReport(
                    kind="concept_set",
                    slug=spec.slug,
                    name=spec.name,
                    action="created",
                    entity_id=cs_id,
                    fingerprint=spec.fingerprint,
                    share_action=share_act,
                    shared_roles=shared,
                )
            )
            continue

        cs_id = int(existing["id"])
        live_items = _normalize_cs_items(client.get_concept_set_items(cs_id))
        metadata_matches = (
            str(existing.get("name") or "").strip() == spec.name
            and str(existing.get("description") or "").strip() == spec.managed_description
        )
        items_match = live_items == spec.items
        if metadata_matches and items_match:
            action = "unchanged"
        elif not apply:
            action = "would_update"
        else:
            if not metadata_matches:
                client.update_concept_set(cs_id, spec.name, spec.managed_description)
            if not items_match:
                client.save_concept_set_items(cs_id, spec.items)
            action = "updated"

        share_act, shared = _ensure_entity_read_grants(
            client,
            entity_type="CONCEPT_SET",
            entity_id=cs_id,
            entity_name=spec.name,
            role_ids=resolved_roles,
            apply=apply,
        )
        reports.append(
            EntityReport(
                kind="concept_set",
                slug=spec.slug,
                name=spec.name,
                action=action,
                entity_id=cs_id,
                fingerprint=spec.fingerprint,
                share_action=share_act,
                shared_roles=shared,
            )
        )

    # 2. Cohort definitions
    for spec in manifest.cohorts:
        existing = matched_cohorts[spec.slug]
        cohort_changed = False
        definition_modified_ms: int | None = None
        if existing is None:
            if not apply:
                share_act, shared = _ensure_entity_read_grants(
                    client,
                    entity_type="COHORT_DEFINITION",
                    entity_id=None,
                    entity_name=spec.name,
                    role_ids=resolved_roles,
                    apply=False,
                )
                reports.append(
                    EntityReport(
                        kind="cohort_definition",
                        slug=spec.slug,
                        name=spec.name,
                        action="would_create",
                        fingerprint=spec.fingerprint,
                        share_action=share_act,
                        shared_roles=shared,
                        generation_action="skipped" if skip_generate else "would_generate",
                        expected_person_count=spec.expected_person_count,
                    )
                )
                continue
            created_doc = client.create_cohort(
                spec.name, spec.managed_description, spec.expression_type, spec.expression
            )
            cohort_id = int(created_doc["id"])
            definition_modified_ms = _parse_timestamp_ms(
                created_doc.get("modifiedDate") or created_doc.get("createdDate")
            )
            action = "created"
            cohort_changed = True
        else:
            cohort_id = int(existing["id"])
            status_code, full_doc = client.get_cohort(cohort_id)
            if status_code != 200 or not isinstance(full_doc, dict):
                raise SeederError(
                    f"GET /WebAPI/cohortdefinition/{cohort_id} failed while inspecting {spec.name!r}"
                )
            live_expr = canonicalize_circe_expression(full_doc.get("expression"))
            desired_expr = canonicalize_circe_expression(spec.expression)
            live_type = str(full_doc.get("expressionType") or "SIMPLE_EXPRESSION").strip()
            same_def = (
                str(full_doc.get("name") or "").strip() == spec.name
                and str(full_doc.get("description") or "").strip() == spec.managed_description
                and live_type == spec.expression_type
                and _canonical_json(live_expr) == _canonical_json(desired_expr)
            )
            definition_modified_ms = _parse_timestamp_ms(
                full_doc.get("modifiedDate")
                or full_doc.get("createdDate")
                or existing.get("modifiedDate")
                or existing.get("createdDate")
            )
            if same_def:
                action = "unchanged"
            elif not apply:
                action = "would_update"
                cohort_changed = True
            else:
                updated_doc = client.update_cohort(
                    cohort_id,
                    spec.name,
                    spec.managed_description,
                    spec.expression_type,
                    spec.expression,
                )
                definition_modified_ms = _parse_timestamp_ms(
                    updated_doc.get("modifiedDate")
                    or updated_doc.get("createdDate")
                    or definition_modified_ms
                )
                action = "updated"
                cohort_changed = True

        share_act, shared = _ensure_entity_read_grants(
            client,
            entity_type="COHORT_DEFINITION",
            entity_id=cohort_id,
            entity_name=spec.name,
            role_ids=resolved_roles,
            apply=apply,
        )

        # Generation & count verification
        gen_action = "skipped"
        person_count: int | None = None
        count_matched: bool | None = None
        detail = ""

        if not skip_generate:
            current_gen = _find_generation_for_source(
                client.get_cohort_info(cohort_id), resolved_source_id
            )
            needs_gen = (
                cohort_changed
                or regenerate
                or not _is_valid_complete_generation(
                    current_gen, definition_modified_ms=definition_modified_ms
                )
            )
            if not needs_gen:
                gen_action = "unchanged"
                if current_gen and current_gen.get("personCount") is not None:
                    person_count = int(current_gen["personCount"])
            elif not apply:
                gen_action = "would_generate"
                if current_gen and current_gen.get("personCount") is not None:
                    person_count = int(current_gen["personCount"])
            else:
                current_status = (
                    str(current_gen.get("status") or "").upper() if current_gen else ""
                )
                prev_start = current_gen.get("startTime") if current_gen else None
                # Always check for active/STOPPING Spring Batch executions before triggering
                # regeneration (even on a retry whose cohort_generation_info is already
                # invalidated COMPLETE with failMessage='Invalidated by system').
                must_trigger = cohort_changed or regenerate or current_status not in _RUNNING_GEN_STATES
                if must_trigger:
                    active_execs = _find_active_batch_executions(
                        client, cohort_id, resolved_source_id
                    )
                    needs_cancel = current_status in _RUNNING_GEN_STATES or any(
                        st in ("STARTING", "STARTED") for st in active_execs.values()
                    )
                    if needs_cancel:
                        client.cancel_cohort_generation(cohort_id, resolved_source_key)
                    if needs_cancel or active_execs:
                        prev_start = _wait_for_cancel_terminal(
                            client,
                            cohort_id=cohort_id,
                            cohort_name=spec.name,
                            source_key=resolved_source_key,
                            source_id=resolved_source_id,
                            tracked_execution_ids=list(active_execs.keys()),
                            timeout_seconds=generate_timeout,
                            poll_interval=poll_interval,
                        )
                    client.trigger_cohort_generation(cohort_id, resolved_source_key)
                final_gen = _poll_generation(
                    client,
                    cohort_id=cohort_id,
                    cohort_name=spec.name,
                    source_key=resolved_source_key,
                    source_id=resolved_source_id,
                    previous_start_time=prev_start if must_trigger else None,
                    min_start_ms=definition_modified_ms,
                    timeout_seconds=generate_timeout,
                    poll_interval=poll_interval,
                )
                gen_action = "generated"
                if final_gen.get("personCount") is not None:
                    person_count = int(final_gen["personCount"])

            if spec.expected_person_count is not None:
                if person_count is None:
                    if apply and not skip_count_check:
                        raise SeederError(
                            f"Cohort {spec.name!r} (id={cohort_id}) completed on "
                            f"{resolved_source_key} without a reported personCount "
                            f"(expected {spec.expected_person_count})"
                        )
                else:
                    count_matched = person_count == spec.expected_person_count
                    if not count_matched:
                        detail = (
                            f"personCount={person_count} != expected {spec.expected_person_count} "
                            f"on {resolved_source_key}"
                        )
                        if apply and not skip_count_check:
                            raise SeederError(
                                f"Cohort {spec.name!r} (id={cohort_id}) count mismatch: {detail}"
                            )

        reports.append(
            EntityReport(
                kind="cohort_definition",
                slug=spec.slug,
                name=spec.name,
                action=action,
                entity_id=cohort_id,
                fingerprint=spec.fingerprint,
                share_action=share_act,
                shared_roles=shared,
                generation_action=gen_action,
                person_count=person_count,
                expected_person_count=spec.expected_person_count,
                count_matched=count_matched,
                detail=detail,
            )
        )

    return {
        "mode": "apply" if apply else "plan",
        "login": login,
        "owner_login": effective_owner,
        "dataset": manifest.dataset,
        "source_key": resolved_source_key,
        "source_id": resolved_source_id,
        "share_roles": resolved_roles,
        "writes_performed": client.write_count,
        "entities": [asdict(r) for r in reports],
    }


def run_delete(
    client: WebApiClient,
    manifest: DemoManifest,
    *,
    owner_login: str | None = None,
    execute: bool = False,
    verify_timeout: float = 30.0,
    poll_interval: float = 1.0,
) -> dict[str, Any]:
    """Plan or delete ONLY managed demo entities owned by effective_owner and verify removal."""
    login = client.get_current_user()
    effective_owner = (owner_login.strip() if owner_login else "") or login
    expected_cs_names = {s.slug: s.name for s in manifest.concept_sets}
    expected_cs_fps = {s.slug: s.fingerprint for s in manifest.concept_sets}
    expected_cohort_names = {s.slug: s.name for s in manifest.cohorts}
    expected_cohort_fps = {s.slug: s.fingerprint for s in manifest.cohorts}

    existing_cohorts = client.list_cohorts()
    existing_cs = client.list_concept_sets()

    managed_cohorts = [
        (slug, row)
        for row in existing_cohorts
        if (
            slug := _is_owned_managed_entity(
                row,
                prefix=manifest.managed_prefix,
                owner_login=effective_owner,
                expected_names_by_slug=expected_cohort_names,
                expected_fingerprints_by_slug=expected_cohort_fps,
                live_fingerprint_fn=lambda sl, r: _compute_live_cohort_fingerprint(client, sl, r),
            )
        )
        is not None
    ]
    managed_cs = [
        (slug, row)
        for row in existing_cs
        if (
            slug := _is_owned_managed_entity(
                row,
                prefix=manifest.managed_prefix,
                owner_login=effective_owner,
                expected_names_by_slug=expected_cs_names,
                expected_fingerprints_by_slug=expected_cs_fps,
                live_fingerprint_fn=lambda sl, r: _compute_live_concept_set_fingerprint(
                    client, sl, r
                ),
            )
        )
        is not None
    ]

    reports: list[EntityReport] = []
    deleted_cohort_ids: list[int] = []

    # Delete cohorts first, then concept sets.
    for slug, row in managed_cohorts:
        cid = int(row["id"])
        name = str(row.get("name") or "")
        if not execute:
            reports.append(
                EntityReport(
                    kind="cohort_definition",
                    slug=slug,
                    name=name,
                    action="would_delete",
                    entity_id=cid,
                )
            )
            continue
        client.delete_cohort(cid)
        _verify_deleted(
            lambda: client.get_cohort(cid)[0],
            lambda: [int(r["id"]) for r in client.list_cohorts() if r.get("id") is not None],
            cid,
            kind_label="cohort definition",
            timeout_seconds=verify_timeout,
            poll_interval=poll_interval,
        )
        deleted_cohort_ids.append(cid)
        reports.append(
            EntityReport(
                kind="cohort_definition",
                slug=slug,
                name=name,
                action="deleted",
                entity_id=cid,
                detail="verified absent from WebAPI; confirm results.cohort cleanup via psql",
            )
        )

    for slug, row in managed_cs:
        csid = int(row["id"])
        name = str(row.get("name") or "")
        if not execute:
            reports.append(
                EntityReport(
                    kind="concept_set",
                    slug=slug,
                    name=name,
                    action="would_delete",
                    entity_id=csid,
                )
            )
            continue
        client.delete_concept_set(csid)
        _verify_deleted(
            lambda: client.get_concept_set(csid)[0],
            lambda: [int(r["id"]) for r in client.list_concept_sets() if r.get("id") is not None],
            csid,
            kind_label="concept set",
            timeout_seconds=verify_timeout,
            poll_interval=poll_interval,
        )
        reports.append(
            EntityReport(
                kind="concept_set",
                slug=slug,
                name=name,
                action="deleted",
                entity_id=csid,
                detail="verified absent from WebAPI",
            )
        )

    verification_sql = ""
    if deleted_cohort_ids:
        id_list = ", ".join(str(i) for i in sorted(deleted_cohort_ids))
        verification_sql = (
            f"SELECT cohort_definition_id, count(*) AS remaining_rows "
            f"FROM results.cohort WHERE cohort_definition_id IN ({id_list}) "
            f"GROUP BY cohort_definition_id;"
        )

    return {
        "mode": "delete" if execute else "delete_plan",
        "login": login,
        "owner_login": effective_owner,
        "dataset": manifest.dataset,
        "writes_performed": client.write_count,
        "deleted_cohort_ids": deleted_cohort_ids,
        "results_cleanup_verification_sql": verification_sql,
        "entities": [asdict(r) for r in reports],
    }


def _verify_deleted(
    get_status_fn,
    list_ids_fn,
    entity_id: int,
    *,
    kind_label: str,
    timeout_seconds: float,
    poll_interval: float,
) -> None:
    deadline = time.monotonic() + timeout_seconds
    while True:
        status = get_status_fn()
        remaining_ids = list_ids_fn()
        if status == 404 and entity_id not in remaining_ids:
            return
        if time.monotonic() >= deadline:
            raise SeederError(
                f"Deletion verification failed for {kind_label} id={entity_id}: "
                f"GET status={status}, still_in_list={entity_id in remaining_ids}"
            )
        time.sleep(max(0.0, poll_interval))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Idempotent ATLAS 3 / WebAPI 3 demo concept set and cohort seeder "
            "(plan-only by default)."
        )
    )
    p.add_argument(
        "--base-url",
        required=True,
        help="OMOP origin URL (e.g. https://omop.example.org)",
    )
    p.add_argument(
        "--source-key",
        default="",
        help=(
            "WebAPI sourceKey to generate cohorts against (auto-discovers when "
            "exactly one CDM source is registered; chart default is OMOP_CDM_V55)"
        ),
    )
    p.add_argument(
        "--owner-login",
        default="",
        help=(
            "Expected WebAPI owner login for managed demo entities "
            "(default: authenticated /WebAPI/user/me login)"
        ),
    )
    p.add_argument(
        "--manifest",
        default=str(DEFAULT_MANIFEST),
        help="Path to atlas-demo manifest.json",
    )
    p.add_argument(
        "--token-env",
        default="WEBAPI_BEARER_TOKEN",
        help="Environment variable containing WebAPI Bearer JWT",
    )
    p.add_argument(
        "--token-file",
        default=None,
        help="File containing WebAPI Bearer JWT",
    )
    mode = p.add_mutually_exclusive_group()
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Create/update managed demo entities, grant per-entity READ access, and generate cohorts",
    )
    mode.add_argument(
        "--delete",
        action="store_true",
        help="Delete ONLY managed demo entities owned by the operator and verify WebAPI removal",
    )
    p.add_argument(
        "--share-role",
        action="append",
        dest="share_roles",
        default=None,
        help=(
            f"WebAPI system role to grant per-entity READ access (repeatable; "
            f"default: {DEFAULT_SHARE_ROLE!r})"
        ),
    )
    p.add_argument(
        "--no-share",
        action="store_true",
        help="Skip per-entity READ permission grants",
    )
    p.add_argument(
        "--skip-generate",
        action="store_true",
        help="Do not trigger cohort generation or check cohort counts",
    )
    p.add_argument(
        "--regenerate",
        action="store_true",
        help="Force cohort regeneration even when a valid COMPLETE generation already exists",
    )
    p.add_argument(
        "--skip-count-check",
        action="store_true",
        help="Do not fail if WebAPI reported personCount differs from expected GiBleed count",
    )
    p.add_argument(
        "--generate-timeout",
        type=float,
        default=180.0,
        help="Seconds to wait for each cohort generation job (default: 180)",
    )
    p.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Seconds between cohort generation status polls (default: 2.0)",
    )
    p.add_argument(
        "--allow-insecure-http-auth",
        action="store_true",
        help="Allow sending Bearer token over plaintext http:// (localhost port-forward / tests only)",
    )
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--insecure-skip-verify", action="store_true")
    p.add_argument("--json", dest="as_json", action="store_true")
    return p


def _print_human_report(report: dict[str, Any]) -> None:
    mode = report["mode"]
    print(
        f"ATLAS demo seeder mode={mode} login={report['login']} "
        f"owner={report['owner_login']} dataset={report['dataset']}"
    )
    if "source_key" in report:
        print(f"Source: {report['source_key']} (sourceId={report['source_id']})")
    if report.get("share_roles"):
        roles = ", ".join(f"{k}(id={v})" for k, v in report["share_roles"].items())
        print(f"Per-entity READ roles: {roles}")
    for ent in report["entities"]:
        parts = [f"[{ent['kind']}] {ent['name']} -> {ent['action']}"]
        if ent.get("entity_id") is not None:
            parts.append(f"id={ent['entity_id']}")
        if ent.get("share_action") and ent["share_action"] != "none":
            parts.append(f"share={ent['share_action']}")
        if ent.get("generation_action") and ent["generation_action"] != "none":
            parts.append(f"gen={ent['generation_action']}")
        if ent.get("person_count") is not None:
            exp = ent.get("expected_person_count")
            parts.append(
                f"people={ent['person_count']}" + (f" (expected {exp})" if exp is not None else "")
            )
        if ent.get("detail"):
            parts.append(f"({ent['detail']})")
        print("  " + " ".join(parts))
    print(f"Writes performed: {report['writes_performed']}")
    if report.get("results_cleanup_verification_sql"):
        print("\nVerify results.cohort cleanup in omop_cdm (as omop_webapi or postgres):")
        print("  " + report["results_cleanup_verification_sql"])


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        manifest = load_manifest(Path(args.manifest))
        token = load_secret(args.token_env, args.token_file)
        ssl_ctx = ssl._create_unverified_context() if args.insecure_skip_verify else None
        client = WebApiClient(
            args.base_url,
            token,
            allow_insecure_http_auth=args.allow_insecure_http_auth,
            timeout=args.timeout,
            ssl_context=ssl_ctx,
        )
        owner = args.owner_login.strip() or None
        if args.delete:
            report = run_delete(
                client,
                manifest,
                owner_login=owner,
                execute=True,
                poll_interval=min(args.poll_interval, 1.0),
            )
        else:
            roles = [] if args.no_share else (args.share_roles or [DEFAULT_SHARE_ROLE])
            report = run_seed(
                client,
                manifest,
                source_key=args.source_key.strip() or None,
                owner_login=owner,
                share_roles=roles,
                apply=args.apply,
                skip_generate=args.skip_generate,
                regenerate=args.regenerate,
                skip_count_check=args.skip_count_check,
                generate_timeout=args.generate_timeout,
                poll_interval=args.poll_interval,
            )
    except (SeederError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        _print_human_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
