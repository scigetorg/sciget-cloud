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
    rejects embedded URL credentials, and refuses plaintext ``http://`` auth
    unless ``--allow-insecure-http-auth`` is explicitly passed.
  - Identifies managed entities by both a reserved name prefix (``[Demo] ``)
    and a deterministic marker/fingerprint footer in ``description``. Refuses
    to overwrite or delete any colliding non-managed entity.
  - Idempotent reruns make zero mutating requests when definitions, per-entity
    read grants, and valid cohort generations already match.
  - ``--delete`` removes only managed entities (cohorts first, then concept
    sets), verifies WebAPI removal, and prints operator ``psql`` SQL to verify
    ``results.cohort`` cleanup (since WebAPI 3.0.2 can report cleanup jobs
    ``COMPLETED`` even when results-schema deletion rolls back).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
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
_HTTP_ERRORS = (OSError, HTTPException, ValueError)
_TERMINAL_GEN_STATES = frozenset({"COMPLETE", "FAILED", "STOPPED", "ABANDONED"})
_RUNNING_GEN_STATES = frozenset({"PENDING", "STARTING", "STARTED", "RUNNING", "STOPPING"})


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
    if not description:
        return None
    matches = list(MANAGED_MARKER_RE.finditer(description))
    if len(matches) != 1:
        return None
    match = matches[0]
    return match.group("slug"), match.group("sha256")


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
                "expression": expr,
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
            detail = _safe_error_snippet(raw)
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

    def get_current_user(self) -> str:
        _, data = self.request("GET", "/WebAPI/user/me")
        if isinstance(data, dict):
            if isinstance(data.get("login"), str) and data["login"].strip():
                return data["login"].strip()
            user = data.get("user")
            if isinstance(user, dict) and isinstance(user.get("login"), str) and user["login"].strip():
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
    ) -> int:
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
        return int(data["id"])

    def update_cohort(
        self,
        entity_id: int,
        name: str,
        description: str,
        expression_type: str,
        expression: dict[str, Any],
    ) -> None:
        self.request(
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
            "/WebAPI/role?includePersonalRoles=false",
            allow_statuses=(200, 403, 404),
        )

    def get_entity_read_roles(self, entity_type: str, entity_id: int) -> tuple[int, Any]:
        return self.request(
            "GET",
            f"/WebAPI/permission/access/{entity_type}/{entity_id}/READ",
            allow_statuses=(200, 403, 404),
        )

    def grant_entity_read(self, entity_type: str, entity_id: int, role_id: int) -> tuple[int, Any]:
        return self.request(
            "POST",
            f"/WebAPI/permission/access/{entity_type}/{entity_id}/role/{role_id}",
            body={"accessType": "READ"},
            allow_statuses=(200, 201, 204, 403, 404),
        )


def _safe_error_snippet(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict):
            for key in ("payload", "message", "error"):
                val = parsed.get(key)
                if isinstance(val, dict) and isinstance(val.get("message"), str):
                    return val["message"][:200]
                if isinstance(val, str) and val.strip():
                    return val.strip()[:200]
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass
    text = raw.decode("utf-8", errors="replace").strip().replace("\n", " ")
    return text[:160]


def resolve_source(
    sources: list[dict[str, Any]], requested_key: str | None
) -> tuple[str, int]:
    """Select one CDM source key + sourceId from /WebAPI/source/sources."""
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
        return key, int(src["sourceId"])

    cdm_sources = [
        s
        for s in sources
        if any(
            isinstance(d, dict) and str(d.get("daimonType", "")).upper() == "CDM"
            for d in (s.get("daimons") or [])
        )
    ]
    candidates = cdm_sources if cdm_sources else sources
    if len(candidates) != 1:
        keys = [s.get("sourceKey") for s in candidates]
        raise SeederError(
            f"Expected exactly 1 CDM source for auto-discovery, found {len(candidates)} "
            f"({keys}); pass --source-key explicitly"
        )
    src = candidates[0]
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
                        "Role listing endpoint GET /WebAPI/role returned HTTP 403; "
                        "cannot resolve share roles"
                    )
                if r_status != 200 or not isinstance(r_data, list):
                    raise SeederError(
                        f"Neither /WebAPI/permission/access/suggest nor /WebAPI/role is "
                        f"available (HTTP {status} / HTTP {r_status}); pass --no-share if "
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


def _match_existing(
    existing: list[dict[str, Any]],
    *,
    slug: str,
    name: str,
    prefix: str,
    kind_label: str,
) -> dict[str, Any] | None:
    """Find the existing managed entity for (slug, name) or refuse on collision."""
    by_slug: list[dict[str, Any]] = []
    by_name: list[dict[str, Any]] = []
    target_name = name.strip().lower()

    for row in existing:
        row_name = str(row.get("name") or "").strip()
        marker = parse_managed_marker(row.get("description"))
        if marker is not None and marker[0] == slug:
            by_slug.append(row)
        if row_name.lower() == target_name:
            by_name.append(row)

    if len(by_slug) > 1:
        ids = [r.get("id") for r in by_slug]
        raise SeederError(
            f"Multiple managed {kind_label} entries share slug {slug!r} (ids={ids}); "
            f"clean up duplicates before rerunning"
        )

    matched = by_slug[0] if by_slug else None
    for row in by_name:
        if matched is not None and row.get("id") == matched.get("id"):
            continue
        marker = parse_managed_marker(row.get("description"))
        if marker is None or marker[0] != slug or not str(row.get("name") or "").startswith(prefix):
            raise SeederError(
                f"Refusing to overwrite non-managed {kind_label} {row.get('name')!r} "
                f"(id={row.get('id')}) colliding with demo {slug!r}"
            )
    if matched is not None and not str(matched.get("name") or "").startswith(prefix):
        raise SeederError(
            f"Refusing to modify {kind_label} id={matched.get('id')} ({matched.get('name')!r}): "
            f"missing required prefix {prefix!r}"
        )
    return matched


def _is_managed_entity(row: dict[str, Any], prefix: str, allowed_slugs: set[str] | None = None) -> str | None:
    """Return managed slug iff row carries both the reserved prefix and valid marker."""
    name = str(row.get("name") or "")
    if not name.startswith(prefix):
        return None
    marker = parse_managed_marker(row.get("description"))
    if marker is None:
        return None
    slug = marker[0]
    if allowed_slugs is not None and slug not in allowed_slugs:
        return None
    return slug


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


def _is_valid_complete_generation(gen_info: dict[str, Any] | None) -> bool:
    if not isinstance(gen_info, dict):
        return False
    status = str(gen_info.get("status") or "").upper()
    return (
        status == "COMPLETE"
        and gen_info.get("isValid") is not False
        and not bool(gen_info.get("isCanceled", False))
        and not bool(gen_info.get("failMessage"))
    )


def _poll_generation(
    client: WebApiClient,
    *,
    cohort_id: int,
    cohort_name: str,
    source_key: str,
    source_id: int,
    previous_start_time: Any,
    timeout_seconds: float,
    poll_interval: float,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last_status = "UNKNOWN"
    saw_new_run = previous_start_time is None

    while True:
        info = _find_generation_for_source(client.get_cohort_info(cohort_id), source_id)
        if info is not None:
            status = str(info.get("status") or "").upper()
            start_time = info.get("startTime")
            if previous_start_time is not None and start_time != previous_start_time:
                saw_new_run = True
            if status in _RUNNING_GEN_STATES:
                saw_new_run = True
            last_status = status
            if saw_new_run and status in _TERMINAL_GEN_STATES:
                if status != "COMPLETE" or info.get("isCanceled") or info.get("failMessage"):
                    msg = info.get("failMessage") or f"status={status}, canceled={info.get('isCanceled')}"
                    raise SeederError(
                        f"Cohort generation failed for {cohort_name!r} (id={cohort_id}) "
                        f"on {source_key}: {msg}"
                    )
                if info.get("isValid") is False:
                    raise SeederError(
                        f"Cohort generation for {cohort_name!r} (id={cohort_id}) "
                        f"on {source_key} completed with isValid=false"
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

    status, data = client.get_entity_read_roles(entity_type, entity_id)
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
            prefix=manifest.managed_prefix,
            kind_label="concept set",
        )
    matched_cohorts: dict[str, dict[str, Any] | None] = {}
    for spec in manifest.cohorts:
        matched_cohorts[spec.slug] = _match_existing(
            existing_cohorts,
            slug=spec.slug,
            name=spec.name,
            prefix=manifest.managed_prefix,
            kind_label="cohort definition",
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
            cohort_id = client.create_cohort(
                spec.name, spec.managed_description, spec.expression_type, spec.expression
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
            live_expr = _normalize_cohort_expression(full_doc.get("expression"))
            live_type = str(full_doc.get("expressionType") or "SIMPLE_EXPRESSION").strip()
            same_def = (
                str(full_doc.get("name") or "").strip() == spec.name
                and str(full_doc.get("description") or "").strip() == spec.managed_description
                and live_type == spec.expression_type
                and _canonical_json(live_expr) == _canonical_json(spec.expression)
            )
            if same_def:
                action = "unchanged"
            elif not apply:
                action = "would_update"
                cohort_changed = True
            else:
                client.update_cohort(
                    cohort_id,
                    spec.name,
                    spec.managed_description,
                    spec.expression_type,
                    spec.expression,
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
            needs_gen = cohort_changed or regenerate or not _is_valid_complete_generation(current_gen)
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
                if current_status in _RUNNING_GEN_STATES and cohort_changed:
                    client.cancel_cohort_generation(cohort_id, resolved_source_key)
                if current_status not in _RUNNING_GEN_STATES or cohort_changed:
                    client.trigger_cohort_generation(cohort_id, resolved_source_key)
                final_gen = _poll_generation(
                    client,
                    cohort_id=cohort_id,
                    cohort_name=spec.name,
                    source_key=resolved_source_key,
                    source_id=resolved_source_id,
                    previous_start_time=(
                        prev_start
                        if (cohort_changed or current_status not in _RUNNING_GEN_STATES)
                        else None
                    ),
                    timeout_seconds=generate_timeout,
                    poll_interval=poll_interval,
                )
                gen_action = "generated"
                if final_gen.get("personCount") is not None:
                    person_count = int(final_gen["personCount"])

            if person_count is not None and spec.expected_person_count is not None:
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
    execute: bool = False,
    verify_timeout: float = 30.0,
    poll_interval: float = 1.0,
) -> dict[str, Any]:
    """Plan or delete ONLY managed demo entities and verify WebAPI removal."""
    login = client.get_current_user()
    allowed_cs_slugs = {s.slug for s in manifest.concept_sets}
    allowed_cohort_slugs = {s.slug for s in manifest.cohorts}

    existing_cohorts = client.list_cohorts()
    existing_cs = client.list_concept_sets()

    managed_cohorts = [
        (slug, row)
        for row in existing_cohorts
        if (slug := _is_managed_entity(row, manifest.managed_prefix, allowed_cohort_slugs))
        is not None
    ]
    managed_cs = [
        (slug, row)
        for row in existing_cs
        if (slug := _is_managed_entity(row, manifest.managed_prefix, allowed_cs_slugs))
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
        help="Delete ONLY managed demo entities and verify WebAPI removal",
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
    print(f"ATLAS demo seeder mode={mode} login={report['login']} dataset={report['dataset']}")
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
        if args.delete:
            report = run_delete(
                client,
                manifest,
                execute=True,
                poll_interval=min(args.poll_interval, 1.0),
            )
        else:
            roles = [] if args.no_share else (args.share_roles or [DEFAULT_SHARE_ROLE])
            report = run_seed(
                client,
                manifest,
                source_key=args.source_key.strip() or None,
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
