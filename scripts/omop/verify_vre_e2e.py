#!/usr/bin/env python3
"""Repeatable end-to-end live verification harness for SciGet Cloud OMOP VRE.

Verifies the deployed OMOP VRE endpoints fail closed when unauthenticated and
work end-to-end when authenticated (per AGENTS.md Live Deployment Verification):

  1. Fail-closed unauthenticated checks (always run):
     - GET /WebAPI/source/sources -> HTTP 401
     - GET /ares/ (browser Accept: text/html) -> HTTP 302 to /jh-auth/ares-login
     - GET /ares/ (API Accept: application/json) -> HTTP 401
     - Optional GET <shiny-path> (--check-shiny, default /shiny/; e.g. /ares/shiny/)
       -> HTTP 302 to /jh-auth/ares-login with next=<shiny-path> and HTTP 401 for JSON
     - GET /atlas/ -> HTTP 200 with enforced Content-Security-Policy (no Report-Only)
     - GET /atlas/config-local.json -> userAuthenticationEnabled=true, enableSkipLogin=false

  2. Authenticated WebAPI checks (when WEBAPI_BEARER_TOKEN or --token-file is set,
     or required via --require-auth):
     - GET /WebAPI/user/me -> HTTP 200 with non-empty login
     - GET /WebAPI/source/sources -> HTTP 200 containing --source-key
     - POST /WebAPI/vocabulary/<sourceKey>/search -> HTTP 200 with >=1 valid concept hit

  3. Authenticated Ares checks (when ARES_SESSION_COOKIE or --ares-cookie-file is set,
     or required via --require-auth / --require-dqd):
     - GET /ares/ -> HTTP 200 HTML shell with security headers
     - Optional GET <shiny-path> (--check-shiny) -> HTTP 200 Shiny HTML with nosniff
     - GET /ares/data/index.json -> HTTP 200 JSON with >=1 source
     - Optional (--require-dqd) latest release dq-result.json -> complete report
       with no check execution errors. Data-quality findings (failed thresholds)
       are counted in the detail but do not fail the check.
     - Optional (--check-ares-cohorts) latest release cohort CSVs -> HTTP 200 with
       the columns Ares reads. Valid reports holding no cohorts are a SKIP.

     Both use the newest release_id for --ares-source-key or the matching
     WebAPI source. A mismatched source fails even if only one is present.

Never logs credentials, cookies, or bearer tokens, rejects URLs with embedded
credentials, and refuses to transmit credentials over plaintext http:// unless
--allow-insecure-http-auth is explicitly passed (for localhost tests/port-forward).
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import asdict, dataclass
from datetime import datetime
from http.client import HTTPException
import io
import json
import os
from pathlib import Path
import re
import ssl
from typing import Any, Callable
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


# Anything a broken or hostile response can raise: transport errors, protocol
# errors, and undecodable or malformed bodies.
_PROBE_ERRORS = (OSError, HTTPException, ValueError, csv.Error)

# Columns written by charts/omop/files/ares_cohorts.R (COHORT_FILES).
_COHORT_REPORTS = {
    "cohort_index": ("cohort_id", "cohort_name", "cohort_subjects"),
    "cohort_characterization": (
        "cohort_id", "cohort_name", "covariate_name", "concept_id", "analysis_name",
        "domain_id", "temporal_choice", "mean", "sd",
    ),
    "cohort_temporal_covariate_distribution": (
        "cohort_id", "cohort_name", "covariate_name", "mean", "sd", "min_value",
        "p_10_value", "p_25_value", "median_value", "p_75_value", "p_90_value", "max_value",
    ),
    "cohort_index_event_breakdown": (
        "cohort_id", "concept_id", "concept_name", "domain_field", "vocabulary_id",
        "subject_count", "concept_count",
    ),
}


class _CheckFailed(Exception):
    """A failed expectation whose message is safe to print."""


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str
    skipped: bool = False


_SHINY_HTML_MARKERS = (
    b"shiny.min.js",
    b"shiny.js",
    b"application/shiny-singletons",
    b"shiny-javascript",
)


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


def validate_shiny_path(raw_path: str) -> str:
    cleaned = raw_path.strip()
    decoded = unquote(cleaned)
    for candidate in (cleaned, decoded):
        if (
            not candidate.startswith("/")
            or candidate.startswith("//")
            or any(ch in candidate for ch in ("?", "#", "\\", "%"))
            or any(ch.isspace() for ch in candidate)
        ):
            raise ValueError(
                f"Invalid --shiny-path {raw_path!r}: expected a clean root-relative path like /shiny/ or /ares/shiny/"
            )
        segments = [seg for seg in candidate.split("/") if seg]
        if not segments or any(seg in (".", "..") for seg in segments):
            raise ValueError(
                f"Invalid --shiny-path {raw_path!r}: must contain at least one non-traversal path segment"
            )
    segments = [seg for seg in cleaned.split("/") if seg]
    return "/" + "/".join(segments) + "/"


def _is_valid_login_redirect(
    status: int,
    location: str,
    *,
    expected_scheme: str,
    expected_netloc: str,
    expected_next_path: str,
) -> bool:
    if status not in (302, 307) or not location:
        return False
    try:
        loc_parts = urlsplit(location)
    except ValueError:
        return False
    if loc_parts.scheme and expected_scheme == "https" and loc_parts.scheme.lower() != "https":
        return False
    if loc_parts.netloc and loc_parts.netloc.lower() != expected_netloc.lower():
        return False
    if loc_parts.path != "/jh-auth/ares-login":
        return False
    next_param = (parse_qs(loc_parts.query).get("next") or [""])[0]
    decoded_next = unquote(next_param)
    for candidate in (next_param, decoded_next):
        if not candidate.startswith("/") or candidate.startswith("//") or "\\" in candidate:
            return False
        try:
            next_parts = urlsplit(candidate)
        except ValueError:
            return False
        segs = [seg for seg in next_parts.path.split("/") if seg]
        if any(seg in (".", "..") for seg in segs):
            return False
    prefix = expected_next_path.rstrip("/")
    next_path = urlsplit(next_param).path
    return next_path == prefix or next_path.startswith(expected_next_path)


def _is_clean_dqd_is_error(val: Any) -> bool:
    if val is False:
        return True
    if isinstance(val, bool) or val is None:
        return False
    if isinstance(val, int):
        return val == 0
    if isinstance(val, float):
        return val == 0.0
    if isinstance(val, str):
        return val.strip().lower() in ("0", "false")
    return False


def _count_dqd_errors(checks: list[Any]) -> int:
    errors = 0
    for item in checks:
        if not isinstance(item, dict) or "isError" not in item:
            errors += 1
            continue
        if not _is_clean_dqd_is_error(item.get("isError")):
            errors += 1
    return errors


def _source_key_candidate_tiers(source_key: str, ares_source_key: str = "") -> tuple[set[str], set[str]]:
    if ares_source_key:
        cleaned = ares_source_key.strip()
        return ({cleaned, re.sub(r"\s+", "_", cleaned)} if cleaned else set(), set())
    cleaned = source_key.strip()
    if not cleaned:
        return set(), set()
    exact = {cleaned, re.sub(r"\s+", "_", cleaned)}
    truncated: set[str] = set()
    # seed-job.yaml truncates cdm_source_abbreviation to 25 chars, which AresIndexer turns into cdm_source_key.
    if len(cleaned) > 25:
        trunc = cleaned[:25].strip()
        if trunc:
            truncated = {trunc, re.sub(r"\s+", "_", trunc)} - exact
    return exact, truncated


def _extract_webapi_login(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    login = data.get("login")
    if isinstance(login, str) and login.strip():
        return login.strip()
    user = data.get("user")
    if isinstance(user, dict):
        nested = user.get("login")
        if isinstance(nested, str) and nested.strip():
            return nested.strip()
    return ""


def _is_shiny_html(body: bytes) -> bool:
    lower = body.lower()
    return b"<html" in lower and any(marker in lower for marker in _SHINY_HTML_MARKERS)


class _InvalidCredential(ValueError):
    """A credential format error whose message never contains the input."""


def load_secret(env_name: str | None, file_path: str | None) -> str:
    secret = ""
    if file_path:
        secret = Path(file_path).read_text(encoding="utf-8").strip()
    elif env_name:
        secret = os.environ.get(env_name, "").strip()
    # http.client quotes an invalid header value in its error, so reject it here.
    if not all(" " <= char <= "~" for char in secret):
        raise _InvalidCredential("Credential contains line breaks or non-ASCII characters")
    return secret


def _error_detail(exc: Exception) -> str:
    """Describe a probe error without repeating header or response content."""
    if isinstance(exc, (OSError, json.JSONDecodeError)) and not isinstance(exc, HTTPException):
        return f"{type(exc).__name__}: {exc}"
    return type(exc).__name__


def _safe_location(location: str) -> str:
    """Redirect target with query values hidden: they can carry codes or tokens."""
    parts = urlsplit(location)
    host = f"{parts.scheme}://{parts.hostname}" if parts.hostname else ""
    query = "&".join(f"{name}=..." for name in parse_qs(parts.query, keep_blank_values=True))
    return repr(f"{host}{parts.path}{'?' + query if query else ''}")


def _latest_ares_release(index_doc: Any, ares_source_key: str, source_key: str) -> tuple[str, dict[str, Any]]:
    """Pick one source and its newest release from an AresIndexer index.json.

    AresIndexer orders releases by DQD run date, so position says nothing about
    which release is newest. release_id is the CDM release date as YYYYMMDD.
    """
    sources = index_doc.get("sources") if isinstance(index_doc, dict) else None
    if not isinstance(sources, list) or not sources:
        raise _CheckFailed("index.json is unavailable or lists no sources")
    if not all(isinstance(s, dict) for s in sources):
        raise _CheckFailed("index.json has a malformed source entry")
    exact, truncated = _source_key_candidate_tiers(source_key, ares_source_key)
    keys = [source.get("cdm_source_key", source.get("cdmSourceKey")) for source in sources]
    matches = [(k, v) for k, v in zip(keys, sources) if isinstance(k, str) and k in exact]
    if not matches:
        matches = [(k, v) for k, v in zip(keys, sources) if isinstance(k, str) and k in truncated]
    if len(matches) != 1:
        wanted = ares_source_key or source_key
        raise _CheckFailed(f"{len(matches)} Ares sources match {wanted!r} in {keys}; set --ares-source-key")
    key, source = matches[0]
    # The key becomes one URL path segment sent with the session cookie.
    if not isinstance(key, str) or not re.fullmatch(r"[^./\\\x00-\x1f\x7f][^/\\\x00-\x1f\x7f]*", key):
        raise _CheckFailed(f"index.json has a missing or unsafe cdm_source_key: {key!r}")
    releases = source.get("releases")
    if not isinstance(releases, list) or not releases:
        raise _CheckFailed(f"index.json lists no releases for {key!r}")
    normalized = []
    for release in releases:
        release_id = release.get("release_id", release.get("releaseId")) if isinstance(release, dict) else None
        try:
            if not re.fullmatch(r"[0-9]{8}", str(release_id)):
                raise ValueError
            datetime.strptime(str(release_id), "%Y%m%d")
        except ValueError:
            # It could be the newest one, so do not fall back to an older release.
            raise _CheckFailed(f"{key!r} has an unsafe or invalid release_id: {release_id!r}") from None
        normalized.append({**release, "release_id": str(release_id)})
    return key, max(normalized, key=lambda r: str(r["release_id"]))


def _dqd_outcome(doc: Any) -> tuple[bool, str]:
    """Judge a DataQualityDashboard report: did every check run to completion?

    isError marks a check whose query broke. failed marks a finding about the
    data. A missing CDM table carries error text but is a finding (isError 0).
    """
    rows = doc.get("CheckResults") if isinstance(doc, dict) else None
    if not isinstance(rows, list) or not rows:
        return False, "no CheckResults"
    errors = _count_dqd_errors(rows)
    # Legacy exports only carry the execution flag. Do not infer findings.
    if all(isinstance(row, dict) and not {"failed", "notApplicable"}.intersection(row) for row in rows):
        return errors == 0, f"checks={len(rows)}, is_errors={errors}, quality_findings=unknown"
    flags = ("isError", "failed", "notApplicable")
    if not all(isinstance(r, dict) and all(r.get(f) in (0, 1) for f in flags) for r in rows):
        return False, f"incomplete report: some of {len(rows)} checks lack {'/'.join(flags)} as 0 or 1"
    errors, findings, skipped = (sum(r[f] for r in rows) for f in flags)
    applicable = len(rows) - skipped
    detail = (f"checks={len(rows)}, applicable={applicable}, execution_errors={errors}, "
              f"quality_findings={findings}")
    if errors:
        names = sorted({str(r.get("checkName")) for r in rows if r["isError"]})
        return False, f"{detail} (errors in {', '.join(names[:5])}{', ...' if len(names) > 5 else ''})"
    return applicable > 0, detail + ", is_errors=0"


def _parse_cohort_report(name: str, body: bytes) -> list[dict[str, str]]:
    reader = csv.DictReader(io.StringIO(body.decode("utf-8"), newline=""), strict=True)
    missing = [c for c in _COHORT_REPORTS[name] if c not in (reader.fieldnames or [])]
    if missing:
        raise _CheckFailed(f"missing columns {', '.join(missing)}")
    rows = list(reader)
    if any(None in row or None in row.values() for row in rows):
        raise _CheckFailed("rows do not match the header")
    return rows


def _cohort_outcome(fetch: Callable[[str], tuple[int, bytes]], release: dict[str, Any]) -> tuple[bool, bool, str]:
    """Check one release's cohort CSVs. Returns (passed, skipped, detail)."""
    problems: list[str] = []
    reports: dict[str, list[dict[str, str]]] = {}
    for name in _COHORT_REPORTS:
        try:
            status, body = fetch(f"{name}.csv")
            if status != 200:
                raise _CheckFailed(f"HTTP {status}")
            reports[name] = _parse_cohort_report(name, body)
        except _CheckFailed as exc:
            problems.append(f"{name}.csv: {exc}")
        except _PROBE_ERRORS as exc:
            problems.append(f"{name}.csv: {_error_detail(exc)}")
    index = reports.get("cohort_index")
    if index is not None:
        ids = [row["cohort_id"] for row in index]
        if len(set(ids)) != len(ids) or not all(
            row["cohort_id"].strip() and row["cohort_name"].strip()
            and re.fullmatch(r"[0-9]*[1-9][0-9]*", row["cohort_subjects"])
            for row in index
        ):
            problems.append("cohort_index.csv: needs unique IDs, names and positive subject counts")
        for name, rows in reports.items():
            if any(row["cohort_id"] not in ids for row in rows):
                problems.append(f"{name}.csv: has cohorts absent from cohort_index.csv")
        # Written by newer indexers only.
        count = release.get("count_cohorts")
        if count is not None and count != len(index):
            problems.append(f"index.json count_cohorts={count!r} but cohort_index.csv has {len(index)}")
    if problems:
        return False, False, "; ".join(problems)
    if not index:
        return True, True, "reports are valid but publish no cohorts, so nothing populated was verified"
    rows = ", ".join(f"{name}={len(r)}" for name, r in reports.items())
    if not reports["cohort_characterization"] or not reports["cohort_temporal_covariate_distribution"]:
        return True, True, f"cohort drilldown has no publishable characterization or distribution rows: {rows}"
    return True, False, f"rows: {rows}"


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], bytes]:
    handlers: list[Any] = [_NoRedirectHandler()]
    if ssl_context is not None:
        from urllib.request import HTTPSHandler

        handlers.append(HTTPSHandler(context=ssl_context))
    opener = build_opener(*handlers)
    req = Request(url, data=body, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read()
    except HTTPError as exc:
        try:
            hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            data = exc.read() if exc.fp else b""
            return exc.code, hdrs, data
        finally:
            exc.close()


def run_checks(
    base_url: str,
    *,
    source_key: str,
    ares_source_key: str = "",
    probe_query: str = "hemorrhage",
    webapi_token: str = "",
    ares_cookie: str = "",
    check_shiny: bool = False,
    shiny_path: str = "/shiny/",
    require_auth: bool = False,
    require_dqd: bool = False,
    check_ares_cohorts: bool = False,
    allow_insecure_http_auth: bool = False,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    parsed_base = urlsplit(base_url)
    expected_scheme = parsed_base.scheme.lower()
    is_http = expected_scheme == "http"
    expected_netloc = parsed_base.netloc
    normalized_shiny_path = validate_shiny_path(shiny_path) if check_shiny else ""

    if is_http and (webapi_token or ares_cookie) and not allow_insecure_http_auth:
        raise ValueError(
            "Refusing to send bearer tokens or session cookies over plaintext http:// "
            "(pass --allow-insecure-http-auth only for localhost port-forward or tests)"
        )

    def req(path: str, **kwargs: Any) -> tuple[int, dict[str, str], bytes]:
        return _http_request(
            f"{base_url}{path}",
            timeout=timeout,
            ssl_context=ssl_context,
            **kwargs,
        )

    # 1. Fail-closed unauthenticated WebAPI check
    try:
        status, _, _ = req("/WebAPI/source/sources", headers={"Accept": "application/json"})
        results.append(CheckResult(
            "webapi_unauth_fail_closed",
            status == 401,
            f"GET /WebAPI/source/sources -> HTTP {status} (expected 401)",
        ))
    except _PROBE_ERRORS as exc:
        results.append(CheckResult("webapi_unauth_fail_closed", False, f"request error: {_error_detail(exc)}"))

    # 2. ATLAS 3 shell + CSP + config-local.json
    try:
        status, hdrs, body = req("/atlas/", headers={"Accept": "text/html"})
        csp = hdrs.get("content-security-policy", "")
        has_ro_csp = "content-security-policy-report-only" in hdrs
        ok = status == 200 and "default-src 'self'" in csp and not has_ro_csp and b"<html" in body.lower()
        results.append(CheckResult(
            "atlas_shell_and_csp",
            ok,
            f"GET /atlas/ -> HTTP {status}, csp={'present' if csp else 'missing'}, report_only={has_ro_csp}",
        ))
    except _PROBE_ERRORS as exc:
        results.append(CheckResult("atlas_shell_and_csp", False, f"request error: {_error_detail(exc)}"))

    try:
        status, _, body = req("/atlas/config-local.json", headers={"Accept": "application/json"})
        raw_cfg = json.loads(body.decode("utf-8")) if status == 200 else {}
        cfg = raw_cfg if isinstance(raw_cfg, dict) else {}
        ok = (
            status == 200
            and cfg.get("userAuthenticationEnabled") is True
            and cfg.get("enableSkipLogin") is False
        )
        results.append(CheckResult(
            "atlas_config_fail_closed",
            ok,
            f"GET /atlas/config-local.json -> HTTP {status}, auth={cfg.get('userAuthenticationEnabled')}, skipLogin={cfg.get('enableSkipLogin')}",
        ))
    except _PROBE_ERRORS as exc:
        results.append(CheckResult("atlas_config_fail_closed", False, f"error: {_error_detail(exc)}"))

    # 3. Fail-closed unauthenticated Ares ForwardAuth checks
    try:
        status, hdrs, _ = req(
            "/ares/",
            headers={"Accept": "text/html", "Sec-Fetch-Mode": "navigate"},
        )
        loc = hdrs.get("location", "")
        ok = _is_valid_login_redirect(
            status,
            loc,
            expected_scheme=expected_scheme,
            expected_netloc=expected_netloc,
            expected_next_path="/ares/",
        )
        results.append(CheckResult(
            "ares_unauth_browser_redirect",
            ok,
            f"GET /ares/ (HTML) -> HTTP {status}, Location={_safe_location(loc)}",
        ))
    except _PROBE_ERRORS as exc:
        results.append(CheckResult("ares_unauth_browser_redirect", False, f"request error: {_error_detail(exc)}"))

    try:
        status, _, _ = req("/ares/", headers={"Accept": "application/json"})
        results.append(CheckResult(
            "ares_unauth_api_401",
            status == 401,
            f"GET /ares/ (JSON) -> HTTP {status} (expected 401)",
        ))
    except _PROBE_ERRORS as exc:
        results.append(CheckResult("ares_unauth_api_401", False, f"request error: {_error_detail(exc)}"))

    # 4. Optional Shiny ForwardAuth checks
    if check_shiny:
        try:
            status, hdrs, _ = req(
                normalized_shiny_path,
                headers={"Accept": "text/html", "Sec-Fetch-Mode": "navigate"},
            )
            loc = hdrs.get("location", "")
            ok = _is_valid_login_redirect(
                status,
                loc,
                expected_scheme=expected_scheme,
                expected_netloc=expected_netloc,
                expected_next_path=normalized_shiny_path,
            )
            results.append(CheckResult(
                "shiny_unauth_browser_redirect",
                ok,
                f"GET {normalized_shiny_path} (HTML) -> HTTP {status}, Location={_safe_location(loc)}",
            ))
        except _PROBE_ERRORS as exc:
            results.append(CheckResult("shiny_unauth_browser_redirect", False, f"request error: {_error_detail(exc)}"))

        try:
            status, _, _ = req(normalized_shiny_path, headers={"Accept": "application/json"})
            results.append(CheckResult(
                "shiny_unauth_api_401",
                status == 401,
                f"GET {normalized_shiny_path} (JSON) -> HTTP {status} (expected 401)",
            ))
        except _PROBE_ERRORS as exc:
            results.append(CheckResult("shiny_unauth_api_401", False, f"request error: {_error_detail(exc)}"))

    # 5. Authenticated WebAPI chain
    if not webapi_token:
        if require_auth:
            results.append(CheckResult(
                "webapi_auth_credentials",
                False,
                "Missing WEBAPI_BEARER_TOKEN/--token-file with --require-auth",
            ))
        else:
            results.append(CheckResult(
                "webapi_auth_checks",
                True,
                "Skipped (no WEBAPI_BEARER_TOKEN/--token-file supplied; pass --require-auth to enforce)",
                skipped=True,
            ))
    else:
        auth_headers = {
            "Authorization": f"Bearer {webapi_token}",
            "Accept": "application/json",
        }
        try:
            status, _, body = req("/WebAPI/user/me", headers=auth_headers)
            data = json.loads(body.decode("utf-8")) if status == 200 else {}
            login = _extract_webapi_login(data)
            ok = status == 200 and bool(login)
            results.append(CheckResult(
                "webapi_auth_user_me",
                ok,
                f"GET /WebAPI/user/me -> HTTP {status}, login_present={bool(login)}",
            ))
        except _PROBE_ERRORS as exc:
            results.append(CheckResult("webapi_auth_user_me", False, f"error: {_error_detail(exc)}"))

        try:
            status, _, body = req("/WebAPI/source/sources", headers=auth_headers)
            sources = json.loads(body.decode("utf-8")) if status == 200 else []
            keys = [s.get("sourceKey") for s in sources if isinstance(s, dict)] if isinstance(sources, list) else []
            ok = status == 200 and source_key in keys
            results.append(CheckResult(
                "webapi_auth_source_registered",
                ok,
                f"GET /WebAPI/source/sources -> HTTP {status}, source_keys={keys}",
            ))
        except _PROBE_ERRORS as exc:
            results.append(CheckResult("webapi_auth_source_registered", False, f"error: {_error_detail(exc)}"))

        try:
            payload = json.dumps({"QUERY": probe_query}).encode("utf-8")
            status, _, body = req(
                f"/WebAPI/vocabulary/{source_key}/search",
                method="POST",
                headers={**auth_headers, "Content-Type": "application/json"},
                body=payload,
            )
            hits = json.loads(body.decode("utf-8")) if status == 200 else []
            valid_hits = (
                isinstance(hits, list)
                and len(hits) >= 1
                and isinstance(hits[0], dict)
                and ("CONCEPT_ID" in hits[0] or "conceptId" in hits[0])
            )
            results.append(CheckResult(
                "webapi_auth_vocab_search",
                status == 200 and valid_hits,
                f"POST /WebAPI/vocabulary/{source_key}/search ({probe_query!r}) -> HTTP {status}, hits={len(hits) if isinstance(hits, list) else 'invalid'}",
            ))
        except _PROBE_ERRORS as exc:
            results.append(CheckResult("webapi_auth_vocab_search", False, f"error: {_error_detail(exc)}"))

    # 6. Authenticated Ares & DQD checks
    if not ares_cookie:
        if require_auth or require_dqd or check_ares_cohorts:
            flag = ("--require-dqd" if require_dqd else
                    "--check-ares-cohorts" if check_ares_cohorts else "--require-auth")
            results.append(CheckResult(
                "ares_auth_credentials",
                False,
                f"Missing ARES_SESSION_COOKIE/--ares-cookie-file with {flag}",
            ))
        else:
            results.append(CheckResult(
                "ares_auth_checks",
                True,
                "Skipped (no ARES_SESSION_COOKIE/--ares-cookie-file supplied; pass --require-auth to enforce)",
                skipped=True,
            ))
    else:
        cookie_hdr = ares_cookie if "=" in ares_cookie else f"__Host-omop_ares_session={ares_cookie}"
        try:
            status, hdrs, body = req(
                "/ares/",
                headers={"Cookie": cookie_hdr, "Accept": "text/html"},
            )
            ok = (
                status == 200
                and hdrs.get("x-content-type-options", "").lower() == "nosniff"
                and b"<html" in body.lower()
            )
            results.append(CheckResult(
                "ares_auth_spa_shell",
                ok,
                f"GET /ares/ (auth) -> HTTP {status}, nosniff={hdrs.get('x-content-type-options')}",
            ))
        except _PROBE_ERRORS as exc:
            results.append(CheckResult("ares_auth_spa_shell", False, f"error: {_error_detail(exc)}"))

        index_doc: Any = None
        try:
            status, _, body = req(
                "/ares/data/index.json",
                headers={"Cookie": cookie_hdr, "Accept": "application/json"},
            )
            index_doc = json.loads(body.decode("utf-8")) if status == 200 else {}
            sources = index_doc.get("sources") if isinstance(index_doc, dict) else None
            ok = status == 200 and isinstance(sources, list) and len(sources) >= 1
            results.append(CheckResult(
                "ares_auth_index_json",
                ok,
                f"GET /ares/data/index.json -> HTTP {status}, sources={len(sources) if isinstance(sources, list) else 0}",
            ))
        except _PROBE_ERRORS as exc:
            results.append(CheckResult("ares_auth_index_json", False, f"error: {_error_detail(exc)}"))

        def ares_file(key: str, release: dict[str, Any], name: str) -> tuple[int, bytes]:
            status, _, body = req(
                f"/ares/data/{quote(key, safe='')}/{release['release_id']}/{name}",
                headers={"Cookie": cookie_hdr, "Accept": "application/json, text/csv"},
            )
            return status, body

        if check_shiny:
            try:
                status, hdrs, body = req(
                    normalized_shiny_path,
                    headers={"Cookie": cookie_hdr, "Accept": "text/html"},
                )
                shiny_marker = _is_shiny_html(body)
                ok = (
                    status == 200
                    and hdrs.get("x-content-type-options", "").lower() == "nosniff"
                    and shiny_marker
                )
                results.append(CheckResult(
                    "shiny_auth_html",
                    ok,
                    f"GET {normalized_shiny_path} (auth) -> HTTP {status}, nosniff={hdrs.get('x-content-type-options')}, shiny_assets={shiny_marker}",
                ))
            except _PROBE_ERRORS as exc:
                results.append(CheckResult("shiny_auth_html", False, f"error: {_error_detail(exc)}"))

        if require_dqd:
            try:
                key, release = _latest_ares_release(index_doc, ares_source_key, source_key)
                status, body = ares_file(key, release, "dq-result.json")
                ok, detail = False, "not available"
                if status == 200:
                    ok, detail = _dqd_outcome(json.loads(body.decode("utf-8")))
                results.append(CheckResult(
                    "ares_auth_dqd_result",
                    ok,
                    f"{key}/{release['release_id']}/dq-result.json -> HTTP {status}, {detail}",
                ))
            except _CheckFailed as exc:
                results.append(CheckResult("ares_auth_dqd_result", False, str(exc)))
            except _PROBE_ERRORS as exc:
                results.append(CheckResult("ares_auth_dqd_result", False, f"error: {_error_detail(exc)}"))

        if check_ares_cohorts:
            try:
                key, release = _latest_ares_release(index_doc, ares_source_key, source_key)
                ok, skipped, detail = _cohort_outcome(lambda name: ares_file(key, release, name), release)
                results.append(CheckResult(
                    "ares_auth_cohort_reports", ok, f"{key}/{release['release_id']}: {detail}", skipped=skipped,
                ))
            except _CheckFailed as exc:
                results.append(CheckResult("ares_auth_cohort_reports", False, str(exc)))

    return results


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Live end-to-end verification harness for SciGet Cloud OMOP VRE.")
    p.add_argument("--base-url", required=True, help="OMOP origin URL (e.g. https://omop.example.org)")
    p.add_argument("--source-key", default="OMOP_CDM_V55", help="Expected WebAPI source_key")
    p.add_argument(
        "--ares-source-key",
        default="",
        help="Optional Ares cdm_source_key override when it differs from --source-key",
    )
    p.add_argument("--probe-query", default="hemorrhage", help="Vocabulary search term expected to match >=1 concept")
    p.add_argument("--token-env", default="WEBAPI_BEARER_TOKEN", help="Env var holding WebAPI Bearer JWT")
    p.add_argument("--token-file", default=None, help="File holding WebAPI Bearer JWT")
    p.add_argument("--ares-cookie-env", default="ARES_SESSION_COOKIE", help="Env var holding Ares session cookie")
    p.add_argument("--ares-cookie-file", default=None, help="File holding Ares session cookie")
    p.add_argument("--check-shiny", action="store_true", help="Also verify Shiny ForwardAuth fail-closed and authenticated HTML behavior")
    p.add_argument(
        "--shiny-path",
        default="/shiny/",
        help="Root-relative Shiny path to verify when --check-shiny is set (default: /shiny/; e.g. /ares/shiny/)",
    )
    p.add_argument("--require-auth", action="store_true", help="Fail if WebAPI token or Ares cookie is missing")
    p.add_argument("--require-dqd", action="store_true", help="Require a complete latest-release dq-result.json without execution errors (requires Ares cookie)")
    p.add_argument("--check-ares-cohorts", action="store_true", help="Also verify the latest Ares release's cohort reports (requires Ares cookie)")
    p.add_argument("--allow-insecure-http-auth", action="store_true", help="Allow sending credentials over plaintext http:// (localhost port-forward / tests only)")
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--insecure-skip-verify", action="store_true")
    p.add_argument("--json", dest="as_json", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    base_url = validate_origin(args.base_url)
    webapi_token = load_secret(args.token_env, args.token_file)
    ares_cookie = load_secret(args.ares_cookie_env, args.ares_cookie_file)
    ssl_ctx = ssl._create_unverified_context() if args.insecure_skip_verify else None

    results = run_checks(
        base_url,
        source_key=args.source_key.strip(),
        ares_source_key=args.ares_source_key.strip(),
        probe_query=args.probe_query.strip(),
        webapi_token=webapi_token,
        ares_cookie=ares_cookie,
        check_shiny=args.check_shiny,
        shiny_path=args.shiny_path,
        require_auth=args.require_auth,
        require_dqd=args.require_dqd,
        check_ares_cohorts=args.check_ares_cohorts,
        allow_insecure_http_auth=args.allow_insecure_http_auth,
        timeout=args.timeout,
        ssl_context=ssl_ctx,
    )
    all_ok = all(r.passed for r in results)
    report = {
        "base_url": base_url,
        "passed": all_ok,
        "checks": [asdict(r) for r in results],
    }
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        for r in results:
            tag = "SKIP" if r.skipped else ("PASS" if r.passed else "FAIL")
            print(f"[{tag}] {r.name}: {r.detail}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except _InvalidCredential as exc:
        raise SystemExit(f"error: {exc}") from None
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: {_error_detail(exc)}") from None
