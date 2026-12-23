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
     - Optional (--require-dqd) most recent indexed release dq-result.json for the
       requested source -> HTTP 200 valid JSON with >=1 CheckResults and zero
       isError/invalid checks

Never logs credentials, cookies, or bearer tokens, rejects URLs with embedded
credentials, and refuses to transmit credentials over plaintext http:// unless
--allow-insecure-http-auth is explicitly passed (for localhost tests/port-forward).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import ssl
import sys
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str
    skipped: bool = False


_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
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
        raise ValueError(f"Invalid --base-url {raw_url!r}: expected http(s)://host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("--base-url must not embed credentials")
    if parsed.path not in ("", "/"):
        raise ValueError(f"--base-url must be an origin without path (got {raw_url!r})")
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


def _safe_path_segment(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, int):
        text = str(value)
    elif isinstance(value, str):
        text = value.strip()
    else:
        return ""
    if not text or text in (".", "..") or not _SAFE_SEGMENT_RE.fullmatch(text):
        return ""
    return text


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


def load_secret(env_name: str | None, file_path: str | None) -> str:
    if file_path:
        return Path(file_path).read_text(encoding="utf-8").strip()
    if env_name:
        return os.environ.get(env_name, "").strip()
    return ""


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
    except (URLError, OSError) as exc:
        results.append(CheckResult("webapi_unauth_fail_closed", False, f"request error: {exc}"))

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
    except (URLError, OSError) as exc:
        results.append(CheckResult("atlas_shell_and_csp", False, f"request error: {exc}"))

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
    except (URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        results.append(CheckResult("atlas_config_fail_closed", False, f"error: {exc}"))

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
            f"GET /ares/ (HTML) -> HTTP {status}, Location={loc!r}",
        ))
    except (URLError, OSError) as exc:
        results.append(CheckResult("ares_unauth_browser_redirect", False, f"request error: {exc}"))

    try:
        status, _, _ = req("/ares/", headers={"Accept": "application/json"})
        results.append(CheckResult(
            "ares_unauth_api_401",
            status == 401,
            f"GET /ares/ (JSON) -> HTTP {status} (expected 401)",
        ))
    except (URLError, OSError) as exc:
        results.append(CheckResult("ares_unauth_api_401", False, f"request error: {exc}"))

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
                f"GET {normalized_shiny_path} (HTML) -> HTTP {status}, Location={loc!r}",
            ))
        except (URLError, OSError) as exc:
            results.append(CheckResult("shiny_unauth_browser_redirect", False, f"request error: {exc}"))

        try:
            status, _, _ = req(normalized_shiny_path, headers={"Accept": "application/json"})
            results.append(CheckResult(
                "shiny_unauth_api_401",
                status == 401,
                f"GET {normalized_shiny_path} (JSON) -> HTTP {status} (expected 401)",
            ))
        except (URLError, OSError) as exc:
            results.append(CheckResult("shiny_unauth_api_401", False, f"request error: {exc}"))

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
        except (URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            results.append(CheckResult("webapi_auth_user_me", False, f"error: {exc}"))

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
        except (URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            results.append(CheckResult("webapi_auth_source_registered", False, f"error: {exc}"))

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
        except (URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            results.append(CheckResult("webapi_auth_vocab_search", False, f"error: {exc}"))

    # 6. Authenticated Ares & DQD checks
    if not ares_cookie:
        if require_auth or require_dqd:
            flag = "--require-dqd" if require_dqd else "--require-auth"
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
        except (URLError, OSError) as exc:
            results.append(CheckResult("ares_auth_spa_shell", False, f"error: {exc}"))

        index_doc: dict[str, Any] = {}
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
        except (URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            results.append(CheckResult("ares_auth_index_json", False, f"error: {exc}"))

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
            except (URLError, OSError) as exc:
                results.append(CheckResult("shiny_auth_html", False, f"error: {exc}"))

        if require_dqd:
            try:
                raw_sources = index_doc.get("sources") if isinstance(index_doc, dict) else None
                sources = [s for s in raw_sources if isinstance(s, dict)] if isinstance(raw_sources, list) else []
                dq_checked = False
                dq_ok = False
                dq_detail = "no sources found in index.json"
                exact_keys, truncated_keys = _source_key_candidate_tiers(source_key, ares_source_key)
                available_keys: list[str] = []
                exact_match: dict[str, Any] | None = None
                truncated_match: dict[str, Any] | None = None
                for src in sources:
                    src_key = src.get("cdm_source_key")
                    if src_key is None:
                        src_key = src.get("cdmSourceKey")
                    src_key_str = src_key.strip() if isinstance(src_key, str) else (str(src_key) if isinstance(src_key, int) and not isinstance(src_key, bool) else "")
                    if src_key_str:
                        available_keys.append(src_key_str)
                    if exact_match is None and src_key_str in exact_keys:
                        exact_match = src
                    elif truncated_match is None and src_key_str in truncated_keys:
                        truncated_match = src
                selected_source = exact_match if exact_match is not None else truncated_match

                if sources and selected_source is None:
                    want = ares_source_key.strip() or source_key.strip()
                    dq_detail = f"source {want!r} not found in index.json (available={available_keys})"
                elif selected_source is not None:
                    raw_cdm_key = selected_source.get("cdm_source_key")
                    if raw_cdm_key is None:
                        raw_cdm_key = selected_source.get("cdmSourceKey")
                    raw_releases = selected_source.get("releases")
                    releases = [r for r in raw_releases if isinstance(r, dict)] if isinstance(raw_releases, list) else []
                    if not releases:
                        dq_detail = f"no releases found in index.json for source {raw_cdm_key!r}"
                    else:
                        raw_rel_id = releases[0].get("release_id")
                        if raw_rel_id is None:
                            raw_rel_id = releases[0].get("releaseId")
                        cdm_key = _safe_path_segment(raw_cdm_key)
                        rel_id = _safe_path_segment(raw_rel_id)
                        if not cdm_key or not rel_id:
                            dq_detail = "unsafe or missing cdm_source_key/release_id in index.json"
                        else:
                            dq_checked = True
                            status, _, body = req(
                                f"/ares/data/{cdm_key}/{rel_id}/dq-result.json",
                                headers={"Cookie": cookie_hdr, "Accept": "application/json"},
                            )
                            dq_doc = json.loads(body.decode("utf-8")) if status == 200 else {}
                            checks = dq_doc.get("CheckResults") if isinstance(dq_doc, dict) else None
                            is_errors = _count_dqd_errors(checks) if isinstance(checks, list) else 0
                            dq_ok = (
                                status == 200
                                and isinstance(checks, list)
                                and len(checks) >= 1
                                and is_errors == 0
                            )
                            dq_detail = (
                                f"GET /ares/data/{cdm_key}/{rel_id}/dq-result.json -> HTTP {status}, "
                                f"checks={len(checks) if isinstance(checks, list) else 0}, is_errors={is_errors}"
                            )
                results.append(CheckResult("ares_auth_dqd_result", dq_checked and dq_ok, dq_detail))
            except (URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                results.append(CheckResult("ares_auth_dqd_result", False, f"error: {exc}"))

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
    p.add_argument("--require-dqd", action="store_true", help="Require latest Ares release dq-result.json with CheckResults (requires Ares cookie)")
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
    raise SystemExit(main())
