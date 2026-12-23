#!/usr/bin/env python3
"""Read-only acceptance checks for a Data2Evidence training portal.

Run after publishing the portal. The checks cover:

  1. TLS: the certificate chains to a trusted CA, matches the hostname and is
     not about to expire. Nothing else runs if this fails.
  2. Entry point: the portal page loads and its OIDC issuer is this host.
  3. Anonymous access: protected APIs return 401 with no token and refuse an
     invalid token.
  4. SciGet gateway (skipped with --external): administration, sign-up and
     password login are blocked, and sign-in is handed to JupyterHub.
  5. Researcher access, with D2E_BEARER_TOKEN or --token-file: the profile
     loads, at least one dataset is visible, and its data quality and
     characterization tabs answer without an error. With
     --characterization-dataset, real Achilles results are also queried.

It does not run a source import, transform, quality check, cohort build or
analysis. Complete those with a trainee identity and reconcile the counts.
Tokens are never printed and are not sent over plaintext HTTP.
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import time
import uuid
from typing import Callable
from urllib.parse import parse_qs, urlsplit

from verify_vre_e2e import CheckResult, _http_request, load_secret, validate_origin

PROFILE = "/d2e/usermgmt/api/me"
DATASETS = "/d2e/system-portal/dataset/list?role=researcher"
PROTECTED = (PROFILE, DATASETS)
RUNS = "/d2e/jobplugins/dqd/{}/flow-run/latest?datasetId={}"
CHARACTERIZATION = ("/d2e/analytics-svc/api/services/data-characterization/synthetic__srcdb/d2e_training/"
                    "d2e_results/dashboard?datasetId={}&useSourceConnection=true")
NO_DATASET = "00000000-0000-0000-0000-000000000000"
PRIVATE = ("/trex/admin/federation/providers", "/trex/auth/v1/signup", "/gateway/api/db/database-creds/")
LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def certificate_days_left(host: str, port: int, context: ssl.SSLContext, timeout: float) -> int:
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as conn:
            expires = ssl.cert_time_to_seconds(conn.getpeercert()["notAfter"])
    return int((expires - time.time()) // 86400)


def run_checks(
    base_url: str,
    *,
    token: str = "",
    external: bool = False,
    require_auth: bool = False,
    require_runs: bool = False,
    characterization_dataset: str = "",
    min_cert_days: int = 14,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> list[CheckResult]:
    base = validate_origin(base_url)
    origin = urlsplit(base)
    secure = origin.scheme == "https"
    if not secure and origin.hostname not in LOOPBACK:
        raise ValueError("--base-url must use https:// (http:// is only accepted on loopback)")
    if not secure and token:
        raise ValueError("Refusing to send a token over plaintext http://")
    if token and (not token.isascii() or not token.isprintable() or " " in token):
        raise ValueError("Invalid researcher token format")
    context = ssl_context or ssl.create_default_context()
    results: list[CheckResult] = []

    def check(name: str, probe: Callable[[], tuple[bool | None, str]]) -> bool:
        try:
            passed, detail = probe()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            passed, detail = False, f"{type(exc).__name__}: {exc}"
        results.append(CheckResult(name, passed is True, detail, skipped=passed is None))
        return passed is True

    def request(path: str, method: str = "GET", bearer: str = "", accept: str = "application/json"):
        headers = {"Accept": accept}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        return _http_request(base + path, method=method, headers=headers, timeout=timeout,
                             body=b"" if method == "POST" else None,
                             ssl_context=context if secure else None)

    def tls() -> tuple[bool, str]:
        days = certificate_days_left(origin.hostname, origin.port or 443, context, timeout)
        return days >= min_cert_days, f"trusted for {origin.hostname}, {days} days left"

    if not secure:
        results.append(CheckResult("tls_trusted", False, "not checked over loopback http://", skipped=True))
    elif not check("tls_trusted", tls):
        return results

    def portal() -> tuple[bool, str]:
        status, headers, _ = request("/d2e/portal/", accept="text/html")
        kind = headers.get("content-type", "")
        return status == 200 and kind.startswith("text/html"), f"HTTP {status} {kind}"

    def issuer() -> tuple[bool, str]:
        status, _, body = request("/trex/oidc/.well-known/openid-configuration")
        if status != 200:
            return False, f"HTTP {status}"
        value = urlsplit(json.loads(body)["issuer"])
        return (value.scheme, value.netloc) == (origin.scheme, origin.netloc), f"issuer {value.geturl()}"

    check("portal_page", portal)
    check("oidc_issuer", issuer)

    def refused(path: str, allowed: tuple[int, ...], method: str = "GET", bearer: str = ""):
        def probe() -> tuple[bool, str]:
            status = request(path, method=method, bearer=bearer)[0]
            return status in allowed, f"{method} {urlsplit(path).path} returned HTTP {status}"
        return probe

    for path in PROTECTED:
        label = urlsplit(path).path.rsplit("/", 1)[-1]
        check(f"anonymous_{label}", refused(path, (401, 403) if external else (401,)))
        check(f"invalid_token_{label}", refused(path, (401, 403), bearer="invalid"))

    for kind in ("data-quality", "data-characterization"):
        check(f"anonymous_{kind}", refused(RUNS.format(kind, NO_DATASET), (401, 403) if external else (401,)))

    if external:
        results.append(CheckResult("gateway", False, "SciGet gateway checks do not apply to --external", skipped=True))
    else:
        for path in PRIVATE:
            check(f"blocked {path}", refused(path, (403,)))
        check("password_login_blocked",
              refused("/trex/auth/v1/token?grant_type=password", (403,), method="POST"))

        def hub_sign_in() -> tuple[bool, str]:
            status, headers, _ = request("/d2e-login/?state=probe&sig=probe", accept="text/html")
            target = urlsplit(headers.get("location", ""))
            provider = parse_qs(target.query).get("provider")
            ok = status == 302 and target.path == "/trex/auth/v1/authorize" and provider == ["jupyterhub"]
            return ok, f"HTTP {status}, provider {provider}"

        check("jupyterhub_sign_in", hub_sign_in)

    if not token:
        must_authenticate = require_auth or require_runs or bool(characterization_dataset)
        results.append(CheckResult("researcher_access", False, "no token supplied", skipped=not must_authenticate))
        return results

    def profile() -> tuple[bool, str]:
        status = request(PROFILE, bearer=token)[0]
        return status == 200, f"HTTP {status}"

    visible: list[str] = []

    def datasets() -> tuple[bool, str]:
        status, _, body = request(DATASETS, bearer=token)
        if status != 200:
            return False, f"HTTP {status}"
        rows = json.loads(body)
        if not isinstance(rows, list):
            return False, "expected a JSON list"
        visible.extend(str(row["id"]) for row in rows)
        return bool(rows), f"{len(rows)} datasets visible"

    def results_tab(kind: str, dataset: str) -> None:
        def probe() -> tuple[bool | None, str]:
            status, _, body = request(RUNS.format(kind, dataset), bearer=token)
            # The portal shows an empty answer as "No job found" and any error
            # status, including upstream's 404, as a failure.
            if status == 204 or (status == 200 and not body):
                return (False if require_runs else None), "no run exists"
            if status != 200:
                return False, f"HTTP {status}"
            state = json.loads(body)["state"]["type"]
            return state == "COMPLETED", f"latest run {state}"

        check(f"{kind} {dataset}", probe)

    def characterization() -> tuple[bool, str]:
        status, _, body = request(CHARACTERIZATION.format(uuid.UUID(characterization_dataset)), bearer=token)
        if status != 200:
            return False, f"HTTP {status}"
        summary = {row["ATTRIBUTENAME"]: row["ATTRIBUTEVALUE"] for row in json.loads(body)["summary"]}
        people = summary.get("Number of persons")
        return bool(people) and float(people) > 0, f"Number of persons: {people}"

    check("researcher_profile", profile)
    check("researcher_datasets", datasets)
    for dataset in visible:
        for kind in ("data-quality", "data-characterization"):
            results_tab(kind, dataset)
    if characterization_dataset:
        check("characterization_data", characterization)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", required=True, help="Portal origin, e.g. https://d2e.example.org")
    parser.add_argument("--external", action="store_true", help="Portal is not deployed by charts/data2evidence")
    parser.add_argument("--token-file", help="File holding a researcher access token")
    parser.add_argument("--require-auth", action="store_true", help="Fail when no token is supplied")
    parser.add_argument("--require-runs", action="store_true",
                        help="Require a completed quality and characterization run for each visible dataset")
    parser.add_argument("--characterization-dataset", default="",
                        help="Dataset UUID whose published Achilles results must return a person count")
    parser.add_argument("--ca-file", help="CA bundle, only if every training client already trusts it")
    parser.add_argument("--min-cert-days", type=int, default=14)
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args(argv)
    try:
        results = run_checks(
            args.base_url,
            token=load_secret("D2E_BEARER_TOKEN", args.token_file),
            external=args.external,
            require_auth=args.require_auth,
            require_runs=args.require_runs,
            characterization_dataset=args.characterization_dataset,
            min_cert_days=args.min_cert_days,
            timeout=args.timeout,
            ssl_context=ssl.create_default_context(cafile=args.ca_file),
        )
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    for result in results:
        state = "SKIP" if result.skipped else "PASS" if result.passed else "FAIL"
        print(f"[{state}] {result.name}: {result.detail}")
    print("Not covered: source import, transform, quality check, cohort build and analysis.")
    return 0 if all(r.passed or r.skipped for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
