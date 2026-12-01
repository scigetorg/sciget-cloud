#!/usr/bin/env python3
"""Verify charts/webknossos/values.yaml pairs WEBKNOSSOS with its upstream FossilDB image.

Upstream WEBKNOSSOS pins its compatible scalableminds/fossildb tag in
tools/hosting/docker-compose.yml at each release tag. Checking both the tag
pairing and the Docker Hub manifest digests in CI ensures:
1. WEBKNOSSOS bumps update images.fossildb in the same PR whenever upstream
   changes the pairing.
2. Neither images.webknossos nor images.fossildb has a stale/mismatched
   @sha256 digest (since Kubernetes pulls by digest when both tag and digest
   are present).
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

import yaml

IMAGE_REF_RE = re.compile(
    r"^(?P<repo>[a-z0-9./_-]+):(?P<tag>[A-Za-z0-9._-]+)@(?P<digest>sha256:[a-f0-9]{64})$"
)
UPSTREAM_FOSSILDB_RE = re.compile(
    r"^scalableminds/fossildb:(?P<tag>[A-Za-z0-9._-]+)(?:@sha256:[a-f0-9]{64})?$"
)
WK_RELEASE_TAG_RE = re.compile(r"^\d{2}\.\d{2}\.(?:0|[1-9]\d*)$")
UPSTREAM_COMPOSE_URL_TEMPLATE = (
    "https://raw.githubusercontent.com/scalableminds/webknossos/"
    "{tag}/tools/hosting/docker-compose.yml"
)
DOCKER_TOKEN_URL_TEMPLATE = (
    "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
)
DOCKER_MANIFEST_URL_TEMPLATE = "https://registry-1.docker.io/v2/{repo}/manifests/{tag}"
MANIFEST_ACCEPT_HEADER = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)


def parse_pinned_image(image_ref: object, expected_repo: str) -> tuple[str, str]:
    """Return (tag, digest) for a digest-pinned image reference."""
    if not isinstance(image_ref, str):
        raise ValueError(
            f"Expected string image reference for {expected_repo}, got {type(image_ref).__name__}"
        )
    match = IMAGE_REF_RE.fullmatch(image_ref.strip())
    if not match:
        raise ValueError(
            f"Image {image_ref!r} for {expected_repo} must be pinned as <repo>:<tag>@sha256:<64-hex>"
        )
    if match.group("repo") != expected_repo:
        raise ValueError(
            f"Expected repository {expected_repo!r}, found {match.group('repo')!r}"
        )
    return match.group("tag"), match.group("digest")


def load_chart_pins(values_path: Path) -> tuple[tuple[str, str], tuple[str, str]]:
    """Extract ((wk_tag, wk_digest), (fossil_tag, fossil_digest)) from values.yaml."""
    data = yaml.safe_load(values_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("images"), dict):
        raise ValueError(f"{values_path} is missing an 'images' mapping")
    images = data["images"]
    wk_tag, wk_digest = parse_pinned_image(
        images.get("webknossos"), "scalableminds/webknossos"
    )
    if not WK_RELEASE_TAG_RE.fullmatch(wk_tag):
        raise ValueError(
            f"images.webknossos tag {wk_tag!r} does not match expected CalVer release format YY.MM.PATCH"
        )
    fossil_tag, fossil_digest = parse_pinned_image(
        images.get("fossildb"), "scalableminds/fossildb"
    )
    return (wk_tag, wk_digest), (fossil_tag, fossil_digest)


def extract_upstream_fossildb_tag(compose_text: str) -> str:
    """Parse upstream tools/hosting/docker-compose.yml and return the scalableminds/fossildb tag."""
    compose = yaml.safe_load(compose_text)
    if not isinstance(compose, dict) or not isinstance(compose.get("services"), dict):
        raise ValueError("Upstream docker-compose.yml is missing a 'services' mapping")

    found_tags: list[str] = []
    for svc in compose["services"].values():
        if not isinstance(svc, dict):
            continue
        image = svc.get("image")
        if not isinstance(image, str):
            continue
        match = UPSTREAM_FOSSILDB_RE.fullmatch(image.strip())
        if match:
            found_tags.append(match.group("tag"))

    unique_tags = sorted(set(found_tags))
    if not unique_tags:
        raise ValueError(
            "Could not find a scalableminds/fossildb image in upstream docker-compose.yml"
        )
    if len(unique_tags) > 1:
        raise ValueError(
            f"Found multiple conflicting scalableminds/fossildb tags in upstream docker-compose.yml: {unique_tags}"
        )
    return unique_tags[0]


def _urlopen_with_retries(
    req: urllib.request.Request, timeout: int = 20, retries: int = 3
) -> tuple[dict[str, str], bytes]:
    """Execute an HTTP request, retrying transient errors and HTTP 429/5xx."""
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return headers, resp.read()
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError) as exc:
            last_err = exc
            if isinstance(exc, urllib.error.HTTPError):
                if 400 <= exc.code < 500 and exc.code != 429:
                    raise RuntimeError(
                        f"Failed to fetch {req.full_url}: HTTP {exc.code}"
                    ) from exc
            if attempt < retries:
                time.sleep(attempt)
    raise RuntimeError(
        f"Failed to fetch {req.full_url} after {retries} attempts: {last_err}"
    ) from last_err


def fetch_upstream_compose(wk_tag: str, timeout: int = 20, retries: int = 3) -> str:
    """Fetch tools/hosting/docker-compose.yml for the given WEBKNOSSOS release tag."""
    url = UPSTREAM_COMPOSE_URL_TEMPLATE.format(tag=urllib.parse.quote(wk_tag, safe=""))
    req = urllib.request.Request(url, headers={"User-Agent": "sciget-cloud-ci/1.0"})
    _, body = _urlopen_with_retries(req, timeout=timeout, retries=retries)
    return body.decode("utf-8")


def fetch_dockerhub_digest(
    repo: str, tag: str, timeout: int = 20, retries: int = 3
) -> str:
    """Resolve the current manifest digest for a Docker Hub repo:tag via HEAD (exempt from pull rate limits)."""
    token_url = DOCKER_TOKEN_URL_TEMPLATE.format(
        repo=urllib.parse.quote(repo, safe="/")
    )
    token_req = urllib.request.Request(
        token_url, headers={"User-Agent": "sciget-cloud-ci/1.0"}
    )
    _, token_body = _urlopen_with_retries(token_req, timeout=timeout, retries=retries)
    token = json.loads(token_body.decode("utf-8")).get("token")
    if not isinstance(token, str) or not token:
        raise RuntimeError(f"Docker Hub token response for {repo} did not include a token")

    manifest_url = DOCKER_MANIFEST_URL_TEMPLATE.format(
        repo=urllib.parse.quote(repo, safe="/"),
        tag=urllib.parse.quote(tag, safe=""),
    )
    manifest_req = urllib.request.Request(
        manifest_url,
        method="HEAD",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": MANIFEST_ACCEPT_HEADER,
            "User-Agent": "sciget-cloud-ci/1.0",
        },
    )
    headers, _ = _urlopen_with_retries(manifest_req, timeout=timeout, retries=retries)
    digest = headers.get("docker-content-digest", "").strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise RuntimeError(
            f"Docker Hub HEAD for {repo}:{tag} returned invalid Docker-Content-Digest: {digest!r}"
        )
    return digest


def verify_pairing(
    values_path: Path,
    compose_text: str | None = None,
    digest_resolver: Callable[[str, str], str] | None = fetch_dockerhub_digest,
) -> tuple[str, str, str]:
    """Verify chart WEBKNOSSOS and FossilDB tags and digests match upstream pairing."""
    (wk_tag, wk_digest), (chart_fossil_tag, fossil_digest) = load_chart_pins(values_path)
    if compose_text is None:
        compose_text = fetch_upstream_compose(wk_tag)
    upstream_fossil_tag = extract_upstream_fossildb_tag(compose_text)
    if chart_fossil_tag != upstream_fossil_tag:
        raise ValueError(
            f"WEBKNOSSOS {wk_tag} expects scalableminds/fossildb:{upstream_fossil_tag} "
            f"(per upstream tools/hosting/docker-compose.yml), but {values_path} pins "
            f"scalableminds/fossildb:{chart_fossil_tag}. Update images.fossildb (with its "
            f"@sha256 digest) in the same PR."
        )

    if digest_resolver is not None:
        expected_wk_digest = digest_resolver("scalableminds/webknossos", wk_tag)
        if wk_digest != expected_wk_digest:
            raise ValueError(
                f"images.webknossos tag {wk_tag} resolves on Docker Hub to {expected_wk_digest}, "
                f"but {values_path} pins {wk_digest}. Update the @sha256 digest to match {wk_tag}."
            )
        expected_fossil_digest = digest_resolver(
            "scalableminds/fossildb", chart_fossil_tag
        )
        if fossil_digest != expected_fossil_digest:
            raise ValueError(
                f"images.fossildb tag {chart_fossil_tag} resolves on Docker Hub to "
                f"{expected_fossil_digest}, but {values_path} pins {fossil_digest}. "
                f"Update the @sha256 digest to match {chart_fossil_tag}."
            )

    return wk_tag, chart_fossil_tag, upstream_fossil_tag


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify WEBKNOSSOS and FossilDB tag and digest pairing in charts/webknossos/values.yaml."
    )
    parser.add_argument(
        "--values",
        type=Path,
        default=Path("charts/webknossos/values.yaml"),
        help="Path to charts/webknossos/values.yaml",
    )
    parser.add_argument(
        "--compose-file",
        type=Path,
        default=None,
        help="Optional local upstream docker-compose.yml fixture (skips GitHub fetch)",
    )
    parser.add_argument(
        "--skip-digest-check",
        action="store_true",
        help="Skip Docker Hub HEAD digest verification (for offline fixture checks)",
    )
    args = parser.parse_args(argv)

    compose_text = (
        args.compose_file.read_text(encoding="utf-8") if args.compose_file is not None else None
    )
    resolver = None if args.skip_digest_check else fetch_dockerhub_digest
    try:
        wk_tag, chart_fossil, upstream_fossil = verify_pairing(
            args.values, compose_text=compose_text, digest_resolver=resolver
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: WEBKNOSSOS {wk_tag} is paired with scalableminds/fossildb:{chart_fossil} "
        f"(matches upstream {upstream_fossil}"
        + ("" if args.skip_digest_check else " and Docker Hub manifest digests")
        + ")"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
