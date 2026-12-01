#!/usr/bin/env python3
"""Verify charts/webknossos/values.yaml pairs WEBKNOSSOS with its upstream FossilDB tag.

Upstream WEBKNOSSOS pins its compatible scalableminds/fossildb tag in
tools/hosting/docker-compose.yml at each release tag. Checking this in CI
ensures WEBKNOSSOS bumps update images.fossildb in the same PR whenever
upstream changes the pairing.
"""

from __future__ import annotations

import argparse
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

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


def parse_pinned_image(image_ref: object, expected_repo: str) -> tuple[str, str]:
    """Return (tag, digest) for a digest-pinned image reference."""
    if not isinstance(image_ref, str):
        raise ValueError(f"Expected string image reference for {expected_repo}, got {type(image_ref).__name__}")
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


def load_chart_tags(values_path: Path) -> tuple[str, str]:
    """Extract (webknossos_tag, fossildb_tag) from charts/webknossos/values.yaml."""
    data = yaml.safe_load(values_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("images"), dict):
        raise ValueError(f"{values_path} is missing an 'images' mapping")
    images = data["images"]
    wk_tag, _ = parse_pinned_image(images.get("webknossos"), "scalableminds/webknossos")
    if not WK_RELEASE_TAG_RE.fullmatch(wk_tag):
        raise ValueError(
            f"images.webknossos tag {wk_tag!r} does not match expected CalVer release format YY.MM.PATCH"
        )
    fossil_tag, _ = parse_pinned_image(images.get("fossildb"), "scalableminds/fossildb")
    return wk_tag, fossil_tag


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
        raise ValueError("Could not find a scalableminds/fossildb image in upstream docker-compose.yml")
    if len(unique_tags) > 1:
        raise ValueError(
            f"Found multiple conflicting scalableminds/fossildb tags in upstream docker-compose.yml: {unique_tags}"
        )
    return unique_tags[0]


def fetch_upstream_compose(wk_tag: str, timeout: int = 20, retries: int = 3) -> str:
    """Fetch tools/hosting/docker-compose.yml for the given WEBKNOSSOS release tag."""
    url = UPSTREAM_COMPOSE_URL_TEMPLATE.format(tag=wk_tag)
    req = urllib.request.Request(url, headers={"User-Agent": "sciget-cloud-ci/1.0"})
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8")
        except (urllib.error.URLError, TimeoutError) as exc:
            last_err = exc
            if isinstance(exc, urllib.error.HTTPError) and 400 <= exc.code < 500:
                raise RuntimeError(f"Failed to fetch {url}: HTTP {exc.code}") from exc
            if attempt < retries:
                time.sleep(attempt)
    raise RuntimeError(f"Failed to fetch {url} after {retries} attempts: {last_err}") from last_err


def verify_pairing(values_path: Path, compose_text: str | None = None) -> tuple[str, str, str]:
    """Verify chart WEBKNOSSOS and FossilDB tags match upstream pairing."""
    wk_tag, chart_fossil_tag = load_chart_tags(values_path)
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
    return wk_tag, chart_fossil_tag, upstream_fossil_tag


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify WEBKNOSSOS and FossilDB tag pairing in charts/webknossos/values.yaml."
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
        help="Optional local upstream docker-compose.yml fixture (skips network fetch)",
    )
    args = parser.parse_args(argv)

    compose_text = (
        args.compose_file.read_text(encoding="utf-8") if args.compose_file is not None else None
    )
    try:
        wk_tag, chart_fossil, upstream_fossil = verify_pairing(args.values, compose_text)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: WEBKNOSSOS {wk_tag} is paired with scalableminds/fossildb:{chart_fossil} "
        f"(matches upstream {upstream_fossil})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
