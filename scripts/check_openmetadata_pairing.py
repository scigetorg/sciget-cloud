#!/usr/bin/env python3
"""Verify charts/openmetadata/values.yaml pairs OpenMetadata with its upstream Elasticsearch image.

Upstream OpenMetadata pins its compatible docker.elastic.co/elasticsearch/elasticsearch
tag in docker/docker-compose-quickstart/docker-compose-postgres.yml at each
`<version>-release` tag. Checking both the tag pairing and registry manifest
digests in CI ensures:
1. OpenMetadata bumps update images.elasticsearch in the same PR whenever
   upstream changes the paired Elasticsearch tag.
2. Neither images.openmetadata nor images.elasticsearch has a stale/mismatched
   @sha256 digest.
"""

from __future__ import annotations

import argparse
import http.client
import json
from pathlib import Path
import re
import sys
import time
from typing import Callable
import urllib.error
import urllib.parse
import urllib.request

import yaml

IMAGE_REF_RE = re.compile(
    r"^(?:(?P<registry>[a-z0-9.-]+\.[a-z0-9.-]+)/)?(?P<repo>[a-z0-9./_-]+):(?P<tag>[A-Za-z0-9._-]+)@(?P<digest>sha256:[a-f0-9]{64})$"
)
UPSTREAM_ES_RE = re.compile(
    r"^docker\.elastic\.co/elasticsearch/elasticsearch:(?P<tag>[A-Za-z0-9._-]+)(?:@sha256:[a-f0-9]{64})?$"
)
OM_RELEASE_TAG_RE = re.compile(r"^\d+\.\d+\.\d+$")
UPSTREAM_COMPOSE_URL_TEMPLATE = (
    "https://raw.githubusercontent.com/open-metadata/OpenMetadata/"
    "{tag}-release/docker/docker-compose-quickstart/docker-compose-postgres.yml"
)
MANIFEST_ACCEPT_HEADER = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
WWW_AUTH_PARAM_RE = re.compile(r'(\w+)="([^"]*)"')


def parse_pinned_image(
    image_ref: object, expected_registry: str, expected_repo: str
) -> tuple[str, str]:
    """Return (tag, digest) for a digest-pinned image reference."""
    if not isinstance(image_ref, str):
        raise ValueError(
            f"Expected string image reference for {expected_registry}/{expected_repo}, "
            f"got {type(image_ref).__name__}"
        )
    match = IMAGE_REF_RE.fullmatch(image_ref.strip())
    if not match:
        raise ValueError(
            f"Image {image_ref!r} must be pinned as [<registry>/]<repo>:<tag>@sha256:<64-hex>"
        )
    registry = match.group("registry") or "registry-1.docker.io"
    if registry != expected_registry or match.group("repo") != expected_repo:
        raise ValueError(
            f"Expected {expected_registry}/{expected_repo}, found "
            f"{registry}/{match.group('repo')}"
        )
    return match.group("tag"), match.group("digest")


def load_chart_pins(values_path: Path) -> tuple[tuple[str, str], tuple[str, str]]:
    """Extract ((om_tag, om_digest), (es_tag, es_digest)) from values.yaml."""
    data = yaml.safe_load(values_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("images"), dict):
        raise ValueError(f"{values_path} is missing an 'images' mapping")
    images = data["images"]
    om_tag, om_digest = parse_pinned_image(
        images.get("openmetadata"), "registry-1.docker.io", "openmetadata/server"
    )
    if not OM_RELEASE_TAG_RE.fullmatch(om_tag):
        raise ValueError(
            f"images.openmetadata tag {om_tag!r} does not match expected SemVer X.Y.Z"
        )
    es_tag, es_digest = parse_pinned_image(
        images.get("elasticsearch"), "docker.elastic.co", "elasticsearch/elasticsearch"
    )
    return (om_tag, om_digest), (es_tag, es_digest)


def extract_upstream_elasticsearch_tag(compose_text: str) -> str:
    """Parse upstream docker-compose-postgres.yml and return the Elasticsearch tag."""
    compose = yaml.safe_load(compose_text)
    if not isinstance(compose, dict) or not isinstance(compose.get("services"), dict):
        raise ValueError("Upstream docker-compose-postgres.yml is missing 'services'")

    found_tags: list[str] = []
    for svc in compose["services"].values():
        if not isinstance(svc, dict):
            continue
        image = svc.get("image")
        if not isinstance(image, str):
            continue
        match = UPSTREAM_ES_RE.fullmatch(image.strip())
        if match:
            found_tags.append(match.group("tag"))

    unique_tags = sorted(set(found_tags))
    if not unique_tags:
        raise ValueError(
            "Could not find docker.elastic.co/elasticsearch/elasticsearch in upstream compose"
        )
    if len(unique_tags) > 1:
        raise ValueError(
            f"Found multiple conflicting Elasticsearch tags in upstream compose: {unique_tags}"
        )
    return unique_tags[0]


def _urlopen_with_retries(
    req: urllib.request.Request, timeout: int = 20, retries: int = 3
) -> tuple[dict[str, str], bytes]:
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
                    raise
            if attempt < retries:
                time.sleep(attempt)
    raise RuntimeError(
        f"Failed to fetch {req.full_url} after {retries} attempts: {last_err}"
    ) from last_err


def fetch_upstream_compose(om_tag: str, timeout: int = 20, retries: int = 3) -> str:
    url = UPSTREAM_COMPOSE_URL_TEMPLATE.format(tag=urllib.parse.quote(om_tag, safe=""))
    req = urllib.request.Request(url, headers={"User-Agent": "sciget-cloud-ci/1.0"})
    _, body = _urlopen_with_retries(req, timeout=timeout, retries=retries)
    return body.decode("utf-8")


def fetch_registry_digest(
    registry: str, repo: str, tag: str, timeout: int = 20, retries: int = 3
) -> str:
    """Resolve current OCI manifest digest via HEAD with Bearer challenge support."""
    manifest_url = (
        f"https://{registry}/v2/{urllib.parse.quote(repo, safe='/')}/manifests/"
        f"{urllib.parse.quote(tag, safe='')}"
    )
    base_headers = {
        "Accept": MANIFEST_ACCEPT_HEADER,
        "User-Agent": "sciget-cloud-ci/1.0",
    }

    try:
        headers, _ = _urlopen_with_retries(
            urllib.request.Request(manifest_url, method="HEAD", headers=base_headers),
            timeout=timeout,
            retries=retries,
        )
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            raise RuntimeError(
                f"Registry HEAD for {registry}/{repo}:{tag} returned HTTP {exc.code}"
            ) from exc
        challenge = exc.headers.get("WWW-Authenticate", "")
        if not challenge.lower().startswith("bearer "):
            raise RuntimeError(
                f"Unsupported WWW-Authenticate challenge from {registry}: {challenge!r}"
            ) from exc
        params = dict(WWW_AUTH_PARAM_RE.findall(challenge))
        realm = params.get("realm")
        if not realm:
            raise RuntimeError(f"Missing realm in WWW-Authenticate from {registry}") from exc
        query = {k: v for k, v in params.items() if k in {"service", "scope"} and v}
        token_url = f"{realm}?{urllib.parse.urlencode(query)}" if query else realm
        _, token_body = _urlopen_with_retries(
            urllib.request.Request(token_url, headers={"User-Agent": "sciget-cloud-ci/1.0"}),
            timeout=timeout,
            retries=retries,
        )
        token_json = json.loads(token_body.decode("utf-8"))
        token = token_json.get("token") or token_json.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError(f"Registry token response for {registry}/{repo} lacked a token") from exc
        auth_headers = {**base_headers, "Authorization": f"Bearer {token}"}
        headers, _ = _urlopen_with_retries(
            urllib.request.Request(manifest_url, method="HEAD", headers=auth_headers),
            timeout=timeout,
            retries=retries,
        )

    digest = headers.get("docker-content-digest", "").strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise RuntimeError(
            f"Registry HEAD for {registry}/{repo}:{tag} returned invalid digest: {digest!r}"
        )
    return digest


def verify_pairing(
    values_path: Path,
    compose_text: str | None = None,
    digest_resolver: Callable[[str, str, str], str] | None = fetch_registry_digest,
) -> tuple[str, str, str]:
    (om_tag, om_digest), (chart_es_tag, es_digest) = load_chart_pins(values_path)
    if compose_text is None:
        compose_text = fetch_upstream_compose(om_tag)
    upstream_es_tag = extract_upstream_elasticsearch_tag(compose_text)
    if chart_es_tag != upstream_es_tag:
        raise ValueError(
            f"OpenMetadata {om_tag} expects docker.elastic.co/elasticsearch/elasticsearch:{upstream_es_tag} "
            f"(per upstream docker-compose-postgres.yml), but {values_path} pins {chart_es_tag}. "
            f"Update images.elasticsearch (with its @sha256 digest) in the same PR."
        )

    if digest_resolver is not None:
        expected_om = digest_resolver("registry-1.docker.io", "openmetadata/server", om_tag)
        if om_digest != expected_om:
            raise ValueError(
                f"images.openmetadata tag {om_tag} resolves to {expected_om}, "
                f"but {values_path} pins {om_digest}."
            )
        expected_es = digest_resolver(
            "docker.elastic.co", "elasticsearch/elasticsearch", chart_es_tag
        )
        if es_digest != expected_es:
            raise ValueError(
                f"images.elasticsearch tag {chart_es_tag} resolves to {expected_es}, "
                f"but {values_path} pins {es_digest}."
            )

    return om_tag, chart_es_tag, upstream_es_tag


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify OpenMetadata and Elasticsearch tag and digest pairing in charts/openmetadata/values.yaml."
    )
    parser.add_argument(
        "--values",
        type=Path,
        default=Path("charts/openmetadata/values.yaml"),
    )
    parser.add_argument("--compose-file", type=Path, default=None)
    parser.add_argument("--skip-digest-check", action="store_true")
    args = parser.parse_args(argv)

    compose_text = (
        args.compose_file.read_text(encoding="utf-8") if args.compose_file is not None else None
    )
    resolver = None if args.skip_digest_check else fetch_registry_digest
    try:
        om_tag, chart_es, upstream_es = verify_pairing(
            args.values, compose_text=compose_text, digest_resolver=resolver
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: OpenMetadata {om_tag} is paired with "
        f"docker.elastic.co/elasticsearch/elasticsearch:{chart_es} "
        f"(matches upstream {upstream_es}"
        + ("" if args.skip_digest_check else " and registry manifest digests")
        + ")"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
