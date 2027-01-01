#!/usr/bin/env python3
"""Update pinned ghcr.io/scigetorg/* notebook images in config/server.yaml.

Finds the newest scigetorg/scidesktop main commit whose multi-arch manifest
index is published on GHCR for every ghcr.io/scigetorg/* flavour configured
under notebookImages, then updates each image reference in place while keeping
unrelated entries, formatting, and comments untouched.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

SCIDESKTOP_REPO = "scigetorg/scidesktop"
IMAGE_PREFIX = "ghcr.io/scigetorg/"
MANIFEST_INDEX_TYPES = (
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.index.v1+json",
)
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
IMAGE_LINE_RE = re.compile(
    r"^(?P<prefix>\s*image:\s*)(?P<quote>['\"]?)"
    r"ghcr\.io/scigetorg/(?P<name>[a-z0-9][a-z0-9._-]*)"
    r":(?P<tag>[A-Za-z0-9._-]+)"
    r"(?:@(?P<digest>sha256:[0-9a-f]{64}))?"
    r"(?P=quote)(?P<suffix>\s*(?:#.*)?)$"
)


@dataclass(frozen=True)
class PinnedImage:
    name: str
    tag: str
    digest: str | None
    line_index: int


def parse_sciget_images(server_yaml_text: str) -> list[PinnedImage]:
    """Extract ghcr.io/scigetorg/* image pins from notebookImages in server.yaml."""
    images: list[PinnedImage] = []
    in_notebook_images = False
    for idx, line in enumerate(server_yaml_text.splitlines()):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line[0].isspace():
            in_notebook_images = line.startswith("notebookImages:")
            continue
        if not in_notebook_images:
            continue
        m = IMAGE_LINE_RE.match(line)
        if m:
            images.append(
                PinnedImage(
                    name=m.group("name"),
                    tag=m.group("tag"),
                    digest=m.group("digest"),
                    line_index=idx,
                )
            )
    return images


def _http_json(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> tuple[dict, dict[str, str]]:
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return json.loads(raw), resp_headers


def fetch_recent_scidesktop_tags(
    repo: str = SCIDESKTOP_REPO,
    limit: int = 15,
    github_token: str | None = None,
) -> list[str]:
    """Return newest-first 7-char commit SHAs from scigetorg/scidesktop main."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "neurocloud-update-scidesktop-images",
    }
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"
    url = f"https://api.github.com/repos/{repo}/commits?sha=main&per_page={limit}"
    commits, _ = _http_json(url, headers=headers)
    tags: list[str] = []
    for commit in commits:
        sha = commit.get("sha", "")
        if re.fullmatch(r"[0-9a-f]{40}", sha):
            short = sha[:7]
            if short not in tags:
                tags.append(short)
    return tags


def fetch_ghcr_manifest_digest(
    image_name: str,
    tag: str,
    required_arch: str = "amd64",
    ghcr_token: str | None = None,
) -> str | None:
    """Return the multi-arch manifest list digest for ghcr.io/scigetorg/<image_name>:<tag>.

    Returns None when the tag is missing (404/401), not a manifest list / OCI
    index, or does not contain a linux/<required_arch> manifest.
    """
    scope = f"repository:scigetorg/{image_name}:pull"
    token_url = f"https://ghcr.io/token?service=ghcr.io&scope={urllib.parse.quote(scope, safe='')}"
    token_headers = {"User-Agent": "neurocloud-update-scidesktop-images"}
    if ghcr_token:
        creds = base64.b64encode(f"token:{ghcr_token}".encode("utf-8")).decode("ascii")
        token_headers["Authorization"] = f"Basic {creds}"
    try:
        token_data, _ = _http_json(token_url, headers=token_headers)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404):
            return None
        raise
    bearer = token_data.get("token")
    if not isinstance(bearer, str) or not bearer:
        return None

    manifest_url = f"https://ghcr.io/v2/scigetorg/{image_name}/manifests/{urllib.parse.quote(tag, safe='')}"
    manifest_headers = {
        "Authorization": f"Bearer {bearer}",
        "Accept": ", ".join(MANIFEST_INDEX_TYPES),
        "User-Agent": "neurocloud-update-scidesktop-images",
    }
    try:
        manifest, resp_headers = _http_json(manifest_url, headers=manifest_headers)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404):
            return None
        raise

    media_type = manifest.get("mediaType") or resp_headers.get("content-type", "").split(";")[0].strip()
    if media_type not in MANIFEST_INDEX_TYPES:
        return None

    digest = resp_headers.get("docker-content-digest", "").strip()
    if not DIGEST_RE.fullmatch(digest):
        return None

    manifests = manifest.get("manifests")
    if not isinstance(manifests, list):
        return None
    has_required_arch = any(
        isinstance(entry, dict)
        and isinstance(entry.get("platform"), dict)
        and entry["platform"].get("os") == "linux"
        and entry["platform"].get("architecture") == required_arch
        for entry in manifests
    )
    if not has_required_arch:
        return None
    return digest


def resolve_shared_release(
    image_names: list[str],
    candidate_tags: list[str],
    digest_resolver: Callable[[str, str], str | None],
) -> tuple[str, dict[str, str]] | None:
    """Return (tag, {image_name: digest}) for the newest tag published across all flavours."""
    unique_names = list(dict.fromkeys(image_names))
    for tag in candidate_tags:
        digests: dict[str, str] = {}
        complete = True
        for name in unique_names:
            digest = digest_resolver(name, tag)
            if not digest or not DIGEST_RE.fullmatch(digest):
                complete = False
                break
            digests[name] = digest
        if complete:
            return tag, digests
    return None


def rewrite_server_yaml(
    server_yaml_text: str,
    target_tag: str,
    digests: dict[str, str],
) -> tuple[str, list[dict[str, str]]]:
    """Surgically update ghcr.io/scigetorg/* image pins while preserving formatting."""
    if not TAG_RE.fullmatch(target_tag):
        raise ValueError(f"Invalid tag: {target_tag!r}")
    lines = server_yaml_text.splitlines(keepends=True)
    changes: list[dict[str, str]] = []
    in_notebook_images = False

    for idx, raw_line in enumerate(lines):
        line_ending = "\r\n" if raw_line.endswith("\r\n") else ("\n" if raw_line.endswith("\n") else "")
        line = raw_line[:-len(line_ending)] if line_ending else raw_line
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and not line[0].isspace():
            in_notebook_images = line.startswith("notebookImages:")
            continue
        if not in_notebook_images:
            continue
        m = IMAGE_LINE_RE.match(line)
        if not m:
            continue
        name = m.group("name")
        if name not in digests:
            continue
        new_digest = digests[name]
        if not DIGEST_RE.fullmatch(new_digest):
            raise ValueError(f"Invalid digest for {name}: {new_digest!r}")
        old_ref = f"{IMAGE_PREFIX}{name}:{m.group('tag')}" + (f"@{m.group('digest')}" if m.group("digest") else "")
        new_ref = f"{IMAGE_PREFIX}{name}:{target_tag}@{new_digest}"
        if old_ref == new_ref:
            continue
        lines[idx] = f"{m.group('prefix')}{m.group('quote')}{new_ref}{m.group('quote')}{m.group('suffix')}{line_ending}"
        changes.append({"name": name, "old": old_ref, "new": new_ref})

    return "".join(lines), changes


def _write_github_output(path: Path, values: dict[str, str]) -> None:
    with path.open("a", encoding="utf-8") as fh:
        for key, value in values.items():
            if "\n" in value:
                raise ValueError(f"Multiline output not supported for {key}")
            fh.write(f"{key}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--server-yaml",
        type=Path,
        default=Path("config/server.yaml"),
        help="Path to config/server.yaml (default: config/server.yaml)",
    )
    parser.add_argument(
        "--tag",
        default="",
        help="Optional explicit scidesktop tag (e.g. 7-char commit SHA) to pin instead of auto-discovering",
    )
    parser.add_argument(
        "--arch",
        default="amd64",
        help="Required Linux architecture in the multi-arch manifest index (default: amd64)",
    )
    parser.add_argument(
        "--commit-limit",
        type=int,
        default=15,
        help="How many recent scigetorg/scidesktop main commits to inspect (default: 15)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Dry-run: do not modify config/server.yaml",
    )
    parser.add_argument(
        "--verify-kernels",
        action="store_true",
        help="Check every changed desktop with the chart policies before writing any image pins",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Optional GITHUB_OUTPUT file path to append changed/tag/previous_tags outputs",
    )
    args = parser.parse_args(argv)

    server_text = args.server_yaml.read_text(encoding="utf-8")
    pinned = parse_sciget_images(server_text)
    if not pinned:
        print(f"No {IMAGE_PREFIX}* entries found under notebookImages in {args.server_yaml}", file=sys.stderr)
        return 1

    github_token = os.environ.get("GITHUB_TOKEN") or None
    ghcr_token = os.environ.get("GHCR_TOKEN") or None

    if args.tag:
        if not TAG_RE.fullmatch(args.tag):
            print(f"Invalid --tag value: {args.tag!r}", file=sys.stderr)
            return 2
        candidate_tags = [args.tag]
    else:
        candidate_tags = fetch_recent_scidesktop_tags(
            limit=args.commit_limit,
            github_token=github_token,
        )
        if not candidate_tags:
            print("Failed to fetch any recent commits from scigetorg/scidesktop", file=sys.stderr)
            return 1

    resolved = resolve_shared_release(
        [img.name for img in pinned],
        candidate_tags,
        lambda name, tag: fetch_ghcr_manifest_digest(
            name,
            tag,
            required_arch=args.arch,
            ghcr_token=ghcr_token,
        ),
    )
    if resolved is None:
        print(
            f"No complete multi-arch ({args.arch}) publish found across {[i.name for i in pinned]} "
            f"for tags {candidate_tags}",
            file=sys.stderr,
        )
        return 1

    target_tag, digests = resolved
    updated_text, changes = rewrite_server_yaml(server_text, target_tag, digests)
    previous_tags = sorted({img.tag for img in pinned})

    if args.verify_kernels and changes:
        check = Path(__file__).with_name("check_desktop_kernels.py")
        for image in dict.fromkeys(change["new"] for change in changes):
            print(f"Checking kernels in {image}", file=sys.stderr)
            result = subprocess.run([sys.executable, str(check), "--image", image], stdout=sys.stderr)
            if result.returncode:
                print(f"Kernel check failed for {image}. No pins written.", file=sys.stderr)
                return 1

    if changes and not args.check:
        args.server_yaml.write_text(updated_text, encoding="utf-8")

    summary = {
        "changed": bool(changes),
        "tag": target_tag,
        "previous_tags": previous_tags,
        "updated_count": len(changes),
        "changes": changes,
    }
    print(json.dumps(summary, indent=2))

    if args.github_output is not None:
        _write_github_output(
            args.github_output,
            {
                "changed": "true" if changes else "false",
                "tag": target_tag,
                "previous_tags": ",".join(previous_tags),
                "updated_count": str(len(changes)),
            },
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
