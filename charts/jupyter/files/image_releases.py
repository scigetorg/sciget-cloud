"""Populate notebook image choices from GitHub releases.

The Helm-rendered KubeSpawner ``profile_list`` stays the source of truth. For
each configured image, only releases with a reviewed digest are added after
the pinned choice. The pinned choice keeps its key and stays the default.
GitHub supplies release names and ordering, never the image to run.

Configuration (rendered into ``jupyterhub.custom.imageReleases``)::

    neurodesktop:                 # key of the image choice in notebookImages
      repo: neurodesk/neurodesktop  # GitHub owner/name
      limit: 100                  # newest N releases (max 100, one API page)
      includePrereleases: false
      digests:
        "2026-09-23": "sha256:<64 lowercase hexadecimal characters>"

The image repository is derived from the pinned choice's image, so release
tags must match container image tags.
"""

import asyncio
import copy
import json
import re
import time
import urllib.request

GITHUB_API = "https://api.github.com"
TAG_PATTERN = r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$"
DIGEST_PATTERN = r"sha256:[0-9a-f]{64}"


def image_repository(image):
    """Return ``image`` without its tag or digest."""
    name = image.split("@", 1)[0]
    slash = name.rfind("/")
    colon = name.rfind(":")
    return name[:colon] if colon > slash else name


def image_tag(image):
    name = image.split("@", 1)[0]
    slash = name.rfind("/")
    colon = name.rfind(":")
    return name[colon + 1:] if colon > slash else "latest"


def release_tags(releases, include_prereleases=False, limit=100):
    """Select valid tag names from a GitHub releases API response, newest first."""
    tags = []
    for release in releases:
        if not isinstance(release, dict) or release.get("draft"):
            continue
        if release.get("prerelease") and not include_prereleases:
            continue
        tag = release.get("tag_name") or ""
        if isinstance(tag, str) and re.fullmatch(TAG_PATTERN, tag) and tag not in tags:
            tags.append(tag)
    return tags[: max(0, int(limit))]


def fetch_releases(repo, timeout=5):
    """Fetch one page (up to 100) of releases from the GitHub API."""
    request = urllib.request.Request(
        f"{GITHUB_API}/repos/{repo}/releases?per_page=100",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "neurocloud-jupyterhub",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


class ReleaseCache:
    """Cache release lists per repository.

    Successful lookups are reused for ``ttl`` seconds. After a failure the last
    good list (or an empty list) is served and GitHub is retried after
    ``retry`` seconds, so the spawn page never blocks on GitHub for long.
    """

    def __init__(self, fetch=fetch_releases, ttl=3600, retry=300, clock=time.monotonic, log=None):
        self._fetch = fetch
        self._ttl = ttl
        self._retry = retry
        self._clock = clock
        self._log = log
        self._entries = {}
        self._locks = {}

    async def releases(self, repo):
        entry = self._entries.get(repo)
        if entry and entry["expires"] > self._clock():
            return entry["releases"]
        lock = self._locks.setdefault(repo, asyncio.Lock())
        async with lock:
            entry = self._entries.get(repo)
            if entry and entry["expires"] > self._clock():
                return entry["releases"]
            try:
                releases = await asyncio.to_thread(self._fetch, repo)
                if not isinstance(releases, list):
                    raise ValueError(f"unexpected GitHub response type {type(releases).__name__}")
                expires = self._clock() + self._ttl
            except Exception as e:
                if self._log:
                    self._log.warning("image_releases fetch_failed repo=%s error=%s", repo, e)
                releases = entry["releases"] if entry else []
                expires = self._clock() + self._retry
            self._entries[repo] = {"releases": releases, "expires": expires}
            return releases


def expand_profile_list(profiles, config, tags_by_choice):
    """Return a copy of ``profiles`` with only approved, digest-pinned releases.

    ``config`` maps image choice keys to release settings and
    ``tags_by_choice`` maps the same keys to release tags, newest first.
    """
    profiles = copy.deepcopy(profiles)
    for profile in profiles:
        for option in (profile.get("profile_options") or {}).values():
            choices = option.get("choices")
            if not isinstance(choices, dict):
                continue
            expanded = {}
            for key, choice in choices.items():
                expanded[key] = choice
                settings = config.get(key)
                override = choice.get("kubespawner_override") or {}
                image = override.get("image")
                if not settings or not image:
                    continue
                digests = settings.get("digests")
                if not isinstance(digests, dict) or not digests:
                    continue
                if not re.fullmatch(DIGEST_PATTERN, image.partition("@")[2]):
                    raise ValueError(f"imageReleases.{key} requires a digest-pinned base image")
                repository = image_repository(image)
                pinned = image_tag(image)
                label = choice.get("display_name") or key
                choice["display_name"] = f"{label} {pinned} (recommended)"
                for tag in tags_by_choice.get(key, []):
                    if tag == pinned or f"{key}-{tag}" in choices or f"{key}-{tag}" in expanded:
                        continue
                    digest = digests.get(tag)
                    if not isinstance(digest, str) or not re.fullmatch(DIGEST_PATTERN, digest):
                        continue
                    release_override = copy.deepcopy(override)
                    release_override["image"] = f"{repository}:{tag}@{digest}"
                    expanded[f"{key}-{tag}"] = {
                        "display_name": f"{label} {tag}",
                        "default": False,
                        "kubespawner_override": release_override,
                    }
            option["choices"] = expanded
    return profiles


def make_profile_list(static_profiles, config, cache, log=None):
    """Build an async KubeSpawner ``profile_list`` callable."""

    async def profile_list(spawner):
        tags_by_choice = {}
        for key, settings in config.items():
            repo = settings.get("repo")
            if not repo or not settings.get("digests"):
                continue
            releases = await cache.releases(repo)
            tags_by_choice[key] = release_tags(
                releases,
                include_prereleases=bool(settings.get("includePrereleases", False)),
                limit=settings.get("limit", 100),
            )
        return expand_profile_list(static_profiles, config, tags_by_choice)

    return profile_list


def install(c, get_config, log=None):
    """Replace ``c.KubeSpawner.profile_list`` with the release-aware callable."""
    config = {}
    for key, settings in (get_config("custom.imageReleases", {}) or {}).items():
        if not settings or not settings.get("repo"):
            continue
        if log and settings.get("manualTag", "disabled") != "disabled":
            log.warning("imageReleases.%s.manualTag is retired; only reviewed digests are offered", key)
        if not settings.get("digests"):
            if log:
                log.warning("imageReleases.%s has no approved digests; keeping the pinned choice only", key)
            continue
        config[key] = dict(settings)
    static_profiles = c.KubeSpawner.profile_list
    if not config or not isinstance(static_profiles, list) or not static_profiles:
        return False
    # Detach from traitlets config objects before deep-copying per request.
    static_profiles = json.loads(json.dumps(static_profiles))
    # Check the base images once, before installing a callable on the spawn path.
    expand_profile_list(static_profiles, config, {})
    c.KubeSpawner.profile_list = make_profile_list(
        static_profiles, config, ReleaseCache(log=log), log=log
    )
    if log:
        log.info("image_releases enabled choices=%s", ",".join(sorted(config)))
    return True
