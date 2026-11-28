"""Populate notebook image choices from GitHub releases.

The Helm-rendered KubeSpawner ``profile_list`` stays the source of truth. For
every image choice listed in ``custom.imageReleases`` this module adds one
extra choice per GitHub release of the configured repository, directly after
the pinned choice. The pinned choice keeps its key and stays the default.

Optionally an "Other tag" free-text field (KubeSpawner ``unlisted_choice``)
lets admins start any tag of the same image repository for manual tests.

Configuration (rendered into ``jupyterhub.custom.imageReleases``)::

    neurodesktop:                 # key of the image choice in notebookImages
      repo: neurodesk/neurodesktop  # GitHub owner/name
      limit: 100                  # newest N releases (max 100, one API page)
      includePrereleases: false
      manualTag: admins           # admins | all | disabled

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
MANUAL_MODES = ("admins", "all", "disabled")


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
        if release.get("draft"):
            continue
        if release.get("prerelease") and not include_prereleases:
            continue
        tag = release.get("tag_name") or ""
        if re.match(TAG_PATTERN, tag) and tag not in tags:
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


def manual_allowed(mode, is_admin):
    if mode == "all":
        return True
    if mode == "admins":
        return bool(is_admin)
    return False


def expand_profile_list(profiles, config, tags_by_choice, is_admin=False):
    """Return a copy of ``profiles`` with release choices and manual tag fields.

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
                repository = image_repository(image)
                pinned = image_tag(image)
                label = choice.get("display_name") or key
                choice["display_name"] = f"{label} {pinned} (recommended)"
                for tag in tags_by_choice.get(key, []):
                    if tag == pinned or f"{key}-{tag}" in choices:
                        continue
                    release_override = copy.deepcopy(override)
                    release_override["image"] = f"{repository}:{tag}"
                    expanded[f"{key}-{tag}"] = {
                        "display_name": f"{label} {tag}",
                        "default": False,
                        "kubespawner_override": release_override,
                    }
                mode = settings.get("manualTag", "admins")
                if "unlisted_choice" not in option and manual_allowed(mode, is_admin):
                    manual_override = copy.deepcopy(override)
                    manual_override["image"] = f"{repository}:{{value}}"
                    option["unlisted_choice"] = {
                        "enabled": True,
                        "display_name": f"{label} image tag ({repository})",
                        "display_name_in_choices": f"{label}: enter tag manually (testing)",
                        "validation_regex": TAG_PATTERN,
                        "validation_message": "Use a container image tag such as 2026-11-17.",
                        "kubespawner_override": manual_override,
                    }
            option["choices"] = expanded
    return profiles


def make_profile_list(static_profiles, config, cache, log=None):
    """Build an async KubeSpawner ``profile_list`` callable."""

    async def profile_list(spawner):
        tags_by_choice = {}
        for key, settings in config.items():
            repo = settings.get("repo")
            if not repo:
                continue
            releases = await cache.releases(repo)
            tags_by_choice[key] = release_tags(
                releases,
                include_prereleases=bool(settings.get("includePrereleases", False)),
                limit=settings.get("limit", 100),
            )
        user = getattr(spawner, "user", None)
        return expand_profile_list(
            static_profiles,
            config,
            tags_by_choice,
            is_admin=getattr(user, "admin", False),
        )

    return profile_list


def install(c, get_config, log=None):
    """Replace ``c.KubeSpawner.profile_list`` with the release-aware callable."""
    config = get_config("custom.imageReleases", {}) or {}
    config = {key: dict(value) for key, value in config.items() if value and value.get("repo")}
    for key, settings in config.items():
        mode = settings.get("manualTag", "admins")
        if mode not in MANUAL_MODES:
            raise ValueError(f"imageReleases.{key}.manualTag must be one of {MANUAL_MODES}, got {mode!r}")
    static_profiles = c.KubeSpawner.profile_list
    if not config or not isinstance(static_profiles, list) or not static_profiles:
        return False
    # Detach from traitlets config objects before deep-copying per request.
    static_profiles = json.loads(json.dumps(static_profiles))
    c.KubeSpawner.profile_list = make_profile_list(
        static_profiles, config, ReleaseCache(log=log), log=log
    )
    if log:
        log.info("image_releases enabled choices=%s", ",".join(sorted(config)))
    return True
