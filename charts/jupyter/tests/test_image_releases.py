import asyncio
import importlib.util
import re
from pathlib import Path
from types import SimpleNamespace

MODULE_PATH = Path(__file__).parents[1] / "files" / "image_releases.py"
SPEC = importlib.util.spec_from_file_location("image_releases", MODULE_PATH)
releases = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(releases)

NEURODESKTOP = {
    "display_name": "Neurodesktop",
    "default": True,
    "kubespawner_override": {
        "image": "ghcr.io/neurodesk/neurodesktop:2026-11-17",
        "cmd": ["jupyterhub-singleuser"],
        "working_dir": "/home/jovyan",
    },
}
AI_READY = {
    "display_name": "AI Ready",
    "default": False,
    "kubespawner_override": {"image": "ghcr.io/neurodesk/ai-ready:abc", "cmd": ["start-ai-ready"]},
}
PROFILES = [
    {
        "display_name": "Default Environment",
        "profile_options": {
            "image": {
                "display_name": "Notebook environment",
                "choices": {"ai-ready": AI_READY, "neurodesktop": NEURODESKTOP},
            }
        },
        "kubespawner_override": {"start_timeout": 600},
    }
]
CONFIG = {"neurodesktop": {"repo": "neurodesk/neurodesktop", "manualTag": "admins"}}
API = [
    {"tag_name": "2026-11-17", "draft": False, "prerelease": False},
    {"tag_name": "2026-09-23", "draft": False, "prerelease": False},
    {"tag_name": "2026-08-01-rc", "draft": False, "prerelease": True},
    {"tag_name": "draft-tag", "draft": True, "prerelease": False},
    {"tag_name": "bad tag!", "draft": False, "prerelease": False},
    {"tag_name": "2026-07-11", "draft": False, "prerelease": False},
]


def test_image_repository_and_tag():
    assert releases.image_repository("ghcr.io/neurodesk/neurodesktop:2026-11-17") == "ghcr.io/neurodesk/neurodesktop"
    assert releases.image_repository("localhost:5000/img") == "localhost:5000/img"
    assert releases.image_tag("localhost:5000/img") == "latest"
    assert releases.image_tag("ghcr.io/a/b:t@sha256:00") == "t"


def test_release_tags_filters_and_limits():
    assert releases.release_tags(API) == ["2026-11-17", "2026-09-23", "2026-07-11"]
    assert releases.release_tags(API, include_prereleases=True, limit=3) == [
        "2026-11-17",
        "2026-09-23",
        "2026-08-01-rc",
    ]


def test_expand_adds_releases_after_pinned_choice_without_mutating_input():
    tags = {"neurodesktop": ["2026-11-17", "2026-09-23", "2026-07-11"]}
    result = releases.expand_profile_list(PROFILES, CONFIG, tags, is_admin=False)
    option = result[0]["profile_options"]["image"]
    assert list(option["choices"]) == [
        "ai-ready",
        "neurodesktop",
        "neurodesktop-2026-09-23",
        "neurodesktop-2026-07-11",
    ]
    pinned = option["choices"]["neurodesktop"]
    assert pinned["default"] is True
    assert pinned["display_name"] == "Neurodesktop 2026-11-17 (recommended)"
    release = option["choices"]["neurodesktop-2026-09-23"]
    assert release["default"] is False
    assert release["kubespawner_override"] == {
        "image": "ghcr.io/neurodesk/neurodesktop:2026-09-23",
        "cmd": ["jupyterhub-singleuser"],
        "working_dir": "/home/jovyan",
    }
    assert option["choices"]["ai-ready"] == AI_READY
    assert "unlisted_choice" not in option
    assert PROFILES[0]["profile_options"]["image"]["choices"]["neurodesktop"]["display_name"] == "Neurodesktop"


def test_manual_tag_for_admins_only():
    admin = releases.expand_profile_list(PROFILES, CONFIG, {}, is_admin=True)
    unlisted = admin[0]["profile_options"]["image"]["unlisted_choice"]
    assert unlisted["enabled"] is True
    assert unlisted["kubespawner_override"]["image"] == "ghcr.io/neurodesk/neurodesktop:{value}"
    assert unlisted["kubespawner_override"]["cmd"] == ["jupyterhub-singleuser"]
    assert re.match(unlisted["validation_regex"], "2026-11-17")
    assert not re.match(unlisted["validation_regex"], "x:y")
    assert not re.match(unlisted["validation_regex"], "../evil")

    everyone = releases.expand_profile_list(
        PROFILES, {"neurodesktop": dict(CONFIG["neurodesktop"], manualTag="all")}, {}, is_admin=False
    )
    assert everyone[0]["profile_options"]["image"]["unlisted_choice"]["enabled"] is True

    disabled = releases.expand_profile_list(
        PROFILES, {"neurodesktop": dict(CONFIG["neurodesktop"], manualTag="disabled")}, {}, is_admin=True
    )
    assert "unlisted_choice" not in disabled[0]["profile_options"]["image"]


class Clock:
    def __init__(self):
        self.now = 0

    def __call__(self):
        return self.now


def test_cache_reuses_results_and_serves_stale_on_failure():
    calls = []
    clock = Clock()
    state = {"fail": False}

    def fetch(repo):
        calls.append(repo)
        if state["fail"]:
            raise OSError("offline")
        return API

    cache = releases.ReleaseCache(fetch=fetch, ttl=100, retry=10, clock=clock)

    async def run():
        assert await cache.releases("r") == API
        assert await cache.releases("r") == API
        assert len(calls) == 1
        clock.now = 101
        state["fail"] = True
        assert await cache.releases("r") == API
        assert len(calls) == 2
        clock.now = 105
        assert await cache.releases("r") == API
        assert len(calls) == 2
        assert await cache.releases("other") == []

    asyncio.run(run())


def test_install_wraps_profile_list_and_uses_spawner_admin_flag():
    c = SimpleNamespace(KubeSpawner=SimpleNamespace(profile_list=PROFILES))
    values = {"custom.imageReleases": CONFIG}
    assert releases.install(c, lambda key, default=None: values.get(key, default))
    assert callable(c.KubeSpawner.profile_list)

    # Replace the network-backed cache by re-creating the callable with a fake.
    cache = releases.ReleaseCache(fetch=lambda repo: API)
    profile_list = releases.make_profile_list(PROFILES, CONFIG, cache)
    spawner = SimpleNamespace(user=SimpleNamespace(admin=True))
    result = asyncio.run(profile_list(spawner))
    option = result[0]["profile_options"]["image"]
    assert "neurodesktop-2026-09-23" in option["choices"]
    assert option["unlisted_choice"]["enabled"] is True


def test_install_is_noop_without_config():
    c = SimpleNamespace(KubeSpawner=SimpleNamespace(profile_list=PROFILES))
    assert not releases.install(c, lambda key, default=None: default)
    assert c.KubeSpawner.profile_list is PROFILES
