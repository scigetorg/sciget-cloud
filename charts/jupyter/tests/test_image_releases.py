import asyncio
import copy
import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

MODULE_PATH = Path(__file__).parents[1] / "files" / "image_releases.py"
SPEC = importlib.util.spec_from_file_location("image_releases", MODULE_PATH)
releases = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(releases)

PINNED = "sha256:" + "a" * 64
APPROVED = "sha256:" + "b" * 64
NEURODESKTOP = {
    "display_name": "Neurodesktop",
    "default": True,
    "kubespawner_override": {
        "image": f"ghcr.io/neurodesk/neurodesktop:2026-11-17@{PINNED}",
        "cmd": ["jupyterhub-singleuser"],
        "working_dir": "/home/jovyan",
    },
}
AI_READY = {
    "display_name": "AI Ready",
    "default": False,
    "kubespawner_override": {"image": f"ghcr.io/neurodesk/ai-ready:abc@{PINNED}", "cmd": ["start-ai-ready"]},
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
CONFIG = {"neurodesktop": {"repo": "neurodesk/neurodesktop", "digests": {"2026-09-23": APPROVED}}}
API = [
    {"tag_name": "2026-11-17", "draft": False, "prerelease": False},
    {"tag_name": "2026-09-23", "draft": False, "prerelease": False},
    {"tag_name": "2026-08-01-rc", "draft": False, "prerelease": True},
    {"tag_name": "draft-tag", "draft": True, "prerelease": False},
    {"tag_name": "bad tag!", "draft": False, "prerelease": False},
    {"tag_name": "2026-07-11", "draft": False, "prerelease": False},
]


class Clock:
    def __init__(self):
        self.now = 0

    def __call__(self):
        return self.now


class ImageReleasesTest(unittest.TestCase):
    def test_image_repository_and_tag(self):
        self.assertEqual(
            releases.image_repository("ghcr.io/neurodesk/neurodesktop:2026-11-17"),
            "ghcr.io/neurodesk/neurodesktop",
        )
        self.assertEqual(releases.image_repository("localhost:5000/img"), "localhost:5000/img")
        self.assertEqual(releases.image_tag("localhost:5000/img"), "latest")
        self.assertEqual(releases.image_tag("ghcr.io/a/b:t@sha256:00"), "t")

    def test_release_tags_filters_and_limits(self):
        self.assertEqual(releases.release_tags(API), ["2026-11-17", "2026-09-23", "2026-07-11"])
        self.assertEqual(
            releases.release_tags(API, include_prereleases=True, limit=3),
            ["2026-11-17", "2026-09-23", "2026-08-01-rc"],
        )

    def test_expand_adds_releases_after_pinned_choice_without_mutating_input(self):
        tags = {"neurodesktop": ["2026-11-17", "2026-09-23", "2026-07-11"]}
        result = releases.expand_profile_list(PROFILES, CONFIG, tags)
        option = result[0]["profile_options"]["image"]
        self.assertEqual(
            list(option["choices"]),
            [
                "ai-ready",
                "neurodesktop",
                "neurodesktop-2026-09-23",
            ],
        )
        pinned = option["choices"]["neurodesktop"]
        self.assertIs(pinned["default"], True)
        self.assertEqual(pinned["kubespawner_override"], NEURODESKTOP["kubespawner_override"])
        self.assertEqual(pinned["display_name"], "Neurodesktop 2026-11-17 (recommended)")
        release = option["choices"]["neurodesktop-2026-09-23"]
        self.assertIs(release["default"], False)
        self.assertEqual(
            release["kubespawner_override"],
            {
                "image": f"ghcr.io/neurodesk/neurodesktop:2026-09-23@{APPROVED}",
                "cmd": ["jupyterhub-singleuser"],
                "working_dir": "/home/jovyan",
            },
        )
        self.assertEqual(option["choices"]["ai-ready"], AI_READY)
        self.assertNotIn("unlisted_choice", option)
        self.assertEqual(
            PROFILES[0]["profile_options"]["image"]["choices"]["neurodesktop"]["display_name"],
            "Neurodesktop",
        )

    def test_legacy_manual_tags_never_open_an_unlisted_choice(self):
        for mode in ("admins", "all", "disabled", "invalid", "", "admin", True, None):
            with self.subTest(manualTag=mode):
                config = {"neurodesktop": dict(CONFIG["neurodesktop"], manualTag=mode)}
                expanded = releases.expand_profile_list(PROFILES, config, {"neurodesktop": ["2026-09-23"]})
                self.assertNotIn("unlisted_choice", expanded[0]["profile_options"]["image"])

    def test_no_digest_map_keeps_static_choices_and_skips_github(self):
        config = {"neurodesktop": {"repo": "neurodesk/neurodesktop", "manualTag": "admins"}}
        c = SimpleNamespace(KubeSpawner=SimpleNamespace(profile_list=PROFILES))
        log = mock.Mock()
        self.assertFalse(releases.install(c, lambda key, default: config, log=log))
        self.assertIs(c.KubeSpawner.profile_list, PROFILES)
        log.warning.assert_called()
        fetch = mock.Mock()
        picker = releases.make_profile_list(PROFILES, config, releases.ReleaseCache(fetch=fetch))
        self.assertEqual(asyncio.run(picker(None)), PROFILES)
        fetch.assert_not_called()

    def test_local_release_map_filters_malformed_digests_and_untrusted_release_metadata(self):
        config = {"neurodesktop": {"repo": "org/desk", "digests": {
            "v1": "sha256:invalid", "v2": None, "v3": "sha256:" + "A" * 64, "v4": APPROVED,
        }}}
        tags = {"neurodesktop": ["v1", "v2", "v3", "v4"]}
        result = releases.expand_profile_list(PROFILES, config, tags)
        choices = result[0]["profile_options"]["image"]["choices"]
        self.assertEqual(list(choices), ["ai-ready", "neurodesktop", "neurodesktop-v4"])
        entries = [None, {"tag_name": [1]}, {"tag_name": "v4\n"}, {"tag_name": "v4"}]
        self.assertEqual(releases.release_tags(entries), ["v4"])

    def test_unpinned_picker_image_is_rejected_before_install(self):
        profiles = copy.deepcopy(PROFILES)
        choices = profiles[0]["profile_options"]["image"]["choices"]
        choices["neurodesktop"]["kubespawner_override"]["image"] = "repo:v1"
        c = SimpleNamespace(KubeSpawner=SimpleNamespace(profile_list=profiles))
        with self.assertRaisesRegex(ValueError, "digest-pinned base image"):
            releases.install(c, lambda key, default: CONFIG)
        self.assertIs(c.KubeSpawner.profile_list, profiles)

    def test_cache_reuses_results_and_serves_stale_on_failure(self):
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
            self.assertEqual(await cache.releases("r"), API)
            self.assertEqual(await cache.releases("r"), API)
            self.assertEqual(len(calls), 1)
            clock.now = 101
            state["fail"] = True
            self.assertEqual(await cache.releases("r"), API)
            self.assertEqual(len(calls), 2)
            clock.now = 105
            self.assertEqual(await cache.releases("r"), API)
            self.assertEqual(len(calls), 2)
            self.assertEqual(await cache.releases("other"), [])

        asyncio.run(run())

    def test_install_wraps_profile_list_without_unlisted_admin_override(self):
        c = SimpleNamespace(KubeSpawner=SimpleNamespace(profile_list=PROFILES))
        values = {"custom.imageReleases": CONFIG}
        fetched = []

        def fake_fetch(repo):
            fetched.append(repo)
            return API

        real_cache_cls = releases.ReleaseCache
        with mock.patch.object(
            releases, "ReleaseCache", lambda log=None: real_cache_cls(fetch=fake_fetch, log=log)
        ):
            self.assertTrue(releases.install(c, lambda key, default=None: values.get(key, default)))

        self.assertTrue(callable(c.KubeSpawner.profile_list))

        for admin in (True, False):
            with self.subTest(admin=admin):
                spawner = SimpleNamespace(user=SimpleNamespace(admin=admin))
                result = asyncio.run(c.KubeSpawner.profile_list(spawner))
                option = result[0]["profile_options"]["image"]
                self.assertNotIn("unlisted_choice", option)
                release = option["choices"]["neurodesktop-2026-09-23"]
                self.assertEqual(release["kubespawner_override"]["image"],
                                 f"ghcr.io/neurodesk/neurodesktop:2026-09-23@{APPROVED}")
        self.assertEqual(fetched, ["neurodesk/neurodesktop"])

    def test_install_is_noop_without_config(self):
        c = SimpleNamespace(KubeSpawner=SimpleNamespace(profile_list=PROFILES))
        self.assertFalse(releases.install(c, lambda key, default=None: default))
        self.assertIs(c.KubeSpawner.profile_list, PROFILES)


if __name__ == "__main__":
    unittest.main()
