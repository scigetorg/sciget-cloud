import asyncio
import importlib.util
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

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
        result = releases.expand_profile_list(PROFILES, CONFIG, tags, is_admin=False)
        option = result[0]["profile_options"]["image"]
        self.assertEqual(
            list(option["choices"]),
            [
                "ai-ready",
                "neurodesktop",
                "neurodesktop-2026-09-23",
                "neurodesktop-2026-07-11",
            ],
        )
        pinned = option["choices"]["neurodesktop"]
        self.assertIs(pinned["default"], True)
        self.assertEqual(pinned["display_name"], "Neurodesktop 2026-11-17 (recommended)")
        release = option["choices"]["neurodesktop-2026-09-23"]
        self.assertIs(release["default"], False)
        self.assertEqual(
            release["kubespawner_override"],
            {
                "image": "ghcr.io/neurodesk/neurodesktop:2026-09-23",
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

    def test_manual_tag_for_admins_only(self):
        admin = releases.expand_profile_list(PROFILES, CONFIG, {}, is_admin=True)
        unlisted = admin[0]["profile_options"]["image"]["unlisted_choice"]
        self.assertIs(unlisted["enabled"], True)
        self.assertEqual(unlisted["kubespawner_override"]["image"], "ghcr.io/neurodesk/neurodesktop:{value}")
        self.assertEqual(unlisted["kubespawner_override"]["cmd"], ["jupyterhub-singleuser"])
        self.assertIsNotNone(re.match(unlisted["validation_regex"], "2026-11-17"))
        self.assertIsNone(re.match(unlisted["validation_regex"], "x:y"))
        self.assertIsNone(re.match(unlisted["validation_regex"], "../evil"))

        everyone = releases.expand_profile_list(
            PROFILES, {"neurodesktop": dict(CONFIG["neurodesktop"], manualTag="all")}, {}, is_admin=False
        )
        self.assertIs(everyone[0]["profile_options"]["image"]["unlisted_choice"]["enabled"], True)

        disabled = releases.expand_profile_list(
            PROFILES, {"neurodesktop": dict(CONFIG["neurodesktop"], manualTag="disabled")}, {}, is_admin=True
        )
        self.assertNotIn("unlisted_choice", disabled[0]["profile_options"]["image"])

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

    def test_install_wraps_profile_list_and_uses_spawner_admin_flag(self):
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

        # Call the installed closure directly for both admin and non-admin spawners.
        admin_result = asyncio.run(c.KubeSpawner.profile_list(SimpleNamespace(user=SimpleNamespace(admin=True))))
        admin_option = admin_result[0]["profile_options"]["image"]
        self.assertEqual(fetched, ["neurodesk/neurodesktop"])
        self.assertIn("neurodesktop-2026-09-23", admin_option["choices"])
        self.assertIs(admin_option["unlisted_choice"]["enabled"], True)

        non_admin_result = asyncio.run(c.KubeSpawner.profile_list(SimpleNamespace(user=SimpleNamespace(admin=False))))
        non_admin_option = non_admin_result[0]["profile_options"]["image"]
        self.assertIn("neurodesktop-2026-09-23", non_admin_option["choices"])
        self.assertNotIn("unlisted_choice", non_admin_option)

        # Also verify make_profile_list omits unlisted_choice for non-admin when manualTag="admins".
        cache = releases.ReleaseCache(fetch=lambda repo: API)
        profile_list = releases.make_profile_list(PROFILES, CONFIG, cache)
        direct_non_admin = asyncio.run(profile_list(SimpleNamespace(user=SimpleNamespace(admin=False))))
        self.assertNotIn("unlisted_choice", direct_non_admin[0]["profile_options"]["image"])

    def test_install_rejects_invalid_manual_tag_mode(self):
        for bad_mode in ("invalid", "", "admin", True, None):
            with self.subTest(manualTag=bad_mode):
                c = SimpleNamespace(KubeSpawner=SimpleNamespace(profile_list=PROFILES))
                bad_cfg = {"custom.imageReleases": {"neurodesktop": {"repo": "neurodesk/neurodesktop", "manualTag": bad_mode}}}
                with self.assertRaisesRegex(ValueError, "manualTag"):
                    releases.install(c, lambda key, default=None, m=bad_cfg: m.get(key, default))


if __name__ == "__main__":
    unittest.main()
