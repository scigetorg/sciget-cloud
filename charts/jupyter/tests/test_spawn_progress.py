"""Exercise the progress messages delivered by the Hub's embedded spawner."""

import ast
import unittest
from html import escape
from pathlib import Path

import yaml


class FakeKubeSpawner:
    async def progress(self):
        yield self.event


class SpawnProgressTest(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        values = yaml.safe_load((Path(__file__).parents[1] / "values.yaml").read_text(encoding="utf-8"))
        script = values["jupyterhub"]["hub"]["extraConfig"]["friendly-errors"]
        # Load the real class without starting the Hub's background tasks.
        tree = ast.parse(script)
        tree.body = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "FriendlyKubeSpawner"]
        namespace = {"KubeSpawner": FakeKubeSpawner, "escape": escape}
        exec(compile(tree, "friendly-errors", "exec"), namespace)
        cls.spawner_class = namespace["FriendlyKubeSpawner"]

    def setUp(self):
        self.spawner = self.spawner_class.__new__(self.spawner_class)

    async def test_progress_uses_current_profile_for_text_and_html(self):
        cases = [(1800, "30 minutes"), (600, "10 minutes"), (60, "1 minute"),
                 (90, "90 seconds"), (1, "1 second"), (1800.0, "30 minutes")]
        for seconds, duration in cases:
            with self.subTest(seconds=seconds):
                self.spawner.start_timeout = seconds
                self.spawner.event = {
                    "progress": 35,
                    "message": "0/4 nodes are available: Insufficient cpu",
                    "html_message": "<b>Insufficient</b> cpu",
                }
                (event,) = [item async for item in self.spawner.progress()]
                self.assertEqual(event["progress"], 35)
                self.assertEqual(event["message"], event["html_message"])
                self.assertIn(f"up to {duration} from your initial request", event["message"])
                self.assertIn("automatically", event["message"])

    async def test_html_only_scheduling_reason(self):
        self.spawner.start_timeout = 1800
        self.spawner.event = {"message": "Pending", "html_message": "<b>Insufficient memory</b>"}
        (event,) = [item async for item in self.spawner.progress()]
        self.assertIn("30 minutes", event["html_message"])

    async def test_no_misleading_deadline_or_changes_to_other_events(self):
        for seconds in (None, 0, -1):
            self.spawner.start_timeout = seconds
            self.assertNotIn("up to", self.spawner._friendly_message("Insufficient cpu"))
        self.spawner.start_timeout = 1800
        self.assertIn("storage", self.spawner._friendly_message("FailedMount"))
        original = {"progress": 75, "message": "Started container", "html_message": "<b>Started</b>"}
        self.spawner.event = original.copy()
        (event,) = [item async for item in self.spawner.progress()]
        self.assertEqual(event, original)
