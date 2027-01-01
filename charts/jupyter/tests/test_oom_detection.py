"""A notebook that was killed is reported as out of memory only when Kubernetes says so."""

import ast
import copy
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

VALUES = Path(__file__).resolve().parents[1] / "values.yaml"


def spawner_class():
    values = yaml.safe_load(VALUES.read_text(encoding="utf-8"))
    tree = ast.parse(values["jupyterhub"]["hub"]["extraConfig"]["friendly-errors"])
    spawner = next(node for node in tree.body
                   if isinstance(node, ast.ClassDef) and node.name == "FriendlyKubeSpawner")

    class BaseSpawner:
        def get_state(self):
            return {}

        def load_state(self, state):
            pass

        def clear_state(self):
            pass

        def _get_profile(self, slug, profiles):
            return next(p for p in profiles if p["slug"] == slug)

        def _load_profile(self, slug, profiles):
            pass

        async def start(self):
            if getattr(self, "fail_start", False):
                raise RuntimeError("launch failed")
            self.pod_id = "new"
            return "ready"

    namespace = {
        "KubeSpawner": BaseSpawner, "copy": copy, "_home_resize_start_task": lambda: None,
        "_home_nfs_is_pilot": lambda _: False, "HOME_RESIZE_ENABLED": False,
        "_POD_RESIZE_ENABLED": False,
    }
    exec(compile(ast.Module(body=[spawner], type_ignores=[]), str(VALUES), "exec"), namespace)
    return namespace["FriendlyKubeSpawner"]


class OomDetectionTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.spawner_type = spawner_class()

    def make_spawner(self, source="state", exit_code=137, reason="OOMKilled"):
        spawner = self.spawner_type()
        spawner.namespace, spawner.pod_name = "jupyter", "jupyter-alice"
        spawner.user, spawner.log = SimpleNamespace(name="alice"), mock.Mock()
        spawner._start_watching_pods = mock.AsyncMock()
        spawner._emit_oom_metric = mock.Mock()
        terminated = {"exitCode": exit_code, "reason": reason, "finishedAt": "2027-01-01T00:00:00Z"}
        status = {"name": "notebook", "restartCount": 0, source: {"terminated": terminated}}
        pod = {"metadata": {"uid": "pod"}, "status": {"containerStatuses": [status]}}
        spawner.pod_reflector = SimpleNamespace(pods={"jupyter/jupyter-alice": pod})
        return spawner

    async def record(self, source, exit_code, reason):
        spawner = self.make_spawner(source, exit_code, reason)
        await spawner._record_oom_from_pod_reflector()
        await spawner._record_oom_from_pod_reflector()
        return spawner.workspace_stop_reason, spawner._emit_oom_metric.call_count

    async def test_forced_stop_is_not_out_of_memory(self):
        for source in ("state", "lastState"):
            for reason in ("Error", None):
                with self.subTest(source=source, reason=reason):
                    self.assertEqual(await self.record(source, 137, reason), ("interrupted", 0))

    async def test_kubernetes_oom_kill_is_reported(self):
        for source in ("state", "lastState"):
            for exit_code in (137, 1):
                with self.subTest(source=source, exit_code=exit_code):
                    self.assertEqual(await self.record(source, exit_code, "OOMKilled"), ("memory", 1))

    async def test_other_terminations_and_sidecars_do_not_set_warnings(self):
        for reason in ("Completed", "Unknown", "NotOOMKilled"):
            self.assertEqual(await self.record("state", 0, reason), (None, 0))
        spawner = self.make_spawner()
        pod = next(iter(spawner.pod_reflector.pods.values()))
        pod["status"]["containerStatuses"][0]["name"] = "sidecar"
        await spawner._record_oom_from_pod_reflector()
        self.assertIsNone(spawner.workspace_stop_reason)
        spawner._emit_oom_metric.assert_not_called()

    async def test_stop_survives_hub_restart_and_failed_launch_then_clears_on_success(self):
        original = self.make_spawner()
        original.workspace_launch = "Previous desktop"
        await original._record_oom_from_pod_reflector()
        original.clear_state()
        restored = self.make_spawner()
        restored.load_state(original.get_state())
        self.assertEqual(restored.workspace_stop_reason, "memory")
        self.assertTrue(restored.get_state()["last_session_oom"])
        await restored._record_oom_from_pod_reflector()
        restored._emit_oom_metric.assert_not_called()
        restored.fail_start = True
        with self.assertRaisesRegex(RuntimeError, "launch failed"):
            await restored.start()
        self.assertEqual(restored.workspace_stop_reason, "memory")
        self.assertEqual(restored.workspace_launch, "Previous desktop")
        restored.fail_start = False
        restored.user_options = {"image": "lab"}
        restored._load_profile("small", [{
            "slug": "small", "display_name": "Small",
            "profile_options": {"image": {"choices": {"lab": {
                "display_name": "Lab", "kubespawner_override": {"image": "private-image"},
            }}}},
            "kubespawner_override": {"extra_resource_limits": {"cpu": "4", "memory": "8G"}},
        }])
        self.assertEqual(await restored.start(), "ready")
        self.assertIsNone(restored.workspace_stop_reason)
        self.assertFalse(restored.get_state()["last_session_oom"])
        self.assertEqual(restored.get_state()["workspace_launch"], "Lab · Small · 4 CPU / 8G memory")
        self.assertNotIn("private-image", str(restored.get_state()))

    async def test_interruption_can_be_confirmed_after_restore_without_a_pod_id(self):
        original = self.make_spawner(reason="Error")
        await original._record_oom_from_pod_reflector()
        restored = self.make_spawner()
        restored.load_state(original.get_state())
        self.assertFalse(restored.get_state()["last_session_oom"])
        self.assertEqual(restored.workspace_stop_reason, "interrupted")
        await restored._record_oom_from_pod_reflector()
        self.assertEqual(restored.workspace_stop_reason, "memory")
        restored._emit_oom_metric.assert_called_once()

    def test_classifies_legacy_state_conservatively(self):
        for key, reason in ((None, "interrupted"), ("pod:0:time:Error:137", "interrupted"),
                            ("pod:0:12:00:00Z:OOMKilled:137", "memory")):
            spawner = self.make_spawner()
            spawner.load_state({"last_session_oom": True, "last_seen_oom_key": key})
            self.assertEqual(spawner.workspace_stop_reason, reason)
        spawner.load_state({"workspace_stop_reason": "<invalid>"})
        self.assertIsNone(spawner.workspace_stop_reason)


if __name__ == "__main__":
    unittest.main()
