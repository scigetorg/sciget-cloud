"""A notebook that was killed is reported as out of memory only when Kubernetes says so."""

import ast
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

VALUES = Path(__file__).resolve().parents[1] / "values.yaml"


def spawner_class():
    values = yaml.safe_load(VALUES.read_text(encoding="utf-8"))
    tree = ast.parse(values["jupyterhub"]["hub"]["extraConfig"]["friendly-errors"])
    method = next(node for node in ast.walk(tree)
                  if isinstance(node, ast.AsyncFunctionDef) and node.name == "_record_oom_from_pod_reflector")
    namespace = {}
    exec(compile(ast.Module(body=[method], type_ignores=[]), str(VALUES), "exec"), namespace)
    return type("ConfiguredSpawner", (), {method.name: namespace[method.name]})


class OomDetectionTests(unittest.IsolatedAsyncioTestCase):
    async def record(self, source, exit_code, reason):
        spawner = spawner_class()()
        spawner.namespace, spawner.pod_name = "jupyter", "jupyter-alice"
        spawner.user, spawner.log = SimpleNamespace(name="alice"), mock.Mock()
        spawner._start_watching_pods = mock.AsyncMock()
        spawner._emit_oom_metric = mock.Mock()
        terminated = {"exitCode": exit_code, "reason": reason, "finishedAt": "2027-01-01T00:00:00Z"}
        status = {"name": "notebook", "restartCount": 0, source: {"terminated": terminated}}
        pod = {"status": {"containerStatuses": [status]}}
        spawner.pod_reflector = SimpleNamespace(pods={"jupyter/jupyter-alice": pod})
        await spawner._record_oom_from_pod_reflector()
        return getattr(spawner, "_last_session_oom", False), spawner._emit_oom_metric.call_count

    async def test_forced_stop_is_not_out_of_memory(self):
        for source in ("state", "lastState"):
            for reason in ("Error", None):
                with self.subTest(source=source, reason=reason):
                    self.assertEqual(await self.record(source, 137, reason), (False, 0))

    async def test_kubernetes_oom_kill_is_reported(self):
        for source in ("state", "lastState"):
            for exit_code in (137, 1):
                with self.subTest(source=source, exit_code=exit_code):
                    self.assertEqual(await self.record(source, exit_code, "OOMKilled"), (True, 1))


if __name__ == "__main__":
    unittest.main()
