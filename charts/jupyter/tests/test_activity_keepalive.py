"""Tests for the notebook activity keepalive."""

from __future__ import annotations

import asyncio
import json
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
CHART = ROOT / "charts/jupyter"
sys.path.insert(0, str(CHART / "files"))

import sciget_keepalive  # noqa: E402

NOW = datetime(2030, 1, 2, 12, 0, tzinfo=timezone.utc)
DAY = 24 * 3600
KEEPALIVE_DIR = "/etc/sciget/jupyter-activity-keepalive"
POLICY_DIR = "/etc/sciget/jupyter-download-policy"


class ProbeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.env = {
            "JUPYTER_DATA_DIR": str(self.root / "data"),
            "NEURODESKTOP_T3_CODE_HOME": str(self.root / "t3"),
        }
        self.scheduler_db = self.root / "data/scheduler.sqlite"
        self.t3_db = self.root / "t3/userdata/statev2.sqlite"
        for path in (self.scheduler_db, self.t3_db):
            path.parent.mkdir(parents=True)

    def execute(self, path, sql, params=()):
        db = sqlite3.connect(path)
        with db:
            db.execute(sql, params)
        db.close()

    def add_job(self, status="IN_PROGRESS", age=timedelta(hours=1)):
        self.execute(self.scheduler_db, "CREATE TABLE IF NOT EXISTS jobs (status TEXT, start_time INTEGER)")
        start = int((NOW - age).timestamp() * 1000)
        self.execute(self.scheduler_db, "INSERT INTO jobs VALUES (?, ?)", (status, start))

    def add_run(self, status="running", age=timedelta(hours=1), deleted_at=None):
        self.execute(self.t3_db, "CREATE TABLE IF NOT EXISTS orchestration_v2_projection_runs "
                                 "(thread_id TEXT, status TEXT, requested_at TEXT)")
        self.execute(self.t3_db, "CREATE TABLE IF NOT EXISTS orchestration_v2_projection_threads "
                                 "(thread_id TEXT, deleted_at TEXT)")
        requested = (NOW - age).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        self.execute(self.t3_db, "INSERT INTO orchestration_v2_projection_threads VALUES ('t', ?)",
                     (deleted_at,))
        self.execute(self.t3_db, "INSERT INTO orchestration_v2_projection_runs VALUES ('t', ?, ?)",
                     (status, requested))

    def busy(self):
        return sciget_keepalive.busy_sources(NOW, DAY, self.env)

    def test_recent_work_is_busy(self):
        self.add_job()
        self.assertEqual(self.busy(), ("jupyter-scheduler",))
        for status in ("preparing", "starting", "running", "waiting"):
            with self.subTest(status=status):
                self.t3_db.unlink(missing_ok=True)
                self.add_run(status=status)
                self.assertEqual(self.busy(), ("jupyter-scheduler", "scigent"))

    def test_finished_expired_or_future_work_is_idle(self):
        self.add_job(status="COMPLETED")
        self.add_job(age=timedelta(hours=25))
        self.add_job(age=timedelta(days=-2))
        self.add_run(status="completed")
        self.add_run(age=timedelta(hours=25))
        self.add_run(age=timedelta(days=-2))
        self.assertEqual(self.busy(), ())

    def test_t3code_home_env_var_and_tilde_expansion(self):
        self.add_run()
        env = {
            "JUPYTER_DATA_DIR": str(self.root / "data"),
            "T3CODE_HOME": str(self.root / "t3"),
            "NEURODESKTOP_T3_CODE_HOME": str(self.root / "missing"),
        }
        self.assertEqual(sciget_keepalive.busy_sources(NOW, DAY, env), ("scigent",))
        tilde_env = {
            "JUPYTER_DATA_DIR": str(self.root / "data"),
            "T3CODE_HOME": "~/t3",
            "HOME": str(self.root),
        }
        self.assertEqual(sciget_keepalive.busy_sources(NOW, DAY, tilde_env), ("scigent",))

    def test_queued_run_is_idle(self):
        self.add_run(status="queued")
        self.assertEqual(self.busy(), ())

    def test_scigent_probe_uses_the_recovery_index(self):
        self.add_run()
        self.execute(self.t3_db, "CREATE INDEX orchestration_v2_projection_runs_recovery_idx "
                                 "ON orchestration_v2_projection_runs(status, thread_id) "
                                 "WHERE status IN ('queued', 'preparing', 'starting', 'running', 'waiting')")
        statements = []
        real_connect = sqlite3.connect

        def connect(*args, **kwargs):
            db = real_connect(*args, **kwargs)
            db.set_trace_callback(statements.append)
            return db

        with mock.patch.object(sqlite3, "connect", connect):
            self.assertEqual(self.busy(), ("scigent",))
        query = next(s for s in statements if "projection_runs" in s)
        db = real_connect(self.t3_db)
        plan = " ".join(row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query))
        db.close()
        self.assertIn("orchestration_v2_projection_runs_recovery_idx", plan)

    def test_run_on_a_deleted_thread_is_idle(self):
        self.add_run(deleted_at="2030-01-02T11:30:00.000Z")
        self.assertEqual(self.busy(), ())

    def test_missing_database_is_idle_and_is_not_created(self):
        self.assertEqual(self.busy(), ())
        self.assertFalse(self.scheduler_db.exists())
        self.assertFalse(self.t3_db.exists())

    def test_missing_table_is_idle(self):
        for path in (self.scheduler_db, self.t3_db):
            self.execute(path, "CREATE TABLE unrelated (x)")
        self.assertEqual(self.busy(), ())

    def test_file_that_is_not_a_database_is_idle(self):
        for path in (self.scheduler_db, self.t3_db):
            path.write_bytes(b"not a database" * 100)
        self.assertEqual(self.busy(), ())

    def test_locked_database_is_idle(self):
        self.add_job()
        lock = sqlite3.connect(self.scheduler_db)
        self.addCleanup(lock.close)
        lock.execute("BEGIN EXCLUSIVE")
        self.assertEqual(self.busy(), ())

    def poll_once(self, started):
        app = types.SimpleNamespace(
            web_app=types.SimpleNamespace(settings={"started": started}),
            log=mock.Mock(),
        )
        poll = sciget_keepalive.make_poll(app, {"maxHours": 24, "pollSeconds": 60}, lambda: NOW)
        with mock.patch.dict("os.environ", self.env):
            asyncio.run(poll())
        return app.web_app.settings

    def test_poll_reports_activity_while_work_runs(self):
        self.add_job(age=timedelta(minutes=30))
        settings = self.poll_once(started=NOW - timedelta(hours=2))
        self.assertEqual(settings["sciget_keepalive_last_activity"], NOW)
        self.assertIsNotNone(settings["sciget_keepalive_last_activity"].tzinfo)

    def test_poll_ignores_work_left_over_from_an_earlier_server(self):
        self.add_job(age=timedelta(hours=3))
        self.add_run(age=timedelta(hours=3))
        settings = self.poll_once(started=NOW - timedelta(hours=1))
        self.assertNotIn("sciget_keepalive_last_activity", settings)

    def test_poll_reports_nothing_when_idle(self):
        settings = self.poll_once(started=NOW - timedelta(hours=2))
        self.assertNotIn("sciget_keepalive_last_activity", settings)

    def test_invalid_settings_fall_back_to_defaults(self):
        path = self.root / "keepalive.json"
        defaults = {"maxHours": 168, "pollSeconds": 60}
        self.assertEqual(sciget_keepalive.load_settings(path), defaults)
        for text in ("{", "[]", '{"maxHours": 0, "pollSeconds": "5"}',
                     '{"maxHours": Infinity, "pollSeconds": true}'):
            with self.subTest(text=text):
                path.write_text(text)
                self.assertEqual(sciget_keepalive.load_settings(path), defaults)
        path.write_text('{"maxHours": 2, "pollSeconds": 30}')
        self.assertEqual(sciget_keepalive.load_settings(path), {"maxHours": 2, "pollSeconds": 30})


class PodHookTest(unittest.TestCase):
    def spawn(self, config, env=()):
        values = yaml.safe_load((CHART / "values.yaml").read_text())
        code = values["jupyterhub"]["hub"]["extraConfig"]["omop-mounts"]
        fake = types.ModuleType("kubernetes_asyncio")
        fake.client = types.SimpleNamespace(**{
            name: types.SimpleNamespace
            for name in ("V1Volume", "V1ConfigMapVolumeSource", "V1VolumeMount", "V1EnvVar")
        })
        c = types.SimpleNamespace(KubeSpawner=types.SimpleNamespace(modify_pod_hook=None))
        notebook = types.SimpleNamespace(
            name="notebook", image="registry.example.org/notebook:1", volume_mounts=[],
            env=[types.SimpleNamespace(name=name, value=value) for name, value in env],
        )
        pod = types.SimpleNamespace(
            metadata=types.SimpleNamespace(labels={}),
            spec=types.SimpleNamespace(containers=[notebook], init_containers=[], volumes=[]),
        )
        with mock.patch.dict(sys.modules, {"kubernetes_asyncio": fake}):
            exec(compile(code, "omop-mounts", "exec"), {"c": c, "get_config": config.get})
            if c.KubeSpawner.modify_pod_hook:
                pod = asyncio.run(c.KubeSpawner.modify_pod_hook(None, pod))
        notebook = pod.spec.containers[0]
        return (
            {v.name: (v.config_map.name, getattr(v.config_map, "optional", None)) for v in pod.spec.volumes},
            {m.name: (m.mount_path, m.read_only) for m in notebook.volume_mounts},
            {e.name: e.value for e in notebook.env},
        )

    def test_enabled_mounts_the_extension_and_sets_the_config_path(self):
        volumes, mounts, env = self.spawn({"custom.activityKeepalive": {"enabled": True}})
        # Optional, so a missing ConfigMap cannot block spawns.
        self.assertEqual(volumes, {"activity-keepalive": ("jupyter-activity-keepalive", True)})
        self.assertEqual(mounts, {"activity-keepalive": (KEEPALIVE_DIR, True)})
        self.assertEqual(env, {"JUPYTER_CONFIG_PATH": KEEPALIVE_DIR})

    def test_composes_with_download_blocking_and_keeps_an_existing_path(self):
        volumes, mounts, env = self.spawn(
            {
                "custom.activityKeepalive": {"enabled": True},
                "custom.disableDownloadUI": {"enabled": True, "blockFileRoutes": True},
            },
            env=[("JUPYTER_CONFIG_PATH", "/opt/site-config")],
        )
        self.assertIn("activity-keepalive", volumes)
        self.assertIn("download-policy", volumes)
        self.assertEqual(mounts["download-policy"], (POLICY_DIR, True))
        self.assertEqual(env["JUPYTER_CONFIG_PATH"].split(":"),
                         [KEEPALIVE_DIR, POLICY_DIR, "/opt/site-config"])

    def test_disabled_leaves_the_pod_unchanged(self):
        for config in ({}, {"custom.activityKeepalive": {"enabled": False}}):
            self.assertEqual(self.spawn(config, env=[("KEEP", "1")]), ({}, {}, {"KEEP": "1"}))


@unittest.skipUnless(shutil.which("helm"), "helm binary not available on PATH")
class HelmRenderTest(unittest.TestCase):
    def helm(self, *args):
        return subprocess.run(["helm", "template", *args], cwd=ROOT, capture_output=True,
                              text=True, check=False)

    def docs(self, *args):
        result = self.helm(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return [doc for doc in yaml.safe_load_all(result.stdout) if doc]

    def configmaps(self, *args):
        return [d for d in self.docs("jupyter", "charts/jupyter", "-n", "jupyter", *args)
                if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "jupyter-activity-keepalive"]

    def apps_args(self, *args):
        example = ROOT / "examples/openstack-magnum"
        files = [arg for name in ("config", "org", "server", "alerts")
                 for arg in ("-f", str(example / f"{name}.yaml"))]
        return ["apps", "charts/apps", "-n", "argo", *files, *args]

    def child_values(self, *args):
        app = next(d for d in self.docs(*self.apps_args(*args)) if d["metadata"]["name"] == "jupyter")
        return yaml.safe_load(next(s["helm"]["values"] for s in app["spec"]["sources"]
                                   if s.get("path") == "charts/jupyter"))

    def test_configmap_is_on_by_default_and_carries_the_settings(self):
        self.assertEqual(self.configmaps("--set", "activityKeepalive.enabled=false"), [])
        configmap, = self.configmaps()
        self.assertEqual(json.loads(configmap["data"]["keepalive.json"]),
                         {"maxHours": 168, "pollSeconds": 60})
        configmap, = self.configmaps("--set", "activityKeepalive.maxHours=6,"
                                              "activityKeepalive.pollSeconds=30")
        data = configmap["data"]
        self.assertEqual(json.loads(data["keepalive.json"]), {"maxHours": 6, "pollSeconds": 30})
        self.assertEqual(data["sciget_keepalive.py"].strip(),
                         (CHART / "files/sciget_keepalive.py").read_text().strip())
        self.assertIn("jpserver_extensions.update", data["jupyter_server_config.py"])

    def test_apps_chart_passes_the_settings_to_the_chart_and_the_hub(self):
        values = self.child_values()
        self.assertEqual(values["activityKeepalive"], {"enabled": True})
        self.assertEqual(values["jupyterhub"]["custom"]["activityKeepalive"], {"enabled": True})
        values = self.child_values("--set", "jupyter.activityKeepalive.maxHours=6")
        self.assertEqual(values["activityKeepalive"], {"enabled": True, "maxHours": 6})
        values = self.child_values("--set", "jupyter.activityKeepalive.enabled=false")
        self.assertEqual(values["activityKeepalive"], {"enabled": False})
        self.assertEqual(values["jupyterhub"]["custom"]["activityKeepalive"], {"enabled": False})

    def test_apps_chart_rejects_invalid_settings(self):
        for setting in ("maxHours=0", "maxHours=-1", "pollSeconds=0", "pollSeconds=soon", "enabled=yes"):
            with self.subTest(setting=setting):
                result = self.helm(*self.apps_args("--set", f"jupyter.activityKeepalive.{setting}"))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("jupyter.activityKeepalive", result.stderr)


if __name__ == "__main__":
    unittest.main()
