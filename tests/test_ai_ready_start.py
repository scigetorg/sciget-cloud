#!/usr/bin/env python3
"""Unit tests for AI Ready launcher Airflow migration recovery and state directory resolution."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock


def _load_start_module():
    stubbed = []
    if "cryptography" not in sys.modules:
        crypto = types.ModuleType("cryptography")
        fernet = types.ModuleType("cryptography.fernet")
        fernet.Fernet = object
        crypto.fernet = fernet
        sys.modules["cryptography"] = crypto
        sys.modules["cryptography.fernet"] = fernet
        stubbed.extend(["cryptography", "cryptography.fernet"])
    if "psycopg2" not in sys.modules:
        pg = types.ModuleType("psycopg2")
        pg_sql = types.ModuleType("psycopg2.sql")

        class _SQL:
            def __init__(self, template):
                self.template = template

            def format(self, *args):
                return self.template.format(*args)

        class _Identifier:
            def __init__(self, name):
                self.name = name

            def __str__(self):
                return f'"{self.name}"'

        pg_sql.SQL = _SQL
        pg_sql.Identifier = _Identifier
        pg.sql = pg_sql
        pg.OperationalError = RuntimeError
        pg.connect = mock.MagicMock()
        sys.modules["psycopg2"] = pg
        sys.modules["psycopg2.sql"] = pg_sql
        stubbed.extend(["psycopg2", "psycopg2.sql"])

    path = Path(__file__).resolve().parents[1] / "images/ai-ready/start.py"
    spec = importlib.util.spec_from_file_location("ai_ready_start", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


start = _load_start_module()


class AiReadyStartTests(unittest.TestCase):
    def test_resolve_state_dir_defaults_and_respects_override(self) -> None:
        home = Path("/home/jovyan")
        self.assertEqual(start.resolve_state_dir(home, {}), home / ".ai-ready")
        self.assertEqual(start.resolve_state_dir(home, {"AI_READY_STATE_DIR": "   "}), home / ".ai-ready")
        self.assertEqual(
            start.resolve_state_dir(home, {"AI_READY_STATE_DIR": "/home/jovyan/.ai-ready-alt"}),
            Path("/home/jovyan/.ai-ready-alt"),
        )
        self.assertEqual(
            start.resolve_state_dir(home, {"AI_READY_STATE_DIR": "~/custom"}),
            Path("~/custom").expanduser(),
        )

    def test_migrate_succeeds_without_resetting_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            marker = state / "airflow-variables-imported"
            marker.touch()
            with mock.patch.object(
                start.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["airflow", "db", "migrate"], 0, "ok\n"),
            ) as run_mock, mock.patch.object(start, "reset_airflow_database") as reset_mock:
                start.migrate_airflow_database({}, "secret", state, airflow="/bin/airflow")
            self.assertEqual(run_mock.call_count, 1)
            reset_mock.assert_not_called()
            self.assertTrue(marker.exists())

    def test_migrate_resets_only_airflow_db_on_unknown_revision(self) -> None:
        for err_output in (
            "alembic.util.exc.CommandError: Can't locate revision identified by 'b4f1a7d2c903'\n",
            "alembic.script.revision.ResolutionError: No such revision or branch 'b4f1a7d2c903'\n",
        ):
            with self.subTest(err_output=err_output.strip()), tempfile.TemporaryDirectory() as tmp:
                state = Path(tmp)
                first = subprocess.CompletedProcess(["/bin/airflow", "db", "migrate"], 1, err_output)
                second = subprocess.CompletedProcess(["/bin/airflow", "db", "migrate"], 0, "")
                with mock.patch.object(start.subprocess, "run", side_effect=[first, second]) as run_mock, \
                     mock.patch.object(start, "reset_airflow_database") as reset_mock:
                    start.migrate_airflow_database({"A": "1"}, "pw", state, airflow="/bin/airflow")
                self.assertEqual(run_mock.call_count, 2)
                reset_mock.assert_called_once_with("pw", state)

    def test_migrate_reraises_non_revision_failures_without_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            failed = subprocess.CompletedProcess(
                ["/bin/airflow", "db", "migrate"],
                1,
                "sqlalchemy.exc.OperationalError: connection refused\n",
            )
            with mock.patch.object(start.subprocess, "run", return_value=failed), \
                 mock.patch.object(start, "reset_airflow_database") as reset_mock:
                with self.assertRaises(subprocess.CalledProcessError):
                    start.migrate_airflow_database({}, "pw", state, airflow="/bin/airflow")
            reset_mock.assert_not_called()

    def test_reset_airflow_database_drops_only_airflow_and_clears_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            marker = state / "airflow-variables-imported"
            marker.touch()
            executed = []

            class FakeCursor:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def execute(self, query, params=None):
                    executed.append((str(query), params))

            class FakeConn:
                autocommit = False
                closed = False

                def cursor(self):
                    return FakeCursor()

                def close(self):
                    self.closed = True

            conn = FakeConn()
            with mock.patch.object(start.psycopg2, "connect", return_value=conn):
                start.reset_airflow_database("pw", state)

            self.assertTrue(conn.autocommit)
            self.assertTrue(conn.closed)
            self.assertFalse(marker.exists())
            self.assertEqual(len(executed), 3)
            self.assertIn("pg_terminate_backend", executed[0][0])
            self.assertEqual(executed[0][1], ("airflow",))
            self.assertIn("DROP DATABASE IF EXISTS", executed[1][0])
            self.assertIn("airflow", executed[1][0])
            self.assertNotIn("mlflow", executed[1][0])
            self.assertIn("CREATE DATABASE", executed[2][0])
            self.assertIn("airflow", executed[2][0])

            # Connection must still be closed in finally when cursor.execute raises.
            marker.touch()

            class FailingCursor(FakeCursor):
                def execute(self, query, params=None):
                    raise RuntimeError("drop failed")

            class FailingConn(FakeConn):
                def cursor(self):
                    return FailingCursor()

            failing_conn = FailingConn()
            with mock.patch.object(start.psycopg2, "connect", return_value=failing_conn):
                with self.assertRaisesRegex(RuntimeError, "drop failed"):
                    start.reset_airflow_database("pw", state)
            self.assertTrue(failing_conn.closed)
            self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()
