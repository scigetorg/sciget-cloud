"""Unit and Helm render tests for JupyterHub SQLite database backups."""
import fcntl
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "charts/jupyter/files"))
import backup_hub_db


def _make_sqlite(path: Path, table: str, value: str, *, wal: bool = False):
    conn = sqlite3.connect(str(path))
    try:
        if wal:
            conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(f"CREATE TABLE IF NOT EXISTS {table} (v TEXT)")
        conn.execute(f"DELETE FROM {table}")
        conn.execute(f"INSERT INTO {table} (v) VALUES (?)", (value,))
        conn.commit()
    finally:
        conn.close()


def _read_sqlite(path: Path, table: str) -> str:
    conn = sqlite3.connect(str(path))
    try:
        return conn.execute(f"SELECT v FROM {table}").fetchone()[0]
    finally:
        conn.close()


class HubDbBackupTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = root / "hub"
        self.dest = root / "backup"
        self.src.mkdir()
        self.dest.mkdir()
        _make_sqlite(self.src / "jupyterhub.sqlite", "state", "hub-v1", wal=True)
        _make_sqlite(self.src / "user-approval.sqlite3", "approvals", "approved-v1")

    def test_online_backup_verify_and_restore(self):
        stamp, dbs = backup_hub_db.backup_all(str(self.src), str(self.dest), stamp="2026-01-01T020000Z")
        self.assertEqual(stamp, "2026-01-01T020000Z")
        self.assertEqual(dbs, ["jupyterhub.sqlite", "user-approval.sqlite3"])
        self.assertEqual(backup_hub_db.verify_backup(str(self.dest)), (stamp, dbs))

        # Mutate live DBs and also leave a stale rollback -journal sidecar to
        # verify restore deletes -journal and preserves sidecars in pre-restore-*.
        _make_sqlite(self.src / "jupyterhub.sqlite", "state", "hub-broken", wal=True)
        _make_sqlite(self.src / "user-approval.sqlite3", "approvals", "approval-broken")
        (self.src / "user-approval.sqlite3-journal").write_bytes(b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7" + b"\x00" * 512)
        backup_hub_db.restore_backup(str(self.src), str(self.dest), stamp="2026-01-02T000000Z")
        self.assertEqual(_read_sqlite(self.src / "jupyterhub.sqlite", "state"), "hub-v1")
        self.assertEqual(_read_sqlite(self.src / "user-approval.sqlite3", "approvals"), "approved-v1")
        self.assertFalse((self.src / "user-approval.sqlite3-journal").exists())
        self.assertTrue((self.dest / "pre-restore-2026-01-02T000000Z" / "jupyterhub.sqlite").is_file())
        self.assertTrue((self.dest / "pre-restore-2026-01-02T000000Z" / "user-approval.sqlite3-journal").is_file())

    def test_verify_detects_corrupted_sqlite_backup(self):
        backup_hub_db.backup_all(str(self.src), str(self.dest), stamp="2026-01-01T020000Z")
        (self.dest / "2026-01-01T020000Z" / "jupyterhub.sqlite").write_bytes(b"corrupted-not-sqlite")
        with self.assertRaises(backup_hub_db.HubBackupError):
            backup_hub_db.verify_backup(str(self.dest))

    def test_empty_source_fails_closed(self):
        empty = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with self.assertRaises(backup_hub_db.HubBackupError):
            backup_hub_db.backup_all(str(empty), str(self.dest), stamp="2026-01-01T020000Z")

    def test_gfs_retention_prunes_intermediate_versions(self):
        for stamp in (
            "2026-01-20T020000Z",
            "2026-02-10T020000Z",
            "2026-02-25T020000Z",
            "2026-03-10T020000Z",
        ):
            backup_hub_db.backup_all(
                str(self.src), str(self.dest),
                keep_daily=1, keep_weekly=0, keep_monthly=3, stamp=stamp,
            )
        self.assertEqual(
            backup_hub_db.versions(str(self.dest)),
            ["2026-01-20T020000Z", "2026-02-25T020000Z", "2026-03-10T020000Z"],
        )

    def test_concurrent_lock_rejects_overlap(self):
        lock_path = self.dest / backup_hub_db.LOCK_FILE
        with open(lock_path, "a+b") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                with self.assertRaises(backup_hub_db.HubBackupError):
                    backup_hub_db.backup_all(str(self.src), str(self.dest), stamp="2026-01-01T020000Z")
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def test_helm_template_hub_db_backup_opt_in_and_hardened(self):
        disabled = subprocess.check_output(
            ["helm", "template", "jupyter", str(ROOT / "charts/jupyter"), "-n", "jupyter"],
            text=True,
        )
        disabled_docs = [d for d in yaml.safe_load_all(disabled) if d]
        self.assertFalse(any(d.get("metadata", {}).get("name") == "hub-db-backup" for d in disabled_docs))

        enabled = subprocess.check_output(
            [
                "helm", "template", "jupyter", str(ROOT / "charts/jupyter"), "-n", "jupyter",
                "--set", "hubDbBackup.enabled=true",
                "--set", "hubDbBackup.size=8Gi",
                "--set", "hubDbBackup.keepWeekly=0",
                "--set", "hubDbBackup.keepMonthly=0",
            ],
            text=True,
        )
        docs = [d for d in yaml.safe_load_all(enabled) if d]
        pvc = next(d for d in docs if d["kind"] == "PersistentVolumeClaim" and d["metadata"]["name"] == "hub-db-backup")
        self.assertEqual(pvc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"], "Prune=false,Delete=false")
        self.assertEqual(pvc["spec"]["resources"]["requests"]["storage"], "8Gi")

        cj = next(d for d in docs if d["kind"] == "CronJob" and d["metadata"]["name"] == "hub-db-backup")
        pod = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        self.assertIs(pod["automountServiceAccountToken"], False)
        self.assertIs(pod["securityContext"]["runAsNonRoot"], True)
        self.assertEqual(pod["securityContext"]["runAsUser"], 1000)
        self.assertTrue(any(t.get("key") == "hub.jupyter.org/dedicated" for t in pod.get("tolerations", [])))
        ct = pod["containers"][0]
        self.assertIn("@sha256:", ct["image"])
        self.assertIn("--keep-weekly=0", ct["command"])
        self.assertIn("--keep-monthly=0", ct["command"])
        self.assertIs(ct["securityContext"]["allowPrivilegeEscalation"], False)
        self.assertIs(ct["securityContext"]["readOnlyRootFilesystem"], True)
        self.assertEqual(ct["securityContext"]["capabilities"]["drop"], ["ALL"])

    def test_restore_hub_db_script_guards_argocd_and_replicas(self):
        import json
        import os

        stub_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        state_file = stub_dir / "state.json"
        created_jobs = stub_dir / "created.jsonl"
        kubectl = stub_dir / "kubectl"
        kubectl.write_text(
            '#!/usr/bin/env python3\n'
            'import json, sys\n'
            'state = json.load(open(' + repr(str(state_file)) + '))\n'
            'args = sys.argv[1:]\n'
            'if args[:3] == ["get", "nodes", "-o"]:\n'
            '    print("node/cluster-worker-1")\n'
            'elif "application.argoproj.io" in args:\n'
            '    print(state["argo_auto"])\n'
            'elif "deploy" in args and "hub" in args:\n'
            '    print(state["replicas"])\n'
            'elif "pods" in args and "-o" in args and "json" in args:\n'
            '    print(json.dumps({"items": state["pods"]}))\n'
            'elif "cronjob" in args and "hub-db-backup" in args:\n'
            '    print(json.dumps({"spec": {"jobTemplate": {"spec": {"template": {"spec": {\n'
            '        "affinity": {"podAffinity": {}},\n'
            '        "volumes": [{"name": "hub-db"}, {"name": "backup"}],\n'
            '        "containers": [{"command": [], "volumeMounts": [{"name": "hub-db"}, {"name": "backup"}]}]\n'
            '    }}}}}}))\n'
            'elif "create" in args:\n'
            '    with open(' + repr(str(created_jobs)) + ', "a") as fh:\n'
            '        fh.write(sys.stdin.read().strip() + "\\n")\n'
            'elif "get" in args and "job" in args:\n'
            '    print("Complete ")\n'
            'elif "logs" in args:\n'
            '    print("ok")\n'
        )
        kubectl.chmod(0o755)
        env = dict(os.environ, PATH=f'{stub_dir}:{os.environ["PATH"]}')
        script = str(ROOT / "scripts/restore_hub_db_backup.sh")

        # 1. Refuses restore when ArgoCD automated sync is still enabled.
        state_file.write_text(json.dumps({"argo_auto": '{"selfHeal":true}', "replicas": "0", "pods": []}))
        res = subprocess.run([script], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertIn("automated sync", res.stderr)

        # 2. Refuses restore when deploy/hub replicas != 0.
        state_file.write_text(json.dumps({"argo_auto": "", "replicas": "1", "pods": []}))
        res = subprocess.run([script], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertIn("spec.replicas=1", res.stderr)

        # 3. Refuses conflicting modes.
        res = subprocess.run([script, "--list", "--verify"], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)

        # 4. Succeeds for --list, --verify, and restore (including pre-restore-*) when paused & scaled to 0.
        state_file.write_text(json.dumps({"argo_auto": "", "replicas": "0", "pods": []}))
        for argv in (
            [script, "--list"],
            [script, "--verify"],
            [script, "pre-restore-2026-01-02T000000Z"],
        ):
            res = subprocess.run(argv, env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{argv} failed: {res.stderr}")

        jobs = [json.loads(line) for line in created_jobs.read_text().splitlines()]
        self.assertEqual(len(jobs), 3)
        # --list and --verify drop both affinity and hub-db mount so they run even at replicas=0.
        for idx in (0, 1):
            pod_spec = jobs[idx]["spec"]["template"]["spec"]
            self.assertNotIn("affinity", pod_spec)
            self.assertEqual([v["name"] for v in pod_spec["volumes"]], ["backup"])
        # restore keeps hub-db + backup mounts and drops affinity.
        restore_pod = jobs[2]["spec"]["template"]["spec"]
        self.assertNotIn("affinity", restore_pod)
        self.assertEqual([v["name"] for v in restore_pod["volumes"]], ["hub-db", "backup"])
        self.assertEqual(restore_pod["containers"][0]["command"][-1], "pre-restore-2026-01-02T000000Z")


if __name__ == "__main__":
    unittest.main()
