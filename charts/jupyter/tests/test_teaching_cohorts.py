"""Unit tests for JupyterHub teaching cohorts & scoped instructor RBAC."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import os
import pathlib
import re
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[3]
FILES_DIR = pathlib.Path(__file__).resolve().parents[1] / "files"
if str(FILES_DIR) not in sys.path:
    sys.path.insert(0, str(FILES_DIR))

import omop_oauth  # noqa: E402
import openmetadata_oauth  # noqa: E402
import teaching_cohorts  # noqa: E402
import webknossos_oauth  # noqa: E402


def make_config_obj(services=None, load_roles=None, load_groups=None, admin_access=False):
    c = types.SimpleNamespace()
    c.JupyterHub = types.SimpleNamespace(
        services=list(services or []),
        load_roles=list(load_roles or []),
        load_groups=dict(load_groups or {}),
        admin_access=admin_access,
    )
    return c


class FakeOrmUser:
    def __init__(self, name: str):
        self.name = name

    @classmethod
    def find(cls, db, name: str):
        return db.users.get(name)


class FakeOrmGroup:
    def __init__(self, name: str, users=None, properties=None, roles=None):
        self.name = name
        self.users = list(users or [])
        self.properties = dict(properties) if properties is not None else {}
        self.roles = list(roles or [])

    @classmethod
    def find(cls, db, name: str):
        return db.groups.get(name)


class FakeOrmRole:
    def __init__(self, name: str, scopes=None, groups=None):
        self.name = name
        self.scopes = list(scopes or [])
        self.groups = list(groups or [])

    @classmethod
    def find(cls, db, name: str):
        return db.roles.get(name)


class FakeDb:
    def __init__(self):
        self.users: dict[str, FakeOrmUser] = {}
        self.groups: dict[str, FakeOrmGroup] = {}
        self.roles: dict[str, FakeOrmRole] = {}
        self.commits = 0

    def add(self, obj):
        if isinstance(obj, FakeOrmUser):
            self.users[obj.name] = obj
        elif isinstance(obj, FakeOrmGroup):
            self.groups[obj.name] = obj
        elif isinstance(obj, FakeOrmRole):
            self.roles[obj.name] = obj

    def commit(self):
        self.commits += 1


class FakeSpawner:
    def __init__(self, active=True):
        self.active = active
        self.ready = active
        self.pending = False
        self.server = object() if active else None


class FakeHubUser:
    def __init__(self, name: str, spawners=None, *, fail_stops: int = 0):
        self.name = name
        self.spawners = dict(spawners or {})
        self.stopped: list[str] = []
        self._fail_stops = fail_stops

    async def stop(self, server_name: str = ""):
        if self._fail_stops > 0:
            self._fail_stops -= 1
            raise RuntimeError("transient stop failure")
        self.stopped.append(server_name)
        spawner = self.spawners.get(server_name)
        if spawner is not None:
            spawner.active = False
            spawner.ready = False
            spawner.server = None


class FakeAuthenticator:
    def __init__(self, blocked_users=None, admin_users=None):
        self.blocked_users = set(blocked_users or ())
        self.admin_users = set(admin_users or ())

    def normalize_username(self, username: str) -> str:
        return username.strip().lower()


class FakeOrmModule:
    User = FakeOrmUser
    Group = FakeOrmGroup
    Role = FakeOrmRole


def managed_props(cohort_name: str) -> dict:
    return {"managed_by": teaching_cohorts.MANAGED_BY_VALUE, "cohort": cohort_name}


class TeachingCohortsTest(unittest.TestCase):
    def test_defaults_fail_closed_and_sha256_matches(self):
        chart_dir = FILES_DIR.parent
        values = yaml.safe_load((chart_dir / "values.yaml").read_text(encoding="utf-8"))
        self.assertIs(values["teachingCohorts"]["enabled"], False)
        self.assertIs(values["jupyterhub"]["custom"]["teachingCohorts"]["enabled"], False)
        self.assertIs(values["jupyterhub"]["hub"]["config"]["JupyterHub"]["admin_access"], False)

        module_bytes = (FILES_DIR / "teaching_cohorts.py").read_bytes()
        expected = hashlib.sha256(module_bytes).hexdigest()[:12]
        values_text = (chart_dir / "values.yaml").read_text(encoding="utf-8")
        match = re.search(r'teachingCohortsModuleSha256:\s*"([0-9a-f]{12})"', values_text)
        self.assertIsNotNone(match, "teachingCohortsModuleSha256 missing from values.yaml")
        self.assertEqual(match.group(1), expected)

    def test_noop_when_disabled(self):
        c = make_config_obj(
            load_roles=[{"name": "prometheus", "scopes": ["read:metrics"]}],
            load_groups={"staff": ["ops"]},
        )
        res = teaching_cohorts.install(c, lambda key, default=None: {"enabled": False})
        self.assertEqual(res, [])
        self.assertEqual(len(c.JupyterHub.load_roles), 1)
        self.assertEqual(c.JupyterHub.load_groups, {"staff": ["ops"]})
        self.assertIs(c.JupyterHub.admin_access, False)

    def test_refuses_global_admin_access(self):
        c = make_config_obj(admin_access=True)
        cfg = {
            "enabled": True,
            "cohorts": [{"name": "micro101", "instructors": ["prof1"], "students": ["stu1"]}],
        }
        with self.assertRaises(ValueError):
            teaching_cohorts.install(c, lambda key, default=None: cfg)

    def test_scoped_instructor_rbac_cross_cohort_isolation_and_no_load_groups_precreate(self):
        c = make_config_obj(
            load_groups={"existing-group": ["existing-user"]},
            load_roles=[{"name": "prometheus", "scopes": ["read:metrics"]}],
        )
        cfg = {
            "enabled": True,
            "cohorts": [
                {
                    "name": "bio-101",
                    "instructors": ["prof-a"],
                    "students": ["stu-a1", "stu-a2"],
                    "allowAdminServers": False,
                },
                {
                    "name": "chem-202",
                    "instructors": ["prof-b"],
                    "students": ["stu-b1"],
                    "allowAdminServers": True,
                },
            ],
        }
        teaching_cohorts.install(c, lambda key, default=None: cfg)

        self.assertIs(c.JupyterHub.admin_access, False)
        # P2-3: load_groups is NOT populated with cohort users (never pre-creates unapproved users!)
        self.assertEqual(c.JupyterHub.load_groups, {"existing-group": ["existing-user"]})

        roles_by_name = {r["name"]: r for r in c.JupyterHub.load_roles}
        self.assertIn("prometheus", roles_by_name)
        role_a = roles_by_name["cohort-bio-101-instructor"]
        role_b = roles_by_name["cohort-chem-202-instructor"]

        self.assertEqual(role_a["groups"], ["cohort-bio-101-instructors"])
        self.assertEqual(
            role_a["scopes"],
            [
                "admin-ui",
                "list:users!group=cohort-bio-101-students",
                "servers!group=cohort-bio-101-students",
                "access:servers!group=cohort-bio-101-students",
            ],
        )
        self.assertEqual(role_b["groups"], ["cohort-chem-202-instructors"])
        self.assertEqual(
            role_b["scopes"],
            [
                "admin-ui",
                "list:users!group=cohort-chem-202-students",
                "servers!group=cohort-chem-202-students",
                "access:servers!group=cohort-chem-202-students",
                "admin:servers!group=cohort-chem-202-students",
            ],
        )

        for scope in role_a["scopes"]:
            self.assertNotIn("chem-202", scope)
            self.assertNotIn("admin:servers", scope)
        for scope in role_b["scopes"]:
            self.assertNotIn("bio-101", scope)
        for role in (role_a, role_b):
            for forbidden in ("admin:users", "groups", "tokens", "admin"):
                self.assertNotIn(forbidden, role["scopes"])
                for scope in role["scopes"]:
                    self.assertFalse(scope.startswith(f"{forbidden}!"), f"Forbidden scope {scope}")

    def test_role_and_group_collision_rejected_in_install(self):
        cfg = {
            "enabled": True,
            "cohorts": [{"name": "bio-101", "instructors": ["prof-a"], "students": ["stu-a"]}],
        }
        c_role_collide = make_config_obj(
            load_roles=[{"name": "cohort-bio-101-instructor", "scopes": ["admin:users"]}]
        )
        with self.assertRaises(ValueError):
            teaching_cohorts.install(c_role_collide, lambda k, d=None: cfg if "teachingCohorts" in k else d)

        c_grp_collide = make_config_obj(
            load_groups={"cohort-bio-101-instructors": ["rogue"]}
        )
        with self.assertRaises(ValueError):
            teaching_cohorts.install(c_grp_collide, lambda k, d=None: cfg if "teachingCohorts" in k else d)

    def test_coexistence_with_omop_webknossos_and_openmetadata_oauth_roles(self):
        c = make_config_obj(
            services=[{"name": "user-cull", "api_token": "tok"}],
            load_roles=[
                {"name": "prometheus", "scopes": ["read:metrics"]},
                {"name": "user-cull", "scopes": ["list:users", "delete:servers"]},
            ],
        )
        configs = {
            "custom.webknossosOAuth": {
                "enabled": True,
                "redirectUri": "https://wk.example.org/jh-auth/callback",
            },
            "custom.openmetadataOAuth": {
                "enabled": True,
                "redirectUri": "https://om.example.org/jh-auth/callback",
            },
            "custom.omopOAuth": {
                "enabled": True,
                "redirectUri": "https://omop.example.org/jh-auth/callback",
                "roleName": "omop-trainees",
                "roleGroups": ["omop-group"],
            },
            "custom.teachingCohorts": {
                "enabled": True,
                "cohorts": [
                    {
                        "name": "micro-2026",
                        "instructors": ["dr-smith"],
                        "students": ["stu1"],
                    }
                ],
            },
        }
        get_cfg = lambda key, default=None: configs.get(key, default)
        env = {
            "WEBKNOSSOS_OAUTH_CLIENT_SECRET": "wk-secret-1234567890",
            "OPENMETADATA_OAUTH_CLIENT_SECRET": "om-secret-1234567890",
            "OMOP_OAUTH_CLIENT_SECRET": "omop-secret-1234567890",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            omop_oauth.install(c, get_cfg)
            openmetadata_oauth.install(c, get_cfg)
            teaching_cohorts.install(c, get_cfg)
            webknossos_oauth.install(c, get_cfg)

        roles_by_name = {r["name"]: r for r in c.JupyterHub.load_roles}
        self.assertEqual(
            set(roles_by_name),
            {"prometheus", "user-cull", "user", "omop-trainees", "cohort-micro-2026-instructor"},
        )
        self.assertIn("access:services!service=webknossos", roles_by_name["user"]["scopes"])
        self.assertIn("access:services!service=openmetadata", roles_by_name["user"]["scopes"])
        self.assertEqual(roles_by_name["omop-trainees"]["groups"], ["omop-group"])

    def test_validation_rejects_bad_slugs_intervals_unknown_keys_and_timestamps(self):
        bad_configs = [
            {"enabled": "true", "cohorts": []},
            {"enabled": True, "reconcileIntervalSeconds": 0, "cohorts": []},
            {"enabled": True, "reconcileIntervalSeconds": -10, "cohorts": []},
            {"enabled": True, "reconcileIntervalSeconds": True, "cohorts": []},
            {"enabled": True, "password": "secret", "cohorts": []},
            {"enabled": True, "cohorts": [{"name": "ok", "secret": "leak"}]},
            {"enabled": True, "cohorts": [{"name": "BadUpper", "instructors": [], "students": []}]},
            {"enabled": True, "cohorts": [{"name": "../escape", "instructors": [], "students": []}]},
            {"enabled": True, "cohorts": [{"name": "foo!bar", "instructors": [], "students": []}]},
            {"enabled": True, "cohorts": [{"name": "a" * 49, "instructors": [], "students": []}]},
            {
                "enabled": True,
                "cohorts": [
                    {"name": "dup", "instructors": [], "students": []},
                    {"name": "dup", "instructors": [], "students": []},
                ],
            },
            {
                "enabled": True,
                "cohorts": [{"name": "ok", "instructors": [], "students": [], "allowAdminServers": "yes"}],
            },
            {
                "enabled": True,
                "cohorts": [{"name": "ok", "instructors": [], "students": [], "expiresAt": "2026-06-01T12:00:00"}],
            },
            {
                "enabled": True,
                "cohorts": [{"name": "ok", "instructors": [], "students": [], "expiresAt": "not-a-date"}],
            },
            {
                "enabled": True,
                "cohorts": [{"name": "ok", "instructors": ["bad user"], "students": []}],
            },
        ]
        for cfg in bad_configs:
            with self.subTest(cfg=cfg):
                c = make_config_obj()
                with self.assertRaises(ValueError):
                    teaching_cohorts.install(c, lambda key, default=None: cfg if "teachingCohorts" in key else default)

    def test_blocked_and_banned_users_excluded_and_normalized(self):
        db = FakeDb()
        for uname in ("prof-keep", "prof-blocked", "stu-banned", "stu-keep"):
            db.add(FakeOrmUser(uname))

        inst_grp = FakeOrmGroup(
            "cohort-bio101-instructors",
            [db.users["prof-keep"], db.users["prof-blocked"]],
            properties=managed_props("bio101"),
        )
        stu_grp = FakeOrmGroup(
            "cohort-bio101-students",
            [db.users["stu-keep"], db.users["stu-banned"]],
            properties=managed_props("bio101"),
        )
        db.add(inst_grp)
        db.add(stu_grp)

        hub_users = {
            "prof-keep": FakeHubUser("prof-keep", {"": FakeSpawner(active=True)}),
            "prof-blocked": FakeHubUser("prof-blocked", {"": FakeSpawner(active=True)}),
            "stu-banned": FakeHubUser("stu-banned", {"": FakeSpawner(active=True)}),
            "stu-keep": FakeHubUser("stu-keep", {"": FakeSpawner(active=True)}),
        }
        # Mixed-case blocked user and mixed-case configured cohort usernames
        auth = FakeAuthenticator(blocked_users={"Prof-Blocked"})
        app = types.SimpleNamespace(db=db, users=hub_users, authenticator=auth, log=None)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "approval.sqlite3")
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE users (username TEXT PRIMARY KEY, status TEXT NOT NULL)")
            conn.execute("INSERT INTO users VALUES ('prof-keep', 'approved')")
            conn.execute("INSERT INTO users VALUES ('stu-keep', 'approved')")
            conn.execute("INSERT INTO users VALUES ('stu-banned', 'banned')")
            conn.execute("INSERT INTO users VALUES ('stu-pending', 'pending')")
            conn.commit()
            conn.close()

            cohorts = teaching_cohorts.parse_cohorts(
                {
                    "cohorts": [
                        {
                            "name": "bio101",
                            "instructors": ["Prof-Keep", "Prof-Blocked"],
                            "students": ["Stu-Keep", "Stu-Banned", "Stu-Pending", "Never-Approved"],
                        }
                    ]
                }
            )
            summary = asyncio.run(
                teaching_cohorts.reconcile_cohort_groups(
                    app,
                    cohorts,
                    stop_servers_on_revocation=True,
                    orm_module=FakeOrmModule,
                    approval_cfg={"enabled": True, "databasePath": db_path},
                )
            )

        # Blocked & banned users were removed and their servers stopped; pending/unapproved were NEVER created
        self.assertEqual([u.name for u in db.groups["cohort-bio101-instructors"].users], ["prof-keep"])
        self.assertEqual([u.name for u in db.groups["cohort-bio101-students"].users], ["stu-keep"])
        self.assertNotIn("stu-pending", db.users)
        self.assertNotIn("never-approved", db.users)
        self.assertEqual(summary["removed_users"], ["prof-blocked", "stu-banned"])
        self.assertEqual(
            sorted(summary["stopped_servers"]),
            [("prof-blocked", ""), ("stu-banned", "")],
        )

    def test_managed_group_ownership_and_unexpected_role_bindings_fail_closed(self):
        cohorts = teaching_cohorts.parse_cohorts(
            {"cohorts": [{"name": "bio101", "instructors": ["prof1"], "students": ["stu1"]}]}
        )

        # 1) Pre-existing unmanaged group (missing managed_by property) -> RuntimeError
        db1 = FakeDb()
        db1.add(FakeOrmGroup("cohort-bio101-instructors", properties={}))
        app1 = types.SimpleNamespace(db=db1, users={}, authenticator=FakeAuthenticator(), log=None)
        with self.assertRaises(RuntimeError) as ctx1:
            asyncio.run(
                teaching_cohorts.reconcile_cohort_groups(app1, cohorts, orm_module=FakeOrmModule)
            )
        self.assertIn("unmanaged", str(ctx1.exception))

        # 2) Managed group carrying an unexpected privileged role (e.g., admin) -> RuntimeError
        db2 = FakeDb()
        db2.add(
            FakeOrmGroup(
                "cohort-bio101-instructors",
                properties=managed_props("bio101"),
                roles=[FakeOrmRole("cohort-bio101-instructor"), FakeOrmRole("admin")],
            )
        )
        app2 = types.SimpleNamespace(db=db2, users={}, authenticator=FakeAuthenticator(), log=None)
        with self.assertRaises(RuntimeError) as ctx2:
            asyncio.run(
                teaching_cohorts.reconcile_cohort_groups(app2, cohorts, orm_module=FakeOrmModule)
            )
        self.assertIn("unexpected role bindings", str(ctx2.exception))

        # 3) Student group carrying any role binding -> RuntimeError
        db3 = FakeDb()
        db3.add(
            FakeOrmGroup(
                "cohort-bio101-students",
                properties=managed_props("bio101"),
                roles=[FakeOrmRole("admin")],
            )
        )
        app3 = types.SimpleNamespace(db=db3, users={}, authenticator=FakeAuthenticator(), log=None)
        with self.assertRaises(RuntimeError):
            asyncio.run(
                teaching_cohorts.reconcile_cohort_groups(app3, cohorts, orm_module=FakeOrmModule)
            )

    def test_expiry_clears_both_instructors_and_students_and_deleted_cohorts_cleaned_up(self):
        db = FakeDb()
        for uname in ("prof1", "stu1", "old-prof", "old-stu", "unmanaged-u"):
            db.add(FakeOrmUser(uname))

        # Active cohort that will expire
        inst_grp = FakeOrmGroup("cohort-bio101-instructors", [db.users["prof1"]], properties=managed_props("bio101"))
        stu_grp = FakeOrmGroup("cohort-bio101-students", [db.users["stu1"]], properties=managed_props("bio101"))
        inst_role = FakeOrmRole("cohort-bio101-instructor", scopes=["admin-ui"], groups=[inst_grp])

        # Previously configured cohort that has now been DELETED from config
        old_inst_grp = FakeOrmGroup("cohort-old100-instructors", [db.users["old-prof"]], properties=managed_props("old100"))
        old_stu_grp = FakeOrmGroup("cohort-old100-students", [db.users["old-stu"]], properties=managed_props("old100"))
        old_role = FakeOrmRole("cohort-old100-instructor", scopes=["admin-ui"], groups=[old_inst_grp])

        # Unmanaged group must never be touched
        unmanaged_grp = FakeOrmGroup("lab-gpu-users", [db.users["unmanaged-u"]], properties={})

        for g in (inst_grp, stu_grp, old_inst_grp, old_stu_grp, unmanaged_grp):
            db.add(g)
        for r in (inst_role, old_role):
            db.add(r)

        hub_users = {
            "prof1": FakeHubUser("prof1", {"": FakeSpawner(active=True)}),
            "stu1": FakeHubUser("stu1", {"": FakeSpawner(active=True)}),
            "old-prof": FakeHubUser("old-prof", {"": FakeSpawner(active=True)}),
            "old-stu": FakeHubUser("old-stu", {"": FakeSpawner(active=True)}),
        }
        app = types.SimpleNamespace(db=db, users=hub_users, authenticator=FakeAuthenticator(), log=None)

        # bio101 is expired at 2027-01-01; old100 is deleted from cohorts list
        cohorts = teaching_cohorts.parse_cohorts(
            {
                "cohorts": [
                    {
                        "name": "bio101",
                        "instructors": ["prof1"],
                        "students": ["stu1"],
                        "expiresAt": "2026-12-31T23:59:59Z",
                    }
                ]
            }
        )
        summary = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app,
                cohorts,
                now=datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc),
                stop_servers_on_revocation=True,
                orm_module=FakeOrmModule,
            )
        )

        # Both instructor AND student groups emptied on expiry
        self.assertEqual(summary["expired_cohorts"], ["bio101"])
        self.assertEqual(db.groups["cohort-bio101-instructors"].users, [])
        self.assertEqual(db.groups["cohort-bio101-students"].users, [])
        self.assertEqual(inst_role.scopes, [])
        self.assertEqual(inst_role.groups, [])

        # Deleted cohort cleaned up
        self.assertEqual(summary["deleted_cohorts"], ["old100"])
        self.assertEqual(db.groups["cohort-old100-instructors"].users, [])
        self.assertEqual(db.groups["cohort-old100-students"].users, [])
        self.assertEqual(old_role.scopes, [])
        self.assertEqual(old_role.groups, [])

        # All 4 revoked users had servers stopped
        self.assertEqual(
            sorted(summary["stopped_servers"]),
            [("old-prof", ""), ("old-stu", ""), ("prof1", ""), ("stu1", "")],
        )
        # Unmanaged group untouched
        self.assertEqual([u.name for u in db.groups["lab-gpu-users"].users], ["unmanaged-u"])

    def test_failed_server_stop_is_retained_and_retried_until_success(self):
        db = FakeDb()
        db.add(FakeOrmUser("prof-departed"))
        db.add(
            FakeOrmGroup(
                "cohort-bio101-instructors",
                [db.users["prof-departed"]],
                properties=managed_props("bio101"),
            )
        )
        # First stop attempt fails transiently; second attempt succeeds
        hub_users = {
            "prof-departed": FakeHubUser(
                "prof-departed", {"": FakeSpawner(active=True)}, fail_stops=1
            )
        }
        app = types.SimpleNamespace(db=db, users=hub_users, authenticator=FakeAuthenticator(), log=None)
        cohorts = teaching_cohorts.parse_cohorts(
            {"cohorts": [{"name": "bio101", "instructors": [], "students": []}]}
        )
        pending: set[str] = set()

        # Pass 1: user removed from group, stop fails -> retained in pending_stop_users
        s1 = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app, cohorts, stop_servers_on_revocation=True, orm_module=FakeOrmModule, pending_stop_users=pending
            )
        )
        self.assertEqual(s1["stopped_servers"], [])
        self.assertEqual(s1["pending_stop_users"], ["prof-departed"])
        self.assertTrue(hub_users["prof-departed"].spawners[""].active)

        # Pass 2: group is already empty, but pending retry stops the server and clears queue
        s2 = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app, cohorts, stop_servers_on_revocation=True, orm_module=FakeOrmModule, pending_stop_users=pending
            )
        )
        self.assertEqual(s2["stopped_servers"], [("prof-departed", "")])
        self.assertEqual(s2["pending_stop_users"], [])
        self.assertFalse(hub_users["prof-departed"].spawners[""].active)

    def test_startup_reconciliation_runs_before_start_and_fails_fast(self):
        events = []

        class FakeHub:
            def __init__(self, db):
                self.db = db
                self.users = {}
                self.authenticator = FakeAuthenticator()
                self.log = None

            async def init_groups(self):
                events.append("init_groups")

            async def start(self):
                events.append("start")

        c = make_config_obj()
        cfg = {
            "enabled": True,
            "cohorts": [{"name": "bio101", "instructors": ["prof1"], "students": ["stu1"]}],
        }
        teaching_cohorts.install(
            c,
            lambda key, default=None: cfg if "teachingCohorts" in key else default,
            hub_cls=FakeHub,
        )

        # Pre-existing unmanaged group causes start() to fail closed BEFORE serving requests!
        db = FakeDb()
        db.add(FakeOrmGroup("cohort-bio101-instructors", properties={}))
        hub = FakeHub(db)
        with mock.patch.dict(sys.modules, {"jupyterhub": types.SimpleNamespace(orm=FakeOrmModule)}):
            with self.assertRaises(RuntimeError):
                asyncio.run(hub.start())
        self.assertNotIn("start", events)

    def test_helm_apps_schema_allowlist_and_validation(self):
        values_yaml = yaml.safe_dump(
            {
                "global": {"domain": "hub.example.org"},
                "email": "ops@example.org",
                "teachingCohorts": {
                    "enabled": True,
                    "reconcileIntervalSeconds": 120,
                    "stopServersOnRevocation": True,
                    "cohorts": [
                        {
                            "name": "micro-101",
                            "instructors": ["prof1"],
                            "students": ["stu1", "stu2"],
                            "expiresAt": "2026-12-31T23:59:59Z",
                            "allowAdminServers": False,
                        }
                    ],
                },
            }
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(values_yaml)
            tf.flush()
            rendered = subprocess.check_output(
                ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                text=True,
            )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
        jup_src = next(s for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals = yaml.safe_load(jup_src["helm"]["values"])
        self.assertTrue(jup_vals["teachingCohorts"]["enabled"])
        self.assertEqual(jup_vals["teachingCohorts"]["reconcileIntervalSeconds"], 120)
        self.assertEqual(jup_vals["jupyterhub"]["custom"]["teachingCohorts"]["cohorts"][0]["name"], "micro-101")

        # Unrecognized/secret keys and non-positive intervals fail closed in Helm apps render
        for bad_tc, expected_err in (
            (
                {"enabled": True, "password": "secret", "cohorts": []},
                "unrecognized key",
            ),
            (
                {"enabled": True, "cohorts": [{"name": "ok", "token": "secret"}]},
                "unrecognized key",
            ),
            (
                {"enabled": True, "reconcileIntervalSeconds": 0, "cohorts": []},
                "positive integer",
            ),
            (
                {"enabled": True, "cohorts": [{"name": "Invalid_Slug!", "instructors": [], "students": []}]},
                "must be a lowercase slug",
            ),
        ):
            with self.subTest(bad_tc=bad_tc):
                bad_yaml = yaml.safe_dump(
                    {"global": {"domain": "hub.example.org"}, "teachingCohorts": bad_tc}
                )
                with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
                    tf.write(bad_yaml)
                    tf.flush()
                    proc = subprocess.run(
                        ["helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo", "-f", tf.name],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(expected_err, proc.stderr)


if __name__ == "__main__":
    unittest.main()
