"""Unit tests for JupyterHub teaching cohorts & scoped instructor RBAC."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import os
import pathlib
import re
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
import user_approval  # noqa: E402
import webknossos_oauth  # noqa: E402


def make_config_obj(services=None, load_roles=None, load_groups=None, admin_access=False):
    c = types.SimpleNamespace()
    c.JupyterHub = types.SimpleNamespace(
        services=list(services or []),
        load_roles=list(load_roles or []),
        load_groups=dict(load_groups or {}),
        admin_access=admin_access,
    )
    c.Spawner = types.SimpleNamespace(pre_spawn_hook=None)
    c.Authenticator = types.SimpleNamespace(post_auth_hook=None)
    return c


class FakeOrmUser:
    def __init__(self, name: str, *, cookie_id="orig-cookie", api_tokens=None, oauth_codes=None):
        self.name = name
        self.cookie_id = cookie_id
        self.api_tokens = list(api_tokens or [])
        self.oauth_codes = list(oauth_codes or [])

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

    def delete(self, obj):
        pass


class FakeSpawner:
    def __init__(self, active=True, *, fail_direct_stops: int = 0, pending: bool = False):
        self.active = active
        self.ready = active and not pending
        self.pending = pending
        self.server = object() if active else None
        self._fail_direct_stops = fail_direct_stops
        self.direct_stops = 0

    async def stop(self, now: bool = False):
        if self._fail_direct_stops > 0:
            self._fail_direct_stops -= 1
            raise RuntimeError("spawner.stop failed")
        self.direct_stops += 1
        self.active = False
        self.ready = False
        self.pending = False
        self.server = None


class FakeHubUser:
    def __init__(
        self,
        name: str,
        spawners=None,
        *,
        fail_stops: int = 0,
        pop_on_failed_stop: bool = False,
        orm_user=None,
        spawn_pending: bool = False,
    ):
        self.name = name
        self.spawners = dict(spawners or {})
        self.stopped: list[str] = []
        self._fail_stops = fail_stops
        self._pop_on_failed_stop = pop_on_failed_stop
        self.orm_user = orm_user
        self.spawn_pending = spawn_pending

    async def stop(self, server_name: str = ""):
        if self._fail_stops > 0:
            self._fail_stops -= 1
            if self._pop_on_failed_stop:
                # Reproduces real JupyterHub 5.5.5 User.stop() popping the spawner
                # even when underlying spawner.stop() raises an exception!
                self.spawners.pop(server_name, None)
            raise RuntimeError("transient stop failure")
        self.stopped.append(server_name)
        spawner = self.spawners.get(server_name)
        if spawner is not None:
            spawner.active = False
            spawner.ready = False
            spawner.pending = False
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
            # P1-1: Use the REAL user_approval.ApprovalStore schema (approval_users table)!
            db_path = os.path.join(tmpdir, "approval.sqlite3")
            store = user_approval.ApprovalStore(db_path)
            store.initialize()
            store.grandfather(["prof-keep", "stu-keep"])
            rec_banned = store.record_identity("gh-banned-1", "stu-banned")
            store.decide(rec_banned["id"], rec_banned["revision"], "ban", actor="admin")
            store.record_identity("gh-pending-2", "stu-pending")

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

    def test_failed_server_stop_pops_spawner_revokes_creds_and_retries_unconditionally(self):
        # P1-3: Reproduces JupyterHub 5.5.5 User.stop() popping the spawner even when stop fails!
        db = FakeDb()
        orm_user = FakeOrmUser(
            "prof-departed",
            cookie_id="cookie-before",
            api_tokens=["tok1"],
            oauth_codes=["code1"],
        )
        db.add(orm_user)
        db.add(
            FakeOrmGroup(
                "cohort-bio101-instructors",
                [orm_user],
                properties=managed_props("bio101"),
            )
        )
        sp = FakeSpawner(active=True, fail_direct_stops=1)
        hub_users = {
            "prof-departed": FakeHubUser(
                "prof-departed",
                {"": sp},
                fail_stops=1,
                pop_on_failed_stop=True,
                orm_user=orm_user,
            )
        }
        app = types.SimpleNamespace(db=db, users=hub_users, authenticator=FakeAuthenticator(), log=None)
        cohorts = teaching_cohorts.parse_cohorts(
            {"cohorts": [{"name": "bio101", "instructors": [], "students": []}]}
        )
        pending_map: dict[str, set[str]] = {}
        failed_spawners: dict[tuple[str, str], object] = {}

        # Pass 1: user.stop() pops spawner AND raises -> credentials MUST be revoked immediately,
        # and user MUST stay in pending_stop_users even though user.spawners is now empty!
        s1 = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app,
                cohorts,
                stop_servers_on_revocation=True,
                orm_module=FakeOrmModule,
                pending_stop_users=pending_map,
                failed_spawners=failed_spawners,
            )
        )
        self.assertEqual(s1["stopped_servers"], [])
        self.assertEqual(s1["pending_stop_users"], ["prof-departed"])
        self.assertEqual(hub_users["prof-departed"].spawners, {})
        self.assertNotEqual(orm_user.cookie_id, "cookie-before")
        self.assertEqual(orm_user.api_tokens, [])
        self.assertEqual(orm_user.oauth_codes, [])

        # Pass 2: cached spawner.stop(now=True) raises once -> STILL stays in pending_stop_users!
        s2 = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app,
                cohorts,
                stop_servers_on_revocation=True,
                orm_module=FakeOrmModule,
                pending_stop_users=pending_map,
                failed_spawners=failed_spawners,
            )
        )
        self.assertEqual(s2["pending_stop_users"], ["prof-departed"])

        # Pass 3: cached spawner.stop(now=True) succeeds -> cleared from pending_stop_users!
        s3 = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app,
                cohorts,
                stop_servers_on_revocation=True,
                orm_module=FakeOrmModule,
                pending_stop_users=pending_map,
                failed_spawners=failed_spawners,
            )
        )
        self.assertEqual(s3["stopped_servers"], [("prof-departed", "")])
        self.assertEqual(s3["pending_stop_users"], [])
        self.assertEqual(sp.direct_stops, 1)
        self.assertFalse(sp.active)

    def test_never_creates_synthetic_users_and_syncs_on_spawn_login(self):
        # P1-5: Cohort reconciliation must NEVER pre-create synthetic orm.User rows
        # even when userApproval is disabled!
        db = FakeDb()
        db.add(FakeOrmUser("existing-stu"))
        app = types.SimpleNamespace(db=db, users={}, authenticator=FakeAuthenticator(), log=None)
        cohorts = teaching_cohorts.parse_cohorts(
            {
                "cohorts": [
                    {
                        "name": "bio101",
                        "instructors": ["never-logged-in-prof"],
                        "students": ["existing-stu", "never-logged-in-stu"],
                    }
                ]
            }
        )
        asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app, cohorts, orm_module=FakeOrmModule, approval_cfg={"enabled": False}
            )
        )
        self.assertNotIn("never-logged-in-prof", db.users)
        self.assertNotIn("never-logged-in-stu", db.users)
        self.assertEqual([u.name for u in db.groups["cohort-bio101-students"].users], ["existing-stu"])

        # Once a real user authenticates (orm.User created by Hub), reconcile_user_cohorts adds them immediately
        new_stu = FakeOrmUser("never-logged-in-stu")
        db.add(new_stu)
        res = teaching_cohorts.reconcile_user_cohorts(
            db, new_stu, cohorts, authenticator=FakeAuthenticator(), orm_module=FakeOrmModule
        )
        self.assertEqual(res["added_groups"], ["cohort-bio101-students"])
        self.assertEqual(
            sorted(u.name for u in db.groups["cohort-bio101-students"].users),
            ["existing-stu", "never-logged-in-stu"],
        )

    def test_disabling_teaching_cohorts_still_cleans_up_persisted_managed_groups(self):
        # P1-4: Turning enabled from true -> false and restarting Hub clears managed groups!
        class FakeHub:
            def __init__(self, db, users):
                self.db = db
                self.users = users
                self.authenticator = FakeAuthenticator()
                self.log = None
                self.started = False

            async def start(self):
                self.started = True

        c = make_config_obj()
        teaching_cohorts.install(
            c,
            lambda key, default=None: {"enabled": False} if "teachingCohorts" in key else default,
            hub_cls=FakeHub,
        )

        db = FakeDb()
        u_inst = FakeOrmUser("prof-old", cookie_id="old-cookie", api_tokens=["t1"])
        u_stu = FakeOrmUser("stu-old", cookie_id="stu-cookie")
        db.add(u_inst)
        db.add(u_stu)
        g_inst = FakeOrmGroup("cohort-bio101-instructors", [u_inst], properties=managed_props("bio101"))
        g_stu = FakeOrmGroup("cohort-bio101-students", [u_stu], properties=managed_props("bio101"))
        r_inst = FakeOrmRole("cohort-bio101-instructor", scopes=["admin-ui"], groups=[g_inst])
        db.add(g_inst)
        db.add(g_stu)
        db.add(r_inst)

        hub_users = {
            "prof-old": FakeHubUser("prof-old", {"": FakeSpawner(active=True)}, orm_user=u_inst),
            "stu-old": FakeHubUser("stu-old", {"": FakeSpawner(active=True)}, orm_user=u_stu),
        }
        hub = FakeHub(db, hub_users)
        with mock.patch.dict(sys.modules, {"jupyterhub": types.SimpleNamespace(orm=FakeOrmModule)}):
            asyncio.run(hub.start())

        self.assertTrue(hub.started)
        self.assertEqual(g_inst.users, [])
        self.assertEqual(g_stu.users, [])
        self.assertEqual(r_inst.scopes, [])
        self.assertEqual(r_inst.groups, [])
        self.assertEqual(hub_users["prof-old"].stopped, [""])
        self.assertEqual(hub_users["stu-old"].stopped, [""])
        self.assertNotEqual(u_inst.cookie_id, "old-cookie")
        self.assertEqual(u_inst.api_tokens, [])

    def test_pending_spawner_initialization_retains_revoked_user_for_retry(self):
        # P2-3: If init_spawners() is still pending when revoking, retain user in pending_stop_users
        db = FakeDb()
        u = FakeOrmUser("prof-pending")
        db.add(u)
        db.add(FakeOrmGroup("cohort-bio101-instructors", [u], properties=managed_props("bio101")))
        hub_user = FakeHubUser("prof-pending", {}, orm_user=u, spawn_pending=True)
        app = types.SimpleNamespace(
            db=db,
            users={"prof-pending": hub_user},
            authenticator=FakeAuthenticator(),
            log=None,
            _teaching_cohorts_init_spawners_pending=True,
        )
        cohorts = teaching_cohorts.parse_cohorts(
            {"cohorts": [{"name": "bio101", "instructors": [], "students": []}]}
        )
        pending_map: dict[str, set[str]] = {}
        s1 = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app, cohorts, orm_module=FakeOrmModule, pending_stop_users=pending_map
            )
        )
        self.assertEqual(s1["pending_stop_users"], ["prof-pending"])

        # Once init_spawners completes and server becomes visible, retry stops it and clears queue
        app._teaching_cohorts_init_spawners_pending = False
        hub_user.spawn_pending = False
        hub_user.spawners[""] = FakeSpawner(active=True)
        s2 = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app, cohorts, orm_module=FakeOrmModule, pending_stop_users=pending_map
            )
        )
        self.assertEqual(s2["stopped_servers"], [("prof-pending", "")])
        self.assertEqual(s2["pending_stop_users"], [])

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
