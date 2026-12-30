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
    def __init__(self, name: str, users=None):
        self.name = name
        self.users = list(users or [])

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
    def __init__(self, name: str, spawners=None):
        self.name = name
        self.spawners = dict(spawners or {})
        self.stopped: list[str] = []

    async def stop(self, server_name: str = ""):
        self.stopped.append(server_name)
        spawner = self.spawners.get(server_name)
        if spawner is not None:
            spawner.active = False
            spawner.ready = False
            spawner.server = None


class FakeOrmModule:
    User = FakeOrmUser
    Group = FakeOrmGroup
    Role = FakeOrmRole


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

    def test_scoped_instructor_rbac_and_cross_cohort_isolation(self):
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
        self.assertEqual(
            c.JupyterHub.load_groups,
            {
                "existing-group": ["existing-user"],
                "cohort-bio-101-instructors": ["prof-a"],
                "cohort-bio-101-students": ["stu-a1", "stu-a2"],
                "cohort-chem-202-instructors": ["prof-b"],
                "cohort-chem-202-students": ["stu-b1"],
            },
        )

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

        # Verify no cross-cohort leakage and no privilege-escalation scopes.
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
        self.assertEqual(
            roles_by_name["cohort-micro-2026-instructor"]["groups"],
            ["cohort-micro-2026-instructors"],
        )

    def test_validation_rejects_bad_slugs_duplicates_and_timestamps(self):
        bad_configs = [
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
                "cohorts": [
                    {"name": "ok", "instructors": [], "students": [], "allowAdminServers": "yes"}
                ],
            },
            {
                "enabled": True,
                "cohorts": [
                    {"name": "ok", "instructors": [], "students": [], "expiresAt": "2026-06-01T12:00:00"}
                ],
            },
            {
                "enabled": True,
                "cohorts": [
                    {"name": "ok", "instructors": [], "students": [], "expiresAt": "not-a-date"}
                ],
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
                    teaching_cohorts.install(c, lambda key, default=None: cfg)

    def test_expiry_enforcement_at_install_time(self):
        c = make_config_obj()
        cfg = {
            "enabled": True,
            "cohorts": [
                {
                    "name": "expired-class",
                    "instructors": ["prof-old"],
                    "students": ["stu1"],
                    "expiresAt": "2026-01-01T00:00:00Z",
                },
                {
                    "name": "active-class",
                    "instructors": ["prof-now"],
                    "students": ["stu2"],
                    "expiresAt": "2027-01-01T00:00:00Z",
                },
            ],
        }
        now = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)
        teaching_cohorts.install(c, lambda key, default=None: cfg, now=now)

        self.assertEqual(c.JupyterHub.load_groups["cohort-expired-class-instructors"], [])
        self.assertEqual(c.JupyterHub.load_groups["cohort-active-class-instructors"], ["prof-now"])

        roles = {r["name"]: r for r in c.JupyterHub.load_roles}
        self.assertEqual(roles["cohort-expired-class-instructor"]["scopes"], [])
        self.assertEqual(roles["cohort-expired-class-instructor"]["groups"], [])
        self.assertEqual(
            roles["cohort-active-class-instructor"]["groups"],
            ["cohort-active-class-instructors"],
        )

    def test_reconcile_adds_and_removes_members_preserves_unmanaged_and_stops_servers(self):
        db = FakeDb()
        for uname in ("prof-keep", "prof-departed", "stu-keep", "stu-departed", "unmanaged-user"):
            db.add(FakeOrmUser(uname))

        inst_grp = FakeOrmGroup(
            "cohort-bio101-instructors",
            [db.users["prof-keep"], db.users["prof-departed"]],
        )
        stu_grp = FakeOrmGroup(
            "cohort-bio101-students",
            [db.users["stu-keep"], db.users["stu-departed"]],
        )
        unmanaged_grp = FakeOrmGroup("lab-gpu-users", [db.users["unmanaged-user"], db.users["prof-departed"]])
        db.add(inst_grp)
        db.add(stu_grp)
        db.add(unmanaged_grp)

        inst_role = FakeOrmRole(
            "cohort-bio101-instructor",
            scopes=["admin-ui"],
            groups=[inst_grp],
        )
        unmanaged_role = FakeOrmRole("omop-trainees", scopes=["access:services!service=omop"], groups=[unmanaged_grp])
        db.add(inst_role)
        db.add(unmanaged_role)

        hub_users = {
            "prof-keep": FakeHubUser("prof-keep", {"": FakeSpawner(active=True)}),
            "prof-departed": FakeHubUser("prof-departed", {"": FakeSpawner(active=True)}),
            "stu-departed": FakeHubUser("stu-departed", {"": FakeSpawner(active=True)}),
            "stu-keep": FakeHubUser("stu-keep", {"": FakeSpawner(active=True)}),
        }
        app = types.SimpleNamespace(db=db, users=hub_users, log=None)

        cohorts = teaching_cohorts.parse_cohorts(
            {
                "cohorts": [
                    {
                        "name": "bio101",
                        "instructors": ["prof-keep", "prof-new"],
                        "students": ["stu-keep", "stu-new"],
                        "expiresAt": "2026-12-31T23:59:59Z",
                    }
                ]
            }
        )

        # 1) Active reconciliation: adds new members, removes departed, stops departed servers, leaves unmanaged untouched.
        summary = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app,
                cohorts,
                now=datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc),
                stop_servers_on_revocation=True,
                orm_module=FakeOrmModule,
            )
        )
        self.assertEqual(
            sorted(u.name for u in db.groups["cohort-bio101-instructors"].users),
            ["prof-keep", "prof-new"],
        )
        self.assertEqual(
            sorted(u.name for u in db.groups["cohort-bio101-students"].users),
            ["stu-keep", "stu-new"],
        )
        self.assertEqual(
            sorted(u.name for u in db.groups["lab-gpu-users"].users),
            ["prof-departed", "unmanaged-user"],
        )
        self.assertEqual(unmanaged_role.scopes, ["access:services!service=omop"])
        self.assertEqual(summary["removed_users"], ["prof-departed", "stu-departed"])
        self.assertEqual(
            sorted(summary["stopped_servers"]),
            [("prof-departed", ""), ("stu-departed", "")],
        )
        self.assertEqual(hub_users["prof-keep"].stopped, [])
        self.assertEqual(hub_users["stu-keep"].stopped, [])

        # 2) Expiry reconciliation: empties instructor group, clears cohort role, stops revoked instructor servers.
        summary_exp = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app,
                cohorts,
                now=datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc),
                stop_servers_on_revocation=True,
                orm_module=FakeOrmModule,
            )
        )
        self.assertEqual(summary_exp["expired_cohorts"], ["bio101"])
        self.assertEqual(db.groups["cohort-bio101-instructors"].users, [])
        self.assertEqual(inst_role.scopes, [])
        self.assertEqual(inst_role.groups, [])
        self.assertEqual(summary_exp["revoked_roles"], ["cohort-bio101-instructor"])
        self.assertEqual(summary_exp["removed_users"], ["prof-keep", "prof-new"])
        self.assertEqual(hub_users["prof-keep"].stopped, [""])
        # Unmanaged group and role still untouched
        self.assertEqual(
            sorted(u.name for u in db.groups["lab-gpu-users"].users),
            ["prof-departed", "unmanaged-user"],
        )

    def test_reconcile_respects_stop_servers_on_revocation_false(self):
        db = FakeDb()
        db.add(FakeOrmUser("prof-old"))
        db.add(FakeOrmGroup("cohort-bio101-instructors", [db.users["prof-old"]]))
        hub_users = {"prof-old": FakeHubUser("prof-old", {"": FakeSpawner(active=True)})}
        app = types.SimpleNamespace(db=db, users=hub_users, log=None)
        cohorts = teaching_cohorts.parse_cohorts(
            {
                "cohorts": [
                    {
                        "name": "bio101",
                        "instructors": ["prof-old"],
                        "students": [],
                        "expiresAt": "2026-01-01T00:00:00Z",
                    }
                ]
            }
        )
        summary = asyncio.run(
            teaching_cohorts.reconcile_cohort_groups(
                app,
                cohorts,
                now=datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc),
                stop_servers_on_revocation=False,
                orm_module=FakeOrmModule,
            )
        )
        self.assertEqual(db.groups["cohort-bio101-instructors"].users, [])
        self.assertEqual(summary["stopped_servers"], [])
        self.assertEqual(hub_users["prof-old"].stopped, [])

    def test_helm_apps_and_jupyter_rendering_for_teaching_cohorts(self):
        values_yaml = yaml.safe_dump(
            {
                "global": {"domain": "hub.example.org"},
                "email": "ops@example.org",
                "teachingCohorts": {
                    "enabled": True,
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
        self.assertEqual(jup_vals["jupyterhub"]["custom"]["teachingCohorts"]["cohorts"][0]["name"], "micro-101")

        # Confirm charts/jupyter ConfigMap carries teaching_cohorts.py
        cm_yaml = subprocess.check_output(
            [
                "helm",
                "template",
                "jupyter",
                str(ROOT / "charts/jupyter"),
                "-n",
                "jupyter",
                "-s",
                "templates/user-approval.yml",
            ],
            text=True,
        )
        cm_docs = [d for d in yaml.safe_load_all(cm_yaml) if d]
        cm = next(d for d in cm_docs if d["kind"] == "ConfigMap")
        self.assertIn("teaching_cohorts.py", cm["data"])

        # Malformed cohort name fails closed in Helm apps render
        bad_yaml = yaml.safe_dump(
            {
                "global": {"domain": "hub.example.org"},
                "teachingCohorts": {
                    "enabled": True,
                    "cohorts": [{"name": "Invalid_Slug!", "instructors": [], "students": []}],
                },
            }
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
            self.assertIn("must be a lowercase slug", proc.stderr)


if __name__ == "__main__":
    unittest.main()
