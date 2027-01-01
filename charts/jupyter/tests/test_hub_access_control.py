import importlib.util
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


MODULE_PATH = Path(__file__).parents[1] / "files" / "hub_access_control.py"
SPEC = importlib.util.spec_from_file_location("hub_access_control", MODULE_PATH)
access = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(access)


class FakeDB:
    def __init__(self):
        self.deleted = []
        self.commits = 0

    def delete(self, item):
        self.deleted.append(item)

    def commit(self):
        self.commits += 1


class FakeLog:
    def __init__(self):
        self.exceptions = []

    def info(self, *args):
        pass

    def warning(self, *args):
        pass

    def exception(self, *args):
        self.exceptions.append(args)


class HubAccessControlTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fake_utils = types.ModuleType("jupyterhub.utils")
        fake_utils.new_token = lambda: "new-cookie-id"
        fake_package = types.ModuleType("jupyterhub")
        patcher = mock.patch.dict(
            sys.modules,
            {"jupyterhub": fake_package, "jupyterhub.utils": fake_utils},
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    async def test_revoke_stops_server_and_invalidates_credentials_without_deleting_user(self):
        stopped = []
        spawner = SimpleNamespace(active=True, ready=True, pending=None, server=object())
        orm_user = SimpleNamespace(
            cookie_id="old-cookie-id",
            api_tokens=["api-1", "api-2"],
            oauth_codes=["code-1"],
        )

        async def stop(server_name):
            stopped.append(server_name)

        user = SimpleNamespace(
            spawners={"": spawner},
            stop=stop,
            orm_user=orm_user,
        )
        db = FakeDB()
        app = SimpleNamespace(users={"alice": user}, db=db, log=FakeLog())

        result = await access.revoke_user_access(app, "alice")

        self.assertEqual(stopped, [""])
        self.assertEqual(orm_user.cookie_id, "new-cookie-id")
        self.assertEqual(db.deleted, ["api-1", "api-2", "code-1"])
        self.assertEqual(db.commits, 1)
        self.assertEqual(result, {"servers_stopped": 1, "tokens_deleted": 2, "codes_deleted": 1})
        self.assertIs(app.users["alice"], user)

    async def test_revoke_continues_stopping_remaining_servers_and_revokes_credentials_on_stop_error(self):
        stopped = []
        spawners = {
            "": SimpleNamespace(active=True, ready=True, pending=None, server=object()),
            "gpu": SimpleNamespace(active=True, ready=True, pending=None, server=object()),
        }
        orm_user = SimpleNamespace(
            cookie_id="old-cookie-id",
            api_tokens=["api-1"],
            oauth_codes=["code-1", "code-2"],
        )

        async def stop(server_name):
            if server_name == "":
                raise RuntimeError("transient stop failure")
            stopped.append(server_name)

        user = SimpleNamespace(spawners=spawners, stop=stop, orm_user=orm_user)
        db = FakeDB()
        log = FakeLog()
        app = SimpleNamespace(users={"alice": user}, db=db, log=log)

        result = await access.revoke_user_access(app, "alice")

        self.assertEqual(stopped, ["gpu"])
        self.assertEqual(len(log.exceptions), 1)
        self.assertEqual(orm_user.cookie_id, "new-cookie-id")
        self.assertEqual(db.deleted, ["api-1", "code-1", "code-2"])
        self.assertEqual(db.commits, 1)
        self.assertEqual(result, {"servers_stopped": 1, "tokens_deleted": 1, "codes_deleted": 2})

    async def test_revoke_skips_inactive_spawners_and_stops_active_and_pending_named_servers(self):
        stopped = []
        spawners = {
            "idle": SimpleNamespace(active=False, ready=False, pending=None, server=None),
            "": SimpleNamespace(active=True, ready=True, pending=None, server=object()),
            "starting": SimpleNamespace(active=False, ready=False, pending="spawn", server=None),
            "named-ready": SimpleNamespace(active=False, ready=True, pending=None, server=None),
        }
        orm_user = SimpleNamespace(
            cookie_id="old-cookie-id",
            api_tokens=[],
            oauth_codes=[],
        )

        async def stop(server_name):
            stopped.append(server_name)

        user = SimpleNamespace(spawners=spawners, stop=stop, orm_user=orm_user)
        db = FakeDB()
        app = SimpleNamespace(users={"alice": user}, db=db, log=FakeLog())

        result = await access.revoke_user_access(app, "alice")

        self.assertEqual(stopped, ["", "starting", "named-ready"])
        self.assertEqual(orm_user.cookie_id, "new-cookie-id")
        self.assertEqual(db.commits, 1)
        self.assertEqual(result, {"servers_stopped": 3, "tokens_deleted": 0, "codes_deleted": 0})

    async def test_revoke_unknown_user_returns_zero_without_touching_db(self):
        db = FakeDB()
        app = SimpleNamespace(users={}, db=db, log=FakeLog())

        result = await access.revoke_user_access(app, "ghost")

        self.assertEqual(result, {"servers_stopped": 0, "tokens_deleted": 0, "codes_deleted": 0})
        self.assertEqual(db.deleted, [])
        self.assertEqual(db.commits, 0)


if __name__ == "__main__":
    unittest.main()
