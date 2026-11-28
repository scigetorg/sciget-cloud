import asyncio
import importlib.util
import sys
import types
from pathlib import Path
from types import SimpleNamespace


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
    def info(self, *args):
        pass

    def warning(self, *args):
        pass

    def exception(self, *args):
        pass


def test_revoke_stops_server_and_invalidates_credentials_without_deleting_user(monkeypatch):
    fake_utils = types.ModuleType("jupyterhub.utils")
    fake_utils.new_token = lambda: "new-cookie-id"
    fake_package = types.ModuleType("jupyterhub")
    monkeypatch.setitem(sys.modules, "jupyterhub", fake_package)
    monkeypatch.setitem(sys.modules, "jupyterhub.utils", fake_utils)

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

    result = asyncio.run(access.revoke_user_access(app, "alice"))

    assert stopped == [""]
    assert orm_user.cookie_id == "new-cookie-id"
    assert db.deleted == ["api-1", "api-2", "code-1"]
    assert result == {"servers_stopped": 1, "tokens_deleted": 2, "codes_deleted": 1}
    assert app.users["alice"] is user
