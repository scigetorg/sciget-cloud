"""Exercise both providers with the dependencies in the deployed Hub image."""
import asyncio
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import AsyncMock

from traitlets.config import Config
from tornado.web import HTTPError

sys.path.insert(0, str(Path(__file__).parents[1] / "files"))
from user_approval import install as install_approval
from dual_auth import install as install_dual


async def check():
    with tempfile.TemporaryDirectory() as directory:
        os.environ["USER_APPROVAL_SMTP_PASSWORD"] = "test-password"
        os.environ["USER_APPROVAL_TOKEN_SECRET"] = "test-key-" * 8
        c = Config()
        c.JupyterHub.authenticator_class = "github"
        c.Authenticator.admin_users = {"alice.researcher@example.org", "example-admin"}
        c.GenericOAuthenticator.client_id = "aaf-client"
        c.GenericOAuthenticator.client_secret = "aaf-secret"
        c.GenericOAuthenticator.oauth_callback_url = "https://example.test/hub/oauth_callback"
        c.GenericOAuthenticator.allow_all = True
        c.GitHubOAuthenticator.client_id = "github-client"
        c.GitHubOAuthenticator.client_secret = "github-secret"
        c.GitHubOAuthenticator.oauth_callback_url = "https://example.test/hub/github/oauth_callback"
        maintenance_calls = []

        def maintenance(spawner):
            maintenance_calls.append(spawner.user.name)

        c.Spawner.pre_spawn_hook = maintenance
        runtime = install_approval(c, lambda *_: {
            "enabled": True,
            "aafLoginEnabled": True,
            "databasePath": str(Path(directory) / "approval.sqlite3"),
            "adminEmail": "admin@example.test",
            "smtpUsername": "mail@example.test",
            "publicUrl": "https://example.test",
        })
        install_dual(c)
        auth = c.JupyterHub.authenticator_class(config=c)
        handlers = dict(auth.get_handlers(SimpleNamespace()))
        assert "/oauth_login" in handlers and "/oauth_callback" in handlers
        assert "/github/oauth_login" in handlers and "/github/oauth_callback" in handlers
        assert "/signup" in handlers and "/approval" in handlers
        assert handlers["/oauth_callback"].authenticator.fget(None) is auth.aaf
        assert auth.client_id == "github-client" and auth.aaf.client_id == "aaf-client"
        assert auth.aaf.client_secret == "aaf-secret"
        assert auth.aaf.get_callback_url(None) == "https://example.test/hub/oauth_callback"
        assert auth.get_callback_url(None) == "https://example.test/hub/github/oauth_callback"
        assert auth.aaf.normalize_username("Alice.Researcher@example.org") == "alice.researcher@example.org"
        assert auth.aaf.admin_users == {"alice.researcher@example.org", "example-admin"}
        assert auth.aaf.allow_all is True
        assert not auth.auto_login
        assert "Sign in with AAF" in auth.custom_html and "Sign in with GitHub" in auth.custom_html

        for name in ["bob@example.org", "new.user@example.org", "aaf_legacy"]:
            await c.Spawner.pre_spawn_hook(SimpleNamespace(user=SimpleNamespace(name=name, admin=False)))
        assert maintenance_calls == ["bob@example.org", "new.user@example.org", "aaf_legacy"]

        try:
            await c.Spawner.pre_spawn_hook(SimpleNamespace(user=SimpleNamespace(name="github-user", admin=False)))
        except HTTPError as exc:
            assert exc.status_code == 403
        else:
            raise AssertionError("Unapproved GitHub user could spawn")

        runtime.store.grandfather(["github-user"])
        await c.Spawner.pre_spawn_hook(SimpleNamespace(user=SimpleNamespace(name="github-user", admin=False)))
        assert maintenance_calls[-1] == "github-user"

        auth.aaf.refresh_user = AsyncMock(return_value=True)
        assert await auth.refresh_user(SimpleNamespace(name="bob@example.org")) is True
        auth.aaf.refresh_user.assert_awaited_once()
        print("Both OAuth routes and credentials are separate; AAF access and refresh preserved; GitHub approval enforced")


if __name__ == "__main__":
    asyncio.run(check())
