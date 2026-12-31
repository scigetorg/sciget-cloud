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
        c.ORCIDOAuthenticator.client_id = "orcid-client"
        c.ORCIDOAuthenticator.client_secret = "orcid-secret"
        c.ORCIDOAuthenticator.oauth_callback_url = "https://example.test/hub/orcid/oauth_callback"
        maintenance_calls = []

        def maintenance(spawner):
            maintenance_calls.append(spawner.user.name)

        c.Spawner.pre_spawn_hook = maintenance
        runtime = install_approval(c, lambda key, default=None: {
            "custom.userApproval": {
                "enabled": True,
                "aafLoginEnabled": True,
                "databasePath": str(Path(directory) / "approval.sqlite3"),
                "adminEmail": "admin@example.test",
                "smtpUsername": "mail@example.test",
                "publicUrl": "https://example.test",
            },
            "custom.orcidOAuth": {"enabled": True},
        }.get(key, default))
        install_dual(c, aaf_enabled=True, orcid_enabled=True)
        auth = c.JupyterHub.authenticator_class(config=c)
        handlers = dict(auth.get_handlers(SimpleNamespace()))
        assert "/oauth_login" in handlers and "/oauth_callback" in handlers
        assert "/github/oauth_login" in handlers and "/github/oauth_callback" in handlers
        assert "/orcid/oauth_login" in handlers and "/orcid/oauth_callback" in handlers
        assert "/signup" in handlers and "/approval" in handlers
        assert handlers["/oauth_callback"].authenticator.fget(None) is auth.aaf
        assert handlers["/orcid/oauth_callback"].authenticator.fget(None) is auth.orcid
        assert auth.client_id == "github-client" and auth.aaf.client_id == "aaf-client"
        assert auth.orcid.client_id == "orcid-client" and auth.orcid.client_secret == "orcid-secret"
        assert auth.aaf.client_secret == "aaf-secret"
        assert auth.aaf.get_callback_url(None) == "https://example.test/hub/oauth_callback"
        assert auth.get_callback_url(None) == "https://example.test/hub/github/oauth_callback"
        assert auth.orcid.get_callback_url(None) == "https://example.test/hub/orcid/oauth_callback"
        assert auth.aaf.normalize_username("Alice.Researcher@example.org") == "alice.researcher@example.org"
        assert auth.aaf.admin_users == {"alice.researcher@example.org", "example-admin"}
        assert auth.aaf.allow_all is True
        assert auth.orcid.allow_all is True
        assert not auth.auto_login
        assert "Sign in with AAF" in auth.custom_html and "Sign in with GitHub" in auth.custom_html and "Sign in with ORCID" in auth.custom_html

        for name in ["bob@example.org", "new.user@example.org", "aaf_legacy"]:
            await c.Spawner.pre_spawn_hook(SimpleNamespace(user=SimpleNamespace(name=name, admin=False)))
        assert maintenance_calls == ["bob@example.org", "new.user@example.org", "aaf_legacy"]

        for unapproved_name in ("github-user", "orcid_0000-0002-1694-233x"):
            try:
                await c.Spawner.pre_spawn_hook(SimpleNamespace(user=SimpleNamespace(name=unapproved_name, admin=False)))
            except HTTPError as exc:
                assert exc.status_code == 403
            else:
                raise AssertionError(f"Unapproved user {unapproved_name} could spawn")

        runtime.store.grandfather(["github-user", "orcid_0000-0002-1694-233x"])
        await c.Spawner.pre_spawn_hook(SimpleNamespace(user=SimpleNamespace(name="github-user", admin=False)))
        assert maintenance_calls[-1] == "github-user"
        assert runtime.store.status("orcid_0000-0002-1694-233x") == "unapproved"

        orcid_rec = runtime.store.record_identity("0000-0002-1694-233X", "orcid_0000-0002-1694-233x", provider="orcid")
        runtime.store.decide(orcid_rec["id"], orcid_rec["revision"], "approve", "example-admin")
        await c.Spawner.pre_spawn_hook(SimpleNamespace(user=SimpleNamespace(name="orcid_0000-0002-1694-233x", admin=False)))
        assert maintenance_calls[-1] == "orcid_0000-0002-1694-233x"

        auth.aaf.refresh_user = AsyncMock(return_value=True)
        assert await auth.refresh_user(SimpleNamespace(name="bob@example.org")) is True
        auth.aaf.refresh_user.assert_awaited_once()
        auth.orcid.refresh_user = AsyncMock(return_value=True)
        assert await auth.refresh_user(SimpleNamespace(name="orcid_0000-0002-1694-233x")) is True
        auth.orcid.refresh_user.assert_awaited_once()
        print("All OAuth routes and credentials are separate; AAF access and refresh preserved; GitHub and ORCID approval enforced")


if __name__ == "__main__":
    asyncio.run(check())
