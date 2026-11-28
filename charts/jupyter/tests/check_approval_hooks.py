"""Run with the Hub image dependencies to check approval/maintenance composition."""
import asyncio
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace

from traitlets.config import Config
from tornado.web import HTTPError

sys.path.insert(0, str(Path(__file__).parents[1] / "files"))
from user_approval import install


async def check():
    with tempfile.TemporaryDirectory() as directory:
        os.environ["USER_APPROVAL_SMTP_PASSWORD"] = "test-password"
        os.environ["USER_APPROVAL_TOKEN_SECRET"] = "test-key-" * 8
        c = Config()
        c.JupyterHub.authenticator_class = "github"
        maintenance_calls = []

        def maintenance(spawner):
            maintenance_calls.append(spawner.user.name)
            if not spawner.user.admin:
                raise HTTPError(503, "Maintenance")

        c.Spawner.pre_spawn_hook = maintenance
        runtime = install(c, lambda *_: {
            "enabled": True,
            "databasePath": str(Path(directory) / "approval.sqlite3"),
            "adminEmail": "admin@example.test",
            "smtpUsername": "mail@example.test",
            "publicUrl": "https://example.test",
        })
        hook = c.Spawner.pre_spawn_hook
        user = SimpleNamespace(name="alice", admin=False)
        spawner = SimpleNamespace(user=user)
        try:
            await hook(spawner)
        except HTTPError as error:
            assert error.status_code == 403
        else:
            raise AssertionError("Unapproved user could spawn")
        assert maintenance_calls == []
        runtime.store.grandfather(["alice"])
        try:
            await hook(spawner)
        except HTTPError as error:
            assert error.status_code == 503
        else:
            raise AssertionError("Approval bypassed maintenance")
        user.admin = True
        await hook(spawner)
        assert maintenance_calls == ["alice", "alice"]
        from jupyterhub.apihandlers.auth import OAuthAuthorizeHandler

        # Verify OAuth2 authorization also gates unapproved GitHub users while
        # permitting approved GitHub users, admins, AAF accounts, and login redirects.
        oauth_calls = []

        async def fake_oauth_get(self):
            oauth_calls.append(("get", getattr(self.current_user, "name", None)))

        def fake_oauth_post(self):
            oauth_calls.append(("post", getattr(self.current_user, "name", None)))

        OAuthAuthorizeHandler._neurocloud_orig_get = fake_oauth_get
        OAuthAuthorizeHandler._neurocloud_orig_post = fake_oauth_post
        install(c, lambda *_: {
            "enabled": True,
            "aafLoginEnabled": True,
            "databasePath": str(Path(directory) / "approval.sqlite3"),
            "adminEmail": "admin@example.test",
            "smtpUsername": "mail@example.test",
            "publicUrl": "https://example.test",
        })

        for method_name in ("get", "post"):
            unapproved_handler = SimpleNamespace(
                current_user=SimpleNamespace(name="unapproved-gh", admin=False)
            )
            try:
                res = getattr(OAuthAuthorizeHandler, method_name)(unapproved_handler)
                if asyncio.iscoroutine(res):
                    await res
            except HTTPError as error:
                assert error.status_code == 403
            else:
                raise AssertionError(f"Unapproved user bypassed OAuthAuthorizeHandler.{method_name}")

        for allowed_user in (
            None,
            SimpleNamespace(name="alice", admin=False),
            SimpleNamespace(name="admin-gh", admin=True),
            SimpleNamespace(name="researcher@example.org", admin=False),
        ):
            handler = SimpleNamespace(current_user=allowed_user)
            await OAuthAuthorizeHandler.get(handler)
            OAuthAuthorizeHandler.post(handler)

        assert oauth_calls == [
            ("get", None),
            ("post", None),
            ("get", "alice"),
            ("post", "alice"),
            ("get", "admin-gh"),
            ("post", "admin-gh"),
            ("get", "researcher@example.org"),
            ("post", "researcher@example.org"),
        ]

        from oauthenticator.github import GitHubOAuthenticator
        assert issubclass(c.JupyterHub.authenticator_class, GitHubOAuthenticator)
        print("Approval denies unapproved spawns and OAuth2 service access, preserves maintenance, and allows admins/AAF/approved users")


if __name__ == "__main__":
    asyncio.run(check())
