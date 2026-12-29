"""Keep the established AAF identity provider alongside approved GitHub login."""
from oauthenticator.generic import GenericOAuthenticator
from jupyterhub.utils import url_path_join


def is_aaf_username(username):
    """Return True for AAF identities (email-based on SciGet, or legacy aaf_)."""
    normalized = (username or "").strip().lower()
    return normalized.startswith("aaf_") or "@" in normalized


class AAFOAuthenticator(GenericOAuthenticator):
    async def authenticate(self, handler, data=None, **kwargs):
        result = await super().authenticate(handler, data, **kwargs)
        if result and not is_aaf_username(self.normalize_username(result["name"])):
            raise ValueError("AAF identity must return an email address")
        return result


def install(c):
    github_class = c.JupyterHub.authenticator_class
    if isinstance(github_class, str):
        from oauthenticator.github import GitHubOAuthenticator
        github_class = GitHubOAuthenticator

    class AAFAndGitHubAuthenticator(github_class):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.aaf = AAFOAuthenticator(
                parent=self,
                config=self.config,
                admin_users=self.admin_users,
                blocked_users=self.blocked_users,
                enable_auth_state=self.enable_auth_state,
            )
            self.custom_html = (
                '<div class="service-login">'
                '<p id="insecure-login-warning" class="hidden">Please use HTTPS to sign in.</p>'
                '<a class="btn btn-jupyter btn-lg" href="oauth_login{% if next %}?next={{ next | e }}{% endif %}">Sign in with AAF</a>'
                ' <a class="btn btn-jupyter btn-lg" href="github/oauth_login{% if next %}?next={{ next | e }}{% endif %}">Sign in with GitHub</a>'
                '</div>'
            )
            # Keep configured blocks and approval bans effective for both providers.
            self.aaf.check_blocked_users = self.check_blocked_users

        def login_url(self, base_url):
            return url_path_join(base_url, "github/oauth_login")

        async def authenticate(self, handler, data=None, **kwargs):
            result = await super().authenticate(handler, data, **kwargs)
            if result and is_aaf_username(self.normalize_username(result["name"])):
                raise ValueError("GitHub identity cannot use the reserved AAF namespace")
            return result

        async def refresh_user(self, user, handler=None, **kwargs):
            if is_aaf_username(user.name):
                return await self.aaf.refresh_user(user, handler, **kwargs)
            return await super().refresh_user(user, handler, **kwargs)

        def get_handlers(self, app):
            handlers = []
            for path, handler in super().get_handlers(app):
                if path in (r"/oauth_login", r"/oauth_callback"):
                    path = "/github" + path
                handlers.append((path, handler))

            aaf = self.aaf

            class AAFHandlerMixin:
                @property
                def authenticator(self):
                    return aaf

            class AAFLoginHandler(AAFHandlerMixin, aaf.login_handler):
                def set_state_cookie(self, state):
                    self._set_cookie("aaf-oauth-state", state, expires_days=1, httponly=True)

            class AAFCallbackHandler(AAFHandlerMixin, aaf.callback_handler):
                def get_state_cookie(self):
                    if self._state_cookie is None:
                        self._state_cookie = (
                            self.get_secure_cookie("aaf-oauth-state") or b""
                        ).decode("utf8", "replace")
                        self.clear_cookie("aaf-oauth-state")
                    return self._state_cookie

            # Keep AAF's established URLs so its registered callback is unchanged.
            handlers.extend([
                (r"/oauth_login", AAFLoginHandler),
                (r"/oauth_callback", AAFCallbackHandler),
            ])
            return handlers

    c.JupyterHub.authenticator_class = AAFAndGitHubAuthenticator
    c.Authenticator.auto_login = False
