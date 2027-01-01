"""Exercise the chart's browser settings with JupyterHub's own HTTP handlers."""

from http.cookies import SimpleCookie
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
from urllib.parse import urlencode

import yaml

try:
    from jupyterhub.apihandlers.auth import OAuthAuthorizeHandler
    from jupyterhub.handlers.base import BaseHandler
    from jupyterhub.handlers.static import CacheControlStaticFilesHandler
    from tornado.testing import AsyncHTTPTestCase
    from tornado.web import Application
    from traitlets.config import Config
except ImportError:  # Hub dependencies are installed in CI
    raise unittest.SkipTest("JupyterHub is required for HTTP tests")


CHART = Path(__file__).resolve().parents[1]
SECURITY = yaml.safe_load((CHART / "values.yaml").read_text())["jupyterhub"]["hub"]["extraConfig"]["browser-security"]


def configure(**initial):
    c = Config()
    c.JupyterHub.tornado_settings = initial
    exec(SECURITY, {"c": c})
    return c.JupyterHub.tornado_settings


class LoginPage(BaseHandler):
    async def prepare(self):
        self._jupyterhub_user = None

    def get(self):
        self.write(self.xsrf_form_html())


class ConsentPage(OAuthAuthorizeHandler):
    async def prepare(self):
        # A synthetic signed-in user replaces the database and real IdP.
        self._jupyterhub_user = SimpleNamespace(name="test")
        if self.request.method == "POST":
            self.check_xsrf_cookie()

    def get(self):
        self.write(self.xsrf_form_html())


class HubSecurityTest(AsyncHTTPTestCase):
    def get_app(self):
        self.provider = Mock()
        self.provider.create_authorization_response.return_value = ({"Location": "/callback"}, "", 302)
        return Application(
            [
                (r"/hub/login", LoginPage),
                (r"/hub/api/oauth2/authorize", ConsentPage),
                (r"/hub/static/(.*)", CacheControlStaticFilesHandler, {"path": str(CHART / "files/branding")}),
            ],
            hub=SimpleNamespace(base_url="/hub/"),
            base_url="/",
            db=SimpleNamespace(dirty=False),
            oauth_provider=self.provider,
            cookie_secret=b"test-only",
            xsrf_cookies=True,
            **configure(slow_spawn_timeout=0, headers={"X-Existing": "kept"}),
        )

    def test_login_headers_and_xsrf_cookie(self):
        response = self.fetch("/hub/login")
        self.assertEqual(response.code, 200)
        self.assertEqual(self._app.settings["slow_spawn_timeout"], 0)
        self.assertEqual(response.headers["X-Existing"], "kept")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["Referrer-Policy"], "same-origin")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        cookie = SimpleCookie(response.headers["Set-Cookie"])["_xsrf"]
        self.assertTrue(cookie["secure"])
        self.assertEqual(cookie["samesite"], "Lax")
        self.assertEqual(cookie["path"], "/hub/")
        self.assertFalse(cookie["domain"])
        self.assertFalse(cookie["httponly"])  # Hub JavaScript reads the token.

    def test_xsrf_options_preserve_upstream_fallback_and_explicit_overrides(self):
        options = configure(cookie_options={"max_age": 600})["xsrf_cookie_kwargs"]
        self.assertEqual(options, {"max_age": 600, "secure": True, "samesite": "Lax"})
        options = configure(cookie_options={"max_age": 600}, xsrf_cookie_kwargs={"secure": False, "max_age": 60})
        self.assertEqual(options["xsrf_cookie_kwargs"], {"max_age": 60, "secure": True, "samesite": "Lax"})

    def test_consent_post_with_same_origin_referrer_and_xsrf(self):
        path = "/hub/api/oauth2/authorize"
        page = self.fetch(path)
        self.assertEqual(page.code, 200)
        cookie = SimpleCookie(page.headers["Set-Cookie"])["_xsrf"]
        response = self.fetch(
            path, method="POST", follow_redirects=False,
            headers={"Referer": self.get_url(path), "Cookie": f"_xsrf={cookie.coded_value}"},
            body=urlencode({"_xsrf": cookie.value, "scopes": "identify"}),
        )
        self.assertEqual(response.code, 302)
        self.assertEqual(response.headers["Location"], "/callback")
        self.provider.create_authorization_response.assert_called_once()

    def test_versioned_static_files_stay_cacheable(self):
        response = self.fetch("/hub/static/scigethub-logo.svg?v=1")
        self.assertEqual(response.code, 200)
        self.assertIn("max-age=", response.headers["Cache-Control"])
        self.assertNotIn("no-store", response.headers["Cache-Control"])
