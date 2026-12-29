"""Unit tests for dual-provider login `?next=` preservation and safety."""

from __future__ import annotations

import hashlib
from html.parser import HTMLParser
import importlib.util
import pathlib
import re
import sys
import types
import unittest
from unittest import mock
from urllib.parse import parse_qs, quote, quote_plus, urlparse, urlsplit

import jinja2
import yaml

try:
    from jupyterhub.handlers.login import LoginHandler as _RealLoginHandler
    from oauthenticator.oauth2 import OAuthLoginHandler as _RealOAuthLoginHandler
    from tornado.escape import url_escape as _tornado_url_escape
    from traitlets.config import Config as _TraitletsConfig

    HAS_HUB_DEPS = True
except ImportError:  # pragma: no cover - host test runner without Hub packages
    _RealLoginHandler = None
    _RealOAuthLoginHandler = None
    _tornado_url_escape = None
    _TraitletsConfig = None
    HAS_HUB_DEPS = False


CHART_DIR = pathlib.Path(__file__).resolve().parents[1]
FILES_DIR = CHART_DIR / "files"
DUAL_AUTH_PATH = FILES_DIR / "dual_auth.py"


class _AnchorParser(HTMLParser):
    """Minimal strict HTML parser to verify rendered tags and anchor hrefs."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.anchors: list[dict[str, object]] = []
        self._in_anchor = False
        self._current_anchor: dict[str, object] | None = None
        self._text_parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        if tag == "a":
            attr_map = dict(attrs)
            self._current_anchor = {
                "href": attr_map.get("href"),
                "attrs": sorted(attr_map.keys()),
                "text": "",
            }
            self._in_anchor = True
            self._text_parts = []

    def handle_data(self, data):
        if self._in_anchor:
            self._text_parts.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._in_anchor and self._current_anchor is not None:
            self._current_anchor["text"] = "".join(self._text_parts).strip()
            self.anchors.append(self._current_anchor)
            self._in_anchor = False
            self._current_anchor = None
            self._text_parts = []


def _load_dual_auth_custom_html() -> str:
    """Instantiate dual_auth's authenticator and return its custom_html."""
    if HAS_HUB_DEPS:
        spec = importlib.util.spec_from_file_location("dual_auth_real_test", DUAL_AUTH_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        c = _TraitletsConfig()
        c.JupyterHub.authenticator_class = "github"
        mod.install(c)
        auth = c.JupyterHub.authenticator_class(config=c)
        return auth.custom_html

    class _StubOAuthenticator:
        login_handler = object
        callback_handler = object

        def __init__(self, **kwargs):
            self.config = kwargs.get("config")
            self.admin_users = kwargs.get("admin_users", set())
            self.blocked_users = kwargs.get("blocked_users", set())
            self.enable_auth_state = kwargs.get("enable_auth_state", False)
            self.check_blocked_users = False

    fake_oauthenticator = types.ModuleType("oauthenticator")
    fake_generic = types.ModuleType("oauthenticator.generic")
    fake_generic.GenericOAuthenticator = _StubOAuthenticator
    fake_github = types.ModuleType("oauthenticator.github")
    fake_github.GitHubOAuthenticator = _StubOAuthenticator
    fake_jupyterhub = types.ModuleType("jupyterhub")
    fake_utils = types.ModuleType("jupyterhub.utils")
    fake_utils.url_path_join = lambda *parts: "/".join(p.strip("/") for p in parts)

    stubs = {
        "oauthenticator": fake_oauthenticator,
        "oauthenticator.generic": fake_generic,
        "oauthenticator.github": fake_github,
        "jupyterhub": fake_jupyterhub,
        "jupyterhub.utils": fake_utils,
    }
    with mock.patch.dict(sys.modules, stubs):
        spec = importlib.util.spec_from_file_location("dual_auth_stub_test", DUAL_AUTH_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        c = types.SimpleNamespace(
            JupyterHub=types.SimpleNamespace(authenticator_class="github"),
            Authenticator=types.SimpleNamespace(auto_login=True),
        )
        mod.install(c)
        auth = c.JupyterHub.authenticator_class()
        return auth.custom_html


def _url_escape(value: str) -> str:
    """Match JupyterHub 5.5.5 LoginHandler._render: tornado.escape.url_escape (plus=True)."""
    if _tornado_url_escape is not None:
        return _tornado_url_escape(value)
    return quote_plus(value)


def _render_like_login_handler(custom_html: str, raw_next: str | None) -> str:
    """Render custom_html identically to JupyterHub 5.5.5 LoginHandler._render.

    JupyterHub constructs ``jinja2.Template(custom_html)`` (autoescape=False)
    and passes ``next = url_escape(self.get_argument('next', default=''))``.
    """
    context = {}
    if raw_next is not None:
        context["next"] = _url_escape(raw_next)
    return jinja2.Template(custom_html).render(**context)


def _stock_oauth_get_next_url(next_arg: str | None) -> str | None:
    """Invoke stock OAuthLoginHandler._get_next_url (oauthenticator 17.4.0)."""
    if _RealOAuthLoginHandler is not None:
        dummy = types.SimpleNamespace(
            get_argument=lambda name, default=None: next_arg if name == "next" else default
        )
        return _RealOAuthLoginHandler._get_next_url(dummy)

    # Mirrors oauthenticator 17.4.0 OAuthLoginHandler._get_next_url verbatim.
    if next_arg:
        next_url = next_arg.replace("\\", quote("\\"))
        urlinfo = urlparse(next_url)
        return urlinfo._replace(
            scheme="", netloc="", path="/" + urlinfo.path.lstrip("/")
        ).geturl()
    return None


def _extract_provider_hrefs(html: str) -> tuple[str, str, _AnchorParser]:
    parser = _AnchorParser()
    parser.feed(html)
    parser.close()
    by_text = {a["text"]: a["href"] for a in parser.anchors}
    return by_text["Sign in with AAF"], by_text["Sign in with GitHub"], parser


class DualAuthLoginNextTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.custom_html = _load_dual_auth_custom_html()

    def test_custom_html_has_no_unintended_jinja_delimiters(self):
        # Only the two provider href query guards may contain Jinja delimiters.
        expected_expr = "{% if next %}?next={{ next | e }}{% endif %}"
        stripped = self.custom_html.replace(expected_expr, "")
        self.assertEqual(self.custom_html.count(expected_expr), 2)
        for token in ("{{", "}}", "{%", "%}"):
            self.assertNotIn(token, stripped)

    def test_empty_or_missing_next_renders_clean_provider_hrefs(self):
        for raw_next in ("", None):
            with self.subTest(raw_next=raw_next):
                html = _render_like_login_handler(self.custom_html, raw_next)
                aaf_href, gh_href, parser = _extract_provider_hrefs(html)
                self.assertEqual(parser.tags, ["div", "p", "a", "a"])
                self.assertEqual(aaf_href, "oauth_login")
                self.assertEqual(gh_href, "github/oauth_login")
                self.assertNotIn("?next=", html)
                for token in ("{{", "}}", "{%", "%}"):
                    self.assertNotIn(token, html)

    def test_nested_oauth_authorize_urls_survive_intact_on_both_buttons(self):
        authorize_urls = [
            (
                "/hub/api/oauth2/authorize"
                "?client_id=service-omop"
                "&redirect_uri=https%3A%2F%2Fomop.example.org%2Fjh-auth%2Fcallback"
                "&response_type=code"
                "&state=abc%2B123%3D%3D"
            ),
            (
                "/hub/api/oauth2/authorize"
                "?client_id=service-data2evidence"
                "&redirect_uri=https%3A%2F%2Fd2e.example.org%2Fjh-auth%2Fcallback%3Freturn%3D%2Fportal"
                "&response_type=code"
                "&scope=read%3Ausers+access%3Aservices"
                "&state=nonce-42"
            ),
            (
                "/hub/api/oauth2/authorize"
                "?client_id=service-openmetadata"
                "&redirect_uri=https%3A%2F%2Fom.example.org%2Fjh-auth%2Fcallback"
                "&response_type=code"
                "&state=s1"
            ),
            (
                "/hub/api/oauth2/authorize"
                "?client_id=service-webknossos"
                "&redirect_uri=https%3A%2F%2Fwk.example.org%2Fjh-auth%2Fcallback"
                "&response_type=code"
                "&state=s2"
            ),
        ]

        for target in authorize_urls:
            with self.subTest(target=target):
                html = _render_like_login_handler(self.custom_html, target)
                aaf_href, gh_href, parser = _extract_provider_hrefs(html)
                self.assertEqual(parser.tags, ["div", "p", "a", "a"])
                self.assertTrue(aaf_href.startswith("oauth_login?next="))
                self.assertTrue(gh_href.startswith("github/oauth_login?next="))

                for href in (aaf_href, gh_href):
                    parsed = urlsplit(href)
                    qs = parse_qs(parsed.query, keep_blank_values=True)
                    self.assertEqual(list(qs.keys()), ["next"])
                    self.assertEqual(len(qs["next"]), 1)
                    # Decodes back to exact nested authorize URL (no double-encoding).
                    self.assertEqual(qs["next"][0], target)
                    # Stock OAuthLoginHandler._get_next_url keeps it verbatim.
                    self.assertEqual(_stock_oauth_get_next_url(qs["next"][0]), target)

    def test_hostile_next_values_are_escaped_and_neutralized(self):
        hostile_cases = [
            ("https://evil.example", "/"),
            ("https://evil.example/phish?x=1", "/phish?x=1"),
            ("//evil.example", "/"),
            ("//evil.example/phish", "/phish"),
            (r"/\evil.example", "/%5Cevil.example"),
            ('"><script>alert(1)</script>', '/"><script>alert(1)</script>'),
            ("'><script>alert(1)</script>", "/'><script>alert(1)</script>"),
        ]

        for hostile, expected_normalized in hostile_cases:
            with self.subTest(mode="login_handler", hostile=hostile):
                html = _render_like_login_handler(self.custom_html, hostile)
                self.assertNotIn("<script", html.lower())
                aaf_href, gh_href, parser = _extract_provider_hrefs(html)
                self.assertEqual(parser.tags, ["div", "p", "a", "a"])
                for anchor in parser.anchors:
                    self.assertEqual(anchor["attrs"], ["class", "href"])
                self.assertTrue(aaf_href.startswith("oauth_login?next="))
                self.assertTrue(gh_href.startswith("github/oauth_login?next="))

                for href in (aaf_href, gh_href):
                    next_param = parse_qs(urlsplit(href).query, keep_blank_values=True)["next"][0]
                    normalized = _stock_oauth_get_next_url(next_param)
                    self.assertEqual(normalized, expected_normalized)
                    parsed_norm = urlparse(normalized)
                    self.assertEqual(parsed_norm.scheme, "")
                    self.assertEqual(parsed_norm.netloc, "")
                    self.assertTrue(normalized.startswith("/"))
                    self.assertFalse(normalized.startswith("//"))
                    self.assertNotIn("\\", normalized)

            # Defense-in-depth: even if rendered directly with raw unescaped `next`
            # under Jinja2 Template(autoescape=False), `| e` blocks attribute breakout.
            with self.subTest(mode="raw_template_context", hostile=hostile):
                raw_html = jinja2.Template(self.custom_html).render(next=hostile)
                self.assertNotIn("<script", raw_html.lower())
                if "<script>" in hostile:
                    self.assertIn("&lt;script&gt;", raw_html)
                aaf_href, gh_href, parser = _extract_provider_hrefs(raw_html)
                self.assertEqual(parser.tags, ["div", "p", "a", "a"])
                for anchor in parser.anchors:
                    self.assertEqual(anchor["attrs"], ["class", "href"])
                self.assertTrue(aaf_href.startswith("oauth_login?next="))
                self.assertTrue(gh_href.startswith("github/oauth_login?next="))

    def test_values_dual_auth_module_sha256_matches_file_for_hub_rollout(self):
        expected = hashlib.sha256(DUAL_AUTH_PATH.read_bytes()).hexdigest()[:12]
        values_text = (CHART_DIR / "values.yaml").read_text(encoding="utf-8")
        match = re.search(r'dualAuthModuleSha256:\s*"([0-9a-f]{12})"', values_text)
        self.assertIsNotNone(match, "dualAuthModuleSha256 missing from charts/jupyter/values.yaml")
        self.assertEqual(match.group(1), expected)

        parsed = yaml.safe_load(values_text)
        self.assertEqual(parsed["jupyterhub"]["custom"]["dualAuthModuleSha256"], expected)


@unittest.skipUnless(HAS_HUB_DEPS, "requires jupyterhub/oauthenticator Hub image dependencies")
class DualAuthHubImageIntegrationTest(unittest.TestCase):
    """Runs against real JupyterHub 5.5.5 + oauthenticator 17.4.0 when installed."""

    def test_real_login_handler_and_both_provider_handlers_preserve_and_normalize_next(self):
        spec = importlib.util.spec_from_file_location("dual_auth_integration", DUAL_AUTH_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        c = _TraitletsConfig()
        c.JupyterHub.authenticator_class = "github"
        mod.install(c)
        auth = c.JupyterHub.authenticator_class(config=c)
        handlers = dict(auth.get_handlers(types.SimpleNamespace()))

        aaf_login_cls = handlers["/oauth_login"]
        gh_login_cls = handlers["/github/oauth_login"]

        nested_next = (
            "/hub/api/oauth2/authorize"
            "?client_id=service-omop"
            "&redirect_uri=https%3A%2F%2Fomop.example.org%2Fjh-auth%2Fcallback"
            "&response_type=code"
            "&state=real-hub-test"
        )

        captured = {}

        class _FakeLoginHandler(_RealLoginHandler):
            def __init__(self, next_val):
                self._next_val = next_val
                self.application = types.SimpleNamespace(
                    settings={
                        "authenticator": auth,
                        "hub": types.SimpleNamespace(base_url="/hub/"),
                        "login_url": "/hub/login",
                    }
                )

            @property
            def xsrf_token(self):
                return b"test-xsrf-token"

            def get_argument(self, name, default=""):
                if name == "next":
                    return self._next_val
                return default

            def render_template(self, name, **ns):
                captured["template"] = name
                captured["ns"] = ns
                return ns["custom_html"]

        empty_html = _FakeLoginHandler("")._render()
        self.assertEqual(captured["template"], "login.html")
        e_aaf, e_gh, e_parser = _extract_provider_hrefs(empty_html)
        self.assertEqual(e_parser.tags, ["div", "p", "a", "a"])
        self.assertEqual(e_aaf, "oauth_login")
        self.assertEqual(e_gh, "github/oauth_login")
        self.assertNotIn("?next=", empty_html)

        rendered = _FakeLoginHandler(nested_next)._render()
        self.assertEqual(captured["template"], "login.html")
        aaf_href, gh_href, _ = _extract_provider_hrefs(rendered)

        for handler_cls, href in ((aaf_login_cls, aaf_href), (gh_login_cls, gh_href)):
            arg_next = parse_qs(urlsplit(href).query, keep_blank_values=True)["next"][0]
            fake_oauth_handler = types.SimpleNamespace(
                get_argument=lambda name, default=None, v=arg_next: v if name == "next" else default
            )
            self.assertEqual(handler_cls._get_next_url(fake_oauth_handler), nested_next)

        # Hostile redirect and attribute-injection inputs neutralized by real
        # LoginHandler._render and both provider login handlers.
        for hostile, expected in (
            ("https://evil.example", "/"),
            ("//evil.example", "/"),
            (r"/\evil.example", "/%5Cevil.example"),
            ('"><script>alert(1)</script>', '/"><script>alert(1)</script>'),
        ):
            hostile_html = _FakeLoginHandler(hostile)._render()
            self.assertNotIn("<script", hostile_html.lower())
            h_aaf, h_gh, h_parser = _extract_provider_hrefs(hostile_html)
            self.assertEqual(h_parser.tags, ["div", "p", "a", "a"])
            for anchor in h_parser.anchors:
                self.assertEqual(anchor["attrs"], ["class", "href"])
            for handler_cls, href in ((aaf_login_cls, h_aaf), (gh_login_cls, h_gh)):
                arg_next = parse_qs(urlsplit(href).query, keep_blank_values=True)["next"][0]
                fake_oauth_handler = types.SimpleNamespace(
                    get_argument=lambda name, default=None, v=arg_next: v if name == "next" else default
                )
                self.assertEqual(handler_cls._get_next_url(fake_oauth_handler), expected)


if __name__ == "__main__":
    unittest.main()
