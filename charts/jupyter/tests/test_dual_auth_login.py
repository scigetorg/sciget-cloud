"""Unit tests for dual-provider login `?next=` preservation and safety."""

from __future__ import annotations

import asyncio
import base64
import hashlib
from html.parser import HTMLParser
import importlib.util
import json
import pathlib
import re
import sys
import tempfile
import time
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


def _load_dual_auth_module_and_auth(
    *, aaf_enabled=True, orcid_enabled=False, extra_config=None, with_approval=True
):
    """Instantiate dual_auth's authenticator and return (module, auth_instance)."""
    if HAS_HUB_DEPS:
        from oauthenticator.github import GitHubOAuthenticator as _RealGitHub

        spec = importlib.util.spec_from_file_location("dual_auth_real_test", DUAL_AUTH_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        c = _TraitletsConfig()
        if with_approval and orcid_enabled:
            class _ApprovedBase(_RealGitHub):
                approval_runtime = types.SimpleNamespace(
                    store=types.SimpleNamespace(
                        record_identity=lambda *a, **k: None,
                        status=lambda *a, **k: "unapproved",
                    )
                )

            c.JupyterHub.authenticator_class = _ApprovedBase
        else:
            c.JupyterHub.authenticator_class = "github"
        for section, values in (extra_config or {}).items():
            for key, val in values.items():
                setattr(getattr(c, section), key, val)
        mod.install(c, aaf_enabled=aaf_enabled, orcid_enabled=orcid_enabled)
        auth = c.JupyterHub.authenticator_class(config=c)
        return mod, auth

    class _StubOAuthenticator:
        login_handler = type("_StubLoginHandler", (), {})
        callback_handler = type("_StubCallbackHandler", (), {})

        def __init__(self, **kwargs):
            self.config = kwargs.get("config") or {}
            self.admin_users = kwargs.get("admin_users", set())
            self.blocked_users = kwargs.get("blocked_users", set())
            self.enable_auth_state = kwargs.get("enable_auth_state", False)
            self.allow_all = kwargs.get("allow_all", False)
            self.allow_existing_users = kwargs.get("allow_existing_users", True)
            self.check_blocked_users = lambda username, authentication=None: True
            # Apply matching config section attributes (simulating traitlets).
            if isinstance(self.config, dict):
                for cls in reversed(type(self).__mro__):
                    sec = self.config.get(cls.__name__)
                    if isinstance(sec, dict):
                        for k, v in sec.items():
                            setattr(self, k, v)

        def normalize_username(self, username):
            return (username or "").strip().lower()

        def get_handlers(self, app):
            return [(r"/oauth_login", self.login_handler), (r"/oauth_callback", self.callback_handler)]

        async def token_to_user(self, token_info):
            return getattr(self, "_stub_userinfo", {})

        async def authenticate(self, handler, data=None, **kwargs):
            if hasattr(self, "_stub_auth_result"):
                return dict(self._stub_auth_result)
            token_info = getattr(self, "_stub_token_info", {})
            user_info = await self.token_to_user(token_info)
            username = self.normalize_username(self.user_info_to_username(user_info))
            return {"name": username, "auth_state": {"oauth_user": user_info}}

        async def update_auth_model(self, auth_model):
            return auth_model

        async def refresh_user(self, user, handler=None, **kwargs):
            return True

    fake_oauthenticator = types.ModuleType("oauthenticator")
    fake_generic = types.ModuleType("oauthenticator.generic")
    fake_generic.GenericOAuthenticator = _StubOAuthenticator
    fake_github = types.ModuleType("oauthenticator.github")
    fake_github.GitHubOAuthenticator = _StubOAuthenticator
    fake_oauth2 = types.ModuleType("oauthenticator.oauth2")
    fake_oauth2.OAuthenticator = _StubOAuthenticator
    fake_jupyterhub = types.ModuleType("jupyterhub")
    fake_utils = types.ModuleType("jupyterhub.utils")
    fake_utils.url_path_join = lambda *parts: "/".join(p.strip("/") for p in parts)

    stubs = {
        "oauthenticator": fake_oauthenticator,
        "oauthenticator.generic": fake_generic,
        "oauthenticator.github": fake_github,
        "oauthenticator.oauth2": fake_oauth2,
        "jupyterhub": fake_jupyterhub,
        "jupyterhub.utils": fake_utils,
    }
    with mock.patch.dict(sys.modules, stubs):
        spec = importlib.util.spec_from_file_location("dual_auth_stub_test", DUAL_AUTH_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if with_approval and orcid_enabled:
            class _ApprovedStub(_StubOAuthenticator):
                approval_runtime = types.SimpleNamespace(
                    store=types.SimpleNamespace(
                        record_identity=lambda *a, **k: None,
                        status=lambda *a, **k: "unapproved",
                    )
                )

            base_cls = _ApprovedStub
        else:
            base_cls = "github"
        c = types.SimpleNamespace(
            JupyterHub=types.SimpleNamespace(authenticator_class=base_cls),
            Authenticator=types.SimpleNamespace(auto_login=True),
        )
        mod.install(c, aaf_enabled=aaf_enabled, orcid_enabled=orcid_enabled)
        auth = c.JupyterHub.authenticator_class(config=extra_config or {})
        return mod, auth


def _load_dual_auth_custom_html() -> str:
    """Instantiate dual_auth's authenticator and return its custom_html."""
    _, auth = _load_dual_auth_module_and_auth()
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


def _make_fake_jwt(header: dict, claims: dict) -> str:
    def enc(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{enc(header)}.{enc(claims)}.c2lnbmF0dXJl"


class OrcidDualAuthTest(unittest.TestCase):
    def test_orcid_requires_user_approval_installed_at_runtime(self):
        # P1-1: enabling ORCID without user_approval must fail closed even if allow_all=True.
        with self.assertRaisesRegex(RuntimeError, "userApproval"):
            _load_dual_auth_module_and_auth(
                aaf_enabled=True,
                orcid_enabled=True,
                extra_config={"Authenticator": {"allow_all": True}},
                with_approval=False,
            )

        # Also verify the values.yaml extraConfig.user-approval snippet fails closed
        # both when userApproval is disabled AND when string booleans like "false" are passed.
        values = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        snippet = values["jupyterhub"]["hub"]["extraConfig"]["user-approval"]
        for bad_cfg, expected_err in (
            (
                {
                    "custom.userApproval": {"enabled": False},
                    "custom.orcidOAuth": {"enabled": True},
                },
                "custom.userApproval.enabled=true",
            ),
            (
                {
                    "custom.userApproval": {"enabled": "false"},
                    "custom.orcidOAuth": {"enabled": False},
                },
                "must be a boolean",
            ),
            (
                {
                    "custom.userApproval": {"enabled": True},
                    "custom.orcidOAuth": {"enabled": "false"},
                },
                "must be a boolean",
            ),
        ):
            fake_c = types.SimpleNamespace(
                JupyterHub=types.SimpleNamespace(authenticator_class="github"),
                Authenticator=types.SimpleNamespace(allow_all=True),
            )
            with mock.patch.object(sys, "path", [str(FILES_DIR)] + list(sys.path)):
                with self.assertRaisesRegex(RuntimeError, expected_err):
                    exec(
                        compile(snippet, "extraConfig.user-approval", "exec"),
                        {"c": fake_c, "get_config": lambda k, d=None, m=bad_cfg: m.get(k, d)},
                    )

        # dual_auth.install itself also rejects string booleans.
        mod, _ = _load_dual_auth_module_and_auth(aaf_enabled=True, orcid_enabled=False)
        for bad_kw in ({"orcid_enabled": "false"}, {"aaf_enabled": "false"}):
            with self.assertRaisesRegex(RuntimeError, "must be a boolean"):
                mod.install(
                    types.SimpleNamespace(
                        JupyterHub=types.SimpleNamespace(authenticator_class="github"),
                        Authenticator=types.SimpleNamespace(),
                    ),
                    **bad_kw,
                )

    def test_orcid_button_and_routes_omitted_by_default_fail_closed(self):
        _, auth = _load_dual_auth_module_and_auth(aaf_enabled=True, orcid_enabled=False)
        self.assertIsNone(auth.orcid)
        self.assertNotIn("Sign in with ORCID", auth.custom_html)
        self.assertNotIn("orcid/oauth_login", auth.custom_html)
        handlers = dict(auth.get_handlers(types.SimpleNamespace()))
        self.assertNotIn("/orcid/oauth_login", handlers)
        self.assertNotIn("/orcid/oauth_callback", handlers)

    def test_orcid_button_routes_cookie_and_next_preservation_when_enabled(self):
        _, auth = _load_dual_auth_module_and_auth(
            aaf_enabled=True,
            orcid_enabled=True,
            extra_config={
                "GenericOAuthenticator": {
                    "client_id": "aaf-client",
                    "client_secret": "aaf-secret",
                    "authorize_url": "https://aaf.example.org/authorize",
                },
                "ORCIDOAuthenticator": {
                    "client_id": "APP-ORCID-TEST",
                    "client_secret": "orcid-secret",
                },
            },
        )
        self.assertIsNotNone(auth.orcid)
        # Config isolation: AAF GenericOAuthenticator settings must never leak to ORCID.
        self.assertEqual(auth.orcid.client_id, "APP-ORCID-TEST")
        self.assertEqual(auth.orcid.client_secret, "orcid-secret")
        self.assertEqual(auth.orcid.authorize_url, "https://orcid.org/oauth/authorize")

        # Separate routes and dedicated Secure + HttpOnly + SameSite=Lax state cookie.
        handlers = dict(auth.get_handlers(types.SimpleNamespace()))
        self.assertIn("/oauth_login", handlers)
        self.assertIn("/github/oauth_login", handlers)
        self.assertIn("/orcid/oauth_login", handlers)
        self.assertIn("/orcid/oauth_callback", handlers)

        recorded_cookies = []
        login_inst = types.SimpleNamespace(
            _set_cookie=lambda name, val, **kw: recorded_cookies.append((name, val, kw))
        )
        handlers["/orcid/oauth_login"].set_state_cookie(login_inst, "state-123")
        self.assertEqual(
            recorded_cookies,
            [
                (
                    "orcid-oauth-state",
                    "state-123",
                    {
                        "expires_days": 1,
                        "httponly": True,
                        "secure": True,
                        "samesite": "Lax",
                    },
                )
            ],
        )

        cleared = []
        cb_inst = types.SimpleNamespace(
            _state_cookie=None,
            get_secure_cookie=lambda name: b"state-123" if name == "orcid-oauth-state" else None,
            clear_cookie=lambda name: cleared.append(name),
        )
        self.assertEqual(handlers["/orcid/oauth_callback"].get_state_cookie(cb_inst), "state-123")
        self.assertEqual(cleared, ["orcid-oauth-state"])

        # Login button preserves ?next= and escapes hostile values.
        rendered = _render_like_login_handler(auth.custom_html, "/hub/api/oauth2/authorize?state=ok")
        parser = _AnchorParser()
        parser.feed(rendered)
        parser.close()
        by_text = {a["text"]: a["href"] for a in parser.anchors}
        self.assertIn("Sign in with AAF", by_text)
        self.assertIn("Sign in with GitHub", by_text)
        self.assertIn("Sign in with ORCID", by_text)
        self.assertTrue(by_text["Sign in with ORCID"].startswith("orcid/oauth_login?next="))

        # GitHub + ORCID without AAF omits AAF routes and button.
        _, gh_orcid_auth = _load_dual_auth_module_and_auth(aaf_enabled=False, orcid_enabled=True)
        self.assertIsNone(gh_orcid_auth.aaf)
        self.assertNotIn("Sign in with AAF", gh_orcid_auth.custom_html)
        self.assertIn("Sign in with GitHub", gh_orcid_auth.custom_html)
        self.assertIn("Sign in with ORCID", gh_orcid_auth.custom_html)
        gh_orcid_handlers = dict(gh_orcid_auth.get_handlers(types.SimpleNamespace()))
        self.assertNotIn("/oauth_login", gh_orcid_handlers)
        self.assertIn("/orcid/oauth_login", gh_orcid_handlers)

    def test_orcid_config_isolation_rejects_env_fallbacks_and_tls_disable(self):
        # P1-4: OAUTH_* env vars and OAuthenticator/GenericOAuthenticator sections
        # must NEVER supply credentials, callback URLs, or disable TLS verification.
        env_overrides = {
            "OAUTH_CLIENT_ID": "env-shared-client",
            "OAUTH_CLIENT_SECRET": "env-shared-secret",
            "OAUTH_CALLBACK_URL": "https://wrong.example/callback",
            "OAUTH_TLS_VERIFY": "0",
        }
        with mock.patch.dict("os.environ", env_overrides, clear=False):
            _, auth = _load_dual_auth_module_and_auth(
                aaf_enabled=True,
                orcid_enabled=True,
                extra_config={
                    "OAuthenticator": {
                        "client_id": "shared-oauth-id",
                        "client_secret": "shared-oauth-secret",
                        "validate_server_cert": False,
                    },
                    "GenericOAuthenticator": {
                        "client_id": "aaf-client",
                        "client_secret": "aaf-secret",
                    },
                    "ORCIDOAuthenticator": {
                        "client_id": "APP-ORCID-ONLY",
                    },
                },
            )
            self.assertEqual(auth.orcid.client_id, "APP-ORCID-ONLY")
            self.assertEqual(getattr(auth.orcid, "client_secret", ""), "")
            self.assertEqual(getattr(auth.orcid, "oauth_callback_url", ""), "")
            self.assertIs(auth.orcid.validate_server_cert, True)
            with self.assertRaisesRegex(ValueError, "client_id and client_secret"):
                auth.orcid._validate_runtime_config()

        # Explicitly disabling TLS verification on ORCIDOAuthenticator fails closed.
        with self.assertRaisesRegex(ValueError, "TLS certificate verification"):
            _load_dual_auth_module_and_auth(
                aaf_enabled=True,
                orcid_enabled=True,
                extra_config={
                    "ORCIDOAuthenticator": {
                        "client_id": "APP-ORCID-TLS",
                        "client_secret": "orcid-secret",
                        "validate_server_cert": False,
                    }
                },
            )

        _, tls_auth = _load_dual_auth_module_and_auth(
            aaf_enabled=True,
            orcid_enabled=True,
            extra_config={
                "ORCIDOAuthenticator": {
                    "client_id": "APP-ORCID-TLS",
                    "client_secret": "orcid-secret",
                }
            },
        )
        tls_auth.orcid.http_request_kwargs = {"validate_cert": False}
        with self.assertRaisesRegex(ValueError, "validate_cert=False"):
            tls_auth.orcid._validate_runtime_config()
        tls_auth.orcid.http_request_kwargs = {}
        with self.assertRaisesRegex(ValueError, "validate_cert=False"):
            asyncio.run(tls_auth.orcid.httpfetch("https://orcid.org/oauth/token", validate_cert=False))

    def test_direct_orcid_authenticator_instantiation_isolates_shared_oauth_config(self):
        # P2: Constructing ORCIDOAuthenticator(config=c) directly outside install()
        # must strip OAuthenticator and sibling provider sections so shared secrets
        # and validate_server_cert=False never leak.
        mod, _ = _load_dual_auth_module_and_auth(aaf_enabled=True, orcid_enabled=False)
        if HAS_HUB_DEPS:
            c = _TraitletsConfig()
            c.OAuthenticator.client_id = "shared-oauth-id"
            c.OAuthenticator.client_secret = "shared-secret"
            c.OAuthenticator.validate_server_cert = False
            c.GenericOAuthenticator.client_secret = "aaf-secret"
            c.GitHubOAuthenticator.client_secret = "gh-secret"
            c.CILogonOAuthenticator.client_secret = "ci-secret"
            c.ORCIDOAuthenticator.client_id = "APP-ORCID-DIRECT"
            direct = mod.ORCIDOAuthenticator(config=c)
            self.assertEqual(direct.client_id, "APP-ORCID-DIRECT")
            self.assertEqual(direct.client_secret, "")
            self.assertIs(direct.validate_server_cert, True)

            # update_config() must also strip OAuthenticator/sibling sections.
            c2 = _TraitletsConfig()
            c2.OAuthenticator.client_secret = "late-shared-secret"
            c2.OAuthenticator.validate_server_cert = False
            direct.update_config(c2)
            self.assertEqual(direct.client_secret, "")
            self.assertIs(direct.validate_server_cert, True)
        else:
            raw_cfg = {
                "OAuthenticator": {
                    "client_id": "shared-oauth-id",
                    "client_secret": "shared-secret",
                    "validate_server_cert": False,
                },
                "GenericOAuthenticator": {"client_secret": "aaf-secret"},
                "GitHubOAuthenticator": {"client_secret": "gh-secret"},
                "CILogonOAuthenticator": {"client_secret": "ci-secret"},
                "ORCIDOAuthenticator": {"client_id": "APP-ORCID-DIRECT"},
            }
            direct = mod.ORCIDOAuthenticator(config=raw_cfg)
            self.assertEqual(direct.client_id, "APP-ORCID-DIRECT")
            self.assertEqual(getattr(direct, "client_secret", ""), "")
            self.assertIs(direct.validate_server_cert, True)

    def test_orcid_id_checksum_ascii_and_token_response_validation(self):
        mod, auth = _load_dual_auth_module_and_auth(
            aaf_enabled=True,
            orcid_enabled=True,
            extra_config={
                "ORCIDOAuthenticator": {
                    "client_id": "APP-ORCID-123",
                    "client_secret": "orcid-secret",
                }
            },
        )
        # Valid ISO 7064 MOD 11-2 checksums (both X-ending and digit-ending).
        self.assertEqual(
            mod.format_orcid_username("0000-0002-1694-233X"),
            "orcid_0000-0002-1694-233x",
        )
        self.assertEqual(
            mod.format_orcid_username("0000-0002-1825-0097"),
            "orcid_0000-0002-1825-0097",
        )
        for bad_id in (
            None,
            "",
            "0000-0002-1694-233x",  # lowercase x rejected upstream
            "0000-0002-1825-009X",  # invalid ISO 7064 MOD 11-2 checksum (expected 7)
            "0000-0002-1825-0098",  # invalid ISO 7064 MOD 11-2 checksum (expected 7)
            "００００-０００２-１８２５-００９７",  # Unicode fullwidth digits rejected
            "0000-0002-1825-00999",
            "0000-0002-1825-009Y",
            "https://orcid.org/0000-0002-1825-0097",
            "alice@example.edu",
        ):
            with self.assertRaises(ValueError, msg=f"bad_id={bad_id!r}"):
                mod.validate_orcid_id(bad_id)

        now = time.time()
        valid_orcid = "0000-0002-1694-233X"
        valid_jwt = _make_fake_jwt(
            {"alg": "RS256", "typ": "JWT"},
            {
                "iss": "https://orcid.org",
                "sub": valid_orcid,
                "aud": ["APP-ORCID-123"],
                "azp": "APP-ORCID-123",
                "exp": int(now) + 600,
            },
        )
        orcid_id, _ = mod.validate_orcid_token_response(
            {
                "access_token": "tok-1",
                "token_type": "bearer",
                "orcid": valid_orcid,
                "id_token": valid_jwt,
            },
            expected_issuer="https://orcid.org",
            expected_client_id="APP-ORCID-123",
            scopes=["openid"],
            now=now,
        )
        self.assertEqual(orcid_id, valid_orcid)

        # Reject issuer mismatch, audience mismatch, multi-audience, conflicting azp,
        # expired token, alg=none, and sub/orcid mismatch.
        bad_jwts = [
            _make_fake_jwt(
                {"alg": "RS256"},
                {"iss": "https://evil.example", "sub": valid_orcid, "aud": "APP-ORCID-123", "exp": int(now) + 600},
            ),
            _make_fake_jwt(
                {"alg": "RS256"},
                {"iss": "https://orcid.org", "sub": valid_orcid, "aud": "OTHER-CLIENT", "exp": int(now) + 600},
            ),
            _make_fake_jwt(
                {"alg": "RS256"},
                {"iss": "https://orcid.org", "sub": valid_orcid, "aud": ["APP-ORCID-123", "UNTRUSTED-CLIENT"], "exp": int(now) + 600},
            ),
            _make_fake_jwt(
                {"alg": "RS256"},
                {"iss": "https://orcid.org", "sub": valid_orcid, "aud": ["APP-ORCID-123", "UNTRUSTED-CLIENT"], "azp": "UNTRUSTED-CLIENT", "exp": int(now) + 600},
            ),
            _make_fake_jwt(
                {"alg": "RS256"},
                {"iss": "https://orcid.org", "sub": valid_orcid, "aud": "APP-ORCID-123", "azp": "OTHER-CLIENT", "exp": int(now) + 600},
            ),
            _make_fake_jwt(
                {"alg": "RS256"},
                {"iss": "https://orcid.org", "sub": valid_orcid, "aud": "APP-ORCID-123", "exp": int(now) - 600},
            ),
            _make_fake_jwt(
                {"alg": "none"},
                {"iss": "https://orcid.org", "sub": valid_orcid, "aud": "APP-ORCID-123", "exp": int(now) + 600},
            ),
            _make_fake_jwt(
                {"alg": "RS256"},
                {"iss": "https://orcid.org", "sub": "0000-0002-1825-0097", "aud": "APP-ORCID-123", "exp": int(now) + 600},
            ),
        ]
        for bad_jwt in bad_jwts:
            with self.assertRaises(ValueError):
                mod.validate_orcid_token_response(
                    {
                        "access_token": "tok-1",
                        "token_type": "bearer",
                        "orcid": valid_orcid,
                        "id_token": bad_jwt,
                    },
                    expected_issuer="https://orcid.org",
                    expected_client_id="APP-ORCID-123",
                    scopes=["openid"],
                    now=now,
                )

        # Missing id_token fails under openid scope, succeeds under /authenticate with valid orcid.
        with self.assertRaises(ValueError):
            mod.validate_orcid_token_response(
                {"access_token": "tok-1", "token_type": "bearer", "orcid": valid_orcid},
                expected_issuer="https://orcid.org",
                expected_client_id="APP-ORCID-123",
                scopes=["openid"],
                now=now,
            )
        auth_only_id, _ = mod.validate_orcid_token_response(
            {"access_token": "tok-1", "token_type": "bearer", "orcid": valid_orcid},
            expected_issuer="https://orcid.org",
            expected_client_id="APP-ORCID-123",
            scopes=["/authenticate"],
            now=now,
        )
        self.assertEqual(auth_only_id, valid_orcid)

        # Overbroad scopes and non-HTTPS endpoints are rejected.
        auth.orcid.scope = ["/read-limited"]
        with self.assertRaisesRegex(ValueError, "not allowed"):
            auth.orcid._validate_runtime_config()
        auth.orcid.scope = ["openid"]
        auth.orcid.token_url = "http://orcid.org/oauth/token"
        with self.assertRaisesRegex(ValueError, "https://"):
            auth.orcid._validate_runtime_config()

    def test_namespace_collision_rejection_and_orcid_approval_recording(self):
        _, auth = _load_dual_auth_module_and_auth(
            aaf_enabled=True,
            orcid_enabled=True,
            extra_config={
                "ORCIDOAuthenticator": {
                    "client_id": "APP-ORCID-123",
                    "client_secret": "orcid-secret",
                    "oauth_callback_url": "https://example.test/hub/orcid/oauth_callback",
                }
            },
        )
        approval_spec = importlib.util.spec_from_file_location(
            "user_approval_for_dual_test", FILES_DIR / "user_approval.py"
        )
        approval_mod = importlib.util.module_from_spec(approval_spec)
        approval_spec.loader.exec_module(approval_mod)

        now = int(time.time())
        valid_orcid = "0000-0002-1694-233X"
        valid_user = "orcid_0000-0002-1694-233x"
        orcid_token = {
            "access_token": "tok-1",
            "token_type": "bearer",
            "orcid": valid_orcid,
            "id_token": _make_fake_jwt(
                {"alg": "RS256"},
                {
                    "iss": "https://orcid.org",
                    "sub": valid_orcid,
                    "aud": "APP-ORCID-123",
                    "exp": now + 600,
                },
            ),
        }
        orcid_userinfo = {
            "sub": valid_orcid,
            "id": f"https://orcid.org/{valid_orcid}",
            "email": "spoofed@example.edu",
        }

        if HAS_HUB_DEPS:
            from oauthenticator.generic import GenericOAuthenticator as _RealGeneric
            from oauthenticator.github import GitHubOAuthenticator as _RealGitHub
            from oauthenticator.oauth2 import OAuthenticator as _RealOAuth

            # GitHub claiming orcid_* or AAF email must fail.
            with mock.patch.object(
                _RealGitHub,
                "authenticate",
                new=mock.AsyncMock(return_value={"name": valid_user}),
            ):
                with self.assertRaisesRegex(ValueError, "ORCID namespace"):
                    asyncio.run(auth.authenticate(None))
            with mock.patch.object(
                _RealGitHub,
                "authenticate",
                new=mock.AsyncMock(return_value={"name": "alice@example.edu"}),
            ):
                with self.assertRaisesRegex(ValueError, "AAF namespace"):
                    asyncio.run(auth.authenticate(None))

            # AAF claiming orcid_* must fail.
            with mock.patch.object(
                _RealGeneric,
                "authenticate",
                new=mock.AsyncMock(return_value={"name": valid_user}),
            ):
                with self.assertRaisesRegex(ValueError, "ORCID namespace"):
                    asyncio.run(auth.aaf.authenticate(None))

            # Full real OAuthenticator.authenticate -> token_to_user -> user_info_to_username
            # -> build_auth_state_dict -> update_auth_model flow (recording into approval store).
            from oauthenticator.oauth2 import _serialize_state

            serialized_state = _serialize_state({"state_id": "s1", "code_verifier": "v" * 48})
            fake_handler = types.SimpleNamespace(
                get_argument=lambda key, default="": "auth-code" if key == "code" else default,
                get_state_cookie=lambda: serialized_state,
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                store = approval_mod.ApprovalStore(pathlib.Path(tmpdir) / "approval.sqlite3")
                store.initialize()
                auth.orcid.approval_runtime = types.SimpleNamespace(store=store)
                with (
                    mock.patch.object(
                        auth.orcid, "get_token_info", new=mock.AsyncMock(return_value=orcid_token)
                    ),
                    mock.patch.object(
                        _RealOAuth, "token_to_user", new=mock.AsyncMock(return_value=orcid_userinfo)
                    ),
                ):
                    result = asyncio.run(auth.orcid.authenticate(fake_handler))
                self.assertEqual(result["name"], valid_user)
                self.assertEqual(result["auth_state"]["provider"], "orcid")
                self.assertEqual(result["auth_state"]["orcid_id"], valid_orcid)
                rec = store.get_by_username(valid_user)
                self.assertIsNotNone(rec)
                self.assertEqual(rec["provider"], "orcid")
                self.assertEqual(rec["provider_user_id"], valid_orcid)
                self.assertEqual(rec["status"], "unapproved")
            return
        else:
            # GitHub claiming orcid_* or AAF email must fail.
            auth._stub_auth_result = {"name": valid_user}
            with self.assertRaisesRegex(ValueError, "ORCID namespace"):
                asyncio.run(auth.authenticate(None))
            auth._stub_auth_result = {"name": "alice@example.edu"}
            with self.assertRaisesRegex(ValueError, "AAF namespace"):
                asyncio.run(auth.authenticate(None))

            # AAF claiming orcid_* must fail.
            auth.aaf._stub_auth_result = {"name": valid_user}
            with self.assertRaisesRegex(ValueError, "ORCID namespace"):
                asyncio.run(auth.aaf.authenticate(None))

            # ORCID ignores any email in userinfo and normalizes strictly to orcid_<id>.
            auth.orcid._stub_token_info = orcid_token
            auth.orcid._stub_userinfo = orcid_userinfo
            result = asyncio.run(auth.orcid.authenticate(None))

        self.assertEqual(result["name"], valid_user)
        self.assertEqual(result["auth_state"]["provider"], "orcid")
        self.assertEqual(result["auth_state"]["orcid_id"], valid_orcid)

        # update_auth_model records ("orcid", orcid_id) into approval store.
        with tempfile.TemporaryDirectory() as tmpdir:
            store = approval_mod.ApprovalStore(pathlib.Path(tmpdir) / "approval.sqlite3")
            store.initialize()
            auth.orcid.approval_runtime = types.SimpleNamespace(store=store)
            asyncio.run(auth.orcid.update_auth_model(result))
            rec = store.get_by_username(valid_user)
            self.assertIsNotNone(rec)
            self.assertEqual(rec["provider"], "orcid")
            self.assertEqual(rec["provider_user_id"], valid_orcid)
            self.assertEqual(rec["status"], "unapproved")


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

    def test_real_orcid_state_cookie_flags_and_expired_id_token_refresh(self):
        """Exercise real JupyterHub 5.5.5 cookie flags (P3-10) and OAuthenticator 17.4.0 refresh_user (P2-8)."""
        from oauthenticator.oauth2 import OAuthenticator as _RealOAuth
        from tornado.httputil import HTTPHeaders, HTTPServerRequest, RequestStartLine
        from tornado.web import Application

        _, auth = _load_dual_auth_module_and_auth(
            aaf_enabled=True,
            orcid_enabled=True,
            extra_config={
                "Authenticator": {"enable_auth_state": True},
                "ORCIDOAuthenticator": {
                    "client_id": "APP-ORCID-123",
                    "client_secret": "orcid-secret",
                    "oauth_callback_url": "https://example.test/hub/orcid/oauth_callback",
                },
            },
        )
        handlers = dict(auth.get_handlers(types.SimpleNamespace()))
        orcid_login_cls = handlers["/orcid/oauth_login"]

        # Real JupyterHub 5.5.5 BaseHandler._set_cookie emits HttpOnly, Secure, SameSite=Lax
        # even when the inbound request is plain HTTP behind TLS termination.
        app = Application(
            cookie_secret="test-cookie-secret-for-orcid",
            hub=types.SimpleNamespace(base_url="/hub/"),
        )
        req = HTTPServerRequest(
            start_line=RequestStartLine("GET", "/hub/orcid/oauth_login", "HTTP/1.1"),
            headers=HTTPHeaders({"Host": "example.test"}),
        )
        req.protocol = "http"
        req.connection = types.SimpleNamespace(set_close_callback=lambda cb: None)
        handler = orcid_login_cls(app, req)
        handler.set_state_cookie("state-token-xyz")
        set_cookies = handler._new_cookie.output()
        self.assertIn("orcid-oauth-state=", set_cookies)
        self.assertIn("HttpOnly", set_cookies)
        self.assertIn("Secure", set_cookies)
        self.assertIn("SameSite=Lax", set_cookies)

        # P2-8: refresh_user with expired stored id_token must NOT crash with ValueError.
        valid_orcid = "0000-0002-1694-233X"
        valid_user = "orcid_0000-0002-1694-233x"
        now = int(time.time())
        expired_jwt = _make_fake_jwt(
            {"alg": "RS256"},
            {
                "iss": "https://orcid.org",
                "sub": valid_orcid,
                "aud": "APP-ORCID-123",
                "exp": now - 600,
            },
        )
        fresh_jwt = _make_fake_jwt(
            {"alg": "RS256"},
            {
                "iss": "https://orcid.org",
                "sub": valid_orcid,
                "aud": "APP-ORCID-123",
                "exp": now + 600,
            },
        )

        # Case 1: Expired id_token without refresh_token -> returns False cleanly.
        user_no_rt = types.SimpleNamespace(
            name=valid_user,
            get_auth_state=mock.AsyncMock(
                return_value={
                    "token_response": {
                        "access_token": "old-tok",
                        "token_type": "bearer",
                        "orcid": valid_orcid,
                        "id_token": expired_jwt,
                    }
                }
            ),
        )
        self.assertIs(asyncio.run(auth.refresh_user(user_no_rt)), False)

        # Case 2: Expired id_token with valid refresh_token -> exchanges refresh_token cleanly.
        user_with_rt = types.SimpleNamespace(
            name=valid_user,
            get_auth_state=mock.AsyncMock(
                return_value={
                    "refresh_token": "rt-1",
                    "token_response": {
                        "access_token": "old-tok",
                        "token_type": "bearer",
                        "orcid": valid_orcid,
                        "id_token": expired_jwt,
                    },
                }
            ),
        )
        refreshed_token = {
            "access_token": "new-tok",
            "token_type": "bearer",
            "orcid": valid_orcid,
            "id_token": fresh_jwt,
        }
        refreshed_userinfo = {
            "sub": valid_orcid,
            "id": f"https://orcid.org/{valid_orcid}",
        }
        with (
            mock.patch.object(
                auth.orcid, "get_token_info", new=mock.AsyncMock(return_value=refreshed_token)
            ),
            mock.patch.object(
                _RealOAuth, "token_to_user", new=mock.AsyncMock(return_value=refreshed_userinfo)
            ),
        ):
            refreshed_model = asyncio.run(auth.refresh_user(user_with_rt))
        self.assertIsInstance(refreshed_model, dict)
        self.assertEqual(refreshed_model["name"], valid_user)
        self.assertEqual(refreshed_model["auth_state"]["access_token"], "new-tok")

        # Case 3: Tampered issuer in stored id_token still fails loud with ValueError.
        tampered_jwt = _make_fake_jwt(
            {"alg": "RS256"},
            {
                "iss": "https://evil.example",
                "sub": valid_orcid,
                "aud": "APP-ORCID-123",
                "exp": now + 600,
            },
        )
        user_tampered = types.SimpleNamespace(
            name=valid_user,
            get_auth_state=mock.AsyncMock(
                return_value={
                    "token_response": {
                        "access_token": "tok",
                        "token_type": "bearer",
                        "orcid": valid_orcid,
                        "id_token": tampered_jwt,
                    }
                }
            ),
        )
        with self.assertRaisesRegex(ValueError, "issuer mismatch"):
            asyncio.run(auth.refresh_user(user_tampered))


if __name__ == "__main__":
    unittest.main()
