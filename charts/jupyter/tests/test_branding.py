"""Unit tests for JupyterHub SciGetHub branding configuration and templates."""

from __future__ import annotations

import base64
import hashlib
from html.parser import HTMLParser
import pathlib
import re
import shutil
import subprocess
import sys
import types
import unittest
import xml.etree.ElementTree as ET

import yaml

try:
    import jinja2
except ImportError:  # pragma: no cover - optional when running without Jinja2
    jinja2 = None


CHART_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = CHART_DIR.parents[1]
FILES_DIR = CHART_DIR / "files"
BRANDING_DIR = FILES_DIR / "branding"
if str(FILES_DIR) not in sys.path:
    sys.path.insert(0, str(FILES_DIR))

import branding  # noqa: E402


# Mirrors JupyterHub 5.5.5 share/jupyterhub/templates/page.html structure.
UPSTREAM_PAGE_TEMPLATE = """<!DOCTYPE HTML>
<html lang="en">
  <head>
    <title>{%- block title -%}JupyterHub{%- endblock title -%}</title>
    {% block stylesheet %}<link rel="stylesheet" href="/hub/static/css/style.min.css" />{% endblock stylesheet %}
    {% block favicon %}<link rel="icon" href="/hub/static/favicon.ico" type="image/x-icon">{% endblock favicon %}
    {% block scripts %}<script src="/hub/static/js/darkmode.js"></script>{% endblock scripts %}
    {% block meta %}<meta name="description" content="JupyterHub"><meta name="keywords" content="Jupyter, JupyterHub">{% endblock meta %}
  </head>
  <body>
    {% block nav_bar %}
      <nav class="navbar navbar-expand-sm bg-body-tertiary mb-4">
        <div class="container-fluid">
          {% block logo %}
            <span id="jupyterhub-logo" class="navbar-brand">
              <a href="{{ logo_url or base_url }}">
                <img src="{{ base_url }}logo" alt="JupyterHub logo" class="jpy-logo" title="Home" />
              </a>
            </span>
          {% endblock logo %}
          {% if user %}
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#thenavbar">
              <span class="navbar-toggler-icon"></span>
            </button>
          {% endif %}
          <div class="collapse navbar-collapse" id="thenavbar">
            <ul class="navbar-nav me-auto mb-0">
              {% if user %}
                {% block nav_bar_left_items %}
                  <li class="nav-item"><a class="nav-link" href="{{ base_url }}home">Home</a></li>
                {% endblock nav_bar_left_items %}
              {% endif %}
            </ul>
            <ul class="nav navbar-nav me-2">
              {% block nav_bar_right_items %}
                <li class="nav-item">
                  {% block theme_toggle %}
                    <button class="btn btn-sm" id="dark-theme-toggle" aria-label="Toggle dark mode" title="Toggle dark mode">
                      <i aria-hidden="true" class="fa fa-circle-half-stroke"></i>
                    </button>
                  {% endblock theme_toggle %}
                </li>
                <li class="nav-item">
                  {% block login_widget %}
                    <span id="login_widget">
                      {% if user %}
                        <span class="me-1">{{ user.name }}</span>
                        <a id="logout" role="button" class="btn btn-sm btn-outline-contrast" href="{{ logout_url }}">Logout</a>
                      {% else %}
                        <a id="login" role="button" class="btn btn-sm btn-outline-contrast" href="{{ login_url }}">Login</a>
                      {% endif %}
                    </span>
                  {% endblock login_widget %}
                </li>
              {% endblock nav_bar_right_items %}
            </ul>
          </div>
          {% block header %}{% endblock header %}
        </div>
      </nav>
    {% endblock nav_bar %}
    {% block announcement %}
      {% if announcement %}
        <div class="container text-center announcement alert alert-warning">{{ announcement | safe }}</div>
      {% endif %}
    {% endblock announcement %}
    {% block main %}{% endblock main %}
    {% block footer %}{% endblock footer %}
    {% block script %}{% endblock script %}
  </body>
</html>
"""

UPSTREAM_LOGIN_TEMPLATE = """{% extends "page.html" %}
{% block login_widget %}{% endblock login_widget %}
{% block main %}
  {% block login %}
    <div id="login-main" class="container">
      {% block login_container %}
        {% if custom_html %}
          {{ custom_html | safe }}
        {% elif login_service %}
          <div class="service-login">
            <a role="button" class="btn btn-jupyter btn-lg" href="{{ authenticator_login_url }}">Sign in with {{ login_service }}</a>
          </div>
        {% else %}
          <form action="{{ authenticator_login_url }}" method="post" role="form">
            <div class="auth-form-header"><h1>Sign in</h1></div>
          </form>
        {% endif %}
      {% endblock login_container %}
    </div>
  {% endblock login %}
{% endblock main %}
"""

UPSTREAM_ERROR_TEMPLATE = """{% extends "page.html" %}
{% block login_widget %}{% endblock login_widget %}
{% block main %}
  <div class="error">
    {% block h1_error %}
      <h1>{{ status_code }} : {{ status_message }}</h1>
    {% endblock h1_error %}
    {% block error_detail %}
      {% if message_html %}
        <p>{{ message_html | safe }}</p>
      {% elif message %}
        <p>{{ message }}</p>
      {% endif %}
      {% if extra_error_html %}<p>{{ extra_error_html | safe }}</p>{% endif %}
    {% endblock error_detail %}
  </div>
{% endblock main %}
"""

UPSTREAM_HOME_TEMPLATE = """{% extends "page.html" %}
{% block main %}
  <div class="container">
    <h1 class="visually-hidden">JupyterHub home page</h1>
    <div class="row">
      <div class="text-center">
        {% if default_server.active %}<a id="stop" role="button" class="btn btn-lg btn-danger">Stop My Server</a>{% endif %}
        <a id="start" role="button" class="btn btn-lg btn-primary" href="{{ url }}">
          {% if not default_server.active %}Start{% endif %} My Server
        </a>
      </div>
    </div>
  </div>
{% endblock main %}
{% block script %}
  {{ super() }}
  <script type="text/javascript">require(["home"]);</script>
{% endblock script %}
"""


def _relative_luminance(hex_color: str) -> float:
    raw = hex_color.lstrip("#")
    channels = []
    for idx in (0, 2, 4):
        val = int(raw[idx : idx + 2], 16) / 255.0
        channels.append(val / 12.92 if val <= 0.03928 else ((val + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def _wcag_contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1 = _relative_luminance(fg_hex)
    l2 = _relative_luminance(bg_hex)
    return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)


class _DomInspector(HTMLParser):
    """Lightweight HTML parser to inspect anchors, buttons, and collapse ancestry."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors: list[dict[str, str | None]] = []
        self.theme_toggle_occurrences: list[dict[str, object]] = []
        self._stack: list[tuple[str, dict[str, str | None]]] = []
        self._current_anchor: dict[str, str | None] | None = None
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)
        if tag == "button" and attr_map.get("id") == "dark-theme-toggle":
            in_collapse = any(
                "navbar-collapse" in (parent_attrs.get("class") or "").split()
                or parent_attrs.get("id") == "thenavbar"
                for _, parent_attrs in self._stack
            )
            self.theme_toggle_occurrences.append({"in_collapse": in_collapse, "attrs": attr_map})
        if tag == "a":
            self._current_anchor = {
                "href": attr_map.get("href"),
                "class": attr_map.get("class"),
                "id": attr_map.get("id"),
                "rel": attr_map.get("rel"),
                "text": "",
            }
            self._anchor_text = []
        if tag not in {"meta", "link", "img", "input", "br", "hr"}:
            self._stack.append((tag, attr_map))

    def handle_data(self, data):
        if self._current_anchor is not None:
            self._anchor_text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._current_anchor is not None:
            self._current_anchor["text"] = " ".join("".join(self._anchor_text).split())
            self.anchors.append(self._current_anchor)
            self._current_anchor = None
            self._anchor_text = []
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag:
                del self._stack[idx:]
                break


class FakeLazyConfigValue:
    """Mimics traitlets.config.LazyConfigValue returned for unset Config attributes."""

    def __bool__(self):
        return True


class FakeTraitletsSection(dict):
    """Mimics traitlets.config.Config section (dict subclass with lazy attribute access)."""

    def __getattr__(self, name):
        if name in self:
            return self[name]
        return FakeLazyConfigValue()

    def __setattr__(self, name, value):
        self[name] = value


def make_namespace_config(**jh_attrs):
    c = types.SimpleNamespace()
    c.JupyterHub = types.SimpleNamespace(**jh_attrs)
    return c


def make_traitlets_config(**jh_attrs):
    c = types.SimpleNamespace()
    c.JupyterHub = FakeTraitletsSection(jh_attrs)
    return c


class BrandingInstallTest(unittest.TestCase):
    def test_idle_time_and_storage_hint_follow_hub_configuration(self):
        c = make_traitlets_config()
        for enabled, timeout, text in ((True, 10800, "3 hours"), (True, 60, "1 minute"),
                                      (False, 600, ""), (True, -1, ""), (True, True, "")):
            cfg = {"cull": {"enabled": enabled, "timeout": timeout}, "singleuser.storage.type": "dynamic"}
            branding.install(c, cfg.get, assets_dir=str(BRANDING_DIR))
            variables = c.JupyterHub["template_vars"]
            self.assertEqual(variables["workspace_idle_interval"], text)
            self.assertTrue(variables["workspace_home_persistent"])
        branding.install(c, {}.get, assets_dir=str(BRANDING_DIR))
        self.assertFalse(c.JupyterHub["template_vars"]["workspace_home_persistent"])

    def test_defaults_enable_scigethub_branding_with_traitlets_config(self):
        c = make_traitlets_config()
        branding.install(c, lambda key, default=None: default, assets_dir=str(BRANDING_DIR))

        self.assertEqual(c.JupyterHub["logo_file"], str(BRANDING_DIR / "scigethub-logo.svg"))
        self.assertEqual(c.JupyterHub["template_paths"], [str(BRANDING_DIR)])
        tvars = c.JupyterHub["template_vars"]
        self.assertIs(tvars["branding_enabled"], True)
        self.assertIs(tvars["branding_custom_logo"], False)
        self.assertEqual(tvars["branding_title"], "SciGetHub")
        self.assertEqual(tvars["branding_environment_guide"], {})
        # Idempotent second call must keep branding_custom_logo False for the default logo
        branding.install(c, lambda key, default=None: default, assets_dir=str(BRANDING_DIR))
        self.assertIs(c.JupyterHub["template_vars"]["branding_custom_logo"], False)
        self.assertTrue(
            tvars["branding_favicon_href"].startswith("data:image/svg+xml;base64,")
        )
        decoded_favicon = base64.b64decode(
            tvars["branding_favicon_href"].split(",", 1)[1]
        )
        self.assertEqual(decoded_favicon, (BRANDING_DIR / "scigethub-favicon.svg").read_bytes())

    def test_workspace_guidance_follows_site_configuration(self):
        c = make_traitlets_config()
        for lab, enabled in (("/lab", True), ("/lab/", True), ("/custom", False)):
            config = {"singleuser.defaultUrl": lab, "custom.webknossosOAuth": {"enabled": enabled},
                      "custom.openmetadataOAuth": {"enabled": not enabled}}
            branding.install(c, config.get, assets_dir=str(BRANDING_DIR))
            variables = c.JupyterHub.template_vars
            self.assertIs(variables["workspace_starts_in_lab"], enabled)
            self.assertIs(variables["webknossos_enabled"], enabled)
            self.assertIs(variables["openmetadata_enabled"], not enabled)

    def test_site_guide_is_only_passed_to_branded_views(self):
        c = make_traitlets_config()
        guide = {"Learn Python": "Choose Data Science.", "Run a study": "Choose Research."}
        for enabled in (True, False):
            branding.install(
                c, lambda key, default: {"enabled": enabled, "environmentGuide": guide},
                assets_dir=str(BRANDING_DIR),
            )
            variables = c.JupyterHub["template_vars"]
            if enabled:
                self.assertEqual(variables["branding_environment_guide"], guide)
            else:
                self.assertNotIn("branding_environment_guide", variables)

    def test_preserves_existing_template_paths_vars_and_custom_logo(self):
        c = make_namespace_config(
            template_paths=["/usr/local/etc/jupyterhub/templates"],
            template_vars={"custom_key": "keep-me"},
            logo_file="/custom/logo.png",
        )
        branding.install(
            c,
            lambda key, default=None: {"enabled": True, "title": "My Custom Hub"},
            assets_dir=str(BRANDING_DIR),
        )
        # Idempotent second call must not duplicate paths
        branding.install(
            c,
            lambda key, default=None: {"enabled": True, "title": "My Custom Hub"},
            assets_dir=str(BRANDING_DIR),
        )

        self.assertEqual(
            c.JupyterHub.template_paths,
            ["/usr/local/etc/jupyterhub/templates", str(BRANDING_DIR)],
        )
        self.assertEqual(c.JupyterHub.logo_file, "/custom/logo.png")
        self.assertEqual(c.JupyterHub.template_vars["custom_key"], "keep-me")
        self.assertEqual(c.JupyterHub.template_vars["branding_title"], "My Custom Hub")
        self.assertIs(c.JupyterHub.template_vars["branding_enabled"], True)
        self.assertIs(c.JupyterHub.template_vars["branding_custom_logo"], True)

    def test_disabled_keeps_template_path_for_ga4_inheritance_without_overriding_logo(self):
        c = make_traitlets_config(template_paths=["/usr/local/etc/jupyterhub/templates"])
        branding.install(
            c,
            lambda key, default=None: {"enabled": False},
            assets_dir=str(BRANDING_DIR),
        )

        self.assertNotIn("logo_file", c.JupyterHub)
        self.assertEqual(
            c.JupyterHub["template_paths"],
            ["/usr/local/etc/jupyterhub/templates", str(BRANDING_DIR)],
        )
        self.assertIs(c.JupyterHub["template_vars"]["branding_enabled"], False)
        self.assertNotIn("branding_favicon_href", c.JupyterHub["template_vars"])
        self.assertNotIn("branding_custom_logo", c.JupyterHub["template_vars"])


@unittest.skipUnless(jinja2 is not None, "jinja2 is required for template rendering tests")
class BrandingTemplatesTest(unittest.TestCase):
    def _default_branding_vars(self):
        c = make_traitlets_config()
        branding.install(c, lambda key, default=None: {"enabled": True}, assets_dir=str(BRANDING_DIR))
        return c.JupyterHub["template_vars"]

    def _render_template(self, template_name="page.html", extra_templates=None, **context):
        templates = {
            "templates/page.html": UPSTREAM_PAGE_TEMPLATE,
            "templates/login.html": UPSTREAM_LOGIN_TEMPLATE,
            "templates/error.html": UPSTREAM_ERROR_TEMPLATE,
            "templates/home.html": UPSTREAM_HOME_TEMPLATE,
        }
        for path in BRANDING_DIR.iterdir():
            templates[path.name] = path.read_text(encoding="utf-8")
        if extra_templates:
            templates.update(extra_templates)
        env = jinja2.Environment(
            loader=jinja2.DictLoader(templates),
            autoescape=True,
        )
        ctx = {
            "base_url": "/hub/",
            "logo_url": None,
            "login_url": "/hub/login",
            "logout_url": "/hub/logout",
            "user": None,
            "static_url": lambda name: f"/hub/static/{name}",
        }
        ctx.update(context)
        return env.get_template(template_name).render(**ctx)

    def test_page_template_renders_scigethub_branding_and_mobile_theme_toggle(self):
        html = self._render_template("page.html", **self._default_branding_vars())

        self.assertIn("<title>SciGetHub</title>", html)
        self.assertIn('class="jpy-logo scigethub-logo-svg"', html)
        self.assertIn('content="SciGetHub"', html)
        self.assertIn('type="image/svg+xml"', html)
        self.assertIn('[data-bs-theme="dark"] #jupyterhub-logo .jpy-logo .word-sci', html)
        self.assertIn("#login-main .service-login", html)
        self.assertIn("gap: 0.75rem;", html)

        inspector = _DomInspector()
        inspector.feed(html)
        inspector.close()
        self.assertEqual(len(inspector.theme_toggle_occurrences), 1)
        self.assertFalse(
            inspector.theme_toggle_occurrences[0]["in_collapse"],
            "Theme toggle must stay outside .navbar-collapse so it remains reachable on mobile",
        )

    def test_page_template_preserves_operator_custom_logo_img(self):
        c = make_namespace_config(logo_file="/custom/org-logo.png")
        branding.install(c, lambda key, default=None: {"enabled": True, "title": "OrgHub"}, assets_dir=str(BRANDING_DIR))
        html = self._render_template("page.html", **c.JupyterHub.template_vars)

        self.assertIn('src="/hub/logo"', html)
        self.assertIn('alt="OrgHub logo"', html)
        self.assertNotIn('class="jpy-logo scigethub-logo-svg"', html)

    def test_page_template_falls_back_to_upstream_when_disabled(self):
        html = self._render_template("page.html", branding_enabled=False, branding_title="SciGetHub")

        self.assertIn("<title>JupyterHub</title>", html)
        self.assertIn('alt="JupyterHub logo"', html)
        self.assertIn("/hub/static/favicon.ico", html)
        self.assertNotIn("data:image/svg+xml", html)
        self.assertNotIn("scigethub-navbar", html)

    def test_analytics_is_opt_in_and_isolated_to_authenticated_home(self):
        tvars = self._default_branding_vars()
        dual_html = (
            '<div class="service-login">'
            '<a class="btn btn-jupyter btn-lg" href="oauth_login?next=%2Fhub%2Fhome">Sign in with AAF</a>'
            ' <a class="btn btn-jupyter btn-lg" href="github/oauth_login?next=%2Fhub%2Fhome">Sign in with GitHub</a>'
            '</div>'
        )
        cases = [
            ("page.html", {}),
            ("login.html", {"custom_html": dual_html}),
            ("404.html", {"status_code": 404, "status_message": "Not Found"}),
            ("error.html", {"status_code": 500, "status_message": "Internal Server Error", "message": "Boom"}),
            (
                "home.html",
                {
                    "user": types.SimpleNamespace(name="alice", all_spawners=lambda include_default=False: []),
                    "default_server": types.SimpleNamespace(active=True),
                    "url": "/user/alice/",
                    "allow_named_servers": False,
                },
            ),
        ]
        for tpl_name, extra_ctx in cases:
            with self.subTest(template=tpl_name):
                html = self._render_template(
                    tpl_name,
                    home_analytics=True,
                    **tvars,
                    **extra_ctx,
                )
                self.assertIn("SciGetHub", html)
                self.assertIn("/hub/static/js/darkmode.js", html)
                if tpl_name == "home.html":
                    self.assertEqual(html.count('src="/hub/static/ga4.html"'), 1)
                    self.assertIn('sandbox="allow-scripts"', html)
                    self.assertIn('referrerpolicy="origin"', html)
                    self.assertNotIn("allow-same-origin", html)
                    for override in ({}, {"home_analytics": False}, {"home_analytics": "false"},
                                     {"user": None, "home_analytics": True}):
                        disabled = self._render_template(tpl_name, **tvars, **{**extra_ctx, **override})
                        self.assertNotIn("ga4.html", disabled)
                else:
                    self.assertNotIn("ga4.html", html)

    def test_login_template_preserves_dual_auth_next_buttons_unescaped_and_guidance(self):
        next_param = "%2Fhub%2Fapi%2Foauth2%2Fauthorize%3Fclient_id%3Dservice-omop%26state%3Dabc"
        custom_html = (
            '<div class="service-login">'
            '<p id="insecure-login-warning" class="hidden">Please use HTTPS to sign in.</p>'
            f'<a class="btn btn-jupyter btn-lg" href="oauth_login?next={next_param}">Sign in with AAF</a>'
            f' <a class="btn btn-jupyter btn-lg" href="github/oauth_login?next={next_param}">Sign in with GitHub</a>'
            '</div>'
        )
        html = self._render_template(
            "login.html",
            custom_html=custom_html,
            **self._default_branding_vars(),
        )

        inspector = _DomInspector()
        inspector.feed(html)
        inspector.close()

        by_text = {a["text"]: a["href"] for a in inspector.anchors}
        self.assertEqual(by_text.get("Sign in with AAF"), f"oauth_login?next={next_param}")
        self.assertEqual(by_text.get("Sign in with GitHub"), f"github/oauth_login?next={next_param}")
        self.assertNotIn("&lt;a class=", html)
        self.assertIn("Institutional sign-in (AAF)", html)
        self.assertIn("GitHub sign-in", html)
        self.assertIn('<div class="scigethub-login-guidance" aria-label="Sign-in options">', html)
        self.assertNotIn('class="scigethub-login-guidance scigethub-login-guidance-single"', html)
        # Support link omitted by default
        self.assertNotIn('<p class="scigethub-support-note">', html)
        # Mobile theme toggle reachable even when logged out on /hub/login
        self.assertEqual(len(inspector.theme_toggle_occurrences), 1)
        self.assertFalse(inspector.theme_toggle_occurrences[0]["in_collapse"])

    def test_login_template_renders_per_provider_guidance_only_for_present_providers(self):
        tvars = self._default_branding_vars()

        aaf_only = self._render_template(
            "login.html",
            custom_html='<div class="service-login"><a class="btn btn-jupyter btn-lg" href="oauth_login">Sign in with AAF</a></div>',
            **tvars,
        )
        self.assertIn("Institutional sign-in (AAF)", aaf_only)
        self.assertNotIn("GitHub sign-in", aaf_only)
        self.assertIn('class="scigethub-login-guidance scigethub-login-guidance-single"', aaf_only)

        gh_only = self._render_template(
            "login.html",
            custom_html='<div class="service-login"><a class="btn btn-jupyter btn-lg" href="github/oauth_login">Sign in with GitHub</a></div>',
            **tvars,
        )
        self.assertNotIn("Institutional sign-in (AAF)", gh_only)
        self.assertIn("GitHub sign-in", gh_only)
        self.assertIn('class="scigethub-login-guidance scigethub-login-guidance-single"', gh_only)

        other_only = self._render_template(
            "login.html",
            custom_html='<div class="service-login"><a class="btn btn-jupyter btn-lg" href="oauth_login">Sign in with SSO</a></div>',
            **tvars,
        )
        self.assertNotIn("Institutional sign-in (AAF)", other_only)
        self.assertNotIn("GitHub sign-in", other_only)
        self.assertNotIn("ORCID sign-in", other_only)
        self.assertNotIn('<div class="scigethub-login-guidance', other_only)

        all_three = self._render_template(
            "login.html",
            custom_html=(
                '<div class="service-login">'
                '<a class="btn btn-jupyter btn-lg" href="oauth_login">Sign in with AAF</a> '
                '<a class="btn btn-jupyter btn-lg" href="github/oauth_login">Sign in with GitHub</a> '
                '<a class="btn btn-jupyter btn-lg" href="orcid/oauth_login">Sign in with ORCID</a>'
                '</div>'
            ),
            **tvars,
        )
        self.assertIn("Institutional sign-in (AAF)", all_three)
        self.assertIn("GitHub sign-in", all_three)
        self.assertIn("ORCID sign-in", all_three)
        self.assertNotIn('class="scigethub-login-guidance scigethub-login-guidance-single"', all_three)

    def test_login_template_optional_support_link_validation(self):
        tvars = self._default_branding_vars()
        dual_html = (
            '<div class="service-login">'
            '<a class="btn btn-jupyter btn-lg" href="oauth_login">Sign in with AAF</a>'
            '</div>'
        )

        # Valid https:// URL with custom label & query string
        html_https = self._render_template(
            "login.html",
            custom_html=dual_html,
            branding_support_url="https://docs.example.org/help?topic=login&ref=hub",
            branding_support_label="Docs & Help",
            **tvars,
        )
        inspector = _DomInspector()
        inspector.feed(html_https)
        inspector.close()
        support = [a for a in inspector.anchors if a["text"] == "Docs & Help"]
        self.assertEqual(len(support), 1)
        self.assertEqual(support[0]["href"], "https://docs.example.org/help?topic=login&ref=hub")
        self.assertEqual(support[0]["rel"], "noopener noreferrer")
        self.assertNotIn("&amp;amp;", html_https)

        # Valid mailto: URL with default label
        html_mailto = self._render_template(
            "login.html",
            custom_html=dual_html,
            branding_support_url="mailto:support@example.org",
            **tvars,
        )
        inspector = _DomInspector()
        inspector.feed(html_mailto)
        inspector.close()
        support = [a for a in inspector.anchors if a["text"] == "Contact support"]
        self.assertEqual(len(support), 1)
        self.assertEqual(support[0]["href"], "mailto:support@example.org")

        # Unsafe schemes, malformed URLs, and encoded CRLF in mailto: must be rejected and omitted
        unsafe_urls = [
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "http://insecure.example.org/help",
            "https://user:pass@example.org/help",
            "https://localhost/help",
            "mailto:not-an-email",
            "mailto:support@example.org?subject=Hi%0ABcc:evil@example.org",
            "mailto:support@example.org?subject=Hi%0d%0aX-Test:1",
            "https://example.org/\" onclick=\"alert(1)",
        ]
        for bad_url in unsafe_urls:
            with self.subTest(bad_url=bad_url):
                html_bad = self._render_template(
                    "login.html",
                    custom_html=dual_html,
                    branding_support_url=bad_url,
                    branding_support_label="Support",
                    **tvars,
                )
                self.assertNotIn('<p class="scigethub-support-note">', html_bad)
                self.assertNotIn("javascript:", html_bad.lower())

    def test_404_and_error_templates_render_branded_cards_with_home_link(self):
        tvars = self._default_branding_vars()
        html_404 = self._render_template(
            "404.html",
            status_code=404,
            status_message="Not Found",
            **tvars,
        )
        self.assertIn("<title>Page not found — SciGetHub</title>", html_404)
        self.assertIn("Page not found", html_404)
        self.assertIn("scigethub-error-card", html_404)
        self.assertIn('href="/hub/home"', html_404)
        self.assertIn('href="/hub/login"', html_404)
        self.assertNotIn("Jupyter has lots of moons", html_404)

        html_500 = self._render_template(
            "error.html",
            status_code=500,
            status_message="Internal Server Error",
            message="Spawner failed to start",
            user=types.SimpleNamespace(name="alice"),
            **tvars,
        )
        self.assertIn("<title>500 — SciGetHub</title>", html_500)
        self.assertIn("500 : Internal Server Error", html_500)
        self.assertIn("Spawner failed to start", html_500)
        self.assertIn('href="/hub/home"', html_500)
        # Signed-in users should not see a redundant Sign in CTA on errors
        self.assertNotIn('href="/hub/login"', html_500)

        # Disabled branding falls back to stock JupyterHub 404 copy
        html_404_disabled = self._render_template(
            "404.html",
            branding_enabled=False,
            branding_title="SciGetHub",
            status_code=404,
            status_message="Not Found",
        )
        self.assertIn("Jupyter has lots of moons", html_404_disabled)
        self.assertNotIn("scigethub-error-card", html_404_disabled)

    def test_home_template_renders_responsive_controls_and_preserves_home_js_hooks(self):
        tvars = self._default_branding_vars()
        fake_spawner = types.SimpleNamespace(name="gpu-1", active=True, ready=True, last_activity=None)
        fake_user = types.SimpleNamespace(
            name="alice",
            all_spawners=lambda include_default=False: [fake_spawner],
            server_url=lambda name: f"/user/alice/{name}/",
        )
        html = self._render_template(
            "home.html",
            user=fake_user,
            default_server=types.SimpleNamespace(active=True),
            url="/user/alice/",
            allow_named_servers=True,
            named_server_limit_per_user=2,
            **tvars,
        )
        self.assertIn("scigethub-home-card", html)
        self.assertIn("scigethub-home-actions", html)
        self.assertIn('id="stop"', html)
        self.assertIn('id="start"', html)
        self.assertIn('<button type="button" id="stop"', html)
        self.assertRegex(html, r'<button type="button"\s+aria-label="Stop gpu-1"\s+class="stop-server ')
        self.assertNotRegex(html, r'<a\s+[^>]*id="stop(?:-|")')
        self.assertIn('href="/user/alice/"', html)
        self.assertIn('class="table-responsive"', html)
        self.assertIn('class="server-table table table-striped align-middle mb-0"', html)
        self.assertIn('data-server-name="gpu-1"', html)
        self.assertIn('require(["home"])', html)

    def test_home_only_shows_saved_stop_reason_while_inactive(self):
        for branded in (True, False):
            for reason, expected in (("memory", "ran out of memory"), ("interrupted", "stopped unexpectedly")):
                server = types.SimpleNamespace(
                    active=False, workspace_stop_reason=reason, workspace_launch="Lab <unsafe>",
                )
                context = dict(branding_enabled=branded, default_server=server, url="/hub/spawn/",
                               workspace_home_persistent=True, workspace_idle_interval="3 hours")
                for _ in range(2):
                    html = self._render_template("home.html", **context)
                    self.assertIn(expected, html)
                    self.assertIn("Files saved in your home folder survive", html)
                    if reason == "interrupted":
                        self.assertNotIn("ran out of memory", html)
                    if branded:
                        self.assertIn("Last launch", html)
                        self.assertIn("Lab &lt;unsafe&gt;", html)
                        self.assertIn("3 hours without reported activity", html)
                server.active = True
                html = self._render_template("home.html", **context)
                self.assertNotIn(expected, html)
                if branded:
                    self.assertIn("Started with", html)

    def test_named_workspace_notice_does_not_change_default_server_state(self):
        named = types.SimpleNamespace(name="one", ready=False, active=False, last_activity=None,
                                      workspace_stop_reason="interrupted")
        # Hub 5.5.5 User.all_spawners yields ORM rows for stopped named
        # servers once their high-level spawners are no longer in memory.
        row = types.SimpleNamespace(name="two", ready=False, active=False, last_activity=None,
                                    state={"workspace_stop_reason": "memory"})
        user = types.SimpleNamespace(name="researcher", all_spawners=lambda **kw: [named, row],
                                     server_url=lambda name: f"/user/researcher/{name}/")
        for branded in (True, False):
            html = self._render_template("home.html", branding_enabled=branded, allow_named_servers=True,
                                        named_server_limit_per_user=2,
                                        user=user, default_server=types.SimpleNamespace(active=True),
                                        url="/user/researcher/")
            self.assertEqual(html.count("stopped unexpectedly"), 1)
            self.assertEqual(html.count("ran out of memory"), 1)
            self.assertNotIn("Files saved in your home folder survive", html)
            self.assertIn('id="stop"', html)

    def test_branded_pages_identify_the_view_without_changing_upstream_actions(self):
        views = (
            ("admin", "Administration", "react-admin-hook", {}),
            ("token", "API tokens", "request-token-form", {}),
            ("spawn", "Server options", "spawn-form", {}),
            ("spawn_pending", "Starting server", "progress", {}),
            ("stop_pending", "Stopping server", "stopping", {}),
            ("not_running", "Server not running", "start-server", {}),
            ("oauth", "Authorize access", "authorize", {}),
            ("accept-share", "Accept sharing invitation", "accept", {}),
            ("logout", "Signed out", "logout-message", {}),
        )
        originals = {
            f"templates/{page}.html": (
                '{% extends "page.html" %}{% block main %}'
                f'<div id="{hook}"></div>'
                '{% endblock %}'
            )
            for page, _, hook, _ in views
        }
        for page, title, hook, options in (
            *views,
            ("login", "Sign in", "login-main", {"login_service": "SSO"}),
            ("home", "Home", "start", {"default_server": types.SimpleNamespace(active=False)}),
        ):
            with self.subTest(page=page):
                html = self._render_template(page + ".html", originals, **self._default_branding_vars(), **options)
                self.assertIn(f"<title>{title} — SciGetHub</title>", html)
                self.assertEqual(len(re.findall(r"<main\b", html)), 1)
                self.assertEqual(html.count(f'id="{hook}"'), 1)
                self.assertIn('aria-pressed="false"', html)
                stock = self._render_template(page + ".html", originals, branding_enabled=False, **options)
                self.assertIn("<title>JupyterHub</title>", stock)
                self.assertNotIn("<main", stock)

    def test_help_without_a_configured_destination_is_local_and_actionable(self):
        html = self._render_template("login.html", **self._default_branding_vars())
        self.assertIn("<summary>Need help signing in?</summary>", html)
        self.assertIn("same sign-in method", html)
        for status, advice in ((403, "granted access"), (503, "Try again in a few minutes")):
            html = self._render_template("error.html", status_code=status, **self._default_branding_vars())
            self.assertIn(advice, html)
            self.assertEqual(html.count("<main"), 1)
            self.assertIn("<summary>Need assistance?</summary>", html)


class BrandingChartWiringTest(unittest.TestCase):
    def test_white_button_text_contrast_in_both_hubs(self):
        for path in (BRANDING_DIR / "scigethub_page.html", CHART_DIR.parent / "tre/files/login.html"):
            css = path.read_text(encoding="utf-8")
            for state in ("", "hover-"):
                with self.subTest(path=path, state=state):
                    self.assertIn(f"--bs-btn-{state}color: #fff;", css)
                    bg = re.search(rf"--bs-btn-{state}bg:\s*(#[0-9a-f]{{6}});", css)[1]
                    self.assertGreaterEqual(_wcag_contrast_ratio("#ffffff", bg), 4.5)

    def test_svgs_are_valid_xml(self):
        for name in ("scigethub-logo.svg", "scigethub-favicon.svg"):
            root = ET.fromstring((BRANDING_DIR / name).read_text(encoding="utf-8"))
            self.assertTrue(root.tag.endswith("svg"), f"{name} root element is not <svg>")
            self.assertIn("viewBox", root.attrib, f"{name} missing viewBox")

    def test_dark_mode_logo_sci_contrast_meets_wcag_aa(self):
        page_text = (BRANDING_DIR / "scigethub_page.html").read_text(encoding="utf-8")
        svg_text = (BRANDING_DIR / "scigethub-logo.svg").read_text(encoding="utf-8")

        for label, source, pattern in (
            (
                "page CSS dark word-sci",
                page_text,
                r'\[data-bs-theme="dark"\]\s+#jupyterhub-logo\s+\.jpy-logo\s+\.word-sci\s*\{\s*fill:\s*(#[0-9a-fA-F]{6})',
            ),
            (
                "page CSS dark word-get",
                page_text,
                r'\[data-bs-theme="dark"\]\s+#jupyterhub-logo\s+\.jpy-logo\s+\.word-get\s*\{\s*fill:\s*(#[0-9a-fA-F]{6})',
            ),
            (
                "page CSS dark word-hub",
                page_text,
                r'\[data-bs-theme="dark"\]\s+#jupyterhub-logo\s+\.jpy-logo\s+\.word-hub\s*\{\s*fill:\s*(#[0-9a-fA-F]{6})',
            ),
            (
                "SVG prefers-color-scheme dark word-sci",
                svg_text,
                r'@media\s*\(prefers-color-scheme:\s*dark\)[\s\S]*?\.word-sci\s*\{\s*fill:\s*(#[0-9a-fA-F]{6})',
            ),
        ):
            match = re.search(pattern, source)
            self.assertIsNotNone(match, f"Missing dark-mode rule for {label}")
            hex_color = match.group(1)
            for bg_name, bg_hex in (("Bootstrap dark navbar", "#2b3035"), ("Bootstrap dark body", "#212529")):
                ratio = _wcag_contrast_ratio(hex_color, bg_hex)
                self.assertGreaterEqual(
                    ratio,
                    4.5,
                    f"{label} ({hex_color}) contrast against {bg_name} ({bg_hex}) is {ratio:.2f}:1 (< 4.5:1 WCAG AA)",
                )

    def test_responsive_mobile_css_rules_present(self):
        page_text = (BRANDING_DIR / "scigethub_page.html").read_text(encoding="utf-8")
        self.assertRegex(page_text, r"#login-main\s+\.service-login\s*\{[^}]*display:\s*flex[^}]*gap:\s*0\.75rem")
        self.assertRegex(page_text, r"#login-main\s+\.service-login\s+\.btn\s*\{[^}]*font-size:\s*1\.05rem[^}]*white-space:\s*nowrap")
        self.assertRegex(page_text, r"@media\s*\(max-width:\s*575\.98px\)[\s\S]*?#login-main\s+\.service-login\s*\{[^}]*flex-direction:\s*column")
        self.assertRegex(page_text, r"@media\s*\(max-width:\s*359\.98px\)[\s\S]*?#login-main\s+\.service-login\s+\.btn\s*\{[^}]*white-space:\s*normal")
        self.assertIn("scigethub-theme-toggle", page_text)
        self.assertIn('id="dark-theme-toggle"', page_text)

    def test_defaults_and_templates_have_no_hardcoded_emails_hostnames_or_oidc_endpoints(self):
        vals = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        branding_cfg = vals["jupyterhub"]["custom"]["branding"]
        self.assertEqual(branding_cfg["supportUrl"], "")
        self.assertEqual(branding_cfg["supportLabel"], "")

        forbidden_patterns = (
            r"play-australia\.sciget\.org",
            r"aaf\.edu\.au",
            r"rapid\.aaf",
            r"openid-connect",
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        )
        for path in sorted(BRANDING_DIR.iterdir()):
            content = path.read_text(encoding="utf-8")
            for pattern in forbidden_patterns:
                self.assertNotRegex(
                    content,
                    pattern,
                    f"Forbidden environment-specific string matching {pattern!r} found in {path.name}",
                )

    def test_values_branding_assets_sha256_matches_files_for_hub_rollout(self):
        digest = hashlib.sha256()
        targets = [FILES_DIR / "branding.py"] + sorted(BRANDING_DIR.iterdir())
        for path in targets:
            rel = path.relative_to(FILES_DIR).as_posix()
            digest.update(rel.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
        expected = digest.hexdigest()[:12]

        values_text = (CHART_DIR / "values.yaml").read_text(encoding="utf-8")
        match = re.search(r'brandingAssetsSha256:\s*"([0-9a-f]{12})"', values_text)
        self.assertIsNotNone(match, "brandingAssetsSha256 missing from charts/jupyter/values.yaml")
        self.assertEqual(match.group(1), expected)

    def test_values_mounts_branding_configmap_and_registers_extraconfig(self):
        vals = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        jh = vals["jupyterhub"]
        self.assertEqual(jh["custom"]["branding"]["enabled"], True)
        self.assertEqual(jh["custom"]["branding"]["title"], "SciGetHub")
        self.assertEqual(jh["custom"]["branding"]["supportUrl"], "")
        self.assertEqual(jh["custom"]["branding"]["supportLabel"], "")

        vol_names = {v["name"] for v in jh["hub"]["extraVolumes"]}
        self.assertIn("scigethub-branding", vol_names)
        mounts = {m["name"]: m for m in jh["hub"]["extraVolumeMounts"]}
        self.assertEqual(mounts["scigethub-branding"]["mountPath"], branding.DEFAULT_ASSETS_DIR)
        self.assertTrue(mounts["scigethub-branding"]["readOnly"])
        self.assertIn("branding", jh["hub"]["extraConfig"])

        apps_tpl = (REPO_ROOT / "charts/apps/templates/jupyter.yml").read_text(encoding="utf-8")
        self.assertNotIn("custom-page.html", apps_tpl)
        self.assertIn("home_analytics: true", apps_tpl)

    @unittest.skipUnless(shutil.which("helm"), "helm is required for chart rendering tests")
    def test_helm_branding_configmap_wires_all_assets_and_validates_support_url(self):
        def render_branding(*extra_args):
            return subprocess.run(
                ["helm", "template", "jupyter", str(CHART_DIR), "-s", "templates/branding.yml", *extra_args],
                capture_output=True,
                text=True,
                check=False,
            )

        res = render_branding()
        self.assertEqual(res.returncode, 0, res.stderr)
        cm = yaml.safe_load(res.stdout)
        expected_keys = {p.name for p in BRANDING_DIR.iterdir()}
        self.assertEqual(set(cm["data"].keys()), expected_keys)

        guide_field = "jupyterhub.custom.branding.environmentGuide="
        guide = render_branding("--set-json", guide_field + '{"Python":"Choose Science."}')
        self.assertEqual(guide.returncode, 0, guide.stderr)
        for invalid in ('["a","b"]', '{"Python":" "}', '{" ":"Science"}', '{"Python":{"html":true}}'):
            with self.subTest(guide=invalid):
                result = render_branding("--set-json", guide_field + invalid)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("environmentGuide", result.stderr)

        # Valid https:// + custom label propagates into scigethub_vars.html and renders via Jinja2
        res_https = render_branding(
            "--set",
            "jupyterhub.custom.branding.supportUrl=https://docs.example.org/support?ref=login",
            "--set",
            "jupyterhub.custom.branding.supportLabel=Support Desk",
            "--set",
            "jupyterhub.custom.branding.privacyUrl=https://docs.example.org/privacy",
        )
        self.assertEqual(res_https.returncode, 0, res_https.stderr)
        cm_https = yaml.safe_load(res_https.stdout)
        if jinja2 is not None:
            templates = {
                "templates/page.html": UPSTREAM_PAGE_TEMPLATE,
                "templates/login.html": UPSTREAM_LOGIN_TEMPLATE,
                **cm_https["data"],
            }
            env = jinja2.Environment(loader=jinja2.DictLoader(templates), autoescape=True)
            rendered = env.get_template("login.html").render(
                base_url="/hub/",
                logo_url=None,
                login_url="/hub/login",
                logout_url="/hub/logout",
                user=None,
                branding_enabled=True,
                branding_title="SciGetHub",
                custom_html='<div class="service-login"><a class="btn btn-jupyter btn-lg" href="oauth_login">Sign in with AAF</a></div>',
            )
            self.assertIn('href="https://docs.example.org/support?ref=login"', rendered)
            self.assertIn("Support Desk", rendered)
            self.assertIn('href="https://docs.example.org/privacy"', rendered)

        # Valid mailto: URL (with safe query) succeeds
        res_mailto = render_branding("--set", "jupyterhub.custom.branding.supportUrl=mailto:support@example.org?subject=Login%20Help")
        self.assertEqual(res_mailto.returncode, 0, res_mailto.stderr)

        # Unsafe supportUrl, encoded CRLF in mailto:, and template injection values must fail Helm rendering
        for bad_set in (
            "jupyterhub.custom.branding.privacyUrl=mailto:privacy@example.org",
            "jupyterhub.custom.branding.privacyUrl=https://user:pass@example.org",
            "jupyterhub.custom.branding.privacyUrl=https://docs.example.org/{{token}}",
            "jupyterhub.custom.branding.supportUrl=javascript:alert(1)",
            "jupyterhub.custom.branding.supportUrl=http://insecure.example.org",
            "jupyterhub.custom.branding.supportUrl=data:text/html,hi",
            "jupyterhub.custom.branding.supportUrl=https://user:pass@example.org",
            "jupyterhub.custom.branding.supportUrl=mailto:invalid",
            "jupyterhub.custom.branding.supportUrl=mailto:support@example.org?subject=Hi%0ABcc:evil@example.org",
            "jupyterhub.custom.branding.supportUrl=mailto:support@example.org?subject=Hi%0d%0aX-Test:1",
            "jupyterhub.custom.branding.supportLabel={{ 7*7 }}",
            "jupyterhub.custom.branding.supportLabel=%}injected{%",
        ):
            with self.subTest(bad_set=bad_set):
                bad = render_branding("--set", bad_set)
                self.assertNotEqual(bad.returncode, 0, f"Expected Helm render failure for {bad_set}")


if __name__ == "__main__":
    unittest.main()
