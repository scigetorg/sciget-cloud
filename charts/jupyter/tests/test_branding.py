"""Unit tests for JupyterHub SciGetHub branding configuration and templates."""

from __future__ import annotations

import base64
import hashlib
import pathlib
import re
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
    {% block logo %}
      <span id="jupyterhub-logo" class="navbar-brand">
        <a href="{{ logo_url or base_url }}">
          <img src="{{ base_url }}logo" alt="JupyterHub logo" class="jpy-logo" title="Home" />
        </a>
      </span>
    {% endblock logo %}
  </body>
</html>
"""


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
    def test_defaults_enable_scigethub_branding_with_traitlets_config(self):
        c = make_traitlets_config()
        branding.install(c, lambda key, default=None: default, assets_dir=str(BRANDING_DIR))

        self.assertEqual(c.JupyterHub["logo_file"], str(BRANDING_DIR / "scigethub-logo.svg"))
        self.assertEqual(c.JupyterHub["template_paths"], [str(BRANDING_DIR)])
        tvars = c.JupyterHub["template_vars"]
        self.assertIs(tvars["branding_enabled"], True)
        self.assertEqual(tvars["branding_title"], "SciGetHub")
        self.assertTrue(
            tvars["branding_favicon_href"].startswith("data:image/svg+xml;base64,")
        )
        decoded_favicon = base64.b64decode(
            tvars["branding_favicon_href"].split(",", 1)[1]
        )
        self.assertEqual(decoded_favicon, (BRANDING_DIR / "scigethub-favicon.svg").read_bytes())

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


@unittest.skipUnless(jinja2 is not None, "jinja2 is required for template rendering tests")
class BrandingTemplatesTest(unittest.TestCase):
    def _render(self, extra_templates=None, **context):
        templates = {
            "templates/page.html": UPSTREAM_PAGE_TEMPLATE,
            "scigethub_page.html": (BRANDING_DIR / "scigethub_page.html").read_text(encoding="utf-8"),
            "page.html": (BRANDING_DIR / "page.html").read_text(encoding="utf-8"),
        }
        if extra_templates:
            templates.update(extra_templates)
        env = jinja2.Environment(
            loader=jinja2.DictLoader(templates),
            autoescape=True,
        )
        ctx = {"base_url": "/hub/", "logo_url": None}
        ctx.update(context)
        return env.get_template("page.html").render(**ctx)

    def test_page_template_renders_scigethub_branding(self):
        c = make_traitlets_config()
        branding.install(c, lambda key, default=None: {"enabled": True}, assets_dir=str(BRANDING_DIR))
        html = self._render(**c.JupyterHub["template_vars"])

        self.assertIn("<title>SciGetHub</title>", html)
        self.assertIn('alt="SciGetHub logo"', html)
        self.assertIn('src="/hub/logo"', html)
        self.assertIn('content="SciGetHub"', html)
        self.assertIn('type="image/svg+xml"', html)
        self.assertIn('[data-bs-theme="dark"] #jupyterhub-logo .jpy-logo', html)

    def test_page_template_falls_back_to_upstream_when_disabled(self):
        html = self._render(branding_enabled=False, branding_title="SciGetHub")

        self.assertIn("<title>JupyterHub</title>", html)
        self.assertIn('alt="JupyterHub logo"', html)
        self.assertIn("/hub/static/favicon.ico", html)
        self.assertNotIn("data:image/svg+xml", html)

    def test_ga4_overlay_extends_scigethub_page_and_preserves_branding(self):
        ga4_page = (
            '{% extends "scigethub_page.html" %}\n'
            '{% block scripts %}{{ super() }}<script>gtag("config","G-TEST1234");</script>{% endblock scripts %}\n'
        )
        c = make_traitlets_config()
        branding.install(c, lambda key, default=None: {"enabled": True}, assets_dir=str(BRANDING_DIR))
        html = self._render(
            extra_templates={"page.html": ga4_page},
            **c.JupyterHub["template_vars"],
        )

        self.assertIn("<title>SciGetHub</title>", html)
        self.assertIn('alt="SciGetHub logo"', html)
        self.assertIn("G-TEST1234", html)
        self.assertIn("/hub/static/js/darkmode.js", html)


class BrandingChartWiringTest(unittest.TestCase):
    def test_svgs_are_valid_xml(self):
        for name in ("scigethub-logo.svg", "scigethub-favicon.svg"):
            root = ET.fromstring((BRANDING_DIR / name).read_text(encoding="utf-8"))
            self.assertTrue(root.tag.endswith("svg"), f"{name} root element is not <svg>")
            self.assertIn("viewBox", root.attrib, f"{name} missing viewBox")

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

        vol_names = {v["name"] for v in jh["hub"]["extraVolumes"]}
        self.assertIn("scigethub-branding", vol_names)
        mounts = {m["name"]: m for m in jh["hub"]["extraVolumeMounts"]}
        self.assertEqual(mounts["scigethub-branding"]["mountPath"], branding.DEFAULT_ASSETS_DIR)
        self.assertTrue(mounts["scigethub-branding"]["readOnly"])
        self.assertIn("branding", jh["hub"]["extraConfig"])

        apps_tpl = (REPO_ROOT / "charts/apps/templates/jupyter.yml").read_text(encoding="utf-8")
        self.assertIn('{% extends "scigethub_page.html" %}', apps_tpl)


if __name__ == "__main__":
    unittest.main()
