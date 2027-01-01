"""Configure SciGetHub branding (logo, title, favicon, and page template) for JupyterHub."""

from __future__ import annotations

import base64
import pathlib


DEFAULT_ASSETS_DIR = "/opt/scigethub-branding"
DEFAULT_TITLE = "SciGetHub"
LOGO_FILENAME = "scigethub-logo.svg"
FAVICON_FILENAME = "scigethub-favicon.svg"


def _get_configured_attr(section, name):
    """Read a configured value from either traitlets.Config (dict) or a SimpleNamespace."""
    if isinstance(section, dict):
        return section.get(name)
    return getattr(section, name, None)


def _load_favicon_data_uri(assets_path: pathlib.Path) -> str:
    favicon_file = assets_path / FAVICON_FILENAME
    if not favicon_file.is_file():
        return ""
    encoded = base64.b64encode(favicon_file.read_bytes()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def _idle_interval(cull):
    if not isinstance(cull, dict) or not cull.get("enabled"):
        return ""
    seconds = cull.get("timeout")
    if type(seconds) is not int or seconds <= 0:
        return ""
    for unit, duration in (("hour", 3600), ("minute", 60), ("second", 1)):
        count, remainder = divmod(seconds, duration)
        if not remainder:
            return f"{count} {unit}" + ("" if count == 1 else "s")


def install(c, get_config, assets_dir: str = DEFAULT_ASSETS_DIR):
    cfg = get_config("custom.branding", {}) or {}
    enabled = bool(cfg.get("enabled", True))
    title = str(cfg.get("title") or DEFAULT_TITLE).strip() or DEFAULT_TITLE

    assets_path = pathlib.Path(assets_dir)
    if assets_path.is_dir():
        existing_paths = _get_configured_attr(c.JupyterHub, "template_paths")
        if isinstance(existing_paths, (list, tuple)):
            template_paths = list(existing_paths)
        else:
            template_paths = []
        assets_str = str(assets_path)
        if assets_str not in template_paths:
            template_paths.append(assets_str)
        c.JupyterHub.template_paths = template_paths

    default_logo_file = assets_path / LOGO_FILENAME
    existing_logo = _get_configured_attr(c.JupyterHub, "logo_file")
    existing_logo_str = existing_logo.strip() if isinstance(existing_logo, str) else ""
    has_custom_logo = bool(existing_logo_str) and existing_logo_str != str(default_logo_file)

    existing_vars = _get_configured_attr(c.JupyterHub, "template_vars")
    template_vars = dict(existing_vars) if isinstance(existing_vars, dict) else {}
    template_vars["branding_enabled"] = enabled
    template_vars["branding_title"] = title
    template_vars["workspace_idle_interval"] = _idle_interval(get_config("cull", {}))
    template_vars["workspace_home_persistent"] = get_config("singleuser.storage.type", "") in ("dynamic", "static")
    template_vars["workspace_starts_in_lab"] = get_config("singleuser.defaultUrl", "") in ("/lab", "/lab/")
    for app in ("webknossos", "openmetadata"):
        integration = get_config(f"custom.{app}OAuth", {}) or {}
        template_vars[f"{app}_enabled"] = isinstance(integration, dict) and integration.get("enabled") is True
    if enabled:
        template_vars["branding_custom_logo"] = has_custom_logo
        template_vars["branding_environment_guide"] = cfg.get("environmentGuide") or {}
        favicon_uri = _load_favicon_data_uri(assets_path)
        if favicon_uri:
            template_vars["branding_favicon_href"] = favicon_uri
    else:
        template_vars.pop("branding_favicon_href", None)
        template_vars.pop("branding_custom_logo", None)
        template_vars.pop("branding_environment_guide", None)
    c.JupyterHub.template_vars = template_vars

    if not enabled:
        return

    if has_custom_logo:
        return

    if default_logo_file.is_file():
        c.JupyterHub.logo_file = str(default_logo_file)
