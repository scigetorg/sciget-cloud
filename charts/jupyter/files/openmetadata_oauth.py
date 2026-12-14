"""Register OpenMetadata's OIDC broker as an external OAuth2 client in JupyterHub."""

from __future__ import annotations

import os


def install(c, get_config):
    cfg = get_config("custom.openmetadataOAuth", {}) or {}
    if not cfg.get("enabled"):
        return

    secret = os.environ.get("OPENMETADATA_OAUTH_CLIENT_SECRET", "").strip()
    if not secret:
        raise RuntimeError(
            "OPENMETADATA_OAUTH_CLIENT_SECRET must be set when custom.openmetadataOAuth.enabled is true"
        )

    service_name = (cfg.get("serviceName") or "openmetadata").strip()
    client_id = (cfg.get("clientId") or f"service-{service_name}").strip()
    redirect_uri = (cfg.get("redirectUri") or "").strip()

    if not service_name:
        raise ValueError("custom.openmetadataOAuth.serviceName must not be empty")
    if not client_id.startswith("service-"):
        raise ValueError(
            f"custom.openmetadataOAuth.clientId must start with 'service-' (got {client_id!r})"
        )
    if not redirect_uri.startswith("https://"):
        raise ValueError(
            f"custom.openmetadataOAuth.redirectUri must be an https:// URL (got {redirect_uri!r})"
        )

    existing_services = list(getattr(c.JupyterHub, "services", []) or [])
    existing_services = [
        svc for svc in existing_services if svc.get("name") != service_name
    ]
    existing_services.append(
        {
            "name": service_name,
            "oauth_client_id": client_id,
            "oauth_redirect_uri": redirect_uri,
            "oauth_no_confirm": bool(cfg.get("oauthNoConfirm", True)),
            "api_token": secret,
            # Empty allowed scopes grants only minimal self-identification
            # (read:users:name!user + access:services!service=<name>).
            "oauth_client_allowed_scopes": [],
        }
    )
    c.JupyterHub.services = existing_services

    required_scope = f"access:services!service={service_name}"
    existing_roles = list(getattr(c.JupyterHub, "load_roles", []) or [])
    user_role = None
    for role in existing_roles:
        if role.get("name") == "user":
            user_role = role
            break

    if user_role is None:
        existing_roles.append(
            {
                "name": "user",
                "scopes": ["self", required_scope],
            }
        )
    else:
        scopes = list(user_role.get("scopes") or ["self"])
        if "self" not in scopes:
            scopes.insert(0, "self")
        if required_scope not in scopes:
            scopes.append(required_scope)
        user_role["scopes"] = scopes

    c.JupyterHub.load_roles = existing_roles
