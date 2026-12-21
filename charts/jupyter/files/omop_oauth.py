"""Register OMOP VRE's OIDC broker as an external OAuth2 client in JupyterHub."""

from __future__ import annotations

import os


def install(c, get_config):
    cfg = get_config("custom.omopOAuth", {}) or {}
    if not cfg.get("enabled"):
        return

    secret = os.environ.get("OMOP_OAUTH_CLIENT_SECRET", "").strip()
    if not secret:
        raise RuntimeError(
            "OMOP_OAUTH_CLIENT_SECRET must be set when custom.omopOAuth.enabled is true"
        )

    service_name = (cfg.get("serviceName") or "omop").strip()
    client_id = (cfg.get("clientId") or f"service-{service_name}").strip()
    redirect_uri = (cfg.get("redirectUri") or "").strip()
    role_name = (cfg.get("roleName") or "user").strip()
    groups = [
        g.strip()
        for g in (cfg.get("roleGroups") or [])
        if isinstance(g, str) and g.strip()
    ]

    if not service_name:
        raise ValueError("custom.omopOAuth.serviceName must not be empty")
    if not client_id.startswith("service-"):
        raise ValueError(
            f"custom.omopOAuth.clientId must start with 'service-' (got {client_id!r})"
        )
    if not redirect_uri.startswith("https://"):
        raise ValueError(
            f"custom.omopOAuth.redirectUri must be an https:// URL (got {redirect_uri!r})"
        )
    if not role_name:
        raise ValueError("custom.omopOAuth.roleName must not be empty")
    if groups and role_name == "user":
        raise ValueError(
            "custom.omopOAuth.roleGroups cannot be combined with built-in roleName 'user'; "
            "configure a dedicated roleName (e.g. 'omop-trainees')"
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
    target_role = None
    for role in existing_roles:
        if role.get("name") == role_name:
            target_role = role
            break

    if target_role is None:
        base_scopes = ["self", required_scope] if role_name == "user" else [required_scope]
        role_def = {"name": role_name, "scopes": base_scopes}
        if groups:
            role_def["groups"] = groups
        existing_roles.append(role_def)
    else:
        if groups:
            existing_groups = sorted(
                g.strip()
                for g in (target_role.get("groups") or [])
                if isinstance(g, str) and g.strip()
            )
            if existing_groups != sorted(groups):
                raise ValueError(
                    f"Existing JupyterHub role {role_name!r} has groups {existing_groups!r}, "
                    f"which conflicts with custom.omopOAuth.roleGroups={sorted(groups)!r}"
                )
        scopes = list(target_role.get("scopes") or (["self"] if role_name == "user" else []))
        if role_name == "user" and "self" not in scopes:
            scopes.insert(0, "self")
        if required_scope not in scopes:
            scopes.append(required_scope)
        target_role["scopes"] = scopes

    c.JupyterHub.load_roles = existing_roles
