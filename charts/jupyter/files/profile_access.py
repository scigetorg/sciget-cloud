"""Group-gated KubeSpawner profile listing and server-side spawn enforcement.

Two-layer fail-closed enforcement:
1. Dynamic ``c.KubeSpawner.profile_list`` filtering so users only see profiles
   they are authorized for (profiles with no ``allowedGroups`` remain visible
   to all users).
2. Server-side ``c.Spawner.pre_spawn_hook`` (plus ``modify_pod_hook`` GPU
   resource defense-in-depth) that rejects unauthorized profile or GPU requests
   submitted via direct API calls or resumed ``user_options``.

When no profile defines ``allowedGroups``, ``install()`` is a no-op to preserve
100% backwards compatibility.
"""

from __future__ import annotations

import copy
import inspect
import json
import re

try:
    from tornado.web import HTTPError as _BaseHTTPError
except ImportError:
    class _BaseHTTPError(PermissionError):
        def __init__(self, status_code: int = 403, log_message: str | None = None):
            self.status_code = status_code
            self.log_message = log_message or ""
            super().__init__(self.log_message)


class ProfileAccessDenied(_BaseHTTPError):
    """Raised when a user attempts to spawn an unauthorized profile or GPU resource."""

    def __init__(self, message: str):
        super().__init__(403, message)


GPU_RESOURCE_KEYS = frozenset(
    {
        "nvidia.com/gpu",
        "amd.com/gpu",
        "gpu.intel.com/i915",
        "gpu.intel.com/xe",
    }
)


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")


def resolve_user_groups(spawner, log=None) -> frozenset[str] | None:
    """Resolve trusted JupyterHub group names for ``spawner.user`` fail-closed."""
    user = getattr(spawner, "user", None)
    if user is None:
        return None

    try:
        orm_user = getattr(user, "orm_user", None)
        if orm_user is not None and hasattr(orm_user, "groups"):
            raw_groups = orm_user.groups
        elif hasattr(user, "groups"):
            raw_groups = user.groups
        else:
            return None
    except Exception as err:
        if log is not None:
            log.warning(
                "profile_access group lookup failed for user=%s (failing closed): %s",
                getattr(user, "name", "unknown"),
                err,
            )
        return None

    if raw_groups is None or isinstance(raw_groups, (str, bytes)):
        return None

    names: set[str] = set()
    try:
        for item in raw_groups:
            if isinstance(item, str):
                cleaned = item.strip()
                if not cleaned:
                    return None
                names.add(cleaned)
            else:
                gname = getattr(item, "name", None)
                if not isinstance(gname, str) or not gname.strip():
                    return None
                names.add(gname.strip())
    except Exception as err:
        if log is not None:
            log.warning(
                "profile_access group iteration failed for user=%s (failing closed): %s",
                getattr(user, "name", "unknown"),
                err,
            )
        return None

    return frozenset(names)


def _validate_group_list(raw_groups, label: str) -> frozenset[str]:
    if not isinstance(raw_groups, list):
        raise ValueError(f"profile {label!r} allowedGroups must be a list of group names")
    cleaned: set[str] = set()
    for item in raw_groups:
        if not isinstance(item, str) or not item.strip() or any(ch.isspace() or ord(ch) < 32 for ch in item.strip()):
            raise ValueError(f"profile {label!r} allowedGroups contains invalid group {item!r}")
        cleaned.add(item.strip())
    return frozenset(cleaned)


def parse_profile_access(raw_access) -> dict[str, dict]:
    """Parse ``custom.profileAccess`` mapping into normalized policy entries."""
    if not raw_access:
        return {}
    if not isinstance(raw_access, dict):
        raise ValueError("custom.profileAccess must be a mapping")

    policies: dict[str, dict] = {}
    for slug, entry in raw_access.items():
        if not isinstance(slug, str) or not slug.strip():
            raise ValueError(f"custom.profileAccess key must be a non-empty string (got {slug!r})")
        slug_key = slug.strip()
        if isinstance(entry, list):
            allowed = _validate_group_list(entry, slug_key)
            display_name = ""
        elif isinstance(entry, dict):
            if "allowedGroups" not in entry or entry["allowedGroups"] is None:
                continue
            allowed = _validate_group_list(entry["allowedGroups"], slug_key)
            display_name = str(entry.get("displayName") or "").strip()
        else:
            raise ValueError(f"custom.profileAccess[{slug_key!r}] must be a mapping or list")

        policies[slug_key] = {
            "slug": slug_key,
            "display_name": display_name,
            "allowed_groups": allowed,
        }
    return policies


def _profile_identifiers(profile: dict) -> set[str]:
    ids: set[str] = set()
    slug = profile.get("slug")
    if isinstance(slug, str) and slug.strip():
        ids.add(slug.strip())
        ids.add(slug.strip().lower())
    display = profile.get("display_name")
    if isinstance(display, str) and display.strip():
        ids.add(display.strip())
        ids.add(display.strip().lower())
        slugified = _slugify(display)
        if slugified:
            ids.add(slugified)
    return ids


def _policy_for_profile(profile: dict, policies: dict[str, dict]) -> frozenset[str] | None:
    """Return allowed_groups frozenset if restricted, or None if unrestricted."""
    for key in ("allowed_groups", "allowedGroups"):
        if key in profile and profile[key] is not None:
            return _validate_group_list(profile[key], str(profile.get("slug") or profile.get("display_name") or "?"))

    slug = str(profile.get("slug") or "").strip()
    display = str(profile.get("display_name") or "").strip()
    if slug and slug in policies:
        return policies[slug]["allowed_groups"]
    if display:
        for policy in policies.values():
            if policy["display_name"] and policy["display_name"] == display:
                return policy["allowed_groups"]
            if _slugify(display) == policy["slug"].lower():
                return policy["allowed_groups"]
    return None


def _strip_access_keys(profile: dict) -> dict:
    cleaned = copy.deepcopy(profile)
    cleaned.pop("allowed_groups", None)
    cleaned.pop("allowedGroups", None)
    return cleaned


def _profile_gpu_keys(profile: dict) -> set[str]:
    override = profile.get("kubespawner_override") or {}
    found: set[str] = set()
    for field in ("extra_resource_limits", "extra_resource_guarantees"):
        res = override.get(field) or {}
        if isinstance(res, dict):
            for k, v in res.items():
                if k in GPU_RESOURCE_KEYS or str(k).endswith("/gpu"):
                    try:
                        if float(v) > 0:
                            found.add(str(k))
                    except (TypeError, ValueError):
                        if str(v).strip() not in ("", "0"):
                            found.add(str(k))
    return found


def _requested_gpu_keys_from_mapping(mapping) -> set[str]:
    found: set[str] = set()
    if not isinstance(mapping, dict):
        return found
    for k, v in mapping.items():
        if k in GPU_RESOURCE_KEYS or str(k).endswith("/gpu"):
            try:
                if float(v) > 0:
                    found.add(str(k))
            except (TypeError, ValueError):
                if str(v).strip() not in ("", "0"):
                    found.add(str(k))
    return found


def is_user_authorized_for_groups(user_groups: frozenset[str] | None, allowed_groups: frozenset[str] | None) -> bool:
    if allowed_groups is None:
        return True
    if user_groups is None:
        return False
    return bool(user_groups & allowed_groups)


def filter_profiles(profiles: list[dict], user_groups: frozenset[str] | None, policies: dict[str, dict]) -> list[dict]:
    """Return only profiles authorized for *user_groups*, stripping policy metadata."""
    authorized: list[dict] = []
    for profile in profiles:
        allowed = _policy_for_profile(profile, policies)
        if is_user_authorized_for_groups(user_groups, allowed):
            authorized.append(_strip_access_keys(profile))
    return authorized


async def _resolve_profiles(raw_profiles, spawner) -> list[dict]:
    profiles = raw_profiles
    if callable(profiles):
        profiles = profiles(spawner)
        if inspect.isawaitable(profiles):
            profiles = await profiles
    return list(profiles or [])


async def validate_spawn_request(spawner, raw_profiles, policies: dict[str, dict], *, log=None) -> None:
    """Fail-closed server-side validation of requested profile and GPU resources."""
    all_profiles = await _resolve_profiles(raw_profiles, spawner)
    user_groups = resolve_user_groups(spawner, log=log)
    authorized_profiles = filter_profiles(all_profiles, user_groups, policies)

    user_options = getattr(spawner, "user_options", None) or {}
    requested_profile = None
    if isinstance(user_options, dict):
        raw_req = user_options.get("profile")
        if isinstance(raw_req, str) and raw_req.strip():
            requested_profile = raw_req.strip()

    # Check if the requested profile matches any configured profile or policy.
    if requested_profile is not None:
        req_lower = requested_profile.lower()
        matched_profile = None
        for profile in all_profiles:
            ids = _profile_identifiers(profile)
            if requested_profile in ids or req_lower in ids:
                matched_profile = profile
                break

        if matched_profile is not None:
            allowed = _policy_for_profile(matched_profile, policies)
            if not is_user_authorized_for_groups(user_groups, allowed):
                raise ProfileAccessDenied(
                    f"You are not authorized to spawn profile {requested_profile!r}."
                )
        else:
            # Also check policies directly in case a policy slug was submitted
            # even when not present in the filtered list.
            for slug, policy in policies.items():
                policy_ids = {slug, slug.lower()}
                if policy["display_name"]:
                    policy_ids.add(policy["display_name"])
                    policy_ids.add(policy["display_name"].lower())
                    policy_ids.add(_slugify(policy["display_name"]))
                if requested_profile in policy_ids or req_lower in policy_ids:
                    if not is_user_authorized_for_groups(user_groups, policy["allowed_groups"]):
                        raise ProfileAccessDenied(
                            f"You are not authorized to spawn profile {requested_profile!r}."
                        )

    # Fail closed if profiles exist, some are restricted, and the user has zero authorized profiles.
    if all_profiles and not authorized_profiles:
        raise ProfileAccessDenied("You are not authorized for any available compute profile.")

    # Defense in depth: reject direct GPU resource overrides if user has no authorized GPU profile.
    authorized_gpu_keys: set[str] = set()
    for profile in authorized_profiles:
        authorized_gpu_keys.update(_profile_gpu_keys(profile))

    for attr in ("extra_resource_limits", "extra_resource_guarantees"):
        req_gpus = _requested_gpu_keys_from_mapping(getattr(spawner, attr, None))
        unauthorized_gpus = req_gpus - authorized_gpu_keys
        if unauthorized_gpus:
            raise ProfileAccessDenied(
                f"You are not authorized to request GPU resources ({', '.join(sorted(unauthorized_gpus))})."
            )


async def validate_pod_gpu_resources(spawner, pod, raw_profiles, policies: dict[str, dict], *, log=None):
    """Defense-in-depth pod check rejecting unauthorized GPU requests at pod build time."""
    all_profiles = await _resolve_profiles(raw_profiles, spawner)
    user_groups = resolve_user_groups(spawner, log=log)
    authorized_profiles = filter_profiles(all_profiles, user_groups, policies)

    authorized_gpu_keys: set[str] = set()
    for profile in authorized_profiles:
        authorized_gpu_keys.update(_profile_gpu_keys(profile))

    for ct in (getattr(getattr(pod, "spec", None), "containers", None) or []):
        resources = getattr(ct, "resources", None)
        if resources is None:
            continue
        for field in ("limits", "requests"):
            res_map = getattr(resources, field, None)
            if isinstance(resources, dict):
                res_map = resources.get(field)
            req_gpus = _requested_gpu_keys_from_mapping(res_map)
            unauthorized_gpus = req_gpus - authorized_gpu_keys
            if unauthorized_gpus:
                raise ProfileAccessDenied(
                    f"Pod requests unauthorized GPU resources ({', '.join(sorted(unauthorized_gpus))})."
                )
    return pod


def _has_any_restrictions(raw_profiles, policies: dict[str, dict]) -> bool:
    if policies:
        return True
    if isinstance(raw_profiles, list):
        for profile in raw_profiles:
            if isinstance(profile, dict) and (
                profile.get("allowed_groups") is not None or profile.get("allowedGroups") is not None
            ):
                return True
    return False


def install(c, get_config, *, log=None) -> bool:
    """Install two-layer group-gated profile filtering and server-side validation.

    Returns ``True`` if profile access gating was installed, ``False`` when no
    profile defines ``allowedGroups`` (preserving full backwards compatibility).
    """
    raw_access = get_config("custom.profileAccess", {}) or {}
    policies = parse_profile_access(raw_access)

    raw_profiles = getattr(c.KubeSpawner, "profile_list", None)
    if not _has_any_restrictions(raw_profiles, policies):
        return False

    # Detach static list from traitlets Config before wrapping.
    if isinstance(raw_profiles, list):
        base_profiles = json.loads(json.dumps(raw_profiles))
    else:
        base_profiles = raw_profiles

    async def _filtered_profile_list(spawner):
        resolved = await _resolve_profiles(base_profiles, spawner)
        user_groups = resolve_user_groups(spawner, log=log)
        return filter_profiles(resolved, user_groups, policies)

    c.KubeSpawner.profile_list = _filtered_profile_list

    # Chain onto c.Spawner.pre_spawn_hook (preserves maintenance/approval hooks).
    spawner_cfg = getattr(c, "Spawner", None)
    prev_pre_spawn = None
    if spawner_cfg is not None:
        if hasattr(spawner_cfg, "get"):
            prev_pre_spawn = spawner_cfg.get("pre_spawn_hook", None)
        else:
            prev_pre_spawn = getattr(spawner_cfg, "pre_spawn_hook", None)
    if not callable(prev_pre_spawn):
        prev_pre_spawn = None

    async def _profile_access_pre_spawn_hook(spawner):
        await validate_spawn_request(spawner, base_profiles, policies, log=log)
        if prev_pre_spawn is not None:
            res = prev_pre_spawn(spawner)
            if inspect.isawaitable(res):
                await res

    c.Spawner.pre_spawn_hook = _profile_access_pre_spawn_hook

    # Chain onto c.KubeSpawner.modify_pod_hook as defense-in-depth against GPU bypass.
    prev_modify_pod = getattr(c.KubeSpawner, "modify_pod_hook", None)
    if not callable(prev_modify_pod):
        prev_modify_pod = None

    async def _profile_access_modify_pod_hook(spawner, pod):
        if prev_modify_pod is not None:
            pod = prev_modify_pod(spawner, pod)
            if inspect.isawaitable(pod):
                pod = await pod
        return await validate_pod_gpu_resources(spawner, pod, base_profiles, policies, log=log)

    c.KubeSpawner.modify_pod_hook = _profile_access_modify_pod_hook
    if log is not None:
        log.info("profile_access enabled gated_profiles=%s", ",".join(sorted(policies)))
    return True
