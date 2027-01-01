"""Group-gated KubeSpawner profile listing and server-side spawn enforcement.

Two-layer fail-closed enforcement:
1. Dynamic ``c.KubeSpawner.profile_list`` filtering so users only see profiles
   they are authorized for (profiles with no ``allowedGroups`` remain visible
   to all users; explicit ``allowedGroups: null`` is rejected fail-closed).
2. Server-side ``c.Spawner.pre_spawn_hook`` (resetting spawner extra resource
   baselines to the selected authorized profile) plus ``modify_pod_hook`` full
   pod resource envelope validation across ALL containers and ``init_containers``
   (exact GPU counts, CPU, and memory limits/requests).

When no profile defines ``allowedGroups``, ``install()`` is a no-op to preserve
100% backwards compatibility and existing KubeSpawner profile slugs.
"""

from __future__ import annotations

import copy
import inspect
import json
import re
import unicodedata

try:
    from tornado.web import HTTPError as _BaseHTTPError
except ImportError:
    class _BaseHTTPError(PermissionError):
        def __init__(self, status_code: int = 403, log_message: str | None = None):
            self.status_code = status_code
            self.log_message = log_message or ""
            super().__init__(self.log_message)


class ProfileAccessDenied(_BaseHTTPError):
    """Raised when a user attempts to spawn an unauthorized profile or resource envelope."""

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

GPU_VENDOR_DOMAINS = frozenset(
    {
        "nvidia.com",
        "amd.com",
        "gpu.intel.com",
        "habana.ai",
    }
)

_QUANTITY_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)([A-Za-z]+)?$")
_CPU_FACTORS = {"": 1.0, "m": 1e-3, "k": 1e3}
_MEMORY_FACTORS = {
    "": 1.0,
    "Ki": 1024.0,
    "Mi": 1024.0 ** 2,
    "Gi": 1024.0 ** 3,
    "Ti": 1024.0 ** 4,
    "Pi": 1024.0 ** 5,
    "Ei": 1024.0 ** 6,
    "K": 1000.0,
    "k": 1000.0,
    "M": 1000.0 ** 2,
    "G": 1000.0 ** 3,
    "T": 1000.0 ** 4,
    "P": 1000.0 ** 5,
    "E": 1000.0 ** 6,
}


try:
    from slugify import slugify as _python_slugify
except ImportError:
    _python_slugify = None


def _fallback_slugify(text: str) -> str:
    """Exact python-slugify / KubeSpawner 7.1.0 ASCII slug fallback.

    Matches ``slugify.slugify()`` on ASCII strings:
    1. NFKD ASCII fold + lowercase
    2. Remove commas only between digits (``NUMBERS_PATTERN``: ``(?<=\\d),(?=\\d)``)
    3. Collapse remaining non-``[a-z0-9]`` runs (including apostrophes, dots,
       underscores, spaces, and punctuation) to ``-`` and strip leading/trailing ``-``.
    """
    decomposed = (
        unicodedata.normalize("NFKD", str(text))
        .encode("ascii", "ignore")
        .decode("ascii")
        .lower()
    )
    no_num_commas = re.sub(r"(?<=\d),(?=\d)", "", decomposed)
    return re.sub(r"[^a-z0-9]+", "-", no_num_commas).strip("-")


def _slugify(text: str) -> str:
    """Normalize *text* to an ASCII slug matching KubeSpawner 7.1.0 (python-slugify)."""
    if callable(_python_slugify):
        return _python_slugify(str(text))
    return _fallback_slugify(text)


def _is_gpu_key(key: str) -> bool:
    """Match standard, MIG, shared/fractional, and vendor accelerator resource keys."""
    lower = str(key).strip().lower()
    if lower in GPU_RESOURCE_KEYS:
        return True
    prefix, sep, suffix = lower.partition("/")
    return (
        sep == "/"
        and bool(suffix)
        and "/" not in suffix
        and prefix in GPU_VENDOR_DOMAINS
    )


def parse_cpu_quantity(value) -> float:
    """Parse a Kubernetes CPU quantity into cores."""
    if isinstance(value, bool):
        raise ValueError(f"Invalid CPU quantity {value!r}")
    if isinstance(value, (int, float)):
        if value < 0:
            raise ValueError(f"Negative CPU quantity {value!r}")
        return float(value)
    text = str(value).strip()
    match = _QUANTITY_RE.fullmatch(text)
    if not match:
        raise ValueError(f"Unsupported CPU quantity {value!r}")
    number = float(match.group(1))
    suffix = match.group(2) or ""
    if suffix not in _CPU_FACTORS:
        raise ValueError(f"Unsupported CPU quantity suffix {value!r}")
    return number * _CPU_FACTORS[suffix]


def parse_memory_quantity(value) -> float:
    """Parse a Kubernetes memory quantity into bytes."""
    if isinstance(value, bool):
        raise ValueError(f"Invalid memory quantity {value!r}")
    if isinstance(value, (int, float)):
        if value < 0:
            raise ValueError(f"Negative memory quantity {value!r}")
        return float(value)
    text = str(value).strip()
    match = _QUANTITY_RE.fullmatch(text)
    if not match:
        raise ValueError(f"Unsupported memory quantity {value!r}")
    number = float(match.group(1))
    suffix = match.group(2) or ""
    if suffix not in _MEMORY_FACTORS:
        raise ValueError(f"Unsupported memory quantity suffix {value!r}")
    return number * _MEMORY_FACTORS[suffix]


def parse_gpu_quantity(value) -> float:
    """Parse a Kubernetes GPU resource quantity into numeric count."""
    if isinstance(value, bool):
        raise ValueError(f"Invalid GPU quantity {value!r}")
    if isinstance(value, (int, float)):
        if value < 0:
            raise ValueError(f"Negative GPU quantity {value!r}")
        return float(value)
    text = str(value).strip()
    try:
        parsed = float(text)
    except ValueError as err:
        raise ValueError(f"Unsupported GPU quantity {value!r}") from err
    if parsed < 0:
        raise ValueError(f"Negative GPU quantity {value!r}")
    return parsed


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
        raise ValueError(
            f"profile {label!r} allowedGroups must be a list of group names "
            f"(omit the key for an unrestricted profile; got {raw_groups!r})"
        )
    cleaned: set[str] = set()
    for item in raw_groups:
        if not isinstance(item, str) or not item.strip() or any(ch.isspace() or ord(ch) < 32 for ch in item.strip()):
            raise ValueError(f"profile {label!r} allowedGroups contains invalid group {item!r}")
        cleaned.add(item.strip())
    return frozenset(cleaned)


def parse_profile_access(raw_access) -> dict[str, dict]:
    """Parse ``custom.profileAccess`` mapping into normalized policy entries.

    Explicitly ``null`` or non-list ``allowedGroups`` values are rejected
    fail-closed rather than silently opening restricted profiles.
    """
    if raw_access is None or raw_access == {}:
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
            if "allowedGroups" not in entry:
                raise ValueError(
                    f"custom.profileAccess[{slug_key!r}] must define allowedGroups as a list"
                )
            allowed = _validate_group_list(entry["allowedGroups"], slug_key)
            display_name = str(entry.get("displayName") or "").strip()
        else:
            raise ValueError(
                f"custom.profileAccess[{slug_key!r}] must be a mapping or list (got {entry!r})"
            )

        policies[slug_key] = {
            "slug": slug_key,
            "display_name": display_name,
            "allowed_groups": allowed,
        }
    _validate_policy_uniqueness(policies)
    return policies


def _validate_policy_uniqueness(policies: dict[str, dict]) -> None:
    """Reject colliding policy display names or NFKD-ASCII slugs fail-closed (P1-4)."""
    seen_slugs: dict[str, str] = {}
    seen_displays: dict[str, str] = {}
    seen_display_slugs: dict[str, str] = {}
    for key, policy in policies.items():
        norm_key_slug = _slugify(key)
        if not norm_key_slug:
            raise ValueError(f"custom.profileAccess key {key!r} produces an empty slug")
        if norm_key_slug in seen_slugs and seen_slugs[norm_key_slug] != key:
            raise ValueError(
                f"custom.profileAccess key {key!r} slug {norm_key_slug!r} collides with {seen_slugs[norm_key_slug]!r}"
            )
        seen_slugs[norm_key_slug] = key

        display = str(policy.get("display_name") or "").strip()
        if display:
            display_lower = display.lower()
            if display_lower in seen_displays and seen_displays[display_lower] != key:
                raise ValueError(
                    f"custom.profileAccess displayName {display!r} for {key!r} collides with {seen_displays[display_lower]!r}"
                )
            seen_displays[display_lower] = key
            display_slug = _slugify(display)
            if not display_slug:
                raise ValueError(
                    f"custom.profileAccess displayName {display!r} for {key!r} produces an empty slug"
                )
            if display_slug in seen_display_slugs and seen_display_slugs[display_slug] != key:
                raise ValueError(
                    f"custom.profileAccess displayName {display!r} slug {display_slug!r} for {key!r} collides with {seen_display_slugs[display_slug]!r}"
                )
            seen_display_slugs[display_slug] = key


def _validate_profile_uniqueness(profiles: list[dict], policies: dict[str, dict]) -> None:
    """Reject colliding display names or NFKD-ASCII slugs across profiles fail-closed (P1-4)."""
    _validate_policy_uniqueness(policies)
    seen_displays: dict[str, str] = {}
    seen_slugs: dict[str, str] = {}
    for idx, profile in enumerate(profiles):
        if not isinstance(profile, dict):
            continue
        raw_display = profile.get("display_name")
        raw_slug = profile.get("slug")
        display = str(raw_display).strip() if isinstance(raw_display, str) else ""
        slug = str(raw_slug).strip() if isinstance(raw_slug, str) else ""
        label = slug or display or f"profile[{idx}]"

        if display:
            display_lower = display.lower()
            if display_lower in seen_displays:
                raise ValueError(
                    f"Profile display_name {display!r} collides with {seen_displays[display_lower]!r}"
                )
            seen_displays[display_lower] = label

        effective_source = slug or display
        if effective_source:
            effective_slug = _slugify(effective_source)
            if not effective_slug:
                raise ValueError(
                    f"Profile {label!r} produces an empty ASCII slug"
                )
            if effective_slug in seen_slugs:
                raise ValueError(
                    f"Profile {label!r} slug {effective_slug!r} collides with {seen_slugs[effective_slug]!r}"
                )
            seen_slugs[effective_slug] = label


def _profile_identifiers(profile: dict, policies: dict[str, dict] | None = None) -> set[str]:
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
    if policies and isinstance(display, str) and display.strip():
        # Prefer exact display_name match first; only match by slugified key when policy has no displayName.
        matched_exact = False
        for policy_key, policy in policies.items():
            if policy["display_name"] and policy["display_name"] == display.strip():
                ids.add(policy_key)
                ids.add(policy_key.lower())
                matched_exact = True
        if not matched_exact:
            for policy_key, policy in policies.items():
                if not policy["display_name"] and _slugify(display) == policy_key.lower():
                    ids.add(policy_key)
                    ids.add(policy_key.lower())
    return ids


def _match_profile(requested_profile: str, profiles: list[dict], policies: dict[str, dict]) -> dict | None:
    """Resolve *requested_profile* preferring exact display_name before slug/key lookup."""
    req_lower = requested_profile.lower()
    for profile in profiles:
        display = str(profile.get("display_name") or "").strip()
        if display and (display == requested_profile or display.lower() == req_lower):
            return profile
    for profile in profiles:
        slug = str(profile.get("slug") or "").strip()
        if slug and (slug == requested_profile or slug.lower() == req_lower):
            return profile
    for profile in profiles:
        ids = _profile_identifiers(profile, policies)
        if requested_profile in ids or req_lower in ids:
            return profile
    return None


def _policy_for_profile(profile: dict, policies: dict[str, dict]) -> frozenset[str] | None:
    """Return allowed_groups frozenset if restricted, or None if unrestricted.

    Exact ``display_name`` match ALWAYS precedes slug/key lookup so a restricted
    profile with a custom displayName cannot collide with another profile's key.
    Explicitly ``null`` or non-list ``allowedGroups`` / ``allowed_groups`` on a
    profile raises ``ValueError`` (fail-closed).
    """
    label = str(profile.get("slug") or profile.get("display_name") or "?")
    for key in ("allowed_groups", "allowedGroups"):
        if key in profile:
            return _validate_group_list(profile[key], label)

    display = str(profile.get("display_name") or "").strip()
    slug = str(profile.get("slug") or "").strip()

    # 1. Exact display_name match FIRST (P1-4).
    if display:
        for policy in policies.values():
            if policy["display_name"] and policy["display_name"] == display:
                return policy["allowed_groups"]

    # 2. Explicit slug match.
    if slug and slug in policies:
        return policies[slug]["allowed_groups"]

    # 3. Fallback: slugified display_name matches policy key ONLY when that
    # policy has no distinct display_name set.
    if display:
        slugified = _slugify(display)
        for policy in policies.values():
            if not policy["display_name"] and slugified == policy["slug"].lower():
                return policy["allowed_groups"]
    return None


def _strip_access_keys(profile: dict) -> dict:
    cleaned = copy.deepcopy(profile)
    cleaned.pop("allowed_groups", None)
    cleaned.pop("allowedGroups", None)
    return cleaned


def _profile_resource_envelope(profile: dict) -> dict:
    """Extract the exact numeric CPU, memory, and GPU envelope for *profile*."""
    override = profile.get("kubespawner_override") or {}
    limits = dict(override.get("extra_resource_limits") or {})
    guarantees = dict(override.get("extra_resource_guarantees") or {})

    gpus: dict[str, float] = {}
    for res_map in (limits, guarantees):
        for k, v in res_map.items():
            if _is_gpu_key(str(k)):
                count = parse_gpu_quantity(v)
                gpus[str(k)] = max(gpus.get(str(k), 0.0), count)

    cpu_limit = None
    if "cpu_limit" in override and override["cpu_limit"] is not None:
        cpu_limit = parse_cpu_quantity(override["cpu_limit"])
    elif "cpu" in limits and limits["cpu"] is not None:
        cpu_limit = parse_cpu_quantity(limits["cpu"])
    if "cpu" in guarantees and guarantees["cpu"] is not None:
        g_cpu = parse_cpu_quantity(guarantees["cpu"])
        if cpu_limit is not None:
            cpu_limit = max(cpu_limit, g_cpu)

    mem_limit = None
    if "mem_limit" in override and override["mem_limit"] is not None:
        mem_limit = parse_memory_quantity(override["mem_limit"])
    elif "memory" in limits and limits["memory"] is not None:
        mem_limit = parse_memory_quantity(limits["memory"])
    if "memory" in guarantees and guarantees["memory"] is not None:
        g_mem = parse_memory_quantity(guarantees["memory"])
        if mem_limit is not None:
            mem_limit = max(mem_limit, g_mem)

    return {
        "gpus": gpus,
        "cpu": cpu_limit,
        "memory": mem_limit,
    }


def _check_resource_map_against_envelope(
    res_map,
    envelope: dict,
    *,
    context: str,
) -> tuple[dict[str, float], float, float]:
    """Validate a single resource dict against *envelope* and return totals."""
    gpus: dict[str, float] = {}
    cpu_val = 0.0
    mem_val = 0.0
    if not isinstance(res_map, dict):
        return gpus, cpu_val, mem_val

    for raw_k, raw_v in res_map.items():
        if raw_v is None:
            continue
        k = str(raw_k)
        if _is_gpu_key(k):
            try:
                qty = parse_gpu_quantity(raw_v)
            except ValueError as err:
                raise ProfileAccessDenied(f"Invalid GPU quantity in {context}: {err}") from err
            allowed_qty = envelope["gpus"].get(k, 0.0)
            if qty > allowed_qty:
                raise ProfileAccessDenied(
                    f"Unauthorized GPU request in {context}: {k}={qty:g} exceeds allowed {allowed_qty:g}."
                )
            gpus[k] = qty
        elif k == "cpu":
            try:
                cpu_val = parse_cpu_quantity(raw_v)
            except ValueError as err:
                raise ProfileAccessDenied(f"Invalid CPU quantity in {context}: {err}") from err
            if envelope["cpu"] is not None and cpu_val > envelope["cpu"] + 1e-9:
                raise ProfileAccessDenied(
                    f"Unauthorized CPU request in {context}: {raw_v} exceeds allowed profile CPU limit."
                )
        elif k == "memory":
            try:
                mem_val = parse_memory_quantity(raw_v)
            except ValueError as err:
                raise ProfileAccessDenied(f"Invalid memory quantity in {context}: {err}") from err
            if envelope["memory"] is not None and mem_val > envelope["memory"] + 1e-6:
                raise ProfileAccessDenied(
                    f"Unauthorized memory request in {context}: {raw_v} exceeds allowed profile memory limit."
                )

    return gpus, cpu_val, mem_val


def is_user_authorized_for_groups(user_groups: frozenset[str] | None, allowed_groups: frozenset[str] | None) -> bool:
    if allowed_groups is None:
        return True
    if user_groups is None:
        return False
    return bool(user_groups & allowed_groups)


def profile_slug(profile: dict) -> str:
    """Return the canonical slug for *profile* (explicit slug or slugified display_name)."""
    slug = profile.get("slug")
    if isinstance(slug, str) and slug.strip():
        return slug.strip()
    display = profile.get("display_name")
    if isinstance(display, str) and display.strip():
        return _slugify(display.strip())
    return ""


def is_profile_authorized(
    profile: dict,
    user_groups: frozenset[str] | None,
    policies: dict[str, dict],
) -> bool:
    """Return True if *user_groups* is authorized to use *profile*."""
    allowed = _policy_for_profile(profile, policies)
    return is_user_authorized_for_groups(user_groups, allowed)


def resolve_profile_strict(
    requested_profile: str,
    profiles: list[dict],
    policies: dict[str, dict] | None = None,
) -> dict:
    """Pure strict lookup of *requested_profile* with no default fallback or state mutation.

    Raises ``ValueError`` for invalid identifiers and ``KeyError`` if no profile matches.
    """
    if not isinstance(requested_profile, str) or not requested_profile.strip():
        raise ValueError("Profile identifier must be a non-empty string.")
    req = requested_profile.strip()
    effective_policies = policies or {}
    _validate_profile_uniqueness(profiles, effective_policies)
    matched = _match_profile(req, profiles, effective_policies)
    if matched is None:
        raise KeyError(f"Unknown profile: {req!r}")
    return matched


def resolve_authorized_profile_strict(
    requested_profile: str,
    all_profiles: list[dict],
    user_groups: frozenset[str] | None,
    policies: dict[str, dict],
) -> dict:
    """Strictly resolve *requested_profile* and verify *user_groups* entitlement.

    Raises ``ValueError`` for invalid identifiers, ``ProfileAccessDenied`` when
    the matched profile (or a restricted policy ID) is unauthorized, and
    ``KeyError`` if unknown. Never mutates spawner state or falls back to default.
    """
    if not isinstance(requested_profile, str) or not requested_profile.strip():
        raise ValueError("Profile identifier must be a non-empty string.")
    req = requested_profile.strip()
    req_lower = req.lower()
    _validate_profile_uniqueness(all_profiles, policies)
    matched = _match_profile(req, all_profiles, policies)
    if matched is not None:
        if not is_profile_authorized(matched, user_groups, policies):
            raise ProfileAccessDenied(
                f"You are not authorized to use profile {req!r}."
            )
        return _strip_access_keys(matched)
    for slug, policy in policies.items():
        policy_ids = {slug, slug.lower()}
        if policy["display_name"]:
            policy_ids.add(policy["display_name"])
            policy_ids.add(policy["display_name"].lower())
            policy_ids.add(_slugify(policy["display_name"]))
        if req in policy_ids or req_lower in policy_ids:
            if not is_user_authorized_for_groups(user_groups, policy["allowed_groups"]):
                raise ProfileAccessDenied(
                    f"You are not authorized to use profile {req!r}."
                )
    raise KeyError(f"Unknown profile: {req!r}")


def profile_resource_envelope(profile: dict) -> dict:
    """Return the exact numeric CPU, memory, and GPU envelope for *profile*."""
    return _profile_resource_envelope(profile)


def filter_profiles(profiles: list[dict], user_groups: frozenset[str] | None, policies: dict[str, dict]) -> list[dict]:
    """Return only profiles authorized for *user_groups*, stripping policy metadata."""
    _validate_profile_uniqueness(profiles, policies)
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


def _select_authorized_profile(
    requested_profile: str | None,
    authorized_profiles: list[dict],
    policies: dict[str, dict],
) -> dict | None:
    if not authorized_profiles:
        return None
    if requested_profile is not None:
        matched = _match_profile(requested_profile, authorized_profiles, policies)
        if matched is not None:
            return matched
    for profile in authorized_profiles:
        if profile.get("default"):
            return profile
    return authorized_profiles[0]


async def validate_spawn_request(spawner, raw_profiles, policies: dict[str, dict], *, log=None) -> dict | None:
    """Fail-closed server-side validation of requested profile and resource overrides.

    Resets ``spawner.extra_resource_limits`` and ``spawner.extra_resource_guarantees``
    from the selected authorized profile so restricted keys cannot leak from
    defaults or prior spawns via KubeSpawner's dict merge.
    """
    all_profiles = await _resolve_profiles(raw_profiles, spawner)
    user_groups = resolve_user_groups(spawner, log=log)
    authorized_profiles = filter_profiles(all_profiles, user_groups, policies)

    user_options = getattr(spawner, "user_options", None) or {}
    requested_profile = None
    if isinstance(user_options, dict):
        raw_req = user_options.get("profile")
        if isinstance(raw_req, str) and raw_req.strip():
            requested_profile = raw_req.strip()

    if requested_profile is not None:
        req_lower = requested_profile.lower()
        matched_profile = _match_profile(requested_profile, all_profiles, policies)

        if matched_profile is not None:
            allowed = _policy_for_profile(matched_profile, policies)
            if not is_user_authorized_for_groups(user_groups, allowed):
                raise ProfileAccessDenied(
                    f"You are not authorized to spawn profile {requested_profile!r}."
                )
        else:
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

    if all_profiles and not authorized_profiles:
        raise ProfileAccessDenied("You are not authorized for any available compute profile.")

    selected = _select_authorized_profile(requested_profile, authorized_profiles, policies)
    if selected is None:
        return None

    # P2-1: Replace inherited baseline resources from the authorized selected
    # profile FIRST so a larger default baseline (e.g. 4 CPU) never triggers a
    # false 403 when selecting a smaller profile (e.g. 1 CPU), and stale keys
    # from prior spawns cannot leak across KubeSpawner's dict merge.
    override = selected.get("kubespawner_override") or {}
    spawner.extra_resource_limits = copy.deepcopy(
        dict(override.get("extra_resource_limits") or {})
    )
    spawner.extra_resource_guarantees = copy.deepcopy(
        dict(override.get("extra_resource_guarantees") or {})
    )

    envelope = _profile_resource_envelope(selected)
    for attr in ("extra_resource_limits", "extra_resource_guarantees"):
        current_map = getattr(spawner, attr, None)
        if isinstance(current_map, dict) and current_map:
            _check_resource_map_against_envelope(
                current_map, envelope, context=f"spawner.{attr}"
            )

    spawner._profile_access_selected = copy.deepcopy(selected)
    return selected


def _container_resource_map(container, field: str) -> dict:
    resources = (
        container.get("resources")
        if isinstance(container, dict)
        else getattr(container, "resources", None)
    )
    if resources is None:
        return {}
    if isinstance(resources, dict):
        val = resources.get(field)
    else:
        val = getattr(resources, field, None)
    return val if isinstance(val, dict) else {}


def _pod_containers(pod, attr_snake: str, attr_camel: str) -> list:
    spec = pod.get("spec") if isinstance(pod, dict) else getattr(pod, "spec", None)
    if spec is None:
        return []
    if isinstance(spec, dict):
        val = spec.get(attr_camel)
        if val is None:
            val = spec.get(attr_snake)
        return list(val or [])
    val = getattr(spec, attr_snake, None)
    if val is None:
        val = getattr(spec, attr_camel, None)
    return list(val or [])


def check_pod_envelope(pod, envelope: dict) -> None:
    """Validate ALL containers & initContainers (including KEP-753 native sidecars)
    in *pod* against *envelope* (GPU, CPU, and memory limits/requests)."""
    regular_containers = _pod_containers(pod, "containers", "containers")
    init_containers = _pod_containers(pod, "init_containers", "initContainers")

    def _assert_totals(gpus_map: dict[str, float], cpu_tot: float, mem_tot: float, label: str) -> None:
        for k, qty in gpus_map.items():
            allowed_qty = envelope["gpus"].get(k, 0.0)
            if qty > allowed_qty:
                raise ProfileAccessDenied(
                    f"{label} GPU request {k}={qty:g} exceeds allowed {allowed_qty:g}."
                )
        if envelope["cpu"] is not None and cpu_tot > envelope["cpu"] + 1e-9:
            raise ProfileAccessDenied(
                f"{label} CPU ({cpu_tot:g}) exceeds allowed profile CPU limit ({envelope['cpu']:g})."
            )
        if envelope["memory"] is not None and mem_tot > envelope["memory"] + 1e-6:
            raise ProfileAccessDenied(
                f"{label} memory exceeds allowed profile memory limit."
            )

    for field in ("limits", "requests"):
        reg_gpus: dict[str, float] = {}
        reg_cpu = 0.0
        reg_mem = 0.0

        for idx, ct in enumerate(regular_containers):
            ct_name = (
                ct.get("name") if isinstance(ct, dict) else getattr(ct, "name", None)
            ) or f"container[{idx}]"
            gpus, cpu_v, mem_v = _check_resource_map_against_envelope(
                _container_resource_map(ct, field),
                envelope,
                context=f"container {ct_name!r} {field}",
            )
            for k, qty in gpus.items():
                reg_gpus[k] = reg_gpus.get(k, 0.0) + qty
            reg_cpu += cpu_v
            reg_mem += mem_v

        # P2-3 (KEP-753): Walk initContainers in order tracking preceding native
        # sidecars (restartPolicy == "Always"). Each ordinary initContainer[i]
        # runs concurrently with all preceding sidecars, and steady-state runs
        # all regular containers concurrently with all native sidecars.
        sidecar_gpus: dict[str, float] = {}
        sidecar_cpu = 0.0
        sidecar_mem = 0.0

        for idx, ict in enumerate(init_containers):
            ict_name = (
                ict.get("name") if isinstance(ict, dict) else getattr(ict, "name", None)
            ) or f"initContainer[{idx}]"
            gpus, cpu_v, mem_v = _check_resource_map_against_envelope(
                _container_resource_map(ict, field),
                envelope,
                context=f"initContainer {ict_name!r} {field}",
            )
            restart_policy = (
                (ict.get("restartPolicy") or ict.get("restart_policy"))
                if isinstance(ict, dict)
                else (getattr(ict, "restart_policy", None) or getattr(ict, "restartPolicy", None))
            )
            if restart_policy == "Always":
                for k, qty in gpus.items():
                    sidecar_gpus[k] = sidecar_gpus.get(k, 0.0) + qty
                sidecar_cpu += cpu_v
                sidecar_mem += mem_v
                _assert_totals(
                    sidecar_gpus,
                    sidecar_cpu,
                    sidecar_mem,
                    f"Aggregate sidecar initContainer {field}",
                )
            else:
                init_peak_gpus = dict(sidecar_gpus)
                for k, qty in gpus.items():
                    init_peak_gpus[k] = init_peak_gpus.get(k, 0.0) + qty
                _assert_totals(
                    init_peak_gpus,
                    sidecar_cpu + cpu_v,
                    sidecar_mem + mem_v,
                    f"Effective initContainer {ict_name!r} + preceding sidecars {field}",
                )

        steady_gpus = dict(reg_gpus)
        for k, qty in sidecar_gpus.items():
            steady_gpus[k] = steady_gpus.get(k, 0.0) + qty
        _assert_totals(
            steady_gpus,
            reg_cpu + sidecar_cpu,
            reg_mem + sidecar_mem,
            f"Aggregate pod container + sidecar {field}",
        )


async def validate_pod_resources(spawner, pod, raw_profiles, policies: dict[str, dict], *, log=None):
    """Defense-in-depth check validating ALL containers & init_containers against
    the selected authorized profile's exact GPU, CPU, and memory envelope."""
    all_profiles = await _resolve_profiles(raw_profiles, spawner)
    user_groups = resolve_user_groups(spawner, log=log)
    authorized_profiles = filter_profiles(all_profiles, user_groups, policies)

    if all_profiles and not authorized_profiles:
        raise ProfileAccessDenied("You are not authorized for any available compute profile.")

    selected = getattr(spawner, "_profile_access_selected", None)
    if selected is not None:
        # Re-verify that the previously selected profile is still authorized.
        selected_ids = _profile_identifiers(selected, policies)
        still_authorized = any(
            bool(_profile_identifiers(p, policies) & selected_ids) for p in authorized_profiles
        )
        if not still_authorized:
            raise ProfileAccessDenied("Selected compute profile is no longer authorized.")
    else:
        user_options = getattr(spawner, "user_options", None) or {}
        req = user_options.get("profile") if isinstance(user_options, dict) else None
        req_str = req.strip() if isinstance(req, str) and req.strip() else None
        selected = _select_authorized_profile(req_str, authorized_profiles, policies)

    envelope = _profile_resource_envelope(selected) if selected is not None else {"gpus": {}, "cpu": None, "memory": None}
    check_pod_envelope(pod, envelope)
    return pod


# Backwards-compatible alias
validate_pod_gpu_resources = validate_pod_resources


def _has_any_restrictions(raw_profiles, policies: dict[str, dict]) -> bool:
    if isinstance(raw_profiles, list):
        for profile in raw_profiles:
            if isinstance(profile, dict):
                for key in ("allowed_groups", "allowedGroups"):
                    if key in profile:
                        # Validate immediately so explicit null fails closed even if policies is empty.
                        _validate_group_list(
                            profile[key],
                            str(profile.get("slug") or profile.get("display_name") or "?"),
                        )
                        return True
    return bool(policies)


def install(c, get_config, *, log=None) -> bool:
    """Install two-layer group-gated profile filtering and server-side validation.

    Returns ``True`` if profile access gating was installed, ``False`` when no
    profile defines ``allowedGroups`` (preserving full backwards compatibility).
    """
    raw_access = get_config("custom.profileAccess", {})
    policies = parse_profile_access(raw_access)

    raw_profiles = getattr(c.KubeSpawner, "profile_list", None)
    if not _has_any_restrictions(raw_profiles, policies):
        return False

    # Detach static list from traitlets Config before wrapping.
    if isinstance(raw_profiles, list):
        base_profiles = json.loads(json.dumps(raw_profiles))
        _validate_profile_uniqueness(base_profiles, policies)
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

    # Chain onto c.KubeSpawner.modify_pod_hook as defense-in-depth against resource bypass.
    prev_modify_pod = getattr(c.KubeSpawner, "modify_pod_hook", None)
    if not callable(prev_modify_pod):
        prev_modify_pod = None

    async def _profile_access_modify_pod_hook(spawner, pod):
        if prev_modify_pod is not None:
            pod = prev_modify_pod(spawner, pod)
            if inspect.isawaitable(pod):
                pod = await pod
        return await validate_pod_resources(spawner, pod, base_profiles, policies, log=log)

    c.KubeSpawner.modify_pod_hook = _profile_access_modify_pod_hook
    if log is not None:
        log.info("profile_access enabled gated_profiles=%s", ",".join(sorted(policies)))
    return True
