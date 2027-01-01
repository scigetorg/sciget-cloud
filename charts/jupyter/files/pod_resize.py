"""Opt-in in-place CPU and memory resizing for running JupyterHub single-user pods.

Uses Kubernetes In-Place Pod Vertical Scaling (``PATCH .../pods/{name}/resize``,
GA in Kubernetes 1.35+) via ``kubernetes-asyncio`` strategic merge patch.

Design invariants:
- Opt-in and fail-closed (disabled unless ``custom.podResize.enabled`` is true).
- v1 allows CPU increases/decreases and memory increases only between
  compatible, authorized profiles (identical QoS class, extended resources,
  ephemeral-storage, placement, and non-image container overrides).
- The pod is the source of truth for live/desired resources and resize status.
  The Hub DB stores only ``pod_uid``, applied profile slug, spawn-time static
  fingerprint, selected option override fingerprints, and any in-flight op.
- Operations are committed to the Hub DB (via deep-copied state so SQLAlchemy
  dirty-tracking persists writes) before sending the Kubernetes PATCH and
  settled lazily under a per-server lock, with stale-reflector protection and
  fresh-read crash recovery.
- Every POST re-verifies the server owner's current group entitlements (via
  ``profile_access`` + ``teaching_cohorts`` reconciliation) and account approval
  status, even when initiated by an admin or cohort instructor.
"""

from __future__ import annotations

import asyncio
import copy
from datetime import datetime, timezone
import hashlib
import inspect
import json
import math
import re
import time
from typing import Any

import profile_access

try:
    from prometheus_client import Counter, REGISTRY
except ImportError:  # pragma: no cover - optional in minimal unit-test envs
    Counter = None
    REGISTRY = None


RESIZE_STATE_VERSION = 1
DEFAULT_COOLDOWN_SECONDS = 30.0
MAX_CONFLICT_RETRIES = 3
PATCH_TIMEOUT_SECONDS = 10
AMBIGUOUS_OP_GRACE_SECONDS = 20.0
Z2JH_DEFAULT_MEMORY_GUARANTEE = "1G"
LEGACY_USER_SCHEDULER_SUBSTRING = "user-scheduler"

_QTY_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]*)\s*$")
_CPU_MILLI_FACTORS = {
    "": 1000.0,
    "m": 1.0,
    "k": 1_000_000.0,
    "u": 1e-3,
    "n": 1e-6,
}
_BYTE_FACTORS = {
    "": 1,
    "Ki": 1024,
    "Mi": 1024 ** 2,
    "Gi": 1024 ** 3,
    "Ti": 1024 ** 4,
    "Pi": 1024 ** 5,
    "Ei": 1024 ** 6,
    "k": 1000,
    "K": 1000,
    "M": 1000 ** 2,
    "G": 1000 ** 3,
    "T": 1000 ** 4,
    "P": 1000 ** 5,
    "E": 1000 ** 6,
}

_STATIC_FP_IGNORED_OVERRIDE_KEYS = frozenset(
    {
        "start_timeout",
        "http_timeout",
        "cpu_limit",
        "cpu_guarantee",
        "mem_limit",
        "mem_guarantee",
        "image",
    }
)


def _get_or_create_counter(name: str, documentation: str, labelnames: list[str]):
    if Counter is None or REGISTRY is None:
        return None
    collectors = getattr(REGISTRY, "_names_to_collectors", {})
    for registered_name in (name, f"{name}_total"):
        if registered_name in collectors:
            return collectors[registered_name]
    return Counter(name, documentation, labelnames)


POD_RESIZE_REQUESTS = _get_or_create_counter(
    "neurocloud_jupyterhub_pod_resize_requests",
    "In-place JupyterHub single-user pod resize requests by outcome.",
    ["namespace", "result"],
)


def _emit_metric(namespace: str, result: str, *, log=None) -> None:
    if POD_RESIZE_REQUESTS is None:
        return
    try:
        POD_RESIZE_REQUESTS.labels(
            namespace=namespace or "jupyter",
            result=result or "unknown",
        ).inc()
    except Exception as err:  # pragma: no cover
        if log is not None:
            log.warning("Could not emit pod resize metric: %s", err)


_SECURITY_AUDIT_RESULTS = frozenset(
    {
        "unauthorized",
        "not_approved",
        "envelope_denied",
        "pod_replaced",
        "cluster_denied",
    }
)
_CTRL_OR_WS_RE = re.compile(r"[\x00-\x20\x7f]+")


def _sanitize_log_token(value: Any, *, max_len: int = 128) -> str:
    if value is None:
        return "-"
    text = _CTRL_OR_WS_RE.sub("_", str(value)).strip("_")
    if not text:
        return "-"
    if len(text) > max_len:
        return text[:max_len] + "..."
    return text


def _err_message(err: Exception) -> str:
    msg = getattr(err, "log_message", None)
    if isinstance(msg, str) and msg.strip():
        return msg.strip()
    return str(err)


# ---------------------------------------------------------------------------
# Quantity parsing & formatting
# ---------------------------------------------------------------------------

def parse_cpu_millicores(value: Any) -> int:
    """Parse a Kubernetes CPU quantity into exact positive integer millicores."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"Invalid CPU quantity: {value!r}")
    if isinstance(value, (int, float)):
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"CPU quantity must be positive: {value!r}")
        milli = int(round(float(value) * 1000.0))
        if milli <= 0:
            raise ValueError(f"CPU quantity too small: {value!r}")
        return milli
    match = _QTY_RE.match(str(value))
    if not match:
        raise ValueError(f"Invalid CPU quantity: {value!r}")
    num = float(match.group(1))
    unit = match.group(2)
    if unit not in _CPU_MILLI_FACTORS:
        raise ValueError(f"Unsupported CPU unit in {value!r}")
    milli = int(round(num * _CPU_MILLI_FACTORS[unit]))
    if milli <= 0:
        raise ValueError(f"CPU quantity must be positive: {value!r}")
    return milli


def parse_byte_quantity(value: Any, *, allow_zero: bool = False) -> int:
    """Parse a Kubernetes memory/storage quantity into exact integer bytes (8G != 8Gi)."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"Invalid byte quantity: {value!r}")
    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise ValueError(f"Invalid byte quantity: {value!r}")
        result = int(round(float(value)))
    else:
        match = _QTY_RE.match(str(value))
        if not match:
            raise ValueError(f"Invalid byte quantity: {value!r}")
        num = float(match.group(1))
        unit = match.group(2)
        if unit not in _BYTE_FACTORS:
            raise ValueError(f"Unsupported byte unit in {value!r}")
        result = int(round(num * _BYTE_FACTORS[unit]))
    if result < 0 or (result == 0 and not allow_zero):
        raise ValueError(f"Byte quantity must be positive: {value!r}")
    return result


def parse_extended_quantity(value: Any) -> int:
    """Parse an integer Kubernetes extended resource quantity (GPU, FUSE, etc.)."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"Invalid extended resource quantity: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"Extended resource quantity cannot be negative: {value!r}")
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or value < 0 or not value.is_integer():
            raise ValueError(f"Extended resource quantity must be a non-negative integer: {value!r}")
        return int(value)
    text = str(value).strip()
    if not re.fullmatch(r"[0-9]+", text):
        raise ValueError(f"Extended resource quantity must be a non-negative integer: {value!r}")
    return int(text)


def format_cpu_millicores(millicores: int) -> str:
    """Format millicores back to a canonical Kubernetes CPU string."""
    if millicores % 1000 == 0:
        return str(millicores // 1000)
    return f"{millicores}m"


def format_bytes_human(num_bytes: int) -> str:
    """Format bytes cleanly for UI display while preserving binary vs decimal units."""
    if num_bytes <= 0:
        return "0"
    if num_bytes % (1024 ** 3) == 0:
        return f"{num_bytes // (1024 ** 3)} GiB"
    if num_bytes % (1000 ** 3) == 0:
        return f"{num_bytes // (1000 ** 3)} GB"
    if num_bytes % (1024 ** 2) == 0:
        return f"{num_bytes // (1024 ** 2)} MiB"
    if num_bytes % (1000 ** 2) == 0:
        return f"{num_bytes // (1000 ** 2)} MB"
    return f"{num_bytes / (1024 ** 3):.1f} GiB"


def _quantity_to_str(value: Any) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        return str(value)
    return str(value).strip()


# ---------------------------------------------------------------------------
# Pod object <-> dict normalization
# ---------------------------------------------------------------------------

def _to_plain_dict(obj: Any) -> Any:
    """Convert kubernetes_asyncio V1* models or nested dicts to plain camelCase dicts."""
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, dict):
        return {k: _to_plain_dict(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_plain_dict(v) for v in obj]
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        raw = obj.to_dict(serialize=True) if "serialize" in inspect.signature(obj.to_dict).parameters else obj.to_dict()
        return _snake_pod_to_camel(raw)
    if hasattr(obj, "__dict__"):
        return _snake_pod_to_camel(
            {k: v for k, v in vars(obj).items() if not k.startswith("_")}
        )
    return obj


_SNAKE_TO_CAMEL_MAP = {
    "resource_version": "resourceVersion",
    "deletion_timestamp": "deletionTimestamp",
    "observed_generation": "observedGeneration",
    "container_statuses": "containerStatuses",
    "init_container_statuses": "initContainerStatuses",
    "init_containers": "initContainers",
    "allocated_resources": "allocatedResources",
    "allocated_resources_status": "allocatedResourcesStatus",
    "resize_policy": "resizePolicy",
    "restart_policy": "restartPolicy",
    "restart_count": "restartCount",
    "scheduler_name": "schedulerName",
    "node_name": "nodeName",
    "node_selector": "nodeSelector",
    "qos_class": "qosClass",
    "last_transition_time": "lastTransitionTime",
    "resource_name": "resourceName",
    "security_context": "securityContext",
}


def _snake_pod_to_camel(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in ("labels", "annotations", "requests", "limits", "allocated_resources", "allocatedResources", "node_selector", "nodeSelector"):
                camel_k = _SNAKE_TO_CAMEL_MAP.get(k, k)
                out[camel_k] = copy.deepcopy(v) if isinstance(v, dict) else _snake_pod_to_camel(v)
            else:
                camel_k = _SNAKE_TO_CAMEL_MAP.get(k, k)
                out[camel_k] = _snake_pod_to_camel(v)
        return out
    if isinstance(obj, list):
        return [_snake_pod_to_camel(v) for v in obj]
    return obj


def normalize_pod(pod: Any) -> dict | None:
    """Normalize a raw reflector dict or V1Pod model into a plain camelCase dict."""
    if pod is None:
        return None
    if isinstance(pod, dict):
        return _snake_pod_to_camel(pod)
    return _to_plain_dict(pod)


# ---------------------------------------------------------------------------
# Effective profile resources & static fingerprint
# ---------------------------------------------------------------------------

def extract_spawn_defaults(get_config) -> dict:
    """Extract KubeSpawner singleuser resource defaults and gating state from Hub config."""
    extra_res = get_config("singleuser.extraResource", {}) or {}
    cpu_cfg = get_config("singleuser.cpu", {}) or {}
    mem_cfg = get_config("singleuser.memory", {}) or {}

    # Z2JH sets singleuser.memory.guarantee="1G" by default unless explicitly
    # overridden to null/false.
    if "guarantee" in mem_cfg:
        base_mem_guarantee = mem_cfg.get("guarantee")
    else:
        base_mem_guarantee = Z2JH_DEFAULT_MEMORY_GUARANTEE

    raw_access = get_config("custom.profileAccess", {}) or {}
    raw_profiles = list(get_config("singleuser.profileList", []) or [])
    gated = bool(raw_access) or any(
        isinstance(p, dict) and ("allowed_groups" in p or "allowedGroups" in p)
        for p in raw_profiles
    )
    return {
        "default_limits": dict(extra_res.get("limits") or {}),
        "default_guarantees": dict(extra_res.get("guarantees") or {}),
        "base_cpu_limit": cpu_cfg.get("limit"),
        "base_cpu_guarantee": cpu_cfg.get("guarantee"),
        "base_mem_limit": mem_cfg.get("limit"),
        "base_mem_guarantee": base_mem_guarantee,
        "gated": gated,
    }


def _normalize_resource_map(res_map: dict | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not isinstance(res_map, dict):
        return out
    for k, v in res_map.items():
        if v is None:
            continue
        out[str(k)] = _quantity_to_str(v)
    return out


_JH_BYTE_SUFFIXES = {
    "": 1,
    "K": 1024,
    "M": 1024 ** 2,
    "G": 1024 ** 3,
    "T": 1024 ** 4,
    "Ki": 1024,
    "Mi": 1024 ** 2,
    "Gi": 1024 ** 3,
    "Ti": 1024 ** 4,
}


def _jupyterhub_byte_spec_to_str(value: Any) -> str:
    """Match JupyterHub ``ByteSpecification`` (base-1024 suffixes) used by ``mem_guarantee``/``mem_limit``."""
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(int(value))
    text = str(value).strip()
    match = _QTY_RE.match(text)
    if match and match.group(2) in _JH_BYTE_SUFFIXES:
        return str(int(float(match.group(1)) * _JH_BYTE_SUFFIXES[match.group(2)]))
    return text


def compute_effective_profile_resources(
    profile: dict,
    *,
    default_limits: dict | None = None,
    default_guarantees: dict | None = None,
    base_cpu_limit: Any = None,
    base_cpu_guarantee: Any = None,
    base_mem_limit: Any = None,
    base_mem_guarantee: Any = None,
    gated: bool = False,
) -> dict:
    """Compute effective normalized requests and limits matching KubeSpawner 7.1.0 ``make_pod()``.

    Precedence (identical to ``kubespawner.objects.make_pod``):
    1. Start from ``singleuser.cpu`` / ``singleuser.memory`` defaults
       (e.g. Z2JH's ``memory.guarantee: 1G``), overridden by profile-level
       ``cpu_guarantee``/``cpu_limit``/``mem_guarantee``/``mem_limit``.
    2. Apply ``extra_resource_guarantees`` and ``extra_resource_limits`` LAST
       (merging over ``singleuser.extraResource`` when ungated, or using the
       profile's maps alone when gated via ``profile_access.py``).
    3. Apply Kubernetes defaulting: omitted ``requests[k]`` defaults to
       ``limits[k]`` when ``limits[k]`` is specified.
    """
    override = dict(profile.get("kubespawner_override") or {})

    # 1. Scalar trait defaults + profile trait overrides.
    cpu_g = override["cpu_guarantee"] if "cpu_guarantee" in override else base_cpu_guarantee
    mem_g = override["mem_guarantee"] if "mem_guarantee" in override else base_mem_guarantee
    cpu_l = override["cpu_limit"] if "cpu_limit" in override else base_cpu_limit
    mem_l = override["mem_limit"] if "mem_limit" in override else base_mem_limit

    requests: dict[str, str] = {}
    if cpu_g:
        requests["cpu"] = _quantity_to_str(cpu_g)
    if mem_g:
        requests["memory"] = _jupyterhub_byte_spec_to_str(mem_g)

    limits: dict[str, str] = {}
    if cpu_l:
        limits["cpu"] = _quantity_to_str(cpu_l)
    if mem_l:
        limits["memory"] = _jupyterhub_byte_spec_to_str(mem_l)

    # 2. extra_resource_* maps override scalar traits (matching make_pod).
    if gated:
        eff_extra_guarantees = _normalize_resource_map(override.get("extra_resource_guarantees"))
        eff_extra_limits = _normalize_resource_map(override.get("extra_resource_limits"))
    else:
        eff_extra_guarantees = _normalize_resource_map(default_guarantees)
        eff_extra_guarantees.update(_normalize_resource_map(override.get("extra_resource_guarantees")))
        eff_extra_limits = _normalize_resource_map(default_limits)
        eff_extra_limits.update(_normalize_resource_map(override.get("extra_resource_limits")))

    requests.update(eff_extra_guarantees)
    limits.update(eff_extra_limits)

    # 3. Kubernetes defaults omitted requests to limits when limits are set.
    effective_requests = dict(requests)
    for key, lim_val in limits.items():
        if key not in effective_requests:
            effective_requests[key] = lim_val

    return {
        "requests": effective_requests,
        "limits": limits,
    }


def _strip_cpu_memory_from_res_map(res_map: dict | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(res_map, dict):
        return out
    for k, v in res_map.items():
        if v is None or str(k) in ("cpu", "memory"):
            continue
        ks = str(k)
        if ks == "ephemeral-storage":
            out[ks] = parse_byte_quantity(v, allow_zero=True)
        else:
            try:
                out[ks] = parse_extended_quantity(v)
            except ValueError:
                out[ks] = _quantity_to_str(v)
    return out


def compute_choice_override_fingerprint(override: dict | None) -> str:
    """Hash a profile_options choice's ``kubespawner_override`` excluding only ``image``."""
    cleaned = copy.deepcopy(override or {}) if isinstance(override, dict) else {}
    cleaned.pop("image", None)
    canonical = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def compute_profile_option_override_fps(profile: dict) -> dict[str, set[str]]:
    """Map each ``profile_options`` key to the set of non-image override hashes it offers.

    Choice keys (such as dynamic ``desk-v2`` tags added by ``image_releases.py``)
    are intentionally excluded so users on any release tag or unlisted manual
    tag match the base choice in static ``singleuser.profileList`` whenever the
    non-image overrides are identical.
    """
    result: dict[str, set[str]] = {}
    profile_options = profile.get("profile_options")
    if not isinstance(profile_options, dict):
        return result
    for opt_name, opt in profile_options.items():
        if not isinstance(opt, dict):
            continue
        fps: set[str] = set()
        choices = opt.get("choices")
        if isinstance(choices, dict):
            for choice_obj in choices.values():
                if isinstance(choice_obj, dict):
                    fps.add(compute_choice_override_fingerprint(choice_obj.get("kubespawner_override")))
        unlisted = opt.get("unlisted_choice")
        if isinstance(unlisted, dict) and unlisted.get("enabled"):
            fps.add(compute_choice_override_fingerprint(unlisted.get("kubespawner_override")))
        result[str(opt_name)] = fps
    return result


def compute_static_fingerprint(
    profile: dict,
    *,
    default_limits: dict | None = None,
    default_guarantees: dict | None = None,
    base_cpu_limit: Any = None,
    base_cpu_guarantee: Any = None,
    base_mem_limit: Any = None,
    base_mem_guarantee: Any = None,
    gated: bool = False,
) -> str:
    """Compute a deterministic fingerprint of *profile*'s non-resizable configuration.

    Excludes CPU/memory quantities, timeouts, and the container image reference
    itself so routine ``notebookImages`` tag bumps do not break live resizing.
    ``profile_options`` choices are compared separately via non-image override
    hashes (``compute_profile_option_override_fps``).
    """
    override = copy.deepcopy(profile.get("kubespawner_override") or {})

    eff = compute_effective_profile_resources(
        profile,
        default_limits=default_limits,
        default_guarantees=default_guarantees,
        base_cpu_limit=base_cpu_limit,
        base_cpu_guarantee=base_cpu_guarantee,
        base_mem_limit=base_mem_limit,
        base_mem_guarantee=base_mem_guarantee,
        gated=gated,
    )

    static_override: dict[str, Any] = {}
    for k, v in override.items():
        if k in _STATIC_FP_IGNORED_OVERRIDE_KEYS:
            continue
        if k in ("extra_resource_limits", "extra_resource_guarantees"):
            continue
        static_override[k] = v

    static_override["_static_limits"] = _strip_cpu_memory_from_res_map(eff["limits"])
    static_override["_static_requests"] = _strip_cpu_memory_from_res_map(eff["requests"])

    payload = {
        "v": RESIZE_STATE_VERSION,
        "override": static_override,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _extract_selected_option_override_fps(profile: dict, user_options: dict | None) -> dict[str, str]:
    """Resolve each ``profile_options`` selected override using KubeSpawner 7.1.0 logic."""
    fps: dict[str, str] = {}
    profile_options = profile.get("profile_options")
    if not isinstance(profile_options, dict):
        return fps
    opts = user_options if isinstance(user_options, dict) else {}

    for option_name, option in profile_options.items():
        if not isinstance(option, dict):
            continue
        unlisted_key = f"{option_name}--unlisted-choice"
        unlisted_val = opts.get(unlisted_key)
        choice_key = opts.get(option_name)
        choices = option.get("choices") if isinstance(option.get("choices"), dict) else {}

        option_override: dict = {}
        if unlisted_val and isinstance(option.get("unlisted_choice"), dict):
            raw_ov = option["unlisted_choice"].get("kubespawner_override") or {}
            option_override = copy.deepcopy(raw_ov)
            # Only format non-image fields if they contain {value} templates.
            option_override.pop("image", None)
            for k, v in list(option_override.items()):
                if isinstance(v, str) and "{value}" in v:
                    option_override[k] = v.format(value=unlisted_val)
        elif isinstance(choice_key, str) and choice_key in choices:
            choice_obj = choices[choice_key]
            option_override = (choice_obj.get("kubespawner_override") or {}) if isinstance(choice_obj, dict) else {}
        elif choices:
            default_choice = next(
                (c for c in choices.values() if isinstance(c, dict) and c.get("default")),
                next(iter(choices.values())),
            )
            option_override = (default_choice.get("kubespawner_override") or {}) if isinstance(default_choice, dict) else {}

        fps[str(option_name)] = compute_choice_override_fingerprint(option_override)
    return fps


def capture_spawn_profile_state(
    spawner: Any,
    profile: dict | None,
    *,
    default_limits: dict | None = None,
    default_guarantees: dict | None = None,
    base_cpu_limit: Any = None,
    base_cpu_guarantee: Any = None,
    base_mem_limit: Any = None,
    base_mem_guarantee: Any = None,
    gated: bool = False,
) -> dict | None:
    """Capture the applied profile slug, static fingerprint, and option override hashes at spawn.

    Called synchronously from ``FriendlyKubeSpawner._load_profile(slug, profile_list)``
    with the resolved ``profile = self._get_profile(slug, profile_list)`` (so API
    spawns and single-profile hubs with ``slug=None`` are captured cleanly).
    """
    if not isinstance(profile, dict):
        return None

    canonical_slug = profile_access.profile_slug(profile)
    if not canonical_slug:
        return None

    user_options = getattr(spawner, "user_options", None)
    static_fp = compute_static_fingerprint(
        profile,
        default_limits=default_limits,
        default_guarantees=default_guarantees,
        base_cpu_limit=base_cpu_limit,
        base_cpu_guarantee=base_cpu_guarantee,
        base_mem_limit=base_mem_limit,
        base_mem_guarantee=base_mem_guarantee,
        gated=gated,
    )
    option_override_fps = _extract_selected_option_override_fps(profile, user_options)
    return {
        "profile": canonical_slug,
        "display_name": str(profile.get("display_name") or canonical_slug),
        "static_fp": static_fp,
        "option_override_fps": option_override_fps,
    }


# ---------------------------------------------------------------------------
# QoS class, pod resource inspection & compatibility checks
# ---------------------------------------------------------------------------

def compute_pod_qos_class(pod_dict: dict) -> str:
    """Compute Kubernetes QoS class across all containers and initContainers."""
    spec = pod_dict.get("spec") or {}
    all_containers = list(spec.get("containers") or []) + list(spec.get("initContainers") or [])
    if not all_containers:
        return "BestEffort"

    any_cpu_or_mem = False
    all_guaranteed = True
    for ct in all_containers:
        resources = (ct or {}).get("resources") or {}
        reqs = resources.get("requests") or {}
        lims = resources.get("limits") or {}

        eff_req_cpu = reqs.get("cpu", lims.get("cpu"))
        eff_req_mem = reqs.get("memory", lims.get("memory"))
        lim_cpu = lims.get("cpu")
        lim_mem = lims.get("memory")

        if any(v is not None for v in (eff_req_cpu, eff_req_mem, lim_cpu, lim_mem)):
            any_cpu_or_mem = True

        if None in (eff_req_cpu, eff_req_mem, lim_cpu, lim_mem):
            all_guaranteed = False
            continue
        try:
            if (
                parse_cpu_millicores(eff_req_cpu) != parse_cpu_millicores(lim_cpu)
                or parse_byte_quantity(eff_req_mem) != parse_byte_quantity(lim_mem)
            ):
                all_guaranteed = False
        except ValueError:
            all_guaranteed = False

    if not any_cpu_or_mem:
        return "BestEffort"
    if all_guaranteed:
        return "Guaranteed"
    return "Burstable"


def _find_notebook_container(pod_dict: dict) -> dict | None:
    for ct in (pod_dict.get("spec") or {}).get("containers") or []:
        if isinstance(ct, dict) and ct.get("name") == "notebook":
            return ct
    return None


def _find_notebook_status(pod_dict: dict) -> dict | None:
    for st in (pod_dict.get("status") or {}).get("containerStatuses") or []:
        if isinstance(st, dict) and st.get("name") == "notebook":
            return st
    return None


def _extract_non_cpu_mem_resources(res_map: dict | None) -> tuple[int | None, dict[str, int]]:
    ephemeral: int | None = None
    extended: dict[str, int] = {}
    if not isinstance(res_map, dict):
        return ephemeral, extended
    for k, v in res_map.items():
        if v is None:
            continue
        ks = str(k)
        if ks in ("cpu", "memory"):
            continue
        if ks == "ephemeral-storage":
            ephemeral = parse_byte_quantity(v, allow_zero=True)
        else:
            extended[ks] = parse_extended_quantity(v)
    return ephemeral, extended


def _normalize_cpu_mem_tuple(resources_dict: dict | None) -> dict | None:
    """Extract normalized CPU/memory requests & limits from a Kubernetes resources dict."""
    if not isinstance(resources_dict, dict):
        return None
    reqs = resources_dict.get("requests") or {}
    lims = resources_dict.get("limits") or {}
    if not isinstance(reqs, dict) or not isinstance(lims, dict):
        return None
    req_cpu = reqs.get("cpu", lims.get("cpu"))
    req_mem = reqs.get("memory", lims.get("memory"))
    lim_cpu = lims.get("cpu")
    lim_mem = lims.get("memory")
    if None in (req_cpu, req_mem, lim_cpu, lim_mem):
        return None
    try:
        return {
            "requests": {
                "cpu": _quantity_to_str(req_cpu),
                "memory": _quantity_to_str(req_mem),
                "cpu_m": parse_cpu_millicores(req_cpu),
                "memory_bytes": parse_byte_quantity(req_mem),
            },
            "limits": {
                "cpu": _quantity_to_str(lim_cpu),
                "memory": _quantity_to_str(lim_mem),
                "cpu_m": parse_cpu_millicores(lim_cpu),
                "memory_bytes": parse_byte_quantity(lim_mem),
            },
        }
    except ValueError:
        return None


def _cpu_mem_tuples_equal(a: dict | None, b: dict | None) -> bool:
    if a is None or b is None:
        return False
    try:
        return (
            a["requests"]["cpu_m"] == b["requests"]["cpu_m"]
            and a["requests"]["memory_bytes"] == b["requests"]["memory_bytes"]
            and a["limits"]["cpu_m"] == b["limits"]["cpu_m"]
            and a["limits"]["memory_bytes"] == b["limits"]["memory_bytes"]
        )
    except (KeyError, TypeError):
        return False


def _requests_match_allocated(allocated_map: dict | None, expected_requests: dict | None) -> bool:
    """Compare containerStatuses[].allocatedResources (requests only) against expected requests."""
    if not isinstance(allocated_map, dict) or not isinstance(expected_requests, dict):
        return False
    if "cpu" not in allocated_map or "memory" not in allocated_map:
        return False
    try:
        return (
            parse_cpu_millicores(allocated_map["cpu"]) == expected_requests["cpu_m"]
            and parse_byte_quantity(allocated_map["memory"]) == expected_requests["memory_bytes"]
        )
    except (ValueError, KeyError, TypeError):
        return False


def _check_resize_policy_compatible(notebook_ct: dict) -> str | None:
    policies = notebook_ct.get("resizePolicy") or []
    for entry in policies:
        if not isinstance(entry, dict):
            continue
        rname = str(entry.get("resourceName") or "")
        rpol = str(entry.get("restartPolicy") or "NotRequired")
        if rname in ("cpu", "memory") and rpol != "NotRequired":
            return f"container resizePolicy for {rname} requires restart ({rpol})"
    return None


def apply_target_resources_to_pod_copy(pod_dict: dict, target_tuple: dict) -> dict:
    """Return a deep copy of *pod_dict* with ``notebook`` CPU/memory updated to *target_tuple*."""
    proposed = copy.deepcopy(pod_dict)
    for ct in (proposed.get("spec") or {}).get("containers") or []:
        if isinstance(ct, dict) and ct.get("name") == "notebook":
            res = ct.setdefault("resources", {})
            reqs = dict(res.get("requests") or {})
            lims = dict(res.get("limits") or {})
            reqs["cpu"] = target_tuple["requests"]["cpu"]
            reqs["memory"] = target_tuple["requests"]["memory"]
            lims["cpu"] = target_tuple["limits"]["cpu"]
            lims["memory"] = target_tuple["limits"]["memory"]
            res["requests"] = reqs
            res["limits"] = lims
            break
    return proposed


def _option_overrides_compatible(spawned_option_fps: dict | None, target_profile: dict) -> bool:
    spawned = spawned_option_fps if isinstance(spawned_option_fps, dict) else {}
    target_map = compute_profile_option_override_fps(target_profile)
    empty_fp = compute_choice_override_fingerprint({})

    if set(spawned.keys()) != set(target_map.keys()):
        # Allow a missing option only if every extra option has strictly empty non-image overrides.
        for extra_k in set(spawned.keys()) - set(target_map.keys()):
            if spawned[extra_k] != empty_fp:
                return False
        for extra_k in set(target_map.keys()) - set(spawned.keys()):
            if empty_fp not in target_map[extra_k]:
                return False

    for opt_name, spawned_fp in spawned.items():
        if opt_name in target_map and spawned_fp not in target_map[opt_name]:
            return False
    return True


def evaluate_profile_compatibility(
    pod_dict: dict,
    resize_state: dict,
    target_profile: dict,
    *,
    default_limits: dict | None = None,
    default_guarantees: dict | None = None,
    base_cpu_limit: Any = None,
    base_cpu_guarantee: Any = None,
    base_mem_limit: Any = None,
    base_mem_guarantee: Any = None,
    gated: bool = False,
) -> tuple[bool, list[str], dict | None]:
    """Check whether *pod_dict* can resize in-place to *target_profile*.

    Returns ``(eligible, reasons, target_tuple)``.
    """
    reasons: list[str] = []
    notebook_ct = _find_notebook_container(pod_dict)
    if notebook_ct is None:
        return False, ["notebook container not found"], None

    policy_err = _check_resize_policy_compatible(notebook_ct)
    if policy_err:
        return False, [policy_err], None

    current_spec_res = notebook_ct.get("resources") or {}
    current_tuple = _normalize_cpu_mem_tuple(current_spec_res)
    if current_tuple is None:
        return False, ["current pod has incomplete CPU or memory limits"], None

    eff_target = compute_effective_profile_resources(
        target_profile,
        default_limits=default_limits,
        default_guarantees=default_guarantees,
        base_cpu_limit=base_cpu_limit,
        base_cpu_guarantee=base_cpu_guarantee,
        base_mem_limit=base_mem_limit,
        base_mem_guarantee=base_mem_guarantee,
        gated=gated,
    )
    target_tuple = _normalize_cpu_mem_tuple(eff_target)
    if target_tuple is None:
        return False, ["target profile does not declare explicit CPU and memory limits"], None

    if (
        target_tuple["requests"]["cpu_m"] > target_tuple["limits"]["cpu_m"]
        or target_tuple["requests"]["memory_bytes"] > target_tuple["limits"]["memory_bytes"]
    ):
        return False, ["target profile has requests greater than limits"], None

    # v1 memory policy: allow equal or higher memory only (no memory reduction).
    if (
        target_tuple["requests"]["memory_bytes"] < current_tuple["requests"]["memory_bytes"]
        or target_tuple["limits"]["memory_bytes"] < current_tuple["limits"]["memory_bytes"]
    ):
        reasons.append("reduces memory (requires restart)")

    # Extended resources & ephemeral-storage must match identically on the live container.
    cur_reqs = dict(current_spec_res.get("requests") or {})
    cur_lims = dict(current_spec_res.get("limits") or {})
    for k, v in cur_lims.items():
        if k not in cur_reqs:
            cur_reqs[k] = v

    try:
        cur_req_eph, cur_req_ext = _extract_non_cpu_mem_resources(cur_reqs)
        cur_lim_eph, cur_lim_ext = _extract_non_cpu_mem_resources(cur_lims)
        tgt_req_eph, tgt_req_ext = _extract_non_cpu_mem_resources(eff_target["requests"])
        tgt_lim_eph, tgt_lim_ext = _extract_non_cpu_mem_resources(eff_target["limits"])
    except ValueError as err:
        return False, [f"unsupported resource specification ({err})"], None

    if cur_req_eph != tgt_req_eph or cur_lim_eph != tgt_lim_eph:
        reasons.append("changes temporary disk size")

    if cur_req_ext != tgt_req_ext or cur_lim_ext != tgt_lim_ext:
        all_ext_keys = set(cur_req_ext) | set(cur_lim_ext) | set(tgt_req_ext) | set(tgt_lim_ext)
        gpu_changed = False
        other_changed = False
        for k in sorted(all_ext_keys):
            cur_v = (cur_req_ext.get(k, 0), cur_lim_ext.get(k, 0))
            tgt_v = (tgt_req_ext.get(k, 0), tgt_lim_ext.get(k, 0))
            if cur_v != tgt_v:
                if profile_access._is_gpu_key(k):
                    gpu_changed = True
                    if tgt_v[1] > cur_v[1]:
                        reasons.append("adds a GPU")
                    elif tgt_v[1] < cur_v[1]:
                        reasons.append("removes a GPU")
                    else:
                        reasons.append("changes GPU allocation")
                else:
                    other_changed = True
        if other_changed:
            reasons.append("changes device or extended resources")
        elif not gpu_changed:
            reasons.append("changes extended resources")

    # QoS class must remain identical across the entire pod.
    proposed_pod = apply_target_resources_to_pod_copy(pod_dict, target_tuple)
    if compute_pod_qos_class(pod_dict) != compute_pod_qos_class(proposed_pod):
        reasons.append("changes QoS class")

    # Non-resource, non-image static fingerprint + option non-image overrides.
    expected_fp = resize_state.get("static_fp")
    target_fp = compute_static_fingerprint(
        target_profile,
        default_limits=default_limits,
        default_guarantees=default_guarantees,
        base_cpu_limit=base_cpu_limit,
        base_cpu_guarantee=base_cpu_guarantee,
        base_mem_limit=base_mem_limit,
        base_mem_guarantee=base_mem_guarantee,
        gated=gated,
    )
    if not expected_fp or target_fp != expected_fp or not _option_overrides_compatible(
        resize_state.get("option_override_fps"), target_profile
    ):
        reasons.append("changes environment or node placement")

    deduped = list(dict.fromkeys(reasons))
    return (len(deduped) == 0), deduped, target_tuple


def log_incompatible_profile_pairs(
    profiles: list[dict],
    *,
    default_limits: dict | None = None,
    default_guarantees: dict | None = None,
    base_cpu_limit: Any = None,
    base_cpu_guarantee: Any = None,
    base_mem_limit: Any = None,
    base_mem_guarantee: Any = None,
    gated: bool = False,
    log=None,
) -> list[tuple[str, str, str]]:
    """Inspect configured profiles at Hub startup and log pairs that cannot live-resize."""
    incompatibilities: list[tuple[str, str, str]] = []
    if not isinstance(profiles, list) or len(profiles) < 2:
        return incompatibilities
    res_kwargs = dict(
        default_limits=default_limits,
        default_guarantees=default_guarantees,
        base_cpu_limit=base_cpu_limit,
        base_cpu_guarantee=base_cpu_guarantee,
        base_mem_limit=base_mem_limit,
        base_mem_guarantee=base_mem_guarantee,
        gated=gated,
    )
    for i, p_a in enumerate(profiles):
        slug_a = profile_access.profile_slug(p_a) or f"profile[{i}]"
        eff_a = compute_effective_profile_resources(p_a, **res_kwargs)
        fp_a = compute_static_fingerprint(p_a, **res_kwargs)
        try:
            eph_a, ext_a = _extract_non_cpu_mem_resources(eff_a["limits"])
        except ValueError:
            continue
        for j in range(i + 1, len(profiles)):
            p_b = profiles[j]
            slug_b = profile_access.profile_slug(p_b) or f"profile[{j}]"
            eff_b = compute_effective_profile_resources(p_b, **res_kwargs)
            fp_b = compute_static_fingerprint(p_b, **res_kwargs)
            try:
                eph_b, ext_b = _extract_non_cpu_mem_resources(eff_b["limits"])
            except ValueError:
                continue
            if ext_a != ext_b:
                continue
            if eph_a != eph_b:
                reason = "ephemeral-storage differs"
                incompatibilities.append((slug_a, slug_b, reason))
                if log is not None:
                    log.info(
                        "pod_resize: profiles %r and %r cannot resize in-place (%s); align ephemeral-storage to enable live resize",
                        slug_a,
                        slug_b,
                        reason,
                    )
            elif fp_a != fp_b:
                reason = "static profile overrides differ"
                incompatibilities.append((slug_a, slug_b, reason))
                if log is not None:
                    log.info(
                        "pod_resize: profiles %r and %r cannot resize in-place (%s)",
                        slug_a,
                        slug_b,
                        reason,
                    )
    return incompatibilities


# ---------------------------------------------------------------------------
# Pod ownership, state machine & race-free settlement
# ---------------------------------------------------------------------------

def _is_legacy_user_scheduler(pod_dict: dict) -> bool:
    sched = str((pod_dict.get("spec") or {}).get("schedulerName") or "")
    return LEGACY_USER_SCHEDULER_SUBSTRING in sched.lower()


def verify_pod_ownership(
    pod_dict: dict,
    *,
    owner_username: str,
    server_name: str,
    expected_uid: str,
    escaped_username: str | None = None,
) -> tuple[bool, str]:
    """Verify pod UID, JupyterHub ownership metadata, running phase, and scheduler."""
    meta = pod_dict.get("metadata") or {}
    if meta.get("deletionTimestamp"):
        return False, "not_running"
    if meta.get("uid") != expected_uid:
        return False, "pod_replaced"

    labels = meta.get("labels") or {}
    annotations = meta.get("annotations") or {}
    if labels.get("component") != "singleuser-server":
        return False, "pod_replaced"

    ann_user = annotations.get("hub.jupyter.org/username")
    allowed_users = {owner_username}
    if escaped_username:
        allowed_users.add(escaped_username)
    if ann_user not in allowed_users:
        return False, "pod_replaced"

    ann_server = annotations.get("hub.jupyter.org/servername")
    if ann_server is not None and str(ann_server) != str(server_name or ""):
        return False, "pod_replaced"

    phase = (pod_dict.get("status") or {}).get("phase")
    if phase != "Running":
        return False, "not_running"

    nb_status = _find_notebook_status(pod_dict)
    if nb_status is None or not (nb_status.get("state") or {}).get("running"):
        return False, "not_running"

    if _is_legacy_user_scheduler(pod_dict):
        return False, "unavailable"

    return True, ""


def _find_condition(pod_dict: dict, cond_type: str) -> dict | None:
    for cond in (pod_dict.get("status") or {}).get("conditions") or []:
        if isinstance(cond, dict) and cond.get("type") == cond_type:
            return cond
    return None


def _cond_is_current(cond: dict | None, pod_generation: int | None) -> bool:
    if not isinstance(cond, dict) or cond.get("status") != "True":
        return False
    cond_gen = cond.get("observedGeneration")
    if cond_gen is not None and pod_generation is not None:
        return int(cond_gen) >= int(pod_generation)
    return True


def _format_resources_payload(tuple_dict: dict | None) -> dict | None:
    if tuple_dict is None:
        return None
    return {
        "cpu": {
            "request": tuple_dict["requests"]["cpu"],
            "limit": tuple_dict["limits"]["cpu"],
            "request_millicores": tuple_dict["requests"]["cpu_m"],
            "limit_millicores": tuple_dict["limits"]["cpu_m"],
        },
        "memory": {
            "request": tuple_dict["requests"]["memory"],
            "limit": tuple_dict["limits"]["memory"],
            "request_bytes": tuple_dict["requests"]["memory_bytes"],
            "limit_bytes": tuple_dict["limits"]["memory_bytes"],
            "limit_human": format_bytes_human(tuple_dict["limits"]["memory_bytes"]),
        },
    }


def _op_within_grace_window(op: dict, *, grace_seconds: float, now_utc: datetime | None = None) -> bool:
    if grace_seconds <= 0:
        return False
    ts_raw = op.get("submitted_at") or op.get("requested_at")
    if not isinstance(ts_raw, str) or not ts_raw:
        return False
    try:
        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        now = now_utc or datetime.now(timezone.utc)
        return (now - ts).total_seconds() < grace_seconds
    except ValueError:
        return False


def validate_cancel_preconditions(pod_dict: dict, resize_state: dict) -> tuple[bool, str]:
    """Enforce strict preconditions for cancelling a Deferred or Infeasible resize."""
    if not isinstance(resize_state, dict):
        return False, "No active resize state."
    op = resize_state.get("op")
    if not isinstance(op, dict) or op.get("cancelling"):
        return False, "No cancellable resize operation is pending."

    meta = pod_dict.get("metadata") or {}
    if meta.get("uid") != resize_state.get("pod_uid"):
        return False, "Pod has been replaced."
    if meta.get("deletionTimestamp"):
        return False, "Pod is terminating."
    if (pod_dict.get("status") or {}).get("phase") != "Running":
        return False, "Pod is not running."

    pod_gen = meta.get("generation")
    status = pod_dict.get("status") or {}
    obs_gen = status.get("observedGeneration")
    if pod_gen is not None and obs_gen is not None and int(obs_gen) < int(pod_gen):
        return False, "Kubelet has not yet observed the latest resize generation."

    in_prog = _find_condition(pod_dict, "PodResizeInProgress")
    if isinstance(in_prog, dict) and in_prog.get("status") == "True":
        return False, "Resize is currently in progress and cannot be cancelled."

    pending = _find_condition(pod_dict, "PodResizePending")
    if not isinstance(pending, dict) or pending.get("status") != "True":
        return False, "Resize is not in Deferred or Infeasible state."
    reason = str(pending.get("reason") or "")
    if reason not in ("Deferred", "Infeasible"):
        return False, f"Resize pending reason {reason!r} cannot be cancelled."
    cond_gen = pending.get("observedGeneration")
    if cond_gen is not None and pod_gen is not None and int(cond_gen) != int(pod_gen):
        return False, "Pending resize condition generation does not match current pod generation."

    nb_ct = _find_notebook_container(pod_dict)
    nb_st = _find_notebook_status(pod_dict)
    if nb_ct is None or nb_st is None:
        return False, "Notebook container status is unavailable."

    desired_tuple = _normalize_cpu_mem_tuple(nb_ct.get("resources"))
    actual_tuple = _normalize_cpu_mem_tuple(nb_st.get("resources"))
    allocated_map = nb_st.get("allocatedResources")

    if not _cpu_mem_tuples_equal(desired_tuple, op.get("target")):
        return False, "Live desired resources do not match the recorded resize target."
    if not _requests_match_allocated(allocated_map, (op.get("prev") or {}).get("requests")):
        return False, "Kubelet has already allocated new resources; cancellation is no longer safe."
    if not _cpu_mem_tuples_equal(actual_tuple, op.get("prev")):
        return False, "Actual container resources have already changed."

    return True, ""


def _op_involves_memory_increase(op: dict | None) -> bool:
    if not isinstance(op, dict):
        return False
    prev = op.get("prev") or {}
    target = op.get("target") or {}
    try:
        return (
            target["requests"]["memory_bytes"] > prev["requests"]["memory_bytes"]
            or target["limits"]["memory_bytes"] > prev["limits"]["memory_bytes"]
        )
    except (KeyError, TypeError):
        return False


def reconcile_and_derive_status(
    pod_dict: dict | None,
    resize_state: dict | None,
    *,
    is_fresh_read: bool = False,
    grace_seconds: float = AMBIGUOUS_OP_GRACE_SECONDS,
    now_utc: datetime | None = None,
) -> tuple[dict, bool]:
    """Reconcile *resize_state* against *pod_dict* and return ``(view, state_changed)``.

    Stale-reflector and ambiguous-PATCH safety:
    - Never clears an ``op`` when ``pod.metadata.generation < op["target_generation"]``
      or ``status.observedGeneration < op["target_generation"]``.
    - When ``op["target_generation"] is None`` (crash or network timeout between
      DB commit and PATCH response):
      - Never settles from a reflector snapshot (``is_fresh_read=False``).
      - For a normal resize that still sees ``prev``, preserves ``op`` for
        ``grace_seconds`` (> PATCH timeout) so a late-landing PATCH is not lost.
      - For a cancel that failed ambiguously while ``desired`` is still
        ``target``: if ``actual == target``, immediately settles to ``op["to"]``;
        otherwise restores ``cancelling=False`` and adopts ``pod_gen`` once the
        cancel is confirmed not to have landed, so the user can retry cancel
        and later completion records ``op["to"]`` accurately.
    """
    state_changed = False
    if pod_dict is None or not isinstance(resize_state, dict) or resize_state.get("v") != RESIZE_STATE_VERSION:
        return {
            "state": "unavailable",
            "actual": None,
            "desired": None,
            "resize": {
                "state": "unavailable",
                "message": "Live resizing will be available after your next server restart.",
                "can_cancel": False,
                "memory_cancel_warning": False,
            },
        }, False

    meta = pod_dict.get("metadata") or {}
    if meta.get("uid") != resize_state.get("pod_uid") or meta.get("deletionTimestamp") or _is_legacy_user_scheduler(pod_dict):
        return {
            "state": "unavailable",
            "actual": None,
            "desired": None,
            "resize": {
                "state": "unavailable",
                "message": "Live resizing will be available after your next server restart.",
                "can_cancel": False,
                "memory_cancel_warning": False,
            },
        }, False

    nb_ct = _find_notebook_container(pod_dict)
    nb_st = _find_notebook_status(pod_dict)
    desired_tuple = _normalize_cpu_mem_tuple((nb_ct or {}).get("resources"))
    actual_tuple = _normalize_cpu_mem_tuple((nb_st or {}).get("resources")) or desired_tuple

    pod_gen = meta.get("generation")
    status = pod_dict.get("status") or {}
    obs_gen = status.get("observedGeneration")
    op = resize_state.get("op")

    in_prog = _find_condition(pod_dict, "PodResizeInProgress")
    pending = _find_condition(pod_dict, "PodResizePending")

    if isinstance(op, dict):
        target_gen = op.get("target_generation")

        if target_gen is None:
            if not is_fresh_read:
                return {
                    "state": "requested",
                    "actual": actual_tuple,
                    "desired": desired_tuple,
                    "resize": {
                        "state": "requested",
                        "target": op.get("to"),
                        "requested_at": op.get("requested_at"),
                        "message": "Reconciling resize status with the cluster…",
                        "can_cancel": False,
                        "memory_cancel_warning": False,
                    },
                }, False

            # Fresh-read reconciliation for an ambiguous PATCH (crash / timeout / 5xx).
            if op.get("cancelling"):
                if _cpu_mem_tuples_equal(desired_tuple, op.get("prev")):
                    if _cpu_mem_tuples_equal(actual_tuple, op.get("prev")):
                        resize_state["op"] = None
                        state_changed = True
                        op = None
                    elif pod_gen is not None:
                        op["target_generation"] = int(pod_gen)
                        target_gen = int(pod_gen)
                        state_changed = True
                elif _cpu_mem_tuples_equal(desired_tuple, op.get("target")):
                    # Cancel did not land (yet): if the original resize already
                    # finished applying, settle immediately to the new profile.
                    if _cpu_mem_tuples_equal(actual_tuple, op.get("target")):
                        resize_state["profile"] = op.get("to", resize_state.get("profile"))
                        if op.get("to_display_name"):
                            resize_state["display_name"] = op["to_display_name"]
                        resize_state["op"] = None
                        state_changed = True
                        op = None
                    elif _op_within_grace_window(op, grace_seconds=grace_seconds, now_utc=now_utc):
                        return {
                            "state": "requested",
                            "actual": actual_tuple,
                            "desired": desired_tuple,
                            "resize": {
                                "state": "requested",
                                "target": op.get("to"),
                                "requested_at": op.get("requested_at"),
                                "message": "Reconciling cancellation status with the cluster…",
                                "can_cancel": False,
                                "memory_cancel_warning": False,
                            },
                        }, False
                    else:
                        # Cancel definitively did not land: restore op to active
                        # resize state so the user can retry cancel and any later
                        # actuation records op["to"] correctly.
                        op["cancelling"] = False
                        if pod_gen is not None:
                            op["target_generation"] = int(pod_gen)
                            target_gen = int(pod_gen)
                        state_changed = True
            else:
                if _cpu_mem_tuples_equal(desired_tuple, op.get("target")):
                    if pod_gen is not None:
                        op["target_generation"] = int(pod_gen)
                        target_gen = int(pod_gen)
                        state_changed = True
                elif _cpu_mem_tuples_equal(desired_tuple, op.get("prev")) and _cpu_mem_tuples_equal(actual_tuple, op.get("prev")):
                    if _op_within_grace_window(op, grace_seconds=grace_seconds, now_utc=now_utc):
                        return {
                            "state": "requested",
                            "actual": actual_tuple,
                            "desired": desired_tuple,
                            "resize": {
                                "state": "requested",
                                "target": op.get("to"),
                                "requested_at": op.get("requested_at"),
                                "message": "Reconciling resize status with the cluster…",
                                "can_cancel": False,
                                "memory_cancel_warning": False,
                            },
                        }, False
                    resize_state["op"] = None
                    state_changed = True
                    op = None

        if isinstance(op, dict) and target_gen is not None:
            expected_tuple = op.get("prev") if op.get("cancelling") else op.get("target")
            revert_tuple = op.get("target") if op.get("cancelling") else op.get("prev")

            if pod_gen is not None and int(pod_gen) < int(target_gen):
                return {
                    "state": "requested",
                    "actual": actual_tuple,
                    "desired": desired_tuple,
                    "resize": {
                        "state": "requested",
                        "target": op.get("to"),
                        "requested_at": op.get("requested_at"),
                        "message": "Submitting resize request…",
                        "can_cancel": False,
                        "memory_cancel_warning": False,
                    },
                }, state_changed

            kubelet_observed = obs_gen is None or int(obs_gen) >= int(target_gen)

            if kubelet_observed and _cond_is_current(in_prog, pod_gen):
                err_reason = str((in_prog or {}).get("reason") or "")
                if err_reason == "Error":
                    return {
                        "state": "error",
                        "actual": actual_tuple,
                        "desired": desired_tuple,
                        "resize": {
                            "state": "error",
                            "target": op.get("to"),
                            "requested_at": op.get("requested_at"),
                            "message": "The node reported an error applying the resize. Monitoring status…",
                            "can_cancel": False,
                            "memory_cancel_warning": False,
                        },
                    }, state_changed
                return {
                    "state": "in_progress",
                    "actual": actual_tuple,
                    "desired": desired_tuple,
                    "resize": {
                        "state": "in_progress",
                        "target": op.get("to"),
                        "requested_at": op.get("requested_at"),
                        "message": "Applying resource change…",
                        "can_cancel": False,
                        "memory_cancel_warning": False,
                    },
                }, state_changed

            if kubelet_observed and _cond_is_current(pending, pod_gen):
                p_reason = str((pending or {}).get("reason") or "")
                can_cancel, _ = validate_cancel_preconditions(pod_dict, resize_state)
                mem_warn = can_cancel and p_reason == "Deferred" and _op_involves_memory_increase(op)
                if p_reason == "Deferred":
                    return {
                        "state": "deferred",
                        "actual": actual_tuple,
                        "desired": desired_tuple,
                        "resize": {
                            "state": "deferred",
                            "target": op.get("to"),
                            "requested_at": op.get("requested_at"),
                            "message": "This machine is full right now. The change will apply if space frees up; you can leave this page, cancel, or stop and restart on a new machine.",
                            "can_cancel": can_cancel,
                            "memory_cancel_warning": mem_warn,
                        },
                    }, state_changed
                if p_reason == "Infeasible":
                    return {
                        "state": "infeasible",
                        "actual": actual_tuple,
                        "desired": desired_tuple,
                        "resize": {
                            "state": "infeasible",
                            "target": op.get("to"),
                            "requested_at": op.get("requested_at"),
                            "message": "This machine cannot provide that size. Cancel the request or stop and restart your server.",
                            "can_cancel": can_cancel,
                            "memory_cancel_warning": False,
                        },
                    }, state_changed

            if kubelet_observed:
                if _cpu_mem_tuples_equal(desired_tuple, expected_tuple) and _cpu_mem_tuples_equal(actual_tuple, expected_tuple):
                    if not op.get("cancelling"):
                        resize_state["profile"] = op.get("to", resize_state.get("profile"))
                        if op.get("to_display_name"):
                            resize_state["display_name"] = op["to_display_name"]
                    resize_state["op"] = None
                    state_changed = True
                    op = None
                elif _cpu_mem_tuples_equal(desired_tuple, revert_tuple) and _cpu_mem_tuples_equal(actual_tuple, revert_tuple):
                    if op.get("cancelling"):
                        # Cancel reverted back to original target (original resize landed).
                        resize_state["profile"] = op.get("to", resize_state.get("profile"))
                        if op.get("to_display_name"):
                            resize_state["display_name"] = op["to_display_name"]
                    resize_state["op"] = None
                    state_changed = True
                    op = None
                elif desired_tuple is not None and _cpu_mem_tuples_equal(desired_tuple, actual_tuple):
                    # An external controller (e.g. kubectl/VPA) settled the pod to a third size;
                    # clear the superseded op so the pod returns to idle instead of sticking in_progress.
                    resize_state["op"] = None
                    state_changed = True
                    op = None
                else:
                    return {
                        "state": "in_progress",
                        "actual": actual_tuple,
                        "desired": desired_tuple,
                        "resize": {
                            "state": "in_progress",
                            "target": op.get("to"),
                            "requested_at": op.get("requested_at"),
                            "message": "Applying resource change…",
                            "can_cancel": False,
                            "memory_cancel_warning": False,
                        },
                    }, state_changed
            else:
                return {
                    "state": "requested",
                    "actual": actual_tuple,
                    "desired": desired_tuple,
                    "resize": {
                        "state": "requested",
                        "target": op.get("to"),
                        "requested_at": op.get("requested_at"),
                        "message": "Waiting for node to observe resize request…",
                        "can_cancel": False,
                        "memory_cancel_warning": False,
                    },
                }, state_changed

    # No tracked op in Hub state; reflect any externally initiated resize cleanly.
    if _cond_is_current(in_prog, pod_gen):
        err_reason = str((in_prog or {}).get("reason") or "")
        st_name = "error" if err_reason == "Error" else "in_progress"
        return {
            "state": st_name,
            "actual": actual_tuple,
            "desired": desired_tuple,
            "resize": {
                "state": st_name,
                "message": "The node reported an error applying a resize." if st_name == "error" else "Applying resource change…",
                "can_cancel": False,
                "memory_cancel_warning": False,
            },
        }, state_changed
    if _cond_is_current(pending, pod_gen):
        p_reason = str((pending or {}).get("reason") or "")
        st_name = "deferred" if p_reason == "Deferred" else "infeasible"
        return {
            "state": st_name,
            "actual": actual_tuple,
            "desired": desired_tuple,
            "resize": {
                "state": st_name,
                "message": "A resource change is pending on this node.",
                "can_cancel": False,
                "memory_cancel_warning": False,
            },
        }, state_changed
    if desired_tuple is not None and actual_tuple is not None and not _cpu_mem_tuples_equal(desired_tuple, actual_tuple):
        return {
            "state": "in_progress",
            "actual": actual_tuple,
            "desired": desired_tuple,
            "resize": {
                "state": "in_progress",
                "message": "Applying resource change…",
                "can_cancel": False,
                "memory_cancel_warning": False,
            },
        }, state_changed

    return {
        "state": "idle",
        "actual": actual_tuple,
        "desired": desired_tuple,
        "resize": {
            "state": "idle",
            "message": "",
            "can_cancel": False,
            "memory_cancel_warning": False,
        },
    }, state_changed


# ---------------------------------------------------------------------------
# Strategic merge patch construction & Kubernetes API error classification
# ---------------------------------------------------------------------------

def build_resize_patch_body(
    *,
    pod_uid: str,
    resource_version: str,
    target_tuple: dict,
) -> dict:
    """Build a strategic-merge-patch body for ``PATCH .../pods/{name}/resize``."""
    return {
        "metadata": {
            "uid": pod_uid,
            "resourceVersion": resource_version,
        },
        "spec": {
            "containers": [
                {
                    "name": "notebook",
                    "resources": {
                        "requests": {
                            "cpu": target_tuple["requests"]["cpu"],
                            "memory": target_tuple["requests"]["memory"],
                        },
                        "limits": {
                            "cpu": target_tuple["limits"]["cpu"],
                            "memory": target_tuple["limits"]["memory"],
                        },
                    },
                }
            ]
        },
    }


def classify_k8s_api_error(exc: Exception) -> tuple[int, str, str]:
    """Map a Kubernetes ``ApiException`` onto ``(http_status, reason, safe_message)``."""
    status = getattr(exc, "status", None)
    body_raw = getattr(exc, "body", None)
    causes: list[str] = []
    if body_raw:
        try:
            parsed = json.loads(body_raw.decode("utf-8") if isinstance(body_raw, bytes) else str(body_raw))
            for cause in (parsed.get("details") or {}).get("causes") or []:
                if isinstance(cause, dict) and cause.get("reason"):
                    causes.append(str(cause["reason"]))
        except Exception:
            pass

    if status == 409:
        return 409, "conflict", "The pod changed while processing your request. Please try again."
    if status == 403:
        if "NodeCapacity" in causes:
            return (
                409,
                "node_too_small",
                "This machine does not have enough capacity for that profile. Stop and restart your server to start on a larger or new machine.",
            )
        if "UnsupportedPlatform" in causes:
            return (
                409,
                "incompatible_profile",
                "In-place pod resizing is not supported on this machine. Stop and restart your server instead.",
            )
        return (
            502,
            "cluster_denied",
            "The cluster policy or quota denied this resize request.",
        )
    if status == 422:
        return (
            409,
            "incompatible_profile",
            "Kubernetes rejected this in-place resource change. Stop and restart your server instead.",
        )
    if status == 404:
        return 409, "not_running", "Your notebook pod is no longer running."
    return 503, "cluster_unavailable", "Unable to reach the cluster to resize your server. Please check status and try again."


# ---------------------------------------------------------------------------
# Runtime manager & Tornado API handler
# ---------------------------------------------------------------------------

def _validate_extended_resources_exact(
    proposed_pod: dict,
    target_profile: dict,
    *,
    res_kwargs: dict,
) -> None:
    """Verify all extended resources on the notebook container match *target_profile* exactly."""
    nb_ct = _find_notebook_container(proposed_pod)
    if nb_ct is None:
        raise profile_access.ProfileAccessDenied("Notebook container missing from pod.")
    eff = compute_effective_profile_resources(target_profile, **res_kwargs)
    nb_res = nb_ct.get("resources") or {}
    nb_lims = dict(nb_res.get("limits") or {})
    nb_reqs = dict(nb_res.get("requests") or {})
    for k, v in nb_lims.items():
        if k not in nb_reqs:
            nb_reqs[k] = v
    _, live_req_ext = _extract_non_cpu_mem_resources(nb_reqs)
    _, live_lim_ext = _extract_non_cpu_mem_resources(nb_lims)
    _, tgt_req_ext = _extract_non_cpu_mem_resources(eff["requests"])
    _, tgt_lim_ext = _extract_non_cpu_mem_resources(eff["limits"])
    if live_req_ext != tgt_req_ext or live_lim_ext != tgt_lim_ext:
        raise profile_access.ProfileAccessDenied(
            "Target profile extended resources do not match running pod."
        )


def _persist_spawner_state(spawner: Any, db: Any = None) -> None:
    """Persist deep-copied spawner state so SQLAlchemy detects in-place dict mutations."""
    orm_spawner = getattr(spawner, "orm_spawner", None)
    if orm_spawner is None:
        return
    orm_spawner.state = copy.deepcopy(spawner.get_state())
    if db is not None:
        db.commit()


class PodResizeRuntime:
    """Holds shared locks, cooldowns, profile metadata, and Kubernetes client access."""

    def __init__(
        self,
        *,
        all_profiles: list[dict],
        policies: dict[str, dict],
        gated: bool,
        default_limits: dict | None = None,
        default_guarantees: dict | None = None,
        base_cpu_limit: Any = None,
        base_cpu_guarantee: Any = None,
        base_mem_limit: Any = None,
        base_mem_guarantee: Any = None,
        approval_enabled: bool = False,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
        grace_seconds: float = AMBIGUOUS_OP_GRACE_SECONDS,
        core_api_factory=None,
        log=None,
    ):
        self.all_profiles = copy.deepcopy(all_profiles)
        self.policies = policies
        self.gated = gated
        self.default_limits = copy.deepcopy(default_limits or {})
        self.default_guarantees = copy.deepcopy(default_guarantees or {})
        self.base_cpu_limit = base_cpu_limit
        self.base_cpu_guarantee = base_cpu_guarantee
        self.base_mem_limit = base_mem_limit
        self.base_mem_guarantee = base_mem_guarantee
        self.approval_enabled = approval_enabled
        self.cooldown_seconds = float(cooldown_seconds)
        self.grace_seconds = float(grace_seconds)
        self._core_api_factory = core_api_factory
        self._core_v1 = None
        self.log = log
        self._state_locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._post_locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._cooldowns: dict[tuple[str, str], float] = {}

    @property
    def _res_kwargs(self) -> dict:
        return {
            "default_limits": self.default_limits,
            "default_guarantees": self.default_guarantees,
            "base_cpu_limit": self.base_cpu_limit,
            "base_cpu_guarantee": self.base_cpu_guarantee,
            "base_mem_limit": self.base_mem_limit,
            "base_mem_guarantee": self.base_mem_guarantee,
            "gated": self.gated,
        }

    def state_lock(self, username: str, server_name: str) -> asyncio.Lock:
        key = (username, server_name or "")
        lock = self._state_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._state_locks[key] = lock
        return lock

    def post_lock(self, username: str, server_name: str) -> asyncio.Lock:
        key = (username, server_name or "")
        lock = self._post_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._post_locks[key] = lock
        return lock

    # Backwards-compatible alias for unit tests.
    server_lock = post_lock

    def cooldown_remaining(self, username: str, server_name: str, *, now: float | None = None) -> float:
        key = (username, server_name or "")
        last = self._cooldowns.get(key)
        if last is None:
            return 0.0
        current = time.monotonic() if now is None else now
        remaining = self.cooldown_seconds - (current - last)
        return max(0.0, remaining)

    def mark_cooldown(self, username: str, server_name: str, *, now: float | None = None) -> None:
        key = (username, server_name or "")
        self._cooldowns[key] = time.monotonic() if now is None else now

    async def core_v1(self):
        if self._core_api_factory is not None:
            res = self._core_api_factory()
            if inspect.isawaitable(res):
                return await res
            return res
        if self._core_v1 is None:
            from kubernetes_asyncio import client as kube_client, config as kube_config
            try:
                loaded = kube_config.load_incluster_config()
                if inspect.isawaitable(loaded):
                    await loaded
            except Exception:
                loaded = kube_config.load_kube_config()
                if inspect.isawaitable(loaded):
                    await loaded
            self._core_v1 = kube_client.CoreV1Api()
        return self._core_v1

    def check_owner_approved(self, authenticator: Any, owner_user: Any) -> None:
        """Fail closed if user approval is enabled and owner is unapproved or runtime missing."""
        if not self.approval_enabled:
            return
        approval_runtime = getattr(authenticator, "approval_runtime", None)
        require_fn = getattr(approval_runtime, "require_approved_user", None)
        if not callable(require_fn):
            raise _ResizeHTTPError(
                503,
                "cluster_unavailable",
                "Account approval service is temporarily unavailable.",
            )
        try:
            require_fn(owner_user, "pod resize")
        except Exception as err:
            status = getattr(err, "status_code", 403)
            if status == 503:
                raise _ResizeHTTPError(
                    503, "cluster_unavailable", "Approval state is temporarily unavailable."
                ) from err
            raise _ResizeHTTPError(
                403, "not_approved", "This account is not approved to modify server resources."
            ) from err

    def _sync_profile_from_live_resources(
        self,
        pod_dict: dict | None,
        resize_state: dict | None,
        view: dict,
    ) -> bool:
        """When idle with no op, sync displayed profile if live resources shifted (e.g. late PATCH)."""
        if (
            pod_dict is None
            or not isinstance(resize_state, dict)
            or resize_state.get("op") is not None
            or view.get("state") != "idle"
            or view.get("actual") is None
        ):
            return False

        actual = view["actual"]
        current_slug = resize_state.get("profile")
        # If the recorded profile already matches live CPU/memory, nothing to sync.
        for prof in self.all_profiles:
            if profile_access.profile_slug(prof) == current_slug:
                eff = compute_effective_profile_resources(prof, **self._res_kwargs)
                if _cpu_mem_tuples_equal(_normalize_cpu_mem_tuple(eff), actual):
                    return False
                break

        # Find unique compatible profile matching live resources and static fingerprint.
        matches: list[dict] = []
        for prof in self.all_profiles:
            eff = compute_effective_profile_resources(prof, **self._res_kwargs)
            if not _cpu_mem_tuples_equal(_normalize_cpu_mem_tuple(eff), actual):
                continue
            fp = compute_static_fingerprint(prof, **self._res_kwargs)
            if fp == resize_state.get("static_fp") and _option_overrides_compatible(
                resize_state.get("option_override_fps"), prof
            ):
                matches.append(prof)

        if len(matches) == 1:
            matched = matches[0]
            new_slug = profile_access.profile_slug(matched)
            if new_slug and new_slug != current_slug:
                resize_state["profile"] = new_slug
                resize_state["display_name"] = str(matched.get("display_name") or new_slug)
                return True
        return False

    def build_options(
        self,
        pod_dict: dict,
        resize_state: dict,
        owner_spawner: Any,
    ) -> list[dict]:
        """Build the GET ``options[]`` list (pure, no cohort side effects)."""
        owner_groups = profile_access.resolve_user_groups(owner_spawner, log=self.log)
        authorized = profile_access.filter_profiles(self.all_profiles, owner_groups, self.policies)
        current_slug = resize_state.get("profile")
        options: list[dict] = []
        for profile in authorized:
            slug = profile_access.profile_slug(profile)
            display_name = str(profile.get("display_name") or slug)
            eff = compute_effective_profile_resources(profile, **self._res_kwargs)
            tgt_tuple = _normalize_cpu_mem_tuple(eff)
            if slug == current_slug:
                mode = "current"
                reasons: list[str] = []
            else:
                eligible, reasons, _ = evaluate_profile_compatibility(
                    pod_dict,
                    resize_state,
                    profile,
                    **self._res_kwargs,
                )
                mode = "live" if eligible else "restart"
            options.append(
                {
                    "slug": slug,
                    "display_name": display_name,
                    "description": str(profile.get("description") or ""),
                    "resources": _format_resources_payload(tgt_tuple),
                    "mode": mode,
                    "reasons": reasons,
                }
            )
        return options

    def build_response_model(
        self,
        *,
        owner_username: str,
        server_name: str,
        spawner: Any,
        pod_dict: dict | None,
        resize_state: dict | None,
        view: dict,
    ) -> dict:
        state_name = view["state"]
        options: list[dict] = []
        if state_name == "idle" and pod_dict is not None and isinstance(resize_state, dict):
            options = self.build_options(pod_dict, resize_state, spawner)

        profile_info = None
        if isinstance(resize_state, dict) and resize_state.get("profile"):
            profile_info = {
                "slug": resize_state["profile"],
                "display_name": resize_state.get("display_name") or resize_state["profile"],
            }

        return {
            "server": {
                "user": owner_username,
                "name": server_name or "",
                "pod_uid": (resize_state or {}).get("pod_uid") if isinstance(resize_state, dict) else None,
            },
            "profile": profile_info,
            "resources": {
                "actual": _format_resources_payload(view.get("actual")),
                "desired": _format_resources_payload(view.get("desired")),
            },
            "resize": view["resize"],
            "options": options,
        }

    async def read_reflector_pod(self, spawner: Any) -> dict | None:
        pod_name = getattr(spawner, "pod_name", None)
        namespace = getattr(spawner, "namespace", None)
        if not pod_name or not namespace:
            return None
        reflector = getattr(spawner, "pod_reflector", None)
        if reflector is None:
            starter = getattr(spawner, "_start_watching_pods", None)
            if callable(starter):
                try:
                    await starter()
                except Exception:
                    pass
                reflector = getattr(spawner, "pod_reflector", None)
        if reflector is None:
            return None
        raw = (getattr(reflector, "pods", None) or {}).get(f"{namespace}/{pod_name}")
        return normalize_pod(raw)

    async def read_fresh_pod(self, spawner: Any) -> dict:
        pod_name = getattr(spawner, "pod_name", None)
        namespace = getattr(spawner, "namespace", None)
        if not pod_name or not namespace:
            raise _ResizeHTTPError(409, "not_running", "Server pod is not running.")
        core = await self.core_v1()
        try:
            pod = await core.read_namespaced_pod(
                name=pod_name,
                namespace=namespace,
                _request_timeout=PATCH_TIMEOUT_SECONDS,
            )
        except Exception as err:
            status, reason, msg = classify_k8s_api_error(err)
            raise _ResizeHTTPError(status, reason, msg) from err
        pod_dict = normalize_pod(pod)
        if pod_dict is None:
            raise _ResizeHTTPError(409, "not_running", "Server pod is not running.")
        return pod_dict

    async def handle_get(
        self,
        *,
        owner_user: Any,
        spawner: Any,
        server_name: str,
        db: Any = None,
    ) -> dict:
        if not getattr(spawner, "ready", False) or getattr(spawner, "pending", None):
            return self.build_response_model(
                owner_username=owner_user.name,
                server_name=server_name,
                spawner=spawner,
                pod_dict=None,
                resize_state=None,
                view={
                    "state": "unavailable",
                    "actual": None,
                    "desired": None,
                    "resize": {
                        "state": "unavailable",
                        "message": "Server is not currently running.",
                        "can_cancel": False,
                        "memory_cancel_warning": False,
                    },
                },
            )

        st_lock = self.state_lock(owner_user.name, server_name)
        async with st_lock:
            resize_state = getattr(spawner, "_pod_resize_state", None)
            needs_fresh = (
                isinstance(resize_state, dict)
                and isinstance(resize_state.get("op"), dict)
                and resize_state["op"].get("target_generation") is None
            )
            if needs_fresh:
                try:
                    pod_dict = await self.read_fresh_pod(spawner)
                    is_fresh = True
                except _ResizeHTTPError:
                    pod_dict = await self.read_reflector_pod(spawner)
                    is_fresh = False
            else:
                pod_dict = await self.read_reflector_pod(spawner)
                is_fresh = False
                if pod_dict is None:
                    try:
                        pod_dict = await self.read_fresh_pod(spawner)
                        is_fresh = True
                    except _ResizeHTTPError:
                        pod_dict = None

            view, changed = reconcile_and_derive_status(
                pod_dict,
                resize_state,
                is_fresh_read=is_fresh,
                grace_seconds=self.grace_seconds,
            )
            if self._sync_profile_from_live_resources(pod_dict, resize_state, view):
                changed = True
            if changed:
                _persist_spawner_state(spawner, db=db)

            return self.build_response_model(
                owner_username=owner_user.name,
                server_name=server_name,
                spawner=spawner,
                pod_dict=pod_dict,
                resize_state=resize_state,
                view=view,
            )

    async def handle_post(
        self,
        *,
        actor_name: str,
        owner_user: Any,
        spawner: Any,
        server_name: str,
        body: dict,
        authenticator: Any = None,
        db: Any = None,
    ) -> dict:
        namespace = getattr(spawner, "namespace", None) or "jupyter"

        def _reject(
            status_code: int,
            reason: str,
            message: str,
            *,
            metric_result: str | None = None,
            action_val: Any = None,
            pod_uid_val: Any = None,
            from_profile: Any = None,
            to_profile: Any = None,
            prev: Any = None,
            target: Any = None,
            cause: Exception | None = None,
        ):
            res_label = metric_result or reason
            _emit_metric(namespace, res_label, log=self.log)
            self._audit(
                actor=actor_name,
                owner=owner_user.name,
                server=server_name,
                pod_uid=pod_uid_val,
                action=action_val,
                from_profile=from_profile,
                to_profile=to_profile,
                prev=prev,
                target=target,
                result=res_label,
            )
            err = _ResizeHTTPError(status_code, reason, message)
            if cause is not None:
                raise err from cause
            raise err

        # 1. Strict request body validation.
        if not isinstance(body, dict):
            _reject(400, "invalid_request", "Request body must be a JSON object.")
        action = body.get("action")
        if action == "resize":
            allowed_keys = {"action", "profile", "pod_uid"}
        elif action == "cancel":
            allowed_keys = {"action", "pod_uid"}
        else:
            _reject(400, "invalid_request", "Action must be 'resize' or 'cancel'.", action_val=action)
        if set(body.keys()) != allowed_keys:
            _reject(
                400,
                "invalid_request",
                "Request contains missing or unexpected fields.",
                action_val=action,
                pod_uid_val=body.get("pod_uid"),
                to_profile=body.get("profile"),
            )
        req_pod_uid = body.get("pod_uid")
        if not isinstance(req_pod_uid, str) or not req_pod_uid.strip():
            _reject(
                400,
                "invalid_request",
                "pod_uid must be a non-empty string.",
                action_val=action,
                to_profile=body.get("profile"),
            )
        req_pod_uid = req_pod_uid.strip()

        req_profile = None
        if action == "resize":
            req_profile = body.get("profile")
            if not isinstance(req_profile, str) or not req_profile.strip():
                _reject(
                    400,
                    "invalid_request",
                    "profile must be a non-empty string.",
                    action_val=action,
                    pod_uid_val=req_pod_uid,
                )
            req_profile = req_profile.strip()

        cur_resize_state = getattr(spawner, "_pod_resize_state", None)
        cur_profile = cur_resize_state.get("profile") if isinstance(cur_resize_state, dict) else None

        # 2. Check owner account approval before locking/mutating.
        try:
            self.check_owner_approved(authenticator, owner_user)
        except _ResizeHTTPError as err:
            _reject(
                err.status_code,
                err.reason,
                err.message,
                action_val=action,
                pod_uid_val=req_pod_uid,
                from_profile=cur_profile,
                to_profile=req_profile,
                cause=err,
            )

        # 3. Non-blocking per-server POST lock (409 if another POST is running);
        #    briefly await state_lock if a GET is currently settling state.
        p_lock = self.post_lock(owner_user.name, server_name)
        if p_lock.locked():
            _reject(
                409,
                "resize_pending",
                "Another resize operation is already in progress for this server.",
                metric_result="busy",
                action_val=action,
                pod_uid_val=req_pod_uid,
                from_profile=cur_profile,
                to_profile=req_profile,
            )

        st_lock = self.state_lock(owner_user.name, server_name)
        async with p_lock, st_lock:
            if not getattr(spawner, "ready", False) or getattr(spawner, "pending", None):
                _reject(
                    409,
                    "not_running",
                    "Server is not currently running.",
                    action_val=action,
                    pod_uid_val=req_pod_uid,
                    from_profile=cur_profile,
                    to_profile=req_profile,
                )

            if action == "resize":
                rem = self.cooldown_remaining(owner_user.name, server_name)
                if rem > 0:
                    _reject(
                        429,
                        "cooldown",
                        f"Please wait {math.ceil(rem)} seconds before requesting another resize.",
                        action_val=action,
                        pod_uid_val=req_pod_uid,
                        from_profile=cur_profile,
                        to_profile=req_profile,
                    )

            resize_state = getattr(spawner, "_pod_resize_state", None)
            if not isinstance(resize_state, dict) or resize_state.get("v") != RESIZE_STATE_VERSION or not resize_state.get("pod_uid"):
                _reject(
                    409,
                    "incompatible_profile",
                    "Live resizing is not available for this server until its next restart.",
                    metric_result="unavailable",
                    action_val=action,
                    pod_uid_val=req_pod_uid,
                    to_profile=req_profile,
                )

            cur_profile = resize_state.get("profile")
            if resize_state["pod_uid"] != req_pod_uid:
                _reject(
                    409,
                    "pod_replaced",
                    "This server was restarted; refresh the page and try again.",
                    action_val=action,
                    pod_uid_val=req_pod_uid,
                    from_profile=cur_profile,
                    to_profile=req_profile,
                )

            # 4. Run full profile chain (reconciles teaching_cohorts) for resize.
            target_profile = None
            target_slug = None
            if action == "resize":
                resolver = getattr(spawner, "_resolved_profile_list", None)
                if callable(resolver):
                    await resolver()
                else:
                    raw_pl = getattr(spawner, "profile_list", None)
                    if callable(raw_pl):
                        res = raw_pl(spawner)
                        if inspect.isawaitable(res):
                            await res

                owner_groups = profile_access.resolve_user_groups(spawner, log=self.log)
                try:
                    target_profile = profile_access.resolve_authorized_profile_strict(
                        req_profile, self.all_profiles, owner_groups, self.policies
                    )
                except profile_access.ProfileAccessDenied as err:
                    _reject(
                        403,
                        "profile_not_authorized",
                        _err_message(err),
                        metric_result="unauthorized",
                        action_val=action,
                        pod_uid_val=req_pod_uid,
                        from_profile=cur_profile,
                        to_profile=req_profile,
                        cause=err,
                    )
                except (KeyError, ValueError) as err:
                    _reject(
                        400,
                        "unknown_profile",
                        f"Unknown profile: {req_profile!r}",
                        action_val=action,
                        pod_uid_val=req_pod_uid,
                        from_profile=cur_profile,
                        to_profile=req_profile,
                        cause=err,
                    )
                target_slug = profile_access.profile_slug(target_profile)

            # 5. Bounded retry loop on Kubernetes 409 Conflict (resourceVersion drift).
            escaped_user = getattr(spawner, "_expand_user_properties", None)
            escaped_username = None
            if callable(escaped_user):
                try:
                    escaped_username = escaped_user("{username}")
                except Exception:
                    escaped_username = None

            core = await self.core_v1()
            pod_name = getattr(spawner, "pod_name", None)

            for attempt in range(MAX_CONFLICT_RETRIES):
                pod_dict = await self.read_fresh_pod(spawner)

                # Reconcile any previously completed op from fresh API read FIRST,
                # then snapshot op so a rejected PATCH never resurrects a settled op.
                view, changed = reconcile_and_derive_status(
                    pod_dict,
                    resize_state,
                    is_fresh_read=True,
                    grace_seconds=self.grace_seconds,
                )
                if self._sync_profile_from_live_resources(pod_dict, resize_state, view):
                    changed = True
                if changed:
                    _persist_spawner_state(spawner, db=db)

                prev_op_snapshot = copy.deepcopy(resize_state.get("op"))
                cur_profile = resize_state.get("profile")

                ok_owner, owner_err = verify_pod_ownership(
                    pod_dict,
                    owner_username=owner_user.name,
                    server_name=server_name,
                    expected_uid=req_pod_uid,
                    escaped_username=escaped_username,
                )
                if not ok_owner:
                    _reject(
                        409,
                        owner_err if owner_err != "unavailable" else "incompatible_profile",
                        "Server pod is no longer eligible for in-place resizing.",
                        metric_result=owner_err,
                        action_val=action,
                        pod_uid_val=req_pod_uid,
                        from_profile=cur_profile,
                        to_profile=target_slug or req_profile,
                    )

                meta = pod_dict.get("metadata") or {}
                resource_version = str(meta.get("resourceVersion") or "")
                if not resource_version:
                    _reject(
                        503,
                        "cluster_unavailable",
                        "Pod resourceVersion missing.",
                        action_val=action,
                        pod_uid_val=req_pod_uid,
                        from_profile=cur_profile,
                        to_profile=target_slug or req_profile,
                    )

                now_iso = datetime.now(timezone.utc).isoformat()
                if action == "resize":
                    if view["state"] != "idle":
                        _reject(
                            409,
                            "resize_pending",
                            "A resize operation is already in progress or pending on this server.",
                            action_val=action,
                            pod_uid_val=req_pod_uid,
                            from_profile=cur_profile,
                            to_profile=target_slug,
                        )
                    if target_slug == resize_state.get("profile"):
                        return self.build_response_model(
                            owner_username=owner_user.name,
                            server_name=server_name,
                            spawner=spawner,
                            pod_dict=pod_dict,
                            resize_state=resize_state,
                            view=view,
                        )

                    eligible, reasons, target_tuple = evaluate_profile_compatibility(
                        pod_dict,
                        resize_state,
                        target_profile,
                        **self._res_kwargs,
                    )
                    if not eligible or target_tuple is None:
                        _reject(
                            409,
                            "incompatible_profile",
                            f"Cannot resize in-place to {target_profile.get('display_name') or target_slug}: {'; '.join(reasons)}.",
                            metric_result="incompatible",
                            action_val=action,
                            pod_uid_val=req_pod_uid,
                            from_profile=cur_profile,
                            to_profile=target_slug,
                            prev=view["actual"],
                            target=target_tuple,
                        )

                    # Full pod resource envelope check (including sidecars & init containers).
                    proposed_pod = apply_target_resources_to_pod_copy(pod_dict, target_tuple)
                    envelope = profile_access.profile_resource_envelope(target_profile)
                    try:
                        profile_access.check_pod_envelope(proposed_pod, envelope)
                        _validate_extended_resources_exact(
                            proposed_pod,
                            target_profile,
                            res_kwargs=self._res_kwargs,
                        )
                    except profile_access.ProfileAccessDenied as err:
                        _reject(
                            403,
                            "profile_not_authorized",
                            _err_message(err),
                            metric_result="envelope_denied",
                            action_val=action,
                            pod_uid_val=req_pod_uid,
                            from_profile=cur_profile,
                            to_profile=target_slug,
                            prev=view["actual"],
                            target=target_tuple,
                            cause=err,
                        )

                    # Final synchronous checks (no awaits between here and DB commit):
                    if not getattr(spawner, "ready", False) or getattr(spawner, "pending", None):
                        _reject(
                            409,
                            "not_running",
                            "Server stopped before resize could start.",
                            action_val=action,
                            pod_uid_val=req_pod_uid,
                            from_profile=cur_profile,
                            to_profile=target_slug,
                        )
                    try:
                        self.check_owner_approved(authenticator, owner_user)
                    except _ResizeHTTPError as err:
                        _reject(
                            err.status_code,
                            err.reason,
                            err.message,
                            action_val=action,
                            pod_uid_val=req_pod_uid,
                            from_profile=cur_profile,
                            to_profile=target_slug,
                            cause=err,
                        )
                    recheck_groups = profile_access.resolve_user_groups(spawner, log=self.log)
                    try:
                        profile_access.resolve_authorized_profile_strict(
                            req_profile, self.all_profiles, recheck_groups, self.policies
                        )
                    except profile_access.ProfileAccessDenied as err:
                        _reject(
                            403,
                            "profile_not_authorized",
                            _err_message(err),
                            metric_result="unauthorized",
                            action_val=action,
                            pod_uid_val=req_pod_uid,
                            from_profile=cur_profile,
                            to_profile=target_slug,
                            cause=err,
                        )

                    prev_tuple = view["actual"]
                    new_op = {
                        "from": resize_state.get("profile"),
                        "to": target_slug,
                        "to_display_name": str(target_profile.get("display_name") or target_slug),
                        "prev": prev_tuple,
                        "target": target_tuple,
                        "target_generation": None,
                        "cancelling": False,
                        "requested_at": now_iso,
                        "submitted_at": now_iso,
                        "by": actor_name,
                    }
                    patch_target = target_tuple
                else:
                    # Guarded cancel: revalidate all strict preconditions on every retry.
                    ok_cancel, cancel_reason = validate_cancel_preconditions(pod_dict, resize_state)
                    if not ok_cancel:
                        _reject(
                            409,
                            "conflict",
                            cancel_reason,
                            metric_result="cancel_rejected",
                            action_val=action,
                            pod_uid_val=req_pod_uid,
                            from_profile=cur_profile,
                            to_profile=(prev_op_snapshot or {}).get("to"),
                        )

                    if not getattr(spawner, "ready", False) or getattr(spawner, "pending", None):
                        _reject(
                            409,
                            "not_running",
                            "Server stopped before cancel could run.",
                            action_val=action,
                            pod_uid_val=req_pod_uid,
                            from_profile=cur_profile,
                            to_profile=(prev_op_snapshot or {}).get("to"),
                        )
                    try:
                        self.check_owner_approved(authenticator, owner_user)
                    except _ResizeHTTPError as err:
                        _reject(
                            err.status_code,
                            err.reason,
                            err.message,
                            action_val=action,
                            pod_uid_val=req_pod_uid,
                            from_profile=cur_profile,
                            to_profile=(prev_op_snapshot or {}).get("to"),
                            cause=err,
                        )

                    cur_op = resize_state["op"]
                    new_op = copy.deepcopy(cur_op)
                    new_op["cancelling"] = True
                    new_op["target_generation"] = None
                    new_op["submitted_at"] = now_iso
                    new_op["cancelled_by"] = actor_name
                    patch_target = cur_op["prev"]

                # Persist operation to Hub DB BEFORE calling Kubernetes PATCH.
                resize_state["op"] = new_op
                _persist_spawner_state(spawner, db=db)

                patch_body = build_resize_patch_body(
                    pod_uid=req_pod_uid,
                    resource_version=resource_version,
                    target_tuple=patch_target,
                )
                try:
                    patched_raw = await core.patch_namespaced_pod_resize(
                        name=pod_name,
                        namespace=namespace,
                        body=patch_body,
                        _content_type="application/strategic-merge-patch+json",
                        _request_timeout=PATCH_TIMEOUT_SECONDS,
                    )
                except Exception as err:
                    http_status, reason, msg = classify_k8s_api_error(err)
                    if http_status == 409 and reason == "conflict" and attempt + 1 < MAX_CONFLICT_RETRIES:
                        resize_state["op"] = copy.deepcopy(prev_op_snapshot)
                        _persist_spawner_state(spawner, db=db)
                        continue
                    api_status = getattr(err, "status", None)
                    if api_status in (400, 403, 404, 409, 422):
                        resize_state["op"] = copy.deepcopy(prev_op_snapshot)
                        _persist_spawner_state(spawner, db=db)
                    _reject(
                        http_status,
                        reason,
                        msg,
                        action_val=action,
                        pod_uid_val=req_pod_uid,
                        from_profile=new_op.get("from"),
                        to_profile=new_op.get("to"),
                        prev=new_op.get("prev"),
                        target=patch_target,
                        cause=err,
                    )

                patched_dict = normalize_pod(patched_raw)
                patched_gen = ((patched_dict or {}).get("metadata") or {}).get("generation")
                if patched_gen is not None:
                    resize_state["op"]["target_generation"] = int(patched_gen)
                if action == "resize":
                    self.mark_cooldown(owner_user.name, server_name)

                view, _ = reconcile_and_derive_status(
                    patched_dict,
                    resize_state,
                    is_fresh_read=True,
                    grace_seconds=self.grace_seconds,
                )
                _persist_spawner_state(spawner, db=db)
                result_label = "cancelled" if action == "cancel" else "submitted"
                _emit_metric(namespace, result_label, log=self.log)
                self._audit(
                    actor=actor_name,
                    owner=owner_user.name,
                    server=server_name,
                    pod_uid=req_pod_uid,
                    action=action,
                    from_profile=new_op.get("from"),
                    to_profile=new_op.get("to"),
                    prev=new_op.get("prev"),
                    target=patch_target,
                    result=result_label,
                )
                return self.build_response_model(
                    owner_username=owner_user.name,
                    server_name=server_name,
                    spawner=spawner,
                    pod_dict=patched_dict,
                    resize_state=resize_state,
                    view=view,
                )

            _reject(
                409,
                "conflict",
                "The pod changed repeatedly while applying your resize. Please try again.",
                action_val=action,
                pod_uid_val=req_pod_uid,
                from_profile=cur_profile,
                to_profile=target_slug or req_profile,
            )

    def _audit(
        self,
        *,
        actor: str,
        owner: str,
        server: str,
        pod_uid: Any,
        action: Any,
        from_profile: Any,
        to_profile: Any,
        prev: Any,
        target: Any,
        result: str,
    ) -> None:
        if self.log is None:
            return
        log_fn = self.log.warning if result in _SECURITY_AUDIT_RESULTS else self.log.info
        log_fn(
            "pod_resize_audit action=%s result=%s actor=%s owner=%s server=%r pod_uid=%s from=%s to=%s prev=%s target=%s",
            _sanitize_log_token(action),
            _sanitize_log_token(result),
            _sanitize_log_token(actor),
            _sanitize_log_token(owner),
            _sanitize_log_token(server or "", max_len=64) if server else "",
            _sanitize_log_token(pod_uid),
            _sanitize_log_token(from_profile),
            _sanitize_log_token(to_profile),
            _compact_tuple_str(prev),
            _compact_tuple_str(target),
        )


def _compact_tuple_str(t: Any) -> str:
    if not isinstance(t, dict):
        return "-"
    reqs = t.get("requests") or {}
    lims = t.get("limits") or {}
    return f"req(cpu={reqs.get('cpu')},mem={reqs.get('memory')})/lim(cpu={lims.get('cpu')},mem={lims.get('memory')})"


class _ResizeHTTPError(Exception):
    def __init__(self, status_code: int, reason: str, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.reason = reason
        self.message = message


def make_api_handler(runtime: PodResizeRuntime):
    """Build a JupyterHub ``APIHandler`` subclass bound to *runtime*."""
    from jupyterhub.apihandlers.base import APIHandler
    from jupyterhub.scopes import needs_scope
    from tornado import web

    class PodResizeAPIHandler(APIHandler):
        def _write_resize_error(self, status_code: int, reason: str, message: str) -> None:
            self.set_status(status_code)
            self.set_header("Content-Type", "application/json")
            self.finish(
                json.dumps(
                    {
                        "status": status_code,
                        "reason": reason,
                        "message": message,
                    }
                )
            )

        def _get_owner_and_spawner(self, user_name: str, server_name: str):
            owner = self.find_user(user_name)
            if owner is None:
                raise web.HTTPError(404, f"No such user: {user_name}")
            if server_name and server_name not in owner.spawners:
                raise web.HTTPError(404, f"No such server: {server_name}")
            return owner, owner.spawners[server_name]

        @needs_scope("read:servers")
        async def get(self, user_name: str, server_name: str = ""):
            owner, spawner = self._get_owner_and_spawner(user_name, server_name)
            try:
                payload = await runtime.handle_get(
                    owner_user=owner,
                    spawner=spawner,
                    server_name=server_name,
                    db=self.db,
                )
            except _ResizeHTTPError as err:
                self._write_resize_error(err.status_code, err.reason, err.message)
                return
            self.set_header("Content-Type", "application/json")
            self.finish(json.dumps(payload))

        @needs_scope("servers")
        async def post(self, user_name: str, server_name: str = ""):
            actor = getattr(self.current_user, "name", None) or "unknown"
            content_type = (self.request.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                _emit_metric("jupyter", "invalid_request", log=runtime.log)
                runtime._audit(
                    actor=actor,
                    owner=user_name,
                    server=server_name,
                    pod_uid=None,
                    action=None,
                    from_profile=None,
                    to_profile=None,
                    prev=None,
                    target=None,
                    result="invalid_request",
                )
                self._write_resize_error(403, "invalid_request", "Content-Type must be application/json.")
                return
            try:
                body = self.get_json_body()
            except Exception:
                _emit_metric("jupyter", "invalid_request", log=runtime.log)
                runtime._audit(
                    actor=actor,
                    owner=user_name,
                    server=server_name,
                    pod_uid=None,
                    action=None,
                    from_profile=None,
                    to_profile=None,
                    prev=None,
                    target=None,
                    result="invalid_request",
                )
                self._write_resize_error(400, "invalid_request", "Invalid JSON body.")
                return

            owner, spawner = self._get_owner_and_spawner(user_name, server_name)
            try:
                payload = await runtime.handle_post(
                    actor_name=actor,
                    owner_user=owner,
                    spawner=spawner,
                    server_name=server_name,
                    body=body,
                    authenticator=self.authenticator,
                    db=self.db,
                )
            except _ResizeHTTPError as err:
                self._write_resize_error(err.status_code, err.reason, err.message)
                return
            self.set_status(202)
            self.set_header("Content-Type", "application/json")
            self.finish(json.dumps(payload))

    return PodResizeAPIHandler


def _get_cfg_attr(section: Any, name: str, default: Any = None) -> Any:
    if isinstance(section, dict):
        return section.get(name, default)
    return getattr(section, name, default)


def install(c: Any, get_config, *, log=None) -> PodResizeRuntime | None:
    """Install opt-in in-place pod resizing on JupyterHub ``c``.

    Returns the ``PodResizeRuntime`` when enabled, or ``None`` when disabled.
    """
    cfg = get_config("custom.podResize", {}) or {}
    enabled = cfg.get("enabled", False)
    if not isinstance(enabled, bool):
        raise RuntimeError(f"custom.podResize.enabled must be a boolean (got {enabled!r})")

    existing_vars = _get_cfg_attr(c.JupyterHub, "template_vars")
    template_vars = dict(existing_vars) if isinstance(existing_vars, dict) else {}
    template_vars["pod_resize_enabled"] = enabled
    c.JupyterHub.template_vars = template_vars

    if not enabled:
        return None

    all_profiles = list(get_config("singleuser.profileList", []) or [])
    raw_access = get_config("custom.profileAccess", {}) or {}
    policies = profile_access.parse_profile_access(raw_access)
    defaults = extract_spawn_defaults(get_config)
    approval_cfg = get_config("custom.userApproval", {}) or {}
    approval_enabled = bool(approval_cfg.get("enabled", False))

    runtime = PodResizeRuntime(
        all_profiles=all_profiles,
        policies=policies,
        gated=defaults["gated"],
        default_limits=defaults["default_limits"],
        default_guarantees=defaults["default_guarantees"],
        base_cpu_limit=defaults["base_cpu_limit"],
        base_cpu_guarantee=defaults["base_cpu_guarantee"],
        base_mem_limit=defaults["base_mem_limit"],
        base_mem_guarantee=defaults["base_mem_guarantee"],
        approval_enabled=approval_enabled,
        log=log,
    )

    def _emit_startup_logs(target_log) -> None:
        if target_log is None:
            return
        log_incompatible_profile_pairs(
            all_profiles,
            **runtime._res_kwargs,
            log=target_log,
        )
        target_log.info(
            "pod_resize enabled profiles=%d gated=%s approval=%s",
            len(all_profiles),
            defaults["gated"],
            approval_enabled,
        )

    handler_cls = make_api_handler(runtime)
    existing_handlers = _get_cfg_attr(c.JupyterHub, "extra_handlers")
    handlers = list(existing_handlers) if isinstance(existing_handlers, (list, tuple)) else []
    handlers.extend(
        [
            (r"/api/users/([^/]+)/server/resources", handler_cls),
            (r"/api/users/([^/]+)/servers/([^/]+)/resources", handler_cls),
        ]
    )
    c.JupyterHub.extra_handlers = handlers

    # Defer startup INFO logging until JupyterHub.init_spawners (after JupyterHub
    # configures logging to INFO; during extraConfig execution app_log is still
    # at WARNING and drops INFO lines).
    try:
        from jupyterhub.app import JupyterHub as _JH

        orig_init_spawners = getattr(_JH.init_spawners, "_pod_resize_orig", _JH.init_spawners)

        async def _init_spawners_with_pod_resize_log(self, *args, **kwargs):
            result = await orig_init_spawners(self, *args, **kwargs)
            _emit_startup_logs(getattr(self, "log", None) or log)
            return result

        _init_spawners_with_pod_resize_log._pod_resize_orig = orig_init_spawners
        _JH.init_spawners = _init_spawners_with_pod_resize_log
    except ImportError:
        _emit_startup_logs(log)

    return runtime
