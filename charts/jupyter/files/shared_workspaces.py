"""Group-scoped shared project workspace PVC mounts for JupyterHub KubeSpawner.

Design invariants:
- Opt-in and disabled by default (``custom.sharedWorkspaces.enabled: false``).
- Every workspace references a pre-created operator PVC (``claimName``) and
  mounts strictly under ``/shared/<slug>`` (rejecting traversal, reserved
  paths, duplicates, or any ``subPath``).
- Protected/system PVC names (``hub-db-dir``, ``hub-db-backup``, ``cvmfs``,
  ``home-nfs``, and ``claim-*`` user home PVCs) are rejected.
- ``readOnly`` defaults to ``True`` (fail-closed).
- ``allowedGroups`` must be a non-empty list of trusted JupyterHub group names.
- ``onlyForImages`` uses exact tag/digest matching when a tag or digest is
  specified, and boundary-checked repository matching when untagged.
- Group membership is resolved server-side from JupyterHub at pod creation
  time; if lookup fails or the user is not in ``allowedGroups``, the workspace
  is NOT mounted (fail-closed).
- Chains onto ``c.KubeSpawner.modify_pod_hook`` cleanly alongside ``homeNfs``,
  ``openneuro``, ``omopStorage``, and ``zz-node-readiness.py``.
"""

from __future__ import annotations

import inspect
import re

WORKSPACE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
CLAIM_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
MOUNT_PATH_RE = re.compile(r"^/shared/[a-z0-9][a-z0-9-]*(/[a-z0-9][a-z0-9._-]*)*$")
VOLUME_PREFIX = "shared-ws-"
PROTECTED_CLAIM_NAMES = frozenset({"hub-db-dir", "hub-db-backup", "cvmfs", "home-nfs"})
PROTECTED_CLAIM_PREFIXES = ("claim-",)
ALLOWED_TOP_KEYS = frozenset({"enabled", "workspaces"})
ALLOWED_WORKSPACE_KEYS = frozenset(
    {"name", "claimName", "mountPath", "allowedGroups", "readOnly", "onlyForImages"}
)


def validate_claim_name(raw_claim, workspace_name: str) -> str:
    """Validate PVC claimName and reject protected system/user home PVCs."""
    if not isinstance(raw_claim, str) or not CLAIM_NAME_RE.fullmatch(raw_claim):
        raise ValueError(
            f"sharedWorkspaces[{workspace_name!r}].claimName must be a valid PVC name (got {raw_claim!r})"
        )
    if raw_claim in PROTECTED_CLAIM_NAMES or any(
        raw_claim.startswith(prefix) for prefix in PROTECTED_CLAIM_PREFIXES
    ):
        raise ValueError(
            f"sharedWorkspaces[{workspace_name!r}].claimName {raw_claim!r} is a protected system or user-home PVC"
        )
    return raw_claim


def validate_mount_path(raw_path, workspace_name: str) -> str:
    """Validate that *raw_path* is strictly under ``/shared/<slug>``."""
    if not isinstance(raw_path, str):
        raise ValueError(
            f"sharedWorkspaces[{workspace_name!r}].mountPath must be a string (got {raw_path!r})"
        )
    if "\x00" in raw_path or raw_path != raw_path.strip():
        raise ValueError(
            f"sharedWorkspaces[{workspace_name!r}].mountPath contains illegal characters: {raw_path!r}"
        )
    if ".." in raw_path.split("/") or "." in raw_path.split("/") or "//" in raw_path:
        raise ValueError(
            f"sharedWorkspaces[{workspace_name!r}].mountPath must not contain traversal or empty segments: {raw_path!r}"
        )
    if not MOUNT_PATH_RE.fullmatch(raw_path):
        raise ValueError(
            f"sharedWorkspaces[{workspace_name!r}].mountPath must be strictly under /shared/<slug> "
            f"(got {raw_path!r})"
        )
    return raw_path


def parse_workspaces(cfg: dict) -> list[dict]:
    """Validate and normalize ``sharedWorkspaces.workspaces``."""
    if not isinstance(cfg, dict):
        raise ValueError("custom.sharedWorkspaces must be a mapping")
    unknown_top = sorted(set(cfg.keys()) - ALLOWED_TOP_KEYS)
    if unknown_top:
        raise ValueError(f"custom.sharedWorkspaces contains unrecognized keys: {unknown_top}")

    raw_list = cfg.get("workspaces")
    if raw_list is None:
        return []
    if not isinstance(raw_list, list):
        raise ValueError("custom.sharedWorkspaces.workspaces must be a list")

    parsed: list[dict] = []
    seen_names: set[str] = set()
    seen_paths: set[str] = set()

    for idx, entry in enumerate(raw_list):
        if not isinstance(entry, dict):
            raise ValueError(f"custom.sharedWorkspaces.workspaces[{idx}] must be a mapping")

        if "subPath" in entry or "sub_path" in entry:
            raise ValueError(
                f"custom.sharedWorkspaces.workspaces[{idx}] must not specify subPath"
            )

        unknown_keys = sorted(set(entry.keys()) - ALLOWED_WORKSPACE_KEYS)
        if unknown_keys:
            raise ValueError(
                f"custom.sharedWorkspaces.workspaces[{idx}] contains unrecognized keys: {unknown_keys}"
            )

        name = entry.get("name")
        if not isinstance(name, str) or not WORKSPACE_NAME_RE.fullmatch(name):
            raise ValueError(
                f"custom.sharedWorkspaces.workspaces[{idx}].name must match {WORKSPACE_NAME_RE.pattern!r} "
                f"(got {name!r})"
            )
        if name in seen_names:
            raise ValueError(f"duplicate sharedWorkspaces name {name!r}")
        seen_names.add(name)

        claim_name = validate_claim_name(entry.get("claimName"), name)

        mount_path = validate_mount_path(entry.get("mountPath"), name)
        if mount_path in seen_paths:
            raise ValueError(f"duplicate sharedWorkspaces mountPath {mount_path!r}")
        seen_paths.add(mount_path)

        raw_groups = entry.get("allowedGroups")
        if not isinstance(raw_groups, list) or not raw_groups:
            raise ValueError(
                f"sharedWorkspaces[{name!r}].allowedGroups must be a non-empty list of group names"
            )
        allowed_groups: list[str] = []
        for g in raw_groups:
            if not isinstance(g, str) or not g.strip() or any(ch.isspace() or ord(ch) < 32 for ch in g.strip()):
                raise ValueError(
                    f"sharedWorkspaces[{name!r}].allowedGroups contains invalid group {g!r}"
                )
            cleaned = g.strip()
            if cleaned not in allowed_groups:
                allowed_groups.append(cleaned)

        read_only = entry.get("readOnly", True)
        if not isinstance(read_only, bool):
            raise ValueError(
                f"sharedWorkspaces[{name!r}].readOnly must be a boolean (got {read_only!r})"
            )

        raw_images = entry.get("onlyForImages")
        if raw_images is None:
            only_for_images: tuple[str, ...] = ()
        elif isinstance(raw_images, list):
            cleaned_imgs = []
            for img in raw_images:
                if not isinstance(img, str) or not img.strip():
                    raise ValueError(
                        f"sharedWorkspaces[{name!r}].onlyForImages must contain non-empty strings"
                    )
                cleaned_imgs.append(img.strip())
            only_for_images = tuple(cleaned_imgs)
        else:
            raise ValueError(f"sharedWorkspaces[{name!r}].onlyForImages must be a list")

        parsed.append(
            {
                "name": name,
                "volume_name": f"{VOLUME_PREFIX}{name}",
                "claim_name": claim_name,
                "mount_path": mount_path,
                "allowed_groups": frozenset(allowed_groups),
                "read_only": read_only,
                "only_for_images": only_for_images,
            }
        )
    return parsed


def resolve_user_groups(spawner, log=None) -> frozenset[str] | None:
    """Resolve trusted JupyterHub group names for ``spawner.user`` fail-closed.

    Returns ``None`` if user or group information is missing or unreadable so
    callers refuse to mount any group-scoped workspace.
    """
    user = getattr(spawner, "user", None)
    if user is None:
        return None

    raw_groups = None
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
                "shared_workspaces group lookup failed for user=%s (failing closed): %s",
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
                "shared_workspaces group iteration failed for user=%s (failing closed): %s",
                getattr(user, "name", "unknown"),
                err,
            )
        return None

    return frozenset(names)


def _split_image_ref(ref: str) -> tuple[str, str | None, str | None]:
    """Split a container image reference into ``(repository, tag, digest)``."""
    digest = None
    rest = ref
    if "@" in ref:
        rest, digest = ref.split("@", 1)
    last_slash = rest.rfind("/")
    last_colon = rest.rfind(":")
    if last_colon > last_slash:
        repo = rest[:last_colon]
        tag = rest[last_colon + 1 :]
    else:
        repo = rest
        tag = None
    return repo, tag, digest


def _image_matches(img: str, pattern: str) -> bool:
    """Match container image *img* against *pattern* with exact tag/digest boundaries."""
    if not img or not pattern:
        return False
    if pattern.endswith("/"):
        # Registry / organization prefix match (e.g. "ghcr.io/scigetorg/").
        return img.startswith(pattern)

    img_repo, img_tag, img_digest = _split_image_ref(img)
    pat_repo, pat_tag, pat_digest = _split_image_ref(pattern)

    if img_repo != pat_repo:
        return False
    if pat_tag is not None and img_tag != pat_tag:
        return False
    if pat_digest is not None and img_digest != pat_digest:
        return False
    return True


def _matches_prefixes(pod, prefixes: tuple[str, ...]) -> bool:
    if not prefixes:
        return True
    notebook = next(
        (ct for ct in (getattr(pod.spec, "containers", None) or []) if getattr(ct, "name", None) == "notebook"),
        None,
    )
    img = getattr(notebook, "image", "") or ""
    return any(_image_matches(img, p) for p in prefixes)


def _prune_shared_workspace_mounts(pod) -> None:
    pod.spec.volumes = [
        v for v in list(pod.spec.volumes or [])
        if not str(getattr(v, "name", "") or "").startswith(VOLUME_PREFIX)
    ]
    for ct in (pod.spec.containers or []):
        if getattr(ct, "name", None) == "notebook":
            ct.volume_mounts = [
                m for m in list(ct.volume_mounts or [])
                if not str(getattr(m, "name", "") or "").startswith(VOLUME_PREFIX)
            ]


def _get_k8s_client(k8s_client=None):
    if k8s_client is not None:
        return k8s_client
    from kubernetes_asyncio import client as _k8s
    return _k8s


def apply_shared_workspaces(spawner, pod, workspaces: list[dict], *, k8s_client=None, log=None):
    """Attach authorized shared workspace PVCs to *pod* fail-closed."""
    _prune_shared_workspace_mounts(pod)
    if not workspaces:
        return pod

    user_groups = resolve_user_groups(spawner, log=log)
    if user_groups is None:
        return pod

    notebook = next(
        (ct for ct in (pod.spec.containers or []) if getattr(ct, "name", None) == "notebook"),
        None,
    )
    if notebook is None:
        return pod

    existing_mount_paths = {
        getattr(m, "mount_path", None) or getattr(m, "mountPath", None)
        for m in (notebook.volume_mounts or [])
    }

    k8s = _get_k8s_client(k8s_client)
    volumes = list(pod.spec.volumes or [])
    mounts = list(notebook.volume_mounts or [])

    for ws in workspaces:
        if not (user_groups & ws["allowed_groups"]):
            continue
        if not _matches_prefixes(pod, ws["only_for_images"]):
            continue
        if ws["mount_path"] in existing_mount_paths:
            if log is not None:
                log.warning(
                    "shared_workspaces skipping %s: mountPath %s collides with existing pod mount",
                    ws["name"],
                    ws["mount_path"],
                )
            continue

        volumes.append(
            k8s.V1Volume(
                name=ws["volume_name"],
                persistent_volume_claim=k8s.V1PersistentVolumeClaimVolumeSource(
                    claim_name=ws["claim_name"],
                    read_only=ws["read_only"],
                ),
            )
        )
        mounts.append(
            k8s.V1VolumeMount(
                name=ws["volume_name"],
                mount_path=ws["mount_path"],
                read_only=ws["read_only"],
            )
        )
        existing_mount_paths.add(ws["mount_path"])

    pod.spec.volumes = volumes
    notebook.volume_mounts = mounts
    return pod


def install(c, get_config, *, k8s_client=None, log=None):
    """Chain group-scoped shared workspace mounting onto ``c.KubeSpawner.modify_pod_hook``."""
    cfg = get_config("custom.sharedWorkspaces", {}) or get_config("sharedWorkspaces", {}) or {}
    if not isinstance(cfg, dict):
        raise ValueError("custom.sharedWorkspaces must be a mapping")
    enabled = cfg.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError(
            f"custom.sharedWorkspaces.enabled must be a boolean (got {enabled!r})"
        )
    if not enabled:
        return []

    workspaces = parse_workspaces(cfg)
    if not workspaces:
        return []

    prev_hook = getattr(c.KubeSpawner, "modify_pod_hook", None)
    if not callable(prev_hook):
        prev_hook = None

    async def _shared_workspaces_modify_pod_hook(spawner, pod):
        if prev_hook is not None:
            pod = prev_hook(spawner, pod)
            if inspect.isawaitable(pod):
                pod = await pod
        return apply_shared_workspaces(
            spawner, pod, workspaces, k8s_client=k8s_client, log=log
        )

    c.KubeSpawner.modify_pod_hook = _shared_workspaces_modify_pod_hook
    return workspaces
