"""Scoped teaching cohort groups, RBAC roles, and expiry reconciliation for JupyterHub.

Design invariants:
- Global ``JupyterHub.admin_access`` MUST remain ``False``.
- Each cohort ``<name>`` owns exactly two managed groups
  (``cohort-<name>-instructors`` and ``cohort-<name>-students``) and one
  scoped role (``cohort-<name>-instructor``).
- Managed groups are durably tagged with
  ``properties = {"managed_by": "sciget-teaching-cohorts", "cohort": <name>}``.
  Reconciliation fails closed if a target group already exists without this
  ownership marker or carries unexpected role bindings.
- Instructors receive only ``admin-ui``, ``list:users!group=cohort-<name>-students``,
  ``servers!group=cohort-<name>-students``, and
  ``access:servers!group=cohort-<name>-students`` (plus
  ``admin:servers!group=cohort-<name>-students`` only when
  ``allowAdminServers: true``). Never ``admin:users``, ``groups``, ``tokens``,
  or global admin.
- Existing ``c.JupyterHub.load_roles`` entries are preserved and role/group
  name collisions fail closed (never silently overwritten).
- Cohort reconciliation NEVER creates synthetic ``orm.User`` rows (preventing
  unauthenticated accounts from being grandfathered by ``user_approval``).
  Memberships are applied only to users that already exist in Hub's database,
  and per-user reconciliation hooks into ``post_auth_hook`` and
  ``pre_spawn_hook`` so approved users receive cohort memberships immediately
  upon login/spawn.
- Even when ``teachingCohorts.enabled`` is ``false``, a lightweight startup
  cleanup hook clears any persisted ``managed_by == "sciget-teaching-cohorts"``
  groups and revokes/stops their removed members.
- Revocations immediately rotate ``cookie_id`` and delete API tokens/OAuth
  codes, retry failed or pending server stops unconditionally until a stop
  succeeds without raising, and fail fast on startup reconciliation errors.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import inspect
import os
import re
import secrets
import sqlite3

COHORT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
MANAGED_BY_VALUE = "sciget-teaching-cohorts"
ALLOWED_TOP_KEYS = frozenset(
    {"enabled", "cohorts", "reconcileIntervalSeconds", "stopServersOnRevocation"}
)
ALLOWED_COHORT_KEYS = frozenset(
    {"name", "instructors", "students", "expiresAt", "allowAdminServers"}
)


def instructor_group_name(cohort_name: str) -> str:
    return f"cohort-{cohort_name}-instructors"


def student_group_name(cohort_name: str) -> str:
    return f"cohort-{cohort_name}-students"


def instructor_role_name(cohort_name: str) -> str:
    return f"cohort-{cohort_name}-instructor"


def parse_expires_at(value) -> datetime | None:
    """Parse an optional ISO-8601 UTC timestamp with explicit timezone offset."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(
            f"cohort expiresAt must be an ISO-8601 UTC string (got {type(value).__name__})"
        )
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as err:
        raise ValueError(
            f"cohort expiresAt must be a valid ISO-8601 timestamp (got {value!r})"
        ) from err
    if parsed.tzinfo is None:
        raise ValueError(
            f"cohort expiresAt must include an explicit UTC timezone offset or 'Z' (got {value!r})"
        )
    return parsed.astimezone(timezone.utc)


def _validate_usernames(raw, field_name: str, cohort_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(
            f"teachingCohorts[{cohort_name!r}].{field_name} must be a list of usernames"
        )
    result: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(
                f"teachingCohorts[{cohort_name!r}].{field_name} entries must be non-empty strings"
            )
        cleaned = item.strip()
        if any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
            raise ValueError(
                f"teachingCohorts[{cohort_name!r}].{field_name} contains invalid username {item!r}"
            )
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def parse_cohorts(cfg: dict) -> list[dict]:
    """Validate and normalize ``teachingCohorts.cohorts``."""
    if not isinstance(cfg, dict):
        raise ValueError("custom.teachingCohorts must be a mapping")
    unknown_top = sorted(set(cfg.keys()) - ALLOWED_TOP_KEYS)
    if unknown_top:
        raise ValueError(f"custom.teachingCohorts contains unrecognized keys: {unknown_top}")

    raw_cohorts = cfg.get("cohorts")
    if raw_cohorts is None:
        return []
    if not isinstance(raw_cohorts, list):
        raise ValueError("custom.teachingCohorts.cohorts must be a list")

    parsed: list[dict] = []
    seen_names: set[str] = set()
    for idx, entry in enumerate(raw_cohorts):
        if not isinstance(entry, dict):
            raise ValueError(f"custom.teachingCohorts.cohorts[{idx}] must be a mapping")
        unknown_keys = sorted(set(entry.keys()) - ALLOWED_COHORT_KEYS)
        if unknown_keys:
            raise ValueError(
                f"custom.teachingCohorts.cohorts[{idx}] contains unrecognized keys: {unknown_keys}"
            )
        raw_name = entry.get("name")
        if not isinstance(raw_name, str) or not COHORT_NAME_RE.fullmatch(raw_name):
            raise ValueError(
                f"custom.teachingCohorts.cohorts[{idx}].name must match {COHORT_NAME_RE.pattern!r} "
                f"(got {raw_name!r})"
            )
        if raw_name in seen_names:
            raise ValueError(f"duplicate teaching cohort name {raw_name!r}")
        seen_names.add(raw_name)

        allow_admin_servers = entry.get("allowAdminServers", False)
        if not isinstance(allow_admin_servers, bool):
            raise ValueError(
                f"teachingCohorts[{raw_name!r}].allowAdminServers must be a boolean "
                f"(got {allow_admin_servers!r})"
            )

        instructors = _validate_usernames(entry.get("instructors"), "instructors", raw_name)
        students = _validate_usernames(entry.get("students"), "students", raw_name)
        expires_at = parse_expires_at(entry.get("expiresAt"))

        parsed.append(
            {
                "name": raw_name,
                "instructors": instructors,
                "students": students,
                "expires_at": expires_at,
                "allow_admin_servers": allow_admin_servers,
                "instructor_group": instructor_group_name(raw_name),
                "student_group": student_group_name(raw_name),
                "role_name": instructor_role_name(raw_name),
            }
        )
    return parsed


def is_cohort_expired(cohort: dict, now: datetime | None = None) -> bool:
    expires_at = cohort.get("expires_at")
    if expires_at is None:
        return False
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return current >= expires_at


def cohort_instructor_scopes(cohort: dict) -> list[str]:
    """Return the exact least-privilege scopes for a cohort's instructors."""
    student_group = cohort["student_group"]
    scopes = [
        "admin-ui",
        f"list:users!group={student_group}",
        f"servers!group={student_group}",
        f"access:servers!group={student_group}",
    ]
    if cohort.get("allow_admin_servers", False):
        scopes.append(f"admin:servers!group={student_group}")
    return scopes


def normalize_username(app_or_auth, username: str) -> str:
    """Normalize *username* using the Hub authenticator when available."""
    authenticator = getattr(app_or_auth, "authenticator", app_or_auth)
    normalizer = getattr(authenticator, "normalize_username", None)
    if callable(normalizer):
        normalized = normalizer(username)
        if isinstance(normalized, str) and normalized.strip():
            return normalized.strip()
    return username.strip().lower()


def _blocked_usernames(app_or_auth) -> set[str]:
    authenticator = getattr(app_or_auth, "authenticator", app_or_auth)
    raw = getattr(authenticator, "blocked_users", None) or ()
    return {
        normalize_username(app_or_auth, u)
        for u in raw
        if isinstance(u, str) and u.strip()
    }


def _admin_usernames(app_or_auth) -> set[str]:
    authenticator = getattr(app_or_auth, "authenticator", app_or_auth)
    raw = getattr(authenticator, "admin_users", None) or ()
    return {
        normalize_username(app_or_auth, u)
        for u in raw
        if isinstance(u, str) and u.strip()
    }


def _load_approval_statuses(
    app_or_auth, approval_cfg: dict | None, approval_store=None
) -> tuple[bool, dict[str, str], bool]:
    """Return ``(enabled, statuses_by_normalized_username, aaf_enabled)``.

    Queries the real ``approval_users`` table owned by ``user_approval.py``.
    """
    cfg = approval_cfg or {}
    enabled = bool(cfg.get("enabled", False))
    aaf_enabled = bool(cfg.get("aafLoginEnabled", False))
    if not enabled and approval_store is None:
        return False, {}, aaf_enabled

    statuses: dict[str, str] = {}
    if approval_store is not None:
        for record in approval_store.list_users():
            uname = record.get("username")
            status = record.get("status")
            if isinstance(uname, str) and uname.strip() and isinstance(status, str):
                statuses[normalize_username(app_or_auth, uname)] = status
        return True, statuses, aaf_enabled

    db_path = str(cfg.get("databasePath") or "").strip()
    if not db_path:
        raise RuntimeError(
            "userApproval.enabled is true but userApproval.databasePath is not configured"
        )
    if not os.path.exists(db_path):
        return True, statuses, aaf_enabled

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = conn.execute("SELECT username, status FROM approval_users").fetchall()
    finally:
        conn.close()
    for uname, status in rows:
        if isinstance(uname, str) and uname.strip() and isinstance(status, str):
            statuses[normalize_username(app_or_auth, uname)] = status
    return True, statuses, aaf_enabled


def _all_orm_groups(db, orm_module) -> list:
    if hasattr(db, "query"):
        return list(db.query(orm_module.Group).all())
    groups_attr = getattr(db, "groups", None)
    if isinstance(groups_attr, dict):
        return list(groups_attr.values())
    return []


def _assert_group_ownership_and_roles(
    orm_group,
    *,
    expected_cohort: str,
    allowed_role_names: set[str],
) -> None:
    props = getattr(orm_group, "properties", None)
    if not isinstance(props, dict) or props.get("managed_by") != MANAGED_BY_VALUE:
        raise RuntimeError(
            f"Refusing to mutate unmanaged JupyterHub group {orm_group.name!r} "
            f"(missing properties.managed_by={MANAGED_BY_VALUE!r})"
        )
    group_cohort = props.get("cohort")
    if group_cohort != expected_cohort:
        raise RuntimeError(
            f"Refusing to mutate group {orm_group.name!r}: owned by cohort "
            f"{group_cohort!r}, expected {expected_cohort!r}"
        )
    attached_roles = {
        getattr(role, "name", None)
        for role in (getattr(orm_group, "roles", None) or [])
        if getattr(role, "name", None) is not None
    }
    unexpected_roles = sorted(attached_roles - allowed_role_names)
    if unexpected_roles:
        raise RuntimeError(
            f"Refusing to mutate group {orm_group.name!r}: unexpected role bindings {unexpected_roles}"
        )


def _new_cookie_token() -> str:
    try:
        from jupyterhub.utils import new_token

        return new_token()
    except ImportError:
        return secrets.token_hex(32)


def _revoke_user_credentials(app, username: str, *, orm_module=None) -> dict:
    """Rotate cookie_id and delete API tokens & OAuth codes immediately."""
    orm_user = None
    users = getattr(app, "users", None)
    if users is not None:
        user = users.get(username)
        if user is not None:
            orm_user = getattr(user, "orm_user", None)
    if orm_user is None and orm_module is not None and getattr(app, "db", None) is not None:
        orm_user = orm_module.User.find(app.db, username)
    if orm_user is None:
        return {"cookie_rotated": False, "tokens_deleted": 0, "codes_deleted": 0}

    dirty = False
    if hasattr(orm_user, "cookie_id"):
        orm_user.cookie_id = _new_cookie_token()
        dirty = True

    tokens_deleted = 0
    api_tokens = getattr(orm_user, "api_tokens", None)
    if api_tokens is not None:
        for token in list(api_tokens):
            if hasattr(app.db, "delete"):
                app.db.delete(token)
            if isinstance(api_tokens, list) and token in api_tokens:
                api_tokens.remove(token)
            tokens_deleted += 1
            dirty = True

    codes_deleted = 0
    oauth_codes = getattr(orm_user, "oauth_codes", None)
    if oauth_codes is not None:
        for code in list(oauth_codes):
            if hasattr(app.db, "delete"):
                app.db.delete(code)
            if isinstance(oauth_codes, list) and code in oauth_codes:
                oauth_codes.remove(code)
            codes_deleted += 1
            dirty = True

    if dirty and getattr(app, "db", None) is not None:
        app.db.commit()
    return {
        "cookie_rotated": hasattr(orm_user, "cookie_id"),
        "tokens_deleted": tokens_deleted,
        "codes_deleted": codes_deleted,
    }


def _spawner_is_running_or_pending(spawner) -> bool:
    return bool(
        getattr(spawner, "active", False)
        or getattr(spawner, "ready", False)
        or getattr(spawner, "pending", False)
        or getattr(spawner, "server", None)
    )


def _spawners_still_initializing(app, user) -> bool:
    if getattr(app, "_teaching_cohorts_init_spawners_pending", False):
        return True
    if getattr(user, "spawn_pending", False) or getattr(user, "_spawn_pending", False):
        return True
    for spawner in list(getattr(user, "spawners", {}).values()):
        if getattr(spawner, "pending", False) or getattr(spawner, "_init_pending", False):
            return True
    return False


async def _stop_user_servers(
    app,
    username: str,
    *,
    retry_servers: set[str] | None = None,
    failed_spawners: dict[tuple[str, str], object] | None = None,
) -> tuple[list[tuple[str, str]], set[str]]:
    """Stop all active/pending/retried servers for *username*.

    Returns ``(stopped_servers, remaining_failed_servers)``.
    In JupyterHub 5.5.5 ``User.stop()`` can pop a spawner even when the
    underlying ``spawner.stop()`` raises; therefore any previously failed
    ``(username, server_name)`` is retried unconditionally via both the cached
    spawner and ``user.stop(server_name)`` until a stop succeeds without
    raising and no server remains active or initializing.
    """
    stopped: list[tuple[str, str]] = []
    remaining: set[str] = set()
    retry_servers = set(retry_servers or ())
    if failed_spawners is None:
        failed_spawners = {}

    users = getattr(app, "users", None)
    user = users.get(username) if users is not None else None
    log = getattr(app, "log", None)

    if user is None:
        # User record unavailable (e.g. during startup); keep any explicit retries pending.
        return stopped, set(retry_servers)

    live_spawners = dict(getattr(user, "spawners", {}) or {})
    target_servers: set[str] = set(retry_servers)
    for server_name, spawner in live_spawners.items():
        if _spawner_is_running_or_pending(spawner):
            target_servers.add(server_name)

    # If init_spawners() is still pending/timed out, retain default server for retry.
    if _spawners_still_initializing(app, user) and not target_servers:
        target_servers.add("")

    for server_name in sorted(target_servers):
        spawner = live_spawners.get(server_name) or failed_spawners.get((username, server_name))
        had_error = False

        # If this server previously failed and User.stop() popped it from
        # user.spawners, stop the cached spawner object directly as well.
        if (username, server_name) in failed_spawners and server_name not in live_spawners:
            cached = failed_spawners[(username, server_name)]
            if hasattr(cached, "stop") and callable(cached.stop):
                try:
                    res = cached.stop(now=True)
                    if inspect.isawaitable(res):
                        await res
                except TypeError:
                    try:
                        res = cached.stop()
                        if inspect.isawaitable(res):
                            await res
                    except Exception:
                        had_error = True
                        if log is not None:
                            log.exception(
                                "Retry cached spawner.stop() failed for %s/%r",
                                username,
                                server_name,
                            )
                except Exception:
                    had_error = True
                    if log is not None:
                        log.exception(
                            "Retry cached spawner.stop(now=True) failed for %s/%r",
                            username,
                            server_name,
                        )

        if not had_error:
            try:
                result = user.stop(server_name)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                had_error = True
                if spawner is not None:
                    failed_spawners[(username, server_name)] = spawner
                if log is not None:
                    log.exception(
                        "Failed to stop server %r for revoked cohort member %s (will retry)",
                        server_name,
                        username,
                    )

        post_spawner = getattr(user, "spawners", {}).get(server_name)
        still_running = (post_spawner is not None and _spawner_is_running_or_pending(post_spawner)) or (
            spawner is not None and _spawner_is_running_or_pending(spawner)
        )
        if had_error or still_running or _spawners_still_initializing(app, user):
            remaining.add(server_name)
            if spawner is not None:
                failed_spawners[(username, server_name)] = spawner
        else:
            failed_spawners.pop((username, server_name), None)
            stopped.append((username, server_name))

    return stopped, remaining


def _is_eligible_member(
    norm_user: str,
    *,
    excluded: set[str],
    approval_enabled: bool,
    approval_statuses: dict[str, str],
    admins: set[str],
    aaf_enabled: bool,
) -> bool:
    if norm_user in excluded:
        return False
    if not approval_enabled:
        return True
    if norm_user in admins:
        return True
    if aaf_enabled and "@" in norm_user:
        return True
    return approval_statuses.get(norm_user) == "approved"


async def reconcile_cohort_groups(
    app,
    cohorts: list[dict],
    *,
    now: datetime | None = None,
    stop_servers_on_revocation: bool = True,
    orm_module=None,
    approval_cfg: dict | None = None,
    approval_store=None,
    pending_stop_users: set[str] | dict[str, set[str]] | None = None,
    failed_spawners: dict[tuple[str, str], object] | None = None,
) -> dict:
    """Reconcile managed cohort groups and roles in JupyterHub's database.

    - Only groups tagged with ``properties["managed_by"] == "sciget-teaching-cohorts"``
      are touched. Existing groups without that ownership tag or with unexpected
      role bindings fail closed with ``RuntimeError``.
    - Blocked and banned users are normalized and excluded from every managed
      group (and removed if present).
    - NEVER creates synthetic ``orm.User`` rows; only users already present in
      Hub's database are added to cohort groups.
    - Expired cohorts clear BOTH instructor and student groups and revoke their
      instructor role.
    - Deleted cohorts (or all cohorts when ``cohorts=[]`` / disabled) have all
      persisted managed group memberships cleared and roles revoked.
    - Revoked users have credentials rotated/deleted immediately and failed or
      pending server stops are retained in *pending_stop_users* and retried
      unconditionally until stopping succeeds.
    """
    if orm_module is None:
        from jupyterhub import orm as orm_module  # type: ignore

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    log = getattr(app, "log", None)
    if failed_spawners is None:
        failed_spawners = {}

    # Support either dict[str, set[str]] or set[str] passed as pending_stop_users.
    caller_pending_set = pending_stop_users if isinstance(pending_stop_users, set) else None
    if isinstance(pending_stop_users, dict):
        pending_map: dict[str, set[str]] = pending_stop_users
    elif isinstance(pending_stop_users, set):
        pending_map = {u: {""} for u in pending_stop_users}
    else:
        pending_map = {}

    blocked = _blocked_usernames(app)
    admins = _admin_usernames(app)
    approval_enabled, approval_statuses, aaf_enabled = _load_approval_statuses(
        app, approval_cfg, approval_store=approval_store
    )
    banned = {u for u, st in approval_statuses.items() if st == "banned"}
    excluded = blocked | banned

    summary = {
        "groups": {},
        "expired_cohorts": [],
        "deleted_cohorts": [],
        "revoked_roles": [],
        "removed_users": [],
        "revoked_credentials": [],
        "stopped_servers": [],
        "pending_stop_users": [],
    }
    removed_users: set[str] = set()
    dirty = False

    configured_cohort_names = {cohort["name"] for cohort in cohorts}
    role_cls = getattr(orm_module, "Role", None)

    # 1. Clean up any persisted managed groups belonging to deleted/disabled cohorts.
    deleted_cohorts: set[str] = set()
    for orm_group in _all_orm_groups(app.db, orm_module):
        props = getattr(orm_group, "properties", None)
        if not isinstance(props, dict) or props.get("managed_by") != MANAGED_BY_VALUE:
            continue
        owner_cohort = props.get("cohort")
        if owner_cohort in configured_cohort_names:
            continue
        allowed_roles = (
            {instructor_role_name(owner_cohort)}
            if isinstance(owner_cohort, str)
            and orm_group.name == instructor_group_name(owner_cohort)
            else set()
        )
        _assert_group_ownership_and_roles(
            orm_group,
            expected_cohort=owner_cohort,
            allowed_role_names=allowed_roles,
        )
        removed: list[str] = []
        for u_obj in list(orm_group.users):
            orm_group.users.remove(u_obj)
            removed.append(u_obj.name)
            removed_users.add(u_obj.name)
            dirty = True
        summary["groups"][orm_group.name] = {
            "added": [],
            "removed": sorted(removed),
            "members": [],
        }
        if isinstance(owner_cohort, str) and owner_cohort:
            deleted_cohorts.add(owner_cohort)

    for old_cohort in sorted(deleted_cohorts):
        summary["deleted_cohorts"].append(old_cohort)
        if role_cls is not None and hasattr(role_cls, "find"):
            old_role_name = instructor_role_name(old_cohort)
            old_role = role_cls.find(app.db, old_role_name)
            if old_role is not None:
                if list(getattr(old_role, "scopes", []) or []) or list(
                    getattr(old_role, "groups", []) or []
                ):
                    old_role.scopes = []
                    old_role.groups = []
                    dirty = True
                summary["revoked_roles"].append(old_role_name)

    # 2. Reconcile active and expired configured cohorts.
    for cohort in cohorts:
        name = cohort["name"]
        expired = is_cohort_expired(cohort, now=current)
        if expired:
            summary["expired_cohorts"].append(name)

        if expired:
            desired_instructors: set[str] = set()
            desired_students: set[str] = set()
        else:
            desired_instructors = {
                u
                for u in (normalize_username(app, raw) for raw in cohort["instructors"])
                if _is_eligible_member(
                    u,
                    excluded=excluded,
                    approval_enabled=approval_enabled,
                    approval_statuses=approval_statuses,
                    admins=admins,
                    aaf_enabled=aaf_enabled,
                )
            }
            desired_students = {
                u
                for u in (normalize_username(app, raw) for raw in cohort["students"])
                if _is_eligible_member(
                    u,
                    excluded=excluded,
                    approval_enabled=approval_enabled,
                    approval_statuses=approval_statuses,
                    admins=admins,
                    aaf_enabled=aaf_enabled,
                )
            }

        desired_by_group = (
            (cohort["instructor_group"], desired_instructors, {cohort["role_name"]}),
            (cohort["student_group"], desired_students, set()),
        )

        instructor_orm_group = None
        for group_name, desired_members, allowed_role_names in desired_by_group:
            orm_group = orm_module.Group.find(app.db, group_name)
            if orm_group is None:
                if not desired_members:
                    summary["groups"][group_name] = {
                        "added": [],
                        "removed": [],
                        "members": [],
                    }
                    continue
                orm_group = orm_module.Group(name=group_name)
                orm_group.properties = {
                    "managed_by": MANAGED_BY_VALUE,
                    "cohort": name,
                }
                app.db.add(orm_group)
                dirty = True
            else:
                _assert_group_ownership_and_roles(
                    orm_group,
                    expected_cohort=name,
                    allowed_role_names=allowed_role_names,
                )

            if group_name == cohort["instructor_group"]:
                instructor_orm_group = orm_group

            current_users = {
                normalize_username(app, u.name): u for u in list(orm_group.users)
            }
            removed_list: list[str] = []
            added_list: list[str] = []

            for norm_uname in sorted(current_users):
                if norm_uname not in desired_members:
                    u_obj = current_users[norm_uname]
                    orm_group.users.remove(u_obj)
                    removed_list.append(u_obj.name)
                    removed_users.add(u_obj.name)
                    dirty = True

            for norm_uname in sorted(desired_members):
                if norm_uname not in current_users:
                    # P1-5: NEVER create synthetic orm.User rows during cohort
                    # reconciliation. Only existing authenticated users are added.
                    orm_user = orm_module.User.find(app.db, norm_uname)
                    if orm_user is None:
                        continue
                    orm_group.users.append(orm_user)
                    added_list.append(orm_user.name)
                    dirty = True

            summary["groups"][group_name] = {
                "added": added_list,
                "removed": removed_list,
                "members": sorted(u.name for u in orm_group.users),
            }

        if role_cls is not None and hasattr(role_cls, "find"):
            orm_role = role_cls.find(app.db, cohort["role_name"])
            if orm_role is not None:
                if expired:
                    if list(getattr(orm_role, "scopes", []) or []) or list(
                        getattr(orm_role, "groups", []) or []
                    ):
                        orm_role.scopes = []
                        orm_role.groups = []
                        dirty = True
                    summary["revoked_roles"].append(cohort["role_name"])
                else:
                    expected_scopes = cohort_instructor_scopes(cohort)
                    if list(getattr(orm_role, "scopes", []) or []) != expected_scopes:
                        orm_role.scopes = list(expected_scopes)
                        dirty = True
                    expected_groups = [instructor_orm_group] if instructor_orm_group is not None else []
                    if list(getattr(orm_role, "groups", []) or []) != expected_groups:
                        orm_role.groups = expected_groups
                        dirty = True

    if dirty:
        app.db.commit()

    summary["removed_users"] = sorted(removed_users)

    # Immediately revoke Hub credentials (cookies/tokens/oauth codes) for all removed users.
    for uname in sorted(removed_users):
        cred_res = _revoke_user_credentials(app, uname, orm_module=orm_module)
        if cred_res["cookie_rotated"] or cred_res["tokens_deleted"] or cred_res["codes_deleted"]:
            summary["revoked_credentials"].append(uname)

    if stop_servers_on_revocation:
        users_to_stop = set(pending_map.keys()) | removed_users
        for uname in sorted(users_to_stop):
            retry_srvs = pending_map.get(uname, set())
            stopped, remaining = await _stop_user_servers(
                app,
                uname,
                retry_servers=retry_srvs,
                failed_spawners=failed_spawners,
            )
            summary["stopped_servers"].extend(stopped)
            if remaining:
                pending_map[uname] = remaining
            else:
                pending_map.pop(uname, None)

    if caller_pending_set is not None:
        caller_pending_set.clear()
        caller_pending_set.update(pending_map.keys())

    summary["pending_stop_users"] = sorted(pending_map.keys())

    if log is not None and (
        removed_users
        or summary["expired_cohorts"]
        or summary["deleted_cohorts"]
        or summary["pending_stop_users"]
    ):
        log.info(
            "teaching_cohorts reconciled expired=%s deleted=%s removed_users=%s stopped_servers=%d pending_stops=%s",
            summary["expired_cohorts"],
            summary["deleted_cohorts"],
            summary["removed_users"],
            len(summary["stopped_servers"]),
            summary["pending_stop_users"],
        )
    return summary


def reconcile_user_cohorts(
    db,
    orm_user,
    cohorts: list[dict],
    *,
    authenticator=None,
    now: datetime | None = None,
    orm_module=None,
    approval_cfg: dict | None = None,
    approval_store=None,
) -> dict:
    """Reconcile managed cohort group memberships for a single existing *orm_user*.

    Invoked on login (``post_auth_hook``) and spawn (``pre_spawn_hook``) so
    newly authenticated/approved users immediately receive their cohort group
    memberships without ever pre-creating synthetic ``orm.User`` rows.
    """
    if orm_user is None or db is None:
        return {"added_groups": [], "removed_groups": []}
    if orm_module is None:
        from jupyterhub import orm as orm_module  # type: ignore

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    norm_user = normalize_username(authenticator, orm_user.name)
    blocked = _blocked_usernames(authenticator)
    admins = _admin_usernames(authenticator)
    approval_enabled, approval_statuses, aaf_enabled = _load_approval_statuses(
        authenticator, approval_cfg, approval_store=approval_store
    )
    banned = {u for u, st in approval_statuses.items() if st == "banned"}
    eligible = _is_eligible_member(
        norm_user,
        excluded=blocked | banned,
        approval_enabled=approval_enabled,
        approval_statuses=approval_statuses,
        admins=admins,
        aaf_enabled=aaf_enabled,
    )

    added_groups: list[str] = []
    removed_groups: list[str] = []
    dirty = False

    for cohort in cohorts:
        name = cohort["name"]
        expired = is_cohort_expired(cohort, now=current)
        inst_set = {normalize_username(authenticator, u) for u in cohort["instructors"]}
        stu_set = {normalize_username(authenticator, u) for u in cohort["students"]}

        specs = (
            (cohort["instructor_group"], (not expired) and eligible and (norm_user in inst_set), {cohort["role_name"]}),
            (cohort["student_group"], (not expired) and eligible and (norm_user in stu_set), set()),
        )
        for group_name, should_belong, allowed_roles in specs:
            orm_group = orm_module.Group.find(db, group_name)
            if orm_group is None:
                if not should_belong:
                    continue
                orm_group = orm_module.Group(name=group_name)
                orm_group.properties = {
                    "managed_by": MANAGED_BY_VALUE,
                    "cohort": name,
                }
                db.add(orm_group)
                dirty = True
            else:
                _assert_group_ownership_and_roles(
                    orm_group,
                    expected_cohort=name,
                    allowed_role_names=allowed_roles,
                )

            present = any(
                normalize_username(authenticator, u.name) == norm_user
                for u in list(orm_group.users)
            )
            if should_belong and not present:
                orm_group.users.append(orm_user)
                added_groups.append(group_name)
                dirty = True
            elif not should_belong and present:
                for u in list(orm_group.users):
                    if normalize_username(authenticator, u.name) == norm_user:
                        orm_group.users.remove(u)
                removed_groups.append(group_name)
                dirty = True

    if dirty:
        db.commit()
    return {"added_groups": added_groups, "removed_groups": removed_groups}


def ensure_managed_cohort_groups(app, cohorts: list[dict], *, orm_module=None) -> None:
    """Create or verify ownership of managed cohort groups without creating users.

    Runs immediately after ``JupyterHub.init_groups()`` and before
    ``JupyterHub.init_roles()`` so ``load_roles`` binds to owned groups without
    ever pre-creating ``orm.User`` rows ahead of ``user_approval`` or mutating
    pre-existing unmanaged groups.
    """
    if orm_module is None:
        from jupyterhub import orm as orm_module  # type: ignore

    dirty = False
    for cohort in cohorts:
        name = cohort["name"]
        specs = (
            (cohort["instructor_group"], {cohort["role_name"]}),
            (cohort["student_group"], set()),
        )
        for group_name, allowed_role_names in specs:
            orm_group = orm_module.Group.find(app.db, group_name)
            if orm_group is None:
                orm_group = orm_module.Group(name=group_name)
                orm_group.properties = {
                    "managed_by": MANAGED_BY_VALUE,
                    "cohort": name,
                }
                app.db.add(orm_group)
                dirty = True
            else:
                _assert_group_ownership_and_roles(
                    orm_group,
                    expected_cohort=name,
                    allowed_role_names=allowed_role_names,
                )
    if dirty:
        app.db.commit()


def _install_hub_reconciler(
    cohorts: list[dict],
    *,
    reconcile_interval_seconds: int,
    stop_servers_on_revocation: bool,
    approval_cfg: dict | None = None,
    enabled: bool = True,
    hub_cls=None,
):
    if hub_cls is None:
        try:
            from jupyterhub.app import JupyterHub as hub_cls
        except ImportError:
            return False

    orig_init_groups = getattr(hub_cls, "init_groups", None)
    if enabled and callable(orig_init_groups):
        async def _init_groups_with_cohort_ownership(self, *args, **kwargs):
            result = await orig_init_groups(self, *args, **kwargs)
            ensure_managed_cohort_groups(self, cohorts)
            return result

        hub_cls.init_groups = _init_groups_with_cohort_ownership

    orig_init_spawners = getattr(hub_cls, "init_spawners", None)
    if callable(orig_init_spawners):
        async def _init_spawners_tracking(self, *args, **kwargs):
            self._teaching_cohorts_init_spawners_pending = True
            try:
                result = await orig_init_spawners(self, *args, **kwargs)
            finally:
                # If JupyterHub returned after timeout while user spawners are still
                # initializing, reflect that via per-user pending state; otherwise mark done.
                any_pending = any(
                    getattr(u, "spawn_pending", False) or getattr(u, "_spawn_pending", False)
                    for u in list(getattr(self, "users", {}).values())
                )
                self._teaching_cohorts_init_spawners_pending = any_pending
            return result

        hub_cls.init_spawners = _init_spawners_tracking

    orig_start = hub_cls.start
    task_started = False
    pending_stop_map: dict[str, set[str]] = {}
    failed_spawners: dict[tuple[str, str], object] = {}

    async def _start_with_cohort_reconcile(self, *args, **kwargs):
        nonlocal task_started
        # Reconcile AFTER init_blocked_users() and init_spawners() (including
        # user_approval grandfathering), and BEFORE serving any requests.
        # Do NOT swallow startup errors: fail closed if reconciliation fails.
        await reconcile_cohort_groups(
            self,
            cohorts if enabled else [],
            stop_servers_on_revocation=stop_servers_on_revocation,
            approval_cfg=approval_cfg,
            pending_stop_users=pending_stop_map,
            failed_spawners=failed_spawners,
        )

        # Schedule periodic reconciliation when enabled OR while disabled cleanup
        # still has pending server stops to retry.
        if not task_started and (enabled or pending_stop_map):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None
            if loop is not None:
                task_started = True

                async def _reconcile_loop():
                    while True:
                        await asyncio.sleep(reconcile_interval_seconds)
                        try:
                            await reconcile_cohort_groups(
                                self,
                                cohorts if enabled else [],
                                stop_servers_on_revocation=stop_servers_on_revocation,
                                approval_cfg=approval_cfg,
                                pending_stop_users=pending_stop_map,
                                failed_spawners=failed_spawners,
                            )
                            if not enabled and not pending_stop_map:
                                return
                        except Exception:
                            if getattr(self, "log", None) is not None:
                                self.log.exception(
                                    "teaching_cohorts periodic reconciliation failed"
                                )

                loop.create_task(_reconcile_loop())

        return await orig_start(self, *args, **kwargs)

    hub_cls.start = _start_with_cohort_reconcile
    return True


def _install_user_lifecycle_hooks(c, cohorts: list[dict], approval_cfg: dict) -> None:
    """Hook post_auth_hook and pre_spawn_hook to sync cohort memberships for existing users."""
    spawner_cfg = getattr(c, "Spawner", None)
    if spawner_cfg is not None:
        prev_pre_spawn = (
            spawner_cfg.get("pre_spawn_hook", None)
            if hasattr(spawner_cfg, "get")
            else getattr(spawner_cfg, "pre_spawn_hook", None)
        )
        if not callable(prev_pre_spawn):
            prev_pre_spawn = None

        async def _cohort_pre_spawn_hook(spawner):
            user = getattr(spawner, "user", None)
            orm_user = getattr(user, "orm_user", None) if user is not None else None
            db = getattr(spawner, "db", None)
            if db is None and user is not None:
                db = getattr(user, "db", None)
            auth = getattr(spawner, "authenticator", None)
            if auth is None and user is not None:
                auth = getattr(user, "authenticator", None)
            if db is not None and orm_user is not None:
                reconcile_user_cohorts(
                    db,
                    orm_user,
                    cohorts,
                    authenticator=auth,
                    approval_cfg=approval_cfg,
                )
            if prev_pre_spawn is not None:
                res = prev_pre_spawn(spawner)
                if inspect.isawaitable(res):
                    await res

        c.Spawner.pre_spawn_hook = _cohort_pre_spawn_hook

    auth_cfg = getattr(c, "Authenticator", None)
    if auth_cfg is not None:
        prev_post_auth = (
            auth_cfg.get("post_auth_hook", None)
            if hasattr(auth_cfg, "get")
            else getattr(auth_cfg, "post_auth_hook", None)
        )
        if not callable(prev_post_auth):
            prev_post_auth = None

        async def _cohort_post_auth_hook(authenticator, handler, authentication):
            if prev_post_auth is not None:
                authentication = prev_post_auth(authenticator, handler, authentication)
                if inspect.isawaitable(authentication):
                    authentication = await authentication
            if isinstance(authentication, dict):
                raw_name = authentication.get("name")
                db = getattr(handler, "db", None)
                if isinstance(raw_name, str) and raw_name.strip() and db is not None:
                    try:
                        from jupyterhub import orm as _orm

                        norm_name = normalize_username(authenticator, raw_name)
                        orm_user = _orm.User.find(db, norm_name)
                        if orm_user is not None:
                            reconcile_user_cohorts(
                                db,
                                orm_user,
                                cohorts,
                                authenticator=authenticator,
                                orm_module=_orm,
                                approval_cfg=approval_cfg,
                            )
                    except ImportError:
                        pass
            return authentication

        c.Authenticator.post_auth_hook = _cohort_post_auth_hook


def install(c, get_config, *, now: datetime | None = None, hub_cls=None):
    """Install scoped teaching cohort roles and reconciler on Hub config."""
    cfg = get_config("custom.teachingCohorts", {}) or {}
    if not isinstance(cfg, dict):
        raise ValueError("custom.teachingCohorts must be a mapping")
    enabled = cfg.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError(
            f"custom.teachingCohorts.enabled must be a boolean (got {enabled!r})"
        )

    approval_cfg = get_config("custom.userApproval", {}) or {}
    if not isinstance(approval_cfg, dict):
        approval_cfg = {}

    if not enabled:
        # P1-4: Even when disabled, register lightweight startup cleanup so
        # previously created managed_by="sciget-teaching-cohorts" groups are
        # emptied and revoked after an operator turns teachingCohorts off.
        _install_hub_reconciler(
            [],
            reconcile_interval_seconds=300,
            stop_servers_on_revocation=True,
            approval_cfg=approval_cfg,
            enabled=False,
            hub_cls=hub_cls,
        )
        return []

    if getattr(c.JupyterHub, "admin_access", False) is True:
        raise ValueError(
            "teachingCohorts must not be enabled when JupyterHub.admin_access is True"
        )
    c.JupyterHub.admin_access = False

    reconcile_interval = cfg.get("reconcileIntervalSeconds", 300)
    if (
        isinstance(reconcile_interval, bool)
        or not isinstance(reconcile_interval, int)
        or reconcile_interval <= 0
    ):
        raise ValueError(
            f"custom.teachingCohorts.reconcileIntervalSeconds must be a positive integer "
            f"(got {reconcile_interval!r})"
        )

    stop_on_revocation = cfg.get("stopServersOnRevocation", True)
    if not isinstance(stop_on_revocation, bool):
        raise ValueError(
            f"custom.teachingCohorts.stopServersOnRevocation must be a boolean "
            f"(got {stop_on_revocation!r})"
        )

    cohorts = parse_cohorts(cfg)
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    raw_groups = getattr(c.JupyterHub, "load_groups", None)
    existing_groups = dict(raw_groups) if isinstance(raw_groups, dict) else {}

    raw_roles = getattr(c.JupyterHub, "load_roles", None)
    existing_roles = list(raw_roles) if isinstance(raw_roles, (list, tuple)) else []
    existing_role_names = {
        role.get("name") for role in existing_roles if isinstance(role, dict) and role.get("name")
    }

    for cohort in cohorts:
        if cohort["role_name"] in existing_role_names:
            raise ValueError(
                f"Teaching cohort role {cohort['role_name']!r} collides with an existing load_roles entry"
            )
        for grp in (cohort["instructor_group"], cohort["student_group"]):
            if grp in existing_groups:
                raise ValueError(
                    f"Teaching cohort group {grp!r} collides with an existing load_groups entry"
                )

    updated_roles = list(existing_roles)
    for cohort in cohorts:
        expired = is_cohort_expired(cohort, now=current)
        if expired:
            updated_roles.append(
                {
                    "name": cohort["role_name"],
                    "description": f"Expired teaching cohort {cohort['name']} (access revoked)",
                    "scopes": [],
                    "groups": [],
                }
            )
        else:
            updated_roles.append(
                {
                    "name": cohort["role_name"],
                    "description": f"Scoped instructor access for teaching cohort {cohort['name']}",
                    "scopes": cohort_instructor_scopes(cohort),
                    "groups": [cohort["instructor_group"]],
                }
            )

    c.JupyterHub.load_roles = updated_roles

    _install_hub_reconciler(
        cohorts,
        reconcile_interval_seconds=reconcile_interval,
        stop_servers_on_revocation=stop_on_revocation,
        approval_cfg=approval_cfg,
        enabled=True,
        hub_cls=hub_cls,
    )
    _install_user_lifecycle_hooks(c, cohorts, approval_cfg)
    return cohorts
