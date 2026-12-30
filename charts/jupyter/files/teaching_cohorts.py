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
- Cohort members are NOT pre-populated via ``c.JupyterHub.load_groups`` so
  JupyterHub's ``init_groups()`` never pre-creates unapproved ``orm.User``
  accounts before ``user_approval`` grandfathering runs.
- Startup reconciliation runs before ``JupyterHub.start`` serves requests
  (failing fast on errors), normalizes usernames via the Hub authenticator,
  excludes blocked and banned users, cleans up deleted cohorts, clears BOTH
  instructor and student groups on expiry, and retains failed server-stop
  revocations in a pending retry set for subsequent periodic reconciliation.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import inspect
import os
import re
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


def normalize_username(app, username: str) -> str:
    """Normalize *username* using the Hub authenticator when available."""
    authenticator = getattr(app, "authenticator", None)
    normalizer = getattr(authenticator, "normalize_username", None)
    if callable(normalizer):
        normalized = normalizer(username)
        if isinstance(normalized, str) and normalized.strip():
            return normalized.strip()
    return username.strip().lower()


def _blocked_usernames(app) -> set[str]:
    authenticator = getattr(app, "authenticator", None)
    raw = getattr(authenticator, "blocked_users", None) or ()
    return {
        normalize_username(app, u)
        for u in raw
        if isinstance(u, str) and u.strip()
    }


def _admin_usernames(app) -> set[str]:
    authenticator = getattr(app, "authenticator", None)
    raw = getattr(authenticator, "admin_users", None) or ()
    return {
        normalize_username(app, u)
        for u in raw
        if isinstance(u, str) and u.strip()
    }


def _load_approval_statuses(app, approval_cfg: dict | None, approval_store=None) -> tuple[bool, dict[str, str], bool]:
    """Return ``(enabled, statuses_by_normalized_username, aaf_enabled)``."""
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
                statuses[normalize_username(app, uname)] = status
        return True, statuses, aaf_enabled

    db_path = str(cfg.get("databasePath") or "").strip()
    if not db_path:
        raise RuntimeError(
            "userApproval.enabled is true but userApproval.databasePath is not configured"
        )
    if not os.path.exists(db_path):
        # Approval DB not yet initialized; treat no non-AAF/non-admin users as approved yet.
        return True, statuses, aaf_enabled

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = conn.execute("SELECT username, status FROM users").fetchall()
    finally:
        conn.close()
    for uname, status in rows:
        if isinstance(uname, str) and uname.strip() and isinstance(status, str):
            statuses[normalize_username(app, uname)] = status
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


def _has_active_server(user) -> bool:
    for spawner in list(getattr(user, "spawners", {}).values()):
        if (
            getattr(spawner, "active", False)
            or getattr(spawner, "ready", False)
            or getattr(spawner, "pending", False)
            or getattr(spawner, "server", None)
        ):
            return True
    return False


async def _stop_user_servers(app, username: str) -> tuple[list[tuple[str, str]], bool]:
    """Stop all active servers for *username*.

    Returns ``(stopped_servers, failed)`` where ``failed`` is True if any stop
    raised an exception or left a server active (requiring retry).
    """
    stopped: list[tuple[str, str]] = []
    failed = False
    users = getattr(app, "users", None)
    if users is None:
        return stopped, False
    user = users.get(username)
    if user is None:
        return stopped, False
    log = getattr(app, "log", None)
    for server_name, spawner in list(getattr(user, "spawners", {}).items()):
        if not (
            getattr(spawner, "active", False)
            or getattr(spawner, "ready", False)
            or getattr(spawner, "pending", False)
            or getattr(spawner, "server", None)
        ):
            continue
        try:
            result = user.stop(server_name)
            if inspect.isawaitable(result):
                await result
            stopped.append((username, server_name))
        except Exception:
            failed = True
            if log is not None:
                log.exception(
                    "Failed to stop server %r for revoked cohort member %s (will retry)",
                    server_name,
                    username,
                )
    if not failed and _has_active_server(user):
        failed = True
    return stopped, failed


async def reconcile_cohort_groups(
    app,
    cohorts: list[dict],
    *,
    now: datetime | None = None,
    stop_servers_on_revocation: bool = True,
    orm_module=None,
    approval_cfg: dict | None = None,
    approval_store=None,
    pending_stop_users: set[str] | None = None,
) -> dict:
    """Reconcile managed cohort groups and roles in JupyterHub's database.

    - Only groups tagged with ``properties["managed_by"] == "sciget-teaching-cohorts"``
      are touched. Existing groups without that ownership tag or with unexpected
      role bindings fail closed with ``RuntimeError``.
    - Blocked and banned users are normalized and excluded from every managed
      group (and removed if present).
    - Expired cohorts clear BOTH instructor and student groups and revoke their
      instructor role.
    - Deleted cohorts (persisted managed groups whose cohort is no longer in
      *cohorts*) have all members removed and their instructor role cleared.
    - When ``user_approval`` is enabled, unapproved accounts are never created
      as new ``orm.User`` rows and never added to cohort groups.
    - Any failed server stop is retained in *pending_stop_users* and retried on
      subsequent passes.
    """
    if orm_module is None:
        from jupyterhub import orm as orm_module  # type: ignore

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    log = getattr(app, "log", None)
    if pending_stop_users is None:
        pending_stop_users = set()

    blocked = _blocked_usernames(app)
    admins = _admin_usernames(app)
    approval_enabled, approval_statuses, aaf_enabled = _load_approval_statuses(
        app, approval_cfg, approval_store=approval_store
    )
    banned = {u for u, st in approval_statuses.items() if st == "banned"}
    excluded = blocked | banned

    def _is_eligible_for_membership(norm_user: str) -> bool:
        if norm_user in excluded:
            return False
        if not approval_enabled:
            return True
        if norm_user in admins:
            return True
        if aaf_enabled and "@" in norm_user:
            return True
        return approval_statuses.get(norm_user) == "approved"

    summary = {
        "groups": {},
        "expired_cohorts": [],
        "deleted_cohorts": [],
        "revoked_roles": [],
        "removed_users": [],
        "stopped_servers": [],
        "pending_stop_users": [],
    }
    removed_users: set[str] = set()
    dirty = False

    configured_cohort_names = {cohort["name"] for cohort in cohorts}
    role_cls = getattr(orm_module, "Role", None)

    # 1. Clean up any persisted managed groups belonging to deleted cohorts.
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
            # Clear BOTH instructor and student groups on expiry so student GPU
            # and shared workspace entitlements cannot outlive the cohort.
            desired_instructors: set[str] = set()
            desired_students: set[str] = set()
        else:
            desired_instructors = {
                u
                for u in (normalize_username(app, raw) for raw in cohort["instructors"])
                if _is_eligible_for_membership(u)
            }
            desired_students = {
                u
                for u in (normalize_username(app, raw) for raw in cohort["students"])
                if _is_eligible_for_membership(u)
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
                    orm_user = orm_module.User.find(app.db, norm_uname)
                    if orm_user is None:
                        if approval_enabled:
                            # Never pre-create User rows while userApproval is active.
                            continue
                        orm_user = orm_module.User(name=norm_uname)
                        app.db.add(orm_user)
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
    if stop_servers_on_revocation:
        users_to_stop = set(pending_stop_users) | removed_users
        for uname in sorted(users_to_stop):
            stopped, failed = await _stop_user_servers(app, uname)
            summary["stopped_servers"].extend(stopped)
            if failed:
                pending_stop_users.add(uname)
            else:
                pending_stop_users.discard(uname)
    summary["pending_stop_users"] = sorted(pending_stop_users)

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
    hub_cls=None,
):
    if hub_cls is None:
        try:
            from jupyterhub.app import JupyterHub as hub_cls
        except ImportError:
            return False

    orig_init_groups = getattr(hub_cls, "init_groups", None)
    if callable(orig_init_groups):
        async def _init_groups_with_cohort_ownership(self, *args, **kwargs):
            result = await orig_init_groups(self, *args, **kwargs)
            ensure_managed_cohort_groups(self, cohorts)
            return result

        hub_cls.init_groups = _init_groups_with_cohort_ownership

    orig_start = hub_cls.start
    task_started = False
    pending_stop_users: set[str] = set()

    async def _start_with_cohort_reconcile(self, *args, **kwargs):
        nonlocal task_started
        # Reconcile AFTER init_blocked_users() and init_spawners() (including
        # user_approval grandfathering), and BEFORE serving any requests.
        # Do NOT swallow startup errors: fail closed if reconciliation fails.
        await reconcile_cohort_groups(
            self,
            cohorts,
            stop_servers_on_revocation=stop_servers_on_revocation,
            approval_cfg=approval_cfg,
            pending_stop_users=pending_stop_users,
        )

        if not task_started:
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
                                cohorts,
                                stop_servers_on_revocation=stop_servers_on_revocation,
                                approval_cfg=approval_cfg,
                                pending_stop_users=pending_stop_users,
                            )
                        except Exception:
                            if getattr(self, "log", None) is not None:
                                self.log.exception(
                                    "teaching_cohorts periodic reconciliation failed"
                                )

                loop.create_task(_reconcile_loop())

        return await orig_start(self, *args, **kwargs)

    hub_cls.start = _start_with_cohort_reconcile
    return True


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
    if not enabled:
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

    # Fail closed on any role or static load_groups collision rather than overwriting.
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

    # Do NOT pre-populate cohort members in c.JupyterHub.load_groups so
    # init_groups() never creates unapproved orm.User rows ahead of user_approval.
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

    approval_cfg = get_config("custom.userApproval", {}) or {}
    _install_hub_reconciler(
        cohorts,
        reconcile_interval_seconds=reconcile_interval,
        stop_servers_on_revocation=stop_on_revocation,
        approval_cfg=approval_cfg if isinstance(approval_cfg, dict) else {},
        hub_cls=hub_cls,
    )
    return cohorts
