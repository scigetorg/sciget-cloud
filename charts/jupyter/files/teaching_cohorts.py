"""Scoped teaching cohort groups, RBAC roles, and expiry reconciliation for JupyterHub.

Design invariants:
- Global ``JupyterHub.admin_access`` MUST remain ``False``.
- Each cohort ``<name>`` owns exactly two managed groups
  (``cohort-<name>-instructors`` and ``cohort-<name>-students``) and one
  scoped role (``cohort-<name>-instructor``).
- Instructors receive only ``admin-ui``, ``list:users!group=cohort-<name>-students``,
  ``servers!group=cohort-<name>-students``, and
  ``access:servers!group=cohort-<name>-students`` (plus
  ``admin:servers!group=cohort-<name>-students`` only when
  ``allowAdminServers: true``). Never ``admin:users``, ``groups``, ``tokens``,
  or global admin.
- Existing ``c.JupyterHub.load_roles`` and ``c.JupyterHub.load_groups`` entries
  are preserved (append/merge only).
- Because JupyterHub's ``load_groups`` is additive-only, ``reconcile_cohort_groups``
  reconciles membership (both additions and removals) strictly for the managed
  cohort groups, enforces ``expiresAt`` by emptying expired instructor groups
  and clearing expired cohort roles, and optionally stops active servers for
  revoked users.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import inspect
import re

COHORT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
FORBIDDEN_SCOPES = frozenset({"admin:users", "groups", "tokens", "admin", "read:roles"})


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
        raise ValueError(f"cohort expiresAt must be an ISO-8601 UTC string (got {type(value).__name__})")
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as err:
        raise ValueError(f"cohort expiresAt must be a valid ISO-8601 timestamp (got {value!r})") from err
    if parsed.tzinfo is None:
        raise ValueError(
            f"cohort expiresAt must include an explicit UTC timezone offset or 'Z' (got {value!r})"
        )
    return parsed.astimezone(timezone.utc)


def _validate_usernames(raw, field_name: str, cohort_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"teachingCohorts[{cohort_name!r}].{field_name} must be a list of usernames")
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


async def _stop_user_servers(app, username: str) -> list[tuple[str, str]]:
    stopped: list[tuple[str, str]] = []
    users = getattr(app, "users", None)
    if users is None:
        return stopped
    user = users.get(username)
    if user is None:
        return stopped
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
            if log is not None:
                log.exception(
                    "Failed to stop server %r for revoked cohort member %s",
                    server_name,
                    username,
                )
    return stopped


async def reconcile_cohort_groups(
    app,
    cohorts: list[dict],
    *,
    now: datetime | None = None,
    stop_servers_on_revocation: bool = True,
    orm_module=None,
) -> dict:
    """Reconcile managed cohort groups and roles in JupyterHub's database.

    Only ``cohort-<name>-instructors`` and ``cohort-<name>-students`` groups
    (and ``cohort-<name>-instructor`` roles) for configured cohorts are touched.
    Unmanaged groups and roles are never modified.
    """
    if orm_module is None:
        from jupyterhub import orm as orm_module  # type: ignore

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    log = getattr(app, "log", None)

    summary = {
        "groups": {},
        "expired_cohorts": [],
        "revoked_roles": [],
        "removed_users": [],
        "stopped_servers": [],
    }
    removed_users: set[str] = set()
    dirty = False

    for cohort in cohorts:
        name = cohort["name"]
        expired = is_cohort_expired(cohort, now=current)
        if expired:
            summary["expired_cohorts"].append(name)

        desired_by_group = (
            (cohort["instructor_group"], set() if expired else set(cohort["instructors"])),
            (cohort["student_group"], set(cohort["students"])),
        )

        instructor_orm_group = None
        for group_name, desired_members in desired_by_group:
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
                app.db.add(orm_group)
                dirty = True

            if group_name == cohort["instructor_group"]:
                instructor_orm_group = orm_group

            current_users = {u.name: u for u in list(orm_group.users)}
            removed: list[str] = []
            added: list[str] = []

            for uname in sorted(current_users):
                if uname not in desired_members:
                    orm_group.users.remove(current_users[uname])
                    removed.append(uname)
                    removed_users.add(uname)
                    dirty = True

            for uname in sorted(desired_members):
                if uname not in current_users:
                    orm_user = orm_module.User.find(app.db, uname)
                    if orm_user is None:
                        orm_user = orm_module.User(name=uname)
                        app.db.add(orm_user)
                    orm_group.users.append(orm_user)
                    added.append(uname)
                    dirty = True

            summary["groups"][group_name] = {
                "added": added,
                "removed": removed,
                "members": sorted(u.name for u in orm_group.users),
            }

        role_cls = getattr(orm_module, "Role", None)
        if role_cls is not None and hasattr(role_cls, "find"):
            orm_role = role_cls.find(app.db, cohort["role_name"])
            if orm_role is not None:
                if expired:
                    if list(getattr(orm_role, "scopes", []) or []) or list(getattr(orm_role, "groups", []) or []):
                        orm_role.scopes = []
                        orm_role.groups = []
                        dirty = True
                    summary["revoked_roles"].append(cohort["role_name"])
                else:
                    expected_scopes = cohort_instructor_scopes(cohort)
                    if list(getattr(orm_role, "scopes", []) or []) != expected_scopes:
                        orm_role.scopes = list(expected_scopes)
                        dirty = True
                    if instructor_orm_group is not None:
                        if list(getattr(orm_role, "groups", []) or []) != [instructor_orm_group]:
                            orm_role.groups = [instructor_orm_group]
                            dirty = True

    if dirty:
        app.db.commit()

    summary["removed_users"] = sorted(removed_users)
    if stop_servers_on_revocation and removed_users:
        for uname in sorted(removed_users):
            stopped = await _stop_user_servers(app, uname)
            summary["stopped_servers"].extend(stopped)

    if log is not None and (removed_users or summary["expired_cohorts"]):
        log.info(
            "teaching_cohorts reconciled expired=%s removed_users=%s stopped_servers=%d",
            summary["expired_cohorts"],
            summary["removed_users"],
            len(summary["stopped_servers"]),
        )
    return summary


def _install_hub_reconciler(
    cohorts: list[dict],
    *,
    reconcile_interval_seconds: int,
    stop_servers_on_revocation: bool,
    hub_cls=None,
):
    if hub_cls is None:
        try:
            from jupyterhub.app import JupyterHub as hub_cls
        except ImportError:
            return False

    orig_init_spawners = hub_cls.init_spawners
    task_started = False

    async def _init_spawners_with_cohort_reconcile(self, *args, **kwargs):
        nonlocal task_started
        result = await orig_init_spawners(self, *args, **kwargs)
        try:
            await reconcile_cohort_groups(
                self,
                cohorts,
                stop_servers_on_revocation=stop_servers_on_revocation,
            )
        except Exception:
            if getattr(self, "log", None) is not None:
                self.log.exception("teaching_cohorts startup reconciliation failed")

        if not task_started and reconcile_interval_seconds > 0 and any(
            c.get("expires_at") is not None for c in cohorts
        ):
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
                            )
                        except Exception:
                            if getattr(self, "log", None) is not None:
                                self.log.exception("teaching_cohorts periodic reconciliation failed")

                loop.create_task(_reconcile_loop())
        return result

    hub_cls.init_spawners = _init_spawners_with_cohort_reconcile
    return True


def install(c, get_config, *, now: datetime | None = None, hub_cls=None):
    """Install scoped teaching cohort groups, roles, and reconciler on Hub config."""
    cfg = get_config("custom.teachingCohorts", {}) or {}
    if not cfg.get("enabled"):
        return []

    if getattr(c.JupyterHub, "admin_access", False) is True:
        raise ValueError(
            "teachingCohorts must not be enabled when JupyterHub.admin_access is True"
        )
    c.JupyterHub.admin_access = False

    reconcile_interval = cfg.get("reconcileIntervalSeconds", 300)
    if isinstance(reconcile_interval, bool) or not isinstance(reconcile_interval, int) or reconcile_interval < 0:
        raise ValueError(
            f"custom.teachingCohorts.reconcileIntervalSeconds must be a non-negative integer "
            f"(got {reconcile_interval!r})"
        )

    stop_on_revocation = cfg.get("stopServersOnRevocation", True)
    if not isinstance(stop_on_revocation, bool):
        raise ValueError(
            f"custom.teachingCohorts.stopServersOnRevocation must be a boolean "
            f"(got {stop_on_revocation!r})"
        )

    cohorts = parse_cohorts(cfg)
    if not cohorts:
        return []

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    raw_groups = getattr(c.JupyterHub, "load_groups", None)
    existing_groups = dict(raw_groups) if isinstance(raw_groups, dict) else {}

    raw_roles = getattr(c.JupyterHub, "load_roles", None)
    existing_roles = list(raw_roles) if isinstance(raw_roles, (list, tuple)) else []
    managed_role_names = {cohort["role_name"] for cohort in cohorts}
    # Preserve every non-cohort role (user, prometheus, user-cull, OAuth roles, etc.).
    preserved_roles = [
        role for role in existing_roles if not (isinstance(role, dict) and role.get("name") in managed_role_names)
    ]

    for cohort in cohorts:
        expired = is_cohort_expired(cohort, now=current)
        existing_groups[cohort["student_group"]] = list(cohort["students"])
        if expired:
            existing_groups[cohort["instructor_group"]] = []
            preserved_roles.append(
                {
                    "name": cohort["role_name"],
                    "description": f"Expired teaching cohort {cohort['name']} (access revoked)",
                    "scopes": [],
                    "groups": [],
                }
            )
        else:
            existing_groups[cohort["instructor_group"]] = list(cohort["instructors"])
            preserved_roles.append(
                {
                    "name": cohort["role_name"],
                    "description": f"Scoped instructor access for teaching cohort {cohort['name']}",
                    "scopes": cohort_instructor_scopes(cohort),
                    "groups": [cohort["instructor_group"]],
                }
            )

    c.JupyterHub.load_groups = existing_groups
    c.JupyterHub.load_roles = preserved_roles

    _install_hub_reconciler(
        cohorts,
        reconcile_interval_seconds=reconcile_interval,
        stop_servers_on_revocation=stop_on_revocation,
        hub_cls=hub_cls,
    )
    return cohorts
