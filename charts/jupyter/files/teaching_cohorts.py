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
  and per-user reconciliation hooks into ``profile_list`` (before spawn form
  filtering), ``pre_spawn_hook``, and ``post_auth_hook`` so newly logged-in
  approved users receive cohort memberships before their spawn form renders.
- Even when ``teachingCohorts.enabled`` is ``false``, a lightweight startup
  cleanup hook clears any persisted ``managed_by == "sciget-teaching-cohorts"``
  groups and revokes/stops their removed members.
- Revocations (from periodic, startup, or login/spawn reconciliation, as well
  as blocked/banned users whose group memberships were already stripped by
  ``init_blocked_users()``) immediately rotate ``cookie_id`` and delete API
  tokens/OAuth codes, defer ``stop()`` safely while startup ``init_spawners()``
  polls are in flight, snapshot and restore ``KubeSpawner`` state (including
  ``pod_name``) across failed stop retries, and retry unconditionally until a
  stop succeeds without raising.
"""

from __future__ import annotations

import asyncio
import copy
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


def _revoke_orm_user_credentials(db, orm_user) -> dict:
    """Rotate cookie_id and delete API tokens & OAuth codes for *orm_user*."""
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
            if db is not None and hasattr(db, "delete"):
                db.delete(token)
            if isinstance(api_tokens, list) and token in api_tokens:
                api_tokens.remove(token)
            tokens_deleted += 1
            dirty = True

    codes_deleted = 0
    oauth_codes = getattr(orm_user, "oauth_codes", None)
    if oauth_codes is not None:
        for code in list(oauth_codes):
            if db is not None and hasattr(db, "delete"):
                db.delete(code)
            if isinstance(oauth_codes, list) and code in oauth_codes:
                oauth_codes.remove(code)
            codes_deleted += 1
            dirty = True

    if dirty and db is not None:
        db.commit()
    return {
        "cookie_rotated": hasattr(orm_user, "cookie_id"),
        "tokens_deleted": tokens_deleted,
        "codes_deleted": codes_deleted,
    }


def _revoke_user_credentials(app, username: str, *, orm_module=None, user=None) -> dict:
    """Rotate cookie_id and delete API tokens & OAuth codes immediately."""
    orm_user = getattr(user, "orm_user", None) if user is not None else None
    if orm_user is None:
        users = getattr(app, "users", None)
        if users is not None:
            hub_user = users.get(username)
            if hub_user is not None:
                orm_user = getattr(hub_user, "orm_user", None)
    db = getattr(app, "db", None)
    if orm_user is None and orm_module is not None and db is not None:
        orm_user = orm_module.User.find(db, username)
    return _revoke_orm_user_credentials(db, orm_user)


def _snapshot_spawner_state(spawner) -> dict:
    """Capture KubeSpawner state (including pod_name) before User.stop() clears it."""
    state: dict = {}
    if spawner is None:
        return state
    get_state = getattr(spawner, "get_state", None)
    if callable(get_state):
        try:
            raw = get_state()
            if isinstance(raw, dict):
                state = copy.deepcopy(raw)
        except Exception:
            state = {}
    pod_name = getattr(spawner, "pod_name", None)
    if pod_name and "pod_name" not in state:
        state["pod_name"] = pod_name
    return state


def _restore_spawner_state(spawner, saved_state: dict) -> None:
    """Restore snapshotted KubeSpawner state (including pod_name) prior to retry stop."""
    if spawner is None or not saved_state:
        return
    load_state = getattr(spawner, "load_state", None)
    if callable(load_state):
        load_state(copy.deepcopy(saved_state))
    if "pod_name" in saved_state and saved_state["pod_name"]:
        try:
            spawner.pod_name = saved_state["pod_name"]
        except Exception:
            pass


def _spawner_is_running_or_pending(spawner) -> bool:
    return bool(
        getattr(spawner, "active", False)
        or getattr(spawner, "ready", False)
        or getattr(spawner, "pending", False)
        or getattr(spawner, "server", None)
    )


def _has_active_startup_poll(app, user, spawner=None) -> bool:
    """Return True if Hub's startup init_spawners() poll is still in flight.

    IMPORTANT: Never access ``user.spawn_pending`` or ``user.spawner`` properties
    because real JupyterHub implicitly instantiates a fresh default ``""``
    spawner in ``user.spawners`` when those properties are read. Inspect
    ``user.spawners`` and ``user.__dict__`` directly instead (P1-2).
    """
    if getattr(app, "_teaching_cohorts_init_spawners_pending", False):
        return True
    if user is not None:
        user_dict = getattr(user, "__dict__", {})
        if user_dict.get("_spawn_pending", False):
            return True
    if spawner is not None and (
        getattr(spawner, "_spawn_pending", False)
        or getattr(spawner, "pending", False)
        or getattr(spawner, "_init_pending", False)
    ):
        return True
    if user is not None:
        for sp in list((getattr(user, "spawners", None) or {}).values()):
            if getattr(sp, "_init_pending", False) or getattr(sp, "_spawn_pending", False):
                return True
    return False


async def _stop_user_servers(
    app,
    username: str,
    *,
    user=None,
    retry_servers: set[str] | None = None,
    failed_spawners: dict[tuple[str, str], tuple[object, dict]] | None = None,
) -> tuple[list[tuple[str, str]], set[str]]:
    """Stop all active/retried servers for *username* safely.

    - Defers calling ``user.stop()`` whenever a startup ``init_spawners()``
      poll is still in flight (P2-1).
    - Snapshots ``spawner.get_state()`` (and ``pod_name``) BEFORE calling
      ``user.stop()`` so retries restore the original ``pod_name`` via
      ``spawner.load_state(saved_state)`` (P1-2).
    - Whenever ``(username, server_name)`` is in ``failed_spawners``, ALWAYS
      runs the cached ``(spawner, saved_state)`` retry FIRST (even if
      ``user.spawners`` contains a freshly instantiated default spawner).
    """
    stopped: list[tuple[str, str]] = []
    remaining: set[str] = set()
    retry_servers = set(retry_servers or ())
    if failed_spawners is None:
        failed_spawners = {}

    if user is None:
        users = getattr(app, "users", None)
        user = users.get(username) if users is not None else None
    log = getattr(app, "log", None)

    if user is None:
        return stopped, set(retry_servers)

    live_spawners = dict(getattr(user, "spawners", None) or {})
    target_servers: set[str] = set(retry_servers)
    for server_name, spawner in live_spawners.items():
        if _spawner_is_running_or_pending(spawner):
            target_servers.add(server_name)

    if _has_active_startup_poll(app, user) and not target_servers:
        return stopped, {""}

    for server_name in sorted(target_servers):
        cached_entry = failed_spawners.get((username, server_name))
        cached_spawner, saved_state = (cached_entry if cached_entry is not None else (None, {}))
        live_spawner = live_spawners.get(server_name)
        spawner = cached_spawner or live_spawner

        if _has_active_startup_poll(app, user, live_spawner or cached_spawner):
            if spawner is not None:
                snap = saved_state or _snapshot_spawner_state(spawner)
                failed_spawners[(username, server_name)] = (spawner, snap)
            remaining.add(server_name)
            continue

        if spawner is not None and not saved_state:
            saved_state = _snapshot_spawner_state(spawner)

        had_error = False

        # P1-2: Whenever a popped/orphaned cached failed (spawner, saved_state)
        # exists (i.e. cached_spawner is not the current live_spawner object),
        # ALWAYS restore saved_state and retry cached_spawner.stop(now=True) FIRST
        # even if a fresh default spawner was later placed in user.spawners!
        # When cached_spawner IS the still-live spawner (e.g. deferred during
        # init_spawners), fall through to live_spawner so user.stop() also cleans
        # up JupyterHub proxy routes and DB state.
        if cached_spawner is not None and cached_spawner is not live_spawner:
            _restore_spawner_state(cached_spawner, saved_state)
            if hasattr(cached_spawner, "stop") and callable(cached_spawner.stop):
                try:
                    res = cached_spawner.stop(now=True)
                    if inspect.isawaitable(res):
                        await res
                except TypeError:
                    try:
                        res = cached_spawner.stop()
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
            # P1-2: Once the orphaned cached retry succeeds, immediately pop it
            # from failed_spawners and clear cached_spawner/saved_state BEFORE
            # attempting to stop any replacement live spawner — so if the
            # replacement stop fails, failed_spawners records ONLY the
            # replacement (live_spawner, live_saved_state)!
            if not had_error:
                failed_spawners.pop((username, server_name), None)
                cached_spawner = None
                spawner = live_spawner
                saved_state = {}
                if live_spawner is not None and _spawner_is_running_or_pending(live_spawner):
                    live_snap = _snapshot_spawner_state(live_spawner)
                    saved_state = live_snap
                    try:
                        result = user.stop(server_name)
                        if inspect.isawaitable(result):
                            await result
                    except Exception:
                        had_error = True
                        failed_spawners[(username, server_name)] = (
                            live_spawner,
                            dict(live_snap),
                        )
                        if log is not None:
                            log.exception(
                                "Failed to stop live server %r for revoked user %s (will retry)",
                                server_name,
                                username,
                            )
        elif live_spawner is not None:
            if saved_state:
                _restore_spawner_state(live_spawner, saved_state)
            try:
                result = user.stop(server_name)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                had_error = True
                failed_spawners[(username, server_name)] = (live_spawner, dict(saved_state))
                if log is not None:
                    log.exception(
                        "Failed to stop server %r for revoked cohort member %s (will retry)",
                        server_name,
                        username,
                    )
        else:
            # No cached or live spawner object available, but server_name was queued for retry.
            if saved_state and hasattr(user, "spawners") and hasattr(user.spawners, "__getitem__"):
                try:
                    sp_for_retry = user.spawners[server_name]
                except Exception:
                    sp_for_retry = None
                if sp_for_retry is not None:
                    spawner = sp_for_retry
                    _restore_spawner_state(sp_for_retry, saved_state)
                    if hasattr(sp_for_retry, "stop") and callable(sp_for_retry.stop):
                        try:
                            res = sp_for_retry.stop(now=True)
                            if inspect.isawaitable(res):
                                await res
                        except TypeError:
                            try:
                                res = sp_for_retry.stop()
                                if inspect.isawaitable(res):
                                    await res
                            except Exception:
                                had_error = True
                                if log is not None:
                                    log.exception(
                                        "Retry restored spawner.stop() failed for %s/%r",
                                        username,
                                        server_name,
                                    )
                        except Exception:
                            had_error = True
                            if log is not None:
                                log.exception(
                                    "Retry restored spawner.stop(now=True) failed for %s/%r",
                                    username,
                                    server_name,
                                )
                else:
                    try:
                        result = user.stop(server_name)
                        if inspect.isawaitable(result):
                            await result
                    except Exception:
                        had_error = True
                        if log is not None:
                            log.exception(
                                "Retry user.stop(%r) failed for revoked user %s (will retry)",
                                server_name,
                                username,
                            )
            else:
                try:
                    result = user.stop(server_name)
                    if inspect.isawaitable(result):
                        await result
                except Exception:
                    had_error = True
                    if log is not None:
                        log.exception(
                            "Retry user.stop(%r) failed for revoked user %s (will retry)",
                            server_name,
                            username,
                        )

        post_spawner = (getattr(user, "spawners", None) or {}).get(server_name)
        still_running = (post_spawner is not None and _spawner_is_running_or_pending(post_spawner)) or (
            cached_spawner is not None and _spawner_is_running_or_pending(cached_spawner)
        )
        if had_error or still_running:
            remaining.add(server_name)
            if spawner is not None or saved_state:
                failed_spawners[(username, server_name)] = (spawner, dict(saved_state))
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


def _user_has_live_artifacts(app, username: str, *, orm_module=None) -> bool:
    """Return True if *username* still holds active/pending servers, tokens, or OAuth codes."""
    users = getattr(app, "users", None)
    hub_user = users.get(username) if users is not None else None
    if hub_user is not None:
        if _has_active_startup_poll(app, hub_user):
            return True
        for sp in list(getattr(hub_user, "spawners", {}).values()):
            if _spawner_is_running_or_pending(sp):
                return True
        orm_user = getattr(hub_user, "orm_user", None)
    else:
        orm_user = None
    db = getattr(app, "db", None)
    if orm_user is None and orm_module is not None and db is not None:
        orm_user = orm_module.User.find(db, username)
    if orm_user is not None:
        if list(getattr(orm_user, "api_tokens", None) or []):
            return True
        if list(getattr(orm_user, "oauth_codes", None) or []):
            return True
    return False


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
    failed_spawners: dict[tuple[str, str], tuple[object, dict]] | None = None,
    revoked_blocked_users: dict[str, str] | set[str] | None = None,
) -> dict:
    """Reconcile managed cohort groups and roles in JupyterHub's database."""
    if orm_module is None:
        from jupyterhub import orm as orm_module  # type: ignore

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    log = getattr(app, "log", None)
    if failed_spawners is None:
        failed_spawners = {}
    if isinstance(revoked_blocked_users, dict):
        rotated_blocked_cookies: dict[str, str] = revoked_blocked_users
    else:
        rotated_blocked_cookies = {}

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
    cohort_member_norms: set[str] = set()
    for cohort in cohorts:
        for raw_u in (*cohort["instructors"], *cohort["students"]):
            cohort_member_norms.add(normalize_username(app, raw_u))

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

    # 3. P1-3a & P1-3b: Sweep EVERY blocked/banned orm.User in Hub's DB (even
    # outside current cohort config and with 0 tokens/servers) so their
    # cookie_id is rotated at startup / upon becoming blocked/banned, while
    # tracking (username -> last_rotated_cookie_id) to avoid needless DB churn
    # on subsequent periodic ticks!
    blocked_or_banned_targets: set[str] = set()
    for uname in sorted(excluded):
        has_live = _user_has_live_artifacts(app, uname, orm_module=orm_module)
        orm_user = None
        users_map = getattr(app, "users", None)
        if users_map is not None:
            hub_u = users_map.get(uname)
            if hub_u is not None:
                orm_user = getattr(hub_u, "orm_user", None)
        if orm_user is None and getattr(app, "db", None) is not None:
            orm_user = orm_module.User.find(app.db, uname)
        cur_cookie = getattr(orm_user, "cookie_id", None) if orm_user is not None else None
        needs_cookie_rotation = orm_user is not None and (
            uname not in rotated_blocked_cookies or rotated_blocked_cookies.get(uname) != cur_cookie
        )
        if has_live or needs_cookie_rotation:
            blocked_or_banned_targets.add(uname)

    users_to_revoke = removed_users | blocked_or_banned_targets
    summary["removed_users"] = sorted(removed_users)

    for uname in sorted(users_to_revoke):
        cred_res = _revoke_user_credentials(app, uname, orm_module=orm_module)
        if cred_res["cookie_rotated"] or cred_res["tokens_deleted"] or cred_res["codes_deleted"]:
            summary["revoked_credentials"].append(uname)
        if uname in excluded:
            orm_user = orm_module.User.find(app.db, uname) if getattr(app, "db", None) is not None else None
            if orm_user is None and getattr(app, "users", None) is not None:
                hub_u = app.users.get(uname)
                orm_user = getattr(hub_u, "orm_user", None) if hub_u is not None else None
            if orm_user is not None and hasattr(orm_user, "cookie_id"):
                rotated_blocked_cookies[uname] = orm_user.cookie_id

    if stop_servers_on_revocation:
        users_to_stop = set(pending_map.keys()) | users_to_revoke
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

    for stale_u in list(rotated_blocked_cookies.keys()):
        if stale_u not in excluded:
            rotated_blocked_cookies.pop(stale_u, None)

    if caller_pending_set is not None:
        caller_pending_set.clear()
        caller_pending_set.update(pending_map.keys())

    summary["pending_stop_users"] = sorted(pending_map.keys())

    if log is not None and (
        removed_users
        or blocked_or_banned_targets
        or summary["expired_cohorts"]
        or summary["deleted_cohorts"]
        or summary["pending_stop_users"]
    ):
        log.info(
            "teaching_cohorts reconciled expired=%s deleted=%s removed_users=%s revoked_creds=%s stopped_servers=%d pending_stops=%s",
            summary["expired_cohorts"],
            summary["deleted_cohorts"],
            summary["removed_users"],
            summary["revoked_credentials"],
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
    user=None,
    pending_stop_map: dict[str, set[str]] | None = None,
    failed_spawners: dict[tuple[str, str], tuple[object, dict]] | None = None,
) -> dict:
    """Reconcile managed cohort group memberships for a single existing *orm_user*.

    If any membership is removed (expired/revoked/departed/blocked/banned),
    immediately rotates ``cookie_id``, deletes API tokens & OAuth codes, and
    enqueues any active/pending servers into *pending_stop_map* so revocation
    cannot be missed by subsequent periodic passes (P1-1).
    """
    if orm_user is None or db is None:
        return {"added_groups": [], "removed_groups": [], "credentials_revoked": False, "enqueued_servers": []}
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

    credentials_revoked = False
    enqueued_servers: list[str] = []
    if removed_groups:
        # P1-1: Never drop DB membership silently without also revoking credentials
        # and tracking active servers for stop!
        cred_res = _revoke_orm_user_credentials(db, orm_user)
        credentials_revoked = bool(
            cred_res["cookie_rotated"] or cred_res["tokens_deleted"] or cred_res["codes_deleted"]
        )
        if user is not None:
            for srv_name, sp in list(getattr(user, "spawners", {}).items()):
                if _spawner_is_running_or_pending(sp):
                    enqueued_servers.append(srv_name)
                    if pending_stop_map is not None:
                        pending_stop_map.setdefault(orm_user.name, set()).add(srv_name)
                    if failed_spawners is not None and (orm_user.name, srv_name) not in failed_spawners:
                        failed_spawners[(orm_user.name, srv_name)] = (sp, _snapshot_spawner_state(sp))

    return {
        "added_groups": added_groups,
        "removed_groups": removed_groups,
        "credentials_revoked": credentials_revoked,
        "enqueued_servers": sorted(enqueued_servers),
    }


async def reconcile_user_cohorts_async(
    db,
    orm_user,
    cohorts: list[dict],
    *,
    authenticator=None,
    now: datetime | None = None,
    orm_module=None,
    approval_cfg: dict | None = None,
    approval_store=None,
    user=None,
    app=None,
    stop_servers_on_revocation: bool = True,
    pending_stop_map: dict[str, set[str]] | None = None,
    failed_spawners: dict[tuple[str, str], tuple[object, dict]] | None = None,
) -> dict:
    """Async wrapper for ``reconcile_user_cohorts`` that also stops revoked servers immediately."""
    if pending_stop_map is None:
        pending_stop_map = {}
    if failed_spawners is None:
        failed_spawners = {}

    res = reconcile_user_cohorts(
        db,
        orm_user,
        cohorts,
        authenticator=authenticator,
        now=now,
        orm_module=orm_module,
        approval_cfg=approval_cfg,
        approval_store=approval_store,
        user=user,
        pending_stop_map=pending_stop_map,
        failed_spawners=failed_spawners,
    )
    stopped: list[tuple[str, str]] = []
    if res["removed_groups"] and stop_servers_on_revocation and orm_user is not None:
        retry_srvs = pending_stop_map.get(orm_user.name, set())
        stopped, remaining = await _stop_user_servers(
            app,
            orm_user.name,
            user=user,
            retry_servers=retry_srvs,
            failed_spawners=failed_spawners,
        )
        if remaining:
            pending_stop_map[orm_user.name] = remaining
        else:
            pending_stop_map.pop(orm_user.name, None)
    res["stopped_servers"] = stopped
    res["pending_stop_users"] = sorted(pending_stop_map.keys())
    return res


def ensure_managed_cohort_groups(app, cohorts: list[dict], *, orm_module=None) -> None:
    """Create or verify ownership of managed cohort groups without creating users."""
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


def _users_have_pending_spawner_poll(app) -> bool:
    """Inspect user.spawners directly without ever touching user.spawn_pending."""
    for u in list((getattr(app, "users", None) or {}).values()):
        user_dict = getattr(u, "__dict__", {})
        if user_dict.get("_spawn_pending", False):
            return True
        for sp in list((getattr(u, "spawners", None) or {}).values()):
            if getattr(sp, "_init_pending", False) or getattr(sp, "_spawn_pending", False):
                return True
    return False


def _snapshot_blocked_orm_spawner_states(
    app,
    excluded: set[str],
    *,
    orm_module=None,
) -> dict[tuple[str, str], dict]:
    """Snapshot persisted orm_spawner.state for blocked/banned users BEFORE init_spawners()."""
    if orm_module is None:
        try:
            from jupyterhub import orm as orm_module  # type: ignore
        except ImportError:
            return {}
    db = getattr(app, "db", None)
    if db is None:
        return {}
    snapshots: dict[tuple[str, str], dict] = {}
    for uname in sorted(excluded):
        orm_user = orm_module.User.find(db, uname)
        if orm_user is None:
            continue
        orm_spawners = getattr(orm_user, "orm_spawners", None)
        if isinstance(orm_spawners, dict):
            spawner_iter = orm_spawners.items()
        elif isinstance(orm_spawners, (list, tuple)):
            spawner_iter = ((getattr(s, "name", ""), s) for s in orm_spawners)
        else:
            spawner_iter = ()
        for srv_name, orm_sp in spawner_iter:
            raw_state = getattr(orm_sp, "state", None)
            if isinstance(raw_state, dict) and raw_state:
                snapshots[(orm_user.name, str(srv_name or ""))] = copy.deepcopy(raw_state)
    return snapshots


async def run_init_spawners_with_blocked_snapshot(
    app,
    orig_init_spawners,
    *,
    approval_cfg: dict | None,
    shared_state: dict,
    orm_module=None,
    approval_store=None,
    args=(),
    kwargs=None,
):
    """Wrap Hub init_spawners() to preserve blocked/banned KubeSpawner state across stop failures (P1-3a)."""
    kwargs = dict(kwargs or {})
    blocked = _blocked_usernames(app)
    _, approval_statuses, _ = _load_approval_statuses(
        app, approval_cfg, approval_store=approval_store
    )
    banned = {u for u, st in approval_statuses.items() if st == "banned"}
    excluded = blocked | banned

    pre_init_states = _snapshot_blocked_orm_spawner_states(app, excluded, orm_module=orm_module)

    # Guard user.stop() on blocked/banned users during orig_init_spawners so any
    # failed stop immediately captures (spawner, saved_state) before clear_state() wipes pod_name!
    # Also temporarily wrap jupyterhub.user.User.stop when available so lazily
    # instantiated User wrappers created during init_spawners() are covered too.
    wrapped_users: list[tuple[object, object]] = []
    wrapped_user_cls = None
    orig_user_cls_stop = None
    try:
        from jupyterhub.user import User as _JHUser  # type: ignore

        if callable(getattr(_JHUser, "stop", None)):
            wrapped_user_cls = _JHUser
            orig_user_cls_stop = _JHUser.stop

            async def _cls_guarded_stop(self, server_name="", *stop_args, **stop_kwargs):
                uname = getattr(self, "name", "")
                norm_u = normalize_username(app, uname)
                if norm_u not in excluded and uname not in excluded:
                    res = orig_user_cls_stop(self, server_name, *stop_args, **stop_kwargs)
                    if inspect.isawaitable(res):
                        return await res
                    return res
                sp = (getattr(self, "spawners", None) or {}).get(server_name)
                snap = _snapshot_spawner_state(sp)
                if not snap and (uname, server_name) in pre_init_states:
                    snap = copy.deepcopy(pre_init_states[(uname, server_name)])
                try:
                    res = orig_user_cls_stop(self, server_name, *stop_args, **stop_kwargs)
                    if inspect.isawaitable(res):
                        return await res
                    return res
                except Exception:
                    if sp is not None or snap:
                        shared_state["failed_spawners"][(uname, server_name)] = (sp, dict(snap))
                    shared_state["pending_stop_map"].setdefault(uname, set()).add(server_name)
                    raise

            _JHUser.stop = _cls_guarded_stop
    except ImportError:
        pass

    users_map = getattr(app, "users", None)
    if users_map is not None:
        for uname in sorted(excluded):
            hub_user = users_map.get(uname)
            if hub_user is None or not callable(getattr(hub_user, "stop", None)):
                continue
            if wrapped_user_cls is not None and isinstance(hub_user, wrapped_user_cls):
                continue
            orig_stop = hub_user.stop

            async def _guarded_stop(
                server_name="",
                *,
                _hub_user=hub_user,
                _orig_stop=orig_stop,
                _uname=hub_user.name,
            ):
                sp = (getattr(_hub_user, "spawners", None) or {}).get(server_name)
                snap = _snapshot_spawner_state(sp)
                if not snap and (_uname, server_name) in pre_init_states:
                    snap = copy.deepcopy(pre_init_states[(_uname, server_name)])
                try:
                    res = _orig_stop(server_name)
                    if inspect.isawaitable(res):
                        return await res
                    return res
                except Exception:
                    if sp is not None or snap:
                        shared_state["failed_spawners"][(_uname, server_name)] = (sp, dict(snap))
                    shared_state["pending_stop_map"].setdefault(_uname, set()).add(server_name)
                    raise

            hub_user.stop = _guarded_stop
            wrapped_users.append((hub_user, orig_stop))

    app._teaching_cohorts_init_spawners_pending = True
    try:
        result = await orig_init_spawners(app, *args, **kwargs)
    finally:
        if wrapped_user_cls is not None and orig_user_cls_stop is not None:
            wrapped_user_cls.stop = orig_user_cls_stop
        for hub_user, orig_stop in wrapped_users:
            hub_user.stop = orig_stop
        # If any pre-init blocked spawner failed to clear cleanly or left a live spawner, preserve its snapshot.
        for (uname, srv_name), snap in pre_init_states.items():
            if (uname, srv_name) in shared_state["failed_spawners"]:
                sp_obj, existing_snap = shared_state["failed_spawners"][(uname, srv_name)]
                if not existing_snap and snap:
                    shared_state["failed_spawners"][(uname, srv_name)] = (sp_obj, copy.deepcopy(snap))
            elif users_map is not None:
                hub_user = users_map.get(uname)
                sp_live = (getattr(hub_user, "spawners", None) or {}).get(srv_name) if hub_user else None
                if sp_live is not None and _spawner_is_running_or_pending(sp_live):
                    shared_state["failed_spawners"][(uname, srv_name)] = (sp_live, copy.deepcopy(snap))
                    shared_state["pending_stop_map"].setdefault(uname, set()).add(srv_name)
        app._teaching_cohorts_init_spawners_pending = _users_have_pending_spawner_poll(app)
    return result


def _install_hub_reconciler(
    cohorts: list[dict],
    *,
    reconcile_interval_seconds: int,
    stop_servers_on_revocation: bool,
    approval_cfg: dict | None = None,
    enabled: bool = True,
    shared_state: dict | None = None,
    hub_cls=None,
):
    if hub_cls is None:
        try:
            from jupyterhub.app import JupyterHub as hub_cls
        except ImportError:
            return False

    if shared_state is None:
        shared_state = {
            "pending_stop_map": {},
            "failed_spawners": {},
            "revoked_blocked": {},
            "app": None,
        }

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
            return await run_init_spawners_with_blocked_snapshot(
                self,
                orig_init_spawners,
                approval_cfg=approval_cfg,
                shared_state=shared_state,
                args=args,
                kwargs=kwargs,
            )

        hub_cls.init_spawners = _init_spawners_tracking

    orig_start = hub_cls.start
    task_started = False

    async def _start_with_cohort_reconcile(self, *args, **kwargs):
        nonlocal task_started
        shared_state["app"] = self
        await reconcile_cohort_groups(
            self,
            cohorts if enabled else [],
            stop_servers_on_revocation=stop_servers_on_revocation,
            approval_cfg=approval_cfg,
            pending_stop_users=shared_state["pending_stop_map"],
            failed_spawners=shared_state["failed_spawners"],
            revoked_blocked_users=shared_state["revoked_blocked"],
        )

        if not task_started and (enabled or shared_state["pending_stop_map"]):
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
                            self._teaching_cohorts_init_spawners_pending = _users_have_pending_spawner_poll(self)
                            await reconcile_cohort_groups(
                                self,
                                cohorts if enabled else [],
                                stop_servers_on_revocation=stop_servers_on_revocation,
                                approval_cfg=approval_cfg,
                                pending_stop_users=shared_state["pending_stop_map"],
                                failed_spawners=shared_state["failed_spawners"],
                                revoked_blocked_users=shared_state["revoked_blocked"],
                            )
                            if not enabled and not shared_state["pending_stop_map"]:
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


def _spawner_context(spawner):
    user = getattr(spawner, "user", None)
    orm_user = getattr(user, "orm_user", None) if user is not None else None
    db = getattr(spawner, "db", None)
    if db is None and user is not None:
        db = getattr(user, "db", None)
    auth = getattr(spawner, "authenticator", None)
    if auth is None and user is not None:
        auth = getattr(user, "authenticator", None)
    return user, orm_user, db, auth


def _install_user_lifecycle_hooks(
    c,
    cohorts: list[dict],
    approval_cfg: dict,
    *,
    stop_servers_on_revocation: bool,
    shared_state: dict,
) -> None:
    """Hook profile_list, pre_spawn_hook, and post_auth_hook to sync cohort memberships.

    Because ``teaching-cohorts`` runs after ``profile-access`` in extraConfig,
    wrapping ``c.KubeSpawner.profile_list`` ensures a brand-new user's cohort
    memberships are reconciled AFTER Hub inserts their ``orm.User`` row and
    BEFORE ``profile_access`` filters their spawn form (P2-2).
    """
    kube_cfg = getattr(c, "KubeSpawner", None)
    if kube_cfg is not None:
        prev_profile_list = getattr(kube_cfg, "profile_list", None)
        if callable(prev_profile_list) or isinstance(prev_profile_list, list):
            async def _cohort_profile_list(spawner):
                user, orm_user, db, auth = _spawner_context(spawner)
                if db is not None and orm_user is not None:
                    await reconcile_user_cohorts_async(
                        db,
                        orm_user,
                        cohorts,
                        authenticator=auth,
                        approval_cfg=approval_cfg,
                        user=user,
                        app=shared_state.get("app"),
                        stop_servers_on_revocation=stop_servers_on_revocation,
                        pending_stop_map=shared_state["pending_stop_map"],
                        failed_spawners=shared_state["failed_spawners"],
                    )
                if callable(prev_profile_list):
                    res = prev_profile_list(spawner)
                    if inspect.isawaitable(res):
                        return await res
                    return res
                return list(prev_profile_list)

            c.KubeSpawner.profile_list = _cohort_profile_list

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
            user, orm_user, db, auth = _spawner_context(spawner)
            if db is not None and orm_user is not None:
                await reconcile_user_cohorts_async(
                    db,
                    orm_user,
                    cohorts,
                    authenticator=auth,
                    approval_cfg=approval_cfg,
                    user=user,
                    app=shared_state.get("app"),
                    stop_servers_on_revocation=stop_servers_on_revocation,
                    pending_stop_map=shared_state["pending_stop_map"],
                    failed_spawners=shared_state["failed_spawners"],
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
                            app = shared_state.get("app")
                            hub_user = None
                            if app is not None and getattr(app, "users", None) is not None:
                                hub_user = app.users.get(orm_user.name)
                            elif hasattr(handler, "users") and getattr(handler, "users", None) is not None:
                                hub_user = handler.users.get(orm_user.name)
                            await reconcile_user_cohorts_async(
                                db,
                                orm_user,
                                cohorts,
                                authenticator=authenticator,
                                orm_module=_orm,
                                approval_cfg=approval_cfg,
                                user=hub_user,
                                app=app,
                                stop_servers_on_revocation=stop_servers_on_revocation,
                                pending_stop_map=shared_state["pending_stop_map"],
                                failed_spawners=shared_state["failed_spawners"],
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

    shared_state = {
        "pending_stop_map": {},
        "failed_spawners": {},
        "revoked_blocked": {},
        "app": None,
    }

    if not enabled:
        _install_hub_reconciler(
            [],
            reconcile_interval_seconds=300,
            stop_servers_on_revocation=True,
            approval_cfg=approval_cfg,
            enabled=False,
            shared_state=shared_state,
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
        shared_state=shared_state,
        hub_cls=hub_cls,
    )
    _install_user_lifecycle_hooks(
        c,
        cohorts,
        approval_cfg,
        stop_servers_on_revocation=stop_on_revocation,
        shared_state=shared_state,
    )
    return cohorts
