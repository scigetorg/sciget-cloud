"""Manual access approval for SciGet / JupyterHub.

External identity providers (GitHub and opt-in ORCID) handle authentication.
This module adds a separate, durable authorization decision before a non-admin
user can start a server or authorize external Hub OAuth2 services.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import quote, urlencode


VALID_STATUSES = {"unapproved", "pending", "approved", "rejected", "banned"}
VALID_ACTIONS = {"approve", "reject", "ban", "unban"}
VALID_PROVIDERS = {"github", "orcid", "oauth"}
LEGACY_CLAIMABLE_PROVIDERS = {"github", "oauth"}
LEGACY_PROVIDER = "legacy"
ORCID_ID_RE = re.compile(r"^[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9X]$", re.ASCII)


def _normalize_optional_text(value):
    """Strip Unicode whitespace and collapse empty/blank strings to None."""
    if value is None:
        return None
    cleaned = str(value).strip()
    return cleaned or None


def _strict_bool(mapping, key, default=False, *, label=None):
    """Read a boolean config flag without truthy string coercion."""
    if key not in mapping or mapping[key] is None:
        return default
    value = mapping[key]
    if not isinstance(value, bool):
        name = label or key
        raise RuntimeError(
            f"{name} must be a boolean (got {type(value).__name__}: {value!r})"
        )
    return value


def resolve_legacy_provider(
    configured_authenticator,
    explicit_legacy=None,
    *,
    github_cls=None,
    generic_cls=None,
):
    """Authoritatively resolve the single legacy provider for migrating legacy rows.

    Returns 'github' or 'oauth' only when explicitly configured or unambiguously
    identified from the Hub's configured authenticator; returns None (fail closed)
    when unset, empty, or unrecognized.
    """
    if explicit_legacy is not None and str(explicit_legacy).strip():
        normalized = str(explicit_legacy).strip().lower()
        if normalized not in LEGACY_CLAIMABLE_PROVIDERS:
            raise RuntimeError(
                f"custom.userApproval.legacyProvider must be 'github' or 'oauth' (got {explicit_legacy!r})"
            )
        return normalized

    if isinstance(configured_authenticator, type):
        distinct_classes = (
            github_cls is not None
            and generic_cls is not None
            and github_cls is not generic_cls
        )
        if distinct_classes:
            if issubclass(configured_authenticator, github_cls):
                return "github"
            if issubclass(configured_authenticator, generic_cls):
                return "oauth"
        elif github_cls is not None and generic_cls is None:
            if issubclass(configured_authenticator, github_cls):
                return "github"
        elif generic_cls is not None and github_cls is None:
            if issubclass(configured_authenticator, generic_cls):
                return "oauth"
        mro_names = {cls.__name__ for cls in configured_authenticator.__mro__}
        if "GitHubOAuthenticator" in mro_names:
            return "github"
        if "GenericOAuthenticator" in mro_names:
            return "oauth"
        return None

    if isinstance(configured_authenticator, str):
        raw = configured_authenticator.strip()
        if not raw:
            return None
        lower = raw.lower()
        if (
            lower == "github"
            or raw == "GitHubOAuthenticator"
            or raw.endswith(".GitHubOAuthenticator")
        ):
            return "github"
        if (
            lower in {"generic", "generic-oauth", "oauth"}
            or raw == "GenericOAuthenticator"
            or raw.endswith(".GenericOAuthenticator")
        ):
            return "oauth"
        return None

    return None


def _orcid_check_digit(digits_15):
    total = 0
    for ch in digits_15:
        total = (total + int(ch)) * 2
    remainder = total % 11
    result = (12 - remainder) % 11
    return "X" if result == 10 else str(result)


def is_valid_orcid_id(value):
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not ORCID_ID_RE.fullmatch(cleaned):
        return False
    digits = cleaned.replace("-", "")
    return digits[15] == _orcid_check_digit(digits[:15])


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_username(username):
    return (username or "").strip().lower()


def is_orcid_username(username):
    return normalize_username(username).startswith("orcid_")


def provider_label(record):
    provider = (
        (record.get("provider") if record else None)
        or ("github" if record and record.get("github_id") else "")
    ).strip().lower()
    if provider == "orcid":
        return "ORCID"
    if provider == "github":
        return "GitHub"
    if provider == "oauth":
        return "OAuth"
    if provider == LEGACY_PROVIDER:
        return "Legacy"
    return provider.upper() if provider else "External"


def provider_account_id(record):
    if not record:
        return ""
    return str(record.get("provider_user_id") or record.get("github_id") or "")


def approval_page_title(config):
    site_name = str(config.get("siteName") or "SciGet").strip()
    return f"{site_name} access approvals"


def _b64encode(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class ApprovalError(RuntimeError):
    """A safe, user-displayable approval error."""


class DecisionAlreadyApplied(ApprovalError):
    """The requested one-time decision has already been applied."""


class ApprovalStore:
    """Small SQLite store with transactional decisions and audit history."""

    def __init__(self, path, *, legacy_provider=None):
        self.path = str(path)
        self._lock = threading.RLock()
        if legacy_provider is None or str(legacy_provider).strip() == "":
            self.legacy_provider = None
        else:
            normalized_legacy = str(legacy_provider).strip().lower()
            if normalized_legacy not in LEGACY_CLAIMABLE_PROVIDERS:
                raise ValueError(
                    f"legacy_provider must be one of {sorted(LEGACY_CLAIMABLE_PROVIDERS)} or None"
                )
            self.legacy_provider = normalized_legacy

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    def initialize(self):
        path = Path(self.path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS approval_users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT,
                    provider_user_id TEXT,
                    github_id TEXT UNIQUE,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    status TEXT NOT NULL DEFAULT 'unapproved'
                        CHECK(status IN ('unapproved','pending','approved','rejected','banned')),
                    email TEXT,
                    university TEXT,
                    reason TEXT,
                    request_ip TEXT,
                    request_ip_source TEXT,
                    location_city TEXT,
                    location_region TEXT,
                    location_country TEXT,
                    location_country_code TEXT,
                    location_source TEXT,
                    requested_at TEXT,
                    decided_at TEXT,
                    decided_by TEXT,
                    revision INTEGER NOT NULL DEFAULT 0,
                    last_notified_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS approval_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS decision_tokens (
                    nonce_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES approval_users(id) ON DELETE CASCADE,
                    revision INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS approval_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    username TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    details_json TEXT
                );
                CREATE INDEX IF NOT EXISTS approval_users_status_idx
                    ON approval_users(status);
                """
            )
            self._migrate_provider_identity_schema(conn)
        os.chmod(path, 0o600)

    @staticmethod
    def _migrate_provider_identity_schema(conn):
        """Idempotently migrate legacy github_id-only databases to provider-aware keys.

        1. Normalizes Unicode whitespace (including tabs, newlines, NBSP) to NULL
           in Python before creating the partial unique index so partially
           migrated databases cannot fail with sqlite3.IntegrityError.
        2. Marks unattributed legacy github_id rows with provider='legacy' so
           only the explicitly configured authoritative legacy_provider can claim
           them on next login (ORCID can never claim a legacy row).
        3. Demotes any previously grandfathered or non-ORCID-approved reserved
           orcid_* row from status='approved' to status='pending' with an audit
           record so explicit administrator review is required before ORCID sign-in.
        """

        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(approval_users)").fetchall()
        }
        if "provider" not in columns:
            conn.execute("ALTER TABLE approval_users ADD COLUMN provider TEXT")
        if "provider_user_id" not in columns:
            conn.execute("ALTER TABLE approval_users ADD COLUMN provider_user_id TEXT")

        rows = conn.execute(
            "SELECT id, provider, provider_user_id, github_id FROM approval_users"
        ).fetchall()
        for row in rows:
            prov = _normalize_optional_text(row["provider"])
            if prov is not None:
                prov = prov.lower()
            pid = _normalize_optional_text(row["provider_user_id"])
            gid = _normalize_optional_text(row["github_id"])
            if pid is None and gid is None:
                prov = None
            elif gid is not None and (prov is None or pid is None):
                prov = prov or LEGACY_PROVIDER
                pid = gid
            if (
                prov != row["provider"]
                or pid != row["provider_user_id"]
                or gid != row["github_id"]
            ):
                conn.execute(
                    "UPDATE approval_users SET provider = ?, provider_user_id = ?, github_id = ? WHERE id = ?",
                    (prov, pid, gid, row["id"]),
                )

        # Demote any previously grandfathered / unverified reserved orcid_* rows
        # so they cannot bypass explicit admin review once ORCID login is enabled.
        orcid_rows = conn.execute(
            "SELECT id, username, provider, provider_user_id, github_id, status, decided_by, revision "
            "FROM approval_users "
            "WHERE LOWER(username) LIKE 'orcid\\_%' ESCAPE '\\' AND status = 'approved'"
        ).fetchall()
        for row in orcid_rows:
            prov = (_normalize_optional_text(row["provider"]) or "").lower()
            pid = _normalize_optional_text(row["provider_user_id"]) or ""
            norm_user = normalize_username(row["username"])
            decided_by = (_normalize_optional_text(row["decided_by"]) or "").lower()
            genuinely_approved_orcid = (
                prov == "orcid"
                and is_valid_orcid_id(pid)
                and norm_user == f"orcid_{pid.lower()}"
                and decided_by != "rollout-migration"
            )
            if not genuinely_approved_orcid:
                new_revision = int(row["revision"] or 0) + 1
                conn.execute(
                    "UPDATE approval_users SET status = 'pending', decided_at = NULL, "
                    "decided_by = NULL, revision = ? WHERE id = ?",
                    (new_revision, row["id"]),
                )
                ApprovalStore._audit(
                    conn,
                    row["id"],
                    norm_user,
                    "orcid-grandfather-demoted",
                    "schema-migration",
                    {
                        "from": "approved",
                        "to": "pending",
                        "previous_decided_by": row["decided_by"],
                        "reason": "Legacy grandfathered orcid_* accounts require explicit administrator review before ORCID sign-in.",
                    },
                )

        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS approval_users_provider_identity_idx
                ON approval_users(provider, provider_user_id)
                WHERE provider IS NOT NULL AND provider != ''
                  AND provider_user_id IS NOT NULL AND provider_user_id != ''
            """
        )

    @staticmethod
    def _row(row):
        return dict(row) if row is not None else None

    @staticmethod
    def _audit(conn, user_id, username, action, actor, details=None):
        conn.execute(
            "INSERT INTO approval_audit "
            "(user_id, username, action, actor, created_at, details_json) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                user_id,
                username,
                action,
                actor,
                utcnow(),
                json.dumps(details or {}, sort_keys=True),
            ),
        )

    def is_empty(self):
        with self._lock, self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM approval_users").fetchone()[0] == 0

    def grandfather(self, usernames, blocked_users=()):
        """Approve the pre-rollout Hub population exactly once."""

        blocked = {normalize_username(name) for name in blocked_users}
        names = sorted(
            {
                normalize_username(name)
                for name in usernames
                if normalize_username(name) and not is_orcid_username(name)
            }
            - blocked
        )
        with self._lock, self._connect() as conn:
            if conn.execute(
                "SELECT 1 FROM approval_meta WHERE key = 'existing-users-grandfathered'"
            ).fetchone():
                return 0
            inserted = 0
            for username in names:
                cursor = conn.execute(
                    "INSERT OR IGNORE INTO approval_users "
                    "(username, status, decided_at, decided_by) "
                    "VALUES (?, 'approved', ?, 'rollout-migration')",
                    (username, utcnow()),
                )
                if cursor.rowcount != 1:
                    continue
                inserted += 1
                self._audit(
                    conn,
                    cursor.lastrowid,
                    username,
                    "grandfather-approved",
                    "rollout-migration",
                )
            conn.execute(
                "INSERT INTO approval_meta (key, value) VALUES "
                "('existing-users-grandfathered', ?)",
                (utcnow(),),
            )
            return inserted

    def record_identity(self, provider_user_id, username, provider="github"):
        """Attach the stable provider account id and track renamed logins."""

        normalized_provider = (_normalize_optional_text(provider) or "github").lower()
        if normalized_provider not in VALID_PROVIDERS:
            raise ApprovalError("Unsupported identity provider.")
        provider = normalized_provider
        provider_user_id = _normalize_optional_text(provider_user_id)
        username = normalize_username(username)
        if not provider_user_id or not username:
            raise ApprovalError("The identity provider did not return a stable account identifier.")
        effective_legacy = self.legacy_provider

        if provider == "orcid":
            if not is_valid_orcid_id(provider_user_id):
                raise ApprovalError("ORCID identity returned an invalid ORCID iD.")
            expected_username = f"orcid_{provider_user_id.lower()}"
            if username != expected_username:
                raise ApprovalError("ORCID identity must use the reserved orcid_ namespace.")
        else:
            if is_orcid_username(username):
                raise ApprovalError("This username uses the reserved ORCID namespace.")
            if provider == "github" and ("@" in username or username.startswith("aaf_")):
                raise ApprovalError("GitHub identity cannot use the reserved AAF namespace.")

        github_id = provider_user_id if provider == "github" else None
        with self._lock, self._connect() as conn:
            by_id = conn.execute(
                "SELECT * FROM approval_users WHERE provider = ? AND provider_user_id = ?",
                (provider, provider_user_id),
            ).fetchone()
            by_name = conn.execute(
                "SELECT * FROM approval_users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()

            # Legacy github_id-only rows (provider='legacy') may ONLY be claimed
            # by the single authoritative legacy_provider configured for the Hub
            # ('github' or 'oauth'). When legacy_provider is unset/ambiguous or
            # does not match, fail closed. ORCID can NEVER claim a legacy row.
            if by_id is None:
                legacy_by_id = conn.execute(
                    "SELECT * FROM approval_users WHERE provider = ? AND provider_user_id = ?",
                    (LEGACY_PROVIDER, provider_user_id),
                ).fetchone()
                if legacy_by_id is not None:
                    if (
                        provider == "orcid"
                        or effective_legacy is None
                        or provider != effective_legacy
                    ):
                        raise ApprovalError(
                            "This legacy account cannot be claimed by this identity provider."
                        )
                    legacy_name = normalize_username(legacy_by_id["username"])
                    if is_orcid_username(legacy_name):
                        raise ApprovalError("This legacy account uses the reserved ORCID namespace.")
                    if provider == "oauth" and legacy_name != username:
                        raise ApprovalError("This legacy OAuth account belongs to a different username.")
                    if provider == "github" and ("@" in legacy_name or legacy_name.startswith("aaf_")):
                        raise ApprovalError("GitHub identity cannot claim an AAF legacy account.")
                    if by_name and by_name["id"] != legacy_by_id["id"]:
                        raise ApprovalError(
                            f"This {provider_label({'provider': provider})} login conflicts with an existing approval record."
                        )
                    conn.execute(
                        "UPDATE approval_users SET provider = ?, github_id = ?, username = ? WHERE id = ?",
                        (provider, github_id, username, legacy_by_id["id"]),
                    )
                    details = {
                        "from_provider": LEGACY_PROVIDER,
                        "provider": provider,
                        "provider_user_id": provider_user_id,
                    }
                    if legacy_name != username:
                        details["previous"] = legacy_by_id["username"]
                    self._audit(
                        conn,
                        legacy_by_id["id"],
                        username,
                        f"{provider}-identity-migrated",
                        provider,
                        details,
                    )
                    return self.get_by_id(legacy_by_id["id"], conn=conn)

            if by_id:
                if by_name and by_name["id"] != by_id["id"]:
                    raise ApprovalError(
                        f"This {provider_label({'provider': provider})} login conflicts with an existing approval record."
                    )
                if by_id["username"] != username:
                    conn.execute(
                        "UPDATE approval_users SET username = ? WHERE id = ?",
                        (username, by_id["id"]),
                    )
                    self._audit(
                        conn,
                        by_id["id"],
                        username,
                        f"{provider}-username-updated",
                        provider,
                        {"previous": by_id["username"]},
                    )
                user_id = by_id["id"]
            elif by_name:
                existing_provider = (
                    _normalize_optional_text(by_name["provider"])
                    or (LEGACY_PROVIDER if _normalize_optional_text(by_name["github_id"]) else "")
                ).lower()
                existing_provider_id = (
                    _normalize_optional_text(by_name["provider_user_id"])
                    or _normalize_optional_text(by_name["github_id"])
                )
                if existing_provider_id and (
                    existing_provider != provider or existing_provider_id != provider_user_id
                ):
                    raise ApprovalError("This username belongs to a different external account.")
                conn.execute(
                    "UPDATE approval_users SET provider = ?, provider_user_id = ?, github_id = ? WHERE id = ?",
                    (provider, provider_user_id, github_id, by_name["id"]),
                )
                details = {"provider": provider, "provider_user_id": provider_user_id}
                if github_id is not None:
                    details["github_id"] = github_id
                self._audit(
                    conn,
                    by_name["id"],
                    username,
                    f"{provider}-identity-attached",
                    provider,
                    details,
                )
                user_id = by_name["id"]
            else:
                cursor = conn.execute(
                    "INSERT INTO approval_users (provider, provider_user_id, github_id, username) VALUES (?, ?, ?, ?)",
                    (provider, provider_user_id, github_id, username),
                )
                user_id = cursor.lastrowid
                self._audit(
                    conn,
                    user_id,
                    username,
                    "identity-created",
                    provider,
                    {"provider": provider, "provider_user_id": provider_user_id},
                )
            return self.get_by_id(user_id, conn=conn)

    def get_by_id(self, user_id, conn=None):
        owns_conn = conn is None
        conn = conn or self._connect()
        try:
            return self._row(
                conn.execute(
                    "SELECT * FROM approval_users WHERE id = ?", (int(user_id),)
                ).fetchone()
            )
        finally:
            if owns_conn:
                conn.close()

    def get_by_username(self, username):
        with self._lock, self._connect() as conn:
            return self._row(
                conn.execute(
                    "SELECT * FROM approval_users WHERE username = ? COLLATE NOCASE",
                    (normalize_username(username),),
                ).fetchone()
            )

    def status(self, username):
        record = self.get_by_username(username)
        return record["status"] if record else "unapproved"

    def revoke_for_hub_deletion(self, username):
        """Require a fresh request after the Hub user record is deleted.

        Keep bans durable so deleting a Hub user cannot be used to bypass one.
        Other records retain the stable GitHub identity and audit history, but
        personal request fields and the approval decision are cleared.
        """

        username = normalize_username(username)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approval_users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            if row is None or row["status"] == "banned":
                return False
            conn.execute(
                """UPDATE approval_users SET
                    status = 'unapproved', email = NULL, university = NULL,
                    reason = NULL, request_ip = NULL, request_ip_source = NULL,
                    location_city = NULL, location_region = NULL,
                    location_country = NULL, location_country_code = NULL,
                    location_source = NULL, requested_at = NULL,
                    decided_at = NULL, decided_by = NULL,
                    revision = revision + 1, last_notified_at = NULL
                   WHERE id = ?""",
                (row["id"],),
            )
            self._audit(
                conn,
                row["id"],
                username,
                "approval-revoked",
                "hub-user-deletion",
                {"from": row["status"], "to": "unapproved"},
            )
            return True

    def count_users(self):
        with self._lock, self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM approval_users").fetchone()[0]

    def list_users(self, limit=None, offset=0):
        query = (
            "SELECT * FROM approval_users "
            "ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'unapproved' THEN 1 "
            "WHEN 'approved' THEN 2 WHEN 'rejected' THEN 3 ELSE 4 END, "
            "COALESCE(requested_at, '') DESC, username"
        )
        params = ()
        if limit is not None:
            query += " LIMIT ? OFFSET ?"
            params = (max(1, int(limit)), max(0, int(offset)))
        with self._lock, self._connect() as conn:
            return [dict(row) for row in conn.execute(query, params)]

    def submit(self, username, *, email, university, reason, request, cooldown_seconds):
        username = normalize_username(username)
        now_epoch = int(time.time())
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approval_users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            has_identity = bool(
                row is not None
                and (
                    (row["provider"] and row["provider_user_id"])
                    or row["github_id"]
                )
            )
            if not has_identity:
                raise ApprovalError("Please sign in before requesting access.")
            if row["status"] == "approved":
                raise ApprovalError("This account is already approved.")
            if row["status"] == "banned":
                raise ApprovalError("This account is banned. Contact the administrator.")
            should_notify = (
                row["status"] != "pending"
                or row["last_notified_at"] is None
                or now_epoch - int(row["last_notified_at"]) >= int(cooldown_seconds)
            )
            # Keep the revision stable for a rapid pending-request edit so the
            # most recent emailed links continue to work. A newly notified or
            # previously decided request gets a new revision, invalidating all
            # older links.
            revision = int(row["revision"]) + (1 if should_notify else 0)
            conn.execute(
                """UPDATE approval_users SET
                    status = 'pending', email = ?, university = ?, reason = ?,
                    request_ip = ?, request_ip_source = ?, location_city = ?,
                    location_region = ?, location_country = ?, location_country_code = ?,
                    location_source = ?, requested_at = ?, decided_at = NULL,
                    decided_by = NULL, revision = ?, last_notified_at = ?
                   WHERE id = ?""",
                (
                    email,
                    university,
                    reason,
                    request.get("ip"),
                    request.get("ip_source"),
                    request.get("city"),
                    request.get("region"),
                    request.get("country"),
                    request.get("country_code"),
                    request.get("location_source"),
                    utcnow(),
                    revision,
                    now_epoch if should_notify else row["last_notified_at"],
                    row["id"],
                ),
            )
            self._audit(
                conn,
                row["id"],
                username,
                "request-submitted",
                username,
                {"revision": revision, "admin_notified": should_notify},
            )
            record = self.get_by_id(row["id"], conn=conn)
            return record, should_notify

    def add_token(self, nonce_hash, user_id, revision, action, expires_at):
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO decision_tokens "
                "(nonce_hash, user_id, revision, action, expires_at) VALUES (?, ?, ?, ?, ?)",
                (nonce_hash, int(user_id), int(revision), action, int(expires_at)),
            )

    @staticmethod
    def _new_status(action):
        return {
            "approve": "approved",
            "reject": "rejected",
            "ban": "banned",
            "unban": "approved",
        }[action]

    def inspect_token(self, nonce_hash, user_id, revision, action, now=None):
        now = int(now or time.time())
        with self._lock, self._connect() as conn:
            token = conn.execute(
                "SELECT * FROM decision_tokens WHERE nonce_hash = ?", (nonce_hash,)
            ).fetchone()
            if (
                token is None
                or token["expires_at"] < now
                or token["user_id"] != int(user_id)
                or token["revision"] != int(revision)
                or token["action"] != action
            ):
                raise ApprovalError("This decision link is invalid, expired, or already used.")
            if token["used_at"] is not None:
                raise DecisionAlreadyApplied("This decision has already been applied.")
            user = self.get_by_id(user_id, conn=conn)
            if user is None or int(user["revision"]) != int(revision):
                raise ApprovalError("This request has changed since the email was sent.")
            return user

    def decide_with_token(self, nonce_hash, user_id, revision, action, actor, now=None):
        now = int(now or time.time())
        if action not in {"approve", "reject", "ban"}:
            raise ApprovalError("Invalid email decision.")
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            token = conn.execute(
                "SELECT * FROM decision_tokens WHERE nonce_hash = ?", (nonce_hash,)
            ).fetchone()
            if (
                token is None
                or token["expires_at"] < now
                or token["user_id"] != int(user_id)
                or token["revision"] != int(revision)
                or token["action"] != action
            ):
                raise ApprovalError("This decision link is invalid, expired, or already used.")
            if token["used_at"] is not None:
                raise DecisionAlreadyApplied("This decision has already been applied.")
            user = conn.execute(
                "SELECT * FROM approval_users WHERE id = ?", (int(user_id),)
            ).fetchone()
            if user is None or int(user["revision"]) != int(revision):
                raise ApprovalError("This request has changed since the email was sent.")
            conn.execute(
                "UPDATE decision_tokens SET used_at = ? WHERE nonce_hash = ?",
                (now, nonce_hash),
            )
            return self._decide(conn, user, action, actor)

    def decide(self, user_id, revision, action, actor):
        if action not in VALID_ACTIONS:
            raise ApprovalError("Invalid approval action.")
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            user = conn.execute(
                "SELECT * FROM approval_users WHERE id = ?", (int(user_id),)
            ).fetchone()
            if user is None:
                raise ApprovalError("The approval record no longer exists.")
            if int(user["revision"]) != int(revision):
                raise ApprovalError("The approval record changed; reload and try again.")
            return self._decide(conn, user, action, actor)

    def _decide(self, conn, user, action, actor):
        old_status = user["status"]
        if action == "unban" and old_status != "banned":
            raise ApprovalError("Only a banned account can be unbanned.")
        if action == "approve" and old_status == "banned":
            raise ApprovalError("Use unban for a banned account.")
        if action == "reject" and old_status not in {"unapproved", "pending"}:
            raise ApprovalError("Only an unapproved or pending request can be rejected.")
        new_status = self._new_status(action)
        new_revision = int(user["revision"]) + 1
        conn.execute(
            "UPDATE approval_users SET status = ?, decided_at = ?, decided_by = ?, "
            "revision = ? WHERE id = ?",
            (new_status, utcnow(), actor, new_revision, user["id"]),
        )
        self._audit(
            conn,
            user["id"],
            user["username"],
            action,
            actor,
            {"from": old_status, "to": new_status},
        )
        return self.get_by_id(user["id"], conn=conn)


class DecisionTokens:
    def __init__(self, secret, store, ttl_seconds=604800):
        if not secret or len(secret) < 32:
            raise ValueError("approval_token_secret must contain at least 32 characters")
        self.secret = secret.encode("utf-8")
        self.store = store
        self.ttl_seconds = int(ttl_seconds)

    @staticmethod
    def _nonce_hash(nonce):
        return hashlib.sha256(nonce.encode("ascii")).hexdigest()

    def issue(self, record, action, now=None):
        if action not in {"approve", "reject", "ban"}:
            raise ValueError("unsupported email decision action")
        now = int(now or time.time())
        nonce = secrets.token_urlsafe(24)
        payload = {
            "u": int(record["id"]),
            "r": int(record["revision"]),
            "a": action,
            "e": now + self.ttl_seconds,
            "n": nonce,
        }
        encoded = _b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signature = _b64encode(hmac.new(self.secret, encoded.encode("ascii"), hashlib.sha256).digest())
        self.store.add_token(
            self._nonce_hash(nonce),
            record["id"],
            record["revision"],
            action,
            payload["e"],
        )
        return f"{encoded}.{signature}"

    def parse(self, token):
        try:
            encoded, supplied = token.split(".", 1)
            expected = _b64encode(
                hmac.new(self.secret, encoded.encode("ascii"), hashlib.sha256).digest()
            )
            if not hmac.compare_digest(expected, supplied):
                raise ValueError
            payload = json.loads(_b64decode(encoded).decode("utf-8"))
            if payload["a"] not in {"approve", "reject", "ban"}:
                raise ValueError
            return payload, self._nonce_hash(payload["n"])
        except (KeyError, TypeError, ValueError, UnicodeError, json.JSONDecodeError):
            raise ApprovalError("This decision link is invalid, expired, or already used.")

    def inspect(self, token, now=None):
        payload, nonce_hash = self.parse(token)
        record = self.store.inspect_token(
            nonce_hash, payload["u"], payload["r"], payload["a"], now=now
        )
        return payload, nonce_hash, record

    def review(self, token, now=None):
        try:
            return self.inspect(token, now=now)
        except DecisionAlreadyApplied:
            return None

    def consume(self, token, actor, now=None):
        payload, nonce_hash = self.parse(token)
        return self.store.decide_with_token(
            nonce_hash,
            payload["u"],
            payload["r"],
            payload["a"],
            actor,
            now=now,
        )


def normalized_ip(value):
    """Parse an IP address and collapse IPv4-mapped IPv6 to canonical IPv4."""

    address = ipaddress.ip_address((value or "").strip())
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def client_ip(remote_ip, headers, trusted_proxy_cidrs):
    """Return a non-spoofable client IP and how it was obtained."""

    try:
        peer = normalized_ip(remote_ip)
    except ValueError:
        return None, "unavailable"
    networks = [ipaddress.ip_network(item, strict=False) for item in trusted_proxy_cidrs]
    trusted_peer = any(peer in network for network in networks)
    if trusted_peer:
        forwarded = headers.get("X-Forwarded-For", "")
        candidates = [part.strip() for part in forwarded.split(",") if part.strip()]
        candidates.append(str(peer))
        for candidate in reversed(candidates):
            try:
                address = normalized_ip(candidate)
            except ValueError:
                continue
            if not any(address in network for network in networks):
                return str(address), "x-forwarded-for"
        real_ip = headers.get("X-Real-IP", "").strip()
        try:
            address = normalized_ip(real_ip)
            if not any(address in network for network in networks):
                return str(address), "x-real-ip"
        except ValueError:
            pass
    return str(peer), "remote-peer"


def public_ip(value):
    try:
        address = normalized_ip(value)
    except ValueError:
        return False
    return address.is_global


def validate_form(email, university, reason):
    values = {
        "email": (email or "").strip(),
        "university": (university or "").strip(),
        "reason": (reason or "").strip(),
    }
    if not values["email"]:
        raise ApprovalError("Contact email is required.")
    if (
        any(char in values["email"] for char in "\r\n,;<>\t \"'\\")
        or any(ord(char) < 32 or ord(char) == 127 for char in values["email"])
        or len(values["email"]) > 254
    ):
        raise ApprovalError("Contact email must be a single valid address without separators or line breaks.")
    if not values["university"] or len(values["university"]) > 200:
        raise ApprovalError("University or organisation is required (maximum 200 characters).")
    if not values["reason"] or len(values["reason"]) > 4000:
        raise ApprovalError("Reason for access is required (maximum 4000 characters).")
    return values


def rough_location(record):
    parts = [
        record.get("location_city") or record.get("city"),
        record.get("location_region") or record.get("region"),
        record.get("location_country") or record.get("country"),
    ]
    return ", ".join(part for part in parts if part) or "Unknown"


def partition_admin_records(records):
    """Separate submitted applications from identities created by login alone."""

    applications = []
    login_only = []
    for record in records:
        target = (
            login_only
            if record["status"] == "unapproved" and not record.get("requested_at")
            else applications
        )
        target.append(record)
    return applications, login_only


def admin_status(record):
    if record["status"] == "unapproved" and not record.get("requested_at"):
        return "not submitted"
    return record["status"]


class ApprovalRuntime:
    def __init__(self, config, store, tokens, log):
        self.config = config
        self.store = store
        self.tokens = tokens
        self.log = log

    @property
    def hub_url(self):
        return self.config["publicUrl"].rstrip("/") + "/hub"

    @property
    def site_name(self):
        return str(self.config.get("siteName") or "SciGet").strip()

    @property
    def geoip_enabled(self):
        return bool((self.config.get("geoIpUrl") or "").strip())

    async def geolocate(self, ip):
        result = {
            "ip": ip,
            "city": None,
            "region": None,
            "country": None,
            "country_code": None,
            "location_source": "not-looked-up",
        }
        template = (self.config.get("geoIpUrl") or "").strip()
        if not template or not ip or not public_ip(ip):
            return result
        try:
            from tornado.httpclient import AsyncHTTPClient, HTTPRequest

            url = template.format(ip=quote(ip, safe=""))
            response = await AsyncHTTPClient().fetch(
                HTTPRequest(
                    url,
                    method="GET",
                    request_timeout=float(self.config.get("geoIpTimeoutSeconds", 5)),
                    connect_timeout=float(self.config.get("geoIpTimeoutSeconds", 5)),
                    headers={"Accept": "application/json", "User-Agent": "Neurodesk-Play-Approval/1"},
                ),
                raise_error=True,
            )
            data = json.loads(response.body.decode("utf-8"))
            if data.get("success", True) is False:
                raise ValueError(data.get("message", "GeoIP provider rejected the lookup"))
            result.update(
                city=str(data.get("city") or "")[:120] or None,
                region=str(data.get("region") or "")[:120] or None,
                country=str(data.get("country") or "")[:120] or None,
                country_code=str(data.get("country_code") or "")[:8] or None,
                location_source=template.split("/", 3)[2],
            )
        except Exception as exc:
            # Provider errors can include the full request URL, IP and API key.
            self.log.warning("Approval GeoIP lookup failed (%s)", type(exc).__name__)
            result["location_source"] = "lookup-failed"
        return result

    def _send_email_sync(self, recipient, subject, body):
        clean_recipient = (recipient or "").strip()
        if (
            not clean_recipient
            or any(char in clean_recipient for char in "\r\n,;<>\t \"'\\")
            or any(ord(char) < 32 or ord(char) == 127 for char in clean_recipient)
            or len(clean_recipient) > 254
        ):
            raise ValueError("Refusing to send approval email to invalid recipient address.")
        message = EmailMessage()
        message["From"] = self.config["smtpUsername"]
        message["To"] = clean_recipient
        message["Subject"] = subject
        message.set_content(body)
        context = ssl.create_default_context()
        with smtplib.SMTP(
            self.config.get("smtpHost", "smtp.gmail.com"),
            int(self.config.get("smtpPort", 587)),
            timeout=float(self.config.get("smtpTimeoutSeconds", 15)),
        ) as smtp:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(self.config["smtpUsername"], self.config["smtpPassword"])
            smtp.send_message(message, to_addrs=[clean_recipient])

    async def send_email(self, recipient, subject, body):
        try:
            await asyncio.to_thread(self._send_email_sync, recipient, subject, body)
            return True
        except Exception:
            self.log.exception("Approval email delivery failed for %s", recipient)
            return False

    async def notify_admin(self, record):
        links = {}
        for action in ("approve", "reject", "ban"):
            token = self.tokens.issue(record, action)
            links[action] = f"{self.hub_url}/approval/review?{urlencode({'token': token})}"
        provider_name = provider_label(record)
        account_id = provider_account_id(record)
        body = f"""A {self.site_name} access request is awaiting review.

Provider: {provider_name}
Username: {record['username']}
{provider_name} account id: {account_id}
Contact email: {record['email']}
University/organisation: {record['university']}
Reason:
{record['reason']}

Request IP: {record['request_ip'] or 'Unknown'} ({record['request_ip_source'] or 'unknown source'})
Rough location: {rough_location(record)}
Location source: {record['location_source'] or 'not available'}

Approve: {links['approve']}
Reject: {links['reject']}
Ban: {links['ban']}

Each link expires, is single-use, and requires a logged-in JupyterHub administrator
to confirm the decision.
"""
        return await self.send_email(
            self.config["adminEmail"],
            f"{self.site_name} access request: {record['username']}",
            body,
        )

    async def notify_user(self, record, action):
        if not record.get("email"):
            return False
        if action in {"approve", "unban"}:
            subject = f"Your {self.site_name} account is approved"
            body = f"Your {self.site_name} account @{record['username']} is approved.\n\nStart here: {self.hub_url}/spawn\n"
        elif action == "reject":
            subject = f"Your {self.site_name} access request"
            body = f"Your access request for @{record['username']} was not approved. Contact {self.config['adminEmail']} if you need clarification.\n"
        else:
            subject = f"Your {self.site_name} access has been revoked"
            body = f"Access for @{record['username']} has been revoked. Contact {self.config['adminEmail']} if you believe this is an error.\n"
        return await self.send_email(record["email"], subject, body)


def _page(title, body):
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
body{{font:16px/1.5 system-ui,sans-serif;margin:0;background:#f5f7fa;color:#17202a}}
main{{max-width:900px;margin:3rem auto;padding:2rem;background:white;border-radius:12px;box-shadow:0 2px 16px #0001}}
label{{display:block;font-weight:600;margin-top:1rem}} input,textarea{{box-sizing:border-box;width:100%;padding:.7rem;margin-top:.3rem}}
textarea{{min-height:9rem}} button,.button{{display:inline-block;margin-top:1rem;padding:.65rem 1rem;border:0;border-radius:5px;background:#2463a5;color:white;text-decoration:none;cursor:pointer}}
.danger{{background:#a52a2a}} .muted{{color:#58636f}} .notice{{padding:.8rem;background:#eef5fc;border-left:4px solid #2463a5}}
table{{border-collapse:collapse;width:100%;font-size:.9rem}} th,td{{border-bottom:1px solid #ddd;padding:.6rem;text-align:left;vertical-align:top}} form.inline{{display:inline}}
.scigethub-support-note{{margin-top:2rem;padding-top:1rem;border-top:1px solid #ddd;overflow-wrap:anywhere}} summary{{cursor:pointer;color:#2463a5}}
a:focus-visible,button:focus-visible,summary:focus-visible{{outline:3px solid #17202a;outline-offset:3px}}
</style></head><body><main><h1>{html.escape(title)}</h1>{body}</main></body></html>"""


def _field(value):
    return html.escape(str(value or ""), quote=True)


_SUPPORT_FALLBACK = (
    "Ask the person who invited you or your workspace administrator. "
    "Tell them the username shown on this page."
)


def render_support_note(settings, log):
    """Return the shared Hub support note as HTML, or plain guidance without it."""
    try:
        template = settings["jinja2_env_sync"].get_template("scigethub_macros.html")
        macros = template.make_module(settings.get("template_vars") or {})
        help_note = macros.render_support_note("Need help with your access request?", _SUPPORT_FALLBACK)
        return str(help_note) + str(macros.privacy_link())
    except Exception:
        # Help must never stop someone from requesting access.
        log.warning("Could not render the access request support note", exc_info=True)
        return (
            '<p class="scigethub-support-note">Need help with your access request? '
            f"{html.escape(_SUPPORT_FALLBACK)}</p>"
        )


def install(c, get_config):
    """Install the feature from a Zero-to-JupyterHub extraConfig snippet."""

    config = dict(get_config("custom.userApproval", {}) or {})
    if not _strict_bool(config, "enabled", False, label="custom.userApproval.enabled"):
        return None
    aaf_login_enabled = _strict_bool(
        config, "aafLoginEnabled", False, label="custom.userApproval.aafLoginEnabled"
    )
    orcid_cfg = dict(get_config("custom.orcidOAuth", {}) or {})
    orcid_login_enabled = _strict_bool(
        orcid_cfg, "enabled", False, label="custom.orcidOAuth.enabled"
    )

    from oauthenticator.github import GitHubOAuthenticator
    from oauthenticator.generic import GenericOAuthenticator

    # Subclass whichever authenticator the chart configured so this module works
    # under GitHub and under OIDC providers such as AAF. GitHub stays the
    # default base class when unspecified, but legacy_provider attribution is
    # resolved strictly from the explicitly configured authenticator (never
    # defaulting unset/unrecognized authenticators to 'github').
    _AUTHENTICATOR_BASES = {
        "github": GitHubOAuthenticator,
        "generic": GenericOAuthenticator,
        "generic-oauth": GenericOAuthenticator,
        "oauth": GenericOAuthenticator,
    }
    _jh_cfg = c.JupyterHub
    if isinstance(_jh_cfg, dict):
        _configured_authenticator = _jh_cfg.get("authenticator_class", None)
    else:
        _configured_authenticator = getattr(_jh_cfg, "authenticator_class", None)
    if isinstance(_configured_authenticator, type):
        _base_authenticator = _configured_authenticator
    elif isinstance(_configured_authenticator, str):
        _auth_str = _configured_authenticator.strip()
        if _auth_str.endswith(".GitHubOAuthenticator") or _auth_str == "GitHubOAuthenticator":
            _base_authenticator = GitHubOAuthenticator
        elif _auth_str.endswith(".GenericOAuthenticator") or _auth_str == "GenericOAuthenticator":
            _base_authenticator = GenericOAuthenticator
        else:
            _base_authenticator = _AUTHENTICATOR_BASES.get(
                _auth_str.lower(), GitHubOAuthenticator
            )
    else:
        _base_authenticator = GitHubOAuthenticator

    # Resolve the single authoritative legacy provider for migrating pre-provider
    # github_id-only rows (fail closed as None when unset or unrecognized).
    configured_legacy = config.get("legacyProvider")
    if configured_legacy is None:
        configured_legacy = config.get("legacy_provider")
    legacy_provider = resolve_legacy_provider(
        _configured_authenticator,
        explicit_legacy=configured_legacy,
        github_cls=GitHubOAuthenticator,
        generic_cls=GenericOAuthenticator,
    )

    from tornado import web
    from tornado.log import app_log
    from jupyterhub.handlers.base import BaseHandler
    from jupyterhub.utils import maybe_future, url_path_join

    config["smtpPassword"] = os.environ.get("USER_APPROVAL_SMTP_PASSWORD", "")
    token_secret = os.environ.get("USER_APPROVAL_TOKEN_SECRET", "")
    required = ("databasePath", "adminEmail", "smtpUsername", "publicUrl")
    missing = [key for key in required if not config.get(key)]
    if missing or not config["smtpPassword"] or not token_secret:
        raise RuntimeError(
            "userApproval is enabled but required configuration is missing: "
            + ", ".join(missing + (["smtpPassword"] if not config["smtpPassword"] else []) + (["tokenSecret"] if not token_secret else []))
        )

    store = ApprovalStore(config["databasePath"], legacy_provider=legacy_provider)
    store.initialize()
    tokens = DecisionTokens(token_secret, store, config.get("tokenTtlSeconds", 604800))
    runtime = ApprovalRuntime(config, store, tokens, app_log)

    class ApprovalBaseHandler(BaseHandler):
        def set_default_headers(self):
            super().set_default_headers()
            self.set_header("Referrer-Policy", "no-referrer")
            self.set_header("X-Content-Type-Options", "nosniff")
            self.set_header("X-Frame-Options", "DENY")

        @property
        def approval(self):
            return self.authenticator.approval_runtime

        def require_admin(self):
            if not self.current_user or not self.current_user.admin:
                raise web.HTTPError(403, "Administrator access is required.")

        def xsrf(self):
            value = self.xsrf_token
            return value.decode("utf-8") if isinstance(value, bytes) else value

    def uses_aaf(username):
        normalized = normalize_username(username)
        if is_orcid_username(normalized):
            return False
        return aaf_login_enabled and (
            normalized.startswith("aaf_") or "@" in normalized
        )

    class SignupHandler(ApprovalBaseHandler):
        @web.authenticated
        async def get(self):
            username = normalize_username(self.current_user.name)
            if uses_aaf(username):
                self.redirect(url_path_join(self.hub.base_url, "spawn"))
                return
            record = self.approval.store.get_by_username(username)
            status = record["status"] if record else "unapproved"
            if self.current_user.admin or status == "approved":
                self.redirect(url_path_join(self.hub.base_url, "spawn"))
                return
            if status == "banned":
                raise web.HTTPError(403, "This account is banned. Contact the administrator.")
            notice = (
                '<p class="notice">Your account needs administrator approval before you can start a workspace. '
                "Complete this form to request access.</p>"
            )
            if status == "pending":
                notice = (
                    '<p class="notice">Your request is pending review. You do not need to submit it again. '
                    "Return to this page to check its status, or update your details below.</p>"
                )
            elif status == "rejected":
                notice = '<p class="notice">Your previous request was not approved. You may submit updated information.</p>'
            location_notice = (
                " The Hub sends your public IP address to a location service to estimate your city, region and country."
                if self.approval.geoip_enabled else ""
            )
            body = f"""{notice}<p>Signed in as <strong>@{_field(username)}</strong>. Tell us how you plan to use the shared research resources.</p>
<form method="post">
<input type="hidden" name="_xsrf" value="{_field(self.xsrf())}">
<label>Contact email<input required type="email" maxlength="254" name="email" value="{_field(record and record.get('email'))}"></label>
<label>University or organisation<input required maxlength="200" name="university" value="{_field(record and record.get('university'))}"></label>
<label>Reason for access<textarea required maxlength="4000" name="reason">{_field(record and record.get('reason'))}</textarea></label>
<p class="muted">The Hub records your IP address to help administrators review requests and prevent abuse.{location_notice}</p>
<button type="submit">Submit request</button></form>
{render_support_note(self.settings, app_log)}"""
            self.finish(_page(f"Request {self.approval.site_name} access", body))

        @web.authenticated
        async def post(self):
            username = normalize_username(self.current_user.name)
            if uses_aaf(username):
                self.redirect(url_path_join(self.hub.base_url, "spawn"))
                return
            try:
                values = validate_form(
                    self.get_body_argument("email", ""),
                    self.get_body_argument("university", ""),
                    self.get_body_argument("reason", ""),
                )
                ip, source = client_ip(
                    self.request.remote_ip,
                    self.request.headers,
                    self.approval.config.get("trustedProxyCidrs", []),
                )
                request = await self.approval.geolocate(ip)
                request["ip_source"] = source
                record, should_notify = self.approval.store.submit(
                    username,
                    request=request,
                    cooldown_seconds=self.approval.config.get("notificationCooldownSeconds", 3600),
                    **values,
                )
                delivered = True
                if should_notify:
                    delivered = await self.approval.notify_admin(record)
                message = "Your request was saved and is pending administrator review."
                if should_notify and not delivered:
                    message += " The notification email failed, but the request is visible on the administrator review page."
                body = (
                    f'<p class="notice">{html.escape(message)}</p>'
                    f"<p>Signed in as <strong>@{_field(username)}</strong>. "
                    "You can start a workspace once an administrator approves your request.</p>"
                    f'<p><a class="button" href="{url_path_join(self.hub.base_url, "signup")}">View request status</a></p>'
                    + render_support_note(self.settings, app_log)
                )
                self.finish(_page("Request received", body))
            except ApprovalError as exc:
                raise web.HTTPError(400, str(exc))

    class ApprovalAdminHandler(ApprovalBaseHandler):
        @web.authenticated
        async def get(self):
            self.require_admin()
            self.set_header("Cache-Control", "no-store")

            page_size = max(
                1, min(int(self.approval.config.get("adminPageSize", 25)), 100)
            )
            try:
                page = max(1, int(self.get_query_argument("page", "1")))
            except ValueError:
                raise web.HTTPError(400, "Invalid page number.")
            total = self.approval.store.count_users()
            offset = (page - 1) * page_size
            if total and offset >= total:
                page = (total - 1) // page_size + 1
                offset = (page - 1) * page_size
            records = self.approval.store.list_users(limit=page_size, offset=offset)

            def table(records):
                rows = []
                for record in records:
                    actions = []
                    if record["status"] not in {"approved", "banned"}:
                        actions.append(("approve", "Approve", ""))
                    if record["status"] in {"unapproved", "pending"}:
                        actions.append(("reject", "Reject", ""))
                    if record["status"] != "banned":
                        actions.append(("ban", "Ban", "danger"))
                    else:
                        actions.append(("unban", "Unban", ""))
                    buttons = "".join(
                        f'<form class="inline" method="post"><input type="hidden" name="_xsrf" value="{_field(self.xsrf())}"><input type="hidden" name="user_id" value="{record["id"]}"><input type="hidden" name="revision" value="{record["revision"]}"><input type="hidden" name="action" value="{action}"><button class="{css}" type="submit">{label}</button></form> '
                        for action, label, css in actions
                    )
                    details = f"{_field(record['university'])}<br>{_field(record['email'])}<br><span class=\"muted\">{_field(record['reason'])}</span>"
                    origin = f"{_field(record['request_ip'])}<br>{_field(rough_location(record))}<br><span class=\"muted\">{_field(record['location_source'])}</span>"
                    provider_name = provider_label(record)
                    account_id = provider_account_id(record)
                    rows.append(f"<tr><td>@{_field(record['username'])}<br><span class=\"muted\">{_field(provider_name)} {_field(account_id)}</span></td><td>{_field(admin_status(record))}</td><td>{details}</td><td>{origin}</td><td>{buttons}</td></tr>")
                return '<table><thead><tr><th>User</th><th>Status</th><th>Request</th><th>IP / rough location</th><th>Decision</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table>"

            applications, login_only = partition_admin_records(records)
            shown_from = offset + 1 if records else 0
            shown_to = offset + len(records)
            body = (
                '<p><a href="'
                + url_path_join(self.hub.base_url, "home")
                + '">Hub home</a></p>'
                + f'<p class="muted">Showing {shown_from}-{shown_to} of {total} accounts. Pending requests appear first.</p>'
                + "<h2>Applications</h2>"
                + table(applications)
            )
            if login_only:
                body += (
                    "<h2>Signed in without submitting an application</h2>"
                    '<p class="muted">These external identities have authenticated, but no request form was submitted and no administrator email was sent.</p>'
                    + table(login_only)
                )
            page_links = []
            approval_url = url_path_join(self.hub.base_url, "approval")
            if page > 1:
                page_links.append(
                    f'<a class="button" href="{approval_url}?{urlencode({"page": page - 1})}">Previous</a>'
                )
            if shown_to < total:
                page_links.append(
                    f'<a class="button" href="{approval_url}?{urlencode({"page": page + 1})}">Next</a>'
                )
            if page_links:
                body += '<nav aria-label="Approval pages">' + " ".join(page_links) + "</nav>"
            self.finish(_page(approval_page_title(self.approval.config), body))

        @web.authenticated
        async def post(self):
            self.require_admin()
            action = self.get_body_argument("action")
            try:
                record = self.approval.store.decide(
                    self.get_body_argument("user_id"),
                    self.get_body_argument("revision"),
                    action,
                    normalize_username(self.current_user.name),
                )
                await _apply_decision(self.authenticator.approval_app, self.approval, record, action)
            except (ApprovalError, ValueError) as exc:
                raise web.HTTPError(400, str(exc))
            self.redirect(url_path_join(self.hub.base_url, "approval"))

    class ApprovalReviewHandler(ApprovalBaseHandler):
        @web.authenticated
        async def get(self):
            self.require_admin()
            self.set_header("Cache-Control", "no-store")
            token = self.get_query_argument("token", "")
            try:
                review = self.approval.tokens.review(token)
            except ApprovalError as exc:
                raise web.HTTPError(400, str(exc))
            if review is None:
                self.redirect(url_path_join(self.hub.base_url, "approval"))
                return
            payload, _, record = review
            action = payload["a"]
            body = f"""<p>Confirm <strong>{_field(action)}</strong> for <strong>@{_field(record['username'])}</strong> ({_field(provider_label(record))} {_field(provider_account_id(record))}).</p>
<dl><dt>University/organisation</dt><dd>{_field(record['university'])}</dd><dt>Email</dt><dd>{_field(record['email'])}</dd><dt>Reason</dt><dd>{_field(record['reason'])}</dd><dt>IP and rough location</dt><dd>{_field(record['request_ip'])} — {_field(rough_location(record))}</dd></dl>
<form method="post" action="{url_path_join(self.hub.base_url, 'approval/decide')}"><input type="hidden" name="_xsrf" value="{_field(self.xsrf())}"><input type="hidden" name="token" value="{_field(token)}"><button class="{'danger' if action == 'ban' else ''}" type="submit">Confirm {_field(action)}</button></form>"""
            self.finish(_page("Confirm access decision", body))

    class ApprovalDecisionHandler(ApprovalBaseHandler):
        @web.authenticated
        async def post(self):
            self.require_admin()
            token = self.get_body_argument("token", "")
            try:
                payload, _ = self.approval.tokens.parse(token)
                action = payload["a"]
                record = self.approval.tokens.consume(
                    token, normalize_username(self.current_user.name)
                )
                await _apply_decision(self.authenticator.approval_app, self.approval, record, action)
            except DecisionAlreadyApplied:
                self.redirect(url_path_join(self.hub.base_url, "approval"))
                return
            except ApprovalError as exc:
                raise web.HTTPError(400, str(exc))
            self.redirect(url_path_join(self.hub.base_url, "approval"))

    async def _apply_decision(app, approval, record, action):
        if action == "ban":
            from hub_access_control import revoke_user_access

            await revoke_user_access(app, record["username"])
        await approval.notify_user(record, action)

    class ApprovalOAuthenticator(_base_authenticator):
        approval_runtime = runtime
        approval_app = None

        async def update_auth_model(self, auth_model):
            auth_model = await super().update_auth_model(auth_model)
            auth_state = auth_model.get("auth_state") or {}
            # Identify the upstream provider and its immutable account key.
            github_user = auth_state.get("github_user") or {}
            oauth_user = auth_state.get("oauth_user") or {}
            explicit_provider = (auth_state.get("provider") or "").strip().lower()
            if explicit_provider == "orcid" or auth_state.get("orcid_id"):
                provider = "orcid"
                provider_id = (
                    auth_state.get("orcid_id")
                    or oauth_user.get("orcid")
                    or oauth_user.get("sub")
                )
            elif github_user.get("id"):
                provider = "github"
                provider_id = github_user.get("id")
            elif oauth_user.get("sub"):
                provider = explicit_provider or "oauth"
                provider_id = oauth_user.get("sub")
            else:
                provider = explicit_provider or "github"
                provider_id = None
            self.approval_runtime.store.record_identity(
                provider_id, auth_model.get("name"), provider=provider
            )
            return auth_model

        def check_blocked_users(self, username, authentication=None):
            if not super().check_blocked_users(username, authentication):
                return False
            try:
                return self.approval_runtime.store.status(username) != "banned"
            except Exception:
                self.log.exception("Approval state is unavailable; refusing login for %s", username)
                return False

        def delete_user(self, user):
            # JupyterHub calls this hook before deleting a user through its
            # admin UI or API. Fail closed: an approval-store failure aborts
            # the Hub deletion instead of leaving an approved orphan record.
            revoked = self.approval_runtime.store.revoke_for_hub_deletion(user.name)
            if revoked:
                self.log.info(
                    "Revoked approval for %s because the Hub user was deleted",
                    user.name,
                )
            return super().delete_user(user)

        def get_handlers(self, app):
            self.approval_app = app
            return super().get_handlers(app) + [
                (r"/signup", SignupHandler),
                (r"/approval", ApprovalAdminHandler),
                (r"/approval/review", ApprovalReviewHandler),
                (r"/approval/decide", ApprovalDecisionHandler),
            ]

    c.JupyterHub.authenticator_class = ApprovalOAuthenticator
    c.Authenticator.allow_all = True
    c.Authenticator.allow_existing_users = False
    c.Authenticator.auto_login = not (aaf_login_enabled or orcid_login_enabled)

    def approval_default_url(handler):
        user = handler.current_user
        if not user:
            return url_path_join(handler.hub.base_url, "login")
        if user.admin:
            return url_path_join(handler.hub.base_url, "home")
        try:
            approved = uses_aaf(user.name) or runtime.store.status(user.name) == "approved"
        except Exception:
            app_log.exception("Approval state unavailable while routing %s", user.name)
            approved = False
        target = "spawn" if approved else "signup"
        return url_path_join(handler.hub.base_url, target)

    c.JupyterHub.default_url = approval_default_url

    def _require_approved_user(user, context):
        if user is None or user.admin or uses_aaf(user.name):
            return
        try:
            approved = runtime.store.status(user.name) == "approved"
        except Exception:
            app_log.exception("Approval state unavailable during %s for %s", context, user.name)
            raise web.HTTPError(503, "Approval state is temporarily unavailable.")
        if not approved:
            raise web.HTTPError(
                403,
                f"Your {runtime.site_name} account is not approved. Visit /hub/signup to request access.",
            )

    runtime.require_approved_user = _require_approved_user

    previous_pre_spawn_hook = c.Spawner.get("pre_spawn_hook", None)

    async def approval_pre_spawn_hook(spawner):
        _require_approved_user(spawner.user, "spawn")
        if previous_pre_spawn_hook:
            await maybe_future(previous_pre_spawn_hook(spawner))

    c.Spawner.pre_spawn_hook = approval_pre_spawn_hook

    # Also gate JupyterHub's OAuth2 authorization endpoint (e.g. external
    # services such as WEBKNOSSOS) so unapproved GitHub users cannot mint
    # service sessions before an administrator approves their account.
    from jupyterhub.apihandlers.auth import OAuthAuthorizeHandler

    orig_oauth_get = getattr(
        OAuthAuthorizeHandler, "_neurocloud_orig_get", OAuthAuthorizeHandler.get
    )
    orig_oauth_post = getattr(
        OAuthAuthorizeHandler, "_neurocloud_orig_post", OAuthAuthorizeHandler.post
    )
    OAuthAuthorizeHandler._neurocloud_orig_get = orig_oauth_get
    OAuthAuthorizeHandler._neurocloud_orig_post = orig_oauth_post

    async def approval_oauth_authorize_get(self, *args, **kwargs):
        _require_approved_user(self.current_user, "OAuth authorization")
        return await maybe_future(orig_oauth_get(self, *args, **kwargs))

    def approval_oauth_authorize_post(self, *args, **kwargs):
        _require_approved_user(self.current_user, "OAuth authorization")
        return orig_oauth_post(self, *args, **kwargs)

    OAuthAuthorizeHandler.get = approval_oauth_authorize_get
    OAuthAuthorizeHandler.post = approval_oauth_authorize_post

    from jupyterhub.app import JupyterHub

    original_init_spawners = JupyterHub.init_spawners

    async def init_spawners_with_approval(self, *args, **kwargs):
        result = await original_init_spawners(self, *args, **kwargs)
        if config.get("grandfatherExistingUsers", True):
            from jupyterhub import orm

            count = runtime.store.grandfather(
                (
                    user.name
                    for user in self.db.query(orm.User).all()
                    if not uses_aaf(user.name) and not is_orcid_username(user.name)
                ),
                getattr(self.authenticator, "blocked_users", set()),
            )
            if count:
                self.log.warning("Grandfather-approved %d existing Hub users", count)
        for record in runtime.store.list_users():
            if record["status"] == "banned" and record["username"] in self.users:
                from hub_access_control import revoke_user_access

                await revoke_user_access(self, record["username"])
        return result

    JupyterHub.init_spawners = init_spawners_with_approval
    app_log.info("%s user approval is enabled; database=%s", runtime.site_name, config["databasePath"])
    return runtime
