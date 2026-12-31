import asyncio
import hashlib
import importlib.util
import re
import sqlite3
import sys
import types
from pathlib import Path
from unittest import mock

import pytest
import yaml


MODULE_PATH = Path(__file__).parents[1] / "files" / "user_approval.py"
SPEC = importlib.util.spec_from_file_location("user_approval", MODULE_PATH)
approval = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(approval)


@pytest.fixture
def store(tmp_path):
    result = approval.ApprovalStore(tmp_path / "approval.sqlite3")
    result.initialize()
    return result


def request_details():
    return {
        "ip": "203.0.113.9",
        "ip_source": "x-forwarded-for",
        "city": "Brisbane",
        "region": "Queensland",
        "country": "Australia",
        "country_code": "AU",
        "location_source": "example.test",
    }


def submit(store, username="alice", now_cooldown=3600):
    store.record_identity("1234", username)
    return store.submit(
        username,
        email="alice@example.edu",
        university="Example University",
        reason="Reproducible neuroimaging analysis for a research project.",
        request=request_details(),
        cooldown_seconds=now_cooldown,
    )


def test_first_rollout_grandfathers_existing_users_once(store):
    assert store.grandfather(["Alice", "bob"], blocked_users=["bob"]) == 1
    assert store.status("alice") == "approved"
    assert store.status("bob") == "unapproved"
    assert store.grandfather(["charlie"]) == 0


def test_rollout_migration_accepts_a_user_name_generator(store):
    names = (name for name in ["Alice", "Bob"])
    assert store.grandfather(names) == 2
    assert store.status("alice") == "approved"


def test_rollout_migration_fills_missing_users_without_overwriting_decisions(store):
    store.record_identity("1234", "alice")
    store.submit(
        "alice",
        email="alice@example.edu",
        university="Example University",
        reason="Reproducible neuroimaging analysis for a research project.",
        request=request_details(),
        cooldown_seconds=3600,
    )
    assert store.grandfather(["alice", "bob"]) == 1
    assert store.status("alice") == "pending"
    assert store.status("bob") == "approved"
    assert store.grandfather(["charlie"]) == 0


def test_github_id_survives_username_change(store):
    first = store.record_identity("1234", "old-name")
    renamed = store.record_identity("1234", "new-name")
    assert first["id"] == renamed["id"]
    assert renamed["username"] == "new-name"
    assert store.get_by_username("old-name") is None


def test_submission_captures_ip_location_and_rate_limits_email(store):
    first, notify = submit(store)
    assert notify is True
    assert first["status"] == "pending"
    assert first["request_ip"] == "203.0.113.9"
    assert first["location_city"] == "Brisbane"
    assert approval.rough_location(first) == "Brisbane, Queensland, Australia"

    second, notify = store.submit(
        "alice",
        email="alice@example.edu",
        university="Example University",
        reason="Updated reproducible neuroimaging analysis research request.",
        request=request_details(),
        cooldown_seconds=3600,
    )
    assert notify is False
    assert second["revision"] == first["revision"]


def test_admin_records_separate_applications_from_login_only_identities(store):
    store.record_identity("5678", "login-only")
    submit(store)

    applications, login_only = approval.partition_admin_records(store.list_users())

    assert [record["username"] for record in applications] == ["alice"]
    assert [record["username"] for record in login_only] == ["login-only"]
    assert approval.admin_status(applications[0]) == "pending"
    assert approval.admin_status(login_only[0]) == "not submitted"


def test_admin_records_are_loaded_one_page_at_a_time(store):
    for number in range(30):
        store.record_identity(str(number), f"user-{number:02d}")

    records = store.list_users(limit=25, offset=0)
    next_page = store.list_users(limit=25, offset=25)

    assert store.count_users() == 30
    assert len(records) == 25
    assert len(next_page) == 5
    assert {record["id"] for record in records}.isdisjoint(
        record["id"] for record in next_page
    )


def test_single_use_signed_decision_token(store):
    record, _ = submit(store)
    tokens = approval.DecisionTokens("x" * 64, store, ttl_seconds=600)
    token = tokens.issue(record, "approve", now=1000)

    inspected, _, pending = tokens.inspect(token, now=1001)
    assert inspected["a"] == "approve"
    assert pending["status"] == "pending"

    decided = tokens.consume(token, "admin", now=1001)
    assert decided["status"] == "approved"
    assert decided["decided_by"] == "admin"
    with pytest.raises(approval.DecisionAlreadyApplied):
        tokens.consume(token, "admin", now=1002)


def test_reviewing_an_applied_decision_returns_to_the_approval_list(store):
    record, _ = submit(store)
    tokens = approval.DecisionTokens("x" * 64, store, ttl_seconds=600)
    token = tokens.issue(record, "approve", now=1000)

    tokens.consume(token, "admin", now=1001)

    assert tokens.review(token, now=1002) is None


def test_expired_decision_link_still_fails_review(store):
    record, _ = submit(store)
    tokens = approval.DecisionTokens("x" * 64, store, ttl_seconds=600)
    token = tokens.issue(record, "approve", now=1000)

    with pytest.raises(approval.ApprovalError, match="expired"):
        tokens.review(token, now=1601)


def test_approval_page_identifies_the_site():
    assert (
        approval.approval_page_title({"siteName": "Neurodesk Play Australia"})
        == "Neurodesk Play Australia access approvals"
    )


def test_token_is_bound_to_action_and_revision(store):
    record, _ = submit(store)
    tokens = approval.DecisionTokens("x" * 64, store, ttl_seconds=600)
    token = tokens.issue(record, "approve", now=1000)
    store.submit(
        "alice",
        email="alice@example.edu",
        university="Example University",
        reason="A materially updated reproducible neuroimaging research request.",
        request=request_details(),
        cooldown_seconds=0,
    )
    with pytest.raises(approval.ApprovalError, match="changed"):
        tokens.inspect(token, now=1001)


def test_ban_and_unban_are_durable_state_transitions(store):
    record, _ = submit(store)
    approved = store.decide(record["id"], record["revision"], "approve", "admin")
    banned = store.decide(approved["id"], approved["revision"], "ban", "admin")
    assert store.status("alice") == "banned"
    unbanned = store.decide(banned["id"], banned["revision"], "unban", "admin")
    assert unbanned["status"] == "approved"


def test_hub_user_deletion_requires_a_fresh_request(store):
    record, _ = submit(store)
    approved = store.decide(record["id"], record["revision"], "approve", "admin")

    assert store.revoke_for_hub_deletion("Alice") is True
    revoked = store.get_by_username("alice")
    assert revoked["status"] == "unapproved"
    assert revoked["github_id"] == "1234"
    assert revoked["email"] is None
    assert revoked["reason"] is None
    assert revoked["revision"] == approved["revision"] + 1

    requested, notify = store.submit(
        "alice",
        email="alice@example.edu",
        university="Example University",
        reason="New request after Hub account deletion.",
        request=request_details(),
        cooldown_seconds=3600,
    )
    assert notify is True
    assert requested["status"] == "pending"


def test_hub_user_deletion_does_not_clear_a_ban(store):
    record, _ = submit(store)
    banned = store.decide(record["id"], record["revision"], "ban", "admin")

    assert store.revoke_for_hub_deletion("alice") is False
    assert store.get_by_username("alice")["revision"] == banned["revision"]
    assert store.status("alice") == "banned"


def test_trusted_proxy_chain_uses_rightmost_untrusted_address():
    ip, source = approval.client_ip(
        "10.42.1.1",
        {"X-Forwarded-For": "198.51.100.99, 203.0.113.8, 10.42.0.9"},
        ["10.42.0.0/16"],
    )
    assert ip == "203.0.113.8"
    assert source == "x-forwarded-for"


def test_trusted_proxy_chain_normalizes_ipv4_mapped_ipv6_hops():
    ip, source = approval.client_ip(
        "::ffff:10.42.1.194",
        {"X-Forwarded-For": "198.51.100.99, ::ffff:10.42.1.160"},
        ["10.42.0.0/16"],
    )
    assert ip == "198.51.100.99"
    assert source == "x-forwarded-for"


def test_untrusted_peer_cannot_spoof_forwarded_header():
    ip, source = approval.client_ip(
        "203.0.113.8",
        {"X-Forwarded-For": "198.51.100.99"},
        ["10.42.0.0/16"],
    )
    assert ip == "203.0.113.8"
    assert source == "remote-peer"


def test_short_reason_and_browser_validated_email_reach_backend():
    values = approval.validate_form("browser-validates-this", "University", "x")
    assert values["email"] == "browser-validates-this"
    assert values["reason"] == "x"


def test_signup_form_has_no_reason_minlength():
    source = MODULE_PATH.read_text()
    assert 'minlength="20"' not in source
    assert '<input required type="email"' in source


@pytest.mark.parametrize(
    "email,university,reason",
    [
        ("", "University", "Research"),
        ("a@example.edu\nBcc: attacker@example.org", "University", "Research"),
        ("a@example.edu, victim@example.org", "University", "Research"),
        ("a@example.edu; victim@example.org", "University", "Research"),
        ("Victim <a@example.edu>", "University", "Research"),
        ("a@example.edu", "", "Research"),
        ("a@example.edu", "University", ""),
    ],
)
def test_form_validation_rejects_missing_or_unsafe_requests(email, university, reason):
    with pytest.raises(approval.ApprovalError):
        approval.validate_form(email, university, reason)


def test_values_user_approval_module_sha256_matches_file():
    expected = hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest()[:12]
    values_path = Path(__file__).parents[1] / "values.yaml"
    values_text = values_path.read_text(encoding="utf-8")
    match = re.search(r'userApprovalModuleSha256:\s*"([0-9a-f]{12})"', values_text)
    assert match is not None, "userApprovalModuleSha256 missing from charts/jupyter/values.yaml"
    assert match.group(1) == expected
    parsed = yaml.safe_load(values_text)
    assert parsed["jupyterhub"]["custom"]["userApprovalModuleSha256"] == expected


def test_grandfather_excludes_reserved_orcid_usernames_case_insensitively(store):
    inserted = store.grandfather(
        [
            "Alice",
            "orcid_0000-0002-1825-0097",
            "ORCID_0000-0002-1694-233x",
            "orcid_legacy_placeholder",
        ]
    )
    assert inserted == 1
    assert store.status("alice") == "approved"
    assert store.get_by_username("orcid_0000-0002-1825-0097") is None
    assert store.status("orcid_0000-0002-1825-0097") == "unapproved"
    assert store.get_by_username("orcid_0000-0002-1694-233x") is None

    # Subsequent ORCID login creates an unapproved record (never inheriting approval).
    rec = store.record_identity(
        "0000-0002-1825-0097", "orcid_0000-0002-1825-0097", provider="orcid"
    )
    assert rec["status"] == "unapproved"
    assert rec["provider"] == "orcid"


def test_legacy_origin_main_sqlite_migration_authoritative_provider_and_orcid_demotion(tmp_path):
    """Exact origin/main schema testing authoritative legacy attribution & orcid_* demotion."""
    db_path = tmp_path / "legacy-approval.sqlite3"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE approval_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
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
        CREATE TABLE approval_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE decision_tokens (
            nonce_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES approval_users(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL,
            action TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used_at INTEGER
        );
        CREATE TABLE approval_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            created_at TEXT NOT NULL,
            details_json TEXT
        );
        INSERT INTO approval_users (id, github_id, username, status, decided_by, revision)
        VALUES
            (1, '1001', 'legacy-approved', 'approved', 'admin', 2),
            (2, '1002', 'legacy-banned', 'banned', 'admin', 3),
            (3, NULL, 'legacy-grandfathered', 'approved', 'rollout-migration', 0),
            (4, 'oidc-sub-42', 'oauth.researcher@uni.example.org', 'approved', 'admin', 1),
            (5, '5555', 'oauth-numeric-sub', 'approved', 'admin', 1),
            (6, NULL, 'orcid_0000-0002-1825-0097', 'approved', 'rollout-migration', 0),
            (7, '7777', 'orcid-hyphen-github', 'approved', 'admin', 1);
        INSERT INTO approval_meta (key, value)
        VALUES ('existing-users-grandfathered', '2026-01-01T00:00:00+00:00');
        INSERT INTO approval_audit (user_id, username, action, actor, created_at, details_json)
        VALUES (2, 'legacy-banned', 'ban', 'admin', '2026-01-02T00:00:00+00:00', '{}');
        """
    )
    conn.commit()
    conn.close()

    # Default store with no authoritative legacy_provider fails closed on ambiguous legacy claims.
    ambiguous_store = approval.ApprovalStore(db_path)
    ambiguous_store.initialize()
    ambiguous_store.initialize()  # Idempotent.

    # P1: Pre-existing grandfathered orcid_* row is demoted to 'pending' with audit record,
    # while non-orcid hyphenated GitHub row 'orcid-hyphen-github' stays 'approved'.
    demoted_orcid = ambiguous_store.get_by_username("orcid_0000-0002-1825-0097")
    assert demoted_orcid["id"] == 6
    assert demoted_orcid["status"] == "pending"
    assert demoted_orcid["decided_by"] is None
    assert demoted_orcid["revision"] == 1
    assert ambiguous_store.get_by_username("orcid-hyphen-github")["status"] == "approved"

    with sqlite3.connect(db_path) as check_conn:
        audit_rows = check_conn.execute(
            "SELECT user_id, username, action FROM approval_audit"
        ).fetchall()
    assert (2, "legacy-banned", "ban") in audit_rows
    assert audit_rows.count((6, "orcid_0000-0002-1825-0097", "orcid-grandfather-demoted")) == 1

    # When that ORCID user logs in, identity attaches while status stays 'pending' (NOT approved).
    attached_orcid = ambiguous_store.record_identity(
        "0000-0002-1825-0097", "orcid_0000-0002-1825-0097", provider="orcid"
    )
    assert attached_orcid["id"] == 6
    assert attached_orcid["provider"] == "orcid"
    assert attached_orcid["provider_user_id"] == "0000-0002-1825-0097"
    assert attached_orcid["status"] == "pending"

    # Once genuinely admin-approved as provider='orcid', re-running migration preserves 'approved'.
    ambiguous_store.decide(attached_orcid["id"], attached_orcid["revision"], "approve", "admin")
    ambiguous_store.initialize()
    assert ambiguous_store.status("orcid_0000-0002-1825-0097") == "approved"

    # P1: With no authoritative legacy_provider, BOTH github and oauth fail closed on legacy rows.
    with pytest.raises(approval.ApprovalError, match="cannot be claimed"):
        ambiguous_store.record_identity("1001", "legacy-approved", provider="github")
    with pytest.raises(approval.ApprovalError, match="cannot be claimed"):
        ambiguous_store.record_identity(
            "oidc-sub-42", "oauth.researcher@uni.example.org", provider="oauth"
        )

    # P1 (a): With legacy_provider="github", GitHub upgrades cleanly while oauth is rejected.
    gh_store = approval.ApprovalStore(db_path, legacy_provider="github")
    with pytest.raises(approval.ApprovalError, match="cannot be claimed"):
        gh_store.record_identity("1001", "legacy-approved", provider="oauth")
    gh_upgraded = gh_store.record_identity("1001", "legacy-renamed", provider="github")
    assert gh_upgraded["id"] == 1
    assert gh_upgraded["provider"] == "github"
    assert gh_upgraded["provider_user_id"] == "1001"
    assert gh_upgraded["github_id"] == "1001"
    assert gh_upgraded["username"] == "legacy-renamed"
    assert gh_upgraded["status"] == "approved"

    # P1 (b): With legacy_provider="oauth", generic oauth upgrades cleanly while github is rejected.
    oauth_store = approval.ApprovalStore(db_path, legacy_provider="oauth")
    with pytest.raises(approval.ApprovalError, match="cannot be claimed"):
        oauth_store.record_identity("5555", "oauth-numeric-sub", provider="github")
    oauth_upgraded = oauth_store.record_identity(
        "oidc-sub-42", "oauth.researcher@uni.example.org", provider="oauth"
    )
    assert oauth_upgraded["id"] == 4
    assert oauth_upgraded["provider"] == "oauth"
    assert oauth_upgraded["provider_user_id"] == "oidc-sub-42"
    assert oauth_upgraded["github_id"] is None
    assert oauth_upgraded["status"] == "approved"

    oauth_num = oauth_store.record_identity("5555", "oauth-numeric-sub", provider="oauth")
    assert oauth_num["id"] == 5
    assert oauth_num["provider"] == "oauth"
    assert oauth_num["status"] == "approved"

    # P1 (d): ORCID can NEVER be set as legacy_provider and can NEVER claim a legacy row.
    with pytest.raises(ValueError, match="legacy_provider"):
        approval.ApprovalStore(db_path, legacy_provider="orcid")
    with sqlite3.connect(db_path) as raw_conn:
        raw_conn.execute(
            "INSERT INTO approval_users (provider, provider_user_id, github_id, username, status) "
            "VALUES ('legacy', '0000-0002-1694-233X', '0000-0002-1694-233X', 'legacy-orcid-id-collision', 'approved')"
        )
        raw_conn.commit()
    with pytest.raises(approval.ApprovalError, match="cannot be claimed"):
        gh_store.record_identity(
            "0000-0002-1694-233X", "orcid_0000-0002-1694-233x", provider="orcid"
        )

    # Grandfathering marker preserved so rollout migration does not re-run.
    assert gh_store.grandfather(["brand-new-user"]) == 0
    assert gh_store.status("brand-new-user") == "unapproved"

    # Grandfathered non-orcid user can later attach GitHub identity without losing approval.
    attached = gh_store.record_identity("1003", "legacy-grandfathered", provider="github")
    assert attached["id"] == 3
    assert attached["provider"] == "github"
    assert attached["provider_user_id"] == "1003"
    assert attached["status"] == "approved"


def test_migration_normalizes_duplicate_unicode_whitespace_provider_user_ids(tmp_path):
    db_path = tmp_path / "partial-migration-unicode.sqlite3"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE approval_users (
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
        CREATE TABLE approval_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE decision_tokens (
            nonce_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES approval_users(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL,
            action TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used_at INTEGER
        );
        CREATE TABLE approval_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            created_at TEXT NOT NULL,
            details_json TEXT
        );
        """
    )
    # Insert duplicate ASCII and Unicode whitespace values (\t, \n, \u00a0) that SQLite TRIM() ignores.
    conn.executemany(
        "INSERT INTO approval_users (provider, provider_user_id, github_id, username, status) VALUES (?, ?, ?, ?, ?)",
        [
            ("github", "", None, "empty-user-1", "approved"),
            ("github", "\t", None, "tab-user-1", "approved"),
            ("github", "\t", None, "tab-user-2", "approved"),
            ("github", "\n", None, "nl-user-1", "approved"),
            ("github", "\n", None, "nl-user-2", "approved"),
            ("github", "\u00a0", None, "nbsp-user-1", "approved"),
            ("github", "\u00a0", None, "nbsp-user-2", "approved"),
            ("\u00a0\t", "\n\u00a0", "7777", "legacy-with-unicode-ws", "approved"),
        ],
    )
    conn.commit()
    conn.close()

    store = approval.ApprovalStore(db_path)
    store.initialize()
    store.initialize()

    for uname in (
        "empty-user-1",
        "tab-user-1",
        "tab-user-2",
        "nl-user-1",
        "nl-user-2",
        "nbsp-user-1",
        "nbsp-user-2",
    ):
        rec = store.get_by_username(uname)
        assert rec["provider"] is None
        assert rec["provider_user_id"] is None

    legacy_rec = store.get_by_username("legacy-with-unicode-ws")
    assert legacy_rec["provider"] == "legacy"
    assert legacy_rec["provider_user_id"] == "7777"

    # Writes also reject Unicode whitespace-only provider_user_id values.
    with pytest.raises(approval.ApprovalError, match="stable account identifier"):
        store.record_identity("\u00a0\t\n", "ws-writer", provider="github")


def test_orcid_identity_approval_lifecycle_and_namespace_enforcement(store):
    orcid_id = "0000-0002-1694-233X"
    username = "orcid_0000-0002-1694-233x"

    created = store.record_identity(orcid_id, username, provider="orcid")
    assert created["provider"] == "orcid"
    assert created["provider_user_id"] == orcid_id
    assert created["github_id"] is None
    assert created["status"] == "unapproved"
    assert approval.provider_label(created) == "ORCID"
    assert approval.provider_account_id(created) == orcid_id

    # Submission succeeds for ORCID without a github_id.
    submitted, should_notify = store.submit(
        username,
        email="researcher@example.edu",
        university="Example Institute",
        reason="Neuroimaging compute access via ORCID.",
        request=request_details(),
        cooldown_seconds=3600,
    )
    assert should_notify is True
    assert submitted["status"] == "pending"

    # Approve -> Ban -> Revoke (ban survives) -> Unban -> Revoke (non-ban resets).
    approved = store.decide(submitted["id"], submitted["revision"], "approve", "admin")
    assert store.status(username) == "approved"

    banned = store.decide(approved["id"], approved["revision"], "ban", "admin")
    assert store.status(username) == "banned"
    assert store.revoke_for_hub_deletion(username) is False
    assert store.status(username) == "banned"

    unbanned = store.decide(banned["id"], banned["revision"], "unban", "admin")
    assert unbanned["status"] == "approved"
    assert store.revoke_for_hub_deletion(username) is True
    revoked = store.get_by_username(username)
    assert revoked["status"] == "unapproved"
    assert revoked["provider"] == "orcid"
    assert revoked["provider_user_id"] == orcid_id
    assert revoked["email"] is None

    # Namespace collision, checksum, and Unicode digit rejections.
    with pytest.raises(approval.ApprovalError, match="ORCID"):
        store.record_identity("9999", "orcid_0000-0002-1825-0097", provider="github")
    with pytest.raises(approval.ApprovalError, match="AAF"):
        store.record_identity("9999", "user@example.edu", provider="github")
    with pytest.raises(approval.ApprovalError, match="orcid_"):
        store.record_identity("0000-0002-1825-0097", "user@example.edu", provider="orcid")
    with pytest.raises(approval.ApprovalError, match="orcid_"):
        store.record_identity("0000-0002-1825-0097", "orcid_0000-0001-2345-6789", provider="orcid")
    for bad_orcid in (
        "not-an-orcid",
        "0000-0002-1825-009X",  # invalid checksum (expected 7)
        "0000-0002-1825-0098",  # invalid checksum (expected 7)
        "００００-０００２-１８２５-００９７",  # Unicode fullwidth digits
    ):
        with pytest.raises(approval.ApprovalError, match="invalid ORCID iD"):
            store.record_identity(bad_orcid, f"orcid_{bad_orcid.lower()}", provider="orcid")


def test_orcid_spawn_and_oauth_gates_enforce_mandatory_approval(tmp_path, monkeypatch):
    class _StubHTTPError(Exception):
        def __init__(self, status_code, log_message=""):
            super().__init__(log_message)
            self.status_code = status_code

    class _StubAuthenticator:
        def __init__(self, **kwargs):
            pass

        async def update_auth_model(self, auth_model):
            return auth_model

        def check_blocked_users(self, username, authentication=None):
            return True

        def delete_user(self, user):
            return None

        def get_handlers(self, app):
            return []

    class _StubOAuthAuthorizeHandler:
        async def get(self, *args, **kwargs):
            return "ok-get"

        def post(self, *args, **kwargs):
            return "ok-post"

    class _StubJupyterHubApp:
        async def init_spawners(self, *args, **kwargs):
            return None

    fake_oauthenticator = types.ModuleType("oauthenticator")
    fake_github = types.ModuleType("oauthenticator.github")
    fake_github.GitHubOAuthenticator = _StubAuthenticator
    fake_generic = types.ModuleType("oauthenticator.generic")
    fake_generic.GenericOAuthenticator = _StubAuthenticator
    fake_tornado = types.ModuleType("tornado")
    fake_web = types.ModuleType("tornado.web")
    fake_web.HTTPError = _StubHTTPError
    fake_web.authenticated = lambda fn: fn
    fake_log = types.ModuleType("tornado.log")
    fake_log.app_log = types.SimpleNamespace(
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        exception=lambda *a, **k: None,
    )
    fake_tornado.web = fake_web
    fake_jh = types.ModuleType("jupyterhub")
    fake_jh_handlers = types.ModuleType("jupyterhub.handlers")
    fake_jh_base = types.ModuleType("jupyterhub.handlers.base")
    fake_jh_base.BaseHandler = object
    fake_jh_utils = types.ModuleType("jupyterhub.utils")
    fake_jh_utils.url_path_join = lambda *parts: "/".join(p.strip("/") for p in parts)
    fake_jh_utils.maybe_future = lambda v: v
    fake_jh_api = types.ModuleType("jupyterhub.apihandlers")
    fake_jh_auth = types.ModuleType("jupyterhub.apihandlers.auth")
    fake_jh_auth.OAuthAuthorizeHandler = _StubOAuthAuthorizeHandler
    fake_jh_app = types.ModuleType("jupyterhub.app")
    fake_jh_app.JupyterHub = _StubJupyterHubApp

    stubs = {
        "oauthenticator": fake_oauthenticator,
        "oauthenticator.github": fake_github,
        "oauthenticator.generic": fake_generic,
        "tornado": fake_tornado,
        "tornado.web": fake_web,
        "tornado.log": fake_log,
        "jupyterhub": fake_jh,
        "jupyterhub.handlers": fake_jh_handlers,
        "jupyterhub.handlers.base": fake_jh_base,
        "jupyterhub.utils": fake_jh_utils,
        "jupyterhub.apihandlers": fake_jh_api,
        "jupyterhub.apihandlers.auth": fake_jh_auth,
        "jupyterhub.app": fake_jh_app,
    }

    monkeypatch.setenv("USER_APPROVAL_SMTP_PASSWORD", "smtp-pass")
    monkeypatch.setenv("USER_APPROVAL_TOKEN_SECRET", "s" * 40)

    class _AttrDict(dict):
        def __getattr__(self, key):
            return self[key]

        def __setattr__(self, key, val):
            self[key] = val

    c = _AttrDict(
        JupyterHub=_AttrDict(authenticator_class="github"),
        Authenticator=_AttrDict(),
        Spawner=_AttrDict(),
    )
    cfg = {
        "custom.userApproval": {
            "enabled": True,
            "aafLoginEnabled": True,
            "databasePath": str(tmp_path / "approval.sqlite3"),
            "adminEmail": "admin@example.test",
            "smtpUsername": "mail@example.test",
            "publicUrl": "https://example.test",
        },
        "custom.orcidOAuth": {"enabled": True},
    }

    with mock.patch.dict(sys.modules, stubs):
        runtime = approval.install(c, lambda key, default=None: cfg.get(key, default))
        assert c.Authenticator.auto_login is False

        orcid_user = types.SimpleNamespace(name="orcid_0000-0002-1694-233x", admin=False)
        aaf_user = types.SimpleNamespace(name="researcher@example.edu", admin=False)

        # Unapproved ORCID user is blocked on spawn AND OAuth authorize (GET and POST).
        with pytest.raises(_StubHTTPError) as spawn_err:
            asyncio.run(c.Spawner.pre_spawn_hook(types.SimpleNamespace(user=orcid_user)))
        assert spawn_err.value.status_code == 403

        with pytest.raises(_StubHTTPError) as oauth_get_err:
            asyncio.run(
                _StubOAuthAuthorizeHandler.get(types.SimpleNamespace(current_user=orcid_user))
            )
        assert oauth_get_err.value.status_code == 403

        with pytest.raises(_StubHTTPError) as oauth_post_err:
            _StubOAuthAuthorizeHandler.post(types.SimpleNamespace(current_user=orcid_user))
        assert oauth_post_err.value.status_code == 403

        # AAF user is still auto-permitted (and ORCID is never mistaken for AAF).
        asyncio.run(c.Spawner.pre_spawn_hook(types.SimpleNamespace(user=aaf_user)))
        assert (
            asyncio.run(
                _StubOAuthAuthorizeHandler.get(types.SimpleNamespace(current_user=aaf_user))
            )
            == "ok-get"
        )

        # Approving the ORCID user unlocks spawn and OAuth authorize.
        rec = runtime.store.record_identity(
            "0000-0002-1694-233X", orcid_user.name, provider="orcid"
        )
        approved = runtime.store.decide(rec["id"], rec["revision"], "approve", "admin")
        asyncio.run(c.Spawner.pre_spawn_hook(types.SimpleNamespace(user=orcid_user)))
        assert (
            asyncio.run(
                _StubOAuthAuthorizeHandler.get(types.SimpleNamespace(current_user=orcid_user))
            )
            == "ok-get"
        )
        assert (
            _StubOAuthAuthorizeHandler.post(types.SimpleNamespace(current_user=orcid_user))
            == "ok-post"
        )

        # Banning the ORCID user immediately blocks login, spawn, and OAuth authorize.
        runtime.store.decide(approved["id"], approved["revision"], "ban", "admin")
        auth = c.JupyterHub.authenticator_class()
        assert auth.check_blocked_users(orcid_user.name) is False
        with pytest.raises(_StubHTTPError) as banned_spawn:
            asyncio.run(c.Spawner.pre_spawn_hook(types.SimpleNamespace(user=orcid_user)))
        assert banned_spawn.value.status_code == 403
        with pytest.raises(_StubHTTPError) as banned_oauth:
            _StubOAuthAuthorizeHandler.post(types.SimpleNamespace(current_user=orcid_user))
        assert banned_oauth.value.status_code == 403


def test_install_rejects_non_boolean_enabled_flags():
    c = types.SimpleNamespace(
        JupyterHub=types.SimpleNamespace(authenticator_class="github"),
        Authenticator=types.SimpleNamespace(),
        Spawner=types.SimpleNamespace(),
    )
    for bad_cfg in (
        {"custom.userApproval": {"enabled": "false"}},
        {"custom.userApproval": {"enabled": "true"}},
        {"custom.userApproval": {"enabled": 1}},
        {
            "custom.userApproval": {"enabled": True},
            "custom.orcidOAuth": {"enabled": "false"},
        },
        {
            "custom.userApproval": {"enabled": True, "aafLoginEnabled": "false"},
        },
    ):
        with pytest.raises(RuntimeError, match="must be a boolean"):
            approval.install(c, lambda k, d=None, m=bad_cfg: m.get(k, d))


def test_legacy_provider_resolution_never_defaults_unset_or_unknown_to_github(tmp_path, monkeypatch):
    # Direct helper checks across unset, empty, unrecognized, dotted, short, and wrapped classes.
    class _FakeGitHub:
        pass

    class _FakeGeneric:
        pass

    class _WrappedGitHub(_FakeGitHub):
        pass

    class _WrappedGeneric(_FakeGeneric):
        pass

    class _UnknownAuth:
        pass

    assert approval.resolve_legacy_provider(None, github_cls=_FakeGitHub, generic_cls=_FakeGeneric) is None
    assert approval.resolve_legacy_provider("", github_cls=_FakeGitHub, generic_cls=_FakeGeneric) is None
    assert approval.resolve_legacy_provider("   ", github_cls=_FakeGitHub, generic_cls=_FakeGeneric) is None
    assert approval.resolve_legacy_provider("cilogon", github_cls=_FakeGitHub, generic_cls=_FakeGeneric) is None
    assert approval.resolve_legacy_provider(
        "oauthenticator.cilogon.CILogonOAuthenticator",
        github_cls=_FakeGitHub,
        generic_cls=_FakeGeneric,
    ) is None
    assert approval.resolve_legacy_provider(
        _UnknownAuth, github_cls=_FakeGitHub, generic_cls=_FakeGeneric
    ) is None
    assert approval.resolve_legacy_provider(
        "github", github_cls=_FakeGitHub, generic_cls=_FakeGeneric
    ) == "github"
    assert approval.resolve_legacy_provider(
        "oauthenticator.github.GitHubOAuthenticator",
        github_cls=_FakeGitHub,
        generic_cls=_FakeGeneric,
    ) == "github"
    assert approval.resolve_legacy_provider(
        _WrappedGitHub, github_cls=_FakeGitHub, generic_cls=_FakeGeneric
    ) == "github"
    assert approval.resolve_legacy_provider(
        "generic", github_cls=_FakeGitHub, generic_cls=_FakeGeneric
    ) == "oauth"
    assert approval.resolve_legacy_provider(
        "oauth", github_cls=_FakeGitHub, generic_cls=_FakeGeneric
    ) == "oauth"
    assert approval.resolve_legacy_provider(
        "oauthenticator.generic.GenericOAuthenticator",
        github_cls=_FakeGitHub,
        generic_cls=_FakeGeneric,
    ) == "oauth"
    assert approval.resolve_legacy_provider(
        _WrappedGeneric, github_cls=_FakeGitHub, generic_cls=_FakeGeneric
    ) == "oauth"

    # End-to-end install() tests with real/stubbed Hub config verifying:
    # (a) unset authenticator -> legacy_provider is None (rejects legacy claims)
    # (b) unrecognized authenticator -> legacy_provider is None (rejects legacy claims)
    # (c) "oauthenticator.generic.GenericOAuthenticator" -> "oauth" (rejects GitHub claims)
    # (d) ApprovalStore(legacy_provider="oauth") rejects per-call override & GitHub claims.
    class _StubAuthBase:
        def __init__(self, **kwargs):
            pass

        async def update_auth_model(self, auth_model):
            return auth_model

        def check_blocked_users(self, username, authentication=None):
            return True

        def delete_user(self, user):
            return None

        def get_handlers(self, app):
            return []

    class _StubGitHub(_StubAuthBase):
        pass

    class _StubGeneric(_StubAuthBase):
        pass

    class _StubOAuthAuthorizeHandler:
        async def get(self, *args, **kwargs):
            return "ok"

        def post(self, *args, **kwargs):
            return "ok"

    class _StubJupyterHubApp:
        async def init_spawners(self, *args, **kwargs):
            return None

    fake_oauthenticator = types.ModuleType("oauthenticator")
    fake_github = types.ModuleType("oauthenticator.github")
    fake_github.GitHubOAuthenticator = _StubGitHub
    fake_generic = types.ModuleType("oauthenticator.generic")
    fake_generic.GenericOAuthenticator = _StubGeneric
    fake_tornado = types.ModuleType("tornado")
    fake_web = types.ModuleType("tornado.web")
    fake_web.HTTPError = RuntimeError
    fake_web.authenticated = lambda fn: fn
    fake_log = types.ModuleType("tornado.log")
    fake_log.app_log = types.SimpleNamespace(
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        exception=lambda *a, **k: None,
    )
    fake_tornado.web = fake_web
    fake_jh = types.ModuleType("jupyterhub")
    fake_jh_handlers = types.ModuleType("jupyterhub.handlers")
    fake_jh_base = types.ModuleType("jupyterhub.handlers.base")
    fake_jh_base.BaseHandler = object
    fake_jh_utils = types.ModuleType("jupyterhub.utils")
    fake_jh_utils.url_path_join = lambda *parts: "/".join(p.strip("/") for p in parts)
    fake_jh_utils.maybe_future = lambda v: v
    fake_jh_api = types.ModuleType("jupyterhub.apihandlers")
    fake_jh_auth = types.ModuleType("jupyterhub.apihandlers.auth")
    fake_jh_auth.OAuthAuthorizeHandler = _StubOAuthAuthorizeHandler
    fake_jh_app = types.ModuleType("jupyterhub.app")
    fake_jh_app.JupyterHub = _StubJupyterHubApp

    stubs = {
        "oauthenticator": fake_oauthenticator,
        "oauthenticator.github": fake_github,
        "oauthenticator.generic": fake_generic,
        "tornado": fake_tornado,
        "tornado.web": fake_web,
        "tornado.log": fake_log,
        "jupyterhub": fake_jh,
        "jupyterhub.handlers": fake_jh_handlers,
        "jupyterhub.handlers.base": fake_jh_base,
        "jupyterhub.utils": fake_jh_utils,
        "jupyterhub.apihandlers": fake_jh_api,
        "jupyterhub.apihandlers.auth": fake_jh_auth,
        "jupyterhub.app": fake_jh_app,
    }
    monkeypatch.setenv("USER_APPROVAL_SMTP_PASSWORD", "smtp-pass")
    monkeypatch.setenv("USER_APPROVAL_TOKEN_SECRET", "s" * 40)

    def _seed_legacy_db(path):
        conn = sqlite3.connect(path)
        conn.executescript(
            """
            CREATE TABLE approval_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                github_id TEXT UNIQUE,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                status TEXT NOT NULL DEFAULT 'unapproved'
                    CHECK(status IN ('unapproved','pending','approved','rejected','banned')),
                email TEXT, university TEXT, reason TEXT,
                request_ip TEXT, request_ip_source TEXT,
                location_city TEXT, location_region TEXT,
                location_country TEXT, location_country_code TEXT,
                location_source TEXT, requested_at TEXT,
                decided_at TEXT, decided_by TEXT,
                revision INTEGER NOT NULL DEFAULT 0,
                last_notified_at INTEGER
            );
            CREATE TABLE approval_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE decision_tokens (
                nonce_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES approval_users(id) ON DELETE CASCADE,
                revision INTEGER NOT NULL, action TEXT NOT NULL,
                expires_at INTEGER NOT NULL, used_at INTEGER
            );
            CREATE TABLE approval_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER, username TEXT NOT NULL,
                action TEXT NOT NULL, actor TEXT NOT NULL,
                created_at TEXT NOT NULL, details_json TEXT
            );
            INSERT INTO approval_users (id, github_id, username, status, decided_by, revision)
            VALUES (1, 'sub-999', 'legacy-user', 'approved', 'admin', 1);
            """
        )
        conn.commit()
        conn.close()

    class _AttrDict(dict):
        def __getattr__(self, key):
            return self[key]

        def __setattr__(self, key, val):
            self[key] = val

    with mock.patch.dict(sys.modules, stubs):
        # (a) Unset authenticator -> legacy_provider is None -> rejects legacy claims.
        db_unset = tmp_path / "unset.sqlite3"
        _seed_legacy_db(db_unset)
        c_unset = _AttrDict(JupyterHub=_AttrDict(), Authenticator=_AttrDict(), Spawner=_AttrDict())
        rt_unset = approval.install(
            c_unset,
            lambda k, d=None: {
                "custom.userApproval": {
                    "enabled": True,
                    "databasePath": str(db_unset),
                    "adminEmail": "admin@example.test",
                    "smtpUsername": "mail@example.test",
                    "publicUrl": "https://example.test",
                }
            }.get(k, d),
        )
        assert rt_unset.store.legacy_provider is None
        with pytest.raises(approval.ApprovalError, match="cannot be claimed"):
            rt_unset.store.record_identity("sub-999", "legacy-user", provider="github")

        # (b) Unrecognized authenticator -> legacy_provider is None -> rejects legacy claims.
        db_unknown = tmp_path / "unknown.sqlite3"
        _seed_legacy_db(db_unknown)
        c_unknown = _AttrDict(
            JupyterHub=_AttrDict(authenticator_class="oauthenticator.cilogon.CILogonOAuthenticator"),
            Authenticator=_AttrDict(),
            Spawner=_AttrDict(),
        )
        rt_unknown = approval.install(
            c_unknown,
            lambda k, d=None: {
                "custom.userApproval": {
                    "enabled": True,
                    "databasePath": str(db_unknown),
                    "adminEmail": "admin@example.test",
                    "smtpUsername": "mail@example.test",
                    "publicUrl": "https://example.test",
                }
            }.get(k, d),
        )
        assert rt_unknown.store.legacy_provider is None
        with pytest.raises(approval.ApprovalError, match="cannot be claimed"):
            rt_unknown.store.record_identity("sub-999", "legacy-user", provider="github")

        # (c) Fully qualified "oauthenticator.generic.GenericOAuthenticator" -> "oauth"
        #     (rejects GitHub claims; upgrades matching OAuth claim).
        db_generic = tmp_path / "generic.sqlite3"
        _seed_legacy_db(db_generic)
        c_generic = _AttrDict(
            JupyterHub=_AttrDict(authenticator_class="oauthenticator.generic.GenericOAuthenticator"),
            Authenticator=_AttrDict(),
            Spawner=_AttrDict(),
        )
        rt_generic = approval.install(
            c_generic,
            lambda k, d=None: {
                "custom.userApproval": {
                    "enabled": True,
                    "databasePath": str(db_generic),
                    "adminEmail": "admin@example.test",
                    "smtpUsername": "mail@example.test",
                    "publicUrl": "https://example.test",
                }
            }.get(k, d),
        )
        assert rt_generic.store.legacy_provider == "oauth"
        assert issubclass(c_generic.JupyterHub.authenticator_class, _StubGeneric)
        with pytest.raises(approval.ApprovalError, match="cannot be claimed"):
            rt_generic.store.record_identity("sub-999", "legacy-user", provider="github")
        # (d) record_identity() has no per-call legacy_provider override to bypass store config.
        with pytest.raises(TypeError):
            rt_generic.store.record_identity(
                "sub-999", "legacy-user", provider="github", legacy_provider="github"
            )
        upgraded = rt_generic.store.record_identity("sub-999", "legacy-user", provider="oauth")
        assert upgraded["provider"] == "oauth"
        assert upgraded["status"] == "approved"
