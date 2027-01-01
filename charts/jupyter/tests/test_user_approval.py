import asyncio
import hashlib
from html.parser import HTMLParser
import importlib.util
import os
import sqlite3
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import yaml


MODULE_PATH = Path(__file__).parents[1] / "files" / "user_approval.py"
SPEC = importlib.util.spec_from_file_location("user_approval", MODULE_PATH)
approval = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(approval)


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


class _FormFieldParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.inputs: dict[str, dict[str, str | None]] = {}
        self.textareas: dict[str, dict[str, str | None]] = {}

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)
        name = attr_map.get("name")
        if tag == "input" and name:
            self.inputs[name] = attr_map
        elif tag == "textarea" and name:
            self.textareas[name] = attr_map


class _AttrDict(dict):
    def __getattr__(self, key):
        return self[key]

    def __setattr__(self, key, val):
        self[key] = val


def _make_hub_stubs():
    class _StubHTTPError(Exception):
        def __init__(self, status_code, log_message=""):
            super().__init__(log_message)
            self.status_code = status_code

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
            return "ok-get"

        def post(self, *args, **kwargs):
            return "ok-post"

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
    return stubs, types.SimpleNamespace(
        HTTPError=_StubHTTPError,
        GitHub=_StubGitHub,
        Generic=_StubGeneric,
        OAuthAuthorizeHandler=_StubOAuthAuthorizeHandler,
    )


class UserApprovalTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_path = Path(tmp.name)
        self.store = approval.ApprovalStore(self.tmp_path / "approval.sqlite3")
        self.store.initialize()

    def test_first_rollout_grandfathers_existing_users_once(self):
        names = (name for name in ["Alice", "bob"])
        self.assertEqual(self.store.grandfather(names, blocked_users=["bob"]), 1)
        self.assertEqual(self.store.status("alice"), "approved")
        self.assertEqual(self.store.status("bob"), "unapproved")
        self.assertEqual(self.store.grandfather(["charlie"]), 0)

    def test_rollout_migration_fills_missing_users_without_overwriting_decisions(self):
        self.store.record_identity("1234", "alice")
        self.store.submit(
            "alice",
            email="alice@example.edu",
            university="Example University",
            reason="Reproducible neuroimaging analysis for a research project.",
            request=request_details(),
            cooldown_seconds=3600,
        )
        self.assertEqual(self.store.grandfather(["alice", "bob"]), 1)
        self.assertEqual(self.store.status("alice"), "pending")
        self.assertEqual(self.store.status("bob"), "approved")
        self.assertEqual(self.store.grandfather(["charlie"]), 0)

    def test_github_id_survives_username_change(self):
        first = self.store.record_identity("1234", "old-name")
        renamed = self.store.record_identity("1234", "new-name")
        self.assertEqual(first["id"], renamed["id"])
        self.assertEqual(renamed["username"], "new-name")
        self.assertIsNone(self.store.get_by_username("old-name"))

    def test_submission_captures_ip_location_and_rate_limits_email(self):
        first, notify = submit(self.store)
        self.assertIs(notify, True)
        self.assertEqual(first["status"], "pending")
        self.assertEqual(first["request_ip"], "203.0.113.9")
        self.assertEqual(first["location_city"], "Brisbane")
        self.assertEqual(approval.rough_location(first), "Brisbane, Queensland, Australia")

        second, notify = self.store.submit(
            "alice",
            email="alice@example.edu",
            university="Example University",
            reason="Updated reproducible neuroimaging analysis research request.",
            request=request_details(),
            cooldown_seconds=3600,
        )
        self.assertIs(notify, False)
        self.assertEqual(second["revision"], first["revision"])

    def test_admin_records_separate_applications_from_login_only_identities(self):
        self.store.record_identity("5678", "login-only")
        submit(self.store)

        applications, login_only = approval.partition_admin_records(self.store.list_users())

        self.assertEqual([record["username"] for record in applications], ["alice"])
        self.assertEqual([record["username"] for record in login_only], ["login-only"])
        self.assertEqual(approval.admin_status(applications[0]), "pending")
        self.assertEqual(approval.admin_status(login_only[0]), "not submitted")

    def test_admin_records_are_loaded_one_page_at_a_time(self):
        for number in range(30):
            self.store.record_identity(str(number), f"user-{number:02d}")

        records = self.store.list_users(limit=25, offset=0)
        next_page = self.store.list_users(limit=25, offset=25)

        self.assertEqual(self.store.count_users(), 30)
        self.assertEqual(len(records), 25)
        self.assertEqual(len(next_page), 5)
        self.assertTrue(
            {record["id"] for record in records}.isdisjoint(
                record["id"] for record in next_page
            )
        )

    def test_single_use_signed_decision_token(self):
        record, _ = submit(self.store)
        tokens = approval.DecisionTokens("x" * 64, self.store, ttl_seconds=600)
        token = tokens.issue(record, "approve", now=1000)

        inspected, _, pending = tokens.inspect(token, now=1001)
        self.assertEqual(inspected["a"], "approve")
        self.assertEqual(pending["status"], "pending")

        with self.assertRaisesRegex(approval.ApprovalError, "expired"):
            tokens.review(token, now=1601)

        decided = tokens.consume(token, "admin", now=1001)
        self.assertEqual(decided["status"], "approved")
        self.assertEqual(decided["decided_by"], "admin")
        with self.assertRaises(approval.DecisionAlreadyApplied):
            tokens.consume(token, "admin", now=1002)
        self.assertIsNone(tokens.review(token, now=1002))

    def test_token_is_bound_to_action_and_revision(self):
        record, _ = submit(self.store)
        tokens = approval.DecisionTokens("x" * 64, self.store, ttl_seconds=600)
        token = tokens.issue(record, "approve", now=1000)
        self.store.submit(
            "alice",
            email="alice@example.edu",
            university="Example University",
            reason="A materially updated reproducible neuroimaging research request.",
            request=request_details(),
            cooldown_seconds=0,
        )
        with self.assertRaisesRegex(approval.ApprovalError, "changed"):
            tokens.inspect(token, now=1001)

    def test_ban_and_unban_are_durable_state_transitions(self):
        record, _ = submit(self.store)
        approved = self.store.decide(record["id"], record["revision"], "approve", "admin")
        banned = self.store.decide(approved["id"], approved["revision"], "ban", "admin")
        self.assertEqual(self.store.status("alice"), "banned")
        unbanned = self.store.decide(banned["id"], banned["revision"], "unban", "admin")
        self.assertEqual(unbanned["status"], "approved")

    def test_hub_user_deletion_requires_a_fresh_request(self):
        record, _ = submit(self.store)
        approved = self.store.decide(record["id"], record["revision"], "approve", "admin")

        self.assertIs(self.store.revoke_for_hub_deletion("Alice"), True)
        revoked = self.store.get_by_username("alice")
        self.assertEqual(revoked["status"], "unapproved")
        self.assertEqual(revoked["github_id"], "1234")
        self.assertIsNone(revoked["email"])
        self.assertIsNone(revoked["reason"])
        self.assertEqual(revoked["revision"], approved["revision"] + 1)

        requested, notify = self.store.submit(
            "alice",
            email="alice@example.edu",
            university="Example University",
            reason="New request after Hub account deletion.",
            request=request_details(),
            cooldown_seconds=3600,
        )
        self.assertIs(notify, True)
        self.assertEqual(requested["status"], "pending")

    def test_hub_user_deletion_does_not_clear_a_ban(self):
        record, _ = submit(self.store)
        banned = self.store.decide(record["id"], record["revision"], "ban", "admin")

        self.assertIs(self.store.revoke_for_hub_deletion("alice"), False)
        self.assertEqual(self.store.get_by_username("alice")["revision"], banned["revision"])
        self.assertEqual(self.store.status("alice"), "banned")

    def test_trusted_proxy_chain_uses_rightmost_untrusted_address(self):
        ip, source = approval.client_ip(
            "10.42.1.1",
            {"X-Forwarded-For": "198.51.100.99, 203.0.113.8, 10.42.0.9"},
            ["10.42.0.0/16"],
        )
        self.assertEqual(ip, "203.0.113.8")
        self.assertEqual(source, "x-forwarded-for")

    def test_trusted_proxy_chain_normalizes_ipv4_mapped_ipv6_hops(self):
        ip, source = approval.client_ip(
            "::ffff:10.42.1.194",
            {"X-Forwarded-For": "198.51.100.99, ::ffff:10.42.1.160"},
            ["10.42.0.0/16"],
        )
        self.assertEqual(ip, "198.51.100.99")
        self.assertEqual(source, "x-forwarded-for")

    def test_untrusted_peer_cannot_spoof_forwarded_header(self):
        ip, source = approval.client_ip(
            "203.0.113.8",
            {"X-Forwarded-For": "198.51.100.99"},
            ["10.42.0.0/16"],
        )
        self.assertEqual(ip, "203.0.113.8")
        self.assertEqual(source, "remote-peer")

    def test_short_reason_and_browser_validated_email_reach_backend(self):
        values = approval.validate_form("browser-validates-this", "University", "x")
        self.assertEqual(values["email"], "browser-validates-this")
        self.assertEqual(values["reason"], "x")

    def test_signup_handler_renders_email_input_and_reason_without_minlength(self):
        stubs, _ = _make_hub_stubs()
        env = {
            "USER_APPROVAL_SMTP_PASSWORD": "smtp-pass",
            "USER_APPROVAL_TOKEN_SECRET": "s" * 40,
        }
        c = _AttrDict(
            JupyterHub=_AttrDict(authenticator_class="github"),
            Authenticator=_AttrDict(),
            Spawner=_AttrDict(),
        )
        cfg = {
            "custom.userApproval": {
                "enabled": True,
                "databasePath": str(self.tmp_path / "signup-handler.sqlite3"),
                "adminEmail": "admin@example.test",
                "smtpUsername": "mail@example.test",
                "publicUrl": "https://example.test",
            }
        }
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.dict(sys.modules, stubs):
            approval.install(c, lambda key, default=None: cfg.get(key, default))
            auth = c.JupyterHub.authenticator_class()
            handlers = dict(auth.get_handlers(None))
            signup_cls = handlers["/signup"]

            rendered = []
            handler = signup_cls()
            handler.authenticator = auth
            handler.current_user = types.SimpleNamespace(name="alice", admin=False)
            handler.hub = types.SimpleNamespace(base_url="/hub/")
            handler.xsrf_token = b"test-xsrf"
            handler.redirect = lambda url: self.fail(f"unexpected redirect to {url}")
            handler.finish = rendered.append
            asyncio.run(handler.get())

        self.assertEqual(len(rendered), 1)
        parser = _FormFieldParser()
        parser.feed(rendered[0])
        parser.close()
        self.assertIn("reason", parser.textareas)
        self.assertNotIn("minlength", parser.textareas["reason"])
        self.assertIn("email", parser.inputs)
        self.assertEqual(parser.inputs["email"].get("type"), "email")
        self.assertIn("required", parser.inputs["email"])

    def test_form_validation_rejects_missing_or_unsafe_requests(self):
        cases = [
            ("", "University", "Research"),
            ("a@example.edu\nBcc: attacker@example.org", "University", "Research"),
            ("a@example.edu, victim@example.org", "University", "Research"),
            ("a@example.edu; victim@example.org", "University", "Research"),
            ("Victim <a@example.edu>", "University", "Research"),
            ("a@example.edu", "", "Research"),
            ("a@example.edu", "University", ""),
        ]
        for email, university, reason in cases:
            with self.subTest(email=email, university=university, reason=reason):
                with self.assertRaises(approval.ApprovalError):
                    approval.validate_form(email, university, reason)

    def test_values_user_approval_module_sha256_matches_file(self):
        expected = hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest()[:12]
        values_path = Path(__file__).parents[1] / "values.yaml"
        parsed = yaml.safe_load(values_path.read_text(encoding="utf-8"))
        self.assertEqual(parsed["jupyterhub"]["custom"]["userApprovalModuleSha256"], expected)

    def test_grandfather_excludes_reserved_orcid_usernames_case_insensitively(self):
        inserted = self.store.grandfather(
            [
                "Alice",
                "orcid_0000-0002-1825-0097",
                "ORCID_0000-0002-1694-233x",
                "orcid_legacy_placeholder",
            ]
        )
        self.assertEqual(inserted, 1)
        self.assertEqual(self.store.status("alice"), "approved")
        self.assertIsNone(self.store.get_by_username("orcid_0000-0002-1825-0097"))
        self.assertEqual(self.store.status("orcid_0000-0002-1825-0097"), "unapproved")
        self.assertIsNone(self.store.get_by_username("orcid_0000-0002-1694-233x"))

        # Subsequent ORCID login creates an unapproved record (never inheriting approval).
        rec = self.store.record_identity(
            "0000-0002-1825-0097", "orcid_0000-0002-1825-0097", provider="orcid"
        )
        self.assertEqual(rec["status"], "unapproved")
        self.assertEqual(rec["provider"], "orcid")

    def test_legacy_origin_main_sqlite_migration_authoritative_provider_and_orcid_demotion(self):
        """Exact origin/main schema testing authoritative legacy attribution & orcid_* demotion."""
        db_path = self.tmp_path / "legacy-approval.sqlite3"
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
        self.assertEqual(demoted_orcid["id"], 6)
        self.assertEqual(demoted_orcid["status"], "pending")
        self.assertIsNone(demoted_orcid["decided_by"])
        self.assertEqual(demoted_orcid["revision"], 1)
        self.assertEqual(ambiguous_store.get_by_username("orcid-hyphen-github")["status"], "approved")

        with sqlite3.connect(db_path) as check_conn:
            audit_rows = check_conn.execute(
                "SELECT user_id, username, action FROM approval_audit"
            ).fetchall()
        self.assertIn((2, "legacy-banned", "ban"), audit_rows)
        self.assertEqual(audit_rows.count((6, "orcid_0000-0002-1825-0097", "orcid-grandfather-demoted")), 1)

        # When that ORCID user logs in, identity attaches while status stays 'pending' (NOT approved).
        attached_orcid = ambiguous_store.record_identity(
            "0000-0002-1825-0097", "orcid_0000-0002-1825-0097", provider="orcid"
        )
        self.assertEqual(attached_orcid["id"], 6)
        self.assertEqual(attached_orcid["provider"], "orcid")
        self.assertEqual(attached_orcid["provider_user_id"], "0000-0002-1825-0097")
        self.assertEqual(attached_orcid["status"], "pending")

        # Once genuinely admin-approved as provider='orcid', re-running migration preserves 'approved'.
        ambiguous_store.decide(attached_orcid["id"], attached_orcid["revision"], "approve", "admin")
        ambiguous_store.initialize()
        self.assertEqual(ambiguous_store.status("orcid_0000-0002-1825-0097"), "approved")

        # P1: With no authoritative legacy_provider, BOTH github and oauth fail closed on legacy rows.
        with self.assertRaisesRegex(approval.ApprovalError, "cannot be claimed"):
            ambiguous_store.record_identity("1001", "legacy-approved", provider="github")
        with self.assertRaisesRegex(approval.ApprovalError, "cannot be claimed"):
            ambiguous_store.record_identity(
                "oidc-sub-42", "oauth.researcher@uni.example.org", provider="oauth"
            )

        # P1 (a): With legacy_provider="github", GitHub upgrades cleanly while oauth is rejected.
        gh_store = approval.ApprovalStore(db_path, legacy_provider="github")
        with self.assertRaisesRegex(approval.ApprovalError, "cannot be claimed"):
            gh_store.record_identity("1001", "legacy-approved", provider="oauth")
        gh_upgraded = gh_store.record_identity("1001", "legacy-renamed", provider="github")
        self.assertEqual(gh_upgraded["id"], 1)
        self.assertEqual(gh_upgraded["provider"], "github")
        self.assertEqual(gh_upgraded["provider_user_id"], "1001")
        self.assertEqual(gh_upgraded["github_id"], "1001")
        self.assertEqual(gh_upgraded["username"], "legacy-renamed")
        self.assertEqual(gh_upgraded["status"], "approved")

        # P1 (b): With legacy_provider="oauth", generic oauth upgrades cleanly while github is rejected.
        oauth_store = approval.ApprovalStore(db_path, legacy_provider="oauth")
        with self.assertRaisesRegex(approval.ApprovalError, "cannot be claimed"):
            oauth_store.record_identity("5555", "oauth-numeric-sub", provider="github")
        oauth_upgraded = oauth_store.record_identity(
            "oidc-sub-42", "oauth.researcher@uni.example.org", provider="oauth"
        )
        self.assertEqual(oauth_upgraded["id"], 4)
        self.assertEqual(oauth_upgraded["provider"], "oauth")
        self.assertEqual(oauth_upgraded["provider_user_id"], "oidc-sub-42")
        self.assertIsNone(oauth_upgraded["github_id"])
        self.assertEqual(oauth_upgraded["status"], "approved")

        oauth_num = oauth_store.record_identity("5555", "oauth-numeric-sub", provider="oauth")
        self.assertEqual(oauth_num["id"], 5)
        self.assertEqual(oauth_num["provider"], "oauth")
        self.assertEqual(oauth_num["status"], "approved")

        # P1 (d): ORCID can NEVER be set as legacy_provider and can NEVER claim a legacy row.
        with self.assertRaisesRegex(ValueError, "legacy_provider"):
            approval.ApprovalStore(db_path, legacy_provider="orcid")
        with sqlite3.connect(db_path) as raw_conn:
            raw_conn.execute(
                "INSERT INTO approval_users (provider, provider_user_id, github_id, username, status) "
                "VALUES ('legacy', '0000-0002-1694-233X', '0000-0002-1694-233X', 'legacy-orcid-id-collision', 'approved')"
            )
            raw_conn.commit()
        with self.assertRaisesRegex(approval.ApprovalError, "cannot be claimed"):
            gh_store.record_identity(
                "0000-0002-1694-233X", "orcid_0000-0002-1694-233x", provider="orcid"
            )

        # Grandfathering marker preserved so rollout migration does not re-run.
        self.assertEqual(gh_store.grandfather(["brand-new-user"]), 0)
        self.assertEqual(gh_store.status("brand-new-user"), "unapproved")

        # Grandfathered non-orcid user can later attach GitHub identity without losing approval.
        attached = gh_store.record_identity("1003", "legacy-grandfathered", provider="github")
        self.assertEqual(attached["id"], 3)
        self.assertEqual(attached["provider"], "github")
        self.assertEqual(attached["provider_user_id"], "1003")
        self.assertEqual(attached["status"], "approved")

    def test_migration_normalizes_duplicate_unicode_whitespace_provider_user_ids(self):
        db_path = self.tmp_path / "partial-migration-unicode.sqlite3"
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
            self.assertIsNone(rec["provider"])
            self.assertIsNone(rec["provider_user_id"])

        legacy_rec = store.get_by_username("legacy-with-unicode-ws")
        self.assertEqual(legacy_rec["provider"], "legacy")
        self.assertEqual(legacy_rec["provider_user_id"], "7777")

        # Writes also reject Unicode whitespace-only provider_user_id values.
        with self.assertRaisesRegex(approval.ApprovalError, "stable account identifier"):
            store.record_identity("\u00a0\t\n", "ws-writer", provider="github")

    def test_orcid_identity_approval_lifecycle_and_namespace_enforcement(self):
        orcid_id = "0000-0002-1694-233X"
        username = "orcid_0000-0002-1694-233x"

        created = self.store.record_identity(orcid_id, username, provider="orcid")
        self.assertEqual(created["provider"], "orcid")
        self.assertEqual(created["provider_user_id"], orcid_id)
        self.assertIsNone(created["github_id"])
        self.assertEqual(created["status"], "unapproved")
        self.assertEqual(approval.provider_label(created), "ORCID")
        self.assertEqual(approval.provider_account_id(created), orcid_id)

        # Submission succeeds for ORCID without a github_id.
        submitted, should_notify = self.store.submit(
            username,
            email="researcher@example.edu",
            university="Example Institute",
            reason="Neuroimaging compute access via ORCID.",
            request=request_details(),
            cooldown_seconds=3600,
        )
        self.assertIs(should_notify, True)
        self.assertEqual(submitted["status"], "pending")

        # Approve -> Ban -> Revoke (ban survives) -> Unban -> Revoke (non-ban resets).
        approved = self.store.decide(submitted["id"], submitted["revision"], "approve", "admin")
        self.assertEqual(self.store.status(username), "approved")

        banned = self.store.decide(approved["id"], approved["revision"], "ban", "admin")
        self.assertEqual(self.store.status(username), "banned")
        self.assertIs(self.store.revoke_for_hub_deletion(username), False)
        self.assertEqual(self.store.status(username), "banned")

        unbanned = self.store.decide(banned["id"], banned["revision"], "unban", "admin")
        self.assertEqual(unbanned["status"], "approved")
        self.assertIs(self.store.revoke_for_hub_deletion(username), True)
        revoked = self.store.get_by_username(username)
        self.assertEqual(revoked["status"], "unapproved")
        self.assertEqual(revoked["provider"], "orcid")
        self.assertEqual(revoked["provider_user_id"], orcid_id)
        self.assertIsNone(revoked["email"])

        # Namespace collision, checksum, and Unicode digit rejections.
        with self.assertRaisesRegex(approval.ApprovalError, "ORCID"):
            self.store.record_identity("9999", "orcid_0000-0002-1825-0097", provider="github")
        with self.assertRaisesRegex(approval.ApprovalError, "AAF"):
            self.store.record_identity("9999", "user@example.edu", provider="github")
        with self.assertRaisesRegex(approval.ApprovalError, "orcid_"):
            self.store.record_identity("0000-0002-1825-0097", "user@example.edu", provider="orcid")
        with self.assertRaisesRegex(approval.ApprovalError, "orcid_"):
            self.store.record_identity("0000-0002-1825-0097", "orcid_0000-0001-2345-6789", provider="orcid")
        for bad_orcid in (
            "not-an-orcid",
            "0000-0002-1825-009X",  # invalid checksum (expected 7)
            "0000-0002-1825-0098",  # invalid checksum (expected 7)
            "００００-０００２-１８２５-００９７",  # Unicode fullwidth digits
        ):
            with self.assertRaisesRegex(approval.ApprovalError, "invalid ORCID iD"):
                self.store.record_identity(bad_orcid, f"orcid_{bad_orcid.lower()}", provider="orcid")

    def test_orcid_spawn_and_oauth_gates_enforce_mandatory_approval(self):
        stubs, refs = _make_hub_stubs()
        env = {
            "USER_APPROVAL_SMTP_PASSWORD": "smtp-pass",
            "USER_APPROVAL_TOKEN_SECRET": "s" * 40,
        }
        c = _AttrDict(
            JupyterHub=_AttrDict(authenticator_class="github"),
            Authenticator=_AttrDict(),
            Spawner=_AttrDict(),
        )
        cfg = {
            "custom.userApproval": {
                "enabled": True,
                "aafLoginEnabled": True,
                "databasePath": str(self.tmp_path / "orcid-gates.sqlite3"),
                "adminEmail": "admin@example.test",
                "smtpUsername": "mail@example.test",
                "publicUrl": "https://example.test",
            },
            "custom.orcidOAuth": {"enabled": True},
        }

        with mock.patch.dict(os.environ, env, clear=False), mock.patch.dict(sys.modules, stubs):
            runtime = approval.install(c, lambda key, default=None: cfg.get(key, default))
            self.assertIs(c.Authenticator.auto_login, False)

            orcid_user = types.SimpleNamespace(name="orcid_0000-0002-1694-233x", admin=False)
            aaf_user = types.SimpleNamespace(name="researcher@example.edu", admin=False)

            # Unapproved ORCID user is blocked on spawn AND OAuth authorize (GET and POST).
            with self.assertRaises(refs.HTTPError) as spawn_err:
                asyncio.run(c.Spawner.pre_spawn_hook(types.SimpleNamespace(user=orcid_user)))
            self.assertEqual(spawn_err.exception.status_code, 403)

            with self.assertRaises(refs.HTTPError) as oauth_get_err:
                asyncio.run(
                    refs.OAuthAuthorizeHandler.get(types.SimpleNamespace(current_user=orcid_user))
                )
            self.assertEqual(oauth_get_err.exception.status_code, 403)

            with self.assertRaises(refs.HTTPError) as oauth_post_err:
                refs.OAuthAuthorizeHandler.post(types.SimpleNamespace(current_user=orcid_user))
            self.assertEqual(oauth_post_err.exception.status_code, 403)

            # AAF user is still auto-permitted (and ORCID is never mistaken for AAF).
            asyncio.run(c.Spawner.pre_spawn_hook(types.SimpleNamespace(user=aaf_user)))
            self.assertEqual(
                asyncio.run(
                    refs.OAuthAuthorizeHandler.get(types.SimpleNamespace(current_user=aaf_user))
                ),
                "ok-get",
            )

            # Approving the ORCID user unlocks spawn and OAuth authorize.
            rec = runtime.store.record_identity(
                "0000-0002-1694-233X", orcid_user.name, provider="orcid"
            )
            approved = runtime.store.decide(rec["id"], rec["revision"], "approve", "admin")
            asyncio.run(c.Spawner.pre_spawn_hook(types.SimpleNamespace(user=orcid_user)))
            self.assertEqual(
                asyncio.run(
                    refs.OAuthAuthorizeHandler.get(types.SimpleNamespace(current_user=orcid_user))
                ),
                "ok-get",
            )
            self.assertEqual(
                refs.OAuthAuthorizeHandler.post(types.SimpleNamespace(current_user=orcid_user)),
                "ok-post",
            )

            # Banning the ORCID user immediately blocks login, spawn, and OAuth authorize.
            runtime.store.decide(approved["id"], approved["revision"], "ban", "admin")
            auth = c.JupyterHub.authenticator_class()
            self.assertIs(auth.check_blocked_users(orcid_user.name), False)
            with self.assertRaises(refs.HTTPError) as banned_spawn:
                asyncio.run(c.Spawner.pre_spawn_hook(types.SimpleNamespace(user=orcid_user)))
            self.assertEqual(banned_spawn.exception.status_code, 403)
            with self.assertRaises(refs.HTTPError) as banned_oauth:
                refs.OAuthAuthorizeHandler.post(types.SimpleNamespace(current_user=orcid_user))
            self.assertEqual(banned_oauth.exception.status_code, 403)

    def test_install_rejects_non_boolean_enabled_flags(self):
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
            with self.subTest(bad_cfg=bad_cfg):
                with self.assertRaisesRegex(RuntimeError, "must be a boolean"):
                    approval.install(c, lambda k, d=None, m=bad_cfg: m.get(k, d))

    def test_legacy_provider_resolution_never_defaults_unset_or_unknown_to_github(self):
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

        self.assertIsNone(approval.resolve_legacy_provider(None, github_cls=_FakeGitHub, generic_cls=_FakeGeneric))
        self.assertIsNone(approval.resolve_legacy_provider("", github_cls=_FakeGitHub, generic_cls=_FakeGeneric))
        self.assertIsNone(approval.resolve_legacy_provider("   ", github_cls=_FakeGitHub, generic_cls=_FakeGeneric))
        self.assertIsNone(approval.resolve_legacy_provider("cilogon", github_cls=_FakeGitHub, generic_cls=_FakeGeneric))
        self.assertIsNone(
            approval.resolve_legacy_provider(
                "oauthenticator.cilogon.CILogonOAuthenticator",
                github_cls=_FakeGitHub,
                generic_cls=_FakeGeneric,
            )
        )
        self.assertIsNone(
            approval.resolve_legacy_provider(
                _UnknownAuth, github_cls=_FakeGitHub, generic_cls=_FakeGeneric
            )
        )
        self.assertEqual(
            approval.resolve_legacy_provider(
                "github", github_cls=_FakeGitHub, generic_cls=_FakeGeneric
            ),
            "github",
        )
        self.assertEqual(
            approval.resolve_legacy_provider(
                "oauthenticator.github.GitHubOAuthenticator",
                github_cls=_FakeGitHub,
                generic_cls=_FakeGeneric,
            ),
            "github",
        )
        self.assertEqual(
            approval.resolve_legacy_provider(
                _WrappedGitHub, github_cls=_FakeGitHub, generic_cls=_FakeGeneric
            ),
            "github",
        )
        self.assertEqual(
            approval.resolve_legacy_provider(
                "generic", github_cls=_FakeGitHub, generic_cls=_FakeGeneric
            ),
            "oauth",
        )
        self.assertEqual(
            approval.resolve_legacy_provider(
                "oauth", github_cls=_FakeGitHub, generic_cls=_FakeGeneric
            ),
            "oauth",
        )
        self.assertEqual(
            approval.resolve_legacy_provider(
                "oauthenticator.generic.GenericOAuthenticator",
                github_cls=_FakeGitHub,
                generic_cls=_FakeGeneric,
            ),
            "oauth",
        )
        self.assertEqual(
            approval.resolve_legacy_provider(
                _WrappedGeneric, github_cls=_FakeGitHub, generic_cls=_FakeGeneric
            ),
            "oauth",
        )

        stubs, refs = _make_hub_stubs()
        env = {
            "USER_APPROVAL_SMTP_PASSWORD": "smtp-pass",
            "USER_APPROVAL_TOKEN_SECRET": "s" * 40,
        }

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

        with mock.patch.dict(os.environ, env, clear=False), mock.patch.dict(sys.modules, stubs):
            # (a) Unset authenticator -> legacy_provider is None -> rejects legacy claims.
            db_unset = self.tmp_path / "unset.sqlite3"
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
            self.assertIsNone(rt_unset.store.legacy_provider)
            with self.assertRaisesRegex(approval.ApprovalError, "cannot be claimed"):
                rt_unset.store.record_identity("sub-999", "legacy-user", provider="github")

            # (b) Unrecognized authenticator -> legacy_provider is None -> rejects legacy claims.
            db_unknown = self.tmp_path / "unknown.sqlite3"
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
            self.assertIsNone(rt_unknown.store.legacy_provider)
            with self.assertRaisesRegex(approval.ApprovalError, "cannot be claimed"):
                rt_unknown.store.record_identity("sub-999", "legacy-user", provider="github")

            # (c) Fully qualified "oauthenticator.generic.GenericOAuthenticator" -> "oauth"
            #     (rejects GitHub claims; upgrades matching OAuth claim).
            db_generic = self.tmp_path / "generic.sqlite3"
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
            self.assertEqual(rt_generic.store.legacy_provider, "oauth")
            self.assertTrue(issubclass(c_generic.JupyterHub.authenticator_class, refs.Generic))
            with self.assertRaisesRegex(approval.ApprovalError, "cannot be claimed"):
                rt_generic.store.record_identity("sub-999", "legacy-user", provider="github")
            # (d) record_identity() has no per-call legacy_provider override to bypass store config.
            with self.assertRaises(TypeError):
                rt_generic.store.record_identity(
                    "sub-999", "legacy-user", provider="github", legacy_provider="github"
                )
            upgraded = rt_generic.store.record_identity("sub-999", "legacy-user", provider="oauth")
            self.assertEqual(upgraded["provider"], "oauth")
            self.assertEqual(upgraded["status"], "approved")


if __name__ == "__main__":
    unittest.main()
