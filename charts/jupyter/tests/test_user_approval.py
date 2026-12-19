import importlib.util
from pathlib import Path

import pytest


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
