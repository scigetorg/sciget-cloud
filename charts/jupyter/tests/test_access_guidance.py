"""Sign-in and access request guidance, rendered with the installed Hub templates."""

import asyncio
import html
import importlib.util
import re
import types
from pathlib import Path
from unittest import mock

import jinja2
import pytest

pytest.importorskip("jupyterhub")
pytest.importorskip("oauthenticator")

from jupyterhub._data import DATA_FILES_PATH
from tornado import web
from traitlets.config import Config

FILES = Path(__file__).resolve().parents[1] / "files"
BRANDING = FILES / "branding"
NOTICE = 'id="scigethub-approval-notice"'
SPEC = importlib.util.spec_from_file_location("user_approval_guidance", FILES / "user_approval.py")
approval = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(approval)


def environment():
    hub = Path(DATA_FILES_PATH)
    return jinja2.Environment(
        loader=jinja2.FileSystemLoader([BRANDING, hub / "templates", hub]), autoescape=True
    )


def text(page):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", page)).split())


def login(providers, *, approval_enabled=True, **context):
    paths = {"AAF": "oauth_login", "GitHub": "github/oauth_login", "ORCID": "orcid/oauth_login"}
    custom = "".join(
        f'<a class="btn" href="{paths[name]}?next=%2Fhub%2Fhome">Sign in with {name}</a>'
        for name in providers
    )
    authenticator = types.SimpleNamespace(request_otp=False)
    if approval_enabled:
        authenticator.approval_runtime = object()
    values = {
        "base_url": "/hub/", "prefix": "/", "user": None, "login_url": "/hub/login",
        "logout_url": "/hub/logout", "static_url": lambda name, **_: "/hub/static/" + name,
        "xsrf": "fixture", "parsed_scopes": set(), "authenticator": authenticator,
        "authenticator_login_url": "/hub/github/oauth_login", "login_service": "GitHub",
        "custom_html": custom, "branding_enabled": True, "branding_title": "Example Hub",
    }
    return environment().get_template("login.html").render(**{**values, **context})


def test_dual_auth_uses_the_button_labels_the_notice_looks_for():
    source = (FILES / "dual_auth.py").read_text(encoding="utf-8")
    for name in ("AAF", "GitHub", "ORCID"):
        assert f">Sign in with {name}</a>" in source


@pytest.mark.parametrize("providers", [("GitHub",), ("AAF", "GitHub"), ("GitHub", "ORCID"),
                                       ("AAF", "GitHub", "ORCID")])
def test_approval_notice_precedes_every_provider_action(providers):
    page = login(providers)
    assert page.count(NOTICE) == 1
    for name in providers:
        assert page.index(NOTICE) < page.index(f">Sign in with {name}</a>")
    assert 'href="github/oauth_login?next=%2Fhub%2Fhome"' in page
    words = text(page)
    assert ("New here with GitHub or ORCID?" in words) == ("ORCID" in providers)
    assert ("AAF sign-in does not need this approval." in words) == ("AAF" in providers)
    assert "administrator approval is required" in words


def test_notice_covers_the_stock_github_button():
    page = login((), custom_html="")
    assert page.index(NOTICE) < page.index("Sign in with GitHub")


def test_sign_in_explains_approval_data_only_when_collected():
    providers = ("AAF", "GitHub")
    ordinary = login(providers, approval_enabled=False)
    assert "cookies to keep you signed in" in ordinary
    assert "IP address" not in ordinary
    assert "location service" not in login(providers)
    runtime = types.SimpleNamespace(geoip_enabled=True)
    enabled = login(providers, authenticator=types.SimpleNamespace(request_otp=False, approval_runtime=runtime))
    assert "sends your public IP address to a location service" in enabled
    assert "Privacy policy" not in enabled


def test_geolocation_errors_do_not_log_provider_request_data():
    log = mock.Mock()
    runtime = approval.ApprovalRuntime(
        {"geoIpUrl": "https://lookup.example.test/{ip}?access=test-only"}, None, None, log
    )
    with mock.patch.object(approval, "public_ip", return_value=True), \
            mock.patch("tornado.httpclient.AsyncHTTPClient") as client:
        client.return_value.fetch = mock.AsyncMock(side_effect=ValueError("192.0.2.20 access=test-only"))
        result = asyncio.run(runtime.geolocate("192.0.2.20"))
    assert result["location_source"] == "lookup-failed"
    log.warning.assert_called_once_with("Approval GeoIP lookup failed (%s)", "ValueError")


@pytest.mark.parametrize("providers, options", [
    (("AAF",), {}),
    (("AAF", "GitHub"), {"approval_enabled": False}),
    ((), {"custom_html": "", "login_service": "Example"}),
    (("AAF", "GitHub"), {"branding_enabled": False}),
])
def test_notice_is_absent_when_it_would_not_apply(providers, options):
    page = login(providers, **options)
    assert NOTICE not in page
    assert "administrator approval is required" not in page
    for name in providers:
        assert f"Sign in with {name}</a>" in page


@pytest.fixture
def signup(tmp_path, monkeypatch):
    """Run the real signup handler with a small transport in place of BaseHandler."""

    class Transport:
        xsrf_token = b"fixture"
        hub = types.SimpleNamespace(base_url="/hub/")
        request = types.SimpleNamespace(remote_ip="203.0.113.9", headers={}, method="GET")

        def finish(self, page):
            self.page = page

        def redirect(self, url):
            self.location = url

        def get_body_argument(self, name, default=""):
            return self.form.get(name, default)

    monkeypatch.setenv("USER_APPROVAL_SMTP_PASSWORD", "example")
    monkeypatch.setenv("USER_APPROVAL_TOKEN_SECRET", "example-" * 8)
    import jupyterhub.app
    from jupyterhub.apihandlers.auth import OAuthAuthorizeHandler
    from jupyterhub.handlers import base

    # install() wraps these process-wide. Restore them after each test.
    monkeypatch.setattr(jupyterhub.app.JupyterHub, "init_spawners",
                        jupyterhub.app.JupyterHub.init_spawners)
    for name, original in (("get", "_neurocloud_orig_get"), ("post", "_neurocloud_orig_post")):
        method = getattr(OAuthAuthorizeHandler, name)
        monkeypatch.setattr(OAuthAuthorizeHandler, original,
                            getattr(OAuthAuthorizeHandler, original, method), raising=False)
        monkeypatch.setattr(OAuthAuthorizeHandler, name, method)
    monkeypatch.setattr(base, "BaseHandler", Transport)

    config = Config()
    config.JupyterHub.authenticator_class = "github"
    settings = {"custom.userApproval": {
        "enabled": True, "aafLoginEnabled": True, "geoIpUrl": "",
        "databasePath": str(tmp_path / "approval.sqlite3"), "adminEmail": "admin@example.test",
        "smtpUsername": "mail@example.test", "publicUrl": "https://hub.example.test",
    }}
    runtime = approval.install(config, lambda key, default=None: settings.get(key, default))
    runtime.notify_admin = mock.AsyncMock(return_value=True)
    handlers = dict(config.JupyterHub.authenticator_class().get_handlers(None)[-4:])

    def run(method="get", *, username="researcher", admin=False, template_vars=None, env=None):
        handler = handlers[r"/signup"]()
        handler.page = handler.location = None
        handler.current_user = types.SimpleNamespace(name=username, admin=admin)
        handler.authenticator = types.SimpleNamespace(approval_runtime=runtime)
        handler.settings = {"jinja2_env_sync": env or environment(),
                            "template_vars": template_vars or {}}
        handler.form = {"email": "person@example.test", "university": "Example <University>",
                        "reason": "Teaching"}
        asyncio.run(getattr(handler, method)())
        return handler

    run.store = runtime.store
    run.runtime = runtime
    runtime.store.record_identity("1234", "researcher")
    return run


SUPPORT = {"branding_support_url": "https://help.example.test/access?a=1&b=2",
           "branding_support_label": "Access <help>"}


def test_privacy_guidance_follows_the_actual_lookup_setting(signup):
    signup.runtime.config["geoIpUrl"] = None
    assert not signup.runtime.geoip_enabled
    assert asyncio.run(signup.runtime.geolocate("192.0.2.20"))["location_source"] == "not-looked-up"
    page = signup().page
    assert "records your IP address" in page and "location service" not in page
    signup.runtime.config["geoIpUrl"] = "https://lookup.example.test/{ip}?access=test-only"
    page = signup(template_vars={"branding_privacy_url": "https://help.example.test/privacy"}).page
    assert "sends your public IP address to a location service" in page
    assert 'href="https://help.example.test/privacy"' in page
    assert "lookup.example.test" not in page and "test-only" not in page
    assert "Privacy policy" not in signup(template_vars={"branding_privacy_url": "mailto:bad@example.test"}).page


def test_request_pages_share_the_configured_support_link(signup):
    first = signup(template_vars=SUPPORT).page
    received = signup("post", template_vars=SUPPORT).page
    pending = signup(template_vars=SUPPORT).page
    record = signup.store.get_by_username("researcher")
    signup.store.decide(record["id"], record["revision"], "reject", "admin")
    rejected = signup(template_vars=SUPPORT).page
    for page, status in (
        (first, "Complete this form to request access."),
        (received, "Your request was saved and is pending administrator review."),
        (pending, "You do not need to submit it again."),
        (rejected, "Your previous request was not approved."),
    ):
        assert status in text(page)
        assert "@researcher" in page
        assert page.count('class="scigethub-support-note"') == 1
        assert 'href="https://help.example.test/access?a=1&amp;b=2"' in page
        assert "Access &lt;help&gt;" in page and "<help>" not in page
        assert "admin@example.test" not in page
    for form in (first, pending, rejected):
        assert 'name="_xsrf" value="fixture"' in form
        assert form.index("</form>") < form.index('class="scigethub-support-note"')
    assert 'href="/hub/signup">View request status</a>' in received


@pytest.mark.parametrize("url", ["", "javascript:alert(1)", "http://help.example.test/",
                                 'https://help.example.test/"onclick="x'])
def test_missing_or_unsafe_support_url_uses_the_invitation_fallback(signup, url):
    page = signup(template_vars={"branding_support_url": url}).page
    assert "<details" in page and "<summary>Need help with your access request?</summary>" in page
    assert "Ask the person who invited you or your workspace administrator." in page
    assert "javascript:" not in page and "onclick" not in page and "help.example.test" not in page


def test_chart_support_values_are_used_without_template_vars(signup):
    env = environment()
    env.loader = jinja2.ChoiceLoader([jinja2.DictLoader({"scigethub_vars.html": (
        '{% set scigethub_default_support_url = "mailto:help@example.test" %}'
        '{% set scigethub_default_support_label = "Email support" %}'
    )}), env.loader])
    assert '<a href="mailto:help@example.test">Email support</a>' in signup(env=env).page


def test_missing_branding_templates_do_not_block_a_request(signup):
    env = jinja2.Environment(loader=jinja2.DictLoader({}), autoescape=True)
    assert "Ask the person who invited you" in signup(env=env).page
    assert "Request received" in signup("post", env=env).page
    assert signup.store.status("researcher") == "pending"


def test_help_does_not_change_who_reaches_the_form(signup):
    assert signup(username="aaf_person").location == "/hub/spawn"
    assert signup(admin=True).location == "/hub/spawn"
    record = signup.store.get_by_username("researcher")
    signup.store.decide(record["id"], record["revision"], "approve", "admin")
    assert signup().location == "/hub/spawn"
    record = signup.store.get_by_username("researcher")
    signup.store.decide(record["id"], record["revision"], "ban", "admin")
    with pytest.raises(web.HTTPError) as denied:
        signup()
    assert denied.value.status_code == 403
