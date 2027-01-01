"""Offline keyboard and layout checks with the installed Hub UI.

Run with the repository's JupyterHub test dependencies, Playwright and Chromium.
All requests are fulfilled locally. The server and account records are fixtures.
"""

import datetime
import pathlib
import types
import unittest
from urllib.parse import urlsplit

import jinja2
from jupyterhub._data import DATA_FILES_PATH
from playwright.sync_api import expect, sync_playwright


CHART = pathlib.Path(__file__).resolve().parents[1]
HUB = pathlib.Path(DATA_FILES_PATH)
ORIGIN = "https://hub.example.invalid"


class HubInterface(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        engine = sync_playwright().start()
        cls.addClassCleanup(engine.stop)
        cls.browser = engine.chromium.launch()
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page(viewport={"width": 390, "height": 844})
        self.addCleanup(self.page.close)
        self.page.route("**/*", self.respond)
        self.requests = []
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def respond(self, route):
        url = urlsplit(route.request.url)
        if url.netloc != "hub.example.invalid":
            return route.abort()
        path = url.path
        if path.startswith("/hub/static/"):
            asset = (HUB / path.removeprefix("/hub/")).resolve()
            if asset.is_relative_to(HUB / "static") and asset.is_file():
                return route.fulfill(path=asset)
        if path.startswith("/hub/api/"):
            self.requests.append((route.request.method, path))
            if path.endswith("/resources"):
                def profile(name, cores, mode):
                    limits = {"cpu": {"limit": cores}, "memory": {"limit_human": "8 GiB"}}
                    return {"slug": name, "mode": mode, "resources": limits}

                return route.fulfill(json={
                    "server": {"pod_uid": "example"},
                    "resize": {"state": "requested" if route.request.method == "POST" else "idle"},
                    "options": [profile("Small", 2, "current"), profile("Medium", 4, "live"),
                                profile("Large", 8, "live")],
                })
            if path == "/hub/api/users":
                return route.fulfill(json={
                    "items": [{"name": "example-researcher", "admin": False, "servers": {},
                               "roles": [], "groups": [], "last_activity": None}],
                    "_pagination": {"total": 1, "offset": 0, "limit": 100, "next": None},
                })
            if route.request.method == "DELETE":
                return route.fulfill(status=204)
        if path == self.path:
            return route.fulfill(content_type="text/html", body=self.html)
        return route.fulfill(status=404)

    def render(self, page, tre=False, named=False, login_service="Example", resize=True, custom_html=""):
        templates = CHART.parent / "tre/files" if tre else CHART / "files/branding"
        env = jinja2.Environment(
            loader=jinja2.FileSystemLoader([templates, HUB / "templates", HUB]),
            autoescape=True,
        )
        user = types.SimpleNamespace(
            name="researcher", json_escaped_name="researcher",
            spawner=types.SimpleNamespace(options_form=True),
            all_spawners=lambda include_default: [
                types.SimpleNamespace(name="analysis", active=True, ready=True, last_activity=None)
            ],
            server_url=lambda name: "/user/researcher/" + name + "/",
        )
        now = datetime.datetime(2025, 1, 1)
        self.path = "/hub/" + page
        self.html = env.get_template(page + ".html").render(
            static_url=lambda name, **_: "/hub/static/" + name,
            base_url="/hub/", prefix="/", user=None if page in ("login", "404") else user,
            default_server=types.SimpleNamespace(active=True), url="/user/researcher/",
            allow_named_servers=named, named_server_limit_per_user=2,
            status_code=404 if page == "404" else 200,
            login_url="/hub/login", logout_url="/hub/logout",
            authenticator=types.SimpleNamespace(request_otp=False),
            authenticator_login_url="/hub/oauth_login", login_service=login_service,
            custom_html=custom_html, xsrf="fixture",
            oauth_client=types.SimpleNamespace(description="Example app", redirect_uri="/callback"),
            allowed_scopes=["read:users"], scope_descriptions=[],
            owner=types.SimpleNamespace(name="owner"), spawner=types.SimpleNamespace(name="analysis"),
            spawner_url="/user/owner/analysis/", code="invitation", next_url="/hub/home",
            spawner_options_form='<input name="profile" value="medium">',
            parsed_scopes={"admin-ui"}, api_page_limit=100,
            branding_enabled=True, branding_title="Example Hub", pod_resize_enabled=resize,
            api_tokens=[dict(api_id="one", scopes=["read:users"], note="example" * 12,
                             created=now, expires_at=None, last_activity=None)],
            oauth_clients=[dict(token_id="two", tokens=[{"scopes": ["self"]}],
                                description="Example application", last_activity=None, created=now)],
        )
        self.page.goto(ORIGIN + self.path)

    def check_width(self, width):
        self.page.set_viewport_size({"width": width, "height": 844})
        self.assertEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)

    def test_stop_and_resize_by_keyboard(self):
        self.render("home")
        self.page.wait_for_function("window._jupyterhub_page_loaded")
        self.page.locator(".navbar-toggler").focus()
        self.page.keyboard.press("Tab")
        expect(self.page.locator("#stop")).to_be_focused()
        expect(self.page.get_by_role("button", name="Apply now — Medium — 4 CPU")).to_be_visible()
        self.page.get_by_role("button", name="Apply now — Large — 8 CPU").press("Enter")
        expect(self.page.get_by_role("status")).to_be_focused()
        self.page.locator("#stop").press("Space")
        expect(self.page.locator("#start")).to_have_text("Start My Server")
        expect(self.page.locator("#start")).to_be_focused()
        self.assertEqual([req for req in self.requests if req[0] != "GET"], [
            ("POST", "/hub/api/users/researcher/server/resources"),
            ("DELETE", "/hub/api/users/researcher/server"),
        ])

    def test_login_theme_and_tre(self):
        for tre in (False, True):
            self.render("login", tre=tre)
            self.check_width(320)
            sign_in = self.page.locator(".service-login .btn-jupyter")
            expect(sign_in).to_have_css("background-color", "rgb(181, 71, 8)")
            if not tre:
                toggle = self.page.locator("#dark-theme-toggle")
                self.page.emulate_media(color_scheme="dark")
                expect(toggle).to_have_attribute("aria-pressed", "true")
                toggle.press("Space")
                expect(toggle).to_have_attribute("aria-pressed", "false")
                self.page.locator("summary").press("Enter")
                expect(self.page.locator("details p")).to_be_visible()

    def test_provider_choices_are_reachable_in_order(self):
        choices = (("AAF", "oauth_login"), ("GitHub", "github/oauth_login"),
                   ("ORCID", "orcid/oauth_login"))
        buttons = " ".join(
            f'<a class="btn btn-jupyter btn-lg" href="{path}">Sign in with {name}</a>'
            for name, path in choices
        )
        self.render("login", custom_html=f'<div class="service-login">{buttons}</div>')
        for width in (320, 390, 576, 768, 1280):
            with self.subTest(width=width):
                self.check_width(width)
                self.page.locator("#dark-theme-toggle").focus()
                for name, path in choices:
                    self.page.keyboard.press("Tab")
                    button = self.page.get_by_role("link", name="Sign in with " + name)
                    expect(button).to_be_focused()
                    expect(button).to_have_attribute("href", path)
                    rect = button.bounding_box()
                    self.assertGreaterEqual(rect["x"], 0)
                    self.assertLessEqual(rect["x"] + rect["width"], width)
                self.page.keyboard.press("Tab")
                expect(self.page.locator("summary")).to_be_focused()

    def test_upstream_form_keeps_xsrf_and_labels(self):
        for tre in (False, True):
            with self.subTest(tre=tre):
                self.render("login", tre=tre, login_service="")
                form = self.page.locator("#login-main form")
                expect(form.locator('input[name="_xsrf"]')).to_have_value("fixture")
                expect(form.get_by_label("Username")).to_be_visible()
                expect(form.get_by_label("Password")).to_be_visible()
                self.check_width(320)

    def test_upstream_server_options_and_consent_forms(self):
        for page, title, field, value in (
            ("spawn", "Server options", "profile", "medium"),
            ("oauth", "Authorize access", "scopes", "read:users"),
            ("accept-share", "Accept sharing invitation", "code", "invitation"),
        ):
            with self.subTest(page=page):
                self.render(page)
                expect(self.page).to_have_title(title + " — Example Hub")
                main = self.page.get_by_role("main")
                expect(main).to_have_count(1)
                form = main.locator("form")
                expect(form.locator(f'input[name="{field}"]')).to_have_value(value)
                expect(form.locator('button[type="submit"]')).to_be_visible()
                if page != "spawn":
                    expect(form.locator('input[name="_xsrf"]')).to_have_value("fixture")
                self.check_width(320)

    def test_named_resources_and_stop_by_keyboard(self):
        self.render("home", named=True)
        self.page.wait_for_function("window._jupyterhub_page_loaded")
        self.page.get_by_role("button", name="Resources for analysis").press("Space")
        panel = self.page.get_by_role("heading", name="Resources (analysis)")
        expect(panel).to_be_focused()
        expect(self.page.get_by_role("button", name="Apply now — Medium")).to_be_visible()
        self.assertIn(("GET", "/hub/api/users/researcher/servers/analysis/resources"), self.requests)
        self.page.get_by_role("button", name="Stop analysis").press("Enter")
        expect(self.page.get_by_role("link", name="Start analysis")).to_be_focused()
        expect(self.page.get_by_role("button", name="Resources for analysis")).to_be_hidden()
        expect(panel).to_be_hidden()
        self.assertIn(("DELETE", "/hub/api/users/researcher/servers/analysis"), self.requests)

    def test_stop_keeps_focus_if_user_moved_while_waiting(self):
        pending = []
        self.page.route("**/api/users/researcher/server", pending.append)
        self.render("home", resize=False)
        self.page.wait_for_function("window._jupyterhub_page_loaded")
        with self.page.expect_request("**/api/users/researcher/server"):
            self.page.locator("#stop").press("Enter")
        toggle = self.page.locator("#dark-theme-toggle")
        toggle.focus()
        pending.pop().fulfill(status=204)
        expect(self.page.locator("#start")).to_have_text("Start My Server")
        expect(toggle).to_be_focused()

    def test_previous_server_response_does_not_replace_current_controls(self):
        pending = []
        self.page.route("**/servers/analysis/resources", pending.append)
        self.render("home", named=True)
        apply = self.page.get_by_role("button", name="Apply now — Medium")
        expect(apply).to_be_visible()
        self.page.get_by_role("button", name="Resources for analysis").press("Enter")
        expect(apply).to_be_hidden()
        self.page.get_by_role("button", name="Show default server resources").press("Enter")
        expect(apply).to_be_visible()
        with self.page.expect_event("requestfinished", predicate=lambda req: "/analysis/" in req.url):
            pending.pop().fulfill(json={"resize": {"state": "error", "message": "Old response"}})
        self.page.evaluate("() => new Promise(requestAnimationFrame)")
        expect(apply).to_be_visible()
        expect(self.page.get_by_text("Old response")).to_have_count(0)

    def test_signed_out_error_recovery(self):
        self.render("404")
        self.check_width(320)
        expect(self.page.get_by_role("main")).to_have_count(1)
        expect(self.page).to_have_title("Page not found — Example Hub")
        home = self.page.get_by_role("link", name="Back to Home")
        expect(home).to_have_attribute("href", "/hub/home")
        expect(home).to_have_css("background-color", "rgb(181, 71, 8)")
        expect(self.page.get_by_role("link", name="Sign in")).to_have_attribute("href", "/hub/login")

    def test_tables_keep_their_actions_in_view(self):
        for page, selector in (("token", ".revoke-token-btn"), ("admin", ".user-row .actions button")):
            self.render(page)
            actions = self.page.locator(selector)
            expect(actions.first).to_be_visible()
            for width in (320, 390, 768, 1280):
                with self.subTest(page=page, width=width):
                    self.check_width(width)
                    for action in actions.all():
                        if action.is_visible():
                            rect = action.bounding_box()
                            self.assertGreaterEqual(rect["x"], 0)
                            self.assertLessEqual(rect["x"] + rect["width"], width)


if __name__ == "__main__":
    unittest.main()
