"""Offline keyboard and layout checks with the installed Hub UI.

Run with the pinned JupyterHub, KubeSpawner, Playwright and Chromium.
All requests are fulfilled locally. The server and account records are fixtures.
"""

import datetime
import pathlib
import types
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import jinja2
from jupyterhub._data import DATA_FILES_PATH
from kubespawner import KubeSpawner
from playwright.sync_api import expect, sync_playwright
from tornado.httputil import parse_body_arguments


CHART = pathlib.Path(__file__).resolve().parents[1]
HUB = pathlib.Path(DATA_FILES_PATH)
ORIGIN = "https://hub.example.invalid"


def launch_profiles():
    """Same shape as the apps chart, with release keys and a long label."""
    choices = {
        "general": {"display_name": "All Domains", "default": True},
        "omop": {"display_name": "OMOP VRE"},
        "science": {"display_name": "Data Science (includes AI Ready workshop)"},
        "science-v1": {"display_name": "Data Science v1"},
        **{f"domain-{n}": {"display_name": f"Domain {n}"} for n in range(10)},
    }
    return [
        dict(slug=size, display_name=size.title(),
             description=f"Resource limits: CPU {cpu}, Memory {2 * cpu}G.",
             profile_options={"image": {"display_name": "Notebook environment",
                                        "choices": choices.copy()}})
        for size, cpu in [("small", 4), ("medium", 8), ("large", 16)]
    ]


class HubInterface(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        engine = sync_playwright().start()
        cls.addClassCleanup(engine.stop)
        cls.browser = engine.chromium.launch()
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.requests = []
        self.errors = []
        self.open_page()

    def open_page(self, **options):
        self.page = self.browser.new_page(viewport={"width": 390, "height": 844}, **options)
        self.addCleanup(self.page.close)
        self.page.route("**/*", self.respond)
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
            if route.request.method == "POST":
                return route.fulfill(status=204)
            return route.fulfill(content_type="text/html", body=self.html)
        return route.fulfill(status=404)

    def render(self, page, tre=False, named=False, login_service="Example", resize=True, custom_html="",
               **overrides):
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
        context = dict(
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
        self.html = env.get_template(page + ".html").render({**context, **overrides})
        self.page.goto(ORIGIN + self.path)

    def chooser(self, profiles=None, saved=None, **options):
        # Keep KubeSpawner's actual template, defaults, saved selections and
        # parser. Only cluster calls are stubbed, even on a configured machine.
        with patch("kubespawner.spawner.load_config"), patch("kubespawner.spawner.shared_client"):
            self.spawner = KubeSpawner(_mock=True, profile_list=profiles or launch_profiles(),
                                       user_options=saved or {})
        self.render("spawn", spawner_options_form=self.spawner.options_form,
                    url="/hub/spawn?next=%2Fhub%2Fhome", **options)
        self.form = self.page.locator("#spawn_form")
        self.summary = self.form.locator("#scigethub-launch-preview")

    def submit_chooser(self):
        with self.page.expect_request(lambda req: req.method == "POST") as posted:
            self.form.get_by_role("button", name="Start").press("Enter")
        request = posted.value
        self.assertEqual(request.url, ORIGIN + "/hub/spawn?next=%2Fhub%2Fhome")
        values = {}
        parse_body_arguments(request.headers["content-type"], request.post_data_buffer, values, {})
        return self.spawner.options_from_form({k: [v.decode() for v in vs] for k, vs in values.items()})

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

    def test_first_notebook_walkthrough_is_specific_to_lab(self):
        title = "Run your first Python notebook"
        self.render("home", resize=False, workspace_starts_in_lab=False)
        expect(self.page.get_by_text(title)).to_have_count(0)
        self.render("home", resize=False, workspace_starts_in_lab=True)
        self.page.get_by_text(title).press("Enter")
        expect(self.page.locator("details code")).to_have_text("6 * 7")
        expect(self.page.locator("details samp")).to_have_text("42")
        self.check_width(320)

    def test_save_instructions_match_the_configured_storage(self):
        for persistent, destination in [(False, "to persistent storage"), (True, "in your home folder")]:
            with self.subTest(persistent=persistent):
                self.render("home", resize=False, workspace_starts_in_lab=True,
                            workspace_home_persistent=persistent)
                self.page.get_by_text("Run your first Python notebook").press("Enter")
                expect(self.page.get_by_text("Save the notebook " + destination)).to_be_visible()
                self.chooser(workspace_home_persistent=persistent)
                guide = self.page.locator(".scigethub-launch-guide")
                guide.locator("summary").press("Enter")
                expect(guide).to_contain_text("Save your work " + destination)
                if not persistent:
                    expect(guide).not_to_contain_text("home folder")

    def test_signed_in_application_access_help_tracks_active_integrations(self):
        summary = self.page.get_by_text("Access to connected applications", exact=True)
        self.render("home", resize=False)
        expect(summary).to_have_count(0)
        for microscopy in (True, False):
            self.render("home", resize=False, webknossos_enabled=microscopy, openmetadata_enabled=not microscopy,
                        branding_support_url="https://help.example.invalid/request",
                        branding_support_label="Request access")
            summary.press("Enter")
            expect(self.page.get_by_text("WEBKNOSSOS", exact=True)).to_have_count(int(microscopy))
            expect(self.page.get_by_text("OpenMetadata", exact=True)).to_have_count(int(not microscopy))
            expect(self.page.get_by_role("link", name="Request access")).to_have_attribute(
                "href", "https://help.example.invalid/request")
            self.check_width(320)

    def test_returning_to_a_stopped_workspace_offers_recovery(self):
        label = "OMOP VRE · Small · 4 CPU / 8G memory"
        options = dict(resize=False, workspace_home_persistent=True, workspace_idle_interval="3 hours",
                       xsrf_token="fixture")
        stopped = types.SimpleNamespace(active=False, workspace_launch=label, workspace_stop_reason="memory")
        self.render("home", default_server=stopped, url="/hub/spawn/researcher", **options)
        stopped_html = self.html
        running = types.SimpleNamespace(active=True, workspace_launch=label)
        self.render("home", default_server=running, **options)
        self.page.wait_for_function("window._jupyterhub_page_loaded")
        expect(self.page.get_by_text("Started with", exact=True)).to_be_visible()
        expect(self.page.get_by_text("Idle servers can stop after 3 hours", exact=False)).to_be_visible()
        self.page.get_by_text("Saving work and switching environments", exact=True).click()
        expect(self.page.get_by_text("Files saved in your home folder", exact=False)).to_be_visible()
        # A failed check or a still-running default server must leave the page alone.
        self.html = stopped_html
        for status, data in [(503, {}), (200, {"servers": []}), (200, {"servers": {"": {"ready": True}}}),
                             (200, {"servers": {"analysis": {}}})]:
            self.page.route("**/hub/api/user", lambda route: route.fulfill(status=status, json=data), times=1)
            with self.page.expect_response(ORIGIN + "/hub/api/user") as response:
                self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
            self.assertEqual(response.value.request.headers.get("x-xsrftoken"), "fixture")
            if "analysis" not in data.get("servers", {}):
                expect(self.page.locator("#stop")).to_be_visible()
        expect(self.page.get_by_text("Your last workspace ran out of memory.")).to_be_visible()
        expect(self.page.get_by_text("Last launch", exact=True)).to_be_visible()
        expect(self.page.get_by_role("link", name="Start My Server")).to_have_attribute("href", "/hub/spawn/researcher")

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

    def test_approval_is_visible_before_sign_in_on_mobile(self):
        buttons = "".join(
            f'<a class="btn btn-jupyter btn-lg" href="{name.lower()}/oauth_login">Sign in with {name}</a>'
            for name in ("AAF", "GitHub")
        )
        self.render("login", custom_html=f'<div class="service-login">{buttons}</div>',
                    authenticator=types.SimpleNamespace(request_otp=False, approval_runtime=True))
        for width in (320, 375, 390):
            with self.subTest(width=width):
                self.page.set_viewport_size({"width": width, "height": 667})
                notice = self.page.get_by_role("note")
                expect(notice).to_be_in_viewport(ratio=1)
                self.assertIn("GitHub", notice.inner_text())
                button = self.page.get_by_role("link", name="Sign in with GitHub")
                self.assertLess(notice.bounding_box()["y"], button.bounding_box()["y"])
                self.check_width(width)

    def test_keyboard_changes_only_the_intended_environment_and_size(self):
        self.chooser(saved={"profile": "medium", "image": "omop"})
        expect(self.summary).to_contain_text("OMOP VRE · Medium")
        expect(self.summary).to_have_attribute("role", "status")
        expect(self.summary).to_contain_text("CPU 8, Memory 16G")
        medium = self.form.get_by_role("radio", name="Medium")
        large = self.form.get_by_role("combobox", name="Large Notebook environment")
        medium.press("Tab")
        self.page.keyboard.press("Tab")
        expect(large).to_be_focused()
        expect(medium).to_be_checked()
        self.page.keyboard.press("ArrowDown")
        expect(self.form.get_by_role("radio", name="Large")).to_be_checked()
        expect(self.summary).to_contain_text("AI Ready workshop) · Large")
        expect(self.summary).to_contain_text("CPU 16, Memory 32G")
        self.assertEqual(self.submit_chooser(), {"profile": "large", "image": "science"})

    def test_task_guide_is_plain_text_and_keyboard_accessible(self):
        self.chooser(branding_environment_guide={
            "Try Python & R": "Choose Data Science.",
            "Test <example>": "Literal <b>instructions</b>.",
        })
        guide = self.page.locator(".scigethub-launch-guide")
        guide.locator("summary").press("Enter")
        expect(guide.locator("dt").first).to_have_text("Try Python & R")
        expect(guide.locator("dd").last).to_have_text("Literal <b>instructions</b>.")
        expect(guide.locator("b, example")).to_have_count(0)
        expect(guide).to_contain_text("Stopping ends running kernels and terminals")
        self.check_width(320)
        self.page.keyboard.press("Tab")
        support = self.page.locator(".scigethub-support-note summary")
        expect(support).to_be_focused()
        support.press("Space")
        expect(self.page.locator(".scigethub-support-note p")).to_be_visible()
        expect(self.summary).to_contain_text("All Domains · Small")

    def test_clicking_a_dropdown_without_changing_its_value_updates_the_preview(self):
        self.chooser(saved={"profile": "medium", "image": "omop"})
        expect(self.summary).to_contain_text("OMOP VRE · Medium")
        self.form.locator("#profile-option-large--image").click()
        self.page.keyboard.press("Escape")
        expect(self.summary).to_contain_text("OMOP VRE · Large")
        self.assertEqual(self.submit_chooser(), {"profile": "large", "image": "omop"})

    def test_mobile_switch_size_after_selecting_a_release(self):
        self.open_page(has_touch=True, is_mobile=True)
        self.page.set_viewport_size({"width": 375, "height": 667})
        self.chooser()
        expect(self.summary).to_contain_text("All Domains · Small")
        # KubeSpawner's stock stylesheet is injected after the Hub's styles.
        # Check computed layout as the native label can otherwise squeeze the select.
        expect(self.form.locator(".option").first).to_have_css("flex-direction", "column")
        self.assertGreater(self.form.locator("select").first.bounding_box()["width"], 270)
        self.form.locator("select").first.select_option("science-v1")
        self.form.get_by_role("radio", name="Medium").tap()
        expect(self.summary).to_contain_text("Data Science v1 · Medium")
        self.assertEqual(self.submit_chooser(), {"profile": "medium", "image": "science-v1"})

    def test_resize_choice_keeps_the_saved_environment_and_restored_page(self):
        self.chooser(saved={"profile": "medium", "image": "omop"},
                     branding_support_url="https://help.example.org/launch")
        expect(self.summary).to_contain_text("OMOP VRE · Medium")
        expect(self.page.get_by_role("link", name="Contact support")).to_have_attribute(
            "href", "https://help.example.org/launch")
        for width in (320, 375, 768, 1280):
            with self.subTest(width=width):
                self.check_width(width)
        self.form.get_by_role("radio", name="Large").check()
        expect(self.summary).to_contain_text("OMOP VRE · Large")
        # A browser may restore only the active controls on history traversal.
        self.page.evaluate("""() => {
          document.getElementById('profile-option-small--image').value = 'general';
          dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}));
        }""")
        expect(self.form.locator("#profile-option-small--image")).to_have_value("omop")
        self.assertEqual(self.submit_chooser(), {"profile": "large", "image": "omop"})

    def test_all_environment_and_size_pairs_reach_kubespawner(self):
        profiles = launch_profiles()
        self.chooser(profiles)
        expect(self.summary).to_contain_text("All Domains · Small")
        for key in profiles[0]["profile_options"]["image"]["choices"]:
            self.form.locator("select").first.select_option(key)
            for profile in profiles:
                with self.subTest(size=profile["slug"], choice=key):
                    self.form.get_by_role("radio", name=profile["display_name"]).check()
                    data = self.form.evaluate("form => Array.from(new FormData(form))")
                    parsed = self.spawner.options_from_form({k: [v] for k, v in data})
                    self.assertEqual(parsed, {"profile": profile["slug"], "image": key})
                    expect(self.summary).to_contain_text(profile["description"])

    def test_unavailable_choices_require_an_explicit_selection(self):
        profiles = launch_profiles()
        del profiles[2]["profile_options"]["image"]["choices"]["omop"]
        self.chooser(profiles, {"profile": "medium", "image": "omop"})
        expect(self.summary).to_contain_text("OMOP VRE · Medium")
        self.form.get_by_role("radio", name="Large").check()
        expect(self.summary).to_contain_text("unavailable for this size")
        self.assertFalse(self.form.evaluate("form => form.checkValidity()"))
        self.form.locator("select").last.select_option("science-v1")
        self.assertEqual(self.submit_chooser(), {"profile": "large", "image": "science-v1"})
        for saved in ({"profile": "retired"}, {"profile": "medium", "image": "retired"}):
            with self.subTest(saved=saved):
                self.chooser(saved=saved)
                expect(self.summary).to_contain_text("unavailable")
                self.assertFalse(self.form.evaluate("form => form.checkValidity()"))
                self.form.locator("select").first.select_option("omop")
                self.assertEqual(self.submit_chooser(), {"profile": "small", "image": "omop"})

    def test_single_size_and_unmodified_fallbacks(self):
        self.chooser(launch_profiles()[:1])
        expect(self.summary).to_contain_text("All Domains · Small")
        self.form.locator("select").select_option("science")
        self.assertEqual(self.submit_chooser(), {"profile": "small", "image": "science"})
        profiles = launch_profiles()
        profiles[0]["profile_options"]["image"]["unlisted_choice"] = {"enabled": True}
        self.chooser(profiles)
        expect(self.summary).to_have_count(0)
        self.form.locator("select").first.select_option("unlisted-choice")
        expect(self.form.locator(".js-other-input")).to_be_visible()
        self.chooser(branding_enabled=False)
        expect(self.summary).to_have_count(0)
        expect(self.page.locator(".scigethub-launch-guide")).to_have_count(0)
        self.open_page(java_script_enabled=False)
        self.chooser()
        expect(self.summary).to_have_count(0)
        self.form.locator("#profile-item-medium").check()
        self.form.locator("#profile-option-medium--image").select_option("omop")
        self.assertEqual(self.submit_chooser(), {"profile": "medium", "image": "omop"})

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
