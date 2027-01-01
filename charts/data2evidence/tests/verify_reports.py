"""Exercise the portal extension and authenticated ARES landing page offline."""

from pathlib import Path
import unittest
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


CHART = Path(__file__).resolve().parents[1]
ARES = "https://reports.example.invalid/ares/"
PORTAL = "https://portal.example.invalid/"
SHELL = """<!doctype html><html><head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>{layout}</style><script data-ares="{ares}">{reports}</script>
</head><body><div id="root">
<div id="unrelated">No job found</div>
<div class="information__container">
  <button role="tab" id="tab-1" aria-selected="true">Data quality</button>
  <button role="tab" id="tab-2" aria-selected="false">Data characterization</button>
  <div class="tab__content__container">No job found<hr>No job found</div>
</div></div></body></html>""".format(
    layout=(CHART / "files/portal-layout.css").read_text(),
    reports=(CHART / "files/portal-navigation.js").read_text(), ares=ARES,
)


def release_index(*ids):
    return {"sources": [{"cdm_source_key": "tutorial", "cdm_source_name": "Training CDM",
                         "releases": [{"release_id": key} for key in ids]}]}


class PublishedReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        engine = sync_playwright().start()
        cls.addClassCleanup(engine.stop)
        cls.browser = engine.chromium.launch()
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.shell = SHELL
        self.index = release_index("2026-02-01")
        self.status = 200
        self.requests = []
        self.errors = []
        self.page = self.browser.new_page(viewport={"width": 320, "height": 680})
        self.addCleanup(self.page.close)
        self.page.route("**/*", self.respond)
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def respond(self, route):
        req = route.request
        self.requests.append((req.url, req.headers.get("referer")))
        path = req.url.partition("?")[0]
        if path == PORTAL:
            return route.fulfill(body=self.shell, content_type="text/html")
        if path == ARES + "reports.html":
            return route.fulfill(path=CHART.parent / "omop/files/ares-reports.html")
        if path == ARES + "data/index.json":
            return route.fulfill(status=self.status, json=self.index)
        if path == ARES:
            return route.fulfill(body="ARES", content_type="text/html")
        return route.abort()

    def test_keyboard_opens_dynamic_dataset_cards_even_without_ares(self):
        self.shell = SHELL.replace(f' data-ares="{ARES}"', "")
        self.page.goto(PORTAL)
        self.page.locator("#root").evaluate("""root => {
          root.insertAdjacentHTML("afterbegin", '<div class="dataset-card">' +
            '<div class="dataset-card__title">Training <mark>CDM</mark></div></div>');
          window.opened = 0;
          root.firstChild.onclick = () => window.opened++;
        }""")
        title = self.page.get_by_role("link", name="Training CDM")
        self.page.keyboard.press("Tab")
        expect(title).to_be_focused()
        expect(title).to_have_css("outline-style", "solid")
        self.page.keyboard.press("Enter")
        self.assertEqual(self.page.evaluate("window.opened"), 1)
        expect(self.page.locator(".sciget-reports")).to_have_count(0)

    def test_empty_quality_has_one_link_and_no_portal_identifiers_cross_origins(self):
        self.page.goto(PORTAL + "?dataset=private")
        notice = self.page.get_by_role("complementary", name="Published reports")
        expect(notice).to_have_count(1)
        expect(notice).to_contain_text("counts can differ")
        expect(self.page.locator("#unrelated")).to_have_text("No job found")
        self.assertEqual(self.page.evaluate("document.documentElement.scrollWidth"), 320)
        self.assertFalse(any(url.startswith(ARES) for url, _ in self.requests))
        notice.get_by_role("link", name="Open the data quality report in ARES").press("Enter")
        expect(self.page).to_have_url(ARES + "#/cdm/tutorial/2026-02-01/data_quality?tab=overview")
        self.assertIn((ARES + "reports.html?view=quality", None), self.requests)
        self.assertTrue(all(urlsplit(url).hostname == "portal.example.invalid" or
                            "private" not in url + (ref or "") for url, ref in self.requests))

    def test_portal_tab_switch_and_completed_job_clear_the_old_link(self):
        self.page.goto(PORTAL)
        panel = self.page.locator(".tab__content__container")
        expect(panel.get_by_role("link")).to_have_attribute("href", ARES + "reports.html?view=quality")
        self.page.evaluate("""() => {
          document.querySelector("#tab-1").setAttribute("aria-selected", "false");
          document.querySelector("#tab-2").setAttribute("aria-selected", "true");
        }""")
        link = panel.get_by_role("link", name="Open the person report in ARES")
        expect(link).to_have_attribute("href", ARES + "reports.html?view=characterization")
        panel.evaluate("""node => {
          for (const n of node.childNodes) if (n.nodeType === Node.TEXT_NODE) n.textContent = "Job complete";
        }""")
        expect(panel.locator("aside")).to_have_count(0)
        panel.evaluate("node => node.replaceChildren('No job found')")
        link.click()
        expect(self.page).to_have_url(ARES + "#/cdm/tutorial/2026-02-01/person")

    def test_multiple_releases_require_an_explicit_choice(self):
        self.index = release_index(42, "r.2", "../bad", "bad/route")
        self.page.goto(ARES + "reports.html?view=characterization")
        expect(self.page.get_by_role("status")).to_contain_text("Choose the data source")
        expect(self.page.locator("li a")).to_have_count(2)
        self.page.get_by_role("link", name="Training CDM · r.2").click()
        expect(self.page).to_have_url(ARES + "#/cdm/tutorial/r.2/person")

    def test_missing_data_or_denied_access_preserve_a_way_back(self):
        for status, payload, expected in [(200, release_index(), "No reports have been published"),
                                           (401, {}, "check your access"),
                                           (200, {"invalid": True}, "check your access")]:
            self.status, self.index = status, payload
            self.page.goto(ARES + "reports.html?view=quality")
            expect(self.page.get_by_role("status")).to_contain_text(expected)
            expect(self.page.get_by_role("link", name="ARES home")).to_have_attribute("href", "/ares/")
            expect(self.page.locator("li a")).to_have_count(0)
        self.requests.clear()
        self.page.goto(ARES + "reports.html?view=unknown")
        expect(self.page.get_by_role("status")).to_contain_text("Select a report")
        self.assertFalse(any(url.endswith("index.json") for url, _ in self.requests))


if __name__ == "__main__":
    unittest.main()
