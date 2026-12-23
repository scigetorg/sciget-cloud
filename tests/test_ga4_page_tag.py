"""Run the rendered JupyterHub GA4 page tag and check what it sends to Google."""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import unittest

import yaml


REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
EXAMPLE = REPO_ROOT / "examples" / "openstack-magnum"
HUB = "https://play.example.org"
USER = "jo.citizen@example.org"

# Runs the tag in a stub page and prints the gtag() calls it queued.
NODE_HARNESS = """
const { href, referrer, script } = JSON.parse(require("fs").readFileSync(0, "utf8"));
const window = { location: new URL(href) };
const document = { referrer, createElement: () => ({}), head: { appendChild() {} } };
new Function("window", "document", "navigator", script)(window, document, {});
console.log(JSON.stringify(window.dataLayer.map((args) => Array.from(args))));
"""


def _render_tag() -> str:
    args = ["helm", "template", "apps", "charts/apps", "-n", "argo"]
    for name in ("config", "org", "server", "alerts"):
        args += ["-f", str(EXAMPLE / f"{name}.yaml")]
    args += ["--set", "jupyterhubGoogleAnalytics.measurementId=G-TEST1234"]
    rendered = subprocess.run(args, cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout
    spec = next(
        doc["spec"]
        for doc in yaml.safe_load_all(rendered)
        if doc and doc["kind"] == "Application" and doc["metadata"]["name"] == "jupyter"
    )
    source = spec.get("source") or next(s for s in spec["sources"] if "values" in s.get("helm", {}))
    hub = yaml.safe_load(source["helm"]["values"])["jupyterhub"]["hub"]
    page = hub["extraFiles"]["custom-page.html"]["stringData"]
    return re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)


@unittest.skipUnless(shutil.which("helm") and shutil.which("node"), "helm and Node.js required")
class Ga4PageTagTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = _render_tag()

    def _gtag_calls(self, href: str, referrer: str = "") -> list[list]:
        proc = subprocess.run(
            ["node", "-e", NODE_HARNESS],
            input=json.dumps({"href": href, "referrer": referrer, "script": self.script}),
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(proc.stdout)

    def _config(self, href: str, referrer: str = "") -> dict:
        command, measurement_id, params = self._gtag_calls(href, referrer)[-1]
        self.assertEqual((command, measurement_id), ("config", "G-TEST1234"))
        return params

    def test_page_location_is_only_the_route(self):
        cases = {
            "/hub/home": "/hub/home",
            f"/hub/login?next=/hub/user/{USER}/lab": "/hub/login",
            f"/hub/spawn/{USER}/server?_xsrf=secret": "/hub/spawn",
            f"/hub/spawn-pending/{USER}": "/hub/spawn-pending",
            f"/hub/admin#/?name_filter={USER}": "/hub/admin",
            "/hub/oauth_callback?code=secret&state=secret": "/hub/oauth_callback",
            # The proxy serves Hub error pages at the address of a stopped server.
            f"/user/{USER}/lab": "/user",
            "/": "/",
        }
        for path, expected in cases.items():
            with self.subTest(path):
                self.assertEqual(self._config(HUB + path).get("page_location"), HUB + expected)

    def test_page_referrer_is_only_the_route(self):
        cases = {
            f"{HUB}/hub/spawn/{USER}?_xsrf=secret": f"{HUB}/hub/spawn",
            "https://www.example.com/": "https://www.example.com/",
            "android-app://com.example.mail/": "android-app://com.example.mail/",
            "": "",
        }
        for referrer, expected in cases.items():
            with self.subTest(referrer):
                self.assertEqual(self._config(f"{HUB}/hub/home", referrer).get("page_referrer"), expected)

    def test_google_may_not_collect_user_data_from_the_page(self):
        calls = self._gtag_calls(f"{HUB}/hub/home")
        consent = [call for call in calls if call[:2] == ["consent", "default"]]
        self.assertEqual(len(consent), 1)
        self.assertEqual(consent[0][2]["ad_user_data"], "denied")
        self.assertLess(calls.index(consent[0]), len(calls) - 1, "consent must be set before config")


if __name__ == "__main__":
    unittest.main()
