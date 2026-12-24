"""Check that Google Analytics never runs inside a JupyterHub page."""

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

# Runs the tag in a stub page. Prints the scripts it loaded and the gtag() calls it queued.
NODE_HARNESS = """
const { navigator, referrer, script, topLevel } = JSON.parse(require("fs").readFileSync(0, "utf8"));
const window = { location: new URL("https://play.example.org/hub/static/ga4.html?v=1") };
window.top = topLevel ? window : {};
const scripts = [];
const document = { referrer, createElement: () => ({}), head: { appendChild: (el) => scripts.push(el.src) } };
new Function("window", "document", "navigator", script)(window, document, navigator);
const calls = (window.dataLayer || []).map((args) => Array.from(args));
console.log(JSON.stringify({ scripts, calls }));
"""


def _render_extra_files() -> dict[str, str]:
    """Return the Hub's extra files as {mount path: content}."""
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
    sources = [spec.get("source", {}), *spec.get("sources", [])]
    values = next(s["helm"]["values"] for s in sources if "values" in s.get("helm", {}))
    files = yaml.safe_load(values)["jupyterhub"]["hub"]["extraFiles"]
    return {f["mountPath"]: f["stringData"] for f in files.values()}


@unittest.skipUnless(shutil.which("helm") and shutil.which("node"), "helm and Node.js required")
class Ga4PageTagTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        files = _render_extra_files()
        cls.hub_page = next(content for path, content in files.items() if path.endswith("/page.html"))
        cls.tag_page = files["/usr/local/share/jupyterhub/static/ga4.html"]

    def _run_tag(self, *, navigator=None, referrer="https://play.example.org/", top_level=False) -> dict:
        script = re.search(r"<script>(.*?)</script>", self.tag_page, re.DOTALL).group(1)
        proc = subprocess.run(
            ["node", "-e", NODE_HARNESS],
            input=json.dumps(
                {"navigator": navigator or {}, "referrer": referrer, "script": script, "topLevel": top_level}
            ),
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(proc.stdout)

    def test_hub_page_only_embeds_the_separate_tag_page(self):
        # gtag.js reports the address, history and content of the page that loads it.
        # Hub pages have usernames and OAuth codes in all three.
        markup = re.sub(r"\{#.*?#\}", "", self.hub_page, flags=re.DOTALL)
        self.assertNotRegex(markup, r"<script|googletagmanager|G-TEST1234")
        frame = re.search(r"<iframe [^>]*>", markup).group(0)
        self.assertIn("static_url('ga4.html')", frame)
        self.assertIn('referrerpolicy="origin"', frame)

    def test_tag_reports_only_the_host(self):
        command, measurement_id, params = self._run_tag()["calls"][-1]
        self.assertEqual((command, measurement_id), ("config", "G-TEST1234"))
        self.assertEqual(params["page_location"], "https://play.example.org/")

    def test_tag_denies_user_data_before_config(self):
        calls = self._run_tag()["calls"]
        commands = [call[0] for call in calls]
        self.assertLess(commands.index("consent"), commands.index("config"))
        self.assertEqual(calls[commands.index("consent")][2]["ad_user_data"], "denied")

    def test_tag_loads_in_the_frame(self):
        for referrer in ("https://play.example.org/", ""):
            with self.subTest(referrer):
                self.assertEqual(len(self._run_tag(referrer=referrer)["scripts"]), 1)

    def test_tag_does_not_load_anywhere_else(self):
        hub_address = "https://play.example.org/hub/spawn-pending/jo.citizen@example.org?_xsrf=secret"
        cases = {
            "opened by a link": {"top_level": True},
            "opened after a Hub page": {"top_level": True, "referrer": hub_address},
            "framed without the referrer policy": {"referrer": hub_address},
            "do not track": {"navigator": {"doNotTrack": "1"}},
        }
        for name, case in cases.items():
            with self.subTest(name):
                self.assertEqual(self._run_tag(**case), {"scripts": [], "calls": []})


if __name__ == "__main__":
    unittest.main()
