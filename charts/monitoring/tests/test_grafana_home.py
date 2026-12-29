"""Validate Grafana Home cleanup settings and provisioned home dashboard. Requires Helm and PyYAML."""

import configparser
import json
import subprocess
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[3]


def render_monitoring(*extra_args):
    output = subprocess.check_output(
        ["helm", "template", "monitor", "charts/monitoring", "-n", "monitoring", *extra_args],
        cwd=ROOT,
        text=True,
    )
    return [doc for doc in yaml.safe_load_all(output) if doc]


class GrafanaHomeCleanupTest(unittest.TestCase):
    def test_grafana_ini_suppresses_news_telemetry_and_uses_provisioned_home(self):
        docs = render_monitoring()

        grafana_cm = next(
            d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "monitor-grafana"
        )
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read_string(grafana_cm["data"]["grafana.ini"])

        self.assertEqual(cfg.get("analytics", "reporting_enabled"), "false")
        self.assertEqual(cfg.get("analytics", "check_for_updates"), "false")
        self.assertEqual(cfg.get("analytics", "check_for_plugin_updates"), "false")
        self.assertEqual(cfg.get("analytics", "feedback_links_enabled"), "false")
        self.assertEqual(cfg.get("news", "news_feed_enabled"), "false")
        self.assertEqual(cfg.get("dashboards", "default_home_dashboard_path"), "/etc/grafana/home/home.json")

        # Auth and security defaults remain fail-closed and intact.
        self.assertEqual(cfg.get("auth", "disable_login_form"), "true")
        self.assertEqual(cfg.get("auth.basic", "enabled"), "false")
        self.assertEqual(cfg.get("auth.github", "enabled"), "true")
        self.assertEqual(cfg.get("security", "disable_initial_admin_creation"), "true")
        self.assertEqual(cfg.get("security", "cookie_secure"), "true")

    def test_provisioned_home_dashboard_mounted_and_free_of_onboarding_panels(self):
        docs = render_monitoring()

        home_cm = next(
            d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "grafana-home-dashboard"
        )
        # Must not carry the sidecar dashboard label, which would duplicate Home in folder listings.
        self.assertNotIn("grafana_dashboard", home_cm["metadata"].get("labels", {}))

        home_json = json.loads(home_cm["data"]["home.json"])
        panel_types = {p["type"] for p in home_json["panels"]}
        self.assertEqual(panel_types, {"dashlist"})
        for forbidden in ("welcome", "gettingstarted", "news"):
            self.assertNotIn(forbidden, panel_types)
        for panel in home_json["panels"]:
            self.assertNotIn("folderId", panel.get("options", {}))
            self.assertNotIn("folderUID", panel.get("options", {}))

        deploy = next(
            d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "monitor-grafana"
        )
        pod_spec = deploy["spec"]["template"]["spec"]
        volumes = {v["name"]: v for v in pod_spec["volumes"]}
        self.assertIn("grafana-home-dashboard", volumes)
        self.assertEqual(volumes["grafana-home-dashboard"]["configMap"]["name"], "grafana-home-dashboard")

        grafana_container = next(c for c in pod_spec["containers"] if c["name"] == "grafana")
        mounts = {m["name"]: m for m in grafana_container["volumeMounts"]}
        self.assertIn("grafana-home-dashboard", mounts)
        self.assertEqual(mounts["grafana-home-dashboard"]["mountPath"], "/etc/grafana/home")
        self.assertIs(mounts["grafana-home-dashboard"]["readOnly"], True)
        self.assertNotIn("initContainers", pod_spec)

    def test_home_dashboard_configmap_omitted_when_grafana_disabled(self):
        docs = render_monitoring("--set", "kube-prometheus-stack.grafana.enabled=false")
        names = [d["metadata"]["name"] for d in docs if d["kind"] == "ConfigMap"]
        self.assertNotIn("grafana-home-dashboard", names)


if __name__ == "__main__":
    unittest.main()
