"""Regression tests for charts/apps helm lint and nil-pointer guards."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[1]
APPS_CHART = ROOT / "charts/apps"
JUPYTER_CHART = ROOT / "charts/jupyter"


def _render_apps(*extra_args: str, values: dict | None = None) -> tuple[int, str, str]:
    if values is not None:
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(yaml.safe_dump(values))
            tf.flush()
            proc = subprocess.run(
                ["helm", "template", "apps", str(APPS_CHART), "-n", "argo", "-f", tf.name, *extra_args],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode, proc.stdout, proc.stderr
    proc = subprocess.run(
        ["helm", "template", "apps", str(APPS_CHART), "-n", "argo", *extra_args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


class AppsLintAndGuardsTest(unittest.TestCase):
    def test_helm_lint_apps_succeeds_with_empty_values(self):
        proc = subprocess.run(
            ["helm", "lint", str(APPS_CHART)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_apps_jupyter_renders_when_security_omitted(self):
        rc, stdout, stderr = _render_apps(
            "--set", "global.domain=hub.example.org",
            "--set", "email=ops@example.org",
            "--set", "resources.storage=10Gi",
            "--set", "resources.profiles.small.limits.cpu=2",
        )
        self.assertEqual(rc, 0, stderr)
        docs = [d for d in yaml.safe_load_all(stdout) if d]
        jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
        jup_src = next(s for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
        value_files = jup_src["helm"].get("valueFiles") or []
        self.assertFalse(
            any("NetworkPolicy.yml" in vf for vf in value_files),
            f"Unexpected NetworkPolicy.yml when security is omitted: {value_files}",
        )

    def test_apps_omits_null_home_resize_and_child_chart_renders_cleanly(self):
        rc, stdout, stderr = _render_apps(
            values={
                "global": {"domain": "hub.example.org"},
                "email": "ops@example.org",
                "resources": {"storage": "20Gi", "profiles": {"small": {"limits": {"cpu": 2}}}},
            }
        )
        self.assertEqual(rc, 0, stderr)
        docs = [d for d in yaml.safe_load_all(stdout) if d]
        jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
        jup_src = next(s for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals = yaml.safe_load(jup_src["helm"]["values"])
        self.assertNotIn("homeResize", jup_vals)
        self.assertNotIn("homeResize", jup_vals["jupyterhub"]["custom"])

        # Feed rendered parent values directly into child home-resize-rbac.yml template
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(jup_src["helm"]["values"])
            tf.flush()
            child = subprocess.run(
                [
                    "helm", "template", "jupyter", str(JUPYTER_CHART), "-n", "jupyter",
                    "-s", "templates/home-resize-rbac.yml", "-f", tf.name,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            # Either empty render or "could not find template" when disabled, never a nil-pointer crash.
            self.assertNotIn("nil pointer", child.stderr.lower(), child.stderr)
            self.assertNotIn("evaluating interface", child.stderr.lower(), child.stderr)

    def test_argo_ingress_rejects_string_boolean_and_missing_hostname(self):
        rc, _, stderr = _render_apps(
            values={"global": {"domain": "hub.example.org"}, "argo": {"ingressEnabled": "false"}}
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("argo.ingressEnabled must be a boolean", stderr)

        rc2, _, stderr2 = _render_apps(
            values={"argo": {"ingressEnabled": True}}
        )
        self.assertNotEqual(rc2, 0)
        self.assertIn("valid non-empty hostname", stderr2)

        rc3, _, stderr3 = _render_apps(
            values={"argo": {"ingressEnabled": True, "domain": "not a valid host!"}}
        )
        self.assertNotEqual(rc3, 0)
        self.assertIn("valid non-empty hostname", stderr3)

        # Valid enabled Argo ingress succeeds
        rc4, _, stderr4 = _render_apps(
            values={"global": {"domain": "hub.example.org"}, "argo": {"ingressEnabled": True}}
        )
        self.assertEqual(rc4, 0, stderr4)

    def test_notebook_security_flags_reject_string_booleans(self):
        for flag in ("dropCapabilities", "seccomp", "appArmor", "netpol"):
            with self.subTest(flag=flag):
                rc, _, stderr = _render_apps(
                    values={
                        "global": {"domain": "hub.example.org"},
                        "security": {flag: "false"},
                    }
                )
                self.assertNotEqual(rc, 0, f"Expected failure for security.{flag}='false'")
                self.assertIn(f"security.{flag} must be a boolean", stderr)

    def test_apps_jupyter_includes_netpol_only_when_enabled_and_not_locked_down(self):
        rc, stdout, stderr = _render_apps(
            "--set", "global.domain=hub.example.org",
            "--set", "security.netpol=true",
        )
        self.assertEqual(rc, 0, stderr)
        docs = [d for d in yaml.safe_load_all(stdout) if d]
        jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
        jup_src = next(s for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
        self.assertTrue(
            any("NetworkPolicy.yml" in vf for vf in (jup_src["helm"].get("valueFiles") or []))
        )

        rc2, stdout2, stderr2 = _render_apps(
            "--set", "global.domain=hub.example.org",
            "--set", "security.netpol=true",
            "--set", "jupyter.egressLockdown.enabled=true",
        )
        self.assertEqual(rc2, 0, stderr2)
        docs2 = [d for d in yaml.safe_load_all(stdout2) if d]
        jup2 = next(d for d in docs2 if d["metadata"]["name"] == "jupyter")
        jup_src2 = next(s for s in jup2["spec"]["sources"] if s.get("path") == "charts/jupyter")
        self.assertFalse(
            any("NetworkPolicy.yml" in vf for vf in (jup_src2["helm"].get("valueFiles") or []))
        )


if __name__ == "__main__":
    unittest.main()
