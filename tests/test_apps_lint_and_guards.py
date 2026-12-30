"""Regression tests for charts/apps helm lint and nil-pointer guards."""

from __future__ import annotations

import pathlib
import subprocess
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[1]
APPS_CHART = ROOT / "charts/apps"


def _render_apps(*extra_args: str) -> tuple[int, str, str]:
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
