"""Regression tests for charts/security fail-closed defaults and nil-pointer guards."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[3]
CHART = ROOT / "charts/security"


def _render(*extra_args: str, values: dict | None = None) -> tuple[int, str, str]:
    if values is not None:
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(yaml.safe_dump(values))
            tf.flush()
            proc = subprocess.run(
                ["helm", "template", "security", str(CHART), "-f", tf.name, *extra_args],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode, proc.stdout, proc.stderr
    proc = subprocess.run(
        ["helm", "template", "security", str(CHART), *extra_args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


class SecurityDefaultsAndGuardsTest(unittest.TestCase):
    def test_helm_lint_succeeds_with_defaults(self):
        proc = subprocess.run(
            ["helm", "lint", str(CHART)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_default_render_emits_no_resources(self):
        rc, stdout, stderr = _render()
        self.assertEqual(rc, 0, stderr)
        docs = [d for d in yaml.safe_load_all(stdout) if d]
        self.assertEqual(docs, [])

    def test_null_enable_component_does_not_nil_pointer_panic(self):
        rc, stdout, stderr = _render("--set", "enableComponent=null")
        self.assertEqual(rc, 0, stderr)
        docs = [d for d in yaml.safe_load_all(stdout) if d]
        self.assertEqual(docs, [])

    def test_malformed_enable_component_fails_closed(self):
        rc, _, stderr = _render("--set", "enableComponent=not-a-map")
        self.assertNotEqual(rc, 0)
        self.assertIn("enableComponent must be a mapping", stderr)

    def test_string_valued_booleans_fail_closed_across_all_components(self):
        for flag in (
            "appArmor",
            "seccomp",
            "seccompLogOnly",
            "seccompLegacyLog",
            "DNSFilter",
            "cudaUnixSockets",
            "glycinSandbox",
            "matlabUnixSockets",
        ):
            for bad_val in ("false", "true", 1, ["true"]):
                with self.subTest(flag=flag, bad_val=bad_val):
                    rc, _, stderr = _render(values={"enableComponent": {flag: bad_val}})
                    self.assertNotEqual(rc, 0, f"Expected failure for enableComponent.{flag}={bad_val!r}")
                    self.assertIn(f"enableComponent.{flag} must be a boolean", stderr)
            # Helm coalesces null override keys by deleting them -> must stay disabled (0 resources)
            rc_null, stdout_null, stderr_null = _render(values={"enableComponent": {flag: None}})
            self.assertEqual(rc_null, 0, stderr_null)
            self.assertEqual([d for d in yaml.safe_load_all(stdout_null) if d], [])

    def test_dns_filter_enabled_without_pattern_fails_closed(self):
        rc, _, stderr = _render("--set", "enableComponent.DNSFilter=true")
        self.assertNotEqual(rc, 0)
        self.assertIn("dnsFilter must be non-empty", stderr)

    def test_partial_and_enabled_components_render_expected_resources(self):
        # Partial: socket/sandbox helpers require appArmor=true
        rc, stdout, stderr = _render(
            "--set", "enableComponent.glycinSandbox=true",
            "--set", "enableComponent.cudaUnixSockets=true",
            "--set", "enableComponent.matlabUnixSockets=true",
        )
        self.assertEqual(rc, 0, stderr)
        self.assertEqual([d for d in yaml.safe_load_all(stdout) if d], [])

        # AppArmor enabled with socket helpers explicitly disabled renders only AppArmorProfile/notebook.
        rc, stdout, stderr = _render(
            "--set", "enableComponent.appArmor=true",
            "--set", "enableComponent.cudaUnixSockets=false",
            "--set", "enableComponent.matlabUnixSockets=false",
        )
        self.assertEqual(rc, 0, stderr)
        aa_only = [d for d in yaml.safe_load_all(stdout) if d]
        self.assertEqual(
            {(d["kind"], d["metadata"]["name"]) for d in aa_only},
            {("AppArmorProfile", "notebook")},
        )

        # Enabled: all components with valid dnsFilter
        rc, stdout, stderr = _render(
            "--set", "enableComponent.appArmor=true",
            "--set", "enableComponent.seccomp=true",
            "--set", "enableComponent.DNSFilter=true",
            "--set", "enableComponent.cudaUnixSockets=true",
            "--set", "enableComponent.glycinSandbox=true",
            "--set", "enableComponent.matlabUnixSockets=true",
            "--set", "dnsFilter=evil\\.example$",
        )
        self.assertEqual(rc, 0, stderr)
        docs = [d for d in yaml.safe_load_all(stdout) if d]
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertEqual(
            set(by_kn.keys()),
            {
                ("AppArmorProfile", "notebook"),
                ("SeccompProfile", "notebook"),
                ("SeccompProfile", "log"),
                ("ConfigMap", "coredns-custom"),
                ("ConfigMap", "glycin-sandbox"),
                ("DaemonSet", "cuda-unix-sockets"),
                ("DaemonSet", "glycin-sandbox"),
                ("DaemonSet", "matlab-unix-sockets"),
            },
        )

        # Behavioral contract on rendered AppArmorProfile/notebook.
        aa_spec = by_kn[("AppArmorProfile", "notebook")]["spec"]
        self.assertEqual(aa_spec["mode"], "Enforce")
        self.assertIn("/", aa_spec["abstract"]["filesystem"]["readWritePaths"])
        self.assertIn("sys_rawio", aa_spec["abstract"]["capability"]["allowedCapabilities"])


if __name__ == "__main__":
    unittest.main()
