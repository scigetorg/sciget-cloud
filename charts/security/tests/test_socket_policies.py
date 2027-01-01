"""Validate CUDA UVM and MATLAB socket AppArmor policy DaemonSet contracts. Requires Helm and PyYAML."""

from __future__ import annotations

from pathlib import Path
import subprocess
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[3]


def _render(*extra_args: str) -> list[dict]:
    output = subprocess.check_output(
        ["helm", "template", "security", "charts/security", *extra_args],
        cwd=ROOT,
        text=True,
    )
    return [obj for obj in yaml.safe_load_all(output) if obj]


class SocketPolicyDaemonSetTests(unittest.TestCase):
    def test_socket_policy_daemonsets_satisfy_security_and_script_contract(self):
        cases = (
            (
                "cuda-unix-sockets",
                "cudaUnixSockets",
                'unix (bind, listen) type=seqpacket addr="@cuda-uvmfd-[0-9a-f]*",',
                ("readinessProbe", "startupProbe", "livenessProbe"),
                "test -f /tmp/cuda-unix-ready",
                False,
            ),
            (
                "matlab-unix-sockets",
                "matlabUnixSockets",
                'unix (bind, listen) addr="@mw-mutex::1000::*",',
                ("readinessProbe",),
                "test -f /tmp/matlab-unix-ready",
                True,
            ),
        )
        for name, flag, rule, probe_names, probe_check, forbid_node_selector in cases:
            with self.subTest(daemonset=name):
                objects = _render(
                    "--set", "enableComponent.appArmor=true",
                    "--set", f"enableComponent.{flag}=true",
                )
                daemon = next(
                    (
                        obj
                        for obj in objects
                        if obj["kind"] == "DaemonSet" and obj["metadata"]["name"] == name
                    ),
                    None,
                )
                self.assertIsNotNone(daemon)

                pod = daemon["spec"]["template"]["spec"]
                self.assertIs(pod["automountServiceAccountToken"], False)
                self.assertIs(pod["hostPID"], True)
                self.assertTrue(pod["tolerations"])
                if forbid_node_selector:
                    self.assertNotIn("nodeSelector", pod)

                container = pod["containers"][0]
                self.assertIs(container["securityContext"]["privileged"], True)

                command = container["command"][-1]
                subprocess.run(["bash", "-n"], input=command, text=True, check=True)
                self.assertIn("/etc/apparmor.d/abstractions/base.d/", command)
                self.assertIn('grep -q "abstractions/base.d" /etc/apparmor.d/abstractions/base', command)
                self.assertIn("include[[:space:]]+<abstractions/base>", command)
                self.assertIn(rule.replace('"', '\\"'), command)
                self.assertIn("apparmor_parser --skip-cache -r", command)
                self.assertNotIn("complain", command)

                for resource in ("requests", "limits"):
                    self.assertIn("cpu", container["resources"][resource])
                    self.assertIn("memory", container["resources"][resource])

                for probe in probe_names:
                    self.assertIn(probe_check, container[probe]["exec"]["command"][-1])


if __name__ == "__main__":
    unittest.main()
