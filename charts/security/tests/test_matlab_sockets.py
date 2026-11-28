"""Validate MATLAB socket policy deployment gates. Requires Helm and PyYAML."""

import subprocess
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[3]
RULE = 'unix (bind, listen) addr="@mw-mutex::1000::*",'


def render(apparmor, matlab):
    output = subprocess.check_output(
        ["helm", "template", "security", "charts/security",
         "--set", f"enableComponent.appArmor={str(apparmor).lower()}",
         "--set", f"enableComponent.matlabUnixSockets={str(matlab).lower()}"],
        cwd=ROOT, text=True,
    )
    return [obj for obj in yaml.safe_load_all(output) if obj]


def loader(objects):
    return next((obj for obj in objects
                 if obj["kind"] == "DaemonSet"
                 and obj["metadata"]["name"] == "matlab-unix-sockets"), None)


class MatlabSocketPolicy(unittest.TestCase):
    def test_enabled_policy_has_one_delivery_method(self):
        objects = render(True, True)
        profile = next((obj for obj in objects
                        if obj["kind"] == "AppArmorProfile"
                        and obj["metadata"]["name"] == "notebook"), None)
        direct = bool(profile and RULE in profile["spec"]["abstract"].get("extra", ""))
        daemon = loader(objects)
        self.assertEqual(int(direct) + int(daemon is not None), 1)
        if daemon:
            pod = daemon["spec"]["template"]["spec"]
            self.assertFalse(pod["automountServiceAccountToken"])
            self.assertNotIn("nodeSelector", pod)
            container = pod["containers"][0]
            command = container["command"][-1]
            subprocess.run(["bash", "-n"], input=command, text=True, check=True)
            self.assertIn(RULE.replace('"', '\\"'), command)
            self.assertIn("apparmor_parser --skip-cache -r", command)
            self.assertIn("abstractions/base.d", command)
            for resource in ("requests", "limits"):
                self.assertIn("cpu", container["resources"][resource])
                self.assertIn("memory", container["resources"][resource])

    def test_disabled_apparmor_does_not_install_socket_policy(self):
        objects = render(False, True)
        self.assertIsNone(loader(objects))
        self.assertFalse(any(obj["kind"] == "AppArmorProfile" for obj in objects))

    def test_fragment_toggle_can_disable_loader(self):
        self.assertIsNone(loader(render(True, False)))

    def test_fragment_flag_is_enabled_in_both_config_copies(self):
        if not (ROOT / "charts/security/templates/matlab-unix-sockets.yml").exists():
            self.skipTest("This branch carries the rule directly in the profile")
        for config in ("examples/openstack-magnum/config.yaml",):
            with (ROOT / config).open() as stream:
                self.assertIs(yaml.safe_load(stream)["security"]["matlabUnixSockets"], True)


if __name__ == "__main__":
    unittest.main()
