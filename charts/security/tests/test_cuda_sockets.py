"""Validate CUDA UVM socket policy delivery. Requires Helm and PyYAML."""

import re
import subprocess
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[3]
RULE = 'unix (bind, listen) type=seqpacket addr="@cuda-uvmfd-[0-9a-f]*",'
EXISTING_RULE = 'unix (bind, listen, accept) type=seqpacket addr="@cuda-uvmfd-*",'


def render(apparmor=True, cuda=True):
    output = subprocess.check_output(
        ['helm', 'template', 'security', 'charts/security',
         '--set', f'enableComponent.appArmor={str(apparmor).lower()}',
         '--set', f'enableComponent.cudaUnixSockets={str(cuda).lower()}'],
        cwd=ROOT, text=True,
    )
    return [obj for obj in yaml.safe_load_all(output) if obj]


def loader(objects):
    return next((obj for obj in objects if obj['kind'] == 'DaemonSet'
                 and obj['metadata']['name'] == 'cuda-unix-sockets'), None)


class CudaSocketPolicy(unittest.TestCase):
    def test_enabled_policy_has_one_delivery_method(self):
        objects = render()
        profile = next((obj for obj in objects if obj['kind'] == 'AppArmorProfile'
                        and obj['metadata']['name'] == 'notebook'), None)
        extra = profile['spec']['abstract'].get('extra', '') if profile else ''
        direct = RULE in extra or EXISTING_RULE in extra
        daemon = loader(objects)
        self.assertEqual(int(direct) + int(daemon is not None), 1)
        if daemon:
            pod = daemon['spec']['template']['spec']
            self.assertFalse(pod['automountServiceAccountToken'])
            self.assertTrue(pod['hostPID'])
            self.assertTrue(pod['tolerations'])
            container = pod['containers'][0]
            self.assertTrue(container['securityContext']['privileged'])
            command = container['command'][-1]
            subprocess.run(['bash', '-n'], input=command, text=True, check=True)
            self.assertTrue(any(rule.replace('"', '\\"') in command
                                for rule in [RULE, EXISTING_RULE]))
            self.assertIn('apparmor_parser --skip-cache -r', command)
            self.assertIn('grep -q "abstractions/base.d"', command)
            self.assertIn('include[[:space:]]+<abstractions/base>', command)
            self.assertNotIn('complain', command)
            for resource in ['requests', 'limits']:
                self.assertIn('cpu', container['resources'][resource])
                self.assertIn('memory', container['resources'][resource])
            for probe in ['readinessProbe', 'startupProbe', 'livenessProbe']:
                self.assertIn('test -f /tmp/cuda-unix-ready',
                              container[probe]['exec']['command'][-1])
        rules = re.findall(r'^\s*unix[^\n]+cuda-uvmfd[^\n]+$', extra, flags=re.M)
        if direct:
            self.assertEqual(len(rules), 1)
            self.assertIn('type=seqpacket', rules[0])

    def test_disabled_apparmor_has_no_cuda_delivery(self):
        objects = render(apparmor=False)
        self.assertIsNone(loader(objects))
        self.assertFalse(any(obj['kind'] == 'AppArmorProfile' for obj in objects))

    def test_fragment_flag_can_disable_loader(self):
        if not (ROOT / 'charts/security/templates/cuda-unix-sockets.yml').exists():
            self.skipTest('This branch delivers its rule directly in the profile')
        self.assertIsNone(loader(render(cuda=False)))

    def test_fragment_flag_is_enabled_and_mirrored(self):
        if not (ROOT / 'charts/security/templates/cuda-unix-sockets.yml').exists():
            self.skipTest('This branch delivers its rule directly in the profile')
        copies = []
        for path in ['examples/openstack-magnum/config.yaml']:
            with (ROOT / path).open() as stream:
                copies.append(yaml.safe_load(stream)['security'])
        self.assertIs(copies[0]['cudaUnixSockets'], True)
        self.assertEqual(len(copies), 1)
        self.assertTrue(copies[0])


if __name__ == '__main__':
    unittest.main()
