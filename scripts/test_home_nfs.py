"""Exercise the home-NFS pod rewrite from the Hub config without the Hub runtime."""

import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace as NS
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
FUNCTIONS = {'_home_nfs_is_pilot', '_home_nfs_name', '_home_nfs_parse_user_quotas',
             '_home_nfs_repoint_home', '_neurocloud_modify_pod'}
CONSTANTS = {'HOME_NFS_CONFIG', 'HOME_NFS_ENABLED', 'HOME_NFS_ALL_USERS', 'HOME_NFS_QUOTA_GIB',
             'HOME_NFS_USER_QUOTA_GIB', 'HOME_NFS_DRIVER', 'HOME_NFS_PILOT_USERS', 'HOME_NFS_HOME_PATH'}


def load(custom):
    values = yaml.safe_load((ROOT / 'charts/jupyter/values.yaml').read_text())
    tree = ast.parse(values['jupyterhub']['hub']['extraConfig']['friendly-errors'])
    body = [node for node in tree.body
            if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in FUNCTIONS)
            or (isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', None) in CONSTANTS)]
    module = ast.fix_missing_locations(ast.Module(body=body, type_ignores=[]))
    warnings = []
    namespace = {
        'get_config': lambda key, default=None: custom if key == 'custom.homeNfs' else default,
        'OPENNEURO_ENABLED': False,
        'app_log': NS(warning=lambda msg, *args: warnings.append(msg % args if args else msg)),
        '_warnings': warnings,
    }
    exec(compile(module, 'friendly-errors', 'exec'), namespace)
    return namespace


def spawner_class(namespace):
    values = yaml.safe_load((ROOT / 'charts/jupyter/values.yaml').read_text())
    tree = ast.parse(values['jupyterhub']['hub']['extraConfig']['friendly-errors'])
    start = next(node for node in ast.walk(tree)
                 if isinstance(node, ast.AsyncFunctionDef) and node.name == 'start')

    class BaseSpawner:
        storage_pvc_ensure = True

        async def start(self, *args, **kwargs):
            self.ensure_seen_by_base = self.storage_pvc_ensure

    cls = ast.ClassDef(name='ConfiguredSpawner', bases=[ast.Name(id='BaseSpawner', ctx=ast.Load())],
                       keywords=[], body=[start], decorator_list=[])
    module = ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[]))
    namespace = dict(namespace, BaseSpawner=BaseSpawner)
    exec(compile(module, 'friendly-errors', 'exec'), namespace)

    class Spawner(namespace['ConfiguredSpawner']):
        async def _ack_home_resize_notice(self):
            pass

    return Spawner


def pod(claim='claim-alice-example-org---12345678'):
    def mount(name, path):
        return NS(name=name, mount_path=path, sub_path=None, read_only=None)

    return NS(spec=NS(
        volumes=[
            NS(name='volume-alice', persistent_volume_claim=NS(claim_name=claim, read_only=False), csi=None),
            NS(name='cvmfs', persistent_volume_claim=NS(claim_name='cvmfs', read_only=False), csi=None),
            NS(name='logs', persistent_volume_claim=None, csi=None),
        ],
        containers=[
            NS(name='notebook', volume_mounts=[
                mount('volume-alice', '/home/jovyan'),
                mount('cvmfs', '/cvmfs'),
                mount('logs', '/var/log'),
            ]),
            NS(name='sidecar', volume_mounts=[mount('logs', '/var/log')]),
        ],
    ))


def snapshot(p):
    return ([(v.name, getattr(v.persistent_volume_claim, 'claim_name', None), v.csi) for v in p.spec.volumes],
            [[(m.name, m.mount_path, m.sub_path) for m in c.volume_mounts] for c in p.spec.containers])


def modify(namespace, username, p):
    spawner = NS(user=NS(name=username))
    return asyncio.run(namespace['_neurocloud_modify_pod'](spawner, p))


PILOT = {'enabled': True, 'quotaGiB': 60, 'pilotUsers': ['alice']}


class HomeNfsTests(unittest.TestCase):
    def test_pilot_user_gets_image_volume_instead_of_claim(self):
        p = modify(load(PILOT), 'alice', pod())
        volumes, mounts = snapshot(p)
        self.assertEqual(volumes[0], ('volume-alice', None, {
            'driver': 'home-image.csi.sciget.org',
            'volumeAttributes': {'name': 'alice-example-org---12345678', 'sizeGiB': '60'},
        }))
        self.assertEqual(mounts[0][0], ('volume-alice', '/home/jovyan', None))

    def test_per_user_quota_override_and_custom_driver_name(self):
        custom = dict(
            PILOT,
            imageDriverName='home-image.csi.neurodesk.org',
            userQuotaGiB={'alice-example-org---12345678': 150},
        )
        p = modify(load(custom), 'alice', pod())
        volumes, _ = snapshot(p)
        self.assertEqual(volumes[0], ('volume-alice', None, {
            'driver': 'home-image.csi.neurodesk.org',
            'volumeAttributes': {'name': 'alice-example-org---12345678', 'sizeGiB': '150'},
        }))

    def test_malformed_or_lower_user_quota_never_crashes_or_shrinks(self):
        custom = dict(
            PILOT,
            userQuotaGiB={
                'alice-example-org---12345678': '150Gi',
                'bob': True,
                'carol': -10,
                'dave': 20,
            },
        )
        ns = load(custom)
        self.assertEqual(len(ns['_warnings']), 3)
        # Malformed entry falls back to default quotaGiB (60).
        p_alice = modify(ns, 'alice', pod())
        self.assertEqual(snapshot(p_alice)[0][0][2]['volumeAttributes']['sizeGiB'], '60')
        # Entry smaller than default (20 < 60) is clamped up to default (60).
        self.assertEqual(ns['HOME_NFS_USER_QUOTA_GIB']['dave'], 60)

    def test_pilot_reads_kubespawner_volume_dictionary(self):
        p = pod()
        p.spec.volumes[0].persistent_volume_claim = {'claimName': 'claim-pilot', 'readOnly': False}
        modify(load(PILOT), 'alice', p)
        self.assertIsNone(p.spec.volumes[0].persistent_volume_claim)
        self.assertEqual(p.spec.volumes[0].csi['volumeAttributes']['name'], 'pilot')

    def test_only_the_home_mount_changes(self):
        before = snapshot(pod())
        after = snapshot(modify(load(PILOT), 'alice', pod()))
        self.assertEqual(after[0][1:], before[0][1:])
        self.assertEqual(after[1][0][1:], before[1][0][1:])
        self.assertEqual(after[1][1:], before[1][1:])

    def test_non_pilot_user_is_unchanged(self):
        self.assertEqual(snapshot(modify(load(PILOT), 'someone-else', pod())), snapshot(pod()))

    def test_disabled_feature_changes_nothing(self):
        custom = dict(PILOT, enabled=False)
        self.assertEqual(snapshot(modify(load(custom), 'alice', pod())), snapshot(pod()))

    def test_missing_config_changes_nothing(self):
        self.assertEqual(snapshot(modify(load({}), 'alice', pod())), snapshot(pod()))

    def test_bad_claim_names_fail_closed(self):
        for claim in ('claim-', 'home', 'claim-a/b', 'claim-..', 'claim-.hidden', None):
            with self.subTest(claim=claim), self.assertRaises(ValueError):
                modify(load(PILOT), 'alice', pod(claim))

    def test_missing_home_volume_fails_closed(self):
        p = pod()
        p.spec.volumes[0].persistent_volume_claim = None
        with self.assertRaises(ValueError):
            modify(load(PILOT), 'alice', p)
        p = pod()
        p.spec.containers[0].volume_mounts.pop(0)
        with self.assertRaises(ValueError):
            modify(load(PILOT), 'alice', p)

    def start(self, custom, username):
        spawner = spawner_class(load(custom))()
        spawner.user = NS(name=username)
        asyncio.run(spawner.start())
        return spawner.ensure_seen_by_base

    def test_pilot_start_skips_new_cinder_claim(self):
        self.assertFalse(self.start(PILOT, 'alice'))

    def test_other_users_still_get_their_claim_ensured(self):
        self.assertTrue(self.start(PILOT, 'someone-else'))
        self.assertTrue(self.start(dict(PILOT, enabled=False), 'alice'))

    def test_all_users_mounts_image_and_skips_cinder_claim(self):
        custom = {'enabled': True, 'allUsers': True, 'quotaGiB': 50, 'pilotUsers': []}
        p = modify(load(custom), 'any-workshop-user', pod('claim-any-workshop-user'))
        volumes, _ = snapshot(p)
        self.assertEqual(volumes[0], ('volume-alice', None, {
            'driver': 'home-image.csi.sciget.org',
            'volumeAttributes': {'name': 'any-workshop-user', 'sizeGiB': '50'},
        }))
        self.assertFalse(self.start(custom, 'any-workshop-user'))
        self.assertTrue(self.start(dict(custom, enabled=False), 'any-workshop-user'))

    def test_pilot_set_is_frozen_and_exact(self):
        namespace = load(PILOT)
        self.assertEqual(namespace['HOME_NFS_PILOT_USERS'], frozenset({'alice'}))
        self.assertIsInstance(namespace['HOME_NFS_PILOT_USERS'], frozenset)


if __name__ == '__main__':
    unittest.main()
