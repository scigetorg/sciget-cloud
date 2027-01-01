"""Drive ImageMounter against a simulated host. No root, mounts or gRPC needed."""
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import driver
from driver import GIB, ImageMounter, PublishError

POOL = '/var/lib/home-image/pool'
TARGET = '/var/lib/kubelet/pods/p1/volumes/kubernetes.io~csi/home/mount'
CONTEXT = {'name': 'alice', 'sizeGiB': '50', 'csi.storage.k8s.io/pod.namespace': 'jupyter'}


class Host:
    """Just enough of a node to observe what the driver did to it."""

    def __init__(self):
        self.mounts = {}      # path -> (fstype, source)
        self.files = {}       # path -> size
        self.loops = {}       # device -> image
        self.symlinks = set()
        self.markers = set()
        self.steal_device = False
        self.formatted = []
        self.resized = []
        self.fail_mount = False
        self.pool_fstype = 'nfs4'
        self.statvfs = '4096 1000000 400000 50000 10000'

    def __call__(self, argv, check=True):
        code, out = self.execute(argv)
        if check and code:
            raise PublishError('INTERNAL', ' '.join(argv))
        return NS(returncode=code, stdout=out, stderr='simulated failure' if code else '')

    def execute(self, argv):
        cmd, args = argv[0], argv[1:]
        if cmd == 'findmnt':
            mount = self.mounts.get(args[-1])
            return (0, ' '.join(mount)) if mount else (1, '')
        if cmd == 'mount':
            fstype, source, path = args[1], args[-2], args[-1]
            if fstype == 'nfs':
                self.mounts[path] = (self.pool_fstype, source)
            elif self.fail_mount:
                return 32, ''
            else:
                if self.steal_device:
                    self.loops[source] = '/var/lib/home-image/pool/bob/home.img'
                self.mounts[path] = ('ext4', source)
        elif cmd == 'umount':
            del self.mounts[args[0]]
        elif cmd == 'test':
            if args[0] == '-L':
                return (0 if args[1] in self.symlinks else 1), ''
            if args[0] == '-e':
                return (0 if args[1] in self.markers or args[1] in self.files else 1), ''
            return (0 if args[1] in self.files else 1), ''
        elif cmd == 'truncate':
            self.files[args[2]] = int(args[1])
        elif cmd == 'mkfs.ext4':
            assert 'mmp' in args, 'images must carry multi-mount protection'
            self.formatted.append(args[-1])
        elif cmd == 'ln':
            if args[1] in self.files:
                return 1, ''
            self.files[args[1]] = self.files[args[0]]
        elif cmd == 'rm':
            self.files.pop(args[-1], None)
        elif cmd == 'stat':
            if args[0] == '-f':
                return 0, self.statvfs
            return 0, str(self.files[args[-1]])
        elif cmd == 'losetup':
            if args[0] == '-j':
                return 0, '\n'.join(d for d, image in self.loops.items() if image == args[1])
            if args[0] == '--find':
                assert '--direct-io=on' in args, 'buffered loop devices would defeat multi-mount protection'
                device = f'/dev/loop{len(self.loops)}'
                self.loops[device] = args[-1]
                return 0, device
            if args[0] == '-n':
                return 0, self.loops.get(args[-1], '')
            if args[0] == '-d':
                self.loops.pop(args[1], None)
        elif cmd == 'resize2fs':
            self.resized.append(args[0])
        return 0, ''


def mounter(host, **overrides):
    kwargs = dict(
        node='node-a',
        server='10.43.0.49',
        pool_dir=POOL,
        pool_options='nfsvers=4.2,hard,noatime',
        namespace='jupyter',
        kubelet_dir='/var/lib/kubelet',
        owner='1000:100',
    )
    kwargs.update(overrides)
    return ImageMounter(host, **kwargs)


class ImageMounterTests(unittest.TestCase):
    def setUp(self):
        self.host = Host()
        self.mounter = mounter(self.host)
        self.image = f'{POOL}/alice/home.img'

    def test_first_publish_creates_formats_and_mounts(self):
        self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(self.host.mounts[POOL], ('nfs4', '10.43.0.49:/'))
        self.assertEqual(self.host.files, {self.image: 50 * GIB})
        self.assertEqual(len(self.host.formatted), 1)
        self.assertEqual(self.host.mounts[TARGET], ('ext4', '/dev/loop0'))

    def test_publish_is_idempotent(self):
        self.mounter.publish(TARGET, CONTEXT)
        self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(len(self.host.formatted), 1)
        self.assertEqual(len(self.host.loops), 1)

    def test_remount_preserves_image_and_retries_resize(self):
        self.mounter.publish(TARGET, CONTEXT)
        self.mounter.unpublish(TARGET)
        self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(len(self.host.formatted), 1)
        self.assertEqual(self.host.resized, ['/dev/loop0', '/dev/loop0'])

    def test_image_created_by_another_node_wins(self):
        original_execute = self.host.execute

        def racing(argv):
            if argv[0] == 'ln':
                self.host.files[argv[2]] = 50 * GIB
            return original_execute(argv)

        self.host.execute = racing
        self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(self.host.files, {self.image: 50 * GIB})
        self.assertIn(TARGET, self.host.mounts)

    def test_larger_size_grows_the_image(self):
        self.mounter.publish(TARGET, CONTEXT)
        self.mounter.unpublish(TARGET)
        self.mounter.publish(TARGET, dict(CONTEXT, sizeGiB='80'))
        self.assertEqual(self.host.files[self.image], 80 * GIB)

    def test_device_that_changed_hands_is_never_handed_to_the_pod(self):
        self.host.steal_device = True
        with self.assertRaises(PublishError):
            self.mounter.publish(TARGET, CONTEXT)
        self.assertNotIn(TARGET, self.host.mounts)

    def test_symlinked_image_is_refused(self):
        self.host.symlinks.add(self.image)
        with self.assertRaises(PublishError):
            self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(self.host.loops, {})

    def test_smaller_size_never_shrinks_the_image(self):
        self.mounter.publish(TARGET, CONTEXT)
        self.mounter.unpublish(TARGET)
        self.mounter.publish(TARGET, dict(CONTEXT, sizeGiB='10'))
        self.assertEqual(self.host.files[self.image], 50 * GIB)

    def test_unpublish_unmounts_and_detaches(self):
        self.mounter.publish(TARGET, CONTEXT)
        self.mounter.unpublish(TARGET)
        self.assertNotIn(TARGET, self.host.mounts)
        self.assertEqual(self.host.loops, {})
        self.assertIn(self.image, self.host.files)
        self.mounter.unpublish(TARGET)

    def test_failed_mount_detaches_and_reports(self):
        self.host.fail_mount = True
        with self.assertRaises(PublishError) as raised:
            self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(raised.exception.code, 'FAILED_PRECONDITION')
        self.assertEqual(self.host.loops, {})

    def test_pool_that_is_not_nfs_creates_nothing(self):
        self.host.pool_fstype = 'ext4'
        with self.assertRaises(PublishError):
            self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(self.host.files, {})

    def test_bad_requests_are_refused_before_touching_the_host(self):
        cases = [
            (TARGET, dict(CONTEXT, name='../etc')),
            (TARGET, dict(CONTEXT, name='')),
            (TARGET, dict(CONTEXT, name='.hidden')),
            (TARGET, dict(CONTEXT, name='alice\n')),
            (TARGET, dict(CONTEXT, sizeGiB='lots')),
            (TARGET, dict(CONTEXT, sizeGiB='0')),
            (TARGET, {k: v for k, v in CONTEXT.items() if k != 'sizeGiB'}),
            (TARGET, {**CONTEXT, 'csi.storage.k8s.io/pod.namespace': 'default'}),
            ('/etc/target', CONTEXT),
            ('/var/lib/kubelet/../../etc', CONTEXT),
        ]
        for target, context in cases:
            with self.subTest(target=target, context=context), self.assertRaises(PublishError):
                self.mounter.publish(target, context)
        self.assertEqual((self.host.mounts, self.host.files, self.host.loops), ({}, {}, {}))

    def test_ensure_pool_rejects_missing_source_field(self):
        class FakeProc:
            def __init__(self, rc=0, stdout="", stderr=""):
                self.returncode, self.stdout, self.stderr = rc, stdout, stderr

        def fake_run(argv, check=True):
            if argv[:4] == ['findmnt', '-n', '-o', 'FSTYPE,SOURCE']:
                return FakeProc(0, 'nfs4\n')
            return FakeProc(0, '')

        m = ImageMounter(
            fake_run,
            node='n1',
            server='10.43.0.49',
            pool_dir='/var/lib/home-image/pool',
            pool_options='nfsvers=4.2',
            namespace='jupyter',
            kubelet_dir='/var/lib/kubelet',
            owner='1000:100',
        )
        with self.assertRaises(PublishError) as ctx:
            m.ensure_pool()
        self.assertEqual(ctx.exception.code, 'INTERNAL')

    def test_unpublish_refuses_non_loop_mount(self):
        self.host.mounts[TARGET] = ('tmpfs', 'tmpfs')
        with self.assertRaises(PublishError) as ctx:
            self.mounter.unpublish(TARGET)
        self.assertEqual(ctx.exception.code, 'FAILED_PRECONDITION')
        self.assertIn(TARGET, self.host.mounts)

    def test_home_named_pool_does_not_deadlock(self):
        self.mounter.publish(TARGET, dict(CONTEXT, name='pool'))
        self.assertIn(f'{POOL}/pool/home.img', self.host.files)
        self.assertIn(TARGET, self.host.mounts)
        self.mounter.unpublish(TARGET)
        self.assertEqual(self.mounter._locks, {})

    def test_publish_refuses_home_under_restore(self):
        self.host.markers.add(f'{POOL}/alice/.restore-in-progress')
        with self.assertRaises(PublishError) as ctx:
            self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(ctx.exception.code, 'FAILED_PRECONDITION')
        self.assertEqual(self.host.files, {})
        self.assertNotIn(TARGET, self.host.mounts)

    def test_quota_and_pool_source_bounds(self):
        bounded = mounter(self.host, max_quota_gib=100)
        with self.assertRaises(PublishError) as ctx:
            bounded.publish(TARGET, dict(CONTEXT, sizeGiB='101'))
        self.assertEqual(ctx.exception.code, 'INVALID_ARGUMENT')
        self.assertEqual((self.host.mounts, self.host.files, self.host.loops), ({}, {}, {}))

        self.host.mounts[POOL] = ('nfs4', '192.0.2.99:/')
        with self.assertRaises(PublishError) as pool_ctx:
            bounded.ensure_pool()
        self.assertEqual(pool_ctx.exception.code, 'INTERNAL')

    def test_lock_is_cleaned_up_when_publish_fails(self):
        self.host.fail_mount = True
        with self.assertRaises(PublishError) as ctx:
            self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(ctx.exception.code, 'FAILED_PRECONDITION')
        self.assertEqual(self.mounter._locks, {})

    def test_publish_rejects_target_mounted_from_different_image_or_fstype(self):
        cases = (
            ('other_image', ('ext4', '/dev/loop9'), {'/dev/loop9': f'{POOL}/bob/home.img'}),
            ('wrong_fstype', ('tmpfs', 'tmpfs'), {}),
        )
        for label, mount_entry, loops in cases:
            with self.subTest(case=label):
                self.host.mounts[TARGET] = mount_entry
                self.host.loops = dict(loops)
                with self.assertRaises(PublishError) as ctx:
                    self.mounter.publish(TARGET, CONTEXT)
                self.assertEqual(ctx.exception.code, 'FAILED_PRECONDITION')

    def test_symlinked_user_directory_is_refused(self):
        self.host.symlinks.add(f'{POOL}/alice')
        with self.assertRaises(PublishError) as ctx:
            self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(ctx.exception.code, 'FAILED_PRECONDITION')
        self.assertEqual(self.host.files, {})
        self.assertEqual(self.host.loops, {})

    def test_publish_reuses_existing_loop_device_without_allocating_duplicate(self):
        self.host.files[self.image] = 50 * GIB
        self.host.loops['/dev/loop7'] = self.image
        self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(self.host.loops, {'/dev/loop7': self.image})
        self.assertEqual(self.host.mounts[TARGET], ('ext4', '/dev/loop7'))

    def test_volume_stats_reports_bytes_and_inodes(self):
        self.mounter.publish(TARGET, CONTEXT)
        stats = self.mounter.volume_stats(TARGET)
        self.assertEqual(stats['bytes'], (400000 * 4096, 1000000 * 4096, 600000 * 4096))
        self.assertEqual(stats['inodes'], (10000, 50000, 40000))

    def test_volume_stats_rejects_unmounted_target(self):
        with self.assertRaises(PublishError) as ctx:
            self.mounter.volume_stats(TARGET)
        self.assertEqual(ctx.exception.code, 'NOT_FOUND')

    def test_publish_rechecks_restore_marker_after_losetup(self):
        self.mounter.publish(TARGET, CONTEXT)
        self.mounter.unpublish(TARGET)
        original_execute = self.host.execute

        def race_marker_on_losetup(argv):
            res = original_execute(argv)
            if argv[:2] == ['losetup', '-c']:
                self.host.markers.add(f'{POOL}/alice/.restore-in-progress')
            return res

        self.host.execute = race_marker_on_losetup
        with self.assertRaises(PublishError) as ctx:
            self.mounter.publish(TARGET, CONTEXT)
        self.assertEqual(ctx.exception.code, 'FAILED_PRECONDITION')
        self.assertNotIn(TARGET, self.host.mounts)
        self.assertEqual(self.host.loops, {})

    def test_host_run_timeout_reaps_d_state_asynchronously(self):
        fake_proc = mock.MagicMock()
        fake_proc.communicate.side_effect = [
            subprocess.TimeoutExpired(['nsenter'], 1),
            subprocess.TimeoutExpired(['nsenter'], 5),
        ]
        reap_threads = []

        class FakeThread:
            def __init__(self, target, daemon=False):
                self.target = target
                self.daemon = daemon
                self.started = False
                reap_threads.append(self)

            def start(self):
                self.started = True

        with mock.patch.object(driver.subprocess, 'Popen', return_value=fake_proc), \
             mock.patch.object(driver.threading, 'Thread', FakeThread):
            with self.assertRaises(PublishError) as ctx:
                driver.host_run(['stat', '/var/lib/home-image/pool'])
        self.assertEqual(ctx.exception.code, 'DEADLINE_EXCEEDED')
        fake_proc.kill.assert_called_once()
        self.assertEqual(len(reap_threads), 1)
        self.assertTrue(reap_threads[0].daemon)
        self.assertTrue(reap_threads[0].started)


if __name__ == '__main__':
    unittest.main()
