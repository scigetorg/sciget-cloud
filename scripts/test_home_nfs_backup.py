#!/usr/bin/env python3
"""Back up and restore real ext4 images in a temporary directory. Needs e2fsprogs, not root."""
import errno
import fcntl
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

# A cache directory inside the chart would be invisible to Argo and fail the render check.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'charts/home-nfs/files'))
import backup_homes
from backup_homes import BackupError, backup_all, restore, sync_blocks, versions

MIB = 2 ** 20


def debugfs(image, *commands, write=False):
    argv = ['debugfs', *(['-w'] if write else []), *[arg for c in commands for arg in ('-R', c)], str(image)]
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


def make_image(path, text):
    """An ext4 image holding one file, built without mounting anything.

    Production images carry `mmp`, which makes every tool wait ten seconds.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(['truncate', '-s', '64M', path], check=True)
    subprocess.run(['mkfs.ext4', '-q', '-F', path], check=True)
    set_note(path, text)


def set_note(image, text):
    source = image.parent / 'note.txt'
    source.write_text(text)
    subprocess.run(['debugfs', '-w', '-R', 'rm /note.txt', str(image)], capture_output=True)
    debugfs(image, f'write {source} /note.txt', write=True)


def note(image):
    return debugfs(image, 'cat /note.txt')


class SyncBlocksTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source, self.target = self.dir / 'source', self.dir / 'target'

    def test_target_reads_like_source_after_data_moved_into_holes(self):
        with open(self.source, 'wb') as f:
            f.truncate(40 * MIB)
            f.seek(8 * MIB)
            f.write(os.urandom(5 * MIB))
            f.seek(30 * MIB)
            f.write(b'tail')
        # The stale target has data where the source has holes, and is longer.
        with open(self.target, 'wb') as f:
            f.write(os.urandom(2 * MIB))
            f.seek(20 * MIB)
            f.write(os.urandom(3 * MIB))
            f.truncate(50 * MIB)
        sync_blocks(self.source, self.target)
        self.assertEqual(self.target.read_bytes(), self.source.read_bytes())

    def test_unchanged_data_is_not_rewritten(self):
        self.source.write_bytes(os.urandom(9 * MIB))
        self.target.write_bytes(self.source.read_bytes())
        self.assertEqual(sync_blocks(self.source, self.target), 0)
        with open(self.source, 'r+b') as f:
            f.seek(5 * MIB)
            f.write(b'changed')
        self.assertEqual(sync_blocks(self.source, self.target), backup_homes.CHUNK)
        self.assertEqual(self.target.read_bytes(), self.source.read_bytes())

    def test_seek_propagates_io_errors_instead_of_treating_as_hole(self):
        with mock.patch('backup_homes.os.lseek', side_effect=OSError(errno.EIO, 'I/O error')):
            with self.assertRaises(OSError) as ctx:
                backup_homes._seek(0, 0, os.SEEK_DATA, 1024)
            self.assertEqual(ctx.exception.errno, errno.EIO)

    def test_pwrite_all_loops_on_short_writes(self):
        real_pwrite = os.pwrite
        calls = []

        def partial_pwrite(fd, data, offset):
            calls.append(len(data))
            return real_pwrite(fd, bytes(data[:3]), offset)

        self.source.write_bytes(b'0123456789abcdef')
        self.target.write_bytes(b'\x00' * 16)
        with mock.patch('backup_homes.os.pwrite', side_effect=partial_pwrite):
            written = sync_blocks(self.source, self.target)
        self.assertEqual(written, 16)
        self.assertGreater(len(calls), 1)
        self.assertEqual(self.target.read_bytes(), self.source.read_bytes())

    def test_pwrite_all_fails_on_zero_progress(self):
        self.source.write_bytes(b'abcdef')
        self.target.write_bytes(b'\x00' * 6)
        with mock.patch('backup_homes.os.pwrite', return_value=0):
            with self.assertRaises(BackupError):
                sync_blocks(self.source, self.target)


class BackupTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pool, self.dest = root / 'pool', root / 'backup'
        self.dest.mkdir()
        self.image = self.pool / 'alice' / 'home.img'
        make_image(self.image, 'monday')

    def backup(self, stamp, keep=2, forget_after_days=None):
        # Temporary directories rarely support reflinks; production demands them.
        return backup_all(str(self.pool), str(self.dest), keep, reflink='auto', stamp=stamp,
                          forget_after_days=forget_after_days)

    def version(self, stamp, name='alice'):
        return self.dest / name / stamp / 'home.img'

    def test_backup_stores_a_clean_copy_of_the_home(self):
        self.assertEqual(self.backup('2026-01-01T160000Z'), [])
        copy = self.version('2026-01-01T160000Z')
        self.assertEqual(note(copy), 'monday')
        self.assertEqual(subprocess.run(['e2fsck', '-f', '-n', copy], capture_output=True).returncode, 0)
        self.assertEqual(sorted(p.name for p in self.pool.iterdir()), ['alice'], 'the snapshot must not linger')

    def test_only_the_newest_versions_are_kept(self):
        for day, text in enumerate(['monday', 'tuesday', 'wednesday'], start=1):
            set_note(self.image, text)
            self.backup(f'2026-01-0{day}T160000Z')
        self.assertEqual(versions(str(self.dest / 'alice')), ['2026-01-02T160000Z', '2026-01-03T160000Z'])
        self.assertEqual(note(self.version('2026-01-02T160000Z')), 'tuesday')
        self.assertEqual(note(self.version('2026-01-03T160000Z')), 'wednesday')

    def test_damaged_home_fails_alone_and_keeps_its_old_versions(self):
        make_image(self.pool / 'bob' / 'home.img', 'bob')
        self.backup('2026-01-01T160000Z')
        self.backup('2026-01-02T160000Z')
        with open(self.image, 'r+b') as f:
            f.write(os.urandom(4 * MIB))
        self.assertEqual(self.backup('2026-01-03T160000Z'), ['alice'])
        self.assertEqual(versions(str(self.dest / 'alice')), ['2026-01-01T160000Z', '2026-01-02T160000Z'])
        self.assertEqual(note(self.version('2026-01-02T160000Z')), 'monday')
        self.assertEqual(versions(str(self.dest / 'bob')), ['2026-01-02T160000Z', '2026-01-03T160000Z'])
        self.assertEqual(sorted(p.name for p in (self.dest / 'alice').iterdir()
                                if not p.name.startswith('.')),
                         ['2026-01-01T160000Z', '2026-01-02T160000Z'])

    def test_directories_without_an_image_are_skipped(self):
        (self.pool / 'legacy').mkdir()
        (self.pool / 'legacy' / 'file').write_text('x')
        (self.pool / 'linked').mkdir()
        (self.pool / 'linked' / 'home.img').symlink_to(self.image)
        self.backup('2026-01-01T160000Z')
        self.assertEqual(sorted(p.name for p in self.dest.iterdir() if not p.name.startswith('.')), ['alice'])

    def test_backups_of_a_removed_home_survive_the_waiting_period_then_go(self):
        make_image(self.pool / 'bob' / 'home.img', 'bob')
        self.backup('2026-01-01T160000Z', forget_after_days=14)
        restore(str(self.pool), str(self.dest), 'alice', stamp='2026-01-01T170000Z')
        self.image.unlink()
        self.assertEqual(self.backup('2026-01-15T160000Z', forget_after_days=14), [])
        self.assertEqual(note(self.version('2026-01-01T160000Z')), 'monday')
        self.backup('2026-01-16T160000Z', forget_after_days=14)
        self.assertEqual(sorted(p.name for p in self.dest.iterdir() if not p.name.startswith('.')), ['bob'])
        self.assertEqual(versions(str(self.dest / 'bob')), ['2026-01-15T160000Z', '2026-01-16T160000Z'])

    def test_a_home_that_returns_keeps_its_backups(self):
        self.backup('2026-01-01T160000Z', forget_after_days=14)
        hidden = self.image.with_name('home.img.away')
        self.image.rename(hidden)
        self.backup('2026-01-10T160000Z', forget_after_days=14)
        hidden.rename(self.image)
        self.backup('2026-02-01T160000Z', forget_after_days=14)
        self.assertEqual(versions(str(self.dest / 'alice')), ['2026-01-01T160000Z', '2026-02-01T160000Z'])

    def test_an_empty_pool_forgets_nothing(self):
        self.backup('2026-01-01T160000Z', forget_after_days=14)
        self.image.unlink()
        self.backup('2027-01-01T160000Z', forget_after_days=14)
        self.assertEqual(note(self.version('2026-01-01T160000Z')), 'monday')

    def test_removed_homes_are_kept_forever_without_a_waiting_period(self):
        self.backup('2026-01-01T160000Z')
        self.image.unlink()
        self.backup('2027-01-01T160000Z')
        self.assertEqual(note(self.version('2026-01-01T160000Z')), 'monday')

    def test_restore_brings_back_a_version_and_saves_the_replaced_image(self):
        self.backup('2026-01-01T160000Z')
        set_note(self.image, 'tuesday')
        self.backup('2026-01-02T160000Z')
        set_note(self.image, 'ruined')
        restore(str(self.pool), str(self.dest), 'alice', '2026-01-01T160000Z', stamp='2026-01-03T000000Z')
        self.assertEqual(note(self.image), 'monday')
        self.assertEqual(note(self.dest / 'alice' / 'pre-restore-2026-01-03T000000Z' / 'home.img'), 'ruined')
        # The saved image is not a version, so rotation never deletes it.
        self.assertEqual(versions(str(self.dest / 'alice')), ['2026-01-01T160000Z', '2026-01-02T160000Z'])

    def test_restore_defaults_to_the_newest_version_and_recreates_a_lost_home(self):
        self.backup('2026-01-01T160000Z')
        set_note(self.image, 'tuesday')
        self.backup('2026-01-02T160000Z')
        self.image.unlink()
        restore(str(self.pool), str(self.dest), 'alice')
        self.assertEqual(note(self.image), 'tuesday')

    def test_restore_of_an_unknown_version_changes_nothing(self):
        self.backup('2026-01-01T160000Z')
        with self.assertRaises(BackupError):
            restore(str(self.pool), str(self.dest), 'alice', '2025-01-01T160000Z')
        with self.assertRaises(BackupError):
            restore(str(self.pool), str(self.dest), 'nobody')
        self.assertEqual(note(self.image), 'monday')
        self.assertFalse((self.pool / 'nobody').exists())

    def test_empty_pool_with_prior_backups_fails_and_forgets_nothing(self):
        self.backup('2026-01-01T160000Z', forget_after_days=14)
        self.image.unlink()
        failed = self.backup('2026-01-02T160000Z', forget_after_days=14)
        self.assertEqual(failed, ['<empty-pool>'])
        self.assertEqual(note(self.version('2026-01-01T160000Z')), 'monday')

    def test_idle_unchanged_home_skips_full_scan_and_preserves_versions(self):
        self.backup('2026-01-01T160000Z')
        old_time = time.time() - 3600
        os.utime(self.image, (old_time, old_time))
        # Re-record backup with aged mtime so the next run sees matching stat older than grace.
        self.backup('2026-01-02T160000Z')
        with mock.patch('backup_homes.sync_blocks', side_effect=AssertionError('should not rescan')):
            failed = self.backup('2026-01-03T160000Z')
        self.assertEqual(failed, [])
        self.assertEqual(versions(str(self.dest / 'alice')), ['2026-01-01T160000Z', '2026-01-02T160000Z'])
        self.assertEqual((self.dest / 'alice' / backup_homes.LAST_SEEN_FILE).read_text(), '2026-01-03T160000Z')

    def test_restore_sets_explicit_uid_gid_when_home_directory_was_deleted(self):
        self.backup('2026-01-01T160000Z')
        shutil.rmtree(self.pool / 'alice')
        chown_calls = []

        def fake_chown(path, uid, gid):
            chown_calls.append((str(path), uid, gid))

        with mock.patch('backup_homes.os.chown', side_effect=fake_chown):
            restore(str(self.pool), str(self.dest), 'alice', uid=1000, gid=1000)
        self.assertTrue(any(uid == 1000 and gid == 1000 for _, uid, gid in chown_calls))
        self.assertFalse((self.pool / 'alice' / backup_homes.RESTORE_MARKER).exists())
        self.assertEqual(note(self.image), 'monday')

    def test_restore_leaves_marker_on_mid_restore_failure_and_blocks_backup(self):
        make_image(self.pool / 'bob' / 'home.img', 'bob')
        self.backup('2026-01-01T160000Z', forget_after_days=14)
        real_run = backup_homes.run

        def fail_on_restore_copy(argv, ok=(0,), timeout=backup_homes.CMD_TIMEOUT_SECONDS):
            if argv[0] == 'cp' and '.home.img.restore.' in argv[-1]:
                raise BackupError('simulated copy failure')
            return real_run(argv, ok=ok, timeout=timeout)

        with mock.patch('backup_homes.run', side_effect=fail_on_restore_copy):
            with self.assertRaises(BackupError):
                restore(str(self.pool), str(self.dest), 'alice', stamp='2026-01-02T000000Z')
            # A second consecutive failure while home.img is already missing must
            # keep .restore-in-progress intact so forget_removed never purges backups.
            with self.assertRaises(BackupError):
                restore(str(self.pool), str(self.dest), 'alice', stamp='2026-01-02T010000Z')
        self.assertTrue((self.pool / 'alice' / backup_homes.RESTORE_MARKER).exists())
        self.assertFalse(self.image.exists())
        # Even 30 days later, backup_all must report alice as FAILED and NEVER forget its backups.
        failed = self.backup('2026-02-15T160000Z', forget_after_days=14)
        self.assertEqual(failed, ['alice'])
        self.assertTrue((self.dest / 'alice' / '2026-01-01T160000Z' / 'home.img').is_file())
        self.assertTrue((self.dest / 'alice' / 'pre-restore-2026-01-02T000000Z' / 'home.img').is_file())
        # Completing restore later succeeds and clears the marker.
        restore(str(self.pool), str(self.dest), 'alice')
        self.assertFalse((self.pool / 'alice' / backup_homes.RESTORE_MARKER).exists())
        self.assertEqual(note(self.image), 'monday')

    def test_restore_sigterm_during_pre_restore_cleans_up_marker_and_temp(self):
        self.backup('2026-01-01T160000Z')
        set_note(self.image, 'current-intact')
        real_run = backup_homes.run

        def sigterm_on_pre_restore(argv, ok=(0,), timeout=backup_homes.CMD_TIMEOUT_SECONDS):
            if argv[0] == 'cp' and '.pre-restore-' in argv[-1]:
                raise SystemExit(143)
            return real_run(argv, ok=ok, timeout=timeout)

        with mock.patch('backup_homes.run', side_effect=sigterm_on_pre_restore):
            with self.assertRaises(SystemExit) as ctx:
                restore(str(self.pool), str(self.dest), 'alice', stamp='2026-01-02T000000Z')
            self.assertEqual(ctx.exception.code, 143)
        self.assertEqual(note(self.image), 'current-intact')
        self.assertFalse((self.pool / 'alice' / backup_homes.RESTORE_MARKER).exists())
        self.assertFalse(any(p.name.startswith(('pre-restore-', '.pre-restore-'))
                             for p in (self.dest / 'alice').iterdir()))

    def test_restore_failure_during_pre_restore_save_cleans_up_marker_and_temp(self):
        self.backup('2026-01-01T160000Z')
        set_note(self.image, 'current-intact')
        real_run = backup_homes.run

        def fail_on_pre_restore(argv, ok=(0,), timeout=backup_homes.CMD_TIMEOUT_SECONDS):
            if argv[0] == 'cp' and '.pre-restore-' in argv[-1]:
                raise BackupError('no space left on backup volume')
            return real_run(argv, ok=ok, timeout=timeout)

        with mock.patch('backup_homes.run', side_effect=fail_on_pre_restore):
            with self.assertRaises(BackupError):
                restore(str(self.pool), str(self.dest), 'alice', stamp='2026-01-02T000000Z')
        # Original image is intact, marker is cleared, and no partial pre-restore dir remains.
        self.assertEqual(note(self.image), 'current-intact')
        self.assertFalse((self.pool / 'alice' / backup_homes.RESTORE_MARKER).exists())
        self.assertFalse(any(p.name.startswith(('pre-restore-', '.pre-restore-'))
                             for p in (self.dest / 'alice').iterdir()))

    def test_concurrent_home_lock_rejects_overlapping_operations(self):
        self.backup('2026-01-01T160000Z')
        lock_path = self.dest / 'alice' / backup_homes.OP_LOCK_FILE
        with open(lock_path, 'a+b') as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                self.assertEqual(self.backup('2026-01-02T160000Z'), ['alice'])
                with self.assertRaises(BackupError):
                    restore(str(self.pool), str(self.dest), 'alice')
            finally:
                fcntl.flock(held.fileno(), fcntl.LOCK_UN)

    def test_real_delete_and_recreate_pins_previous_version_and_is_restorable(self):
        self.backup('2026-01-01T160000Z')
        # Real delete + mkfs.ext4 recreate (even if filesystem reuses the inode).
        self.image.unlink()
        make_image(self.image, 'fresh-empty-recreated')
        # Simulate a failing run first, then a second run: must pin only once per old UUID.
        real_run = backup_homes.run

        def fail_e2fsck(argv, ok=(0,), timeout=backup_homes.CMD_TIMEOUT_SECONDS):
            if argv[0] == 'e2fsck':
                raise BackupError('transient e2fsck failure')
            return real_run(argv, ok=ok, timeout=timeout)

        with mock.patch('backup_homes.run', side_effect=fail_e2fsck):
            self.assertEqual(self.backup('2026-01-02T150000Z'), ['alice'])
        self.assertEqual(self.backup('2026-01-02T160000Z'), [])
        pins = sorted(p.name for p in (self.dest / 'alice').iterdir() if p.name.startswith('pre-recreate-'))
        self.assertEqual(pins, ['pre-recreate-2026-01-02T150000Z'])
        preserved_version = pins[0]
        self.assertEqual(note(self.dest / 'alice' / preserved_version / 'home.img'), 'monday')
        # Verify pre-recreate-* can be restored directly by name.
        restore(str(self.pool), str(self.dest), 'alice', preserved_version, stamp='2026-01-03T000000Z')
        self.assertEqual(note(self.image), 'monday')
        # Verify pre-restore-* can also be restored directly by name.
        restore(str(self.pool), str(self.dest), 'alice', 'pre-restore-2026-01-03T000000Z')
        self.assertEqual(note(self.image), 'fresh-empty-recreated')
        # Restoring the old UUID, doing new work (new version), and deleting/recreating
        # again must pin the newer version instead of being suppressed by the old pin.
        restore(str(self.pool), str(self.dest), 'alice', preserved_version, stamp='2026-01-04T000000Z')
        set_note(self.image, 'weeks-of-new-work')
        self.assertEqual(self.backup('2026-01-10T160000Z'), [])
        self.image.unlink()
        make_image(self.image, 'recreated-second-time')
        self.assertEqual(self.backup('2026-01-11T160000Z'), [])
        self.assertEqual(note(self.dest / 'alice' / 'pre-recreate-2026-01-11T160000Z' / 'home.img'),
                         'weeks-of-new-work')

    def test_stale_snapshots_are_cleaned_up_even_when_all_homes_unchanged(self):
        old_time = time.time() - 3600
        os.utime(self.image, (old_time, old_time))
        self.backup('2026-01-01T160000Z')
        stale_old = self.pool / '.backup-snapshot-alice.img'
        stale_pid = self.pool / '.backup-snapshot-alice.99999.img'
        stale_old.write_bytes(b'leftover')
        stale_pid.write_bytes(b'leftover')
        with mock.patch('backup_homes.sync_blocks', side_effect=AssertionError('should not rescan')):
            self.assertEqual(self.backup('2026-01-02T160000Z'), [])
        self.assertFalse(stale_old.exists())
        self.assertFalse(stale_pid.exists())

    def test_failing_home_rotates_behind_unattempted_homes(self):
        make_image(self.pool / 'bob' / 'home.img', 'bob')
        # Corrupt alice so it fails on day 1; bob succeeds.
        with open(self.image, 'r+b') as f:
            f.write(os.urandom(4 * MIB))
        self.assertEqual(self.backup('2026-01-01T160000Z'), ['alice'])
        # Add carol (never attempted); carol must come ahead of failing alice.
        make_image(self.pool / 'carol' / 'home.img', 'carol')
        order = sorted(backup_homes.homes(str(self.pool)),
                       key=lambda n: backup_homes._backup_priority(str(self.dest), n))
        self.assertEqual(order[0], 'carol')

    def test_low_backup_space_prerotates_even_below_keep_limit(self):
        for day, text in enumerate(['d1', 'd2', 'd3', 'd4'], start=1):
            set_note(self.image, text)
            self.backup(f'2026-01-0{day}T160000Z', keep=7)
        self.assertEqual(len(versions(str(self.dest / 'alice'))), 4)
        set_note(self.image, 'd5')
        # Simulate space freeing up after pruning 2 oldest versions (5% -> 8% -> 20%).
        with mock.patch('backup_homes._dest_free_percent', side_effect=[5.0, 8.0, 20.0]):
            self.assertEqual(self.backup('2026-01-05T160000Z', keep=7), [])
        self.assertEqual(versions(str(self.dest / 'alice')),
                         ['2026-01-03T160000Z', '2026-01-04T160000Z', '2026-01-05T160000Z'])

    def test_low_backup_space_always_keeps_at_least_one_previous_version(self):
        for day, text in enumerate(['d1', 'd2', 'd3'], start=1):
            set_note(self.image, text)
            self.backup(f'2026-01-0{day}T160000Z', keep=7)
        set_note(self.image, 'd4')
        with mock.patch('backup_homes._dest_free_percent', return_value=1.0):
            self.assertEqual(self.backup('2026-01-04T160000Z', keep=7), [])
        self.assertEqual(versions(str(self.dest / 'alice')),
                         ['2026-01-03T160000Z', '2026-01-04T160000Z'])

    def test_oldest_backup_first_and_parallel_workers(self):
        make_image(self.pool / 'zoe' / 'home.img', 'zoe')
        self.backup('2026-01-01T160000Z')
        # Add a brand-new home 'yara' with no backup yet; it should be prioritized ahead of 'alice' and 'zoe'.
        make_image(self.pool / 'yara' / 'home.img', 'yara')
        order = sorted(backup_homes.homes(str(self.pool)),
                       key=lambda n: backup_homes._backup_priority(str(self.dest), n))
        self.assertEqual(order[0], 'yara')
        failed = backup_all(str(self.pool), str(self.dest), keep=2, reflink='auto',
                            stamp='2026-01-02T160000Z', workers=2)
        self.assertEqual(failed, [])
        self.assertEqual(note(self.version('2026-01-02T160000Z', name='yara')), 'yara')
        self.assertEqual(note(self.version('2026-01-02T160000Z', name='zoe')), 'zoe')

    def test_gfs_tiered_retention_keeps_daily_weekly_and_monthly_versions(self):
        stamps = [
            '2026-01-05T020000Z',  # Jan W02
            '2026-01-20T020000Z',  # Jan W04 (newest Jan -> monthly #3)
            '2026-02-02T020000Z',  # Feb W06
            '2026-02-25T020000Z',  # Feb W09 (newest Feb -> monthly #2)
            '2026-03-02T020000Z',  # Mar W10 (weekly #4)
            '2026-03-09T020000Z',  # Mar W11 (weekly #3)
            '2026-03-16T020000Z',  # Mar W12 (weekly #2)
            '2026-03-23T020000Z',  # Mar W13 (daily #2)
            '2026-03-24T020000Z',  # Mar W13 (daily #1, weekly #1, monthly #1)
        ]
        kept = backup_homes.select_versions_to_keep(stamps, keep_daily=2, keep_weekly=4, keep_monthly=3)
        self.assertEqual(kept, [
            '2026-01-20T020000Z',
            '2026-02-25T020000Z',
            '2026-03-02T020000Z',
            '2026-03-09T020000Z',
            '2026-03-16T020000Z',
            '2026-03-23T020000Z',
            '2026-03-24T020000Z',
        ])
        # End-to-end backup with GFS keeps monthly anchor even when keep=1.
        for stamp, text in [
            ('2026-01-20T020000Z', 'jan'),
            ('2026-02-10T020000Z', 'feb-early'),
            ('2026-02-25T020000Z', 'feb-late'),
            ('2026-03-10T020000Z', 'mar'),
        ]:
            set_note(self.image, text)
            self.assertEqual(
                backup_all(str(self.pool), str(self.dest), keep=1, reflink='auto',
                           stamp=stamp, keep_weekly=0, keep_monthly=3),
                [],
            )
        self.assertEqual(
            versions(str(self.dest / 'alice')),
            ['2026-01-20T020000Z', '2026-02-25T020000Z', '2026-03-10T020000Z'],
        )

    def test_verify_all_passes_clean_backups_and_catches_corruption(self):
        make_image(self.pool / 'bob' / 'home.img', 'bob')
        self.assertEqual(self.backup('2026-01-01T160000Z'), [])
        self.assertEqual(backup_homes.verify_all(str(self.dest)), [])
        self.assertEqual(backup_homes.verify_all(str(self.dest), sample=1), [])
        # Corrupt alice's backup copy in place and ensure verify catches it.
        with open(self.version('2026-01-01T160000Z', name='alice'), 'r+b') as f:
            f.write(os.urandom(4 * MIB))
        self.assertEqual(backup_homes.verify_all(str(self.dest)), ['alice'])

    def test_restore_all_rebuilds_empty_pool_and_supports_overwrite_and_dry_run(self):
        make_image(self.pool / 'bob' / 'home.img', 'bob-v1')
        self.assertEqual(self.backup('2026-01-01T160000Z'), [])
        # Wipe alice completely; modify bob so default restore_all leaves bob untouched.
        shutil.rmtree(self.pool / 'alice')
        set_note(self.pool / 'bob' / 'home.img', 'bob-newer')
        # Dry run must not recreate alice.
        self.assertEqual(backup_homes.restore_all(str(self.pool), str(self.dest), dry_run=True), [])
        self.assertFalse((self.pool / 'alice').exists())
        # Default (overwrite=False) restores alice while keeping bob-newer.
        self.assertEqual(backup_homes.restore_all(str(self.pool), str(self.dest)), [])
        self.assertEqual(note(self.image), 'monday')
        self.assertEqual(note(self.pool / 'bob' / 'home.img'), 'bob-newer')
        # Explicit overwrite=True restores bob to bob-v1 as well.
        self.assertEqual(backup_homes.restore_all(str(self.pool), str(self.dest), overwrite=True), [])
        self.assertEqual(note(self.pool / 'bob' / 'home.img'), 'bob-v1')

    def test_restore_rejects_zero_byte_or_non_ext4_backup_image(self):
        self.assertEqual(self.backup('2026-01-01T160000Z'), [])
        os.truncate(self.version('2026-01-01T160000Z'), 0)
        with self.assertRaises(BackupError):
            restore(str(self.pool), str(self.dest), 'alice', '2026-01-01T160000Z')
        self.assertEqual(note(self.image), 'monday')

    def test_restore_home_backup_script_modes_and_flag_validation(self):
        # Exercise scripts/restore_home_backup.sh end-to-end with a stubbed kubectl.
        import json
        stub_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        created_jobs = stub_dir / 'created.jsonl'
        kubectl = stub_dir / 'kubectl'
        kubectl.write_text(
            '#!/usr/bin/env python3\n'
            'import json, sys\n'
            'args = sys.argv[1:]\n'
            'if args[:3] == ["get", "nodes", "-o"]:\n'
            '    print("node/cluster-worker-1")\n'
            'elif "pods" in args and "-o" in args and "json" in args:\n'
            '    print(json.dumps({"items": []}))\n'
            'elif "cronjob" in args and "home-nfs-backup" in args:\n'
            '    print(json.dumps({"spec": {"jobTemplate": {"spec": {"template": {"spec": {\n'
            '        "affinity": {"podAffinity": {}},\n'
            '        "volumes": [{"name": "pool"}, {"name": "backup"}],\n'
            '        "containers": [{"command": [], "volumeMounts": [{"name": "pool"}, {"name": "backup"}]}]\n'
            '    }}}}}}))\n'
            'elif "create" in args:\n'
            '    with open(' + repr(str(created_jobs)) + ', "a") as fh:\n'
            '        fh.write(sys.stdin.read().strip() + "\\n")\n'
            'elif "get" in args and "job" in args:\n'
            '    print("Complete ")\n'
            'elif "logs" in args:\n'
            '    print("ok")\n'
        )
        kubectl.chmod(0o755)
        env = dict(os.environ, PATH=f'{stub_dir}:{os.environ["PATH"]}')
        script = str(Path(__file__).resolve().parent / 'restore_home_backup.sh')

        for argv in (
            [script, 'alice'],
            [script, '--verify', '--sample', '3', '--standalone'],
            [script, '--restore-all', '--dry-run'],
            [script, '--restore-all', '--overwrite', '--standalone'],
        ):
            res = subprocess.run(argv, env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'{argv} failed: {res.stderr}')

        jobs = [json.loads(line) for line in created_jobs.read_text().splitlines()]
        self.assertEqual(len(jobs), 4)
        self.assertEqual(jobs[0]['spec']['template']['spec']['containers'][0]['command'][-1], 'alice')
        self.assertNotIn('affinity', jobs[1]['spec']['template']['spec'])
        self.assertEqual([v['name'] for v in jobs[1]['spec']['template']['spec']['volumes']], ['backup'])
        self.assertEqual(jobs[2]['spec']['activeDeadlineSeconds'], 21600)
        self.assertIn('--overwrite', jobs[3]['spec']['template']['spec']['containers'][0]['command'])

        # Mismatched flags must fail closed with exit 2 without creating a Job.
        for bad_argv in (
            [script, '--dry-run', 'alice'],
            [script, '--overwrite', 'alice'],
            [script, '--verify', '--all', 'alice'],
            [script, '--list', 'alice', '2026-01-01T000000Z'],
        ):
            res = subprocess.run(bad_argv, env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 2, f'expected exit 2 for {bad_argv}, got {res.returncode}')

    def test_backup_clears_mmp_sleep_on_offline_copy_and_preserves_mmp(self):
        import struct
        mmp_img = self.pool / 'mmpuser' / 'home.img'
        mmp_img.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(['truncate', '-s', '64M', mmp_img], check=True)
        subprocess.run(['mkfs.ext4', '-q', '-F', '-O', 'mmp', mmp_img], check=True)
        uuid_before = backup_homes._ext4_uuid(mmp_img)
        self.assertTrue(backup_homes._has_ext4_mmp(mmp_img))

        # Dirty the MMP block to simulate a live mounted ext4 image (active seq + 30s interval).
        with open(mmp_img, 'r+b') as f:
            f.seek(1024)
            sb = f.read(1024)
            bs = 1024 << struct.unpack_from('<I', sb, 0x18)[0]
            mmp_block = struct.unpack_from('<Q', sb, 0x168)[0]
            f.seek(mmp_block * bs)
            mmp = bytearray(f.read(bs))
            struct.pack_into('<II', mmp, 0, 0x004D4D50, 42)
            struct.pack_into('<H', mmp, 112, 30)
            f.seek(mmp_block * bs)
            f.write(mmp)
        src_stat_before = os.stat(mmp_img)

        t0 = time.monotonic()
        failed = backup_all(self.pool, self.dest, keep=2, reflink='auto', stamp='2026-01-01T000000Z')
        elapsed = time.monotonic() - t0
        self.assertEqual(failed, [])
        # Without clearing/disabling MMP on the offline copy, e2fsck sleeps 11-65s.
        self.assertLess(elapsed, 5.0, f'backup stalled on MMP wait: {elapsed:.2f}s')

        stored = self.dest / 'mmpuser' / '2026-01-01T000000Z' / 'home.img'
        self.assertTrue(backup_homes._has_ext4_mmp(stored))
        self.assertEqual(backup_homes._ext4_uuid(stored), uuid_before)
        # Source image must never be modified by tune2fs.
        src_stat_after = os.stat(mmp_img)
        self.assertEqual(src_stat_after.st_mtime_ns, src_stat_before.st_mtime_ns)
        # Stored backup passes read-only verification.
        self.assertEqual(backup_homes.verify_all(self.dest, names=['mmpuser']), [])

    def test_fsck_offline_backup_falls_back_if_tune2fs_fails(self):
        real_run = backup_homes.run
        calls = []

        def flaky_run(argv, **kw):
            calls.append(argv[0])
            if argv[0] == 'tune2fs':
                raise BackupError('simulated superblock checksum error')
            return real_run(argv, **kw)

        with mock.patch('backup_homes._has_ext4_mmp', return_value=True), \
             mock.patch('backup_homes.run', side_effect=flaky_run):
            backup_homes._fsck_offline_backup(str(self.image))
        self.assertEqual(calls, ['tune2fs', 'e2fsck'])

    def test_mounted_idle_mmp_heartbeat_skips_scan_and_fails_closed_on_changes(self):
        import struct

        def write_mmp(path, seq, ts, node=b'worker-1', bdev=b'loop0'):
            with open(path, 'r+b') as f:
                f.seek(1024)
                sb = f.read(1024)
                bs = 1024 << struct.unpack_from('<I', sb, 0x18)[0]
                mmp_block = struct.unpack_from('<Q', sb, 0x168)[0]
                f.seek(mmp_block * bs)
                mmp = bytearray(f.read(bs))
                struct.pack_into('<IIQ', mmp, 0, 0x004D4D50, seq, ts)
                mmp[16:80] = node.ljust(64, b'\x00')[:64]
                mmp[80:112] = bdev.ljust(32, b'\x00')[:32]
                f.seek(mmp_block * bs)
                f.write(mmp)
            os.utime(path, (ts, ts))

        mmp_img = self.pool / 'mounteduser' / 'home.img'
        mmp_img.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(['truncate', '-s', '64M', mmp_img], check=True)
        subprocess.run(['mkfs.ext4', '-q', '-F', '-O', 'mmp', mmp_img], check=True)
        write_mmp(mmp_img, seq=10, ts=int(time.time()) - 5)

        # Day 1: full initial backup records .mounted-state.json.
        self.assertEqual(backup_all(self.pool, self.dest, keep=3, reflink='auto', stamp='2026-01-01T020000Z'), [])
        self.assertEqual(versions(self.dest / 'mounteduser'), ['2026-01-01T020000Z'])
        state_file = self.dest / 'mounteduser' / '2026-01-01T020000Z' / backup_homes.MOUNTED_STATE_FILE
        self.assertTrue(state_file.is_file())

        # Day 2: only kmmpd heartbeat advances mmp_seq, mmp_time, and file mtime -> MUST skip sync_blocks.
        write_mmp(mmp_img, seq=500, ts=int(time.time()))
        with mock.patch('backup_homes.sync_blocks', side_effect=AssertionError('should have skipped mounted-idle home')):
            self.assertEqual(
                backup_all(
                    self.pool, self.dest, keep=3, reflink='auto',
                    stamp='2026-01-02T020000Z', unchanged_grace=0,
                ),
                [],
            )
        self.assertEqual(versions(self.dest / 'mounteduser'), ['2026-01-01T020000Z'])

        # Day 3: simulate a jbd2 journal commit -> MUST NOT skip!
        fake_logdump = subprocess.CompletedProcess(
            ['debugfs'], 0,
            stdout='Journal sequence: 0x00000009\nJournal start: 1\nJournal starts at block 1, transaction 9\n',
            stderr='',
        )
        orig_run = subprocess.run

        def fake_subprocess_run(argv, *a, **kw):
            if argv and argv[0] == 'debugfs' and 'logdump -S' in argv:
                return fake_logdump
            return orig_run(argv, *a, **kw)

        write_mmp(mmp_img, seq=600, ts=int(time.time()) + 1)
        with mock.patch('backup_homes.subprocess.run', side_effect=fake_subprocess_run):
            self.assertEqual(
                backup_all(self.pool, self.dest, keep=3, reflink='auto', stamp='2026-01-03T020000Z'),
                [],
            )
        self.assertEqual(versions(self.dest / 'mounteduser'), ['2026-01-01T020000Z', '2026-01-03T020000Z'])

        # Day 4: home unmounts (mmp_seq -> CLEAN) -> MUST NOT skip!
        write_mmp(mmp_img, seq=backup_homes.EXT4_MMP_SEQ_CLEAN, ts=int(time.time()) + 2)
        self.assertEqual(
            backup_all(self.pool, self.dest, keep=3, reflink='auto', stamp='2026-01-04T020000Z'),
            [],
        )
        self.assertEqual(
            versions(self.dest / 'mounteduser'),
            ['2026-01-01T020000Z', '2026-01-03T020000Z', '2026-01-04T020000Z'],
        )

    def test_sync_blocks_paces_io_when_bwlimit_set_and_lowers_priority_safely(self):
        d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        src, dst = d / 'src', d / 'dst'
        src.write_bytes(os.urandom(8 * MIB))
        dst.write_bytes(b'\x00' * (8 * MIB))
        sleeps = []
        with mock.patch('backup_homes.time.sleep', side_effect=sleeps.append):
            written = sync_blocks(src, dst, bwlimit_mib=1)
        self.assertEqual(written, 8 * MIB)
        self.assertEqual(dst.read_bytes(), src.read_bytes())
        self.assertTrue(sleeps, 'expected bwlimit pacing to sleep')
        self.assertGreater(sum(sleeps), 10.0)

        # _lower_io_priority must not raise even if os.nice or ionice fails.
        with mock.patch('backup_homes.os.nice', side_effect=PermissionError), \
             mock.patch('backup_homes.shutil.which', return_value=None):
            backup_homes._lower_io_priority()


if __name__ == '__main__':
    unittest.main()
