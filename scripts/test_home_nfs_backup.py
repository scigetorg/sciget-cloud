#!/usr/bin/env python3
"""Back up and restore real ext4 images in a temporary directory. Needs e2fsprogs, not root."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
        self.assertEqual(sorted(p.name for p in (self.dest / 'alice').iterdir()),
                         ['2026-01-01T160000Z', '2026-01-02T160000Z'])

    def test_directories_without_an_image_are_skipped(self):
        (self.pool / 'legacy').mkdir()
        (self.pool / 'legacy' / 'file').write_text('x')
        (self.pool / 'linked').mkdir()
        (self.pool / 'linked' / 'home.img').symlink_to(self.image)
        self.backup('2026-01-01T160000Z')
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()), ['alice'])

    def test_backups_of_a_removed_home_survive_the_waiting_period_then_go(self):
        make_image(self.pool / 'bob' / 'home.img', 'bob')
        self.backup('2026-01-01T160000Z', forget_after_days=14)
        restore(str(self.pool), str(self.dest), 'alice', stamp='2026-01-01T170000Z')
        self.image.unlink()
        self.assertEqual(self.backup('2026-01-15T160000Z', forget_after_days=14), [])
        self.assertEqual(note(self.version('2026-01-01T160000Z')), 'monday')
        self.backup('2026-01-16T160000Z', forget_after_days=14)
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()), ['bob'])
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


if __name__ == '__main__':
    unittest.main()
