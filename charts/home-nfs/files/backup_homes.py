"""Back up, verify, and restore home images. Runs on the NFS server node; see docs/home-nfs.md.

A backup takes a reflink snapshot of each image, which is instant and frozen
even while the home is mounted, and syncs it into a reflink copy of the
previous version. Unchanged blocks are therefore stored once across versions.
"""
import argparse
import calendar
from concurrent import futures
from contextlib import contextmanager
import ctypes
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
import random
import re
import shutil
import signal
import struct
import subprocess
import sys
import time

IMAGE_FILE = 'home.img'
PARTIAL = '.partial'
RESTORE_MARKER = '.restore-in-progress'
SOURCE_STAT_FILE = '.source-stat.json'
MOUNTED_STATE_FILE = '.mounted-state.json'
LAST_SEEN_FILE = '.last-seen'
LAST_ATTEMPT_FILE = '.last-attempt'
OP_LOCK_FILE = '.op.lock'
GLOBAL_RUN_LOCK_FILE = '.backup-run.lock'
SNAPSHOT_PREFIX = '.backup-snapshot-'
SNAPSHOT_SUFFIX = '.img'
NAME_RE = re.compile(r'^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')
VERSION_RE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{6}Z')
SPECIAL_VERSION_RE = re.compile(r'pre-(?:restore|recreate)-\d{4}-\d{2}-\d{2}T\d{6}Z')
# Read in 4 MiB chunks for Cinder sequential throughput, then sub-diff and
# write only differing 64 KiB slices to minimize XFS reflink CoW amplification.
READ_CHUNK = 4 * 2 ** 20
WRITE_CHUNK = 64 * 1024
CHUNK = WRITE_CHUNK
PUNCH_HOLE_KEEP_SIZE = 0x03
DEFAULT_UID = int(os.environ.get('HOME_UID', '1000'))
DEFAULT_GID = int(os.environ.get('HOME_GID', '1000'))
UNCHANGED_GRACE_SECONDS = 60
BACKUP_LOW_FREE_PERCENT = 15.0
BACKUP_EMERGENCY_FREE_PERCENT = 10.0
CMD_TIMEOUT_SECONDS = int(os.environ.get('BACKUP_CMD_TIMEOUT_SECONDS', '3600'))
# ext4 superblock sits at offset 1024: s_log_block_size at +0x18,
# s_magic (0xEF53 LE) at +0x38, s_feature_compat at +0x5c,
# s_feature_incompat at +0x60, s_uuid (16 B) at +0x68, s_mmp_block at +0x168.
EXT4_SUPERBLOCK_OFFSET = 1024
EXT4_SUPERBLOCK_SIZE = 1024
EXT4_LOG_BLOCK_SIZE_OFFSET = 0x18
EXT4_MAGIC_OFFSET = EXT4_SUPERBLOCK_OFFSET + 0x38
EXT4_FEATURE_COMPAT_OFFSET = 0x5c
EXT4_FEATURE_INCOMPAT_OFFSET = EXT4_SUPERBLOCK_OFFSET + 0x60
EXT4_UUID_OFFSET = EXT4_SUPERBLOCK_OFFSET + 0x68
EXT4_MMP_BLOCK_OFFSET = 0x168
EXT4_MAGIC = b'\x53\xef'
EXT3_FEATURE_COMPAT_HAS_JOURNAL = 0x0004
EXT4_FEATURE_INCOMPAT_MMP = 0x0100
EXT4_MMP_MAGIC = 0x004D4D50
EXT4_MMP_SEQ_CLEAN = 0xFF4D4D50
EXT4_MMP_SEQ_FSCK = 0xE24D4D50

_libc = ctypes.CDLL(None, use_errno=True)
_libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]


class BackupError(Exception):
    pass


def run(argv, ok=(0,), timeout=CMD_TIMEOUT_SECONDS):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise BackupError(f'{" ".join(argv)} timed out after {timeout}s') from None
    if result.returncode not in ok:
        raise BackupError(f'{" ".join(argv)} exited {result.returncode}: {(result.stderr or result.stdout).strip()[-400:]}')


def _punch(fd, start, end):
    if _libc.fallocate(fd, PUNCH_HOLE_KEEP_SIZE, start, end - start) != 0:
        raise OSError(ctypes.get_errno(), 'fallocate punch hole failed')


def _seek(fd, offset, whence, size):
    try:
        return os.lseek(fd, offset, whence)
    except OSError as err:
        if err.errno == errno.ENXIO:
            return size
        raise


def _pread_exact(fd, length, offset):
    chunks = []
    remaining = length
    pos = offset
    while remaining > 0:
        chunk = os.pread(fd, remaining, pos)
        if not chunk:
            raise BackupError(f'unexpected EOF reading at offset {pos} ({remaining} bytes remaining)')
        chunks.append(chunk)
        pos += len(chunk)
        remaining -= len(chunk)
    return chunks[0] if len(chunks) == 1 else b''.join(chunks)


def _pwrite_all(fd, data, offset):
    view = memoryview(data)
    pos = offset
    total = 0
    while total < len(view):
        written = os.pwrite(fd, view[total:], pos)
        if written <= 0:
            raise BackupError(f'short write stalled at offset {pos} ({len(view) - total} bytes remaining)')
        pos += written
        total += written
    return total


def _drop_page_cache(fd, offset, length):
    """Advise the kernel to drop backup scan pages so Ganesha's hot cache stays resident."""
    try:
        os.posix_fadvise(fd, offset, length, os.POSIX_FADV_DONTNEED)
    except (AttributeError, OSError):
        pass


def _lower_io_priority():
    """Best-effort lower CPU and I/O priority so background backups yield to live NFS traffic."""
    try:
        os.nice(19)
    except OSError:
        pass
    ionice = shutil.which('ionice')
    if ionice:
        try:
            subprocess.run(
                [ionice, '-c', '3', '-p', str(os.getpid())],
                capture_output=True,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass


def sync_blocks(source, target, bwlimit_mib=0):
    """Make `target` read the same as `source`, writing only differing sub-chunks.

    When `bwlimit_mib > 0`, pace aggregate I/O bytes across both files so scans
    leave headroom for live NFS traffic even on virtio-blk `[none]` queues.
    """
    written = 0
    bwlimit_bps = float(bwlimit_mib) * (2 ** 20) if bwlimit_mib and bwlimit_mib > 0 else 0.0
    started = time.monotonic()
    paced_bytes = 0
    with open(source, 'rb') as src, open(target, 'r+b') as dst:
        size = os.fstat(src.fileno()).st_size
        os.ftruncate(dst.fileno(), size)
        offset = 0
        while offset < size:
            data = _seek(src.fileno(), offset, os.SEEK_DATA, size)
            # A hole in the source must read as zeros in the target too.
            hole = offset
            while hole < data:
                stale = _seek(dst.fileno(), hole, os.SEEK_DATA, size)
                if stale >= data:
                    break
                hole = min(_seek(dst.fileno(), stale, os.SEEK_HOLE, size), data)
                _punch(dst.fileno(), stale, hole)
            end = _seek(src.fileno(), data, os.SEEK_HOLE, size) if data < size else size
            for position in range(data, end, READ_CHUNK):
                length = min(READ_CHUNK, end - position)
                wanted = _pread_exact(src.fileno(), length, position)
                current = _pread_exact(dst.fileno(), length, position)
                chunk_written = 0
                if current != wanted:
                    for sub in range(0, length, WRITE_CHUNK):
                        sub_wanted = wanted[sub:sub + WRITE_CHUNK]
                        if current[sub:sub + WRITE_CHUNK] != sub_wanted:
                            chunk_written += _pwrite_all(dst.fileno(), sub_wanted, position + sub)
                    written += chunk_written
                _drop_page_cache(src.fileno(), position, length)
                _drop_page_cache(dst.fileno(), position, length)
                if bwlimit_bps > 0:
                    paced_bytes += len(wanted) + len(current) + chunk_written
                    expected = paced_bytes / bwlimit_bps
                    elapsed = time.monotonic() - started
                    if expected > elapsed:
                        time.sleep(expected - elapsed)
            offset = end
        os.fsync(dst.fileno())
        _drop_page_cache(dst.fileno(), 0, 0)
    return written


def versions(home_dir):
    """Completed backup versions of one home, oldest first."""
    if not os.path.isdir(home_dir):
        return []
    return sorted(v for v in os.listdir(home_dir) if VERSION_RE.fullmatch(v))


def restorable_versions(home_dir):
    """All restorable versions of one home, including pre-restore-* and pre-recreate-*."""
    if not os.path.isdir(home_dir):
        return []
    return sorted(
        v for v in os.listdir(home_dir)
        if VERSION_RE.fullmatch(v) or SPECIAL_VERSION_RE.fullmatch(v)
    )


def select_versions_to_keep(all_versions, keep_daily, keep_weekly=0, keep_monthly=0):
    """Return the subset of `all_versions` (oldest first) retained under GFS policy.

    Always keeps the `keep_daily` newest versions, plus the newest version from
    each of the `keep_weekly` most recent ISO weeks and `keep_monthly` most
    recent calendar months.
    """
    if not all_versions:
        return []
    ordered = sorted(all_versions)
    kept = set(ordered[-keep_daily:]) if keep_daily > 0 else set()
    if keep_weekly <= 0 and keep_monthly <= 0:
        return [v for v in ordered if v in kept]

    weekly_buckets = set()
    monthly_buckets = set()
    for version in reversed(ordered):
        dt = datetime.strptime(version, '%Y-%m-%dT%H%M%SZ').replace(tzinfo=timezone.utc)
        if keep_weekly > 0 and len(weekly_buckets) < keep_weekly:
            iso_year, iso_week, _ = dt.isocalendar()
            wk = (iso_year, iso_week)
            if wk not in weekly_buckets:
                weekly_buckets.add(wk)
                kept.add(version)
        if keep_monthly > 0 and len(monthly_buckets) < keep_monthly:
            mo = (dt.year, dt.month)
            if mo not in monthly_buckets:
                monthly_buckets.add(mo)
                kept.add(version)
    return [v for v in ordered if v in kept]


def homes(pool):
    for entry in sorted(os.scandir(pool), key=lambda e: e.name):
        if not NAME_RE.fullmatch(entry.name):
            continue
        image = os.path.join(entry.path, IMAGE_FILE)
        if entry.is_dir(follow_symlinks=False) and os.path.isfile(image) and not os.path.islink(image):
            yield entry.name


def restoring_homes(pool):
    """Home directories in `pool` that currently hold a restore-in-progress marker."""
    for entry in sorted(os.scandir(pool), key=lambda e: e.name):
        if not NAME_RE.fullmatch(entry.name):
            continue
        marker = os.path.join(entry.path, RESTORE_MARKER)
        if entry.is_dir(follow_symlinks=False) and os.path.exists(marker):
            yield entry.name


def _ext4_uuid(image_path):
    """Return the 16-byte ext4 superblock UUID as hex, or None if not a valid ext4 image."""
    try:
        with open(image_path, 'rb') as f:
            magic = os.pread(f.fileno(), 2, EXT4_MAGIC_OFFSET)
            if magic != EXT4_MAGIC:
                return None
            raw = os.pread(f.fileno(), 16, EXT4_UUID_OFFSET)
            if len(raw) != 16:
                return None
            return raw.hex()
    except OSError:
        return None


def _has_ext4_mmp(image_path):
    """Return True if `image_path` is an ext4 image with the MMP feature enabled."""
    try:
        with open(image_path, 'rb') as f:
            magic = os.pread(f.fileno(), 2, EXT4_MAGIC_OFFSET)
            if magic != EXT4_MAGIC:
                return False
            raw = os.pread(f.fileno(), 4, EXT4_FEATURE_INCOMPAT_OFFSET)
            if len(raw) != 4:
                return False
            return bool(int.from_bytes(raw, 'little') & EXT4_FEATURE_INCOMPAT_MMP)
    except OSError:
        return False


def _fsck_offline_backup(target):
    """Replay the journal and verify an offline backup copy without MMP sleep.

    `target` lives inside `.partial.<pid>/` on the backup volume, so no node can
    mount it. With ext4 MMP enabled, `e2fsck -f -y` sleeps 11-65s watching the
    MMP block for concurrent writers. Temporarily clearing and disabling MMP on
    the offline copy removes that idle wait while preserving MMP on the stored
    backup.
    """
    disabled_mmp = False
    if _has_ext4_mmp(target):
        try:
            run(['tune2fs', '-f', '-E', 'clear_mmp', target])
            run(['tune2fs', '-f', '-O', '^mmp', target])
            disabled_mmp = True
        except BackupError:
            # Superblock may need e2fsck repair first; fall back to plain fsck.
            disabled_mmp = False
    run(['e2fsck', '-f', '-y', target], ok=(0, 1))
    if disabled_mmp:
        run(['tune2fs', '-f', '-O', 'mmp', target])


def _ext4_mounted_signature(image_path, src_ino):
    """Return a fail-closed fingerprint of a mounted MMP+journal ext4 snapshot.

    Mounted ext4 images with MMP update `home.img`'s mtime every 5 seconds via
    `kmmpd` even when completely idle, which defeats stat-only skipping. Because
    `kmmpd` writes only the MMP block and never touches the ext4 superblock or
    jbd2 journal, matching `(size, ino, blocks, mmp_node, mmp_bdev, sb_sha256,
    journal_sha256)` on a currently mounted snapshot proves no filesystem write,
    remount, or recreate occurred since the previous snapshot.

    Returns None (fail closed -> never skip) for unmounted images, non-MMP or
    non-journaled images, or on any error reading superblock/MMP/journal state.
    """
    try:
        st = os.stat(image_path)
        with open(image_path, 'rb') as f:
            sb = os.pread(f.fileno(), EXT4_SUPERBLOCK_SIZE, EXT4_SUPERBLOCK_OFFSET)
            if len(sb) != EXT4_SUPERBLOCK_SIZE or sb[0x38:0x3a] != EXT4_MAGIC:
                return None
            compat = struct.unpack_from('<I', sb, EXT4_FEATURE_COMPAT_OFFSET)[0]
            incompat = struct.unpack_from('<I', sb, 0x60)[0]
            if not (compat & EXT3_FEATURE_COMPAT_HAS_JOURNAL) or not (incompat & EXT4_FEATURE_INCOMPAT_MMP):
                return None
            log_bs = struct.unpack_from('<I', sb, EXT4_LOG_BLOCK_SIZE_OFFSET)[0]
            if log_bs > 6:
                return None
            block_size = 1024 << log_bs
            mmp_block = struct.unpack_from('<Q', sb, EXT4_MMP_BLOCK_OFFSET)[0]
            if mmp_block <= 0:
                return None
            mmp = os.pread(f.fileno(), 114, mmp_block * block_size)
            if len(mmp) < 114:
                return None
            mmp_magic, mmp_seq = struct.unpack_from('<II', mmp, 0)
            if mmp_magic != EXT4_MMP_MAGIC:
                return None
            # Only apply the journal-based idle skip while actively mounted.
            if mmp_seq in (0, EXT4_MMP_SEQ_CLEAN, EXT4_MMP_SEQ_FSCK):
                return None
            mmp_node = mmp[16:80].split(b'\x00', 1)[0].decode('ascii', 'replace')
            mmp_bdev = mmp[80:112].split(b'\x00', 1)[0].decode('ascii', 'replace')
            sb_sha256 = hashlib.sha256(sb).hexdigest()
        res = subprocess.run(
            ['debugfs', '-R', 'logdump -S', image_path],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if res.returncode != 0:
            return None
        if 'Journal sequence:' not in res.stdout or 'Journal starts at' not in res.stdout:
            return None
        journal_sha256 = hashlib.sha256(res.stdout.encode('utf-8')).hexdigest()
        return {
            'size': st.st_size,
            'ino': src_ino,
            'blocks': st.st_blocks,
            'mmp_node': mmp_node,
            'mmp_bdev': mmp_bdev,
            'sb_sha256': sb_sha256,
            'journal_sha256': journal_sha256,
        }
    except (OSError, subprocess.SubprocessError, struct.error, ValueError):
        return None


def _read_mounted_state(version_dir):
    path = os.path.join(version_dir, MOUNTED_STATE_FILE)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _write_mounted_state(version_dir, sig):
    path = os.path.join(version_dir, MOUNTED_STATE_FILE)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(sig, f, sort_keys=True)


def _stat_signature(st):
    return {
        'size': st.st_size,
        'mtime_ns': st.st_mtime_ns,
        'ctime_ns': st.st_ctime_ns,
        'ino': st.st_ino,
        'blocks': st.st_blocks,
    }


def _read_source_stat(version_dir):
    path = os.path.join(version_dir, SOURCE_STAT_FILE)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _write_source_stat(version_dir, signature):
    path = os.path.join(version_dir, SOURCE_STAT_FILE)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(signature, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())


def _write_stamp_file(home_dir, filename, stamp):
    os.makedirs(home_dir, exist_ok=True)
    path = os.path.join(home_dir, filename)
    tmp = f'{path}.{os.getpid()}.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(stamp)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _read_stamp_file(home_dir, filename):
    path = os.path.join(home_dir, filename)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            stamp = f.read().strip()
        if VERSION_RE.fullmatch(stamp):
            return stamp
    except OSError:
        pass
    return None


def _record_last_seen(home_dir, stamp):
    _write_stamp_file(home_dir, LAST_SEEN_FILE, stamp)


def _read_last_seen(home_dir):
    stamp = _read_stamp_file(home_dir, LAST_SEEN_FILE)
    if stamp:
        return calendar.timegm(time.strptime(stamp, '%Y-%m-%dT%H%M%SZ'))
    return None


def _record_last_attempt(home_dir, stamp):
    _write_stamp_file(home_dir, LAST_ATTEMPT_FILE, stamp)


def _read_last_attempt(home_dir):
    return _read_stamp_file(home_dir, LAST_ATTEMPT_FILE)


@contextmanager
def _file_lock(lock_path, busy_message):
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    with open(lock_path, 'a+b') as lock_file:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BackupError(busy_message) from None
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


@contextmanager
def _home_lock(home_dir, name):
    with _file_lock(
        os.path.join(home_dir, OP_LOCK_FILE),
        f'another backup or restore is already running for {name}',
    ):
        yield


def _cleanup_stale_partials(home_dir):
    with os.scandir(home_dir) as entries:
        for entry in entries:
            if (
                entry.name == PARTIAL
                or entry.name.startswith(f'{PARTIAL}.')
                or entry.name.startswith('.pre-restore-')
                or entry.name.startswith('.pre-recreate-')
            ):
                shutil.rmtree(entry.path, ignore_errors=True)


def _cleanup_stale_snapshots(pool):
    """Remove leftover pool-root snapshot files left behind by SIGKILLed backup runs."""
    removed = 0
    with os.scandir(pool) as entries:
        for entry in entries:
            if (
                entry.name.startswith(SNAPSHOT_PREFIX)
                and entry.name.endswith(SNAPSHOT_SUFFIX)
                and entry.is_file(follow_symlinks=False)
            ):
                try:
                    os.unlink(entry.path)
                    removed += 1
                except OSError as err:
                    print(f'WARNING could not remove stale snapshot {entry.name}: {err}', flush=True)
    if removed:
        print(f'cleaned up {removed} stale snapshot file(s) from pool', flush=True)


def _dest_free_percent(dest):
    usage = shutil.disk_usage(dest)
    if usage.total <= 0:
        return 100.0
    return 100.0 * usage.free / usage.total


def _remove_version_dir(version_dir):
    """Hide version atomically, then truncate home.img before rmtree so XFS frees extents synchronously."""
    parent = os.path.dirname(version_dir)
    base = os.path.basename(version_dir)
    tombstone = os.path.join(parent, f'{PARTIAL}.prune.{base}.{os.getpid()}')
    os.rename(version_dir, tombstone)
    try:
        os.truncate(os.path.join(tombstone, IMAGE_FILE), 0)
    except OSError:
        pass
    shutil.rmtree(tombstone)


def _maybe_preserve_recreated(home_dir, previous_version, snapshot, stamp):
    """Pin the last good version if the ext4 filesystem UUID changed (image was reformatted).

    Comparing the ext4 superblock UUID rather than inode numbers catches XFS
    inode reuse when an image is deleted and recreated in place, and works even
    for older backup versions created before .source-stat.json existed.
    """
    prev_image = os.path.join(home_dir, previous_version, IMAGE_FILE)
    prev_uuid = _ext4_uuid(prev_image)
    curr_uuid = _ext4_uuid(snapshot)
    if not prev_uuid or not curr_uuid or prev_uuid == curr_uuid:
        return
    # Avoid pinning duplicate pre-recreate-* copies on repeated failing runs,
    # while still pinning if a restored home advances to a newer version and is
    # later recreated again (same UUID, newer source version).
    with os.scandir(home_dir) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False) and entry.name.startswith('pre-recreate-'):
                pinned_from_path = os.path.join(entry.path, '.pinned-from')
                try:
                    with open(pinned_from_path, 'r', encoding='utf-8') as pf:
                        pinned_from = pf.read().strip()
                except OSError:
                    pinned_from = None
                if pinned_from == previous_version and _ext4_uuid(os.path.join(entry.path, IMAGE_FILE)) == prev_uuid:
                    return
    preserved = os.path.join(home_dir, f'pre-recreate-{stamp}')
    if os.path.exists(preserved):
        return
    preserved_tmp = os.path.join(home_dir, f'.pre-recreate-{stamp}.{os.getpid()}')
    os.makedirs(preserved_tmp, exist_ok=True)
    try:
        run(['cp', '-P', '--reflink=auto', prev_image, os.path.join(preserved_tmp, IMAGE_FILE)])
        with open(os.path.join(preserved_tmp, '.pinned-from'), 'w', encoding='utf-8') as f:
            f.write(previous_version)
            f.flush()
            os.fsync(f.fileno())
        os.rename(preserved_tmp, preserved)
    except Exception:
        shutil.rmtree(preserved_tmp, ignore_errors=True)
        raise
    print(f'WARNING {os.path.basename(home_dir)}: ext4 filesystem UUID changed '
          f'({prev_uuid} -> {curr_uuid}); preserved {previous_version} '
          f'as {os.path.basename(preserved)}', flush=True)


def _backup_home(pool, dest, name, keep, stamp, reflink,
                 unchanged_grace=UNCHANGED_GRACE_SECONDS,
                 keep_weekly=0, keep_monthly=0, bwlimit_mib=0):
    if not NAME_RE.fullmatch(name):
        raise BackupError(f'invalid home name: {name!r}')
    pool_home = os.path.join(pool, name)
    src_image = os.path.join(pool_home, IMAGE_FILE)
    if os.path.exists(os.path.join(pool_home, RESTORE_MARKER)):
        raise BackupError(f'{name} has a restore in progress')
    home_dir = os.path.join(dest, name)
    with _home_lock(home_dir, name):
        _cleanup_stale_partials(home_dir)
        pre_stat = os.stat(src_image)
        pre_sig = _stat_signature(pre_stat)
        previous = versions(home_dir)
        latest_dir = os.path.join(home_dir, previous[-1]) if previous else None
        latest_image = os.path.join(latest_dir, IMAGE_FILE) if latest_dir else None
        prev_stat = _read_source_stat(latest_dir) if latest_dir else None

        # Skip full scan + e2fsck for idle unmounted homes whose stat metadata
        # has not changed since the latest verified backup. Active mounted homes
        # continuously update mtime via ext4 MMP heartbeats.
        if (
            previous
            and prev_stat == pre_sig
            and unchanged_grace is not None
            and (time.time() - pre_stat.st_mtime) >= unchanged_grace
            and os.path.isfile(latest_image)
        ):
            _record_last_seen(home_dir, stamp)
            _record_last_attempt(home_dir, stamp)
            return 0, True

        # A file at the top of the pool carries no project quota, so the snapshot
        # cannot push the home over its quota.
        snapshot = os.path.join(pool, f'{SNAPSHOT_PREFIX}{name}.{os.getpid()}{SNAPSHOT_SUFFIX}')
        work = os.path.join(home_dir, f'{PARTIAL}.{os.getpid()}')
        try:
            run(['cp', '-P', f'--reflink={reflink}', '--remove-destination',
                 src_image, snapshot])
            post_sig = _stat_signature(os.stat(src_image))
            mounted_sig = _ext4_mounted_signature(snapshot, pre_stat.st_ino)
            prev_mounted = _read_mounted_state(latest_dir) if latest_dir else None
            if (
                previous
                and mounted_sig is not None
                and prev_mounted == mounted_sig
                and os.path.isfile(latest_image)
            ):
                _record_last_seen(home_dir, stamp)
                _record_last_attempt(home_dir, stamp)
                return 0, True

            # If the backup volume is critically low on free space, prune oldest
            # versions one at a time until space recovers (always keeping at least
            # one version), regardless of whether len(previous) has reached `keep`.
            while len(previous) > 1 and _dest_free_percent(dest) < BACKUP_EMERGENCY_FREE_PERCENT:
                oldest = previous.pop(0)
                _remove_version_dir(os.path.join(home_dir, oldest))
                print(f'pre-rotated {name}/{oldest} due to low backup volume space', flush=True)

            os.makedirs(work)
            if previous:
                _maybe_preserve_recreated(home_dir, previous[-1], snapshot, stamp)
            target = os.path.join(work, IMAGE_FILE)
            if previous:
                run(['cp', '--reflink=auto', os.path.join(home_dir, previous[-1], IMAGE_FILE), target])
            else:
                open(target, 'wb').close()
            written = sync_blocks(snapshot, target, bwlimit_mib=bwlimit_mib)
            # The snapshot is what a power cut would leave. e2fsck replays the
            # journal, so a stored version is clean, and proves it is restorable.
            _fsck_offline_backup(target)
            if post_sig == pre_sig:
                _write_source_stat(work, pre_sig)
            if mounted_sig is not None:
                _write_mounted_state(work, mounted_sig)
            os.rename(work, os.path.join(home_dir, stamp))
            _record_last_seen(home_dir, stamp)
            _record_last_attempt(home_dir, stamp)
        finally:
            shutil.rmtree(work, ignore_errors=True)
            if os.path.lexists(snapshot):
                os.unlink(snapshot)
        all_versions = versions(home_dir)
        keep_set = set(select_versions_to_keep(all_versions, keep, keep_weekly, keep_monthly))
        for old in all_versions:
            if old not in keep_set:
                _remove_version_dir(os.path.join(home_dir, old))
        return written, False


def backup_home(pool, dest, name, keep, stamp, reflink,
                unchanged_grace=UNCHANGED_GRACE_SECONDS,
                keep_weekly=0, keep_monthly=0, bwlimit_mib=0):
    written, _ = _backup_home(
        pool, dest, name, keep, stamp, reflink,
        unchanged_grace=unchanged_grace,
        keep_weekly=keep_weekly,
        keep_monthly=keep_monthly,
        bwlimit_mib=bwlimit_mib,
    )
    return written


def _backed_up_homes(dest, normal_only=False):
    found = []
    if not os.path.isdir(dest):
        return found
    with os.scandir(dest) as entries:
        for entry in entries:
            if not entry.is_dir(follow_symlinks=False) or not NAME_RE.fullmatch(entry.name):
                continue
            avail = versions(entry.path) if normal_only else restorable_versions(entry.path)
            if avail:
                found.append(entry.name)
    return sorted(found)


def forget_removed(pool, dest, days, now):
    """Delete all backups of homes that left the pool more than `days` ago.

    The newest version (or last-seen marker) dates the last night the home still
    existed. Directories with a restore-in-progress marker are always treated as
    present so a mid-restore failure can never purge a user's backups.
    """
    present = set(homes(pool)) | set(restoring_homes(pool))
    if not present:
        # An empty pool is more likely a wrong mount than every home removed.
        print('the pool holds no homes, so no backups are forgotten', flush=True)
        return
    with os.scandir(dest) as entries:
        dest_entries = sorted(entries, key=lambda e: e.name)
    for entry in dest_entries:
        if not entry.is_dir(follow_symlinks=False) or not NAME_RE.fullmatch(entry.name) or entry.name in present:
            continue
        kept = versions(entry.path)
        candidates = []
        if kept:
            candidates.append(calendar.timegm(time.strptime(kept[-1], '%Y-%m-%dT%H%M%SZ')))
        seen_ts = _read_last_seen(entry.path)
        if seen_ts is not None:
            candidates.append(seen_ts)
        last_seen = max(candidates) if candidates else entry.stat().st_mtime
        age = (now - last_seen) / 86400
        if age > days:
            try:
                with _home_lock(entry.path, entry.name):
                    # Re-check pool presence under the per-home lock so a
                    # concurrent restore cannot race with deletion.
                    pool_home = os.path.join(pool, entry.name)
                    if (
                        os.path.isfile(os.path.join(pool_home, IMAGE_FILE))
                        or os.path.exists(os.path.join(pool_home, RESTORE_MARKER))
                    ):
                        continue
                    shutil.rmtree(entry.path)
                print(f'forgot {entry.name}: gone from the pool for {age:.0f} days', flush=True)
            except BackupError:
                print(f'skipping forget for {entry.name}: lock busy', flush=True)
        else:
            print(f'keeping {entry.name}: gone from the pool for {age:.0f} of {days} days', flush=True)


def _backup_priority(dest, name):
    """Order homes by oldest attempt first so one failing home cannot starve the rest."""
    home_dir = os.path.join(dest, name)
    attempt = _read_last_attempt(home_dir)
    if attempt:
        return (attempt, name)
    kept = versions(home_dir)
    return (kept[-1] if kept else '', name)


def _check_dest_space(dest):
    usage = shutil.disk_usage(dest)
    if usage.total <= 0:
        return
    free_pct = 100.0 * usage.free / usage.total
    print(f'backup volume: {usage.free / (2 ** 30):.1f} GiB free of '
          f'{usage.total / (2 ** 30):.1f} GiB ({free_pct:.1f}% free)', flush=True)
    if free_pct < BACKUP_LOW_FREE_PERCENT:
        print(f'WARNING backup volume is low on space ({free_pct:.1f}% free); '
              f'raise homeNfs.backup.size', flush=True)


def backup_all(pool, dest, keep, reflink='always', stamp=None, forget_after_days=None,
               workers=1, unchanged_grace=UNCHANGED_GRACE_SECONDS,
               keep_weekly=0, keep_monthly=0, bwlimit_mib=0):
    """Back up every home. Returns the names that failed."""
    now = time.time()
    stamp = stamp or time.strftime('%Y-%m-%dT%H%M%SZ', time.gmtime(now))
    per_worker_bw = (float(bwlimit_mib) / max(1, workers)) if bwlimit_mib and bwlimit_mib > 0 else 0.0

    with _file_lock(
        os.path.join(dest, GLOBAL_RUN_LOCK_FILE),
        'another backup_all run is already active',
    ):
        _cleanup_stale_snapshots(pool)
        active_homes = set(homes(pool))
        in_restore = set(restoring_homes(pool))
        all_names = sorted(active_homes | in_restore, key=lambda name: _backup_priority(dest, name))
        if not all_names:
            existing_backups = _backed_up_homes(dest)
            if existing_backups:
                print(f'FAILED pool holds no homes, but {len(existing_backups)} home(s) have existing backups; '
                      f'refusing to succeed on an empty pool', flush=True)
                return ['<empty-pool>']
            print('the pool holds no homes and no prior backups exist', flush=True)
            return []

        failed = []
        unchanged_count = 0
        total_written = 0

        def process(name):
            started = time.monotonic()
            home_dir = os.path.join(dest, name)
            # Record attempt start immediately so even a SIGKILLed home rotates
            # to the back of the queue on the next run.
            try:
                _record_last_attempt(home_dir, stamp)
            except OSError:
                pass
            try:
                pool_home = os.path.join(pool, name)
                if os.path.exists(os.path.join(pool_home, RESTORE_MARKER)):
                    raise BackupError(f'{name} has a restore in progress')
                if not os.path.isfile(os.path.join(pool_home, IMAGE_FILE)):
                    raise BackupError(f'{name} is missing {IMAGE_FILE}')
                written, unchanged = _backup_home(
                    pool, dest, name, keep, stamp, reflink,
                    unchanged_grace=unchanged_grace,
                    keep_weekly=keep_weekly,
                    keep_monthly=keep_monthly,
                    bwlimit_mib=per_worker_bw,
                )
                return name, written, unchanged, None, time.monotonic() - started
            except (BackupError, OSError) as error:
                # Still record presence so forget_removed does not purge a
                # failing or restoring home.
                try:
                    _record_last_seen(home_dir, stamp)
                except OSError:
                    pass
                return name, 0, False, error, time.monotonic() - started

        def report(name, written, unchanged, error, elapsed):
            nonlocal unchanged_count, total_written
            if error is not None:
                failed.append(name)
                print(f'FAILED {name}: {error}', flush=True)
            elif unchanged:
                unchanged_count += 1
                print(f'unchanged {name}: skipped scan ({elapsed:.1f}s)', flush=True)
            else:
                total_written += written
                print(f'ok {name}: version {stamp}, {written} bytes changed, {elapsed:.0f}s', flush=True)

        if workers > 1 and len(all_names) > 1:
            executor = futures.ThreadPoolExecutor(max_workers=workers)
            try:
                pending = [executor.submit(process, name) for name in all_names]
                for done in futures.as_completed(pending):
                    report(*done.result())
            except BaseException:
                executor.shutdown(wait=False, cancel_futures=True)
                raise
            else:
                executor.shutdown(wait=True)
        else:
            for name in all_names:
                report(*process(name))

        if forget_after_days is not None:
            forget_removed(pool, dest, forget_after_days, calendar.timegm(time.strptime(stamp, '%Y-%m-%dT%H%M%SZ')))
        _check_dest_space(dest)
        print(f'summary: total={len(all_names)} backed_up={len(all_names) - len(failed) - unchanged_count} '
              f'unchanged={unchanged_count} failed={len(failed)} written_bytes={total_written}', flush=True)
        return failed


def verify_home(dest, name, version=None):
    """Run a strictly read-only integrity check (superblock + e2fsck -f -n) on one backup."""
    if not NAME_RE.fullmatch(name):
        raise BackupError(f'invalid home name: {name!r}')
    home_dir = os.path.join(dest, name)
    normal = versions(home_dir)
    all_available = restorable_versions(home_dir)
    if version is None:
        version = normal[-1] if normal else (all_available[-1] if all_available else None)
    if version not in all_available:
        raise BackupError(f'{name} has no backup version {version}; available: {all_available}')
    image = os.path.join(home_dir, version, IMAGE_FILE)
    if not os.path.isfile(image) or os.path.islink(image):
        raise BackupError(f'{name}/{version} is missing {IMAGE_FILE}')
    size = os.path.getsize(image)
    if size <= 0:
        raise BackupError(f'{name}/{version}/{IMAGE_FILE} is empty')
    fs_uuid = _ext4_uuid(image)
    if not fs_uuid:
        raise BackupError(f'{name}/{version}/{IMAGE_FILE} does not have a valid ext4 superblock')
    run(['e2fsck', '-f', '-n', image], ok=(0,))
    return version, fs_uuid, size


def verify_all(dest, names=None, version=None, sample=None):
    """Verify backed-up homes read-only. Returns the names that failed."""
    if names is not None:
        targets = list(names)
    else:
        targets = _backed_up_homes(dest)
        if sample is not None and sample < len(targets):
            targets = sorted(random.sample(targets, sample))
    if not targets:
        raise BackupError('no backed-up homes found to verify')
    failed = []
    for name in targets:
        started = time.monotonic()
        try:
            ver, fs_uuid, size = verify_home(dest, name, version=version if names and len(names) == 1 else None)
        except (BackupError, OSError) as error:
            failed.append(name)
            print(f'FAILED verify {name}: {error}', flush=True)
        else:
            print(f'ok verify {name}: version {ver}, uuid={fs_uuid[:8]}, '
                  f'size={size // (2 ** 20)} MiB, {time.monotonic() - started:.0f}s', flush=True)
    print(f'verify summary: total={len(targets)} ok={len(targets) - len(failed)} failed={len(failed)}', flush=True)
    return failed


def _chown_owner(path, uid, gid):
    try:
        os.chown(path, uid, gid)
    except PermissionError:
        # Only tolerate unprivileged chown failure in non-root local tests.
        if os.geteuid() == 0:
            raise


def restore(pool, dest, name, version=None, stamp=None, uid=DEFAULT_UID, gid=DEFAULT_GID,
            mmp_check_seconds=0):
    """Replace a home image with a backup version. The home must not be mounted."""
    if not NAME_RE.fullmatch(name):
        raise BackupError(f'invalid home name: {name!r}')
    stamp = stamp or time.strftime('%Y-%m-%dT%H%M%SZ', time.gmtime())
    home_dir = os.path.join(dest, name)
    normal_versions = versions(home_dir)
    all_available = restorable_versions(home_dir)
    if version is None:
        version = normal_versions[-1] if normal_versions else None
    if version not in all_available:
        raise BackupError(f'{name} has no backup version {version}; available: {all_available}')
    source_image = os.path.join(home_dir, version, IMAGE_FILE)
    if not os.path.isfile(source_image) or os.path.islink(source_image):
        raise BackupError(f'backup version {version} for {name} is missing {IMAGE_FILE}')
    if os.path.getsize(source_image) <= 0 or _ext4_uuid(source_image) is None:
        raise BackupError(f'backup version {version} for {name} is empty or not a valid ext4 image')

    directory = os.path.join(pool, name)
    image = os.path.join(directory, IMAGE_FILE)
    incoming = os.path.join(directory, f'.{IMAGE_FILE}.restore.{os.getpid()}')
    marker = os.path.join(directory, RESTORE_MARKER)

    with _home_lock(home_dir, name):
        if os.path.islink(directory) or os.path.islink(image) or os.path.islink(incoming) or os.path.islink(marker):
            raise BackupError(f'refusing to restore across symbolic link in {directory}')
        dir_existed = os.path.exists(directory)
        os.makedirs(directory, exist_ok=True)
        # Ensure pool directory and restored image are owned by the NFS squash
        # UID/GID (1000:1000) rather than root when restoring a deleted home.
        if os.path.exists(image):
            st = os.stat(image)
            target_uid = st.st_uid if st.st_uid != 0 else uid
            target_gid = st.st_gid if st.st_gid != 0 else gid
        elif dir_existed:
            st = os.stat(directory)
            target_uid = st.st_uid if st.st_uid != 0 else uid
            target_gid = st.st_gid if st.st_gid != 0 else gid
        else:
            target_uid, target_gid = uid, gid
        if not dir_existed or os.stat(directory).st_uid == 0:
            _chown_owner(directory, target_uid, target_gid)

        # Signal home-image-csi to refuse mounts or auto-creation while the
        # active image is being replaced.
        with open(marker, 'w', encoding='utf-8') as f:
            f.write(f'{stamp}\n')
            f.flush()
            os.fsync(f.fileno())
        _chown_owner(marker, target_uid, target_gid)

        saved_tmp = None
        try:
            if os.path.exists(image) and mmp_check_seconds > 0:
                before = os.stat(image)
                time.sleep(mmp_check_seconds)
                after = os.stat(image)
                if after.st_mtime_ns != before.st_mtime_ns or after.st_ctime_ns != before.st_ctime_ns:
                    raise BackupError(f'{name} is still actively written (MMP/mtime changed); stop the user server first')

            if os.path.exists(image):
                # The current image leaves the pool first, because the quota of a
                # home has no room for two images. Stage under a hidden temp dir
                # so a failed copy leaves no partial pre-restore-* clutter.
                saved = os.path.join(home_dir, f'pre-restore-{stamp}')
                saved_tmp = os.path.join(home_dir, f'.pre-restore-{stamp}.{os.getpid()}')
                os.makedirs(saved_tmp)
                run(['cp', '-P', '--sparse=always', image, os.path.join(saved_tmp, IMAGE_FILE)])
                run(['sync', os.path.join(saved_tmp, IMAGE_FILE)])
                os.rename(saved_tmp, saved)
                saved_tmp = None
                os.unlink(image)
                print(f'saved the replaced image as {saved}', flush=True)
            run(['cp', '-P', '--sparse=always', '--remove-destination', source_image, incoming])
            _chown_owner(incoming, target_uid, target_gid)
            run(['sync', incoming])
            os.rename(incoming, image)
        except BaseException:
            if saved_tmp and os.path.exists(saved_tmp):
                shutil.rmtree(saved_tmp, ignore_errors=True)
            if os.path.lexists(incoming):
                try:
                    os.unlink(incoming)
                except OSError:
                    pass
            # Remove the marker ONLY when home.img is still intact on disk.
            # If home.img is missing (either unlinked in this run or already
            # missing from a prior failed restore), keep the marker so pods
            # cannot silently format a blank image and forget_removed cannot
            # purge the user's backups. Using BaseException ensures SIGTERM
            # (SystemExit) also cleans up when home.img is untouched.
            if os.path.lexists(image) and os.path.lexists(marker):
                try:
                    os.unlink(marker)
                except OSError:
                    pass
            raise
        if os.path.lexists(marker):
            os.unlink(marker)
        _record_last_seen(home_dir, stamp)
        print(f'restored {name} from version {version}', flush=True)


def restore_all(pool, dest, *, overwrite=False, dry_run=False, stamp=None,
                uid=DEFAULT_UID, gid=DEFAULT_GID, mmp_check_seconds=0):
    """Restore backed-up homes from their newest version. Skips existing homes unless overwrite=True."""
    stamp = stamp or time.strftime('%Y-%m-%dT%H%M%SZ', time.gmtime())
    with _file_lock(
        os.path.join(dest, GLOBAL_RUN_LOCK_FILE),
        'another backup or restore-all run is already active',
    ):
        targets = _backed_up_homes(dest, normal_only=True)
        if not targets:
            raise BackupError('no backed-up homes found to restore')
        failed = []
        restored = 0
        skipped = 0
        for name in targets:
            pool_home = os.path.join(pool, name)
            if (
                not overwrite
                and os.path.isfile(os.path.join(pool_home, IMAGE_FILE))
                and not os.path.exists(os.path.join(pool_home, RESTORE_MARKER))
            ):
                skipped += 1
                print(f'skipped {name}: {IMAGE_FILE} already exists (pass --overwrite to replace)', flush=True)
                continue
            newest = versions(os.path.join(dest, name))[-1]
            if dry_run:
                print(f'dry-run {name}: would restore from {newest}', flush=True)
                continue
            try:
                restore(
                    pool, dest, name, version=newest, stamp=stamp,
                    uid=uid, gid=gid, mmp_check_seconds=mmp_check_seconds,
                )
                restored += 1
            except (BackupError, OSError) as error:
                failed.append(name)
                print(f'FAILED restore {name}: {error}', flush=True)
        print(f'restore-all summary: total={len(targets)} restored={restored} '
              f'skipped={skipped} failed={len(failed)} dry_run={dry_run}', flush=True)
        return failed


def _install_signal_handlers():
    def _on_term(signum, _frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)


def main(argv=None):
    _install_signal_handlers()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--pool', default='/export')
    parser.add_argument('--dest', default='/backup')
    commands = parser.add_subparsers(dest='command', required=True)

    backup = commands.add_parser('backup')
    backup.add_argument('--keep', type=int, default=7)
    backup.add_argument('--keep-weekly', type=int, default=0)
    backup.add_argument('--keep-monthly', type=int, default=0)
    backup.add_argument('--forget-after-days', type=int, help='delete backups of homes gone from the pool this long')
    backup.add_argument('--workers', type=int, default=1, help='number of homes to back up concurrently')
    backup.add_argument('--bwlimit-mib', type=float, default=0,
                        help='cap aggregate backup scan I/O in MiB/s across both volumes (0 = unlimited)')

    restoring = commands.add_parser('restore')
    restoring.add_argument('name')
    restoring.add_argument('version', nargs='?')
    restoring.add_argument('--uid', type=int, default=DEFAULT_UID)
    restoring.add_argument('--gid', type=int, default=DEFAULT_GID)
    restoring.add_argument('--mmp-check-seconds', type=int, default=12,
                           help='wait seconds after writing restore marker to verify no active writer')

    restoring_all = commands.add_parser('restore-all')
    restoring_all.add_argument('--overwrite', action='store_true',
                               help='replace homes that already have a home.img in the pool (default skips existing)')
    restoring_all.add_argument('--dry-run', action='store_true',
                               help='list homes and versions that would be restored without modifying the pool')
    restoring_all.add_argument('--uid', type=int, default=DEFAULT_UID)
    restoring_all.add_argument('--gid', type=int, default=DEFAULT_GID)
    restoring_all.add_argument('--mmp-check-seconds', type=int, default=12)

    verifying = commands.add_parser('verify')
    verifying.add_argument('name', nargs='?')
    verifying.add_argument('version', nargs='?')
    verifying.add_argument('--all', action='store_true', dest='verify_all_homes')
    verifying.add_argument('--sample', type=int, help='randomly verify N homes')

    args = parser.parse_args(argv)
    if not os.path.ismount(args.dest):
        sys.exit(f'{args.dest} is not a mounted volume')
    if args.command in ('backup', 'restore', 'restore-all') and not os.path.ismount(args.pool):
        sys.exit(f'{args.pool} is not a mounted volume')

    if args.command == 'backup':
        if args.keep < 1:
            sys.exit('--keep must be at least 1')
        if args.keep_weekly < 0 or args.keep_monthly < 0:
            sys.exit('--keep-weekly and --keep-monthly must be non-negative')
        if args.workers < 1:
            sys.exit('--workers must be at least 1')
        if args.bwlimit_mib < 0:
            sys.exit('--bwlimit-mib must be non-negative')
        if args.forget_after_days is not None and args.forget_after_days < 1:
            sys.exit('--forget-after-days must be at least 1')
        _lower_io_priority()
        try:
            failed = backup_all(
                args.pool,
                args.dest,
                args.keep,
                forget_after_days=args.forget_after_days,
                workers=args.workers,
                keep_weekly=args.keep_weekly,
                keep_monthly=args.keep_monthly,
                bwlimit_mib=args.bwlimit_mib,
            )
        except BackupError as error:
            sys.exit(str(error))
        if failed:
            sys.exit(f'{len(failed)} home(s) failed: {", ".join(failed)}')
    elif args.command == 'restore':
        try:
            restore(
                args.pool,
                args.dest,
                args.name,
                args.version,
                uid=args.uid,
                gid=args.gid,
                mmp_check_seconds=args.mmp_check_seconds,
            )
        except BackupError as error:
            sys.exit(str(error))
    elif args.command == 'restore-all':
        try:
            failed = restore_all(
                args.pool,
                args.dest,
                overwrite=args.overwrite,
                dry_run=args.dry_run,
                uid=args.uid,
                gid=args.gid,
                mmp_check_seconds=args.mmp_check_seconds,
            )
        except BackupError as error:
            sys.exit(str(error))
        if failed:
            sys.exit(f'{len(failed)} home(s) failed restore: {", ".join(failed)}')
    else:
        if args.sample is not None and args.sample < 1:
            sys.exit('--sample must be at least 1')
        if not args.name and not args.verify_all_homes and args.sample is None:
            sys.exit('specify a home name, --all, or --sample N')
        _lower_io_priority()
        try:
            failed = verify_all(
                args.dest,
                names=[args.name] if args.name else None,
                version=args.version,
                sample=args.sample,
            )
        except BackupError as error:
            sys.exit(str(error))
        if failed:
            sys.exit(f'{len(failed)} home(s) failed verification: {", ".join(failed)}')


if __name__ == '__main__':
    main()
