"""Back up and restore home images. Runs on the NFS server node; see docs/home-nfs.md.

A backup takes a reflink snapshot of each image, which is instant and frozen
even while the home is mounted, and syncs it into a reflink copy of the
previous version. Unchanged blocks are therefore stored once across versions.
"""
import argparse
import calendar
from concurrent import futures
from contextlib import contextmanager
import ctypes
import errno
import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

IMAGE_FILE = 'home.img'
PARTIAL = '.partial'
RESTORE_MARKER = '.restore-in-progress'
SOURCE_STAT_FILE = '.source-stat.json'
LAST_SEEN_FILE = '.last-seen'
LAST_ATTEMPT_FILE = '.last-attempt'
OP_LOCK_FILE = '.op.lock'
GLOBAL_RUN_LOCK_FILE = '.backup-run.lock'
SNAPSHOT_PREFIX = '.backup-snapshot-'
SNAPSHOT_SUFFIX = '.img'
NAME_RE = re.compile(r'^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')
VERSION_RE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{6}Z')
SPECIAL_VERSION_RE = re.compile(r'pre-(?:restore|recreate)-\d{4}-\d{2}-\d{2}T\d{6}Z')
# 128 KiB limits copy-on-write reflink write amplification on small ext4 updates
# while keeping syscall overhead low during sequential scans.
CHUNK = 128 * 1024
PUNCH_HOLE_KEEP_SIZE = 0x03
DEFAULT_UID = int(os.environ.get('HOME_UID', '1000'))
DEFAULT_GID = int(os.environ.get('HOME_GID', '1000'))
UNCHANGED_GRACE_SECONDS = 60
BACKUP_LOW_FREE_PERCENT = 15.0
BACKUP_EMERGENCY_FREE_PERCENT = 10.0
CMD_TIMEOUT_SECONDS = int(os.environ.get('BACKUP_CMD_TIMEOUT_SECONDS', '3600'))
# ext4 superblock sits at offset 1024: s_magic (0xEF53 LE) at +0x38, s_uuid (16 B) at +0x68.
EXT4_SUPERBLOCK_OFFSET = 1024
EXT4_MAGIC_OFFSET = EXT4_SUPERBLOCK_OFFSET + 0x38
EXT4_UUID_OFFSET = EXT4_SUPERBLOCK_OFFSET + 0x68
EXT4_MAGIC = b'\x53\xef'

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


def sync_blocks(source, target):
    """Make `target` read the same as `source`, writing only what differs."""
    written = 0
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
            for position in range(data, end, CHUNK):
                length = min(CHUNK, end - position)
                wanted = _pread_exact(src.fileno(), length, position)
                if _pread_exact(dst.fileno(), length, position) != wanted:
                    written += _pwrite_all(dst.fileno(), wanted, position)
            offset = end
        os.fsync(dst.fileno())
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
    for entry in os.scandir(home_dir):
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
    for entry in os.scandir(pool):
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


def _backup_home(pool, dest, name, keep, stamp, reflink, unchanged_grace=UNCHANGED_GRACE_SECONDS):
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
        prev_stat = _read_source_stat(os.path.join(home_dir, previous[-1])) if previous else None

        # Skip full scan + e2fsck for idle unmounted homes whose stat metadata
        # has not changed since the latest verified backup. Active mounted homes
        # continuously update mtime via ext4 MMP heartbeats.
        if (
            previous
            and prev_stat == pre_sig
            and unchanged_grace is not None
            and (time.time() - pre_stat.st_mtime) >= unchanged_grace
            and os.path.isfile(os.path.join(home_dir, previous[-1], IMAGE_FILE))
        ):
            _record_last_seen(home_dir, stamp)
            _record_last_attempt(home_dir, stamp)
            return 0, True

        # If the backup volume is critically low on free space, prune oldest
        # versions one at a time until space recovers (always keeping at least
        # one version), regardless of whether len(previous) has reached `keep`.
        # Truncate home.img first so XFS releases extents synchronously before
        # the next statvfs check instead of over-pruning due to lazy reclaim.
        while len(previous) > 1 and _dest_free_percent(dest) < BACKUP_EMERGENCY_FREE_PERCENT:
            oldest = previous.pop(0)
            oldest_dir = os.path.join(home_dir, oldest)
            try:
                os.truncate(os.path.join(oldest_dir, IMAGE_FILE), 0)
            except OSError:
                pass
            shutil.rmtree(oldest_dir)
            print(f'pre-rotated {name}/{oldest} due to low backup volume space', flush=True)

        # A file at the top of the pool carries no project quota, so the snapshot
        # cannot push the home over its quota.
        snapshot = os.path.join(pool, f'{SNAPSHOT_PREFIX}{name}.{os.getpid()}{SNAPSHOT_SUFFIX}')
        work = os.path.join(home_dir, f'{PARTIAL}.{os.getpid()}')
        os.makedirs(work)
        try:
            run(['cp', '-P', f'--reflink={reflink}', '--remove-destination',
                 src_image, snapshot])
            post_sig = _stat_signature(os.stat(src_image))
            if previous:
                _maybe_preserve_recreated(home_dir, previous[-1], snapshot, stamp)
            target = os.path.join(work, IMAGE_FILE)
            if previous:
                run(['cp', '--reflink=auto', os.path.join(home_dir, previous[-1], IMAGE_FILE), target])
            else:
                open(target, 'wb').close()
            written = sync_blocks(snapshot, target)
            # The snapshot is what a power cut would leave. e2fsck replays the
            # journal, so a stored version is clean, and proves it is restorable.
            run(['e2fsck', '-f', '-y', target], ok=(0, 1))
            if post_sig == pre_sig:
                _write_source_stat(work, pre_sig)
            os.rename(work, os.path.join(home_dir, stamp))
            _record_last_seen(home_dir, stamp)
            _record_last_attempt(home_dir, stamp)
        finally:
            shutil.rmtree(work, ignore_errors=True)
            if os.path.lexists(snapshot):
                os.unlink(snapshot)
        for old in versions(home_dir)[:-keep]:
            shutil.rmtree(os.path.join(home_dir, old))
        return written, False


def backup_home(pool, dest, name, keep, stamp, reflink, unchanged_grace=UNCHANGED_GRACE_SECONDS):
    written, _ = _backup_home(pool, dest, name, keep, stamp, reflink, unchanged_grace=unchanged_grace)
    return written


def _backed_up_homes(dest):
    found = []
    if not os.path.isdir(dest):
        return found
    for entry in os.scandir(dest):
        if entry.is_dir(follow_symlinks=False) and NAME_RE.fullmatch(entry.name) and restorable_versions(entry.path):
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
    for entry in sorted(os.scandir(dest), key=lambda e: e.name):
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
               workers=1, unchanged_grace=UNCHANGED_GRACE_SECONDS):
    """Back up every home. Returns the names that failed."""
    now = time.time()
    stamp = stamp or time.strftime('%Y-%m-%dT%H%M%SZ', time.gmtime(now))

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
                    pool, dest, name, keep, stamp, reflink, unchanged_grace=unchanged_grace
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
    backup.add_argument('--forget-after-days', type=int, help='delete backups of homes gone from the pool this long')
    backup.add_argument('--workers', type=int, default=1, help='number of homes to back up concurrently')
    restoring = commands.add_parser('restore')
    restoring.add_argument('name')
    restoring.add_argument('version', nargs='?')
    restoring.add_argument('--uid', type=int, default=DEFAULT_UID)
    restoring.add_argument('--gid', type=int, default=DEFAULT_GID)
    restoring.add_argument('--mmp-check-seconds', type=int, default=12,
                           help='wait seconds after writing restore marker to verify no active writer')
    args = parser.parse_args(argv)
    if not os.path.ismount(args.pool):
        sys.exit(f'{args.pool} is not a mounted volume')
    if not os.path.ismount(args.dest):
        sys.exit(f'{args.dest} is not a mounted volume')
    if args.command == 'backup':
        if args.keep < 1:
            sys.exit('--keep must be at least 1')
        if args.workers < 1:
            sys.exit('--workers must be at least 1')
        if args.forget_after_days is not None and args.forget_after_days < 1:
            sys.exit('--forget-after-days must be at least 1')
        try:
            failed = backup_all(
                args.pool,
                args.dest,
                args.keep,
                forget_after_days=args.forget_after_days,
                workers=args.workers,
            )
        except BackupError as error:
            sys.exit(str(error))
        if failed:
            sys.exit(f'{len(failed)} home(s) failed: {", ".join(failed)}')
    else:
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


if __name__ == '__main__':
    main()
