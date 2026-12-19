"""Back up and restore home images. Runs on the NFS server node; see docs/home-nfs.md.

A backup takes a reflink snapshot of each image, which is instant and frozen
even while the home is mounted, and syncs it into a reflink copy of the
previous version. Unchanged blocks are therefore stored once across versions.
"""
import argparse
import calendar
import ctypes
import os
import re
import shutil
import subprocess
import sys
import time

IMAGE_FILE = 'home.img'
PARTIAL = '.partial'
NAME_RE = re.compile(r'^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')
VERSION_RE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{6}Z')
CHUNK = 4 * 2 ** 20
PUNCH_HOLE_KEEP_SIZE = 0x03

_libc = ctypes.CDLL(None, use_errno=True)
_libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]


class BackupError(Exception):
    pass


def run(argv, ok=(0,)):
    result = subprocess.run(argv, capture_output=True, text=True)
    if result.returncode not in ok:
        raise BackupError(f'{" ".join(argv)} exited {result.returncode}: {(result.stderr or result.stdout).strip()[-400:]}')


def _punch(fd, start, end):
    if _libc.fallocate(fd, PUNCH_HOLE_KEEP_SIZE, start, end - start) != 0:
        raise OSError(ctypes.get_errno(), 'fallocate punch hole failed')


def _seek(fd, offset, whence, size):
    try:
        return os.lseek(fd, offset, whence)
    except OSError:  # ENXIO: nothing of that kind before the end of the file
        return size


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
                wanted = os.pread(src.fileno(), min(CHUNK, end - position), position)
                if os.pread(dst.fileno(), len(wanted), position) != wanted:
                    os.pwrite(dst.fileno(), wanted, position)
                    written += len(wanted)
            offset = end
        os.fsync(dst.fileno())
    return written


def versions(home_dir):
    """Completed backup versions of one home, oldest first."""
    if not os.path.isdir(home_dir):
        return []
    return sorted(v for v in os.listdir(home_dir) if VERSION_RE.fullmatch(v))


def homes(pool):
    for entry in sorted(os.scandir(pool), key=lambda e: e.name):
        if not NAME_RE.fullmatch(entry.name):
            continue
        image = os.path.join(entry.path, IMAGE_FILE)
        if entry.is_dir(follow_symlinks=False) and os.path.isfile(image) and not os.path.islink(image):
            yield entry.name


def backup_home(pool, dest, name, keep, stamp, reflink):
    if not NAME_RE.fullmatch(name):
        raise BackupError(f'invalid home name: {name!r}')
    # A file at the top of the pool carries no project quota, so the snapshot
    # cannot push the home over its quota.
    snapshot = os.path.join(pool, f'.backup-snapshot-{name}.img')
    home_dir = os.path.join(dest, name)
    work = os.path.join(home_dir, PARTIAL)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    try:
        run(['cp', '-P', f'--reflink={reflink}', '--remove-destination',
             os.path.join(pool, name, IMAGE_FILE), snapshot])
        target = os.path.join(work, IMAGE_FILE)
        previous = versions(home_dir)
        if previous:
            run(['cp', '--reflink=auto', os.path.join(home_dir, previous[-1], IMAGE_FILE), target])
        else:
            open(target, 'wb').close()
        written = sync_blocks(snapshot, target)
        # The snapshot is what a power cut would leave. e2fsck replays the
        # journal, so a stored version is clean, and proves it is restorable.
        run(['e2fsck', '-f', '-y', target], ok=(0, 1))
        os.rename(work, os.path.join(home_dir, stamp))
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if os.path.lexists(snapshot):
            os.unlink(snapshot)
    for old in versions(home_dir)[:-keep]:
        shutil.rmtree(os.path.join(home_dir, old))
    return written


def forget_removed(pool, dest, days, now):
    """Delete all backups of homes that left the pool more than `days` ago.

    The newest version dates the last night the home still existed. The wait
    is what protects a home that was deleted by mistake.
    """
    present = set(homes(pool))
    if not present:
        # An empty pool is more likely a wrong mount than every home removed.
        print('the pool holds no homes, so no backups are forgotten', flush=True)
        return
    for entry in sorted(os.scandir(dest), key=lambda e: e.name):
        if not entry.is_dir(follow_symlinks=False) or entry.name in present:
            continue
        kept = versions(entry.path)
        last_seen = (calendar.timegm(time.strptime(kept[-1], '%Y-%m-%dT%H%M%SZ')) if kept
                     else entry.stat().st_mtime)
        age = (now - last_seen) / 86400
        if age > days:
            shutil.rmtree(entry.path)
            print(f'forgot {entry.name}: gone from the pool for {age:.0f} days', flush=True)
        else:
            print(f'keeping {entry.name}: gone from the pool for {age:.0f} of {days} days', flush=True)


def backup_all(pool, dest, keep, reflink='always', stamp=None, forget_after_days=None):
    """Back up every home. Returns the names that failed."""
    now = time.time()
    stamp = stamp or time.strftime('%Y-%m-%dT%H%M%SZ', time.gmtime(now))
    failed = []
    for name in homes(pool):
        started = time.monotonic()
        try:
            written = backup_home(pool, dest, name, keep, stamp, reflink)
        except (BackupError, OSError) as error:
            failed.append(name)
            print(f'FAILED {name}: {error}', flush=True)
        else:
            print(f'ok {name}: version {stamp}, {written} bytes changed, '
                  f'{time.monotonic() - started:.0f}s', flush=True)
    if forget_after_days is not None:
        forget_removed(pool, dest, forget_after_days, calendar.timegm(time.strptime(stamp, '%Y-%m-%dT%H%M%SZ')))
    return failed


def restore(pool, dest, name, version=None, stamp=None):
    """Replace a home image with a backup version. The home must not be mounted."""
    if not NAME_RE.fullmatch(name):
        raise BackupError(f'invalid home name: {name!r}')
    stamp = stamp or time.strftime('%Y-%m-%dT%H%M%SZ', time.gmtime())
    home_dir = os.path.join(dest, name)
    available = versions(home_dir)
    version = version or (available[-1] if available else None)
    if version not in available:
        raise BackupError(f'{name} has no backup version {version}; available: {available}')
    directory = os.path.join(pool, name)
    image = os.path.join(directory, IMAGE_FILE)
    incoming = os.path.join(directory, f'.{IMAGE_FILE}.restore')
    if os.path.islink(directory) or os.path.islink(image) or os.path.islink(incoming):
        raise BackupError(f'refusing to restore across symbolic link in {directory}')
    os.makedirs(directory, exist_ok=True)
    owner = os.stat(image if os.path.exists(image) else directory)
    if os.path.exists(image):
        # The current image leaves the pool first, because the quota of a
        # home has no room for two images. It stays on the backup volume.
        saved = os.path.join(home_dir, f'pre-restore-{stamp}')
        os.makedirs(saved)
        run(['cp', '-P', '--sparse=always', image, os.path.join(saved, IMAGE_FILE)])
        run(['sync', os.path.join(saved, IMAGE_FILE)])
        os.unlink(image)
        print(f'saved the replaced image as {saved}', flush=True)
    run(['cp', '-P', '--sparse=always', '--remove-destination', os.path.join(home_dir, version, IMAGE_FILE), incoming])
    os.chown(incoming, owner.st_uid, owner.st_gid)
    run(['sync', incoming])
    os.rename(incoming, image)
    print(f'restored {name} from version {version}', flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--pool', default='/export')
    parser.add_argument('--dest', default='/backup')
    commands = parser.add_subparsers(dest='command', required=True)
    backup = commands.add_parser('backup')
    backup.add_argument('--keep', type=int, default=2)
    backup.add_argument('--forget-after-days', type=int, help='delete backups of homes gone from the pool this long')
    restoring = commands.add_parser('restore')
    restoring.add_argument('name')
    restoring.add_argument('version', nargs='?')
    args = parser.parse_args(argv)
    if not os.path.ismount(args.dest):
        sys.exit(f'{args.dest} is not a mounted volume')
    if args.command == 'backup':
        if args.keep < 1:
            sys.exit('--keep must be at least 1')
        if args.forget_after_days is not None and args.forget_after_days < 1:
            sys.exit('--forget-after-days must be at least 1')
        failed = backup_all(args.pool, args.dest, args.keep, forget_after_days=args.forget_after_days)
        if failed:
            sys.exit(f'{len(failed)} home(s) failed: {", ".join(failed)}')
    else:
        try:
            restore(args.pool, args.dest, args.name, args.version)
        except BackupError as error:
            sys.exit(str(error))


if __name__ == '__main__':
    main()
