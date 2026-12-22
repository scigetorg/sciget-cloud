"""Back up, verify, and restore JupyterHub SQLite databases onto a dedicated backup volume.

Uses SQLite's online backup API (sqlite3.Connection.backup) so live Hub and
user-approval databases are copied transaction-consistently without stopping
JupyterHub, verifies every copy with PRAGMA integrity_check, and retains
tiered daily/weekly/monthly (GFS) snapshots.
"""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import os
import re
import shutil
import signal
import sqlite3
import sys
import time

PARTIAL = '.partial'
LOCK_FILE = '.backup-run.lock'
VERSION_RE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{6}Z')
SPECIAL_VERSION_RE = re.compile(r'pre-restore-\d{4}-\d{2}-\d{2}T\d{6}Z')
DB_EXTENSIONS = ('.sqlite', '.sqlite3')
LOW_FREE_PERCENT = 15.0
CRITICAL_FREE_PERCENT = 10.0


class HubBackupError(Exception):
    pass


def versions(dest):
    if not os.path.isdir(dest):
        return []
    return sorted(v for v in os.listdir(dest) if VERSION_RE.fullmatch(v))


def restorable_versions(dest):
    if not os.path.isdir(dest):
        return []
    return sorted(
        v for v in os.listdir(dest)
        if VERSION_RE.fullmatch(v) or SPECIAL_VERSION_RE.fullmatch(v)
    )


def select_versions_to_keep(all_versions, keep_daily, keep_weekly=0, keep_monthly=0):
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


@contextmanager
def _run_lock(dest):
    os.makedirs(dest, exist_ok=True)
    lock_path = os.path.join(dest, LOCK_FILE)
    with open(lock_path, 'a+b') as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise HubBackupError('another hub-db backup or restore is already running') from None
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def discover_databases(source_dir):
    if not os.path.isdir(source_dir):
        raise HubBackupError(f'source directory does not exist: {source_dir}')
    found = []
    with os.scandir(source_dir) as entries:
        for entry in sorted(entries, key=lambda e: e.name):
            if (
                entry.is_file(follow_symlinks=False)
                and entry.name.endswith(DB_EXTENSIONS)
                and not entry.name.startswith('.')
            ):
                found.append(entry.name)
    return found


def _verify_sqlite(path):
    try:
        conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=30)
        try:
            rows = conn.execute('PRAGMA integrity_check;').fetchall()
        finally:
            conn.close()
    except sqlite3.Error as err:
        raise HubBackupError(f'integrity_check failed for {path}: {err}') from err
    if rows != [('ok',)]:
        raise HubBackupError(f'integrity_check failed for {path}: {rows[:5]}')


def _copy_sqlite_online(src_path, dst_path):
    try:
        src = sqlite3.connect(src_path, timeout=30)
        try:
            dst = sqlite3.connect(dst_path, timeout=30)
            try:
                # pages=-1 copies in a single pass so concurrent writes do not
                # repeatedly restart the backup on small Hub SQLite databases.
                src.backup(dst, pages=-1)
            finally:
                dst.close()
        finally:
            src.close()
    except sqlite3.Error as err:
        raise HubBackupError(f'sqlite backup failed for {src_path}: {err}') from err
    with open(dst_path, 'rb') as fh:
        os.fsync(fh.fileno())
    _verify_sqlite(dst_path)


def _cleanup_stale_partials(dest):
    with os.scandir(dest) as entries:
        for entry in entries:
            if entry.name == PARTIAL or entry.name.startswith(f'{PARTIAL}.'):
                shutil.rmtree(entry.path, ignore_errors=True)


def _check_dest_space(dest):
    usage = shutil.disk_usage(dest)
    if usage.total <= 0:
        return
    free_pct = 100.0 * usage.free / usage.total
    print(f'hub-db backup volume: {usage.free / (2 ** 20):.1f} MiB free of '
          f'{usage.total / (2 ** 20):.1f} MiB ({free_pct:.1f}% free)', flush=True)
    if free_pct < CRITICAL_FREE_PERCENT:
        raise HubBackupError(
            f'hub-db backup volume critically low on space ({free_pct:.1f}% free); raise jupyter.hubDbBackup.size'
        )
    if free_pct < LOW_FREE_PERCENT:
        print(f'WARNING hub-db backup volume is low on space ({free_pct:.1f}% free); '
              f'raise jupyter.hubDbBackup.size', flush=True)


def backup_all(source_dir, dest_dir, keep_daily=7, keep_weekly=4, keep_monthly=3, stamp=None):
    stamp = stamp or time.strftime('%Y-%m-%dT%H%M%SZ', time.gmtime())
    with _run_lock(dest_dir):
        _cleanup_stale_partials(dest_dir)
        dbs = discover_databases(source_dir)
        if not dbs:
            raise HubBackupError(f'no SQLite databases found in {source_dir}')
        if 'jupyterhub.sqlite' not in dbs:
            raise HubBackupError(f'jupyterhub.sqlite not found in {source_dir} (found: {dbs})')
        work = os.path.join(dest_dir, f'{PARTIAL}.{os.getpid()}')
        os.makedirs(work)
        try:
            total_bytes = 0
            for db_name in dbs:
                src_path = os.path.join(source_dir, db_name)
                dst_path = os.path.join(work, db_name)
                started = time.monotonic()
                _copy_sqlite_online(src_path, dst_path)
                size = os.path.getsize(dst_path)
                total_bytes += size
                print(f'ok {db_name}: {size} bytes verified ({time.monotonic() - started:.2f}s)', flush=True)
            target = os.path.join(dest_dir, stamp)
            os.rename(work, target)
        finally:
            shutil.rmtree(work, ignore_errors=True)

        all_vers = versions(dest_dir)
        keep_set = set(select_versions_to_keep(all_vers, keep_daily, keep_weekly, keep_monthly))
        for old in all_vers:
            if old not in keep_set:
                shutil.rmtree(os.path.join(dest_dir, old))
                print(f'pruned old hub-db backup {old}', flush=True)
        _check_dest_space(dest_dir)
        print(f'summary: version={stamp} databases={len(dbs)} bytes={total_bytes} '
              f'retained={len(versions(dest_dir))}', flush=True)
        return stamp, dbs


def verify_backup(dest_dir, version=None):
    normal = versions(dest_dir)
    all_available = restorable_versions(dest_dir)
    if not all_available:
        raise HubBackupError(f'no backups found in {dest_dir}')
    if version is None:
        version = normal[-1] if normal else all_available[-1]
    if version not in all_available:
        raise HubBackupError(f'backup version {version} not found; available: {all_available}')
    ver_dir = os.path.join(dest_dir, version)
    dbs = discover_databases(ver_dir)
    if not dbs:
        raise HubBackupError(f'backup version {version} contains no SQLite databases')
    for db_name in dbs:
        _verify_sqlite(os.path.join(ver_dir, db_name))
        print(f'ok verify {version}/{db_name}', flush=True)
    return version, dbs


def restore_backup(source_dir, dest_dir, version=None, stamp=None):
    """Restore Hub SQLite databases from `version`. Scale the hub Deployment to 0 first."""
    stamp = stamp or time.strftime('%Y-%m-%dT%H%M%SZ', time.gmtime())
    with _run_lock(dest_dir):
        version, dbs = verify_backup(dest_dir, version=version)
        ver_dir = os.path.join(dest_dir, version)
        os.makedirs(source_dir, exist_ok=True)
        saved_dir = os.path.join(dest_dir, f'pre-restore-{stamp}')
        saved_tmp = os.path.join(dest_dir, f'.pre-restore-{stamp}.{os.getpid()}')
        existing_dbs = discover_databases(source_dir)
        if existing_dbs:
            os.makedirs(saved_tmp)
            try:
                for db_name in existing_dbs:
                    base = os.path.join(source_dir, db_name)
                    shutil.copy2(base, os.path.join(saved_tmp, db_name))
                    # Preserve rollback journal / WAL / SHM sidecars alongside the
                    # replaced database so the pre-restore copy stays consistent.
                    for suffix in ('-journal', '-wal', '-shm'):
                        if os.path.isfile(base + suffix):
                            shutil.copy2(base + suffix, os.path.join(saved_tmp, db_name + suffix))
                os.rename(saved_tmp, saved_dir)
            except BaseException:
                shutil.rmtree(saved_tmp, ignore_errors=True)
                raise
            print(f'saved replaced hub databases to {saved_dir}', flush=True)
        for db_name in dbs:
            incoming = os.path.join(source_dir, f'.{db_name}.restore.{os.getpid()}')
            target = os.path.join(source_dir, db_name)
            try:
                shutil.copy2(os.path.join(ver_dir, db_name), incoming)
                with open(incoming, 'rb') as fh:
                    os.fsync(fh.fileno())
                _verify_sqlite(incoming)
                # Clean any temp sidecars opened during integrity_check on incoming.
                for suffix in ('-journal', '-wal', '-shm'):
                    temp_sidecar = incoming + suffix
                    if os.path.lexists(temp_sidecar):
                        os.unlink(temp_sidecar)
                # Remove stale rollback journal / WAL / SHM sidecars on target
                # BEFORE swapping so SQLite never replays an old journal into
                # the restored database.
                for suffix in ('-journal', '-wal', '-shm'):
                    sidecar = target + suffix
                    if os.path.lexists(sidecar):
                        os.unlink(sidecar)
                os.replace(incoming, target)
                # Re-verify the final path after swap to confirm no stale sidecar
                # interfered with opening the restored database.
                _verify_sqlite(target)
            except BaseException:
                for path in (incoming, incoming + '-journal', incoming + '-wal', incoming + '-shm'):
                    if os.path.lexists(path):
                        try:
                            os.unlink(path)
                        except OSError:
                            pass
                raise
            print(f'restored {db_name} from {version}', flush=True)
        return version, dbs


def _install_signal_handlers():
    def _on_term(signum, _frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)


def main(argv=None):
    _install_signal_handlers()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--source', default='/srv/jupyterhub')
    parser.add_argument('--dest', default='/backups')
    commands = parser.add_subparsers(dest='command', required=True)

    b = commands.add_parser('backup')
    b.add_argument('--keep-daily', type=int, default=7)
    b.add_argument('--keep-weekly', type=int, default=4)
    b.add_argument('--keep-monthly', type=int, default=3)

    v = commands.add_parser('verify')
    v.add_argument('version', nargs='?')

    r = commands.add_parser('restore')
    r.add_argument('version', nargs='?')

    args = parser.parse_args(argv)
    if not os.path.ismount(args.dest):
        sys.exit(f'{args.dest} is not a mounted volume')
    if args.command in ('backup', 'restore') and not os.path.ismount(args.source):
        sys.exit(f'{args.source} is not a mounted volume')

    try:
        if args.command == 'backup':
            if args.keep_daily < 1:
                sys.exit('--keep-daily must be at least 1')
            if args.keep_weekly < 0 or args.keep_monthly < 0:
                sys.exit('--keep-weekly and --keep-monthly must be non-negative')
            backup_all(args.source, args.dest, args.keep_daily, args.keep_weekly, args.keep_monthly)
        elif args.command == 'verify':
            verify_backup(args.dest, args.version)
        else:
            restore_backup(args.source, args.dest, args.version)
    except HubBackupError as error:
        sys.exit(str(error))


if __name__ == '__main__':
    main()
