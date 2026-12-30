#!/usr/bin/env python3
"""Atomic, private, version-aware bootstrap for the OMOP CDM 5.5 workshop.

Copies the staged read-only workshop directory into a private folder inside
``$HOME`` (default: ``~/omop-workshop``) with explicit restrictive file and
directory modes (``0700`` / ``0600``, without mutating process-wide ``umask``),
a private temp directory in ``$HOME``, a home-scoped exclusive ``flock`` lock,
and atomic no-replace publication via Linux ``renameat2(..., RENAME_NOREPLACE)``.

Safety properties:
  - Never overwrites an existing trainee folder (including an empty directory
    created concurrently right before publication).
  - Compares ``WORKSHOP_VERSION`` between an existing copy and the staged
    source and reports cleanly when the existing copy lags.
  - Validates every ancestor component of source and target paths before
    resolution and rejects symlinks, FIFOs, non-regular files, and path
    traversal outside ``$HOME`` using ``O_NOFOLLOW`` / ``O_NONBLOCK`` /
    ``dir_fd`` operations and ``fstat`` verification.
  - Handles a missing shared directory cleanly with actionable guidance.
  - Uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import asdict, dataclass
import errno
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from typing import Callable

DEFAULT_SUBDIR = "workshop-cdm55"
DEFAULT_TARGET_NAME = "omop-workshop"
VERSION_FILE = "WORKSHOP_VERSION"
LOCK_FILE = ".omop-workshop.lock"

# Linux constants for renameat2(2).
_AT_FDCWD = -100
_RENAME_NOREPLACE = 1

# Files/directories excluded when staging or copying a clean workshop tree.
IGNORED_NAMES = frozenset(
    {
        "__pycache__",
        ".ipynb_checkpoints",
        "study-output",
        "target",
        "logs",
        LOCK_FILE,
    }
)
IGNORED_PREFIXES = ("override-check-", ".omop-workshop-tmp-")
IGNORED_SUFFIXES = (".duckdb", ".duckdb.wal", ".duckdb.tmp", ".pyc")
_MAX_VERSION_BYTES = 256
_COPY_CHUNK_BYTES = 65536


class BootstrapError(RuntimeError):
    """Safe-to-print error raised when bootstrap cannot proceed safely."""


@dataclass(frozen=True)
class BootstrapResult:
    status: str  # "created" | "up_to_date" | "stale" | "unversioned_existing"
    source: str
    target: str
    staged_version: str
    installed_version: str | None
    message: str


def default_source_dir(env: dict[str, str] | None = None) -> Path:
    mapping = os.environ if env is None else env
    shared = (mapping.get("OMOP_ETL_DATA_DIR") or "/data/omop/etl-source").strip()
    return Path(shared) / DEFAULT_SUBDIR


def _should_skip(name: str) -> bool:
    if name in IGNORED_NAMES:
        return True
    if any(name.startswith(p) for p in IGNORED_PREFIXES):
        return True
    if any(name.endswith(s) for s in IGNORED_SUFFIXES):
        return True
    return False


def _validate_every_ancestor_no_symlink(path: Path) -> None:
    """Validate every component from filesystem root down to path has no symlink."""
    if not path.is_absolute():
        raise BootstrapError(f"Expected absolute path for symlink check: {path}")
    cur = Path(path.anchor)
    for part in path.parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            # Non-existent tail components are checked later; existing ancestors were verified.
            return
        except OSError as exc:
            raise BootstrapError(f"Cannot inspect path {cur}: {exc.strerror or exc}") from None
        if stat.S_ISLNK(st.st_mode):
            raise BootstrapError(f"Refusing symlink path component: {cur}")


def _validate_no_symlink_components(path: Path, stop_at: Path | None = None) -> None:
    """Ensure neither path nor any component down to stop_at is a symlink."""
    if stop_at is None:
        _validate_every_ancestor_no_symlink(path)
        return
    cur = path
    visited: set[Path] = set()
    while cur not in visited:
        visited.add(cur)
        try:
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise BootstrapError(f"Refusing symlink path: {cur}")
        except FileNotFoundError:
            pass
        if cur == stop_at:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _open_dir_nofollow(path: Path, *, dir_fd: int | None = None) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(
            str(path) if dir_fd is None else os.fspath(path),
            flags,
            dir_fd=dir_fd,
        )
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BootstrapError(f"Refusing symlink directory: {path}") from None
        if exc.errno == errno.ENOTDIR:
            raise BootstrapError(f"Path is not a directory: {path}") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise BootstrapError(f"Path is not a directory: {path}")
        return fd
    except Exception:
        os.close(fd)
        raise


def _read_regular_file_nofollow(
    name: str | Path,
    *,
    dir_fd: int | None = None,
    max_bytes: int | None = None,
    label: str | None = None,
) -> bytes:
    """Open a regular file without following symlinks or blocking on FIFOs."""
    display = label or str(name)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(os.fspath(name), flags, dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BootstrapError(f"Refusing symlink file: {display}") from None
        if exc.errno == errno.ENXIO:
            raise BootstrapError(f"Refusing non-regular file (FIFO/device): {display}") from None
        raise BootstrapError(f"Cannot open {display}: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BootstrapError(f"Refusing non-regular file: {display}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _COPY_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise BootstrapError(f"File exceeds size limit ({max_bytes} bytes): {display}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_version(directory: Path) -> str | None:
    try:
        dir_fd = _open_dir_nofollow(directory)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BootstrapError(
            f"Cannot open directory {directory}: {exc.strerror or exc}"
        ) from None
    try:
        try:
            raw_bytes = _read_regular_file_nofollow(
                VERSION_FILE,
                dir_fd=dir_fd,
                max_bytes=_MAX_VERSION_BYTES,
                label=str(directory / VERSION_FILE),
            )
        except FileNotFoundError:
            return None
    finally:
        os.close(dir_fd)

    try:
        raw = raw_bytes.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise BootstrapError(f"Invalid UTF-8 in {VERSION_FILE} under {directory}") from None
    if not raw or "\n" in raw or "\r" in raw:
        raise BootstrapError(f"Invalid {VERSION_FILE} in {directory}")
    return raw


def _resolve_target(home: Path, target_arg: str) -> Path:
    if not target_arg or not target_arg.strip():
        raise BootstrapError("Target path must not be empty")
    raw = target_arg.strip()
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise BootstrapError("Target path contains illegal control characters")

    home_abs = Path(os.path.abspath(str(home)))
    home_resolved = home_abs.resolve()
    if not home_resolved.is_dir():
        raise BootstrapError(f"Home directory does not exist: {home_resolved}")

    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = home_resolved / candidate

    if ".." in candidate.parts:
        raise BootstrapError(f"Refusing path traversal in target: {raw!r}")

    normalized = Path(os.path.normpath(str(candidate)))
    if normalized == home_resolved or not normalized.is_relative_to(home_resolved):
        raise BootstrapError(
            f"Target {normalized} must be a subdirectory inside HOME ({home_resolved})"
        )
    _validate_no_symlink_components(normalized, stop_at=home_resolved)
    return normalized


def _validate_source(source: Path) -> Path:
    if ".." in source.parts:
        raise BootstrapError(f"Refusing path traversal in source: {source}")
    source_abs = Path(os.path.abspath(str(source)))
    _validate_every_ancestor_no_symlink(source_abs)

    if not os.path.lexists(source_abs):
        raise BootstrapError(
            f"Shared workshop directory not found: {source_abs}. "
            "Check OMOP_ETL_DATA_DIR or ask your instructor to stage workshop-cdm55."
        )
    try:
        dir_fd = _open_dir_nofollow(source_abs)
    except OSError as exc:
        raise BootstrapError(
            f"Workshop source is not readable: {source_abs} ({exc.strerror or exc})"
        ) from None
    try:
        try:
            _read_regular_file_nofollow(
                "Start here.ipynb",
                dir_fd=dir_fd,
                max_bytes=10 * 1024 * 1024,
                label=str(source_abs / "Start here.ipynb"),
            )
        except FileNotFoundError:
            raise BootstrapError(
                f"Workshop source {source_abs} is incomplete (missing 'Start here.ipynb')"
            ) from None
    finally:
        os.close(dir_fd)

    return source_abs


def _copy_file_nofollow(src_dir_fd: int, name: str, dst_path: Path, src_label: str) -> None:
    """Copy one regular file using dir_fd + O_NOFOLLOW|O_NONBLOCK + fstat."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        in_fd = os.open(name, flags, dir_fd=src_dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BootstrapError(f"Refusing symlink inside workshop source: {src_label}") from None
        if exc.errno == errno.ENXIO:
            raise BootstrapError(
                f"Refusing non-regular file inside workshop source: {src_label}"
            ) from None
        raise BootstrapError(
            f"Failed reading workshop source file {src_label}: {exc.strerror or exc}"
        ) from None

    try:
        st = os.fstat(in_fd)
        if not stat.S_ISREG(st.st_mode):
            raise BootstrapError(
                f"Refusing non-regular file inside workshop source: {src_label}"
            )
        mode = 0o700 if (st.st_mode & stat.S_IXUSR) else 0o600
        out_fd = os.open(
            str(dst_path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            mode,
        )
        try:
            while True:
                chunk = os.read(in_fd, _COPY_CHUNK_BYTES)
                if not chunk:
                    break
                view = memoryview(chunk)
                written = 0
                while written < len(view):
                    written += os.write(out_fd, view[written:])
            os.fchmod(out_fd, mode)
        finally:
            os.close(out_fd)
    finally:
        os.close(in_fd)


def _copy_tree_private(src: Path, dst: Path) -> None:
    """Copy src into dst strictly via dir_fd + O_NOFOLLOW, enforcing private perms."""
    os.mkdir(dst, 0o700)
    os.chmod(dst, 0o700)

    def _walk(src_fd: int, cur_src_path: Path, cur_dst: Path) -> None:
        names = sorted(os.listdir(src_fd))
        for name in names:
            if _should_skip(name):
                continue
            entry_label = str(cur_src_path / name)
            try:
                st = os.lstat(name, dir_fd=src_fd)
            except OSError as exc:
                raise BootstrapError(
                    f"Cannot inspect workshop source entry {entry_label}: {exc.strerror or exc}"
                ) from None
            if stat.S_ISLNK(st.st_mode):
                raise BootstrapError(
                    f"Refusing symlink inside workshop source: {entry_label}"
                )
            dst_path = cur_dst / name
            if stat.S_ISDIR(st.st_mode):
                child_fd = _open_dir_nofollow(Path(name), dir_fd=src_fd)
                try:
                    os.mkdir(dst_path, 0o700)
                    os.chmod(dst_path, 0o700)
                    _walk(child_fd, cur_src_path / name, dst_path)
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(st.st_mode):
                _copy_file_nofollow(src_fd, name, dst_path, entry_label)
            else:
                raise BootstrapError(
                    f"Refusing non-regular file in workshop source: {entry_label}"
                )

    root_fd = _open_dir_nofollow(src)
    try:
        _walk(root_fd, src, dst)
    finally:
        os.close(root_fd)


def _rename_noreplace(src: Path, dst: Path) -> None:
    """Atomically rename src to dst without replacing an existing destination.

    Uses Linux renameat2(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE) and
    fails closed if unavailable (never falling back to racy os.rename).
    """
    if not sys.platform.startswith("linux"):
        raise BootstrapError(
            "Atomic no-replace rename (renameat2 RENAME_NOREPLACE) requires Linux"
        )
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        fn = getattr(libc, "renameat2")
    except (OSError, AttributeError) as exc:
        raise BootstrapError(
            f"Atomic no-replace rename (renameat2) is unavailable: {exc}"
        ) from None
    fn.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    fn.restype = ctypes.c_int
    rc = fn(_AT_FDCWD, os.fsencode(src), _AT_FDCWD, os.fsencode(dst), _RENAME_NOREPLACE)
    if rc != 0:
        err = ctypes.get_errno()
        if err == errno.EEXIST:
            raise FileExistsError(err, os.strerror(err), str(dst))
        if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
            raise BootstrapError(
                f"Atomic no-replace rename (renameat2 RENAME_NOREPLACE) unsupported "
                f"on destination filesystem ({os.strerror(err)})"
            )
        raise OSError(err, os.strerror(err), str(dst))


def _acquire_home_lock(parent: Path) -> int:
    """Acquire an exclusive flock on a private regular lock file inside parent."""
    lock_path = parent / LOCK_FILE
    try:
        fd = os.open(
            str(lock_path),
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BootstrapError(f"Refusing symlink lock file: {lock_path}") from None
        raise BootstrapError(
            f"Cannot open bootstrap lock file {lock_path}: {exc.strerror or exc}"
        ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BootstrapError(f"Refusing non-regular lock file: {lock_path}")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except Exception:
        os.close(fd)
        raise


def _compare_existing(
    source: Path, target: Path, staged_version: str
) -> BootstrapResult:
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        raise BootstrapError(f"Target disappeared during inspection: {target}") from None
    if stat.S_ISLNK(st.st_mode):
        raise BootstrapError(f"Refusing existing symlink at target: {target}")
    if not stat.S_ISDIR(st.st_mode):
        raise BootstrapError(
            f"Target exists and is not a directory: {target} (refusing to overwrite)"
        )
    installed_version = read_version(target)
    if installed_version is None:
        return BootstrapResult(
            status="unversioned_existing",
            source=str(source),
            target=str(target),
            staged_version=staged_version,
            installed_version=None,
            message=(
                f"Existing copy at {target} has no {VERSION_FILE} marker "
                f"(staged version is {staged_version}). Kept untouched. "
                f"To get the latest files without losing work, run with a new folder name "
                f"(for example: --target omop-workshop-{staged_version})."
            ),
        )
    if installed_version == staged_version:
        return BootstrapResult(
            status="up_to_date",
            source=str(source),
            target=str(target),
            staged_version=staged_version,
            installed_version=installed_version,
            message=f"Existing copy at {target} is up to date (version {installed_version}).",
        )
    return BootstrapResult(
        status="stale",
        source=str(source),
        target=str(target),
        staged_version=staged_version,
        installed_version=installed_version,
        message=(
            f"Existing copy at {target} is at version {installed_version}, "
            f"which lags staged version {staged_version}. Kept untouched so no trainee "
            f"work is overwritten. To copy the newer version alongside it, run: "
            f"--target omop-workshop-{staged_version}"
        ),
    )


def bootstrap_workshop(
    *,
    source: Path | None = None,
    home: Path | None = None,
    target_name: str = DEFAULT_TARGET_NAME,
    env: dict[str, str] | None = None,
    _before_publish: Callable[[Path, Path], None] | None = None,
) -> BootstrapResult:
    """Atomically bootstrap a private workshop copy into $HOME, or inspect an existing copy."""
    resolved_home = home if home is not None else Path.home()
    resolved_source = _validate_source(
        source if source is not None else default_source_dir(env)
    )
    staged_version = read_version(resolved_source)
    if staged_version is None:
        raise BootstrapError(
            f"Staged workshop {resolved_source} is missing {VERSION_FILE}"
        )

    target = _resolve_target(resolved_home, target_name)
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _validate_no_symlink_components(parent, stop_at=resolved_home.resolve())

    # Never mutate process-wide os.umask(); every created directory, file, and lock
    # uses explicit restrictive modes (0o700 / 0o600) + fchmod/chmod.
    lock_fd: int | None = None
    staging_parent: Path | None = None
    try:
        lock_fd = _acquire_home_lock(parent)
        if os.path.lexists(target):
            return _compare_existing(resolved_source, target, staged_version)

        staging_parent = Path(
            tempfile.mkdtemp(prefix=".omop-workshop-tmp-", dir=str(parent))
        )
        os.chmod(staging_parent, 0o700)
        staged_copy = staging_parent / "copy"
        _copy_tree_private(resolved_source, staged_copy)

        if _before_publish is not None:
            _before_publish(staged_copy, target)

        try:
            _rename_noreplace(staged_copy, target)
        except FileExistsError:
            return _compare_existing(resolved_source, target, staged_version)
        except OSError as exc:
            raise BootstrapError(
                f"Atomic no-replace publish into {target} failed: {exc.strerror or exc}"
            ) from None
    finally:
        if staging_parent is not None and staging_parent.exists():
            shutil.rmtree(staging_parent, ignore_errors=True)
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)

    return BootstrapResult(
        status="created",
        source=str(resolved_source),
        target=str(target),
        staged_version=staged_version,
        installed_version=staged_version,
        message=(
            f"Created private workshop copy at {target} (version {staged_version}, mode 0700)."
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Atomically copy the OMOP CDM 5.5 workshop into a private folder in $HOME "
            "without overwriting existing work."
        )
    )
    p.add_argument(
        "--source",
        default=None,
        help="Path to staged workshop directory (default: $OMOP_ETL_DATA_DIR/workshop-cdm55)",
    )
    p.add_argument(
        "--target",
        default=DEFAULT_TARGET_NAME,
        help=f"Target folder name or path inside $HOME (default: {DEFAULT_TARGET_NAME})",
    )
    p.add_argument(
        "--fail-if-stale",
        action="store_true",
        help="Exit non-zero if an existing copy's WORKSHOP_VERSION lags or is missing",
    )
    p.add_argument("--json", dest="as_json", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = bootstrap_workshop(
            source=Path(args.source) if args.source else None,
            target_name=args.target,
        )
    except BootstrapError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(asdict(result), indent=2))
    else:
        print(result.message)

    if args.fail_if_stale and result.status in ("stale", "unversioned_existing"):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
