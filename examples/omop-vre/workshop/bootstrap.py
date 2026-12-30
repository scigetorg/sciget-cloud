#!/usr/bin/env python3
"""Atomic, private, version-aware bootstrap for the OMOP CDM 5.5 workshop.

Copies the staged read-only workshop directory into a private folder inside
``$HOME`` (default: ``~/omop-workshop``) using ``umask 077``, a private temp
directory in ``$HOME``, and atomic ``os.rename``.

Safety properties:
  - Never overwrites an existing trainee folder.
  - Compares ``WORKSHOP_VERSION`` between an existing copy and the staged
    source and reports cleanly when the existing copy lags.
  - Rejects symlinks (in source or target paths) and path traversal outside
    ``$HOME``.
  - Handles a missing shared directory cleanly with actionable guidance.
  - Uses only the Python standard library.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import errno
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

DEFAULT_SUBDIR = "workshop-cdm55"
DEFAULT_TARGET_NAME = "omop-workshop"
VERSION_FILE = "WORKSHOP_VERSION"

# Files/directories excluded when staging or copying a clean workshop tree.
IGNORED_NAMES = frozenset(
    {
        "__pycache__",
        ".ipynb_checkpoints",
        "study-output",
        "target",
        "logs",
    }
)
IGNORED_PREFIXES = ("override-check-", ".omop-workshop-tmp-")
IGNORED_SUFFIXES = (".duckdb", ".duckdb.wal", ".duckdb.tmp", ".pyc")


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


def read_version(directory: Path) -> str | None:
    path = directory / VERSION_FILE
    if path.is_symlink():
        raise BootstrapError(f"Refusing symlink version marker: {path}")
    if not path.is_file():
        return None
    raw = path.read_text(encoding="utf-8").strip()
    if not raw or "\n" in raw or "\r" in raw:
        raise BootstrapError(f"Invalid {VERSION_FILE} in {directory}")
    return raw


def _should_skip(name: str) -> bool:
    if name in IGNORED_NAMES:
        return True
    if any(name.startswith(p) for p in IGNORED_PREFIXES):
        return True
    if any(name.endswith(s) for s in IGNORED_SUFFIXES):
        return True
    return False


def _validate_no_symlink_components(path: Path, stop_at: Path | None = None) -> None:
    """Ensure neither path nor any component down to stop_at is a symlink."""
    cur = path
    visited: set[Path] = set()
    while cur not in visited:
        visited.add(cur)
        if os.path.islink(cur):
            raise BootstrapError(f"Refusing symlink path: {cur}")
        if stop_at is not None and cur == stop_at:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _resolve_target(home: Path, target_arg: str) -> Path:
    if not target_arg or not target_arg.strip():
        raise BootstrapError("Target path must not be empty")
    raw = target_arg.strip()
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise BootstrapError("Target path contains illegal control characters")

    home_raw = Path(os.path.abspath(str(home)))
    if os.path.islink(home_raw):
        home_resolved = home_raw.resolve()
    else:
        home_resolved = home_raw
    if not home_resolved.is_dir():
        raise BootstrapError(f"Home directory does not exist: {home_resolved}")

    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = home_resolved / candidate

    # Reject explicit traversal segments before normalization.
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
    if os.path.islink(source):
        raise BootstrapError(f"Refusing symlink source directory: {source}")
    if not source.exists():
        raise BootstrapError(
            f"Shared workshop directory not found: {source}. "
            "Check OMOP_ETL_DATA_DIR or ask your instructor to stage workshop-cdm55."
        )
    if not source.is_dir():
        raise BootstrapError(f"Workshop source is not a directory: {source}")
    if not os.access(source, os.R_OK | os.X_OK):
        raise BootstrapError(f"Workshop source is not readable: {source}")
    resolved = source.resolve()
    if not (resolved / "Start here.ipynb").is_file():
        raise BootstrapError(
            f"Workshop source {resolved} is incomplete (missing 'Start here.ipynb')"
        )
    return resolved


def _copy_tree_private(src: Path, dst: Path) -> None:
    """Copy src into dst strictly rejecting symlinks and enforcing private perms."""
    os.mkdir(dst, 0o700)
    os.chmod(dst, 0o700)

    def _walk(cur_src: Path, cur_dst: Path) -> None:
        with os.scandir(cur_src) as entries:
            for entry in sorted(entries, key=lambda e: e.name):
                if _should_skip(entry.name):
                    continue
                if entry.is_symlink():
                    raise BootstrapError(
                        f"Refusing symlink inside workshop source: {entry.path}"
                    )
                st = entry.stat(follow_symlinks=False)
                dst_path = cur_dst / entry.name
                if stat.S_ISDIR(st.st_mode):
                    os.mkdir(dst_path, 0o700)
                    os.chmod(dst_path, 0o700)
                    _walk(Path(entry.path), dst_path)
                elif stat.S_ISREG(st.st_mode):
                    shutil.copyfile(entry.path, dst_path, follow_symlinks=False)
                    mode = 0o700 if (st.st_mode & stat.S_IXUSR) else 0o600
                    os.chmod(dst_path, mode)
                else:
                    raise BootstrapError(
                        f"Refusing non-regular file in workshop source: {entry.path}"
                    )

    _walk(src, dst)


def _compare_existing(
    source: Path, target: Path, staged_version: str
) -> BootstrapResult:
    if os.path.islink(target):
        raise BootstrapError(f"Refusing existing symlink at target: {target}")
    if not target.is_dir():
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
    if os.path.lexists(target):
        return _compare_existing(resolved_source, target, staged_version)

    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _validate_no_symlink_components(parent, stop_at=resolved_home.resolve())

    old_umask = os.umask(0o077)
    staging_parent: Path | None = None
    try:
        staging_parent = Path(
            tempfile.mkdtemp(prefix=".omop-workshop-tmp-", dir=str(parent))
        )
        os.chmod(staging_parent, 0o700)
        staged_copy = staging_parent / "copy"
        _copy_tree_private(resolved_source, staged_copy)
        try:
            os.rename(staged_copy, target)
        except OSError as exc:
            if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                return _compare_existing(resolved_source, target, staged_version)
            raise BootstrapError(
                f"Atomic rename into {target} failed: {exc.strerror or exc}"
            ) from None
    finally:
        os.umask(old_umask)
        if staging_parent is not None and staging_parent.exists():
            shutil.rmtree(staging_parent, ignore_errors=True)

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
