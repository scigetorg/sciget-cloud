#!/usr/bin/env python3
"""Prove that src/ is the CryptBridge CSI source at the audited upstream commit.

Fetches that one commit from GitHub and compares every file in src/ with it by
git blob ID and file mode, in both directions. Git names a commit by the hash of
its content, so the commit ID below is all a reviewer has to trust.

A path we change on purpose is listed in DEVIATIONS. The check fails on a
difference that is not listed, and on a listed path that does not differ.

Needs git, Python 3.10+ and network. Runs nothing from the fetched source.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

UPSTREAM_URL = "https://github.com/cryptbridge-csi/cryptbridge-csi"
UPSTREAM_COMMIT = "c0b3e12c2359f05d762b8b294258a3405a2f235e"

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "src"
DEVIATIONS = HERE / "DEVIATIONS"

# Path relative to the tree -> (git file mode, git blob ID).
Tree = dict[str, tuple[str, str]]


def local_tree(root: Path) -> Tree:
    """Read a directory from disk as git would store it, ignoring no file."""
    tree: Tree = {}
    for path in root.rglob("*"):
        if path.is_symlink():
            mode, data = "120000", os.fsencode(os.readlink(path))
        elif path.is_dir():
            continue
        else:
            mode = "100755" if path.stat().st_mode & 0o100 else "100644"
            data = path.read_bytes()
        blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
        tree[path.relative_to(root).as_posix()] = (mode, blob)
    return tree


def upstream_tree(url: str, commit: str) -> Tree:
    """Fetch one commit into a throwaway repository and list its files."""
    # Ignore the caller's git configuration and repository, which could
    # redirect the URL.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}

    with tempfile.TemporaryDirectory(prefix="cryptbridge-upstream.") as repo:

        def git(*args: str) -> str:
            result = subprocess.run(
                ["git", "-C", repo, *args], env=env, check=True, stdout=subprocess.PIPE, timeout=120
            )
            return os.fsdecode(result.stdout)

        git("init", "--quiet", "--bare")
        git("fetch", "--quiet", "--depth=1", url, commit)
        listing = git("ls-tree", "-r", "-z", "--full-tree", commit)

    tree: Tree = {}
    for entry in listing.split("\0")[:-1]:
        meta, path = entry.split("\t", 1)
        mode, _kind, blob = meta.split()
        tree[path] = (mode, blob)
    return tree


def read_deviations(text: str) -> set[str]:
    """One path per line, relative to src/. Blank lines and # comments are skipped."""
    lines = (line.strip() for line in text.splitlines())
    return {line for line in lines if line and not line.startswith("#")}


def problems(upstream: Tree, ours: Tree, declared: set[str]) -> list[str]:
    """Every undeclared difference, and every declaration without a difference."""
    found = []
    for path in sorted(upstream.keys() | ours.keys() | declared):
        if upstream.get(path) == ours.get(path):
            if path in declared:
                found.append(f"declared in DEVIATIONS but does not differ: {path}")
        elif path in declared:
            continue
        elif path not in ours:
            found.append(f"missing: {path}")
        elif path not in upstream:
            found.append(f"extra: {path}")
        else:
            (old_mode, old_blob), (new_mode, new_blob) = upstream[path], ours[path]
            what = "content" if old_blob != new_blob else f"mode {old_mode} -> {new_mode}"
            found.append(f"differs ({what}): {path}")
    return found


def main() -> int:
    declared = read_deviations(DEVIATIONS.read_text())
    upstream = upstream_tree(UPSTREAM_URL, UPSTREAM_COMMIT)
    if not upstream:
        print("ERROR: the upstream commit lists no files", file=sys.stderr)
        return 1
    found = problems(upstream, local_tree(SOURCE), declared)
    for line in found:
        print(line)
    if found:
        print(f"ERROR: {len(found)} problem(s) against {UPSTREAM_URL} at {UPSTREAM_COMMIT}", file=sys.stderr)
        return 1
    print(
        f"OK: {len(upstream)} upstream files at {UPSTREAM_COMMIT}, "
        f"{len(declared)} declared deviation(s), no other difference"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
