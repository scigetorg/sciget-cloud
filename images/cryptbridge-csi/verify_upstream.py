#!/usr/bin/env python3
"""Prove that src/ is the CryptBridge CSI source at the audited upstream commit.

Fetches that one commit from GitHub and compares every file of src/, as committed
at HEAD, with it by git blob ID and file mode, in both directions. Git names a
commit by the hash of its content, so the commit ID below is all a reviewer has
to trust. src/ on disk, which the image is built from, must equal src/ at HEAD:
commit a change before you run this.

A path we change on purpose is listed in DEVIATIONS. The check fails on a
difference that is not listed, and on a listed path that does not differ. It
covers no difference between HEAD and the disk.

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

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def git(repo: Path | str, *args: str, isolated: bool = False) -> str:
    """Run git in a directory. Isolated, it also ignores the caller's settings."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    if isolated:
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    result = subprocess.run(
        ["git", "-C", str(repo), *args], env=env, check=True, stdout=subprocess.PIPE, timeout=120
    )
    return os.fsdecode(result.stdout)


def git_tree(repo: Path | str, treeish: str) -> Tree:
    """List every entry of a git tree but the directories that hold something.

    A submodule is an entry of mode 160000. An empty directory, which only a
    hand-made tree can hold, is one of mode 040000. No checkout has either on
    disk, so neither can pass, declared or not.
    """
    tree: Tree = {}
    for entry in git(repo, "ls-tree", "-r", "-t", "-z", "--full-tree", treeish).split("\0")[:-1]:
        meta, path = entry.split("\t", 1)
        mode, kind, object_id = meta.split()
        if kind != "tree" or object_id == EMPTY_TREE:
            tree[path] = (mode, object_id)
    return tree


def hidden_entry_problems(repo: Path, tree_id: str) -> list[str]:
    """Every directory that is not the tree its listing describes.

    ls-tree shows a file mode such as 100664 as 100644. Hashing what it shows
    gives another ID than the one git stored.
    """
    listed, content = {"": tree_id}, {"": b""}
    for entry in git(repo, "ls-tree", "-r", "-t", "-z", "--full-tree", tree_id).split("\0")[:-1]:
        meta, path = entry.split("\t", 1)
        mode, kind, object_id = meta.split()
        if kind == "tree":
            listed[path], content[path] = object_id, b""
        parent, _, name = path.rpartition("/")
        content[parent] += os.fsencode(f"{mode.lstrip('0')} {name}\0") + bytes.fromhex(object_id)
    return [
        f"tree ID does not match its listing: {path or '.'}"
        for path, data in content.items()
        if hashlib.sha1(b"tree %d\0" % len(data) + data).hexdigest() != listed[path]
    ]


def committed_tree(root: Path) -> tuple[str, Tree] | None:
    """Tree ID and files at HEAD, or None if HEAD has no directory there."""
    entry = git(root.parent, "ls-tree", "-z", "HEAD", "--", root.name)
    mode, _kind, tree_id = entry.split("\t")[0].split() if entry else ("", "", "")
    return (tree_id, git_tree(root.parent, tree_id)) if mode == "040000" else None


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


def upstream_tree(url: str, commit: str) -> tuple[str, Tree]:
    """Tree ID and files of one commit, fetched into a throwaway repository."""
    with tempfile.TemporaryDirectory(prefix="cryptbridge-upstream.") as repo:
        git(repo, "init", "--quiet", "--bare", isolated=True)
        # The caller's git settings could redirect the URL.
        git(repo, "fetch", "--quiet", "--depth=1", url, commit, isolated=True)
        return git(repo, "rev-parse", f"{commit}^{{tree}}").strip(), git_tree(repo, commit)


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


def checkout_problems(committed: Tree, disk: Tree) -> list[str]:
    """Every way the files on disk are not the committed ones."""
    found = []
    for path in sorted(committed.keys() | disk.keys()):
        if path not in disk:
            found.append(f"committed but not on disk: {path}")
        elif path not in committed:
            found.append(f"on disk but not committed: {path}")
        elif committed[path] != disk[path]:
            found.append(f"differs from its commit on disk: {path}")
    return found


def main() -> int:
    source = committed_tree(SOURCE)
    if source is None:
        print(f"not a directory in the commit: {SOURCE.name}")
        return 1
    if SOURCE.is_symlink() or not SOURCE.is_dir():
        print(f"not a directory on disk: {SOURCE.name}")
        return 1
    committed_id, committed = source
    declared = read_deviations(DEVIATIONS.read_text())
    upstream_id, upstream = upstream_tree(UPSTREAM_URL, UPSTREAM_COMMIT)
    if not upstream:
        print("ERROR: the upstream commit lists no files", file=sys.stderr)
        return 1
    found = problems(upstream, committed, declared) + checkout_problems(committed, local_tree(SOURCE))
    # The lists above explain a difference. The tree ID also covers what they miss.
    if declared:
        found += hidden_entry_problems(SOURCE.parent, committed_id)
    elif not found and committed_id != upstream_id:
        found.append(f"tree ID differs: {committed_id}, upstream {upstream_id}")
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
