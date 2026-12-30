"""Test the upstream comparison offline, against local git repositories."""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import verify_upstream


def git(repo, *args, stdin=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    config = ("-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "core.autocrlf=false")
    return subprocess.run(
        ["git", "-C", str(repo), *config, *args], env=env, check=True, capture_output=True, text=True, input=stdin
    ).stdout


def commit_all(repo):
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "--allow-empty", "-m", "change")


class VerifyUpstreamTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.upstream, self.repo = Path(tmp.name, "upstream"), Path(tmp.name, "repo")
        self.package = self.repo / "images/driver"
        self.ours, self.deviations = self.package / "src", self.package / "DEVIATIONS"

        for root in (self.upstream, self.ours):
            (root / "cmd").mkdir(parents=True)
            (root / "cmd/main.go").write_bytes(b"package main\n")
            (root / "crlf.txt").write_bytes(b"one\r\ntwo\r\n")
            (root / "na\u00efve name.txt").write_bytes(b"")
            (root / "run.sh").write_bytes(b"#!/bin/sh\n")
            (root / "run.sh").chmod(0o755)
            (root / "link").symlink_to("run.sh")
            (root / "utf8.txt").write_bytes("caf\u00e9\n".encode())
        self.deviations.write_text("# nothing declared\n\n")
        for repo in (self.upstream, self.repo):
            git(repo, "init", "--quiet")
            commit_all(repo)
        self.commit = git(self.upstream, "rev-parse", "HEAD").strip()

    def verify(self, commit=True, **override):
        """Commit the current state, unless told not to, and run the check."""
        if commit:
            commit_all(self.repo)
        settings = {
            "UPSTREAM_URL": self.upstream.as_uri(),
            "UPSTREAM_COMMIT": self.commit,
            "SOURCE": self.ours,
            "DEVIATIONS": self.deviations,
        } | override
        out = io.StringIO()
        with (
            mock.patch.multiple(verify_upstream, **settings),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = verify_upstream.main()
        return code, out.getvalue().splitlines()

    def test_identical_tree_passes(self):
        code, lines = self.verify()
        self.assertEqual(code, 0, lines)
        self.assertIn("6 upstream files", lines[0])

    def test_reports_changed_extra_and_missing_files(self):
        (self.ours / "cmd/main.go").write_bytes(b"package main \n")
        (self.ours / "crlf.txt").write_bytes(b"one\ntwo\n")
        (self.ours / "link").unlink()
        (self.ours / "cmd/new.go").write_bytes(b"")
        self.assertEqual(
            self.verify(),
            (
                1,
                [
                    "differs (content): cmd/main.go",
                    "extra: cmd/new.go",
                    "differs (content): crlf.txt",
                    "missing: link",
                ],
            ),
        )

    def test_reports_a_changed_mode(self):
        (self.ours / "run.sh").chmod(0o644)
        self.assertEqual(self.verify(), (1, ["differs (mode 100755 -> 100644): run.sh"]))

    def test_reports_a_symlink_replaced_by_a_copy_of_its_target(self):
        (self.ours / "link").unlink()
        (self.ours / "link").write_bytes(b"#!/bin/sh\n")
        self.assertEqual(self.verify(), (1, ["differs (content): link"]))

    def test_reports_a_submodule_even_if_declared(self):
        git(self.repo, "update-index", "--add", "--cacheinfo", f"160000,{self.commit},images/driver/src/module")
        git(self.repo, "commit", "--quiet", "-m", "gitlink")
        (self.ours / "module").mkdir()
        self.assertEqual(
            self.verify(commit=False), (1, ["extra: module", "committed but not on disk: module"])
        )

        self.deviations.write_text("module\n")
        git(self.repo, "commit", "--quiet", "-m", "declared", "images/driver/DEVIATIONS")
        self.assertEqual(self.verify(commit=False), (1, ["committed but not on disk: module"]))

    def commit_source_entries(self, change):
        """Commit src/ with its tree entries rewritten, as no checkout or index can."""
        for path in ("images/driver/src", "images/driver", "images", ""):
            entries = git(self.repo, "ls-tree", f"HEAD:{path}")
            if path == "images/driver/src":
                entries = change(entries)
            else:
                entries = entries.replace(old, new)
            old = git(self.repo, "rev-parse", f"HEAD:{path}").strip()
            new = git(self.repo, "mktree", stdin=entries).strip()
        commit = git(self.repo, "commit-tree", "-p", "HEAD", "-m", "rewritten", new).strip()
        git(self.repo, "reset", "--quiet", "--hard", commit)
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")

    def test_reports_an_empty_subtree_even_if_declared(self):
        empty = git(self.repo, "mktree", stdin="").strip()
        self.commit_source_entries(lambda entries: entries + f"040000 tree {empty}\tempty\n")
        self.assertEqual(
            self.verify(commit=False), (1, ["extra: empty", "committed but not on disk: empty"])
        )

        self.deviations.write_text("empty\n")
        self.assertEqual(self.verify(commit=False), (1, ["committed but not on disk: empty"]))

    def test_reports_a_tree_that_lists_the_same_files_under_another_id(self):
        self.commit_source_entries(lambda entries: entries.replace("100644 blob", "100664 blob"))
        code, lines = self.verify(commit=False)
        self.assertEqual(code, 1, lines)
        self.assertRegex("\n".join(lines), r"^tree ID differs: [0-9a-f]{40}, upstream [0-9a-f]{40}$")

    def test_a_declaration_does_not_cover_a_mode_that_git_lists_as_another(self):
        (self.ours / "crlf.txt").write_bytes(b"patched\n")
        self.deviations.write_text("crlf.txt\n")
        commit_all(self.repo)

        def group_writable(entries):
            return entries.replace("100644 blob", "100664 blob")

        def change(entries):
            old = git(self.repo, "rev-parse", "HEAD:images/driver/src/cmd").strip()
            nested = group_writable(git(self.repo, "ls-tree", old))
            return group_writable(entries).replace(old, git(self.repo, "mktree", stdin=nested).strip())

        self.commit_source_entries(change)
        self.assertEqual(
            self.verify(commit=False),
            (1, ["tree ID does not match its listing: .", "tree ID does not match its listing: cmd"]),
        )

    def test_reports_a_source_directory_that_is_a_symlink(self):
        self.ours.rename(self.package / "elsewhere")
        self.ours.symlink_to("elsewhere")
        self.assertEqual(self.verify(), (1, ["not a directory in the commit: src"]))

    def test_reports_an_uncommitted_symlink_as_source_directory(self):
        self.ours.rename(self.package / "elsewhere")
        self.ours.symlink_to("elsewhere")
        self.assertEqual(self.verify(commit=False), (1, ["not a directory on disk: src"]))

    def test_reports_a_blob_that_the_checkout_transforms_back(self):
        (self.package / ".gitattributes").write_text("src/utf8.txt working-tree-encoding=ISO-8859-1\n")
        (self.ours / "utf8.txt").touch()
        git(self.repo, "add", "--renormalize", "images/driver")
        code, lines = self.verify()
        self.assertEqual((self.ours / "utf8.txt").read_bytes(), "caf\u00e9\n".encode())
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")
        self.assertEqual(
            (code, lines), (1, ["differs (content): utf8.txt", "differs from its commit on disk: utf8.txt"])
        )

    def test_reports_uncommitted_files_even_if_ignored_or_declared(self):
        self.deviations.write_text(".gitignore\ncmd/main.go\n")
        (self.ours / ".gitignore").write_text("*.o\n")
        (self.ours / "cmd/main.go").write_bytes(b"package main // patched\n")
        (self.ours / "cmd/main.o").write_bytes(b"")
        commit_all(self.repo)
        (self.ours / "cmd/main.go").write_bytes(b"package main // edited again\n")
        self.assertEqual(
            self.verify(commit=False),
            (1, ["differs from its commit on disk: cmd/main.go", "on disk but not committed: cmd/main.o"]),
        )

    def test_declared_deviations_pass(self):
        (self.ours / "cmd/main.go").write_bytes(b"package main // patched\n")
        (self.ours / "cmd/new.go").write_bytes(b"")
        (self.ours / "link").unlink()
        self.deviations.write_text("# patch 1\ncmd/main.go\ncmd/new.go\n\nlink\n")
        code, lines = self.verify()
        self.assertEqual(code, 0, lines)

    def test_a_declaration_does_not_cover_other_files(self):
        (self.ours / "cmd/main.go").write_bytes(b"package main // patched\n")
        self.deviations.write_text("cmd\n")
        self.assertEqual(
            self.verify(),
            (1, ["declared in DEVIATIONS but does not differ: cmd", "differs (content): cmd/main.go"]),
        )

    def test_a_declared_file_that_does_not_differ_fails(self):
        self.deviations.write_text("cmd/main.go\nno-such-file\n")
        self.assertEqual(
            self.verify(),
            (
                1,
                [
                    "declared in DEVIATIONS but does not differ: cmd/main.go",
                    "declared in DEVIATIONS but does not differ: no-such-file",
                ],
            ),
        )

    def test_an_unknown_commit_fails(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.verify(UPSTREAM_COMMIT="0" * 40)


if __name__ == "__main__":
    unittest.main()
