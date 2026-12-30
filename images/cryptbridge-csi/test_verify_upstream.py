"""Test the upstream comparison offline, against a local git repository."""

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


class VerifyUpstreamTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.upstream, self.ours = Path(tmp.name, "upstream"), Path(tmp.name, "src")
        self.deviations = Path(tmp.name, "DEVIATIONS")
        self.deviations.write_text("# nothing declared\n\n")

        for root in (self.upstream, self.ours):
            (root / "cmd").mkdir(parents=True)
            (root / "cmd/main.go").write_bytes(b"package main\n")
            (root / "crlf.txt").write_bytes(b"one\r\ntwo\r\n")
            (root / "na\u00efve name.txt").write_bytes(b"")
            (root / "run.sh").write_bytes(b"#!/bin/sh\n")
            (root / "run.sh").chmod(0o755)
            (root / "link").symlink_to("run.sh")
        self.git("init", "--quiet")
        self.git("-c", "core.autocrlf=false", "add", "--all")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.org", "commit", "--quiet", "-m", "base")
        self.commit = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(
            ["git", "-C", str(self.upstream), *args], env=env, check=True, capture_output=True, text=True
        ).stdout

    def verify(self, **override):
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
        self.assertIn("5 upstream files", lines[0])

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

    def test_reports_files_that_git_would_ignore(self):
        (self.ours / ".gitignore").write_text("*.o\n")
        (self.ours / "cmd/main.o").write_bytes(b"")
        self.assertEqual(self.verify(), (1, ["extra: .gitignore", "extra: cmd/main.o"]))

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
