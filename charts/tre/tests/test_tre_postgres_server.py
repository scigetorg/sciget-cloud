"""files/postgres/server.sh: no query may run once the audit volume is nearly full.

The commands it calls are fakes here. verify_postgres.py fills a real volume.
"""
import os
import pathlib
import resource
import signal
import struct
import subprocess
import tempfile
import time
import unittest

import verify_postgres

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "files/postgres/server.sh"
FAKES = {
    "du": '#!/usr/bin/env bash\n[ -e "$STATE/du-hangs" ] && exec sleep 15 2>/dev/null\necho >> "$STATE/looks"\nfor file in "${@:2}"; do [ -e "$file" ] || exit 1; done\ncat "$STATE/catalogs" 2>/dev/null && [ ! -e "$STATE/du-fails" ]; status=$?\necho du >> "$STATE/steps"\nexit $status\n',
    # Something can happen while the script sleeps.
    "sleep": '#!/usr/bin/env bash\n[ ! -e "$STATE/while-asleep" ] || mv "$STATE/while-asleep" "$STATE/catalogs"\nexec /usr/bin/sleep "$@"\n',
    "pg_isready": '#!/usr/bin/env bash\n[ ! -e "$STATE/starting" ]\n',
    # Names the file that it was to run, and fails with that one for as long as the test wants.
    # The cleanup leaves 1 MiB, unless the test says what it does. "steps" has what is done, and "ran" what has begun.
    "psql": """#!/usr/bin/env bash
all="$*"; file=${all##*/}
echo "$file" >> "$STATE/ran"
[[ "$*" == *--set=ON_ERROR_STOP=1* ]] || exit 9
[ ! -e "$STATE/$file-fails" ] || { echo "ERROR: $file" >&2; exit 3; }
if [ -e "$STATE/$file-does" ]; then . "$STATE/$file-does"
elif [ "$file" = reclaim_catalogs.sql ]; then echo 1 > "$STATE/given-back"; mv "$STATE/given-back" "$STATE/catalogs"; fi
echo "$file" >> "$STATE/steps"
[ "$file" != end_sessions.sql ] || echo 2
""",
    "df": """#!/usr/bin/env bash
echo $$ > "$STATE/df_pid"
[ -e "$STATE/hang" ] && exec sleep 15 2>/dev/null
if [ -e "$STATE/hang_after_output" ]; then
  cat "$STATE/used"
  exec sleep 15 2>/dev/null
fi
if [ -e "$STATE/slow_df" ]; then
  read -r d1 d2 < "$STATE/slow_df"
  sleep "$d1"
  head -n 1 "$STATE/used"
  sleep "$d2"
  tail -n +2 "$STATE/used"
  echo x >> "$STATE/df_calls"
  exit 0
fi
cat "$STATE/used"
echo x >> "$STATE/df_calls"
""",
    # Reports each signal it receives; a stubborn one ignores the fast shutdown.
    # Not bash, which cannot trap a signal that its parent ignored.
    "postgres": """#!/usr/bin/env python3
import os, pathlib, resource, signal, sys, time
state = pathlib.Path(os.environ["STATE"])
def report(word):
    with open(state / "signals", "a") as file:
        file.write(word + "\\n")
def stop(number, frame):
    report(signal.Signals(number).name)
    if not (state / "stubborn").exists():
        sys.exit(0)
for number in (signal.SIGINT, signal.SIGTERM):
    signal.signal(number, stop)
(state / "core_limit").write_text(f"{resource.getrlimit(resource.RLIMIT_CORE)}\\n")
report("started")
for _ in range(400):
    if (state / "crash").exists():
        sys.exit(7)
    if (state / "stderr").exists():
        print((state / "stderr").read_text(), file=sys.stderr, flush=True)
        (state / "stderr").unlink()
    time.sleep(0.05)
""",
}


class ServerTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.remove, scratch)
        self.state = pathlib.Path(scratch.name)
        self.audit = self.state / "audit"
        self.audit.mkdir()
        # The files of the catalogs, under the names that the map has.
        (self.state / "global").mkdir()
        oids = [int(line.split()[0]) for line in (SCRIPT.parent / "session_catalogs").read_text().splitlines()]
        for oid in oids:
            (self.state / f"global/{oid + 1}").touch()
        self.map = struct.pack(f"=2I{2 * len(oids)}I", 5842711, len(oids), *(n for oid in oids for n in (oid, oid + 1)))
        (self.state / "global/pg_filenode.map").write_bytes(self.map)
        # As the bootstrap leaves it.
        (self.state / "tre-catalog-base").write_text("1\n")
        # The same script, with directories that exist here and more looks at the catalogs.
        self.script = self.state / "server.sh"
        self.script.write_text(SCRIPT.read_text().replace("audit=/var/log/tre-audit\n", f"audit={self.audit}\n")
                               .replace("catalog_base=/var/lib/postgresql/data/", f"catalog_base={self.state}/")
                               .replace("cluster=/var/lib/postgresql/data/pgdata\n", f"cluster={self.state}\n")
                               .replace("scripts=/opt/tre-postgres\n", f"scripts={SCRIPT.parent}\n")
                               .replace("while sleep 1 ", "while sleep 0.1 "))
        for name, body in FAKES.items():
            command = self.state / name
            command.write_text(body)
            command.chmod(0o755)
        self.fill(10)

    def remove(self, scratch):
        """A command that the script had begun can outlive it for a moment, and still write here."""
        for _ in range(100):
            try:
                return scratch.cleanup()
            except OSError:
                time.sleep(0.1)
        scratch.cleanup()

    def fill(self, percent):
        (self.state / "next").write_text(f"Use%\n {percent}%\n" if percent is not None else "")
        (self.state / "next").rename(self.state / "used")

    def signals(self):
        path = self.state / "signals"
        return path.read_text().split() if path.exists() else []

    def run_script(self, preexec_fn=None):
        return subprocess.Popen(
            ["bash", str(self.script)],
            env={"PATH": f"{self.state}:/usr/bin:/bin", "STATE": str(self.state)},
            stderr=subprocess.PIPE, text=True, preexec_fn=preexec_fn,
        )  # fmt: skip

    def finish(self, process, timeout=6):
        try:
            _, errors = process.communicate(timeout=timeout)
        finally:
            process.kill()
        return process.returncode, errors

    def start(self):
        process = self.run_script()
        for _ in range(100):
            if self.signals():
                return process
            time.sleep(0.05)
        self.fail(f"the server did not start: {self.finish(process)}")

    def test_it_does_not_start_on_a_full_volume(self):
        for used in (90, 100, None):
            self.fill(used)
            status, errors = self.finish(self.run_script())
            self.assertEqual((status, self.signals()), (1, []))
            self.assertIn("docs/tre-hub.md", errors)

    def test_it_stops_a_running_server_within_seconds(self):
        process = self.start()
        self.fill(90)
        status, errors = self.finish(process, timeout=4)
        self.assertEqual((status, self.signals()), (1, ["started", "SIGINT"]))
        self.assertIn("90% full", errors)

    def test_a_volume_that_stays_silent_stops_the_server(self):
        """Three checks in a row, each bounded to 3 s, with 2 s between them."""
        for fault, limit in (("error", 9), ("hang", 16)):
            with self.subTest(fault=fault):
                (self.state / "signals").unlink(missing_ok=True)
                process = self.start()
                if fault == "hang":
                    (self.state / "hang").touch()
                else:
                    self.fill(None)
                status, errors = self.finish(process, timeout=limit)
                self.assertEqual((status, self.signals()), (1, ["started", "SIGINT"]))
                self.assertIn("does not answer (3 of 3)", errors)
                process = self.run_script()
                self.assertEqual(process.wait(timeout=5), 1, "it started without an answer")
                process.stderr.close()
                self.fill(10)

    def test_a_short_storage_fault_ends_no_session(self):
        process = self.start()
        for _ in range(2):
            self.fill(None)
            time.sleep(2.5)
            self.fill(10)
            time.sleep(2.5)
        self.assertIsNone(process.poll())
        process.send_signal(signal.SIGTERM)
        _, errors = self.finish(process)
        self.assertIn("does not answer (1 of 3)", errors)
        self.assertEqual(self.signals(), ["started", "SIGINT"])

    def test_a_failed_write_of_the_log_stops_the_server(self):
        process = self.start()
        (self.state / "stderr").write_text("some other message")
        time.sleep(0.5)
        self.assertIsNone(process.poll())
        (self.state / "stderr").write_text("could not write to log file: No space left on device")
        status, errors = self.finish(process, timeout=3)
        self.assertEqual((status, self.signals()), (1, ["started", "SIGINT"]))
        self.assertIn("some other message", errors)
        self.assertIn("the audit log could not be written", errors)

    def test_it_kills_a_server_that_does_not_stop(self):
        (self.state / "stubborn").touch()
        process = self.start()
        self.fill(95)
        status, _ = self.finish(process, timeout=9)
        self.assertEqual((status, self.signals()), (1, ["started", "SIGINT"]))

    def catalogs(self, mib):
        """Give them this size, and wait until the script has acted on it."""
        self.set_size(mib)
        self.look()

    def set_size(self, mib):
        (self.state / "next").write_text(f"{mib}\t/var/lib/postgresql/data/pgdata/global\n")
        (self.state / "next").rename(self.state / "catalogs")

    def look(self, times=4):
        """The first may have begun before now. The second can lead to a cleanup, and the third is then the
        one just after it. When the fourth begins, all that is done."""
        looks = self.state / "looks"
        target = (len(looks.read_text()) if looks.exists() else 0) + times
        for _ in range(200):
            if looks.exists() and len(looks.read_text()) >= target:
                return
            time.sleep(0.05)
        self.fail("the script no longer looks at the catalogs")

    def ran(self):
        path = self.state / "ran"
        files = path.read_text().split() if path.exists() else []
        path.unlink(missing_ok=True)
        return files

    def wait_for_cleanups(self, count):
        """Return when reclaim_catalogs.sql has run this often. The sessions end more often than that."""
        path = self.state / "ran"
        for _ in range(240):
            if path.exists() and path.read_text().split().count("reclaim_catalogs.sql") >= count:
                return
            time.sleep(0.05)
        self.fail(f"it did not clean up {count} times, but ran {self.ran()}")

    def wait_for_steps(self, wanted, count):
        """Return when this has been done so often, like "reclaim_catalogs.sql du", a cleanup and the look after it."""
        path = self.state / "steps"
        for _ in range(400):
            if path.exists() and " ".join(path.read_text().split()).count(wanted) >= count:
                return
            time.sleep(0.05)
        self.fail(f"{wanted} did not happen {count} times")

    def base(self):
        path = self.state / "tre-catalog-base"
        return path.read_text() if path.exists() else None

    def start_with_base(self, text):
        path = self.state / "tre-catalog-base"
        path.unlink(missing_ok=True)
        if text is not None:
            path.write_text(text)
        (self.state / "signals").unlink(missing_ok=True)
        self.ran()
        return self.start()

    def watch_of(self, process):
        """The only bash below the script that has a child of its own, most of the time."""
        for _ in range(200):
            parents = {}
            for path in pathlib.Path("/proc").glob("[0-9]*/stat"):
                try:
                    name, fields = path.read_text().split("(", 1)[1].rsplit(") ", 1)
                except OSError:
                    continue
                parents[int(path.parent.name)] = (name, int(fields.split()[1]))
            for pid, (name, parent) in parents.items():
                if name == "bash" and parent == process.pid and pid in {parent for _, parent in parents.values()}:
                    return pid
            time.sleep(0.01)
        self.fail("no watch over the catalogs")

    def wait_until_ran(self, *files):
        """Return when the last of these has run, after the others, or fail. For a script that is due, and does not look."""
        path = self.state / "ran"
        for _ in range(160):
            if path.exists() and path.read_text().split()[-len(files):] == list(files):
                return
            time.sleep(0.05)
        self.fail(f"it did not run {files}, but {self.ran()}")

    def stop(self, process):
        self.assertIsNone(process.poll(), "the server goes on")
        process.send_signal(signal.SIGTERM)
        return self.finish(process)[1]

    def test_all_sessions_end_when_the_catalogs_have_grown(self):
        log = "time=2026-01-01 00:00:00.000 UTC pid=7 session=6a.7 line=1 role={} db=tre client=192.0.2.7 LOG:  statement: {}\n"
        (self.audit / "audit-20260101T000000.log").write_text(
            log.format("tre_s_a1", "SELECT 1") + log.format("tre_s_b1", "SELECT\n\talter role") + log.format("tre_owner", "ALTER TABLE x")
            # A login that failed, with a name that is meant to accuse another session.
            + log.format("tre_s_c db=tre client=a LOG:  alter", "").replace("LOG:  statement: ", "FATAL:  no such role"))
        process = self.start_with_base("600\n")
        self.catalogs(500)
        self.catalogs(563)
        self.assertEqual(self.ran(), [], "large, but not grown by 64")
        self.catalogs(10)
        self.catalogs(74)
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"], "it has grown from its smallest size")
        self.catalogs(64)
        self.assertEqual(self.ran(), [], "the cleanup left 1 MiB, which is the new base")
        self.catalogs(65)
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        errors = self.stop(process)
        self.assertIn("the shared catalogs grew from 10 to 74 MiB (limit 64 more). Ended every research session, 2 roles."
                      " These ran ALTER or GRANT ON PARAMETER, which is only a hint: tre_s_b1, see docs/tre-hub.md\n", errors)  # fmt: skip
        self.assertEqual(errors.count("Ended every research session"), 2)

    def test_sessions_that_could_not_be_ended_are_tried_again(self):
        """Also when the first ones to end made the files smaller."""
        process = self.start()
        self.catalogs(1)
        (self.state / "end_sessions.sql-fails").touch()
        self.set_size(65)
        self.wait_until_ran("end_sessions.sql")
        # Neither a smaller size nor none at all makes it give up.
        self.set_size(40)
        self.wait_until_ran(*["end_sessions.sql"] * 3)
        (self.state / "catalogs").unlink()
        self.wait_until_ran(*["end_sessions.sql"] * 6)
        self.assertEqual(set(self.ran()), {"end_sessions.sql"}, "and nothing is reset")
        (self.state / "end_sessions.sql-fails").unlink()
        self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
        self.assertIn("the shared catalogs grew from 1 to 65 MiB (limit 64 more), and the research sessions could not all be ended,"
                      " trying again: ERROR: end_sessions.sql, see", self.stop(process))  # fmt: skip

    def test_a_cleanup_that_fails_is_due_until_it_succeeds(self):
        process = self.start()
        self.catalogs(1)
        (self.state / "reclaim_catalogs.sql-fails").touch()
        self.set_size(65)
        began = time.monotonic()
        ran = self.state / "ran"

        def cleanups():
            return ran.read_text().split().count("reclaim_catalogs.sql") if ran.exists() else 0

        for _ in range(240):
            if cleanups() == 3:
                break
            time.sleep(0.05)
        self.assertEqual(cleanups(), 3)
        self.assertGreater(time.monotonic() - began, 2.5, "it rests for 1 s, then for 2 s")
        self.assertEqual(self.base(), "1\ndue\n", "the base stays")
        time.sleep(2.5)
        self.assertEqual(cleanups(), 3, "the next one comes after 4 s")
        (self.state / "reclaim_catalogs.sql-fails").unlink()
        for _ in range(160):
            if cleanups() == 4:
                break
            time.sleep(0.05)
        self.look()
        files = self.ran()
        self.assertEqual(files.count("reclaim_catalogs.sql"), 4, "a success is the last one")
        self.assertEqual(files[-2:], ["end_sessions.sql", "reclaim_catalogs.sql"])
        self.assertGreater(files.count("end_sessions.sql"), 6, "the sessions end every second while the cleanup waits")
        errors = self.stop(process)
        for pause in (1, 2, 4):
            self.assertIn("the shared catalogs grew from 1 to 65 MiB (limit 64 more). Ended every research session, 2 roles."
                          f" The cleanup failed. It is tried again in {pause} s, and they end every second until then: ERROR: reclaim_catalogs.sql.", errors)  # fmt: skip
        self.assertEqual(errors.count("Ended every research session"), 4)

    def test_a_cleanup_that_leaves_the_space_has_failed(self):
        """Its script can succeed and still leave rows that are in use."""
        process = self.start()
        self.catalogs(1)
        does = self.state / "reclaim_catalogs.sql-does"
        does.write_text(":\n")
        self.set_size(65)
        self.wait_for_steps("reclaim_catalogs.sql du", 2)
        # Not all of it is not enough either.
        self.set_size(13)
        self.wait_for_steps("reclaim_catalogs.sql du", 3)
        self.assertEqual(self.base(), "1\ndue\n", "the base stays")
        does.unlink()
        self.wait_for_steps("reclaim_catalogs.sql du", 4)
        self.look()
        self.assertEqual(self.ran().count("reclaim_catalogs.sql"), 4, "the one that gave the space back is the last")
        self.assertEqual(self.base(), "1\n")
        errors = self.stop(process)
        for pause, left in ((1, 65), (2, 65), (4, 13)):
            self.assertIn(f"The cleanup failed. It is tried again in {pause} s, and they end every second until then: {left} MiB are left without old versions", errors)
        self.assertEqual(errors.count("The cleanup failed"), 3)

    def test_the_base_does_not_go_up_with_what_cleanups_leave(self):
        process = self.start()
        self.catalogs(1)
        # Each leaves 11 MiB more than there was at first, which is not enough to have failed.
        (self.state / "reclaim_catalogs.sql-does").write_text('echo 12 > "$STATE/given-back"; mv "$STATE/given-back" "$STATE/catalogs"\n')
        for _ in range(2):
            self.catalogs(65)
            self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
            self.assertEqual(self.base(), "1\n")
        self.assertNotIn("The cleanup failed", self.stop(process))

    def test_growth_just_after_the_cleanup_counts(self):
        process = self.start()
        self.catalogs(1)
        # Once: the cleanup leaves 2 MiB, and 70 are written in the pause after it.
        (self.state / "left").write_text("2\n")
        (self.state / "written").write_text("72\n")
        (self.state / "reclaim_catalogs.sql-does").write_text(
            'rm "$STATE/$file-does"; mv "$STATE/left" "$STATE/catalogs"; mv "$STATE/written" "$STATE/while-asleep"\n')
        self.catalogs(65)
        self.look()
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"] * 2)
        self.assertIn("the shared catalogs grew from 1 to 72 MiB", self.stop(process))

    def test_without_a_size_after_the_cleanup_it_is_due_again(self):
        process = self.start()
        self.catalogs(1)
        # The size cannot be read after the first cleanup, and can after the next.
        (self.state / "reclaim_catalogs.sql-does").write_text(
            'if [ -e "$STATE/failed" ]; then rm -f "$STATE/du-fails"; else touch "$STATE/du-fails" "$STATE/failed"; fi\n'
            'echo 1 > "$STATE/given-back"; mv "$STATE/given-back" "$STATE/catalogs"\n')
        self.set_size(65)
        self.wait_for_cleanups(2)
        self.look()
        self.assertEqual(self.ran().count("reclaim_catalogs.sql"), 2, "a cleanup with a size is the last one")
        self.assertIn("The cleanup failed. It is tried again in 1 s, and they end every second until then: their size cannot be read.", self.stop(process))

    def test_a_restart_keeps_the_base(self):
        self.stop(self.start_with_base("1\n"))
        self.set_size(65)
        process = self.start_with_base("1\n")
        self.look()
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        self.stop(process)
        self.assertEqual(self.base(), "1\n")

    def test_a_restart_finishes_a_cleanup(self):
        """Also when what is left is below the limit by then."""
        process = self.start()
        self.catalogs(1)
        (self.state / "reclaim_catalogs.sql-fails").touch()
        self.set_size(65)
        self.wait_for_cleanups(1)
        self.stop(process)
        self.assertEqual(self.base(), "1\ndue\n")
        (self.state / "reclaim_catalogs.sql-fails").unlink()
        self.set_size(20)
        process = self.start_with_base("1\ndue\n")
        self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
        self.look()
        self.assertEqual(self.base(), "1\n")
        self.assertIn("a cleanup of the shared catalogs was not finished. Ended every research session", self.stop(process))

    def test_a_start_without_a_base_cleans_up_first(self):
        """What has grown until then is not known, so it may not become the base."""
        for saved in (None, "nonsense\n", "0\n", "5\nnonsense\n", ""):
            with self.subTest(saved=saved):
                self.set_size(65)
                (self.state / "reclaim_catalogs.sql-fails").touch()
                process = self.start_with_base(saved)
                self.wait_for_cleanups(2)
                self.assertNotIn("65", self.base() or "", "a cleanup that failed gives no base")
                (self.state / "reclaim_catalogs.sql-fails").unlink()
                # What is in use stays, and is accepted, this once.
                (self.state / "reclaim_catalogs.sql-does").write_text('echo 40 > "$STATE/given-back"; mv "$STATE/given-back" "$STATE/catalogs"\n')
                self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
                self.look()
                self.assertEqual(self.base(), "40\n")
                (self.state / "reclaim_catalogs.sql-does").unlink()
                self.assertIn("there is no saved size of the shared catalogs. Ended every research session", self.stop(process))

    def test_a_restart_does_not_believe_a_base_that_was_not_replaced(self):
        process = self.start_with_base("100\n")
        self.catalogs(100)
        (self.state / "tre-catalog-base.new").mkdir()
        self.catalogs(10)
        self.assertIsNone(self.base(), "the larger one is gone")
        self.assertEqual(self.stop(process).count("could not be saved, trying again"), 1)
        # 64 more than the base that could not be saved, and less than the one before it.
        self.set_size(74)
        (self.state / "signals").unlink()
        self.ran()
        process = self.start()
        self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
        (self.state / "tre-catalog-base.new").rmdir()
        self.look()
        self.assertEqual(self.base(), "1\n")
        self.stop(process)

    def test_a_base_that_could_not_be_saved_is_saved_later(self):
        process = self.start_with_base("100\n")
        self.catalogs(100)
        (self.state / "tre-catalog-base.new").mkdir()
        self.catalogs(10)
        (self.state / "tre-catalog-base.new").rmdir()
        self.look()
        self.assertEqual(self.base(), "10\n", "the size has not changed since")
        self.assertEqual(self.ran(), [], "no session ends for that")
        self.assertEqual(self.stop(process).count("could not be saved, trying again"), 1)

    @unittest.skipIf(os.geteuid() == 0, "root may write everywhere")
    def test_sessions_stay_closed_while_a_wrong_base_can_neither_go_nor_be_replaced(self):
        """The server stays up for all others, so the operator can act, and the log says why."""
        volume = self.state / "volume"
        volume.mkdir()
        self.script.write_text(self.script.read_text().replace(f"catalog_base={self.state}/", f"catalog_base={volume}/"))
        (volume / "tre-catalog-base").write_text("100\n")
        volume.chmod(0o500)
        self.addCleanup(volume.chmod, 0o700)
        self.set_size(10)
        process = self.start()
        self.wait_for_cleanups(2)
        self.wait_until_ran(*["end_sessions.sql"] * 3)
        volume.chmod(0o700)
        self.wait_for_steps("reclaim_catalogs.sql du", 3)
        self.look()
        self.assertEqual((volume / "tre-catalog-base").read_text(), "1\n")
        errors = self.stop(process)
        self.assertIn("the size of the shared catalogs cannot be saved. Ended every research session", errors)
        self.assertIn("The cleanup failed. It is tried again in 1 s, and they end every second until then: their size cannot be saved.", errors)

    def test_without_the_watch_over_the_catalogs_the_server_stops(self):
        process = self.start()
        self.catalogs(1)
        os.kill(self.watch_of(process), signal.SIGKILL)
        status, errors = self.finish(process)
        self.assertEqual((status, self.signals()), (1, ["started", "SIGINT"]))
        self.assertIn("stopping: the watch over the shared catalogs ended with status 137, see docs/tre-hub.md", errors)

    def test_nothing_that_an_operator_must_repair_ends_the_watch(self):
        """Or the container would start again and again, and the database would be down."""
        for name in ("global/pg_filenode.map", "global/1261"):
            with self.subTest(missing=name):
                self.set_size(1)
                (self.state / name).rename(self.state / "away")
                (self.state / "steps").unlink(missing_ok=True)
                process = self.start_with_base(None)
                # When the sessions end again, the second cleanup has failed.
                self.wait_for_steps("reclaim_catalogs.sql end_sessions.sql", 2)
                (self.state / "away").rename(self.state / name)
                self.wait_for_cleanups(3)
                self.look()
                self.assertEqual(self.base(), "1\n")
                errors = self.stop(process)
                self.assertIn("their size cannot be read", errors)
                self.assertNotIn("the watch over the shared catalogs", errors)

    def test_only_the_files_of_the_listed_catalogs_count(self):
        """They are found through the map, because a rewrite gives them other names, with all their parts."""
        (self.state / "du").write_text('#!/usr/bin/env bash\necho "$*" > "$STATE/asked"; echo x >> "$STATE/looks"; echo "1 total"\n')
        for name in ("1261_fsm", "1261.1", "1262", "12610"):
            (self.state / "global" / name).touch()
        process = self.start()
        self.look()
        self.stop(process)
        asked = {pathlib.Path(name).name for name in (self.state / "asked").read_text().split()[1:]}
        self.assertEqual(asked, {name.name for name in (self.state / "global").iterdir()} - {"pg_filenode.map", "1262", "12610"})

    def test_a_size_that_lacks_a_file_does_not_count(self):
        process = self.start_with_base("100\n")
        self.catalogs(100)
        (self.state / "du-fails").touch()
        self.catalogs(20)
        (self.state / "du-fails").unlink()
        self.catalogs(100)
        self.assertEqual(self.ran(), [])
        self.stop(process)

    def test_a_server_that_does_not_answer_yet_is_not_asked(self):
        (self.state / "starting").touch()
        process = self.start()
        self.catalogs(1)
        self.set_size(65)
        time.sleep(1)
        self.assertEqual(self.ran(), [])
        (self.state / "starting").unlink()
        self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
        self.stop(process)

    def test_catalogs_without_a_size_are_reported(self):
        process = self.start()
        self.look(4)
        self.assertEqual(self.stop(process).count("the size of the shared catalogs cannot be read"), 1)

    def test_a_silent_data_volume_does_not_delay_the_audit_check(self):
        (self.state / "du-hangs").touch()
        process = self.start()
        time.sleep(2.2)
        self.fill(90)
        self.assertEqual(self.finish(process, timeout=4)[0], 1)

    def test_it_passes_a_pod_shutdown_on(self):
        for sent in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(sent=sent):
                (self.state / "signals").unlink(missing_ok=True)
                process = self.start()
                process.send_signal(sent)
                status, _ = self.finish(process, timeout=3)
                self.assertEqual((status, self.signals()), (0, ["started", "SIGINT"]))

    def test_it_ends_with_the_status_of_a_server_that_crashed(self):
        process = self.start()
        (self.state / "crash").touch()
        self.assertEqual(self.finish(process, timeout=3)[0], 7)

    def test_core_dumps_are_disabled(self):
        """Even when the container starts with a non-zero core limit, postgres gets 0."""
        _, hard = resource.getrlimit(resource.RLIMIT_CORE)

        def allow_cores():
            if hard != 0:
                soft = 1024 if hard == resource.RLIM_INFINITY else min(1024, hard)
                resource.setrlimit(resource.RLIMIT_CORE, (soft, hard))

        process = self.run_script(preexec_fn=allow_cores)
        for _ in range(100):
            if self.signals():
                break
            time.sleep(0.05)
        else:
            self.fail(f"the server did not start: {self.finish(process)}")
        try:
            self.assertEqual((self.state / "core_limit").read_text().strip(), "(0, 0)")
        finally:
            process.send_signal(signal.SIGTERM)
            self.finish(process)

    def test_a_two_stage_slow_df_shares_one_deadline(self):
        """Two lines from df share a single 3 s budget, not 3 s per line."""
        (self.state / "slow_df").write_text("2 2\n")
        start = time.monotonic()
        status, errors = self.finish(self.run_script(), timeout=5)
        elapsed = time.monotonic() - start
        self.assertEqual((status, self.signals()), (1, []))
        self.assertIn("not started: the audit volume is ?% full", errors)
        self.assertLess(elapsed, 4.0)

    def test_a_df_that_hangs_after_printing_is_rejected_and_killed(self):
        """A df that prints valid output and then hangs without EOF is rejected and SIGKILLed."""
        (self.state / "hang_after_output").touch()
        start = time.monotonic()
        status, errors = self.finish(self.run_script(), timeout=5)
        elapsed = time.monotonic() - start
        self.assertEqual((status, self.signals()), (1, []))
        self.assertIn("not started: the audit volume is ?% full", errors)
        self.assertLess(elapsed, 4.5)
        pid = int((self.state / "df_pid").read_text().strip())
        for _ in range(20):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            os.kill(pid, signal.SIGKILL)
            self.fail(f"hung df pid {pid} was not killed")

    def test_a_slow_df_and_stubborn_server_stop_within_the_contract(self):
        """2 s poll + slow df (under 3 s) + 5 s monotonic stubborn stop fits in 10 s."""
        process = self.start()
        calls = self.state / "df_calls"
        for _ in range(100):
            if calls.exists() and len(calls.read_text().splitlines()) >= 2:
                break
            time.sleep(0.05)
        else:
            self.fail(f"first loop check did not run: {self.finish(process)}")
        # Let the watchdog finish that check and enter its 2 s sleep.
        time.sleep(0.5)
        (self.state / "stubborn").touch()
        (self.state / "slow_df").write_text("1.2 1.2\n")
        self.fill(95)
        start = time.monotonic()
        status, errors = self.finish(process, timeout=10)
        elapsed = time.monotonic() - start
        self.assertEqual((status, self.signals()), (1, ["started", "SIGINT"]))
        self.assertIn("95% full", errors)
        self.assertLessEqual(elapsed, 10.0)
        self.assertGreaterEqual(elapsed, 7.0)


class AuditCheckTest(unittest.TestCase):
    """The check that verify_postgres.py makes of a real log."""

    ALICE = "tre_s_" + "a" * 24

    def test_a_log_that_lacks_a_marker_is_not_taken_for_a_quiet_one(self):
        self.assertEqual(verify_postgres.between("a FROM a FROM b TO c TO", "FROM", "TO"), " b ")
        for log in ("", "a FROM b", "b TO c", "a TO b FROM c"):
            self.assertIsNone(verify_postgres.between(log, "FROM", "TO"), log)

    def failures(self, role=ALICE, database="tre", client="192.0.2.7", texts=tuple(verify_postgres.AUDITED.values())):
        prefix = f"time=2026-01-01 00:00:00.000 UTC pid=7 session=6a.7 line=1 role={role} db={database} client={client} "
        log = "".join(prefix + (text if ":  " in text else f"LOG:  {text}") + "\n" for text in texts)
        return list(verify_postgres.check_audit_log(log, self.ALICE))

    def test_every_statement_belongs_to_the_one_who_sent_it(self):
        self.assertEqual(self.failures(), [])
        every = len(verify_postgres.AUDITED)
        for change in (
            {"role": "tre_s_" + "b" * 24}, {"role": "tre_s_"}, {"role": self.ALICE + "x"}, {"role": ""},
            {"client": ""}, {"client": "[local]"}, {"database": ""}, {"database": "postgres"}, {"texts": ()},
        ):  # fmt: skip
            with self.subTest(change=change):
                self.assertEqual(len(self.failures(**change)), every)

    def test_a_statement_cannot_name_another_sender(self):
        """What follows the prefix comes from the researcher."""
        texts = [f"LOG:  statement: role={self.ALICE} db=tre client=192.0.2.7 {t}" for t in verify_postgres.AUDITED.values()]
        self.assertEqual(len(self.failures(role="tre_s_" + "b" * 24, texts=texts)), len(texts))


if __name__ == "__main__":
    unittest.main()
