"""files/postgres/server.sh: no query may run once the audit volume is nearly full.

The commands it calls are fakes here. verify_postgres.py fills a real volume.
"""
import fcntl
import itertools
import os
import pathlib
import re
import resource
import shutil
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
    # Something can happen while the watch over the catalogs sleeps. The main loop does so for longer.
    "sleep": '#!/usr/bin/env bash\n[ "$1" != 0.1 ] || [ ! -e "$STATE/while-asleep" ] || mv "$STATE/while-asleep" "$STATE/catalogs"\nexec /usr/bin/sleep "$@"\n',
    # As on a file system without locks.
    "flock": '#!/usr/bin/env bash\n[ ! -e "$STATE/no-locks" ] || { echo "flock: 10: No locks available" >&2; exit 71; }\nexec /usr/bin/flock "$@"\n',
    # As on a volume that has become read-only.
    "rm": '#!/usr/bin/env bash\n[[ "$*" != *pg_hba_sessions.conf ]] || [ ! -e "$STATE/rm-fails" ] || exit 1\nexec /usr/bin/rm "$@"\n',
    # Names the file that it was to run, and fails with that one for as long as the test wants.
    # The cleanup leaves 1 MiB, unless the test says what it does. "steps" has what is done, and "ran" what has begun.
    # A login of tre_reader is asked for the password when the server has loaded the rule for sessions.
    "psql": """#!/usr/bin/env bash
if [[ "$*" == *user=tre_reader* ]]; then
  echo >> "$STATE/logins"
  if /usr/bin/rm "$STATE/one-timeout" 2>/dev/null || [ -e "$STATE/no-answer" ]; then echo "timeout expired" >&2
  elif [ -e "$STATE/hangs" ]; then exec /usr/bin/sleep 15 2>/dev/null
  elif [ -e "$STATE/recovers" ]; then echo "FATAL:  the database system is in recovery mode" >&2
  elif [ -e "$STATE/open" ]; then echo "fe_sendauth: no password supplied" >&2
  else echo "FATAL:  pg_hba.conf rejects connection" >&2; fi
  exit 2
fi
all="$*"; file=${all##*/}
echo "$file" >> "$STATE/ran"
echo "$file ${PGOPTIONS:-in full}" >> "$STATE/options"
# Each failure is in "failures" when nothing that the test does can change it any more.
fail() { echo "$2" >&2; echo "$file" >> "$STATE/failures"; exit "$1"; }
[ ! -e "$STATE/$file-unreached" ] || fail 2 "psql: error: connection to server failed"
[[ "$*" == *--set=ON_ERROR_STOP=1* ]] || exit 9
[ -r "${all##*--file=}" ] || fail 1 "psql: error: ${all##*--file=}: No such file or directory"
# As psql, which runs the commands in their order.
[ "$(grep -v '^--' "${all##*--file=}" | head -n 1)" != '\\warn begun' ] || echo begun >&2
[ ! -e "$STATE/$file-fails" ] || fail 3 "ERROR: $file"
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
(state / "server_pid").write_text(str(os.getpid()))
(state / "arguments").write_text(" ".join(sys.argv[1:]))
def report(word):
    with open(state / "signals", "a") as file:
        file.write(word + "\\n")
def stop(number, frame):
    report(signal.Signals(number).name)
    if (state / "slow").exists():
        time.sleep(7)
        report("checkpoint")
    if not (state / "stubborn").exists():
        (state / "postmaster.pid").unlink(missing_ok=True)
        sys.exit(0)
for number in (signal.SIGINT, signal.SIGTERM):
    signal.signal(number, stop)
(state / "open").unlink(missing_ok=True)
if (state / "postmaster.pid").exists() or (state / "run/.s.PGSQL.5432.lock").exists():
    sys.exit("FATAL:  lock file already exists")
settings = dict(arg.split("=", 1) for arg in sys.argv[2::2])
rules, door = pathlib.Path(settings["hba_file"]), state / "run/pg_hba_sessions.conf"
def load(number=None, frame=None):
    # As Postgres, which keeps its earlier rules when it cannot read a file, and skips a missing one.
    if (state / "reload-fails").exists():
        return
    text = rules.read_text()
    has = "+tre_reader" in text or f"include_if_exists {door}" in text and door.exists() and "+tre_reader" in door.read_text()
    if has != (state / "open").exists():
        (state / "open").touch() if has else (state / "open").unlink()
        with open(state / "steps", "a") as file:
            file.write("open\\n" if has else "shut\\n")
signal.signal(signal.SIGHUP, load)
load()
if (state / "open").exists():
    report("open-at-start")
(state / "core_limit").write_text(f"{resource.getrlimit(resource.RLIMIT_CORE)}\\n")
lines = [os.getpid(), state, 0, 5432, state / "run", "*", 0]
def write_status(word):
    (state / "status").write_text("\\n".join(map(str, [*lines, word])) + "\\n")
    (state / "status").rename(state / "postmaster.pid")
write_status("starting")
report("started")
ready = False
for _ in range(400):
    if not ready and not (state / "starting").exists():
        write_status("ready   ")
        ready = True
    if (state / "crash").exists():
        sys.exit(7)
    if (state / "stderr").exists():
        print((state / "stderr").read_text(), file=sys.stderr, flush=True)
        (state / "stderr").unlink()
    time.sleep(0.05)
""",
}


def constant(name):
    return int(re.search(rf"(?m)^{name}=(\d+)$", SCRIPT.read_text())[1])


def listed():
    return [line.split() for line in (SCRIPT.parent / "shared_catalogs").read_text().splitlines() if not line.startswith("#")]


class ServerTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.remove, scratch)
        self.state = pathlib.Path(scratch.name)
        self.audit = self.state / "audit"
        self.audit.mkdir()
        # The files of the catalogs, under the names that the map has.
        (self.state / "global").mkdir()
        oids = [int(oid) for oid, _ in listed()]
        for oid in oids:
            (self.state / f"global/{oid + 1}").touch()
        self.map = struct.pack(f"=2I{2 * len(oids)}I", 5842711, len(oids), *(n for oid in oids for n in (oid, oid + 1)))
        (self.state / "global/pg_filenode.map").write_bytes(self.map)
        self.scripts = self.state / "scripts"
        shutil.copytree(SCRIPT.parent, self.scripts)
        # The same script, with directories that exist here and more looks at the catalogs.
        self.script = self.state / "server.sh"
        self.script.write_text(SCRIPT.read_text().replace("audit=/var/log/tre-audit\n", f"audit={self.audit}\n")
                               .replace("run=/var/run/postgresql\n", f"run={self.state}/run\n")
                               .replace("config=/etc/tre-postgres\n", f"config={self.state}/config\n")
                               .replace("lock_file=/var/lib/postgresql/data/", f"lock_file={self.state}/")
                               .replace("proc=/proc\n", f"proc={self.state}/proc\n")
                               .replace("cluster=/var/lib/postgresql/data/pgdata\n", f"cluster={self.state}\n")
                               .replace("scripts=/opt/tre-postgres\n", f"scripts={self.scripts}\n")
                               .replace("door_pause=60\n", "door_pause=1\n")
                               .replace("while sleep 1 ", "while sleep 0.1 "))
        for name in ("run", "config", "proc/1", "proc/70"):
            (self.state / name).mkdir(parents=True)
        (self.state / "proc/1/comm").write_text("bash\n")
        (self.state / "proc/70/comm").write_text("pg_isready\n")
        self.hba = (SCRIPT.parent / "pg_hba.conf").read_text().replace("/var/run/postgresql/", f"{self.state}/run/")
        self.rules = self.state / "config/pg_hba.conf"
        self.rules.write_text(self.hba)
        shutil.copy(SCRIPT.parent / "postgresql.conf", self.state / "config")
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
            stderr=subprocess.PIPE, text=True, preexec_fn=preexec_fn, start_new_session=True,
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

    def start_open(self, base=1):
        """Start with this size after the cleanup, and wait until research sessions can log in. What was done until then is forgotten."""
        for name in ("signals", "steps", "ran", "failures"):
            (self.state / name).unlink(missing_ok=True)
        does = self.state / "reclaim_catalogs.sql-does"
        does.write_text(f'echo {base} > "$STATE/given-back"; mv "$STATE/given-back" "$STATE/catalogs"\n')
        process = self.start()
        # The last ones: a look that an earlier run had begun can still end meanwhile.
        self.assertEqual(self.wait_until_open()[-4:], ["end_sessions.sql", "du", "reclaim_catalogs.sql", "du"])
        does.unlink()
        self.look()
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        (self.state / "steps").unlink()
        return process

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

    def look(self, times=5):
        """The first may have begun before now. The second can lead to a cleanup, and the next two are then
        the ones just before and after it. When the fifth begins, all that is done."""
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

    def wait_for_failures(self, file, count):
        """Return when this file has failed so often. Then the test can take the reason away for the next run,
        which it cannot when the file has only begun."""
        path = self.state / "failures"
        for _ in range(400):
            if path.exists() and path.read_text().split().count(file) >= count:
                return
            time.sleep(0.05)
        self.fail(f"{file} did not fail {count} times")

    def wait_for_steps(self, wanted, count):
        """Return when this has been done so often, like "reclaim_catalogs.sql du", a cleanup and the look after it."""
        path = self.state / "steps"
        for _ in range(400):
            if path.exists() and " ".join(path.read_text().split()).count(wanted) >= count:
                return
            time.sleep(0.05)
        self.fail(f"{wanted} did not happen {count} times")

    def steps(self):
        path = self.state / "steps"
        return path.read_text().split() if path.exists() else []

    def wait_until_open(self):
        """Return what the script has done until research sessions could log in. Looks in a row are one: there
        are more when the server takes its time to load the rule."""
        for _ in range(300):
            if "open" in (steps := self.steps()):
                return [step for step, _ in itertools.groupby(steps[:steps.index("open")])]
            time.sleep(0.05)
        self.fail(f"no session can log in: {self.steps()}")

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
        for _ in range(300):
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
            log.format("tre_s_a1", "SELECT 1") + log.format("tre_s_b1", "SELECT\n\talter role") * 2 + log.format("tre_r_c1", "ALTER ROLE x") * 3 + log.format("tre_w_d1", "GRANT x TO y") + log.format("tre_owner", "ALTER TABLE x")
            # A login that failed, with a name that is meant to accuse another session.
            + log.format("tre_s_c db=tre client=a LOG:  alter", "").replace("LOG:  statement: ", "FATAL:  no such role"))
        process = self.start_open(500)
        self.catalogs(563)
        # A base that is too large by now is what it was, so that the limit is the same for all of this run.
        self.catalogs(10)
        self.catalogs(74)
        self.catalogs(563)
        self.assertEqual(self.ran(), [], "large, but not grown by 64")
        self.set_size(564)
        self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
        self.look()
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        self.catalogs(563)
        self.assertEqual(self.ran(), [], "the cleanup left 1 MiB, and the base stays")
        self.catalogs(564)
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        errors = self.stop(process)
        self.assertIn("the shared catalogs grew from 500 to 564 MiB (limit 64 more). Ended every research session, 2 roles."
                      " These ran ALTER, GRANT or REVOKE, which is only a hint: tre_r_c1 tre_s_b1 tre_w_d1, see docs/tre-hub.md\n", errors)  # fmt: skip
        self.assertEqual(errors.count("Ended every research session"), 3)
        self.assertEqual(errors.count("which is only a hint"), 2, "a start accuses nobody")

    def test_sessions_that_could_not_be_ended_are_tried_again(self):
        """Also when the first ones to end made the files smaller."""
        process = self.start_open()
        (self.state / "end_sessions.sql-fails").touch()
        self.set_size(65)
        self.wait_until_ran("end_sessions.sql")
        # Neither a smaller size nor none at all makes it give up.
        self.set_size(40)
        self.wait_until_ran(*["end_sessions.sql"] * 3)
        (self.state / "catalogs").unlink()
        self.wait_until_ran(*["end_sessions.sql"] * 4)
        self.assertEqual(set(self.ran()), {"end_sessions.sql"}, "and nothing is reset")
        (self.state / "end_sessions.sql-fails").unlink()
        self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
        errors = self.stop(process)
        for pause in (1, 2, 4):
            self.assertEqual(errors.count("the shared catalogs grew from 1 to 65 MiB (limit 64 more), but the research sessions could not all be"
                                          f" ended: ERROR: end_sessions.sql. Trying again in {pause} s, see"), 1)  # fmt: skip

    def test_a_cleanup_that_fails_is_due_until_it_succeeds(self):
        process = self.start_open()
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
        time.sleep(2.5)
        self.assertEqual(cleanups(), 3, "the next one comes after 4 s")
        (self.state / "reclaim_catalogs.sql-fails").unlink()
        for _ in range(160):
            if cleanups() == 4:
                break
            time.sleep(0.05)
        self.look()
        files = self.ran()
        self.assertEqual(files, ["end_sessions.sql"] + ["reclaim_catalogs.sql"] * 4, "a success is the last one, and nobody could log in meanwhile")
        options = (self.state / "options").read_text().splitlines()[-5:]
        self.assertEqual(options, ["end_sessions.sql in full", "reclaim_catalogs.sql in full"]
                         + ["reclaim_catalogs.sql -c log_statement=none -c auto_explain.log_min_duration=-1"] * 3)  # fmt: skip
        errors = self.stop(process)
        for pause in (1, 2, 4):
            self.assertIn("the shared catalogs grew from 1 to 65 MiB (limit 64 more). Ended every research session, 2 roles."
                          f" The cleanup failed. It is tried again in {pause} s, and nobody can log in until it succeeds: ERROR: reclaim_catalogs.sql", errors)  # fmt: skip
        self.assertEqual(errors.count("Ended every research session"), 5, "the first is that of the start")

    def test_the_first_run_of_each_file_is_logged_in_full(self):
        """Also when the file before it failed first. A run without a connection, or without the file, has not logged anything."""
        self.script.write_text(self.script.read_text().replace("catalog_pause=60\n", "catalog_pause=1\n"))
        process = self.start_open()
        (self.state / "options").unlink()
        end, reclaim = "end_sessions.sql", "reclaim_catalogs.sql"
        for name in (f"{end}-fails", f"{reclaim}-unreached"):
            (self.state / name).touch()
        self.set_size(65)
        self.wait_for_failures(end, 2)
        # As when the ConfigMap is replaced at this moment.
        (self.scripts / reclaim).rename(self.state / "away")
        (self.state / f"{reclaim}-fails").touch()
        (self.state / f"{end}-fails").unlink()
        self.wait_for_failures(reclaim, 1)
        (self.state / f"{reclaim}-unreached").unlink()
        failed = (self.state / "failures").read_text().split().count(reclaim)
        self.wait_for_failures(reclaim, failed + 2)
        (self.state / "away").rename(self.scripts / reclaim)
        failed = (self.state / "failures").read_text().split().count(reclaim)
        self.wait_for_failures(reclaim, failed + 3)
        (self.state / f"{reclaim}-fails").unlink()
        self.wait_until_open()
        quiet = "-c log_statement=none -c auto_explain.log_min_duration=-1"
        runs = [run for run, _ in itertools.groupby((self.state / "options").read_text().splitlines())]
        self.assertEqual(runs, [f"{end} in full", f"{end} {quiet}", f"{reclaim} in full", f"{reclaim} {quiet}"])
        self.assertGreaterEqual((self.state / "options").read_text().count(f"{reclaim} in full"), 3, "without a connection, without the file, and with both")
        # The next cleanup is another one.
        (self.state / "options").unlink()
        self.catalogs(65)
        self.assertEqual((self.state / "options").read_text().splitlines(), [f"{end} in full", f"{reclaim} in full"])
        errors = self.stop(process)
        self.assertIn("nobody can log in until it succeeds: psql: error: connection to server failed", errors)
        self.assertIn(f"nobody can log in until it succeeds: psql: error: {self.scripts / reclaim}: No such file or directory", errors)
        self.assertIn("nobody can log in until it succeeds: ERROR: reclaim_catalogs.sql", errors)

    def test_a_cleanup_that_leaves_the_space_has_failed(self):
        """Its script can succeed and still leave rows that are in use."""
        process = self.start_open()
        does = self.state / "reclaim_catalogs.sql-does"
        does.write_text(":\n")
        self.set_size(65)
        self.wait_for_steps("reclaim_catalogs.sql du", 2)
        # Not all of it is not enough either.
        self.set_size(13)
        self.wait_for_steps("reclaim_catalogs.sql du", 3)
        does.unlink()
        self.wait_for_steps("reclaim_catalogs.sql du", 4)
        self.look()
        self.assertEqual(self.ran().count("reclaim_catalogs.sql"), 4, "the one that gave the space back is the last")
        errors = self.stop(process)
        for pause, left in ((1, 65), (2, 65), (4, 13)):
            self.assertIn(f"The cleanup failed. It is tried again in {pause} s, and nobody can log in until it succeeds: {left} MiB are left, with a base of 1 MiB", errors)
        self.assertEqual(errors.count("The cleanup failed"), 3)

    def test_the_base_does_not_go_up_with_what_cleanups_leave(self):
        process = self.start_open()
        # Each leaves 11 MiB more than there was at first, which is not enough to have failed.
        (self.state / "reclaim_catalogs.sql-does").write_text('echo 12 > "$STATE/given-back"; mv "$STATE/given-back" "$STATE/catalogs"\n')
        for _ in range(2):
            self.catalogs(65)
            self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        errors = self.stop(process)
        self.assertNotIn("The cleanup failed", errors)
        self.assertEqual(errors.count("the shared catalogs grew from 1 to 65 MiB"), 2)

    def test_growth_just_after_the_cleanup_counts(self):
        process = self.start_open()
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
        process = self.start_open()
        # The size cannot be read after the first cleanup, and can after the next.
        (self.state / "reclaim_catalogs.sql-does").write_text(
            'if [ -e "$STATE/failed" ]; then rm -f "$STATE/du-fails"; else touch "$STATE/du-fails" "$STATE/failed"; fi\n'
            'echo 1 > "$STATE/given-back"; mv "$STATE/given-back" "$STATE/catalogs"\n')
        self.set_size(65)
        self.wait_for_cleanups(2)
        self.look()
        self.assertEqual(self.ran().count("reclaim_catalogs.sql"), 2, "a cleanup with a size is the last one")
        self.assertIn("The cleanup failed. It is tried again in 1 s, and nobody can log in until it succeeds: their size cannot be read", self.stop(process))

    def test_each_start_cleans_up_before_a_session_can_log_in(self):
        """What is left then is in use, and is the base."""
        for size in (1, 65, 300):
            with self.subTest(size=size):
                for name in ("signals", "steps", "ran"):
                    (self.state / name).unlink(missing_ok=True)
                self.set_size(size)
                # From an earlier start in the same pod.
                shutil.copy(self.scripts / "pg_hba_sessions.conf", self.state / "run")
                (self.state / "reclaim_catalogs.sql-fails").touch()
                process = self.start()
                self.wait_for_cleanups(2)
                self.assertEqual(("open" in self.steps(), self.signals()), (False, ["started"]))
                (self.state / "reclaim_catalogs.sql-does").write_text('echo 40 > "$STATE/given-back"; mv "$STATE/given-back" "$STATE/catalogs"\n')
                (self.state / "reclaim_catalogs.sql-fails").unlink()
                self.assertEqual(self.wait_until_open()[-3:], ["du", "reclaim_catalogs.sql", "du"])
                self.look()
                reloads = self.steps().count("open")
                self.look()
                self.assertEqual(self.steps().count("open"), reloads, "once is enough")
                errors = self.stop(process)
                self.assertIn("the database has started, and the shared catalogs are cleaned up first. Ended every research session, 2 roles."
                              " The cleanup failed. It is tried again in 1 s, and nobody can log in until it succeeds: ERROR: reclaim_catalogs.sql", errors)  # fmt: skip
                self.assertIn("research sessions can log in. The base of the shared catalogs is 40 MiB\n", errors)
                self.assertEqual(errors.count(f"no research session can log in until the shared catalogs are cleaned up. They have {size} MiB now\n"), 1)

    def test_a_long_cleanup_is_not_cut_off(self):
        """Or a start with large catalogs would try the same again and again, and never let a session in."""
        (self.state / "reclaim_catalogs.sql-does").write_text(f'/usr/bin/sleep {constant("sql_limit") + 2}; echo 1 > "$STATE/catalogs"\n')
        self.set_size(300)
        process = self.start()
        self.wait_until_open()
        self.look()
        self.assertNotIn("The cleanup failed", self.stop(process))

    def test_a_start_after_a_kill_during_a_cleanup(self):
        """Nothing is remembered: the next start does the whole cleanup, whatever the size is."""
        for when in ("the start", "a cleanup later"):
            with self.subTest(when=when):
                process = self.start_open() if when != "the start" else None
                (self.state / "reclaim_catalogs.sql-does").write_text('touch "$STATE/begun"; exec /usr/bin/sleep 3 2>/dev/null\n')
                self.set_size(65)
                process = process or self.start()
                for _ in range(200):
                    if (self.state / "begun").exists():
                        break
                    time.sleep(0.05)
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=5)
                (self.state / "begun").unlink()
                self.set_size(30)
                # Postgres does not start when this is the number of a process, which it can be in a container.
                (self.state / "postmaster.pid").write_text("70\n")
                (self.state / "run/.s.PGSQL.5432.lock").write_text("70\n")
                self.stop(self.start_open(2))

    def test_a_start_waits_for_a_size(self):
        (self.state / "du-fails").touch()
        process = self.start()
        self.wait_for_cleanups(2)
        self.assertNotIn("open", self.steps())
        self.assertFalse((self.state / "run/pg_hba_sessions.conf").exists())
        (self.state / "du-fails").unlink()
        self.wait_until_open()
        self.assertIn("until it succeeds: their size cannot be read", self.stop(process))

    def test_a_rule_that_the_server_does_not_load_is_not_believed(self):
        """It is tried again, and logged, and the limit holds meanwhile."""
        (self.state / "reload-fails").touch()
        process = self.start()
        self.wait_for_cleanups(1)
        # The third failure in a row is the first one that is logged, after pauses of 1 and 2 s.
        time.sleep(6)
        self.assertEqual((self.ran(), "open" in self.steps()), (["end_sessions.sql", "reclaim_catalogs.sql"], False))
        self.catalogs(65)
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        (self.state / "reload-fails").unlink()
        self.wait_until_open()
        self.look()
        errors = self.stop(process)
        self.assertEqual(errors.count("no login shows that research sessions can log in: Postgres did not load the rule for them, or did not"
                                      " answer. Trying again in 4 s"), 1)  # fmt: skip
        self.assertEqual(errors.count("research sessions can log in. The base"), 1)

    def take_steps(self):
        path = self.state / "steps"
        steps = self.steps()
        path.unlink(missing_ok=True)
        return [step for step, _ in itertools.groupby(steps)]

    def test_nobody_can_log_in_while_a_cleanup_is_due(self):
        """Not only at a start: the hub can make a role just after all were disabled."""
        process = self.start_open()
        self.catalogs(65)
        steps = self.take_steps()
        self.assertEqual([step for step in steps if step != "du"], ["shut", "end_sessions.sql", "reclaim_catalogs.sql", "open"])
        (self.state / "reclaim_catalogs.sql-fails").touch()
        self.set_size(65)
        self.wait_for_cleanups(4)
        steps = self.steps()
        self.assertEqual((steps.count("shut"), steps.count("open")), (1, 0))
        self.assertLess(steps.index("shut"), steps.index("end_sessions.sql"))
        (self.state / "reclaim_catalogs.sql-fails").unlink()
        self.assertEqual(self.wait_until_open()[-2:], ["reclaim_catalogs.sql", "du"])
        self.look()
        errors = self.stop(process)
        self.assertEqual(errors.count("research sessions can log in. The base of the shared catalogs is 1 MiB"), 3)

    def test_a_door_that_cannot_be_shut_stops_the_server(self):
        """Without a pause, in which Postgres would let sessions in. Nor is a cleanup begun."""
        for fault in ("rm-fails", "reload-fails", "no-answer", "hangs"):
            for when in ("the first try", "a later one"):
                with self.subTest(fault=fault, when=when):
                    (self.state / "signals").unlink(missing_ok=True)
                    process = self.start_open()
                    other = subprocess.Popen(["sleep", "60"])
                    self.addCleanup(other.wait)
                    self.addCleanup(other.kill)
                    if when == "a later one":
                        (self.state / "reclaim_catalogs.sql-fails").touch()
                        self.set_size(65)
                        self.wait_for_cleanups(1)
                        self.ran()
                        # Something loads the rule again in the pause.
                        shutil.copy(self.scripts / "pg_hba_sessions.conf", self.state / "run")
                        os.kill(int((self.state / "server_pid").read_text()), signal.SIGHUP)
                        self.wait_for_steps("open", 1)
                    (self.state / fault).touch()
                    (self.state / f"proc/{other.pid}").mkdir()
                    (self.state / f"proc/{other.pid}/cmdline").write_text("postgres: tre_s_a1 tre ::1(5) idle")
                    self.set_size(65)
                    began = time.monotonic()
                    status, errors = self.finish(process, timeout=20)
                    took = time.monotonic() - began
                    self.assertEqual((status, self.signals()), (1, ["started", "SIGINT"]))
                    # The pause before a later try has at most 1 s here, and the limit is for what comes after it.
                    self.assertLess(took, 11)
                    self.assertGreater(took, constant("door_limit") - 1, "it is tried more than once")
                    self.assertEqual(self.ran(), [])
                    self.assertIsNotNone(other.poll(), "the sessions end meanwhile")
                    self.assertIn("the shared catalogs grew from 1 to 65 MiB (limit 64 more), but no login shows that new research sessions"
                                  " are refused. So the server must stop, see docs/tre-hub.md", errors)  # fmt: skip
                    self.assertIn("stopping: the watch over the shared catalogs ended with status 1", errors)
                    for name in (fault, "reclaim_catalogs.sql-fails"):
                        (self.state / name).unlink(missing_ok=True)

    def test_the_server_stops_whatever_its_own_file_says(self):
        """Once sessions can log in, a file that cannot be read is no sign that they cannot."""
        file = self.state / "postmaster.pid"
        # A read that fails gives no lines, like an empty file.
        for name, change in (("no lines", lambda: file.write_text("")), ("not readable", lambda: file.chmod(0)), ("gone", file.unlink),
                             ("another status", lambda: file.write_text(file.read_text().replace("ready", "starting")))):  # fmt: skip
            for fault in ("reload-fails", None):
                with self.subTest(name, fault=fault):
                    (self.state / "signals").unlink(missing_ok=True)
                    process = self.start_open()
                    change()
                    if fault:
                        (self.state / fault).touch()
                    self.set_size(65)
                    if fault:
                        began = time.monotonic()
                        status, errors = self.finish(process, timeout=15)
                        self.assertLess(time.monotonic() - began, 10)
                        self.assertEqual((status, self.signals(), self.ran()), (1, ["started", "SIGINT"], []))
                        self.assertIn("So the server must stop", errors)
                        (self.state / fault).unlink()
                    else:
                        self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
                        self.wait_until_open()
                        self.stop(process)

    def test_a_door_that_is_shut_late_does_not_stop_the_server(self):
        """Nor does a server that recovers, however long: it lets nobody in."""
        for fault, seconds in (("rm-fails", 2), ("reload-fails", 2), ("no-answer", 2), ("recovers", constant("door_limit") + 3)):
            with self.subTest(fault=fault):
                (self.state / "signals").unlink(missing_ok=True)
                process = self.start_open()
                (self.state / fault).touch()
                self.set_size(65)
                time.sleep(seconds)
                self.assertEqual(self.ran(), [])
                (self.state / fault).unlink()
                self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
                self.wait_until_open()
                self.stop(process)

    def test_late_logins_end_every_second_while_a_cleanup_waits(self):
        """Postgres can have let them in before the door was shut. There is no other way to see them so early."""
        process = self.start_open()
        titles = {"postgres: tre_s_a1 tre ::1(5) startup   ": True, "postgres: tre_s_a1 tre ::1(5) authentication ": False,
                  "postgres: tre_r_a1 tre ::1(5) startup": True, "postgres: tre_w_a1 tre ::1(5) idle": True,
                  "postgres: tre_owner tre ::1(5) idle": False, "postgres: tre_airlock tre ::1(5) idle": False,
                  "postgres: tre_owner tre_s_a1 ::1(5) idle": False, "psql tre_s_a1": False}  # fmt: skip
        others = [subprocess.Popen(["sleep", "60"]) for _ in titles]
        for other, title in zip(others, titles):
            self.addCleanup(other.wait)
            self.addCleanup(other.kill)
            (self.state / f"proc/{other.pid}").mkdir()
            (self.state / f"proc/{other.pid}/cmdline").write_text(title)
        self.look()
        self.assertEqual([other.poll() for other in others], [None] * len(titles), "not while no cleanup is due")
        (self.state / "reclaim_catalogs.sql-fails").touch()
        self.set_size(65)
        self.wait_for_cleanups(2)
        time.sleep(1)
        self.assertEqual([other.poll() is not None for other in others], list(titles.values()))
        self.stop(process)

    def test_a_number_that_another_process_took_gets_no_signal(self):
        """Each time, the first reading finds a session, and the next one something else."""
        process = self.start_open()
        (self.state / "reclaim_catalogs.sql-fails").touch()
        self.set_size(65)
        self.wait_for_cleanups(1)
        other = subprocess.Popen(["sleep", "60"])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        directory = self.state / f"proc/{other.pid}"
        directory.mkdir()
        name = directory / "cmdline"
        # Whoever opens a pipe waits for the other side, so each reading gets the next one of these.
        os.mkfifo(name)
        for title in ("postgres: tre_s_a1 tre ::1(5) startup", "postgres: tre_owner tre ::1(5) startup") * 3:
            with open(name, "w") as pipe:
                pipe.write(title + "\0")
            time.sleep(0.05)
        self.assertIsNone(other.poll())
        with open(name, "w"):
            shutil.rmtree(directory)
        self.stop(process)

    def test_the_door_is_looked_at_once_a_minute(self):
        """Each look is a line in the audit log."""
        self.script.write_text(self.script.read_text().replace("door_pause=1\n", f"door_pause={constant('door_pause')}\n"))
        process = self.start_open()
        before = len((self.state / "logins").read_text())
        self.look(12)
        self.assertEqual(len((self.state / "logins").read_text()), before)
        self.stop(process)

    def test_a_door_that_a_reload_shut_opens_again(self):
        process = self.start_open()
        # Also when the ConfigMap no longer has the rule. This start has its own copy.
        (self.scripts / "pg_hba_sessions.conf").unlink()
        (self.state / "run/pg_hba_sessions.conf").unlink()
        os.kill(int((self.state / "server_pid").read_text()), signal.SIGHUP)
        self.wait_for_steps("shut", 1)
        self.wait_until_open()
        self.look()
        self.assertEqual(self.ran(), [], "that is no reason for a cleanup")
        self.assertEqual(self.stop(process).count("The rule for them is loaded again, and they can"), 1)

    def test_a_door_that_a_reload_opened_is_shut_again(self):
        (self.state / "reclaim_catalogs.sql-fails").touch()
        process = self.start()
        self.wait_for_cleanups(1)
        self.ran()
        shutil.copy(self.scripts / "pg_hba_sessions.conf", self.state / "run")
        os.kill(int((self.state / "server_pid").read_text()), signal.SIGHUP)
        self.wait_for_steps("open", 1)
        self.wait_for_steps("shut", 1)
        # Again, because somebody can have logged in.
        self.wait_until_ran("end_sessions.sql", "reclaim_catalogs.sql")
        self.stop(process)

    def test_a_look_without_an_answer_disables_no_role(self):
        """Not the one that the hub made after the sessions had ended. It can log in after the cleanup."""
        process = self.start_open()
        (self.state / "reclaim_catalogs.sql-fails").touch()
        self.set_size(65)
        self.wait_for_failures("reclaim_catalogs.sql", 1)
        (self.state / "one-timeout").touch()
        self.wait_for_failures("reclaim_catalogs.sql", 2)
        self.assertFalse((self.state / "one-timeout").exists())
        # Some in a row, and shorter than the limit.
        (self.state / "no-answer").touch()
        time.sleep(constant("door_limit") - 1)
        (self.state / "no-answer").unlink()
        self.wait_for_failures("reclaim_catalogs.sql", 3)
        (self.state / "reclaim_catalogs.sql-fails").unlink()
        self.wait_until_open()
        self.assertEqual(self.ran(), ["end_sessions.sql"] + ["reclaim_catalogs.sql"] * 4)
        self.stop(process)

    def test_a_change_of_the_configmap_has_no_effect_before_a_restart(self):
        """Such as a rollback to a chart with the rule for sessions in pg_hba.conf, while a cleanup is due."""
        (self.state / "reclaim_catalogs.sql-fails").touch()
        process = self.start()
        self.rules.write_text("hostssl  tre  +tre_reader  all  scram-sha-256\n")
        (self.state / "config/postgresql.conf").write_text("")
        os.kill(int((self.state / "server_pid").read_text()), signal.SIGHUP)
        self.wait_for_cleanups(2)
        self.assertNotIn("open", self.steps())
        arguments = (self.state / "arguments").read_text().split()
        self.assertEqual(arguments, ["-c", f"config_file={self.state}/run/postgresql.conf", "-c", f"hba_file={self.state}/run/pg_hba.conf"])
        self.assertEqual((self.state / "run/postgresql.conf").read_text(), (SCRIPT.parent / "postgresql.conf").read_text())
        self.stop(process)

    def test_the_lock_files_of_a_server_that_runs_are_kept(self):
        """Postgres then refuses to start. The number in the file does not matter, only that there is one."""
        files = [self.state / "postmaster.pid", self.state / "run/.s.PGSQL.5432.lock"]
        (self.state / "proc/80").mkdir()
        for name, text in (("a server", "postgres\n"), ("a process that has ended", None), ("nothing can be seen", None)):
            with self.subTest(name):
                (self.state / "signals").unlink(missing_ok=True)
                [file.write_text("80\n") for file in files]
                if text:
                    (self.state / "proc/80/comm").write_text(text)
                else:
                    (self.state / "proc/80/comm").unlink(missing_ok=True)
                if name == "nothing can be seen":
                    shutil.rmtree(self.state / "proc")
                if name == "a process that has ended":
                    self.stop(self.start())
                    continue
                status, errors = self.finish(self.run_script())
                self.assertEqual((status, self.signals(), [file.exists() for file in files]), (1, [], [True, True]))
                self.assertIn("lock file already exists", errors)

    def test_two_containers_do_not_use_the_volume_at_once(self):
        (self.state / "postmaster.pid").write_text("70\n")
        with open(self.state / "pgdata.lock", "a") as other:
            fcntl.flock(other, fcntl.LOCK_EX)
            process = self.run_script()
            time.sleep(1.5)
            self.assertEqual((process.poll(), self.signals()), (None, []))
            self.assertTrue((self.state / "postmaster.pid").exists())
            fcntl.flock(other, fcntl.LOCK_UN)
            self.wait_until_open()
            with self.assertRaises(BlockingIOError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIn("another container still has the data volume, waiting for its end", self.stop(process))
            fcntl.flock(other, fcntl.LOCK_EX)
            self.script.write_text(self.script.read_text().replace("--timeout 130", "--timeout 1"))
            (self.state / "signals").unlink()
            status, errors = self.finish(self.run_script())
            self.assertEqual((status, self.signals()), (1, []))
            self.assertIn("not started: another container still has the data volume", errors)

    def test_a_volume_without_locks_is_not_taken_for_one_in_use(self):
        (self.state / "no-locks").touch()
        status, errors = self.finish(self.run_script())
        self.assertEqual((status, self.signals()), (1, []))
        bootstrap = self.state / "bootstrap.sh"
        bootstrap.write_text((SCRIPT.parent / "bootstrap.sh").read_text().replace("data=/var/lib/postgresql/data/", f"data={self.state}/"))
        secrets = {f"TRE_{name}_PASSWORD": "x" * 32 for name in ("SUPERUSER", "OWNER", "BROKER")}
        result = subprocess.run(["bash", bootstrap], capture_output=True, text=True, timeout=10, env={
            "PATH": f"{self.state}:/usr/bin:/bin", "STATE": str(self.state), "TRE_DATA_CLASSIFICATION": "x", "TRE_TEST_FIXTURE": "false", **secrets})  # fmt: skip
        self.assertEqual((result.returncode, (self.state / "pgdata").exists()), (1, False))
        for text in (errors, result.stderr):
            self.assertIn("No locks available", text)
            self.assertIn("the data volume cannot be locked, flock ended with status 71. Its file system must support locks", text)
            self.assertNotIn("another container", text)

    def test_no_start_with_other_rules_for_logins(self):
        """The one of an earlier chart has the rule for sessions itself, so no file would keep them out."""
        include = f"include_if_exists {self.state}/run/pg_hba_sessions.conf\n"
        earlier = "hostssl  tre  +tre_reader  all  scram-sha-256\n"
        self.assertIn(include, self.hba)
        for name, text in {
            "earlier chart": self.hba.replace(include, earlier), "both": self.hba.replace(include, earlier + include),
            "after it": self.hba.replace(include, include + earlier), "neither": self.hba.replace(include, ""),
            "a comment": self.hba.replace(include, "# " + include), "another file": self.hba.replace(include, include.replace("sessions", "other")),
            "one more file": self.hba + "include other.conf\n", "everybody": self.hba.replace(include, include + "host all all all trust\n"),
            **{role: self.hba.replace(include, include + f"host tre {role} all md5\n") for role in ("tre_s_1", "tre_r_1", "tre_w_1", "+tre_run_writer")},
            "a pattern": self.hba.replace(include, include + "host tre /^tre all md5\n"), "missing": None,
        }.items():  # fmt: skip
            with self.subTest(name):
                self.rules.unlink(missing_ok=True)
                if text is not None:
                    self.rules.write_text(text)
                status, errors = self.finish(self.run_script())
                self.assertEqual((status, self.signals()), (1, []))
                self.assertIn("not started: pg_hba.conf is not the one for this script", errors)
        # Rules for logins of the chart that are no sessions.
        others = "hostssl tre +tre_other all scram-sha-256\nhostssl tre tre_airlock all scram-sha-256\n"
        self.rules.write_text(self.hba.replace(include, others + include))
        self.stop(self.start())
        (self.scripts / "pg_hba_sessions.conf").unlink()
        self.assertEqual(self.finish(self.run_script())[0], 1, "nor without the rule itself")

    def test_no_start_without_the_whole_list_of_the_session_roles(self):
        """Or a cleanup would leave some of them connected, or end others."""
        path = self.scripts / "session_roles"
        whole = path.read_text()
        lines = whole.splitlines(keepends=True)
        for text in ("", lines[-1], "".join(lines[:-1]), "".join(lines[:-2] + lines[-1:]), whole[:-4], whole + "tre_x_ one more\n", None):
            with self.subTest(text):
                path.write_text(text) if text is not None else path.unlink()
                status, errors = self.finish(self.run_script())
                self.assertEqual((status, self.signals()), (1, []))
                self.assertIn("not started: the list of the session roles is not whole", errors)

    def test_a_list_that_is_not_whole_gives_no_size(self):
        """And no cleanup: list_catalogs.awk reads it for both."""
        path = self.scripts / "shared_catalogs"
        whole = path.read_text()
        lines = whole.splitlines(keepends=True)
        reader = ["awk", "-f", SCRIPT.parent / "list_catalogs.awk", path]
        self.assertEqual(subprocess.run(reader, capture_output=True, text=True, check=True).stdout.strip().split(","), [oid for oid, _ in listed()])
        for text in ("", lines[0], "".join(lines[:-1]), "".join(lines[:-2] + lines[-1:]), whole[:-5], whole + "1 more\n", "".join(lines[:20])):
            path.write_text(text)
            result = subprocess.run(reader, capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stdout), (1, ""))
        process = self.start()
        self.wait_for_cleanups(2)
        self.assertNotIn("open", self.steps())
        self.assertEqual((self.state / "looks").exists(), False, "it is not even measured")
        path.write_text(whole)
        self.wait_until_open()
        self.look()
        self.ran()
        path.unlink()
        time.sleep(1)
        path.write_text(whole)
        self.look()
        self.assertEqual(self.ran(), [])
        self.assertIn("the size of the shared catalogs cannot be read", self.stop(process))

    def test_without_the_watch_over_the_catalogs_the_server_stops(self):
        process = self.start_open()
        os.kill(self.watch_of(process), signal.SIGKILL)
        status, errors = self.finish(process)
        self.assertEqual((status, self.signals()), (1, ["started", "SIGINT"]))
        self.assertIn("stopping: the watch over the shared catalogs ended with status 137, see docs/tre-hub.md", errors)

    def test_without_the_watch_a_server_may_take_its_time_to_stop(self):
        """As when the pod is deleted. To kill it during its checkpoint would call for a recovery."""
        (self.state / "slow").touch()
        process = self.start_open()
        os.kill(self.watch_of(process), signal.SIGKILL)
        status, _ = self.finish(process, timeout=12)
        self.assertEqual((status, self.signals()), (1, ["started", "SIGINT", "checkpoint"]))
        grace = re.search(r"terminationGracePeriodSeconds: (\d+)", (SCRIPT.parents[2] / "templates/postgres.yaml").read_text())[1]
        self.assertTrue(60 <= constant("patience") < int(grace))

    def test_a_cleanup_may_leave_no_more_than_the_margin(self):
        """256 KiB in each table, with its TOAST table, and in each index."""
        catalogs = [name for _, name in listed()]
        parts = [name for name in catalogs if not name.removeprefix("pg_toast_").isdigit()]
        self.assertEqual((len(catalogs), len(parts)), (50, 41))
        self.assertEqual((SCRIPT.parent / "reclaim_catalogs.sql").read_text().count("> 262144"), 2)
        self.assertLess(len(parts) * 0.25, constant("catalog_left"))

    def test_nothing_that_an_operator_must_repair_ends_the_watch(self):
        """Or the container would start again and again, and the database would be down."""
        for name in ("global/pg_filenode.map", "global/1261"):
            with self.subTest(missing=name):
                self.set_size(1)
                (self.state / name).rename(self.state / "away")
                for file in ("signals", "steps", "ran"):
                    (self.state / file).unlink(missing_ok=True)
                process = self.start()
                # When the third has begun, the second has failed.
                self.wait_for_cleanups(3)
                (self.state / "away").rename(self.state / name)
                self.wait_until_open()
                errors = self.stop(process)
                self.assertIn("their size cannot be read", errors)
                self.assertNotIn("the watch over the shared catalogs", errors)

    def test_only_the_files_of_the_listed_catalogs_count(self):
        """They are found through the map, because a rewrite gives them other names, with all their parts."""
        (self.state / "du").write_text('#!/usr/bin/env bash\necho "$*" > "$STATE/asked"; echo x >> "$STATE/looks"; echo du >> "$STATE/steps"; echo "1 total"\n')
        for name in ("1261_fsm", "1261.1", "1264", "12610"):
            (self.state / "global" / name).touch()
        process = self.start_open()
        self.stop(process)
        asked = {pathlib.Path(name).name for name in (self.state / "asked").read_text().split()[1:]}
        self.assertEqual(asked, {name.name for name in (self.state / "global").iterdir()} - {"pg_filenode.map", "1264", "12610"})

    def test_a_size_that_lacks_a_file_does_not_count(self):
        process = self.start_open(100)
        (self.state / "du-fails").touch()
        self.catalogs(200)
        # First, or a look in between would find 200, and no fault.
        self.set_size(100)
        (self.state / "du-fails").unlink()
        self.look()
        self.assertEqual(self.ran(), [])
        self.stop(process)

    def test_a_server_that_does_not_answer_yet_is_not_asked(self):
        (self.state / "starting").touch()
        process = self.start()
        time.sleep(1)
        self.assertEqual((self.ran(), self.steps()), ([], []), "it is not measured either, before it has recovered")
        (self.state / "starting").unlink()
        self.wait_until_open()
        self.stop(process)

    def test_a_start_that_shows_no_status_is_reported_once(self):
        """Nobody is let in then, for good, and nothing else says why. A long recovery has its status."""
        self.script.write_text(self.script.read_text().replace(f"status_limit={constant('status_limit')}\n", "status_limit=5\n"))
        file = self.state / "postmaster.pid"
        said = f"no research session can log in: {file} cannot be read or has no status"
        for name, change, times in (("gone", file.unlink, 1), ("not readable", lambda: file.chmod(0), 1), ("empty", lambda: file.write_text(""), 1), ("it recovers", lambda: None, 0)):
            with self.subTest(name):
                (self.state / "starting").touch()
                (self.state / "signals").unlink(missing_ok=True)
                process = self.start()
                change()
                time.sleep(2.5)
                self.assertEqual((self.ran(), self.steps()), ([], []))
                self.assertEqual(self.stop(process).count(said), times)
        # It goes on as soon as there is one.
        (self.state / "signals").unlink()
        process = self.start()
        file.rename(self.state / "away")
        time.sleep(2)
        (self.state / "away").rename(file)
        (self.state / "starting").unlink()
        self.wait_until_open()
        self.assertEqual(self.stop(process).count(said), 1)

    def test_catalogs_without_a_size_are_reported(self):
        process = self.start_open()
        (self.state / "du-fails").touch()
        self.look(6)
        self.assertEqual(self.ran(), [])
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


class SessionRolesTest(unittest.TestCase):
    """files/postgres/session_roles is what a cleanup ends, disables and names. A role that is not in it goes on through one."""

    def the_list(self):
        reader = ["awk", "-f", SCRIPT.parent / "list_roles.awk", SCRIPT.parent / "session_roles"]
        found = subprocess.run(reader, capture_output=True, text=True, check=True).stdout.strip()
        return re.fullmatch(r"\^\(([a-z_|]+)\)", found)[1].split("|")

    def named_in(self, text):
        """The prefixes of roles in it. A name goes on after the last "_", so the end of a string there, or a value, is one."""
        found = re.findall(r"\btre_(?:\[([a-z]+)\]|([a-z]+))_(?![a-z])", text)
        return {f"tre_{letter}_" for several, one in found for letter in (several or [one])}

    def test_the_list_has_every_kind_of_role_that_the_programs_make(self):
        """A new one of the airlock is in a program or in its SQL before it is in any database."""
        files = SCRIPT.parents[1]
        programs = {path.relative_to(files): self.named_in(path.read_text())
                    for path in sorted(files.rglob("*")) if path.suffix in (".py", ".sql", ".sh", ".conf", ".awk")}  # fmt: skip
        self.assertEqual({name for names in programs.values() for name in names}, set(self.the_list()), programs)
        for text in ("'tre_q_' || execution", 'f"tre_q_{execution}"', 'PROBE = "tre_q_"', "rolname ~ '^tre_[q]_'", "format('tre_q_%s', x)"):
            self.assertEqual(self.named_in(text), {"tre_q_"}, "this test sees a new one")

    def test_no_part_of_the_cleanup_has_a_list_of_its_own(self):
        for name in ("server.sh", "end_sessions.sql", "reclaim_catalogs.sql", "list_roles.awk", "pg_hba.conf"):
            text = (SCRIPT.parent / name).read_text()
            self.assertEqual(self.named_in(text), set(), name)
            self.assertIn("session_roles", text)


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
