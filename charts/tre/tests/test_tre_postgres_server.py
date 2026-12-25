"""files/postgres/server.sh: no query may run once the audit volume is nearly full.

The commands it calls are fakes here. verify_postgres.py fills a real volume.
"""
import pathlib
import signal
import subprocess
import tempfile
import time
import unittest

import verify_postgres

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "files/postgres/server.sh"
FAKES = {
    "du": '#!/usr/bin/env bash\n[ -e "$STATE/du-hangs" ] && exec sleep 15 2>/dev/null\necho >> "$STATE/looks"\ncat "$STATE/catalogs" 2>/dev/null\n',
    "pg_isready": '#!/usr/bin/env bash\n[ ! -e "$STATE/starting" ]\n',
    # Names the file that it was to run, and fails with that one for as long as the test wants.
    "psql": """#!/usr/bin/env bash
all="$*"; file=${all##*/}
echo "$file" >> "$STATE/ran"
[[ "$*" == *--set=ON_ERROR_STOP=1* ]] || exit 9
[ ! -e "$STATE/$file-fails" ] || { echo "ERROR: $file" >&2; exit 3; }
[ "$file" != end_sessions.sql ] || echo 2
""",
    "df": '#!/usr/bin/env bash\n[ -e "$STATE/hang" ] && exec sleep 15 2>/dev/null\ncat "$STATE/used"\n',
    # Reports each signal it receives; a stubborn one ignores the fast shutdown.
    # Not bash, which cannot trap a signal that its parent ignored.
    "postgres": """#!/usr/bin/env python3
import os, pathlib, signal, sys, time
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
        self.addCleanup(scratch.cleanup)
        self.state = pathlib.Path(scratch.name)
        self.audit = self.state / "audit"
        self.audit.mkdir()
        # The same script, with a directory for the audit log that exists here and more looks at the catalogs.
        self.script = self.state / "server.sh"
        self.script.write_text(SCRIPT.read_text().replace("audit=/var/log/tre-audit\n", f"audit={self.audit}\n")
                               .replace("while sleep 1 ", "while sleep 0.1 "))
        for name, body in FAKES.items():
            command = self.state / name
            command.write_text(body)
            command.chmod(0o755)
        self.fill(10)

    def fill(self, percent):
        (self.state / "next").write_text(f"Use%\n {percent}%\n" if percent is not None else "")
        (self.state / "next").rename(self.state / "used")

    def signals(self):
        path = self.state / "signals"
        return path.read_text().split() if path.exists() else []

    def run_script(self):
        return subprocess.Popen(
            ["bash", str(self.script)],
            env={"PATH": f"{self.state}:/usr/bin:/bin", "STATE": str(self.state)},
            stderr=subprocess.PIPE, text=True,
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
        (self.state / "next").write_text(f"{mib}\t/var/lib/postgresql/data/pgdata/global\n")
        (self.state / "next").rename(self.state / "catalogs")
        self.look()

    def look(self, times=3):
        """The first may have begun before now. When the third one begins, what the second led to is done."""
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
        process = self.start()
        self.catalogs(500)
        self.catalogs(563)
        self.assertEqual(self.ran(), [], "large, but not grown by 64")
        self.catalogs(10)
        self.catalogs(74)
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"], "it has grown from its smallest size")
        self.catalogs(100)
        self.assertEqual(self.ran(), [], "what is left after the cleanup is the new base")
        self.catalogs(138)
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        errors = self.stop(process)
        self.assertIn("the shared catalogs grew from 10 to 74 MiB (limit 64 more). Ended every research session, 2 roles."
                      " These ran ALTER, which is only a hint: tre_s_b1, see docs/tre-hub.md\n", errors)  # fmt: skip
        self.assertEqual(errors.count("Ended every research session"), 2)

    def test_sessions_that_could_not_be_ended_are_tried_again(self):
        """Also when the first ones to end made the files smaller."""
        process = self.start()
        self.catalogs(1)
        (self.state / "end_sessions.sql-fails").touch()
        self.catalogs(65)
        self.catalogs(40)
        self.assertEqual(set(self.ran()), {"end_sessions.sql"}, "and nothing is reset")
        (self.state / "end_sessions.sql-fails").unlink()
        self.look()
        self.look()
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        self.assertIn("could not all be ended, trying again: ERROR: end_sessions.sql, see", self.stop(process))

    def test_a_cleanup_that_fails_is_reported_and_ends_no_further_session(self):
        process = self.start()
        self.catalogs(1)
        (self.state / "reclaim_catalogs.sql-fails").touch()
        self.catalogs(65)
        self.catalogs(65)
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
        self.assertIn("was not given back: ERROR: reclaim_catalogs.sql, see", self.stop(process))

    def test_a_server_that_does_not_answer_yet_is_not_asked(self):
        (self.state / "starting").touch()
        process = self.start()
        self.catalogs(1)
        self.catalogs(65)
        self.assertEqual(self.ran(), [])
        (self.state / "starting").unlink()
        self.look()
        self.assertEqual(self.ran(), ["end_sessions.sql", "reclaim_catalogs.sql"])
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


class AuditCheckTest(unittest.TestCase):
    """The check that verify_postgres.py makes of a real log."""

    ALICE = "tre_s_" + "a" * 24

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
