"""files/postgres/server.sh: no query may run once the audit volume is nearly full.

The commands it calls are fakes here. verify_postgres.py fills a real volume.
"""
import os
import pathlib
import resource
import signal
import subprocess
import tempfile
import time
import unittest

import verify_postgres

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "files/postgres/server.sh"
FAKES = {
    "du": '#!/usr/bin/env bash\n[ -e "$STATE/du-hangs" ] && exec sleep 15 2>/dev/null\ncat "$STATE/catalogs" 2>/dev/null\n',
    "psql": '#!/usr/bin/env bash\necho "$*" >> "$STATE/queries"\ncat "$STATE/changed"\n',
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
        self.addCleanup(scratch.cleanup)
        self.state = pathlib.Path(scratch.name)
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

    def run_script(self, preexec_fn=None):
        return subprocess.Popen(
            ["bash", str(SCRIPT)],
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

    def test_sessions_that_grow_the_catalogs_are_ended_and_named(self):
        data = "/var/lib/postgresql/data/pgdata/global"
        process = self.start()
        (self.state / "changed").write_text("tre_s_a\ntre_s_b\n")
        (self.state / "catalogs").write_text(f"63\t{data}\n")
        time.sleep(2.5)
        self.assertFalse((self.state / "queries").exists(), "a normal size calls for nothing")
        (self.state / "catalogs").write_text(f"64\t{data}\n")
        time.sleep(2.5)
        self.assertIn("--file=/opt/tre-postgres/end_self_changed.sql", (self.state / "queries").read_text())
        self.assertIsNone(process.poll(), "the server goes on")
        process.send_signal(signal.SIGTERM)
        _, errors = self.finish(process)
        self.assertIn("the shared catalogs take 64 MiB (limit 64). Disabled the session roles"
                      " that had changed themselves: tre_s_a tre_s_b, see docs/tre-hub.md", errors)  # fmt: skip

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
