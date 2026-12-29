"""What the scripts of the airlock have in common: safe.py, how a probe ends, and the removal of what they made.

safe.py: what the scripts of the airlock print when a check fails has no credential, code or output in it.

A marker stands for each of these. It is put into everything that such a script can have at hand when it
fails, and is looked for in all that comes out, on stdout and on stderr.
"""
import ast
import base64
import contextlib
import datetime
import io
import json
import os
import pathlib
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import docker_airlock
import docker_postgres
import live_airlock
import live_check
import safe
import verify_airlock_controller
import verify_airlock_frame
import verify_airlock_job
from leaks import FORMS, MARKER, has, measured, run_apart, without

HERE = pathlib.Path(__file__).resolve().parent
# The scripts of docs/tre-airlock.md that see runs, and what they share.
SCRIPTS = ("airlock_controller_cases.py", "airlock_page_cases.py", "airlock_page_world.py", "airlock_records_cases.py", "airlock_run_cases.py", "docker_airlock.py", "docker_postgres.py", "live_airlock.py", "live_page.py",
           "verify_airlock_controller.py", "verify_airlock_frame.py", "verify_airlock_job.py", "verify_airlock_page.py", "verify_airlock_records.py", "verify_airlock_tre_db.py")  # fmt: skip


class DatabaseError(Exception):
    """As one of psycopg2, whose text has the value that was refused."""

    pgcode = "22P02"


def raised(problem, cause=None):
    try:
        raise problem from cause
    except BaseException as error:  # noqa: BLE001
        return error


FOUND = {
    "a text": MARKER,
    "bytes": MARKER.encode(),
    "a buffer": memoryview(MARKER.encode()),
    "a key": {MARKER: 1},
    "a value": {"log": {"deep": [({MARKER}, 1)]}},
    "a set": {MARKER},
    "a list that is long": [MARKER] * 100,
    "a detail with something at its end": f"run_log: {MARKER}",
    "after a line of the server": f"ERROR:  22P02: invalid input syntax: {MARKER}",
    "in base64": base64.b64encode(MARKER.encode()).decode(),
    "something else": type("Other", (), {"__repr__": lambda _: MARKER, "__str__": lambda _: MARKER})(),
    "an exception": ValueError(MARKER),
}
PROBLEMS = {
    "an exception": lambda: raised(ValueError(MARKER)),
    "one of the database": lambda: raised(DatabaseError(f'invalid input syntax for type integer: "{MARKER}"')),
    "a command that failed": lambda: raised(subprocess.CalledProcessError(3, ["psql", MARKER], MARKER, f"ERROR:  42501: {MARKER}")),
    "one that took too long": lambda: raised(subprocess.TimeoutExpired(["psql", MARKER], 5, MARKER.encode(), MARKER.encode())),
    "a check": lambda: raised(safe.Failed("a check", {"code": MARKER})),
    "one of the live tests": lambda: raised(live_airlock.Stopped("a fixed text", {"code": MARKER})),
    "a cause": lambda: raised(RuntimeError("x"), raised(KeyError(MARKER))),
    "several": lambda: raised(ExceptionGroup(MARKER, [raised(ValueError(MARKER)), raised(OSError(5, MARKER))])),
    "a name of a file": lambda: raised(FileNotFoundError(2, "not there", MARKER)),
}


# `shown` lets each of these through where the chart's own programs or records have it. In a stream or a log it can be a password or a submission.
HARMLESS_ELSEWHERE = (next(text for text in sorted(safe.FIXED) if len(text) > 9), "01234567-89ab-cdef-0123-456789abcdef", "SELECT 1", "tre_r_0123", "true")


class SafeTest(unittest.TestCase):
    def nothing_of_it(self, text):
        without(self, text)

    def said(self, work):
        """All that it prints."""
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            work()
        return out.getvalue(), err.getvalue()

    def test_what_a_check_found(self):
        for what, found in FOUND.items():
            with self.subTest(what):
                out, err = self.said(lambda: safe.write(safe.line("the name of the check", False, found)))  # noqa: B023
                self.assertTrue(out.startswith("FAIL the name of the check "))
                self.nothing_of_it(out)
                self.assertEqual(len(err), 0)
        # But two of them can be compared, and what is no text of anybody is there.
        has(self, safe.shown(MARKER), str(len(MARKER)))
        self.assertTrue(safe.shown(MARKER) == safe.shown(MARKER) != safe.shown(MARKER + "x"))
        self.assertEqual(safe.shown({"failed": "time-limit", 1: datetime.date(2030, 1, 1)}), "{'failed': 'time-limit', 1: 2030-01-01}")
        has(self, safe.shown(FOUND["after a line of the server"]), "SQLSTATE 22P02")

    def test_an_exception_and_all_that_belongs_to_it(self):
        for what, problem in PROBLEMS.items():
            with self.subTest(what):
                out, err = self.said(lambda: safe.failed(problem()))  # noqa: B023
                self.nothing_of_it(out)
                self.assertEqual(len(err), 0)
                self.assertTrue("test_tre_safe.py:" in out)
        for what, word in (("a command that failed", "exit status 3"), ("one of the database", "SQLSTATE 22P02"), ("a cause", "KeyError")):
            has(self, self.said(lambda: safe.failed(PROBLEMS[what]()))[0], word)  # noqa: B023

    def test_what_nobody_catches(self):
        """As a program of its own, because that is where it matters: in the main thread and in another one."""
        program = f"""
import sys, threading
sys.path.insert(0, {str(HERE)!r})
import safe
safe.catch_all()
def fails(code={MARKER!r}):
    raise ValueError(code)
other = threading.Thread(target=fails)
other.start(); other.join()
fails()
"""
        done = run_apart(sys.executable, "-c", program)
        self.assertEqual(measured(done), (1, "nothing on stderr"))
        self.assertEqual(done.stdout.count("ValueError"), 2)
        self.nothing_of_it(done.stdout)

    def test_what_a_command_wrote(self):
        """Nothing of it as it is, also not what would be harmless elsewhere: nobody knows here whose text it is. Wherever it goes on to."""
        for past in HARMLESS_ELSEWHERE:
            self.assertTrue(safe.shown(past) == repr(past))
            for said in (past, f"{past}\n", f"  {past}  "):
                command = ["kubectl", past]
                problems = [subprocess.CalledProcessError(1, command, *streams) for streams in ((said, None), (None, said), (said, said), (said.encode(), said.encode()))]
                problems += [subprocess.TimeoutExpired(command, 5, *streams) for streams in ((said, None), (None, said.encode()))]
                problems.append(safe.Failed("a check", safe.Raw(said)))
                for number, problem in enumerate(problems):
                    with self.subTest(number=number):
                        out, _ = self.said(lambda: safe.failed(raised(problem)))  # noqa: B023
                        without(self, out, (past,))
                done = safe.raw(subprocess.CompletedProcess(command, 1, said, said))
                for number, found in enumerate((done.stdout, done.stderr.strip(), done.stdout + "", done.stdout[:-1], done.stdout.splitlines(), done.stdout.split("|"), done.stdout.partition("|"),
                                                (1, done.stderr), {"run": done.stdout}, {"status": 0, "out": said, "error": said}, [{"stderr": said.encode()}],
                                                {done.stdout.strip(): 1})):  # fmt: skip
                    with self.subTest(found=number):
                        without(self, safe.shown(found), (past,))
        self.assertIsNone(safe.raw(subprocess.CompletedProcess([], 0)).stdout)
        # What it has of the server's own is still there.
        has(self, safe.shown(safe.Raw(FOUND["after a line of the server"])), "SQLSTATE 22P02")
        with mock.patch.object(live_check, "kubectl", lambda *_, **__: subprocess.CompletedProcess([], 1, "SELECT 1", "SELECT 1")):
            for number, ask in enumerate((lambda: live_airlock.kubectl("get", "pods"), lambda: live_airlock.lines_of("tre", "x"))):
                with self.subTest(ask=number), self.assertRaises(live_airlock.Stopped) as caught:
                    ask()
                without(self, str(caught.exception), ("SELECT 1",))
            without(self, safe.shown(live_airlock.Airlock.creates(None, {})), ("SELECT 1",))
            without(self, safe.shown(live_airlock.Airlock.as_controller(None, "get", "pods")), ("SELECT 1",))
        without(self, live_airlock.described(live_check.CannotCheck("SELECT 1")), ("SELECT 1",))
        with mock.patch.object(subprocess, "run", lambda *_, **__: subprocess.CompletedProcess([], 1, "SELECT 1", "SELECT 1")):
            without(self, safe.shown(verify_airlock_frame.Cluster("x").run("true")), ("SELECT 1",))
            without(self, safe.shown(docker_postgres.docker("ps")), ("SELECT 1",))
        # The table of the pods is shown as it is, and an error in its place is not.
        for status, said, is_shown in ((0, "NAME READY\nx 1/1", True), (1, "NAME READY\nx 1/1", False), (0, "SELECT 1", False), (1, "SELECT 1", False)):
            with self.subTest(status=status, is_shown=is_shown), mock.patch.object(verify_airlock_frame.Cluster, "run", lambda *_, **__: (status, safe.Raw(said))):  # noqa: B023
                self.assertEqual(said in safe.shown(verify_airlock_frame.Cluster("x").table("pods")), is_shown)

    def test_a_script_that_another_one_starts(self):
        """What it wrote past safe.py, such as an error of the interpreter, is only measured, on both streams."""
        mark = safe.marked()
        self.assertNotEqual(mark, safe.marked())
        program = f"""
import sys
sys.path.insert(0, {str(HERE)!r})
import safe
safe.write("ok   a check", "two\\nlines")
if sys.argv[1] == "past":
    print({MARKER!r}, flush=True)
if sys.argv[1] == "complains":
    print({MARKER!r}, file=sys.stderr)
sys.exit(3 if sys.argv[1] == "fails" else 0)
"""
        for how, status in (("well", 0), ("past", 0), ("complains", 0), ("fails", 3)):
            with self.subTest(how):
                done = run_apart(sys.executable, "-c", program, how, env=mark)
                lines, good = safe.outcome("the script", done.returncode, done.stdout, done.stderr, mark)
                self.nothing_of_it("\n".join(lines))
                self.assertTrue(lines[:3] == ["ok   a check", "two", "lines"])
                self.assertEqual((good, len(lines)), (how == "well", 3 + (how != "well")))
                self.assertTrue(good or f"the script ended with {status}, " in lines[3])
        # Not even what would be harmless elsewhere: nobody knows here whose text it is.
        for past in HARMLESS_ELSEWHERE:
            for streams in ((past, ""), (f"{past}\n", ""), ("", past), ("", f"{past}\n")):
                lines, good = safe.outcome("the script", 0, *streams, mark)
                without(self, "\n".join(lines), (past,))
                self.assertFalse(good)
                self.assertRegex(lines[-1], r"^     the script ended with 0, past safe\.py it wrote \d+ characters, and on stderr \d+$")
        # A line with the mark of another start is none.
        lines, good = safe.outcome("the script", 0, f"{safe.marked()[safe.MARK]}{MARKER}\n", "", mark)
        self.assertFalse(good)
        self.nothing_of_it("\n".join(lines))

    def test_the_parent_in_k3s(self):
        """The script that starts itself for each version passes on what came through safe.py, and nothing else of both streams."""
        with tempfile.TemporaryDirectory() as folder:
            child = pathlib.Path(folder, "child.py")
            verify_airlock_controller.LAST.clear()
            self.addCleanup(verify_airlock_controller.LAST.clear)
            for body, good in (("", True), (f"print({MARKER!r})", False), (f"print({MARKER!r}, file=sys.stderr)", False), (f"raise ValueError({MARKER!r})", False)):
                child.write_text(f"import sys\nsys.path.insert(0, {str(HERE)!r})\nimport safe\nsafe.write('ok   a check')\n{body}\n")
                found = []
                with self.subTest(good=good), mock.patch.object(verify_airlock_controller, "__file__", str(child)):
                    out, err = self.said(lambda: found.append(verify_airlock_controller.one_version(0, "archive", "name")))  # noqa: B023
                    self.assertEqual((found, len(err)), ([good], 0))
                    self.nothing_of_it(out)
                    self.assertEqual(sum(line.endswith(": ok   a check") for line in out.splitlines()), 1)
                    # What it said last is said again at the end, and is what was printed.
                    self.assertEqual(list(verify_airlock_controller.LAST.values()), [] if good else [out.splitlines()[-15:]])
                    with mock.patch.object(verify_airlock_controller, "every_version", lambda: good):  # noqa: B023
                        end, _ = self.said(lambda: verify_airlock_controller.main("k3s"))
                    self.assertEqual(end.splitlines()[-len(out.splitlines()):] == out.splitlines(), not good)

    def test_a_script_that_does_not_end(self):
        """It is asked to, then killed and waited for, before the timers are gone that would have done it."""
        with tempfile.TemporaryDirectory() as folder:
            child = pathlib.Path(folder, "child.py")
            child.write_text("import os, signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\nprint(os.getpid(), flush=True)\ntime.sleep(60)\n")
            started, real = [], subprocess.Popen
            with (mock.patch.object(verify_airlock_controller, "__file__", str(child)), mock.patch.object(verify_airlock_controller, "ENDING", 0.2),
                  mock.patch.object(verify_airlock_controller.subprocess, "Popen", lambda *args, **options: started.append(real(*args, **options)) or started[-1]),
                  mock.patch.object(safe, "passed_on", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt)):  # fmt: skip
                verify_airlock_controller.one_version(0, "archive", "name")
            self.assertEqual([process.returncode for process in started], [-signal.SIGKILL])

    def test_a_check_that_looks_for_a_leak(self):
        """When it finds one, it is the last one to say what it is."""
        for text in (f"x {MARKER} y", f"SELECT 1 -- tre-live-check-{MARKER}", base64.b64encode(MARKER.encode()).decode()):
            with self.assertRaises(safe.Failed) as caught:
                verify_airlock_controller.nothing_is_in("an event", text, {MARKER, "another password"})
            out, _ = self.said(lambda: safe.failed(caught.exception))  # noqa: B023
            self.nothing_of_it(out)
            self.assertFalse("tre-live-check-" in out)
            with self.assertRaises(AssertionError) as caught:
                without(self, text, (*FORMS, "SELECT"))
            self.nothing_of_it(str(caught.exception))
        verify_airlock_controller.nothing_is_in("an event", "a text", {MARKER})
        # And a program that hangs does not show what it was.
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["python3", "-c", MARKER], 60, MARKER)), self.assertRaises(AssertionError) as caught:
            run_apart("python3", "-c", MARKER)
        self.nothing_of_it(str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)

    def test_the_log_of_the_controller(self):
        """Its lines are there by their own form, and every substitution is measured."""
        execution = "0" * 32
        log = (f"2030-01-01 10:00:00,000 INFO run started: execution={execution}\n2030-01-01 10:00:00,000 WARNING no answer whether this run is over: execution={execution} answer={MARKER}\n"
               f"psycopg2.errors.InvalidTextRepresentation: {MARKER}\n"
               f"2030-01-01 10:00:00,000 ERROR pass ended, trying again: OperationalError\n2030-01-01 10:00:00,000 WARNING another controller is at work, waiting\n")  # fmt: skip
        lines = safe.log_lines(log)
        self.nothing_of_it("\n".join(lines))
        self.assertEqual(len(lines), 5)
        self.assertEqual(lines[3], f"pass ended, trying again: {safe.measured('OperationalError')}")
        self.assertEqual(lines[4], "another controller is at work, waiting")
        self.assertTrue(lines[1].startswith("no answer whether this run is over: execution=<str of 32, "))
        # Every substitution in a recognised log line is measured, including error-like names, numbers and otherwise harmless texts.
        for case, secret in enumerate((*HARMLESS_ELSEWHERE, "SecretTokenError", "LeakedFound", "12345678", "OperationalError")):
            for line in (
                f"2030-01-01 10:00:00,000 ERROR pass ended, trying again: {secret}\n",
                f"2030-01-01 10:00:00,000 ERROR {secret}, trying again: {secret}\n",
                f"2030-01-01 10:00:00,000 WARNING no answer whether this run is over: execution={execution} answer={secret}\n",
                f"2030-01-01 10:00:00,000 ERROR request failed: GET /x error={secret}\n",
                f"unprefixed pass ended, trying again: {secret}\n",
            ):
                with self.subTest(case=case, prefixed=line.startswith("2030")):
                    rendered = "\n".join(safe.log_lines(line))
                    without(self, rendered, (secret,))
                    if not line.startswith("2030"):
                        self.assertFalse("pass ended, trying again:" in rendered)
        # A line that has none of these forms can be anything, wherever it stands.
        for past in HARMLESS_ELSEWHERE:
            for log in (past, f"{past}\n", f"  {past}\n", f"2030-01-01 10:00:00,000 INFO {past}\n", f"Traceback (most recent call last):\n{past}\n"):
                without(self, "\n".join(safe.log_lines(log)), (past,))

    def test_raw_container_output_in_job_verifier(self):
        """A joined container log and a decoded termination message stay measured through to safe.Failed."""
        for case, past in enumerate((*HARMLESS_ELSEWHERE, MARKER)):
            with self.subTest(case=case):
                pod = {
                    "metadata": {"name": "run-x-pod"},
                    "status": {
                        "initContainerStatuses": [{"name": "run", "restartCount": 0, "state": {"terminated": {"exitCode": 0, "message": past}}}],
                        "containerStatuses": [{"name": "collect", "restartCount": 0, "state": {"terminated": {"exitCode": 0, "message": past}}}],
                    },
                }
                k3s = mock.Mock()
                k3s.kubectl.side_effect = lambda *args, **_: safe.Raw(json.dumps({"items": [pod]})) if "get" in args else safe.Raw(past)
                run = verify_airlock_job.Run.__new__(verify_airlock_job.Run)
                run.k3s, run.names = k3s, ["run-x"]
                logs = run.logs()
                with self.assertRaises(safe.Failed) as caught:
                    verify_airlock_job.expect("both logs are empty", logs == "", logs)
                without(self, str(caught.exception), (past,))
                self.assertTrue(isinstance(logs, safe.Raw))
                [ended] = run.pod()["status"]["initContainerStatuses"]
                with self.assertRaises(safe.Failed) as caught:
                    verify_airlock_job.expect("the termination message is in the status of the pod", False, ended)
                without(self, str(caught.exception), (past,))
                self.assertTrue(isinstance(ended["state"]["terminated"]["message"], safe.Raw))

    def test_unit_tests_do_not_print_their_secret_marker_on_failure(self):
        """When a unit test with a synthetic credential fails, unittest output never prints that marker."""
        import test_tre_airlock_execution
        import test_tre_airlock_job
        import test_tre_airlock_records
        import test_tre_airlock_submission
        import test_tre_render

        def run_one(test_case, with_suite=False):
            stream = io.StringIO()
            target = unittest.TestSuite([test_case]) if with_suite else test_case
            result = unittest.TextTestRunner(stream=stream, verbosity=0).run(target)
            return result, stream.getvalue()

        # 1. test_tre_airlock_execution: returned 404 body with MARKER or unexpected NoAnswer must not print MARKER.
        with mock.patch.object(test_tre_airlock_execution.kubernetes.Kubernetes, "job", lambda *_: {"kind": "Status", "message": MARKER}):
            result, out = run_one(test_tre_airlock_execution.KubernetesTest("test_that_it_is_not_there_is_an_answer"), with_suite=True)
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out)

        with mock.patch.object(test_tre_airlock_execution.kubernetes.Kubernetes, "job", lambda *_: {"kind": "Status", "message": MARKER}):
            result, out = run_one(test_tre_airlock_execution.KubernetesTest("test_the_table_of_a_404"), with_suite=True)
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out)

        with mock.patch.object(test_tre_airlock_execution.kubernetes.Kubernetes, "job", side_effect=test_tre_airlock_execution.kubernetes.NoAnswer(f"404 {MARKER}")):
            result, out = run_one(test_tre_airlock_execution.KubernetesTest("test_the_table_of_a_404"), with_suite=True)
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out)

        with mock.patch.object(test_tre_airlock_execution.kubernetes.Kubernetes, "template", side_effect=test_tre_airlock_execution.kubernetes.NoAnswer(f"unexpected {MARKER}")):
            result, out = run_one(test_tre_airlock_execution.KubernetesTest("test_that_it_is_not_there_is_an_answer"), with_suite=True)
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out)

        with mock.patch.object(test_tre_airlock_execution.kubernetes.Kubernetes, "job", side_effect=test_tre_airlock_execution.kubernetes.NoAnswer(f"503 {MARKER}")):
            result, out = run_one(test_tre_airlock_execution.KubernetesTest("test_every_other_status_is_no_answer_and_nothing_is_sent_twice"), with_suite=True)
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out)

        # 2. test_tre_airlock_records: wrong Secret value or echoed rejected weak password must not print secret.
        secret_obj = {"kind": "Secret", "metadata": {"name": "tre-airlock-secrets"}, "stringData": {"controller-password": "wrong"}}
        with mock.patch.object(test_tre_airlock_records.AirlockRecordsTest, "one", classmethod(lambda cls, *_: secret_obj)), \
                mock.patch.object(test_tre_airlock_records.AirlockRecordsTest, "manifests", [], create=True):
            result, out = run_one(test_tre_airlock_records.AirlockRecordsTest("test_the_secrets"))
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out, ("PLAINTEXT",))

        weak_31 = "x" * 31
        echo_weak = subprocess.CompletedProcess(["bash"], 1, "", f"rejected {weak_31}\n")
        with mock.patch.object(test_tre_airlock_records.subprocess, "run", lambda *_, **__: echo_weak):
            result, out = run_one(test_tre_airlock_records.AirlockRecordsTest("test_the_scripts_refuse_a_weak_or_missing_password"))
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out, (weak_31,))

        # 3. test_tre_airlock_submission: wrong value in on Secret (with password in another field), leaked key in off Secret, echoed weak password, and positional connect arg.
        pw = test_tre_airlock_submission.AIRLOCK_SECRETS["postgresAirlockPassword"]
        good_on = {
            ("Secret", "tre-data", "tre-data-secrets"): {"stringData": {"postgres-airlock-password": pw}},
            ("Secret", "tre-airlock", "tre-airlock-secrets"): {"stringData": {"postgres-airlock-password": pw}},
        }
        bad_on_value = {
            ("Secret", "tre-data", "tre-data-secrets"): {"stringData": {"postgres-airlock-password": "wrong", "other": pw}},
            ("Secret", "tre-airlock", "tre-airlock-secrets"): {"stringData": {"postgres-airlock-password": pw}},
        }
        good_off = {("Secret", "tre-data", "tre-data-secrets"): {"stringData": {"other": test_tre_airlock_submission.SECRETS["postgresOwnerPassword"]}}}
        bad_off = {("Secret", "tre-data", "tre-data-secrets"): {"stringData": {"postgres-airlock-password": "x", "other": test_tre_airlock_submission.SECRETS["postgresOwnerPassword"]}}}
        with mock.patch.object(test_tre_airlock_submission.SubmissionRenderTest, "on", bad_on_value, create=True), \
                mock.patch.object(test_tre_airlock_submission.SubmissionRenderTest, "off", good_off, create=True):
            result, out = run_one(test_tre_airlock_submission.SubmissionRenderTest("test_the_password_is_in_two_secrets_and_nowhere_else"))
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out, ("PLAINTEXT",))

        with mock.patch.object(test_tre_airlock_submission.SubmissionRenderTest, "on", good_on, create=True), \
                mock.patch.object(test_tre_airlock_submission.SubmissionRenderTest, "off", bad_off, create=True):
            result, out = run_one(test_tre_airlock_submission.SubmissionRenderTest("test_the_password_is_in_two_secrets_and_nowhere_else"))
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out, ("PLAINTEXT",))

        with mock.patch.object(test_tre_airlock_submission.subprocess, "run", lambda *_, **__: echo_weak):
            result, out = run_one(test_tre_airlock_submission.SubmissionRenderTest("test_the_bootstrap_refuses_a_weak_or_missing_password"))
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out, (weak_31,))

        real_read = test_tre_airlock_submission.controller.read_passwords
        def leaky_read_passwords(environ):
            try:
                return real_read(environ)
            except SystemExit:
                raise SystemExit(f"bad password: {weak_31}") from None
        with mock.patch.object(test_tre_airlock_submission.controller, "read_passwords", leaky_read_passwords):
            result, out = run_one(test_tre_airlock_submission.ControllerTest("test_weak_and_missing_passwords"))
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out, (weak_31,))

        orig_connect = test_tre_airlock_submission.controller.Controller.connect
        def leaky_positional_connect(self_ctrl, which):
            test_tre_airlock_submission.tre_db.psycopg2.connect(f"postgresql://u:{MARKER}@h/d")
            return mock.MagicMock(autocommit=True)
        with mock.patch.object(test_tre_airlock_submission.controller.Controller, "connect", leaky_positional_connect):
            result, out = run_one(test_tre_airlock_submission.ControllerTest("test_a_connection_that_is_lost_is_noticed_at_both_ends"))
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out)

        def leaky_kwarg_connect(self_ctrl, which):
            test_tre_airlock_submission.tre_db.psycopg2.connect(**{MARKER: "x"})
            return mock.MagicMock(autocommit=True)
        with mock.patch.object(test_tre_airlock_submission.controller.Controller, "connect", leaky_kwarg_connect):
            result, out = run_one(test_tre_airlock_submission.ControllerTest("test_a_connection_that_is_lost_is_noticed_at_both_ends"))
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out)
        self.assertIs(test_tre_airlock_submission.controller.Controller.connect, orig_connect)

        # 4. test_tre_render: a leaked secret in a rendered manifest must not print PLAINTEXT.
        leaked_sops = [{"kind": "ConfigMap", "metadata": {"name": "leaked"}, "data": {"x": test_tre_render.SECRETS["hubCookieSecret"]}}]
        with mock.patch.object(test_tre_render.RenderTest, "sops", leaked_sops, create=True):
            result, out = run_one(test_tre_render.RenderTest("test_secrets_reach_only_their_own_objects"))
        self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
        without(self, out, ("PLAINTEXT",))

        # 5. test_tre_airlock_job: a collector leaking MARKER on stdout/stderr or in SystemExit.code must not print MARKER.
        for returned in ((1, MARKER), (MARKER, "")):
            with mock.patch.object(test_tre_airlock_job.CollectorTest, "collect", lambda *_, r=returned: r):
                result, out = run_one(test_tre_airlock_job.CollectorTest("test_any_other_error_is_another_status_and_no_second_try"))
            self.assertEqual((len(result.failures) > 0, len(result.errors)), (True, 0))
            without(self, out)

    def test_the_live_tests(self):
        """Every way in which they print something that they found."""
        report = live_check.Report()
        said, undo = live_airlock.Said(report), live_airlock.Undo(report)
        test = live_airlock.Test(report, None, {}, "")

        def fails(problem):
            def work():
                raise problem()

            return work

        def all_of_it():
            for found in FOUND.values():
                said.check("a check", False, found)
                said.check("a check", False, 1, found)
            for number, problem in enumerate(PROBLEMS.values()):
                test.stopped = False
                test.section(f"section {number}", fails(problem))
                undo.add("node", fails(problem), lambda: False, "by hand")
                undo.run("node")
            test.stopped = False
            test.section("one of kubectl", fails(lambda: live_check.CannotCheck(f"kubectl get: {MARKER}")))
            test.section("and one that ends the tests", fails(lambda: live_airlock.Stopped("a fixed text", {"code": MARKER})))
            report.finish()

        with mock.patch.object(live_airlock.time, "sleep", lambda _: None):
            out, err = self.said(all_of_it)
        self.nothing_of_it(out + err)
        self.assertGreater(out.count("FAIL"), 30)

    def test_each_script_prints_through_it(self):
        """No other way to print, no text of an error, and nothing that was found in the text of an exception."""
        for name in SCRIPTS:
            tree = ast.parse((HERE / name).read_text())
            allowed = {node.lineno for part in ast.walk(tree) if isinstance(part, ast.FunctionDef) and part.name == "ask_operator" for node in ast.walk(part) if hasattr(node, "lineno")}
            wrapped = {each.lineno for node in ast.walk(tree) if isinstance(node, ast.Call) and ast.unparse(node.func) == "safe.raw" for each in node.args}
            for node in ast.walk(tree):
                where = f"{name}:{getattr(node, 'lineno', 0)}"
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    self.assertNotIn("traceback", [alias.name for alias in node.names] + [getattr(node, "module", None)], where)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertFalse(node.func.id == "print" and node.lineno not in allowed, where)
                    self.assertFalse(node.func.id in ("AssertionError", "RuntimeError", "Exception") and any(not isinstance(each, ast.Constant) for each in node.args), where)
                # What a command wrote is measured, wherever it goes on to.
                if isinstance(node, ast.Call) and ast.unparse(node.func) == "subprocess.run":
                    self.assertIn(node.lineno, wrapped, where)
                if isinstance(node, ast.Assert):
                    self.assertTrue(node.msg is None or isinstance(node.msg, ast.Constant), where)

    def test_the_lint_sees_each_script(self):
        """A new script of the airlock is on the list."""
        there = {path.name for pattern in ("verify_airlock_*.py", "airlock_*_cases.py", "airlock_*_world.py", "live_airlock.py", "live_page.py") for path in HERE.glob(pattern)}
        self.assertEqual(there, set(SCRIPTS) - {"docker_airlock.py", "docker_postgres.py"})


class RunsTest(unittest.TestCase):
    """What verify_airlock_controller.py looks for in the log of the node, in the events and in that of the controller."""

    EXECUTIONS = [f"{number:032x}" for number in range(12)]
    LOGIN = {f"PLAINTEXT-login-{number}" for number in range(9)}

    @staticmethod
    def password(execution, whose):
        return f"PLAINTEXT-{whose}-{execution}"

    def log(self, *executions):
        """As the controller has it before it makes the roles: whether the run got a Job then is not in here."""
        return "".join(f"2030-01-01 10:00:00,000 INFO run reserved: export={'0' * 8}-0000-4000-8000-{'0' * 12} execution={execution}\n" for execution in executions)

    def known(self, **changes):
        """The passwords of each run."""
        return {execution: {self.password(execution, whose) for whose in ("reader", "writer")} for execution in self.EXECUTIONS} | changes

    def test_the_passwords_of_both_roles_are_looked_for(self):
        words = verify_airlock_controller.to_look_for(self.log(*self.EXECUTIONS), self.known(), self.LOGIN)
        self.assertEqual(len(words), 9 + 24)
        for whose in ("reader", "writer"):
            for execution in self.EXECUTIONS:
                for text in (self.password(execution, whose), base64.b64encode(self.password(execution, whose).encode()).decode()):
                    with self.subTest(whose=whose, execution=self.EXECUTIONS.index(execution)), self.assertRaises(safe.Failed) as caught:
                        verify_airlock_controller.nothing_is_in("an event", f"x {text} y", words)
                    without(self, str(caught.exception), ("PLAINTEXT", execution))
        verify_airlock_controller.nothing_is_in("an event", "x", words)

    def test_one_that_is_not_known_is_an_error(self):
        """However many others there are."""
        log, one = self.log(*self.EXECUTIONS), self.EXECUTIONS[3]
        reader = self.password(one, "reader")
        many = self.LOGIN | {f"PLAINTEXT-more-{number}" for number in range(100)}
        ways = {f"{what}": (log, self.known(**{one: given}), many) for what, given in (("only the reader", {reader}), ("no writer", {reader, None}), ("an empty one", {reader, ""}), ("none", set()))}
        ways["a run is missing"] = log, {execution: given for execution, given in self.known().items() if execution != one}, many
        ways["one of another run"] = log, self.known(**{one: {reader, self.password(self.EXECUTIONS[4], "writer")}}), many
        ways["the databases are missing"] = log, self.known(), set()
        ways["no run was logged"] = "", self.known(), many
        for what, given in ways.items():
            with self.subTest(what), self.assertRaises(safe.Failed) as caught:
                verify_airlock_controller.to_look_for(*given)
            without(self, str(caught.exception), ("PLAINTEXT",))

    def followed(self, *answers, end_version="11", keep_runs=None):
        """What it finds when the API server gives these answers, one to each look, and then nothing new."""
        left, asked = list(answers), []
        versions = iter(("5", end_version))

        def raw(path, *_):
            asked.append(path)
            answer = left.pop(0) if left else ""
            if isinstance(answer, Exception):
                raise answer
            return answer

        listed = mock.Mock(jobs_listed=lambda: (next(versions, end_version), {}))
        with mock.patch.object(live_airlock, "raw", raw), mock.patch.object(verify_airlock_controller.time, "sleep"):
            runs = verify_airlock_controller.Runs(listed)
            if keep_runs is not None:
                keep_runs.append(runs)
            while left and runs.thread.is_alive():
                runs.thread.join(0.01)
            return runs.all(), [path.partition("resourceVersion=")[2].partition("&")[0] for path in asked]

    def change(self, version, kind="ADDED", execution=EXECUTIONS[0], uid=None, **changes):
        annotations = {f"tre-airlock/{whose}-password": self.password(execution, whose) for whose in ("reader", "writer")} | changes
        metadata = {"resourceVersion": version} | ({} if uid is False else {"uid": uid or f"uid-{execution}"})
        return json.dumps({"type": kind, "object": {"metadata": metadata, "spec": {"template": {"metadata": {
            "labels": {live_airlock.EXECUTION: execution}, "annotations": annotations}}}}}) + "\n"  # fmt: skip

    def test_each_job_is_seen(self):
        """Also one that was there between two looks, and when an answer is lost or ends in the middle."""
        first, second, third = self.EXECUTIONS[:3]
        half = self.change("8", execution=second)[:-40]
        mark = json.dumps({"type": "BOOKMARK", "object": {"metadata": {"resourceVersion": "9"}}}) + "\n"
        found, asked = self.followed(self.change("6") + self.change("7", "DELETED"), live_check.CannotCheck("x"), self.change("7", "MODIFIED") + half, self.change("8", execution=second) + mark,
                                     self.change("11", "DELETED", execution=third))  # fmt: skip
        self.assertTrue(found == {each: self.known()[each] for each in (first, second, third)})
        self.assertEqual(asked[:5], ["5", "7", "7", "7", "9"])
        self.assertEqual(asked[-1], "11")
        # What the server has thrown away is an error, and no gap.
        with self.assertRaises(safe.Failed):
            self.followed(json.dumps({"type": "ERROR", "object": {"code": 410}}))

    def test_changed_uid_or_pair_keeps_every_pair_and_refuses(self):
        """An earlier Job's credentials are never overwritten, and a changed UID, missing UID or changed pair fails."""
        first = self.EXECUTIONS[0]
        later_reader, later_writer = "PLAINTEXT-later-reader-" + "a" * 16, "PLAINTEXT-later-writer-" + "b" * 16
        cases = (
            ("changed uid and pair", self.change("6") + self.change("7", uid="uid-other", **{"tre-airlock/reader-password": later_reader, "tre-airlock/writer-password": later_writer}), {later_reader, later_writer}),
            ("changed uid only", self.change("6") + self.change("7", uid="uid-other"), set()),
            ("changed pair same uid", self.change("6") + self.change("7", **{"tre-airlock/reader-password": later_reader}), {later_reader}),
            ("missing uid", self.change("7", uid=False), set()),
        )
        for what, stream, extra in cases:
            kept = []
            with self.subTest(what), self.assertRaises(safe.Failed) as caught:
                self.followed(stream, end_version="7", keep_runs=kept)
            without(self, str(caught.exception), ("PLAINTEXT",))
            self.assertIn("UID or passwords", str(caught.exception), what)
            self.assertTrue((self.known()[first] | extra) <= kept[0].found[first], what)

    def test_empty_last_watch_response_is_refused_below_goal(self):
        """If the server advanced beyond the last seen event and the final watch returns nothing, Runs.all fails."""
        with self.assertRaises(safe.Failed):
            self.followed(self.change("6"), end_version="7")

    def test_sensitive_fields_and_other_credential_forms(self):
        """Purpose, SQL, Authorization headers (plain and JSON-serialized), PEM keys without count inflation, base64 run passwords, and events outside tre-run."""
        pem = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----\n"
        whole_pem_b64 = base64.b64encode(pem.encode()).decode()
        twice_pem_b64 = base64.b64encode(whole_pem_b64.encode()).decode()
        manifests = [{"kind": "Secret", "stringData": {"tls.key": pem, "tls.crt": "cert", "pw": MARKER}}]
        logins = verify_airlock_frame.logins_of(manifests)
        # One entry per distinct source credential: adding PEM search forms must not inflate credential counts.
        self.assertEqual(len(logins), 2)
        self.assertTrue(pem in logins and MARKER in logins and "cert" not in logins)
        eight_with_pem = logins | {f"PLAINTEXT-login-{i}" for i in range(6)}
        self.assertEqual(len(eight_with_pem), 8)
        with self.assertRaises(safe.Failed):
            verify_airlock_controller.to_look_for(self.log(*self.EXECUTIONS), self.known(), eight_with_pem)

        # There.submit injects both PURPOSE_MARKER and SQL_MARKER into the submitted row.
        submitted_sql = []
        there_stub = verify_airlock_controller.There.__new__(verify_airlock_controller.There)
        with mock.patch.object(live_airlock, "lines_of", lambda db, sql: submitted_sql.append((db, sql))):
            there_stub.submit("alice@example.org", "psql", "SELECT 1;")
        self.assertEqual(len(submitted_sql), 1)
        self.assertTrue(verify_airlock_controller.PURPOSE_MARKER in submitted_sql[0][1] and verify_airlock_controller.SQL_MARKER in submitted_sql[0][1])

        # Serialized JSON event messages with escaped quotes and newlines around Authorization headers.
        serialized_dict_auth = json.dumps({"items": [{"metadata": {"namespace": "tre-airlock"}, "message": '{"Authorization": "Bearer opaque-value"}'}]})
        serialized_nl_auth = json.dumps({"items": [{"metadata": {"namespace": "tre-airlock"}, "message": "failed request\nAuthorization: Bearer opaque-value"}]})

        # Purpose, SQL marker, raw SQL (when requested), Authorization headers (raw + JSON-serialized), PEM body line and whole PEM base64.
        for case, (text, sql_statement) in enumerate((
            (f"x {verify_airlock_controller.PURPOSE_MARKER} y", False),
            (base64.b64encode(verify_airlock_controller.PURPOSE_MARKER.encode()).decode(), False),
            (f"x {verify_airlock_controller.SQL_MARKER} y", False),
            ("2030-01-01 INFO SELECT count(*) FROM x", True),
            ("Authorization: Bearer eyJhbGciOiJFUzI1NiJ9.payload.sig", False),
            ("Authorization: token alice~0123456789abcdef", False),
            ("Authorization: Basic dXNlcjpwYXNz", False),
            ("headers={'authorization': 'Bearer xyz'}", False),
            ("Bearer eyJhbGciOiJFUzI1NiJ9.payload.sig", False),
            (serialized_dict_auth, False),
            (serialized_nl_auth, False),
            (f"data: {pem.splitlines()[1]}", False),
            (f"data: {whole_pem_b64}", False),
            (f"data: {twice_pem_b64}", False),
        )):
            with self.subTest(case=case), self.assertRaises(safe.Failed) as caught:
                verify_airlock_controller.nothing_is_in("controller", text, logins, sql_statement=sql_statement)
            without(self, str(caught.exception), (verify_airlock_controller.PURPOSE_MARKER, verify_airlock_controller.SQL_MARKER, MARKER, whole_pem_b64, twice_pem_b64, "eyJhbGci", "opaque-value"))
        # Normal k3s prose does not trip the Authorization header check.
        verify_airlock_controller.nothing_is_in("node", "authorization-mode=RBAC connection authorized: user=tre_r_0123", logins, sql_statement=False)

        # verify_airlock_job: base64 of a run password, Authorization header (plain + serialized JSON), PEM body line and whole PEM base64 (once and twice).
        run_pw = "PLAINTEXT-run-password-" + "9" * 20
        for case, text in enumerate((
            base64.b64encode(run_pw.encode()).decode(),
            "Authorization: Bearer eyJhbGciOiJFUzI1NiJ9.payload.sig",
            serialized_dict_auth,
            serialized_nl_auth,
            pem.splitlines()[1],
            whole_pem_b64,
            twice_pem_b64,
        )):
            with self.subTest(job_case=case), self.assertRaises(safe.Failed) as caught:
                verify_airlock_job.check_no_leak("an event", f"x {text} y", logins | {run_pw})
            without(self, str(caught.exception), (run_pw, whole_pem_b64, twice_pem_b64, "eyJhbGci", "opaque-value"))

        # Events outside tre-run are queried (-A) and checked; unrelated namespace/reason events do not satisfy the Started control.
        def run_nothing_was_said(events_payload, login_set=None):
            k3s = mock.Mock(name="k3s")
            k3s.name = "k3s"
            asked_args = []
            def fake_kubectl(*args, **_):
                asked_args.append(args)
                return safe.Raw(json.dumps(events_payload))
            k3s.kubectl.side_effect = fake_kubectl
            logins_used = login_set if login_set is not None else {f"db-pw-{i}-" + "x" * 30 for i in range(7)}
            with mock.patch.object(verify_airlock_job, "docker", lambda *_: "x" * 10001), \
                    mock.patch.object(verify_airlock_job, "LOGINS", logins_used), \
                    mock.patch.object(verify_airlock_job, "PASSWORDS", {"0" * 32: {run_pw, "w-" + "y" * 30}, "1" * 32: {"r2-" + "z" * 30, "w2-" + "w" * 30}}):
                verify_airlock_job.nothing_was_said(k3s)
            return asked_args

        with self.assertRaises(safe.Failed):
            run_nothing_was_said({"items": [
                {"metadata": {"namespace": "tre-run"}, "reason": "Started"},
                {"metadata": {"namespace": "tre-airlock"}, "message": base64.b64encode(run_pw.encode()).decode()},
            ]})
        # Unrelated events (FailedScheduling in tre-run + Started in kube-system) must not satisfy the tre-run Started control.
        with self.assertRaises(safe.Failed) as caught:
            run_nothing_was_said({"items": [
                {"metadata": {"namespace": "tre-run"}, "reason": "FailedScheduling"},
                {"metadata": {"namespace": "kube-system"}, "reason": "Started"},
            ]})
        self.assertIn("events of the runs", str(caught.exception))
        # Six distinct source logins (including a PEM key) must still fail the len(LOGINS) > 6 check.
        six_with_pem = logins | {f"db-pw-{i}-" + "x" * 30 for i in range(4)}
        self.assertEqual(len(six_with_pem), 6)
        with self.assertRaises(safe.Failed):
            run_nothing_was_said({"items": [{"metadata": {"namespace": "tre-run"}, "reason": "Started"}]}, login_set=six_with_pem)
        # Valid tre-run Started event with clean text and > 6 logins passes, and queries -A.
        self.assertEqual(
            run_nothing_was_said({"items": [{"metadata": {"namespace": "tre-run"}, "reason": "Started"}]}),
            [("get", "events", "-A", "-o", "json")],
        )

    def test_controller_logs_keep_final_lines_through_termination(self):
        """Lines written by a controller pod while terminating are captured; failed streams, join timeouts, container restarts, and multi-pod merges are handled safely."""
        def make_proc(lines_before, lines_after, release, exit_code=0, on_done=None):
            class FakeProc:
                def __init__(self):
                    self.r, self.w = os.pipe()
                    self.stdout = os.fdopen(self.r, "r")
                    self.writer = threading.Thread(target=self._write, daemon=True)
                    self.writer.start()

                def _write(self):
                    with os.fdopen(self.w, "w") as out:
                        for line in lines_before:
                            out.write(line)
                            out.flush()
                        if release is not None:
                            release.wait(10)
                        for line in lines_after:
                            out.write(line)
                            out.flush()
                    if on_done is not None:
                        on_done.set()

                def wait(self):
                    self.writer.join(10)
                    return exit_code

                def terminate(self):
                    if release is not None:
                        release.set()

                def __enter__(self):
                    return self

                def __exit__(self, *_):
                    self.stdout.close()

            return FakeProc()

        # 1. Successful EOF through pod termination preserves final lines.
        deleting, exited = threading.Event(), threading.Event()
        pods = {"uid-1": "airlock-controller-1"}
        airlock = mock.Mock(controllers=lambda: dict(pods))
        k3s = mock.Mock()
        k3s.name = "k3s"
        k3s.kubectl.return_value = safe.Raw("2030-01-01 10:00:00,000 INFO controller starts: drain=false\n")
        with mock.patch.object(verify_airlock_controller.subprocess, "Popen", lambda *_, **__: make_proc(
            ["2030-01-01 10:00:00,000 INFO controller starts: drain=false\n"],
            [f"2030-01-01 10:00:01,000 ERROR final shutdown line {MARKER}\n"], deleting, exit_code=0, on_done=exited,
        )):
            logs = verify_airlock_controller.ControllerLogs(k3s, airlock)
            deleting.set()
            exited.wait(5)
            pods.clear()
            logs.wait_for("uid-1", timeout=5)
            captured = logs.close(timeout=5)
        self.assertTrue("controller starts: drain=false" in captured and MARKER in captured)

        # 2. Failed stream during deletion (nonzero exit) must fail close() instead of silently succeeding.
        deleting, exited = threading.Event(), threading.Event()
        pods = {"uid-fail": "airlock-controller-fail"}
        airlock = mock.Mock(controllers=lambda: dict(pods))
        with mock.patch.object(verify_airlock_controller.subprocess, "Popen", lambda *_, **__: make_proc(
            ["2030-01-01 10:00:00,000 INFO controller starts: drain=false\n"], [], deleting, exit_code=1, on_done=exited,
        )):
            logs = verify_airlock_controller.ControllerLogs(k3s, airlock)
            pods.clear()
            deleting.set()
            exited.wait(5)
            logs.wait_for("uid-fail", timeout=5)
            with self.assertRaises(safe.Failed):
                logs.close(timeout=5)

        # 3. An unfinished follower (join timeout on a deleted pod) must fail close().
        stuck = threading.Event()
        pods = {"uid-stuck": "airlock-controller-stuck"}
        airlock = mock.Mock(controllers=lambda: dict(pods))
        try:
            with mock.patch.object(verify_airlock_controller.subprocess, "Popen", lambda *_, **__: make_proc(
                ["2030-01-01 10:00:00,000 INFO controller starts: drain=false\n"], [], stuck, exit_code=0,
            )):
                logs = verify_airlock_controller.ControllerLogs(k3s, airlock)
                pods.clear()
                logs.wait_for("uid-stuck", timeout=0.05)
                with self.assertRaises(safe.Failed):
                    logs.close(timeout=0.05)
        finally:
            stuck.set()

        # 4. A container restart in the same pod produces a shorter stream whose first line contains MARKER; it must not be discarded.
        first_done, second_done = threading.Event(), threading.Event()
        attempts = iter((
            (["line 1\n", "line 2\n", "line 3\n"], [], None, 0, first_done),
            ([f"restarted first line {MARKER}\n"], [], None, 0, second_done),
        ))
        pods = {"uid-restart": "airlock-controller-restart"}
        airlock = mock.Mock(controllers=lambda: dict(pods))
        def popen_restart(*_, **__):
            spec = next(attempts, None)
            if spec is not None:
                return make_proc(*spec)
            wait_forever = threading.Event()
            return make_proc([], [], wait_forever, 0)
        k3s_restart = mock.Mock()
        k3s_restart.name = "k3s"
        k3s_restart.kubectl.return_value = safe.Raw(f"restarted first line {MARKER}\n")
        with mock.patch.object(verify_airlock_controller.subprocess, "Popen", popen_restart):
            logs = verify_airlock_controller.ControllerLogs(k3s_restart, airlock)
            first_done.wait(5)
            second_done.wait(5)
            captured = logs.close(timeout=5)
        self.assertTrue("line 1\n" in captured and "line 3\n" in captured and MARKER in captured)

        # 5. Multi-pod merge preserves pod 1's final tail even when pod 2 has a much longer snapshot.
        p1_rel, p1_done, p2_rel = threading.Event(), threading.Event(), threading.Event()
        pods = {"uid-a": "airlock-controller-a", "uid-b": "airlock-controller-b"}
        airlock = mock.Mock(controllers=lambda: dict(pods))
        def popen_two(cmd, *_, **__):
            if "airlock-controller-a" in cmd:
                return make_proc(["a-start\n"], [f"a-tail {MARKER}\n"], p1_rel, 0, p1_done)
            return make_proc(["b-start\n"], [], p2_rel, 0)
        k3s_two = mock.Mock()
        k3s_two.name = "k3s"
        k3s_two.kubectl.return_value = safe.Raw("b-start\n" + "b-line\n" * 50)
        with mock.patch.object(verify_airlock_controller.subprocess, "Popen", popen_two):
            logs = verify_airlock_controller.ControllerLogs(k3s_two, airlock)
            p1_rel.set()
            p1_done.wait(5)
            del pods["uid-a"]
            logs.wait_for("uid-a", timeout=5)
            captured = logs.close(timeout=5)
        self.assertTrue(MARKER in captured and "b-line\n" in captured)

        # 6. Delayed deletion after clean EOF followed by NotFound must complete cleanly without error.
        first_done, second_started = threading.Event(), threading.Event()
        pods = {"uid-delay": "airlock-controller-delay"}
        airlock = mock.Mock(controllers=lambda: dict(pods))
        delay_calls = [0]
        def popen_delayed_notfound(*_, **__):
            delay_calls[0] += 1
            if delay_calls[0] == 1:
                return make_proc(["start\n"], [f"final {MARKER}\n"], None, 0, first_done)
            pods.clear()
            second_started.set()
            return make_proc([], [], None, 1)
        k3s_delay = mock.Mock()
        k3s_delay.name = "k3s"
        k3s_delay.kubectl.return_value = safe.Raw("start\n")
        with mock.patch.object(verify_airlock_controller.subprocess, "Popen", popen_delayed_notfound):
            logs = verify_airlock_controller.ControllerLogs(k3s_delay, airlock)
            self.assertTrue(first_done.wait(5))
            self.assertTrue(second_started.wait(5))
            logs.wait_for("uid-delay", timeout=5)
            captured = logs.close(timeout=5)
        self.assertTrue(MARKER in captured)

        # 7. Terminating pod with deletionTimestamp waits for deletion without a redundant follow,
        # and a distinct container restart resets clean_eof so a later failure during deletion still fails.
        first_done = threading.Event()
        pods = {"uid-term": "airlock-controller-term"}
        polls_after_eof = [0]
        def controllers_term():
            if first_done.is_set():
                polls_after_eof[0] += 1
                if polls_after_eof[0] >= 6:
                    pods.clear()
            return dict(pods)
        airlock = mock.Mock(controllers=controllers_term)
        term_pod_json = json.dumps({
            "metadata": {"deletionTimestamp": "2030-01-01T00:00:00Z"},
            "status": {"containerStatuses": [{"name": "controller", "restartCount": 0, "containerID": "c0", "state": {"terminated": {"exitCode": 0}}}]},
        })
        term_popens = [0]
        def popen_term(*_, **__):
            term_popens[0] += 1
            return make_proc(["start\n"], [f"term {MARKER}\n"], None, 0, first_done)
        k3s_term = mock.Mock()
        k3s_term.name = "k3s"
        k3s_term.kubectl.side_effect = lambda *args, **__: safe.Raw(term_pod_json) if "get" in args else safe.Raw("start\n")
        with mock.patch.object(verify_airlock_controller.subprocess, "Popen", popen_term):
            logs = verify_airlock_controller.ControllerLogs(k3s_term, airlock)
            self.assertTrue(first_done.wait(5))
            logs.wait_for("uid-term", timeout=10)
            captured = logs.close(timeout=5)
        self.assertEqual(term_popens[0], 1)
        self.assertTrue(MARKER in captured)

        # Distinct restart followed by stream failure during deletion must still fail close().
        first_done, second_done = threading.Event(), threading.Event()
        pods = {"uid-restarted-fail": "airlock-controller-restarted-fail"}
        pod_state_step = [0]
        def kubectl_restarted_fail(*args, **_):
            if "get" in args:
                pod_state_step[0] += 1
                if pod_state_step[0] <= 2:
                    return safe.Raw(json.dumps({
                        "metadata": {},
                        "status": {"containerStatuses": [{"name": "controller", "restartCount": 0, "containerID": "c0", "state": {"terminated": {"exitCode": 0}}}]},
                    }))
                return safe.Raw(json.dumps({
                    "metadata": {},
                    "status": {"containerStatuses": [{"name": "controller", "restartCount": 1, "containerID": "c1", "state": {"running": {}}}]},
                }))
            return safe.Raw("start\n")
        restart_fail_calls = [0]
        def popen_restarted_fail(*_, **__):
            restart_fail_calls[0] += 1
            if restart_fail_calls[0] == 1:
                return make_proc(["c0-start\n"], [], None, 0, first_done)
            pods.clear()
            return make_proc([], [], None, 1, second_done)
        airlock = mock.Mock(controllers=lambda: dict(pods))
        k3s_rf = mock.Mock()
        k3s_rf.name = "k3s"
        k3s_rf.kubectl.side_effect = kubectl_restarted_fail
        with mock.patch.object(verify_airlock_controller.subprocess, "Popen", popen_restarted_fail):
            logs = verify_airlock_controller.ControllerLogs(k3s_rf, airlock)
            self.assertTrue(first_done.wait(5))
            self.assertTrue(second_done.wait(5))
            logs.wait_for("uid-restarted-fail", timeout=5)
            with self.assertRaises(safe.Failed):
                logs.close(timeout=5)

        # 8. Shutdown race: follower entering Popen before close() sets is_over and registering after close() collects processes must terminate cleanly.
        in_popen, allow_popen_return, stuck = threading.Event(), threading.Event(), threading.Event()
        pods = {"uid-race": "airlock-controller-race"}
        airlock = mock.Mock(controllers=lambda: dict(pods))
        def popen_race(*_, **__):
            in_popen.set()
            allow_popen_return.wait(5)
            return make_proc(["started\n"], [], stuck, 0)
        k3s_race = mock.Mock()
        k3s_race.name = "k3s"
        k3s_race.kubectl.return_value = safe.Raw("snap\n")
        close_error, close_result = [], []
        try:
            with mock.patch.object(verify_airlock_controller.subprocess, "Popen", popen_race):
                logs = verify_airlock_controller.ControllerLogs(k3s_race, airlock)
                self.assertTrue(in_popen.wait(5))

                def run_close():
                    try:
                        close_result.append(logs.close(timeout=0.5))
                    except Exception as err:  # noqa: BLE001
                        close_error.append(err)

                closer = threading.Thread(target=run_close, daemon=True)
                closer.start()
                self.assertTrue(logs.is_over.wait(5))
                with logs.lock:
                    pass
                time.sleep(0.05)
                allow_popen_return.set()
                closer.join(5)
                self.assertFalse(closer.is_alive())
            self.assertEqual(close_error, [])
            self.assertEqual(close_result, ["snap\n"])
            # Once closing has begun, attach() must refuse new followers.
            logs.attach("uid-late", "airlock-controller-late")
            self.assertNotIn("uid-late", logs.threads)
        finally:
            allow_popen_return.set()
            stuck.set()

        # 9. Concurrent attach() calls for the same UID must not replace an unstarted follower with a second thread.
        first_at_start, allow_first_start, dup_release = threading.Event(), threading.Event(), threading.Event()
        pods = {}
        airlock = mock.Mock(controllers=lambda: dict(pods))
        k3s_dup = mock.Mock()
        k3s_dup.name = "k3s"
        k3s_dup.kubectl.return_value = safe.Raw("")
        dup_threads = []
        real_thread = threading.Thread

        class TrackingThread(real_thread):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._is_dup = kwargs.get("args") == ("uid-dup", "airlock-controller-dup")
                if self._is_dup:
                    dup_threads.append(self)

            def start(self):
                if self._is_dup and len(dup_threads) == 1:
                    first_at_start.set()
                    allow_first_start.wait(0.2)
                return super().start()

        try:
            with mock.patch.object(verify_airlock_controller.subprocess, "Popen", lambda *_, **__: make_proc([], [], dup_release, 0)):
                logs = verify_airlock_controller.ControllerLogs(k3s_dup, airlock)
                with mock.patch.object(verify_airlock_controller.threading, "Thread", TrackingThread):
                    t1 = real_thread(target=logs.attach, args=("uid-dup", "airlock-controller-dup"), daemon=True)
                    t2 = real_thread(target=logs.attach, args=("uid-dup", "airlock-controller-dup"), daemon=True)
                    t1.start()
                    self.assertTrue(first_at_start.wait(5))
                    t2.start()
                    t2.join(0.1)
                    allow_first_start.set()
                    t1.join(5)
                    t2.join(5)
                self.assertEqual(len(dup_threads), 1)
                dup_release.set()
                logs.close(timeout=5)
        finally:
            allow_first_start.set()
            dup_release.set()

    def test_cases_do_not_use_production_is_open(self):
        """airlock_controller_cases.py states the open-role predicate independently of airlock_runs.IS_OPEN, and each arm holds."""
        tree = ast.parse((HERE / "airlock_controller_cases.py").read_text())
        uses = [node.lineno for node in ast.walk(tree)
                if (isinstance(node, ast.Attribute) and node.attr == "IS_OPEN") or (isinstance(node, ast.Name) and node.id == "IS_OPEN")]
        self.assertEqual(uses, [])
        [predicate] = [node.value.value for node in tree.body
                       if isinstance(node, ast.Assign) and len(node.targets) == 1
                       and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "ROLE_IS_OPEN"
                       and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)]
        # Exercise each arm independently without deriving expectations from airlock_runs.
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.execute("CREATE TABLE pg_roles (rolname TEXT, rolcanlogin INTEGER)")
        conn.execute("CREATE TABLE pg_stat_activity (usename TEXT)")
        conn.executemany("INSERT INTO pg_roles VALUES (?, ?)", [
            ("login_only", 1), ("session_only", 0), ("both", 1), ("closed", 0),
        ])
        conn.executemany("INSERT INTO pg_stat_activity VALUES (?)", [("session_only",), ("both",)])
        found = {name for (name,) in conn.execute(f"SELECT rolname FROM pg_roles WHERE {predicate}")}
        self.assertEqual(found, {"login_only", "session_only", "both"})


class ProbeTest(unittest.TestCase):
    """A policy is in force only when the program of the probe ended as it does when its packets are dropped."""

    def test_how_a_probe_ended(self):
        def went(program, said):
            return verify_airlock_frame.how_it_went("a probe", said, program)

        for program, said in (("wget", "probe 1 3\nwget: download timed out\n"), ("nslookup", "probe 143 5\n"), ("nc", "probe 1 3\n"), ("bash", "probe 124 4\n")):
            self.assertIs(went(program, said), False)
            self.assertIs(went(program, "probe 0 0\n"), True)
            for other in ("probe 127 0\nsh: not found\n", "probe 126 3\n", "probe 1 0\nConnection refused\n", "probe 2 9\n", "probe 137 3\n", "", "sh: probe\n"):
                with self.subTest(program, other=other), self.assertRaises(safe.Failed):
                    went(program, other)
        with self.assertRaises(safe.Failed):
            went("wget", "probe 1 3\nwget: bad address\n")
        # Free text in a probe output is measured even when passed as a plain string or fixed-literal-like single line with no probe line.
        seen_raw = []
        real_failed = safe.Failed
        def spy_failed(what, *found):
            seen_raw.extend(found)
            return real_failed(what, *found)
        for past in (*HARMLESS_ELSEWHERE, MARKER):
            seen_raw.clear()
            with self.subTest(past=HARMLESS_ELSEWHERE.index(past) if past in HARMLESS_ELSEWHERE else "marker"), \
                    mock.patch.object(verify_airlock_frame.safe, "Failed", spy_failed), self.assertRaises(real_failed) as caught:
                went("wget", f"probe 1 0\n{past}\n")
            without(self, str(caught.exception), (past,))
            self.assertTrue(len(seen_raw) == 1 and isinstance(seen_raw[0], safe.Raw), "how_it_went must pass Raw to safe.Failed")
        seen_raw.clear()
        with mock.patch.object(verify_airlock_frame.safe, "Failed", spy_failed), self.assertRaises(real_failed) as caught:
            went("nc", "open")
        self.assertTrue(len(seen_raw) == 1 and isinstance(seen_raw[0], safe.Raw), "how_it_went must wrap unprefixed fixed-like output in Raw")
        self.assertNotIn(": open", str(caught.exception))
        self.assertIn("<Raw of 4,", str(caught.exception))
        # Live probe diagnostics never print free text, arbitrary E-prefixed tokens, or unexpected DNS keys verbatim.
        for free in (MARKER, "OSError('SECRET')", "SELECT 1", "EPRIVATE_TOKEN"):
            got = live_airlock.probe_text(free)
            without(self, safe.shown(got), (free,))
            self.assertTrue(isinstance(got, safe.Raw), "probe_text must return Raw")
            without(self, safe.shown(live_airlock.probe_names({"example.org": free}, ("example.org",))), (free,))
        # An unexpected hostname-shaped DNS key (such as MARKER) must be measured, not printed verbatim.
        extra_key = live_airlock.probe_names({"example.org": "EAI_AGAIN", MARKER: "EAI_AGAIN"}, ("example.org",))
        without(self, safe.shown(extra_key), (MARKER,))
        for ok_token in ("open", "timeout", "ECONNREFUSED", "EAI_AGAIN", "an address", "error -2", "resolved: 10.0.0.1"):
            self.assertEqual(safe.shown(live_airlock.probe_text(ok_token)), ok_token)
        # Exercise both live_airlock probe paths (session and run) end-to-end with an unexpected DNS key and EPRIVATE_TOKEN.
        buf = io.StringIO()
        report = live_check.Report()
        report._print = lambda line: buf.write(line + "\n")
        said = live_airlock.Said(report)
        fake_session = mock.Mock()
        fake_session.database.return_value = ("10.0.0.10", 5432)
        fake_session.addresses = ("10.1.0.5",)
        fake_session.pod = {"status": {"podIPs": [{"ip": "10.1.0.5"}]}}
        fake_session.variable.side_effect = lambda key: {"PGUSER": "tre_s_alice"}[key]
        fake_session.run.return_value = {
            "database": "EPRIVATE_TOKEN",
            "tcp": ["EPRIVATE_TOKEN"],
            "names": {"airlock.example.org": "EAI_AGAIN", MARKER: "EAI_AGAIN"},
        }
        fake_airlock = mock.Mock()
        fake_airlock.pods.return_value = []
        fake_airlock.page_pods.return_value = []
        fake_airlock.page_settings.return_value = {"domain": "airlock.example.org"}
        fake_airlock.clients_of.return_value = {("tre_s_alice", "10.1.0.5")}
        fake_neighbour = mock.Mock(pod={"status": {"podIPs": [{"ip": "10.1.1.9"}]}})
        fake_test = mock.Mock(report=said, airlock=fake_airlock, sessions={"alice": fake_session}, host="tre.example.org")
        fake_test.database_address.return_value = "10.0.0.10"
        with mock.patch.object(live_airlock, "targets_in_the_cluster", lambda _: ({}, set(), set(), lambda *_: set())):
            with contextlib.suppress(live_check.Unsafe):
                live_airlock.check_from_a_session(fake_test, "alice", fake_neighbour)
        without(self, buf.getvalue(), (MARKER, "EPRIVATE_TOKEN"))
        # Run probe path: check_a_run reports names/outcomes through probe_names/is_probe_token.
        buf2 = io.StringIO()
        report2 = live_check.Report()
        report2._print = lambda line: buf2.write(line + "\n")
        said2 = live_airlock.Said(report2)
        fake_session.sql.return_value = [{"status": 0, "out": "", "error": ""}]
        run_probe = mock.Mock(export=1, execution="0" * 32, found={
            "database": "open",
            "outcomes": [0],
            "kinds": ["EPRIVATE_TOKEN"],
            "names": {"example.org": "EAI_AGAIN", MARKER: "EAI_AGAIN"},
        })
        fake_test2 = mock.Mock(report=said2, airlock=fake_airlock, sessions={"alice": fake_session, "bob": fake_session}, host="tre.example.org")
        fake_test2.database_address.return_value = "10.0.0.10"
        fake_test2.until_it_said.side_effect = [fake_neighbour, run_probe]
        with mock.patch.object(live_airlock, "check_from_a_session", lambda *_: None), \
                mock.patch.object(live_airlock, "targets_of_a_run", lambda *_: {"the internet": {("1.1.1.1", 443)}}):
            with contextlib.suppress(live_check.Unsafe):
                live_airlock.check_a_run(fake_test2, "alice", "bob", {})
        without(self, buf2.getvalue(), (MARKER, "EPRIVATE_TOKEN"))


class FirstApplyTest(unittest.TestCase):
    """The first apply to a new cluster is sent again when there was no connection, and for no other reason."""

    URL, OFF = "https://127.0.0.1:6443/openapi/v2?timeout=32s", "; if you choose to ignore these errors, turn validation off with --validate=false\n"
    INVALID = f'error: error validating "STDIN": error validating data: failed to download openapi: Get "{URL}": '
    REFUSED, DROPPED = "dial tcp 127.0.0.1:6443: connect: connection refused", "dial tcp 127.0.0.1:6443: i/o timeout"
    # As kubectl 1.30.14 and 1.37.4 say it, when the port refuses and when it drops the packets. The first two lines of the last ones are of the library.
    NO_CONNECTION = (
        INVALID + REFUSED + OFF, INVALID + DROPPED + OFF, "Unable to connect to the server: net/http: TLS handshake timeout\n",
        f'E1226 21:44:57.647806       1 memcache.go:265] couldn\'t get current server API group list: Get "https://127.0.0.1:6443/api?timeout=32s": {REFUSED}\n'
        "The connection to the server 127.0.0.1:6443 was refused - did you specify the right host or port?\n",
        f'E1226 21:45:02.023025       1 memcache.go:381] "Couldn\'t get current server API group list" err="Get \\"https://127.0.0.1:6443/api?timeout=32s\\": {REFUSED}"\n'
        f'unable to recognize "STDIN": Get "https://127.0.0.1:6443/api?timeout=32s": {REFUSED}\n',
        f'namespace/x serverside-applied\nWarning: x is deprecated\nerror: Patch "https://127.0.0.1:6443/api/v1/namespaces/y": {REFUSED}\n',
    )
    OTHERS = (
        (1, 'error: resource mapping not found for name: "x" namespace: "" from "STDIN": no matches for kind "Nothing" in version "v1"\n'), (1, 'The ConfigMap "X_" is invalid: metadata.name\n'),
        (1, 'Error from server (InternalError): failed calling webhook "x": Post "https://x.default.svc:443/": dial tcp 10.0.0.1:443: connect: connection refused\n'),
        (1, 'Error from server (InternalError): failed calling webhook "x": Post "https://x.default.svc:443/": net/http: TLS handshake timeout\n'),
        (1, f'Error from server (InternalError): failed calling webhook "x": Post "https://127.0.0.1:6443/x": {REFUSED}\n'),
        (1, "Error from server (Forbidden): the text says Unable to connect to the server: x\n"), (1, ""), (124, "no answer within 60 seconds"), (137, ""),
        # There was a connection, or it is another server.
        (1, "Unable to connect to the server: tls: failed to verify certificate: x509: certificate signed by unknown authority\n"),
        (1, "The connection to the server 10.0.0.1:6443 was refused - did you specify the right host or port?\n"), (1, "Unable to connect to the server: dial tcp 10.0.0.1:6443: i/o timeout\n"),
        (1, INVALID.replace("127.0.0.1", "10.0.0.1") + REFUSED + OFF), (1, INVALID + "tls: failed to verify certificate" + OFF), (1, f"{REFUSED}\n"),
        # No error at all is no reason either.
        (1, "namespace/x serverside-applied\n"), (1, "Warning: Unable to connect to the server: net/http: TLS handshake timeout\n"),
    )

    def went(self, *answers, takes=0, **options):
        """(whether it applied, how often it was sent, what was printed). The API server always answers before it. One apply takes so many seconds."""
        k3s, sent, left, clock = verify_airlock_frame.Cluster("x"), [], list(answers), [1000.0]
        self.sent_at, self.slept = [], []

        def sleep(seconds):
            self.slept.append((clock[0] - 1000, seconds))
            clock[0] += seconds

        def run(*command, stdin=None, deadline=None):
            if command[1] == "get":
                return 0, "ok"
            sent.append(stdin)
            self.sent_at.append((clock[0] - 1000, deadline - 1000))
            clock[0] += takes
            return left.pop(0)

        out = io.StringIO()
        with mock.patch.object(k3s, "run", run), mock.patch.object(verify_airlock_frame, "time", mock.Mock(
                monotonic=lambda: clock[0], sleep=sleep)), contextlib.redirect_stdout(out):  # fmt: skip
            try:
                k3s.first_apply("objects", **options)
                good = True
            except safe.Failed:
                good = False
        self.assertEqual(set(sent), {"objects"} if sent else set())
        return good, len(sent), out.getvalue()

    def test_no_connection(self):
        for number, said in enumerate(self.NO_CONNECTION):
            with self.subTest(number):
                good, sent, out = self.went((1, said), (1, said), (0, ""))
                self.assertEqual((good, sent, len(out.splitlines())), (True, 3, 2))
                self.assertEqual(self.went(*[(1, said)] * 9)[:2], (False, 5))

    def test_it_ends_at_one_deadline(self):
        """The pauses, the wait for the API server and each apply. None begins that has no time left, and no apply may take longer than to it."""
        said = self.NO_CONNECTION[0]
        for takes, seconds, sent_at in (
            (100, 240, [(0, 60), (102, 162), (204, 240)]), (238, 240, [(0, 60)]), (237, 240, [(0, 60), (239, 240)]), (0, 1, [(0, 1)]), (0, 5, [(0, 5), (2, 5), (4, 5)]), (0, 0, []),
        ):  # fmt: skip
            with self.subTest(takes=takes, seconds=seconds):
                self.assertEqual(self.went(*[(1, said)] * 9, takes=takes, seconds=seconds)[:2], (False, len(sent_at)))
                self.assertEqual(self.sent_at, sent_at)
                self.assertFalse([at for at, pause in self.slept if at + pause >= seconds])
        # And a command whose time is over before it begins is not sent.
        with mock.patch.object(verify_airlock_frame.subprocess, "run") as begun:
            self.assertEqual(verify_airlock_frame.Cluster("x").run("true", deadline=verify_airlock_frame.time.monotonic())[0], 124)
        self.assertEqual(begun.call_count, 0)
        # And when first_apply's deadline expires while waiting for /readyz, no diagnostic table call runs after the deadline.
        k3s, commands, clock = verify_airlock_frame.Cluster("x"), [], [1000.0]

        def slow_run(*command, stdin=None, deadline=None):
            commands.append((clock[0] - 1000, command))
            clock[0] += 5
            return 1, "not ready"

        with mock.patch.object(k3s, "run", slow_run), mock.patch.object(verify_airlock_frame, "time", mock.Mock(monotonic=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s))), \
                self.assertRaises(safe.Failed):
            k3s.first_apply("objects", seconds=10)
        self.assertFalse([cmd for _, cmd in commands if cmd[:3] == ("kubectl", "get", "pods")])
        self.assertFalse([at for at, _ in commands if at >= 10])

    def test_every_other_error(self):
        self.assertEqual(self.went((0, "")), (True, 1, ""))
        for number, answer in enumerate(self.OTHERS):
            with self.subTest(number):
                self.assertEqual(self.went(answer, (0, "")), (False, 1, ""))
                self.assertEqual(self.went((1, self.NO_CONNECTION[0]), answer, (0, ""))[:2], (False, 2))
                # Beside one that is a reason, whichever comes first: the second apply would hide it.
                if answer[1] and " serverside-applied" not in answer[1] and "Warning: " not in answer[1]:
                    for said in (self.NO_CONNECTION[3] + answer[1], answer[1] + self.NO_CONNECTION[2]):
                        self.assertEqual(self.went((1, said), (0, "")), (False, 1, ""))

    def test_no_other_command_is_sent_again(self):
        k3s, sent = verify_airlock_frame.Cluster("x"), []
        with mock.patch.object(k3s, "run", lambda *args, **_: sent.append(args) or (1, self.NO_CONNECTION[0])):
            for command in (lambda: k3s.apply([]), lambda: k3s.kubectl("get", "pods")):
                sent.clear()
                self.assertRaises(safe.Failed, command)
                self.assertEqual(len(sent), 1)


class CleanUpTest(unittest.TestCase):
    def test_only_what_is_not_there_need_not_be_removed(self):
        def went(status, said, command=("rm", "-fv", "x", "y")):
            with mock.patch.object(docker_postgres.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(command, status, "", said)):
                try:
                    docker_postgres.clean_up(list(command))
                except safe.Failed as problem:
                    without(self, str(problem))
                    return False
            return True

        container, volume, network, image = ("rm", "-fv", "x", "y"), ("volume", "rm", "x", "y"), ("network", "rm", "x"), ("rmi", "-f", "x:1")
        none = {container: "Error response from daemon: No such container: x", volume: "Error response from daemon: get x: no such volume",
                network: "Error response from daemon: network x not found\nexit status 1", image: "Error response from daemon: No such image: x:1",
                ("network", "disconnect", "-f", "w", "z"): "Error response from daemon: endpoint z not found"}  # fmt: skip
        for number, (command, said) in enumerate(none.items()):
            self.assertTrue(went(1, said, command))
            for status in (-9, -15, 125, 137):
                with self.subTest(number, status=status):
                    self.assertFalse(went(status, said, command))
            # The same words about something else, and about the same name of another kind.
            for other, answer in none.items():
                with self.subTest(number, answer=list(none).index(other)):
                    self.assertEqual(went(1, answer, command), other == command)
            with self.subTest(number, another=True):
                self.assertFalse(went(1, said.replace(" x", " another").replace(" z", " another"), command))
        # `rm` is what the command does, and no name of one.
        self.assertFalse(went(1, "Error response from daemon: network rm not found", network))
        self.assertFalse(went(1, "Error response from daemon: get rm: no such volume", volume))
        self.assertFalse(went(1, "Error response from daemon: endpoint w not found", ("network", "disconnect", "-f", "w", "z")))
        self.assertTrue(went(1, "Error response from daemon: network w not found", ("network", "disconnect", "-f", "w", "z")))
        self.assertTrue(went(1, none[container] + "\nError response from daemon: No such container: y"))
        self.assertFalse(went(1, none[container] + "\nError response from daemon: No such container: another"))
        # Silent, or with something else beside it.
        for number, (status, said) in enumerate(((1, ""), (1, "\n"), (1, "exit status 1"), (-9, ""), (137, "exit status 137"), (1, f"No such container: x\nError: {MARKER}"),
                                                 (1, f"No such container: x is {MARKER}"), (1, "Cannot connect to the Docker daemon"))):  # fmt: skip
            with self.subTest(number, status=status):
                self.assertFalse(went(status, said))

    def test_what_is_known_is_removed_when_docker_does_not_list(self):
        asked = []

        def run(command, **options):
            asked.append(command[1:])
            status = 1 if command[1] in ("ps", "network") and command[2] != "rm" else 0
            if status and options.get("check"):
                raise subprocess.CalledProcessError(status, command, MARKER)
            return subprocess.CompletedProcess(command, status, "", "")

        with mock.patch.object(docker_postgres.subprocess, "run", run), self.assertRaises(safe.Failed) as caught, docker_airlock.airlock_postgres("image"):
            pass
        without(self, str(caught.exception))
        [name] = {args[-1] for args in asked if args[0] == "network"}
        self.assertEqual([args[:2] for args in asked[-3:]], [["rm", "-fv"], ["volume", "rm"], ["network", "rm"]])
        self.assertEqual(asked[-3][2:], [name, f"{name}-hold"])

    def test_every_removal_is_tried_and_a_failure_is_one(self):
        answers = {"rm": (1, "Error response from daemon: No such container: x"), "volume": (1, f"Error response from daemon: {MARKER} is in use"), "network": None, "rmi": (0, "")}
        asked = []

        def run(command, **_):
            asked.append(command[1])
            if answers[command[1]] is None:
                raise subprocess.TimeoutExpired(command, 60)
            return subprocess.CompletedProcess(command, answers[command[1]][0], "", answers[command[1]][1])

        with mock.patch.object(docker_postgres.subprocess, "run", run):
            docker_postgres.clean_up(["rm", "x"], ["rmi", "x"])
            with self.assertRaises(safe.Failed) as caught:
                docker_postgres.clean_up(["volume", "rm", "x"], ["network", "rm", "x"], ["rm", "x"])
        self.assertEqual(asked, ["rm", "rmi", "volume", "network", "rm"])
        has(self, str(caught.exception), "docker volume: status 1", "docker network: no end within 60 seconds")


if __name__ == "__main__":
    unittest.main()
