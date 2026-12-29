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
import pathlib
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import docker_airlock
import docker_postgres
import live_airlock
import live_check
import safe
import verify_airlock_controller
import verify_airlock_frame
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

    def test_hour_wait_does_not_count_against_the_parent_deadline(self):
        """A deliberate wait for the next UTC full hour pauses the parent's LONGEST timer up to MAX_HOUR_WAIT, without relaxing active-work or hang limits."""
        verify_airlock_controller.LAST.clear()
        self.addCleanup(verify_airlock_controller.LAST.clear)
        waiting, waited = verify_airlock_controller.WAITING_FOR_HOUR, verify_airlock_controller.WAITED_FOR_HOUR

        def run_schedule(steps):
            now, timers = [0.0], []

            class FakeTimer:
                def __init__(self, delay, callback, args=()):
                    self.delay, self.callback, self.args, self.cancelled, self.fired = delay, callback, args, False, False

                def start(self):
                    self.at = now[0] + self.delay
                    timers.append(self)

                def cancel(self):
                    self.cancelled = True

            def advance(seconds):
                target = now[0] + seconds
                while True:
                    due = [timer for timer in timers if not timer.cancelled and not timer.fired and timer.at <= target]
                    if not due:
                        break
                    first = min(due, key=lambda timer: timer.at)
                    now[0] = first.at
                    first.fired = True
                    first.callback(*first.args)
                now[0] = target

            class FakeProcess:
                def __init__(self, _command, *, env, **_options):
                    self.mark = env[safe.MARK]
                    self.terminated, self.killed, self.returncode = False, False, 0
                    self.stdout = self._stream()

                def _stream(self):
                    for seconds, line in steps:
                        advance(seconds)
                        if self.terminated:
                            return
                        if line is not None:
                            yield f"{self.mark}{line}\n"

                def terminate(self):
                    self.terminated = True
                    self.returncode = -signal.SIGTERM

                def kill(self):
                    self.killed = True
                    self.returncode = -signal.SIGKILL

                def wait(self, timeout=None):
                    return self.returncode

                def __enter__(self):
                    return self

                def __exit__(self, *_):
                    return False

            found = []
            with (mock.patch.object(verify_airlock_controller.subprocess, "Popen", FakeProcess),
                  mock.patch.object(verify_airlock_controller.threading, "Timer", FakeTimer),
                  mock.patch.object(verify_airlock_controller.time, "monotonic", lambda: now[0])):
                self.said(lambda: found.append(verify_airlock_controller.one_version(0, "archive", "name")))
            return found[0], now[0]

        # Astra's schedule: 1320 s work before test 15, 1200 s wait for full hour, 1180 s work after (3700 s wall, 2500 s active <= 3600 s).
        self.assertEqual(run_schedule([(1320, waiting), (1200, waited), (1180, "ok   done")])[0], True)
        # Wait that crosses the original 3600 s wall mark while waiting (2600 s work + 1200 s wait + 900 s work = 3500 s active <= 3600 s).
        self.assertEqual(run_schedule([(2600, waiting), (1200, waited), (900, "ok   done")])[0], True)
        # Active work still cannot exceed LONGEST (1320 + 2300 = 3620 s > 3600 s).
        self.assertEqual(run_schedule([(1320, waiting), (1200, waited), (2300, "ok   done")])[0], False)
        # A child that hangs inside the hour wait is still terminated after MAX_HOUR_WAIT.
        max_wait = verify_airlock_controller.MAX_HOUR_WAIT
        self.assertEqual(run_schedule([(1320, waiting), (max_wait + 1, waited), (10, "ok   done")])[0], False)
        # Repeated waits cannot exceed MAX_HOUR_WAIT total wait credit.
        half = max_wait // 2 + 10
        self.assertEqual(run_schedule([(100, waiting), (half, waited), (100, waiting), (half, waited), (10, "ok   done")])[0], False)
        # Without any hour wait, active work past LONGEST is still terminated.
        self.assertEqual(run_schedule([(3601, "ok   done")])[0], False)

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
        """Its lines are there by their own form, and what stands in the places only when it is known."""
        execution = "0" * 32
        log = (f"2030-01-01 10:00:00,000 INFO run started: execution={execution}\n2030-01-01 10:00:00,000 WARNING no answer whether this run is over: execution={execution} answer={MARKER}\n"
               f"psycopg2.errors.InvalidTextRepresentation: {MARKER}\n"
               f"2030-01-01 10:00:00,000 ERROR pass ended, trying again: OperationalError\n2030-01-01 10:00:00,000 WARNING another controller is at work, waiting\n")  # fmt: skip
        lines = safe.log_lines(log)
        self.nothing_of_it("\n".join(lines))
        self.assertEqual(len(lines), 5)
        self.assertEqual(lines[3:], ["pass ended, trying again: OperationalError", "another controller is at work, waiting"])
        self.assertTrue(lines[1].startswith("no answer whether this run is over: execution="))
        # A line that has none of these forms can be anything, wherever it stands.
        for past in HARMLESS_ELSEWHERE:
            for log in (past, f"{past}\n", f"  {past}\n", f"2030-01-01 10:00:00,000 INFO {past}\n", f"Traceback (most recent call last):\n{past}\n"):
                without(self, "\n".join(safe.log_lines(log)), (past,))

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

    def followed(self, *answers):
        """What it finds when the API server gives these answers, one to each look, and then nothing new."""
        left, asked = list(answers), []

        def raw(path, *_):
            asked.append(path)
            answer = left.pop(0) if left else ""
            if isinstance(answer, Exception):
                raise answer
            return answer

        listed = mock.Mock(jobs_listed=lambda: ("5", {}))
        with mock.patch.object(live_airlock, "raw", raw), mock.patch.object(verify_airlock_controller.time, "sleep"):
            runs = verify_airlock_controller.Runs(listed)
            while left and runs.thread.is_alive():
                runs.thread.join(0.01)
            return runs.all(), [path.partition("resourceVersion=")[2].partition("&")[0] for path in asked]

    def change(self, version, kind="ADDED", execution=EXECUTIONS[0], **changes):
        annotations = {f"tre-airlock/{whose}-password": self.password(execution, whose) for whose in ("reader", "writer")} | changes
        return json.dumps({"type": kind, "object": {"metadata": {"resourceVersion": version}, "spec": {"template": {"metadata": {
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
