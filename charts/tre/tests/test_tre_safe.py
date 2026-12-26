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
from leaks import FORMS, MARKER, measured, run_apart, without

HERE = pathlib.Path(__file__).resolve().parent
# The scripts of docs/tre-airlock.md that see runs, and what they share.
SCRIPTS = ("airlock_controller_cases.py", "airlock_records_cases.py", "airlock_run_cases.py", "docker_airlock.py", "docker_postgres.py", "live_airlock.py", "verify_airlock_controller.py",
           "verify_airlock_frame.py", "verify_airlock_job.py", "verify_airlock_records.py", "verify_airlock_tre_db.py")  # fmt: skip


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
        self.assertEqual(safe.shown(MARKER), safe.shown(MARKER))
        self.assertNotEqual(safe.shown(MARKER), safe.shown(MARKER + "x"))
        self.assertIn(str(len(MARKER)), safe.shown(MARKER))
        self.assertEqual(safe.shown({"failed": "time-limit", 1: datetime.date(2030, 1, 1)}), "{'failed': 'time-limit', 1: 2030-01-01}")
        self.assertIn("SQLSTATE 22P02", safe.shown(FOUND["after a line of the server"]))

    def test_an_exception_and_all_that_belongs_to_it(self):
        for what, problem in PROBLEMS.items():
            with self.subTest(what):
                out, err = self.said(lambda: safe.failed(problem()))  # noqa: B023
                self.nothing_of_it(out)
                self.assertEqual(len(err), 0)
                self.assertTrue("test_tre_safe.py:" in out)
        self.assertIn("exit status 3", self.said(lambda: safe.failed(PROBLEMS["a command that failed"]()))[0])
        self.assertIn("SQLSTATE 22P02", self.said(lambda: safe.failed(PROBLEMS["one of the database"]()))[0])
        self.assertIn("KeyError", self.said(lambda: safe.failed(PROBLEMS["a cause"]()))[0])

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
        # A line with the mark of another start is none.
        lines, good = safe.outcome("the script", 0, f"{safe.marked()[safe.MARK]}{MARKER}\n", "", mark)
        self.assertFalse(good)
        self.nothing_of_it("\n".join(lines))

    def test_the_parent_in_k3s(self):
        """The script that starts itself for each version passes on what came through safe.py, and nothing else of both streams."""
        with tempfile.TemporaryDirectory() as folder:
            child = pathlib.Path(folder, "child.py")
            for body, good in (("", True), (f"print({MARKER!r})", False), (f"print({MARKER!r}, file=sys.stderr)", False), (f"raise ValueError({MARKER!r})", False)):
                child.write_text(f"import sys\nsys.path.insert(0, {str(HERE)!r})\nimport safe\nsafe.write('ok   a check')\n{body}\n")
                found = []
                with self.subTest(good=good), mock.patch.object(verify_airlock_controller, "__file__", str(child)):
                    out, err = self.said(lambda: found.append(verify_airlock_controller.one_version(0, "archive", "name")))  # noqa: B023
                    self.assertEqual((found, len(err)), ([good], 0))
                    self.nothing_of_it(out)
                    self.assertEqual(sum(line.endswith(": ok   a check") for line in out.splitlines()), 1)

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
        """Its lines are there by their own form, and what stands in the places only when it is known."""
        execution = "0" * 32
        log = (f"2030-01-01 10:00:00,000 INFO run started: execution={execution}\n2030-01-01 10:00:00,000 WARNING no answer whether this run is over: execution={execution} answer={MARKER}\n"
               f"psycopg2.errors.InvalidTextRepresentation: {MARKER}\n"
               f"2030-01-01 10:00:00,000 ERROR pass ended, trying again: OperationalError\n2030-01-01 10:00:00,000 WARNING another controller is at work, waiting\n")  # fmt: skip
        lines = safe.log_lines(log)
        self.assertEqual(len(lines), 5)
        self.assertEqual(lines[3:], ["pass ended, trying again: OperationalError", "another controller is at work, waiting"])
        self.nothing_of_it("\n".join(lines))
        self.assertTrue(lines[1].startswith("no answer whether this run is over: execution="))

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
            for node in ast.walk(tree):
                where = f"{name}:{getattr(node, 'lineno', 0)}"
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    self.assertNotIn("traceback", [alias.name for alias in node.names] + [getattr(node, "module", None)], where)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertFalse(node.func.id == "print" and node.lineno not in allowed, where)
                    self.assertFalse(node.func.id in ("AssertionError", "RuntimeError", "Exception") and any(not isinstance(each, ast.Constant) for each in node.args), where)
                if isinstance(node, ast.Assert):
                    self.assertTrue(node.msg is None or isinstance(node.msg, ast.Constant), where)

    def test_the_lint_sees_each_script(self):
        """A new script of the airlock is on the list."""
        there = {path.name for pattern in ("verify_airlock_*.py", "airlock_*_cases.py", "live_airlock.py") for path in HERE.glob(pattern)}
        self.assertEqual(there, set(SCRIPTS) - {"docker_airlock.py", "docker_postgres.py"})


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


class CleanUpTest(unittest.TestCase):
    def test_only_what_is_not_there_need_not_be_removed(self):
        def went(status, said):
            with mock.patch.object(docker_postgres.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(command, status, "", said)):
                try:
                    docker_postgres.clean_up(["rm", "x"])
                except safe.Failed as problem:
                    without(self, str(problem))
                    return False
            return True

        for said in ("Error response from daemon: No such container: x", "Error response from daemon: get x: no such volume", "Error response from daemon: network x not found\nexit status 1",
                     "Error: No such image: x\nError: No such image: y"):  # fmt: skip
            self.assertTrue(went(1, said))
            for status in (-9, -15, 125, 137):
                with self.subTest(said, status=status):
                    self.assertFalse(went(status, said))
        # Silent, or with something else beside it.
        for status, said in ((1, ""), (1, "\n"), (1, "exit status 1"), (-9, ""), (137, "exit status 137"), (1, f"Error: No such image: x\nError: {MARKER}"),
                             (1, f"No such container: x is {MARKER}"), (1, "Cannot connect to the Docker daemon")):  # fmt: skip
            with self.subTest(said, status=status):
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
        self.assertIn("docker volume: status 1", str(caught.exception))
        self.assertIn("docker network: no end within 60 seconds", str(caught.exception))
        without(self, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
