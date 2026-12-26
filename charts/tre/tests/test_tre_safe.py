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
import subprocess
import sys
import unittest
from unittest import mock

import docker_postgres
import live_airlock
import live_check
import safe
import verify_airlock_frame

HERE = pathlib.Path(__file__).resolve().parent
MARKER = "PLAINTEXT-marker-0123456789"
# The scripts of docs/tre-airlock.md that see runs, and what they share.
SCRIPTS = ("airlock_controller_cases.py", "airlock_run_cases.py", "docker_airlock.py", "docker_postgres.py", "live_airlock.py", "verify_airlock_controller.py", "verify_airlock_frame.py",
           "verify_airlock_job.py", "verify_airlock_tre_db.py")  # fmt: skip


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
        for form in (MARKER, MARKER[:12], MARKER[-10:], base64.b64encode(MARKER.encode()).decode()[:20], MARKER.encode().hex()[:20]):
            self.assertNotIn(form, text)

    def said(self, work):
        """All that it prints."""
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            work()
        return out.getvalue(), err.getvalue()

    def test_what_a_check_found(self):
        for what, found in FOUND.items():
            with self.subTest(what):
                out, err = self.said(lambda: safe.write(safe.line("the name of the check", False, found)))  # noqa: B023
                self.assertTrue(out.startswith("FAIL the name of the check "), out)
                self.nothing_of_it(out)
                self.assertEqual(err, "")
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
                self.assertEqual(err, "")
                self.assertIn("test_tre_safe.py:", out)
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
        done = subprocess.run([sys.executable, "-c", program], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual((done.returncode, done.stderr), (1, ""))
        self.assertEqual(done.stdout.count("ValueError"), 2)
        self.nothing_of_it(done.stdout)

    def test_a_script_that_another_one_starts(self):
        """What it wrote past safe.py, such as an error of the interpreter, is only measured."""
        lines = safe.outcome("the script", 1, "ok   a check\n", f"Traceback\n  password = {MARKER}\n")
        self.assertEqual(lines[0], "ok   a check")
        self.nothing_of_it("\n".join(lines))
        self.assertIn("the script ended with 1", lines[1])
        self.assertEqual(safe.outcome("the script", 0, "ok   a check\n", ""), ["ok   a check"])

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
        self.assertTrue(lines[1].startswith("no answer whether this run is over: execution="), lines)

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
        """A new script of the airlock is on the list, or in `not_yet` with its reason."""
        # The records have texts of their own in them only, and no run. They came with units 2 and 3.
        not_yet = {"verify_airlock_records.py", "airlock_records_cases.py"}
        there = {path.name for pattern in ("verify_airlock_*.py", "airlock_*_cases.py", "live_airlock.py") for path in HERE.glob(pattern)}
        self.assertEqual(there - not_yet, set(SCRIPTS) - {"docker_airlock.py", "docker_postgres.py"})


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
        self.assertNotIn(MARKER, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
