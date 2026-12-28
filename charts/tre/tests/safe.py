"""What a check may print when it fails: never a credential, code of a submission or bytes of an output.

Every script that has one of these at hand prints through `line`, `trace` and `log_lines` only. Of a
text they show its length and a short hash, so that two of them can be compared, and the SQLSTATEs in
it. As it is they show only what is written in the chart's own programs (a reason, a detail, the name
of a field), a UUID, the name of a role, numbers and the types of errors.

What a command wrote (`Raw`, which `raw` makes of it) and a line of a log that has no known form can be
anything, also a password that looks like a UUID or a submission that is `SELECT 1`. So of these nothing is
shown as it is, whatever it is.

A script that starts another one gives it a mark (`marked`). `write` puts it before each line, and
`passed_on` lets only those lines through. Of all else, such as what Python itself writes before
`catch_all` ran, or a program that the script starts, on stdout or stderr, it shows the length and
nothing more, whatever it is.
"""

import ast
import datetime
import hashlib
import os
import pathlib
import re
import secrets
import sys
import threading

HERE = pathlib.Path(__file__).resolve().parent
# In the container of the cases this file is beside the programs.
FILES = HERE.parent / "files" if (HERE.parent / "files" / "airlock_runs.py").exists() else HERE
STATES = {"submitted", "running", "failed", "refused", "held", "passed", "released", "yes", "no", "unknown", "true", "false", "t", "f", ""}
NAMED = re.compile(r"tre_[srw]_[0-9a-f_]{1,40}|tre_(?:airlock|broker|owner|reader|runner|run_writer|submitter)|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII)
SQLSTATE = re.compile(r"\b(?:ERROR|FATAL|PANIC):  ([0-9A-Z]{5}):", re.ASCII)
# Of an answer of kubectl or docker: which of these are in it.
KNOWN = ("NotFound", "Forbidden", "exceeded quota", "ValidatingAdmissionPolicy", "violates PodSecurity", "AlreadyExists", "Conflict", "is invalid", "timed out",
         "Unable to connect", "connection refused", "No such container", "executable file not found")  # fmt: skip
MOST = 40
MARK = "TRE_SAFE_MARK"


class Plain(str):
    """A text that cannot have any of these, such as the table of `kubectl get pods`."""


class Raw(str):
    """What a command wrote, or a part of it. It is only measured."""


def keeps_raw(name):
    def method(self, *args, **options):
        found = getattr(str, name)(self, *args, **options)
        return type(found)(map(Raw, found)) if isinstance(found, (list, tuple)) else Raw(found)

    return method


for _name in ("__add__", "__getitem__", "strip", "rstrip", "split", "splitlines", "partition", "removeprefix", "removesuffix"):
    setattr(Raw, _name, keeps_raw(_name))
# The names under which an answer of psql in a session, or of a command, has the same.
STREAMS = {"out", "error", "stdout", "stderr"}


def raw(done):
    """The result of subprocess.run, with both of its streams as `Raw`."""
    done.stdout, done.stderr = (Raw(stream) if isinstance(stream, str) else stream for stream in (done.stdout, done.stderr))
    return done


class Failed(AssertionError):
    """A check that did not hold. `what` is a fixed text, and `found` goes through `shown`."""

    def __init__(self, what, *found):
        super().__init__(what if not found else f"{what}: {shown(found[0] if len(found) == 1 else found)}")


def literals():
    """The texts in the chart's own programs, all of which are public."""
    found = set()
    for path in FILES.glob("airlock_*.py"):
        if not path.name.endswith("_cases.py"):
            found |= {node.value for node in ast.walk(ast.parse(path.read_text())) if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    for path in (*FILES.glob("postgres/airlock*.sql"), *FILES.glob("airlock/*.sql")):
        found |= set(re.findall(r"'([^'\n]+)'", path.read_text()))
    return found


FIXED = literals() | STATES


def templates():
    """The lines that the controller logs, with what each of them has in its places."""
    calls = [node for path in FILES.glob("airlock_*.py") for node in ast.walk(ast.parse(path.read_text())) if isinstance(node, ast.Call) and node.args]
    found = {node.args[0].value for node in calls if isinstance(node.func, ast.Attribute) and node.func.attr in ("info", "warning", "error") and isinstance(node.args[0], ast.Constant)}
    return [(text, re.compile(re.sub(r"%[sdr]", "(.*?)", re.escape(text).replace("%%", "%")) + r"\Z", re.S)) for text in sorted(found, key=len, reverse=True) if isinstance(text, str)]


TEMPLATES = templates()
# The type of an error.
TYPE = re.compile(r"[A-Z][A-Za-z]{2,40}(?:Error|Found|Answer|Canceled|Shutdown)", re.ASCII)


def fixed(found):
    return found in FIXED or bool(NAMED.fullmatch(found))


def shown(found, depth=0):
    """`found` without the texts in it that nobody has written into the chart."""
    if found is None or isinstance(found, (bool, int, float, datetime.date, datetime.timedelta)):
        return repr(found) if not isinstance(found, (datetime.date, datetime.timedelta)) else str(found)
    if isinstance(found, BaseException):
        return error(found)
    if isinstance(found, Plain):
        return str(found)
    if isinstance(found, Raw):
        return measured(found)
    if isinstance(found, type):
        return found.__name__
    if isinstance(found, (str, bytes, bytearray, memoryview)):
        return text(found)
    if depth > 6:
        return "..."
    if isinstance(found, dict):
        items = [f"{shown(key, depth + 1)}: {measured(value) if key in STREAMS and isinstance(value, (str, bytes)) else shown(value, depth + 1)}" for key, value in list(found.items())[:MOST]]
        return "{" + ", ".join(items + ["..."] * (len(found) > MOST)) + "}"
    if isinstance(found, (list, tuple, set, frozenset)):
        items = [shown(item, depth + 1) for item in list(found)[:MOST]]
        begin, end = {list: "[]", tuple: "()"}.get(type(found), "()" if isinstance(found, tuple) else "{}")
        return begin + ", ".join(items + ["..."] * (len(found) > MOST)) + end
    return f"<{type(found).__name__}>"


def text(found):
    if isinstance(found, str):
        if fixed(found):
            return repr(found)
        # A detail that has something at its end, which is fixed as well or not.
        begin = max((known for known in FIXED if len(known) > 9 and known.endswith((": ", " about ")) and found.startswith(known)), key=len, default="")
        if begin:
            return f"{begin!r} + {text(found[len(begin):])}"
    return measured(found)


def measured(found):
    """Nothing of it but the SQLSTATEs and the fixed words that are in it."""
    data = found.encode(errors="surrogatepass") if isinstance(found, str) else bytes(found)
    plain = data.decode(errors="replace")
    states = [f"SQLSTATE {state}" for state in sorted(set(SQLSTATE.findall(plain)))]
    return f"<{', '.join([f'{type(found).__name__} of {len(data)}', hashlib.sha256(data).hexdigest()[:8], *states, *(known for known in KNOWN if known in plain)])}>"


def error(problem):
    """Its type, and what is known to be harmless of the rest."""
    more = [str(problem)] if isinstance(problem, Failed) or getattr(problem, "is_safe", False) is True else []
    code = getattr(problem, "pgcode", None)
    if isinstance(code, str) and re.fullmatch("[0-9A-Z]{5}", code):
        more.append(f"SQLSTATE {code}")
    if isinstance(getattr(problem, "returncode", None), int):
        more.append(f"exit status {problem.returncode}")
    if isinstance(getattr(problem, "timeout", None), (int, float)):
        more.append(f"after {problem.timeout:.0f} seconds")
    # Of a command that failed, which can have its reason in either.
    more += [f"{name} {measured(getattr(problem, name))}" for name in ("stdout", "stderr") if getattr(problem, name, None)]
    return ": ".join([type(problem).__name__, ", ".join(more)] if more else [type(problem).__name__])


def trace(problem, indent=""):
    """The lines of a traceback: where it was, and no line of the program, no argument and no text of an error."""
    lines, frame = [], problem.__traceback__
    while frame:
        code = frame.tb_frame.f_code
        lines.append(f"{indent}  {pathlib.Path(code.co_filename).name}:{frame.tb_lineno} {code.co_name}")
        frame = frame.tb_next
    lines.append(f"{indent}{error(problem)}")
    for part in getattr(problem, "exceptions", ()):
        lines += trace(part, indent + "  | ")
    before = problem.__cause__ or (None if problem.__suppress_context__ else problem.__context__)
    if before:
        lines += [f"{indent}  before that:", *trace(before, indent + "  ")]
    return lines


def log_lines(log, last=MOST):
    """The end of a log of the controller: each line that it has a form for, with `shown` in its places. Any other one is only measured."""
    found = []
    for line in log.splitlines()[-last:]:
        for template, form in TEMPLATES:
            match = form.search(line)
            if match:
                places = iter(match.groups())
                found.append(re.sub(r"%[sdr]", lambda _: number_or(next(places)), template))  # noqa: B023
                break
        else:
            found.append(measured(line))
    return found


def number_or(value):
    return value if re.fullmatch(r"\d{1,9}", value, re.ASCII) or TYPE.fullmatch(value) else shown(value)


def line(what, passed, found=""):
    """The line of a check. `what` is a fixed text."""
    return f"{'ok  ' if passed else 'FAIL'} {what}" + ("" if passed or isinstance(found, str) and not found else f" {shown(found)}")


def write(*lines):
    """In one piece, because several threads write at the same time."""
    mark = os.environ.get(MARK, "")
    sys.stdout.write("".join(f"{mark}{part}\n" for line in lines for part in line.split("\n")))
    sys.stdout.flush()


def failed(problem):
    write(*trace(problem))


def catch_all():
    """Also what nobody catches, in any thread."""
    sys.excepthook = lambda _, problem, __: failed(problem)
    threading.excepthook = lambda given: failed(given.exc_value) if given.exc_value else None


def marked():
    """The variable for the environment of a script that another one starts, with a value for this one start."""
    return {MARK: f"{secrets.token_hex(8)} "}


def passed_on(said, given):
    """(the lines that a script with this mark wrote through this file, all else of what it said)"""
    lines, mark = said.splitlines(), given[MARK]
    return [line.removeprefix(mark) for line in lines if line.startswith(mark)], "\n".join(line for line in lines if not line.startswith(mark))


def outcome(name, status, said, complaints, given):
    """(the lines about a script that ended, whether it ended well and wrote nothing past this file)"""
    lines, past = passed_on(said, given)
    good = status == 0 and not past and not complaints
    return [*lines, *([] if good else [f"     {name} ended with {status}, past safe.py it wrote {len(past)} characters, and on stderr {len(complaints)}"])], good
