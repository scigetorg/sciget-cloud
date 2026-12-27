"""The flags of a bundle: what a reviewer should look at first. A flag stops nothing.

`flags` computes them from the stored files, code and evidence. Contract: docs/tre-airlock.md, "Flags".
Words are compared without regard to case.
"""

import contextlib
import io
import itertools
import re
import tokenize
from dataclasses import dataclass

from airlock_check import kind_of, read_table
from airlock_evidence import DOLLAR, Refused, pieces

LONG_TEXT = 100
MANY_DIGITS = 60
MANY_ROWS = 1000
# Above this, a table with a column in which nothing repeats is close to a list of persons.
FEW_ROWS = 20
SHORT_CELL = 4
SMALL_COUNTS = {"0", "<10"}

SHELL = re.compile(r"\\!|`|(?<![A-Za-z0-9_])program(?![A-Za-z0-9_])|\\[ogw][^\n]*\|", re.IGNORECASE)
DATA = ("cdm.", "vocab.")
OTHER_SOURCE = re.compile("pg_|information_schema|airlock|current_setting", re.IGNORECASE)
# What stands between quotes in a command of psql, which ends with its line at the latest.
ARGUMENT = r"""'(?:\\.|''|[^'\\\n\r])*'|"[^"\n\r]*"|`[^`\n\r]*`"""
# Two backslashes end a command, and SQL goes on behind them. But `\copy` takes the whole line. `\;` and `\:` stand in SQL.
COMMAND = re.compile(rf"\\copy(?=\s)[^\n\r]*|\\\\|\\(?![;:])(?:{ARGUMENT}|(?!\\\\)[^\n\r])*")
PACKED = re.compile("string_agg|array_agg|json_agg|jsonb_agg|xmlagg|_object_agg", re.IGNORECASE)

MEANINGS = {
    "small numbers": "A count is 0 or <10. Look for totals and percentages that give a suppressed cell away,"
                     " and for a group whose zero says something about everybody in it.",
    "no count": "A table has a statistic and no count. A mean could be of three people.",
    "all different": f"A table of more than {FEW_ROWS} rows has a column in which no value repeats. Empty cells do not count.",
    "long constant": f"The code has a quoted text above {LONG_TEXT} characters, or what may be one, or a line with more than"
                     f" {MANY_DIGITS} digits, or the page cannot read it to its end.",
    "value in the code": f"A cell of {SHORT_CELL} characters or more also stands in the code.",
    "shell": "The psql program can start another program, or has a word or a sign that does.",
    "no query": "No statement read a table of cdm or vocab.",
    "other source": "A statement used a table outside cdm and vocab or a function in FROM,"
                    " or names something of the database itself or of the airlock.",
    "many rows": f"One statement returned more than {MANY_ROWS} rows, or all together did.",
    "packed rows": "A statement has a function that puts many rows into one.",
}  # fmt: skip


@dataclass(frozen=True)
class Flag:
    name: str
    # Where it was raised, in words of the chart, numbers, and names that the check has let pass.
    places: tuple

    @property
    def meaning(self):
        return MEANINGS[self.name]


def of_files(tables):
    """(name of a flag, place) for each table, {file: (names, rows)}."""
    for file, (names, rows) in tables.items():
        kinds = [kind_of(name) for name in names]
        columns = list(zip(names, kinds, zip(*rows)))
        for name, kind, cells in columns:
            if kind == "count" and SMALL_COUNTS & set(cells):
                yield "small numbers", f"{file}, column {name}"
            values = [cell for cell in cells if cell]
            if len(rows) > FEW_ROWS and kind != "period" and values and len(set(values)) == len(values):
                yield "all different", f"{file}, column {name}"
        if "statistic" in kinds and "count" not in kinds:
            yield "no count", file


def python_texts(code):
    """The quoted texts of a Python program. One that holds others, such as an f-string, is whole."""
    lines = code.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))

    opened = []
    for token in tokenize.generate_tokens(io.StringIO(code, newline="").readline):
        kind = tokenize.tok_name[token.type]
        if kind == "STRING" or kind.endswith("STRING_START"):
            opened.append(starts[token.start[0] - 1] + token.start[1])
        if kind == "STRING" or kind.endswith("STRING_END"):
            whole = code[opened.pop():starts[token.end[0] - 1] + token.end[1]]
            quoted = whole.lstrip("rRbBuUfFtT")
            edge = 3 if quoted[:3] in ("'''", '"""') else 1
            yield quoted[edge:-edge]


def between_quotes(line, quote):
    """The longest text from each quote of a line. Every one can open a text, whatever stands before it. From it on each later one gives a text,
    up to the first that is plain: not preceded by a backslash, and not doubled, which is beside another one.

    The first plain one after a quote is also the next one after every quote between them. So only the first quote and the plain ones have to be looked at.
    Where no plain one follows, the last quote of the line gives the longest.
    """
    places = [found.start() for found in re.finditer(quote, line)]
    plain = [place for place in places if line[max(place - 1, 0):place] not in ("\\", quote) and line[place + 1:place + 2] != quote]
    for begin, end in itertools.pairwise(sorted({*places[:1], *plain, *places[-1:]})):
        yield line[begin + 1:end]


def psql_texts(code):
    """Every text of a program of psql that may be a quoted one. This is the only place that says which these are.

    Each command of psql reads its line in its own way, so what psql or the server makes of a quote does not count here:
    1. what stands between two equal quotes on one line, wherever they are: in SQL, a command, a comment or another text. See between_quotes;
    2. what stands between two equal dollar tags, on any lines;
    3. what a quote begins and another line ends, for a reader who knows the commands of psql, and for one who takes all of it for SQL.
    So it finds some texts that are none, such as the SQL between two literals on one line.
    """
    for line, quote in itertools.product(re.split(r"[\n\r]", code), "'\"`"):
        yield from between_quotes(line, quote)
    following = {}
    for place in reversed([found.start() for found in re.finditer(r"\$", code)]):
        if tag := DOLLAR.match(code, place):
            begin = tag.end()
            # The next one that does not begin inside this one.
            if places := [other for other in following.get(tag[0], ()) if other >= begin]:
                yield code[begin:min(places)]
            following[tag[0]] = (place, *following.get(tag[0], ())[:1])
    for escapes, commands in ((True, None), (False, None), (True, COMMAND)):
        with contextlib.suppress(Refused):
            yield from (text for left, text in pieces(code, escapes, commands) if text is not None and left != "\\")
    # The last one is what psql does. If it does not come to the end, nobody knows what is there.
    yield from (text for left, text in pieces(code, escapes=False, commands=COMMAND) if text is not None and left != "\\")


def caseless(text):
    """Without regard to case, as the check compares: a long s is an s, and an i with or without its dot an i."""
    return text.translate({0x130: "i", 0x131: "i"}).casefold()


def of_code(entrypoint, code, tables):
    longest = 0
    try:
        for text in python_texts(code) if entrypoint == "python3" else psql_texts(code):
            longest = max(longest, len(text))
        unread = False
    except (Refused, SyntaxError, tokenize.TokenError, IndexError):
        # No program that this can read to its end. What it found so far counts, and there may be more.
        unread = True
    if longest > LONG_TEXT:
        yield "long constant", f"a text of {longest} characters"
    if unread:
        yield "long constant", "a part that the page cannot read"
    for number, line in enumerate(code.split("\n"), 1):
        if len(re.findall("[0-9]", line)) > MANY_DIGITS:
            yield "long constant", f"line {number}"
        if entrypoint == "psql" and SHELL.search(line):
            yield "shell", f"line {number}"
    whole = caseless(code)
    for file, (names, rows) in tables.items():
        for name, cells in zip(names, zip(*rows)):
            if kind_of(name) != "period" and any(len(cell) >= SHORT_CELL and caseless(cell) in whole for cell in set(cells)):
                yield "value in the code", f"{file}, column {name}"


def of_evidence(statements):
    if not any(table.startswith(DATA) for statement in statements for table in statement.tables):
        yield "no query", "the whole run"
    for number, statement in enumerate(statements, 1):
        place = f"statement {number}"
        if (statement.functions or OTHER_SOURCE.search(statement.text)
                or not all(table.startswith(DATA) for table in statement.tables)):
            yield "other source", place
        if statement.rows and statement.rows > MANY_ROWS:
            yield "many rows", f"{place}, {statement.rows} rows"
        if PACKED.search(statement.text):
            yield "packed rows", place
    together = sum(statement.rows or 0 for statement in statements)
    if together > MANY_ROWS:
        yield "many rows", f"all together, {together} rows"


def flags(files, entrypoint, code, statements):
    """The raised flags in the order of MEANINGS, each once. `files` is {name: bytes}, and `code` a text."""
    tables = {name: read_table(name, content) for name, content in files.items()}
    places = {}
    for found in (of_files(tables), of_code(entrypoint, code, tables), of_evidence(statements)):
        for name, place in found:
            places.setdefault(name, []).append(place)
    return [Flag(name, tuple(places[name])) for name in MEANINGS if name in places]
