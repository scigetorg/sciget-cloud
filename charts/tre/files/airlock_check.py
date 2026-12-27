"""The check of the outputs of a run: what a table that may leave looks like. Whatever it does not know, fails.

`check` takes names and bytes, and returns the findings. Contract: docs/tre-airlock.md, "The check",
and docs/tre-airlock-check-cases.md, which has its cases. The records keep the hash of this file with
each result, and decide what the findings mean.
"""

import json
import re

# ASCII, and Latin letters: U+00D7 and U+00F7 are signs.
LETTERS = "A-Za-z\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u017f"
CHARACTERS = re.compile(rf"[\x20-\x7e\n\r{LETTERS}]*")
MOST_COLUMNS = 50
NAME = re.compile(r"[a-z][a-z0-9_]{0,62}")
# One cell of a line of CSV, with the comma before it. A quoted one has two quotes for each quote in it.
CELL = r',(?:"([^"]*(?:""[^"]*)*)"|([^",]*))'
CELLS, ROW = re.compile(CELL), re.compile(f"(?:{CELL})+")

# {kind: (the form of a name, that of a cell)}. The first one that fits a name decides.
STATISTICS = (
    "mean|median|sd|se|variance|estimate|coefficient|ratio|rate|pct|proportion|probability|p_value|z_value|t_value|chi2|df|ci_lower|ci_upper"
    "|p25|p75|auc|sensitivity|specificity|rmse|r2|smd|aic|bic|log_likelihood")  # fmt: skip
LABELS = "group|band|category|sex|gender|race|ethnicity|concept_name|domain|unit|term|stratum|cohort|model|measure|label"
WORDS = "(?:.+_)?"
KINDS = {kind: (re.compile(names), re.compile(cells)) for kind, names, cells in (
    ("count", f"{WORDS}(?:n|count)|n_.+", r"<10|0|[1-9][0-9]{0,11}"),
    ("concept", f"{WORDS}concept_id|cohort_definition_id|analysis_id|covariate_id", r"0|[1-9][0-9]{0,9}"),
    ("period", f"{WORDS}(?:year|quarter|month|week)", r"(18|19|20)[0-9]{2}(-(0[1-9]|1[0-2])|-Q[1-4]|-W(0[1-9]|[1-4][0-9]|5[0-3]))?"),
    ("rank", f"{WORDS}(?:decile|quintile|quartile|percentile)", r"[1-9][0-9]?|100"),
    ("statistic", f"{WORDS}(?:{STATISTICS})", r"-?(0|[1-9][0-9]{0,11})([.][0-9]{1,6})?([eE][+-]?[0-9]{1,2})?"),
    ("label", f"{WORDS}(?:{LABELS})", rf"[{LETTERS}0-9(<>][{LETTERS}0-9 .,;:()\[\]/%&+*'<>=_-]{{0,118}}[{LETTERS}0-9)\]%+.]|[{LETTERS}0-9]"),
)}  # fmt: skip
SMALL = re.compile("[1-9]")

# What a label must not be, and what must not be in it.
ONLY_NUMBER = re.compile(r"[+-]?[0-9.,]+%?")
# Two numbers with a point are no date.
DECIMAL_BAND = re.compile(r"(?<![0-9.,/_-])[0-9]{1,3}[.][0-9]{1,2} ?- ?[0-9]{1,3}[.][0-9]{1,2}(?![0-9.,/_-])")
BETWEEN = "[ .,/_-]"
MONTH = "jan(uary)?|feb(ruary)?|mar(ch)?|apr(il)?|may|june?|july?|aug(ust)?|sept?(ember)?|oct(ober)?|nov(ember)?|dec(ember)?"
IDENTIFIER_OR_DATE = [re.compile(pattern, re.IGNORECASE) for pattern in (
    "[0-9]{5}",
    f"[0-9]+{BETWEEN}+[0-9]+{BETWEEN}+[0-9]",
    f"(?<![0-9])[0-9]{{1,2}}(st|nd|rd|th)?{BETWEEN}*(of{BETWEEN}+)?({MONTH})(?![a-z])",
    f"(?<![a-z])({MONTH}){BETWEEN}*[0-9]{{1,2}}(st|nd|rd|th)?(?![0-9a-z])",
)]  # fmt: skip


class NoTable(Exception):
    """Why this file is no table that the check knows, without a part of it."""


def read_csv(text):
    """The rows, the header first. A cell has no line break, so a line is a row."""
    text = text.replace("\r\n", "\n")
    if "\r" in text:
        raise NoTable("it has a carriage return that ends no line")
    lines = text.removesuffix("\n").split("\n")
    if not all(lines):
        raise NoTable("it has a blank line")
    rows = []
    for line in lines:
        if not ROW.fullmatch(f",{line}"):
            raise NoTable("a line is no row of cells")
        rows.append([quoted.replace('""', '"') or plain for quoted, plain in CELLS.findall(f",{line}")])
    if len(rows) < 2:
        raise NoTable("it has no row")
    if any(len(row) != len(rows[0]) for row in rows):
        raise NoTable("its rows have different lengths")
    return rows


def read_json(text):
    """The same of a list of objects. A number stays the characters that stand in the file."""
    def refuse(_):
        raise NoTable("it has a value that is no number")

    # An object stays the list of its pairs, in a class that no other value has.
    class Object(list):
        pass

    found = json.loads(text, object_pairs_hook=Object, parse_int=str, parse_float=str, parse_constant=refuse)
    if type(found) is not list or not found or not all(isinstance(each, Object) and each for each in found):
        raise NoTable("it is no list of objects with keys")
    names = [name for name, _ in found[0]]
    if any([name for name, _ in each] != names for each in found):
        raise NoTable("its objects have different keys")
    if not all(value is None or isinstance(value, str) for each in found for _, value in each):
        raise NoTable("it has a value that is no text, number or null")
    return [names, *(["" if value is None else value for _, value in each] for each in found)]


READERS = {"csv": read_csv, "json": read_json}


def read_table(name, content):
    """(the names of the columns, the rows)"""
    text = content.decode("utf-8")
    if not CHARACTERS.fullmatch(text):
        raise NoTable("it has a character that is not allowed")
    names, *rows = READERS[name.rpartition(".")[2]](text)
    if len(names) > MOST_COLUMNS or len(set(names)) != len(names) or not all(map(NAME.fullmatch, names)):
        raise NoTable("the names of its columns are not allowed, too many or not different")
    return names, rows


def is_identifier_or_date(label):
    without_bands = DECIMAL_BAND.sub("x", label)
    return ONLY_NUMBER.fullmatch(label) or any(pattern.search(without_bands) for pattern in IDENTIFIER_OR_DATE)


def reasons_of(kind, cells):
    """What is wrong with the cells of a column of this kind, each once."""
    form = KINDS[kind][1]
    for cell in cells:
        if not cell:
            continue
        if not form.fullmatch(cell) or kind == "label" and is_identifier_or_date(cell):
            yield "values"
        elif kind == "count" and SMALL.fullmatch(cell):
            yield "small-count"


def kind_of(name):
    """The kind of a column with this name, or None."""
    return next((kind for kind, (form, _) in KINDS.items() if form.fullmatch(name)), None)


def check_table(names, rows):
    kinds = [kind_of(name) for name in names]
    findings = [{"reason": "columns", "column": name} for name, kind in zip(names, kinds) if not kind]
    for name, kind, cells in zip(names, kinds, zip(*rows)):
        if kind:
            findings += [{"reason": reason, "column": name} for reason in sorted(set(reasons_of(kind, cells)))]
    return findings


def check_file(name, content):
    try:
        return check_table(*read_table(name, content))
    except NoTable as error:
        return [{"reason": "form", "detail": str(error)}]
    except Exception as error:
        # What this did not expect is no table. The text of the error may have a part of the file.
        return [{"reason": "form", "detail": type(error).__name__}]


def check(files):
    """The findings about these files, {name: bytes}, as objects of JSON. Without one, all of them may be shown to a reviewer."""
    return [{"file": name} | finding for name, content in files.items() for finding in check_file(name, content)]
