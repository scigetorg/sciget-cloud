"""The check of the outputs: every case of docs/tre-airlock-check-cases.md, and the section "The check" of docs/tre-airlock.md."""
import json
import random
import re
import unittest
from unittest import mock

from test_tre_airlock_submission import CONTRACT, check, execution
from tre_render import CHART

CASES = (CHART.parents[1] / "docs/tre-airlock-check-cases.md").read_text()
SECTION = CONTRACT[CONTRACT.index("\n## The check\n"):CONTRACT.index("\n### Flags\n")]
# The names of all cases in that file, once more. A case that is new, gone or has another name changes this list too.
INVENTORY = """
    by-year.csv model.csv concepts.csv drugs.csv periods.csv bands.csv words.csv crlf.csv no-final-newline.csv by-year.json text.json exponent-upper.csv band-of-decimals.csv label-months.csv
    camel.csv row-numbers.csv twice.csv header-only.csv ragged.csv blank-line.csv open-quote.csv bare-return.csv break-in-cell.csv bom.csv tab.csv rlo.csv cyrillic.csv twice.json object.json
    nested.json lists.json numbers.json empty.json empty-list.json true.json nan.json other-keys.json other-order.json date-key.json broken.json trailing.json person.csv unnamed.csv
    patients.csv total.csv maximum.csv source.csv birth.csv person.json person-second.csv person-first.csv three-point-zero.csv zero-three.csv plus.csv minus.csv almost-ten.csv exponent.csv
    percent.csv less-than-five.csv range.csv word.csv missing.csv space.csv thousands.csv day.csv year-is-id.csv month-13.csv label-number.csv label-id.csv label-date.csv label-date-2.csv
    label-date-3.csv label-date-4.csv label-date-5.csv label-mail.csv formula.csv long-label.csv many-digits.csv nan.csv suppressed-mean.csv concept-text.csv three-point-zero.json
    escaped.json value-before-count.csv label-date-6.csv label-date-7.csv label-date-8.csv label-date-9.csv label-date-10.csv label-date-11.csv label-date-12.csv label-date-13.csv small.csv
    one.csv nine.csv small.json two.csv four.csv five.csv six.csv seven.csv eight.csv large-count.csv larger-count.csv no-key.json no-key-second.json quarter-as-year.csv month-alone.csv
    week-54.csv rank-zero.csv plus-mean.csv mean-from-zero.csv mean-point.csv mean-widest.csv mean-exponent.csv concept-from-zero.csv band-one-decimal.csv band-three-decimals.csv
    band-of-thousands.csv band-of-three.csv label-months-2.csv label-date-14.csv label-date-15.csv underscores.csv label-date-16.csv label-months-3.csv
""".split()
# The first of them that any file has is what the requester gets.
REASONS = ["form", "columns", "values", "small-count"]
# The names of each kind, those that also take a prefix and those that stand alone.
NAMES = {
    "count": ("n count", ""), "concept": ("concept_id", "cohort_definition_id analysis_id covariate_id"), "period": ("year quarter month week", ""), "rank": ("decile quintile quartile percentile", ""),
    "statistic": ("mean median sd se variance estimate coefficient ratio rate pct proportion probability p_value z_value t_value chi2 df ci_lower ci_upper p25 p75 auc sensitivity specificity"
                  " rmse r2 smd aic bic log_likelihood", ""),
    "label": ("group band category sex gender race ethnicity concept_name domain unit term stratum cohort model measure label", ""),
}  # fmt: skip


def word(findings):
    """What the requester sees, or None."""
    return min((finding["reason"] for finding in findings), key=REASONS.index, default=None)


def told(findings):
    """All of them, without the words that are for the operator."""
    return [(finding["file"], finding["reason"], finding.get("column")) for finding in findings]


def of(name, text):
    return word(check.check({name: text.encode()}))


def cell(name, text):
    """What becomes of this one cell. Quoted, so that a comma is no other cell."""
    return of("x.csv", f'{name}\n"{text}"\n')


def patterns():
    """{name: pattern} as the contract writes them, with what it says that L, B and M stand for."""
    [block] = re.findall(r"```text\n(.*?)```", SECTION, re.S)
    found = dict(re.split(" +", line, maxsplit=1) for line in block.splitlines() if line)
    letters = "A-Za-z" + "".join(chr(code) for code in range(0xC0, 0x180) if code not in (0xD7, 0xF7))
    label = found["label"].replace("[L", f"[{letters}")
    return found | {"label": label} | {name: found[name].replace("(M)", f"({found['month-name']})").replace("B", "[ .,/_-]") for name in ("three-numbers", "day-month", "month-day")}


PATTERNS = patterns()


def fits(kind, text):
    """Whether the contract lets this cell pass, a small count included."""
    if not re.fullmatch(PATTERNS[kind], text):
        return False
    if kind != "label":
        return True
    without_bands = re.sub(PATTERNS["decimal-band"], "x", text)
    return not re.fullmatch(PATTERNS["only-number"], text) and not any(
        re.search(PATTERNS[name], without_bands, re.IGNORECASE) for name in ("long-number", "three-numbers", "day-month", "month-day"))  # fmt: skip


def cases_of(document):
    """[(name, content, reason or None)] of its one table, which is the end of it. A line there that is no case in the form of the others is an error, and none is left out."""
    before, header, table = document.partition("\n| File | Content | Result |\n|---|---|---|\n")
    if not header or "|" in before or not table.endswith("\n"):
        raise ValueError("the document does not end with one table that has this header")
    cases = [re.fullmatch(r"\| ([a-z0-9-]+[.](?:csv|json)) \| `(.*)` \| (?:`([a-z-]+)`|passes) \|", line) for line in table.removesuffix("\n").split("\n")]
    if None in cases:
        raise ValueError(f"line {cases.index(None) + 1} of the table has another form")
    return [(name, json.loads(f'"{content}"'), reason) for name, content, reason in map(re.Match.groups, cases)]


class CaseTest(unittest.TestCase):
    def test_every_case_of_the_contract(self):
        cases = cases_of(CASES)
        self.assertEqual(sorted(name for name, _, _ in cases), sorted(INVENTORY))
        self.assertEqual(len(set(INVENTORY)), 126)
        for name, content, expected in cases:
            with self.subTest(name):
                self.assertEqual(of(name, content), expected)
        self.assertEqual({expected for _, _, expected in cases}, {None, *REASONS})

    def test_no_case_goes_without_a_word(self):
        """What a slip in the document does to a case: it is an error, or the case is missing in the list of names."""
        *_, before, last, end = CASES.split("\n")
        names = sorted(name for name, _, _ in cases_of(CASES))
        for what, changed in (
            ("no space", CASES.replace(last, last.replace("| ", "|", 1))), ("indented", CASES.replace(last, f" {last}")), ("gone", CASES.replace(f"{last}\n", "")), ("there twice", CASES.replace(last, before)),
            ("no code", CASES.replace(last, last.replace("`", ""))), ("a blank line", CASES.replace(last, f"\n{last}")), ("no header", CASES.replace("| File | Content | Result |\n", "")),
            ("no line below the header", CASES.replace("|---|---|---|\n", "")), ("a second table", CASES.replace("\n| File ", "\n| a.csv | `n` | passes |\n\n| File ")),
        ):  # fmt: skip
            with self.subTest(what):
                self.assertNotEqual(changed, CASES)
                try:
                    found = sorted(name for name, _, _ in cases_of(changed))
                except ValueError:
                    continue
                self.assertNotEqual(found, names)

    def test_the_cases_that_stand_in_the_test(self):
        for what in ("bytes that are not UTF-8", "200,000 opening brackets, both `form`", "a table of 50 columns, which passes, and of 51, `form`"):
            self.assertIn(what, " ".join(CASES.split()))
        self.assertEqual(word(check.check({"x.csv": b"sex,n\n\xff,12\n"})), "form")
        self.assertEqual(of("x.json", "[" * 200_000), "form")
        for columns, expected in ((50, None), (51, "form")):
            self.assertEqual(of("x.csv", ",".join(f"a{number}_n" for number in range(columns)) + "\n" + ",".join(["12"] * columns)), expected)
            self.assertEqual(of("x.json", json.dumps([{f"a{number}_n": 12 for number in range(columns)}])), expected)

    def test_the_first_reason_of_any_file_counts(self):
        """Whatever the order of files and columns, and each reason is there once for a column."""
        small, blank = b"year,n\n2020,3\n2021,3\n", b"year,n\n\n2020,12\n"
        for files in ({"a.csv": small, "b.csv": blank}, {"b.csv": blank, "a.csv": small}):
            findings = check.check(files)
            self.assertEqual(word(findings), "form")
            self.assertEqual(sorted(told(findings)), [("a.csv", "small-count", "n"), ("b.csv", "form", None)])
        findings = check.check({"a.csv": b"n,x,age_mean,y,m_n\n3,1,NaN,1,12\n4,1,NaN,1,x\n+1,1,1,1,5\n"})
        self.assertEqual(sorted((finding["reason"], finding["column"]) for finding in findings), [
            ("columns", "x"), ("columns", "y"), ("small-count", "m_n"), ("small-count", "n"), ("values", "age_mean"), ("values", "m_n"), ("values", "n")])  # fmt: skip
        self.assertEqual(check.check({"a.csv": b"n\n12\n", "b.csv": b"n\n10\n"}), [])

    def test_a_file_that_is_no_table_has_one_finding(self):
        """Nothing of what stands before the fault, and the next file is looked at all the same."""
        other = {"y.csv": b"person_id,n\n17,3\n"}
        for name, text in (("x.csv", "person_id,n\n17,3\n18\n"), ("x.csv", "person_id,n\n17,3\n\n"), ("x.csv", "person_id,n\n17,3\n18,\u200b\n"), ("x.csv", "person_id,n,n\n17,3,3\n"),
                           ("x.json", '[{"person_id": 17, "n": 3}, {"person_id": 18}]'), ("x.json", '[{"person_id": 17, "n": 3}, {"person_id": 18, "n": []}]')):  # fmt: skip
            with self.subTest(text):
                self.assertEqual(told(check.check({name: text.encode()})), [(name, "form", None)])
                self.assertEqual(told(check.check({name: text.encode()} | other)), [(name, "form", None), ("y.csv", "columns", "person_id"), ("y.csv", "small-count", "n")])


class GrammarTest(unittest.TestCase):
    def test_csv(self):
        for text, expected in (
            ("n\r\n12\r\n", None), ("n\r\n12", None), ("n\n12\r\n13\n", None), ("n\n12\r", "form"), ("n\r12\n", "form"), ("n\n12\r\r\n", "form"), ("n\n12\n\n", "form"), ("n\n12\r\n\r\n", "form"), ("\nn\n12\n", "form"),
            ("", "form"), ("\n", "form"), ("n", "form"), ('"n"\n"12"\n', None), ('n\n""\n12\n', None), ("n,year\n,2020\n12,\n", None), ('n\n"12\n', "form"), ('n\n12"\n', "form"), ('n\n1"2\n', "form"), ('n\n"1"2\n', "form"),
            ('n\n"12" \n', "form"), ('n\n""12""\n', "form"), ('n\n"1""2"\n', "values"), ('category\n"a""b"\n', "values"), ('category\n"a,b"\n', None), ("n,sex\n12\n", "form"), ("n\n12,F\n", "form"), ("n;sex\n12;F\n", "form"),
            ('sex\n"F\r\nM"\n', "form"), (" n\n12\n", "form"), ("N\n12\n", "form"), ("n,\n12,1\n", "form"),
        ):  # fmt: skip
            with self.subTest(text):
                self.assertEqual(of("x.csv", text), expected)

    def test_json(self):
        for text, expected in (
            (' [ {"n" : 12} ]\r\n', None), ('[{"n": "12"}]', None), ('[{"n": ""}, {"n": null}]', None), ('[{"\\u006e": 12}]', None), ('[{"n": 12, "\\u006e": 13}]', "form"), ('[{"n": 12}, {"n": 12, "n": 12}]', "form"),
            ('[{"n": -0}]', "values"), ('[{"n": 12.0}]', "values"), ('[{"age_mean": 1E5}]', None), ('[{"age_mean": 1e999}]', "values"), ('[{"age_mean": Infinity}]', "form"), ('[{"age_mean": -Infinity}]', "form"),
            ('[{"age_mean": 51.12345678901}]', "values"), ('[{"age_mean": 51.12345600000000000000001}]', "values"), (f'[{{"n": {"9" * 5000}}}]', "values"), ('[{"n": 012}]', "form"), ('[{"n": false}]', "form"), ('[{"n": {}}]', "form"), ("null", "form"), ('"n"', "form"), ("12", "form"),
            ("[[]]", "form"), ("[null]", "form"), ('[{"n": 12}, null]', "form"), ('[{"n": 12},]', "form"), ('[{"n": 12}][{"n": 12}]', "form"), ('[{"": 12}]', "form"), ('[{"\\ud800": 12}]', "form"),
            ('[{"sex": "\\ud800"}]', "values"), ('[{"sex": "F\\n"}]', "values"), ('[{"sex": "\\u0000"}]', "values"), ('[{"n": 12}]\x00', "form"),
            # A reader of JSON takes a tab between two values.
            ('[{"n":\t12}]', "form"), ('\t[{"n":12}]', "form"),
        ):  # fmt: skip
            with self.subTest(text[:60]):
                self.assertEqual(of("x.json", text), expected)

    def test_characters(self):
        """Every one that is allowed, and no other, in both kinds of file. What is allowed is not always good for a cell, and the reason says which of the two it was."""
        letters = {chr(code) for code in (*range(0x41, 0x5B), *range(0x61, 0x7B), *range(0xC0, 0x180)) if code not in (0xD7, 0xF7)}
        allowed, within = {*map(chr, range(0x20, 0x7F))} | letters, letters | {*"0123456789 .,;:()[]/%&+*'<>=_-"}
        others = [*map(chr, range(0x20)), "\x7f", *map(chr, range(0x80, 0xC0)), "×", "÷", "\u0180", "\u0300", "\u200b", "\u202e", "\u2028", "\ufeff", "\U0001f600", "\U000e0041"]
        self.assertEqual((len(letters), allowed - within), (242, {*'!"#$?@\\^`{|}~'}))
        for sign in allowed:
            for text, passes in ((f"a{sign}b", sign in within), (sign, sign in letters)):
                expected = None if passes else "values"
                self.assertEqual(of("x.json", json.dumps([{"sex": text}], ensure_ascii=False)), expected, ascii(text))
                self.assertEqual(cell("sex", text.replace('"', '""')), expected, ascii(text))
        self.assertEqual((of("x.csv", "sex\n\u017f\n"), cell("sex", "a;b:c[d]&e*f")), (None, None))
        for sign in others:
            if sign not in "\r\n":
                self.assertEqual(of("x.csv", f"sex\na{sign}b\n"), "form", ascii(sign))
            self.assertEqual(of("x.json", f'[{{"sex": "a{sign}b"}}]'), "form", ascii(sign))

    def test_names_of_columns(self):
        for name, expected in (("n" + "_x" * 31, None), ("n" + "_x" * 31 + "y", "form"), ("_n", "form"), ("1_n", "form"), ("n-x", "form"), ("n ", "form"), ("é_n", "form"), ("n\u0131", "form")):
            self.assertEqual(of("x.csv", f"{name}\n12\n"), expected, ascii(name))

    def test_every_exception_is_a_finding(self):
        """Also one that nobody expects, wherever it is raised, and the other files are looked at all the same: it works again from the third call on."""
        for name in ("read_table", "check_table", "is_identifier_or_date"):
            for error in (ValueError, RecursionError, MemoryError, KeyError, AssertionError):
                broken = mock.Mock(wraps=getattr(check, name), side_effect=[error("SECRET"), error("SECRET"), *[mock.DEFAULT] * 3])
                with self.subTest(name, error=error), mock.patch.object(check, name, broken):
                    findings = check.check({"a.csv": b"sex\nF\n", "b.csv": b"sex\nM\n", "c.csv": b"n\n3\n", "d.csv": b"n\n20\n", "e.csv": b"sex\nF\n"})
                    self.assertEqual(told(findings), [("a.csv", "form", None), ("b.csv", "form", None), ("c.csv", "small-count", "n")])
                    self.assertEqual(broken.call_count, 3 if name == "is_identifier_or_date" else 5)
                    self.assertNotIn("SECRET", json.dumps(findings))
        for files in ({"x": b"n\n12\n"}, {"x.txt": b"n\n12\n"}, {"x.CSV": b"n\n12\n"}, {"x.csv": None}):
            self.assertEqual(word(check.check(files)), "form")

    def test_no_finding_has_a_part_of_a_file(self):
        """But the names of its columns, and those only in the form that the contract gives them."""
        for text in ("SECRET\n12\n", "secret,secret\n1,2\n", "n\nSECRET\n", 'n\n"SECRET\n', "n\nSECRET,1\n", "sex\n\u200bSECRET\n"):
            findings = check.check({"x.csv": text.encode(), "x.json": text.encode()})
            self.assertEqual({finding["file"] for finding in findings}, {"x.csv", "x.json"})
            self.assertNotIn("secret", json.dumps(findings).lower())

    def test_the_work_is_bounded(self):
        """The largest file, in the forms that take the longest to read. It would take minutes if it grew with the square of the size."""
        most = 262_144
        for name, begin, repeated in (
            ("x.csv", "category\n", "1-"), ("x.csv", "category\n", '""'), ("x.csv", 'category\n"', '""'), ("x.csv", "category\n", "1 " * 59 + "x\n"), ("x.csv", "category\n", "1." * 59 + "x\n"), ("x.csv", "", ","), ("x.csv", "n\n", "12\n"),
            ("x.json", "", "["), ("x.json", '[{"n": "', "\\\\"), ("x.json", '[{"n": ', "9"), ("x.csv", "category\n", "a, "), ("x.csv", "category\n", "a,1 "),
        ):  # fmt: skip
            text = (begin + repeated * most)[:most]
            with self.subTest(begin + repeated[:4]):
                began = execution.time.monotonic()
                of(name, text)
                self.assertLess(execution.time.monotonic() - began, 10)


class ContractTest(unittest.TestCase):
    """What the text says, against what the check does, and not against how it is written."""

    # Together these cells tell each kind from the others, by what the contract says of them.
    PROBES = ("3", "0", "2020", "2020-Q1", "-1.5", "F")

    def kind_of(self, name):
        def expected(kind):
            return tuple("small-count" if (kind, text) == ("count", "3") else None if fits(kind, text) else "values" for text in self.PROBES)

        kinds = {expected(kind): kind for kind in NAMES} | {("columns",) * len(self.PROBES): None}
        self.assertEqual(len(kinds), len(NAMES) + 1)
        return kinds[tuple(cell(name, text) for text in self.PROBES)]

    def test_the_names_of_each_kind(self):
        table = SECTION[SECTION.index("| Kind | Names |"):SECTION.index("**The whole cell has to fit")]
        documented = {kind: set(re.findall("`([a-z0-9_]+)`", names)) for kind, names in re.findall(r"^\| ([a-z]+) \| (.*) \|$", table, re.M)}
        self.assertEqual({kind: {*with_a_prefix.split(), *alone.split()} | ({"n_"} if kind == "count" else {"_"} & documented[kind]) for kind, (with_a_prefix, alone) in NAMES.items()}, documented)
        for kind, (with_a_prefix, alone) in NAMES.items():
            for name in with_a_prefix.split():
                for whole in (name, f"a_{name}", f"a1_b_{name}"):
                    self.assertEqual(self.kind_of(whole), kind, whole)
                for other in (f"a{name}", f"{name}_a", f"{name}a"):
                    # Words behind it are for a count only.
                    self.assertEqual(self.kind_of(other), "count" if other == "n_a" else None, other)
            for name in alone.split():
                self.assertEqual((self.kind_of(name), self.kind_of(f"a_{name}")), (kind, None), name)
        for name, kind in (("n_mean", "count"), ("n_a_b", "count"), ("n_concept_id", "count"), ("mean_n", "count"), ("year_count", "count"), ("count_mean", "statistic"), ("year_group", "label"), ("n_", None), ("min", None),
                           ("max", None), ("age_min", None), ("person_id", None), ("total", None), ("id", None), ("date", None), ("day", None)):  # fmt: skip
            self.assertEqual(self.kind_of(name), kind, name)

    def test_cells_against_the_patterns_of_the_contract(self):
        """Made at random from what a cell of each kind is made of, so most are near the edge of a pattern."""
        self.assertEqual(set(PATTERNS), {*NAMES, "only-number", "decimal-band", "long-number", "three-numbers", "month-name", "day-month", "month-day"})
        parts = {
            "count": ["<", "10", "0", "1", "9", "-", "+", ".", " ", "999999999999"], "concept": ["0", "1", "42", "-", "1234567890", " ", "."], "rank": ["0", "1", "9", "10", "100", "-", "."],
            "period": ["18", "19", "20", "17", "21", "05", "-", "-0", "1", "2", "3", "-Q", "-W", "4", "5", "6", "53", "/"], "statistic": ["-", "+", "0", "1", "12", ".", "123456", "e", "E", "NaN", " ", "<10"],
            "label": ["1", "12", "2020", "1.2", "18.5", "24.9", "-", " - ", " ", ".", "/", "_", ",", "st", "nd", "TH", "of", "Mar", "march", "MAY", "sept", "june", "x", "é", "%", "+", "(", ")", "=", "<", ">", "person", "@", "!", "'"],
        }  # fmt: skip
        pick, seen = random.Random(5), {kind: set() for kind in parts}
        for kind, pieces in parts.items():
            name = NAMES[kind][0].split()[0]
            for _ in range(6000 if kind == "label" else 1500):
                text = "".join(pick.choices(pieces, k=pick.randint(1, 7)))
                expected = None if fits(kind, text) else "values"
                if kind == "count" and re.fullmatch("[1-9]", text):
                    expected = "small-count"
                self.assertEqual(cell(name, text), expected, (kind, text))
                seen[kind].add(expected)
        self.assertEqual(seen, {kind: {None, "values"} | ({"small-count"} if kind == "count" else set()) for kind in parts})

    def test_the_length_of_a_label(self):
        for length, expected in ((1, None), (2, None), (120, None), (121, "values")):
            self.assertEqual(cell("sex", "x" * length), expected)
        for last in "é9)]%+.":
            self.assertIsNone(cell("sex", f"a{last}"))
        for wrong in (" a", "a ", "-a", "a-", "=a", "a,", "a:", "a@b", 'a""b', "a|b", "a\\b", "a!"):
            self.assertEqual(cell("sex", wrong), "values", wrong)
        self.assertEqual(cell("sex", "×"), "form")

    def test_empty_cells(self):
        """They fit every kind, also where a row or a column has nothing else."""
        names = [names.split()[0] for names, _ in NAMES.values()]
        self.assertEqual(of("x.csv", f"{','.join(names)}\n{',' * (len(names) - 1)}\n"), None)
        for empty in (None, ""):
            self.assertEqual(of("x.json", json.dumps([dict.fromkeys(names, empty)])), None)
        for name in names:
            self.assertEqual((cell(name, ""), of("x.json", json.dumps([{name: None}]))), (None, None), name)

    def test_the_names_of_the_months(self):
        """Each of them on both sides of a day, in each case and with each ending. With one more letter it is another word."""
        months = ("jan january feb february mar march apr april may jun june jul july aug august sep sept sepember september oct october nov november dec december").split()
        # Both optional parts of `sept?(ember)?` stand alone, so `sepember` is one of them.
        self.assertEqual(len(months), 25)
        for month in months:
            for name in (month, month.title(), month.upper()):
                for day in ("3", "28", "1st", "2ND", "3rd", "4Th"):
                    for text in (f"{day} {name}", f"{name} {day}", f"{day}{name}", f"{name}{day}", f"{day} of {name}", f"x {day}-{name} x", f"x {name}, {day} x"):
                        self.assertEqual(cell("category", text), "values", text)
                for text in (name, f"3 {name}x", f"x{name} 3", f"{name} 3x", f"{name}x 3", f"x {name} x"):
                    self.assertEqual(cell("category", text), None, text)
        # In all letters of a label: U+017F is an s, U+0130 and U+0131 are an i.
        for text, expected in (("3 \u017fept", "values"), ("Augu\u017ft 3", "values"), ("1 Apr\u0130l", "values"), ("Apr\u0131l 1", "values"), ("\u017fMay 1", None), ("\u0130May 1", None), ("1 May\u0131", None)):
            self.assertEqual(cell("category", text), expected, ascii(text))

    def test_every_band_of_decimals(self):
        """All of them are taken out, and the rest of the label is looked at after that."""
        for text, expected in (("1.2-3.4 and 5.6-7.8", None), ("1.2-3.4 and 5.6-7.8 and 9.1-9.2", None), ("1.2-3.4 and 3 March", "values"), ("3 March and 1.2-3.4", "values"), ("1.2-3.4 and 12345", "values"),
                               ("1.2-3.4 and 5.6-7.8 and 1/3/2020", "values"), ("1.2-3.4 and 5.6-7.8-9", "values")):  # fmt: skip
            self.assertEqual(cell("category", text), expected, text)

    def test_the_order_of_the_reasons(self):
        order = re.search(r"The requester gets the first\nof (.*?) that any", SECTION)[1]
        self.assertEqual(re.findall("`([a-z-]+)`", order), REASONS)


if __name__ == "__main__":
    unittest.main()
