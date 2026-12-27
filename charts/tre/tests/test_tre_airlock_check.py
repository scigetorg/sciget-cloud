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


class CaseTest(unittest.TestCase):
    def test_every_case_of_the_contract(self):
        rows = [line for line in CASES.splitlines() if line.startswith("| ")][1:]
        cases = [re.fullmatch(r"\| ([a-z0-9-]+[.](?:csv|json)) \| `(.*)` \| (?:`([a-z-]+)`|passes) \|", row) for row in rows]
        self.assertGreater(len(cases), 100)
        for row, case in zip(rows, cases):
            with self.subTest(row[:40]):
                self.assertIsNotNone(case, "a row in another form")
                name, content, expected = case.groups()
                self.assertEqual(of(name, json.loads(f'"{content}"')), expected)
        self.assertEqual({case[3] for case in cases}, {None, *REASONS})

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
            self.assertEqual(sorted((finding["file"], finding["reason"], finding.get("column")) for finding in findings), [("a.csv", "small-count", "n"), ("b.csv", "form", None)])
        findings = check.check({"a.csv": b"n,x,age_mean,y,m_n\n3,1,NaN,1,12\n4,1,NaN,1,x\n+1,1,1,1,5\n"})
        self.assertEqual(sorted((finding["reason"], finding["column"]) for finding in findings), [
            ("columns", "x"), ("columns", "y"), ("small-count", "m_n"), ("small-count", "n"), ("values", "age_mean"), ("values", "m_n"), ("values", "n")])  # fmt: skip
        self.assertEqual(check.check({"a.csv": b"n\n12\n", "b.csv": b"n\n10\n"}), [])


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
        ):  # fmt: skip
            with self.subTest(text[:60]):
                self.assertEqual(of("x.json", text), expected)

    def test_characters(self):
        """Every one that is allowed, and no other, in both kinds of file. What is allowed is not always good for a cell."""
        allowed = {*map(chr, range(0x20, 0x7F)), *(chr(code) for code in range(0xC0, 0x180) if code not in (0xD7, 0xF7))}
        others = [*map(chr, range(0x20)), "\x7f", *map(chr, range(0x80, 0xC0)), "×", "÷", "\u0180", "\u0300", "\u200b", "\u202e", "\u2028", "\ufeff", "\U0001f600", "\U000e0041"]
        for sign in allowed:
            self.assertNotEqual(of("x.json", json.dumps([{"sex": sign}], ensure_ascii=False)), "form", ascii(sign))
        for sign in others:
            if sign not in "\r\n":
                self.assertEqual(of("x.csv", f"sex\na{sign}b\n"), "form", ascii(sign))
            self.assertEqual(of("x.json", f'[{{"sex": "a{sign}b"}}]'), "form", ascii(sign))

    def test_names_of_columns(self):
        for name, expected in (("n" + "_x" * 31, None), ("n" + "_x" * 31 + "y", "form"), ("_n", "form"), ("1_n", "form"), ("n-x", "form"), ("n ", "form"), ("é_n", "form"), ("n\u0131", "form")):
            self.assertEqual(of("x.csv", f"{name}\n12\n"), expected, ascii(name))

    def test_every_exception_is_a_finding(self):
        """Also one that nobody expects, wherever it is raised, and the other files are looked at all the same."""
        for name in ("read_table", "check_table", "is_identifier_or_date"):
            for error in (ValueError, RecursionError, MemoryError, KeyError, AssertionError):
                broken = mock.Mock(side_effect=error("SECRET"))
                with self.subTest(name, error=error), mock.patch.object(check, name, broken):
                    findings = check.check({"a.csv": b"sex\nF\n", "b.csv": b"sex\nM\n"})
                    self.assertEqual([(finding["file"], finding["reason"]) for finding in findings], [("a.csv", "form"), ("b.csv", "form")])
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
        for wrong in (" a", "a ", "-a", "a-", "=a", "a,", "a:", "a@b", 'a""b', "a|b", "a\\b", "a!", "×"):
            self.assertIn(cell("sex", wrong), ("values", "form"), wrong)

    def test_the_order_of_the_reasons(self):
        order = re.search(r"The requester gets the first\nof (.*?) that any", SECTION)[1]
        self.assertEqual(re.findall("`([a-z-]+)`", order), REASONS)


if __name__ == "__main__":
    unittest.main()
