"""What a reviewer sees of a bundle, without a server: the text, the flags and the reviewed part, unit 6 of docs/tre-airlock.md."""
import collections
import dataclasses
import itertools
import random
import re
import unittest
from unittest import mock

from page_reader import Document, read_back
from test_tre_airlock_submission import CONTRACT, check, evidence, load
from tre_render import CHART

flags = load("airlock_flags", airlock_check=check, airlock_evidence=evidence)
pages = load("airlock_html")
Statement = evidence.Statement
STYLE = (CHART / "files/airlock_style.css").read_text()


def section(start, end):
    return CONTRACT[CONTRACT.index(start):CONTRACT.index(end)]


class TextTest(unittest.TestCase):
    def assert_comes_back(self, text):
        page = Document(pages.visible(text))
        self.assertLessEqual({tag for tag, _ in page.elements}, {"ol", "li", "pre", "span"})
        self.assertEqual(read_back(page.lines), text, ascii(text))
        return page.lines

    def test_each_text_comes_back_from_what_is_visible(self):
        for text in (
            "", "a", "\n", "\n\n", "a\n", "a\n\n", "\na", " ", "  a  b  ", " \n", "a \n b", "\n \n", "\t", "a\tb", "\r", "a\r\nb\r\n", "a\rb", "\0", "\x1b[31m", "\x7f", "\x85",
            "\u202e txt", "\u2066a\u2069", "\u200b", "\ufeff", "e\u0301", "\u0301", "\u00a0", "\u2028", "\u3000", "\U0001f600", "ü", "Ä\u00d7\u00f7", "\u017f\u0180",
            "<b>&amp;</b>", "&lt;", "<!--", "</pre></li></ol><script>alert(1)</script>", '"\'', "\u23ce", "\u27e6", "\u27e7", "\u27e6end\u27e7", "\u27e6U+0009\u27e7", "\u27e6ü U+00FC\u27e7", "a\u23ce\n",
        ):  # fmt: skip
            self.assert_comes_back(text)

    def test_random_texts_come_back(self):
        random.seed(6)
        signs = [*"ab <>&\"'\n\n\t\r;", *"\u23ce\u27e6\u27e7üÿ\u0301\u202e\u200b\U0001f600", *"U+09", "&amp;", "end"]
        for _ in range(3000):
            self.assert_comes_back("".join(random.choices(signs, k=random.randrange(12))))

    def test_every_sign_is_itself_or_a_marker(self):
        for number in [*range(0x250), 0x2028, 0x202e, 0xd7ff, 0xe000, 0xffff, 0x10ffff]:
            sign = chr(number)
            [line, *more] = self.assert_comes_back(f"a{sign}b" if sign != "\n" else "a\n")
            self.assertEqual(more, [])
            if 0x20 <= number <= 0x7e:
                self.assertEqual(line, f"a{sign}b\u27e6end\u27e7")
            elif sign == "\n":
                self.assertEqual(line, "a\u23ce")
            elif 0xc0 <= number <= 0x17f and number not in (0xd7, 0xf7):
                self.assertEqual(line, f"a\u27e6{sign} U+{number:04X}\u27e7b\u27e6end\u27e7")
            else:
                self.assertEqual(line, f"a\u27e6U+{number:04X}\u27e7b\u27e6end\u27e7")

    def test_the_examples_of_the_contract(self):
        self.assertIn("`\u27e6U+0009\u27e7` for a tab, `\u27e6U+000D\u27e7` for a carriage return", CONTRACT)
        self.assertEqual(self.assert_comes_back("\t\rü"), ["\u27e6U+0009\u27e7\u27e6U+000D\u27e7\u27e6ü U+00FC\u27e7\u27e6end\u27e7"])
        self.assertIn("`\u27e6ü U+00FC\u27e7`", CONTRACT)

    def test_each_line_is_an_item_whose_markup_keeps_its_spaces(self):
        text = "\n".join(["x" * 5000, "", "   ", *("y " * 3 for _ in range(500))])
        page = Document(pages.visible(text))
        self.assertEqual(len(page.lines), 503)
        self.assertEqual([tag for tag, _ in page.elements if tag != "span"], ["ol", *["li", "pre"] * 503])
        # What HTML takes away after <pre> is a line feed, and there is none.
        self.assertNotIn("\n", pages.visible("\n\na\n"))

    def test_the_style(self):
        rules = STYLE[STYLE.index(".text pre {"):]
        for rule in ("white-space: break-spaces;", "overflow-wrap: anywhere;", "font-variant-ligatures: none;"):
            self.assertIn(rule, rules)
        self.assertRegex(STYLE, r"pre \{ font-family: monospace;")
        self.assertRegex(STYLE, r"\.mark \{ background: #\w+; \}")
        self.assertNotRegex(STYLE, r"@import|url\(|(?<!-)content:|display: none|overflow: hidden|text-overflow|line-clamp|visibility|text-transform|max-height")


class FlagsTest(unittest.TestCase):
    QUERY = Statement("SELECT 1", rows=1, returns=("1",), tables=("cdm.person",))

    def raised(self, files=None, code="", entrypoint="python3", statements=(QUERY,)):
        found = flags.flags({name: text.encode() for name, text in (files or {}).items()}, entrypoint, code, statements)
        return {flag.name: flag.places for flag in found}

    def one(self, name, raised, **given):
        self.assertEqual(name in self.raised(**given), raised, given)

    def test_the_names_are_those_of_the_contract(self):
        table = section("### Flags", "**What no check can do**")
        names = [cells[2].strip() for cells in (re.split(r"(?<!\\)\|", line) for line in table.splitlines() if line.startswith("|"))][2:]
        self.assertEqual(names, list(flags.MEANINGS))
        self.assertEqual(self.raised(files={"a.csv": "sex,n\nF,20\nM,30\n"}), {})

    def test_small_numbers(self):
        for cell, raised in (("0", True), ("<10", True), ("10", False), ("100", False), ("", False)):
            self.one("small numbers", raised, files={"a.csv": f"sex,n\nF,20\nM,{cell}\n"})
        self.one("small numbers", False, files={"a.csv": "mean,n\n0,20\n"})
        self.assertEqual(self.raised(files={"b.csv": "sex,n,n_x\nF,0,<10\n", "a.json": '[{"n": 0}]'})["small numbers"], ("b.csv, column n", "b.csv, column n_x", "a.json, column n"))

    def test_no_count(self):
        self.one("no count", True, files={"a.csv": "sex,mean\nF,1.5\n"})
        self.one("no count", False, files={"a.csv": "sex,mean,n\nF,1.5,20\n"})
        self.one("no count", False, files={"a.csv": "sex\nF\n"})
        # Each table by itself.
        self.assertEqual(self.raised(files={"a.csv": "n\n20\n", "b.csv": "mean\n1\n"})["no count"], ("b.csv",))

    def test_all_different(self):
        def table(name, cells):
            return {"a.csv": f"{name},n\n" + "".join(f"{cell},20\n" for cell in cells)}

        different = [f"x{chr(97 + number)}" for number in range(21)]
        self.one("all different", True, files=table("label", different))
        self.one("all different", False, files=table("label", different[:20]))
        self.one("all different", False, files=table("label", [*different, "xa"]))
        self.one("all different", False, files=table("year", range(1990, 2011)))
        self.one("all different", True, files=table("concept_id", range(1990, 2011)))
        self.one("all different", False, files=table("label", [*different[:20], "xa"]))
        # Empty cells are no repeat. They count as rows, and a column of nothing else has no value.
        people = [f"x{chr(97 + number // 26)}{chr(97 + number % 26)}" for number in range(30)]
        self.one("all different", True, files=table("label", [*people, "", ""]))
        self.one("all different", True, files=table("label", ["", *different[:19], ""]))
        self.one("all different", True, files=table("label", ["xa", *[""] * 20]))
        self.one("all different", False, files=table("label", ["xa", *[""] * 19]))
        self.one("all different", False, files=table("label", [*different[:20], "xa", ""]))
        self.one("all different", False, files=table("label", [""] * 21))
        # Two that differ in case are two values.
        self.one("all different", True, files=table("label", [*different, "XA"]))

    def test_long_constant(self):
        self.assertRegex(section("### Flags", "**What no check can do**"), "a quoted text above 100 characters, or what may be one, or a line with more than 60 digits")
        for entrypoint, code, length in (
            ("psql", "SELECT '{}';", 0), ("psql", 'SELECT "{}";', 0), ("psql", "SELECT $x${}$x$;", 0), ("psql", "SELECT E'\\'{}';", 2), ("psql", "SELECT 'a''{}';", 3),
            ("psql", "-- it's\nSELECT '{}';", 0), ("psql", "/* ' */ SELECT '{}'", 0), ("psql", "SELECT 'a\n{}';", 2), ("psql", "\\echo it's\nSELECT '{}'", 0),
            # The arguments of a command of psql, which has no comments, and what stands around it.
            ("psql", "\\echo -- '{}'\nSELECT 1;", 0), ("psql", "\\echo /* '{}'", 0), ("psql", "SELECT 1 \\g '{}'", 0), ("psql", "\\set x \"{}\"", 0), ("psql", "\\set x `{}`", 0), ("psql", "\\echo -- 'a\\'{}'", 3),
            ("psql", "\\echo a \\echo -- '{}'", 0), ("psql", "\\echo its \\\\ SELECT '\n{}'", 1), ("psql", "SELECT 1 \\; SELECT '\n{}'", 1), ("psql", "\\pset null '--'\nSELECT '{}'", 0), ("psql", "/*\n\\echo '*/ SELECT '{}'", 0),
            ("python3", "x = '{}'", 0), ("python3", 'x = r"{}"', 0), ("python3", '"""{}"""', 0), ("python3", "x = '\\'{}'", 2), ("python3", "x = f'{}'", 0), ("python3", "# it's\nx = b'{}'", 0),
            ("python3", "x = f'{{len(\"a\")}}{}'", 10), ("python3", "z = '{}'\nif x:\n  y\n z", None), ("python3", "x = ('{}'", None), ("psql", "SELECT '{}'; /*", None), ("psql", "SELECT '{}'; SELECT 'a", None),
            # The server reads the query of a \\copy, and psql looks for quotes in it. It takes the whole line.
            ("psql", "\\copy (SELECT 20 AS n WHERE length($${}$$) > 0) TO '/out/a.csv' CSV HEADER", 0), ("psql", "\\copy (SELECT $a$'{}$a$) TO /out/a.csv", 1), ("psql", "\\copy (SELECT '{}') TO /out/a.csv", 0),
            ("psql", "\\copy (SELECT $$\\\\{}$$) TO /out/a.csv\nSELECT 1", 2), ("psql", "\\copy\t(SELECT 1) TO '{}'", 0), ("psql", "\\copy (SELECT 1 /* $$ */) TO /out/a.csv\nSELECT $${}$$", 0),
        ):  # fmt: skip
            for size, raised in ((100, False), (101, True)):
                # What nobody can read to its end may have more, so it raises the flag at any length.
                found = self.raised(entrypoint=entrypoint, code=code.format("x" * (size - (length or 0)))).get("long constant", ())
                self.assertEqual(found, (("a text of 101 characters",) if raised else ()) + (("a part that the page cannot read",) if length is None else ()), code)
        # A doubled quote counts as two, and a part that cannot be read takes nothing away.
        half = "x" * 55
        self.assertEqual(self.raised(entrypoint="psql", code=f"SELECT '{half}''{half}';\n\\copy (SELECT 20 AS n) TO /out/a.csv CSV HEADER\n\\q\n/*")["long constant"],
                         ("a text of 112 characters", "a part that the page cannot read"))
        # What stands between two quotes on one line may be one, whatever psql does with that line. Without quotes it is none.
        for code, raised in (("\\echo -- " + "x" * 150, False), (f"-- \\echo '{'x' * 150}'", True), (f"\\echo 'a' {'x' * 150} 'b'", True), (f"\\echo it's\n{'x, ' * 50}\n\\echo it's", True),
                             (f"a('b', {'c, ' * 50} 'd')", True), (f"a('b',\n{'c, ' * 50}\n'd')", False), (f"$$a$$ {'c, ' * 50} $x$b$x$", False)):  # fmt: skip
            self.one("long constant", raised, entrypoint="psql", code=code)
        # Python says itself what is a string.
        for code in (f"a(f'b', {'c, ' * 50} f'd')", f"a('b', {'c, ' * 50} 'd')"):
            self.one("long constant", False, code=code)
        for entrypoint in ("psql", "python3"):
            self.one("long constant", False, entrypoint=entrypoint, code="# " + "x" * 150 if entrypoint == "python3" else "-- " + "x" * 150)
            self.one("long constant", False, entrypoint=entrypoint, code="1 " * 60)
            self.one("long constant", False, entrypoint=entrypoint, code=("1 " * 40 + "\n") * 2)
        self.assertEqual(self.raised(code="\n" + "1 " * 61)["long constant"], ("line 2",))

    def test_a_long_constant_beside_each_command_of_psql(self):
        """`psql --help=commands` of version 16, and a command that no version has. A flag that is missed is the error here."""
        commands = """
            bind copyright crosstabview errverbose g gdesc gexec gset gx q restrict unrestrict watch ? h help e edit ef ev p print r reset s w write copy echo i include ir
            include_relative o out qecho warn if elif else endif d d+ dS dA dAc dAf dAo dAp db dc dconfig dC dd dD ddp dE des det deu dew df dfn dF dFd dFp dFt dg di dl dL dm dn
            do dO dp dPt drds drg dRp dRs ds dt dT du dv dx dX dy l list sf sf+ sv z lo_export lo_import lo_list lo_unlink a C f H html pset t T x c connect conninfo encoding
            password cd getenv setenv timing ! prompt set unset nosuchcommand
        """.split()
        lines = (
            "\\{0} {1}", "\\{0} ok {1} ok", "\\{0} it's {1}", '\\{0} "ok {1}', "\\{0} `ok {1}", "\\{0} $$ {1}", "\\{0} -- {1}", "\\{0} /* {1}", "SELECT 1 \\{0} {1}", "SELECT 1 \\; SELECT 2 \\{0} {1}",
            "\\{0} ok \\copy (SELECT 20 AS n WHERE length({1}) > 0) TO '/out/a.csv' CSV HEADER", "\\copy (SELECT 1) TO x \\{0} {1}", "\\{0} ok \\\\ SELECT {1};", "\\{0} it's \\\\ SELECT {1};",
            "\\if false\n\\{0} {1}\n\\endif", "SELECT $x$\n\\{0} {1}\n$x$;", "\\{0} ok\nSELECT {1};", "\\{0} it's\nSELECT {1};",
        )  # fmt: skip
        for command, line, quotes in itertools.product(commands, lines, ("'{}'", "$${}$$", "$tag${}$tag$")):
            for size in (100, 101):
                code = line.format(command, quotes.format("x" * size))
                if "\nSELECT" in line:
                    # Over two lines as well.
                    code = code.replace("xx", "x\n", 1)
                found = [place for place in self.raised(entrypoint="psql", code=code).get("long constant", ()) if place.startswith("a text")]
                if size == 101:
                    self.assertTrue(found, code)
                elif "it's" not in line and "$" not in line:
                    # Not in vain: the length decides. Beside another quote of its kind, a text that is longer may begin there.
                    self.assertEqual(found, [], code)

    def long_texts(self, code):
        return [place for place in self.raised(entrypoint="psql", code=code).get("long constant", ()) if place.startswith("a text")]

    def test_a_long_text_between_two_quotes_of_a_line(self):
        """Q is each of the three quotes, F the text, and the number what else is in the longest text that the contract counts."""
        for form, more in (
            ("SELECT QFQ;", 0), ("SELECT QaQFQbQ;", 0), ("itQs QFQ", 0), ("SELECT QaQ -- QF Q", 1), ("/* QFQ */", 0), ("\\echo QFQ", 0),
            # One that is empty, before it or after it, and what stands between the two.
            ("SELECT QaQFQQ;", 1), ("SELECT QQFQbQ;", 1), ("SELECT QQFQQ;", 2), ("SELECT QaQ, /*F*/ QQ;", 8), ("SELECT QaQ, /*F*/ QbQ;", 7), ("-- QQFQQ Q", 4), ("\\echo QQFQQ", 2),
            # A backslash before the first one, an escaped one in it, a doubled one in it, and all of these.
            ("\\QFQ", 0), ("-- \\QF\\QyQ", 3), ("SELECT EQF\\QyQ", 3), ("SELECT QFQQyQ", 3), ("\\QFQQyQ", 3), ("\\QF\\QQQyQ", 5), ("\\\\QF\\\\QyQ", 4), ("\\QF\\Qy\\Q", 4), ("QF\\\\Q", 2),
            ("QFQQQ", 2), ("QQQFQ", 2), ("\\QxQ, QF\\QQ", 2), ("QF\\QQ, \\QxQ", 8), ("Qx\\QFQ", 3),
            # Other quotes are signs as any other.
            ("QAFBQ", 2), ("AQFQB", 0), ("QAAFQ B", 2), ("Q\\AF\\BQ", 4),
        ):  # fmt: skip
            for quote, *others in ("'\"`", "\"`'", "`'\""):
                for size in (100, 101):
                    code = form.replace("Q", quote).replace("A", others[0]).replace("B", others[1]).replace("F", "x" * (size - more))
                    with self.subTest(form=form, quote=quote, size=size):
                        self.assertEqual(self.long_texts(code), [f"a text of {size} characters"] if size == 101 else [])

    def test_the_rule_for_one_line_against_a_slow_one(self):
        """Lines at random. The slow one does what the contract says, word by word."""
        def longest(line, quote):
            found = [0]
            for begin in range(len(line)):
                if line[begin] != quote:
                    continue
                for end in range(begin + 1, len(line)):
                    if line[end] == quote:
                        found.append(end - begin - 1)
                        is_escaped = line[end - 1] == "\\"
                        is_doubled = line[end - 1] == quote or line[end + 1:].startswith(quote)
                        if not is_escaped and not is_doubled:
                            break
            return max(found)

        chance, seen = random.Random(5), collections.Counter()
        for _ in range(4000):
            line = "".join(chance.choice(("'", "'", "'", '"', "`", "\\", "\\", "''", "\\'", " ", "x" * chance.randint(1, 60), "x" * chance.randint(40, 60), "x" * chance.randint(96, 102))) for _ in range(chance.randint(2, 9)))
            wanted = max(longest(line, quote) for quote in "'\"`")
            self.assertEqual(self.long_texts(line), [f"a text of {wanted} characters"] if wanted > 100 else [], line)
            seen[min(max(wanted, 99), 102)] += 1
        # Near the limit as well, on both sides.
        self.assertTrue(all(seen[length] > 20 for length in (99, 100, 101, 102)), seen)

    def test_value_in_the_code(self):
        files = {"a.csv": "label,year,n\nAbcd,2019,1234\nabc,2020,20\n"}
        for code, raised in (("x = 'abcd'", True), ("x = 'ABCDE'", True), ("1234", True), ("abc 2019 20 label", False), ("", False)):
            self.one("value in the code", raised, files=files, code=code)
        self.assertEqual(self.raised(files=files, code="abcd 1234")["value in the code"], ("a.csv, column label", "a.csv, column n"))
        # Every letter that a label can have, in either case, as the check compares them.
        for cell, code in (("\u017feed", "SEED"), ("SEED", "\u017feed"), ("\u0130zmi", "IZMI"), ("k\u0131zlar", "KIZLAR"), ("\u00c9COLE", "\u00e9cole"), ("stra\u00dfe", "STRASSE"), ("\u0178ves", "\u00ffVES")):
            self.one("value in the code", True, files={"a.csv": f"label,n\n{cell},20\n"}, code=f"x = '{code}'")

    def test_shell(self):
        for code, raised in (
            ("\\! ls", True), ("\\set x `ls`", True), ("COPY t TO PROGRAM 'x'", True), ("\\copy (SELECT 1) to program 'x'", True), ("\\o |cat", True), ("SELECT 1 \\g | cat", True),
            ("SELECT 1 \\g (format=csv) |cat", True), ("\\w |cat", True), ("\\out |cat", True), ("SELECT programs, my_program", False), ("SELECT 'a' || 'b'", False), ("\\o out.csv", False),
            ("\\o out.csv\nSELECT 'a' || 'b'", False), ("\\echo a | b", False),
        ):  # fmt: skip
            self.one("shell", raised, entrypoint="psql", code=code)
            self.one("shell", False, entrypoint="python3", code=code)

    def test_no_query(self):
        for tables, raised in (((), True), (("pg_catalog.pg_class",), True), (("cdmx.person",), True), (("cdm.person",), False), (("vocab.concept",), False), (("public.x", "cdm.person"), False)):
            self.one("no query", raised, statements=[Statement("BEGIN"), Statement("SELECT 1", rows=1, tables=tables)])
        self.one("no query", True, statements=[])
        # Quoted, this is another schema.
        for name in ("no query", "other source"):
            self.one(name, True, statements=[Statement('SELECT * FROM "CDM".person', rows=1, tables=("CDM.person",))])

    def test_other_source(self):
        def statement(text="SELECT 1", tables=("cdm.person",), functions=()):
            return [Statement(text, rows=1, tables=tables, functions=functions)]

        self.one("other source", False, statements=statement())
        self.one("other source", True, statements=statement(tables=("cdm.person", "public.x")))
        self.one("other source", True, statements=statement(functions=("pg_catalog.generate_series",)))
        # A function for which the plan has no name.
        self.one("other source", True, statements=statement(functions=(None,)))
        for word in ("pg_", "PG_Stat", "information_schema", "Airlock", "CURRENT_setting"):
            self.one("other source", True, statements=statement(f"SELECT {word}x"))
        # Also of a statement without a plan.
        self.one("other source", True, statements=[self.QUERY, Statement("SET search_path = pg_catalog")])

    def test_many_rows(self):
        def rows(*numbers):
            return [Statement("SELECT 1", rows=number, tables=("cdm.person",)) for number in numbers]

        self.one("many rows", False, statements=rows(1000, 0, None))
        self.assertEqual(self.raised(statements=rows(1, 1001))["many rows"], ("statement 2, 1001 rows", "all together, 1002 rows"))
        self.assertEqual(self.raised(statements=rows(500, 501))["many rows"], ("all together, 1001 rows",))

    def test_packed_rows(self):
        for name in ("string_agg", "array_agg", "json_agg", "jsonb_agg", "xmlagg", "json_object_agg", "JSONB_OBJECT_AGG", "String_Agg"):
            self.one("packed rows", True, statements=[Statement(f"SELECT {name}(x)", rows=1)])
        self.one("packed rows", False, statements=[Statement("SELECT count(*), max(x)", rows=1)])

    def test_the_words_are_those_of_the_contract(self):
        table = section("### Flags", "**What no check can do**")
        for name, pattern in (("other source", flags.OTHER_SOURCE), ("packed rows", flags.PACKED)):
            [line] = [line for line in table.splitlines() if f"| {name} |" in line]
            words = [word for word in re.findall("`([^`]+)`", line) if word not in ("cdm", "vocab", "FROM")]
            self.assertEqual(sorted(words), sorted(pattern.pattern.split("|")), name)

    def test_the_largest_code_takes_no_time(self):
        """Signs of which each begins something without an end."""
        for sign in ("'", '"', "$a$", "/*", "(", "$a", "\\", "f'{", "''' "):
            for entrypoint in ("psql", "python3"):
                self.raised(entrypoint=entrypoint, code=(sign * 32768)[:32768])


BUNDLE = pages.Bundle(
    export="11111111-2222-3333-4444-555555555555", requester="alice", entrypoint="psql", times={"Submitted": "2026-03-02T12:00:00.5+00:00"}, purpose="Counts",
    data={"generation": 7}, image="example.org/session@sha256:" + "a" * 64, code=b"SELECT 1;\n", flags=[flags.Flag("no query", ("the whole run",))],
    statements=[Statement("SELECT 1", rows=3, returns=("1",), tables=("cdm.person",), functions=(None, "cdm.f"))], outputs=[(1, "a.csv", b"n\n20\n"), (2, "b.csv", b"n\n20\n")],
)  # fmt: skip


def reviewed(bundle):
    return "".join(pages.reviewed(bundle))


class ReviewedTest(unittest.TestCase):
    def test_the_order_of_the_contract(self):
        titles = re.findall("<h2>(.*?)</h2>", reviewed(BUNDLE))
        self.assertEqual(titles, ["Request", "Flags", "Code, for psql", "Statements", "Outputs", "Review agent"])
        self.assertIn("No automated review", reviewed(BUNDLE))
        self.assertIn('7. the line "No automated review"', CONTRACT)

    def test_everything_is_in_it(self):
        page = Document(reviewed(BUNDLE))
        for text in ("alice", "2026-03-02 12:00:00.5 UTC", BUNDLE.export, "psql", "no query", "File 1", "File 2", "a.csv", "b.csv", "a function for which the plan has no name"):
            self.assertIn(text, page.text)
        for line in ("Counts\u27e6end\u27e7", BUNDLE.image + "\u27e6end\u27e7", "SELECT 1;\u23ce", "cdm.person\u27e6end\u27e7", "cdm.f\u27e6end\u27e7"):
            self.assertIn(line, page.lines)
        self.assertEqual([line for line in page.lines if line.startswith(("n", "20"))], ["n\u23ce", "20\u23ce"] * 2)
        # Of the code, and of each file in its order: number, name, the whole text and its hash, also when two have the same bytes.
        self.assertEqual(page.code(), "b4e0497804e46e0a0b0b8c31975b062152d551bac49c3c2e80932567b4085dcd")
        same = b"n\n20\n", "a356619917c39620f5ff23c1a999184464e2c88564c4e1177ebb16751bd450f1"
        self.assertEqual(page.files(), [(1, "a.csv", *same), (2, "b.csv", *same)])

    def test_a_name_of_a_file_is_a_text_from_outside(self):
        """Also without the style sheet, and also where a flag names it."""
        name = "o ffi\tce.csv "
        bundle = dataclasses.replace(BUNDLE, outputs=[(1, name, b"n\n20\n")], flags=[flags.Flag("no count", (name, "b.csv"))])
        page = Document(reviewed(bundle))
        self.assertEqual([found[1] for found in page.files()], [name])
        self.assertEqual([read_back(lines) for heading, lines in page.texts if heading == "Flags"], [name, "b.csv"])
        shown = pages.visible(name)
        self.assertEqual(reviewed(bundle).count(shown), 2)
        self.assertNotIn(name, reviewed(bundle).replace(shown, ""))

    def test_every_field_changes_it(self):
        """So the hash of a view covers each: also which of two files with the same bytes has which name."""
        statement = BUNDLE.statements[0]
        changes = {
            "export": "0" * 36, "requester": "carol", "entrypoint": "python3", "times": {"Submitted": "2026-03-02T12:00:00.6+00:00"}, "purpose": "Counts ", "data": {"generation": 8},
            "image": "x", "code": b"SELECT 1;", "flags": [], "statements": [], "outputs": [(1, "b.csv", b"n\n20\n"), (2, "a.csv", b"n\n20\n")],
        }  # fmt: skip
        self.assertEqual(set(changes), {field.name for field in dataclasses.fields(BUNDLE)})
        cases = [dataclasses.replace(BUNDLE, **{name: value}) for name, value in changes.items()]
        for name, value in {"text": "SELECT 1 ", "rows": 4, "returns": None, "tables": (), "functions": ()}.items():
            cases.append(dataclasses.replace(BUNDLE, statements=[dataclasses.replace(statement, **{name: value})]))
        cases.append(dataclasses.replace(BUNDLE, statements=[statement, statement]))
        cases.append(dataclasses.replace(BUNDLE, outputs=[(1, "a.csv", b"n\n20"), (2, "b.csv", b"n\n20\n")]))
        found = {reviewed(each) for each in [BUNDLE, *cases]}
        self.assertEqual(len(found), len(cases) + 1)

    def test_what_the_plan_does_not_list_is_said(self):
        def of(**changes):
            return Document(reviewed(dataclasses.replace(BUNDLE, statements=[dataclasses.replace(BUNDLE.statements[0], **changes)]))).text

        self.assertIn("The plan does not list the returned expressions.", of(returns=None))
        self.assertNotIn("The plan does not list", of())
        self.assertIn("No query, so it has no plan and no rows.", of(rows=None))

    def test_no_text_of_the_requester_is_markup(self):
        evil = "</pre><script>x</script><a href=x>\n"
        bundle = dataclasses.replace(BUNDLE, purpose=evil, code=evil.encode(), data={evil: evil}, image=evil, outputs=[(1, "a.csv", evil.encode())],
                                     statements=[Statement(evil, rows=1, returns=(evil,), tables=(evil,), functions=(evil,))])  # fmt: skip
        allowed = {"section", "h2", "h3", "h4", "p", "dl", "dt", "dd", "ul", "ol", "li", "pre", "span", "code", "strong"}
        self.assertLessEqual({tag for tag, _ in Document(reviewed(bundle)).elements}, allowed)

    def test_no_part_is_large(self):
        """Whatever the text, and joined they are the same as if it were small."""
        with mock.patch.object(pages, "PART", 64):
            for text in ("\t" * 2000, "&" * 2000, "\n" * 2000, "\U0001f600" * 2000, "ab\n" * 700, "x" * 2000):
                parts = list(pages.gathered(pages.visible_parts(text)))
                self.assertLess(max(map(len, parts)), 45 * 64)
                self.assertLess(len(parts), 3 + sum(map(len, parts)) / 64)
                self.assertEqual(read_back(Document("".join(parts)).lines), text)
        self.assertLessEqual(pages.PART, 65536)
        self.assertEqual(list(pages.gathered([])), [""])


class WordsTest(unittest.TestCase):
    def test_the_words_of_the_contract(self):
        text = section("### What the requester sees", "**What remains is a small signal**")
        failures, rejections = text.split("| A reviewer rejects with |")
        for part, words in ((failures, pages.FAILURES), (rejections, pages.REJECTIONS)):
            rows = [line.split(" | ")[0] for line in part.splitlines() if line.startswith("| `")]
            self.assertEqual([word for row in rows for word in re.findall("`([a-z-]+)`", row)], list(words))
        for line in rejections.splitlines():
            if row := re.fullmatch(r"\| `([a-z-]+)` \| (.*?) \|", line):
                self.assertEqual(pages.REJECTIONS[row[1]], row[2].split(". Their page")[0])

    def test_every_state_has_a_meaning(self):
        table = section("## States", "- **The window**")
        states = set(re.findall(r"(?m)^\| `([a-z ]+)` \|", table))
        self.assertEqual(set(pages.STATES), states - {"submitted", "running"} | {"in progress"})


if __name__ == "__main__":
    unittest.main()
