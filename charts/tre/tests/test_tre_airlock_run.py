"""The parser of the evidence, and the pure parts of what closes a run: unit 4a of docs/tre-airlock.md."""
import json
import re
import unittest

from test_tre_airlock_records import ON, SOPS_VALUES
from test_tre_airlock_submission import CONTRACT, SCRIPTS, by_place, load, runs
from test_tre_hub_files import tre_db
from tre_render import CHART, render

evidence = load("airlock_evidence")
Statement = evidence.Statement

RUN, POD = "0123456789abcdef" * 2, "11111111-2222-3333-4444-555555555555"
READER, WRITER = f"tre_r_{RUN}", f"tre_w_{RUN}"
HERE, THERE = "192.0.2.7", "192.0.2.8"
CLAIM = f"SELECT airlock.start_run('{POD}', 7, 'psql', '{'a' * 64}')"
OUTPUTS = "COPY airlock.output (name, content) FROM STDIN"
INSERT = f"INSERT INTO airlock.collection (pod_uid, files) VALUES ('{POD}', 1)"
TOP = {"Node Type": "Result", "Actual Rows": 1, "Actual Loops": 1, "Output": ["1"]}
SETTINGS = ("statement_timeout", "search_path", "work_mem", "datestyle", "intervalstyle", "timezone", "extra_float_digits")


def plan(text, **top):
    return "duration: 0.123 ms  plan:\n" + json.dumps({"Query Text": text, "Plan": TOP | top}, indent=2)


def claimed(text=CLAIM, **top):
    """The two records of a claim that ended well."""
    pod, rest = re.fullmatch(r"SELECT airlock.start_run\('(.*?)', (.*)\)", text).groups()
    generation, entrypoint, code = rest.split(", ")
    return query(text, **{"Output": [f"airlock.start_run('{pod}'::uuid, {generation}, {entrypoint}::text, {code}::text)"]} | top)


COST = "(cost=0.00..0.01 rows={} width={})"
INSERTED = f"duration: 0.123 ms  plan:\nQuery Text: {INSERT}\nInsert on collection  {COST.format(0, 0)}\n  ->  Result  {COST.format(1, 92)}"


def query(text, **top):
    """The two records of a query that ended well."""
    return [f"statement: {text}", plan(text, **top)]


class Log:
    """The records of a run, connection by connection. `records` can be changed before `judge`."""

    def __init__(self, *messages, claim=True, collect=True):
        self.records, self.sessions = [], 0
        if claim:
            self.connect(READER, claimed())
        if messages:
            self.connect(READER, messages)
        if collect:
            self.connect(WRITER, ["statement: BEGIN", f"statement: {INSERT}", INSERTED,
                                  f"statement: {OUTPUTS}", "statement: COMMIT"])  # fmt: skip

    def connect(self, role, messages, client=HERE, first=3):
        self.sessions += 1
        messages = [f"connection authorized: user={role} database=tre SSL enabled (protocol=TLSv1.3)", *messages, f"disconnection: session time: 0:00:00.010 user={role}"]
        self.records += [{"session": f"6a0b1c2d.{self.sessions:x}", "line": first + number, "role": role, "client": client, "level": "LOG", "message": message}
                         for number, message in enumerate(messages)]  # fmt: skip

    def text(self):
        prefix = "time=2026-03-02 12:00:00.123 UTC pid=17 session={session} line={line} role={role} db=tre client={client} {level}:  "
        return "".join(prefix.format(**record) + record["message"].replace("\n", "\n\t") + "\n" for record in self.records)

    def judge(self, addresses=(HERE,), pod=POD):
        return evidence.judge(self.text().encode(), RUN, addresses, pod)


class ParserTest(unittest.TestCase):
    def assert_refused(self, reason, log, **given):
        text = log if isinstance(log, bytes) else log.text().encode()
        with self.assertRaises(evidence.Refused) as refusal:
            evidence.judge(text, RUN, **({"addresses": [HERE], "pod_uid": POD} | given))
        self.assertEqual(str(refusal.exception), reason)

    def test_a_run_without_a_statement_and_one_with_some(self):
        self.assertEqual(Log().judge(), [])
        self.assertEqual(Log(*query("SELECT 1"), "statement: BEGIN", *query("TABLE x;")).judge(),
                         [Statement("SELECT 1", 1, ("1",)), Statement("BEGIN"), Statement("TABLE x;", 1, ("1",))])  # fmt: skip

    def test_what_a_plan_says(self):
        scan = {"Node Type": "Seq Scan", "Schema": "cdm", "Relation Name": "person", "Actual Rows": 9, "Actual Loops": 1}
        found = Log(*query("SELECT x", **{
            "Actual Rows": 12, "Actual Loops": 2, "Output": ["a", "count(*)"], "Plans": [
                {"Node Type": "Hash Join", "Plans": [scan, scan | {"Schema": "vocab", "Relation Name": "concept"}, scan]},
                {"Node Type": "Function Scan", "Schema": "pg_catalog", "Function Name": "generate_series"}, {"Node Type": "Function Scan", "Alias": "x"},
                {"Node Type": "Table Function Scan", "Table Function Name": "xmltable"}, {"Node Type": "CTE Scan", "CTE Name": "a"}],
        }), *query("SELECT y", Output=None, **{"Actual Rows": 0})).judge()  # fmt: skip
        self.assertEqual(found, [
            Statement("SELECT x", 24, ("a", "count(*)"), ("cdm.person", "vocab.concept"), ("pg_catalog.generate_series", None, "xmltable")), Statement("SELECT y", 0)])

    def test_a_plan_that_no_server_writes(self):
        """In the claim and in a query. Python takes true for 1, and the last one of two equal keys."""
        number, other = "a plan has a count that is no number", "the claim did not succeed"
        for name in ("Actual Rows", "Actual Loops"):
            for value in (True, False, 1.0, "1", None, -1, [1]):
                self.assert_refused(number, Log(*query("SELECT 1", **{name: value})))
                log = Log()
                log.records[2]["message"] = claimed(**{name: value})[1]
                self.assert_refused(number, log)
        # Also where the reviewer sees nothing of it: in a node below, in one below that, and in a parallel worker.
        for name in ("Actual Rows", "Actual Loops", "Plan Rows"):
            for value in (True, 0.5, "1", None, -1):
                node = TOP | {name: value}
                for top in ({"Plans": [TOP, node]}, {"Plans": [TOP | {"Plans": [node]}]}, {"Workers": [{"Worker Number": 0, name: value}]}):
                    self.assert_refused(number, Log(*query("SELECT 1", **top)))
        self.assertEqual(Log(*query("SELECT 1", **{"Actual Rows": 3, "Actual Loops": 2})).judge()[0].rows, 6)
        for kind in ("", None, 1, True, ["Result"]):
            for top in ({"Node Type": kind}, {"Plans": [TOP | {"Node Type": kind}]}):
                self.assert_refused("a plan has a node without a type", Log(*query("SELECT 1", **top)))
            log = Log()
            log.records[2]["message"] = claimed(**{"Node Type": kind})[1]
            self.assert_refused(other, log)
        twice = "a plan has a key twice"
        for key, before in (('"Query Text"', '"Query Text": "SELECT 2", '), ('"Node Type"', '"Node Type": "ModifyTable", '), ('"Actual Rows"', '"Actual Rows": 1, ')):
            for place, message in ((2, claimed()[1]), (6, plan("SELECT 1")), (6, plan("SELECT 1", Plans=[TOP]))):
                log = Log(*query("SELECT 1"))
                # The last one, which is in the deepest node.
                start, end = message.rsplit(key, 1)
                log.records[place]["message"] = start + before + key + end
                self.assert_refused(twice, log)

    def test_statements_are_listed_by_their_place_in_the_log(self):
        """Two connections at the same time. Each plan belongs to the statement before it in its own connection."""
        log = Log(collect=False)
        log.connect(READER, [*query("SELECT 1"), *query("SELECT 3")])
        log.connect(READER, [*query("SELECT 2"), "statement: COMMIT"])
        first, second = log.records[4:10], log.records[10:]
        log.records[4:] = [first[0], second[0], first[1], second[1], second[2], first[2], first[3], second[3], first[4], second[4], first[5]]
        log.connect(WRITER, [record["message"] for record in Log(claim=False).records[1:-1]])
        self.assertEqual([statement.text for statement in log.judge()], ["SELECT 1", "SELECT 2", "SELECT 3", "COMMIT"])

    def test_a_line_that_looks_like_a_record_is_a_part_of_the_statement(self):
        """Postgres begins each further line of a record with a tab, and only a line feed begins one."""
        text = "SELECT 'x\ntime=2026-03-02 12:00:00.123 UTC pid=1 session=1.1 line=1 role=postgres db=tre client= LOG:  statement: x\n\t\ty\r\x0b\x0c\x85\u2028time=z\n'"
        self.assertEqual([statement.text for statement in Log(*query(text)).judge()], [text])

    def test_the_form_of_the_log(self):
        good = Log(*query("SELECT 1")).text().encode()
        for reason, text in (
            ("the evidence is empty or ends inside a line", b""), ("the evidence is empty or ends inside a line", good[:-1]), ("a line belongs to no record", b"\tx\n" + good),
            ("a line belongs to no record", good + b"x\n"), ("a line belongs to no record", good + b"\n"), ("a record has another form", good + b"time=now\n"),
            ("a record has another form", good.replace(b" pid=17 ", b" pid=17 app=x ", 1)), ("the evidence has another form: UnicodeDecodeError", good + b"\t\xff\n"),
        ):  # fmt: skip
            self.assert_refused(reason, text)

    def test_every_connection_is_of_the_run_and_from_its_address(self):
        """Rule 1."""
        for role in ("postgres", "tre_airlock", f"tre_s_{'0' * 24}_{'0' * 8}", "tre_r_" + "f" * 32, READER + "0", ""):
            log = Log()
            log.connect(role, query("SELECT 1"))
            self.assert_refused("another login came from the address of the run", log)
        for client in (THERE, "", "[local]", "2001:db8::1"):
            log = Log()
            log.connect(READER, query("SELECT 1"), client=client)
            with self.assertRaises(evidence.Refused, msg=client):
                log.judge()
        log = Log()
        log.connect(READER, query("SELECT 1"), client="2001:db8::1")
        self.assertEqual(len(log.judge(addresses=[HERE, "2001:0db8:0:0::1"])), 1)
        self.assert_refused("a connection came from another address", log)

    def test_no_connection_has_a_gap(self):
        """Rule 2. Every record between the first and the last counts, whatever it is."""
        whole = Log(*query("SELECT 1"), *query("SELECT 2"))
        for number in range(len(whole.records)):
            log = Log(*query("SELECT 1"), *query("SELECT 2"))
            del log.records[number]
            with self.assertRaises(evidence.Refused, msg=number):
                log.judge()
        for change, reason in (
            ({"line": 99}, "a record is missing"), ({"role": WRITER}, "a connection changed its role or address"), ({"client": THERE}, "a connection changed its role or address"),
        ):  # fmt: skip
            log = Log(*query("SELECT 1"))
            log.records[5] |= change
            self.assert_refused(reason, log)
        for place, message, reason in ((4, "connection received: host=x", "a connection has no beginning"), (7, "statement: SELECT 1", "a connection has no end"),
                                       (4, f"replication connection authorized: user={READER}", "a connection has no beginning")):  # fmt: skip
            log = Log(*query("SELECT 1"))
            log.records[place]["message"] = message
            self.assert_refused(reason, log)
        log = Log()
        log.records.append(log.records[0] | {"session": "1.1"})
        self.assert_refused("a connection has no end", log)

    def test_the_run_begins_with_its_claim(self):
        """Rule 3."""
        first, claim = "the first connection is not the claim alone", "the run did not begin with its claim"
        for reason, messages in (
            (first, []), (first, [*claimed(), *query("SELECT 1")]), (first, [*claimed(), *claimed()]), (claim, query("SELECT 1")), (claim, query(CLAIM + ";")),
            (claim, claimed(CLAIM.replace(POD, POD.replace("1", "2")))), (claim, claimed(CLAIM.replace("psql", "bash"))), (claim, claimed(CLAIM.replace(" 7,", " 0,"))),
            (claim, claimed(CLAIM.replace("a" * 64, "a" * 63))), *(("the claim did not succeed", messages) for messages in (
                claimed()[:1], [*claimed(), claimed()[1]], [f"statement: {CLAIM}", plan("SELECT 1")], query(CLAIM), claimed(Output=None), claimed(Output=[]),
                [claimed()[0], claimed(CLAIM.replace(" 7,", " 8,"))[1]], claimed(**{"Actual Rows": 0}), claimed(**{"Actual Loops": 0}), claimed(**{"Node Type": "Seq Scan"}),
                claimed(Plans=[TOP]), *([claimed()[0], "duration: 0.123 ms  plan:\n" + json.dumps(body)] for body in (
                    {}, {"Query Text": CLAIM}, {"Query Text": CLAIM, "Plan": {}}, {"Plan": json.loads(claimed()[1].split("\n", 1)[1])["Plan"]})))),
            ("the evidence has another form: JSONDecodeError", [claimed()[0], "duration: 0.123 ms  plan:\n"]),
        ):  # fmt: skip
            log = Log(claim=False, collect=False)
            log.connect(READER, messages)
            log.connect(READER, claimed())
            log.connect(WRITER, [record["message"] for record in Log(claim=False).records[1:-1]])
            self.assert_refused(reason, log)
        self.assert_refused(claim, Log(claim=False))
        self.assert_refused(claim, Log(), pod_uid=POD.replace("1", "2"))

    def test_the_collector_sends_four_statements_once(self):
        """Rule 4."""
        self.assert_refused("the collector did not connect exactly once", Log(collect=False))
        log = Log()
        log.connect(WRITER, [])
        self.assert_refused("the collector did not connect exactly once", log)
        sent = [record["message"] for record in Log(claim=False).records[1:-1]]
        other, plans = "the collector sent something else", "the collector has a plan too many or too few"
        for reason, messages in (
            (other, []), (other, sent[1:]), (other, sent[:-1]), (other, [*sent, "statement: SELECT 1"]), (other, [sent[0], *sent[3:4], *sent[1:3], sent[4]]),
            (other, [message.replace("COMMIT", "ROLLBACK") for message in sent]), (other, [message.replace("', 1)", "', 11)") for message in sent]),
            (other, [message.replace("', 1)", "', 0)") for message in sent]), (other, [message.replace(POD, POD.replace("1", "2")) for message in sent]),
            (other, [message.replace("STDIN", "STDIN (FORMAT csv)") for message in sent]), (other, ["statement: BEGIN;", *sent[1:]]),
            (plans, [*sent[:2], *sent[3:]]), (plans, [*sent, sent[2]]), (plans, [sent[0], sent[2], sent[1], *sent[3:]]),
        ):  # fmt: skip
            log = Log(collect=False)
            log.connect(WRITER, messages)
            self.assert_refused(reason, log)
        log = Log(collect=False)
        log.connect(WRITER, [message.replace("', 1)", "', 10)") for message in sent])
        self.assertEqual(log.judge(), [])
        header, text, insert, result = INSERTED.split("\n")
        for body in ([], [""], [text], [insert, result], [text, insert], [text, result, insert], [text, insert, result, result], [f"Query Text: {CLAIM}", insert, result],
                     [text.replace("', 1)", "', 2)"), insert, result], [text, insert.replace("collection", "output"), result], [text, insert.replace("Insert", "Update"), result],
                     [text, insert, result.replace("Result", "Seq Scan on person")], [text, "Insert on collection", "  ->  Result"], [json.dumps({"Query Text": INSERT, "Plan": TOP})]):  # fmt: skip
            log = Log(collect=False)
            log.connect(WRITER, [*sent[:2], "\n".join([header, *body]), *sent[3:]])
            self.assert_refused("a record is not supported" if not body else "the plan of the collector is not that of its insert", log)

    def test_queries_need_one_plan_that_is_their_own(self):
        for text in ("SELECT 1", "select 1;", "WITH a AS (SELECT 1) TABLE a", "VALUES (1)", "TABLE a", "(SELECT 1)", " ( (SELECT 1) UNION VALUES (2) ) ;", "-- x\nSELECT 1", "/* x */SELECT/**/1",
                     "COPY (SELECT 1) TO STDOUT", "copy(select ')') to stdout;", "COPY /* x */ ( SELECT (1) ) TO STDOUT WITH (FORMAT csv, HEADER)", "COPY (TABLE a) TO STDOUT csv",
                     "SELECT'a'", "SELECT\"a\"", "SELECT(1)"):  # fmt: skip
            self.assertEqual([statement.text for statement in Log(*query(text)).judge()], [text])
            one = "a query does not have exactly one plan"
            self.assert_refused(one, Log(f"statement: {text}"))
            self.assert_refused(one, Log(*query(text), plan(text)))
            self.assert_refused("a plan is of another statement", Log(f"statement: {text}", plan(text + " ")))
            for depth in (0, 1, 2):
                node = {"Node Type": "ModifyTable", "Actual Rows": 1, "Actual Loops": 1}
                for _ in range(depth):
                    node = TOP | {"Plans": [TOP, node]}
                self.assert_refused("a statement changes data", Log(f"statement: {text}", "duration: 0.123 ms  plan:\n" + json.dumps({"Query Text": text, "Plan": node})))

    def test_statements_without_a_plan(self):
        plain = ["BEGIN", "start  transaction;", "COMMIT", "End", "ROLLBACK ; -- x"]
        for name in SETTINGS:
            plain += [f"SET {name} = 1", f"set local {name.upper()} to 'x'", f"SET SESSION {name}='x', 'y';", f"SET {name}\tTO DEFAULT", f"RESET {name}", f"reset {name} ;"]
        for text in plain:
            self.assertEqual(Log(f"statement: {text}").judge(), [Statement(text)])
            self.assert_refused("a statement has a plan that does not belong to it", Log(*query(text)))

    def test_every_other_statement(self):
        for text in (
            "", ";", "-- x", "COPY a TO STDOUT", "COPY a (b) TO STDOUT", "COPY (SELECT 1) TO 'x'", "COPY (SELECT 1) TO PROGRAM 'x'", "COPY (SELECT 1) TO STDOUTX", "COPY (SELECT 1", "COPY a FROM STDIN",
            "COPY (SELECT 1) FROM STDIN", "INSERT INTO a VALUES (1)", "UPDATE a SET b = 1", "DELETE FROM a", "MERGE INTO a", "EXPLAIN SELECT 1", "EXECUTE p", "PREPARE p AS SELECT 1",
            "DECLARE c CURSOR FOR SELECT 1", "FETCH c", "CLOSE c", "SHOW work_mem", "LISTEN a", "DO 'x'", "CALL a()", "BEGIN READ ONLY", "BEGIN WORK", "COMMIT AND CHAIN", "ROLLBACK TO x", "SAVEPOINT x",
            "START TRANSACTION READ ONLY", "END WORK", "ABORT", "SELECTX", "SELECT$a", "WITHOUT", "TABLES", "SET ROLE x", "SET SESSION AUTHORIZATION x", "SET TIME ZONE 'UTC'", "SET work_mem.a = 1",
            "SET work_memx = 1", "SET a.work_mem = 1", 'SET "work_mem" = 1', "SET work_mem", "SET work_mem =", "SET work_mem tox", "SET LOCAL SESSION work_mem = 1", "RESET ALL", "RESET work_mem x",
            "RESET auto_explain.log_format", "SET auto_explain.log_min_duration = -1", "SET log_statement = 'none'", "SET search_path FROM CURRENT", "SET standard_conforming_strings = off", "x SELECT 1",
            "\u00a0SELECT 1", "\u017fELECT 1", "ROLLBAC\u212a",
        ):  # fmt: skip
            self.assert_refused("a statement is not supported", Log(*query(text)))
            self.assert_refused("a statement is not supported", Log(f"statement: {text}"))

    def test_one_statement_in_a_message(self):
        for text in ("SELECT 1; SELECT 2", "SELECT 1;;", "SELECT 1; -- x\n;", "SELECT 1 -- x\n; COPY a TO STDOUT", "SELECT 1 --\r; COPY a TO STDOUT", "SELECT /* ' */ 1; COPY a TO STDOUT --'",
                     "SELECT /* /* */ ' */ 1; COPY a TO STDOUT --'", "SELECT a$$; COPY b TO STDOUT --$$", "SELECT $a$ $b$ $a$; SELECT 1 --$b$", "SELECT '''; ' ; SELECT 1", 'SELECT "a"";"; SELECT 1',
                     "SELECT é$$; COPY b TO STDOUT --$$", "BEGIN; SET work_mem = 1"):  # fmt: skip
            self.assert_refused("a message has more than one statement", Log(*query(text)))
        for text in ("SELECT ';'", "SELECT 'a'';'", 'SELECT ";"', "SELECT $$;$$", "SELECT $a$;$$;$a$", "SELECT $é$;$é$", "SELECT 1 -- ;", "SELECT 1 /* ; /* ; */ ; */", "SELECT 1 /* ; */ ;  -- ;\n",
                     "SELECT '--' , ';'", "SELECT '/*', ';', '*/'"):  # fmt: skip
            self.assertEqual(len(Log(*query(text)).judge()), 1, text)

    def test_a_backslash_beside_a_semicolon(self):
        for text in (r"SELECT '\'; SELECT 1 --'", r"SELECT E'\';'", "SELECT ';' -- \\", "SELECT 1; -- \\", "SELECT ';\\'\n;"):
            self.assert_refused("a statement has a backslash and a semicolon", Log(*query(text)))
        for text in (r"SELECT '\'", r"SELECT E'\''", r"SELECT E'\\'", r"SELECT '\'' ;", r"SELECT name'\'", "SELECT E'a'\n'\\''", "COPY (SELECT E'\\')') TO STDOUT"):
            self.assertEqual(len(Log(*query(text)).judge()), 1, text)

    def test_unicode_escapes(self):
        for text in ("SELECT U&'x'", 'SELECT u&"x"', "SELECT 'U&\"'", "SELECT 1 -- u&'", "SELECT $$U&'$$", "SELECT E'\\'' U&\"x\""):
            self.assert_refused("a statement has a Unicode escape", Log(*query(text)))
        for text in ("SELECT u & 'x'", "SELECT U& 'x'", "SELECT u&x"):
            self.assertEqual(len(Log(*query(text)).judge()), 1, text)

    def test_a_literal_or_comment_without_an_end(self):
        for text in ("SELECT 'a", "SELECT 'a''", 'SELECT "a', "SELECT $$a", "SELECT $a$ $A$"):
            self.assert_refused("a statement has a literal without an end", Log(*query(text)))
        for text in ("SELECT 1 /* a", "SELECT 1 /* /* a */"):
            self.assert_refused("a statement has a comment without an end", Log(*query(text)))

    def test_every_record_is_a_plain_log(self):
        for level in ("ERROR", "FATAL", "PANIC", "WARNING", "NOTICE", "INFO", "DETAIL", "HINT", "CONTEXT", "STATEMENT", "QUERY", "LOCATION", "DEBUG"):
            for number in (1, 5, 6, 7, 9):
                log = Log(*query("SELECT 1"))
                log.records[number]["level"] = level
                self.assert_refused("a record is no plain LOG", log)
        for message in ("execute <unnamed>: SELECT 1", "execute p: SELECT 1", "fastpath function call: \"x\" (OID 1)", "duration: 1.000 ms", "temporary file: path \"x\", size 1", "",
                        "duration: 0.1 ms  plan:"):  # fmt: skip
            self.assert_refused("a record is not supported", Log(*query("SELECT 1"), message))
        self.assert_refused("a record is not supported", Log(plan("SELECT 1"), *query("SELECT 1")))

    def test_what_nobody_expected_is_refused_without_a_part_of_it(self):
        secret = "SECRET-MARKER"
        for text in ("{", "[]", json.dumps({"Query Text": secret}), json.dumps({"Query Text": secret, "Plan": {"Node Type": secret}}),
                     json.dumps({"Query Text": secret, "Plan": TOP | {"Relation Name": secret}}), "[" * 100000):  # fmt: skip
            with self.assertRaises(evidence.Refused) as refusal:
                Log(f"statement: SELECT '{secret}'", "duration: 0.123 ms  plan:\n" + text).judge()
            self.assertNotIn(secret, str(refusal.exception))
            self.assertIsNone(refusal.exception.__cause__)

    def test_a_large_statement_takes_no_long_time(self):
        for text in ("SELECT '" + "x''" * 400000 + "'", "SELECT 1" + "/*" * 200000 + "*/" * 200000, "SELECT " + "$a" * 400000, "SELECT E'" + "\\'" * 400000 + "'", "SELECT " + "(" * 400000):
            self.assertEqual(len(Log(*query(text)).judge()), 1)

    def test_the_settings_are_those_of_the_contract(self):
        [row] = re.findall(r"^\| `SET`, `SET LOCAL`, `SET SESSION` or `RESET` of (.*?) \| no plan \|$", CONTRACT, re.M)
        self.assertEqual(re.findall(r"`(\w+)`", row), list(SETTINGS))
        self.assertEqual(evidence.SETTINGS.split("|"), list(SETTINGS))

    def test_the_parser_reads_the_prefix_that_the_server_writes(self):
        [prefix] = re.findall(r"^log_line_prefix = '(.*)'$", (CHART / "files/postgres/postgresql.conf").read_text(), re.M)
        for sign, value in {"%m": "2026-03-02 12:00:00.123 UTC", "%p": "1", "%c": "6a0b1c2d.1f", "%l": "3", "%u": READER, "%d": "tre", "%h": HERE}.items():
            prefix = prefix.replace(sign, value)
        self.assertEqual(evidence.RECORD.fullmatch(f"{prefix}LOG:  x").groups(), ("6a0b1c2d.1f", "3", READER, HERE, "LOG", "x"))


class RunTest(unittest.TestCase):
    """verify_airlock_tre_db.py has the rest."""

    def test_the_numbers_are_those_of_the_contract(self):
        self.assertEqual(int(re.search(r"looks every (\d+) seconds, also while the main loop is busy", CONTRACT)[1]), runs.REAP_SECONDS)
        self.assertIn("drops a closed role an hour after its deadline", CONTRACT)
        self.assertEqual(tre_db.DROP_AFTER_SECONDS, 3600)

    def test_the_parser_waits_for_the_unit_that_reads_evidence(self):
        self.assertNotIn("airlock_evidence.py", SCRIPTS)
        for manifest in by_place(render(SOPS_VALUES | ON)).values():
            if manifest["kind"] == "ConfigMap":
                self.assertNotIn("airlock_evidence.py", manifest["data"])


if __name__ == "__main__":
    unittest.main()
