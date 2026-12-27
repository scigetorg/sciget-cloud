"""The parser of the evidence: what the audit log of the TRE database has of one run.

`judge` takes the records that `airlock.run_log` returned, and gives the statements that the
reviewer sees, or raises `Refused`. Contract: docs/tre-airlock.md, "Evidence". Whatever it
does not know, it refuses. It is shared by the controller, which judges a run, and the page,
which computes the list again from the stored bytes. So a change here must give the same list
for older evidence, or keep the older parser for it, and raise VERSION.
"""

import ipaddress
import json
import re
from dataclasses import dataclass

VERSION = 1

# log_line_prefix of postgresql.conf, and the message.
RECORD = re.compile(
    r"time=\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} UTC pid=\d+ session=([0-9a-f]+\.[0-9a-f]+) line=(\d+)"
    r" role=([^ ]*) db=[^ ]* client=([^ ]*) ([A-Z]+):  (.*)", re.ASCII | re.DOTALL)
PLAN = re.compile(r"duration: \d+\.\d+ ms  plan:\n(.*)", re.ASCII | re.DOTALL)
STATEMENT = "statement: "
CLAIM = re.compile(r"SELECT airlock\.start_run\('([0-9a-f-]{36})', ([1-9][0-9]*), '(psql|python3)', '([0-9a-f]{64})'\)")
COLLECTION = re.compile(r"INSERT INTO airlock\.collection \(pod_uid, files\) VALUES \('([0-9a-f-]{36})', ([1-9]|10)\)")
# The plan of the collection, as the server writes it for a role without settings of its own.
COST = r"\(cost=\d+\.\d\d\.\.\d+\.\d\d rows=\d+ width=\d+\)"
COLLECTED = re.compile(rf"Query Text: (.*)\nInsert on collection  {COST}\n  ->  Result  {COST}", re.ASCII)
# Of each node, and of each parallel worker in it.
COUNTS = {"Actual Rows", "Actual Loops", "Plan Rows"}
OUTPUTS = "COPY airlock.output (name, content) FROM STDIN"

SPACE = " \t\n\r\f\v"
UNICODE_ESCAPE = re.compile("u&['\"]", re.IGNORECASE | re.ASCII)
# A name takes a dollar sign with it, so that one inside does not begin a literal.
NAME = re.compile(r"[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_$\x80-\U0010ffff]*")
DOLLAR = re.compile(r"\$(?:[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*)?\$")
END_OF_LINE = re.compile(r"[\n\r]")
# Two quotes are one sign of the text.
CLOSING = {"'": re.compile("''|'"), '"': re.compile('""|"')}
ESCAPED = re.compile(r"\\.|''|'", re.DOTALL)
COMMENT_EDGE = re.compile(r"/\*|\*/")

FLAGS = re.IGNORECASE | re.ASCII | re.DOTALL
QUERY = re.compile(r"(?:SELECT|WITH|VALUES|TABLE)(?![A-Za-z0-9_$\x80-\U0010ffff])|\(", FLAGS)
COPY = re.compile(r"COPY\s*(?=\()", FLAGS)
TO_STDOUT = re.compile(r"\s*TO\s+STDOUT(?:[\s(].*)?", FLAGS)
TRANSACTION = re.compile(r"BEGIN|START\s+TRANSACTION|COMMIT|END|ROLLBACK", FLAGS)
SETTINGS = "statement_timeout|search_path|work_mem|datestyle|intervalstyle|timezone|extra_float_digits"
SETTING = re.compile(rf"SET\s+(?:(?:SESSION|LOCAL)\s+)?(?:{SETTINGS})(?:\s*=|\s+TO(?![A-Za-z0-9_$\x80-\U0010ffff])).+|RESET\s+(?:{SETTINGS})", FLAGS)


class Refused(Exception):
    """Why the evidence does not count, without a part of it."""


class NotYet(Refused):
    """A connection has no end so far. Its last record is written after the server stopped to list it."""


@dataclass(frozen=True)
class Statement:
    text: str
    # None for a statement without a plan.
    rows: int | None = None
    # The expressions that the top node put out, or None where the plan does not list them.
    returns: tuple | None = None
    tables: tuple = ()
    # None is a function for which the plan has no name.
    functions: tuple = ()


@dataclass
class Record:
    session: str
    line: int
    role: str
    client: str
    level: str
    message: str


def read_records(evidence):
    """The records of the log. Postgres begins each further line of one with a tab."""
    text = evidence.decode("utf-8")
    if not text.endswith("\n"):
        raise Refused("the evidence is empty or ends inside a line")
    lines = []
    for line in text[:-1].split("\n"):
        if line.startswith("time="):
            lines.append([line])
        elif lines and line.startswith("\t"):
            lines[-1].append(line[1:])
        else:
            raise Refused("a line belongs to no record")
    records = []
    for parts in lines:
        found = RECORD.fullmatch("\n".join(parts))
        if not found:
            raise Refused("a record has another form")
        session, line, role, client, level, message = found.groups()
        records.append(Record(session, int(line), role, client, level, message))
    return records


def bare(text):
    """The statement with a space for each comment and nothing inside literals and quoted names.

    Refuses more than one statement in a message. What a backslash does in a literal depends
    on a setting that the log does not show, so one beside a semicolon is refused too. Without
    a semicolon it is one statement either way, and the log has its plan.
    """
    if UNICODE_ESCAPE.search(text):
        raise Refused("a statement has a Unicode escape")
    if "\\" not in text:
        return without_contents(text, escapes=False)
    if ";" in text.rstrip(SPACE)[:-1]:
        raise Refused("a statement has a backslash and a semicolon")
    try:
        return without_contents(text, escapes=False)
    except Refused:
        return without_contents(text, escapes=True)


def pieces(text, escapes, commands=None):
    """(what is left of it, what was in it) of each part of a statement. The second is None but for a literal or a quoted name.

    `escapes` says whether a backslash protects the next sign in every literal, or only after E.
    `commands` is for a program of psql, which no log has: what matches it here is a command of
    psql and no SQL. It leaves a backslash, and what was in it is the rest of the command.
    """
    before, place = None, 0
    while place < len(text):
        sign, inside = text[place], None
        if commands and (command := commands.match(text, place)):
            left, inside, end = "\\", command[0][1:], command.end()
        elif name := NAME.match(text, place):
            left, end = name[0], name.end()
        elif text.startswith("--", place):
            edge = END_OF_LINE.search(text, place)
            left, end = " ", edge.start() if edge else len(text)
        elif text.startswith("/*", place):
            depth = 0
            for edge in COMMENT_EDGE.finditer(text, place):
                depth += 1 if edge[0] == "/*" else -1
                if not depth:
                    break
            else:
                raise Refused("a statement has a comment without an end")
            left, end = " ", edge.end()
        elif sign in "'\"":
            escaped = sign == "'" and (escapes or before in ("e", "E"))
            for edge in (ESCAPED if escaped else CLOSING[sign]).finditer(text, place + 1):
                if edge[0] == sign:
                    break
            else:
                raise Refused("a statement has a literal without an end")
            left, inside, end = sign * 2, text[place + 1:edge.start()], edge.end()
        elif tag := DOLLAR.match(text, place):
            close = text.find(tag[0], tag.end())
            if close < 0:
                raise Refused("a statement has a literal without an end")
            left, inside, end = "''", text[tag.end():close], close + len(tag[0])
        else:
            left, end = sign, place + 1
        yield left, inside
        before, place = left, end


def without_contents(text, escapes):
    statement = "".join(left for left, _ in pieces(text, escapes)).strip(SPACE)
    statement = statement.removesuffix(";").rstrip(SPACE)
    if ";" in statement:
        raise Refused("a message has more than one statement")
    return statement


def is_copy_of_a_query(statement):
    """`COPY ( query ) TO STDOUT`, with or without a format."""
    copy = COPY.match(statement)
    if not copy:
        return False
    depth = 0
    for place in range(copy.end(), len(statement)):
        depth += {"(": 1, ")": -1}.get(statement[place], 0)
        if not depth:
            return bool(TO_STDOUT.fullmatch(statement, place + 1))
    return False


def read_json(plan):
    """A plan as the server wrote it, with a check of each object in it."""
    def read_object(pairs):
        found = dict(pairs)
        # Of two equal keys, nobody can say which one counts.
        if len(found) != len(pairs):
            raise Refused("a plan has a key twice")
        for name in COUNTS & found.keys():
            # Not isinstance: true is an int as well.
            if type(found[name]) is not int or found[name] < 0:
                raise Refused("a plan has a count that is no number")
        return found

    return json.loads(plan, object_pairs_hook=read_object)


def nodes(plan):
    """Every node of a plan, the top one first."""
    waiting = [plan]
    while waiting:
        node = waiting.pop()
        yield node
        waiting.extend(reversed(node.get("Plans", [])))


def read_plan(text, plan):
    """What the reviewer sees of the statement `text`, whose plan this is."""
    explained = read_json(plan)
    if explained["Query Text"] != text:
        raise Refused("a plan is of another statement")
    top = explained["Plan"]
    # As the keys of dictionaries: each once, in the order of the plan.
    tables, functions = {}, {}
    for node in nodes(top):
        kind = node["Node Type"]
        if not isinstance(kind, str) or not kind:
            raise Refused("a plan has a node without a type")
        if kind == "ModifyTable":
            raise Refused("a statement changes data")
        if "Relation Name" in node:
            tables[f"{node['Schema']}.{node['Relation Name']}"] = None
        if kind == "Function Scan":
            functions[f"{node['Schema']}.{node['Function Name']}" if "Function Name" in node else None] = None
        elif kind == "Table Function Scan":
            # A form of the language, such as XMLTABLE, which has no schema.
            functions[node.get("Table Function Name")] = None
    returns = top.get("Output")
    return Statement(
        text=text, rows=top["Actual Rows"] * top["Actual Loops"], returns=None if returns is None else tuple(returns),
        tables=tuple(tables), functions=tuple(functions))


def read_statement(text, plans):
    statement = bare(text)
    if QUERY.match(statement) or is_copy_of_a_query(statement):
        if len(plans) != 1:
            raise Refused("a query does not have exactly one plan")
        return read_plan(text, plans[0])
    if TRANSACTION.fullmatch(statement) or SETTING.fullmatch(statement):
        if plans:
            raise Refused("a statement has a plan that does not belong to it")
        return Statement(text)
    raise Refused("a statement is not supported")


def read_connection(records, addresses):
    """The statements of one connection: (place in the log, text, plans) of each."""
    first = records[0][1]
    if ipaddress.ip_address(first.client) not in addresses:
        raise Refused("a connection came from another address")
    if not first.message.startswith("connection authorized: "):
        raise Refused("a connection has no beginning")
    if not records[-1][1].message.startswith("disconnection: ") or len(records) < 2:
        raise NotYet("a connection has no end")
    statements = []
    for number, (place, record) in enumerate(records):
        if (record.role, record.client) != (first.role, first.client):
            raise Refused("a connection changed its role or address")
        if record.line != first.line + number:
            raise Refused("a record is missing")
        if record.level != "LOG":
            raise Refused("a record is no plain LOG")
        if number in (0, len(records) - 1):
            continue
        if record.message.startswith(STATEMENT):
            statements.append((place, record.message.removeprefix(STATEMENT), []))
        elif (plan := PLAN.fullmatch(record.message)) and statements:
            statements[-1][2].append(plan[1])
        else:
            raise Refused("a record is not supported")
    return statements


def check_claim(statements, pod_uid):
    if len(statements) != 1:
        raise Refused("the first connection is not the claim alone")
    [(_, text, plans)] = statements
    claim = CLAIM.fullmatch(text)
    if not claim or claim[1] != pod_uid:
        raise Refused("the run did not begin with its claim")
    if len(plans) != 1 or not is_plan_of(claim, read_json(plans[0])):
        raise Refused("the claim did not succeed")


def is_plan_of(claim, explained):
    """Whether it says that this claim ran to its end: one call, of this function with these values."""
    pod, generation, entrypoint, code = claim.groups()
    top = explained.get("Plan", {})
    return (explained.get("Query Text") == claim[0] and top.get("Node Type") == "Result" and "Plans" not in top
            and top.get("Actual Rows") == top.get("Actual Loops") == 1
            and top.get("Output") == [f"airlock.start_run('{pod}'::uuid, {generation}, '{entrypoint}'::text, '{code}'::text)"])


def check_collector(statements, pod_uid):
    texts = [text for _, text, _ in statements]
    if len(texts) != 4 or [texts[0], *texts[2:]] != ["BEGIN", OUTPUTS, "COMMIT"]:
        raise Refused("the collector sent something else")
    collection = COLLECTION.fullmatch(texts[1])
    if not collection or collection[1] != pod_uid:
        raise Refused("the collector sent something else")
    if [len(plans) for _, _, plans in statements] != [0, 1, 0, 0]:
        raise Refused("the collector has a plan too many or too few")
    plan = COLLECTED.fullmatch(statements[1][2][0])
    if not plan or plan[1] != texts[1]:
        raise Refused("the plan of the collector is not that of its insert")


def judge(evidence, execution, addresses, pod_uid):
    """The statements of the submitted code, in the order in which they arrived, or `Refused`."""
    try:
        return _judge(evidence, execution, {ipaddress.ip_address(address) for address in addresses}, pod_uid)
    except Refused:
        raise
    except Exception as error:
        # What this did not expect is not supported. The text of the error may have a part of the evidence.
        raise Refused(f"the evidence has another form: {type(error).__name__}") from None


def _judge(evidence, execution, addresses, pod_uid):
    reader, writer = f"tre_r_{execution}", f"tre_w_{execution}"
    connections = {}
    for place, record in enumerate(read_records(evidence)):
        connections.setdefault(record.session, []).append((place, record))
    found = {reader: [], writer: []}
    for records in connections.values():
        role = records[0][1].role
        if role not in found:
            raise Refused("another login came from the address of the run")
        found[role].append(read_connection(records, addresses))
    if not found[reader]:
        raise Refused("the run did not begin with its claim")
    if len(found[writer]) != 1:
        raise Refused("the collector did not connect exactly once")
    claim, *others = found[reader]
    check_claim(claim, pod_uid)
    check_collector(found[writer][0], pod_uid)
    # By their place, because two connections can be open at the same time. No two have the same.
    return [read_statement(text, plans) for _, text, plans in sorted(statement for statements in others for statement in statements)]
