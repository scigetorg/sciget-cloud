"""The rules of the airlock's records, called the way the controller and the page will call them.

verify_airlock_records.py runs this in the hub's image, beside the server's socket, on a
database `clocked`: files/airlock/records.sql on a clock that stands still until a test sets
it. So both sides of every deadline are tested to the microsecond, and nothing sleeps.
"""
import base64
import contextlib
import datetime
import hashlib
import json
import threading
import time
import uuid

import psycopg2
import safe

# What records.sql gives, see "Operations" in docs/tre-airlock.md.
GRANTS = {
    "airlock_controller": ("take_in", "reserve", "finish", "fail"),
    "airlock_web": ("own_exports", "open_view", "approve", "reject", "deliver"),
    "airlock_backup": ("note_backup",),
}
TABLES = ("generation", "export", "execution", "result", "check_result", "output", "failure", "bundle",
          "bundle_view", "decision", "delivery", "backup")  # fmt: skip
HOUR, TICK = datetime.timedelta(hours=1), datetime.timedelta(microseconds=1)
NOON = datetime.datetime(2026, 3, 2, 12, tzinfo=datetime.timezone.utc)
REVIEW, DOWNLOAD, BACKUP = 720 * HOUR, 336 * HOUR, 6 * HOUR
PAGE, CHECKER, TEMPLATE = (hashlib.sha256(text).digest() for text in (b"page", b"checker", b"template"))
IMAGE = "example.org/session@sha256:" + "a" * 64
DATA = {"generation": 7}
CODE = b"SELECT 1;\n"

failures = []


def check(what, passed, found=""):
    safe.write(safe.line(what, passed, found))
    failures.extend([] if passed else [what])


def connect(role=None):
    connection = psycopg2.connect(host="/var/run/postgresql", user="postgres", dbname="clocked")
    if role:
        with connection, connection.cursor() as cursor:
            cursor.execute(f"SET SESSION AUTHORIZATION {role}")
    return connection


ADMIN = connect()
ADMIN.autocommit = True


def rows(sql, *values, connection=ADMIN):
    with connection.cursor() as cursor:
        cursor.execute(sql, values)
        return cursor.fetchall() if cursor.description else []


def one(sql, *values, connection=ADMIN):
    return rows(sql, *values, connection=connection)[0][0]


def set_clock(moment):
    rows("UPDATE public.clock SET frozen = %s", moment)


def role_of(function):
    return next((role for role, functions in GRANTS.items() if function in functions), None)


def call(function, *values, connection=None):
    """The rows that a function returns to its role, in a transaction of its own unless a connection is given."""
    sql = f"SELECT * FROM airlock.{function}({', '.join(['%s'] * len(values))})"
    if connection:
        return rows(sql, *values, connection=connection)
    with contextlib.closing(connect(role_of(function))) as own:
        with own:
            return rows(sql, *values, connection=own)


def error(action):
    """The first line of the refusal, or None."""
    try:
        action()
    except psycopg2.Error as refusal:
        return f"{refusal.pgcode} {str(refusal).splitlines()[0]}"
    return None


def refused(what, reason, action):
    found = error(action)
    check(f"refused: {what}", found is not None and reason in found, found)


def allowed(what, action):
    found = error(action)
    check(f"allowed: {what}", found is None, found)


def b64(content):
    return base64.b64encode(content).decode()


def seen(**changes):
    """What the controller saw of a run that ended well, as `finish` takes it."""
    return json.dumps({
        "job_uid": str(uuid.uuid4()), "pod_uid": str(uuid.uuid4()), "pod_addresses": ["192.0.2.7", "2001:db8::7"], "exit_code": 0,
        "started_at": "2026-03-02T12:00:00Z", "finished_at": "2026-03-02T12:01:00Z", "data_after": DATA, "log": b64(b"evidence"),
    } | changes)  # fmt: skip


def files(*names_and_contents):
    return json.dumps([{"name": name, "content": b64(content)} for name, content in names_and_contents])


def submission(person, **changes):
    fields = {
        "submission": str(uuid.uuid4()), "person": person, "role": f"tre_s_{'0' * 24}_{'0' * 8}", "submitted": NOON, "program": "psql",
        "purpose": "Counts by year for the report", "code": CODE, "fault": None,
    } | changes  # fmt: skip
    return tuple(fields.values())


def newest():
    return one("SELECT max(id) FROM airlock.generation")


def note(begun=None, generation=None):
    now = one("SELECT clock_timestamp()")
    call("note_backup", uuid.uuid4().bytes * 2, generation or newest(), begun or now)


class Export:
    """One export, brought to a state by the functions themselves at the time that the clock shows."""

    OUTPUTS = (("b.csv", b"year,n\n2020,12\n"), ("a.json", b'[{"n": 12}]'))

    def __init__(self, state="submitted", person=None):
        self.person = person or f"researcher-{uuid.uuid4().hex[:8]}"
        [(self.id,)] = call("take_in", *submission(self.person))
        self.views = {}
        path = {
            "submitted": (), "running": ("reserve",), "in review": ("reserve", "finish"), "failed": ("fail_waiting",),
            "approved": ("reserve", "finish", "approve"), "rejected": ("reserve", "finish", "reject"),
            "withdrawn": ("reserve", "finish", "approve", "reject"), "released": ("reserve", "finish", "approve", "deliver"),
        }  # fmt: skip
        for step in path[state]:
            self.act(step)

    def view(self, person):
        [(view,)] = call("open_view", self.id, person, PAGE)
        return view

    def arguments(self, operation):
        """The function and its values, with a view of its own for a decision."""
        if operation in ("approve", "reject"):
            person = "reviewer-1" if operation == "approve" else "reviewer-2"
            view = self.view(person)
            return operation, (view, person, PAGE, *(("dates",) if operation == "reject" else ()), "A reason in words")
        return {
            "reserve": ("reserve", (self.id, uuid.uuid4().hex, "audit-20260302T000000.log", IMAGE, json.dumps(DATA), TEMPLATE, NOON + HOUR)),
            "finish": ("finish", (self.id, seen(), files(*self.OUTPUTS), CHECKER, "[]")),
            "fail_waiting": ("fail", (self.id, "system", "the person was removed", None)),
            "fail_running": ("fail", (self.id, "code-failed", "exit status 3", '{"exit_code": 3}')),
            "deliver": ("deliver", (self.id, self.person, 1)),
            "recover": ("recover", (newest(), "a drill")),
        }[operation]  # fmt: skip

    def act(self, operation):
        function, values = self.arguments(operation)
        if operation == "deliver" and error(lambda: call(function, *values)):
            # An export of this hour does not exist for its requester yet.
            now = one("SELECT clock_timestamp()")
            set_clock(now + HOUR)
            note()
            call(function, *values)
            return
        call(function, *values)

    def row(self):
        return rows("SELECT state, word, window_open, first_delivery FROM airlock.export_state WHERE id = %s", self.id)[0]

    @property
    def state(self):
        return self.row()[0]

    def shown(self, person=None):
        """(state, word) for the requester, or None when it does not exist for them."""
        found = [(state, word) for export, _, state, word, _, _ in call("own_exports", person or self.person) if export == self.id]
        return found[0] if found else None


def make_room():
    """End every run of an earlier test: four run at the same time at most."""
    for (export,) in rows("SELECT id FROM airlock.export_state WHERE state = 'running'"):
        call("fail", export, "system", "room for the next test", "{}")


# Two connections

ALLOWED = {
    "reserve": {"submitted"}, "finish": {"running"}, "fail_waiting": {"submitted"}, "fail_running": {"running"},
    "approve": {"in review"}, "reject": {"in review", "approved", "released"}, "deliver": {"approved", "released"},
}  # fmt: skip


def after(state, operation):
    """The state that `operation` brings about, or None when it is refused."""
    if operation == "recover":
        return "void" if state in ("submitted", "running", "in review", "approved") else state
    if state not in ALLOWED[operation]:
        return None
    return {
        "reserve": "running", "finish": "in review", "fail_waiting": "failed", "fail_running": "failed", "approve": "approved",
        "reject": "rejected" if state == "in review" else "withdrawn", "deliver": "released",
    }[operation]  # fmt: skip


def both(first, second, end="commit", meanwhile=lambda: None):
    """`second` starts while `first` is open. Returns (whether it waited, its refusal). Each is (function, values)."""
    connections = [connect(role_of(function)) for function, _ in (first, second)]
    pid, outcome = connections[1].get_backend_pid(), []

    def run_second():
        def run():
            with connections[1]:
                call(second[0], *second[1], connection=connections[1])
        outcome.append(error(run))

    call(first[0], *first[1], connection=connections[0])
    thread = threading.Thread(target=run_second)
    thread.start()
    waited, deadline = False, time.monotonic() + 10
    while not waited and thread.is_alive() and time.monotonic() < deadline:
        waited = one("SELECT cardinality(pg_blocking_pids(%s)) > 0", pid)
    meanwhile()
    getattr(connections[0], end)()
    thread.join(20)
    for connection in connections:
        connection.close()
    return waited, outcome[0]


def delivered(export):
    return [at for (at,) in rows("SELECT at FROM airlock.delivery WHERE export_id = %s ORDER BY at", export.id)]


def pairs():
    """Each two operations on one export, in both orders of commit, from every state in which the first is allowed."""
    operations = [*ALLOWED, "recover"]
    wrong, count = [], 0
    for state in ("submitted", "running", "in review", "approved", "released"):
        for first in operations:
            if after(state, first) is None:
                continue
            for second in operations:
                if second in ("approve", "reject") and state in ("submitted", "running"):
                    continue  # Without a bundle nobody has a view to decide on.
                for end in ("commit", "rollback"):
                    set_clock(NOON)
                    make_room()
                    export = Export(state)
                    set_clock(NOON + 2 * HOUR)
                    note()
                    # `recover` is called once for the generation that its caller saw. A call for a decision has its view.
                    calls = [export.arguments(operation) for operation in (first, second)]
                    deliveries = delivered(export)
                    waited, refusal = both(*calls, end=end, meanwhile=lambda: set_clock(NOON + 3 * HOUR))
                    between = after(state, first) if end == "commit" else state
                    old = end == "commit" and first == "recover"
                    expected = None if old else after(between, second)
                    found = export.state
                    # Each download that was committed is on record, with the time behind its lock.
                    deliveries += [NOON + 2 * HOUR] * (first == "deliver" and end == "commit") + [NOON + 3 * HOUR] * (second == "deliver" and expected is not None)
                    recorded = delivered(export) == deliveries and export.row()[3] == min(deliveries, default=None)
                    count += 1
                    if not waited or (refusal is None) != (expected is not None) or found != (expected or between) or not recorded:
                        wrong.append(f"{state}: {first} ({end}), then {second}: waited {waited}, {refusal}, {found}, expected {expected or between}, "
                                     f"deliveries on record: {recorded}")
    check(f"{count} pairs of operations on one export: the second waits, and goes by the state that it finds", not wrong and count > 200, wrong[:9])


def limits():
    set_clock(NOON)
    make_room()
    person = "ten-a-day"
    first = submission(person)
    [(known,)] = call("take_in", *first)
    for number in range(8):
        call("take_in", *submission(person, fault="a tab" if number % 2 else None))
    check("a failure `code` at the intake counts and is on record",
          rows("SELECT state, word, count(*) FROM airlock.export_state WHERE requester = %s GROUP BY 1, 2 ORDER BY 1", person)
          == [("failed", "code", 4), ("submitted", None, 5)])  # fmt: skip
    tenth, eleventh = submission(person), submission(person)
    waited, refusal = both(("take_in", tenth), ("take_in", eleventh))
    total = "SELECT count(*) FROM airlock.export WHERE requester = %s"
    check("two at once for the last place of the day: one is taken in", waited and refusal is None and one(total, person) == 10)
    set_clock(NOON + 24 * HOUR - TICK)
    check("beyond the limit there is no record, and no export", call("take_in", *eleventh) == [(None,)] and one(total, person) == 10)
    check("a submission on record gives the same export, before anything is counted", call("take_in", *first) == [(known,)])
    for name, value in (("person", "x"), ("role", f"tre_s_{'1' * 24}_{'0' * 8}"), ("submitted", NOON + TICK), ("program", "python3"),
                        ("purpose", "Another purpose of the export"), ("code", b"SELECT 2;\n")):  # fmt: skip
        refused(f"a known submission with another {name}", "another submission has this id",
                lambda: call("take_in", *submission(**{"person": person, "submission": first[0], name: value})))  # fmt: skip
    set_clock(NOON + 24 * HOUR)
    check("24 hours later there is room", call("take_in", *eleventh)[0][0] is not None)
    same = submission("twice")
    both(("take_in", same), ("take_in", same))
    check("the same submission twice at once is one export", one(total, "twice") == 1)
    refused("a session role of another form", "session_role", lambda: call("take_in", *submission("x", role="tre_owner", purpose="LEAK-MARKER-purpose")))

    mine = [Export(person="one-at-a-time") for _ in range(2)]
    calls = [export.arguments("reserve") for export in mine]
    waited, refusal = both(*calls)
    check("two runs of one person at once: one starts", waited and "no room" in str(refusal), refusal)
    make_room()
    for _ in range(3):
        Export("running")
    calls = [Export().arguments("reserve") for _ in range(2)]
    waited, refusal = both(*calls)
    check("two at once for the fourth run: one starts", waited and "no room" in str(refusal), refusal)
    make_room()


# Refusals

def refusals_of_finish():
    set_clock(NOON)
    export = Export("running")

    def finish(seen_=None, outputs=None, checker=CHECKER, findings="[]"):
        return call("finish", export.id, seen_ or seen(), outputs or files(*Export.OUTPUTS), checker, findings)

    for name in json.loads(seen()):
        refused(f"a result without {name}", "not complete", lambda: finish(seen(**{name: None})))
    for what, changes in {"no address": {"pod_addresses": []}, "a null among the addresses": {"pod_addresses": ["192.0.2.7", None]},
                          "an empty log": {"log": ""}}.items():  # fmt: skip
        refused(what, "not complete", lambda: finish(seen(**changes)))
    refused("an exit status other than 0", "not a run that ended well", lambda: finish(seen(exit_code=1)))
    refused("other data after the run", "not a run that ended well", lambda: finish(seen(data_after={"generation": 8})))
    big = b"x" * 131072
    for what, reason, outputs in (
        ("no output", "no output", files()),
        ("an eleventh file", "output_number_check", files(*((f"f{number}.csv", b"x") for number in range(11)))),
        ("256 KiB and one byte together", "too large", files(("a.csv", big), ("b.csv", big), ("c.csv", b"x"))),
        ("an empty file", "output_content_check", files(("a.csv", b""), ("b.csv", b"x"))),
        ("a name twice", "output_export_id_name_key", files(("a.csv", b"x"), ("a.csv", b"y"))),
        ("a name of another form", "output_name_check", files(("../a.csv", b"x"))),
    ):
        refused(what, reason, lambda: finish(outputs=outputs))
    for what, reason, findings in (
        ("no findings at all", "findings", None),
        ("findings that are no list", "findings", "{}"),
        ("a finding with a reason that is not the check's", "not a finding", '[{"reason": "small-count"}, {"reason": "evidence"}]'),
        ("a finding without a reason", "not a finding", '[{"reason": "form"}, {}]'),
        ("a finding that is no object", "not a finding", '["form"]'),
    ):
        refused(what, reason, lambda: finish(findings=findings))
    refused("a checker without its hash", "checker_sha256", lambda: finish(checker=b"x"))
    counted = "SELECT count(*) FROM airlock.result WHERE export_id = %s"
    check("no refused call left a row", one(counted, export.id) == 0 and export.state == "running")
    finish(outputs=files(("a.csv", big), ("b.csv", big)))
    check("256 KiB together are a bundle", export.state == "in review")

    order = ("form", "columns", "values", "small-count")
    for position in range(4):
        export = Export("running")
        findings = json.dumps([{"file": 1, "reason": reason} for reason in reversed(order[position:])])
        returned = finish(findings=findings)
        kept = rows("SELECT findings::text, (SELECT count(*) FROM airlock.output o WHERE o.export_id = c.export_id) "
                    "FROM airlock.check_result c WHERE export_id = %s", export.id)  # fmt: skip
        check(f"the first of {order[position:]} is the reason, and no bundle", returned == [(order[position],)]
              and export.row()[:2] == ("failed", order[position]) and json.loads(kept[0][0]) == json.loads(findings) and kept[0][1] == 2
              and one("SELECT count(*) FROM airlock.bundle WHERE export_id = %s", export.id) == 0)  # fmt: skip


def refusals_of_fail_and_reserve():
    set_clock(NOON)
    make_room()
    not_this = "does not end an export"
    waiting, reasons = Export(), ("code-failed", "time-limit", "files", "evidence", "data-changed", "system")
    for reason in (*reasons[:-1], "code", "form", "columns", "values", "small-count", None):
        refused(f"`{reason}` for an export that waits", not_this, lambda: call("fail", waiting.id, reason, "x", None))
    for result in ("{}", "null", "[]"):
        refused(f"a failure of a run, {result}, for an export that waits", not_this, lambda: call("fail", waiting.id, "system", "x", result))
    running = Export("running")
    for reason in ("code", "form", "columns", "values", "small-count", None):
        refused(f"`{reason}` for a run", not_this, lambda: call("fail", running.id, reason, "x", "{}"))
    for result in (None, "null", "[]", '"x"'):
        refused(f"a failure with {result} for a run", not_this, lambda: call("fail", running.id, "system", "x", result))
    refused("a failure without a detail", "detail", lambda: call("fail", running.id, "system", None, "{}"))
    for reason in reasons:
        make_room()
        export = Export("running")
        call("fail", export.id, reason, "what was seen", '{"exit_code": 3, "log": "bG9n"}')
        kept = rows("SELECT exit_code, log, pod_uid FROM airlock.result WHERE export_id = %s", export.id)
        check(f"`{reason}` ends a run and keeps what was seen", export.row()[:2] == ("failed", reason)
              and [(status, bytes(log), pod) for status, log, pod in kept] == [(3, b"log", None)])  # fmt: skip
    call("fail", waiting.id, "system", "the person was removed", None)
    check("a waiting export that failed has no result", waiting.state == "failed"
          and one("SELECT count(*) FROM airlock.result WHERE export_id = %s", waiting.id) == 0)  # fmt: skip

    export = Export()
    name, values = export.arguments("reserve")
    for what, position, value, reason in (
        ("an image without a digest", 3, "example.org/session:latest", "execution_image_check"),
        ("a name of another form", 1, "x", "execution_execution_check"),
        ("a template without its hash", 5, b"x", "execution_template_sha256_check"),
    ):
        refused(what, reason, lambda: call(name, *values[:position], value, *values[position + 1:]))


def refusals_of_the_page():
    set_clock(NOON)
    make_room()
    export = Export("in review")
    refused("a view for the requester", "nobody reviews their own", lambda: export.view(export.person))
    for state in ("submitted", "running", "failed"):
        refused(f"a view of an export that is {state}", "no bundle", lambda: Export(state).view("reviewer-1"))
    view, reason = export.view("reviewer-1"), "A reason in words"
    not_shown = "not what this reviewer was shown"
    for function, word in (("approve", ()), ("reject", ("dates",))):
        refused(f"{function}: the view of somebody else", not_shown, lambda: call(function, view, "reviewer-2", PAGE, *word, reason))
        refused(f"{function}: another hash of the page", not_shown, lambda: call(function, view, "reviewer-1", CHECKER, *word, reason))
        refused(f"{function}: a view that does not exist", not_shown, lambda: call(function, str(uuid.uuid4()), "reviewer-1", PAGE, *word, reason))
        refused(f"{function}: no view", not_shown, lambda: call(function, None, "reviewer-1", PAGE, *word, reason))
        refused(f"{function}: a reason that is too short", "decision_reason_check", lambda: call(function, view, "reviewer-1", PAGE, *word, "x"))
    for word in (None, "other"):
        refused(f"a rejection with the word {word}", "decision_", lambda: call("reject", view, "reviewer-1", PAGE, word, reason))
    call("approve", view, "reviewer-1", PAGE, reason)
    refused("a second decision with one view", "decision_pkey", lambda: call("reject", view, "reviewer-1", PAGE, "dates", reason))
    set_clock(NOON + HOUR)
    note()
    deliver = lambda person=export.person, number=1, target=export.id: call("deliver", target, person, number)
    refused("a download by a reviewer", "no such export", lambda: deliver("reviewer-1"))
    refused("a download by nobody", "no such export", lambda: deliver(None))
    for number in (0, 3, None):
        refused(f"file {number}", "no such file", lambda: deliver(number=number))
    delivered = [deliver(number=number)[0] for number in (1, 2)]
    check("the files come in the order of their names, whole", [(name, bytes(content)) for _, name, content in delivered]
          == sorted(Export.OUTPUTS) and len({number for number, _, _ in delivered}) == 2)  # fmt: skip
    call("reject", export.view("reviewer-1"), "reviewer-1", PAGE, "dates", reason)
    refused("a download after the withdrawal", "is withdrawn", deliver)
    for state in ("in review", "rejected"):
        set_clock(NOON)
        other = Export(state)
        set_clock(NOON + 2 * HOUR)
        note()
        refused(f"a download of an export that is {state}", f"is {state}", lambda: call("deliver", other.id, other.person, 1))


def refusals_of_every_function():
    set_clock(NOON)
    make_room()
    about = {
        "reserve": Export().arguments("reserve"), "finish": Export("running").arguments("finish"), "fail": Export().arguments("fail_waiting"),
        "open_view": ("open_view", (Export("in review").id, "reviewer-1", PAGE)), "deliver": Export("approved").arguments("deliver"),
    }  # fmt: skip
    for function, (_, values) in about.items():
        for target in (None, str(uuid.uuid4())):
            refused(f"{function} for {'an unknown' if target else 'a null'} id", "no such export", lambda: call(function, target, *values[1:]))
    decided = Export("in review")
    every = about | {name: decided.arguments(name) for name in ("approve", "reject")} | {
        "take_in": ("take_in", submission("x")), "note_backup": ("note_backup", (b"x" * 32, newest(), NOON)),
    }  # fmt: skip
    check("these are all the functions that write", set(every) == {name for names in GRANTS.values() for name in names} - {"own_exports"})
    for function, (_, values) in every.items():
        for level in ("REPEATABLE READ", "SERIALIZABLE"):
            with contextlib.closing(connect(role_of(function))) as connection:
                connection.set_session(isolation_level=level)
                refused(f"{function} in {level}", "must be READ COMMITTED", lambda: call(function, *values, connection=connection))
    refused("a note without a start", "in the future", lambda: call("note_backup", b"x" * 32, newest(), None))
    refused("a note without a generation", "newest generation", lambda: call("note_backup", b"x" * 32, None, NOON))
    refused("a note without a hash", "sha256", lambda: call("note_backup", b"x", newest(), NOON))
    refused("a recovery that names no generation", "not the newest", lambda: call("recover", None, "a drill"))

    # As in a restored database, where the newest generation has the identifier of another cluster.
    rows("INSERT INTO airlock.generation (id, cluster, reason) SELECT max(id) + 1, 1, 'another cluster' FROM airlock.generation")
    for function, (_, values) in every.items():
        refused(f"{function} on restored records", "call airlock.recover first", lambda: call(function, *values))
    call("recover", newest(), "a drill")
    allowed("a note after the recovery", note)


# Time

def windows():
    """Both sides of the end of each window, which is half-open."""
    for state, length, operations in (("in review", REVIEW, ("approve", "reject")), ("approved", DOWNLOAD, ("deliver", "reject")),
                                      ("released", DOWNLOAD, ("deliver", "reject"))):  # fmt: skip
        for operation in operations:
            for moment, open_ in ((length - TICK, True), (length, False)):
                set_clock(NOON)
                make_room()
                export = Export(state)
                began = one("SELECT at FROM airlock.bundle WHERE export_id = %s", export.id) if state == "in review" else \
                    one("SELECT at FROM airlock.decision WHERE export_id = %s", export.id)
                set_clock(began + length - HOUR)
                function, values = export.arguments(operation)
                set_clock(began + moment)
                note()
                refusal = error(lambda: call(function, *values))
                ended = "released" if state == "released" else "expired"
                check(f"{operation}, {state}, {'one microsecond before' if open_ else 'at'} the end of the window",
                      (refusal is None) if open_ else (f"is {ended}" in str(refusal) and export.state == ended), refusal)  # fmt: skip


def before_a_window():
    """The clock of the database goes back behind what a decision or a download rests on."""
    begins = NOON + 2 * HOUR

    def at(moment, state="in review", *operations):
        """An export that came to this state at noon, with one operation at the start of the window, and then this clock."""
        set_clock(NOON)
        make_room()
        export = Export(state)
        set_clock(begins)
        for operation in operations:
            export.act(operation)
        note()
        set_clock(moment)
        note()
        return export

    for moment, open_ in ((begins - TICK, False), (begins, True)):
        when = "one microsecond before" if not open_ else "at"
        # The view is of the same moment, so only the bundle is later.
        export = at(moment, "running", "finish")
        function, values = export.arguments("approve")
        refusal = error(lambda: call(function, *values))
        check(f"approve, {when} the time of the bundle", (refusal is None) if open_ else "P0001 airlock: the clock is before the bundle" in str(refusal), refusal)
        check("a refused approval leaves nothing, and an accepted one has the time that was compared", rows("SELECT at FROM airlock.decision WHERE export_id = %s", export.id) == [(moment,)] * open_)
        allowed(f"reject, {when} the time of the bundle", lambda: at(moment, "running", "finish").act("reject"))  # noqa: B023

        for before in ((), ("deliver",)):
            state = "released" if before else "approved"
            export = at(moment, "in review", "approve", *before)
            files_, window = one("SELECT count(*) FROM airlock.delivery WHERE export_id = %s", export.id), rows(
                "SELECT window_until, window_open FROM airlock.own_exports(%s) WHERE id = %s", export.person, export.id)  # fmt: skip
            check(f"{state}: its requester sees the window and its end only from the approval on, {when} it", window == [(begins + DOWNLOAD if open_ else None, open_)], window)
            refusal = error(lambda: call("deliver", export.id, export.person, 1))  # noqa: B023
            check(f"deliver, {state}, {when} the time of the approval", (refusal is None) if open_ else "P0001 airlock: the clock is before the approval" in str(refusal), refusal)
            check("and it is on record only if it was allowed", one("SELECT count(*) FROM airlock.delivery WHERE export_id = %s", export.id) == files_ + open_)
            allowed(f"a withdrawal, {state}, {when} the time of the approval", lambda: export.act("reject"))  # noqa: B023
            refused("a download after it", "is withdrawn", lambda: call("deliver", export.id, export.person, 1))  # noqa: B023


def waiting_across_a_deadline():
    """The clock is read behind the lock, and what it says goes into the row."""
    for state, operation, start, deadline, reason in (
        ("in review", "approve", REVIEW - TICK, REVIEW, "is expired"), ("in review", "reject", REVIEW - TICK, REVIEW, "is expired"),
        ("approved", "deliver", DOWNLOAD - TICK, DOWNLOAD, "is expired"), ("approved", "reject", DOWNLOAD - TICK, DOWNLOAD, "is expired"),
        # What exists for its requester is asked at the start of the request, before the wait.
        ("approved", "deliver", HOUR - TICK, HOUR, "no such export"), ("approved", "deliver", HOUR, HOUR + TICK, None),
    ):
        set_clock(NOON)
        make_room()
        export = Export(state)
        call_ = export.arguments(operation)
        set_clock(NOON + start)
        note()
        holder = "open_view", (export.id, "reviewer-3", PAGE)
        waited, refusal = both(holder, call_, meanwhile=lambda: set_clock(NOON + deadline))
        what = f"{operation} waits from one microsecond before {deadline} until then"
        check(f"{what}: {reason or 'allowed'}", waited and (refusal is None if reason is None else reason in str(refusal)), refusal)
        if reason is None:
            check("and its row has the time behind the lock", one("SELECT at FROM airlock.delivery WHERE export_id = %s", export.id) == NOON + deadline)
    set_clock(NOON)
    make_room()
    export = Export()
    waited, refusal = both(("take_in", submission("holds the limits")), export.arguments("reserve"), meanwhile=lambda: set_clock(NOON + HOUR))
    check("the time of a reservation is read behind the lock on the limits", waited and refusal is None
          and one("SELECT at FROM airlock.execution WHERE export_id = %s", export.id) == NOON + HOUR, refusal)  # fmt: skip
    export = Export("running")
    export.act("finish")
    times = one("SELECT count(DISTINCT at) FROM (SELECT at, export_id FROM airlock.result UNION ALL SELECT at, export_id FROM airlock.check_result "
                "UNION ALL SELECT at, export_id FROM airlock.bundle) t WHERE export_id = %s", export.id)  # fmt: skip
    check("the rows of one call have one time", times == 1)


def age_of_a_backup():
    set_clock(NOON)
    make_room()
    export = Export("approved")
    now = NOON + 100 * HOUR
    deliver = lambda: call("deliver", export.id, export.person, 1)
    set_clock(now)
    # Notes of earlier tests are older than the limit by now, or later than now.
    refused("a download without a recent backup", "55000 airlock: no recent backup", deliver)
    refused("but the file has to exist first", "no such file", lambda: call("deliver", export.id, export.person, 9))
    refused("a note of a backup that begins in the future", "in the future", lambda: note(begun=now + TICK))
    allowed("a withdrawal without a backup", lambda: Export.act(Export("approved"), "reject"))
    note(begun=now - BACKUP)
    refused("a download with a backup of exactly 6 hours ago", "no recent backup", deliver)
    note(begun=now - BACKUP + TICK)
    allowed("a download with one a microsecond younger", deliver)
    note(begun=now)
    set_clock(now - BACKUP - TICK)
    refused("a download when the clock has gone back behind every backup", "no recent backup", deliver)
    set_clock(now)
    allowed("a download with a backup that began now", deliver)


def recoveries():
    set_clock(NOON)
    make_room()
    before = {state: Export(state) for state in ("submitted", "in review", "failed", "rejected", "withdrawn")}
    released, late, running = Export("released"), Export("approved"), None
    set_clock(NOON)
    running = Export("running")
    ended = Export("in review")
    first, second = NOON + 100 * HOUR, NOON + REVIEW + DOWNLOAD
    set_clock(first)
    note()
    generation = newest()
    call("recover", generation, "the first")
    refused("the same recovery again", "not the newest", lambda: call("recover", generation, "the first"))
    note_of_old = lambda: call("note_backup", uuid.uuid4().bytes * 2, generation, first)
    refused("a note of the generation before", "not a backup of the newest generation", note_of_old)
    fresh = Export("approved")
    set_clock(first + HOUR)
    refused("a download with a backup from before the recovery", "no recent backup", lambda: call("deliver", fresh.id, fresh.person, 1))
    note()
    allowed("a download with one from after it", lambda: call("deliver", fresh.id, fresh.person, 1))
    again = Export("in review")
    set_clock(second)
    call("recover", newest(), "the second, after every deadline")
    found = {state: export.state for state, export in before.items()} | {"released": released.state, "approved": late.state, "running": running.state}
    check("between two recoveries time stands still at the first one", found == {
        "submitted": "void", "in review": "void", "approved": "void", "running": "void", "failed": "failed", "rejected": "rejected",
        "withdrawn": "withdrawn", "released": "released"} and ended.state == "void", found)  # fmt: skip
    check("an export from between them expired before the second", again.state == "expired")
    check("nothing from before a recovery is open", rows(
        "SELECT count(*) FROM airlock.export_state s JOIN airlock.export e USING (id) WHERE window_open AND e.generation < %s", newest()) == [(0,)])
    check("its requester sees it at once", (late.shown(), released.shown()) == (("void", None), ("released", None)))
    allowed("a view of an older bundle", lambda: released.view("reviewer-1"))
    note()
    for what, export, operation in (("a run", before["submitted"], "reserve"), ("a bundle", running, "finish"), ("an approval", before["in review"], "approve"),
                                    ("a rejection", late, "reject"), ("a download", released, "deliver")):  # fmt: skip
        function, values = export.arguments(operation)
        refused(f"{what} of an older export", "this export is", lambda: call(function, *values))


def what_the_requester_sees():
    set_clock(NOON)
    make_room()
    hour = NOON + HOUR

    def at(moment, make):
        set_clock(moment)
        make_room()
        return make()

    def download(export):
        """The name and the bytes, or the refusal."""
        found = []
        refusal = error(lambda: found.extend(call("deliver", export.id, export.person, 1)))
        return refusal or (found[0][1], bytes(found[0][2]))

    # An export of this hour does not exist, however it stands.
    received = {moment: at(moment, lambda: Export("approved")) for moment in (NOON, hour - TICK, hour, hour + TICK)}
    for now, visible in ((hour - TICK, set()), (hour, {NOON, hour - TICK}), (hour + HOUR - TICK, {NOON, hour - TICK}), (hour + HOUR, set(received))):
        set_clock(now)
        note()
        listed = {moment for moment, export in received.items() if export.shown() is not None}
        downloads = {moment: download(export) for moment, export in received.items()}
        check(f"at {now:%H:%M:%S.%f} the list and the download know those from before the full hour", listed == visible and downloads
              == {moment: sorted(Export.OUTPUTS)[0] if moment in visible else "P0001 airlock: no such export" for moment in received}, (listed, downloads))

    # What a program can time shows from the next full hour on.
    for operation, shown in (("fail_running", ("failed", "code-failed")), ("finish", ("in review", None))):
        for moment in (hour - TICK, hour, hour + TICK):
            export = at(NOON - HOUR, lambda: Export("running"))
            set_clock(moment)
            hidden = export.shown()
            export.act(operation)
            found = []
            for now in (moment, hour + TICK, hour + HOUR - TICK, hour + HOUR):
                set_clock(max(now, moment))
                found.append(export.shown())
            waits = ("in progress", None)
            late = shown if moment < hour else waits
            check(f"{operation} at {moment:%H:%M:%S.%f} shows from the next full hour", hidden == waits and found == [waits, late, late, shown], found)

    # A review that ends by itself. Its end has the minute and second of the bundle.
    for bundled in (hour - TICK, hour, hour + TICK):
        export = at(NOON - HOUR, lambda: Export("running"))
        set_clock(bundled)
        export.act("finish")
        end = bundled + REVIEW
        found = []
        for now in (end - TICK, end, hour + REVIEW, hour + REVIEW + HOUR - TICK, hour + REVIEW + HOUR):
            set_clock(max(now, end - TICK))
            found.append((export.state, export.shown()[0]))
        late = ("expired", "expired" if bundled < hour else "in review")
        middle = late if hour + REVIEW >= end else ("in review", "in review")
        check(f"a review that ends at {end:%H:%M:%S.%f} shows as ended from the next full hour",
              found == [("in review", "in review"), ("expired", "in review"), middle, late, ("expired", "expired")], found)  # fmt: skip

    # What a person decided shows at once, and so does the end of the downloads.
    export = at(NOON, lambda: Export("in review"))
    set_clock(hour + TICK)
    export.act("approve")
    check("an approval shows at once", export.shown() == ("approved", None))
    [window] = [(until, open_) for id_, _, _, _, until, open_ in call("own_exports", export.person) if id_ == export.id]
    check("with the end of the downloads", window == (hour + TICK + DOWNLOAD, True))
    set_clock(hour + TICK + DOWNLOAD)
    [window] = [(until, open_) for id_, _, _, _, until, open_ in call("own_exports", export.person) if id_ == export.id]
    check("the end of the downloads shows at once, and its time is gone", export.shown() == ("expired", None) and window == (None, False))
    for state in ("in review", "approved"):
        export = at(NOON, lambda: Export(state))
        set_clock(hour + TICK)
        export.act("reject")
        check(f"a rejection of what was {state} shows at once", export.shown() == ({"in review": "rejected"}.get(state, "withdrawn"), "dates"))
    check("nobody else sees it", export.shown("somebody-else") is None)
    export = at(NOON, lambda: Export("in review"))
    set_clock(hour)
    call("recover", newest(), "a drill")
    check("`void` shows at once", export.shown() == ("void", None))

    set_clock(NOON)
    ids = [Export(person="many").id for _ in range(5)]
    set_clock(NOON + 24 * HOUR)
    ids_later = [Export(person="many").id for _ in range(2)]
    set_clock(NOON + 25 * HOUR)
    check("the newest day first, and within a day by the id", [row[0] for row in call("own_exports", "many")] == sorted(ids_later) + sorted(ids))


# The rest

def the_manifest():
    set_clock(NOON)
    make_room()
    export = Export("in review")
    text = one("SELECT manifest FROM airlock.bundle WHERE export_id = %s", export.id)
    manifest = json.loads(text)
    row = lambda table, columns: rows(f"SELECT {columns} FROM airlock.{table} WHERE export_id = %s", export.id)[0]
    sha256 = lambda content: hashlib.sha256(content).hexdigest()
    job, pod = row("result", "job_uid::text, pod_uid::text")
    submitted = one("SELECT submission_id::text FROM airlock.export WHERE id = %s", export.id)
    noon = "2026-03-02T12:00:00+00:00"
    expected = {
        "version": 1,
        "export": {"id": str(export.id), "submission_id": submitted, "generation": newest(), "requester": export.person,
                   "session_role": f"tre_s_{'0' * 24}_{'0' * 8}", "submitted_at": noon, "entrypoint": "psql",
                   "purpose": "Counts by year for the report", "code_sha256": sha256(CODE), "at": noon},
        "execution": {"execution": row("execution", "execution")[0], "audit_file": "audit-20260302T000000.log", "image": IMAGE, "data": DATA,
                      "template_sha256": TEMPLATE.hex(), "deadline": "2026-03-02T13:00:00+00:00", "at": noon},
        "result": {"job_uid": job, "pod_uid": pod, "pod_addresses": ["192.0.2.7", "2001:db8::7"], "exit_code": 0, "started_at": noon,
                   "finished_at": "2026-03-02T12:01:00+00:00", "data_after": DATA, "log_sha256": sha256(b"evidence"), "at": noon},
        "checker_sha256": CHECKER.hex(),
        "outputs": [{"number": number, "name": name, "size": len(content), "sha256": sha256(content)}
                    for number, (name, content) in enumerate(sorted(Export.OUTPUTS), 1)],
    }  # fmt: skip
    check("the manifest names every part of the bundle", manifest == expected, text)
    with contextlib.closing(connect("airlock_web")) as connection:
        with connection:
            rows("SET timezone = 'Asia/Kolkata'; SET datestyle = 'German'; SET bytea_output = 'escape'", connection=connection)
            [(view,)] = call("open_view", export.id, "reviewer-1", PAGE, connection=connection)
    check("the settings of a session do not change it, and the view has its hash",
          bytes(one("SELECT manifest_sha256 FROM airlock.bundle_view WHERE id = %s", view)).hex() == sha256(text.encode()))  # fmt: skip

    # As a superuser could, or a fault of the storage.
    set_clock(NOON + HOUR)
    approved = Export("approved")
    set_clock(NOON + 3 * HOUR)
    note()
    calls = [export.arguments("approve"), export.arguments("reject"), ("open_view", (export.id, "reviewer-1", PAGE)), approved.arguments("deliver")]
    rows("ALTER TABLE airlock.output DISABLE TRIGGER append_only")
    rows("UPDATE airlock.output SET content = 'changed' WHERE number = 2")
    rows("ALTER TABLE airlock.output ENABLE TRIGGER append_only")
    for function, values in calls:
        refused(f"{function} when a stored byte has changed", "not those of the bundle", lambda: call(function, *values))
    set_clock(NOON)
    export = Export("in review")
    for table in TABLES:
        rows(f"ALTER TABLE airlock.{table} ADD COLUMN later text DEFAULT 'x'")
    allowed("a decision after a later version added columns", lambda: call(*(lambda c: (c[0], *c[1]))(export.arguments("approve"))))


def nobody_changes_a_table():
    found = {name for (name,) in rows("SELECT tablename FROM pg_tables WHERE schemaname = 'airlock'")}
    check("these are all the tables", found == set(TABLES), found)
    written = []
    for table in TABLES:
        column = one("SELECT attname FROM pg_attribute WHERE attrelid = %s::regclass AND attnum = 1", f"airlock.{table}")
        for statement in (f"UPDATE airlock.{table} SET {column} = {column}", f"DELETE FROM airlock.{table}", f"TRUNCATE airlock.{table} CASCADE"):
            refused(f"the superuser: {statement}", "is never changed or removed", lambda: rows(statement))
        for role in GRANTS:
            with contextlib.closing(connect(role)) as connection:
                connection.autocommit = True
                rows(f"SELECT * FROM airlock.{table} LIMIT 1", connection=connection)
                outcomes = [error(lambda: rows(statement, connection=connection)) for statement in (
                    f"INSERT INTO airlock.{table} DEFAULT VALUES", f"UPDATE airlock.{table} SET {column} = {column}",
                    f"DELETE FROM airlock.{table}", f"TRUNCATE airlock.{table}", f"SELECT * FROM airlock.{table} FOR UPDATE",
                )]  # fmt: skip
                written += [(role, table, outcomes)] if any("42501" not in str(outcome) for outcome in outcomes) else []
    check("no role writes or locks a table, with the grants of every unit", not written, written)


def main():
    safe.catch_all()
    for test in (limits, pairs, refusals_of_finish, refusals_of_fail_and_reserve, refusals_of_the_page, refusals_of_every_function,
                 windows, before_a_window, waiting_across_a_deadline, age_of_a_backup, recoveries, what_the_requester_sees, nobody_changes_a_table,
                 the_manifest):  # fmt: skip
        safe.write(f"--  {test.__name__}")
        test()
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
