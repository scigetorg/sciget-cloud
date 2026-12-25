#!/usr/bin/env python3
"""Integration check: a submission on its way from a session into the records of the airlock.

Starts from the TRE database with the airlock off and from the records of unit 2, turns the
airlock on as the chart does, and checks the rights of every role, the budget, the hub's
broker and the controller, with outages and crashes, and what is left when it is off again.
Needs Docker. Contract: docs/tre-airlock.md, unit 3.
"""
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from docker_airlock import airlock_postgres
from docker_postgres import CHART, docker, make_readable, postgres, wait_until_ready
from tre_render import VALID_VALUES, render

CONTRACT = (CHART.parents[1] / "docs" / "tre-airlock.md").read_text()
USERS = ["alice", "bob", "carol", "dave", "erin"]
PURPOSE = "PURPOSE-MARKER counts by year"
CODE = "SELECT 'CODE-MARKER'"
SUPERUSER = ("psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-h", "/var/run/postgresql", "-U", "postgres")

MANIFESTS = render(VALID_VALUES | {"airlock": {"enabled": True}})

failures = []


def check(what, passed, found=""):
    print("ok  " if passed else "FAIL", what, "" if passed else found, flush=True)
    failures.extend([] if passed else [what])


def later(condition, seconds=40):
    deadline = time.monotonic() + seconds
    while not (found := condition()) and time.monotonic() < deadline:
        time.sleep(0.25)
    return found


@dataclass
class Session:
    role: str
    password: str


class Installation:
    """Both databases, and a place for clients of the TRE database: `hub` has the broker, `desktop` has psql."""

    def __init__(self, tre, airlock, images, scratch):
        self.tre, self.airlock, self.images = tre, airlock, images
        self.password = secrets.token_hex(32)
        self.off = tre.settings.read_text()
        self.on = self.off + f"TRE_AIRLOCK=true\nTRE_AIRLOCK_PASSWORD={self.password}\n"
        self.hub, self.desktop = f"{tre.name}-hub", f"{tre.name}-desktop"
        self.controllers, self.controller_logs = {}, ""
        self.files = pathlib.Path(scratch) / "controller"

    def start_clients(self):
        docker("run", "-d", "--name", self.hub, "--network", self.tre.network, "-v", f"{self.tre.files}:/files:ro",
               self.images["hub"], "sleep", "infinity")  # fmt: skip
        docker("run", "-d", "--name", self.desktop, "--network", self.tre.network, "--entrypoint", "sleep", self.images["postgres"], "infinity")

    # The TRE database

    def bootstrap(self, **changes):
        """(exit status, output) of the init container, with some variables changed or, with None, left out."""
        env = dict(line.split("=", 1) for line in self.tre.settings.read_text().splitlines()) | changes
        self.tre.settings.write_text("".join(f"{key}={value}\n" for key, value in env.items() if value is not None))
        done = subprocess.run(["docker", "run", *map(str, self.tre.bootstrap)], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        return done.returncode, done.stdout

    def turn(self, settings, times=1):
        """What a sync does: the pod is replaced."""
        docker("stop", self.tre.name)
        self.tre.settings.write_text(settings)
        for _ in range(times):
            status, output = self.bootstrap()
            if status:
                raise AssertionError(f"the bootstrap failed: {output}")
        self.serve()

    def serve(self):
        docker("start", self.tre.name)
        wait_until_ready(self.tre.name)

    def psql(self, sql, database="tre"):
        """As the superuser, through the socket of the pod."""
        return docker("exec", "-i", self.tre.name, *SUPERUSER, "-d", database, input=sql).strip()

    def login(self, role, password, sql, *args, command=("psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"), database="tre"):
        """(exit status, output) of psql with the environment of a session."""
        env = {"PGHOST": "tre-postgres.tre-data.svc.cluster.local", "PGDATABASE": database, "PGUSER": role, "PGPASSWORD": password,
               "PGSSLMODE": "require", "PGCHANNELBINDING": "require"}  # fmt: skip
        done = subprocess.run(
            ["docker", "exec", "-i", *(arg for name in env for arg in ("-e", name)), self.desktop, *command, *args],
            env=os.environ | env, input=sql, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)  # fmt: skip
        return done.returncode, done.stdout.strip()

    def as_controller(self, sql, **options):
        return self.login("tre_airlock", self.password, sql, **options)

    def as_session(self, session, sql, **options):
        return self.login(session.role, session.password, sql, **options)

    def broker(self, script):
        """Run a script with the hub's own broker, and return its last line as JSON."""
        password = dict(line.split("=", 1) for line in self.off.splitlines())["TRE_BROKER_PASSWORD"]
        done = subprocess.run(["docker", "exec", "-i", "-e", "BROKER", self.hub, "python3", "-B", "-"], input=BROKER + textwrap.indent(script, "    ") + "\nasyncio.run(main())\n",
                              env=os.environ | {"BROKER": password}, text=True, capture_output=True, check=False)  # fmt: skip
        if done.returncode:
            raise AssertionError(done.stderr)
        return json.loads(done.stdout.splitlines()[-1])

    def session(self, user):
        return Session(*self.broker(f"result = await broker.open_session({user!r})\nprint(json.dumps([result.role, result.password]))"))

    def waiting(self):
        return int(self.psql("SELECT count(*) FROM airlock.submission"))

    # The controller

    def configure(self, manifests, seconds="1", users=USERS):
        """The mounted ConfigMap. A pass comes earlier than in the cluster."""
        [config] = [m for m in manifests if m["kind"] == "ConfigMap" and m["metadata"]["name"] == "airlock-controller"]
        self.files.mkdir(exist_ok=True)
        for name, text in config["data"].items():
            if name == "config.json":
                text = json.dumps(json.loads(text) | {"allowedUsers": users})
            if name == "airlock_controller.py":
                assert text.count("PASS_SECONDS = 10\n") == text.count("WATCH_SECONDS = 5\n") == 1
                text = text.replace("PASS_SECONDS = 10\n", f"PASS_SECONDS = {seconds}\n").replace("WATCH_SECONDS = 5\n", "WATCH_SECONDS = 1\n")
            (self.files / name).write_text(text)
        make_readable(self.files.parent)

    def start_controller(self, name="controller", drain="false", restart="always", **env):
        """As the Deployment has it, on the networks of both databases."""
        env = {"AIRLOCK_CONTROLLER_PASSWORD": self.airlock.passwords["airlock_controller"], "TRE_AIRLOCK_PASSWORD": self.password,
               "AIRLOCK_DRAIN": drain, "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"} | env  # fmt: skip
        container = self.controllers[name] = f"{self.tre.name}-{name}"
        subprocess.run(
            ["docker", "create", "--name", container, "--network", self.tre.network, "--restart", restart, "--user", "1000:1000", "--cap-drop", "ALL",
             "--read-only", "--security-opt", "no-new-privileges", *(arg for key in env for arg in ("-e", key)),
             "-v", f"{self.files}:/etc/airlock-controller:ro", "--entrypoint", "python3", self.images["hub"], "/etc/airlock-controller/airlock_controller.py"],
            env=os.environ | env, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)  # fmt: skip
        docker("network", "connect", self.airlock.name, container)
        docker("start", container)

    def log(self, name="controller"):
        return docker("logs", self.controllers[name])

    def stop_controller(self, name="controller", how="stop"):
        """`kill` leaves no time for a word to either database."""
        docker(how, self.controllers[name])
        self.controller_logs += self.log(name)
        docker("rm", "-f", self.controllers.pop(name))

    def pass_ended(self):
        """Wait for two more passes, so that at least one saw what is there now. Each looks for submissions."""
        def seen():
            return int(docker("exec", self.tre.name, "bash", "-c", "cat /var/log/tre-audit/* | grep -c 'FROM airlock.submission ORDER BY' || true"))

        before = seen()
        if not later(lambda: seen() >= before + 2):
            raise AssertionError("the controller makes no pass")

    def exports(self, where="true"):
        """[requester, state, word, code] of the exports on record, in the order of their receipt."""
        rows = self.airlock.psql(
            "SELECT json_build_array(s.requester, s.state, s.word, convert_from(e.code, 'UTF8')) FROM airlock.export_state s"
            f" JOIN airlock.export e USING (id) WHERE {where} ORDER BY e.at, e.id")  # fmt: skip
        return [json.loads(row) for row in rows.splitlines()]

    def close(self):
        for name in [self.hub, self.desktop, *self.controllers.values()]:
            subprocess.run(["docker", "rm", "-fv", name], capture_output=True, check=False)


BROKER = """
import asyncio, json, os, pathlib, sys
sys.path.insert(0, "/files")
from tre_db import SessionBroker
password = pathlib.Path("/dev/shm/broker")
password.write_text(os.environ["BROKER"])
broker = SessionBroker("tre-postgres.tre-data.svc.cluster.local", 5432, "tre", password,
                       {"connectionLimit": 5, "statementTimeout": "5min", "tempFileLimit": "1GB"}, 3600)
async def main():
"""


# Everything that a role may do in the schema and was given: grantee, object, privilege. Not the owner's rights.
GIVEN = """SELECT CASE a.grantee WHEN 0 THEN 'public' ELSE pg_get_userbyid(a.grantee) END, o.name, a.privilege_type, a.is_grantable
FROM (SELECT 'schema', nspacl, nspowner FROM pg_namespace WHERE nspname = 'airlock'
  UNION ALL SELECT relname, relacl, relowner FROM pg_class WHERE relnamespace = to_regnamespace('airlock')
  UNION ALL SELECT relname || '.' || attname, attacl, relowner FROM pg_attribute JOIN pg_class c ON c.oid = attrelid WHERE relnamespace = to_regnamespace('airlock')
  UNION ALL SELECT proname, COALESCE(proacl, acldefault('f', proowner)), proowner FROM pg_proc WHERE pronamespace = to_regnamespace('airlock')) AS o (name, acl, owner)
CROSS JOIN LATERAL aclexplode(o.acl) a WHERE a.grantee <> o.owner ORDER BY 1, 2, 3"""
SHIPPED = """tre_airlock|reset_budget|EXECUTE|f
tre_airlock|schema|USAGE|f
tre_airlock|submission|DELETE|f
tre_airlock|submission|SELECT|f
tre_submitter|schema|USAGE|f
tre_submitter|submission.code|INSERT|f
tre_submitter|submission.entrypoint|INSERT|f
tre_submitter|submission.purpose|INSERT|f"""
# In the whole cluster, what has an entry for one of the two roles in its access list.
ENTRIES = """SELECT refobjid::regrole::text, classid::regclass::text, count(*) FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass
AND refobjid IN (to_regrole('tre_airlock'), to_regrole('tre_submitter')) GROUP BY 1, 2 ORDER BY 1, 2"""
ENTRIES_SHIPPED = """tre_airlock|pg_class|1
tre_airlock|pg_database|1
tre_airlock|pg_namespace|1
tre_airlock|pg_proc|1
tre_submitter|pg_class|3
tre_submitter|pg_namespace|1"""
ATTRIBUTES = """SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolconnlimit, rolpassword IS NOT NULL
FROM pg_authid WHERE rolname IN ('tre_airlock', 'tre_submitter') ORDER BY 1"""
MEMBERS = """SELECT pg_get_userbyid(roleid), pg_get_userbyid(member), admin_option, inherit_option, set_option FROM pg_auth_members
WHERE 'tre_submitter' IN (pg_get_userbyid(roleid), pg_get_userbyid(member)) OR pg_get_userbyid(member) ~ '^tre_(airlock|s_)' ORDER BY 1, 2"""
# What a role may write, in every schema.
WRITES = """SELECT c.oid::regclass, a.attname, p FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
CROSS JOIN unnest(ARRAY['INSERT', 'UPDATE', 'REFERENCES']) p WHERE c.relkind IN ('r', 'v', 'm', 'p') AND c.relnamespace <> 'pg_catalog'::regnamespace
AND has_column_privilege('%s', c.oid, a.attnum, p) ORDER BY 1, 2, 3"""

INSERT = "INSERT INTO airlock.submission (entrypoint, purpose, code) VALUES ('psql', $p${}$p$, $c${}$c$);"
SPEND = f"BEGIN; INSERT INTO airlock.submission (entrypoint, purpose, code) SELECT 'psql', '{PURPOSE}', 'x' FROM generate_series(1, {{}}); ROLLBACK;"
RESET = "SELECT airlock.reset_budget()"


def refused(what, code, answer):
    status, output = answer
    check(f"refused: {what} ({code})", status != 0 and f"ERROR:  {code}:" in output, output or "it was done")


def before_the_airlock(there):
    """The state that the previous unit left: no schema, and a session that is open."""
    check("with the airlock off, nothing of it is in the TRE database",
          there.psql("SELECT to_regnamespace('airlock'), to_regrole('tre_airlock'), to_regrole('tre_submitter')") == "||")  # fmt: skip
    early = there.session("alice")
    check("a session role is then a member of tre_reader only", there.psql(MEMBERS) == f"tre_reader|{early.role}|f|t|f", there.psql(MEMBERS))
    # The records of unit 2 have no grant for the controller.
    there.airlock.psql("REVOKE EXECUTE ON FUNCTION airlock.take_in, airlock.fail FROM airlock_controller")
    there.airlock.stop()
    there.airlock.start()
    return early


def weak_passwords(there):
    docker("stop", there.tre.name)
    there.tre.settings.write_text(there.on)
    for value in (None, "", "x" * 31, "x" * 20 + " " + "x" * 20):
        status, output = there.bootstrap(TRE_AIRLOCK_PASSWORD=value)
        check(f"the bootstrap refuses a password of {len(value or '')} characters", status != 0 and "TRE_AIRLOCK_PASSWORD must have" in output, output)
    there.serve()
    check("and has changed nothing", there.psql("SELECT to_regrole('tre_airlock')") == "")


def rights(there, when):
    check(f"{when}: the rights in the schema are those of the contract", there.psql(GIVEN) == SHIPPED, there.psql(GIVEN))
    found = there.psql(ENTRIES)
    check(f"{when}: neither role has a right outside of it, but to connect", found == ENTRIES_SHIPPED, found)
    check(f"{when}: tre_airlock can log in, four times at once, and has no other attribute; tre_submitter has none",
          there.psql(ATTRIBUTES) == "tre_airlock|t|f|f|f|f|f|4|t\ntre_submitter|f|f|f|f|f|f|-1|f", there.psql(ATTRIBUTES))  # fmt: skip
    check(f"{when}: the superuser owns all of it", there.psql(
        "SELECT (SELECT bool_and(relowner = 10) FROM pg_class WHERE relnamespace = 'airlock'::regnamespace),"
        " (SELECT bool_and(proowner = 10) FROM pg_proc WHERE pronamespace = 'airlock'::regnamespace),"
        " (SELECT nspowner = 10 FROM pg_namespace WHERE nspname = 'airlock')") == "t|t|t")  # fmt: skip
    found = there.psql("SELECT proname, prosecdef, proconfig FROM pg_proc WHERE pronamespace = 'airlock'::regnamespace")
    check(f"{when}: its one function runs as the owner, with a fixed search_path", found == 'reset_budget|t|{"search_path=pg_catalog, pg_temp"}', found)


def the_table(there):
    """Word for word: the contract's own SQL, in a database beside it."""
    [printed] = re.findall(r"^```sql\n(.*?)^```", CONTRACT.split("\n### The table\n")[1].split("\n### ")[0], re.S | re.M)
    there.psql("CREATE DATABASE printed", "postgres")
    there.psql("CREATE SCHEMA airlock;\n" + printed, "printed")

    def table(database):
        dump = docker("exec", there.tre.name, "pg_dump", "-h", "/var/run/postgresql", "-U", "postgres", "--schema-only",
                      "--table=airlock.submission", database)  # fmt: skip
        return [line for line in dump.splitlines() if line and not re.match(r"--|\\(un)?restrict|GRANT .* TO tre_airlock;|(GRANT|REVOKE) ALL ON LANGUAGE", line)]

    check("the table is the one that the contract prints", table("tre") == table("printed") and len(table("tre")) > 25,
          set(table("tre")) ^ set(table("printed")))  # fmt: skip
    there.psql("DROP DATABASE printed", "postgres")


def the_controllers_login(there):
    status, output = there.as_controller("SELECT ssl, current_user FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
    check("tre_airlock logs in over TLS, with channel binding", (status, output) == (0, "t|tre_airlock"), output)
    status, output = there.as_controller("SELECT 1", database="postgres")
    check("and to no other database", status != 0 and "pg_hba.conf rejects connection" in output, output)
    for what, sql in {
        "insert": INSERT.format(PURPOSE, CODE), "change": "UPDATE airlock.submission SET code = 'x'", "truncate": "TRUNCATE airlock.submission",
        "read the time of the reset": "SELECT * FROM airlock.budget_reset", "read the data": "SELECT count(*) FROM cdm.person",
        "create a table": "CREATE TABLE airlock.x (y int)", "create a temporary table": "CREATE TEMP TABLE x (y int)",
        "create a role": "CREATE ROLE x", "act for the session roles": "GRANT tre_submitter TO tre_airlock",
        "set the budget itself": "SELECT setval('airlock.submission_budget_seq', 1, false)",
    }.items():  # fmt: skip
        refused(f"tre_airlock may not {what}", "42501", there.as_controller(sql))


def a_session(there, early):
    """What the right to submit is, and what it is not."""
    refused("a session from before the airlock was on may not submit", "42501", there.as_session(early, INSERT.format(PURPOSE, CODE)))
    session = there.session("alice")
    expected = [f"tre_reader|{early.role}|f|t|f", f"tre_reader|{session.role}|f|t|f",
                "tre_submitter|tre_broker|t|f|f", f"tre_submitter|{session.role}|f|t|f"]  # fmt: skip
    check("a new session role is a member of both groups, and the broker may give the second and not use it",
          sorted(there.psql(MEMBERS).splitlines()) == sorted(expected), there.psql(MEMBERS))  # fmt: skip
    writes = there.psql(WRITES % session.role)
    check("a session can write three columns of one table, in the whole database", writes == "\n".join(
        f"airlock.submission|{name}|INSERT" for name in ("code", "entrypoint", "purpose")), writes)  # fmt: skip
    status, output = there.as_session(session, INSERT.format(PURPOSE, CODE))
    check("a session submits", status == 0, output)
    found = there.psql(f"SELECT session_role, entrypoint, purpose, code, budget, clock_timestamp() - submitted_at < '1 min' FROM airlock.submission")
    check("and the database says who and when", found == f"{session.role}|psql|{PURPOSE}|{CODE}|1|t", found)
    values = f"'psql', '{PURPOSE}', 'x'"
    for column, value in {"id": "gen_random_uuid()", "budget": "1", "session_role": "'tre_s_x'", "submitted_at": "now()"}.items():
        overriding = "OVERRIDING SYSTEM VALUE " if column == "budget" else ""
        refused(f"a session may not set {column}", "42501", there.as_session(
            session, f"INSERT INTO airlock.submission (entrypoint, purpose, code, {column}) {overriding}VALUES ({values}, {value})"))  # fmt: skip
    for what, sql in {
        "read the table": "SELECT count(*) FROM airlock.submission", "read its own row": "SELECT code FROM airlock.submission WHERE session_role = session_user",
        "get a value back": INSERT.format(PURPOSE, CODE).replace(";", " RETURNING id;"), "change a row": "UPDATE airlock.submission SET code = 'x'",
        "delete a row": "DELETE FROM airlock.submission", "truncate": "TRUNCATE airlock.submission",
        **{f"lock the table in {mode} mode": f"BEGIN; LOCK TABLE airlock.submission IN {mode} MODE" for mode in ("ACCESS SHARE", "ROW EXCLUSIVE", "ACCESS EXCLUSIVE")},
        "reset the budget": RESET, "read the budget": "SELECT last_value FROM airlock.submission_budget_seq",
        "use the budget up at once": "SELECT setval('airlock.submission_budget_seq', 100)", "read the time of the reset": "SELECT * FROM airlock.budget_reset",
        "change the time of the reset": "UPDATE airlock.budget_reset SET at = now()", "create a table": "CREATE TABLE airlock.x (y int)",
        "become the group": "SET ROLE tre_submitter", "give the group to another": "GRANT tre_submitter TO tre_owner",
    }.items():  # fmt: skip
        refused(f"a session may not {what}", "42501", there.as_session(session, sql))
    for what, entrypoint, purpose, code in (
        ("another entrypoint", "bash", PURPOSE, "x"), ("a purpose of 19 bytes", "psql", "x" * 19, "x"), ("a purpose of 2001 bytes", "psql", "é" * 1000 + "x", "x"),
        ("no code", "psql", PURPOSE, ""), ("code of 32769 bytes", "psql", PURPOSE, "x" * 32769),
    ):  # fmt: skip
        refused(what, "23514", there.as_session(session, INSERT.format(purpose, code).replace("'psql'", f"'{entrypoint}'")))
    for purpose, code in (("x" * 20, "x"), ("é" * 1000, "x" * 32768)):
        status, output = there.as_session(session, INSERT.format(purpose, code))
        check(f"taken: a purpose of {len(purpose.encode())} and code of {len(code)} bytes", status == 0, output)
    owner = dict(line.split("=", 1) for line in there.off.splitlines())["TRE_OWNER_PASSWORD"]
    for what, sql in {"read the table": "SELECT code FROM airlock.submission", "change it": "DROP TABLE airlock.submission"}.items():
        refused(f"a load job may not {what}", "42501", there.login("tre_owner", owner, sql))
    there.psql("TRUNCATE airlock.submission")
    return session


def from_the_contract(there, session):
    """The command under "From a session", as printed, for files that psql could read in another way."""
    [command] = re.findall(r"^```bash\n(psql -X .*?)^```", CONTRACT.split("\n### From a session\n")[1], re.S | re.M)
    for entrypoint, name, code in (("psql", "counts.sql", "\\set x 'y'\nSELECT :'x', $$a$$, E'\\\\n', '%' -- it's\n\tFROM cdm.person;"),
                                   ("python3", "counts.py", "import subprocess\nprint(\"it's\", '\\n', `1`)")):  # fmt: skip
        script = f"set -e; cd $(mktemp -d); cat > {name} <<'FILE'\n{code}\nFILE\n" + command.replace("counts.sql", name).replace("entrypoint=psql", f"entrypoint={entrypoint}")
        status, output = there.as_session(session, script, command=("bash",))
        found = there.psql("SELECT json_build_array(session_role, entrypoint, purpose, code) FROM airlock.submission; TRUNCATE airlock.submission")
        check(f"the command of the contract submits a file for {entrypoint}, without its last line feed",
              status == 0 and json.loads(found or "null") == [session.role, entrypoint, "Counts by year for the 2026 report", code], output + found)  # fmt: skip


def budget(there, session):
    def reset_at(when):
        there.psql(f"UPDATE airlock.budget_reset SET at = {when}")

    def reset():
        return there.as_controller(RESET)[1]

    def left():
        """How many inserts are left, by the sequence."""
        last, called = there.psql("SELECT last_value, is_called FROM airlock.submission_budget_seq").split("|")
        return 100 - (int(last) if called == "t" else 0)

    reset_at("'-infinity'")
    check("the first reset is done", (reset(), left()) == ("t", 100), left())
    status, output = there.as_session(session, SPEND.format(60))
    check("inserts that are undone count", (status, left()) == (0, 40), output)
    there.as_session(session, INSERT.format("short", "x"))
    check("an insert that is refused counts", left() == 39, left())
    status, output = there.as_session(session, SPEND.format(39))
    check("a hundred in all go through", status == 0, output)
    refused("the next one, when the budget is used up", "2200H", there.as_session(session, INSERT.format(PURPOSE, "x")))
    refused("and the one after it", "2200H", there.as_session(session, INSERT.format(PURPOSE, "x")))
    check("a second reset within 60 seconds is not done", (reset(), left()) == ("f", 0), left())
    reset_at("clock_timestamp() - interval '57 s'")
    check("also not after 57 seconds", (reset(), left()) == ("f", 0), left())
    reset_at("clock_timestamp() - interval '61 s'")
    check("after 61 seconds it is, and the budget is whole again", (reset(), left()) == ("t", 100), left())
    check("the time of this reset counts for the next", reset() == "f")
    reset_at("clock_timestamp() + interval '1 day'")
    check("a time in the future, from before the clock went back, does not block", (reset(), reset()) == ("t", "f"))

    # An open transaction of a session, and two resets at once.
    reset_at("'-infinity'")
    results = there.broker(f"""
import psycopg2
def connect(user, password):
    return psycopg2.connect(host=broker.host, dbname="tre", user=user, password=password, sslmode="require", channel_binding="require")
submit, first, second, third = [connect({session.role!r}, {session.password!r}), *(connect("tre_airlock", {there.password!r}) for _ in range(3))]
submit.cursor().execute({INSERT.format(PURPOSE, "x")!r})
cursors = [connection.cursor() for connection in (first, second, third)]
cursors[0].execute("SET statement_timeout = '5s'; {RESET}")
cursors[1].execute("SET statement_timeout = '1s'")
results = [cursors[0].fetchone()[0]]
try:
    cursors[1].execute("{RESET}")
    results.append(cursors[1].fetchone()[0])
except psycopg2.errors.QueryCanceled:
    results.append("waits")
first.commit()
cursors[2].execute("{RESET}")
print(json.dumps([*results, cursors[2].fetchone()[0]]))
""")
    check("a reset does not wait for an open insert, a second one waits for it, and is then refused", results == [True, "waits", False], results)

    # The other one takes its time while this one waits. A time from before the wait would make that one look like the future.
    reset_at("'-infinity'")
    with ThreadPoolExecutor() as pool:
        other = pool.submit(there.psql, "BEGIN; SELECT FROM airlock.budget_reset FOR UPDATE; SELECT pg_sleep(4);"
                            " UPDATE airlock.budget_reset SET at = clock_timestamp(); COMMIT")  # fmt: skip
        held = later(lambda: there.psql("SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep'") == "1", seconds=3)
        check("a reset that waited for another one sees its time", (held, reset(), other.result()) == (True, "f", ""))

    fill = ("INSERT INTO airlock.submission (budget, session_role, entrypoint, purpose, code) OVERRIDING SYSTEM VALUE SELECT 1, 'x', 'psql', repeat('x', 20),"
            " (SELECT string_agg(md5(random()::text), '') FROM generate_series(1, 1000) WHERE i > 0) FROM generate_series(1, {}) i;"
            " SELECT pg_total_relation_size('airlock.submission') / 1048576")  # fmt: skip
    size = int(there.psql(fill.format(1500)))
    reset_at("'-infinity'")
    check(f"with {size} MiB in the table a reset is done", 40 < size < 64 and reset() == "t")
    size = int(there.psql(fill.format(700)))
    reset_at("'-infinity'")
    check(f"with {size} MiB it is not, and keeps no time", size >= 64 and (reset(), there.psql("SELECT at FROM airlock.budget_reset")) == ("f", "-infinity"))
    there.psql("DELETE FROM airlock.submission")
    check("rows that were removed still count, until their space is free", reset() == "f")
    there.psql("VACUUM airlock.submission")
    check("then it is done again", reset() == "t")
    reset_at("'-infinity'")


def roles_end(there, early):
    """The broker drops the roles of both kinds, also one with default privileges of its own."""
    late = there.session("bob")
    for session in (early, late):
        # Sessions cannot do this any more. A role from before that rule can have them.
        there.psql(f"ALTER DEFAULT PRIVILEGES FOR ROLE {session.role} GRANT SELECT ON TABLES TO PUBLIC;"
                   f" ALTER ROLE {session.role} NOLOGIN VALID UNTIL '2020-01-01'")  # fmt: skip
    there.broker("""
async def nobody(): return set()
print(json.dumps(await broker.reap(nobody)))""")
    left = there.psql(f"SELECT rolname FROM pg_roles WHERE rolname IN ('{early.role}', '{late.role}')")
    check("the broker drops a session role from before the airlock and one with the right to submit", left == "", left)


# The controller

def submit(there, session, code=CODE, purpose=PURPOSE):
    status, output = there.as_session(session, INSERT.format(purpose, code))
    if status:
        raise AssertionError(output)


def all_taken(there):
    return later(lambda: there.waiting() == 0)


def put_back(there, export, code="code"):
    """The submission of this export once more, as it is on record or with other code."""
    values = there.airlock.psql(
        "SELECT format('%L, %L, %L, %L, %L', submission_id, session_role, submitted_at, entrypoint, purpose) || ', '"
        f" || quote_literal(convert_from({code}, 'UTF8')) FROM airlock.export WHERE id = '{export}'")  # fmt: skip
    there.psql(f"INSERT INTO airlock.submission (id, session_role, submitted_at, entrypoint, purpose, code) VALUES ({values})")


def newest(there, person):
    return there.airlock.psql(f"SELECT id FROM airlock.export WHERE requester = '{person}' ORDER BY at DESC LIMIT 1")


def intake(there, sessions):
    for name in ("AIRLOCK_CONTROLLER_PASSWORD", "TRE_AIRLOCK_PASSWORD"):
        for value in ("", "x" * 31, "x" * 20 + " " + "x" * 20):
            there.start_controller("weak", restart="no", **{name: value})
            status = docker("wait", there.controllers["weak"]).strip()
            check(f"the controller does not start with a {name} of {len(value)} characters", status != "0" and name in there.log("weak"), there.log("weak"))
            there.stop_controller("weak")

    # What waits when it starts, in another order than that of the times.
    submit(there, sessions["alice"], "SELECT 1; -- CODE-MARKER")
    submit(there, sessions["bob"], "SELECT 'CODE-MARKER é'")
    submit(there, sessions["alice"], "SELECT 2;", PURPOSE + " ×")
    submit(there, sessions["bob"], "SELECT 'CODE-MARKER two'")
    there.psql("UPDATE airlock.submission SET submitted_at = submitted_at - interval '1 hour' WHERE code LIKE '%two%'")
    there.psql(INSERT.format(PURPOSE, "SELECT 'as the superuser'"))
    there.psql(f"INSERT INTO airlock.submission (session_role, entrypoint, purpose, code) VALUES ('tre_s_{'0' * 24}_{'0' * 8}', 'psql', '{PURPOSE}', 'x')")
    fields = "SELECT json_agg(json_build_array({}, session_role, extract(epoch FROM submitted_at), entrypoint, purpose, {}) ORDER BY {}) FROM airlock.{}"
    sent = json.loads(there.psql(fields.format("id", "code", "submitted_at", "submission")))[:4]
    there.start_controller()
    check("the controller takes in what waits, and removes it", all_taken(there), there.log())
    check("in the order of the time; text that is not allowed is on record as failed, with `code`", there.exports() == [
        ["bob", "submitted", None, "SELECT 'CODE-MARKER two'"], ["alice", "submitted", None, "SELECT 1; -- CODE-MARKER"],
        ["bob", "failed", "code", "SELECT 'CODE-MARKER é'"], ["alice", "failed", "code", "SELECT 2;"]], there.exports())  # fmt: skip
    kept = json.loads(there.airlock.psql(fields.format("submission_id", "convert_from(code, 'UTF8')", "at", "export")))
    check("each with the fields of the session", kept == sent, kept)
    log = there.log()
    check("rows that are not from a session of an allowed user are dropped, with a line in the log",
          log.count("not from a session of an allowed user") == 2 and "role=postgres\n" in log, log)  # fmt: skip
    check("an id of the airlock's own names the export", not {row[0] for row in sent} & set(there.airlock.psql("SELECT id FROM airlock.export").splitlines()))

    # The limit of a user, in one pass
    status, output = there.as_session(sessions["carol"], f"INSERT INTO airlock.submission (entrypoint, purpose, code) SELECT 'psql', '{PURPOSE}', i::text FROM generate_series(1, 12) i")
    check("twelve submissions of one user go", all_taken(there), output)
    check("ten of them are taken in, and two are dropped with a line in the log",
          (len(there.exports("s.requester = 'carol'")), there.log().count("beyond the limit of its user")) == (10, 2), there.log())  # fmt: skip

    # A row that disagrees with the record
    known = newest(there, "alice")
    there.psql("UPDATE airlock.budget_reset SET at = '-infinity'")
    there.stop_controller()
    put_back(there, known, "'other'::bytea")
    submit(there, sessions["bob"], "SELECT 'behind it'")
    there.start_controller()
    check("a submission with the id of another one stays, and the one behind it is taken in",
          later(lambda: there.waiting() == 1 and there.exports("s.requester = 'bob'")[-1][3] == "SELECT 'behind it'"), there.log())  # fmt: skip
    there.pass_ended()
    check("the log says so once", there.log().count("stays for an operator") == 1 and there.waiting() == 1, there.log())
    check("the budget is not set back while a row stays", there.psql("SELECT at FROM airlock.budget_reset") == "-infinity")
    there.psql("DELETE FROM airlock.submission")
    check("and is when the operator has removed it", later(lambda: there.psql("SELECT at > '-infinity' FROM airlock.budget_reset") == "t"))

    # The last reset was 45 seconds ago, so the wait is a short one.
    later(lambda: there.psql("SELECT at > '-infinity' FROM airlock.budget_reset") == "t")
    there.psql("UPDATE airlock.budget_reset SET at = clock_timestamp() - interval '45 s'")
    there.as_session(sessions["alice"], SPEND.format(100))
    there.as_session(sessions["alice"], SPEND.format(1))
    refused("when a session has used the budget up, an insert", "2200H", there.as_session(sessions["dave"], INSERT.format(PURPOSE, "x")))
    check("when 60 seconds have passed it works again", later(lambda: there.as_session(sessions["dave"], INSERT.format(PURPOSE, "x"))[0] == 0, 30))


def crash(there, sessions):
    submit(there, sessions["dave"], "SELECT 'crash'")
    # Somebody holds the row, so that the controller cannot delete it.
    holder = subprocess.Popen(["docker", "exec", "-i", there.tre.name, *SUPERUSER, "-d", "tre"], text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    holder.stdin.write("SET application_name = 'holder'; BEGIN; SELECT 'held' FROM airlock.submission FOR UPDATE;\n")
    holder.stdin.flush()
    assert holder.stdout.readline() == "held\n"
    there.start_controller()
    check("the export is on record before the row goes", later(lambda: len(there.exports("s.requester = 'dave'")) == 1) and there.waiting() == 1)
    export = newest(there, "dave")
    there.stop_controller(how="kill")
    # The server would still carry out the statement that it has. With its node, that is gone as well.
    there.psql("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = 'tre_airlock'")
    holder.communicate("ROLLBACK;\n", timeout=30)
    check("a controller that is killed then leaves the row", there.waiting() == 1)
    there.start_controller()
    check("the next one removes it, and the submission has the same export",
          all_taken(there) and newest(there, "dave") == export and len(there.exports("s.requester = 'dave'")) == 1, there.log())  # fmt: skip


def outages(there, sessions):
    there.airlock.stop()
    submit(there, sessions["dave"], "SELECT 'outage'")
    check("without the records a pass ends, and the log has the type of the error only",
          later(lambda: "pass ended, trying again: OperationalError\n" in there.log()), there.log())  # fmt: skip
    time.sleep(3)
    check("and nothing is taken from the TRE database", there.waiting() == 1)
    there.airlock.start()
    check("when they are back, it goes on", all_taken(there) and there.exports("s.requester = 'dave'")[-1][3] == "SELECT 'outage'", there.log())
    docker("stop", there.tre.name)
    time.sleep(2)
    there.serve()
    submit(there, sessions["dave"], "SELECT 'restart'")
    check("also after a restart of the TRE database", all_taken(there) and there.exports("s.requester = 'dave'")[-1][3] == "SELECT 'restart'", there.log())


def recovery(there, sessions):
    submit(there, sessions["erin"], "SELECT 'before the recovery'")
    all_taken(there)
    known = newest(there, "erin")
    there.airlock.psql("SELECT airlock.recover(1, 'test')")
    put_back(there, known)
    check("after a recovery, a submission that is on record gives no new export, also when that is void",
          all_taken(there) and there.exports("s.requester = 'erin'") == [["erin", "void", None, "SELECT 'before the recovery'"]], there.exports())  # fmt: skip
    submit(there, sessions["erin"], "SELECT 'after the recovery'")
    check("one that is not on record does", all_taken(there) and there.exports("s.requester = 'erin'")[1:] == [["erin", "submitted", None, "SELECT 'after the recovery'"]])


def second_controller(there, sessions):
    there.start_controller("second")
    check("a second controller sees that there is one", later(lambda: "another controller is at work" in there.log("second")), there.log("second"))
    submit(there, sessions["dave"], "SELECT 'two controllers'")
    all_taken(there)
    time.sleep(3)
    check("and does nothing, also not again and again in the log", there.log("second").count("\n") == 2 and "taken in" not in there.log("second"), there.log("second"))
    there.stop_controller(how="kill")
    submit(there, sessions["dave"], "SELECT 'the second'")
    check("when the first is gone, it takes over", all_taken(there) and "submission taken in" in there.log("second"), there.log("second"))
    there.stop_controller("second")


def removed_users(there, sessions):
    def left(person):
        return {(state, word) for _, state, word, _ in there.exports(f"s.requester = '{person}' AND s.state NOT IN ('void', 'expired') AND s.word IS DISTINCT FROM 'code'")}

    there.start_controller()
    submit(there, sessions["bob"], "SELECT 'bob waits'")
    all_taken(there)
    there.stop_controller()
    submit(there, sessions["bob"], "SELECT 'bob is late'")
    there.configure(MANIFESTS, users=[person for person in USERS if person != "bob"])
    there.start_controller()
    check("after a time off, what waits of a person who was removed meanwhile fails with `system`", later(lambda: left("bob") == {("failed", "system")}), left("bob"))
    check("and what they submitted is dropped", all_taken(there) and "SELECT 'bob is late'" not in [row[3] for row in there.exports()], there.log())
    check("what waits of the others goes on waiting", left("erin") == {("submitted", None)}, left("erin"))
    there.configure(MANIFESTS, users=["alice", "carol", "erin"])
    check("the controller starts again when its configuration changes", later(lambda: "the configuration changed, starting again" in there.log()), there.log())
    check("and does the same for who is not in it", later(lambda: left("dave") == {("failed", "system")}), left("dave"))
    details = there.airlock.psql("SELECT DISTINCT detail FROM airlock.failure WHERE reason = 'system'")
    check("the detail says why", details == "the requester is not in allowedUsers any more", details)


def drained(there, sessions):
    there.stop_controller()
    there.psql("UPDATE airlock.budget_reset SET at = '-infinity'")
    submit(there, sessions["alice"], "SELECT 'drain'")
    there.configure(MANIFESTS, users=["alice", "dave"])
    there.start_controller(drain="true")
    check("while the airlock drains, what waits of a person who was removed still fails",
          later(lambda: there.exports("s.requester = 'erin'")[-1][1:3] == ["failed", "system"]), there.log())  # fmt: skip
    time.sleep(3)
    check("but nothing is taken in, dropped or set back", (there.waiting(), there.psql("SELECT at FROM airlock.budget_reset")) == (1, "-infinity"))
    there.stop_controller()
    there.start_controller()
    check("afterwards it is taken in", all_taken(there) and there.exports("s.requester = 'alice'")[-1][3] == "SELECT 'drain'", there.log())


def turned_off_and_on(there):
    session = there.session("alice")
    submit(there, session)
    records = there.airlock.psql("SELECT count(*) FROM airlock.export")
    there.turn(there.off, times=2)
    check("off: a submission that was not taken in is deleted", there.waiting() == 0)
    check("off: no role has a right in the schema or an entry elsewhere", there.psql(GIVEN) + there.psql(ENTRIES) == "", there.psql(GIVEN) + there.psql(ENTRIES))
    check("off: tre_airlock has neither login nor password", there.psql(ATTRIBUTES) == "tre_airlock|f|f|f|f|f|f|4|f\ntre_submitter|f|f|f|f|f|f|-1|f", there.psql(ATTRIBUTES))
    status, output = there.as_controller("SELECT 1")
    check("off: and is refused", status != 0, output)
    check("off: nobody is a member of tre_submitter, and the broker cannot give it", "tre_submitter" not in there.psql(MEMBERS), there.psql(MEMBERS))
    refused("off: a submission from a session that had the right", "42501", there.as_session(session, INSERT.format(PURPOSE, CODE)))
    status, output = there.as_session(session, "SELECT count(*) > 0 FROM cdm.person")
    check("off: which still reads the data", (status, output) == (0, "t"), output)
    session = there.session("alice")
    refused("off: a submission from a new session", "42501", there.as_session(session, INSERT.format(PURPOSE, CODE)))
    check("off: the records are as before", there.airlock.psql("SELECT count(*) FROM airlock.export") == records)
    # A restored database can have the schema without the roles, or the roles without the schema.
    there.psql("DROP ROLE tre_airlock; DROP ROLE tre_submitter")
    there.turn(there.off)
    there.turn(there.on)
    rights(there, "on again")
    there.psql("DROP SCHEMA airlock CASCADE")
    there.turn(there.off)
    check("off: also without the schema", "tre_submitter" not in there.psql(MEMBERS))
    there.turn(there.on)
    submit(there, there.session("alice"))
    check("on again: a new session submits", there.waiting() == 1)


def rights_and_budget(there):
    early = before_the_airlock(there)
    weak_passwords(there)
    there.turn(there.on, times=2)
    rights(there, "with the airlock on")
    the_table(there)
    the_controllers_login(there)
    session = a_session(there, early)
    from_the_contract(there, session)
    budget(there, session)
    roles_end(there, early)
    turned_off_and_on(there)


def intake_and_budget(there):
    with_a_controller(there, intake)


def crashes_and_removals(there):
    with_a_controller(there, crash, outages, recovery, second_controller, removed_users, drained)


def with_a_controller(there, *checks):
    there.turn(there.on)
    there.configure(MANIFESTS)
    sessions = {user: there.session(user) for user in USERS}
    for step in checks:
        step(there, sessions)
    there.stop_controller()
    log = there.controller_logs
    found = [name for name, text in {"code": "CODE-MARKER", "purpose": "PURPOSE-MARKER", "SQL": "SELECT", "text of an error": "connection to server",
                                     "password": there.password, "password of the records": there.airlock.passwords["airlock_controller"]}.items() if text in log]  # fmt: skip
    check("no code, purpose, SQL, text of an error or password is in the controller's log", not found and log.count("taken in") > 5, found)


def run(part):
    """One part of the check, on databases of its own."""
    [controller] = [m for m in MANIFESTS if m["kind"] == "Deployment" and m["metadata"]["name"] == "airlock-controller"]
    [database] = [m for m in MANIFESTS if m["kind"] == "StatefulSet" and m["metadata"]["name"] == "tre-postgres"]
    images = {"hub": controller["spec"]["template"]["spec"]["containers"][0]["image"],
              "postgres": database["spec"]["template"]["spec"]["containers"][0]["image"]}  # fmt: skip
    passwords = {f"TRE_{name}_PASSWORD": secrets.token_hex(32) for name in ("SUPERUSER", "OWNER", "BROKER")}
    try:
        with postgres(images["postgres"], passwords) as tre, airlock_postgres(images["postgres"]) as airlock, \
                tempfile.TemporaryDirectory() as scratch:  # fmt: skip
            there = Installation(tre, airlock, images, scratch)
            try:
                there.start_clients()
                part(there)
            except Exception:
                for name in there.controllers:
                    print(there.log(name), file=sys.stderr)
                raise
            finally:
                there.close()
    except Exception:
        traceback.print_exc()
        failures.append(f"{part.__name__} ended early")


def main():
    # At the same time: most of each is waiting.
    with ThreadPoolExecutor() as pool:
        list(pool.map(run, (rights_and_budget, intake_and_budget, crashes_and_removals)))
    if failures:
        print("FAIL", *failures, sep="\n  ", file=sys.stderr)
        return 1
    print("OK: submissions, their budget, the hub's broker and the controller behave as the contract says.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
