#!/usr/bin/env python3
"""Integration check: what the airlock has in the TRE database, and what the controller does there.

Starts from the TRE database with the airlock off and from the records of unit 2, turns the
airlock on as the chart does, and checks the rights of every role, the budget, the hub's
broker and the controller, with outages and crashes, the loads of the data, and what is left
when it is off again. Runs airlock_run_cases.py for the roles, rows and evidence of a run.
Needs Docker. Contract: docs/tre-airlock.md, units 3 and 4a.
"""
import contextlib
import json
import os
import pathlib
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from unittest import mock

import live_check
import safe
from docker_airlock import airlock_postgres
from docker_postgres import CHART, clean_up, docker, make_readable, postgres, wait_until_ready
from tre_render import AIRLOCK, VALID_VALUES, render

sys.path.insert(0, str(CHART / "files"))
import airlock_evidence  # noqa: E402

CONTRACT = (CHART.parents[1] / "docs" / "tre-airlock.md").read_text()
USERS = ["alice", "bob", "carol", "dave", "erin"]
PURPOSE = "PURPOSE-MARKER counts by year"
CODE = "SELECT 'CODE-MARKER'"
OTHER = "OTHER-MARKER"  # in a submission of somebody else, and in no answer to a session
SUPERUSER = ("psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-h", "/var/run/postgresql", "-U", "postgres")

MANIFESTS, OFF = (render(VALID_VALUES | {"airlock": airlock}) for airlock in (AIRLOCK, {"enabled": False}))

failures = []


def check(what, passed, found=""):
    safe.write(safe.line(what, passed, found))
    failures.extend([] if passed else [what])


# Seconds for airlock_run_cases.py, and for one client of a database. Beyond them the part has failed.
DEADLINE, CLIENT_DEADLINE = 900, 90


def line_of(process, seconds=30):
    """The next line that it writes, or the part of it that came until then."""
    deadline, found = time.monotonic() + seconds, b""
    # Byte by byte from the pipe itself, so that nothing is left in a buffer of Python.
    while not found.endswith(b"\n") and select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
        byte = os.read(process.stdout.fileno(), 1)
        if not byte:
            break
        found += byte
    return safe.Raw(found.decode())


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
        self.controllers, self.controller_logs, self.given_to_sessions = {}, "", set()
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
        done = safe.raw(subprocess.run(["docker", "run", *map(str, self.tre.bootstrap)], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, timeout=CLIENT_DEADLINE))
        return done.returncode, done.stdout

    def replace(self, settings):
        """The pod goes, and what the next one mounts and gets is there."""
        docker("stop", self.tre.name)
        self.tre.settings.write_text(settings)
        manifests = MANIFESTS if "TRE_AIRLOCK=true" in settings.splitlines() else OFF
        configs = {m["metadata"]["name"]: m["data"] for m in manifests if m["kind"] == "ConfigMap"}
        # Both files with rules for logins: that of the trusted ones, and that of what server.sh shuts out during a cleanup.
        for config, name in (("tre-postgres-config", "pg_hba.conf"), ("tre-postgres-scripts", "pg_hba_sessions.conf")):
            (self.tre.files / "postgres" / name).write_text(configs[config][name])

    def turn(self, settings, times=1):
        """What a sync does: the pod is replaced."""
        self.replace(settings)
        for _ in range(times):
            status, output = self.bootstrap()
            if status:
                raise safe.Failed("the bootstrap failed", output)
        self.serve()

    def serve(self):
        docker("start", self.tre.name)
        wait_until_ready(self.tre.name)

    def fails_late(self, settings, name):
        """A start whose last statement in this file fails. Then the server starts all the same, to look at what is left."""
        self.replace(settings)
        file = self.tre.files / "postgres" / name
        text = file.read_text()
        file.write_text(text + "\nSELECT 1 / 0;\n")
        status, output = self.bootstrap()
        file.write_text(text)
        self.serve()
        return status != 0 and "division by zero" in output

    def psql(self, sql, database="tre"):
        """As the superuser, through the socket of the pod."""
        return docker("exec", "-i", self.tre.name, *SUPERUSER, "-d", database, input=sql).strip()

    @contextlib.contextmanager
    def hold(self, sql, begin="BEGIN"):
        """A transaction of the superuser that has said "held" and stays open. `end` sends the rest and returns the answer.

        Whatever happens, it is gone at the end of the block, before anybody waits for a client that it blocks.
        """
        holder = subprocess.Popen(["docker", "exec", "-i", self.tre.name, *SUPERUSER, "-d", "tre"], text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)  # fmt: skip

        def end(rest):
            output, _ = holder.communicate(rest, timeout=30)
            return holder.returncode, safe.Raw(output).strip()

        try:
            holder.stdin.write(f"SET application_name = 'holder'; {begin}; {sql};\n")
            holder.stdin.flush()
            said = line_of(holder)
            if said != "held\n":
                raise safe.Failed("the transaction that should wait said something else", said)
            yield end
        finally:
            if holder.poll() is None:
                # Its client in the container does not end with this one.
                holder.kill()
                self.psql("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE application_name = 'holder'")
            holder.wait(timeout=30)

    def answer(self, sql):
        """(exit status, output) of the superuser's psql."""
        done = safe.raw(subprocess.run(["docker", "exec", "-i", self.tre.name, *SUPERUSER, "-d", "tre"], input=sql, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, timeout=CLIENT_DEADLINE))  # fmt: skip
        return done.returncode, done.stdout.strip()

    def logged(self, pattern):
        """How many lines of the audit log match."""
        return int(docker("exec", self.tre.name, "bash", "-c", f"cat /var/log/tre-audit/* | grep -c '{pattern}' || true"))

    def login(self, role, password, sql, *args, command=("psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"), database="tre", options=""):
        """(exit status, output) of psql with the environment of a session."""
        env = {"PGHOST": "tre-postgres.tre-data.svc.cluster.local", "PGDATABASE": database, "PGUSER": role, "PGPASSWORD": password,
               "PGSSLMODE": "require", "PGCHANNELBINDING": "require", "PGOPTIONS": options}  # fmt: skip
        done = safe.raw(subprocess.run(
            ["docker", "exec", "-i", *(arg for name in env for arg in ("-e", name)), self.desktop, *command, *args],
            env=os.environ | env, input=sql, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, timeout=CLIENT_DEADLINE))  # fmt: skip
        return done.returncode, done.stdout.strip()

    def as_controller(self, sql, **options):
        return self.login("tre_airlock", self.password, sql, **options)

    def as_session(self, session, sql, **options):
        return self.login(session.role, session.password, sql, **options)

    def broker(self, script):
        """Run a script with the hub's own broker, and return its last line as JSON."""
        password = dict(line.split("=", 1) for line in self.off.splitlines())["TRE_BROKER_PASSWORD"]
        done = safe.raw(subprocess.run(["docker", "exec", "-i", "-e", "BROKER", self.hub, "python3", "-B", "-"], input=BROKER + textwrap.indent(script, "    ") + "\nasyncio.run(main())\n",
                              env=os.environ | {"BROKER": password}, text=True, capture_output=True, check=False, timeout=CLIENT_DEADLINE))  # fmt: skip
        if done.returncode:
            raise safe.Failed("the script with the broker failed", done.returncode, done.stderr)
        return json.loads(done.stdout.splitlines()[-1])

    def session(self, user):
        made = Session(*self.broker(f"result = await broker.open_session({user!r})\nprint(json.dumps([result.role, result.password]))"))
        self.given_to_sessions.add(made.password)
        return made

    def last_reset(self):
        """In seconds since 1970. 0: never."""
        return float(self.psql("SELECT last_value / 1e6 FROM airlock.budget_reset_at"))

    def reset_was(self, seconds):
        """Say that the last reset was so many seconds ago, or with None that there was none."""
        self.psql(f"SELECT setval('airlock.budget_reset_at', {'0' if seconds is None else f'((extract(epoch FROM clock_timestamp()) - {seconds}) * 1000000)::bigint'})")

    def left(self):
        """How many inserts are left, by the sequence."""
        last, called = self.psql("SELECT last_value, is_called FROM airlock.submission_budget_seq").split("|")
        return 100 - (int(last) if called == "t" else 0)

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
            if name == "airlock_runs.py":
                assert text.count("REAP_SECONDS = 30\n") == 1
                text = text.replace("REAP_SECONDS = 30\n", "REAP_SECONDS = 1\n")
            if name == "airlock_controller.py":
                assert text.count("PASS_SECONDS = 10\n") == text.count("WATCH_SECONDS = 5\n") == 1
                text = text.replace("PASS_SECONDS = 10\n", f"PASS_SECONDS = {seconds}\n").replace("WATCH_SECONDS = 5\n", "WATCH_SECONDS = 1\n")
            (self.files / name).write_text(text)
        make_readable(self.files.parent)

    def start_controller(self, name="controller", drain="false", restart="always", **env):
        """As the Deployment has it, on the networks of both databases."""
        env = {"AIRLOCK_CONTROLLER_PASSWORD": self.airlock.passwords["airlock_controller"], "TRE_AIRLOCK_PASSWORD": self.password,
               "AIRLOCK_DRAIN": drain, "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1",
               # Nobody listens there. So no run starts: verify_airlock_controller.py has a Kubernetes API.
               "KUBERNETES_SERVICE_HOST": "127.0.0.1", "KUBERNETES_SERVICE_PORT": "1"} | env  # fmt: skip
        container = self.controllers[name] = f"{self.tre.name}-{name}"
        safe.raw(subprocess.run(
            ["docker", "create", "--name", container, "--network", self.tre.network, "--restart", restart, "--user", "1000:1000", "--cap-drop", "ALL",
             "--read-only", "--security-opt", "no-new-privileges", *(arg for key in env for arg in ("-e", key)),
             "-v", f"{self.files}:/etc/airlock-controller:ro", "--entrypoint", "python3", self.images["hub"], "/etc/airlock-controller/airlock_controller.py"],
            env=os.environ | env, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=CLIENT_DEADLINE))  # fmt: skip
        docker("network", "connect", self.airlock.name, container)
        docker("start", container)

    def log(self, name="controller"):
        return docker("logs", self.controllers[name])

    def stop_controller(self, name="controller", how="stop"):
        """`kill` leaves no time for a word to either database."""
        docker(how, self.controllers[name])
        self.controller_logs += self.log(name)
        docker("rm", "-fv", self.controllers.pop(name))

    def pass_ended(self):
        """Wait for two more passes, so that at least one saw what is there now. Each looks for submissions."""
        def seen():
            return int(docker("exec", self.tre.name, "bash", "-c", "cat /var/log/tre-audit/* | grep -c 'FROM airlock.submission ORDER BY' || true"))

        before = seen()
        if not later(lambda: seen() >= before + 2):
            raise safe.Failed("the controller makes no pass")

    def exports(self, where="true"):
        """[requester, state, word, code] of the exports on record, in the order of their receipt."""
        rows = self.airlock.psql(
            "SELECT json_build_array(s.requester, s.state, s.word, convert_from(e.code, 'UTF8')) FROM airlock.export_state s"
            f" JOIN airlock.export e USING (id) WHERE {where} ORDER BY e.at, e.id")  # fmt: skip
        return [json.loads(row) for row in rows.splitlines()]

    # A run

    def logins(self):
        """Every password of both databases, which the bootstraps were given, and of the sessions here."""
        given = dict(line.split("=", 1) for line in self.on.splitlines())
        return {value for name, value in given.items() if name.endswith("_PASSWORD")} | {self.password, *self.airlock.passwords.values()} | self.given_to_sessions

    def tells_no_password(self):
        """In all that the controllers of this part logged. The first two are the ones that each of them had itself."""
        logins, had = self.logins(), {self.airlock.passwords["airlock_controller"], self.password}
        known = sum(password in self.controller_logs for password in logins)
        check(f"none of {len(logins)} passwords is in the log of a controller", not known and len(had) == 2 and had <= logins and len(logins) > len(self.given_to_sessions) + 5, known)

    def seal(self):
        """Close the load that is open, as an operator does."""
        self.psql("SELECT airlock.close_load(max(generation), 'data', '1', 'words 1') FROM airlock.dataset")
        self.turn(self.on)

    def cases(self, part, script="airlock_run_cases.py"):
        """One part of this script, beside the sockets, the audit volume and the processes of the TRE database."""
        name, mark = f"{self.tre.name}-cases", safe.marked()
        for file in {"airlock_run_cases.py", "safe.py", script}:
            shutil.copy(CHART / "tests" / file, self.tre.files)
        make_readable(self.tre.files)
        env = {"AIRLOCK_CONTROLLER_PASSWORD": self.airlock.passwords["airlock_controller"], "TRE_AIRLOCK_PASSWORD": self.password,
               "TRE_BROKER_PASSWORD": dict(line.split("=", 1) for line in self.off.splitlines())["TRE_BROKER_PASSWORD"]} | mark  # fmt: skip
        try:
            safe.raw(subprocess.run(
                ["docker", "create", "--name", name, "--network", self.tre.network, "--pid", f"container:{self.tre.name}", "--user", "999:999",
                 *(arg for key in env for arg in ("-e", key)), "-v", f"{self.tre.socket}:/var/run/postgresql", "-v", f"{self.tre.audit}:/var/log/tre-audit",
                 "-v", f"{self.airlock.volume('run')}:/run/records", "-v", f"{self.tre.files}:/files:ro", "--entrypoint", "python3", self.images["hub"],
                 "-B", f"/files/{script}", part],
                env=os.environ | env, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=CLIENT_DEADLINE))  # fmt: skip
            docker("network", "connect", self.airlock.name, name)
            done = safe.raw(subprocess.run(["docker", "start", "-a", name], text=True, capture_output=True, check=False, timeout=DEADLINE))
        finally:
            clean_up(["rm", "-fv", name])
        lines, good = safe.outcome(f"{script} {part}", done.returncode, done.stdout, done.stderr, mark)
        safe.write(*lines)
        check(f"every case of {script} for {part} passed", good and any(line.startswith("ok ") for line in lines) and not any(line.startswith("FAIL") for line in lines), done.returncode)

    def close(self):
        clean_up(["rm", "-fv", self.hub, self.desktop, *self.controllers.values()])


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
SHIPPED = """tre_airlock|claim|DELETE|f
tre_airlock|claim|SELECT|f
tre_airlock|collection|DELETE|f
tre_airlock|collection|SELECT|f
tre_airlock|dataset|SELECT|f
tre_airlock|output|DELETE|f
tre_airlock|output|SELECT|f
tre_airlock|reset_budget|EXECUTE|f
tre_airlock|run_log|EXECUTE|f
tre_airlock|schema|USAGE|f
tre_airlock|submission|DELETE|f
tre_airlock|submission|SELECT|f
tre_run_writer|collection.files|INSERT|f
tre_run_writer|collection.pod_uid|INSERT|f
tre_run_writer|output.content|INSERT|f
tre_run_writer|output.name|INSERT|f
tre_run_writer|schema|USAGE|f
tre_runner|schema|USAGE|f
tre_runner|start_run|EXECUTE|f
tre_submitter|schema|USAGE|f
tre_submitter|submission.code|INSERT|f
tre_submitter|submission.entrypoint|INSERT|f
tre_submitter|submission.purpose|INSERT|f"""
ROLES = "('tre_airlock', 'tre_log_reader', 'tre_run_writer', 'tre_runner', 'tre_submitter')"
# The same outside of the schema, for the roles of the airlock: functions, settings, databases.
ELSEWHERE = f"""SELECT pg_get_userbyid(a.grantee), o.name, a.privilege_type, a.is_grantable
FROM (SELECT oid::regprocedure::text, proacl FROM pg_proc WHERE pronamespace <> COALESCE(to_regnamespace('airlock'), 0)
  UNION ALL SELECT parname, paracl FROM pg_parameter_acl UNION ALL SELECT datname, datacl FROM pg_database) AS o (name, acl)
CROSS JOIN LATERAL aclexplode(o.acl) a WHERE pg_get_userbyid(a.grantee) IN {ROLES} ORDER BY 1, 2, 3"""
ELSEWHERE_SHIPPED = """tre_airlock|auto_explain.log_analyze|SET|f
tre_airlock|auto_explain.log_format|SET|f
tre_airlock|auto_explain.log_timing|SET|f
tre_airlock|auto_explain.log_verbose|SET|f
tre_airlock|pg_current_logfile()|EXECUTE|f
tre_airlock|pg_ls_tmpdir()|EXECUTE|f
tre_airlock|temp_file_limit|SET|f
tre_airlock|tre|CONNECT|f
tre_log_reader|auto_explain.log_min_duration|SET|f
tre_log_reader|pg_ls_logdir()|EXECUTE|f
tre_log_reader|pg_read_binary_file(text,bigint,bigint,boolean)|EXECUTE|f
tre_run_writer|tre|CONNECT|f"""
# In the whole cluster, what one of these roles owns or has an entry for in its access list. MEMBERS has the memberships.
ENTRIES = f"""SELECT refobjid::regrole::text, classid::regclass::text, deptype, count(*) FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass
AND classid <> 'pg_auth_members'::regclass AND pg_get_userbyid(refobjid) IN {ROLES} GROUP BY 1, 2, 3 ORDER BY 1, 2, 3"""
ENTRIES_SHIPPED = """tre_airlock|pg_class|a|5
tre_airlock|pg_database|a|1
tre_airlock|pg_namespace|a|1
tre_airlock|pg_parameter_acl|a|5
tre_airlock|pg_proc|a|4
tre_log_reader|pg_parameter_acl|a|1
tre_log_reader|pg_proc|a|2
tre_log_reader|pg_proc|o|1
tre_run_writer|pg_class|a|4
tre_run_writer|pg_database|a|1
tre_run_writer|pg_namespace|a|1
tre_runner|pg_namespace|a|1
tre_runner|pg_proc|a|1
tre_submitter|pg_class|a|3
tre_submitter|pg_namespace|a|1"""
ATTRIBUTES = f"""SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolconnlimit, rolpassword IS NOT NULL
FROM pg_authid WHERE rolname IN {ROLES} ORDER BY 1"""
GROUPS = "".join(f"\n{name}|f|f|f|f|f|f|-1|f" for name in ("tre_log_reader", "tre_run_writer", "tre_runner", "tre_submitter"))
MEMBERS = f"""SELECT pg_get_userbyid(roleid), pg_get_userbyid(member), admin_option, inherit_option, set_option FROM pg_auth_members
WHERE pg_get_userbyid(roleid) IN {ROLES} OR pg_get_userbyid(member) IN {ROLES} OR pg_get_userbyid(member) ~ '^tre_[srw]_' ORDER BY 1, 2"""
MEMBERS_SHIPPED = ["pg_read_all_stats|tre_airlock|f|t|t", "pg_signal_backend|tre_airlock|f|t|t", "pg_use_reserved_connections|tre_airlock|f|t|t",
                   "tre_reader|tre_airlock|t|f|f", "tre_run_writer|tre_airlock|t|f|f", "tre_runner|tre_airlock|t|f|f", "tre_submitter|tre_broker|t|f|f"]  # fmt: skip
# The same of unit 3, as its own check had them.
UNIT_3 = {
    GIVEN: """tre_airlock|reset_budget|EXECUTE|f
tre_airlock|schema|USAGE|f
tre_airlock|submission|DELETE|f
tre_airlock|submission|SELECT|f
tre_submitter|schema|USAGE|f
tre_submitter|submission.code|INSERT|f
tre_submitter|submission.entrypoint|INSERT|f
tre_submitter|submission.purpose|INSERT|f""",
    ELSEWHERE: "tre_airlock|tre|CONNECT|f",
    ENTRIES: """tre_airlock|pg_class|a|1
tre_airlock|pg_database|a|1
tre_airlock|pg_namespace|a|1
tre_airlock|pg_proc|a|1
tre_submitter|pg_class|a|3
tre_submitter|pg_namespace|a|1""",
    ATTRIBUTES: "tre_airlock|t|f|f|f|f|f|4|t\ntre_submitter|f|f|f|f|f|f|-1|f",
    MEMBERS: "tre_submitter|tre_broker|t|f|f",
}
# What a role may write, in every schema.
WRITES = """SELECT c.oid::regclass, a.attname, p FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
CROSS JOIN unnest(ARRAY['INSERT', 'UPDATE', 'REFERENCES']) p WHERE c.relkind IN ('r', 'v', 'm', 'p') AND c.relnamespace <> 'pg_catalog'::regnamespace
AND has_column_privilege('%s', c.oid, a.attnum, p) ORDER BY 1, 2, 3"""

INSERT = "INSERT INTO airlock.submission (entrypoint, purpose, code) VALUES ('psql', $p${}$p$, $c${}$c$);"
SPEND = f"BEGIN; INSERT INTO airlock.submission (entrypoint, purpose, code) SELECT 'psql', '{PURPOSE}', 'x' FROM generate_series(1, {{}}); ROLLBACK;"
RESET = "SELECT airlock.reset_budget()"


def refused(what, code, answer):
    status, output = answer
    check(f"refused: {what} ({code})", status != 0 and f"ERROR:  {code}:" in output and OTHER not in output, output or "it was done")


def ended(there, what, session):
    """A start of the server disables the roles of all sessions, before it lets research sessions in again."""
    status, output = there.as_session(session, "SELECT 1")
    check(f"ended: {what}", status != 0 and "is not permitted to log in" in output, output)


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


def a_start_that_fails(there):
    check("a start that fails at the end of turning on", there.fails_late(there.on, "airlock.sql"))
    check("leaves nothing of the airlock", there.psql("SELECT to_regnamespace('airlock'), to_regrole('tre_airlock'), to_regrole('tre_submitter')") == "||")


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
    check(f"{when}: and those outside of it", there.psql(ELSEWHERE) == ELSEWHERE_SHIPPED, there.psql(ELSEWHERE))
    found = there.psql(ENTRIES)
    check(f"{when}: no role has any other, or owns more than the function that reads the log", found == ENTRIES_SHIPPED, found)
    check(f"{when}: tre_airlock can log in, four times at once, and make roles; the others have no attribute",
          there.psql(ATTRIBUTES) == "tre_airlock|t|f|f|t|f|f|4|t" + GROUPS, there.psql(ATTRIBUTES))  # fmt: skip
    found = [line for line in there.psql(MEMBERS).splitlines() if not re.search(r"\btre_[srw]_[0-9a-f]", line)]
    check(f"{when}: tre_airlock may give the three groups of a run and not use them", found == MEMBERS_SHIPPED, found)
    check(f"{when}: the superuser owns all but that function", there.psql(
        "SELECT (SELECT bool_and(relowner = 10) FROM pg_class WHERE relnamespace = 'airlock'::regnamespace),"
        " (SELECT string_agg(proname, ' ') FROM pg_proc WHERE pronamespace = 'airlock'::regnamespace AND proowner <> 10),"
        " (SELECT nspowner = 10 FROM pg_namespace WHERE nspname = 'airlock')") == "t|run_log|t")  # fmt: skip
    found = there.psql("SELECT proname, prosecdef, proisstrict, proconfig FROM pg_proc WHERE pronamespace = 'airlock'::regnamespace ORDER BY 1").splitlines()
    path, quiet = '"search_path=pg_catalog, pg_temp"', "auto_explain.log_min_duration=-1"
    check(f"{when}: every function has a fixed search_path, and those for the operator do not run as their owner", found == [
        f"close_load|f|f|{{{path}}}", f"open_load|f|f|{{{path}}}", f"reset_budget|t|f|{{{path}}}", f"run_log|t|t|{{{path},{quiet}}}", f"start_run|t|f|{{{path},{quiet}}}"], found)  # fmt: skip


def the_tables(there):
    """Word for word: the contract's own SQL, in a database beside it."""
    printed = [sql for title in ("The table", "Why the outputs go through the database", "The data")
               for sql in re.findall(r"^```sql\n(.*?)^```", CONTRACT.split(f"\n### {title}\n")[1].split("\n#")[0], re.S | re.M)]  # fmt: skip
    there.psql("CREATE DATABASE printed", "postgres")
    there.psql("CREATE SCHEMA airlock;\n" + "\n".join(printed), "printed")

    def tables(database):
        dump = docker("exec", there.tre.name, "pg_dump", "-h", "/var/run/postgresql", "-U", "postgres", "--schema-only", "--table=airlock.*", database)
        # Without what the contract says in words: the rights, and the sequence for the time of the last reset.
        blocks = [block for block in re.split(r"\n--\n-- (?=Name: )", dump)[1:] if not re.match(r"Name: .*; Type: ACL;|Name: budget_reset_at;", block)]
        return sorted(line for block in blocks for line in block.splitlines() if line and not re.match(r"--|\\(un)?restrict", line))

    found = set(tables("tre")) ^ set(tables("printed"))
    check(f"the tables are those that the contract prints ({len(printed)} parts)", tables("tre") == tables("printed") and len(tables("tre")) > 90 and len(printed) == 4, found)
    start = [there.psql("SELECT pg_get_functiondef('airlock.start_run'::regproc)", database) for database in ("tre", "printed")]
    check("and so is start_run", start[0] == start[1], start)
    there.psql("DROP DATABASE printed", "postgres")


def the_controllers_login(there):
    status, output = there.as_controller("SELECT ssl, current_user FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
    check("tre_airlock logs in over TLS, with channel binding", (status, output) == (0, "t|tre_airlock"), output)
    status, output = there.as_controller("SELECT 1", database="postgres")
    check("and to no other database", status != 0 and "pg_hba.conf rejects connection" in output, output)
    for what, sql in {
        "insert": INSERT.format(PURPOSE, CODE), "change": "UPDATE airlock.submission SET code = 'x'", "truncate": "TRUNCATE airlock.submission",
        "read the time of the reset": "SELECT * FROM airlock.budget_reset_at", "read the data": "SELECT count(*) FROM cdm.person",
        "create a table": "CREATE TABLE airlock.x (y int)", "create a temporary table": "CREATE TEMP TABLE x (y int)",
        "create a superuser": "CREATE ROLE x SUPERUSER", "act for the session roles": "GRANT tre_submitter TO tre_airlock",
        "change the hub's broker": "ALTER ROLE tre_broker NOLOGIN", "change the login of the loads": "ALTER ROLE tre_owner LOGIN",
        "become a reader": "SET ROLE tre_reader", "make a claim": "INSERT INTO airlock.claim VALUES ('x', gen_random_uuid(), 1, 'psql', 'x')",
        "claim": "SELECT airlock.start_run(gen_random_uuid(), 1, 'psql', 'x')", "write an output": "INSERT INTO airlock.output VALUES ('x', 'x', 'x')",
        "change an output": "UPDATE airlock.output SET content = 'x'", "change a generation": "UPDATE airlock.dataset SET dataset = 'x'",
        "open a load": "SELECT airlock.open_load()", "close one": "SELECT airlock.close_load(1, 'x', 'x', 'x')",
        "read a file": "SELECT pg_read_binary_file('/var/log/tre-audit/x', 0, 1, true)", "list the files of the log": "SELECT pg_ls_logdir()",
        "keep its statements out of the log": "SET auto_explain.log_min_duration = -1",
        "set the budget itself": "SELECT setval('airlock.submission_budget_seq', 1, false)",
        "set the time of the reset": "SELECT setval('airlock.budget_reset_at', 1)",
    }.items():  # fmt: skip
        refused(f"tre_airlock may not {what}", "42501", there.as_controller(sql))


def a_session(there, early):
    """What the right to submit is, and what it is not."""
    ended(there, "a session from before the airlock was on, whose role is in no group of it", early)
    session = there.session("alice")
    expected = [*MEMBERS_SHIPPED, f"tre_reader|{early.role}|f|t|f", f"tre_reader|{session.role}|f|t|f", f"tre_submitter|{session.role}|f|t|f"]
    check("a new session role is a member of both groups, and the broker may give the second and not use it",
          sorted(there.psql(MEMBERS).splitlines()) == sorted(expected), there.psql(MEMBERS))  # fmt: skip
    writes = there.psql(WRITES % session.role)
    check("a session can write three columns of one table, in the whole database", writes == "\n".join(
        f"airlock.submission|{name}|INSERT" for name in ("code", "entrypoint", "purpose")), writes)  # fmt: skip
    status, output = there.as_session(session, INSERT.format(PURPOSE, CODE))
    check("a session submits", status == 0, output)
    found = there.psql(f"SELECT session_role, entrypoint, purpose, code, budget, clock_timestamp() - submitted_at < '1 min' FROM airlock.submission")
    check("and the database says who and when", found == f"{session.role}|psql|{PURPOSE}|{CODE}|1|t", found)
    # Now somebody else's waits as well. No refusal may show it.
    submit(there, there.session("bob"), f"SELECT '{OTHER}'", f"{OTHER} counts by year")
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
        "use the budget up at once": "SELECT setval('airlock.submission_budget_seq', 100)", "read the time of the reset": "SELECT * FROM airlock.budget_reset_at",
        "change the time of the reset": "SELECT setval('airlock.budget_reset_at', 1)", "create a table": "CREATE TABLE airlock.x (y int)",
        **{f"read {table}": f"SELECT * FROM airlock.{table}" for table in ("claim", "collection", "output", "dataset")},
        "claim a run": "SELECT airlock.start_run(gen_random_uuid(), 1, 'psql', 'x')", "write an output": "INSERT INTO airlock.output (name, content) VALUES ('x', 'x')",
        "read the log": f"SELECT airlock.run_log('{'0' * 32}', 'audit-20260101T000000.log', '{'0' * 32}', '{{192.0.2.1}}')",
        "open a load": "SELECT airlock.open_load()", "close one": "SELECT airlock.close_load(1, 'x', 'x', 'x')", "become a run": "SET ROLE tre_runner",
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

    def rights():
        """What the live check of a deployment reads, as the session."""
        status, output = there.as_session(session, live_check.AIRLOCK_RIGHTS)
        return status == 0 and set(json.loads(output or "[]"))

    check("the live check finds exactly these rights", rights() == live_check.SUBMITTER_RIGHTS, rights())
    for right, grant, to in (
        ("submission TRUNCATE", "TRUNCATE ON airlock.submission", "tre_submitter"), ("submission.code UPDATE", "UPDATE (code) ON airlock.submission", session.role),
        ("submission.budget INSERT", "INSERT (budget) ON airlock.submission", "tre_submitter"), ("submission.id SELECT", "SELECT (id) ON airlock.submission", "PUBLIC"),
        ("submission_budget_seq USAGE", "USAGE ON SEQUENCE airlock.submission_budget_seq", "tre_submitter"),
        ("reset_budget EXECUTE", "EXECUTE ON FUNCTION airlock.reset_budget()", "PUBLIC"), ("schema CREATE", "CREATE ON SCHEMA airlock", session.role),
    ):  # fmt: skip
        there.psql(f"GRANT {grant} TO {to}")
        check(f"and one more: {right}", rights() == live_check.SUBMITTER_RIGHTS | {right}, rights())
        there.psql(f"REVOKE {grant} FROM {to}")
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
    def reset():
        return there.as_controller(RESET)[1]

    other = there.session("bob")
    submit(there, other, f"SELECT '{OTHER}'", f"{OTHER} counts by year")
    there.reset_was(None)
    check("the first reset is done", (reset(), there.left()) == ("t", 100), there.left())
    status, output = there.as_session(session, SPEND.format(60))
    check("inserts that are undone count", (status, there.left()) == (0, 40), output)
    refused("a purpose that is too short", "23514", there.as_session(session, INSERT.format("short", "x")))
    check("and counts", there.left() == 39, there.left())
    status, output = there.as_session(session, SPEND.format(39))
    check("a hundred in all go through", status == 0, output)
    refused("the next one, when the budget is used up", "2200H", there.as_session(session, INSERT.format(PURPOSE, "x")))
    refused("and the one after it", "2200H", there.as_session(session, INSERT.format(PURPOSE, "x")))
    check("a second reset within 60 seconds is not done", (reset(), there.left()) == ("f", 0), there.left())
    there.reset_was(57)
    check("also not after 57 seconds", (reset(), there.left()) == ("f", 0), there.left())
    there.reset_was(61)
    check("after 61 seconds it is, and the budget is whole again", (reset(), there.left()) == ("t", 100), there.left())
    check("the time of this reset counts for the next", reset() == "f")
    there.as_session(session, SPEND.format(100))
    there.reset_was(-15)
    check("after the clock was set back, a reset waits until 60 seconds after the last one", (reset(), there.left()) == ("f", 0), there.left())

    there.reset_was(120)
    status, output = there.as_controller(f"BEGIN; {RESET}; ROLLBACK")
    check("a reset that is undone has set the budget back", (status, output, there.left()) == (0, "t", 100), output)
    there.as_session(session, SPEND.format(100))
    check("so it counts, and there is no second one within 60 seconds", (reset(), there.left()) == ("f", 0), there.left())

    for _ in range(3):
        there.psql("SELECT setval('airlock.submission_budget_seq', 99)")
        results = there.broker(f"""
import psycopg2, threading
barrier, results = threading.Barrier(2, timeout=30), []
def submit(user, password):
    try:
        connection = psycopg2.connect(host=broker.host, dbname="tre", user=user, password=password, sslmode="require", channel_binding="require",
                                      connect_timeout=10, options="-c statement_timeout=20000")
        barrier.wait()
        connection.cursor().execute({INSERT.format(PURPOSE, "the last one")!r})
        connection.commit()
        results.append("done")
    except Exception as error:
        barrier.abort()  # The other one waits for nobody then.
        results.append(getattr(error, "pgcode", None) or type(error).__name__)
threads = [threading.Thread(target=submit, args=person, daemon=True) for person in {[(session.role, session.password), (other.role, other.password)]!r}]
[thread.start() for thread in threads]
[thread.join(60) for thread in threads]
print(json.dumps(sorted(results) + ["a session that did not end" for thread in threads if thread.is_alive()]))
""")
        check("of two sessions that want the last attempt, one gets it", results == ["2200H", "done"], results)
    there.psql("TRUNCATE airlock.submission; SELECT setval('airlock.submission_budget_seq', 1, false)")

    # An open transaction of a session, and two resets at once.
    there.reset_was(None)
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

    # The other one takes its time while this one waits, and this one must not go by the time from before that.
    there.reset_was(None)
    with ThreadPoolExecutor() as pool:
        other = pool.submit(there.psql, "BEGIN; SELECT pg_advisory_xact_lock(1); SELECT pg_sleep(4); SELECT setval('airlock.budget_reset_at',"
                            " (extract(epoch FROM clock_timestamp()) * 1000000)::bigint) > 0; COMMIT")  # fmt: skip
        held = later(lambda: there.psql("SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep'") == "1", seconds=3)
        check("a reset that waited for another one sees its time", (held, reset(), other.result().split()) == (True, "f", ["t"]))

    # An operator's lock on the table holds a reset up while it looks at the size. The 60 seconds begin after that.
    there.reset_was(None)
    lock = "LOCK TABLE airlock.submission IN ACCESS EXCLUSIVE MODE; SELECT 'held'"
    # Also when a look fails, the lock goes first: the pool waits for the reset, and that for the lock.
    with ThreadPoolExecutor() as pool, there.hold(lock) as end:
        waiting = pool.submit(lambda: there.as_controller(f"SET statement_timeout = '60s'; {RESET}")[1])
        waits = later(lambda: there.psql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'tre_airlock' AND wait_event_type = 'Lock'") == "1")
        _, free = end("SELECT extract(epoch FROM clock_timestamp()); COMMIT;\n")
        check("a reset that waited for the table has the time after the wait",
              (waits, waiting.result()) == (True, "t") and there.last_reset() >= float(free), (waits, waiting.result(), free, there.last_reset()))  # fmt: skip

    fill = ("INSERT INTO airlock.submission (budget, session_role, entrypoint, purpose, code) OVERRIDING SYSTEM VALUE SELECT 1, 'x', 'psql', repeat('x', 20),"
            " (SELECT string_agg(md5(random()::text), '') FROM generate_series(1, 1000) WHERE i > 0) FROM generate_series(1, {}) i;"
            " SELECT pg_total_relation_size('airlock.submission') / 1048576")  # fmt: skip
    size = int(there.psql(fill.format(1500)))
    there.reset_was(None)
    check(f"with {size} MiB in the table a reset is done", 40 < size < 64 and reset() == "t")
    size = int(there.psql(fill.format(700)))
    there.reset_was(None)
    check(f"with {size} MiB it is not, and keeps no time", size >= 64 and (reset(), there.last_reset()) == ("f", 0))
    there.psql("DELETE FROM airlock.submission")
    check("rows that were removed still count, until their space is free", reset() == "f")
    there.psql("VACUUM airlock.submission")
    check("then it is done again", reset() == "t")
    there.psql("TRUNCATE airlock.submission")
    # Many small rows, until the table with its index is as large as the limit. The table alone is not.
    there.psql("""DO $$ BEGIN WHILE pg_total_relation_size('airlock.submission') < 64 * 1024 * 1024 LOOP
      INSERT INTO airlock.submission (budget, entrypoint, purpose, code) OVERRIDING SYSTEM VALUE SELECT 1, 'psql', repeat('x', 20), 'x' FROM generate_series(1, 5000);
    END LOOP; END $$""")
    size = int(there.psql("SELECT pg_table_size('airlock.submission') / 1048576"))
    there.reset_was(None)
    check(f"the index counts as well: not with {size} MiB in the table and the rest in the index", 40 < size < 64 and reset() == "f")
    there.psql("TRUNCATE airlock.submission")


def restarted(there, session):
    """A restart with the airlock on changes nothing that waits or counts."""
    def state():
        return there.psql("SELECT json_agg(s) FROM airlock.submission s"), there.left(), there.last_reset()

    there.reset_was(30)
    there.psql("SELECT setval('airlock.submission_budget_seq', 1, false)")
    submit(there, session)
    there.as_session(session, SPEND.format(99))
    before = state()
    there.turn(there.on)
    check("after a restart the submission still waits, the budget is still used up and the last reset is the same",
          state() == before and before[1] == 0 and "CODE-MARKER" in before[0], (before, state()))  # fmt: skip
    ended(there, "the session that submitted", session)
    refused("the next insert, of a new session", "2200H", there.as_session(there.session("alice"), INSERT.format(PURPOSE, "x")))
    there.psql("TRUNCATE airlock.submission; SELECT setval('airlock.submission_budget_seq', 1, false)")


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
        raise safe.Failed("a submission is refused", output)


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
    there.stop_controller()
    there.reset_was(None)
    put_back(there, known, "'other'::bytea")
    submit(there, sessions["bob"], "SELECT 'behind it'")
    there.start_controller()
    check("a submission with the id of another one stays, and the one behind it is taken in",
          later(lambda: there.waiting() == 1 and there.exports("s.requester = 'bob'")[-1][3] == "SELECT 'behind it'"), there.log())  # fmt: skip
    there.pass_ended()
    check("the log says so once", there.log().count("stays for an operator") == 1 and there.waiting() == 1, there.log())
    check("the budget is not set back while a row stays", there.last_reset() == 0)
    there.psql("DELETE FROM airlock.submission")
    check("and is when the operator has removed it", later(lambda: there.last_reset() > 0))

    # The last reset was 45 seconds ago, so the wait is a short one.
    there.reset_was(45)
    there.as_session(sessions["alice"], SPEND.format(100))
    there.as_session(sessions["alice"], SPEND.format(1))
    refused("when a session has used the budget up, an insert", "2200H", there.as_session(sessions["dave"], INSERT.format(PURPOSE, "x")))
    check("when 60 seconds have passed it works again", later(lambda: there.as_session(sessions["dave"], INSERT.format(PURPOSE, "x"))[0] == 0, 30))


def the_live_check(there, sessions):
    """Test 3 of live_check.py, whose programs run here with the psql of a session, against the shipped database and controller."""
    session = sessions["erin"]
    shim = there.files.parent / "bin" / "psql"
    shim.parent.mkdir()
    shim.write_text(f'#!/bin/sh\nexec docker exec -i -e PGHOST -e PGDATABASE -e PGUSER -e PGPASSWORD -e PGSSLMODE -e PGCHANNELBINDING {there.desktop} psql "$@"\n')
    shim.chmod(0o755)

    class InDocker(live_check.Session):
        def __init__(self, session):
            self.env = {"PGHOST": "tre-postgres.tre-data.svc.cluster.local", "PGPORT": "5432", "PGDATABASE": "tre", "PGUSER": session.role, "PGPASSWORD": session.password,
                        "PGSSLMODE": "require", "PGCHANNELBINDING": "require", "PATH": f"{shim.parent}:{os.environ['PATH']}"}  # fmt: skip

        def run(self, program, given, timeout=120):
            done = safe.raw(subprocess.run([sys.executable, "-I", "-c", program], input=json.dumps(given), env=os.environ | self.env, text=True, capture_output=True, check=True))
            return json.loads(done.stdout)

    def sleep(seconds):
        there.reset_was(61)
        time.sleep(2)

    all_taken(there)
    exports = there.exports()
    there.as_session(session, SPEND.format(100))  # So that it finds a budget that is used up.
    report, lines = live_check.Report(), []
    report._print = lines.append  # Not by way of sys.stdout, which the parts that run beside this one share.
    deployments = [m for m in MANIFESTS if m["kind"] == "Deployment"]
    with mock.patch.object(live_check, "get", lambda *_: deployments), mock.patch.object(live_check, "time", mock.Mock(sleep=sleep, monotonic=time.monotonic)):
        live_check.check_submission(report, InDocker(session), "tre-live-check-0123")
    check("live test 3 passes, after it waited for the budget", not report.failures and report.passed > 15 and len([line for line in lines if line.startswith("SKIP (inconclusive")]) == 1, lines)
    there.pass_ended()
    check("and has submitted nothing", (there.waiting(), there.exports()) == (0, exports))

    # What the second session could become, and only that one. None of it is a right that it holds, so the first question has nothing of it.
    other, wrong = sessions["bob"], "the other session is in its two groups and in no other role, and can become none"
    reads = "SET ROLE tre_airlock; SELECT count(*) >= 0 FROM airlock.submission"
    for what, options, to, works in (("a role with every submission", "INHERIT FALSE, SET TRUE", other.role, True), ("one through another role", "INHERIT FALSE, SET TRUE", "between", True),
                                     ("one that it can only give itself", "INHERIT FALSE, SET FALSE, ADMIN TRUE", other.role, False),
                                     # tre_airlock may give roles of its own to others, and the question for ADMIN alone finds that. This one has nothing.
                                     ("a role that has nothing", None, "between", False)):  # fmt: skip
        there.psql(f"CREATE ROLE between NOLOGIN; GRANT between TO {other.role} WITH INHERIT FALSE, SET TRUE" if to == "between" else "SELECT 1")
        there.psql(f"GRANT tre_airlock TO {to} WITH {options}" if options else "SELECT 1")
        report, lines, stopped, budget = live_check.Report(), [], False, there.left()
        report._print = lines.append
        try:
            with mock.patch.object(live_check, "get", lambda *_: deployments):
                live_check.check_submission(report, InDocker(session), "tre-live-check-0123", "bob", InDocker(other))
        except live_check.Unsafe:
            stopped = True
        status, _ = there.as_session(other, reads)
        there.psql(f"REVOKE tre_airlock FROM {to}")
        there.psql("DROP ROLE IF EXISTS between")
        check(f"{what} stops live test 3 when only the second session can reach it", stopped and report.failures == report.stops == [wrong] and (status == 0) == works, (safe.Plain(report.failures), status))
        check("after the first session was found right, and before any insert", sum(line.startswith("ok   ") for line in lines) == 6 and there.left() == budget, (len(lines), budget))
    check("and nothing of that is left", there.psql("SELECT count(*) FROM pg_auth_members WHERE roleid = 'tre_airlock'::regrole") == "0" and there.as_session(other, reads)[0] != 0)


def unusual_rows(there, sessions):
    there.start_controller()
    code = "\n".join(["SELECT 'x" + "x" * 190] * 163)
    code += "\n" + "-" * (32768 - len(code) - 1)
    submit(there, sessions["alice"], code, "é" * 1000)
    check("a program of 32768 bytes with a purpose of 2000 goes through as it is",
          all_taken(there) and len(code) == 32768 and there.exports("s.requester = 'alice'") == [["alice", "submitted", None, code]], there.log())  # fmt: skip
    there.stop_controller()

    # Python has no date for the first three. Two are in front of what a session would write.
    row = "INSERT INTO airlock.submission (budget, id, session_role, submitted_at, entrypoint, purpose, code) OVERRIDING SYSTEM VALUE "
    there.psql("".join(f"{row} VALUES (1, DEFAULT, '{sessions['carol'].role}', '{at}', 'psql', '{PURPOSE}', '{at}');"
                       for at in ("10000-01-01 00:00:00+00", "-infinity", "0044-03-15 12:00:00+00 BC", "2026-01-02 03:04:05.678901+00")))  # fmt: skip
    # More than one pass takes, the last two at the same time, and written in the other order.
    there.psql(f"{row} SELECT 1, gen_random_uuid(), 'nobody', '2026-02-01', 'psql', '{PURPOSE}', 'x' FROM generate_series(1, 130)")
    there.psql("".join(f"{row} VALUES (1, '{n}0000000-0000-4000-8000-000000000000', '{sessions['carol'].role}', '2026-02-02', 'psql', '{PURPOSE}', 'last {n}');" for n in (2, 1)))
    there.start_controller()
    check("dates that Python does not have hold nothing up", later(lambda: len(there.exports("s.requester = 'carol'")) >= 4), there.log())
    check("and a hundred and thirty-six rows are gone after two passes", all_taken(there) and there.log().count("not from a session of an allowed user") == 130, there.log())
    found = there.airlock.psql("SELECT convert_from(code, 'UTF8'), submitted_at FROM airlock.export WHERE requester = 'carol' ORDER BY at, id").splitlines()
    check("each with its own time, in the order of the time and then of the id", found == [
        "-infinity|-infinity", "0044-03-15 12:00:00+00 BC|0044-03-15 12:00:00+00 BC", "2026-01-02 03:04:05.678901+00|2026-01-02 03:04:05.678901+00",
        "last 1|2026-02-02 00:00:00+00", "last 2|2026-02-02 00:00:00+00", "10000-01-01 00:00:00+00|10000-01-01 00:00:00+00"], found)  # fmt: skip
    there.stop_controller()


def roles_of_a_run(there, until):
    """Both roles of a run that the records do not know, as tre_airlock makes them. Returns their digits."""
    execution = secrets.token_hex(16)
    status, output = there.as_controller("BEGIN;" + "".join(
        f" CREATE ROLE tre_{kind}_{execution} LOGIN VALID UNTIL '{until}'; GRANT {groups} TO tre_{kind}_{execution};"
        for kind, groups in (("r", "tre_reader, tre_runner"), ("w", "tre_run_writer"))) + " COMMIT")  # fmt: skip
    if status:
        raise safe.Failed("the roles of a run cannot be made", output)
    return execution


def roles_left(there, execution):
    """How many of them there are, and how many can log in."""
    return there.psql(f"SELECT count(*), count(*) FILTER (WHERE rolcanlogin) FROM pg_roles WHERE rolname ~ '^tre_[rw]_{execution}$'")


def just_expired(there):
    return there.psql("SELECT now() - interval '1 min'")


def crash(there, sessions):
    submit(there, sessions["dave"], "SELECT 'crash'")
    # Somebody holds the row, so that the controller cannot delete it.
    with there.hold("SELECT 'held' FROM airlock.submission FOR UPDATE") as end:
        there.start_controller()
        check("the export is on record before the row goes", later(lambda: len(there.exports("s.requester = 'dave'")) == 1) and there.waiting() == 1)
        export = newest(there, "dave")
        there.stop_controller(how="kill")
        # The server would still carry out the statement that it has. With its node, that is gone as well.
        there.psql("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = 'tre_airlock'")
        end("ROLLBACK;\n")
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
    there.stop_controller()
    late, old, goes_on = (roles_of_a_run(there, until) for until in (just_expired(there), "2020-01-01", "2100-01-01"))
    there.start_controller()
    done = later(lambda: (roles_left(there, late), roles_left(there, old)) == ("2|0", "0|0"), 15)
    check("a controller that starts without the records closes and drops what is past its deadline", done, (roles_left(there, late), roles_left(there, old), there.log()))
    check("and leaves other runs and the submissions", (roles_left(there, goes_on), there.waiting()) == ("2|2", 1), (roles_left(there, goes_on), there.log()))
    there.airlock.start()
    check("when they are back, it goes on", all_taken(there) and there.exports("s.requester = 'dave'")[-1][3] == "SELECT 'outage'", there.log())
    docker("stop", there.tre.name)
    time.sleep(2)
    there.serve()
    ended(there, "each session, by a restart of the TRE database", sessions["dave"])
    sessions.update({user: there.session(user) for user in USERS})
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
    # The first one keeps its connection and the lock, and does nothing any more.
    docker("pause", there.controllers["controller"])
    late, old, goes_on = (roles_of_a_run(there, until) for until in (just_expired(there), "2020-01-01", "2100-01-01"))
    there.psql(f"INSERT INTO airlock.output VALUES ('tre_w_{goes_on}', 'x', 'x')")
    submit(there, sessions["dave"], "SELECT 'nobody'")
    done = later(lambda: (roles_left(there, late), roles_left(there, old)) == ("2|0", "0|0"), 15)
    check("without the lock, it still closes and drops what is past its deadline", done, (roles_left(there, late), roles_left(there, old), there.log("second")))
    time.sleep(3)
    found = roles_left(there, goes_on), there.psql(f"SELECT count(*) FROM airlock.output WHERE writer_role = 'tre_w_{goes_on}'"), there.waiting()
    check("it takes nothing in, and leaves to the other one what only the records can tell", found == ("2|2", "1", 1), found)
    docker("unpause", there.controllers["controller"])
    check("which sweeps when it goes on", later(lambda: roles_left(there, goes_on) == "2|0") and all_taken(there), there.log())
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
    there.reset_was(None)
    submit(there, sessions["alice"], "SELECT 'drain'")
    there.configure(MANIFESTS, users=["alice", "dave"])
    there.start_controller(drain="true")
    check("while the airlock drains, what waits of a person who was removed still fails",
          later(lambda: there.exports("s.requester = 'erin'")[-1][1:3] == ["failed", "system"]), there.log())  # fmt: skip
    time.sleep(3)
    check("but nothing is taken in, dropped or set back", (there.waiting(), there.last_reset()) == (1, 0))
    there.stop_controller()
    there.start_controller()
    check("afterwards it is taken in", all_taken(there) and there.exports("s.requester = 'alice'")[-1][3] == "SELECT 'drain'", there.log())


def turned_off_and_on(there):
    session = there.session("alice")
    submit(there, session)
    records = there.airlock.psql("SELECT count(*) FROM airlock.export")
    # A run that nobody ended: whoever skipped the draining.
    status, output = there.as_controller("BEGIN; CREATE ROLE tre_r_0 LOGIN; GRANT tre_reader, tre_runner TO tre_r_0; ALTER ROLE tre_r_0 SET auto_explain.log_format = 'json';"
                                         " CREATE ROLE tre_w_0 LOGIN; GRANT tre_run_writer TO tre_w_0; COMMIT")  # fmt: skip
    check("tre_airlock makes the roles of a run", status == 0, output)
    there.psql("INSERT INTO airlock.claim VALUES ('tre_r_0', gen_random_uuid(), 1, 'psql', 'x'); INSERT INTO airlock.output VALUES ('tre_w_0', 'x', 'x');"
               " INSERT INTO airlock.collection VALUES ('tre_w_0', gen_random_uuid(), 1); ALTER DEFAULT PRIVILEGES FOR ROLE tre_r_0 GRANT SELECT ON TABLES TO PUBLIC;"
               " SELECT airlock.close_load(1, 'data', '1', 'words 1')")  # fmt: skip
    check("a start that fails at the end of turning off", there.fails_late(there.off, "airlock_off.sql"))
    check("leaves the submission, the run and the load", there.waiting() == 1 and there.psql(RUN_ROWS) == "1|1|1|2" and there.psql(LOADS) == "1|data||f", there.psql(LOADS))
    rights(there, "after that")
    check("and the session's right to submit", f"tre_submitter|{session.role}" in there.psql(MEMBERS), there.psql(MEMBERS))
    for when in ("off", "off, after one more start"):
        there.turn(there.off)
        check(f"{when}: a submission that was not taken in is deleted", there.waiting() == 0)
        check(f"{when}: no run has a role or a row", there.psql(RUN_ROWS) == "0|0|0|0", there.psql(RUN_ROWS))
        check(f"{when}: the load that was closed is sealed, one is open, and tre_owner has its login", re.fullmatch(r"1\|data\|synthetic-and-open-only\|t\n\d+\|\|\|t", there.psql(LOADS)), there.psql(LOADS))
        found = there.psql(GIVEN) + there.psql(ELSEWHERE) + there.psql(ENTRIES)
        check(f"{when}: no role has a right in the schema or an entry elsewhere", found == "", found)
        found = there.psql(ATTRIBUTES)
        check(f"{when}: tre_airlock has neither login nor password", found == "tre_airlock|f|f|f|f|f|f|4|f" + GROUPS, found)
        found = [line for line in there.psql(MEMBERS).splitlines() if not line.startswith("tre_reader|tre_s_")]
        check(f"{when}: nobody is a member of a group of the airlock or can give one, and tre_airlock is in none", found == [], found)
        status, output = there.as_controller("SELECT 1")
        check(f"{when}: the controller is refused", status != 0 and "pg_hba.conf rejects connection" in output, output)
        ended(there, f"{when}: a session that had the right to submit", session)
        late = there.session("bob")
        refused(f"{when}: a submission from a new session", "42501", there.as_session(late, INSERT.format(PURPOSE, CODE)))
        status, output = there.as_session(late, "SELECT count(*) > 0 FROM cdm.person")
        check(f"{when}: which reads the data", (status, output) == (0, "t"), output)
    check("off: the records are as before", there.airlock.psql("SELECT count(*) FROM airlock.export") == records)

    # With the roles and the schema that stayed.
    there.turn(there.on)
    rights(there, "on again")
    check("on again: the load is open until it is closed", re.search(r"\n\d+\|\|\|t$", there.psql(LOADS)), there.psql(LOADS))
    status, output = there.as_controller("SELECT count(*) FROM airlock.submission")
    check("on again: the controller logs in and reads", (status, output) == (0, "0"), output)
    for person, earlier in (("alice", session), ("bob", late)):
        ended(there, f"on again: the earlier session of {person}", earlier)
    submit(there, there.session("carol"))
    check("on again: one from a session that starts now waits", there.waiting() == 1)
    # A restored database can have the schema without the roles, or the roles without the schema.
    there.turn(there.off)
    there.psql("DROP ROLE tre_airlock, tre_submitter, tre_runner, tre_run_writer, tre_log_reader")
    there.turn(there.off)
    there.turn(there.on)
    rights(there, "on again, without the roles")
    there.psql("DROP SCHEMA airlock CASCADE")
    there.turn(there.off)
    check("off: also without the schema", "tre_submitter" not in there.psql(MEMBERS))
    there.turn(there.on)
    submit(there, there.session("alice"))
    check("on again, without the schema: a new session submits", there.waiting() == 1)
    # What the unit before this one left.
    there.psql("DROP TABLE airlock.claim, airlock.collection, airlock.output, airlock.dataset; DROP FUNCTION airlock.open_load, airlock.close_load, airlock.start_run, airlock.run_log;"
               " DROP OWNED BY tre_runner, tre_run_writer, tre_log_reader; DROP ROLE tre_runner, tre_run_writer, tre_log_reader;"
               " REVOKE pg_signal_backend, pg_read_all_stats, pg_use_reserved_connections, tre_reader FROM tre_airlock; ALTER ROLE tre_airlock NOCREATEROLE;"
               " REVOKE EXECUTE ON FUNCTION pg_ls_tmpdir(), pg_current_logfile() FROM tre_airlock; REVOKE SET ON PARAMETER temp_file_limit, auto_explain.log_format,"
               " auto_explain.log_verbose, auto_explain.log_analyze, auto_explain.log_timing FROM tre_airlock; ALTER ROLE tre_owner LOGIN")  # fmt: skip
    for query, before in UNIT_3.items():
        found = "\n".join(line for line in there.psql(query).splitlines() if not line.startswith("tre_reader|tre_s_") and not re.match(r"tre_submitter\|tre_s_", line))
        check("the rights are again those that the unit before gave", found == before, found)
    there.turn(there.on)
    rights(there, "from the unit before")
    check("the submission that waited is still there, and a load is open", (there.waiting(), there.psql(LOADS)) == (1, "1|||t"), there.psql(LOADS))


# Of the generations: number, name, class, and whether tre_owner can log in.
LOADS = """SELECT generation, dataset, data_classification, (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'tre_owner') FROM airlock.dataset ORDER BY generation"""
RUN_ROWS = """SELECT (SELECT count(*) FROM airlock.claim), (SELECT count(*) FROM airlock.collection), (SELECT count(*) FROM airlock.output),
(SELECT count(*) FROM pg_roles WHERE rolname ~ '^tre_[rw]_')"""
OPEN_LOAD = "SELECT airlock.open_load()"


def loads(there):
    """What an operator does to load data, and what a run may start on."""
    owner = dict(line.split("=", 1) for line in there.off.splitlines())["TRE_OWNER_PASSWORD"]
    check("a start that fails while turning on", there.fails_late(there.on, "airlock.sql"))
    status, output = there.login("tre_owner", owner, "SELECT 1")
    check("leaves tre_owner its login", status == 0, output)
    there.turn(there.on)

    def names(number, *values):
        return there.answer(f"SELECT airlock.close_load({number}, {', '.join('NULL' if value is None else repr(value) for value in values)})")

    def claim(generation, psql=there.answer):
        # As the superuser, who runs the same function. The row goes again.
        return psql(f"BEGIN; SELECT airlock.start_run(gen_random_uuid(), {generation}, 'psql', 'x'); ROLLBACK")

    def logs_in():
        return there.login("tre_owner", owner, "SELECT 1")[0] == 0

    def state():
        return there.psql(LOADS), logs_in()

    check("data from before, here an older fixture: a load is open, and tre_owner can log in", state() == ("1|||t", True), state())
    refused("a claim while the first load is open", "P0001", claim(1))
    refused("a second open", "23505", there.answer(OPEN_LOAD))
    for what, answer in (
        ("a close without a name", names(1, None, "1", "1")), ("a close without a version", names(1, "d", None, "1")), ("a close without a vocabulary", names(1, "d", "1", None)),
        ("a close with an empty name", names(1, "", "1", "1")), ("a close with an empty version", names(1, "d", "", "1")), ("a close with an empty vocabulary", names(1, "d", "1", "")),
        ("a close of another number", names(2, "d", "1", "1")), ("a close of no number", names("NULL", "d", "1", "1")),
    ):  # fmt: skip
        refused(what, "P0001", answer)
    there.turn(there.on)
    check("a restart in the middle of a load changes nothing", state() == ("1|||t", True), state())

    # A connection that is open over the close, and one that was let in and has not appeared yet.
    write = "INSERT INTO cdm.tre_metadata VALUES ('{}', 'x')"
    there.psql("GRANT INSERT ON cdm.tre_metadata TO tre_owner")
    with ThreadPoolExecutor() as pool:
        held = pool.submit(there.login, "tre_owner", owner, f"{write.format('held')};\nBEGIN; {write.format('not committed')}; SELECT pg_sleep(80)")
        slow = pool.submit(there.login, "tre_owner", owner, write.format("late"), options="-c post_auth_delay=15")
        ready = later(lambda: there.psql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'tre_owner' AND wait_event = 'PgSleep'") == "1"
                      and there.logged("connection authorized: user=tre_owner") - there.logged("disconnection: .*user=tre_owner") == 2)  # fmt: skip
        status, output = names(1, "first", "1", "words 1")
        closed_at = there.psql("SELECT clock_timestamp()")
        check("a close with all names", (ready, status) == (True, 0), (ready, output))
        check("new logins of tre_owner are refused, and the load is not sealed yet", state() == ("1|first||f", False), state())
        refused("a claim before the seal", "P0001", claim(1))
        refused("a repeated close", "P0001", names(1, "other", "1", "words 1"))
        refused("an open before the seal", "23505", there.answer(OPEN_LOAD))
        check("a login that was let in before the close still writes, which is why the restart comes", slow.result()[0] == 0, slow.result())
        check("and it did so after the close", there.psql(f"SELECT updated_at > '{closed_at}' FROM cdm.tre_metadata WHERE key = 'late'") == "t")
        there.turn(there.on)
        status, output = held.result()
        check("the restart ends the writer", status != 0 and "terminating connection due to administrator command" in output, output)
    check("and seals what was closed, with the class of the chart", state() == ("1|first|synthetic-and-open-only|f", False), state())
    found = there.psql("SELECT string_agg(key, ' ' ORDER BY key) FROM cdm.tre_metadata WHERE value = 'x'")
    check("with all that was written before it, and nothing after", found == "held late", found)
    refused("a late close", "P0001", names(1, "other", "1", "words 1"))
    check("now a claim is good", claim(1)[0] == 0, claim(1))
    refused("one for another generation is not", "P0001", claim(2))
    there.turn(there.on)
    check("one more restart changes nothing", state() == ("1|first|synthetic-and-open-only|f", False), state())

    # Beside each other, in both orders, and with an open that is undone.
    def beside(first, second, end):
        """Hold one transaction open, start the other, and see it wait or end. Returns (it waited, its answer)."""
        with ThreadPoolExecutor() as pool, there.hold(first) as finish:
            other = pool.submit(second)
            waits = later(lambda: other.done() or there.psql("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'") == "1", 20)
            waits = waits and not other.done()
            status, output = finish(end)
            check("the first of the two ends well", status == 0, output)
            return waits, other.result()

    def undone():
        """As if the load that is open had never been opened, but for its number."""
        there.psql("DELETE FROM airlock.dataset WHERE sealed_at IS NULL; ALTER ROLE tre_owner NOLOGIN")

    held = "SELECT 'held' FROM airlock.start_run(gen_random_uuid(), 1, 'psql', 'x')"
    opened = "DO $$ BEGIN PERFORM airlock.open_load(); END $$; SELECT 'held'"
    waits, (status, output) = beside(held, lambda: there.answer("BEGIN; SELECT airlock.open_load(); ROLLBACK"), "ROLLBACK;\n")
    check("an open waits for a claim, and is then done", (waits, status) == (True, 0), output)
    waits, (status, output) = beside(opened, lambda: claim(1), "ROLLBACK;\n")
    check("a claim waits for an open, and is good when that is undone", (waits, status) == (True, 0), output)
    # With a snapshot from before the open, the claim would not see it. So it takes no such snapshot.
    start = "SELECT airlock.start_run(gen_random_uuid(), 1, 'psql', 'x'); COMMIT;\n"
    for level in ("REPEATABLE READ", "SERIALIZABLE", "READ UNCOMMITTED"):
        begin, needs = f"BEGIN ISOLATION LEVEL {level}", "a claim needs the isolation level read committed"
        answer = there.answer(f"{begin}; {start}")
        refused(f"a claim under {level} that comes before an open", "P0001", answer)
        check("for its level", needs in answer[1], answer)
        _, answer = beside(opened, lambda: there.answer(f"{begin}; {start}"), "COMMIT;\n")
        refused("one that comes during an open that is then committed", "P0001", answer)
        check("for its level", needs in answer[1], answer)
        undone()
        with there.hold("SELECT 'held'", begin) as finish:
            status, output = there.answer(OPEN_LOAD)
            check("an open while such a transaction has its snapshot", status == 0, output)
            answer = finish(start)
        refused("the claim of that transaction", "P0001", answer)
        check("for its level", needs in answer[1], answer)
        undone()
        check("and none of these is there", there.psql("SELECT count(*) FROM airlock.claim") == "0")
    waits, answer = beside(opened, lambda: claim(1), "COMMIT;\n")
    refused("a claim that waited for an open that is committed", "P0001", answer)
    check("it did wait, and the data has changed", waits and "the data has changed" in answer[1], (waits, answer))
    number = int(there.psql("SELECT max(generation) FROM airlock.dataset"))
    check("an open gives tre_owner its login, and a refused or undone one uses a number up", number > 2 and logs_in() and there.psql(LOADS).endswith(f"\n{number}|||t"), there.psql(LOADS))
    [commands] = re.findall(r"^```bash\n(tre_psql -Atc .*?)^```", CONTRACT.split("\n### Load data\n")[1], re.S | re.M)
    first, close = (re.search(rf'^tre_psql (?:-Atc|-c) "({start}.*?)"', commands, re.M)[1] for start in ("SELECT generation", "SELECT airlock.close_load"))
    check("the first command of the contract prints the number of the open load", there.psql(first) == str(number), there.psql(first))
    for name, value in {"<number>": str(number), "<dataset>": "it is second", "<version>": "2", "<vocabulary version>": "words 2"}.items():
        close = close.replace(name, value)
    there.psql(close)
    # Another class, as when its value changes.
    changed = there.on.replace("TRE_DATA_CLASSIFICATION=synthetic-and-open-only", "TRE_DATA_CLASSIFICATION=another-class")
    there.turn(changed)
    check("a load gets the class of the start that seals it, and an older one keeps its own",
          there.psql(LOADS) == f"1|first|synthetic-and-open-only|f\n{number}|it is second|another-class|f", there.psql(LOADS))  # fmt: skip
    check("the newest is the one that counts", claim(number)[0] == 0 and claim(1)[0] != 0)
    status, output = there.as_controller("SELECT max(generation) FROM airlock.dataset")
    check("and with that class the controller still logs in", (status, output) == (0, str(number)), output)
    there.psql("BEGIN; CREATE ROLE tre_w_0 LOGIN PASSWORD 'x'; GRANT tre_run_writer TO tre_w_0; COMMIT")
    status, output = there.login("tre_w_0", "x", "SELECT 1")
    check("and so does a writer", (status, output) == (0, "1"), output)
    there.psql("DROP ROLE tre_w_0")

    # The first generation, in a database without a CDM. Then the fixture beside a load that is open.
    empty = "DROP SCHEMA cdm, vocab, airlock CASCADE"
    there.psql(empty)
    there.turn(there.on.replace("TRE_TEST_FIXTURE=true", "TRE_TEST_FIXTURE=false"))
    check("without the fixture, a load is open at the first start", state() == ("1|||t", True), state())
    there.turn(there.on)
    check("the fixture that comes while a load is open is a part of that load",
          there.psql("SELECT count(*) > 0 FROM cdm.person") == "t" and state() == ("1|||t", True), state())  # fmt: skip
    # A fixture beside other data, at the first start with the airlock and later. Nobody can say what that data is but an operator.
    has_fixture = "SELECT count(*) > 0 FROM cdm.person"
    for what, other in (("a table", "CREATE TABLE cdm.measurement AS SELECT 1 AS measurement_id"), ("a table of the vocabulary", "CREATE TABLE vocab.source AS SELECT 1 AS id"),
                        ("a view", "CREATE VIEW cdm.report AS SELECT 1 AS n")):  # fmt: skip
        there.psql(f"{empty}; CREATE SCHEMA cdm; CREATE SCHEMA vocab; {other}")
        there.turn(there.on)
        check(f"a fixture beside {what} from before leaves a load open", there.psql(has_fixture) == "t" and state() == ("1|||t", True), state())
        refused("a claim on that", "P0001", claim(1))
    # The bootstrap's own table is no data, but one in its place is, and so is what somebody added to its own.
    own_table = f"{empty}; CREATE SCHEMA cdm; CREATE SCHEMA vocab; CREATE TABLE cdm.tre_metadata (key text PRIMARY KEY, value text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())"
    before = there.off.replace("TRE_TEST_FIXTURE=true", "TRE_TEST_FIXTURE=false")
    there.psql(empty)
    there.turn(before)
    replaced = f"DROP TABLE cdm.tre_metadata; {own_table.rsplit('; ', 1)[1]}; INSERT INTO cdm.tre_metadata VALUES ('source', 'a loader wrote this')"
    status, output = there.login("tre_owner", owner, replaced)
    check("before the airlock, a loader puts a table of its own in the place of tre_metadata", status == 0, output)
    check("a first start with the airlock that fails", there.fails_late(there.on, "airlock.sql"))
    there.turn(there.on)
    kept = there.psql("SELECT pg_get_userbyid(relowner), (SELECT string_agg(key, ' ' ORDER BY key) FROM cdm.tre_metadata) FROM pg_class WHERE oid = 'cdm.tre_metadata'::regclass")
    check("the next one keeps that table", kept == "tre_owner|data_classification source test_fixture", kept)
    check("and leaves a load open beside it", there.psql(has_fixture) == "t" and state() == ("1|||t", True), state())
    refused("a claim on that", "P0001", claim(1))
    for what, other in (("with another owner", "ALTER TABLE cdm.tre_metadata OWNER TO tre_owner"), ("with a row more", "INSERT INTO cdm.tre_metadata VALUES ('source', 'x')"),
                        ("with a column more", "ALTER TABLE cdm.tre_metadata ADD source text"), ("with a column of another type", "ALTER TABLE cdm.tre_metadata ALTER value TYPE varchar"),
                        # Each with the two keys of the bootstrap at the most.
                        ("with a child elsewhere", "CREATE TABLE public.child () INHERITS (cdm.tre_metadata); INSERT INTO public.child VALUES ('test_fixture', 'x')"),
                        ("with a rule", "CREATE RULE keep AS ON DELETE TO cdm.tre_metadata DO INSTEAD NOTHING"),
                        ("with a trigger", "CREATE OR REPLACE FUNCTION public.keep() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN OLD; END';"
                         " INSERT INTO cdm.tre_metadata VALUES ('test_fixture', 'x'); CREATE TRIGGER keep BEFORE UPDATE ON cdm.tre_metadata FOR EACH ROW EXECUTE FUNCTION public.keep()")):  # fmt: skip
        there.psql(f"{own_table}; {other}")
        there.turn(there.on)
        check(f"a fixture beside a tre_metadata {what} leaves a load open", there.psql(has_fixture) == "t" and state() == ("1|||t", True), state())
    there.seal()
    check("until an operator closes it", state() == ("1|data|synthetic-and-open-only|f", False) and claim(1)[0] == 0, state())
    there.psql("DROP SCHEMA cdm, vocab CASCADE; CREATE SCHEMA cdm; CREATE SCHEMA vocab; CREATE TABLE cdm.measurement AS SELECT 1 AS measurement_id")
    there.turn(there.on)
    check("one that comes after a generation that was sealed opens the next one", there.psql(has_fixture) == "t" and state() == ("1|data|synthetic-and-open-only|t\n2|||t", True), state())
    refused("a claim on the older one", "P0001", claim(1))
    there.psql(empty)
    there.turn(before)
    there.turn(there.on)
    check("the table that the bootstrap made at an earlier start is no other data", state() == ("1|generated-fixture|synthetic-and-open-only|f", False), state())
    there.psql(empty)
    check("a start that fails after the fixture", there.fails_late(there.on, "airlock.sql"))
    check("leaves neither the fixture nor a generation", there.psql("SELECT to_regclass('cdm.person'), to_regnamespace('airlock')") == "|")
    there.turn(there.on)
    check("the bootstrap seals the fixture that it makes itself, and tre_owner cannot log in",
          state() == ("1|generated-fixture|synthetic-and-open-only|f", False) and claim(1)[0] == 0, state())  # fmt: skip
    there.turn(there.on)
    check("once", state() == ("1|generated-fixture|synthetic-and-open-only|f", False), state())
    check("a start that fails while no load is open", there.fails_late(there.on, "airlock.sql"))
    owner_logs_in = there.psql("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'tre_owner'")
    check("does not give tre_owner its login", owner_logs_in == "f", owner_logs_in)


def a_restart_in_the_evidence(there):
    """A start of the server between the marks of a run."""
    execution, mark = secrets.token_hex(16), secrets.token_hex(16)
    file = there.as_controller("SELECT pg_current_logfile()")[1].rsplit("/", 1)[-1]
    there.as_controller(f"SELECT 'airlock begin {execution}'")
    docker("stop", there.tre.name)
    there.serve()
    there.as_controller(f"SELECT 'airlock end {execution} {mark}'")
    status, output = later(lambda: (answer := there.as_controller(f"SELECT airlock.run_log('{execution}', '{file}', '{mark}', '{{192.0.2.1}}')")) and "P0002" not in answer[1] and answer)
    check("evidence with a restart of the server between the marks is refused", status != 0 and "run_log: the server started or recovered" in output, output)


def with_psql(there):
    """What psql really sends for the statements that the contract names."""
    def evidence(script):
        """The log of a run of this program, whose pod is the container of a session, and the judgement of it."""
        there.files.mkdir(exist_ok=True)
        execution, pod = secrets.token_hex(16), str(uuid.uuid4())
        password = secrets.token_hex(16)
        there.as_controller(f"BEGIN; CREATE ROLE tre_r_{execution} LOGIN PASSWORD '{password}'; GRANT tre_reader, tre_runner TO tre_r_{execution};"
                            + "".join(f" ALTER ROLE tre_r_{execution} SET auto_explain.{setting};" for setting in ("log_format = 'json'", "log_verbose = on", "log_timing = off", "log_analyze = on"))
                            + f" CREATE ROLE tre_w_{execution} LOGIN PASSWORD '{password}'; GRANT tre_run_writer TO tre_w_{execution}; COMMIT")  # fmt: skip
        file = there.as_controller("SELECT pg_current_logfile()")[1].rsplit("/", 1)[-1]
        there.as_controller(f"SELECT 'airlock begin {execution}'")
        # The launcher's own command, and the four statements of the collector.
        [launch] = re.findall(r"^PGOPTIONS= (psql .*)$", CONTRACT, re.M)
        generation = there.psql("SELECT max(generation) FROM airlock.dataset")
        given = f"export TRE_POD_UID={pod} TRE_GENERATION={generation} TRE_ENTRYPOINT=psql hash='{'0' * 64}  -'; "
        for role, command, sent in (
            ("r", f"set -e; cd $(mktemp -d); {given}{launch}; cat > code; psql -X -v ON_ERROR_STOP=1 -f code", script),
            ("w", f"psql -Xq -v ON_ERROR_STOP=1 -c BEGIN -c \"INSERT INTO airlock.collection (pod_uid, files) VALUES ('{pod}', 1)\""
                  " -c 'COPY airlock.output (name, content) FROM STDIN' -c COMMIT", "a.csv\tx\n"),
        ):  # fmt: skip
            status, output = there.login(f"tre_{role}_{execution}", password, sent, command=("bash", "-c", command))
            if status:
                raise safe.Failed(f"the program of the {role} ended with {status}", output)
        address = there.as_controller("SELECT host(client_addr) FROM pg_stat_activity WHERE pid = pg_backend_pid()")[1]

        def complete():
            # A new mark each time: what is written after a mark is not in the evidence that ends with it.
            mark = secrets.token_hex(16)
            there.as_controller(f"SELECT 'airlock end {execution} {mark}'")
            status, output = there.as_controller(f"SELECT airlock.run_log('{execution}', '{file}', '{mark}', '{{192.0.2.1}}')")
            return status == 0 and output.count("LOG:  disconnection") == output.count("LOG:  connection authorized") == 3 and output

        found = later(complete)
        if not found:
            raise safe.Failed("the evidence of the run is not complete in the log")
        try:
            return found, airlock_evidence.judge(f"{found}\n".encode(), execution, [address], pod)
        except airlock_evidence.Refused as refusal:
            return found, f"refused: {refusal}"

    program = "\\copy (SELECT person_id FROM cdm.person LIMIT 3) to 'a.csv' csv header\nSELECT 1 AS x; SELECT 2;\n\\o b.csv\nTABLE vocab.concept;\n"
    _, found = evidence(program)
    check("a psql program with \\copy ( query ) and \\o passes, one statement at a time", isinstance(found, list) and [(s.text, s.rows) for s in found] == [
        ("COPY  ( SELECT person_id FROM cdm.person LIMIT 3 ) TO STDOUT csv header", 3), ("SELECT 1 AS x;", 1), ("SELECT 2;", 1), ("TABLE vocab.concept;", 20)], found)  # fmt: skip
    # The program, a record that psql made of it, and why that fails.
    for what, (program, sent, reason) in {
        "\\bind": ("SELECT $1 \\bind 1 \\g\n", "execute <unnamed>: SELECT $1", "a record is not supported"),
        "\\copy of a table": ("\\copy cdm.person to 'a.csv'\n", "statement: COPY  cdm.person TO STDOUT", "a statement is not supported"),
        "two statements with \\;": ("SELECT 1\\; SELECT 2;\n", "statement: SELECT 1; SELECT 2;", "a message has more than one statement"),
        "a cursor of psql": ("\\set FETCH_COUNT 10\nSELECT * FROM cdm.person;\n", "statement: DECLARE _psql_cursor", "a statement is not supported"),
    }.items():  # fmt: skip
        log, found = evidence(program)
        check(f"psql sends {what} as expected", f"LOG:  {sent}" in log, log)
        check("and it is refused for that", found == f"refused: {reason}", found)
    # Reads only the catalog, with plans.
    log, found = evidence("\\d cdm.person\n")
    check("a psql program with \\d passes", "FROM pg_catalog.pg_class c" in log and isinstance(found, list) and len(found) > 3, found)


def rights_and_budget(there):
    early = before_the_airlock(there)
    a_start_that_fails(there)
    weak_passwords(there)
    there.turn(there.on, times=2)
    rights(there, "with the airlock on")
    the_tables(there)
    the_controllers_login(there)
    session = a_session(there, early)
    from_the_contract(there, session)
    budget(there, session)
    restarted(there, session)
    roles_end(there, early)


def off_and_on(there):
    there.turn(there.on)
    turned_off_and_on(there)


def intake_and_budget(there):
    with_a_controller(there, intake, the_live_check)


def crashes_and_removals(there):
    with_a_controller(there, unusual_rows, crash, outages, recovery, second_controller, removed_users, drained)


def with_a_controller(there, *checks):
    there.turn(there.on)
    there.configure(MANIFESTS)
    sessions = {user: there.session(user) for user in USERS}
    for step in checks:
        step(there, sessions)
    there.stop_controller()
    log = there.controller_logs
    found = [name for name, text in {"code": "CODE-MARKER", "purpose": "PURPOSE-MARKER", "SQL": "SELECT", "text of an error": "connection to server"}.items() if text in log]
    check("no code, purpose, SQL or text of an error is in the controller's log", not found and log.count("taken in") > 5, found)


def run(part):
    """One part of the check, on databases of its own."""
    [controller] = [m for m in MANIFESTS if m["kind"] == "Deployment" and m["metadata"]["name"] == "airlock-controller"]
    [database] = [m for m in MANIFESTS if m["kind"] == "StatefulSet" and m["metadata"]["name"] == "tre-postgres"]
    images = {"hub": controller["spec"]["template"]["spec"]["containers"][0]["image"],
              "postgres": database["spec"]["template"]["spec"]["containers"][0]["image"]}  # fmt: skip
    passwords = {f"TRE_{name}_PASSWORD": secrets.token_hex(32) for name in ("SUPERUSER", "OWNER", "BROKER")}
    try:
        # Room for the 100 MB of others in the evidence, which are in the log twice.
        with postgres(images["postgres"], passwords, "600m" if part is the_evidence else "256m") as tre, airlock_postgres(images["postgres"]) as airlock, \
                tempfile.TemporaryDirectory() as scratch:  # fmt: skip
            there = Installation(tre, airlock, images, scratch)
            try:
                there.start_clients()
                part(there)
                # Whichever part had one: all of them collect the log when they remove it.
                if there.controller_logs or part in WITH_A_CONTROLLER:
                    check("the log of its controllers is there", there.controller_logs and not there.controllers, len(there.controllers))
                    there.tells_no_password()
            except Exception:
                for name in there.controllers:
                    safe.write(f"the end of the log of {name}:", *(f"  {line}" for line in safe.log_lines(there.log(name))))
                raise
            finally:
                there.close()
    except Exception as problem:
        safe.failed(problem)
        failures.append(f"{part.__name__} ended early")


def ended_with_the_sessions(there):
    """When the shared catalogs have grown, server.sh ends runs as well: one of them can have done it."""
    session = there.session("alice")
    password = secrets.token_hex(16)
    status, output = there.as_controller(
        f"BEGIN; CREATE ROLE tre_r_0 LOGIN PASSWORD '{password}'; GRANT tre_reader, tre_runner TO tre_r_0; ALTER ROLE tre_r_0 SET auto_explain.log_format = 'json';"
        f" ALTER ROLE tre_r_0 SET temp_file_limit = '1GB'; CREATE ROLE tre_w_0 LOGIN PASSWORD '{password}'; GRANT tre_run_writer TO tre_w_0; COMMIT")  # fmt: skip
    check("a run beside a session", status == 0, output)
    # Its own setting, which takes space in the catalogs.
    there.login("tre_r_0", password, "ALTER ROLE tre_r_0 SET work_mem = '8MB'")
    connected = "SELECT string_agg(usename, ' ' ORDER BY usename) FROM pg_stat_activity WHERE wait_event = 'PgSleep'"
    roles = there.tre.files / "postgres/session_roles"
    whole = roles.read_text()
    roles.write_text("".join(whole.splitlines(keepends=True)[:-1]))
    for name in ("end_sessions.sql", "reclaim_catalogs.sql"):
        # Without ON_ERROR_STOP, as somebody can run it by hand.
        done = safe.raw(subprocess.run(["docker", "exec", there.tre.name, "psql", "-XqU", "postgres", "-d", "tre", "-f", f"/opt/tre-postgres/{name}"],
                                       capture_output=True, text=True, check=False))  # fmt: skip
        check(f"{name} does nothing without the whole list of the session roles", "the list of the session roles is not whole" in done.stderr
              and "3" == there.psql(f"SELECT count(*) FROM pg_roles WHERE rolname IN ('{session.role}', 'tre_r_0', 'tre_w_0') AND rolcanlogin"), done.stderr)  # fmt: skip
    roles.write_text(whole)
    with ThreadPoolExecutor() as pool:
        sleeping = [pool.submit(there.login, role, secret, "SELECT pg_sleep(60)") for role, secret in
                    ((session.role, session.password), ("tre_r_0", password), ("tre_w_0", password), ("tre_airlock", there.password))]  # fmt: skip
        there_were = later(lambda: there.psql(connected) == f"tre_airlock tre_r_0 {session.role} tre_w_0")
        ended = docker("exec", there.tre.name, *SUPERUSER, "-d", "tre", "-f", "/opt/tre-postgres/end_sessions.sql").split()[-1]
        left = there.psql(connected)
        there.psql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'tre_airlock'")
        check("the end of all sessions ends both roles of a run, and not the controller", (there_were, ended, left) == (True, "3", "tre_airlock"), (ended, left))
        check("and each statement", [one.result()[0] != 0 for one in sleeping] == [True] * 4)
    check("none of the three can log in", there.psql(f"SELECT count(*) FROM pg_roles WHERE rolname IN ('{session.role}', 'tre_r_0', 'tre_w_0') AND NOT rolcanlogin") == "3")
    versions = []
    for _ in range(2):
        docker("exec", there.tre.name, *SUPERUSER, "-d", "tre", "-f", "/opt/tre-postgres/reclaim_catalogs.sql")
        versions.append(there.psql("SELECT xmin FROM pg_db_role_setting WHERE setrole = to_regrole('tre_r_0')"))
    check("a second cleanup writes nothing for a run that has set nothing more", versions[0] == versions[1] != "", versions)
    found = there.psql("SELECT rolconfig FROM pg_roles WHERE rolname = 'tre_r_0'")
    check("what the run has set for itself is gone, and what it was given is not", found == "{auto_explain.log_format=json,temp_file_limit=1GB}", found)
    there.psql("DROP OWNED BY tre_r_0, tre_w_0; DROP ROLE tre_r_0, tre_w_0")


def every_role_is_listed(there):
    """A role that the hub or the controller makes, and that is not in session_roles, would go on through a cleanup."""
    listed = docker("exec", there.tre.name, "awk", "-f", "/opt/tre-postgres/list_roles.awk", "/opt/tre-postgres/session_roles").strip()
    log = docker("exec", there.tre.name, "sh", "-c", "cat /var/log/tre-audit/audit-*.log")
    made = set(re.findall(r' role=(?:tre_airlock|tre_broker) .*?CREATE ROLE "?([^" ;]+)', log))
    check("the cleanup of the shared catalogs knows every role that was made", len(made) > 5 and {role[:6] for role in made} == {"tre_s_", "tre_r_", "tre_w_"}
          and all(re.match(listed, role) for role in made), (listed, sorted(made)[:20]))  # fmt: skip


def runs(there):
    there.turn(there.on)
    there.seal()
    ended_with_the_sessions(there)
    there.cases("roles")
    there.configure(MANIFESTS)
    there.start_controller()
    there.cases("controller")
    there.stop_controller()
    every_role_is_listed(there)
    # What the hub's guide says to find the person behind a role of a run.
    [query] = re.findall(r'^  "(SELECT e\.requester, .*)"$', (CHART.parents[1] / "docs/tre-hub.md").read_text(), re.M)
    execution = there.airlock.psql("SELECT execution FROM airlock.execution ORDER BY at DESC LIMIT 1").strip()
    found = there.airlock.psql(query.replace("<execution>", execution))
    check("the command of the guide names the requester of an execution", re.fullmatch(rf"person-{execution}\|[0-9a-f-]{{36}}", found.strip()), found)
    found = [word for word in ("SELECT", "DELETE", "ALTER", "output VALUES") if word in there.controller_logs]
    check("the controller's log names roles and no SQL", not found and "run role closed: role=tre_r_" in there.controller_logs, found)


def controllers(there):
    there.turn(there.on)
    there.seal()
    there.cases("controllers")


def the_evidence(there):
    there.turn(there.on)
    there.seal()
    with_psql(there)
    a_restart_in_the_evidence(there)
    there.cases("evidence")


WITH_A_CONTROLLER = intake_and_budget, crashes_and_removals, runs
PARTS = rights_and_budget, off_and_on, intake_and_budget, crashes_and_removals, loads, runs, controllers, the_evidence


def main():
    safe.catch_all()
    # At the same time: most of each is waiting.
    parts = [part for part in PARTS if part.__name__ in sys.argv[1:]] or PARTS
    with ThreadPoolExecutor() as pool:
        list(pool.map(run, parts))
    if failures:
        safe.write("FAIL", *(f"  {what}" for what in failures))
        return 1
    safe.write("OK: submissions and their budget, the loads, the roles, rows and evidence of a run, the hub's broker and the controller behave as the contract says.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
