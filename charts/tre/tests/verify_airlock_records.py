#!/usr/bin/env python3
"""Integration check: the records of the airlock, their rules, their backup and a restore.

Bootstraps the pinned Postgres image as the chart does and checks the shipped tables, logins
and grants. Runs airlock_records_cases.py, with grants of its own, on a clock that a test
sets. Then it makes real backups, breaks some of them, and restores one into a new cluster.
Needs Docker. Contract: docs/tre-airlock.md, units 2 and 3.
"""
import hashlib
import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import live_airlock
import safe
import yaml
from docker_airlock import DEADLINE, ROLES, airlock_postgres
from docker_postgres import CHART, docker, make_readable

DOCS = CHART.parents[1] / "docs"
MARKER = "LEAK-MARKER"

# The functions that a login role will call, each from its own unit of the contract on.
CALLED = {"own_exports", "take_in", "reserve", "finish", "fail", "open_view", "approve", "reject", "deliver", "note_backup"}
RELATIONS = 13  # twelve tables and the view

failures = []


def check(what, passed, found=""):
    safe.write(safe.line(what, passed, found))
    failures.extend([] if passed else [what])


def refused(airlock, what, reason, sql):
    try:
        found = airlock.psql(sql)
    except subprocess.CalledProcessError as error:
        check(f"refused: {what}", reason in error.stdout, safe.Raw(error.stdout))
    else:
        check(f"refused: {what}", False, found)


# What the chart ships

EXECUTE = """SELECT r.rolname, p.proname FROM pg_proc p CROSS JOIN (SELECT rolname FROM pg_roles WHERE rolname <> 'postgres' AND rolname !~ '^pg_'
  UNION ALL SELECT 'public') r WHERE p.pronamespace = 'airlock'::regnamespace AND has_function_privilege(r.rolname, p.oid, 'EXECUTE') ORDER BY 1, 2"""
WRITE = """SELECT r.rolname, c.relname, privilege FROM pg_class c CROSS JOIN (SELECT rolname FROM pg_roles WHERE rolname ~ '^airlock_'
  UNION ALL SELECT 'public') r CROSS JOIN unnest(ARRAY['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER']) privilege
  WHERE c.relnamespace = 'airlock'::regnamespace AND c.relkind IN ('r', 'v') AND (has_table_privilege(r.rolname, c.oid, privilege)
    OR privilege IN ('INSERT', 'UPDATE', 'REFERENCES') AND has_any_column_privilege(r.rolname, c.oid, privilege)) ORDER BY 1, 2"""
READ = """SELECT r.rolname, count(*) FROM pg_class c CROSS JOIN pg_roles r WHERE r.rolname ~ '^airlock_' AND c.relkind IN ('r', 'v')
  AND c.relnamespace = 'airlock'::regnamespace AND has_table_privilege(r.rolname, c.oid, 'SELECT') GROUP BY 1 ORDER BY 1"""
FUNCTIONS = "SELECT md5(string_agg(pg_get_functiondef(oid), '' ORDER BY oid::regprocedure::text)) FROM pg_proc WHERE pronamespace = 'airlock'::regnamespace"


def the_shipped_grants(airlock, when):
    check(f"{when}: the backup may call note_backup, the controller take_in, reserve, finish and fail, the page own_exports, open_view, approve, reject and deliver,"
          " and nobody may call anything else", airlock.psql(EXECUTE).splitlines() == [
              "airlock_backup|note_backup", "airlock_controller|fail", "airlock_controller|finish", "airlock_controller|reserve", "airlock_controller|take_in",
              "airlock_web|approve", "airlock_web|deliver", "airlock_web|open_view", "airlock_web|own_exports", "airlock_web|reject"], airlock.psql(EXECUTE))  # fmt: skip
    check(f"{when}: no role may write a table", airlock.psql(WRITE) == "", airlock.psql(WRITE))
    check(f"{when}: each role reads every table and the view", airlock.psql(READ).splitlines()
          == [f"{role}|{RELATIONS}" for role in sorted(ROLES)], airlock.psql(READ))  # fmt: skip


def the_shipped_database(airlock):
    the_shipped_grants(airlock, "as shipped")
    definer = airlock.psql("""SELECT proname, prosecdef, proconfig::text LIKE '%"search_path=pg_catalog, pg_temp"%' FROM pg_proc
      WHERE pronamespace = 'airlock'::regnamespace AND proname <> 'refuse_change'""").splitlines()  # fmt: skip
    check("the functions of the login roles, and only they, run as their owner, and each has a fixed search_path",
          {tuple(line.split("|")) for line in definer} == {(line.split("|")[0], "t" if line.split("|")[0] in CALLED else "f", "t") for line in definer},
          definer)  # fmt: skip
    check("the superuser has no password, and owns everything", airlock.psql("""SELECT (SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = 'postgres'),
      (SELECT bool_and(relowner = 10) FROM pg_class WHERE relnamespace = 'airlock'::regnamespace),
      (SELECT bool_and(proowner = 10) FROM pg_proc WHERE pronamespace = 'airlock'::regnamespace)""") == "t|t|t")  # fmt: skip
    check("the first generation has the identifier of the cluster, also after a second bootstrap", airlock.psql(
        "SELECT id, cluster = system_identifier FROM airlock.generation, pg_control_system()") == "1|t")  # fmt: skip

    # The tables of the contract, word for word.
    text = (DOCS / "tre-airlock.md").read_text()
    [printed] = re.findall(r"^```sql\n(.*?)^```", text[text.index("\n## Records\n"):text.index("\n### Operations\n")], re.S | re.M)
    airlock.psql("CREATE DATABASE printed", "postgres")
    airlock.psql("CREATE SCHEMA airlock;\n" + printed, "printed")

    def tables(database):
        dump = docker("exec", airlock.name, "pg_dump", "-h", "/var/run/postgresql", "-U", "postgres", "--schema-only", "--no-owner",
                      "--no-privileges", "--table=airlock.*", "--exclude-table=airlock.export_state", database)  # fmt: skip
        # Newer versions of pg_dump print \\restrict with a random word. The order follows from the functions, which use the tables.
        lines = [line for line in dump.splitlines() if line and not re.match(r"--|CREATE TRIGGER|\\(un)?restrict", line)]
        return sorted("\n".join(lines).split(";\n"))

    ours, theirs = tables("airlock"), tables("printed")
    check("the tables are those that the contract prints", ours == theirs and len(theirs) > 40, set(ours) ^ set(theirs))
    airlock.psql("DROP DATABASE printed", "postgres")


def logins(airlock):
    query = ["psql", "-XAt", "-c", "SELECT ssl, current_user FROM pg_stat_ssl WHERE pid = pg_backend_pid()"]
    for role in ROLES:
        status, output = airlock.client(role, query)
        check(f"{role} logs in over TLS, with channel binding", (status, output) == (0, f"t|{role}\n"), output)
    for what, role, args, options in (
        ("without TLS", "airlock_backup", ("-e", "PGSSLMODE=disable", "-e", "PGCHANNELBINDING=disable"), {}),
        ("to another database", "airlock_backup", ("-e", "PGDATABASE=postgres"), {}),
        ("as the superuser", "postgres", (), {"password": "x" * 40}),
    ):
        status, output = airlock.client(role, query, *args, **options)
        check(f"no login {what}", status != 0 and "pg_hba.conf rejects connection" in output, output)
    status, output = airlock.client("airlock_web", query, password="x" * 40)
    check("no login with another password", status != 0 and "password authentication failed" in output, output)


def weak_passwords(airlock):
    for role in ROLES:
        for value in (None, "", "x" * 31, "x" * 20 + " " + "x" * 20, "x" * 40 + "\n"):
            passwords = {name: secret for name, secret in airlock.passwords.items() if name != role} | ({} if value is None else {role: value})
            status, output = airlock.bootstrap("data2", passwords)
            if status == 0 or f"{role.upper()}_PASSWORD must have at least 32 characters" not in output:
                check(f"the bootstrap refuses a weak {role} password", False, output)
    check("the bootstrap names each weak or missing password, and creates nothing", docker(
        "run", "--rm", "-v", f"{airlock.volume('data2')}:/d", "--entrypoint", "ls", airlock.image, "-A", "/d") == "")  # fmt: skip
    for value in ("", "x" * 31, "x" * 40 + "\n"):
        status, output = airlock.backup(password=value)
        check("the backup refuses a weak password", status == 1 and "PGPASSWORD must have at least 32 characters" in output, output)


def rules(airlock):
    """airlock_records_cases.py, in the hub's image, on a database whose clock a test sets."""
    hub = yaml.safe_load((CHART / "values.yaml").read_text())["jupyterhub"]["hub"]["image"]
    cases, mark = airlock.files / "airlock_records_cases.py", safe.marked()
    for name in (cases.name, "safe.py"):
        shutil.copy(CHART / "tests" / name, cases.parent)
    make_readable(airlock.files)
    airlock.psql("CREATE DATABASE clocked", "postgres")
    airlock.psql("""CREATE TABLE public.clock (frozen timestamptz); INSERT INTO public.clock VALUES (now());
      GRANT USAGE ON SCHEMA public TO PUBLIC; GRANT SELECT ON public.clock TO PUBLIC;
      ALTER FUNCTION pg_catalog.clock_timestamp() RENAME TO real_clock_timestamp;
      CREATE FUNCTION pg_catalog.clock_timestamp() RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER
      AS $$ BEGIN RETURN (SELECT frozen FROM public.clock); END $$;""", "clocked")  # fmt: skip
    docker("exec", airlock.name, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-h", "/var/run/postgresql", "-U", "postgres", "-d", "clocked",
           "--single-transaction", "-f", "/opt/airlock-postgres/records.sql")  # fmt: skip
    done = safe.raw(subprocess.run(
        ["docker", "run", "--rm", "--name", f"{airlock.name}-cases", "--network", "none", "--user", "999:999", "-e", safe.MARK,
         "-v", f"{airlock.volume('run')}:/var/run/postgresql", "-v", f"{airlock.files}:/files:ro", "--entrypoint", "python3", f"{hub['name']}:{hub['tag']}",
         "-B", "/files/airlock_records_cases.py"],
        env=os.environ | mark, text=True, capture_output=True, check=False, timeout=5 * DEADLINE,
    ))  # fmt: skip
    lines, good = safe.outcome(cases.name, done.returncode, done.stdout, done.stderr, mark)
    safe.write(*lines)
    check("every case of airlock_records_cases.py passed", good and any(line.startswith("ok ") for line in lines) and not any(line.startswith("FAIL") for line in lines), done.returncode)
    airlock.psql("DROP DATABASE clocked", "postgres")


# Backup and recovery, by the real clock

# pg_temp.make(state) brings an export to a state with the functions of the chart, received an hour ago.
MAKE = r"""
CREATE FUNCTION pg_temp.make(wanted text) RETURNS uuid LANGUAGE plpgsql AS $$
DECLARE
  who text := 'person-' || gen_random_uuid(); made uuid; view uuid; page bytea := sha256('page');
  steps text[] := CASE wanted WHEN 'submitted' THEN '{}' WHEN 'running' THEN '{reserve}' WHEN 'failed' THEN '{fail}'
    WHEN 'in review' THEN '{reserve,finish}' WHEN 'rejected' THEN '{reserve,finish,reject}' WHEN 'approved' THEN '{reserve,finish,approve}'
    WHEN 'withdrawn' THEN '{reserve,finish,approve,reject}' WHEN 'released' THEN '{reserve,finish,approve,deliver}' END;
  step text;
BEGIN
  made := airlock.take_in(gen_random_uuid(), who, 'tre_s_' || repeat('0', 24) || '_' || repeat('0', 8), now(), 'psql',
                        'Counts by year for the report', 'SELECT 1;', NULL);
  ALTER TABLE airlock.export DISABLE TRIGGER append_only;
  UPDATE airlock.export e SET at = at - interval '1 hour' WHERE e.id = made;
  ALTER TABLE airlock.export ENABLE TRIGGER append_only;
  FOREACH step IN ARRAY steps LOOP
    IF step IN ('approve', 'reject') THEN view := airlock.open_view(made, 'reviewer', page); END IF;
    CASE step
      WHEN 'reserve' THEN PERFORM airlock.reserve(made, replace(gen_random_uuid()::text, '-', ''), 'audit-20260101T000000.log',
        'example.org/session@sha256:' || repeat('a', 64), '{"generation": 1}', sha256('template'), now() + interval '1 hour');
      WHEN 'fail' THEN PERFORM airlock.fail(made, 'system', 'x', NULL);
      WHEN 'finish' THEN PERFORM airlock.finish(made, jsonb_build_object('job_uid', gen_random_uuid(), 'pod_uid', gen_random_uuid(),
        'pod_addresses', '["192.0.2.7"]'::jsonb, 'exit_code', 0, 'started_at', now(), 'finished_at', now(),
        'data_after', '{"generation": 1}'::jsonb, 'log', 'bG9n'), '[{"name": "a.csv", "content": "bgoxMgo="}]', sha256('checker'), '[]');
      WHEN 'approve' THEN PERFORM airlock.approve(view, 'reviewer', page, 'A reason in words');
      WHEN 'reject' THEN PERFORM airlock.reject(view, 'reviewer', page, 'dates', 'A reason in words');
      WHEN 'deliver' THEN PERFORM FROM airlock.deliver(made, who, 1);
    END CASE;
  END LOOP;
  RETURN made;
END $$;
"""
STATES = ("submitted", "running", "failed", "in review", "rejected", "approved", "withdrawn", "released")
DELIVER = "SELECT encode(d.content, 'escape') FROM airlock.export e, airlock.deliver(e.id, e.requester, 1) d WHERE e.id = '{}'"
NOTES = "SELECT count(*) FROM airlock.backup"
# In front of the real programs, by PATH.
REAL = "/usr/lib/postgresql/16/bin"
CUT = f'{REAL}/pg_dump "$@" && truncate --size=$(($(stat --format=%s new.tmp) / 2)) new.tmp'
HELD = f'touch held; for i in $(seq 600); do [ ! -e go ] || {{ rm held go; exec {REAL}/pg_dump "$@"; }}; sleep 0.1; done; exit 1'
# The database says that the backup starts at $START.
CLOCK = f'out=$({REAL}/psql "$@") || exit; sed -E "s/[0-9]{{8}}T[0-9]{{6}}Z/$START/" <<<"$out"'


def with_stub(airlock, program, text):
    """docker run arguments that put a script in front of one program."""
    directory = airlock.files / f"stub-{program}-{hashlib.sha256(text.encode()).hexdigest()[:8]}"
    directory.mkdir(exist_ok=True)
    (directory / program).write_text(f"#!/usr/bin/env bash\n{text}\n")
    for path in (directory, directory / program):
        path.chmod(0o755)
    return "-v", f"{directory}:/stub:ro", "-e", "PATH=/stub:/usr/local/bin:/usr/bin:/bin:/usr/lib/postgresql/16/bin"


def on_volume(airlock, script, volume="backup"):
    return docker("run", "--rm", "--user", "999:999", "-v", f"{airlock.volume(volume)}:/backup", "-w", "/backup",
                  "--entrypoint", "bash", airlock.image, "-ec", script)  # fmt: skip


def dumps(airlock, volume="backup"):
    return sorted(name for name in on_volume(airlock, "ls", volume).split() if name.endswith(".dump"))


def hold(airlock):
    """Start a backup that stops before its dump, and wait until it is there."""
    held = airlock.backup(*with_stub(airlock, "pg_dump", HELD), wait=False)
    on_volume(airlock, "for i in $(seq 300); do [ -e held ] && exit; sleep 0.1; done; exit 1")
    return held


def fill_database(airlock):
    """Records that a dump cannot make smaller."""
    airlock.psql("""INSERT INTO airlock.export (submission_id, generation, requester, session_role, submitted_at, entrypoint, purpose, code)
      SELECT gen_random_uuid(), 1, 'bulk', 'tre_s_' || repeat('0', 24) || '_' || repeat('0', 8), now(), 'psql', 'x',
        (SELECT string_agg(sha256((g || '.' || i)::bytea), '') FROM generate_series(1, 1000) i) FROM generate_series(1, 400) g""")  # fmt: skip


def backups(airlock):
    status, output = airlock.backup()
    [name] = dumps(airlock)
    recorded = airlock.psql("SELECT to_char(begun AT TIME ZONE 'UTC', 'YYYYMMDD\"T\"HH24MISS\"Z\"') || '-' || encode(sha256, 'hex'), generation, "
                            "begun <= at AND at - begun < interval '1 minute' FROM airlock.backup")  # fmt: skip
    actual = on_volume(airlock, "sha256sum airlock-*").split()[0]
    check("a backup has its start and its hash in its name and on record", status == 0
          and recorded == f"{name.removeprefix('airlock-').removesuffix('.dump')}|1|t" and name.endswith(f"-{actual}.dump"), (output, name, recorded))  # fmt: skip
    check("and ends with the space that is left", re.search(r" \d[\d.]*[KMGT] left\n$", output) is not None, output)

    fill_database(airlock)
    status, output = airlock.backup(*with_stub(airlock, "pg_dump", CUT))
    check("a dump that was cut in half gets no name and no note", status != 0 and dumps(airlock) == [name] and airlock.psql(NOTES) == "1", output)

    first = hold(airlock)
    second = airlock.backup(wait=False)
    time.sleep(3)
    check("a second backup waits for the first", second.poll() is None and first.poll() is None and airlock.psql(NOTES) == "1")
    on_volume(airlock, "touch go")
    outputs = [safe.Raw(process.communicate(timeout=DEADLINE)[0]) for process in (first, second)]
    order = airlock.psql("SELECT bool_and(ok) FROM (SELECT begun >= date_trunc('second', lag(at) OVER (ORDER BY at)) AS ok FROM airlock.backup) x")
    check("two backups started together both end, one after the other", (first.returncode, second.returncode) == (0, 0)
          and airlock.psql(NOTES) == "3" and order == "t" and len(dumps(airlock)) == 2, outputs)  # fmt: skip

    # A backup that is killed holds nobody up.
    killed = hold(airlock)
    waiting = airlock.backup(wait=False)
    time.sleep(1)
    docker("kill", killed.args[killed.args.index("--name") + 1])
    killed.communicate(timeout=DEADLINE)
    output, _ = waiting.communicate(timeout=DEADLINE)
    check("a backup that was killed holds nobody up, and leaves nothing", waiting.returncode == 0
          and "new.tmp" not in on_volume(airlock, "rm -f held; ls"), safe.Raw(output))  # fmt: skip

    fake = [f"airlock-202601{day:02}T{hour:02}0000Z-{'0' * 64}.dump" for day in range(1, 10) for hour in (1, 2, 3)]
    on_volume(airlock, f"touch other.dump {' '.join(fake)}; printf '%s\\n' {' '.join(fake)} | cat - order >new; mv new order")
    before = set(dumps(airlock))
    # Also when a program that could choose among the dumps fails.
    airlock.backup(*with_stub(airlock, "sort", "exit 1"))
    found = dumps(airlock)
    [new] = set(found) - before
    ours = sorted((before | {new}) - {"other.dump"})
    last_of_day = {name[8:16]: name for name in ours}
    expected = set(ours[-2:]) | {last_of_day[day] for day in sorted(last_of_day)[-7:]} | {"other.dump"}
    check("it keeps the last two, the last one of each of the last 7 days, and what is no dump of its own", set(found) == expected, found)
    on_volume(airlock, "rm other.dump airlock-202601*")

    # The last one says that it gave the first line, so that the run got a part and not nothing.
    for what, program, text, said in (("the free space cannot be read", "df", "exit 1", ""), ("the free space is no number", "df", "", ""),
                                      ("the order of the dumps cannot be read to its end", "cat", 'head -n 1 "$@" && echo gave one line >&2; exit 1', "gave one line")):  # fmt: skip
        before, notes = dumps(airlock), airlock.psql(NOTES)
        status, output = airlock.backup(*with_stub(airlock, program, text))
        check(f"when {what}, the backup fails and removes nothing", status != 0 and said in output and dumps(airlock) == before
              and airlock.psql(NOTES) == notes, output)  # fmt: skip

    before, notes = dumps(airlock), airlock.psql(NOTES)
    on_volume(airlock, "chmod 0 order")
    status, output = airlock.backup()
    on_volume(airlock, "chmod 600 order")
    check("when the order of the dumps cannot be read, the backup fails and removes nothing", status != 0 and dumps(airlock) == before
          and airlock.psql(NOTES) == notes, output)  # fmt: skip
    for what, make in (("a directory", "mkdir order; touch order/order.tmp"), ("a pipe", "mkfifo order"), ("a link", "ln -s kept order"),
                       ("a link to nothing", "ln -s nothing order")):  # fmt: skip
        on_volume(airlock, f"mv order kept; {make}")
        status, output = airlock.backup()
        on_volume(airlock, "rm -r order; mv kept order")
        check(f"when the order of the dumps is {what}, the backup fails and says so", status != 0 and "order is not a regular file\n" in output
              and dumps(airlock) == before and airlock.psql(NOTES) == notes, output)  # fmt: skip

    newest = ("SELECT to_char(begun AT TIME ZONE 'UTC', 'YYYYMMDD\"T\"HH24MISS\"Z\"') || '-' || encode(sha256, 'hex'), at - begun < interval '1 minute' "
              "FROM airlock.backup ORDER BY at DESC LIMIT 1")  # fmt: skip
    before = set(dumps(airlock))
    status, output = airlock.backup("-e", "PGTZ=Australia/Brisbane")
    [new] = set(dumps(airlock)) - before
    check("the start is on record in UTC, whatever the zone of the client", status == 0
          and airlock.psql(newest) == f"{new.removeprefix('airlock-').removesuffix('.dump')}|t", (output, airlock.psql(newest)))  # fmt: skip

    before, notes = set(dumps(airlock)), airlock.psql(NOTES)
    status, output = airlock.backup(*with_stub(airlock, "sync", '[ "$*" != . ] || exit 1; exec /usr/bin/sync "$@"'))
    [new] = set(dumps(airlock)) - before
    check("a dump whose name is not certain to stay on the disk is verified and gets no note", status != 0 and airlock.psql(NOTES) == notes
          and on_volume(airlock, f"sha256sum {new}").split()[0] in new, output)  # fmt: skip


def order_of_the_dumps(airlock):
    """It is the order in which they ended, also when the clock of the database says something else."""
    clock = with_stub(airlock, "psql", CLOCK)

    def run(start):
        # Another content, so that the dump has another hash.
        airlock.psql(f"INSERT INTO airlock.backup VALUES (sha256('{time.monotonic()}'), 1, now())")
        before = set(dumps(airlock))
        status, output = airlock.backup(*clock, "-e", f"START={start}")
        new = set(dumps(airlock)) - before
        check(f"a backup that starts at {start} is there when it has ended", status == 0 and len(new) == 1, output)
        return [*new, "none"][0]

    ended = [run(start) for start in ("20260310T100000Z", "20260310T110000Z", "20260310T105900Z", "20260310T105800Z", *["20260309T000000Z"] * 5)]
    found = [name for name in dumps(airlock) if name.startswith("airlock-202603")]
    # The last two, and the last one of the day before in that order.
    check("the last two that ended stay, and the last one that ended of each day", set(found) == {ended[3], *ended[-2:]}, (ended, found))

    def arrange(names, order):
        on_volume(airlock, f"rm airlock-*; touch {' '.join(names)}; printf '%s\\n' {' '.join(order)} >order")

    def fake(day, hour="10"):
        return f"airlock-202603{day:02}T{hour}0000Z-{'0' * 64}.dump"

    days = [fake(day) for day in range(2, 9)]
    arrange(days, days)
    new = run("20260301T100000Z")
    check("eight days after the clock went back: the first of them in the order of the ends goes", set(dumps(airlock)) == {*days[1:], new}, dumps(airlock))

    # C ended last, and its name is between the others. The list has lost it.
    a, b, c = fake(2, "10"), fake(2, "12"), fake(2, "11")
    arrange([a, b, c], [a, b])
    status, output = airlock.backup(*clock, "-e", "START=20260302T130000Z")
    found = set(dumps(airlock))
    check("a dump that is not in the list stays, and the log names it", status == 0 and len(found) == 3 and {b, c} < found
          and f"{c} is not in the file order" in output and b not in output, (output, found))  # fmt: skip

    # Ten days with a hundred dumps each, 96 KB of names. The pod has no other place to write to than its volume.
    on_volume(airlock, "rm airlock-*; for i in $(seq 0 999); do printf 'airlock-202601%02dT000000Z-%064d.dump\\n' $((1 + i / 100)) $i; done >order; xargs touch <order")
    new = run("20260301T100000Z")
    kept = {f"airlock-202601{1 + i // 100:02}T000000Z-{i:064}.dump" for i in (999, 899, 799, 699, 599, 499)}
    check("a list of 1000 dumps is read, and cleaned", set(dumps(airlock)) == {*kept, new}, len(dumps(airlock)))


def a_full_volume(airlock):
    fill_database(airlock)
    size = int(airlock.psql("SELECT pg_database_size('airlock')"))
    volume, need = 48 * 2**20, size * 3 // 2
    names = [f"airlock-2026010{day}T000000Z-{'0' * 64}.dump" for day in range(1, 5)]

    def fill(count, share, order=None):
        order = names[:count] if order is None else order
        on_volume(airlock, "rm -f *" + (f"; printf '%s\\n' {' '.join(order)} >order" if order else ""), "small")
        on_volume(airlock, f"for name in {' '.join(names[:count])}; do head -c {int((volume - need) * share)} /dev/zero > $name; done", "small")

    notes = airlock.psql(NOTES)
    fill(3, 0.6)
    status, output = airlock.backup(volume="small")
    check("a volume without room keeps the last two, and the backup fails", status != 0 and "no room for a dump" in output
          and dumps(airlock, "small") == names[1:3] and airlock.psql(NOTES) == notes, (output, dumps(airlock, "small")))  # fmt: skip
    fill(3, 0.6, [names[2], names[0], names[1]])
    airlock.backup(volume="small")
    check("the one that ended first goes first", dumps(airlock, "small") == names[:2], dumps(airlock, "small"))
    for what, count, share, order in (
        ("no list at all", 3, 0.6, ()), ("a list without the last one", 3, 0.6, names[:2]), ("a list with a name twice", 2, 1.05, [names[0], names[1], names[1]]),
        ("a list with other files", 2, 1.05, ["lock", "other", "link.dump", names[3], names[0], names[1]]),
    ):  # fmt: skip
        fill(count, share, order)
        on_volume(airlock, f"touch lock other link.dump; [ -e {names[3]} ] || ln -s other {names[3]}", "small")
        status, output = airlock.backup(volume="small")
        left = set(on_volume(airlock, "ls", "small").split())
        check(f"with {what}, a volume without room keeps every file", status != 0 and "no room for a dump" in output
              and left == {"lock", "other", "link.dump", names[3], *names[:count], *(["order"] if order else [])}, (output, left))  # fmt: skip
        named = [line.split()[0] for line in output.splitlines() if line.endswith(" is not in the file order, and stays")]
        check(f"with {what}, the log names each dump that is not in it", named == sorted({*names[:count]} - {*order} | {names[3]}), output)
    fill(2, 0.45)
    on_volume(airlock, f"for name in new.tmp order.tmp; do head -c {int((volume - need) * 0.3)} /dev/zero > $name; done", "small")
    status, output = airlock.backup(volume="small")
    check("what a killed run left takes no room", status == 0 and dumps(airlock, "small")[:2] == names[:2], output)
    fill(4, 0.45)
    status, output = airlock.backup(volume="small")
    found = dumps(airlock, "small")
    check("the oldest go when that makes room", status == 0 and found[:-1] == names[2:4] and len(found) == 3, (output, found))


def restore(airlock, source):
    """The pipe of the contract, from a command in the directory of the dumps. Returns its exit status."""
    script = (f'set -o pipefail; docker run --rm -v {airlock.volume("backup")}:/backup:ro -w /backup --entrypoint sh {airlock.image} -c "{source}" |'
              f" docker exec -i {airlock.name} pg_restore -h /var/run/postgresql -U postgres -d airlock --exit-on-error")  # fmt: skip
    return safe.raw(subprocess.run(["bash", "-c", script], capture_output=True, check=False)).returncode


def the_live_probe(airlock, name, when, wanted):
    """What live test 18 asks for a new approval, with the same text."""
    sent = []

    def probe(change=""):
        with mock.patch.object(live_airlock, "lines_of", lambda _, sql: airlock.psql(f"{sql.replace('BEGIN; ', f'BEGIN; {change}', 1)};").splitlines()):
            sent.append(live_airlock.Airlock.would_deliver_anew(None, name, "reviewer"))
        return sent[-1]

    before = airlock.psql("SELECT count(*) FROM airlock.export")
    check(f"live test 18 sees what a delivery under a new approval meets {when}", wanted in probe(), sent)
    # All of it is taken back at the end. An approval that waits for a backup must not pass for a delivery that does.
    try:
        found = probe("""CREATE OR REPLACE FUNCTION airlock.approve(view uuid, person text, page_sha256 bytea, reason text) RETURNS void
          LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'airlock: no recent backup' USING ERRCODE = '55000'; END $f$; """)
    except subprocess.CalledProcessError as error:
        found = safe.Raw(error.stdout)
        check(f"and it has no answer when the approval is refused {when}", "airlock: no recent backup" in error.stdout, found)
    else:
        check(f"and it has no answer when the approval is refused {when}", False, found)
    check(f"nothing of it stays {when}", airlock.psql("SELECT count(*) FROM airlock.export") == before)


def recovery(airlock):
    fill_database(airlock)
    airlock.backup()  # Without one, nothing is delivered.
    ids = dict(line.split("|") for line in airlock.psql(MAKE + "\n".join(f"SELECT '{state}', pg_temp.make('{state}');" for state in STATES)).splitlines())
    facts = "SELECT s.id, s.state, s.first_delivery, md5(b.manifest) FROM airlock.export_state s LEFT JOIN airlock.bundle b ON b.export_id = s.id ORDER BY 1"
    before, functions = airlock.psql(facts), airlock.psql(FUNCTIONS)
    check("the records have an export in each state", {line.split("|")[1] for line in before.splitlines()} == set(STATES))
    status, output = airlock.backup()
    dump = dumps(airlock)[-1]
    check("the backup of them is on record", status == 0, output)
    # After the dump: a withdrawal, which a restore loses.
    airlock.psql(f"SELECT airlock.reject(airlock.open_view('{ids['approved']}', 'reviewer', sha256('page')), 'reviewer', sha256('page'), 'dates', 'A reason in words')")

    airlock.stop()
    airlock.start("data2")
    check("a new cluster is empty", airlock.psql("SELECT count(*) FROM airlock.export") == "0")
    check("a restore into a schema that is there fails", restore(airlock, f"cat {dump}") != 0)
    for what, source in (("that is cut off", f"head -c 100000 {dump}"), ("that fails after its last byte", f"cat {dump}; exit 1")):
        airlock.psql("DROP SCHEMA IF EXISTS airlock CASCADE")
        check(f"a restore from a source {what} fails", restore(airlock, source) != 0)
    airlock.psql("DROP SCHEMA IF EXISTS airlock CASCADE")
    check("a restore into an empty database works", restore(airlock, f"cat {dump}") == 0)

    # As a dump from before an upgrade would, with functions and grants of another chart.
    airlock.psql("""CREATE FUNCTION airlock.old(x integer) RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
      GRANT EXECUTE ON FUNCTION airlock.old TO airlock_web; GRANT EXECUTE ON FUNCTION airlock.recover TO PUBLIC;
      CREATE OR REPLACE FUNCTION airlock.enter() RETURNS void LANGUAGE sql AS '';
      GRANT INSERT ON airlock.decision TO airlock_web; GRANT UPDATE (requester) ON airlock.export TO airlock_controller;
      GRANT CREATE ON SCHEMA airlock TO airlock_web;
      ALTER ROLE airlock_web SUPERUSER; ALTER TABLE airlock.export DISABLE TRIGGER append_only""")  # fmt: skip
    airlock.stop()
    airlock.start("data2")
    the_shipped_grants(airlock, "after a restore and a restart")
    check("the functions are those of the chart, and nothing else is there", airlock.psql(FUNCTIONS) == functions
          and airlock.psql("SELECT has_schema_privilege('airlock_web', 'airlock', 'CREATE'), rolsuper FROM pg_roles WHERE rolname = 'airlock_web'") == "f|f")  # fmt: skip
    refused(airlock, "a change to a restored row", "is never changed or removed", "DELETE FROM airlock.export")
    check("the restored records have the same states, deliveries and manifests", airlock.psql(facts) == before)
    check("and the manifests are still those of the stored bytes", airlock.psql(
        "SELECT count(*), bool_and(manifest = airlock.manifest(export_id)) FROM airlock.bundle") == "5|t")  # fmt: skip

    recover_first = "these are restored records, call airlock.recover first"
    refused(airlock, "a download from restored records", recover_first, DELIVER.format(ids["approved"]))
    refused(airlock, "a view from restored records", recover_first, f"SELECT airlock.open_view('{ids['approved']}', 'reviewer', sha256('page'))")
    refused(airlock, "an intake into restored records", recover_first, MAKE + "SELECT pg_temp.make('submitted')")
    status, output = airlock.backup()
    check("a backup of restored records gets no note", status != 0 and recover_first in output, output)

    check("the recovery adds a generation", airlock.psql("SELECT airlock.recover(1, 'restored')") == "2")
    refused(airlock, "the same recovery again", "1 is not the newest generation", "SELECT airlock.recover(1, 'restored')")
    void = ("submitted", "running", "in review", "approved")
    states = dict(line.split("|")[:2] for line in airlock.psql(facts).splitlines())
    check("what was unfinished is void, and the rest stays", all(states[ids[state]] == ("void" if state in void else state) for state in STATES), states)

    approved = airlock.psql(MAKE + "SELECT pg_temp.make('approved')")
    check("the restored note is recent", airlock.psql("SELECT count(*) > 0 FROM airlock.backup WHERE begun > now() - interval '6 hours'") == "t")
    refused(airlock, "a download with a restored note only", "no recent backup", DELIVER.format(approved))
    the_live_probe(airlock, approved, "before a new backup", "airlock: no recent backup")
    held = hold(airlock)
    airlock.psql("SELECT airlock.recover(2, 'during a backup')")
    on_volume(airlock, "touch go")
    output, _ = held.communicate(timeout=DEADLINE)
    check("a backup during a recovery gets no note", held.returncode != 0 and "not a backup of the newest generation" in output, safe.Raw(output))
    approved = airlock.psql(MAKE + "SELECT pg_temp.make('approved')")
    refused(airlock, "a download after it", "no recent backup", DELIVER.format(approved))
    status, output = airlock.backup()
    check("a new backup is on record", status == 0, output)
    check("and with it a new approval can be delivered", airlock.psql(DELIVER.format(approved)) == "n\n12")
    the_live_probe(airlock, approved, "after a new backup", "delivered")
    refused(airlock, "a download on an approval from before the restore", "this export is", DELIVER.format(ids["approved"]))
    refused(airlock, "a download of what was released before it", "this export is", DELIVER.format(ids["released"]))


def leftovers(airlock):
    """What a volume or a dump can bring along. Each start leaves only what the chart gives, or refuses."""
    fill_database(airlock)
    airlock.psql("""ALTER DEFAULT PRIVILEGES IN SCHEMA airlock GRANT EXECUTE ON FUNCTIONS TO airlock_web, PUBLIC;
      ALTER DEFAULT PRIVILEGES IN SCHEMA airlock GRANT INSERT ON TABLES TO airlock_web;
      ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO airlock_controller""")  # fmt: skip
    airlock.stop()
    airlock.start()
    the_shipped_grants(airlock, "after default privileges")
    check("the default privileges of the schema are gone", airlock.psql("SELECT count(*) FROM pg_default_acl WHERE defaclnamespace <> 0") == "0")

    airlock.psql("ALTER TABLE airlock.backup OWNER TO airlock_backup; ALTER SCHEMA airlock OWNER TO airlock_web")
    airlock.stop()
    airlock.start()
    the_shipped_grants(airlock, "after other owners")
    owners = airlock.psql("""SELECT DISTINCT pg_get_userbyid(owner) FROM (SELECT relowner FROM pg_class WHERE relnamespace = 'airlock'::regnamespace
      UNION ALL SELECT proowner FROM pg_proc WHERE pronamespace = 'airlock'::regnamespace
      UNION ALL SELECT nspowner FROM pg_namespace WHERE nspname = 'airlock') o (owner)""")  # fmt: skip
    check("the superuser owns the schema and all in it", owners == "postgres", owners)

    airlock.psql("""GRANT airlock_backup TO airlock_web WITH ADMIN OPTION; GRANT pg_write_all_data TO airlock_web;
      SET ROLE airlock_web; GRANT airlock_backup TO airlock_controller""")  # fmt: skip
    airlock.stop()
    airlock.start()
    the_shipped_grants(airlock, "after memberships")
    members = airlock.psql("SELECT pg_get_userbyid(member) FROM pg_auth_members WHERE pg_get_userbyid(member) ~ '^airlock_'")
    check("no login role is a member of another role", members == "", members)

    functions = airlock.psql(FUNCTIONS)
    airlock.psql("""CREATE FUNCTION airlock.a(airlock.export_state) RETURNS bigint LANGUAGE sql BEGIN ATOMIC SELECT count(*) FROM airlock.export_state; END;
      CREATE FUNCTION airlock.b() RETURNS integer LANGUAGE sql AS 'SELECT 1';
      CREATE FUNCTION airlock.c() RETURNS integer LANGUAGE sql BEGIN ATOMIC SELECT airlock.b(); END;
      CREATE SCHEMA airlock_copy; CREATE TABLE airlock_copy.export AS SELECT 1 AS x""")  # fmt: skip
    airlock.stop()
    airlock.start()
    check("functions that use each other are gone, and those of the chart are back", airlock.psql(FUNCTIONS) == functions)
    check("a schema of somebody else stays", airlock.psql("SELECT x FROM airlock_copy.export") == "1")

    status, output = airlock.backup()
    check("but the backup cannot read it, and fails", status != 0 and "permission denied for schema airlock_copy" in output, output)

    airlock.psql("DROP SCHEMA airlock_copy CASCADE")
    airlock.backup()  # Without one, nothing is delivered.
    airlock.psql(MAKE + "SELECT pg_temp.make('released')")
    records = "SELECT (SELECT count(*) FROM airlock.export), (SELECT count(*) FROM airlock.delivery), (SELECT count(*) FROM airlock.backup)"
    check("there are records of each kind", airlock.psql(records) == "401|1|1", airlock.psql(records))

    # The server is killed while the bootstrap compares the tables.
    airlock.stop()
    tables = airlock.files / "airlock/tables.sql"
    text = tables.read_text()
    tables.write_text(text + "\\! kill -9 -1\n")
    status, output = airlock.bootstrap()
    tables.write_text(text)
    check("a bootstrap that is killed fails", status != 0, output)
    # pg_ctl can take the file of a server that started in the last 2 seconds for that of its own. The kubelet tries again.
    time.sleep(3)
    airlock.start()
    check("and the next one starts, with the records", airlock.psql(records) == "401|1|1", airlock.psql(records))

    def refuses(what, change, message, repair):
        airlock.psql(change)
        airlock.stop()
        status, output = airlock.bootstrap()
        airlock.serve()
        check(f"a start with {what} is refused, and the records stay", status != 0 and f"{message}\n" in output
              and airlock.psql(records) == "401|1|1", (output, airlock.psql(records)))  # fmt: skip
        airlock.psql(repair)

    not_so = "without parent or child, and its view. Not so: "
    refuses("a parent that another role may write to", """CREATE TABLE airlock.backup_parent (LIKE airlock.backup) PARTITION BY LIST (generation);
      ALTER TABLE airlock.backup_parent ATTACH PARTITION airlock.backup DEFAULT; CREATE ROLE old_writer; GRANT USAGE ON SCHEMA airlock TO old_writer;
      GRANT INSERT ON airlock.backup_parent TO old_writer WITH GRANT OPTION; SET ROLE old_writer; GRANT INSERT ON airlock.backup_parent TO airlock_web""",
            not_so + "backup, backup_parent", """ALTER TABLE airlock.backup_parent DETACH PARTITION airlock.backup; DROP TABLE airlock.backup_parent;
      DROP OWNED BY old_writer CASCADE; DROP ROLE old_writer""")  # fmt: skip
    refuses("a parent in the schema of an older bootstrap", """CREATE SCHEMA airlock_copy; CREATE TABLE airlock_copy.history (LIKE airlock.delivery) PARTITION BY LIST (number);
      ALTER TABLE airlock_copy.history ATTACH PARTITION airlock.delivery DEFAULT""",
            not_so + "delivery", "ALTER TABLE airlock_copy.history DETACH PARTITION airlock.delivery; DROP SCHEMA airlock_copy CASCADE")  # fmt: skip
    # DROP FUNCTION CASCADE takes this parent, and its partition with it.
    refuses("a parent that uses a function of the schema", """CREATE FUNCTION airlock.k(integer) RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT $1';
      CREATE TABLE public.history (LIKE airlock.delivery) PARTITION BY LIST (airlock.k(number));
      ALTER TABLE public.history ATTACH PARTITION airlock.delivery DEFAULT""",
            not_so + "delivery", "ALTER TABLE public.history DETACH PARTITION airlock.delivery; DROP TABLE public.history")  # fmt: skip
    refuses("relations of each other kind", """CREATE TABLE airlock.a_table (); CREATE VIEW airlock.b_view AS SELECT 1; CREATE SEQUENCE airlock.c_sequence;
      CREATE MATERIALIZED VIEW airlock.d_matview AS SELECT 1; CREATE TYPE airlock.e_type AS (x integer);
      CREATE FOREIGN DATA WRAPPER w; CREATE SERVER s FOREIGN DATA WRAPPER w; CREATE FOREIGN TABLE airlock.f_foreign (x integer) SERVER s;
      CREATE TABLE public.child () INHERITS (airlock.result); ALTER TABLE airlock.failure SET UNLOGGED""",
            not_so + "a_table, b_view, c_sequence, d_matview, e_type, f_foreign, failure, result", """DROP TABLE airlock.a_table, public.child;
      DROP VIEW airlock.b_view; DROP SEQUENCE airlock.c_sequence; DROP MATERIALIZED VIEW airlock.d_matview; DROP TYPE airlock.e_type;
      DROP FOREIGN DATA WRAPPER w CASCADE; ALTER TABLE airlock.failure SET LOGGED""")  # fmt: skip

    # REVOKE by the owner does not reach what another role passed on, and no membership is needed for it.
    not_given = "privileges that the chart does not give: "
    refuses("a SELECT that can be passed on", """CREATE ROLE old_reader; GRANT USAGE ON SCHEMA airlock TO old_reader;
      GRANT SELECT ON airlock.output TO old_reader WITH GRANT OPTION; SET ROLE old_reader;
      GRANT SELECT ON airlock.output TO airlock_web WITH GRANT OPTION""",
            not_given + "airlock_web SELECT on output from old_reader with grant option, old_reader SELECT on output from postgres with grant option, "
            "old_reader USAGE on the schema from postgres", "DROP OWNED BY old_reader CASCADE; DROP ROLE old_reader")  # fmt: skip
    refuses("privileges from another role", """CREATE ROLE old_admin; GRANT USAGE, CREATE ON SCHEMA airlock TO old_admin WITH GRANT OPTION;
      GRANT UPDATE (requester) ON airlock.export TO old_admin WITH GRANT OPTION; GRANT SELECT ON airlock.failure TO old_admin WITH GRANT OPTION;
      SET ROLE old_admin; GRANT CREATE ON SCHEMA airlock TO airlock_web; GRANT UPDATE (requester) ON airlock.export TO airlock_controller;
      GRANT SELECT ON airlock.failure TO PUBLIC, airlock_backup""",
            not_given + "airlock_controller UPDATE on export.requester from old_admin, old_admin UPDATE on export.requester from postgres with grant option, "
            "public SELECT on failure from old_admin, airlock_backup SELECT on failure from old_admin, "
            "old_admin SELECT on failure from postgres with grant option, airlock_web CREATE on the schema from old_admin, "
            "old_admin CREATE on the schema from postgres with grant option, old_admin USAGE on the schema from postgres with grant option",
            "DROP OWNED BY old_admin CASCADE; DROP ROLE old_admin")  # fmt: skip

    # One table for each kind of difference, so the message shows which of them are seen.
    refuses("other columns or constraints", """ALTER TABLE airlock.decision DROP CONSTRAINT decision_reason_check;
      ALTER TABLE airlock.output DROP CONSTRAINT output_export_id_fkey;
      ALTER TABLE airlock.generation ALTER reason DROP NOT NULL; ALTER TABLE airlock.export ALTER at DROP DEFAULT;
      ALTER TABLE airlock.bundle ADD COLUMN x integer; ALTER TABLE airlock.delivery ALTER number TYPE bigint;
      ALTER TABLE airlock.backup DROP CONSTRAINT backup_sha256_check;
      ALTER TABLE airlock.backup ADD CONSTRAINT backup_sha256_check CHECK (octet_length(sha256) = 32) NOT VALID""",
            "makes them: backup, bundle, decision, delivery, export, generation, output",
            """ALTER TABLE airlock.decision ADD CONSTRAINT decision_reason_check CHECK (length(reason) BETWEEN 10 AND 2000);
      ALTER TABLE airlock.output ADD CONSTRAINT output_export_id_fkey FOREIGN KEY (export_id) REFERENCES airlock.check_result;
      ALTER TABLE airlock.generation ALTER reason SET NOT NULL; ALTER TABLE airlock.export ALTER at SET DEFAULT clock_timestamp();
      ALTER TABLE airlock.bundle DROP COLUMN x; ALTER TABLE airlock.delivery ALTER number TYPE integer;
      ALTER TABLE airlock.backup VALIDATE CONSTRAINT backup_sha256_check""")  # fmt: skip
    airlock.stop()
    airlock.start()
    check("without all this it starts, with the records", airlock.psql(records) == "401|1|1", airlock.psql(records))


def verify(image, *tests):
    """Tests that share a server."""
    with airlock_postgres(image) as airlock:
        for test in tests:
            started = time.monotonic()
            test(airlock)
            safe.write(f"--  {test.__name__}: {time.monotonic() - started:.0f} seconds")
        the_shipped_grants(airlock, "at the end")
        refused(airlock, "a text as a number", MARKER, f"SELECT '{MARKER}'::integer")
        airlock.stop()
        check("no password and no text of a submission is in the log", "ready to accept connections" in airlock.logs
              and not any(secret in airlock.logs for secret in (MARKER, *airlock.passwords.values())))  # fmt: skip


def main():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    parts = ((the_shipped_database, logins), (weak_passwords,), (rules,), (backups,), (order_of_the_dumps,), (a_full_volume,), (recovery,), (leftovers,))
    with ThreadPoolExecutor(len(parts)) as pool:
        runs = [pool.submit(verify, values["postgres"]["image"], *part) for part in parts]
    for part, run in zip(parts, runs):
        if error := run.exception():
            failures.append(f"{part[0].__name__} did not end")
            safe.failed(error)
    safe.write(*(f"FAIL {failure}" for failure in failures))
    if not failures:
        safe.write("OK: the records, their rules, their backup and a restore behave as specified.")
    return 1 if failures else 0


if __name__ == "__main__":
    safe.catch_all()
    raise SystemExit(main())
