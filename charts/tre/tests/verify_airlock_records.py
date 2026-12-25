#!/usr/bin/env python3
"""Integration check: the records of the airlock, their rules, their backup and a restore.

Bootstraps the pinned Postgres image as the chart does and checks the shipped tables, logins
and grants. Runs airlock_records_cases.py, with grants of its own, on a clock that a test
sets. Then it makes real backups, breaks some of them, and restores one into a new cluster.
Needs Docker. Contract: docs/tre-airlock.md, unit 2.
"""
import re
import subprocess
import sys
import time

import yaml
from docker_airlock import ROLES, airlock_postgres
from docker_postgres import CHART, docker

DOCS = CHART.parents[1] / "docs"
MARKER = "LEAK-MARKER"

# The functions that a login role will call, each from its own unit of the contract on.
CALLED = {"own_exports", "take_in", "reserve", "finish", "fail", "open_view", "approve", "reject", "deliver", "note_backup"}
RELATIONS = 13  # twelve tables and the view

failures = []


def check(what, passed, found=""):
    print("ok  " if passed else "FAIL", what, "" if passed else found, flush=True)
    failures.extend([] if passed else [what])


def refused(airlock, what, reason, sql):
    try:
        found = airlock.psql(sql)
    except subprocess.CalledProcessError as error:
        check(f"refused: {what}", reason in error.stdout, error.stdout)
    else:
        check(f"refused: {what}", False, f"it returned {found!r}")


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
    check(f"{when}: the backup may call note_backup, and nobody may call anything else",
          airlock.psql(EXECUTE) == "airlock_backup|note_backup", airlock.psql(EXECUTE))  # fmt: skip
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


def rules(airlock, hub_image):
    """airlock_records_cases.py, on a database whose clock a test sets."""
    airlock.psql("CREATE DATABASE clocked", "postgres")
    airlock.psql("""CREATE TABLE public.clock (frozen timestamptz); INSERT INTO public.clock VALUES (now());
      GRANT USAGE ON SCHEMA public TO PUBLIC; GRANT SELECT ON public.clock TO PUBLIC;
      ALTER FUNCTION pg_catalog.clock_timestamp() RENAME TO real_clock_timestamp;
      CREATE FUNCTION pg_catalog.clock_timestamp() RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER
      AS $$ BEGIN RETURN (SELECT frozen FROM public.clock); END $$;""", "clocked")  # fmt: skip
    docker("exec", airlock.name, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-h", "/var/run/postgresql", "-U", "postgres", "-d", "clocked",
           "--single-transaction", "-f", "/opt/airlock-postgres/records.sql")  # fmt: skip
    done = subprocess.run(
        ["docker", "run", "--rm", "--name", f"{airlock.name}-cases", "--network", "none", "--user", "999:999",
         "-v", f"{airlock.volume('run')}:/var/run/postgresql", "-v", f"{airlock.files}:/files:ro", "--entrypoint", "python3", hub_image,
         "-B", "/files/airlock_records_cases.py"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )  # fmt: skip
    print(done.stdout, end="")
    failed = [line for line in done.stdout.splitlines() if line.startswith("FAIL")]
    check("every case of airlock_records_cases.py passed", done.returncode == 0 and not failed, f"exit status {done.returncode}")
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
REAL = "/usr/lib/postgresql/16/bin/pg_dump"
CUT = f'#!/usr/bin/env bash\n{REAL} "$@" && truncate --size=$(($(stat --format=%s new.tmp) / 2)) new.tmp\n'
HELD = f'#!/usr/bin/env bash\ntouch held\nwhile [ ! -e go ]; do sleep 0.1; done\nrm held go\nexec {REAL} "$@"\n'


def with_stub(airlock, name, text):
    """docker run arguments that put another pg_dump in front of the real one."""
    directory = airlock.files / name
    directory.mkdir(exist_ok=True)
    (directory / "pg_dump").write_text(text)
    for path in (directory, directory / "pg_dump"):
        path.chmod(0o755)
    return "-v", f"{directory}:/stub:ro", "-e", "PATH=/stub:/usr/local/bin:/usr/bin:/bin:/usr/lib/postgresql/16/bin"


def on_volume(airlock, script, volume="backup"):
    return docker("run", "--rm", "--user", "999:999", "-v", f"{airlock.volume(volume)}:/backup", "-w", "/backup",
                  "--entrypoint", "bash", airlock.image, "-ec", script)  # fmt: skip


def dumps(airlock, volume="backup"):
    return sorted(name for name in on_volume(airlock, "ls", volume).split() if name.endswith(".dump"))


def hold(airlock):
    """Start a backup that stops before its dump, and wait until it is there."""
    held = airlock.backup(*with_stub(airlock, "held", HELD), wait=False)
    on_volume(airlock, "for i in $(seq 300); do [ -e held ] && exit; sleep 0.1; done; exit 1")
    return held


def backups(airlock):
    status, output = airlock.backup()
    [name] = dumps(airlock)
    recorded = airlock.psql("SELECT to_char(begun AT TIME ZONE 'UTC', 'YYYYMMDD\"T\"HH24MISS\"Z\"') || '-' || encode(sha256, 'hex'), generation, "
                            "begun <= at AND at - begun < interval '1 minute' FROM airlock.backup")  # fmt: skip
    actual = on_volume(airlock, "sha256sum airlock-*").split()[0]
    check("a backup has its start and its hash in its name and on record", status == 0
          and recorded == f"{name.removeprefix('airlock-').removesuffix('.dump')}|1|t" and name.endswith(f"-{actual}.dump"), (output, name, recorded))  # fmt: skip
    check("and ends with the space that is left", re.search(r" \d[\d.]*[KMGT] left\n$", output) is not None, output)

    # Records that a dump cannot make smaller.
    airlock.psql("""INSERT INTO airlock.export (submission_id, generation, requester, session_role, submitted_at, entrypoint, purpose, code)
      SELECT gen_random_uuid(), 1, 'bulk', 'tre_s_' || repeat('0', 24) || '_' || repeat('0', 8), now(), 'psql', 'x',
        (SELECT string_agg(sha256((g || '.' || i)::bytea), '') FROM generate_series(1, 1000) i) FROM generate_series(1, 400) g""")  # fmt: skip

    status, output = airlock.backup(*with_stub(airlock, "cut", CUT))
    check("a dump that was cut in half gets no name and no note", status != 0 and dumps(airlock) == [name] and airlock.psql(NOTES) == "1", output)

    first = hold(airlock)
    second = airlock.backup(wait=False)
    time.sleep(3)
    check("a second backup waits for the first", second.poll() is None and first.poll() is None and airlock.psql(NOTES) == "1")
    on_volume(airlock, "touch go")
    outputs = [process.communicate()[0] for process in (first, second)]
    order = airlock.psql("SELECT bool_and(ok) FROM (SELECT begun >= date_trunc('second', lag(at) OVER (ORDER BY at)) AS ok FROM airlock.backup) x")
    check("two backups started together both end, one after the other", (first.returncode, second.returncode) == (0, 0)
          and airlock.psql(NOTES) == "3" and order == "t" and len(dumps(airlock)) == 2, outputs)  # fmt: skip

    # A backup that is killed holds nobody up.
    killed = hold(airlock)
    waiting = airlock.backup(wait=False)
    time.sleep(1)
    docker("kill", killed.args[killed.args.index("--name") + 1])
    killed.communicate()
    output, _ = waiting.communicate()
    check("a backup that was killed holds nobody up, and leaves nothing", waiting.returncode == 0
          and "new.tmp" not in on_volume(airlock, "rm -f held; ls"), output)  # fmt: skip

    fake = [f"airlock-202601{day:02}T{hour:02}0000Z-{'0' * 64}.dump" for day in range(1, 10) for hour in (1, 2, 3)]
    on_volume(airlock, f"touch other.dump {' '.join(fake)}")
    before = set(dumps(airlock))
    airlock.backup()
    found = dumps(airlock)
    [new] = set(found) - before
    ours = sorted((before | {new}) - {"other.dump"})
    last_of_day = {name[8:16]: name for name in ours}
    expected = set(ours[-2:]) | {last_of_day[day] for day in sorted(last_of_day)[-7:]} | {"other.dump"}
    check("it keeps the last two, the last one of each of the last 7 days, and what is no dump of its own", set(found) == expected, found)
    on_volume(airlock, "rm other.dump airlock-202601*")


def a_full_volume(airlock):
    size = int(airlock.psql("SELECT pg_database_size('airlock')"))
    volume, need = 48 * 2**20, size * 3 // 2
    names = [f"airlock-2026010{day}T000000Z-{'0' * 64}.dump" for day in range(1, 5)]

    def fill(count, share):
        on_volume(airlock, "rm -f *", "small")
        on_volume(airlock, f"for name in {' '.join(names[:count])}; do head -c {int((volume - need) * share)} /dev/zero > $name; done", "small")

    notes = airlock.psql(NOTES)
    fill(3, 0.6)
    status, output = airlock.backup(volume="small")
    check("a volume without room keeps the last two, and the backup fails", status != 0 and "no room for a dump" in output
          and dumps(airlock, "small") == names[1:3] and airlock.psql(NOTES) == notes, (output, dumps(airlock, "small")))  # fmt: skip
    fill(4, 0.45)
    status, output = airlock.backup(volume="small")
    found = dumps(airlock, "small")
    check("the oldest go when that makes room", status == 0 and found[:-1] == names[2:4] and len(found) == 3, (output, found))


def restore(airlock, source):
    """The pipe of the contract, from a command in the directory of the dumps. Returns its exit status."""
    script = (f'set -o pipefail; docker run --rm -v {airlock.volume("backup")}:/backup:ro -w /backup --entrypoint sh {airlock.image} -c "{source}" |'
              f" docker exec -i {airlock.name} pg_restore -h /var/run/postgresql -U postgres -d airlock --exit-on-error")  # fmt: skip
    return subprocess.run(["bash", "-c", script], capture_output=True, check=False).returncode


def recovery(airlock):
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
      CREATE VIEW airlock.old_view AS SELECT 1 AS x; GRANT CREATE ON SCHEMA airlock TO airlock_web;
      ALTER ROLE airlock_web SUPERUSER; ALTER TABLE airlock.export DISABLE TRIGGER append_only""")  # fmt: skip
    airlock.stop()
    airlock.start("data2")
    the_shipped_grants(airlock, "after a restore and a restart")
    check("the functions are those of the chart, and nothing else is there", airlock.psql(FUNCTIONS) == functions
          and airlock.psql("SELECT count(*) FROM pg_class WHERE relname = 'old_view'") == "0"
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
    held = hold(airlock)
    airlock.psql("SELECT airlock.recover(2, 'during a backup')")
    on_volume(airlock, "touch go")
    output, _ = held.communicate()
    check("a backup during a recovery gets no note", held.returncode != 0 and "not a backup of the newest generation" in output, output)
    approved = airlock.psql(MAKE + "SELECT pg_temp.make('approved')")
    refused(airlock, "a download after it", "no recent backup", DELIVER.format(approved))
    status, output = airlock.backup()
    check("a new backup is on record", status == 0, output)
    check("and with it a new approval can be delivered", airlock.psql(DELIVER.format(approved)) == "n\n12")
    refused(airlock, "a download on an approval from before the restore", "this export is", DELIVER.format(ids["approved"]))
    refused(airlock, "a download of what was released before it", "this export is", DELIVER.format(ids["released"]))


def main():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    hub = values["jupyterhub"]["hub"]["image"]
    try:
        with airlock_postgres(values["postgres"]["image"]) as airlock:
            cases = airlock.files / "airlock_records_cases.py"
            cases.write_text((CHART / "tests" / cases.name).read_text())
            cases.chmod(0o644)
            the_shipped_database(airlock)
            logins(airlock)
            weak_passwords(airlock)
            rules(airlock, f"{hub['name']}:{hub['tag']}")
            backups(airlock)
            a_full_volume(airlock)
            recovery(airlock)
            the_shipped_grants(airlock, "at the end")
            airlock.stop()
            check("no password and no text of a submission is in the log", "violates check constraint" in airlock.logs
                  and not any(secret in airlock.logs for secret in (MARKER, *airlock.passwords.values())))  # fmt: skip
    except subprocess.CalledProcessError as error:
        print(error.stdout or "", f"\nFAIL: {error}", file=sys.stderr)
        return 1
    for failure in failures:
        print("FAIL", failure, file=sys.stderr)
    if not failures:
        print("OK: the records, their rules, their backup and a restore behave as specified.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
