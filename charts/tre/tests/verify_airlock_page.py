#!/usr/bin/env python3
"""Integration check: the page of the airlock in Chromium and Firefox, with the hub, the gate and the records.

Runs the pinned images in Docker with what the chart renders. Two browsers log in on the TRE hub, through a
second JupyterHub that stands in for the existing one, and come back to the page on its own host. The cases
are in airlock_page_cases.py, and what is around the servers in airlock_page_world.py. Needs Docker,
`helm dep build charts/tre` and a way to pypi.org. Contract: docs/tre-airlock.md, units 6 and 7.
"""
import base64
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor

import safe
from docker_airlock import airlock_postgres
from docker_postgres import CHART, clean_up, docker, make_readable
from test_tre_airlock_run import HERE, POD, RUN, Log, query
from tre_render import AIRLOCK, VALID_VALUES, render
from verify_hub import FAKES, IDP_CONFIG, SECRETS, by_name, gate_args, hub_args, proxy_args, write_config

BROWSERS = ("chromium", "firefox")
# Both browsers and what they need of the system, and not the package, which comes from pypi.org.
IMAGE = "mcr.microsoft.com/playwright/python:v1.57.0-noble@sha256:3de745b23fc4b33fccbcb3f592ee52dd5c80ce79f19f839c825ce23364e403c1"
PACKAGES = """\
playwright==1.57.0 --hash=sha256:284ed5a706b7c389a06caa431b2f0ba9ac4130113c3a779767dda758c2497bb1
greenlet==3.5.6 --hash=sha256:975736b002ed080d124cf81a79cb7e05cb26d6b3f5c7a7b651c0fcce70353aa1
pyee==13.0.1 --hash=sha256:af2f8fede4171ef667dfded53f96e2ed0d6e6bd7ee3bb46437f77e3b57689228
typing_extensions==4.16.0 --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8
"""
SITE = "example.org"
HUB, PAGE, LOGIN, SIBLING = (f"{name}.{SITE}" for name in ("tre", "tre-airlock", "hub", "notebooks"))
RECORDS = "airlock-postgres.tre-airlock.svc.cluster.local"
VALUES = VALID_VALUES | {"allowedUsers": ["alice", "bob", "carol"], "airlock": AIRLOCK | {"domain": PAGE, "reviewers": ["bob", "carol"]}}
API_TOKEN = secrets.token_hex(32)
DEADLINE = 600

failures = []


def check(what, passed, found=""):
    safe.write(safe.line(what, passed, found))
    failures.extend([] if passed else [what])


# What a reviewer has to see as it is, also what the controller would refuse.
CODE = "\n".join((
    "-- <script>document.title = 'owned'; alert(1)</script> &amp; <b>bold</b> <img src=x onerror=alert(1)>", "", "",
    "    SELECT  'ü \u202e txt \u27e6U+0009\u27e7 \u23ce',\t1 ;   ", "  ", "-- " + "wide " * 80, "-- " + "x" * 600, "-- fi ffi ->  !=", "SELECT 1;"))  # fmt: skip
RICH = {
    "purpose": "Counts by sex <b>for</b> the  report,\nsecond line ", "code": CODE, "statements": ["SELECT sex, count(*)\n  FROM cdm.person\n\tGROUP BY 1"],
    "outputs": [["a.csv", "sex,n\nF,20\nM,30\n"], ["b.csv", "label,n\nJosé,20\n"], ["c.csv", "sex,n\nF,20\nM,30\n"]],
    "image": "example.org/session@sha256:" + "a" * 64,
}  # fmt: skip
SHORT = RICH | {"purpose": "Counts by sex for the report", "code": "SELECT 1;\n", "statements": ["SELECT 1"], "outputs": [["a.csv", "sex,n\nShort,2137\n"]]}
IN_REVIEW = ("open", "rejected", "approved", "lost", "second", "the same", "away", "version", "removed", "tampered", "twice", "other verdict",
             *(f"{verdict} {what}" for verdict in ("reject", "approve") for what in ("at work", "on record", "not taken")))  # fmt: skip
# As large as a statement can be that the check of the evidence lets pass. On a page, a tab is a marker of 38 characters.
HEAVY = SHORT | {"settings": ["SET timezone = '" + "\t" * 3_000_000 + "'"]}


def literal(value):
    if isinstance(value, bytes):
        return f"decode('{base64.b64encode(value).decode()}', 'base64')"
    return "'" + value.replace("'", "''") + "'"


def export(airlock, person, end="bundle", hours=3, given=SHORT):
    """An export through the functions of the records, as the controller calls them. Then all of its times are moved into the past."""
    encoded, run, pod = (lambda text: base64.b64encode(text.encode()).decode()), uuid.uuid4().hex, str(uuid.uuid4())
    data = {"generation": 7}
    log = Log(*(record for text in given["statements"] for record in query(text)), *(f"statement: {text}" for text in given.get("settings", ()))).text().replace(RUN, run).replace(POD, pod)
    seen = {"job_uid": str(uuid.uuid4()), "pod_uid": pod, "pod_addresses": [HERE], "exit_code": 0, "started_at": "2026-03-02T12:00:00Z",
            "finished_at": "2026-03-02T12:01:00Z", "data_after": data, "log": encoded(log)}  # fmt: skip
    outputs = [{"name": name, "content": encoded(content)} for name, content in given["outputs"]]
    steps = {
        "bundle": f"SELECT airlock.finish(:'id', {literal(json.dumps(seen))}, {literal(json.dumps(outputs))}, sha256('checker'), '[]');",
        "files": f"SELECT airlock.fail(:'id', 'files', 'no output', {literal(json.dumps(seen))});",
        "running": "",
    }  # fmt: skip
    moved = "\n".join(
        f"UPDATE airlock.{table} SET {', '.join(f'{column} = {column} - {hours} * interval $$1 hour$$' for column in columns)} WHERE {key} = :'id';"
        for table, key, columns in (("export", "id", ("submitted_at", "at")), ("execution", "export_id", ("deadline", "at")), ("result", "export_id", ("at",)),
                                    ("check_result", "export_id", ("at",)), ("failure", "export_id", ("at",)), ("bundle", "export_id", ("at",))))  # fmt: skip
    return airlock.psql(f"""\\set QUIET on
SELECT airlock.take_in(gen_random_uuid(), '{person}', 'tre_s_{'0' * 24}_{'0' * 8}', now(), 'psql', {literal(given['purpose'])}, {literal(given['code'].encode())}, NULL) AS id \\gset
\\o /dev/null
SELECT airlock.reserve(:'id', '{run}', 'postgresql.log', {literal(given['image'])}, '{json.dumps(data)}', sha256('template'), now() + interval '1 hour');
{steps[end]}
SET session_replication_role = replica;
{moved}
UPDATE airlock.bundle SET manifest = airlock.manifest(:'id') WHERE export_id = :'id';
RESET session_replication_role;
\\o
SELECT :'id';""")  # fmt: skip


def make_exports(airlock):
    """{browser: {what: id}}. The rows of one person come from several days, because 10 of a day is the limit."""
    found = {}
    for number, browser in enumerate(BROWSERS):
        exports = found[browser] = {}
        for place, what in enumerate(IN_REVIEW):
            exports[what] = export(airlock, "alice", hours=30 + place, given=RICH if what in ("open", "approved") else SHORT)
        exports["failed"] = export(airlock, "alice", "files", hours=26 + number)
        exports["of bob"] = export(airlock, "bob", hours=26 + number)
        exports["heavy"] = export(airlock, "alice", hours=60, given=HEAVY)
        # Of the next hour, so that no full hour passes during the test.
        exports["new"] = export(airlock, "alice", hours=-1)
    export(airlock, "alice", "running", hours=2)
    return found


def certificate(work):
    safe.raw(subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=fakes",
                    "-addext", f"subjectAltName=DNS:fakes,DNS:*.{SITE}", "-keyout", work / "tls.key", "-out", work / "tls.crt"],
                   check=True, capture_output=True))  # fmt: skip


def memory_limit(container):
    number, unit = re.fullmatch("([0-9]+)([MG])i", container["resources"]["limits"]["memory"]).groups()
    return int(number) << {"M": 20, "G": 30}[unit]


def look_at_the_memory(manifests, page):
    """Since the last restart, which came before the large bundles."""
    [container] = by_name(manifests, "Deployment", "airlock-web")["spec"]["template"]["spec"]["containers"]
    peak, limit = int(docker("exec", page, "cat", "/sys/fs/cgroup/memory.peak")), memory_limit(container)
    check(f"four large bundles at once take less than half of the page's memory: {peak >> 20} of {limit >> 20} MiB", 0 < peak < limit // 2, peak >> 20)


def page_args(manifests):
    """The container of the page as its Deployment has it. (arguments, the variables that are secret)"""
    pod = by_name(manifests, "Deployment", "airlock-web")["spec"]["template"]["spec"]
    [container] = pod["containers"]
    security = container["securityContext"]
    assert security["readOnlyRootFilesystem"] and security["capabilities"] == {"drop": ["ALL"]}
    memory = memory_limit(container)
    plain = [f"{item['name']}={item['value']}" for item in container["env"] if "value" in item]
    secret = [item["name"] for item in container["env"] if "value" not in item]
    return [
        "--user", f"{pod['securityContext']['runAsUser']}:{pod['securityContext']['runAsGroup']}", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--memory", f"{memory}b", "--memory-swap", f"{memory}b", *(arg for item in (*plain, *secret) for arg in ("-e", item)),
    ], [container["image"], *container["command"]], secret  # fmt: skip


def look_at_the_log(log):
    """Method, path and status of each request, and nothing else."""
    lines = log.splitlines()
    form = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} (?:INFO|WARNING|ERROR) (?:the page listens|the configuration changed, starting again"
                      r"|request answered: [A-Z]+ /[ -~]* status=\d{3}|no answer of the database: [A-Z]+ /[ -~]* error=\w+|request failed: [A-Z]+ /[ -~]* error=Tampered"
                      r"|no reply to a decision, looking for it: POST /views/[0-9a-f-]{36}/(?:approve|reject)|[\w.]+ \w+:\d+ [\w ]+)")  # fmt: skip
    other = [line for line in lines if not form.fullmatch(line)]
    check("each line of the page's log has a form that is known", lines and not other, [safe.Raw(line) for line in other[:5]])
    parts = ("?", "code=", "state=", "too small", "planted", "sha256:", API_TOKEN, "a.csv", *(line for line in CODE.splitlines() if line.strip()))
    check("the log has no query, no form, no secret and nothing of a bundle", not any(part in log for part in parts), [part in log for part in parts])
    check("it has the paths, the requests of the callback among them", all(part in log for part in ("GET /oauth_callback status=302", "/reject status=303", "/approve status=303", "/files/1 status=200")))


def main(browsers):
    manifests = render(VALUES)
    hub_image = by_name(manifests, "Deployment", "hub")["spec"]["template"]["spec"]["containers"][0]["image"]
    postgres_image = by_name(manifests, "StatefulSet", "airlock-postgres")["spec"]["template"]["spec"]["containers"][0]["image"]
    keys = SECRETS | {"airlock-api-token": API_TOKEN}
    with airlock_postgres(postgres_image) as airlock, tempfile.TemporaryDirectory() as scratch:
        work, name = pathlib.Path(scratch), f"{airlock.name}-page"
        fakes, idp, proxy, hub, gate, world, page, cases, volume, site = (
            f"{name}-{part}" for part in ("fakes", "idp", "proxy", "hub", "gate", "world", "web", "cases", "hub-db", "site"))  # fmt: skip
        containers = (fakes, idp, proxy, hub, gate, world, page, cases)
        try:
            for directory in ("account", "gate", "page", "cases"):
                (work / directory).mkdir()
            certificate(work)
            shutil.copy(work / "tls.crt", work / "account" / "ca.crt")
            shutil.copy(work / "tls.key", work / "key.pem")
            (work / "account" / "token").write_text("t")
            (work / "account" / "namespace").write_text("tre")
            (work / "fakes.py").write_text(FAKES)
            (work / "idp.py").write_text(IDP_CONFIG)
            for path in (CHART.parent / "jupyter/files/omop_oauth.py", CHART / "tests/airlock_page_world.py"):
                shutil.copy(path, work)
            shutil.copy(CHART / "files/tre_gate.py", work / "gate")
            for path in (*(CHART / "files").glob("airlock_*.py"), *(CHART / "tests" / each for each in ("safe.py", "page_reader.py", "airlock_page_cases.py"))):
                shutil.copy(path, work / "cases")
            (work / "cases" / "requirements.txt").write_text(PACKAGES)
            for file, text in by_name(manifests, "ConfigMap", "airlock-web")["data"].items():
                (work / "page" / file).write_text(text)
            (work / "world.json").write_text(json.dumps({
                "site": SITE, "sibling": SIBLING, "records": [airlock.name, 5432],
                "upstreams": {HUB: "http://gate:8080", PAGE: "http://page:8080", LOGIN: "http://hub.jupyter.svc.cluster.local:8081"}}))  # fmt: skip
            write_config(manifests, work, keys)
            with ThreadPoolExecutor() as pool:
                pulled = pool.submit(docker, "pull", "-q", IMAGE)
                exports = make_exports(airlock)
                pulled.result()
            (work / "cases.json").write_text(json.dumps({"exports": exports, "open": RICH, "short output": SHORT["outputs"][0][1], "chart image": by_name(
                manifests, "ConfigMap", "tre-hub")["data"]["config.json"].split('"image": "')[1].split('"')[0]}))  # fmt: skip
            make_readable(work)
            # The kubelet changes them, and here the world does.
            (work / "page").chmod(0o777)

            docker("network", "create", name)
            docker("volume", "create", volume)
            docker("volume", "create", site)
            docker("run", "--rm", "--user", "0", "-v", f"{volume}:/d", "--entrypoint", "chown", hub_image, "1000:1000", "/d")
            docker("run", "-d", "--name", fakes, "--network", name, "--network-alias", "fakes", "-v", f"{work}:/work:ro", "--entrypoint", "python3", hub_image,
                   "-B", "/work/fakes.py")  # fmt: skip
            docker("run", "-d", "--name", idp, "--network", name, "--network-alias", "hub.jupyter.svc.cluster.local", "-w", "/tmp",
                   "-e", f"TRE_OAUTH_CLIENT_SECRET={SECRETS['oauth-client-secret']}", "-v", f"{work}:/work:ro", hub_image, "jupyterhub", "-f", "/work/idp.py")  # fmt: skip
            docker("run", "-d", "--name", proxy, *proxy_args(manifests, name))
            docker("run", "-d", "--name", hub, "--restart", "always", "-v", f"{volume}:/srv/jupyterhub", *hub_args(manifests, work, name))
            docker("run", "-d", "--name", gate, *gate_args(manifests, name), "-v", f"{work}/gate:/srv/tre-gate:ro", hub_image, "python3", "/srv/tre-gate/tre_gate.py")
            # The page reaches the records only through the world, and not over the network of their server.
            docker("run", "-d", "--name", world, "--user", "999:999", "--network", name, "--network-alias", "world",
                   *(arg for host in (HUB, PAGE, LOGIN, SIBLING, RECORDS) for arg in ("--network-alias", host)), "-v", f"{work}:/work",
                   "-v", f"{airlock.volume('run')}:/var/run/postgresql", "--entrypoint", "python3", hub_image, "-B", "/work/airlock_page_world.py")  # fmt: skip
            docker("network", "connect", airlock.name, world)
            args, command, secret = page_args(manifests)
            values = {"AIRLOCK_WEB_PASSWORD": airlock.passwords["airlock_web"], "JUPYTERHUB_API_TOKEN": API_TOKEN}
            assert sorted(secret) == sorted(values)
            docker("run", "-d", "--name", page, "--restart", "always", "--network", name, "--network-alias", "page", *args,
                   "-v", f"{work}/page:/etc/airlock-web:ro", *command, env=os.environ | values)  # fmt: skip
            docker("run", "--rm", "-v", f"{work}/cases:/cases:ro", "-v", f"{site}:/site", IMAGE, "pip", "install", "-q", "--no-cache-dir", "--no-deps",
                   "--only-binary", ":all:", "--require-hashes", "--target", "/site", "-r", "/cases/requirements.txt")  # fmt: skip
            for container, address in ((idp, "8081/hub/health"), (hub, "8081/hub/health"), (gate, "8080/tre-gate/healthz"), (page, "8080/healthz")):
                docker("exec", container, "python3", "-c",
                       "import time,urllib.request as u\n"
                       "for i in range(240):\n"
                       f"  try: u.urlopen('http://localhost:{address}'); break\n"
                       "  except OSError: time.sleep(0.25)\n"
                       "else: raise SystemExit('no answer')")  # fmt: skip
            mark = safe.marked()
            done = safe.raw(subprocess.run(
                ["docker", "run", "--rm", "--init", "--name", cases, "--network", name, "--shm-size", "1g", "-e", safe.MARK, "-e", "PYTHONUNBUFFERED=1",
                 "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTHONPATH=/site", "-v", f"{work}/cases:/cases:ro", "-v", f"{site}:/site:ro",
                 "-v", f"{work}/cases.json:/work/cases.json:ro", IMAGE, "python3", "/cases/airlock_page_cases.py", *browsers],
                env=os.environ | mark, text=True, capture_output=True, check=False, timeout=DEADLINE))  # fmt: skip
            lines, good = safe.outcome("airlock_page_cases.py", done.returncode, done.stdout, done.stderr, mark)
            safe.write(*lines)
            failures.extend([] if good else ["the cases"])
            look_at_the_memory(manifests, page)
            look_at_the_log(docker("logs", page))
            check("no secret is in the log of the hub", not any(value in docker("logs", hub) for key, value in keys.items() if key != "oauth-client-id"))
        except BaseException:
            for container in (hub, page, world):
                log = safe.raw(subprocess.run(["docker", "logs", "--tail", "40", container], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False))
                safe.write(f"--- {container}", *safe.log_lines(log.stdout))
            raise
        finally:
            clean_up(["rm", "-fv", *containers], ["volume", "rm", volume, site], ["network", "rm", name])
    safe.write(*(f"FAIL {failure}" for failure in failures))
    if not failures:
        safe.write(f"OK: the login, the views, the decisions, the downloads and the refusals of the page behave as specified in {' and '.join(browsers)}.")
    return 1 if failures else 0


if __name__ == "__main__":
    safe.catch_all()
    raise SystemExit(main(sys.argv[1:] or BROWSERS))
