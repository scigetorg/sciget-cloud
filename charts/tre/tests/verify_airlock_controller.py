#!/usr/bin/env python3
"""Integration check: the controller of the airlock starts and ends runs, and what is left after each crash.

Two halves, at the same time:

- **The controller's own code against real databases**, with a stand-in for Kubernetes that keeps
  Jobs and pods in memory (airlock_controller_cases.py). There every line of the tables of reasons and
  crashes is made to happen, and a controller is stopped at each request that it sends.
- **The shipped controller in k3s with Cilium**, on the oldest and the newest supported version: the
  chart's Role, quota, policies and databases, runs that are real pods, the page, and the live tests of
  live_airlock.py and live_page.py with stand-ins for the hub, the Ingress and two sessions, until the
  airlock was turned off and on again, and its records are restored from a backup of the shipped CronJob.
  No test waits for a full hour: the times on record go back by one.

Names of parts as arguments run those only: ends, outages, handoffs, killed, unanswered, lost, lock, k3s.
Needs Docker and Helm. Contract: docs/tre-airlock.md, units 4c, 5, 6 and 7.
"""
import base64
import contextlib
import datetime
import hashlib
import http.client
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlencode, urlsplit

import live_airlock
import live_check
import live_page
import safe
import verify_airlock_tre_db as databases
from docker_postgres import clean_up, docker
from test_tre_hub_files import tre_db
from test_tre_live_airlock import CHECKS as CHECKS_ON
from test_tre_live_airlock import CHECKS_OFF
from test_tre_live_page import CHECKS as CHECKS_PAGE
from test_tre_live_page import CHECKS_AGAIN, CHECKS_APPROVED, CHECKS_RESTORED
from tre_render import AIRLOCK, VALID_VALUES, render
from verify_airlock_frame import VERSIONS, cluster, decoded_json_strings, has_authorization, logins_of, made_by_others, pod, psql, secret_forms, start, turn_off
from verify_airlock_job import RESOURCES, expect, import_image, stand_in

HOST, PAGE_HOST = VALID_VALUES["domain"], AIRLOCK["domain"]
CHECKS = CHECKS_ON | CHECKS_PAGE | CHECKS_OFF | CHECKS_AGAIN | CHECKS_APPROVED | CHECKS_RESTORED
# The first two have a session, and the live tests need all exports that the first one has. Five others, because four may run at the same time.
PEOPLE = ("alice@example.org", "bob", "carol", "dave", "erin", "frank", "grace")
REVIEWERS = "bob", "grace"
# Long enough for the longest of the other runs on a slow machine, and the time that test 16 takes. The longest one waits
# through tests 4 to 6: 163 seconds at a load of 6 on 8 processors, and more than 180 at a load above 20.
SECONDS = 300
# How long one version may take before it is ended, and then how long its clean-up may.
LONGEST, ENDING = 3600, 180
# What the live tests ask of a cluster and k3s here does not have, one by one. Everything else has to pass.
# That these two are failures there, and no skips, is what this shows.
NOT_HERE = {
    "there is a log store to look into",  # No Loki. The chart's Alloy is checked in test_tre_live_check.py, and the queries in test_tre_live_airlock.py.
    "one of them was on another node than the TRE database",  # One node.
}
# Distinct fixture markers for purpose and SQL submissions, checked in every log and event.
PURPOSE_MARKER = f"purpose-marker-{secrets.token_hex(8)}"
SQL_MARKER = f"sql-marker-{secrets.token_hex(8)}"
# What the program of the_quota writes. Its many rows are in the order of no sort of text or numbers that somebody would do on the way.
BY_YEAR = "SELECT year_of_birth AS year, count(*) AS n FROM cdm.person GROUP BY 1 ORDER BY 1 DESC"
# Where a changed controller writes the passwords of the runs that it makes. No log and no volume.
NOTED = "/dev/shm/noted"
AFTER_LOKI = {"the log store has a log and an event from after the end of the run", "it has no log and no event of tre-run and tre-airlock", "and no line with what the run printed"}
# Of airlock_controller_cases.py, which only the image of the hub can import.
IN_MEMORY = ("ends", "outages", "handoffs", "killed", "unanswered", "lost", "lock")


# ------------------------------------------- With a stand-in for Kubernetes


def part_of(name):
    def part(there):
        there.turn(there.on)
        there.seal()
        [template] = [m["template"] for m in databases.MANIFESTS if m["kind"] == "PodTemplate"]
        (there.tre.files / "template.json").write_text(json.dumps(template))
        # Another address for the controller than for the pods, as in a cluster.
        try:
            docker("network", "connect", "--alias", "tre-for-the-controller", there.airlock.name, there.tre.name)
            there.cases(name, "airlock_controller_cases.py")
        finally:
            clean_up(["network", "disconnect", "-f", there.airlock.name, there.tre.name])

    part.__name__ = name
    return part


# --------------------------------------------------------------------- In k3s


def rendered(session_image, **airlock):
    """What the chart has for the databases and the airlock, the policies of the sessions, and the configuration of the hub. Without cert-manager and the hub."""
    values = VALID_VALUES | {
        "image": session_image, "allowedUsers": list(PEOPLE), "session": {"nodeSelector": {"kubernetes.io/os": "linux"}},
        "airlock": AIRLOCK | {"reviewers": list(REVIEWERS), "run": {"maxSeconds": SECONDS, "resources": RESOURCES}} | airlock,
        "dataClassification": "synthetic-and-open-only", "postgres": {"testFixture": True},
    }  # fmt: skip

    def wave(m):
        return int(m["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0))

    def is_here(m):
        if m["kind"] in ("Issuer", "Certificate"):
            return False
        return m["metadata"].get("namespace") in ("tre-data", "tre-run", "tre-airlock") or m["kind"] in ("Namespace", "CiliumNetworkPolicy") or (
            m["kind"].startswith("Validating") or (m["kind"], m["metadata"]["name"]) == ("ConfigMap", "tre-hub"))  # fmt: skip

    manifests = [m for m in sorted(render(values), key=wave) if is_here(m)]
    for m in manifests:
        if m["kind"] == "ConfigMap" and "airlock_controller.py" in m["data"]:
            # A pass each second, so that this takes minutes.
            expect("the script has its pause", m["data"]["airlock_controller.py"].count("\nPASS_SECONDS = 10\n") == 1)
            m["data"]["airlock_controller.py"] = m["data"]["airlock_controller.py"].replace("\nPASS_SECONDS = 10\n", "\nPASS_SECONDS = 1\n")
    return manifests


def a_session(person, image, address):
    """(the SQL that makes its role, as the hub does it, and its pod). The gateway and the program of the desktop only wait."""
    role, password = f"{tre_db.role_prefix(person)}_{secrets.token_hex(4)}", secrets.token_urlsafe(32)
    until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)
    statements = (
        f"CREATE ROLE {role} NOLOGIN; GRANT {tre_db.READER_ROLE}, {tre_db.SUBMITTER_ROLE} TO {role} WITH INHERIT TRUE, SET FALSE;"
        f" ALTER ROLE {role} WITH LOGIN CONNECTION LIMIT 5 PASSWORD '{tre_db.scram_verifier(password)}' VALID UNTIL '{until.isoformat()}'")
    made = pod(f"jupyter-{person.partition('@')[0]}", "tre")
    made["spec"]["terminationGracePeriodSeconds"] = 0
    made["metadata"] |= {"labels": live_check.SESSION_LABELS, "annotations": {live_check.USERNAME: person}}
    [web] = made["spec"]["containers"]
    env = {"PGHOST": address, "PGPORT": "5432", "PGDATABASE": "tre", "PGUSER": role, "PGPASSWORD": password, "PGSSLMODE": "require", "PGCHANNELBINDING": "require"}
    made["spec"]["containers"] = [
        web | {"name": "gateway", "command": ["httpd", "-f", "-p", "8000", "-h", "/etc"]},
        web | {"name": "desktop", "image": image, "command": ["sleep", "infinity"], "env": [{"name": name, "value": value} for name, value in env.items()],
               "securityContext": web["securityContext"] | {"runAsUser": 1000}},
    ]  # fmt: skip
    return statements, made


def start_session(k3s, person, image):
    """A new one, as when a person stops theirs in the hub and starts it again. Returns its password."""
    address = k3s.kubectl("-n", "tre-data", "get", "service", "tre-postgres", "-o", "jsonpath={.spec.clusterIP}")
    statements, made = a_session(person, image, address)
    live_airlock.lines_of("tre", statements)
    name = made["metadata"]["name"]
    k3s.kubectl("-n", "tre", "delete", "pod", name, "--ignore-not-found", "--wait=true")
    k3s.apply([made])
    k3s.kubectl("-n", "tre", "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=120s", deadline=time.monotonic() + 130)
    return {item["value"] for container in made["spec"]["containers"] for item in container.get("env", ()) if item["name"] == "PGPASSWORD"}


# What the page asks the hub: whose login a code is, and who has a token. A code is `name~` and something random, and is the token as well.
THE_HUB = """
import http.server, json, os, urllib.parse
class Hub(http.server.BaseHTTPRequestHandler):
    def answer(self, status, found):
        body = json.dumps(found).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
        good = self.path == "/hub/api/oauth2/token" and form["client_id"] == "service-tre-airlock"
        self.answer(200 if good else 403, {"access_token": form["code"]} if good else {})
    def do_GET(self):
        name, _, more = self.headers.get("Authorization", "").removeprefix("token ").partition("~")
        good = self.path == "/hub/api/user" and more and not os.path.exists(f"/tmp/out-{name}")
        scopes = ["access:services!service=tre-airlock", "read:users:name!user=" + name]
        self.answer(200 if good else 403, {"kind": "user", "name": name, "admin": False, "groups": [], "scopes": scopes, "session_id": None} if good else {})
    def log_message(self, *_):
        pass
http.server.ThreadingHTTPServer(("", 8081), Hub).serve_forever()
"""
# What Traefik does for the page, without TLS. It writes down each request.
THE_INGRESS = """
import http.client, http.server
class Ingress(http.server.BaseHTTPRequestHandler):
    def forward(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        page = http.client.HTTPConnection("airlock-web.tre-airlock.svc.cluster.local", 8080, timeout=30)
        try:
            page.request(self.command, self.path, body=body, headers=dict(self.headers.items()))
            reply = page.getresponse()
            status, headers, content = reply.status, reply.getheaders(), reply.read()
        except OSError:
            status, headers, content = 502, [], b""
        self.send_response_only(status)
        for name, value in headers:
            if name.lower() not in ("connection", "transfer-encoding", "content-length"):
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)
        # As the access log of Traefik in its common form.
        print(f'{self.client_address[0]} - - [{self.log_date_time_string()}] "{self.command} {self.path} HTTP/1.1" {status} {len(content)} "{self.headers.get("Referer", "-")}"'
              f' "-" 1 "airlock-web@kubernetes" "http://airlock-web:8080" 1ms', flush=True)
    do_GET = do_POST = forward
    def log_message(self, *_):
        pass
http.server.ThreadingHTTPServer(("", 8000), Ingress).serve_forever()
"""


def a_server(name, namespace, labels, image, script, port, **service):
    """A pod with this Python program, and its Service."""
    made = pod(name, namespace)
    made["metadata"]["labels"] = labels
    made["spec"]["containers"][0] |= {"image": image, "command": [live_check.PYTHON, "-I", "-c", script], "readinessProbe": {"tcpSocket": {"port": port}}}
    return [made, {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": namespace}, "spec": {"selector": labels, "ports": [{"port": port}]} | service}]


class Page:
    """The way of a browser to the page, and the logins of the three people."""

    def __init__(self, k3s):
        self.k3s, self.tokens = k3s, set()
        address = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", k3s.name).strip()
        port = int(k3s.kubectl("-n", "traefik", "get", "service", "traefik", "-o", "jsonpath={.spec.ports[0].nodePort}"))
        live_check.Outside.connection = lambda outside, plain=False: http.client.HTTPConnection(address, port, timeout=30)

    @staticmethod
    def ask(path, *cookies):
        """(status, Location, {name: value} of the cookies that it sets)"""
        connection = live_check.Outside(PAGE_HOST).connection()
        connection.request("GET", path, headers={"Cookie": "; ".join(cookies)} if cookies else {})
        reply = connection.getresponse()
        reply.read()
        return reply.status, reply.headers["Location"], [text.partition(";")[0] for text in reply.headers.get_all("Set-Cookie") or []]

    def log_in(self, name):
        """The cookie, as an operator copies it from a browser: with its name."""
        status, location, state = self.ask("/exports")
        way = urlsplit(location or "")
        expect("the page sends a browser without a login to the hub", (status, way.hostname, way.path) == (302, HOST, "/hub/api/oauth2/authorize"), status)
        code = f"{name}~{secrets.token_hex(16)}"
        self.tokens.add(code)
        asked = urlencode({"code": code, "state": parse_qs(way.query)["state"][0]})
        status, location, cookies = self.ask(f"/oauth_callback?{asked}", *state)
        [cookie] = [each for each in cookies if each.startswith(f"{live_page.COOKIE}=")] or [None]
        expect("the login comes back to the page", (status, urlsplit(location or "").path) == (302, "/exports") and cookie, status)
        return cookie

    def people(self, folder):
        for role, name in zip(live_page.ROLES, (PEOPLE[0], *REVIEWERS)):
            pathlib.Path(folder, role).write_text(f"{self.log_in(name)}\n")
        return live_page.cookies_in(pathlib.Path(folder))

    def log_out(self, name):
        self.k3s.kubectl("-n", "tre", "exec", "hub", "--", "touch", f"/tmp/out-{name}")


def closes_the_load(k3s):
    """docs/tre-airlock.md, "Turn on", step 4, with the names of the generation before it."""
    psql(k3s, "tre", "SELECT airlock.close_load(opened.generation, last.dataset, last.dataset_version, last.vocabulary_version)"
         " FROM airlock.dataset opened, (SELECT * FROM airlock.dataset WHERE sealed_at IS NOT NULL ORDER BY generation DESC LIMIT 1) last WHERE opened.sealed_at IS NULL")  # fmt: skip
    for command in ("restart",), ("status", "--timeout=300s"):
        k3s.kubectl("-n", "tre-data", "rollout", *command, "statefulset/tre-postgres", deadline=time.monotonic() + 310)


def makes_a_backup(k3s):
    """docs/tre-airlock.md, "Turn on", step 5."""
    job = f"airlock-backup-{time.time_ns()}"
    k3s.kubectl("-n", "tre-airlock", "create", "job", "--from=cronjob/airlock-backup", job)
    k3s.kubectl("-n", "tre-airlock", "wait", "--for=condition=complete", "--timeout=300s", f"job/{job}", deadline=time.monotonic() + 310)


class Restore:
    """docs/tre-airlock.md, "Restore", as an operator does it, in the three parts in which live test 18 asks for it."""

    AIRLOCK = "-n", "tre-airlock"
    SERVERS = "deployment/airlock-controller", "deployment/airlock-web"

    def __init__(self, k3s, manifests):
        self.k3s = k3s
        [self.image] = {m["spec"]["template"]["spec"]["containers"][0]["image"] for m in manifests if (m["kind"], m["metadata"]["name"]) == ("StatefulSet", "airlock-postgres")}

    def ask(self, *args, seconds=60, **more):
        return self.k3s.kubectl(*self.AIRLOCK, *args, deadline=time.monotonic() + seconds, **more)

    def psql(self, sql):
        return self.ask("exec", "airlock-postgres-0", "-c", "postgres", "--", "psql", "-U", "postgres", "-d", "airlock", "-v", "ON_ERROR_STOP=1", "-XAtqc", sql).strip()

    def is_gone(self, label):
        self.k3s.until(f"no pod {label} is there", lambda deadline: not self.ask("get", "pods", "-l", f"app={label}", "-o", "name").strip(), seconds=150)

    def is_up(self):
        self.ask("rollout", "status", "statefulset/airlock-postgres", "--timeout=180s", seconds=190)

    def newest_dump(self):
        """Steps 1 to 5, after a new backup."""
        makes_a_backup(self.k3s)
        self.ask("scale", "--replicas=0", *self.SERVERS)
        self.ask("patch", "cronjob", "airlock-backup", "-p", '{"spec": {"suspend": true}}')
        self.is_gone("airlock-controller")
        self.is_gone("airlock-web")

        def no_backup_runs(_):
            jobs = json.loads(self.ask("get", "jobs", "-l", "app=airlock-backup", "-o", "json"))["items"]
            ended = [job for job in jobs if any(each["type"] in ("Complete", "Failed") and each["status"] == "True" for each in job["status"].get("conditions", ()))]
            return jobs and len(ended) == len(jobs) and not self.ask("get", "pods", "-l", "app=airlock-backup", "--field-selector=status.phase!=Succeeded,status.phase!=Failed", "-o", "name").strip()

        self.k3s.until("every Job of the backup has ended", no_backup_runs, seconds=150)
        self.ask("scale", "--replicas=0", "statefulset/airlock-postgres")
        self.is_gone("airlock-postgres")
        volumes = {"data": "airlock-postgres-data", "backup": "airlock-backup"}
        locked = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
        self.k3s.apply([{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "operator", "namespace": "tre-airlock"}, "spec": {
            "automountServiceAccountToken": False, "restartPolicy": "Never", "terminationGracePeriodSeconds": 0,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 999, "runAsGroup": 999, "fsGroup": 999, "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "operator", "image": self.image, "command": ["sleep", "infinity"], "securityContext": locked,
                            "volumeMounts": [{"name": name, "mountPath": f"/{name}", "readOnly": name == "backup"} for name in volumes]}],
            "volumes": [{"name": name, "persistentVolumeClaim": {"claimName": claim}} for name, claim in volumes.items()],
        }}])  # fmt: skip
        self.ask("wait", "--for=condition=Ready", "pod/operator", "--timeout=120s", seconds=130)
        self.ask("exec", "operator", "--", "mv", "/data/pgdata", "/data/pgdata.before")
        self.ask("scale", "--replicas=1", "statefulset/airlock-postgres")
        self.is_up()
        *_, dump = sorted(name for name in self.ask("exec", "operator", "--", "ls", "/backup").split() if name.endswith(".dump"))
        digest = self.ask("exec", "operator", "--", "sha256sum", f"/backup/{dump}").split()[0]
        expect("the dump has the hash in its name", dump.endswith(f"-{digest}.dump"))
        self.psql("DROP SCHEMA airlock CASCADE")
        status, said = self.k3s.run("sh", "-c", f"set -o pipefail; kubectl -n tre-airlock exec operator -- cat /backup/{dump} | kubectl -n tre-airlock exec -i airlock-postgres-0 -c postgres --"
                                    " pg_restore -U postgres -d airlock --exit-on-error", deadline=time.monotonic() + 120)  # fmt: skip
        expect("the dump is restored", status == 0, said)
        self.ask("delete", "pod", "operator", "airlock-postgres-0", "--wait=true", seconds=150)
        self.is_up()

    def recover(self):
        """Step 6."""
        newest = self.psql("SELECT max(id) FROM airlock.generation")
        self.psql(f"SELECT airlock.recover({newest}, 'a live test of the restore')")

    def resume(self):
        """Steps 7 and 8."""
        self.ask("patch", "cronjob", "airlock-backup", "-p", '{"spec": {"suspend": false}}')
        makes_a_backup(self.k3s)
        self.ask("scale", "--replicas=1", *self.SERVERS)
        for server in self.SERVERS:
            self.ask("rollout", "status", server, "--timeout=180s", seconds=190)


def goes_back(tables, condition="true"):
    """These rows are an hour older on record. Nobody but the superuser of its pod can do that, and only like this."""
    live_airlock.lines_of("records", "SET session_replication_role = replica; "
                          + "; ".join(f"UPDATE airlock.{table} SET at = at - interval '1 hour' WHERE {condition}" for table in tables))  # fmt: skip


def without_waiting(airlock):
    """The live tests wait for parts of an hour. Here a real one may only not end while they look at something."""
    submit = airlock.submit

    def submitted(session, export, body, given=None):
        submit(session, export, body, given)
        if body == live_airlock.NOISE:
            # So it began in the hour before the one in which it will fail.
            while not airlock.state(export):
                time.sleep(0.5)
            goes_back(["export"], f"position(convert_to('{export.marker}', 'UTF8') IN code) > 0")

    airlock.submit = submitted
    # The longest stretch that has to be in one hour took 7.4 minutes: from the wait before test 17 to the first rejection.
    live_airlock.Test.wait_for_the_minutes = lambda test, *_: test.until("no full hour comes soon", lambda: airlock.into_the_hour() < live_airlock.HOUR - 900, 1000, 5)

    def an_hour_later(people):
        goes_back(["export", "failure", "bundle", "bundle_view", "decision"])
        # A manifest has the time of the receipt in it.
        live_airlock.lines_of("records", "SET session_replication_role = replica; UPDATE airlock.bundle SET manifest = airlock.manifest(export_id)")
        people.read_windows()

    live_page.People.wait_for_the_next_hour = an_hour_later


class Runs:
    """{execution: all observed passwords of its run}, of every Job that there is in tre-run from now on, however short it is there.

    The controller gives them to the Job and keeps them nowhere, so they are read while it is there, in a thread of its own.
    Every observed pair per execution is kept; a changed Job UID or password pair is refused when `all()` returns.
    """

    def __init__(self, airlock):
        self.airlock = airlock
        self.lock, self.found, self.uids, self.pairs, self.noted, self.changed = threading.Lock(), {}, {}, {}, set(), set()
        self.problem, self.is_over = None, threading.Event()
        self.version, _ = airlock.jobs_listed()
        self.thread = threading.Thread(target=self.follow, daemon=True)
        self.thread.start()

    def look(self, seconds):
        """All changes since the last one that arrived. The server keeps them for a time, and says so when it does not have them all."""
        path = f"{live_airlock.JOBS}?watch=1&allowWatchBookmarks=true&resourceVersion={self.version}&timeoutSeconds={seconds}"
        for line in live_airlock.raw(path, seconds + 30).splitlines():
            change = json.loads(line)
            if change["type"] not in ("ADDED", "MODIFIED", "DELETED", "BOOKMARK"):
                raise safe.Failed("the API server does not have all changes of the Jobs any more")
            if change["type"] != "BOOKMARK":
                metadata = change["object"]["metadata"]
                uid = metadata.get("uid")
                inner = change["object"]["spec"]["template"]["metadata"]
                execution = inner["labels"][live_airlock.EXECUTION]
                pair = tuple(inner["annotations"].get(f"tre-airlock/{whose}-password") for whose in ("reader", "writer"))
                with self.lock:
                    self.found.setdefault(execution, set()).update(pair)
                    self.pairs.setdefault(execution, set()).add(pair)
                    if execution in self.noted or not isinstance(uid, str) or not uid:
                        self.changed.add(execution)
                    elif execution in self.uids and self.uids[execution] != uid:
                        self.changed.add(execution)
                    else:
                        self.uids[execution] = uid
                    if len(self.pairs[execution]) > 1:
                        self.changed.add(execution)
            self.version = change["object"]["metadata"]["resourceVersion"]

    def note(self, execution, passwords):
        """Record the passwords of a run that never got a Job, refusing if a Job already had it."""
        with self.lock:
            expect("and its passwords are known without a Job", execution not in self.found and len(passwords) == 2, len(passwords))
            self.found[execution] = set(passwords)
            self.noted.add(execution)

    def follow(self):
        while not self.is_over.is_set():
            try:
                self.look(10)
            except (live_check.CannotCheck, subprocess.TimeoutExpired, json.JSONDecodeError):
                # The next look goes on from the last change that arrived.
                time.sleep(1)
            except Exception as error:  # noqa: BLE001
                self.problem = error
                return

    def all(self):
        """Once, after the last run. Ensures the watch has reached a fresh list of the Jobs."""
        self.is_over.set()
        self.thread.join(60)
        if self.problem or self.thread.is_alive():
            raise safe.Failed("the Jobs could not be followed", self.problem)
        goal = int(self.airlock.jobs_listed()[0])
        deadline, empties = time.monotonic() + 60, 0
        while True:
            before = self.version
            self.look(3)
            if int(self.version) >= goal:
                break
            if self.version == before:
                empties += 1
                if empties >= 5 or time.monotonic() >= deadline:
                    raise safe.Failed("the watch did not reach the end of the Jobs", int(self.version), goal)
                time.sleep(1)
            else:
                empties = 0
        if self.changed:
            raise safe.Failed("a Job changed its UID or passwords while it was followed", len(self.changed))
        return self.found


def _merge_streams(streams):
    """Deduplicate consecutive streams of one pod only when one is an exact prefix of the other."""
    kept = []
    for text in streams:
        if not text:
            continue
        if kept and text.startswith(kept[-1]):
            kept[-1] = text
        elif kept and kept[-1].startswith(text):
            continue
        else:
            kept.append(text)
    return "".join(kept)


class ControllerLogs:
    """Follows every pod of airlock-controller in tre-airlock through its termination, so no final log line is lost.

    Any failed log stream during deletion, failed final snapshot, or unfinished follower fails `close()` with measured diagnostics.
    """

    def __init__(self, k3s, airlock):
        self.k3s, self.airlock = k3s, airlock
        self.lock, self.is_over = threading.Lock(), threading.Event()
        self.streams, self.live, self.threads, self.processes = {}, {}, {}, {}
        self.completed, self.stopping, self.errors = set(), set(), []
        self.refresh()
        self.watcher = threading.Thread(target=self.watch, daemon=True)
        self.watcher.start()

    def _record(self, uid, text):
        if not text:
            return
        bucket = self.streams.setdefault(uid, [])
        if bucket and text.startswith(bucket[-1]):
            bucket[-1] = text
        elif bucket and bucket[-1].startswith(text):
            return
        else:
            bucket.append(text)

    def _pod_text(self, uid, extra=""):
        return _merge_streams([*self.streams.get(uid, ()), self.live.get(uid, ""), extra])

    def attach(self, uid, name):
        with self.lock:
            if self.is_over.is_set() or uid in self.completed or uid in self.stopping:
                return
            existing = self.threads.get(uid)
            if existing is not None and existing.is_alive():
                return
            self.streams.setdefault(uid, [])
            thread = threading.Thread(target=self.follow_pod, args=(uid, name), daemon=True)
            self.threads[uid] = thread
            thread.start()

    def _pod_state(self, name):
        """Return (terminating, running, container_identity) from pod JSON when available, else None."""
        try:
            pod = json.loads(str(self.k3s.kubectl("-n", "tre-airlock", "get", "pod", name, "-o", "json")))
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(pod, dict) or "metadata" not in pod:
            return None
        terminating = bool((pod.get("metadata") or {}).get("deletionTimestamp"))
        statuses = (pod.get("status") or {}).get("containerStatuses") or []
        running = any("running" in (status.get("state") or {}) for status in statuses if isinstance(status, dict))
        identity = tuple((status.get("name"), status.get("restartCount"), status.get("containerID")) for status in statuses if isinstance(status, dict))
        return terminating, running, identity

    def follow_pod(self, uid, name):
        """Stream from start of the container until it exits (EOF), retrying while it is still starting."""
        list_failures, clean_eof, clean_identity = 0, False, None
        while not self.is_over.is_set():
            command = ["docker", "exec", self.k3s.name, "kubectl", "-n", "tre-airlock", "logs", "-f", name, "--tail=-1"]
            chunks = []
            with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as process:
                with self.lock:
                    stopping = self.is_over.is_set() or uid in self.stopping
                    if not stopping:
                        self.processes[uid] = process
                if stopping:
                    with contextlib.suppress(OSError):
                        process.terminate()
                    process.wait()
                    return
                for line in process.stdout:
                    chunks.append(line)
                    with self.lock:
                        self.live[uid] = "".join(chunks)
                status = process.wait()
            stream_text = "".join(chunks)
            with self.lock:
                self._record(uid, stream_text)
                self.live.pop(uid, None)
                self.processes.pop(uid, None)
                stopping = self.is_over.is_set() or uid in self.stopping
            if stopping:
                return
            if status == 0:
                clean_eof = True
            elif stream_text:
                clean_eof = False
            try:
                current = self.airlock.controllers()
                list_failures = 0
            except Exception:  # noqa: BLE001
                list_failures += 1
                if list_failures >= 5:
                    with self.lock:
                        self.errors.append(f"controller pod {uid}: could not list controller pods")
                    return
                self.is_over.wait(0.5)
                continue
            if uid not in current:
                with self.lock:
                    if status == 0 or (clean_eof and not stream_text):
                        self.completed.add(uid)
                    else:
                        self.errors.append(f"controller pod {uid}: log stream exited {status} during deletion")
                return
            if clean_eof:
                state = self._pod_state(name)
                if state is not None:
                    terminating, running, identity = state
                    if not terminating and running:
                        clean_eof = False
                        clean_identity = None
                        self.is_over.wait(0.5)
                        continue
                    if status == 0:
                        clean_identity = identity
                    while not self.is_over.is_set():
                        if self.is_over.wait(0.5):
                            return
                        try:
                            still_there = uid in self.airlock.controllers()
                            list_failures = 0
                        except Exception:  # noqa: BLE001
                            list_failures += 1
                            if list_failures >= 5:
                                with self.lock:
                                    self.errors.append(f"controller pod {uid}: could not list controller pods")
                                return
                            continue
                        if not still_there:
                            with self.lock:
                                self.completed.add(uid)
                            return
                        next_state = self._pod_state(name)
                        if next_state is None:
                            continue
                        next_terminating, next_running, next_identity = next_state
                        if not next_terminating and (next_running or (clean_identity is not None and next_identity != clean_identity)):
                            clean_eof = False
                            clean_identity = None
                            break
                    continue
                if status == 0 and stream_text:
                    # Fallback when pod status is unavailable: poll briefly before following a possible restart.
                    for _ in range(4):
                        if self.is_over.wait(0.5):
                            return
                        try:
                            if uid not in self.airlock.controllers():
                                with self.lock:
                                    self.completed.add(uid)
                                return
                        except Exception:  # noqa: BLE001
                            break
                else:
                    self.is_over.wait(0.5)
            else:
                self.is_over.wait(0.5)

    def refresh(self):
        try:
            current = self.airlock.controllers()
        except Exception:  # noqa: BLE001
            return
        for uid, name in current.items():
            self.attach(uid, name)

    def watch(self):
        while not self.is_over.is_set():
            self.refresh()
            self.is_over.wait(2)

    def wait_for(self, uid, timeout=30):
        """Wait for a deleted controller pod's log follower to finish reading through termination."""
        with self.lock:
            thread = self.threads.get(uid)
        if thread:
            thread.join(timeout)
            if thread.is_alive():
                with self.lock:
                    self.errors.append(f"controller pod {uid}: log follower did not finish within {timeout}s")

    def captured_text(self):
        """Best-effort concatenation of already-captured per-pod streams, without making cluster calls."""
        with self.lock:
            return "".join(self._pod_text(uid) for uid in self.streams)

    def text(self):
        """All collected controller output so far, merging each pod independently."""
        self.refresh()
        try:
            current = self.airlock.controllers()
        except Exception:  # noqa: BLE001
            current = {}
        snapshots = {}
        for uid, name in current.items():
            with contextlib.suppress(Exception):
                snapshots[uid] = str(self.k3s.kubectl("-n", "tre-airlock", "logs", name, "--tail=-1"))
        with self.lock:
            uids = list(dict.fromkeys([*self.streams, *snapshots]))
            return "".join(self._pod_text(uid, snapshots.get(uid, "")) for uid in uids)

    def close(self, timeout=30):
        """Finish reading every terminated pod, snapshot every surviving pod, and fail if any pod's log is incomplete."""
        try:
            current = self.airlock.controllers()
        except Exception as error:  # noqa: BLE001
            with self.lock:
                self.is_over.set()
                processes = list(self.processes.values())
            for process in processes:
                with contextlib.suppress(OSError):
                    process.terminate()
            raise safe.Failed("could not list controller pods when closing logs", error) from None
        for uid, name in current.items():
            self.attach(uid, name)
        with self.lock:
            ended = [(uid, thread) for uid, thread in self.threads.items() if uid not in current]
        for uid, thread in ended:
            thread.join(timeout)
            with self.lock:
                if thread.is_alive():
                    self.errors.append(f"controller pod {uid}: log follower did not finish before close")
                elif uid not in self.completed:
                    self.errors.append(f"controller pod {uid}: log stream did not complete cleanly")
        for uid, name in current.items():
            try:
                snap = str(self.k3s.kubectl("-n", "tre-airlock", "logs", name, "--tail=-1"))
            except Exception as error:  # noqa: BLE001
                with self.lock:
                    thread = self.threads.get(uid)
                if thread:
                    thread.join(timeout)
                with self.lock:
                    if uid not in self.completed:
                        self.errors.append(f"controller pod {uid}: final log snapshot failed")
                        snap = ""
                    else:
                        snap = ""
            else:
                with self.lock:
                    self._record(uid, snap)
            with self.lock:
                self.stopping.add(uid)
        with self.lock:
            self.is_over.set()
            processes = list(self.processes.values())
            threads = list(self.threads.items())
        for process in processes:
            with contextlib.suppress(OSError):
                process.terminate()
        for uid, thread in threads:
            thread.join(timeout)
            if thread.is_alive():
                with self.lock:
                    self.errors.append(f"controller pod {uid}: follower still alive after close")
        self.watcher.join(timeout)
        with self.lock:
            if self.watcher.is_alive():
                self.errors.append("controller log watcher still alive after close")
            errors = list(dict.fromkeys(self.errors))
            combined = "".join(self._pod_text(uid) for uid in self.streams)
        if errors:
            raise safe.Failed("the log of a controller pod was incomplete", safe.Plain("; ".join(errors)))
        return combined


class There:
    """The cluster, and the controller's log for as long as this looks. `logins` are the original passwords of the databases and the sessions."""

    def __init__(self, k3s, manifests, logins):
        self.k3s, self.manifests, self.logins, self.live_secrets = k3s, manifests, set(logins), set()
        self.airlock = live_airlock.Airlock()
        self.page_log, self.runs = "", Runs(self.airlock)
        self.controller_logs = ControllerLogs(k3s, self.airlock)
        # Keep each deleted controller pod's output through its termination.
        delete = self.airlock.delete_controller

        def delete_and_keep(name, at_once=False):
            self.controller_logs.refresh()
            uids = [uid for uid, pod_name in self.airlock.controllers().items() if pod_name == name]
            delete(name, at_once)
            for uid in uids:
                self.controller_logs.wait_for(uid)

        self.airlock.delete_controller = delete_and_keep

    @property
    def log(self):
        return self.controller_logs.text()

    def controller(self, *manifests):
        """Apply these, and have a new controller. What the one before it said is kept through its termination."""
        self.controller_logs.refresh()
        before = list(self.airlock.controllers())
        self.k3s.apply(manifests)
        self.k3s.kubectl("-n", "tre-airlock", "rollout", "restart", "deployment/airlock-controller")
        self.airlock.controller_is_back()
        for uid in before:
            self.controller_logs.wait_for(uid)
        self.controller_logs.refresh()

    def keep_log(self):
        """Ensure every current controller pod is being followed."""
        self.controller_logs.refresh()

    def keep_page_log(self):
        self.page_log += "\n".join(self.airlock.page_log(pod) for pod in self.airlock.page_pods())

    def submit(self, person, entrypoint, code):
        """As the row of a session, which this person does not need to have here."""
        marker = f"tre-live-check-{secrets.token_hex(8)}"
        prefix = f"-- {marker} {SQL_MARKER}\n" if entrypoint == "psql" else f"# {marker}\n"
        code = prefix + code
        purpose = f"Counts by gender for a test {PURPOSE_MARKER}"
        live_airlock.lines_of("tre", "INSERT INTO airlock.submission (session_role, entrypoint, purpose, code) VALUES"
                              f" ('{tre_db.role_prefix(person)}_0123abcd', '{entrypoint}', '{purpose}', $program${code}$program$)")  # fmt: skip
        return live_airlock.Export(marker, 0, person)

    def until(self, what, look, seconds=120):
        began = time.monotonic()
        while not (found := look()):
            expect(f"{what}, within {seconds} seconds", time.monotonic() - began < seconds, self.k3s.table("jobs,pods", "-n", "tre-run"))
            time.sleep(0.5)
        return found

    def passes(self, number=3):
        """The controller has gone through all that it does so many times since now."""
        moment = self.airlock.clock()
        self.until("the controller goes on", lambda: self.airlock.passes_since(moment) >= number)

    def ends_with(self, what, export, reason, detail):
        state = self.until(f"{what}: it ends", lambda: (state := self.airlock.state(export)) and state["state"] not in ("submitted", "running") and state)
        expect(what, (state["state"], state["reason"], state["detail"]) == ("failed", reason, detail), state)
        return state

    def waits_for_review(self, what, export):
        state = self.until(f"{what}: it ends", lambda: (state := self.airlock.state(export)) and state["state"] not in ("submitted", "running") and state)
        expect(what, (state["state"], state["bundle"]) == ("in review", True), state)
        return state


def the_role(there):
    """What the service account may do in each namespace, compared with one that has no Role at all."""
    def rights(who, namespace):
        listed = there.k3s.kubectl("auth", "can-i", "--list", "--no-headers", "-n", namespace, "--as", f"system:serviceaccount:{who}")
        return {tuple(re.split(r"\s{2,}", line.strip())) for line in listed.splitlines() if line.strip()}

    namespaces = there.k3s.kubectl("get", "namespaces", "-o", "name").replace("namespace/", "").split()
    expect("there are other namespaces", {"tre", "tre-data", "tre-airlock", "tre-run", "default", "kube-system"} <= set(namespaces), namespaces)
    for namespace in namespaces:
        more = rights("tre-airlock:airlock-controller", namespace) ^ rights("tre-airlock:nobody", namespace)
        found = {(line[0], line[-2] if len(line) == 4 else "[]", frozenset(line[-1].strip("[]").split())) for line in more}
        expected = {("jobs.batch", "[]", frozenset(("create", "get", "list", "delete"))), ("pods", "[]", frozenset(("get", "list"))),
                    ("podtemplates", "[tre-run]", frozenset(("get",)))} if namespace == "tre-run" else set()  # fmt: skip
        expect(f"the rights of the controller in {namespace}", found == expected, found)
    for verb, resource, allowed in (
        ("create", "jobs.batch", True), ("delete", "jobs.batch", True), ("list", "pods", True), ("get", "podtemplates/tre-run", True),
        ("patch", "jobs.batch", False), ("update", "jobs.batch", False), ("deletecollection", "jobs.batch", False), ("watch", "jobs.batch", False), ("create", "cronjobs.batch", False),
        ("create", "pods", False), ("delete", "pods", False), ("patch", "pods", False), ("get", "podtemplates/other", False), ("update", "podtemplates/tre-run", False),
        ("get", "secrets", False), ("list", "secrets", False), ("get", "configmaps", False), ("get", "events", False),
        *((verb, "pods --subresource=" + part, False) for verb in ("create", "get") for part in ("log", "exec", "attach", "portforward", "ephemeralcontainers", "eviction")),
    ):  # fmt: skip
        status, said = there.k3s.run("kubectl", "-n", "tre-run", "auth", "can-i", verb, *resource.split(), "--as", live_airlock.CONTROLLER)
        answer = said.splitlines()[-1:]
        expect(f"the controller may {'' if allowed else 'not '}{verb} {resource}", (status, answer) == ((0, ["yes"]) if allowed else (1, ["no"])), said)


def the_quota(there):
    """Four runs at the same time, and what they leave is what the records say, with statuses of real containers."""
    ends = {
        "frank": ("leave()", None, None),
        "grace": ("leave(); sys.exit(7)", "code-failed", "the program ended with another status than 0"),
        "carol": ("open('/out/x.txt', 'w').write('x')", "files", "the collector refused the files"),
        "dave": ("ask('PREPARE x AS SELECT 1'); leave()", "evidence", "a statement is not supported"),
    }
    keys = {person: number for number, person in enumerate(ends, 1)}
    exports = {person: there.submit(person, "python3", live_airlock.program("a-test", keys[person], f"until_told()\n{body}\n")) for person, (body, *_) in ends.items()}
    states = {person: there.until(f"the run of {person} starts", lambda: (state := there.airlock.state(export)) and state["execution"] and state)
              for person, export in exports.items()}  # fmt: skip
    # In the order of their receipt, so this one is the fifth.
    fifth = there.submit("erin", "psql", f"\\copy ({BY_YEAR}) TO 'counts.csv' CSV HEADER\n")
    there.until("the fifth is on record", lambda: there.airlock.state(fifth))

    def four_run():
        """The pod itself is `Pending` while its first container runs."""
        pods = live_airlock.get("pods", "-n", "tre-run")
        return len(pods) == 4 and all("running" in status["state"] for pod in pods for status in pod["status"].get("initContainerStatuses", [{"state": {}}]))

    # The totals of the quota have room for the resources of four.
    there.until("four pods run", four_run)
    for person, state in states.items():
        there.until(f"the program of {person} has started", lambda: there.airlock.rows_left(state["execution"])[0] == 1)  # noqa: B023
    created, said = there.airlock.creates(live_airlock.as_written(there.airlock.template)[1])
    expect("a fifth pod is refused by the quota", not created and re.search(r"exceeded quota: tre-run, requested: \S*\bpods=1\b.* limited: \S*\bpods=4\b", said), said)
    there.passes()
    expect("the fifth export waits", there.airlock.state(fifth)["state"] == "submitted" and four_run(), there.airlock.state(fifth))
    # First one, and the others when the fifth runs: until then it could get the address of a pod whose login ended after its own
    # first mark, and would fail with `evidence`, as the contract says under "Whether it is complete".
    first, *others = exports
    there.airlock.tell(exports[first]._replace(key=keys[first]))
    there.until("the fifth has started", lambda: (state := there.airlock.state(fifth)) and state["execution"] and there.airlock.rows_left(state["execution"])[0] == 1)
    for person in others:
        there.airlock.tell(exports[person]._replace(key=keys[person]))
    for person, (_, reason, detail) in ends.items():
        if reason:
            there.ends_with(f"the program of {person}", exports[person], reason, detail)
        else:
            there.waits_for_review(f"the program of {person}", exports[person])
    there.waits_for_review("the fifth, with psql", fifth)
    its_bundle(there, fifth)
    [kept] = live_airlock.rows_of("records", "SELECT r.exit_code, r.started_at < r.finished_at OR r.started_at = r.finished_at AS times, octet_length(r.log) AS log,"
                                  " r.data_after = x.data AS data, cardinality(r.pod_addresses) AS addresses FROM airlock.result r JOIN airlock.execution x USING (export_id)"
                                  f" JOIN airlock.export e ON e.id = r.export_id WHERE position(convert_to('{fifth.marker}', 'UTF8') IN e.code) > 0")  # fmt: skip
    expect("the records keep what was seen of a run", kept.pop("log") > 500 and kept == {"exit_code": 0, "times": True, "data": True, "addresses": 1}, kept)
    [failed] = live_airlock.rows_of("records", f"SELECT r.exit_code FROM airlock.result r JOIN airlock.export e ON e.id = r.export_id WHERE position(convert_to('{exports['grace'].marker}', 'UTF8') IN e.code) > 0")
    expect("and the exit status of the program that failed", failed == {"exit_code": 7}, failed)
    there.until("no Job and no pod is left", lambda: not there.airlock.in_tre_run())


def its_bundle(there, export):
    """What the reviewer will read is what the database says, and the bundle names the program of the chart that checked it."""
    [scripts] = [m["data"] for m in there.manifests if m["kind"] == "ConfigMap" and m["metadata"]["name"] == "airlock-controller"]
    [found] = live_airlock.rows_of("records", "SELECT o.number, o.name, encode(o.content, 'hex') AS content, encode(c.checker_sha256, 'hex') AS checker, c.findings, b.manifest,"
                                   " encode(airlock.bundle_sha256(e.id), 'hex') AS sha256 FROM airlock.export e JOIN airlock.output o ON o.export_id = e.id"
                                   " JOIN airlock.check_result c ON c.export_id = e.id JOIN airlock.bundle b ON b.export_id = e.id"
                                   f" WHERE position(convert_to('{export.marker}', 'UTF8') IN e.code) > 0")  # fmt: skip
    content, checker = bytes.fromhex(found["content"]), hashlib.sha256(scripts["airlock_check.py"].encode()).hexdigest()
    counted = live_airlock.lines_of("tre", f"SELECT year || ',' || n FROM ({BY_YEAR}) found ORDER BY year DESC")
    expect("there are rows whose order can be seen", len(counted) > 10 and counted != sorted(counted), len(counted))
    # Every byte: psql ends the last line as well.
    written = "".join(f"{line}\n" for line in ("year,n", *counted)).encode()
    expect("the output of a run is on record as the program wrote it", (found["number"], found["name"], content) == (1, "counts.csv", written), (len(content), len(written)))
    expect("the check found nothing, and its program is that of the chart", (found["findings"], found["checker"]) == ([], checker), found["findings"])
    told = json.loads(found["manifest"])
    expect("the bundle names both by their hashes", (told["checker_sha256"], told["outputs"]) == (
        checker, [{"number": 1, "name": "counts.csv", "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}]))  # fmt: skip
    expect("and the stored bytes still give it", found["sha256"] == hashlib.sha256(found["manifest"].encode()).hexdigest())


def a_restart_of_the_database(there):
    # The program says by a statement in the audit log that it is at work. Before that a restart would show nothing.
    # The word is in the submission as well, which another role sent.
    # When it has lost its database it leaves a good file and ends well, as one does that does not look.
    knows = f"knows-{secrets.token_hex(8)}"
    code = f"""import os, subprocess, time
def works(sql):
    return subprocess.run(["psql", "-XAtqc", sql], capture_output=True).returncode == 0
while not works("SELECT '{knows}'"):
    time.sleep(1)
while works("SELECT 1"):
    time.sleep(1)
open(os.environ["TRE_OUT"] + "/counts.csv", "w").write("n\\n20\\n")
"""
    export = there.submit("carol", "python3", code)
    there.until("its program is at work", lambda: any(
        role.startswith("tre_r_") and " LOG:  statement: SELECT " in record for role, record in live_airlock.audit_log_of(knows)))
    execution = there.airlock.state(export)["execution"]
    there.k3s.kubectl("-n", "tre-data", "delete", "pod", "tre-postgres-0", "--wait=true")
    # It waits while the database is away and while it lets no run in, and does not fail for that.
    waiting = None

    def is_back():
        nonlocal waiting
        with contextlib.suppress(live_check.CannotCheck):
            waiting = waiting or there.submit("dave", "psql", "\\copy (SELECT count(*) AS n FROM cdm.person) TO 'counts.csv' CSV HEADER\n")
        return waiting

    there.until("the database takes a submission", is_back)
    there.ends_with("a run ends with system when its database was restarted", export, "system", "its roles had been closed before, and nothing was collected")
    expect("it had started, and nothing was collected", there.airlock.rows_left(execution) == (1, 0), there.airlock.rows_left(execution))
    there.waits_for_review("an export that arrived just after the restart", waiting)


def stopped_in_the_middle(there):
    """With a controller that waits before its request for a Job and before the end of an export, so that something can come between."""
    [scripts] = [m for m in there.manifests if m["kind"] == "ConfigMap" and "airlock_controller.py" in m["data"]]
    slow = scripts["data"]["airlock_execution.py"]
    # And one that notes both passwords of a run when it has made its roles, in its own memory: a run without a Job has them nowhere else.
    makes = "            reader_password, writer_password = open_run(tre, execution, deadline, self.limits)\n"
    expect("the script makes the roles once", slow.count(makes) == 1)
    slow = slow.replace(makes, f"""{makes}            with open("{NOTED}", "a") as file:
                file.write(f"{{execution}} {{reader_password}} {{writer_password}}\\n")
""")
    for line in ("        try:\n            self.kubernetes.create_job(job)\n", "        if failure:\n            reason, detail = failure\n"):
        expect("the script has this once", slow.count(line) == 1, line)
        slow = slow.replace(line, f"        log.info('waits')\n        time.sleep(7)\n{line}")
    there.controller(scripts | {"data": scripts["data"] | {"airlock_execution.py": slow}})

    def waits(times):
        return there.k3s.kubectl("-n", "tre-airlock", "logs", "deployment/airlock-controller", "--tail=-1").count(" INFO waits\n") == times

    # The controller is gone while it finishes a run, as when its node is lost. The next one reads all of it again.
    export = there.submit("carol", "psql", "\\copy (SELECT count(*) AS n FROM cdm.person) TO 'counts.csv' CSV HEADER\n")
    there.until("the run waits for its end", lambda: waits(2))
    state = there.airlock.state(export)
    [pod] = there.airlock.pods_of(state["execution"])
    [name] = there.airlock.controllers().values()
    there.airlock.delete_controller(name, at_once=True)
    expect("the export has not ended", there.airlock.state(export)["state"] == "running", there.airlock.state(export))
    there.airlock.controller_is_back()
    ended = there.waits_for_review("a run whose controller was gone during the finish", export)
    expect("it had one claim, one collection and one pod", there.airlock.rows_left(state["execution"]) == (1, 1) and ended["pod_uid"] == pod["metadata"]["uid"], ended)
    there.until("no Job and no pod is left", lambda: not there.airlock.in_tre_run())

    # What refuses the request below, and what it lets through, by the same rule.
    form = "the spec of the pod is not that of the PodTemplate tre-run"

    def admits(seconds):
        changed = json.loads(json.dumps(there.airlock.template))
        changed["spec"]["activeDeadlineSeconds"] = seconds
        job = live_airlock.as_written(changed)[0]
        # The deadline of the Job itself is written into the policy, and stays.
        job["spec"]["activeDeadlineSeconds"] = SECONDS + 900
        created, said = there.airlock.creates(job, "--as", live_airlock.CONTROLLER)
        return created or (f"ValidatingAdmissionPolicy 'tre-run-jobs' with binding 'tre-run-jobs' denied request: {form}" in said and "refused")

    expect("before the change the old form is admitted, and the new one is refused", (admits(SECONDS), admits(SECONDS + 1)) == (True, "refused"))

    # An upgrade of the chart comes between the reservation and the request for the Job. The policies refuse the form before it.
    [template] = [m for m in there.manifests if m["kind"] == "PodTemplate"]
    export = there.submit("dave", "psql", "SELECT 1")
    state = there.until("it is reserved", lambda: (state := there.airlock.state(export)) and state["execution"] and state)
    there.k3s.kubectl("-n", "tre-run", "patch", "podtemplate", "tre-run", "-p", json.dumps({"template": {"spec": {"activeDeadlineSeconds": SECONDS + 1}}}))
    there.ends_with("a run whose template changed after the reservation", export, "system", "nothing was collected, and the pod is not there")
    expect("it had no claim, and there is no Job", there.airlock.rows_left(state["execution"]) == (0, 0) and not there.airlock.in_tre_run())
    there.keep_log()
    refused = f"the request for the Job got no good answer: execution={state['execution']} answer=422 Invalid"
    # No Job ever had these, so nobody who follows the Jobs knows them.
    noted = dict((line[0], set(line[1:])) for line in map(str.split, there.k3s.kubectl("-n", "tre-airlock", "exec", "deployment/airlock-controller", "--", "cat", NOTED).splitlines()))
    there.runs.note(state["execution"], noted.get(state["execution"], ()))
    expect("the API server refused the request", any(line.endswith(refused) for line in there.log.splitlines()), [safe.log_lines(line) for line in there.log.splitlines() if "answer=" in line])
    expect("and after it the old form is refused, and the new one is admitted", (admits(SECONDS), admits(SECONDS + 1)) == ("refused", True))
    there.controller(scripts, template)


def which_connection_ends(there):
    """The one that holds the finish, by what it said of itself, and no other one with its name. Anybody can read a name, and take it."""
    name = f"tre-live-check-{secrets.token_hex(8)}"

    def named():
        return int(live_airlock.one_of("tre", f"SELECT count(*) FROM pg_stat_activity WHERE application_name = '{name}'"))

    # Each connection here says which one it is, and only those are ended, as in live_airlock.py. This one ends by itself, too.
    which = "SELECT pid, backend_start FROM pg_stat_activity WHERE pid = pg_backend_pid()"
    another = ["kubectl", *live_airlock.psql_in("tre", "-d", f"dbname=tre application_name={name}", "-c", which, "-c", "SELECT pg_sleep(60)")]
    holder = live_airlock.Airlock()
    with subprocess.Popen(another, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as other, contextlib.ExitStack() as ends:
        # In whatever way this ends, and each of them whatever became of the others.
        ends.callback(there.airlock.let_go, name)
        ends.callback(holder.let_go, f"{name}-2")
        said = re.fullmatch(r"(\d+)\|([\d :.+-]+)\n", other.stdout.readline())
        expect("another connection says which one it is", said)
        its_own = live_airlock.Airlock.is_connection(said.groups(), name)
        ends.callback(live_airlock.lines_of, "tre", f"SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE {its_own}")
        expect("and has the name", named() == 1, named())
        there.airlock.hold_finish(name)
        there.until("the finish is held", lambda: there.airlock.is_holding(name))
        expect("two connections have the name, and one is not gone", named() == 2 and not there.airlock.has_let_go(name), named())
        there.airlock.let_go(name)
        expect("only that of the live tests has ended", named() == 1 and other.poll() is None and there.airlock.has_let_go(name), named())

        # Behind a lock of somebody else the end of its input ends nothing.
        holder.hold_finish(f"{name}-2")
        there.until("somebody else has the lock", lambda: holder.is_holding(f"{name}-2"))
        there.airlock.hold_finish(name)
        expect("one that waits does not hold it", not there.airlock.is_holding(name))
        there.airlock.let_go(name)
        expect("and is ended as well", there.airlock.has_let_go(name) and named() == 1 and holder.is_holding(f"{name}-2"), named())


def a_late_suspension(there):
    """What puts the backup back relies on this: the API server refuses a change of an older version, whichever of the two changes of `resume_backup` it comes after."""
    resume, found = there.airlock._patch_backup, []
    there.airlock.suspend_backup("x")
    expect("the backup is suspended", there.airlock.suspends_backup())
    there.airlock.resume_backup("x")
    old = live_check.get("cronjobs", "airlock-backup", "-n", "tre-airlock")["metadata"]["resourceVersion"]

    def late(metadata, suspend):
        resume(metadata, suspend)
        try:
            resume({"resourceVersion": old, "annotations": {live_airlock.SUSPENDED_BY: "y"}}, True)
            found.append("taken")
        except live_check.CannotCheck as error:
            found.append("refused" if "Conflict" in str(error) or "the object has been modified" in str(error) else "failed")

    there.airlock._patch_backup = late
    there.airlock.resume_backup("y")
    del there.airlock._patch_backup
    job = live_check.get("cronjobs", "airlock-backup", "-n", "tre-airlock")
    expect("a request to suspend it that comes too late is refused, and nothing of it is left", found == ["refused"] * 2 and not there.airlock.suspends_backup()
           and live_airlock.SUSPENDED_BY not in job["metadata"].get("annotations", {}), found)  # fmt: skip


def the_live_tests(there, session_image):
    """As live_check.py runs them. An operator syncs when it says so."""
    others = {m["kind"]: None for m in there.manifests}
    expect("there is something to turn off", {"Role", "Deployment", "PodTemplate"} <= others.keys())
    draining, off, restore = rendered(session_image, drain=True), rendered(session_image, enabled=False), Restore(there.k3s, there.manifests)
    kept = {(m["kind"], m["metadata"].get("namespace"), m["metadata"]["name"]) for m in off}
    syncs, running = [
        lambda: start(there.k3s, draining),
        lambda: turn_off(there.k3s, [m for m in draining if (m["kind"], m["metadata"].get("namespace"), m["metadata"]["name"]) not in kept], off),
        lambda: start(there.k3s, draining),
        lambda: (closes_the_load(there.k3s), makes_a_backup(there.k3s)),
        lambda: start(there.k3s, there.manifests),
        restore.newest_dump, restore.recover, restore.resume,
    ], []  # fmt: skip

    def sync(text):
        if text.startswith("Now log"):
            page.log_out(REVIEWERS[1])
            return
        if text == live_airlock.NEW_SESSION.format(name=PEOPLE[1]):
            there.logins |= start_session(there.k3s, PEOPLE[1], session_image)
            return
        for before in running:
            before.result()
        there.keep_page_log()
        there.keep_log()
        running.append(pool.submit(syncs.pop(0)))

    def a_report():
        lines, report = [], live_check.Report()

        def said(line):
            for secret in report.secrets:
                line = line.replace(secret, "[password]")
            lines.append(line)

        report._print = said
        return lines, report

    lines, report = a_report()
    pods = live_check.get("pods", "-A")
    sessions = {person: live_check.Session(live_check.find_session(pods, person)) for person in PEOPLE[:2]}
    report.secrets.update(session.variable("PGPASSWORD") for session in sessions.values())
    live_airlock.ask_operator = sync
    # What live_check.py does before them as the two sessions, on the real database. The budget is used up and comes back.
    before, first = a_report()
    looked_at = False
    with contextlib.suppress(live_check.Unsafe), first.trying("test 3 with both sessions"):
        looked_at = live_check.check_submission(first, sessions[PEOPLE[0]], f"tre-live-check-{secrets.token_hex(8)}", PEOPLE[1], sessions[PEOPLE[1]])
    refused = {whose: sum(line.startswith(f"ok   refused: {whose} may not ") for line in before) for whose in ("the session", "the other session")}
    expect("both sessions may submit and nothing else", looked_at is True and not first.failures and not first.skipped and set(refused.values()) == {13}, (safe.Plain(first.failures), first.skipped, refused))
    page = Page(there.k3s)
    without_waiting(there.airlock)
    with ThreadPoolExecutor(1) as pool, tempfile.TemporaryDirectory() as folder:
        # In the order of live_check.py: the first one says whether anything may begin.
        expect("the state is one in which the live tests may begin", live_airlock.check_state(report, there.airlock, sessions, turn_off=True, page=True), safe.Plain(report.failures))
        cookies = page.people(folder)
        report.secrets.update(cookies.values())
        people = live_page.People(PAGE_HOST, HOST, cookies, *PEOPLE[:2])
        expect("the three people are logged in on the page", people.check_logins(report, there.airlock), safe.Plain(report.failures))
        live_airlock.still_ready(report, there.airlock, sessions)
        # What stops them is among the failures.
        with contextlib.suppress(live_check.Unsafe):
            live_airlock.check_airlock(report, there.airlock, sessions, HOST, turn_off=True, people=people, restore=True)
        for each in running:
            each.result()
    there.keep_page_log()
    there.keep_log()
    # Keep the credentials that the live suite adds apart from the original database/session logins.
    there.live_secrets |= report.secrets | page.tokens
    # Each line went through safe.shown, and `what` is a fixed text.
    safe.write(*(f"     {line}" for line in lines if line))
    # First, because the lines below would read like a defect.
    expect(live_page.ANOTHER_HOUR, not any(live_page.ANOTHER_HOUR in reminder for reminder in report.reminders), safe.Plain(report.not_shown))
    expect("the live tests fail for what is not here, and for nothing else", set(report.failures) == NOT_HERE and len(report.failures) == len(NOT_HERE), safe.Plain(report.failures))
    passed = [line[5:] for line in lines if line.startswith("ok   ")]
    expect("each other check passed, once", sorted(passed) == sorted(CHECKS - NOT_HERE - AFTER_LOKI), safe.Plain(sorted({*passed} ^ (CHECKS - NOT_HERE - AFTER_LOKI))))
    expect("none was skipped, all was shown, nothing stopped them, and nothing was left behind", not report.skipped and not report.not_shown and not report.stops and not report.left_behind and not report.reminders, (report.skipped, safe.Plain(report.not_shown), safe.Plain(report.left_behind)))
    expect("each step of the operator was asked for", not syncs)
    return report.passed


def nothing_is_in(what, text, passwords, sql_statement=False):
    """It says how much there is and never what: it would tell it itself."""
    decoded = decoded_json_strings(text)
    haystack = f"{text}\n{decoded}" if decoded else text
    code = sum(word in haystack or base64.b64encode(word.encode()).decode() in haystack for word in ("tre-live-check-", "until_told", "cdm.person", SQL_MARKER))
    purpose = int(PURPOSE_MARKER in haystack or base64.b64encode(PURPOSE_MARKER.encode()).decode() in haystack)
    sql = int(sql_statement and "SELECT " in haystack)
    known = sum(any(form in haystack for form in secret_forms(password)) for password in passwords)
    auth = int(has_authorization(text))
    expect(f"{what} has no password and no code", not code and not purpose and not sql and not known and not auth,
           {safe.Plain("parts of code"): code, safe.Plain("purpose"): purpose, safe.Plain("SQL"): sql, safe.Plain("passwords"): known, safe.Plain("authorization headers"): auth})


def to_look_for(log, runs, logins):
    """All that must be nowhere: both passwords of each run, `runs`, and `logins`. It is an error when one of a run that the controller reserved is not known, whether or not it got a Job."""
    started = set(re.findall(r" INFO run reserved: export=[0-9a-f-]{36} execution=([0-9a-f]{32})$", log, re.M))
    expect("the log of the controller has its runs", len(started) > 10, len(started))
    whole = [execution for execution, given in runs.items() if len(given) == 2 and all(isinstance(password, str) and len(password) >= 32 for password in given)]
    expect("both passwords of every run are known", started <= runs.keys() and len(whole) == len(runs), (len(started - runs.keys()), len(runs) - len(whole)))
    found = logins.union(*runs.values())
    expect("they are all there, and those of the sessions and of the databases as well", len(found) == len(logins) + 2 * len(runs) and len(logins) > 8, (len(found), len(logins), len(runs)))
    return found


def nothing_is_told(there):
    """Neither the controller nor the page nor Kubernetes says a password, or a part of a program."""
    log, events = docker("logs", there.k3s.name), there.k3s.kubectl("get", "events", "-A", "-o", "json")
    items = json.loads(events).get("items") or []
    expect("there are events of the runs", any((item.get("metadata") or {}).get("namespace") == "tre-run" for item in items))
    expect("and the page has a log", there.page_log.count("request answered: ") > 50)
    controller_log = there.controller_logs.close()
    runs = there.runs.all()
    # Original database and session logins stay apart from what the live suite added.
    passwords = to_look_for(controller_log, runs, there.logins) | there.live_secrets
    for what, text, check_sql in (
        ("the log of the controller", controller_log, True), ("the log of the page", there.page_log, True),
        ("an event", events, False), ("the log of the node", log, False),
    ):
        nothing_is_in(what, text, passwords, sql_statement=check_sql)
    # The one with which test 7 asks for a new line in the log store. Without Loki it does not get there.
    there.k3s.apply([{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "monitoring"}}])
    control = "tre-live-check-of-the-verifier"
    there.airlock.make_event(control)
    expect("the control of test 7 is an event", there.airlock.has_event(control) and control in there.airlock.events())
    there.airlock.delete_event(control)
    expect("and it can be removed", not there.airlock.has_event(control))


def in_k3s(number, archive, name):
    """One version, in a process of its own: live_check.py asks the kubectl of the PATH."""
    image, cilium = VERSIONS[number]
    began = time.monotonic()

    def done(what):
        safe.write(f"ok   {what} ({time.monotonic() - began:.0f} s)")

    with cluster(image, cilium) as k3s, tempfile.TemporaryDirectory() as folder:
        shim = pathlib.Path(folder, "kubectl")
        shim.write_text(f'#!/bin/sh\nexec docker exec -i {k3s.name} kubectl "$@"\n')
        shim.chmod(0o755)
        os.environ["PATH"] = f"{folder}:{os.environ['PATH']}"
        session_image = import_image(k3s, archive, name)
        manifests = rendered(session_image)
        k3s.apply([m for m in manifests if m["kind"] == "Namespace"])
        [postgres] = {m["spec"]["template"]["spec"]["containers"][0]["image"] for m in manifests if m["kind"] == "StatefulSet"}
        others = made_by_others(postgres)
        k3s.apply(others)
        start(k3s, manifests)
        k3s.apply([{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "traefik"}}])
        k3s.apply([*a_server("hub", "tre", live_check.HUB, session_image, THE_HUB, 8081),
                   *a_server("traefik", "traefik", {"app.kubernetes.io/name": "traefik"}, session_image, THE_INGRESS, 8000, type="NodePort")])  # fmt: skip
        for namespace in ("tre", "traefik"):
            k3s.kubectl("-n", namespace, "wait", "--for=condition=Ready", "pod", "--all", "--timeout=120s", deadline=time.monotonic() + 130)
        there = There(k3s, manifests, logins_of(others))
        done("the airlock is on")
        try:
            for part in (the_role, the_quota, a_restart_of_the_database, stopped_in_the_middle, which_connection_ends, a_late_suspension):
                part(there)
                done(part.__name__)
            makes_a_backup(k3s)
            done("a backup")
            # Only now: the restart above would have ended them.
            for person in PEOPLE[:2]:
                there.logins |= start_session(k3s, person, session_image)
            passed = the_live_tests(there, session_image)
            done("the live tests")
            nothing_is_told(there)
        except Exception:
            captured = there.controller_logs.captured_text()
            with contextlib.suppress(Exception):
                captured = there.controller_logs.close()
            safe.write("the controller:", *(f"  {line}" for line in safe.log_lines(captured)))
            raise
    safe.write(f"OK: {image.partition('@')[0]} with Cilium {cilium}: runs start and end as the contract says, and {passed} checks of the live tests pass.")


# --------------------------------------------------------------------- main()


# What each version that failed said last. It is said again at the end, because the other version goes on for minutes after it.
LAST = {}


def one_version(number, archive, name):
    """Returns whether all is well. Each line says which version it is of, because two of them write at the same time."""
    [version] = re.findall(r"v([\d.]+)-", VERSIONS[number][0])
    command = [sys.executable, "-u", __file__, "--version", str(number), archive, name]
    past, mark, shown = [], safe.marked(), []
    with tempfile.TemporaryFile("w+") as complaints, subprocess.Popen(command, text=True, stdout=subprocess.PIPE, stderr=complaints, env=os.environ | mark) as process:
        # Its own clean-up runs after SIGTERM, which comes as an exception there.
        ends = [threading.Timer(LONGEST, process.terminate), threading.Timer(LONGEST + ENDING, process.kill)]
        for end in ends:
            end.start()
        try:
            for said in process.stdout:
                lines, other = safe.passed_on(said, mark)
                shown.extend(f"{version}: {line}" for line in lines)
                safe.write(*shown[len(shown) - len(lines):])
                past.append(other)
            status = process.wait()
        except BaseException:
            process.terminate()
            try:
                process.wait(ENDING)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            raise
        finally:
            for end in ends:
                end.cancel()
        complaints.seek(0)
        lines, good = safe.outcome("the script", status, "\n".join(filter(None, past)), complaints.read(), mark)
    lines = [f"{version}: {line}" for line in lines]
    safe.write(*lines)
    if not good:
        LAST[version] = [*shown, *lines][-15:]
    return good


def every_version():
    images = {m["spec"]["template"]["spec"]["containers"][0]["image"] for m in databases.MANIFESTS
              if (m["kind"], m["metadata"]["name"]) in (("Deployment", "hub"), ("StatefulSet", "tre-postgres"))}  # fmt: skip
    [postgres] = [image for image in images if "postgres" in image]
    [hub] = images - {postgres}
    with tempfile.NamedTemporaryFile() as archive, ThreadPoolExecutor(len(VERSIONS)) as pool:
        name = stand_in(hub, postgres, archive.name)
        return all(list(pool.map(lambda number: one_version(number, archive.name, name), range(len(VERSIONS)))))


def main(*names):
    names = names or (*IN_MEMORY, "k3s")
    if unknown := set(names) - {*IN_MEMORY, "k3s"}:
        raise SystemExit(f"no part named {', '.join(sorted(unknown))}")
    with ThreadPoolExecutor() as pool:
        versions = pool.submit(every_version) if "k3s" in names else None
        list(pool.map(databases.run, [part_of(name) for name in names if name != "k3s"]))
        in_order = versions.result() if versions else True
    if databases.failures or not in_order:
        safe.write("FAIL", *(f"  {name}" for name in [*databases.failures, *["k3s"] * (not in_order)]), *(line for said in LAST.values() for line in said))
        return 1
    safe.write(f"OK: the controller starts and ends runs as the contract says, in {', '.join(names)}.")
    return 0


if __name__ == "__main__":
    safe.catch_all()
    if sys.argv[1:2] == ["--version"]:
        live_check.exit_on_signals()
        in_k3s(int(sys.argv[2]), *sys.argv[3:])
    else:
        raise SystemExit(main(*sys.argv[1:]))
