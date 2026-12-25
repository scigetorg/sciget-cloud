"""A `kubectl` for tests of live_check.py, with a TRE behind it that keeps the contract.

The policies, the configurations and the session pod come from the charts and the
hub's own code. A test changes one thing and looks at what the script then says.
Shell scripts for the database pod run here, on a folder in place of the audit
volume. The programs for the session are answered as a sealed session does.

`python3 fake_cluster.py FOLDER ARGS` answers one call, for a script that is
started as a program: FOLDER has the cluster that save() wrote.
"""
import contextlib
import functools
import hashlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import time
from unittest import mock

USER = "alice@example.org"
BASE = "/user/alice@example.org/"
ROLE = f"tre_s_{hashlib.sha256(USER.encode()).hexdigest()[:24]}_0a1b2c3d"
PASSWORD = "PLAINTEXT-session-0123456789-0123456789"
NOW = int(time.time())
CREATED = NOW - 3600
ISSUED = CREATED - 10  # The role is there before the pod.
SESSION_IP, NODE_IP, DATABASE_IP = "10.1.0.9", "192.0.2.10", "10.0.0.5"
DIGEST = "@sha256:" + "a" * 64
AUDIT = "/var/log/tre-audit"
LOGIN = "/hub/login?next=%2Fhub%2F"


def when(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


STARTED = when(CREATED)


def camel(value):
    """A model of the Kubernetes client, or the stand-in of test_tre_hub_files, as the API has it."""
    if isinstance(value, (list, tuple)):
        return [camel(item) for item in value]
    if hasattr(value, "__dict__"):
        return {re.sub("_(.)", lambda m: m[1].upper(), name): camel(item) for name, item in vars(value).items() if item is not None}
    return {name: camel(item) for name, item in value.items()} if isinstance(value, dict) else value


@functools.cache
def parts():
    """What the charts and the hub's code say: (session spec, policies, the hub's ConfigMap, Alloy's)."""
    from test_tre_hub_files import SETTINGS, Record, tre_spawner
    from test_tre_wiring import helm
    from tre_render import VALID_VALUES, render

    spec = camel(tre_spawner.session_pod_spec(
        Record(node_selector=None, affinity=None, tolerations=None), SETTINGS, BASE,
        {"host": DATABASE_IP, "port": 5432, "name": "tre", "user": ROLE, "password": PASSWORD}, "claim-alice", 43200))  # fmt: skip
    manifests = render(VALID_VALUES)
    policies = [m for m in manifests if m["kind"] == "CiliumNetworkPolicy"]
    [hub] = [m for m in manifests if m["kind"] == "ConfigMap" and m["metadata"]["name"] == "tre-hub"]
    [alloy] = [m for m in helm("monitoring", namespace="monitoring") if "config.alloy" in (m.get("data") or {})]
    return json.dumps([spec, policies, hub, alloy])


def pod(namespace, name, labels, *names, ip, port=None, volumes=(), **spec):
    """A pod that runs, with one status for each container."""
    if not spec:
        ports = {"ports": [{"containerPort": port}]} if port else {}
        spec = {"containers": [{"name": n, "image": f"example.org/{n}{DIGEST}"} | ports for n in names]}
    made = {
        "metadata": {"name": name, "namespace": namespace, "labels": labels, "creationTimestamp": STARTED},
        "spec": spec | {"volumes": [*spec.get("volumes", ()), *volumes]},
        "status": {"phase": "Running", "podIPs": [{"ip": ip}], "hostIP": NODE_IP, "startTime": STARTED,
                   "conditions": [{"type": "Ready", "status": "True"}]},
    }  # fmt: skip
    for kind, statuses in (("initContainers", "initContainerStatuses"), ("containers", "containerStatuses")):
        made["status"][statuses] = [
            {"name": c["name"], "restartCount": 0, "state": {"running": {"startedAt": STARTED}}, "lastState": {}}
            for c in spec.get(kind, ())]  # fmt: skip
    return made


class Cluster:
    def __init__(self, folder):
        self.folder = pathlib.Path(folder)
        (self.folder / "audit").mkdir(exist_ok=True)
        session, policies, hub, alloy = json.loads(parts())
        for policy in policies:
            policy["status"] = {"conditions": [{"type": "Valid", "status": "True"}]}
        alloy["metadata"]["managedFields"] = [{"time": when(CREATED - 3600)}]

        def hub_part(component):
            return {"app": "jupyterhub", "component": component}

        self.session = pod("tre", "jupyter-alice", hub_part("singleuser-server"), ip=SESSION_IP, **session)
        self.session["metadata"]["annotations"] = {"hub.jupyter.org/username": USER}
        self.hub = pod("tre", "hub-1", hub_part("hub"), "hub", ip="10.1.0.2", port=8081)
        self.proxy = pod("tre", "proxy-1", hub_part("proxy"), "chp", ip="10.1.0.3", port=8000)
        self.database = pod("tre-data", "tre-postgres-0", {"app": "tre-postgres"}, "postgres", ip="10.1.0.5", port=5432)
        self.alloy = pod("monitoring", "monitor-alloy-1", {}, "alloy", ip="10.1.0.7", port=12345,
                         volumes=[{"name": "config", "configMap": {"name": alloy["metadata"]["name"]}}])  # fmt: skip
        self.traefik = pod("traefik", "traefik-1", {"app.kubernetes.io/name": "traefik"}, "traefik", ip="10.1.0.6", port=8443)
        self.objects = {
            "pods": [self.session, self.hub, self.proxy, pod("tre", "tre-gate-1", {"app": "tre-gate"}, "gate", ip="10.1.0.4", port=8080),
                     self.database, self.alloy, self.traefik],
            "configmaps": [hub, alloy],
            "ciliumnetworkpolicies": policies,
            "ciliumclusterwidenetworkpolicies": [],
            "networkpolicies": [],
            "nodes": [{"metadata": {"name": "n1"}, "status": {"addresses": [
                {"type": "InternalIP", "address": NODE_IP}, {"type": "Hostname", "address": "n1"}]}}],
            "persistentvolumeclaims": [{
                "metadata": {"name": "claim-alice", "namespace": "tre", "annotations": {"hub.jupyter.org/username": USER}},
                "spec": {"storageClassName": "encrypted"}, "status": {"phase": "Bound"}}],
            "services": [], "endpointslices": [],
        }  # fmt: skip
        self.service("default", "kubernetes", "10.0.0.1", 443, NODE_IP)
        self.service("tre", "hub", "10.0.0.2", 8081, "10.1.0.2")
        self.service("tre", "proxy-public", "10.0.0.3", 80, "10.1.0.3")
        self.service("tre", "tre-gate", "10.0.0.4", 80, "10.1.0.4")
        self.service("tre-data", "tre-postgres", DATABASE_IP, 5432, "10.1.0.5")
        self.service("traefik", "traefik", "10.0.0.6", 443, "10.1.0.6", nodePort=30443)
        self.service("kube-system", "kube-dns", "10.0.0.10", 53, "10.1.0.10")
        self.service("kube-system", "kube-dns", "10.0.0.10", 53, "10.1.0.10", protocol="UDP")
        # {"namespace/pod/container" or that + " previous": text}. None: the kubelet has it no longer. An Exception: kubectl fails.
        self.logs = {f"{p['metadata']['namespace']}/{p['metadata']['name']}/{c['name']}": "a line\n"
                     for p in self.objects["pods"] for kind in ("initContainers", "containers") for c in p["spec"].get(kind, ())}
        self.logs["tre/hub-1/hub"] = f"TRE session opened: user={USER} role={ROLE} valid_until=x\n"
        # What the programs in the session find, where it is not sealed.
        self.open = {}  # {(address, port): outcome}
        self.network = {}
        self.inside = {}
        self.routes = {}  # {(address, method, path under the base): status}
        self.web = {}  # {(scheme, method, path): (status, Location) or an exception}, for a browser with no cookie.
        self.answers = {}  # {what a statement contains: its answer}
        self.unaudited = ()  # Statements with one of these texts leave no record.
        self.broken_exec = lambda pod_name, script: False
        self.audit("audit-old.log", f'role=tre_broker db=tre LOG:  statement: ALTER ROLE "{ROLE}" WITH LOGIN CONNECTION LIMIT 5',
                   at=ISSUED)  # fmt: skip
        self.audit("audit-new.log", f"role={ROLE} db=tre LOG:  statement: SELECT 1")

    def add(self, *pods):
        for each in pods:
            self.objects["pods"].append(each)
            for kind in ("initContainers", "containers"):
                for container in each["spec"].get(kind, ()):
                    self.logs.setdefault(f"{each['metadata']['namespace']}/{each['metadata']['name']}/{container['name']}", "a line\n")

    def service(self, namespace, name, address, port, *endpoints, protocol="TCP", labels=None, **more):
        ports = [{"port": port, "protocol": protocol}]
        self.objects["services"].append({
            "metadata": {"namespace": namespace, "name": name, "labels": labels or {}},
            "spec": {"clusterIPs": [address], "ports": [ports[0] | more]}})  # fmt: skip
        self.objects["endpointslices"].append({
            "metadata": {"namespace": namespace, "name": f"{name}-1", "labels": {"kubernetes.io/service-name": name}}, "addressType": "IPv4",
            "endpoints": [{"addresses": list(endpoints), "conditions": {"ready": True}}], "ports": ports})  # fmt: skip

    def policy(self, name, namespace="tre"):
        [found] = [p for p in self.objects["ciliumnetworkpolicies"]
                   if (p["metadata"]["namespace"], p["metadata"]["name"]) == (namespace, name)]  # fmt: skip
        return found

    def config_map(self, key="config.alloy"):
        [found] = [m for m in self.objects["configmaps"] if key in m["data"]]
        return found

    def audit(self, name, text, at=None):
        path = self.folder / "audit" / name
        with path.open("a") as file:
            file.write(f"time=2030-01-01 10:00:00.000 UTC pid=7 session=a line=1 {text}\n")
        if at:
            os.utime(path, (at, at))

    # What answers.

    def run(self, command, **options):
        """Stands in for subprocess.run."""
        if command[0] != "kubectl":
            return REAL_RUN(command, **options)
        status, out, error = self.kubectl(list(command[1:]), options.get("input"))
        return subprocess.CompletedProcess(command, status, out, error)

    def kubectl(self, args, stdin=None):
        if args[0] == "get":
            return self.get([a for a in args[1:] if a not in ("-o", "json", "--show-managed-fields")])
        if args[0] == "logs":
            return self.log(args[1:])
        namespace, name, command = args[1], next(a for a in args[3:] if a != "-i"), args[args.index("--") + 1:]
        if self.broken_exec(name, " ".join(command)):
            return 1, "", "error: unable to upgrade connection: Unauthorized"
        if namespace == "tre-data":
            script = command[2].replace(AUDIT, str(self.folder / "audit"))
            done = REAL_RUN(["sh", "-c", script, *command[3:]], input=stdin or "", capture_output=True, text=True, check=False)
            return done.returncode, done.stdout, done.stderr
        return 0, json.dumps(self.in_session(command[-1], json.loads(stdin))), ""

    def get(self, args):
        kind = args.pop(0).split(".")[0]
        kind = kind if kind.endswith("s") else f"{kind}s"
        name = args.pop(0) if args and not args[0].startswith("-") else None
        namespace = args[args.index("-n") + 1] if "-n" in args else None
        found = [o for o in self.objects[kind] if namespace in (None, o["metadata"].get("namespace"))
                 and name in (None, o["metadata"]["name"])]  # fmt: skip
        if name and not found:
            return 1, "", f'Error from server (NotFound): {kind} "{name}" not found'
        return 0, json.dumps(found[0] if name else {"items": found}), ""

    def log(self, args):
        namespace = args[args.index("-n") + 1]
        name = next(a for i, a in enumerate(args) if not a.startswith("-") and args[i - 1] not in ("-n", "-c"))
        if name == "deployment/hub":
            name = "hub-1"
        previous = " previous" * ("--previous" in args)
        wanted = [args[args.index("-c") + 1]] if "-c" in args else [
            c["name"] for p in self.objects["pods"] if p["metadata"]["name"] == name for c in p["spec"]["containers"]]  # fmt: skip
        text = ""
        for container in wanted:
            found = self.logs.get(f"{namespace}/{name}/{container}{previous}")
            if found is None:
                return 1, "", (f'Error from server (BadRequest): previous terminated container "{container}" in pod "{name}" not found'
                               if previous else f'Error from server (BadRequest): container "{container}" is waiting to start')  # fmt: skip
            if found.startswith("ERROR "):
                return 1, "", found
            text += found
        return 0, text, ""

    def in_session(self, program, given):
        if "nameservers" in program:
            blocked = {"tcp": [self.open.get(tuple(t), "timeout") for t in given["tcp"]],
                       "dns": [self.open.get((*t, "udp"), "timeout") for t in given["dns"]]}  # fmt: skip
            return blocked | {"names": dict.fromkeys(given["names"], "EAI_AGAIN"), "nameservers": ["127.0.0.1"],
                              "database": "open"} | self.network  # fmt: skip
        if "x11_write" in program:
            status = {"Uid": "1000\t1000\t1000\t1000", "NoNewPrivs": "1", "Seccomp": "2"}
            return {
                "variables": [], "hidden": [], "account": [], "files": [],
                "status": {name: status.get(name, "0" * 16) for name in given["status"]},
                "bind": {"80/ipv4": "EACCES"}, "bind_any": "allowed", "listeners": [[80, 0]],
                "x11_mount": ["ro"], "x11_write": "EROFS", "x11_owner": 0, "x11_names": ["/tmp/.X11-unix/X20"],
                "routes": [self.routes.get((address, method, path), 403) for address, method, path, _ in given["routes"]],
            } | self.inside  # fmt: skip
        if "psql" in program and isinstance(given, list):
            return [self.sql(query["sql"], query["env"]) for query in given]
        if "fsync" in program:
            return given["text"] if given["do"] != "remove" else None
        return self.slow(given)

    def slow(self, given):
        """A statement that nobody cancels. The file says what the script asked for."""
        with (self.folder / "slow.txt").open("a") as file:
            file.write(f"{given['do']}\n")
        return {"left": []} if given["do"] == "stop" else None

    def sql(self, statement, env):
        def answer(out="", error=""):
            return {"status": 0, "out": out, "error": error}

        for text, given in self.answers.items():
            if text in statement:
                return answer() | given
        if env:
            return answer(error='FATAL:  pg_hba.conf rejects connection for host "10.1.0.9", no encryption')
        if marker := re.search(r"tre-live-check-\w+(-plain|-bound|' \|\| '-nested)", statement):
            text = marker[0].replace("' || '", "")
            record = (f"DETAIL:  parameters: $1 = '{text}'" if "bound" in text else f"LOG:  statement: SELECT '{text}'" if "plain" in text
                      else f"LOG:  duration: 0.1 ms  plan:\n\tQuery Text: SELECT '{text}'\n\tResult")  # fmt: skip
            if not any(kind in text for kind in self.unaudited):
                self.audit("audit-new.log", f"role={ROLE} db=tre client=x {record}")
            return answer(text)
        known = {
            "SELECT current_user": f"{ROLE}|1000", "SHOW temp": "256MB", "SHOW statement": "30min",
            "SELECT rolconnlimit": f"5|{ISSUED + 43200}|{NOW}", "SELECT count(pg_cancel": "1",
            "WITH schemas": '{"tables": 9, "database": false, "schemas": [], "write": []}',
        }  # fmt: skip
        out = next((out for start, out in known.items() if statement.startswith(start)), None)
        return answer(out) if out else answer(error="ERROR:  42501: permission denied")

    def ask(self, path, method="GET", headers=None, plain=False):
        """Stands in for Outside.ask. Port 80 is closed."""
        answer = self.web.get(("http" if plain else "https", method, path))
        if answer is None:
            answer = ConnectionRefusedError() if plain else {
                "/": (302, "/hub/"), "/hub/": (302, LOGIN), LOGIN: (200, None), "/hub/api/users": (403, None),
            }.get(path) or ((405, None) if method == "POST" else (403, None) if headers else (302, "/hub/api/oauth2/authorize?a=b"))
        if isinstance(answer, Exception):
            raise answer
        return answer

    def check(self, live_check, *options):
        """Run the script on this cluster. Returns its exit status and what it printed."""
        with (mock.patch.object(live_check.subprocess, "run", self.run),
              mock.patch.object(live_check.shutil, "which", return_value="kubectl"),
              mock.patch.object(live_check.time, "sleep"),
              mock.patch.object(live_check.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("203.0.113.1", 443))]),
              mock.patch.object(live_check.Outside, "ask", lambda _, *args, **more: self.ask(*args, **more)),
              mock.patch.object(live_check.Outside, "certificate_days", return_value=60),
              mock.patch.object(sys, "argv", ["live_check.py", "tre.example.org", USER, *options]),
              contextlib.redirect_stdout(io.StringIO()) as out):  # fmt: skip
            return live_check.main(), out.getvalue()

    # For a script that runs as a program.

    def save(self):
        """Write the cluster down, and a `kubectl` for the PATH that reads it. Returns its folder."""
        (self.folder / "cluster.json").write_text(json.dumps({"objects": self.objects, "logs": self.logs}))
        (self.folder / "bin").mkdir()
        program = self.folder / "bin" / "kubectl"
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{pathlib.Path(__file__).resolve()}" "{self.folder}" "$@"\n')
        program.chmod(0o755)
        return program.parent


REAL_RUN = subprocess.run


def main(folder, *args):
    cluster = Cluster.__new__(Cluster)
    cluster.folder = pathlib.Path(folder)
    vars(cluster).update(json.loads((cluster.folder / "cluster.json").read_text()), broken_exec=lambda *_: False,
                         open={}, network={}, inside={}, routes={}, answers={}, unaudited=())  # fmt: skip
    status, out, error = cluster.kubectl(list(args), sys.stdin.read() if "-i" in args else None)
    sys.stdout.write(out)
    sys.stderr.write(error)
    return status


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
