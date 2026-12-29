"""A `kubectl` for tests of live_check.py, with a TRE behind it that keeps the contract.

The policies, the configurations, the Services and the pods come from the charts,
and the session pod from the hub's own code. What a Service leads to is worked out
from its selector and its ports, as Kubernetes does it. So live_check.py and this
file cannot agree on something that the charts do not say. Traefik, the DNS server
and the API server have no chart here.

A test changes one thing and looks at what the script then says.
Shell scripts for the database pod run here, on a folder in place of the audit
volume. The programs for the session are answered as a sealed session does.

`python3 fake_cluster.py FOLDER ARGS` answers one call, for a script that is
started as a program: FOLDER has the cluster that save() wrote.
"""
import base64
import contextlib
import functools
import hashlib
import io
import json
import os
import pathlib
import re
import ssl
import subprocess
import sys
import time
from unittest import mock

HOST = "tre.example.org"
USER = "alice@example.org"
BASE = "/user/alice@example.org/"
ROLE = f"tre_s_{hashlib.sha256(USER.encode()).hexdigest()[:24]}_0a1b2c3d"
PASSWORD = "PLAINTEXT-session-0123456789-0123456789"
NOW = int(time.time())
CREATED = NOW - 3600
ISSUED = CREATED - 10  # The role is there before the pod.
SESSION_IP, NODE_IP, DATABASE_IP = "10.1.0.9", "192.0.2.10", "10.0.0.5"
# The pod of each workload in the charts, and the address of each Service.
PODS = {("tre", "hub"): "10.1.0.2", ("tre", "proxy"): "10.1.0.3", ("tre", "tre-gate"): "10.1.0.4",
        ("tre-data", "tre-postgres"): "10.1.0.5", ("monitoring", "monitoring-alloy"): "10.1.0.7",
        ("monitoring", "loki"): "10.1.0.8", ("monitoring", "monitoring-grafana"): "10.1.0.12",
        ("jupyter", "hub"): "10.1.0.20", ("jupyter", "proxy"): "10.1.0.21",
        ("tre-airlock", "airlock-controller"): "10.1.0.30", ("tre-airlock", "airlock-postgres"): "10.1.0.31", ("tre-airlock", "airlock-web"): "10.1.0.32"}  # fmt: skip
SERVICES = {("tre", "hub"): "10.0.0.2", ("tre", "proxy-public"): "10.0.0.3", ("tre", "proxy-api"): "10.0.0.33",
            ("tre", "tre-gate"): "10.0.0.4", ("tre-data", "tre-postgres"): DATABASE_IP,
            ("monitoring", "monitoring-alloy"): "10.0.0.7", ("monitoring", "loki"): "10.0.0.8",
            ("monitoring", "monitoring-grafana"): "10.0.0.12",
            ("tre-airlock", "airlock-postgres"): "10.0.0.31", ("tre-airlock", "airlock-web"): "10.0.0.32",
            ("jupyter", "hub"): "10.0.0.20", ("jupyter", "proxy-public"): "10.0.0.21", ("jupyter", "proxy-api"): "10.0.0.22"}  # fmt: skip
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
def parts(airlock):
    """What the charts and the hub's code say: (session spec, {kind: manifests}). `airlock` has its values."""
    from test_tre_hub_files import SETTINGS, Record, tre_spawner
    from test_tre_wiring import helm
    from tre_render import AIRLOCK, VALID_VALUES, render

    spec = camel(tre_spawner.session_pod_spec(
        Record(node_selector=None, affinity=None, tolerations=None), SETTINGS, BASE,
        {"host": DATABASE_IP, "port": 5432, "name": "tre", "user": ROLE, "password": PASSWORD}, "claim-alice", 43200))  # fmt: skip
    monitoring_values = {
        "kube-prometheus-stack": {
            "grafana": {
                "grafana.ini": {
                    "auth.github": {
                        "skip_org_role_sync": False,
                        "org_mapping": "",
                        "role_attribute_strict": True,
                        "role_attribute_path": "contains(`[\"ops\"]`, login) && 'Admin' || ''",
                    }
                }
            }
        }
    }
    kinds = {}
    for release, manifests in {"tre": render(VALID_VALUES | {"airlock": AIRLOCK | {"enabled": False} | json.loads(airlock)}),
                               "monitoring": helm("monitoring", namespace="monitoring", values=monitoring_values),
                               "jupyter": helm("jupyter", namespace="jupyter")}.items():  # fmt: skip
        for manifest in manifests:
            manifest["metadata"].setdefault("namespace", release)
            kinds.setdefault(manifest["kind"], []).append(manifest)
    wanted = ("Service", "Deployment", "StatefulSet", "DaemonSet", "ConfigMap", "Certificate", "Namespace")
    found = {kind: kinds[kind] for kind in wanted}
    found["CiliumNetworkPolicy"] = [m for m in kinds["CiliumNetworkPolicy"] if m["metadata"]["namespace"] in ("tre", "tre-data")]
    return json.dumps([spec, found])


def pod(namespace, name, labels, *names, ip, port=None, **spec):
    """A pod that runs, with one status for each container."""
    if not spec:
        ports = {"ports": [{"containerPort": port}]} if port else {}
        spec = {"containers": [{"name": n, "image": f"example.org/{n}{DIGEST}"} | ports for n in names]}
    made = {
        "metadata": {"name": name, "namespace": namespace, "uid": f"uid-{namespace}-{name}", "labels": labels, "creationTimestamp": STARTED},
        "spec": spec | {"volumes": [*spec.get("volumes", ())]},
        "status": {"phase": "Running", "podIPs": [{"ip": ip}], "hostIP": NODE_IP, "startTime": STARTED,
                   "conditions": [{"type": "Ready", "status": "True"}]},
    }  # fmt: skip
    for kind, statuses in (("initContainers", "initContainerStatuses"), ("containers", "containerStatuses")):
        made["status"][statuses] = [
            {"name": c["name"], "restartCount": 0, "state": {"running": {"startedAt": STARTED}}, "lastState": {}}
            for c in spec.get(kind, ())]  # fmt: skip
    return made


def certificate_request(name, certificate, at):
    """One that cert-manager answered, with this certificate and the one of the issuer."""
    chain = "".join(map(ssl.DER_cert_to_PEM_cert, (certificate, b"the issuer")))
    return {"metadata": {"namespace": "tre-airlock", "name": name, "creationTimestamp": when(at)}, "status": {"certificate": base64.b64encode(chain.encode()).decode()}}


def pod_of(workload):
    """The pod of a Deployment, StatefulSet or DaemonSet. A StatefulSet numbers its pods."""
    namespace, name = workload["metadata"]["namespace"], workload["metadata"]["name"]
    template = workload["spec"]["template"]
    number = 0 if workload["kind"] == "StatefulSet" else 1
    return pod(namespace, f"{name}-{number}", template["metadata"]["labels"], ip=PODS[namespace, name], **template["spec"])


def behind(port, pods):
    """The number of a port of a Service in its pods, where it may have a name."""
    target = port.get("targetPort", port["port"])
    if isinstance(target, int):
        return target
    ports = [p for each in pods for container in each["spec"]["containers"] for p in container.get("ports", ())]
    [number] = {p["containerPort"] for p in ports if p.get("name") == target}
    return number


class Requests(list):
    """With the moment of each, which an access log has too."""

    def __init__(self):
        super().__init__()
        self.moments = []

    def append(self, request):
        super().append(request)
        self.moments.append(time.monotonic())


class Cluster:
    def __init__(self, folder, **airlock):
        self.folder = pathlib.Path(folder)
        (self.folder / "audit").mkdir(exist_ok=True)
        (self.folder / "proc").mkdir(exist_ok=True)
        session, charts = json.loads(parts(json.dumps(airlock)))
        for policy in charts["CiliumNetworkPolicy"]:
            policy["status"] = {"conditions": [{"type": "Valid", "status": "True"}]}
        for config_map in charts["ConfigMap"]:
            config_map["metadata"]["managedFields"] = [{"time": when(CREATED - 3600)}]

        def used(manifest, among):
            """All of the TRE, so a new one needs an address above. Of the other charts, those with an address."""
            key = manifest["metadata"]["namespace"], manifest["metadata"]["name"]
            return key[0] in ("tre", "tre-data") or key in among

        workloads = [pod_of(each) for kind in ("Deployment", "StatefulSet", "DaemonSet") for each in charts[kind] if used(each, PODS)]
        of = {(each["metadata"]["namespace"], each["metadata"]["name"]): each for each in workloads}
        self.hub, self.proxy, self.database = of["tre", "hub-1"], of["tre", "proxy-1"], of["tre-data", "tre-postgres-0"]
        self.alloy = of["monitoring", "monitoring-alloy-1"]
        self.grafana = of["monitoring", "monitoring-grafana-1"]
        self.session = pod("tre", "jupyter-alice", {"app": "jupyterhub", "component": "singleuser-server"}, ip=SESSION_IP, **session)
        self.session["metadata"]["annotations"] = {"hub.jupyter.org/username": USER}
        self.traefik = pod("traefik", "traefik-1", {"app.kubernetes.io/name": "traefik"}, "traefik", ip="10.1.0.6", port=8443)
        # A notebook server of the other hub, whose pods have the labels of a session.
        notebook = pod("jupyter", "jupyter-bob", self.session["metadata"]["labels"], "notebook", ip="10.1.0.22", port=8888)
        self.objects = {
            "pods": [self.session, *workloads, self.traefik, notebook],
            "configmaps": charts["ConfigMap"], "deployments": charts["Deployment"],
            "ciliumnetworkpolicies": charts["CiliumNetworkPolicy"],
            "ciliumclusterwidenetworkpolicies": [],
            "networkpolicies": [],
            "nodes": [{"metadata": {"name": "n1"}, "status": {"addresses": [
                {"type": "InternalIP", "address": NODE_IP}, {"type": "Hostname", "address": "n1"}]}}],
            "persistentvolumeclaims": [{
                "metadata": {"name": "claim-alice", "namespace": "tre", "annotations": {"hub.jupyter.org/username": USER}},
                "spec": {"storageClassName": "encrypted"}, "status": {"phase": "Bound"}}],
            "services": [], "endpointslices": [], "certificates": charts["Certificate"], "namespaces": charts["Namespace"],
        }  # fmt: skip
        for certificate in self.objects["certificates"]:
            certificate["status"] = {"conditions": [{"type": "Ready", "status": "True"}]}
        # Each namespace was made with its labels, and changed by somebody who set none of them. The certificate of the page came later.
        for namespace in self.objects["namespaces"]:
            namespace["metadata"] |= {"creationTimestamp": when(CREATED - 7200), "managedFields": [
                {"manager": "argocd-controller", "time": when(CREATED - 7200), "fieldsV1": {"f:metadata": {"f:labels": {f"f:{label}": {} for label in namespace["metadata"].get("labels") or {}}}}},
                {"manager": "somebody", "time": when(CREATED - 60), "fieldsV1": {"f:metadata": {"f:annotations": {"f:a": {}}}}}]}  # fmt: skip
        self.served = b"the certificate of the page"
        self.objects["certificaterequests"] = [certificate_request("airlock-web-tls-1", self.served, CREATED - 7000), certificate_request("another-1", b"another", CREATED - 9000),
                                               {"metadata": {"namespace": "tre-airlock", "name": "airlock-web-tls-2", "creationTimestamp": when(CREATED)}}]  # fmt: skip
        for service in charts["Service"]:
            if used(service, SERVICES):
                self.expose(service)
        self.service("default", "kubernetes", "10.0.0.1", 443, NODE_IP)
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
        self.requests = Requests()  # (host, method, path, status) of each that had an answer.
        self.answers = {}  # {what a statement contains: its answer}
        self.answers_of = {}  # The same for one session, by the name of its pod.
        self.asking = None  # The pod of the session that asks now.
        # Attempts to submit until the budget is used up, and the seconds from then until it is set back. None: there is no airlock.
        self.budget, self.reset_after, self.used_up = 100 if airlock.get("enabled") else None, 60, None
        # What an insert by the submitter says instead, by its number from 1. Each one takes a second of the clock of the script.
        self.clock, self.inserts, self.instead, self.insert_takes = 0, 0, {}, 1
        self.statements = []  # all that the script sent to psql in the session
        self.unaudited = ()  # Statements with one of these texts leave no record.
        self.statement = None  # What the worker of --slow has written down. None: nobody has cancelled its statement.
        self.broken_exec = lambda pod_name, script: False
        self.audit("audit-old.log", f'role=tre_broker db=tre LOG:  statement: ALTER ROLE "{ROLE}" WITH LOGIN CONNECTION LIMIT 5',
                   at=ISSUED)  # fmt: skip
        self.audit("audit-new.log", f"role={ROLE} db=tre LOG:  statement: SELECT 1")
        self.server_process(12, "checkpointer ")

    def add(self, *pods):
        for each in pods:
            self.objects["pods"].append(each)
            for kind in ("initContainers", "containers"):
                for container in each["spec"].get(kind, ()):
                    self.logs.setdefault(f"{each['metadata']['namespace']}/{each['metadata']['name']}/{container['name']}", "a line\n")

    def expose(self, manifest):
        """Add a Service of a chart, and what it leads to."""
        metadata, spec = manifest["metadata"], manifest["spec"]
        address = SERVICES[metadata["namespace"], metadata["name"]]
        pods = [p for p in self.objects["pods"] if p["metadata"]["namespace"] == metadata["namespace"]
                and spec["selector"].items() <= p["metadata"]["labels"].items()]  # fmt: skip
        self.objects["services"].append(manifest | {"spec": spec | {"clusterIPs": [address]}})
        self.slice(metadata["namespace"], metadata["name"], [p["status"]["podIPs"][0]["ip"] for p in pods],
                   [{"port": behind(port, pods), "protocol": port.get("protocol", "TCP")} for port in spec["ports"]])  # fmt: skip

    def slice(self, namespace, name, addresses, ports):
        self.objects["endpointslices"].append({
            "metadata": {"namespace": namespace, "name": f"{name}-1", "labels": {"kubernetes.io/service-name": name}},
            "addressType": "IPv4",
            "endpoints": [{"addresses": [address], "conditions": {"ready": True}} for address in addresses], "ports": ports})  # fmt: skip

    def service(self, namespace, name, address, port, *endpoints, protocol="TCP", labels=None, **more):
        """A Service that no chart here has."""
        self.objects["services"].append({
            "metadata": {"namespace": namespace, "name": name, "labels": labels or {}},
            "spec": {"clusterIPs": [address], "ports": [{"port": port, "protocol": protocol} | more]}})  # fmt: skip
        self.slice(namespace, name, endpoints, [{"port": port, "protocol": protocol}])

    def find(self, kind, namespace, name):
        [found] = [o for o in self.objects[kind] if (o["metadata"].get("namespace"), o["metadata"]["name"]) == (namespace, name)]
        return found

    def policy(self, name, namespace="tre"):
        return self.find("ciliumnetworkpolicies", namespace, name)

    def config_map(self, key="config.alloy"):
        [found] = [m for m in self.objects["configmaps"] if key in m["data"]]
        return found

    def audit(self, name, text, at=None):
        path = self.folder / "audit" / name
        with path.open("a") as file:
            file.write(f"time=2030-01-01 10:00:00.000 UTC pid=7 session=a line=1 {text}\n")
        if at:
            os.utime(path, (at, at))

    def server_process(self, number, title):
        """A process of the database server, by the title that it gives itself. None: it cannot be read."""
        folder = self.folder / "proc" / str(number)
        folder.mkdir()
        if title is None:
            (folder / "cmdline").mkdir()  # Nobody can read a folder as a file, root neither.
        else:
            (folder / "cmdline").write_bytes(f"postgres: {title}".encode() + b"\0" * 8)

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
            script = command[2].replace(AUDIT, str(self.folder / "audit")).replace("/proc/", f"{self.folder}/proc/")
            done = REAL_RUN(["sh", "-c", script, *command[3:]], input=stdin or "", capture_output=True, text=True, check=False)
            return done.returncode, done.stdout, done.stderr
        self.asking = name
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
            # Of the names that a test gives, those that were asked for.
            names = {name: self.network.get("names", {}).get(name, "EAI_AGAIN") for name in given["names"]}
            return blocked | {"nameservers": ["127.0.0.1"], "database": "open"} | self.network | {"names": names}
        if "x11_write" in program:
            status = {"Uid": "1000\t1000\t1000\t1000", "NoNewPrivs": "1", "Seccomp": "2"}
            return {
                "variables": [], "hidden": [], "account": [], "files": [],
                "status": {name: status.get(name, "0" * 16) for name in given["status"]},
                "bind": {f"{port}/{family}": "EACCES" for port in given["ports"]
                         for family in ("ipv4", "ipv6")},
                "bind_any": "allowed", "listeners": [[80, 0]],
                "x11_mount": ["ro"], "x11_write": "EROFS", "x11_owner": 0, "x11_names": ["/tmp/.X11-unix/X20"],
                "routes": [self.routes.get((address, method, path), 403) for address, method, path, _ in given["routes"]],
            } | self.inside  # fmt: skip
        if "psql" in program and isinstance(given, list):
            # Such a statement would put a program into the queue of a real airlock.
            kept = [query["sql"] for query in given if "airlock." in query["sql"] and not (query["rollback"] and query["semicolon"])]
            if kept:
                raise AssertionError(f"not rolled back: {kept}")
            self.statements += [query["sql"] for query in given]
            return [self.sql(query["sql"], query["env"]) for query in given]
        if "fsync" in program:
            return given["text"] if given["do"] != "remove" else None
        return self.slow(given)

    def slow(self, given):
        """The worker of the statement. The file says what the script asked for."""
        with (self.folder / "slow.txt").open("a") as file:
            file.write(f"{given['do']}\n")
        if given["do"] == "stop":
            return {"left": [], "pid": (self.statement or {}).get("pid", "")}
        return self.statement if given["do"] == "look" else None

    def sql(self, statement, env):
        def answer(out="", error=""):
            return {"status": 0, "out": out, "error": error}

        for text, given in (self.answers | self.answers_of.get(self.asking, {})).items():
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
        if self.budget is not None and re.match(r"INSERT INTO airlock.submission \(entrypoint, purpose, code\) (?!.*RETURNING)", statement):
            self.inserts += 1
            self.clock += self.insert_takes
            worked = self.spend(100 if "generate_series" in statement else 1)
            return self.instead.get(self.inserts) or answer(error="" if worked else "ERROR:  2200H: nextval: reached maximum value")
        known = {
            "SELECT current_user": f"{ROLE}|1000", "SHOW temp": "256MB", "SHOW statement": "30min",
            "SELECT rolconnlimit": f"5|{ISSUED + 43200}|{NOW}",
            "WITH schemas": json.dumps({"tables": 9, "database": False, "schemas": [], "write": ["airlock.submission"] if self.budget is not None else []}),
            "SELECT json_agg(rolname": json.dumps(["tre_reader MEMBER", "tre_submitter MEMBER"]),
            "WITH things": json.dumps(["schema USAGE", *(f"submission.{column} INSERT" for column in ("entrypoint", "purpose", "code"))]),
        }  # fmt: skip
        out = next((out for start, out in known.items() if statement.startswith(start)), None)
        return answer(out) if out else answer(error="ERROR:  42501: permission denied")

    def spend(self, attempts):
        """Whether the budget is enough. A sequence keeps what a failed statement took."""
        if self.used_up is not None and self.clock - self.used_up >= self.reset_after:
            self.budget, self.used_up = 100, None
        if attempts <= self.budget:
            self.budget -= attempts
            return True
        self.budget = 0
        self.used_up = self.clock if self.used_up is None else self.used_up
        return False

    def sleep(self, seconds):
        self.clock += seconds

    def ask(self, path, method="GET", headers=None, plain=False, host=HOST):
        """Stands in for Outside.ask. Port 80 is closed. Of the page of the airlock, `web` has the paths with its host before them."""
        asked, path = path, path if host == HOST else host + path
        answer = self.web.get(("http" if plain else "https", method, path))
        if host != HOST and not plain:
            # Of any other path of the page.
            answer = answer or self.web.get(("https", method, None))
        if answer is None and host != HOST and not plain:
            route = path.removeprefix(host)
            has_it = re.fullmatch("/exports|/(?:exports|views)/[0-9a-f-]{36}", route) if method == "GET" else re.fullmatch("/reviews/[0-9a-f-]{36}|/views/[0-9a-f-]{36}/(?:reject|approve)|/exports/[0-9a-f-]{36}/files/(?:[1-9]|10)", route)
            answer = (404, None) if not has_it else (302, f"https://{HOST}/hub/api/oauth2/authorize?a=b") if method == "GET" else (403, None)
        if answer is None:
            answer = ConnectionRefusedError() if plain else {
                "/": (302, "/hub/"), "/hub/": (302, LOGIN), LOGIN: (200, None), "/hub/api/users": (403, None),
            }.get(path) or ((405, None) if method == "POST" else (403, None) if headers else (302, "/hub/api/oauth2/authorize?a=b"))
        if isinstance(answer, Exception):
            raise answer
        self.requests.append((host, method, asked, answer[0]))
        return answer

    def ask_full(self, path, method="GET", headers=None, plain=False, host=HOST):
        """Stands in for Outside.ask_full: returns (status, [(header, value)], body_bytes)."""
        key = ("http" if plain else "https", method, path if host == HOST else host + path)
        raw = self.web.get(key)
        if raw is None and host != HOST and not plain:
            raw = self.web.get(("https", method, None))
        if isinstance(raw, tuple) and len(raw) == 4:
            status, location, hdrs, body = raw
            self.requests.append((host, method, path, status))
            pairs = list(hdrs) if isinstance(hdrs, list) else [(k, v) for k, _, v in (line.partition(": ") for line in hdrs.splitlines()) if k]
            if location and not any(k.lower() == "location" for k, _ in pairs):
                pairs.append(("Location", location))
            return status, pairs, body if isinstance(body, bytes) else body.encode()
        status, location = self.ask(path, method, headers, plain, host)
        return status, ([("Location", location)] if location else []), b""

    def check(self, live_check, *options):
        """Run the script on this cluster. Returns its exit status and what it printed."""
        real = time.monotonic
        # With --slow the script waits for a thread, which needs real time.
        moving = "--slow" not in options
        with (mock.patch.object(live_check.subprocess, "run", self.run),
              mock.patch.object(live_check.shutil, "which", return_value="kubectl"),
              mock.patch.object(live_check.time, "sleep", self.sleep),
              mock.patch.object(live_check.time, "monotonic", lambda: real() + (self.clock if moving else 0)),
              mock.patch.object(live_check.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("203.0.113.1", 443))]),
              mock.patch.object(live_check.Outside, "ask", lambda outside, *args, **more: self.ask(*args, **more, host=outside.host)),
              mock.patch.object(live_check.Outside, "ask_full", lambda outside, *args, **more: self.ask_full(*args, **more, host=outside.host)),
              mock.patch.object(live_check.Outside, "certificate_days", return_value=60),
              mock.patch.object(live_check.Outside, "certificate", lambda _: self.served),
              mock.patch.object(sys, "argv", ["live_check.py", HOST, USER, *options]),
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
                         open={}, network={}, inside={}, routes={}, answers={}, answers_of={}, unaudited=(), statement=None, budget=None, statements=[])  # fmt: skip
    status, out, error = cluster.kubectl(list(args), sys.stdin.read() if "-i" in args else None)
    sys.stdout.write(out)
    sys.stderr.write(error)
    return status


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
