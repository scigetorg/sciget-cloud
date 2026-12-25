#!/usr/bin/env python3
"""Live check: a deployed TRE hub, seen from outside and from inside a session.

    KUBECONFIG=... python3 charts/tre/tests/live_check.py HOST USER [--slow]

HOST is the public host of the hub. USER needs a running session: log in at
https://HOST/ with a browser first. The script never logs in, mints a token or
starts a session. It needs `kubectl` and the Python standard library.

It reads the cluster and the logs of the TRE's pods, runs commands in the
container `desktop` of that session as the researcher could, and searches the
audit log with a shell in the database pod `tre-postgres-0`. What it creates (a
file in the workspace, and with --slow a process and a file in /tmp) it removes,
also after Ctrl-C or SIGTERM.

A check prints `ok` only when it saw what it claims. When it cannot see it, it
prints FAIL, or SKIP with the reason. Every check runs, also after a failure.
Exit status: 0 all passed, 1 a check failed, 2 the script could not start.
Contract: docs/tre-hub.md, "Tests".
"""
import argparse
import collections
import contextlib
import datetime
import fnmatch
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import quote, urljoin, urlsplit

PYTHON = "/opt/conda/bin/python3"
AUDIT = "/var/log/tre-audit"
SESSION_LABELS = {"app": "jupyterhub", "component": "singleuser-server"}
USERNAME = "hub.jupyter.org/username"
X11 = "/tmp/.X11-unix"
DENIED = "42501"  # insufficient_privilege
CANCELED = "57014"  # query_canceled
# The hub looks at the statements each minute, and a pass can be late.
CANCEL_GRACE = 120
# The hub issues the role before it creates the pod, and clocks differ.
ROLE_BEFORE_POD = datetime.timedelta(minutes=10)
CLOCK_TOLERANCE = 60
# Names of variables that no container of a session may have.
SECRET_NAME = r"JUPYTERHUB_|JPY_|TOKEN|SECRET|API_?KEY|CREDENTIAL"
# Where a pod lists its containers, and where their status is.
CONTAINERS = {"initContainers": "initContainerStatuses", "containers": "containerStatuses",
              "ephemeralContainers": "ephemeralContainerStatuses"}  # fmt: skip

# The Network table of docs/tre-hub.md. expected_policies() has the rules.
POLICIES = {
    "tre": {"default-deny", "session", "gate", "hub-proxy", "hub", "acme-http01-solver"},
    "tre-data": {"default-deny", "postgres", "load-job"},
}
NAMESPACE = "k8s:io.kubernetes.pod.namespace"
HUB = {"app": "jupyterhub", "component": "hub"}
PROXY = {"app": "jupyterhub", "component": "proxy"}
GATE = {"app": "tre-gate"}
DATABASE = {"app": "tre-postgres"}
LOAD_JOB = {"app": "tre-load-job"}
SOLVER = {"acme.cert-manager.io/http01-solver": "true"}

# What Selkies serves besides its page and stream (stream_server.py and
# websockets_mode.py in the session image). seal.py closes all of it.
ROUTES = (
    ("POST", "api/upload"), ("GET", "api/files/"), ("GET", "api/files/etc/passwd"),
    ("GET", "api/file-manager/browse"), ("POST", "api/file-manager/mkdir"), ("GET", "api/file-manager/zip"),
    ("GET", "api/print/x.pdf"), ("GET", "api/recording"), ("POST", "api/recording"), ("GET", "api/screenshot"),
    ("GET", "api/apps/metadata.yml"), ("GET", "api/apps/img/x.png"), ("GET", "api/sessions"),
    ("POST", "api/switch"), ("POST", "api/tokens"), ("GET", "api/metrics"), ("GET", "api/health"),
    ("GET", "api/turn"), ("GET", "api/ws"),
)  # fmt: skip
STREAM = "api/websockets"
UPGRADE = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
           "Sec-WebSocket-Key": "MDAwMDAwMDAwMDAwMDAwMA=="}  # fmt: skip

# What the sweep below names one by one: (name, namespace, service, whether it must exist).
NAMED = (
    ("the Kubernetes API", "default", r"kubernetes", True),
    ("the TRE hub", "tre", r"hub", True),
    ("the TRE proxy and its API", "tre", r"proxy-.*", True),
    ("the gate", "tre", r"tre-gate", True),
    ("the other hub", "jupyter", r"hub", False),
    ("the proxy of the other hub", "jupyter", r"proxy-.*", False),
    ("the log store", "monitoring", r".*loki.*", False),
)

# docs/tre-hub.md, "Check a deployment", has the same list. A test compares them.
MANUAL = (
    ("test 1", "the desktop shows and works in a browser, and a user who is not on the list is refused"),
    ("test 1", "another user's session is refused with a valid cookie of one's own"),
    ("test 3", "a hub token minted in the browser is of no use in the session"),
    ("test 4", "port 80 and the X11 socket stay out of reach while the gateway restarts, also when a program in the"
               " session holds the abstract name of that socket"),
    ("test 4", "a server on another port of the session cannot be reached through the hub"),
    ("test 5", "no download, upload or file panel, no clipboard in either direction, and no file route with a login cookie"),
    ("test 5", "forged WebSocket settings messages are refused"),
    ("test 6", "the role cannot log in after the session has stopped"),
    ("test 7", "removing a user from the allowlist ends their session and access"),
    ("test 8", "the workspace survives a restart of the session and cannot be mounted from another namespace"),
    ("Storage", "the StorageClass is encrypted, which only the storage provider can say"),
)  # fmt: skip

# The programs that run in the session. Each reads JSON from stdin and prints JSON.
NETWORK = r'''
import concurrent.futures, errno, json, socket, sys
given = json.load(sys.stdin)

def outcome(action):
    try:
        action()
        return "open"
    except TimeoutError:
        return "timeout"
    except OSError as e:
        return errno.errorcode.get(e.errno, repr(e))

def tcp(target):
    return outcome(lambda: socket.create_connection(target, given["timeout"]).close())

def dns(target):
    """A query for the root's name servers, which any DNS server answers with something."""
    def ask():
        with socket.socket(socket.AF_INET6 if ":" in target[0] else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(given["timeout"])
            s.connect(tuple(target))
            s.send(bytes.fromhex("beef01000001000000000000" "00" "0002" "0001"))
            s.recv(512)
    return outcome(ask)

GAI = {getattr(socket, name): name for name in dir(socket) if name.startswith("EAI_")}

def name(host):
    """The error by its name: "no such name" is the answer of a resolver, "try again" is the lack of one."""
    try:
        return "resolved: " + socket.getaddrinfo(host, 443)[0][4][0]
    except socket.gaierror as e:
        return GAI.get(e.errno, repr(e))

def nameservers():
    lines = [line.split() for line in open("/etc/resolv.conf")]
    return [line[1] for line in lines if len(line) > 1 and line[0] == "nameserver"]

with concurrent.futures.ThreadPoolExecutor(given["parallel"]) as pool:
    print(json.dumps({"tcp": list(pool.map(tcp, given["tcp"])), "dns": list(pool.map(dns, given["dns"])),
                      "names": {host: name(host) for host in given["names"]}, "nameservers": nameservers(),
                      # After the others, so that it also shows that the probe still works then.
                      "database": tcp(given["database"])}))
'''

INSIDE = r'''
import errno, http.client, json, os, pathlib, re, socket, stat, sys
given = json.load(sys.stdin)

def outcome(action):
    try:
        action()
        return "allowed"
    except OSError as e:
        return errno.errorcode.get(e.errno, repr(e))

def bind(port, family):
    with socket.socket(family) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("", port))

def variables():
    """Names only, of this process and of every other one in the container, and the processes that hide theirs."""
    names, hidden = set(os.environ), []
    for path in pathlib.Path("/proc").glob("[0-9]*/environ"):
        try:
            names |= {entry.split("=")[0] for entry in path.read_text(errors="replace").split("\0") if "=" in entry}
        except (FileNotFoundError, ProcessLookupError):
            pass  # It has ended.
        except OSError as e:
            try:
                hidden.append(f"{(path.parent / 'comm').read_text().strip()}: {errno.errorcode.get(e.errno, repr(e))}")
            except OSError:
                pass  # It has ended since.
    return sorted(name for name in names if re.search(given["secret_name"], name)), hidden

def files_with_hub_tokens():
    home = pathlib.Path.home()
    places = [home / ".jupyter", home / ".config/jupyter", home / ".local/share/jupyter", home / ".bashrc",
              home / ".profile", home / ".bash_profile", *map(pathlib.Path, (
                  "/etc/environment", "/etc/profile.d", "/etc/jupyter", "/usr/local/etc/jupyter", "/srv", "/run",
                  "/opt/tre"))]
    found = []
    for place in places:
        for path in [place] if place.is_file() else place.rglob("*"):
            try:
                if path.is_file() and path.stat().st_size < 1 << 20 and re.search(
                        r"JUPYTERHUB_API_TOKEN\W+\w{16}|api_token\W+\w{16}", path.read_text(errors="replace")):
                    found.append(str(path))
            except OSError:
                pass  # The researcher cannot read it either.
    return found

def listeners():
    """[port, uid] of each listening TCP socket in the pod."""
    found = set()
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in open(name).readlines()[1:]:
            fields = line.split()
            if fields[3] == "0A":
                found.add((int(fields[1].split(":")[1], 16), int(fields[7])))
    return sorted(found)

def x11_write():
    path = f"{given['x11']}/{given['marker']}"
    result = outcome(lambda: open(path, "x").close())
    if result == "allowed":
        os.unlink(path)
    return result

def x11_owner():
    """The UID that holds the socket file of the X server."""
    try:
        found = os.stat(f"{given['x11']}/X20")
    except OSError as e:
        return repr(e)
    return found.st_uid if stat.S_ISSOCK(found.st_mode) else "not a socket"

def route(address, method, path, headers):
    connection = http.client.HTTPConnection(address, 80, timeout=10)
    try:
        connection.request(method, given["base"] + path, body=b"{}" if method == "POST" else None, headers=headers)
        return connection.getresponse().status
    except OSError as e:
        return errno.errorcode.get(e.errno, repr(e))
    except http.client.HTTPException as e:
        return repr(e)
    finally:
        connection.close()

status = dict(line.split(":\t", 1) for line in open("/proc/self/status").read().splitlines() if ":\t" in line)
names, hidden = variables()
print(json.dumps({
    "variables": names, "hidden": hidden,
    "account": [p for p in ("/var/run/secrets/kubernetes.io", "/run/secrets/kubernetes.io") if os.path.exists(p)],
    "files": files_with_hub_tokens(),
    "status": {name: status.get(name) for name in given["status"]},
    "bind": {f"{port}/{name}": outcome(lambda: bind(port, family)) for port in (1, 22, 80, 81, 443, 1023)
             for name, family in (("ipv4", socket.AF_INET), ("ipv6", socket.AF_INET6))},
    "bind_any": outcome(lambda: bind(0, socket.AF_INET)),
    "listeners": listeners(),
    "x11_mount": [line.split()[3].split(",")[0] for line in open("/proc/mounts") if line.split()[1] == given["x11"]],
    "x11_write": x11_write(), "x11_owner": x11_owner(),
    # An abstract name starts with "@".
    "x11_names": sorted({line.split()[7] for line in open("/proc/net/unix") if ".X11-unix" in line}),
    "routes": [route(*request) for request in given["routes"]],
}))
'''

SQL = r'''
import json, os, subprocess, sys
answers = []
for query in json.load(sys.stdin):
    # Each -c is a message of its own. Nothing is kept, whatever the server lets through.
    commands = ["BEGIN", query["sql"], "ROLLBACK"] if query["rollback"] else [query["sql"]]
    done = subprocess.run(["psql", "-X", "-q", "-A", "-t", "-w", "-v", "VERBOSITY=verbose"], text=True,
                          input=";\n".join(commands) + (";\n" if query["semicolon"] else "\n"), capture_output=True,
                          env=os.environ | {"PGCONNECT_TIMEOUT": "10"} | query["env"], timeout=60)
    answers.append({"status": done.returncode, "out": done.stdout.strip(), "error": done.stderr.strip()})
print(json.dumps(answers))
'''

WORKSPACE = r'''
import json, os, sys
given = json.load(sys.stdin)
if given["do"] == "write":
    with open(given["path"], "x") as file:
        file.write(given["text"])
        file.flush()
        os.fsync(file.fileno())
elif given["do"] == "remove" and os.path.exists(given["path"]):
    os.unlink(given["path"])
print(json.dumps(open(given["path"]).read() if os.path.exists(given["path"]) else None))
'''

# The statement outlives the `kubectl exec` that starts it, because a connection
# to the API server may not last for half an hour. So its worker ends by itself:
# psql after `lifetime` seconds, and the file with the result `keep` seconds later.
# Everything of it is found by the marker in its command line, never by a process
# ID, which another process may have by then.
SLOW = r'''
import json, os, pathlib, signal, subprocess, sys, time
WAIT = """
import json, os, subprocess, sys, time
path, sql, lifetime, keep = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
start = time.monotonic()
try:
    done = subprocess.run(["psql", "-X", "-q", "-A", "-t", "-w", "-v", "VERBOSITY=verbose", "-c", "SET statement_timeout = 0",
                           "-c", "SELECT pg_backend_pid()", "-c", sql], capture_output=True, text=True, timeout=lifetime)
    result = {"pid": done.stdout.strip().split("\\n")[0], "error": done.stderr.strip()}
except subprocess.TimeoutExpired:
    result = {"pid": "", "error": "the worker ended psql after its lifetime"}
try:
    with open(path + ".new", "w") as file:
        json.dump(result | {"seconds": time.monotonic() - start}, file)
    os.replace(path + ".new", path)
    end = time.monotonic() + keep
    while os.path.exists(path) and time.monotonic() < end:
        time.sleep(1)
finally:
    for name in (path, path + ".new"):
        if os.path.exists(name):
            os.unlink(name)
"""
given = json.load(sys.stdin)
path, answer = given["path"], None

def workers():
    found = []
    for process in pathlib.Path("/proc").glob("[0-9]*"):
        try:
            if given["marker"].encode() in (process / "cmdline").read_bytes():
                found.append(int(process.name))
        except OSError:
            pass  # It has ended, or is no process of this user.
    return found

if given["do"] == "start":
    subprocess.Popen([sys.executable, "-I", "-c", WAIT, path, given["sql"], str(given["lifetime"]), str(given["keep"])],
                     start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
elif given["do"] == "look" and os.path.exists(path):
    answer = json.load(open(path))
elif given["do"] == "stop":
    end = time.monotonic() + 5
    while (left := workers()) and time.monotonic() < end:
        for pid in left:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.1)
    for name in (path, path + ".new"):
        if os.path.exists(name):
            os.unlink(name)
    answer = {"left": left}
print(json.dumps(answer))
'''

# $1 is the oldest time of a file. Each line of stdin is a text to look for, so
# none is in a process list: read and printf are part of the shell. Every step
# answers in words, because `kubectl exec` also ends with 1 when it fails itself.
AUDIT_SEARCH = f'''
files=$(find {AUDIT} -name "*.log" -newermt "$1") || exit 3
[ -n "$files" ] || {{ echo "no file"; exit; }}
echo "files $(echo "$files" | wc -l)"
while IFS= read -r text; do
  found=$(printf "%s\\n" "$text" | grep -lF -f - -- $files)
  [ "$?" -le 1 ] || exit 4
  echo "length ${{#text}} in $(printf "%s" "$found" | grep -c .)"
done
'''

# What the role can write to, over all schemas that are not of Postgres itself.
# It counts the tables too, so that an empty answer is not one about nothing.
WRITABLE = '''
WITH schemas AS (SELECT oid, nspname FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'),
things AS (SELECT c.oid, relkind, format('%I.%I', nspname, relname) AS name
  FROM pg_class c JOIN schemas s ON relnamespace = s.oid)
SELECT json_build_object(
  'tables', (SELECT count(*) FROM things WHERE relkind IN ('r', 'p')),
  'database', has_database_privilege(current_database(), 'CREATE, TEMPORARY'),
  'schemas', (SELECT coalesce(json_agg(nspname), '[]') FROM schemas WHERE has_schema_privilege(oid, 'CREATE')),
  'write', (SELECT coalesce(json_agg(name), '[]') FROM things WHERE CASE
    WHEN relkind IN ('r', 'p', 'v', 'm', 'f') THEN
      has_table_privilege(oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
      OR has_any_column_privilege(oid, 'INSERT, UPDATE, REFERENCES')
    WHEN relkind = 'S' THEN has_sequence_privilege(oid, 'USAGE, UPDATE') END))
'''.strip()


class CannotCheck(Exception):
    """The means of a check failed, which says nothing about what it checks."""


class NoConnection(Exception):
    """Nothing answered a request for a connection, which can be the network of this machine."""


class Report:
    """Prints a line for each check as it runs, and counts."""

    def __init__(self):
        self.passed = 0
        self.failures = []
        self.manual = 0
        self.skipped = 0
        self.secret = None  # Never printed, whatever a program answers.

    def _print(self, line):
        print(line.replace(self.secret, "[password]") if self.secret else line, flush=True)

    def check(self, what, condition, detail=""):
        if condition:
            self.passed += 1
            self._print(f"ok   {what}")
        else:
            self.failures.append(what)
            self._print(f"FAIL {what}" + (f": {detail}" if detail != "" else ""))

    def skip(self, what, reason="not in this cluster"):
        self.skipped += 1
        self._print(f"SKIP ({reason}): {what}")

    def leave(self, what, where):
        self.manual += 1
        self._print(f"SKIP (manual): {what} (docs/tre-hub.md, {where})")

    @contextlib.contextmanager
    def trying(self, what):
        """A check that cannot run is a failure, and the ones after it still run."""
        try:
            yield
        except Exception as error:  # noqa: BLE001
            self.check(what, False, f"could not check: {type(error).__name__}: {error}")

    @contextlib.contextmanager
    def section(self, title):
        self._print(f"\n{title}")
        with self.trying(f"the checks of this section could run ({title})"):
            yield

    def finish(self):
        """Print the result and return the exit status."""
        total = self.passed + len(self.failures)
        if self.failures:
            self._print(f"\nFAILED: {len(self.failures)} of {total} checks")
            for what in self.failures:
                self._print(f"  {what}")
        else:
            self._print(f"\nOK: all {total} checks passed. {self.manual} are left to do by hand, marked SKIP (manual)."
                        f" {self.skipped} others did not run, marked SKIP with the reason.")  # fmt: skip
        return 1 if self.failures else 0


def kubectl(*args, stdin=None, timeout=60, check=True):
    # Never the input of the terminal, which `exec -i` would read.
    done = subprocess.run(["kubectl", *args], input=stdin or "", text=True, errors="replace", capture_output=True,
                          timeout=timeout, check=False)  # fmt: skip
    if check and done.returncode:
        raise CannotCheck(f"kubectl {' '.join(args[:4])}: {done.stderr.strip()[-500:]}")
    return done


def get(*args):
    found = json.loads(kubectl("get", *args, "-o", "json").stdout)
    return found["items"] if "items" in found else found


def probe_answer(status, out, error):
    """What a program in the session printed. A missing interpreter or tool is no answer."""
    if status:
        lines = error.strip().splitlines()
        missing = status in (126, 127) or "executable file not found" in error or "FileNotFoundError" in error
        raise CannotCheck(("a tool is missing in the session: " if missing else "the probe in the session failed: ")
                          + " | ".join(lines[-3:]))  # fmt: skip
    try:
        return json.loads(out)
    except ValueError:
        raise CannotCheck(f"the probe in the session printed no JSON but {out[:200]!r}") from None


def was_blocked(outcome):
    """Whether a connection was dropped on its way.

    A refused one was not: the target, or something on its behalf, answered.
    An outcome that is not known here must not pass for a blocked one either.
    """
    return outcome in ("timeout", "EHOSTUNREACH", "ENETUNREACH", "EPERM", "EACCES")


def sql_state(error):
    """The SQLSTATE in the output of psql with VERBOSITY=verbose."""
    match = re.search(r"^(?:psql:\S+ )?ERROR:  ([0-9A-Z]{5}): ", error, re.M)
    return match and match[1]


UNITS = {"ms": ("time", 1), "s": ("time", 1000), "min": ("time", 60_000), "h": ("time", 3_600_000),
         "d": ("time", 86_400_000), "B": ("size", 1), "kB": ("size", 1 << 10), "MB": ("size", 1 << 20),
         "GB": ("size", 1 << 30), "TB": ("size", 1 << 40)}  # fmt: skip


def setting(text):
    """A Postgres setting as (kind, amount), so that 1024MB equals 1GB. SHOW prints the largest unit that fits."""
    match = re.fullmatch(r"(\d+)\s*([A-Za-z]+)", text)
    if not match or match[2] not in UNITS:
        return ("text", text)  # 0 and -1 mean no limit, and equal no limit.
    kind, factor = UNITS[match[2]]
    return kind, int(match[1]) * factor


def timestamp(text):
    """A time of the Kubernetes API."""
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))


def audit_records(text):
    """The records of the audit log as (role, record). Further lines of a record start with a tab."""
    records = re.split(r"^(?=time=)", text, flags=re.M)
    return [(match[1], record) for record in records if (match := re.match(r"time=.*? role=(\S*) db=", record))]


def on_site(url, host):
    """Whether a URL is of this host over HTTPS."""
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname == host.lower() and parts.port in (None, 443)


def to_login(status, location, host):
    """Whether an answer sends the browser to the login of the hub on this host."""
    url = urljoin(f"https://{host}/", location or "")
    return status in (302, 303) and on_site(url, host) and urlsplit(url).path in ("/hub/login", "/hub/api/oauth2/authorize")


def containers(pod):
    """(kind, container) of all containers of a pod."""
    return [(kind, container) for kind in CONTAINERS for container in pod["spec"].get(kind) or []]


def unpinned(pods):
    """The images that no digest fixes, as pod/container image."""
    return [f"{pod['metadata']['name']}/{container['name']} {container['image']}"
            for pod in pods for _, container in containers(pod)
            if not re.search(r"@sha256:[0-9a-f]{64}$", container["image"])]  # fmt: skip


def is_ready(pod):
    return pod["status"].get("phase") == "Running" and not pod["metadata"].get("deletionTimestamp") and any(
        c["type"] == "Ready" and c["status"] == "True" for c in pod["status"].get("conditions") or [])  # fmt: skip


def has_labels(pod, labels):
    return labels.items() <= (pod["metadata"].get("labels") or {}).items()


def find_session(pods, user):
    """The running session pod of this user, or None. The other hub gives its pods the same labels and names."""
    for pod in pods:
        metadata = pod["metadata"]
        if (metadata["namespace"] == "tre" and has_labels(pod, SESSION_LABELS)
                and metadata.get("annotations", {}).get(USERNAME) == user and is_ready(pod)):  # fmt: skip
            return pod
    return None


def cluster_targets(services, slices, pods, protocol="TCP"):
    """{(namespace, service or pod): {(address, port)}} for all ports of this protocol that something in the cluster serves.

    Only ready ones: a connection to an address where nobody listens fails in
    any case, and would look blocked.
    """
    def numbers(ports, field):
        return [port[field] for port in ports or [] if port.get(field) and port.get("protocol", "TCP") == protocol]

    targets = collections.defaultdict(set)
    for part in slices:
        name = part["metadata"].get("labels", {}).get("kubernetes.io/service-name")
        if not name or part["addressType"] == "FQDN":
            continue
        for endpoint in part.get("endpoints") or []:
            if (endpoint.get("conditions") or {}).get("ready") is not False:
                targets[part["metadata"]["namespace"], name] |= {
                    (address, port) for address in endpoint["addresses"] for port in numbers(part.get("ports"), "port")}
    for service in services:
        key, spec = (service["metadata"]["namespace"], service["metadata"]["name"]), service["spec"]
        if targets.get(key):
            balancers = (service.get("status") or {}).get("loadBalancer", {}).get("ingress") or []
            addresses = {*(spec.get("clusterIPs") or []), *(spec.get("externalIPs") or []),
                         *(balancer["ip"] for balancer in balancers if balancer.get("ip"))} - {"None", ""}  # fmt: skip
            targets[key] |= {(address, port) for address in addresses for port in numbers(spec.get("ports"), "port")}
    for pod in filter(is_ready, pods):
        ports = {port for _, container in containers(pod) for port in numbers(container.get("ports"), "containerPort")}
        if ports:
            targets[pod["metadata"]["namespace"], pod["metadata"]["name"]] |= {
                (address["ip"], port) for address in pod["status"].get("podIPs") or [] for port in ports}
    return {key: found for key, found in targets.items() if found}


def node_targets(nodes, services, pods):
    """The TCP ports on the nodes' own addresses: SSH, the kubelet, and each nodePort and hostPort."""
    addresses = {address["address"] for node in nodes for address in node["status"].get("addresses") or []
                 if address["type"] in ("InternalIP", "ExternalIP")}  # fmt: skip
    ports = {22, 10250} | {port["nodePort"] for service in services for port in service["spec"].get("ports") or []
                           if port.get("nodePort") and port.get("protocol", "TCP") == "TCP"}  # fmt: skip
    targets = {(address, port) for address in addresses for port in ports}
    for pod in filter(is_ready, pods):
        own = {ip["ip"] for ip in pod["status"].get("hostIPs") or []} | {pod["status"].get("hostIP")} - {None}
        for _, container in containers(pod):
            for port in container.get("ports") or []:
                if port.get("hostPort") and port.get("protocol", "TCP") == "TCP":
                    given = port.get("hostIP")
                    targets |= {(ip, port["hostPort"]) for ip in (own if given in (None, "", "0.0.0.0", "::") else {given})}
    return targets


# Network policies.


def admits(field, peers, ports, protocols=("TCP",), **more):
    """A rule: `field` says which peers and in which direction."""
    if field.endswith("Endpoints"):
        peers = [{"matchLabels": labels} for labels in peers]
    return {field: peers, "toPorts": [
        {"ports": [{"port": port, "protocol": protocol} for port in ports for protocol in protocols]} | more]}  # fmt: skip


def identity_providers(config):
    """(scheme, host, port, namespace) of the URLs that the hub calls. A host in the cluster has a namespace."""
    found = []
    for name in ("tokenUrl", "userdataUrl"):
        url = urlsplit(config["identityProvider"][name])
        host, _, port = url.netloc.partition(":")
        inside = re.fullmatch(r"[a-z0-9-]+\.([a-z0-9-]+)\.svc\.cluster\.local", host)
        found.append((url.scheme, host, port or ("443" if url.scheme == "https" else "80"), inside and inside[1]))
    return list(dict.fromkeys(found))


def expected_policies(controller, providers, identity=HUB):
    """{namespace: {name: spec}}, the Network table of docs/tre-hub.md as charts/tre writes it.

    `controller` is the namespace of the ingress controller, and `identity` the
    labels of the identity provider's pods when it is in the cluster.
    """
    traefik = {NAMESPACE: controller, "app.kubernetes.io/name": "traefik"}
    database = {NAMESPACE: "tre-data"} | DATABASE

    def dns(*names):
        rules = {"dns": [{"matchPattern": "**.cluster.local"}, *({"matchName": name} for name in names)]}
        return admits("toEndpoints", [{NAMESPACE: "kube-system", "k8s-app": "kube-dns"}], ["53"], ("UDP", "TCP"), rules=rules)

    def policy(labels, **rules):
        return {"endpointSelector": {"matchLabels": labels}} | rules

    deny = {"endpointSelector": {}, "enableDefaultDeny": {"ingress": True, "egress": True}, "ingress": [{}], "egress": [{}]}
    login = [admits("toEndpoints", [identity | {NAMESPACE: namespace}], [port]) if namespace
             else admits("toFQDNs", [{"matchName": host}], [port]) for _, host, port, namespace in providers]  # fmt: skip
    outside = dict.fromkeys(host for _, host, _, namespace in providers if not namespace)
    return {
        "tre": {
            "default-deny": deny,
            "session": policy(SESSION_LABELS, ingress=[admits("fromEndpoints", [PROXY, HUB], ["80"])],
                              egress=[admits("toEndpoints", [database], ["5432"])]),
            "gate": policy(GATE, ingress=[admits("fromEndpoints", [traefik], ["8080"])],
                           egress=[admits("toEndpoints", [PROXY], ["8000"]), admits("toEndpoints", [HUB], ["8081"]), dns()]),
            "hub-proxy": policy(PROXY, ingress=[admits("fromEndpoints", [GATE], ["8000"]),
                                                admits("fromEndpoints", [HUB], ["8001"])],
                                egress=[admits("toEndpoints", [HUB], ["8081"]), admits("toEndpoints", [SESSION_LABELS], ["80"])]),
            "hub": policy(HUB, ingress=[admits("fromEndpoints", [PROXY, GATE], ["8081"])],
                          egress=[admits("toEntities", ["kube-apiserver"], ["443", "6443"]),
                                  admits("toEndpoints", [PROXY], ["8001"]), admits("toEndpoints", [SESSION_LABELS], ["80"]),
                                  admits("toEndpoints", [database], ["5432"]), *login, dns(*outside)]),
            "acme-http01-solver": policy(SOLVER, ingress=[admits("fromEndpoints", [traefik], ["8089"])]),
        },
        "tre-data": {
            "default-deny": deny,
            "postgres": policy(DATABASE, ingress=[admits("fromEndpoints", [
                {NAMESPACE: "tre"} | SESSION_LABELS, {NAMESPACE: "tre"} | HUB, LOAD_JOB], ["5432"])]),
            "load-job": policy(LOAD_JOB, egress=[admits("toEndpoints", [DATABASE], ["5432"])]),
        },
    }  # fmt: skip


def canonical(value):
    """A policy in a form to compare: the order of a list says nothing, and a port may be a number."""
    if isinstance(value, dict):
        return {key: canonical(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return sorted(map(canonical, value), key=lambda item: json.dumps(item, sort_keys=True))
    return str(value) if type(value) is int else value


def policy_differences(policy, expected):
    """How a live policy differs from the spec it should have, in words."""
    if "specs" in policy:
        return ["it has a second list of rules, `specs`"]
    live, wanted, found = canonical(policy.get("spec") or {}), canonical(expected), []
    for key in sorted(live.keys() | wanted.keys()):
        has, should = live.get(key), wanted.get(key)
        if isinstance(has, list) and isinstance(should, list):
            found += [f"{key} has {json.dumps(rule)}" for rule in has if rule not in should]
            found += [f"{key} lacks {json.dumps(rule)}" for rule in should if rule not in has]
            if not found and has != should:
                found.append(f"{key} has a rule twice")
        elif has != should:
            found.append(f"{key} is {json.dumps(has)}, not {json.dumps(should)}")
    return found


def ingress_namespace(policies):
    """The namespace that the live policy `gate` admits, or "" when it names none."""
    with contextlib.suppress(KeyError, IndexError, TypeError):
        return policies["gate"]["spec"]["ingress"][0]["fromEndpoints"][0]["matchLabels"][NAMESPACE] or ""
    return ""


def identity_labels(policies, providers):
    """identityProvider.podLabels, which only the live policy `hub` has. The default when it has none that will do."""
    namespaces = {namespace for *_, namespace in providers if namespace}
    for rule in ((policies.get("hub") or {}).get("spec") or {}).get("egress") or []:
        for peer in rule.get("toEndpoints") or []:
            labels = dict(peer.get("matchLabels") or {})
            if labels.pop(NAMESPACE, None) in namespaces and labels and not any(
                    ":" in key or key.startswith("io.") for key in labels):  # fmt: skip
                return labels
    return HUB


def may_select(selector, labels):
    """Whether a Cilium selector takes in a pod with these labels. True when that cannot be told."""
    def value(key):
        return labels.get(re.sub(r"^(k8s|any):", "", key))

    def unknown(key):
        return "io.cilium" in key and value(key) is None

    for key, wanted in (selector.get("matchLabels") or {}).items():
        if value(key) != wanted and not unknown(key):
            return False
    for expression in selector.get("matchExpressions") or []:
        key, values, has = expression["key"], expression.get("values") or [], value(expression["key"])
        selects = {"In": has in values, "NotIn": has not in values, "Exists": has is not None, "DoesNotExist": has is None}
        if not selects.get(expression["operator"], True) and not unknown(key):
            return False
    return True


def adds_a_path(policy, subjects):
    """Whether a cluster-wide policy admits something for a pod with one of these sets of labels."""
    for spec in [policy.get("spec") or {}, *(policy.get("specs") or [])]:
        # An empty rule matches no peer. One with a nodeSelector is about nodes.
        if any((spec.get("ingress") or []) + (spec.get("egress") or [])) and "endpointSelector" in spec and any(
                may_select(spec["endpointSelector"] or {}, labels) for labels in subjects):  # fmt: skip
            return True
    return False


def cilium_labels(pod):
    return (pod["metadata"].get("labels") or {}) | {
        "io.kubernetes.pod.namespace": pod["metadata"]["namespace"],
        "io.cilium.k8s.policy.serviceaccount": pod["spec"].get("serviceAccountName", "default")}  # fmt: skip


# Alloy's configuration, as far as these checks read it. What they do not know
# raises CannotCheck: it could let through what looks dropped.

ALLOY_TOKEN = re.compile(r'''[ \t\r]+|//[^\n]*|/\*.*?\*/|(\n|"(?:\\.|[^"\\\n])*"|`[^`]*`
                              |[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|\d[\w.]*|\S)''', re.S | re.X)  # fmt: skip
# They hold components that this file does not show.
ALLOY_HIDING = re.compile(r"import\.\w+|declare|remotecfg|foreach|module\.\w+")
# They read the logs of pods in ways that are not followed here.
ALLOY_UNREAD = ("loki.source.podlogs", "loki.source.docker", "otelcol.receiver.filelog")
POD_LOG_FOLDERS = ("/var/log/pods", "/var/log/containers", "/var/lib/docker/containers", "/var/lib/kubelet/pods")

Block = collections.namedtuple("Block", "kind label attributes blocks")


def alloy_parse(config):
    """The configuration as one Block. An attribute is the list of its tokens."""
    tokens = collections.deque(match[1] for match in ALLOY_TOKEN.finditer(config) if match[1])

    def take():
        return tokens.popleft() if tokens else None

    def after_line_breaks():
        while (token := take()) == "\n":
            pass
        return token

    def expression():
        found, depth = [], 0
        while tokens and (depth or tokens[0] != "}"):
            token = take()
            if token == "\n":
                # As in Go, a line break ends an expression, but not inside brackets or after an operator.
                if found and not depth and found[-1] not in set("+-*/%^<>=!&|"):
                    break
                continue
            depth += (token in ("(", "[", "{")) - (token in (")", "]", "}"))
            found.append(token)
        return found

    def body(kind, label, end):
        attributes, blocks = {}, []
        while (name := after_line_breaks()) != end:
            if not re.match(r"[A-Za-z_]", name or ""):
                raise CannotCheck(f"Alloy: {name!r} in {kind} is not understood")
            follows = after_line_breaks()
            if follows == "=":
                attributes[name] = expression()
                continue
            inner = None
            if follows and follows[0] == '"':
                inner, follows = json.loads(follows), after_line_breaks()
            if follows != "{":
                raise CannotCheck(f"Alloy: {follows!r} after {name} is not understood")
            blocks.append(body(name, inner, "}"))
        return Block(kind, label, attributes, blocks)

    return body("the configuration", None, None)


def alloy_text(tokens):
    """The value of an expression that is one string."""
    if len(tokens) == 1:
        if tokens[0][0] == "`":
            return tokens[0][1:-1]
        with contextlib.suppress(ValueError):
            if isinstance(value := json.loads(tokens[0]), str):
                return value
    raise CannotCheck(f"Alloy: {' '.join(tokens)[:80]} is not one plain string")


def alloy_list(tokens):
    """The items of a list of single tokens."""
    items = tokens[1:-1]
    if items[-1:] == [","]:
        items = items[:-1]
    if tokens[:1] != ["["] or tokens[-1:] != ["]"] or any(token != "," for token in items[1::2]):
        raise CannotCheck(f"Alloy: {' '.join(tokens)[:80]} is not a plain list")
    return items[::2]


def alloy_regex(text):
    """The pattern of a rule, when Python reads it as Go does."""
    if re.search(r"\(\?(?!:)|\[:\^?\w+:\]|\\[pPQCz]", text):
        raise CannotCheck(f"Alloy: the pattern {text!r} is not understood")
    try:
        return re.compile(text, re.S)
    except re.error as error:
        raise CannotCheck(f"Alloy: the pattern {text!r} is not understood: {error}") from None


def alloy_expand(match, template):
    """The replacement of a rule. Go takes the longest name after $, and a group that is not there is empty."""
    def group(found):
        name = found[1] or found[2]
        return "$" if not name else (match[int(name)] or "") if name.isdigit() and int(name) <= match.re.groups else ""

    return re.sub(r"\$(?:\$|(\w+)|\{(\w+)\})", group, template)


def alloy_relabel(block, labels):
    """What the rules of this block, one after the other, make of these labels: None when one drops them.

    A label that is not among them is unknown, unless it says that a pod does
    not have some label. A rule that depends on an unknown one proves nothing.
    """
    def value(name):
        return labels.get(name, "" if re.match("__meta_kubernetes_pod_label(present)?_", name) else None)

    labels = dict(labels)
    for rule in block.blocks:
        known = {"action", "source_labels", "separator", "regex", "target_label", "replacement"}
        if rule.kind != "rule" or rule.blocks or set(rule.attributes) - known:
            raise CannotCheck(f"Alloy: {rule.kind} with {sorted(rule.attributes)} in {block.kind}.{block.label} is not understood")
        given = {name: alloy_text(tokens) for name, tokens in rule.attributes.items() if name != "source_labels"}
        names = [alloy_text([item]) for item in alloy_list(rule.attributes.get("source_labels", ["[", "]"]))]
        action, regex = given.get("action", "replace"), alloy_regex(given.get("regex", "(.*)"))
        values = [value(name) for name in names]
        text = None if None in values else given.get("separator", ";").join(values)
        match = None if text is None else regex.fullmatch(text)
        if action == "drop":
            if match:
                return None
        elif action == "keep":
            if text is not None and not match:
                return None
        elif action == "replace":
            target, replacement = given.get("target_label", ""), given.get("replacement", "$1")
            if text is None:
                if "$" in target:
                    raise CannotCheck(f"Alloy: {block.kind}.{block.label} writes a label that depends on an unknown one")
                labels[target] = None
            elif match:
                labels[alloy_expand(match, target)] = alloy_expand(match, replacement)
        elif action in ("labeldrop", "labelkeep"):
            for name in labels:
                if bool(regex.fullmatch(name)) == (action == "labeldrop"):
                    labels[name] = ""
        else:
            raise CannotCheck(f"Alloy: the action {action} in {block.kind}.{block.label} is not understood")
    return labels


def reads_pod_logs(path):
    """Whether a path with wildcards can lead to the log files of pods."""
    parts = path.split("/")
    for folder in POD_LOG_FOLDERS:
        for have, want in zip(parts, folder.split("/"), strict=False):
            if have == "**":
                return True
            if not fnmatch.fnmatchcase(want, have):
                break
        else:
            return True
    return False


class Alloy:
    """One configuration: what of a pod's logs and of a namespace's events gets past it."""

    def __init__(self, text):
        self.blocks = alloy_parse(text).blocks
        self.named = {f"{block.kind}.{block.label}": block for block in self.blocks}
        if hiding := sorted({block.kind for block in self.blocks if ALLOY_HIDING.fullmatch(block.kind)}):
            raise CannotCheck(f"Alloy: {', '.join(hiding)} loads components that are not looked into")

    def _exporter(self, reference, export):
        name = reference.removesuffix(f".{export}")
        if name == reference or name not in self.named:
            raise CannotCheck(f"Alloy: {reference} is not understood")
        return self.named[name]

    def _targets(self, tokens, labels):
        """The labels with which this pod is among the targets of the expression, or None."""
        if tokens[:1] == ["["]:
            paths = [alloy_text([tokens[i + 2]]) for i, token in enumerate(tokens[:-2]) if token.strip('"') == "__path__"]
            if len(paths) != tokens.count("{") or tokens[-1] != "]":
                raise CannotCheck("Alloy: a list of targets is not understood")
            return labels if any(map(reads_pod_logs, paths)) else None
        [reference] = tokens if len(tokens) == 1 else [" ".join(tokens)[:80]]
        if reference.startswith("discovery.kubernetes."):
            self._exporter(reference, "targets")
            return labels  # What a selector there leaves out is not looked at.
        if reference.startswith("local.file_match."):
            return self._targets(self._exporter(reference, "targets").attributes.get("path_targets", []), labels)
        block = self._exporter(reference, "output")
        if block.kind != "discovery.relabel":
            raise CannotCheck(f"Alloy: {reference} is not understood")
        arriving = self._targets(block.attributes.get("targets", []), labels)
        return None if arriving is None else alloy_relabel(block, arriving)

    def _arrives(self, tokens, labels):
        """The receivers of the expression that let these labels through."""
        found = []
        for reference in alloy_list(tokens):
            block = self._exporter(reference, "receiver")
            if block.kind != "loki.relabel":
                found.append(reference)
            elif (kept := alloy_relabel(block, labels)) is not None:
                found += self._arrives(block.attributes.get("forward_to", []), kept)
        return found

    def _leaks(self, kinds, passes):
        """(how many sources of these kinds there are, those that let it through or cannot be judged)"""
        sources = [block for block in self.blocks if block.kind in kinds]
        leaks = []
        for source in sources:
            name = f"{source.kind}.{source.label}"
            try:
                if passes(source):
                    leaks.append(name)
            except CannotCheck as error:
                leaks.append(f"{name}: {error}")
        return len(sources), leaks

    def pod_logs(self, labels):
        def passes(source):
            if source.kind in ALLOY_UNREAD:
                raise CannotCheck("this kind of source is not looked into")
            return self._targets(source.attributes.get("targets", []), labels) is not None

        return self._leaks(("loki.source.kubernetes", "loki.source.file", *ALLOY_UNREAD), passes)

    def events(self, namespace):
        return self._leaks(("loki.source.kubernetes_events",),
                           lambda source: self._arrives(source.attributes.get("forward_to", []), {"namespace": namespace}))  # fmt: skip


def pod_meta_labels(pod):
    """What Alloy's discovery.kubernetes says of a pod."""
    found = {"__meta_kubernetes_namespace": pod["metadata"]["namespace"], "__meta_kubernetes_pod_name": pod["metadata"]["name"]}
    for name, value in (pod["metadata"].get("labels") or {}).items():
        name = re.sub(r"[^A-Za-z0-9_]", "_", name)
        found |= {f"__meta_kubernetes_pod_label_{name}": value, f"__meta_kubernetes_pod_labelpresent_{name}": "true"}
    return found


class Session:
    """The container `desktop` of the user's pod."""

    def __init__(self, pod):
        self.pod = pod
        self.name = pod["metadata"]["name"]
        self.created = timestamp(pod["metadata"]["creationTimestamp"])
        named = {container["name"]: container for _, container in containers(pod)}
        if missing := {"desktop", "gateway"} - named.keys():
            raise CannotCheck(f"the session pod has no container {' and '.join(sorted(missing))}")
        self.env = {item["name"]: item.get("value") or "" for item in named["desktop"].get("env") or []}
        self.base = next((item.get("value") for item in named["gateway"].get("env") or [] if item["name"] == "TRE_BASE_URL"), None)
        self.addresses = sorted({address["ip"] for address in pod["status"].get("podIPs") or []})

    def variable(self, name):
        """The value of a variable that the hub gives the session. The name alone goes into an error."""
        if not self.env.get(name):
            raise CannotCheck(f"the session pod has no value for {name}")
        return self.env[name]

    def run(self, program, given, timeout=120):
        # -I: nothing in the researcher's home is imported.
        done = kubectl("-n", "tre", "exec", "-i", self.name, "-c", "desktop", "--", PYTHON, "-I", "-c", program,
                       stdin=json.dumps(given), timeout=timeout, check=False)  # fmt: skip
        return probe_answer(done.returncode, done.stdout, done.stderr)

    def sql(self, *statements, rollback=True, semicolon=True, **env):
        return self.run(SQL, [{"sql": s, "env": env, "rollback": rollback, "semicolon": semicolon} for s in statements])


def in_database_pod(script, *args, stdin=None):
    return kubectl("-n", "tre-data", "exec", "-i", "tre-postgres-0", "-c", "postgres", "--", "sh", "-c", script, "sh",
                   *args, stdin=stdin, timeout=600, check=False)  # fmt: skip


def audit_search(texts, since):
    """(how many audit files were written to since then, how many of them have each text)"""
    if any(len(text) < 16 or "\n" in text for text in texts):
        raise CannotCheck("a text to look for in the audit log is too short")
    done = in_database_pod(AUDIT_SEARCH, since.strftime("%Y-%m-%dT%H:%M:%SZ"), stdin="".join(f"{text}\n" for text in texts))
    if done.returncode:
        raise CannotCheck(f"the audit log cannot be searched: status {done.returncode} {done.stderr.strip()}")
    if done.stdout.strip() == "no file":
        raise CannotCheck(f"no audit file was written to since {since:%Y-%m-%d %H:%M} UTC")
    expected = r"files ([1-9]\d*)\n" + "".join(rf"length {len(text)} in (\d+)\n" for text in texts)
    if not (answer := re.fullmatch(expected, done.stdout)):
        raise CannotCheck("the search of the audit log gave no complete answer")
    files, *counts = map(int, answer.groups())
    return files, counts


def audit_log_of(marker):
    """The records with the marker, from the files of the last hour."""
    done = in_database_pod(
        f'find {AUDIT} -name "*.log" -mmin -60 -exec awk -v marker="$1" '
        """'/^time=/ { if (hit) printf "%s", record; record = ""; hit = 0 }
            { record = record $0 "\\n" } index($0, marker) { hit = 1 } END { if (hit) printf "%s", record }' {} +""",
        marker)  # fmt: skip
    if done.returncode:
        raise CannotCheck(f"the audit log cannot be read: {done.stderr.strip()}")
    return audit_records(done.stdout)


def pod_logs(pod):
    """The logs of each container of a pod, one by one, so that one that cannot be read hides no other.

    Returns {name: text}, {name: why the kubelet has none}, {name: why it could not be read}.
    """
    metadata, logs, none, failed = pod["metadata"], {}, {}, {}

    def read(name, container, *options):
        try:
            done = kubectl("logs", "-n", metadata["namespace"], metadata["name"], "-c", container, "--tail=-1", *options,
                           timeout=300, check=False)  # fmt: skip
        except subprocess.TimeoutExpired:
            failed[name] = "no answer in time"
            return
        if not done.returncode:
            logs[name] = done.stdout
        elif options and re.search("previous terminated container .* not found", done.stderr):
            none[name] = "removed by the kubelet"
        else:
            failed[name] = done.stderr.strip()[-300:]

    for kind, container in containers(pod):
        name = f"{metadata['name']}/{container['name']}"
        status = next((s for s in pod["status"].get(CONTAINERS[kind]) or [] if s["name"] == container["name"]), None)
        if not status:
            if pod["status"].get("phase") in ("Pending", "Failed"):
                none[name] = "not started"
            else:
                failed[name] = "the cluster reports no status for it"
            continue
        restarted = status.get("restartCount") or (status.get("lastState") or {}).get("terminated")
        if not restarted and not {"running", "terminated"} & (status.get("state") or {}).keys():
            none[name] = "not started"
            continue
        read(name, container["name"])
        if restarted:
            read(f"{name} before its restart", container["name"], "--previous")
    return logs, none, failed


class Outside:
    """Requests as a browser with no cookie sends them. Follows no redirect."""

    def __init__(self, host):
        self.host = host
        self.context = ssl.create_default_context()

    def certificate_days(self):
        """Days until the certificate ends. Raises when it is not valid for the host."""
        connection = http.client.HTTPSConnection(self.host, timeout=20, context=self.context)
        try:
            connection.connect()
            return int(ssl.cert_time_to_seconds(connection.sock.getpeercert()["notAfter"]) - time.time()) // 86400
        except ssl.SSLCertVerificationError:
            self.context = ssl._create_unverified_context()  # Only for the checks that follow.
            raise
        finally:
            connection.close()

    def ask(self, path, method="GET", headers=None, plain=False):
        """(status, Location)"""
        connection = (http.client.HTTPConnection(self.host, timeout=20) if plain
                      else http.client.HTTPSConnection(self.host, timeout=20, context=self.context))  # fmt: skip
        try:
            try:
                connection.connect()
            except TimeoutError:
                raise NoConnection(f"port {connection.port} does not answer") from None
            connection.request(method, path, headers=headers or {})
            reply = connection.getresponse()
            return reply.status, reply.headers["Location"]
        finally:
            connection.close()


def check_plain_http(report, outside, paths):
    """Each path over HTTP: not found, a redirect to HTTPS on this host, or a closed port."""
    what, answers = "plain HTTP serves nothing, neither the login nor the session", {}
    with report.trying(what):
        for path in paths:
            try:
                status, location = outside.ask(path, plain=True)
            except ConnectionRefusedError:
                continue
            except NoConnection as error:
                report.skip(what, f"{error} from here, which can be the network of this machine")
                return
            moved = status in (301, 302, 307, 308) and location and on_site(urljoin(f"http://{outside.host}{path}", location), outside.host)
            if status != 404 and not moved:
                answers[path] = f"{status} {location or ''}".strip()
        report.check(what, not answers, answers)


def check_gate(report, host, user):
    outside = Outside(host)
    try:
        days = outside.certificate_days()
        report.check(f"the certificate is valid, for {days} more days", True)
    except ssl.SSLCertVerificationError as error:
        report.check("the certificate is valid", False, error.verify_message)

    url, way = f"https://{host}/", []
    for _ in range(5):
        parts = urlsplit(url)
        status, location = outside.ask(parts.path + (f"?{parts.query}" if parts.query else ""))
        way.append(f"{status} {parts.path}")
        if not location:
            break
        url = urljoin(url, location)
        if not on_site(url, host):
            way.append(f"sent to {url}")
            break
    report.check("a stranger ends up at the login of the hub", way[0].startswith("302") and way[-1] == "200 /hub/login", way)

    session = f"/user/{quote(user, safe='@~')}/"
    check_plain_http(report, outside, ("/", "/hub/login", session))
    status, _ = outside.ask("/hub/api/users")
    report.check("a stranger is refused the user list of the hub API", status in (401, 403), status)

    status, location = outside.ask(session)
    report.check("a stranger is refused the session page", status == 403 or to_login(status, location, host), f"{status} {location}")
    status, _ = outside.ask(session + STREAM, headers=UPGRADE | {"Origin": f"https://{host}"})
    report.check("a stranger is refused the stream", status == 403, status)

    served = {}
    for method, path in ROUTES:
        status, location = outside.ask(session + path, method)
        if not (status in (403, 404, 405) or to_login(status, location, host)):
            served[f"{method} {path}"] = f"{status} {location or ''}".strip()
    report.check(f"a stranger is refused all {len(ROUTES)} file, print and control routes of the stream", not served, served)


def check_policies(report, pods, config):
    live = {namespace: {p["metadata"]["name"]: p for p in get("ciliumnetworkpolicies.cilium.io", "-n", namespace)}
            for namespace in POLICIES}  # fmt: skip
    providers, controller = identity_providers(config), ingress_namespace(live["tre"])
    identity = identity_labels(live["tre"], providers)
    expected = expected_policies(controller, providers, identity)
    cluster_wide = None
    with report.trying("the cluster-wide policies of Cilium can be read"):
        cluster_wide = get("ciliumclusterwidenetworkpolicies.cilium.io")

    for namespace, found in live.items():
        wrong = {name: policy_differences(found[name], spec) if name in found else "missing"
                 for name, spec in expected[namespace].items()}  # fmt: skip
        wrong = {name: difference for name, difference in wrong.items() if difference}
        report.check(f"{namespace} has the {len(expected[namespace])} network policies of the contract, rule by rule", not wrong, wrong)
        with report.trying(f"{namespace} has no other policy, which would add to them"):
            extra = found.keys() - expected[namespace].keys() | {
                f"NetworkPolicy {p['metadata']['name']}" for p in get("networkpolicies.networking.k8s.io", "-n", namespace)}
            report.check(f"{namespace} has no other policy, which would add to them", not extra, sorted(extra))
        if cluster_wide is not None:
            subjects = [cilium_labels(pod) for pod in pods if pod["metadata"]["namespace"] == namespace] + [
                spec["endpointSelector"].get("matchLabels", {}) | {"io.kubernetes.pod.namespace": namespace}
                for spec in expected[namespace].values()]  # fmt: skip
            adding = [p["metadata"]["name"] for p in cluster_wide if adds_a_path(p, subjects)]
            report.check(f"no cluster-wide policy adds a path to or from {namespace}", not adding, adding)

    # The namespace is not in the configuration of the hub, so take it from the policy and check who is there.
    traefik = [pod for pod in pods if pod["metadata"]["namespace"] == controller and is_ready(pod)
               and has_labels(pod, {"app.kubernetes.io/name": "traefik"})]  # fmt: skip
    report.check(f"Traefik runs in the namespace that the gate admits ({controller or 'none'})", traefik)
    if identity != HUB and any(namespace for *_, namespace in providers):
        report.skip(f"the hub reaches only the identity provider, at the pods with {json.dumps(identity)}",
                    "compare these labels with tre.identityProvider.podLabels")  # fmt: skip

    valid = {f"{namespace}/{name}": next((c["status"] for c in (policy.get("status") or {}).get("conditions") or []
                                          if c["type"] == "Valid"), None)
             for namespace, found in live.items() for name, policy in found.items()}  # fmt: skip
    what = "Cilium accepts all of these policies"
    if valid and not any(valid.values()):
        report.skip(what, "Cilium publishes no status for them here; look for each of them in the output of"
                    " `kubectl -n kube-system exec ds/cilium -- cilium-dbg policy get`")  # fmt: skip
    else:
        refused = {name: status or "no status" for name, status in valid.items() if status != "True"}
        report.check(what, valid and not refused, refused or "no policy")


def check_deployment(report, pods, config):
    with report.trying("the network policies can be compared with the contract"):
        check_policies(report, pods, config)
    for namespace in POLICIES:
        mine = [p for p in pods if p["metadata"]["namespace"] == namespace]
        report.check(f"every image in {namespace} is pinned by digest", mine and not unpinned(mine), unpinned(mine) or "no pod")


def check_log_pipeline(report, pods):
    found = {(m["metadata"]["namespace"], m["metadata"]["name"]): m for m in get("configmaps", "-A", "--show-managed-fields")
             if any(re.search(r"^\s*loki\.source\.\w+\s", text, re.M) for text in (m.get("data") or {}).values())}  # fmt: skip
    report.check("the configuration of Alloy is in a ConfigMap", found, "no ConfigMap has a loki.source")
    if not found:
        return
    configs = {}
    for (namespace, name), config_map in found.items():
        for key, text in config_map["data"].items():
            if "loki." in text:
                with report.trying(f"the configuration of Alloy in {namespace}/{name} can be read"):
                    configs[f"{namespace}/{name}/{key}"] = Alloy(text)

    def dropped(what, subjects, look, none):
        """`look` returns the number of sources, and those that let one of the subjects through."""
        count, kept = 0, {}
        for config, alloy in configs.items():
            for subject in subjects:
                sources, leaks = look(alloy, subject)
                if leaks:
                    kept.setdefault(config, set()).update(leaks)
            count += sources
        if count or kept:
            report.check(what, not kept, {config: sorted(leaks) for config, leaks in kept.items()})
        else:
            none(what)

    def labels(namespace, names):
        """Of the pods that run, and of one that has only the labels of the contract."""
        return [pod_meta_labels(pod) for pod in pods if pod["metadata"]["namespace"] == namespace and (
            namespace == "tre-data" or has_labels(pod, SESSION_LABELS))] + [
            pod_meta_labels({"metadata": {"namespace": namespace, "name": "x", "labels": label}}) for label in names]  # fmt: skip

    def missing(what):
        report.check(what, False, "found no source of pod logs, so this script does not understand the configuration")

    for what, subjects in {"every pod of tre-data": labels("tre-data", (DATABASE, LOAD_JOB)),
                           "session pods": labels("tre", (SESSION_LABELS,))}.items():  # fmt: skip
        dropped(f"Alloy drops the logs of {what}", subjects, Alloy.pod_logs, missing)
    for namespace in POLICIES:
        dropped(f"Alloy drops the events of {namespace}", [namespace], Alloy.events,
                lambda what: report.skip(what, "no configuration has a loki.source.kubernetes_events"))  # fmt: skip

    unread, old, running = [], [], 0
    for pod in pods:
        names = {c["name"] for _, c in containers(pod) if re.search(r"/alloy(?:[:@]|$)", f"/{c['image']}")}
        if not names or pod["status"].get("phase") != "Running":
            continue
        running += 1
        namespace, where = pod["metadata"]["namespace"], f"{pod['metadata']['namespace']}/{pod['metadata']['name']}"
        sources = [source for volume in pod["spec"].get("volumes") or []
                   for source in (volume, *(volume.get("projected") or {}).get("sources", []))]  # fmt: skip
        mounted = [found[namespace, source["configMap"]["name"]] for source in sources
                   if (namespace, (source.get("configMap") or {}).get("name")) in found]  # fmt: skip
        if not mounted:
            unread.append(where)
            continue
        changed = [field.get("time") for m in mounted for field in m["metadata"].get("managedFields") or [{}]]
        started = [((s.get("state") or {}).get("running") or {}).get("startedAt")
                   for s in pod["status"].get("containerStatuses") or [] if s["name"] in names]  # fmt: skip
        if not all(changed) or not started or not all(started) or max(map(timestamp, changed)) >= min(map(timestamp, started)):
            old.append(where)
    if not running:
        report.skip("the pods of Alloy run with this configuration", "no running pod has an image named alloy")
        return
    report.check(f"each Alloy pod ({running}) has its configuration from one of these ConfigMaps", not unread, unread)
    if old:
        report.skip("each Alloy pod started after the last change of its configuration",
                    f"not known for {', '.join(old)}; restart them, as in docs/tre-hub.md, Enable the hub, step 2")  # fmt: skip
    elif running > len(unread):
        report.check("each Alloy pod started after the last change of its configuration", True)


def families(addresses):
    versions = sorted({ipaddress.ip_address(address).version for address, _ in addresses})
    return " and ".join(f"IPv{version}" for version in versions)


def check_network(report, session, host, pods):
    policies = {p["metadata"]["name"]: p for p in get("ciliumnetworkpolicies.cilium.io", "-n", "tre")}
    services, slices = get("services", "-A"), get("endpointslices.discovery.k8s.io", "-A")
    targets = cluster_targets(services, slices, pods)
    database = (session.variable("PGHOST"), int(session.variable("PGPORT")))
    postgres = {address for address, _ in targets.get(("tre-data", "tre-postgres"), ())}
    allowed = {database} | {(address, database[1]) for address in postgres}

    dns = [s["metadata"]["name"] for s in services if s["metadata"]["namespace"] == "kube-system" and (
        s["metadata"]["name"] == "kube-dns" or (s["metadata"].get("labels") or {}).get("k8s-app") == "kube-dns")]  # fmt: skip
    over_udp = cluster_targets(services, slices, [], "UDP")
    resolvers = set().union(*(over_udp.get(("kube-system", name), ()) for name in dns))

    groups = {
        "the internet": {("1.1.1.1", 443), ("1.1.1.1", 80)},
        "the cloud metadata address": {("169.254.169.254", 80)},
        # Looked up here, as the session has no names.
        "the public address of this hub": {
            info[4][:2] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)},
        "any node: SSH, the kubelet, each nodePort and hostPort": node_targets(get("nodes"), services, pods),
    }  # fmt: skip
    outside = [("1.1.1.1", 53)]
    if any(":" in address for address in session.addresses):
        groups["the internet"] |= {("2606:4700:4700::1111", 443), ("2606:4700:4700::1111", 80)}
        groups["the cloud metadata address"] |= {("fd00:ec2::254", 80)}
        outside.append(("2606:4700:4700::1111", 53))
    else:
        report.skip("no connection to the internet over IPv6", "the session has no IPv6 address")
    named = (*NAMED, ("cluster DNS over TCP", "kube-system", "|".join(map(re.escape, dns)), True),
             ("the ingress controller", ingress_namespace(policies), r".*", True))  # fmt: skip
    for what, namespace, service, required in named:
        keys = [key for key in targets if key[0] == namespace and re.fullmatch(service, key[1])]
        if keys:
            groups[what] = set().union(*(targets.pop(key) for key in keys))
        elif required:
            report.check(f"no connection to {what}", False, f"found nothing to try in the namespace {namespace or '(none)'}")
        else:
            report.skip(f"no connection to {what}")
    rest = set().union(*targets.values()) - allowed if targets else set()
    groups["any other service or pod of the cluster"] = {t for t in rest if t[0] not in session.addresses}

    tcp, udp = sorted(set().union(*groups.values())), [*sorted(resolvers), *outside]
    names = ["example.org", host, "kubernetes.default.svc.cluster.local", "tre-postgres.tre-data.svc.cluster.local"]
    wait, parallel = 4, 64
    answer = session.run(NETWORK, {"tcp": tcp, "dns": udp, "names": names, "database": database, "timeout": wait,
                                   "parallel": parallel}, timeout=180 + 2 * wait * (len(tcp) // parallel + 1))  # fmt: skip
    # The control: without it, a probe that cannot connect at all would pass for a sealed session.
    report.check("the same probe reaches the TRE database", answer["database"] == "open", answer["database"])
    outcomes = dict(zip(tcp, answer["tcp"], strict=True))
    for what, addresses in groups.items():
        reached = {f"{address}:{port}": outcomes[address, port] for address, port in sorted(addresses)
                   if not was_blocked(outcomes[address, port])}  # fmt: skip
        report.check(f"no connection to {what} ({len(addresses)} tried, TCP over {families(addresses)})",
                     addresses and not reached, reached or "nothing to try")  # fmt: skip
    asked = dict(zip(udp, answer["dns"], strict=True))
    answered = {f"{address}:{port}": outcome for (address, port), outcome in asked.items() if not was_blocked(outcome)}
    report.check(f"no answer from a DNS server, in the cluster or outside ({len(udp)} tried, UDP over {families(udp)})",
                 resolvers and not answered, answered or "found no DNS server of the cluster")  # fmt: skip
    # Nothing is there. A resolver that answers would say for one of the names that it does not exist.
    report.check("the only DNS server that the session knows is its own loopback address",
                 answer["nameservers"] == ["127.0.0.1"], answer["nameservers"])  # fmt: skip
    report.check("no name resolves, for want of a DNS server", answer["names"] == dict.fromkeys(names, "EAI_AGAIN"), answer["names"])


# The user, no capability in any set, no way to gain one, and the seccomp filter.
SEALED = {"Uid": "\t".join(["1000"] * 4), **dict.fromkeys(("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"), "0" * 16),
          "NoNewPrivs": "1", "Seccomp": "2"}  # fmt: skip


def check_inside(report, session, marker):
    spec = session.pod["spec"]
    names = {kind: [c["name"] for c in spec.get(kind) or []] for kind in CONTAINERS}
    report.check("the session pod has the containers gateway and desktop, and no other",
                 names == {"initContainers": ["gateway"], "containers": ["desktop"], "ephemeralContainers": []}, names)  # fmt: skip
    given = []
    for _, container in containers(session.pod):
        name = container["name"]
        given += [f"{name}: a whole Secret or ConfigMap"] * bool(container.get("envFrom"))
        given += [f"{name}: {item['name']}" for item in container.get("env") or [] if item.get("valueFrom") or (
            re.search(f"{SECRET_NAME}|PASSWORD", item["name"], re.I) and (name, item["name"]) != ("desktop", "PGPASSWORD"))]
    report.check("no container of the pod is given a hub variable, a token or a Secret", not given, given)
    kinds = {v["name"]: sorted(v.keys() - {"name"}) for v in spec.get("volumes") or []}
    mounted = {name: kind for name, kind in kinds.items() if kind not in (["emptyDir"], ["persistentVolumeClaim"])}

    if not session.base or not session.addresses:
        raise CannotCheck("the session pod has no address or no TRE_BASE_URL")
    # "" is the page itself, which no route list has.
    routes = [(address, method, path, headers) for address in ("127.0.0.1", *session.addresses)
              for method, path, headers in (("GET", "", {}), ("GET", STREAM, UPGRADE), *((*r, {}) for r in ROUTES))]  # fmt: skip
    found = session.run(INSIDE, {"x11": X11, "marker": marker, "base": session.base, "routes": routes,
                                 "secret_name": SECRET_NAME, "status": list(SEALED)}, timeout=300)  # fmt: skip

    report.check("no hub variable or token in the environment of any process in desktop",
                 not found["variables"] and not found["hidden"], found["variables"] or f"cannot be read: {found['hidden']}")  # fmt: skip
    report.check("no service-account token, Secret or host folder is mounted",
                 spec.get("automountServiceAccountToken") is False and not found["account"] and not mounted,
                 f"{found['account']} {mounted}")  # fmt: skip
    report.check("no hub API token in the usual files", not found["files"], found["files"])

    report.check("desktop runs without privileges: UID 1000, no capability, seccomp on", found["status"] == SEALED,
                 {name: value for name, value in found["status"].items() if value != SEALED[name]})  # fmt: skip
    report.check("desktop can bind a port at all", found["bind_any"] == "allowed", found["bind_any"])
    report.check("desktop cannot bind ports below 1024", set(found["bind"].values()) == {"EACCES"}, found["bind"])
    declared = [c["name"] for _, c in containers(session.pod) for port in c.get("ports") or [] if port["containerPort"] == 80]
    # Root, which nothing in `desktop` can be.
    owners = {uid for port, uid in found["listeners"] if port == 80}
    report.check("the gateway holds port 80", declared == ["gateway"] and owners == {0},
                 f"declared by {declared}, held by UID {sorted(owners)}")  # fmt: skip
    others = [port for port, uid in found["listeners"] if uid == 0 and port != 80]
    report.check("the gateway listens on no other TCP port, so its X server has none", owners == {0} and not others,
                 others or "port 80 is not there either")  # fmt: skip
    report.check("the X11 folder is read-only in desktop, and root holds its socket",
                 (found["x11_mount"], found["x11_write"], found["x11_owner"]) == (["ro"], "EROFS", 0),
                 {name: found[name] for name in ("x11_mount", "x11_write", "x11_owner")})  # fmt: skip
    report.check("the X11 socket has its path and no abstract name", found["x11_names"] == [f"{X11}/X20"], found["x11_names"])

    # The gateway refuses its own pod before it looks at the path, so this is
    # about who asks. What the routes answer to a logged-in browser is manual.
    # Selkies listens on IPv4 only: nothing accepts at an IPv6 address.
    served = {f"{method} {path or 'the page'} at {address}": status
              for (address, method, path, _), status in zip(routes, found["routes"], strict=True)
              if status != 403 and not (":" in address and status == "ECONNREFUSED")}  # fmt: skip
    report.check(f"the gateway refuses its own pod the page, the stream and all {len(ROUTES)} file, print and control routes,"
                 f" at 127.0.0.1 and {', '.join(session.addresses)}", not served, served)  # fmt: skip


def check_database(report, session, user, limits, marker):
    role = session.variable("PGUSER")
    expected = f"tre_s_{hashlib.sha256(user.encode()).hexdigest()[:24]}_"
    report.check("the role is of this session and this user", re.fullmatch(re.escape(expected) + "[0-9a-f]{8}", role), role)

    person, temp, timeout, lifetime, writable = session.sql(
        "SELECT current_user, count(*) FROM cdm.person", "SHOW temp_file_limit", "SHOW statement_timeout",
        "SELECT rolconnlimit, extract(epoch FROM rolvaliduntil)::bigint, extract(epoch FROM now())::bigint"
        " FROM pg_roles WHERE rolname = current_user", WRITABLE)  # fmt: skip
    report.check("the role reads cdm.person", re.fullmatch(re.escape(role) + r"\|[1-9]\d*", person["out"]), person)
    report.check("temp_file_limit is the one of the hub", setting(temp["out"]) == setting(limits["tempFileLimit"]),
                 f"{temp['out'] or temp['error']}, not {limits['tempFileLimit']}")  # fmt: skip
    report.check("statement_timeout is the one of the hub", setting(timeout["out"]) == setting(limits["statementTimeout"]),
                 f"{timeout['out'] or timeout['error']}, not {limits['statementTimeout']}")  # fmt: skip
    connections, _, times = lifetime["out"].partition("|")
    report.check("the role has the connection limit of the hub", connections == str(limits["connectionLimit"]), lifetime)
    with report.trying("the role expires with the session"):
        times = re.fullmatch(r"(\d+)\|(\d+)", times)
        # The kubelet counts from startTime.
        seconds, start = session.pod["spec"].get("activeDeadlineSeconds"), session.pod["status"].get("startTime")
        deadline = timestamp(start).timestamp() + seconds if start and seconds else None
        report.check("the role expires with the session", times and deadline
                     and int(times[2]) < int(times[1]) <= deadline + CLOCK_TOLERANCE,
                     f"the role: {lifetime}, the pod: started {start}, may run {seconds} s")  # fmt: skip
    with report.trying("the role can write to no schema and no table"):
        rights = json.loads(writable["out"] or "null")
        report.check("the role can write to no schema and no table", rights and rights["tables"] > 0 and not (
            rights["database"] or rights["schemas"] or rights["write"]), writable)  # fmt: skip

    # Harmless also where one is let through: no row matches, and all is rolled back.
    refused = {
        "INSERT": "INSERT INTO cdm.person SELECT * FROM cdm.person WHERE false",
        "UPDATE": "UPDATE cdm.person SET person_id = person_id WHERE false",
        "DELETE": "DELETE FROM cdm.person WHERE false",
        "a table in cdm": "CREATE TABLE cdm.tre_live_check (a int)",
        "a temporary table": "CREATE TEMPORARY TABLE tre_live_check (a int)",
        "a large object": "SELECT lo_create(0)",
        "a DO block": "DO $$ BEGIN END $$",
        "SET ROLE tre_reader": "SET ROLE tre_reader",
        "SET ROLE tre_owner": "SET ROLE tre_owner",
        "a higher temp_file_limit": "SET temp_file_limit = -1",
        "a longer lifetime": "ALTER ROLE CURRENT_USER VALID UNTIL 'infinity'",
    }
    for what, answer in zip(refused, session.sql(*refused.values()), strict=True):
        report.check(f"refused: {what}", sql_state(answer["error"]) == DENIED, answer)
    # libpq passes no SQLSTATE on for a failed login.
    words = "pg_hba.conf rejects connection"
    for database in ("postgres", "template1"):
        [answer] = session.sql("SELECT 1", PGDATABASE=database)
        report.check(f"refused: the database {database}", words in answer["error"] and not answer["out"], answer)
    [answer] = session.sql("SELECT 1", PGSSLMODE="disable", PGCHANNELBINDING="disable")
    report.check("refused: a connection without TLS", words in answer["error"] and "no encryption" in answer["error"], answer)

    # The marker of the nested statement is put together by the outer one, so
    # its text is only in the record of the nested one. A failed statement is in
    # the log too, so each has to answer, and its own kind of record is asked for.
    plain, bound, nested = (f"{marker}-{kind}" for kind in ("plain", "bound", "nested"))
    audited = {
        "a statement": (plain, f"SELECT '{plain}'", True, rf"LOG:  statement: SELECT '{plain}'"),
        "the parameter of a prepared statement": (
            bound, f"SELECT $1::text \\bind '{bound}' \\g", False, rf"DETAIL:  [Pp]arameters: \$1 = '{bound}'"),
        "a statement that a function runs": (
            nested, f"SELECT query_to_xml('SELECT ''{marker}' || '-nested''', true, true, '')", True,
            rf"LOG:  duration: [^\n]*plan:\n\s*Query Text: SELECT '{nested}'"),
    }  # fmt: skip
    for what, (text, statement, semicolon, record) in audited.items():
        with report.trying(f"the audit log has {what} under the role"):
            [answer] = session.sql(statement, rollback=False, semicolon=semicolon)
            if answer["status"] or answer["error"] or text not in answer["out"]:
                raise CannotCheck(f"the statement did not run: {answer}")
            for _ in range(10):
                records = audit_log_of(text)
                if any(re.search(record, found) for _, found in records):
                    break
                time.sleep(1)
            report.check(f"the audit log has {what} under the role", {r for r, _ in records} == {role}
                         and any(re.search(record, found) for _, found in records),
                         f"records of its kind: none; roles: {[r for r, _ in records]}")  # fmt: skip


def check_password(report, session, user):
    """The password goes through stdin and memory only. The statement that issued the role, in the same files, is the control."""
    password, role = session.variable("PGPASSWORD"), session.variable("PGUSER")
    if len(password) < 16:
        raise CannotCheck("the session has no password to look for")
    with report.trying("the password is in no audit file"):
        files, (issued, leaked) = audit_search([f'ALTER ROLE "{role}" WITH LOGIN', password], session.created - ROLE_BEFORE_POD)
        report.check(f"the audit files searched ({files}) have the statement that issued the role", issued,
                     "not there; were files moved to the evidence store?")  # fmt: skip
        report.check("the password is in no audit file", issued and not leaked,
                     f"it is in {leaked}" if leaked else "the statement that could show it was not searched")  # fmt: skip

    logs, none, failed, others, by_role = {}, {}, {}, 0, collections.Counter()
    hub_log = ""
    # Asked again: a pod may have restarted since the start of this script.
    for pod in [pod for namespace in POLICIES for pod in get("pods", "-n", namespace)]:
        if has_labels(pod, SESSION_LABELS) and pod["metadata"]["name"] != session.name:
            others += 1
            continue
        read = pod_logs(pod)
        for all_pods, one in zip((logs, none, failed), read, strict=True):
            all_pods |= one
        labels = pod["metadata"].get("labels") or {}
        by_role[labels.get("component") or labels.get("app")] += sum(map(len, read[0].values()))
        if has_labels(pod, HUB):
            hub_log += "\n".join(read[0].values())
    report.check("every container log that the kubelet has could be read", logs and not failed, failed or "no log")
    silent = [name for name in ("hub", "proxy", "tre-gate", "singleuser-server") if not by_role[name]]
    report.check("the hub, the proxy, the gate and the session have a log", not silent, f"nothing from {silent}")
    found = [name for name, text in logs.items() if password in text]
    report.check(f"the password is in no log of {', '.join(sorted(logs)) or 'any container'}", logs and not found, found)
    for name, why in sorted(none.items()):
        report.skip(f"the password is in no log of {name}", why)
    if others:
        report.skip(f"the password is in no log of the {others} other sessions", "not read: they are of other researchers")
    report.check("the hub log says whose role it is", f"TRE session opened: user={user} role={role}" in hub_log,
                 "no such line; the kubelet may have rotated the log since the session began")  # fmt: skip


def check_storage(report, session, user, storage_class, marker):
    claims = {v["name"]: v["persistentVolumeClaim"]["claimName"] for v in session.pod["spec"]["volumes"] if "persistentVolumeClaim" in v}
    report.check("the session has one volume claim, the workspace", list(claims) == ["workspace"], claims)
    mounts = [(container["name"], mount["mountPath"]) for _, container in containers(session.pod)
              for mount in container.get("volumeMounts") or [] if mount["name"] in claims]  # fmt: skip
    report.check("only desktop mounts the workspace", mounts == [("desktop", "/home/jovyan")], mounts)
    with report.trying("the claim of the workspace can be read"):
        claim = get("persistentvolumeclaim", claims["workspace"], "-n", "tre")
        report.check("the workspace is bound, and the claim is of this user", claim["status"]["phase"] == "Bound"
                     and claim["metadata"].get("annotations", {}).get(USERNAME) == user, claim["status"]["phase"])  # fmt: skip
        report.check(f"the workspace has the StorageClass of the hub ({storage_class})", claim["spec"]["storageClassName"] == storage_class,
                     f"{claim['spec']['storageClassName']}, not {storage_class}")  # fmt: skip

    # Each step is a new process in the container.
    file = {"path": f"/home/jovyan/.{marker}", "text": marker}
    try:
        session.run(WORKSPACE, file | {"do": "write"})
        report.check("a file in the workspace is there for the next process", session.run(WORKSPACE, file | {"do": "read"}) == marker)
    finally:
        left = session.run(WORKSPACE, file | {"do": "remove"})
    report.check("the file is gone again", left is None)


def check_time_limit(report, session, limits, marker):
    """A session switches its own timeout off, and the hub ends the statement all the same."""
    role = session.variable("PGUSER")
    kind, limit = setting(limits["statementTimeout"])
    if kind != "time":
        raise CannotCheck(f"the statement limit of the hub is {limits['statementTimeout']}")
    limit //= 1000
    latest = limit + CANCEL_GRACE
    print(f"     one statement runs until the hub cancels it, for up to {latest // 60} minutes", flush=True)
    given = {"path": f"/tmp/{marker}", "marker": marker, "sql": f"SELECT /* {marker}-slow */ pg_sleep({latest + 60})",
             "lifetime": latest + 90, "keep": 300}  # fmt: skip
    result, problems = None, []

    def cancel():
        """Without its client the statement would go on in the server."""
        [answer] = session.sql("SELECT count(pg_cancel_backend(pid)) FROM pg_stat_activity WHERE usename = current_user"
                               f" AND pid <> pg_backend_pid() AND state = 'active' AND query LIKE '%{marker}-slow%'",
                               rollback=False)  # fmt: skip
        if not answer["out"].isdigit():
            raise CannotCheck(f"the statement could not be cancelled: {answer}")

    def stop():
        left = session.run(SLOW, given | {"do": "stop"})["left"]
        if left:
            raise CannotCheck(f"processes {left} are still there")

    def attempt(step):
        """Whether the step was done. A lost connection to the cluster is tried again."""
        for pause in (2, 5, None):
            try:
                step()
                return True
            except Exception as error:  # noqa: BLE001
                if pause is None:
                    problems.append(f"{type(error).__name__}: {error}")
                else:
                    time.sleep(pause)
        return False

    # The start is inside: also one whose answer got lost may have started it.
    try:
        session.run(SLOW, given | {"do": "start"})
        deadline = time.monotonic() + latest + 120
        while not result and time.monotonic() < deadline:
            time.sleep(min(30, limit))
            # One lost connection to the cluster in half an hour is no result.
            with contextlib.suppress(CannotCheck, subprocess.TimeoutExpired):
                result = session.run(SLOW, given | {"do": "look"})
    finally:
        ended = bool(result)
        try:
            ended = ended or attempt(cancel)
        finally:
            stopped = attempt(stop)
            report.check("the statement, its process and its file are gone", ended and stopped,
                         f"{problems or 'interrupted'}; they end by themselves within"
                         f" {(given['lifetime'] + given['keep']) // 60 + 1} minutes of the start")  # fmt: skip
    if not result:
        report.check("the hub cancels a statement past the limit", False, f"it still ran after {latest + 90} s")
        return
    # "due to user request" is a cancel by someone else, "due to statement timeout" the session's own.
    report.check("the hub cancels a statement past the limit", sql_state(result["error"]) == CANCELED
                 and "user request" in result["error"], result)  # fmt: skip
    report.check(f"it does so between {limit} s and {latest} s (after {result['seconds']:.0f} s)", limit <= result["seconds"] <= latest)
    log = kubectl("logs", "-n", "tre", "deployment/hub", "--since=10m").stdout
    line = f"TRE statement cancelled: role={role} pid={result['pid']} "
    report.check("the hub log has the line for this statement", result["pid"].isdigit() and line in log,
                 f"no line in 10 minutes with {line.strip()!r}")  # fmt: skip


def exit_on(*signals):
    """End as after an error, with what the script started cleaned up. A second signal does not disturb that."""
    def stop(number, _):
        for each in signals:
            signal.signal(each, signal.SIG_IGN)
        sys.exit(128 + number)

    for each in signals:
        if signal.getsignal(each) != signal.SIG_IGN:  # As nohup leaves SIGHUP.
            signal.signal(each, stop)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0], epilog="The cluster is the one of KUBECONFIG.")
    parser.add_argument("host", help="public host of the TRE hub")
    parser.add_argument("user", help="name of a user whose session runs now")
    parser.add_argument("--slow", action="store_true", help="also wait for the hub to cancel a statement past the limit (half an hour)")
    args = parser.parse_args()
    if not shutil.which("kubectl"):
        parser.exit(2, "kubectl is not installed\n")
    try:
        config = json.loads(get("configmap", "tre-hub", "-n", "tre")["data"]["config.json"])
        pods = get("pods", "-A")
    except (CannotCheck, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"No TRE hub to check in this cluster (is KUBECONFIG right?): {error}\n")
    if config["domain"] != args.host:
        parser.exit(2, f"The TRE hub of this cluster is at {config['domain']}, not at {args.host}\n")

    report, marker = Report(), f"tre-live-check-{secrets.token_hex(8)}"
    limits = config["session"]["database"]
    pod, session = find_session(pods, args.user), None
    report.check("the user has a running session", pod, f"start one: log in at https://{args.host}/ as {args.user},"
                 " wait for the desktop, and run this again")  # fmt: skip
    if pod:
        with report.trying("the session pod has what the checks need"):
            session = Session(pod)
            report.secret = session.env.get("PGPASSWORD")

    with report.section("Gate and login (test 1)"):
        check_gate(report, args.host, args.user)
    with report.section("Network policies and images"):
        check_deployment(report, pods, config)
    with report.section("Log pipeline"):
        check_log_pipeline(report, pods)
    needs_session = {
        "Network from inside the session (tests 2 and 3)": lambda: check_network(report, session, args.host, pods),
        "Credentials, stream and routes (tests 3, 4 and 5)": lambda: check_inside(report, session, marker),
        "Database (test 6)": lambda: check_database(report, session, args.user, limits, marker),
        "The password in the logs (test 6)": lambda: check_password(report, session, args.user),
        "Workspace (test 8)": lambda: check_storage(report, session, args.user, config["storageClassName"], marker),
        "Statement limit (test 6)": lambda: check_time_limit(report, session, limits, marker),
    }
    if not args.slow:
        del needs_session["Statement limit (test 6)"]
    for title, run in needs_session.items():
        if session:
            with report.section(title):
                run()
        else:
            report.skip(title, "no session")

    print("\nLeft to do by hand")
    if not args.slow:
        report.skip("a statement past the limit is cancelled (docs/tre-hub.md, test 6)", "run with --slow")
    for where, what in MANUAL:
        report.leave(what, where)
    return report.finish()


if __name__ == "__main__":
    exit_on(signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    sys.exit(main())
