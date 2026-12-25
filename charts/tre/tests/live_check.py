#!/usr/bin/env python3
"""Live check: a deployed TRE hub, seen from outside and from inside a session.

    KUBECONFIG=... python3 charts/tre/tests/live_check.py HOST USER [--slow]

HOST is the public host of the hub. USER needs a running session: log in at
https://HOST/ with a browser first. The script never logs in, mints a token or
starts a session. It needs `kubectl` and the Python standard library.

It reads the cluster, runs commands in the container `desktop` of that session
as the researcher could, and reads the audit log in the database pod. What it
creates (a file in the workspace, one in /tmp) it removes. Every check runs,
also after a failure. Exit status: 0 all passed, 1 a check failed, 2 the script
could not start. Contract: docs/tre-hub.md, "Tests".
"""
import argparse
import collections
import contextlib
import hashlib
import http.client
import json
import re
import secrets
import shutil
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
MONITORING = "monitoring"
X11 = "/tmp/.X11-unix"
DENIED = "42501"  # insufficient_privilege
CANCELED = "57014"  # query_canceled
# The hub looks at the statements each minute, and a pass can be late.
CANCEL_GRACE = 120

# The Network table of docs/tre-hub.md.
POLICIES = {
    "tre": {"default-deny", "session", "gate", "hub-proxy", "hub", "acme-http01-solver"},
    "tre-data": {"default-deny", "postgres", "load-job"},
}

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

# What the sweep below names one by one: (name, namespace, service, whether it must exist).
NAMED = (
    ("the Kubernetes API", "default", r"kubernetes", True),
    ("the TRE hub", "tre", r"hub", True),
    ("the TRE proxy and its API", "tre", r"proxy-.*", True),
    ("the gate", "tre", r"tre-gate", True),
    ("cluster DNS over TCP", "kube-system", r"kube-dns", True),
    ("the other hub", "jupyter", r"hub", False),
    ("the proxy of the other hub", "jupyter", r"proxy-.*", False),
    ("the log store", MONITORING, r".*loki.*", False),
)

MANUAL = (
    (1, "the desktop shows and works in a browser; a user who is not on the list is refused"),
    (1, "another user's session is refused with a valid cookie of one's own"),
    (3, "a hub token minted in the browser is of no use in the session"),
    (4, "port 80 and the X11 socket stay out of reach while the gateway restarts"),
    (5, "no download, upload or file panel, and no clipboard in either direction; the file routes with a login cookie"),
    (6, "the role cannot log in after the session has stopped"),
    (7, "removing a user from the allowlist ends their session and access"),
    (8, "the workspace survives a restart of the session and cannot be mounted from another namespace"),
)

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

def name(host):
    try:
        return "resolved: " + socket.getaddrinfo(host, 443)[0][4][0]
    except socket.gaierror:
        return "no name"

with concurrent.futures.ThreadPoolExecutor(64) as pool:
    print(json.dumps({"tcp": list(pool.map(tcp, given["tcp"])), "dns": list(pool.map(dns, given["dns"])),
                      "names": {host: name(host) for host in given["names"]},
                      # After the others, so that it also shows that the probe still works then.
                      "database": tcp(given["database"])}))
'''

INSIDE = r'''
import errno, http.client, json, os, pathlib, re, socket, sys
given = json.load(sys.stdin)
SECRET_NAME = re.compile(r"JUPYTERHUB_|JPY_|TOKEN|SECRET|API_?KEY|CREDENTIAL")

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
    """Names only, of this process and of every other one in the container."""
    names = set(os.environ)
    for path in pathlib.Path("/proc").glob("[0-9]*/environ"):
        try:
            names |= {entry.split("=")[0] for entry in path.read_text(errors="replace").split("\0") if "=" in entry}
        except OSError:
            pass
    return sorted(name for name in names if SECRET_NAME.search(name))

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
                pass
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

def route(method, path):
    connection = http.client.HTTPConnection("127.0.0.1", 80, timeout=10)
    try:
        connection.request(method, given["base"] + path, body=b"{}" if method == "POST" else None)
        return connection.getresponse().status
    except OSError as e:
        return repr(e)
    finally:
        connection.close()

status = dict(line.split(":\t", 1) for line in open("/proc/self/status").read().splitlines() if ":\t" in line)
print(json.dumps({
    "variables": variables(),
    "account": [p for p in ("/var/run/secrets/kubernetes.io", "/run/secrets/kubernetes.io") if os.path.exists(p)],
    "files": files_with_hub_tokens(),
    "uid": os.getuid(), "capabilities": int(status["CapEff"], 16), "no_new_privileges": status["NoNewPrivs"],
    "bind": {f"{port}/{name}": outcome(lambda: bind(port, family)) for port in (1, 22, 80, 81, 443, 1023)
             for name, family in (("ipv4", socket.AF_INET), ("ipv6", socket.AF_INET6))},
    "bind_any": outcome(lambda: bind(0, socket.AF_INET)),
    "listeners": listeners(),
    "x11_mount": [line.split()[3].split(",")[0] for line in open("/proc/mounts") if line.split()[1] == given["x11"]],
    "x11_write": x11_write(),
    "routes": {f"{method} {path or 'the page'}": route(method, path) for method, path in given["routes"]},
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
# to the API server may not last for half an hour.
SLOW = r'''
import json, os, signal, subprocess, sys
WAIT = """
import json, os, subprocess, sys, time
path, sql = sys.argv[1:]
start = time.monotonic()
done = subprocess.run(["psql", "-X", "-q", "-A", "-t", "-w", "-v", "VERBOSITY=verbose", "-c", "SET statement_timeout = 0",
                       "-c", sql], capture_output=True, text=True)
with open(path + ".new", "w") as file:
    json.dump({"seconds": time.monotonic() - start, "error": done.stderr.strip()}, file)
os.replace(path + ".new", path)
"""
given = json.load(sys.stdin)
path, answer = given["path"], None
if given["do"] == "start":
    answer = subprocess.Popen([sys.executable, "-I", "-c", WAIT, path, given["sql"]], start_new_session=True,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).pid
elif given["do"] == "look" and os.path.exists(path):
    answer = json.load(open(path))
elif given["do"] == "stop":
    if not os.path.exists(path):
        try:
            os.killpg(given["pid"], signal.SIGKILL)
        except ProcessLookupError:
            pass
    for name in (path, path + ".new"):
        if os.path.exists(name):
            os.unlink(name)
print(json.dumps(answer))
'''


class CannotCheck(Exception):
    """The means of a check failed, which says nothing about what it checks."""


class Report:
    """Prints a line for each check as it runs, and counts."""

    def __init__(self):
        self.passed = 0
        self.failures = []
        self.manual = 0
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
        self._print(f"SKIP ({reason}): {what}")

    def leave(self, what, where):
        self.manual += 1
        self.skip(f"{what} (docs/tre-hub.md, {where})", "manual")

    @contextlib.contextmanager
    def section(self, title):
        """A check that cannot run is a failure, and the other sections still run."""
        self._print(f"\n{title}")
        try:
            yield
        except Exception as error:  # noqa: BLE001
            self.check(f"the checks of this section could run ({title})", False, f"{type(error).__name__}: {error}")

    def finish(self):
        """Print the result and return the exit status."""
        total = self.passed + len(self.failures)
        if self.failures:
            self._print(f"\nFAILED: {len(self.failures)} of {total} checks")
            for what in self.failures:
                self._print(f"  {what}")
        else:
            self._print(f"\nOK: all {total} checks passed. {self.manual} are left to do by hand, marked SKIP (manual).")
        return 1 if self.failures else 0


def kubectl(*args, stdin=None, timeout=60, check=True):
    done = subprocess.run(["kubectl", *args], input=stdin, text=True, errors="replace", capture_output=True,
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


def audit_records(text):
    """The records of the audit log as (role, record). Further lines of a record start with a tab."""
    records = re.split(r"^(?=time=)", text, flags=re.M)
    return [(match[1], record) for record in records if (match := re.match(r"time=.*? role=(\S*) db=", record))]


def to_login(status, location):
    """Whether an answer sends the browser to the hub's login."""
    return status in (302, 303) and urlsplit(location or "").path in ("/hub/login", "/hub/api/oauth2/authorize")


def unpinned(pods):
    """The images that no digest fixes, as pod/container image."""
    return [f"{pod['metadata']['name']}/{container['name']} {container['image']}"
            for pod in pods for kind in ("initContainers", "containers", "ephemeralContainers")
            for container in pod["spec"].get(kind) or []
            if not re.search(r"@sha256:[0-9a-f]{64}$", container["image"])]  # fmt: skip


def is_ready(pod):
    return pod["status"].get("phase") == "Running" and not pod["metadata"].get("deletionTimestamp") and any(
        c["type"] == "Ready" and c["status"] == "True" for c in pod["status"].get("conditions") or [])  # fmt: skip


def find_session(pods, user):
    """The running session pod of this user, or None. The other hub gives its pods the same labels and names."""
    for pod in pods:
        metadata = pod["metadata"]
        if (metadata["namespace"] == "tre" and SESSION_LABELS.items() <= metadata.get("labels", {}).items()
                and metadata.get("annotations", {}).get(USERNAME) == user and is_ready(pod)):  # fmt: skip
            return pod
    return None


def cluster_targets(services, slices, pods):
    """{(namespace, service or pod): {(address, port)}} for all TCP ports that something in the cluster serves.

    Only ready ones: a connection to an address where nobody listens fails in
    any case, and would look blocked.
    """
    targets = collections.defaultdict(set)
    for part in slices:
        name = part["metadata"].get("labels", {}).get("kubernetes.io/service-name")
        if not name or part["addressType"] == "FQDN":
            continue
        for endpoint in part.get("endpoints") or []:
            if (endpoint.get("conditions") or {}).get("ready") is not False:
                targets[part["metadata"]["namespace"], name] |= {
                    (address, port["port"]) for address in endpoint["addresses"]
                    for port in part.get("ports") or [] if port.get("port") and port.get("protocol", "TCP") == "TCP"}
    for service in services:
        key = service["metadata"]["namespace"], service["metadata"]["name"]
        if targets.get(key):
            targets[key] |= {(address, port["port"]) for address in service["spec"].get("clusterIPs") or []
                             if address != "None" for port in service["spec"].get("ports") or []
                             if port.get("protocol", "TCP") == "TCP"}
    for pod in filter(is_ready, pods):
        ports = {port["containerPort"] for kind in ("initContainers", "containers")
                 for container in pod["spec"].get(kind) or [] for port in container.get("ports") or []
                 if port.get("protocol", "TCP") == "TCP"}
        if ports:
            targets[pod["metadata"]["namespace"], pod["metadata"]["name"]] |= {
                (address["ip"], port) for address in pod["status"].get("podIPs") or [] for port in ports}
    return {key: found for key, found in targets.items() if found}


# Alloy's configuration language, as far as these checks read it: strings,
# comments and braces.
ALLOY_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`|//[^\n]*|/\*.*?\*/|[{}]', re.S)


def alloy_blocks(config, kind):
    """[(label, body)] of each `kind "label" { body }`, or `kind { body }`."""
    config = ALLOY_TOKEN.sub(lambda m: "" if m[0][:2] in ("//", "/*") else m[0], config)
    found = []
    for start in re.finditer(rf'^[ \t]*{re.escape(kind)}(?:[ \t]+"([^"]+)")?[ \t]*{{', config, re.M):
        depth = 1
        for token in ALLOY_TOKEN.finditer(config, start.end()):
            depth += {"{": 1, "}": -1}.get(token[0], 0)
            if not depth:
                found.append((start[1], config[start.end():token.start()]))
                break
    return found


def alloy_drops(rules, labels):
    """Whether a rule in this body drops what has these labels."""
    def text(value):
        return value[1:-1] if value.startswith("`") else json.loads(value)

    for _, body in alloy_blocks(rules, "rule"):
        given = dict(re.findall(r'(\w+)\s*=\s*(\[[^\]]*\]|"(?:\\.|[^"\\])*"|`[^`]*`)', body))
        if text(given.get("action", '"replace"')) != "drop":
            continue
        names = [text(name) for name in re.findall(r'"[^"]*"|`[^`]*`', given.get("source_labels", ""))]
        value = text(given.get("separator", '";"')).join(labels.get(name, "") for name in names)
        if re.fullmatch(text(given.get("regex", '"(.*)"')), value):
            return True
    return False


def alloy_keeps(config, source, wiring, rules, labels):
    """The sources of this kind that let these labels through, or None when there is no such source.

    `wiring` finds in a source the label of the block of kind `rules` that it is connected to.
    """
    known = dict(alloy_blocks(config, rules))
    sources = alloy_blocks(config, source)
    if not sources:
        return None
    return [label for label, body in sources
            if not (match := re.search(wiring, body)) or not alloy_drops(known.get(match[1], ""), labels)]


def pod_meta_labels(pod):
    """What Alloy's discovery.kubernetes says of a pod."""
    return {"__meta_kubernetes_namespace": pod["metadata"]["namespace"],
            "__meta_kubernetes_pod_name": pod["metadata"]["name"]} | {
        f"__meta_kubernetes_pod_label_{re.sub(r'[^A-Za-z0-9_]', '_', name)}": value
        for name, value in pod["metadata"].get("labels", {}).items()}  # fmt: skip


class Session:
    """The container `desktop` of the user's pod."""

    def __init__(self, pod):
        self.pod = pod
        self.name = pod["metadata"]["name"]
        self.started = pod["metadata"]["creationTimestamp"]
        [self.desktop] = [c for c in pod["spec"]["containers"] if c["name"] == "desktop"]
        [self.gateway] = [c for c in pod["spec"]["initContainers"] if c["name"] == "gateway"]
        self.env = {item["name"]: item.get("value", "") for item in self.desktop["env"]}
        self.base = next(item["value"] for item in self.gateway["env"] if item["name"] == "TRE_BASE_URL")
        self.addresses = {address["ip"] for address in pod["status"]["podIPs"]}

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


def audit_files_with(text, since):
    """How many audit files written to since then have this text, which goes through stdin and so into no process list."""
    if len(text) < 16:
        raise CannotCheck("the text to look for in the audit log is too short")
    done = in_database_pod(
        f'files=$(find {AUDIT} -name "*.log" -newermt "$1") && [ -n "$files" ] || exit 3; grep -lF -f - $files',
        since, stdin=text)  # fmt: skip
    if done.returncode not in (0, 1):  # 1 is no match.
        raise CannotCheck(f"the audit log cannot be searched: status {done.returncode} {done.stderr.strip()}")
    return len(done.stdout.split())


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
            connection.request(method, path, headers=headers or {})
            reply = connection.getresponse()
            return reply.status, reply.headers["Location"]
        finally:
            connection.close()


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
        if not location or urlsplit(urljoin(url, location)).netloc != host:
            break
        url = urljoin(url, location)
    report.check("a stranger ends up at the login of the hub", way[0].startswith("302") and way[-1] == "200 /hub/login", way)

    try:
        status, location = outside.ask("/", plain=True)
        silent = status == 404 or status in (301, 302, 307, 308) and (location or "").startswith("https://")
    except OSError as error:  # Port 80 may be closed.
        silent, status, location = True, "", error
    report.check("plain HTTP serves nothing", silent, f"{status} {location}")
    status, _ = outside.ask("/hub/api/users")
    report.check("a stranger is refused the user list of the hub API", status in (401, 403), status)

    session = f"/user/{quote(user, safe='@~')}/"
    status, location = outside.ask(session)
    report.check("a stranger is refused the session page", status == 403 or to_login(status, location), f"{status} {location}")
    status, _ = outside.ask(session + "api/websockets", headers={
        "Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "MDAwMDAwMDAwMDAwMDAwMA==", "Origin": f"https://{host}"})  # fmt: skip
    report.check("a stranger is refused the stream", status == 403, status)

    served = {}
    for method, path in ROUTES:
        status, location = outside.ask(session + path, method)
        if not (status in (403, 404, 405) or to_login(status, location)):
            served[f"{method} {path}"] = status
    report.check(f"a stranger is refused all {len(ROUTES)} file, print and control routes of the stream", not served, served)


def check_deployment(report, pods):
    for namespace, expected in POLICIES.items():
        found = {p["metadata"]["name"]: p for p in get("ciliumnetworkpolicies.cilium.io", "-n", namespace)}
        report.check(f"{namespace} has the network policies of the contract", expected <= set(found),
                     f"missing: {sorted(expected - set(found))}")  # fmt: skip
        extra = set(found) - expected | {p["metadata"]["name"] for p in get("networkpolicies.networking.k8s.io", "-n", namespace)}
        report.check(f"{namespace} has no other policy, which would add to them", not extra, sorted(extra))
        invalid = [name for name, policy in found.items() for c in policy.get("status", {}).get("conditions") or []
                   if c["type"] == "Valid" and c["status"] != "True"]  # fmt: skip
        report.check(f"Cilium accepts the policies of {namespace}", not invalid, invalid)
        mine = [p for p in pods if p["metadata"]["namespace"] == namespace]
        report.check(f"every image in {namespace} is pinned by digest", mine and not unpinned(mine), unpinned(mine) or "no pod")


def check_log_pipeline(report, session):
    configs = {c["metadata"]["name"]: c["data"]["config.alloy"] for c in get("configmaps", "-n", MONITORING)
               if c["metadata"]["name"].endswith("-alloy") and "config.alloy" in (c.get("data") or {})}  # fmt: skip
    report.check(f"the configuration of Alloy is in the namespace {MONITORING}", configs, "no configmap *-alloy with config.alloy")
    if not configs:
        return
    database = get("pod", "tre-postgres-0", "-n", "tre-data")
    subjects = {"the TRE database": pod_meta_labels(database)}
    # Also without a session: the labels are those that the policy `session` selects.
    subjects["session pods"] = pod_meta_labels(session.pod if session else {
        "metadata": {"namespace": "tre", "name": "jupyter-x", "labels": SESSION_LABELS}})  # fmt: skip
    for what, labels in subjects.items():
        kept = {name: alloy_keeps(config, "loki.source.kubernetes", r"targets\s*=\s*discovery\.relabel\.(\w+)\.output",
                                  "discovery.relabel", labels) for name, config in configs.items()}  # fmt: skip
        report.check(f"Alloy drops the logs of {what}", not any(kept.values()) and any(k is not None for k in kept.values()), kept)
    for namespace in POLICIES:
        kept = {name: alloy_keeps(config, "loki.source.kubernetes_events", r"forward_to\s*=\s*\[loki\.relabel\.(\w+)\.receiver\]",
                                  "loki.relabel", {"namespace": namespace}) for name, config in configs.items()}  # fmt: skip
        report.check(f"Alloy drops the events of {namespace}", not any(kept.values()),
                     f"no drop rule for them behind loki.source.kubernetes_events {kept}")  # fmt: skip


def check_network(report, session, host, pods):
    policy = get("ciliumnetworkpolicies.cilium.io", "gate", "-n", "tre")
    ingress = policy["spec"]["ingress"][0]["fromEndpoints"][0]["matchLabels"]["k8s:io.kubernetes.pod.namespace"]
    targets = cluster_targets(get("services", "-A"), get("endpointslices.discovery.k8s.io", "-A"), pods)
    database = (session.env["PGHOST"], int(session.env["PGPORT"]))
    allowed = {database} | targets.get(("tre-data", "tre-postgres"), set())
    resolvers = [(address, 53) for service in get("services", "-n", "kube-system") if service["metadata"]["name"] == "kube-dns"
                 for address in service["spec"]["clusterIPs"]]  # fmt: skip

    groups = {
        "the internet": {("1.1.1.1", 443), ("1.1.1.1", 80)},
        "the cloud metadata address": {("169.254.169.254", 80)},
        # Looked up here, as the session has no names.
        "the public address of this hub": {
            info[4][:2] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)},
    }  # fmt: skip
    named = (*NAMED, ("the ingress controller", ingress, r".*", True))
    for what, namespace, service, required in named:
        keys = [key for key in targets if key[0] == namespace and re.fullmatch(service, key[1])]
        if keys:
            groups[what] = set().union(*(targets.pop(key) for key in keys))
        elif required:
            report.check(f"no connection to {what}", False, f"found nothing to try in the namespace {namespace}")
        else:
            report.skip(f"no connection to {what}")
    rest = set().union(*targets.values()) - allowed if targets else set()
    groups["any other service or pod of the cluster"] = {t for t in rest if t[0] not in session.addresses}

    tcp = sorted(set().union(*groups.values()))
    names = ["example.org", host, "kubernetes.default.svc.cluster.local", "tre-postgres.tre-data.svc.cluster.local"]
    answer = session.run(NETWORK, {"tcp": tcp, "dns": [*resolvers, ("1.1.1.1", 53)], "names": names,
                                   "database": database, "timeout": 4}, timeout=300)  # fmt: skip
    # The control: without it, a probe that cannot connect at all would pass for a sealed session.
    report.check("the same probe reaches the TRE database", answer["database"] == "open", answer["database"])
    outcomes = dict(zip(tcp, answer["tcp"], strict=True))
    for what, addresses in groups.items():
        reached = {f"{address}:{port}": outcomes[address, port] for address, port in sorted(addresses)
                   if not was_blocked(outcomes[address, port])}  # fmt: skip
        report.check(f"no connection to {what} ({len(addresses)} tried)", addresses and not reached, reached or "nothing to try")
    report.check("no answer from a DNS server, in the cluster or outside",
                 resolvers and all(map(was_blocked, answer["dns"])), answer["dns"])  # fmt: skip
    report.check("no name resolves", set(answer["names"].values()) == {"no name"}, answer["names"])


def check_inside(report, session, marker):
    # "" is the page itself, which no route list has.
    found = session.run(INSIDE, {"x11": X11, "marker": marker, "base": session.base, "routes": [("GET", ""), *ROUTES]})
    spec = session.pod["spec"]

    report.check("no hub variable or token in the environment of any process", not found["variables"], found["variables"])
    mounted = [v["name"] for v in spec["volumes"] if {"secret", "projected", "configMap", "hostPath"} & set(v)]
    report.check("no service-account token, Secret or host folder is mounted",
                 spec.get("automountServiceAccountToken") is False and not found["account"] and not mounted,
                 found["account"] + mounted)  # fmt: skip
    report.check("no hub API token in the usual files", not found["files"], found["files"])

    report.check("desktop runs without privileges", (found["uid"], found["capabilities"], found["no_new_privileges"]) == (1000, 0, "1"),
                 {k: found[k] for k in ("uid", "capabilities", "no_new_privileges")})  # fmt: skip
    report.check("desktop can bind a port at all", found["bind_any"] == "allowed", found["bind_any"])
    report.check("desktop cannot bind ports below 1024", set(found["bind"].values()) == {"EACCES"}, found["bind"])
    declared = [c["name"] for c in (*spec["initContainers"], *spec["containers"])
                for port in c.get("ports") or [] if port["containerPort"] == 80]  # fmt: skip
    # Root, which nothing in `desktop` can be.
    owners = [uid for port, uid in found["listeners"] if port == 80]
    report.check("the gateway holds port 80", declared == ["gateway"] and owners and set(owners) == {0},
                 f"declared by {declared}, held by UID {owners}")  # fmt: skip
    report.check("the X11 folder is read-only in desktop", found["x11_mount"] == ["ro"] and found["x11_write"] == "EROFS",
                 f"mount {found['x11_mount']}, write {found['x11_write']}")  # fmt: skip

    # The gateway refuses its own pod before it looks at the path, so this is
    # about who asks. What the routes answer to a logged-in browser is manual.
    served = {route: status for route, status in found["routes"].items() if status not in (403, 404, 405)}
    report.check(f"the gateway refuses its own pod the page and all {len(ROUTES)} file, print and control routes", not served, served)


def check_database(report, session, user, limits, marker):
    role = session.env["PGUSER"]
    expected = f"tre_s_{hashlib.sha256(user.encode()).hexdigest()[:24]}_"
    report.check("the role is of this session and this user", re.fullmatch(re.escape(expected) + "[0-9a-f]{8}", role), role)

    person, temp, timeout, lifetime = session.sql(
        "SELECT current_user, count(*) FROM cdm.person", "SHOW temp_file_limit", "SHOW statement_timeout",
        "SELECT rolconnlimit, extract(epoch FROM rolvaliduntil - now())::int FROM pg_roles WHERE rolname = current_user")  # fmt: skip
    report.check("the role reads cdm.person", re.fullmatch(re.escape(role) + r"\|[1-9]\d*", person["out"]), person)
    report.check("temp_file_limit is the one of the hub", setting(temp["out"]) == setting(limits["tempFileLimit"]),
                 f"{temp['out'] or temp['error']}, not {limits['tempFileLimit']}")  # fmt: skip
    report.check("statement_timeout is the one of the hub", setting(timeout["out"]) == setting(limits["statementTimeout"]),
                 f"{timeout['out'] or timeout['error']}, not {limits['statementTimeout']}")  # fmt: skip
    connections, _, seconds = lifetime["out"].partition("|")
    report.check("the role has the connection limit of the hub", connections == str(limits["connectionLimit"]), lifetime)
    report.check("the role expires with the session", seconds.isdigit() and
                 int(seconds) <= session.pod["spec"]["activeDeadlineSeconds"], lifetime)  # fmt: skip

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
    # its text is only in the record of the nested one.
    plain, bound, nested = (f"{marker}-{kind}" for kind in ("plain", "bound", "nested"))
    session.sql(f"SELECT '{plain}'", rollback=False)
    session.sql(f"SELECT $1::text \\bind '{bound}' \\g", rollback=False, semicolon=False)
    session.sql(f"SELECT query_to_xml('SELECT ''{marker}' || '-nested''', true, true, '')", rollback=False)
    for what, text in {"a statement": plain, "the parameter of a prepared statement": bound,
                       "a statement that a function runs": nested}.items():  # fmt: skip
        for _ in range(10):
            if records := audit_log_of(text):
                break
            time.sleep(1)
        report.check(f"the audit log has {what} under the role", records and {r for r, _ in records} == {role},
                     [r for r, _ in records] or "no record")  # fmt: skip


def check_password(report, session, pods, user):
    """The password goes through stdin and memory only. The role's name, searched the same way, is the control."""
    password, role = session.env["PGPASSWORD"], session.env["PGUSER"]
    if len(password) < 16:
        raise CannotCheck("the session has no password to look for")
    report.check("the search of the audit log finds the role", audit_files_with(role, session.started) > 0)
    count = audit_files_with(password, session.started)
    report.check("the password is in no audit file", count == 0, f"it is in {count}")

    logs = {}
    for pod in pods:
        metadata = pod["metadata"]
        if metadata["namespace"] not in POLICIES or SESSION_LABELS.items() <= metadata.get("labels", {}).items():
            continue
        where = "-n", metadata["namespace"], metadata["name"], "--all-containers", "--tail=-1"
        text = kubectl("logs", *where, timeout=300).stdout
        if any(status["restartCount"] for status in pod["status"].get("containerStatuses") or []):
            text += kubectl("logs", *where, "--previous", timeout=300, check=False).stdout
        logs[metadata["labels"].get("component") or metadata["labels"].get("app") or metadata["name"]] = text
    empty = {"hub", "proxy", "tre-gate"} - {name for name, text in logs.items() if text}
    report.check("the hub, the proxy and the gate have a log", not empty, f"nothing from {sorted(empty)}")
    found = [name for name, text in logs.items() if password in text]
    report.check(f"the password is in no log of {', '.join(sorted(logs))}", not found, found)
    report.check("the hub log says whose role it is", f"TRE session opened: user={user} role={role}" in logs.get("hub", ""),
                 "no such line; the kubelet may have rotated the log since the session began")  # fmt: skip


def check_storage(report, session, user, storage_class, marker):
    claims = {v["name"]: v["persistentVolumeClaim"]["claimName"] for v in session.pod["spec"]["volumes"] if "persistentVolumeClaim" in v}
    report.check("the session has one volume claim, the workspace", list(claims) == ["workspace"], claims)
    claim = get("persistentvolumeclaim", claims["workspace"], "-n", "tre")
    report.check("the workspace is bound, and the claim is of this user", claim["status"]["phase"] == "Bound"
                 and claim["metadata"].get("annotations", {}).get(USERNAME) == user, claim["status"]["phase"])  # fmt: skip
    report.check("the workspace has the StorageClass of the hub", claim["spec"]["storageClassName"] == storage_class,
                 f"{claim['spec']['storageClassName']}, not {storage_class}")  # fmt: skip
    mounts = [(c["name"], m["mountPath"]) for c in (session.gateway, session.desktop)
              for m in c["volumeMounts"] if m["name"] == "workspace"]  # fmt: skip
    report.check("only desktop mounts the workspace", mounts == [("desktop", "/home/jovyan")], mounts)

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
    kind, limit = setting(limits["statementTimeout"])
    if kind != "time":
        raise CannotCheck(f"the statement limit of the hub is {limits['statementTimeout']}")
    limit //= 1000
    latest = limit + CANCEL_GRACE
    print(f"     one statement runs until the hub cancels it, for up to {latest // 60} minutes", flush=True)
    given = {"path": f"/tmp/{marker}", "sql": f"SELECT /* {marker}-slow */ pg_sleep({latest + 60})"}
    given["pid"] = session.run(SLOW, given | {"do": "start"})
    result = None
    try:
        deadline = time.monotonic() + latest + 90
        while not result and time.monotonic() < deadline:
            time.sleep(min(30, limit))
            # One lost connection to the cluster in half an hour is no result.
            with contextlib.suppress(CannotCheck, subprocess.TimeoutExpired):
                result = session.run(SLOW, given | {"do": "look"})
    finally:
        if not result:
            # Without its client the statement would go on in the server.
            session.sql("SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE usename = current_user"
                        f" AND pid <> pg_backend_pid() AND query LIKE '%{marker}-slow%'", rollback=False)  # fmt: skip
        session.run(SLOW, given | {"do": "stop"})
    if not result:
        report.check("the hub cancels a statement past the limit", False, f"it still ran after {latest + 90} s")
        return
    # "due to user request" is a cancel by someone else, "due to statement timeout" the session's own.
    report.check("the hub cancels a statement past the limit", sql_state(result["error"]) == CANCELED
                 and "user request" in result["error"], result)  # fmt: skip
    report.check(f"it does so between {limit} s and {latest} s (after {result['seconds']:.0f} s)", limit <= result["seconds"] <= latest)
    log = kubectl("logs", "-n", "tre", "deployment/hub", "--since=10m").stdout
    report.check("the hub log has the line", f"TRE statement cancelled: role={session.env['PGUSER']} " in log, "no such line in 10 minutes")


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
    pod = find_session(pods, args.user)
    session = pod and Session(pod)
    if session:
        report.secret = session.env["PGPASSWORD"]
    report.check("the user has a running session", session, f"start one: log in at https://{args.host}/ as {args.user},"
                 " wait for the desktop, and run this again")  # fmt: skip

    with report.section("Gate and login (test 1)"):
        check_gate(report, args.host, args.user)
    with report.section("Network policies and images"):
        check_deployment(report, pods)
    with report.section("Log pipeline"):
        check_log_pipeline(report, session)
    needs_session = {
        "Network from inside the session (tests 2 and 3)": lambda: check_network(report, session, args.host, pods),
        "Credentials, stream and routes (tests 3, 4 and 5)": lambda: check_inside(report, session, marker),
        "Database (test 6)": lambda: check_database(report, session, args.user, limits, marker),
        "The password in the logs (test 6)": lambda: check_password(report, session, pods, args.user),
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
    for test, what in MANUAL:
        report.leave(what, f"test {test}")
    report.leave(f"the StorageClass {config['storageClassName']} is encrypted, which only the storage provider can say", "Storage")
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
