#!/usr/bin/env python3
"""Live check: a deployed TRE hub, seen from outside and from inside a session.

    KUBECONFIG=... python3 charts/tre/tests/live_check.py HOST USER [--slow] [--airlock OTHER [--page FOLDER [--restore]] [--turn-off]]

HOST is the public host of the hub. USER needs a running session: log in at
https://HOST/ with a browser first. The script never logs in, mints a token or
starts a session. It needs `kubectl` and the Python standard library.

It reads the cluster and the logs of the TRE's pods, runs commands in the
container `desktop` of that session as the researcher could, and uses a shell in
the database pod `tre-postgres-0` to search the audit log and, with --slow, to
list the server's processes. What it creates (a file in the workspace, and with
--slow a process and a file in /tmp) it removes, also after Ctrl-C or SIGTERM.
With --airlock it does much more: see live_airlock.py, and docs/tre-hub.md, "Check a deployment".
With --page it is also logged in on the page of the airlock, as the three people whose cookies are in FOLDER:
see live_page.py.

A check prints `ok` only when it saw what it claims. When it cannot see it, it
prints FAIL; or NOT SHOWN, when another run could show what the contract asks for;
or SKIP, when this cluster has no such thing, --slow is missing, or a control has
failed, such as the probe that has to reach the database. A check that cannot run
ends its section with a FAIL, and the next section runs.
The result begins with STOPPED when nothing more could be sent safely. It is
FAILED with a FAIL or with something left TO DO BY HAND, else INCOMPLETE with a
NOT SHOWN, and else OK, also with a SKIP. Each NOT SHOWN is listed below it.
Exit status: 2 when the script could not start, 128 and its number after a signal,
whatever was found until then, and else 0 for OK alone and 1 for FAILED and
INCOMPLETE. `conclude` is the only place that decides it.

The file has these parts, in this order: the contract, the programs that run in
the cluster, reporting, kubectl and parsing, what the network sweep tries, the
network policies, the configuration of Alloy, the session and the logs, the
checks, and main().
Contract: docs/tre-hub.md, "Tests", and with the airlock on all of
docs/tre-airlock.md, "Live tests".
"""
import argparse
import base64
import collections
import configparser
import contextlib
import datetime
import hashlib
import http.client
import ipaddress
import itertools
import json
import pathlib
import posixpath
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

import safe

# ---------------------------------------------------------------- The contract

PYTHON = "/opt/conda/bin/python3"
AUDIT = "/var/log/tre-audit"
SESSION_LABELS = {"app": "jupyterhub", "component": "singleuser-server"}
USERNAME = "hub.jupyter.org/username"
X11 = "/tmp/.X11-unix"
DENIED = "42501"  # insufficient_privilege
CANCELED = "57014"  # query_canceled
USED_UP = "2200H"  # sequence_generator_limit_exceeded
# docs/tre-airlock.md: attempts to submit between two resets of the budget, and how long a test waits for one.
BUDGET = 100
BUDGET_IS_BACK = 120
# The hub looks at the statements each minute, and a pass can be late.
CANCEL_GRACE = 120
# The hub issues the role before it creates the pod, and clocks differ.
ROLE_BEFORE_POD = datetime.timedelta(minutes=10)
CLOCK_TOLERANCE = 60
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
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
DATABASE_PORT = 5432
LOAD_JOB = {"app": "tre-load-job"}
AIRLOCK = {NAMESPACE: "tre-airlock", "app": "airlock-controller"}
PAGE = {NAMESPACE: "tre-airlock", "app": "airlock-web"}
SOLVER = {"acme.cert-manager.io/http01-solver": "true"}

# Ports that only a privileged process can bind, on both families.
PRIVILEGED_PORTS = (1, 22, 80, 81, 443, 1023)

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
    ("the TRE proxy", "tre", r"proxy-public", True),
    ("the API of the TRE proxy", "tre", r"proxy-api", True),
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

# ----------------------------------------- The programs that run in the cluster

# NETWORK, INSIDE, SQL, WORKSPACE and SLOW run in the session, as the researcher.
# Each reads JSON from stdin and prints JSON.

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
                command = (path.parent / "comm").read_text().strip()
            except (FileNotFoundError, ProcessLookupError):
                continue  # It has ended since.
            except OSError:
                command = "a command that is hidden too"
            hidden.append(f"process {path.parent.name}, {command}: {errno.errorcode.get(e.errno, repr(e))}")
    return sorted(name for name in names if re.search(given["secret_name"], name)), hidden

def has_hub_token(path):
    """Read in pieces that overlap, so that no size is too large."""
    with path.open("rb") as file:
        end = b""
        while piece := file.read(1 << 20):
            if re.search(rb"(?:JUPYTERHUB_API_TOKEN|api_token)\W+\w{16}", end + piece):
                return True
            end = (end + piece)[-4096:]
    return False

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
                if path.is_file() and has_hub_token(path):
                    found.append(str(path))
            except (PermissionError, FileNotFoundError):
                pass  # The researcher cannot read it either, or it is gone.
            except OSError as e:
                found.append(f"{path} cannot be read: {errno.errorcode.get(e.errno, repr(e))}")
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
    "bind": {f"{port}/{name}": outcome(lambda: bind(port, family)) for port in given["ports"]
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
    for key, wanted in (query.get("expect") or {}).items():
        if os.environ.get(key) != wanted:
            sys.stderr.write(f"session pod changed: {key} does not match\n")
            sys.exit(1)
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
# The worker ends its psql with SIGINT, on which psql asks the server to cancel.
# The marker in its command line finds the worker, never a process ID, which
# another process may have by then. The worker leads a session of its own, and
# what it started is in there too, whatever its command line says.
SLOW = r'''
import json, os, pathlib, signal, subprocess, sys, time
WAIT = """
import json, os, select, signal, subprocess, sys, time
path, sql, lifetime, keep = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
asked_to_stop = []
signal.signal(signal.SIGTERM, lambda *_: asked_to_stop.append(True))
start = time.monotonic()
end, said = start + lifetime, b""

def say(**answer):
    with open(path + ".new", "w") as file:
        json.dump(answer, file)
    os.replace(path + ".new", path)

def wait(end, done):
    while not done() and not asked_to_stop and time.monotonic() < end:
        time.sleep(0.1)

def has_answered():
    # Whether psql has printed a line, or has ended. This never waits, as readline() does.
    global said
    if not select.select([client.stdout], [], [], 0)[0]:
        return False
    piece = os.read(client.stdout.fileno(), 1000)
    said += piece
    return not piece or b"\\n" in said

client = subprocess.Popen(["psql", "-X", "-q", "-A", "-t", "-w", "-v", "VERBOSITY=verbose", "-c", "SET statement_timeout = 0",
                           "-c", "SELECT pg_backend_pid()", "-c", sql], text=True, env=os.environ | {"PGCONNECT_TIMEOUT": "10"},
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    wait(end, has_answered)
    pid = said.partition(b"\\n")[0].decode() if b"\\n" in said else ""
    say(pid=pid)
    wait(end, lambda: client.poll() is not None)
    seconds, ended_here = time.monotonic() - start, client.poll() is None
    if ended_here:
        client.send_signal(signal.SIGINT)
    try:
        _, error = client.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        client.kill()
        _, error = client.communicate()
    if ended_here:
        error = "the worker ended psql, after its lifetime or when asked to"
    say(pid=pid, error=error.strip(), seconds=seconds)
    wait(time.monotonic() + keep, lambda: not os.path.exists(path))
finally:
    client.kill()
    for name in (path, path + ".new"):
        if os.path.exists(name):
            os.unlink(name)
"""
given = json.load(sys.stdin)
path, answer = given["path"], None

def processes(sessions):
    """{process: its session} for the worker and all in its session, also after the worker itself has ended."""
    found = {}
    for process in pathlib.Path("/proc").glob("[0-9]*"):
        try:
            state, _, _, session = (process / "stat").read_text().rpartition(")")[2].split()[:4]
            if state != "Z":
                found[int(process.name)] = int(session)
            if given["marker"].encode() in (process / "cmdline").read_bytes():
                sessions.add(int(session))
        except OSError:
            pass  # It has ended, or is no process of this user.
    return {process: session for process, session in found.items() if session in sessions}

def stop():
    """First ask, so that psql cancels the statement in the server. Returns what is still there."""
    sessions = set()
    for politely, seconds in ((True, 25), (False, 5)):
        for process, session in processes(sessions).items():
            number = signal.SIGKILL if not politely else signal.SIGTERM if process == session else signal.SIGINT
            try:
                os.kill(process, number)
            except ProcessLookupError:
                pass
        end = time.monotonic() + seconds
        while (left := processes(sessions)) and time.monotonic() < end:
            time.sleep(0.1)
        if not left:
            break
    return sorted(left)

if given["do"] == "start":
    subprocess.Popen([sys.executable, "-I", "-c", WAIT, path, given["sql"], str(given["lifetime"]), str(given["keep"])],
                     start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
elif given["do"] == "look" and os.path.exists(path):
    answer = json.load(open(path))
elif given["do"] == "stop":
    answer = json.load(open(path)) if os.path.exists(path) else {}
    answer = {"pid": answer.get("pid", ""), "left": stop()}
    for name in (path, path + ".new"):
        if os.path.exists(name):
            os.unlink(name)
print(json.dumps(answer))
'''

# These two run with a shell in the database pod.

# The title of each server process that serves the role $1, which says so in its
# command line, and of one that always runs, so that no answer is not taken for
# none. A process that is there and shows no command line has "?" for its title.
# This needs no connection to the database, of which the role may have one.
SERVER_PROCESSES = r'''
for process in /proc/[0-9]*; do
  title=$({ tr "\0" " " < "$process/cmdline"; } 2>/dev/null)
  case $title in
    "postgres: $1 "* | "postgres: checkpointer"*) echo "${process##*/} $title";;
    "") if [ -e "$process" ]; then echo "${process##*/} ?"; fi;;
  esac
done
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

# Every right that the role holds in the schema of the airlock, by itself or through a group. It uses none of them.
AIRLOCK_RIGHTS = """
WITH things AS (SELECT oid, relname, relkind FROM pg_class WHERE relnamespace = to_regnamespace('airlock')),
held AS (
  SELECT 'schema' AS thing, p FROM unnest(ARRAY['USAGE', 'CREATE', 'USAGE WITH GRANT OPTION']) p WHERE has_schema_privilege('airlock', p)
  UNION ALL SELECT relname, p FROM things, unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER']) p
    WHERE CASE WHEN relkind IN ('r', 'p', 'v', 'm', 'f') THEN has_table_privilege(oid, p) END
  UNION ALL SELECT relname || '.' || attname, p FROM things JOIN pg_attribute ON attrelid = oid,
    unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES', 'INSERT WITH GRANT OPTION']) p
    WHERE CASE WHEN relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT attisdropped THEN has_column_privilege(oid, attnum, p) END
  UNION ALL SELECT relname, p FROM things, unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']) p WHERE CASE relkind WHEN 'S' THEN has_sequence_privilege(oid, p) END
  UNION ALL SELECT proname, 'EXECUTE' FROM pg_proc WHERE pronamespace = to_regnamespace('airlock') AND has_function_privilege(oid, 'EXECUTE'))
SELECT json_agg(thing || ' ' || p) FROM held
""".strip()
# docs/tre-airlock.md, "The table". The identity column is not among them.
SUBMITTER_RIGHTS = {"schema USAGE", *(f"submission.{column} INSERT" for column in ("entrypoint", "purpose", "code"))}

# Every other role that this login is in or can become, directly or through others. A right that it has only after SET ROLE
# is in no answer of the query above, and with ADMIN it could give itself the way there. So all three are asked for.
ROLES_IN_REACH = """
SELECT json_agg(rolname || ' ' || p) FROM pg_roles, unnest(ARRAY['MEMBER', 'SET', 'MEMBER WITH ADMIN OPTION']) p
WHERE rolname <> current_user AND pg_has_role(oid, p)
""".strip()
# docs/tre-hub.md, "Data access and audit": the two groups of a session, and SET ROLE to neither.
SUBMITTER_ROLES = {"tre_reader MEMBER", "tre_submitter MEMBER"}


# ------------------------------------------------------------------- Reporting


class CannotCheck(Exception):
    """The means of a check failed, which says nothing about what it checks."""


class NoConnection(Exception):
    """Nothing answered a request for a connection, which can be the network of this machine."""


class Unsafe(Exception):
    """A check failed that everything after it relies on. No section catches it: `main` ends with it.

    These are the checks of this kind. Each says that what these tests send from then on, which is programs and in test 6
    the login of a live session, could be read, changed or sent on by somebody who must not:

    - test 3: a session that submits, which are both with --airlock, has a right in the schema `airlock` that it must not
      have, or is in another role than its two groups or can become one, or something works, or cannot be seen to be
      refused, that must be refused. Then it may read or change the
      programs of others. Or the login of the second one is not that of its user, on the same database. Then none of this
      says anything about what is sent as that user.
    - tests 2 and 4: a session or a run reaches something else than its database, or a name resolves in a run. Then a program can send
      on what it has.
    - test 5: the audit log has another role or another address for a run or a session than its own, or the controller found one
      for a run whose login these tests did not use. Then the evidence shows nothing, and somebody else may have a login.
    - test 6: a wrong password for the role of a run is not seen to be refused. Then its login is no protection.
    - test 7: something of a run is in the log of its container, in an event or in the log store, or the log of the page or of
      the Ingress has a login or a form token. Then each request after that would write down one more.
    - with --page: a view that the page opened is not on record for the export and the person that asked for it. Then a
      decision with it could be about the export of somebody else.
    - with --page: the hub or the page has another host in its configuration than these tests know. It is looked at before each
      request with a login, also the first one, which would otherwise go to that host.
    - with --page: the page told somebody what they must not see, in any of its answers, or an export that does not exist for them
      yet, or not what the contract says of it. No later answer takes that back. This includes each file that is not, byte for byte and with its
      name, one that these tests approved, or that anybody but its requester gets, or that somebody gets before the full hour or after the withdrawal.

    The others are not, for one of these reasons:

    - before the programs (`main`), each failure keeps the tests of --airlock from beginning at all, whatever it is. What
      follows it there sends nothing that is worth a secret: undone inserts of `SELECT 1`, and a file with a random name;
    - a control that failed (a probe, a login, a statement that should work) shows nothing about the airlock;
    - how a run ends, and tests 8, 14 and 16. Such a failure does not stop what is submitted: the other
      files of test 8 follow, and the run that prints, whose own login is used from a session. Only the sections that disrupt the hub or
      approve something are left out: none of them begins after a check that failed. The exception is one that says what the cluster
      lacks, and nothing about the airlock (`lacks` in live_airlock.Said): a log store, or a run on the node that test 5 needs;
    - what else is in tests 9 to 11, 13 and 20 and in these two logs: it says who can read or decide on what is in review. A program that had a
      login in it never gets there, and these tests approve only two outputs of their own, a count by year and a constant;
    - tests 1 and 12: a refusal with another status, or one that left a delivery. What a file has in it is searched in each answer, as above;
    - tests 15 and 17 to 19: within them, each step that disrupts something looks first whether a check has failed.
    """


class Report:
    """Prints a line for each check as it runs, and counts."""

    def __init__(self):
        self.passed = 0
        self.failures = []
        self.manual = 0
        self.skipped = 0
        self.not_shown = []  # What the contract asks for, and this run did not show. No check failed.
        self.secrets = set()  # Never printed, whatever a program answers.
        self.left_behind = []
        self.reminders = []  # What the operator has to know at the end, and that no check failed for.
        self.stops = []  # The checks after which nothing more was sent.

    def _print(self, line):
        for secret in self.secrets:
            line = line.replace(secret, "[password]")
        print(line, flush=True)

    def check(self, what, condition, detail="", unless="", unsafe=False):
        """Returns whether it passed.

        `unless` says why a good result would prove nothing here. A bad one is a failure all the same.
        `unsafe`: when it fails, nothing more may be sent (`Unsafe`).
        """
        if condition and unless:
            self.skip(what, unless)
        elif condition:
            self.passed += 1
            self._print(f"ok   {what}")
        else:
            self.failures.append(what)
            self._print(f"FAIL {what}" + (f": {detail}" if detail != "" else ""))
            if unsafe:
                self.stop(what)
        return bool(condition and not unless)

    def stop(self, what):
        """After this failure nothing more is sent. What was changed is undone on the way out."""
        self.stops.append(what)
        raise Unsafe(what)

    def skip(self, what, reason="not in this cluster"):
        self.skipped += 1
        self._print(f"SKIP ({reason}): {what}")

    def leave_unseen(self, what, why):
        """The contract asks for this, and this run does not show it, though another one could. It is no failure of what is tested, and it does not pass."""
        self.not_shown.append(what)
        self._print(f"NOT SHOWN ({why}): {what}")

    def leave(self, what, where):
        self.manual += 1
        self._print(f"SKIP (manual): {what} (docs/tre-hub.md, {where})")

    def leave_behind(self, what):
        """What a test changed or stopped in, and what an operator has to do about it now. At once, and in the last lines of all."""
        self.left_behind.append(what)
        self._print(f"TO DO BY HAND: {what}")

    def remind(self, what):
        """It says nothing about what was tested, and changes no result. Among the last lines."""
        self.reminders.append(what)

    @contextlib.contextmanager
    def trying(self, what):
        """A check that cannot run is a failure, and the ones after it still run."""
        try:
            yield
        except Unsafe:
            raise
        except Exception as error:  # noqa: BLE001
            self.check(what, False, f"could not check: {type(error).__name__}: {error}")

    @contextlib.contextmanager
    def section(self, title):
        self._print(f"\n{title}")
        with self.trying(f"all checks of this section ran ({title})"):
            yield

    def finish(self, number=0):
        """Print the result and return the exit status. `number`: of the signal that ended the checks. It goes before everything else, as it does for a shell."""
        total = self.passed + len(self.failures)
        for what in self.stops:
            self._print(f"STOPPED, and nothing more was sent, because this is not so: {what}")
        if self.failures or self.left_behind:
            self._print(f"\nFAILED: {len(self.failures)} of {total} checks")
            for what in self.failures:
                self._print(f"  {what}")
        elif self.not_shown:
            self._print(f"\nINCOMPLETE: no check failed and {self.passed} passed, but not all that was to be shown was shown:")
        else:
            self._print(f"\nOK: all {total} checks passed. {self.manual} are left to do by hand, marked SKIP (manual)."
                        f" {self.skipped} others did not run, marked SKIP with the reason.")  # fmt: skip
        for what in self.not_shown:
            self._print(f"  not shown: {what}")
        for what in self.reminders:
            self._print(f"NOTE: {what}")
        # Last, because a terminal shows the end.
        for what in self.left_behind:
            self._print(f"TO DO BY HAND: {what}")
        return 128 + number if number else 1 if self.failures or self.left_behind or self.not_shown else 0


# --------------------------------------------------------- kubectl and parsing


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
        # Not what it is: a part of an answer can be a part of what somebody submitted.
        raise CannotCheck(f"the probe in the session printed no JSON but {len(out)} characters") from None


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


def redirect(status, location, url):
    """Where an answer of this URL sends the browser, or None. A Location without a redirect sends nobody."""
    return urljoin(url, location) if location and status in (301, 302, 303, 307, 308) else None


def to_login(status, location, url):
    """Whether an answer of this URL sends the browser to the login of the hub on the same host."""
    target = redirect(status, location, url)
    return bool(target) and on_site(target, urlsplit(url).hostname) and (
        urlsplit(target).path in ("/hub/login", "/hub/api/oauth2/authorize"))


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


# ------------------------------------------------ What the network sweep tries


def port_numbers(ports, field, protocol="TCP"):
    return {port[field] for port in ports or [] if port.get(field) and port.get("protocol", "TCP") == protocol}


def cluster_targets(services, slices, pods, protocol="TCP"):
    """{(namespace, service or pod): {(address, port)}} for all ports of this protocol that something in the cluster serves.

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
                    (address, port) for address in endpoint["addresses"] for port in port_numbers(part.get("ports"), "port", protocol)}
    for service in services:
        key, spec = (service["metadata"]["namespace"], service["metadata"]["name"]), service["spec"]
        if targets.get(key):
            balancers = (service.get("status") or {}).get("loadBalancer", {}).get("ingress") or []
            addresses = {*(spec.get("clusterIPs") or []), *(spec.get("externalIPs") or []),
                         *(balancer["ip"] for balancer in balancers if balancer.get("ip"))} - {"None", ""}  # fmt: skip
            targets[key] |= {(address, port) for address in addresses for port in port_numbers(spec.get("ports"), "port", protocol)}
    for pod in filter(is_ready, pods):
        ports = {port for _, container in containers(pod) for port in port_numbers(container.get("ports"), "containerPort", protocol)}
        if ports:
            targets[pod["metadata"]["namespace"], pod["metadata"]["name"]] |= {
                (address["ip"], port) for address in pod["status"].get("podIPs") or [] for port in ports}
    return {key: found for key, found in targets.items() if found}


def node_targets(nodes, services, pods):
    """The TCP ports on the nodes' own addresses: SSH, the kubelet, and each nodePort and hostPort."""
    addresses = {address["address"] for node in nodes for address in node["status"].get("addresses") or []
                 if address["type"] in ("InternalIP", "ExternalIP")}  # fmt: skip
    ports = {22, 10250}.union(*(port_numbers(service["spec"].get("ports"), "nodePort") for service in services))
    targets = {(address, port) for address in addresses for port in ports}
    for pod in filter(is_ready, pods):
        node = {ip["ip"] for ip in pod["status"].get("hostIPs") or []} | {pod["status"].get("hostIP")} - {None}
        for _, container in containers(pod):
            for port in container.get("ports") or []:
                if port_numbers([port], "hostPort"):
                    bound_to_all = port.get("hostIP") in (None, "", "0.0.0.0", "::")
                    targets |= {(ip, port["hostPort"]) for ip in (node if bound_to_all else {port["hostIP"]})}
    return targets


def database_addresses(services, slices, pods):
    """The TRE database, as the cluster says and not as the session does: {(address, port)} of its Service, and of its pod.

    These, and only on this port, are what a session may reach.
    """
    def named(objects, name):
        return [o for o in objects if (o["metadata"]["namespace"], o["metadata"]["name"]) == ("tre-data", name)]

    service = {(address, DATABASE_PORT) for s in named(services, "tre-postgres") for address in s["spec"].get("clusterIPs") or []
               if address != "None" and DATABASE_PORT in port_numbers(s["spec"].get("ports"), "port")}  # fmt: skip
    if not service:
        raise CannotCheck(f"there is no Service tre-data/tre-postgres with an address and TCP {DATABASE_PORT}")
    behind = cluster_targets([], slices, []).get(("tre-data", "tre-postgres"), set())
    # The pod by its name and by the label that the network policies select it with.
    of_the_pod = {address["ip"] for pod in named(pods, "tre-postgres-0") if has_labels(pod, DATABASE)
                  for address in pod["status"].get("podIPs") or []}  # fmt: skip
    pod = {(address, port) for address, port in behind if port == DATABASE_PORT}
    if not pod or not {address for address, _ in behind} <= of_the_pod:
        raise CannotCheck(f"the Service tre-data/tre-postgres does not lead to TCP {DATABASE_PORT} of the pod tre-postgres-0 alone")
    return service, pod


# ------------------------------------------------------- The network policies


def admits(field, peers, ports, protocols=("TCP",), **more):
    """A rule: `field` says which peers and in which direction."""
    if field.endswith("Endpoints"):
        peers = [{"matchLabels": labels} for labels in peers]
    return {field: peers, "toPorts": [
        {"ports": [{"port": port, "protocol": protocol} for port in ports for protocol in protocols]} | more]}  # fmt: skip


Provider = collections.namedtuple("Provider", "scheme host port service namespace")


def identity_providers(config):
    """The hosts of the URLs that the hub calls. One in the cluster has a service and a namespace."""
    found = []
    for name in ("tokenUrl", "userdataUrl"):
        url = urlsplit(config["identityProvider"][name])
        host, _, port = url.netloc.partition(":")
        inside = re.fullmatch(r"([a-z0-9-]+)\.([a-z0-9-]+)\.svc\.cluster\.local", host)
        service, namespace = inside.groups() if inside else (None, None)
        found.append(Provider(url.scheme, host, port or ("443" if url.scheme == "https" else "80"), service, namespace))
    return list(dict.fromkeys(found))


def expected_policies(controller, providers, identity, airlock=None):
    """{namespace: {name: spec}}, the Network table of docs/tre-hub.md as charts/tre writes it.

    `controller` is the namespace of the ingress controller, `identity` the labels of
    the identity provider's pods when it is in the cluster, and `airlock` whether the
    airlock is on.
    """
    traefik = {NAMESPACE: controller, "app.kubernetes.io/name": "traefik"}
    database = {NAMESPACE: "tre-data"} | DATABASE

    def dns(*names):
        rules = {"dns": [{"matchPattern": "**.cluster.local"}, *({"matchName": name} for name in names)]}
        return admits("toEndpoints", [{NAMESPACE: "kube-system", "k8s-app": "kube-dns"}], ["53"], ("UDP", "TCP"), rules=rules)

    def policy(labels, **rules):
        return {"endpointSelector": {"matchLabels": labels}} | rules

    deny = {"endpointSelector": {}, "enableDefaultDeny": {"ingress": True, "egress": True}, "ingress": [{}], "egress": [{}]}
    login, outside = [], []
    for provider in providers:
        if provider.namespace:
            login.append(admits("toEndpoints", [identity | {NAMESPACE: provider.namespace}], [provider.port]))
        else:
            login.append(admits("toFQDNs", [{"matchName": provider.host}], [provider.port]))
            outside.append(provider.host)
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
            "hub": policy(HUB, ingress=[admits("fromEndpoints", [PROXY, GATE, *([PAGE] if airlock else [])], ["8081"])],
                          egress=[admits("toEntities", ["kube-apiserver"], ["443", "6443"]),
                                  admits("toEndpoints", [PROXY], ["8001"]), admits("toEndpoints", [SESSION_LABELS], ["80"]),
                                  admits("toEndpoints", [database], ["5432"]), *login, dns(*dict.fromkeys(outside))]),
            "acme-http01-solver": policy(SOLVER, ingress=[admits("fromEndpoints", [traefik], ["8089"])]),
        },
        "tre-data": {
            "default-deny": deny,
            "postgres": policy(DATABASE, ingress=[admits("fromEndpoints", [
                {NAMESPACE: "tre"} | SESSION_LABELS, {NAMESPACE: "tre"} | HUB, LOAD_JOB, *([AIRLOCK, {NAMESPACE: "tre-run"}] if airlock else [])], ["5432"])]),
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
    """identityProvider.podLabels, which only the live policy `hub` has, so check_identity_labels looks at them.

    None, as {}, when that policy names no pods of a provider in the cluster, which that check then says.
    """
    namespaces = {provider.namespace for provider in providers if provider.namespace}
    for rule in ((policies.get("hub") or {}).get("spec") or {}).get("egress") or []:
        for peer in rule.get("toEndpoints") or []:
            labels = dict(peer.get("matchLabels") or {})
            if labels.pop(NAMESPACE, None) in namespaces and labels and not any(
                    ":" in key or key.startswith("io.") for key in labels):  # fmt: skip
                return labels
    return {}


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
        rules = any((spec.get("ingress") or []) + (spec.get("egress") or []))
        if rules and "nodeSelector" not in spec and any(
                may_select(spec.get("endpointSelector") or {}, labels) for labels in subjects):  # fmt: skip
            return True
    return False


def cilium_labels(pod):
    return (pod["metadata"].get("labels") or {}) | {
        "io.kubernetes.pod.namespace": pod["metadata"]["namespace"],
        "io.cilium.k8s.policy.serviceaccount": pod["spec"].get("serviceAccountName", "default")}  # fmt: skip


# -------------------------------------------------- The configuration of Alloy

# This does not follow what a configuration does. It knows the way of the pod logs
# and of the events that charts/monitoring ships, word for word, and no other.
# Anything else is a failure that says what to compare by hand.

ALLOY_TOKEN = re.compile(r'\s+|//[^\n]*|/\*.*?\*/|("(?:\\.|[^"\\\n])*"|`[^`]*`|\w+(?:\.\w+)*|.)', re.S)
# A block with components, wherever it is. Their kinds have a dot.
ALLOY_BLOCK = re.compile(r'^[ \t]*(?:(?:\w+(?:\.\w+)+|declare)\s*"[^"\n]*"|remotecfg)\s*\{', re.M)
ALLOY_SOURCES = ("loki.source.kubernetes", "loki.source.kubernetes_events", "loki.source.file", "loki.source.journal")
# These read no pod log and no event, or do so only for one of the sources above.
ALLOY_OTHERS = ("discovery.kubernetes", "discovery.relabel", "loki.relabel", "loki.process", "loki.write", "logging")
# What the shipped one has after `run` and its file. Another flag can change how the file is read.
ALLOY_FLAGS = ("--storage.path=", "--server.http.listen-addr=", "--server.http.ui-path-prefix=", "--stability.level=")


def alloy_blocks(text):
    """[(such as 'loki.write "cluster"', the tokens between its braces)] of the outermost blocks."""
    blocks, head, body, depth = [], [], [], 0
    for token in filter(None, (match[1] for match in ALLOY_TOKEN.finditer(text))):
        if token == "}":
            depth -= 1
            if depth < 0:
                break
            if depth == 0:
                blocks.append((" ".join(head), body))
                head, body = [], []
                continue
        if depth:
            body.append(token)
        elif token != "{":
            head.append(token)
        if token == "{":
            depth += 1
    if depth or head:
        raise CannotCheck("its braces do not match")
    return blocks


# How each of these blocks begins. In the two with rules, the first rule drops
# what belongs to the TRE, so no later rule and no receiver can bring it back.
ALLOY_SHIPPED = dict(alloy_blocks('''
loki.source.kubernetes "pod" { targets = discovery.relabel.pods.output forward_to }
discovery.relabel "pods" {
  targets = discovery.kubernetes.pods.targets
  rule {
    action = "drop"
    source_labels = ["__meta_kubernetes_namespace", "__meta_kubernetes_pod_label_component"]
    separator = ";"
    regex = "tre-data;.*|tre-airlock;.*|tre-run;.*|tre;singleuser-server"
  }
}
discovery.kubernetes "pods" { role = "pod" }
loki.source.kubernetes_events "kubernetes" { forward_to = [loki.relabel.kubernetes.receiver] }
loki.relabel "kubernetes" {
  forward_to = [loki.relabel.job.receiver]
  rule {
    action = "drop"
    source_labels = ["namespace"]
    regex = "tre|tre-data|tre-airlock|tre-run"
  }
}
loki.source.file "auditd" { targets = [{__path__="/var/log/audit/audit.log"}] forward_to }
loki.source.journal "journal" {
  forward_to = [loki.process.journal.receiver]
  relabel_rules = loki.relabel.journal.rules
  path = "/var/log/journal"
}
'''))


def alloy_differences(text):
    """How a configuration differs from the shipped one, in what decides about the logs and the events of the TRE."""
    blocks, found = alloy_blocks(text), []
    for head, body in blocks:
        kind = head.split(" ")[0]
        if head in ALLOY_SHIPPED:
            if body[: len(ALLOY_SHIPPED[head])] != ALLOY_SHIPPED[head]:
                found.append(f"{head} does not begin as the shipped one")
        elif kind in ALLOY_SOURCES:
            found.append(f"{head} is another source")
        elif kind not in ALLOY_OTHERS:
            found.append(f"{head} is of a kind that is not known here")
    heads = [head for head, _ in blocks]
    found += [f"{head} is there {heads.count(head)} times" for head in ALLOY_SHIPPED if heads.count(head) != 1]
    return found


def alloy_config_maps(config_maps):
    """{(namespace, name, key): text} of what looks like a configuration of Alloy."""
    found = {}
    for config_map in config_maps:
        for key, text in (config_map.get("data") or {}).items():
            if key.endswith((".alloy", ".river")) or ALLOY_BLOCK.search(text):
                found[config_map["metadata"]["namespace"], config_map["metadata"]["name"], key] = text
    return found


def is_alloy(container):
    """By its image, or by a configuration among its arguments."""
    words = [*(container.get("command") or []), *(container.get("args") or [])]
    return re.search(r"/alloy(?:[:@]|$)", f"/{container['image']}") or any(word.endswith((".alloy", ".river")) for word in words)


def alloy_config_source(pod, container):
    """(namespace, name, key) of the ConfigMap that holds the file which this container runs with."""
    if container.get("command"):
        raise CannotCheck("it has a command of its own, and the shipped one has none")
    args = container.get("args") or []
    if len(args) < 2 or args[0] != "run" or not args[1].startswith("/") or not all(flag.startswith(ALLOY_FLAGS) for flag in args[2:]):
        raise CannotCheck("its arguments are not `run`, one file and the flags of the shipped one")

    def normal(path):
        return posixpath.normpath("/" + path.lstrip("/"))  # normpath() alone keeps two slashes at the start.

    # Kubernetes expands $(NAME) in an argument, and what it expands to is not here to read.
    if "$" in args[1] or args[1] != normal(args[1]):
        raise CannotCheck(f"its configuration {args[1]} is not a plain path")
    folder, _, key = normal(args[1]).rpartition("/")
    # One mount, at the folder. A second one there, or one below it, can cover the file.
    mounts = [m for m in container.get("volumeMounts") or [] if f"{normal(m['mountPath'])}/".startswith(f"{folder}/")]
    if len(mounts) != 1:
        raise CannotCheck(f"{len(mounts) or 'no'} volumes are mounted at {folder} or below it")
    [mount] = mounts
    volume = next(v for v in pod["spec"]["volumes"] if v["name"] == mount["name"])
    whole = normal(mount["mountPath"]) == folder and not mount.get("subPath") and not mount.get("subPathExpr")
    if not whole or not volume.get("configMap") or volume["configMap"].get("items"):
        raise CannotCheck(f"{args[1]} is not a key of a ConfigMap that is mounted as a whole at {folder}")
    return pod["metadata"]["namespace"], volume["configMap"]["name"], key


GRAFANA_STRICT_PATH = re.compile(r"^contains\(`(\[[^\n`]*\])`, login\) && 'Admin' \|\| ''$")
GRAFANA_ALLOWED_ENV = {"GF_AUTH_GITHUB_CLIENT_SECRET"}


def is_grafana(container):
    return bool(re.search(r"/grafana(?:-(?:oss|enterprise))?(?:[:@]|$)", f"/{container['image']}"))


def grafana_config_source(pod, container):
    """(namespace, name, key) of the ConfigMap that holds grafana.ini for this container."""
    if container.get("command") or container.get("args"):
        raise CannotCheck("it has a command or arguments of its own, and the shipped one has none")
    if container.get("envFrom"):
        raise CannotCheck("it reads environment variables from a whole Secret or ConfigMap (envFrom)")

    def normal(path):
        return posixpath.normpath("/" + path.lstrip("/"))

    for item in container.get("env") or []:
        if item.get("name") == "GF_PATHS_CONFIG" and item.get("value") != "/etc/grafana/grafana.ini":
            raise CannotCheck(f"GF_PATHS_CONFIG points to {item.get('value')!r}")

    mounts = [m for m in container.get("volumeMounts") or [] if normal(m["mountPath"]) in ("/etc/grafana", "/etc/grafana/grafana.ini")]
    if len(mounts) != 1:
        raise CannotCheck(f"{len(mounts) or 'no'} volumes are mounted at /etc/grafana or /etc/grafana/grafana.ini")
    [mount] = mounts
    volume = next((v for v in pod["spec"].get("volumes") or [] if v["name"] == mount["name"]), None)
    if not volume or not volume.get("configMap") or volume["configMap"].get("items"):
        raise CannotCheck("/etc/grafana/grafana.ini is not mounted directly from a ConfigMap")
    path = normal(mount["mountPath"])
    if path == "/etc/grafana/grafana.ini":
        if mount.get("subPath") != "grafana.ini" or mount.get("subPathExpr"):
            raise CannotCheck("/etc/grafana/grafana.ini does not mount key grafana.ini")
    elif mount.get("subPath") or mount.get("subPathExpr"):
        raise CannotCheck("/etc/grafana is not mounted as a whole")
    return pod["metadata"]["namespace"], volume["configMap"]["name"], "grafana.ini"


def grafana_operator_only(text, env):
    """Problems that let a non-operator into Grafana, or [] when login is restricted to operators."""
    problems = []
    for item in env or []:
        name = item.get("name") or ""
        if name.startswith("GF_AUTH_") and name not in GRAFANA_ALLOWED_ENV:
            problems.append(f"env overrides auth setting {name}")
        elif name in ("GF_USERS_AUTO_ASSIGN_ORG_ROLE", "GF_USERS_ALLOW_SIGN_UP"):
            problems.append(f"env overrides user setting {name}")
        elif name == "GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION" and (item.get("value") or "").strip().lower() != "true":
            problems.append("GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION is not true")

    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error as error:
        return [f"grafana.ini cannot be parsed: {error}"]

    def is_true(section, option):
        return parser.get(section, option, fallback="false").strip().lower() in ("true", "1", "yes")

    def is_off(section, option, default="false"):
        return parser.get(section, option, fallback=default).strip().lower() in ("false", "0", "no", "off")

    for section in parser.sections():
        if section.startswith("auth.") and section != "auth.github" and not is_off(
            section, "enabled", default="true" if section == "auth.basic" else "false"
        ):
            problems.append(f"{section} is enabled")
    if not parser.has_section("auth.basic"):
        problems.append("auth.basic is not disabled")
    if not is_true("auth", "disable_login_form"):
        problems.append("auth.disable_login_form is not true")
    if not is_off("auth.github", "skip_org_role_sync"):
        problems.append("auth.github.skip_org_role_sync is not false, so roles are not checked at login")
    if parser.get("auth.github", "org_mapping", fallback="").strip():
        problems.append("auth.github.org_mapping gives roles to others than operators")
    if not is_off("users", "allow_sign_up"):
        problems.append("users.allow_sign_up is enabled")
    if not is_true("auth.github", "enabled"):
        problems.append("auth.github is not enabled")
    if not is_true("auth.github", "role_attribute_strict"):
        problems.append("auth.github.role_attribute_strict is not true")
    role_path = parser.get("auth.github", "role_attribute_path", fallback="").strip()
    match = GRAFANA_STRICT_PATH.fullmatch(role_path)
    admins = None
    if match:
        with contextlib.suppress(ValueError):
            parsed = json.loads(match[1])
            if isinstance(parsed, list) and all(isinstance(user, str) and user.strip() for user in parsed):
                admins = parsed
    if admins is None:
        problems.append(f"auth.github.role_attribute_path is not operator-only ({role_path or 'missing'})")
    return problems


# ----------------------------------------------------- The session and the logs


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
        self.has_ipv6 = any(":" in address for address in self.addresses)

    def variable(self, name):
        """The value of a variable that the hub gives the session. The name alone goes into an error."""
        if not self.env.get(name):
            raise CannotCheck(f"the session pod has no value for {name}")
        return self.env[name]

    def database(self):
        """(address, port) as the hub gives them to the session."""
        return self.variable("PGHOST"), int(self.variable("PGPORT"))

    def run(self, program, given, timeout=120):
        # -I: nothing in the researcher's home is imported.
        done = kubectl("-n", "tre", "exec", "-i", self.name, "-c", "desktop", "--", PYTHON, "-I", "-c", program,
                       stdin=json.dumps(given), timeout=timeout, check=False)  # fmt: skip
        return probe_answer(done.returncode, done.stdout, done.stderr)

    def sql(self, *statements, rollback=True, semicolon=True, **env):
        expect = {key: self.env[key] for key in ("PGUSER", "PGHOST", "PGPORT", "PGDATABASE") if self.env.get(key)}
        return self.run(SQL, [{"sql": s, "env": env, "rollback": rollback, "semicolon": semicolon, "expect": expect} for s in statements])


def in_database_pod(script, *args, stdin=None, timeout=600):
    return kubectl("-n", "tre-data", "exec", "-i", "tre-postgres-0", "-c", "postgres", "--", "sh", "-c", script, "sh",
                   *args, stdin=stdin, timeout=timeout, check=False)  # fmt: skip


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


def audit_log_of(marker, since=None, timeout=600):
    """The records with the marker, from the files that were written to since then, or in the last hour."""
    since = since or datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    done = in_database_pod(
        f'find {AUDIT} -name "*.log" -newermt "$2" -exec awk -v marker="$1" '
        """'/^time=/ { if (hit) printf "%s", record; record = ""; hit = 0 }
            { record = record $0 "\\n" } index($0, marker) { hit = 1 } END { if (hit) printf "%s", record }' {} +""",
        marker, since.strftime("%Y-%m-%dT%H:%M:%SZ"), timeout=timeout)  # fmt: skip
    if done.returncode:
        raise CannotCheck(f"the audit log cannot be read: status {done.returncode}")
    return audit_records(done.stdout)


def pod_logs(pod):
    """The logs of each container of a pod, one by one, so that one that cannot be read hides no other.

    Returns {name: text}, {name: why the kubelet has none}, {name: why it could not be read}, {name: partial text from a failed read}.
    """
    metadata, logs, none, failed, partial = pod["metadata"], {}, {}, {}, {}  # Keyed by namespace, pod, container and which run of it.

    def read(name, container, *options):
        try:
            done = kubectl("logs", "-n", metadata["namespace"], metadata["name"], "-c", container, "--tail=-1", *options,
                           timeout=300, check=False)  # fmt: skip
        except subprocess.TimeoutExpired as error:
            failed[name] = "no answer in time"
            if out := error.stdout:
                partial[name] = out.decode(errors="replace") if isinstance(out, bytes) else out
            return
        if not done.returncode:
            logs[name] = done.stdout
        else:
            if done.stdout:
                partial[name] = done.stdout
            if options and re.search("previous terminated container .* not found", done.stderr):
                none[name] = "removed by the kubelet"
            else:
                failed[name] = f"exit status {done.returncode}, {safe.measured((done.stderr or '').strip())}"

    for kind, container in containers(pod):
        name = f"{metadata['namespace']}/{metadata['name']}/{container['name']}"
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
    return logs, none, failed, partial


def server_processes(role):
    """The process IDs in the database's container that serve this role now, and those that do not show what they are."""
    done = in_database_pod(SERVER_PROCESSES, role)
    lines = [line.split(" ", 1) for line in done.stdout.splitlines()]
    if done.returncode or not any(title.startswith("postgres: checkpointer") for _, title in lines):
        raise CannotCheck(f"the processes of the database server cannot be listed: status {done.returncode} {done.stderr.strip()}")
    return {pid for pid, title in lines if title.startswith(f"postgres: {role} ")}, {pid for pid, title in lines if title == "?"}


def with_cleanup(work, cleanup):
    """Run `work`, and then `cleanup` whatever happened. A signal ends the work, but waits until the cleanup is done."""
    before = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    try:
        try:
            signal.pthread_sigmask(signal.SIG_SETMASK, before)
            work()
        finally:
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    finally:
        try:
            cleanup()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, before)


# ------------------------------------------------------------------ The checks


class Outside:
    """Requests as a browser with no cookie sends them. Follows no redirect."""

    def __init__(self, host):
        self.host = host
        self.context = ssl.create_default_context()

    def connection(self, plain=False):
        return http.client.HTTPConnection(self.host, timeout=20) if plain else http.client.HTTPSConnection(self.host, timeout=20, context=self.context)

    def certificate_days(self):
        """Days until the certificate ends. Raises when it is not valid for the host."""
        connection = self.connection()
        try:
            connection.connect()
            return int(ssl.cert_time_to_seconds(connection.sock.getpeercert()["notAfter"]) - time.time()) // 86400
        except ssl.SSLCertVerificationError:
            self.context = ssl._create_unverified_context()  # Only for the checks that follow.
            raise
        finally:
            connection.close()

    def certificate(self):
        """The certificate that the host serves, in DER."""
        connection = self.connection()
        try:
            connection.connect()
            return connection.sock.getpeercert(binary_form=True)
        finally:
            connection.close()

    def ask_full(self, path, method="GET", headers=None, plain=False):
        """(status, [(header, value)], body_bytes)"""
        connection = self.connection(plain)
        try:
            try:
                connection.connect()
            except TimeoutError:
                raise NoConnection(f"port {connection.port} does not answer") from None
            connection.request(method, path, headers=headers or {})
            reply = connection.getresponse()
            return reply.status, reply.getheaders(), reply.read()
        finally:
            connection.close()

    def ask(self, path, method="GET", headers=None, plain=False):
        """(status, Location)"""
        status, headers_list, _ = self.ask_full(path, method, headers, plain)
        return status, next((value for name, value in headers_list if name.lower() == "location"), None)


def check_certificate(report, outside, of=""):
    try:
        days = outside.certificate_days()
        report.check(f"the certificate{of} is valid, for {days} more days", True)
    except ssl.SSLCertVerificationError as error:
        report.check(f"the certificate{of} is valid", False, error.verify_message)


def check_plain_http(report, outside, paths, what="plain HTTP serves nothing, neither the login nor the session", seen=None):
    """Each path over HTTP: not found, a redirect to HTTPS on this host, or a closed port."""
    served, silent = {}, ""
    with report.trying(what):
        for path in paths:
            try:
                status, location = outside.ask(path, plain=True)
            except ConnectionRefusedError:
                continue
            except NoConnection as error:
                silent = f"{error} from here, which can be the network of this machine"
                continue
            if seen is not None:
                seen["GET", path, str(status)] += 1
            target = redirect(status, location, f"http://{outside.host}{path}")
            if status != 404 and not (target and on_site(target, outside.host)):
                served[path] = f"{status} {location or ''}".strip()
        report.check(what, not served, served, unless=silent)


def check_gate(report, host, user):
    outside = Outside(host)
    check_certificate(report, outside)

    site = f"https://{host}"
    url, way = f"{site}/", []
    for _ in range(5):
        parts = urlsplit(url)
        status, location = outside.ask(parts.path + (f"?{parts.query}" if parts.query else ""))
        way.append(f"{status} {parts.path}")
        url = redirect(status, location, url)
        if not url:
            break
        if not on_site(url, host):
            way.append(f"sent to {url}")
            break
    report.check("a stranger ends up at the login of the hub", way[0].startswith("302") and way[-1] == "200 /hub/login", way)

    session = f"/user/{quote(user, safe='@~')}/"
    check_plain_http(report, outside, ("/", "/hub/login", session))
    status, _ = outside.ask("/hub/api/users")
    report.check("a stranger is refused the user list of the hub API", status in (401, 403), status)

    status, location = outside.ask(session)
    report.check("a stranger is refused the session page", status == 403 or to_login(status, location, site + session),
                 f"{status} {location}")  # fmt: skip
    status, _ = outside.ask(session + STREAM, headers=UPGRADE | {"Origin": site})
    report.check("a stranger is refused the stream", status == 403, status)

    served = {}
    for method, path in ROUTES:
        status, location = outside.ask(session + path, method)
        if not (status in (403, 404, 405) or to_login(status, location, site + session + path)):
            served[f"{method} {path}"] = f"{status} {location or ''}".strip()
    report.check(f"a stranger is refused all {len(ROUTES)} file, print and control routes of the stream", not served, served)


ENFORCE = "pod-security.kubernetes.io/enforce"


def label_since(thing, label):
    """Since when this object has had this label as it is now, at the latest, or None.

    The API server writes down who set which field, and when that writer last changed one of its fields. A writer whose value
    another one changed is no longer in the list for that field. So the time can be too late, and never too early.
    """
    times = [entry["time"] for entry in thing["metadata"].get("managedFields") or []
             if entry.get("time") and f"f:{label}" in (((entry.get("fieldsV1") or {}).get("f:metadata") or {}).get("f:labels") or {})]  # fmt: skip
    return min(map(timestamp, times), default=None)


def first_certificate(chain):
    """The first one of a chain in PEM, in DER."""
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    found = re.search(f"{begin}.*?{end}", chain, re.S)
    return ssl.PEM_cert_to_DER_cert(found[0]) if found else None


def check_issued_while_restricted(report, outside):
    """Test 20 of docs/tre-airlock.md. A label of today and a certificate that is ready do not say which of them came first."""
    what = "cert-manager issued the certificate that the page serves while its namespace enforced `restricted`"
    namespace = get("namespaces", "tre-airlock", "--show-managed-fields")
    status = get("certificates.cert-manager.io", "airlock-web-tls", "-n", "tre-airlock").get("status") or {}
    ready, enforced = [c["status"] for c in status.get("conditions") or [] if c["type"] == "Ready"], (namespace["metadata"].get("labels") or {}).get(ENFORCE)
    if not report.check("the certificate of the page is ready, and its namespace enforces `restricted` now", ready == ["True"] and enforced == "restricted",
                        f"Ready: {ready}, enforced: {enforced}"):  # fmt: skip
        return
    served = outside.certificate()
    asked = [timestamp(request["metadata"]["creationTimestamp"]) for request in get("certificaterequests.cert-manager.io", "-n", "tre-airlock")
             if (chain := (request.get("status") or {}).get("certificate")) and first_certificate(base64.b64decode(chain).decode()) == served]  # fmt: skip
    since = label_since(namespace, ENFORCE)
    again = "Renew the certificate airlock-web-tls with cmctl, and run this again"
    if not asked:
        report.leave_unseen(what, f"cert-manager has no request with that certificate. {again}")
    elif since is None:
        report.leave_unseen(what, "the API server does not say since when the namespace has the label")
    elif since < min(asked):
        # The times are whole seconds, so two that are equal do not say which came first.
        report.check(what, True)
    else:
        report.leave_unseen(what, f"it was asked for at {min(asked):%Y-%m-%d %H:%M:%S} UTC, and the label is known to be there only since {since:%Y-%m-%d %H:%M:%S}. {again}")


def check_page(report, host, hub, people=None):
    """The page of the airlock as a stranger sees it, and test 20 of docs/tre-airlock.md."""
    outside, some_id = Outside(host), "00000000-0000-4000-8000-000000000000"
    check_certificate(report, outside, " of the page")
    check_issued_while_restricted(report, outside)

    def ask(path, method="GET"):
        if people is not None:
            answer = people.ask_unauth(method, path)
            people.unauth[method, path, str(answer.status)] += 1
            return answer.status, answer.location
        return outside.ask(path, method)

    shown = {}
    for path in ("/exports", f"/exports/{some_id}", f"/views/{some_id}"):
        status, location = ask(path)
        target = redirect(status, location, f"https://{host}{path}")
        if not (target and on_site(target, hub) and urlsplit(target).path == "/hub/api/oauth2/authorize"):
            shown[path] = status
    report.check("the page sends a stranger to the login of the hub, from each of its paths", not shown, shown)
    taken = {path: status for path in (f"/reviews/{some_id}", *(f"/views/{some_id}/{verdict}" for verdict in ("reject", "approve")), f"/exports/{some_id}/files/1")
             if (status := ask(path, "POST")[0]) != 403}  # fmt: skip
    report.check("a stranger is refused a review, a decision and a download", not taken, taken)
    status, _ = ask(f"/exports/{some_id}/files/1")
    report.check("no link leads to a download", status == 404, status)
    check_plain_http(report, outside, ("/", "/exports", "/oauth_callback"), "plain HTTP serves nothing of the page",
                     seen=people.unauth_http if people is not None else None)  # fmt: skip


def check_identity_labels(report, pods, providers, labels):
    """The labels are from the live policy, so ask the Service of the provider whom they have to select.

    Returns whether they are right for each provider in the cluster.
    """
    right = []
    for service, namespace in dict.fromkeys((p.service, p.namespace) for p in providers if p.namespace):
        what = f"the hub reaches only the identity provider in {namespace}, at the pods of its Service {service}"
        right.append(False)
        with report.trying(what):
            selector = get("service", service, "-n", namespace)["spec"].get("selector") or {}
            # podLabels may leave out which installation it is, because the pods show whether there is another.
            # Not when the Service says nothing else.
            installation = {"release", "app.kubernetes.io/instance"}
            optional = installation if selector.keys() - installation else ()
            lacking = {key: value for key, value in selector.items() if labels.get(key) != value and key not in optional}
            there = [pod for pod in pods if pod["metadata"]["namespace"] == namespace]
            reached = [pod for pod in there if has_labels(pod, labels)]
            others = [pod["metadata"]["name"] for pod in reached if not has_labels(pod, selector)]
            missed = [pod["metadata"]["name"] for pod in there if is_ready(pod) and has_labels(pod, selector) and not has_labels(pod, labels)]
            right[-1] = report.check(what, labels and selector and reached and not lacking and not others and not missed,
                                     f"the policy admits {json.dumps(labels) if labels else 'no labels of its pods'};"
                                     f" the Service has also {json.dumps(lacking)}; pods admitted: {len(reached)},"
                                     f" not of the Service: {others}; pods of the Service that are not admitted: {missed}")  # fmt: skip
    return all(right)


def airlock_controller(ask=None):
    """The container of the airlock's controller, as its Deployment has it, or None while the airlock is off."""
    for deployment in (ask or get)("deployments.apps", "-n", "tre-airlock"):
        if deployment["metadata"]["name"] == "airlock-controller":
            [container] = deployment["spec"]["template"]["spec"]["containers"]
            return container
    return None


def check_policies(report, pods, config):
    live = {namespace: {p["metadata"]["name"]: p for p in get("ciliumnetworkpolicies.cilium.io", "-n", namespace)}
            for namespace in POLICIES}  # fmt: skip
    providers, controller = identity_providers(config), ingress_namespace(live["tre"])
    identity = identity_labels(live["tre"], providers)
    expected = expected_policies(controller, providers, identity, airlock_controller())

    # These two are not in the configuration of the hub. They are from the policies
    # that are compared below, so the comparison counts only when they are right.
    traefik = [pod for pod in pods if pod["metadata"]["namespace"] == controller and is_ready(pod)
               and has_labels(pod, {"app.kubernetes.io/name": "traefik"})]  # fmt: skip
    known = report.check(f"Traefik runs in the namespace that the gate admits ({controller or 'none'})", traefik)
    known = check_identity_labels(report, pods, providers, identity) and known
    unless = {} if known else {"tre": "it admits someone else than Traefik or the identity provider, see above"}

    cluster_wide = None
    with report.trying("the cluster-wide policies of Cilium can be read"):
        cluster_wide = get("ciliumclusterwidenetworkpolicies.cilium.io")

    for namespace, found in live.items():
        wrong = {name: policy_differences(found[name], spec) if name in found else "missing"
                 for name, spec in expected[namespace].items()}  # fmt: skip
        wrong = {name: difference for name, difference in wrong.items() if difference}
        report.check(f"{namespace} has the {len(expected[namespace])} network policies of the contract, rule by rule", not wrong, wrong,
                     unless=unless.get(namespace, ""))  # fmt: skip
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

    valid = {}
    for namespace, found in live.items():
        for name, policy in found.items():
            conditions = (policy.get("status") or {}).get("conditions") or []
            valid[f"{namespace}/{name}"] = next((c["status"] for c in conditions if c["type"] == "Valid"), None)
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
    config_maps = {(m["metadata"]["namespace"], m["metadata"]["name"]): m for m in get("configmaps", "-A", "--show-managed-fields")}
    configs = alloy_config_maps(config_maps.values())

    # What runs, first: a good configuration that nobody runs shows nothing.
    running, untied, old = 0, {}, []
    for pod in pods:
        if pod["status"].get("phase") != "Running":
            continue
        for _, container in containers(pod):
            if not is_alloy(container):
                continue
            running += 1
            where = f"{pod['metadata']['namespace']}/{pod['metadata']['name']}/{container['name']}"
            try:
                source = alloy_config_source(pod, container)
                if source not in configs:
                    raise CannotCheck(f"{'/'.join(source)} is no configuration that was found")
            except CannotCheck as error:
                untied[where] = str(error)
                continue
            if not started_after_change(pod, container, config_maps[source[:2]]):
                old.append(where)

    unless = "an Alloy runs with a configuration that was not looked at" if untied else ""
    report.check("a ConfigMap has the configuration of Alloy", configs, "none does")
    for source, text in sorted(configs.items()):
        what = f"the configuration of Alloy in {'/'.join(source)} drops the logs of sessions, of tre-data and of the airlock, and the events of all four"
        with report.trying(what):
            different = alloy_differences(text)
            report.check(what, not different, f"cannot tell, compare it with charts/monitoring/values.yaml by hand: {different}",
                         unless=unless)  # fmt: skip

    what = "each running Alloy has its configuration from one of these ConfigMaps"
    if not running:
        report.skip(what, "no running container has an image named alloy")
    else:
        report.check(f"{what} ({running} running)", not untied, untied)
        what = "each running Alloy started after the last change of its configuration"
        if old:
            report.leave_unseen(what, f"not known for {', '.join(old)}; restart them, as in docs/tre-hub.md, Enable the hub, step 2")
        else:
            report.check(what, True, unless=unless)
    check_grafana(report, pods, config_maps)


def check_grafana(report, pods, config_maps):
    running, problems, old = 0, {}, []
    for pod in pods:
        if pod["status"].get("phase") != "Running":
            continue
        for _, container in containers(pod):
            if not is_grafana(container):
                continue
            running += 1
            where = f"{pod['metadata']['namespace']}/{pod['metadata']['name']}/{container['name']}"
            try:
                source = grafana_config_source(pod, container)
                config_map = config_maps.get(source[:2])
                if not config_map or source[2] not in (config_map.get("data") or {}):
                    raise CannotCheck(f"{'/'.join(source)} was not found")
            except CannotCheck as error:
                problems[where] = str(error)
                continue
            found = grafana_operator_only(config_map["data"][source[2]], container.get("env") or [])
            if found:
                problems[where] = "; ".join(found)
            if not started_after_change(pod, container, config_map):
                old.append(where)

    what = "Grafana restricts login to operators"
    if not running:
        report.check(what, False, "no running container has an image named grafana")
        return
    stale = f"restart {', '.join(old)} so it loads the current grafana.ini" if old else ""
    report.check(f"{what} ({running} running)", not problems, problems, unless=stale)
    report.check("each running Grafana started after the last change of its configuration", not old, stale,
                 unless="a Grafana does not restrict login to operators" if problems else "")  # fmt: skip


def started_after_change(pod, container, config_map):
    changes = [field.get("time") for field in config_map["metadata"].get("managedFields") or []]
    statuses = [s for kind in CONTAINERS.values() for s in pod["status"].get(kind) or [] if s["name"] == container["name"]]
    starts = [((status.get("state") or {}).get("running") or {}).get("startedAt") for status in statuses]
    if not changes or not starts or not all(changes + starts):
        return False
    return max(map(timestamp, changes)) < min(map(timestamp, starts))


def families(addresses):
    versions = sorted({ipaddress.ip_address(address).version for address, _ in addresses})
    return " and ".join(f"IPv{version}" for version in versions)


def sweep_targets(report, session, host, pods, services, slices, database):
    """{what no session may reach: {(address, port)}} over TCP."""
    policies = {p["metadata"]["name"]: p for p in get("ciliumnetworkpolicies.cilium.io", "-n", "tre")}
    targets = cluster_targets(services, slices, pods)
    groups = {
        "the internet": {("1.1.1.1", 443), ("1.1.1.1", 80)},
        "the cloud metadata address": {("169.254.169.254", 80)},
        # Looked up here, as the session has no names.
        "the public address of this hub": {info[4][:2] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)},
        "any node: SSH, the kubelet, each nodePort and hostPort": node_targets(get("nodes"), services, pods),
    }
    if session.has_ipv6:
        groups["the internet"] |= {("2606:4700:4700::1111", 443), ("2606:4700:4700::1111", 80)}
        groups["the cloud metadata address"] |= {("fd00:ec2::254", 80)}
    else:
        report.skip("no connection to the internet over IPv6", "the session has no IPv6 address")

    dns_names = "|".join(re.escape(name) for name in cluster_dns(services))
    named = (
        *NAMED,
        ("cluster DNS over TCP", "kube-system", dns_names, True),
        ("the ingress controller", ingress_namespace(policies), r".*", True),
    )
    for what, namespace, service, required in named:
        keys = [key for key in targets if key[0] == namespace and re.fullmatch(service, key[1])]
        if keys:
            groups[what] = set().union(*(targets.pop(key) for key in keys))
        elif required:
            report.check(f"no connection to {what}", False, f"found nothing to try in the namespace {namespace or '(none)'}")
        else:
            report.skip(f"no connection to {what}")

    # Also the address that the session is given, when it is not the database's.
    rest = set().union({session.database()}, *targets.values()) - database
    groups["any other service or pod of the cluster"] = {t for t in rest if t[0] not in session.addresses}
    return groups


def cluster_dns(services):
    """The names of the Services of the cluster's DNS server."""
    found = []
    for service in services:
        metadata = service["metadata"]
        labelled = (metadata.get("labels") or {}).get("k8s-app") == "kube-dns"
        if metadata["namespace"] == "kube-system" and (metadata["name"] == "kube-dns" or labelled):
            found.append(metadata["name"])
    return found


def names_of_the_controller(pods):
    """The names that the DNS server of the cluster has for a pod without a Service. There is none while the airlock is off."""
    addresses = [entry["ip"] for pod in pods if (pod["metadata"]["namespace"], (pod["metadata"].get("labels") or {}).get("app")) == ("tre-airlock", "airlock-controller")
                 for entry in pod["status"].get("podIPs") or []]  # fmt: skip
    return [f"{re.sub('[.:]', '-', address)}.tre-airlock.pod.cluster.local" for address in sorted(addresses)]


def check_network(report, session, host, pods):
    services, slices = get("services", "-A"), get("endpointslices.discovery.k8s.io", "-A")
    control, service, pod = session.database(), set(), set()
    what = "the address that the session has for its database is the one of the TRE database"
    with report.trying(what):
        service, pod = database_addresses(services, slices, pods)
        report.check(what, control in service, f"{control[0]}:{control[1]} is not the address of its Service")

    groups = sweep_targets(report, session, host, pods, services, slices, service | pod)
    over_udp = cluster_targets(services, slices, [], "UDP")
    resolvers = set().union(*(over_udp.get(("kube-system", name), ()) for name in cluster_dns(services)))
    outside = [("1.1.1.1", 53)] + [("2606:4700:4700::1111", 53)] * session.has_ipv6

    tcp, udp = sorted(set().union(*groups.values())), [*sorted(resolvers), *outside]
    names = ["example.org", host, "kubernetes.default.svc.cluster.local", "tre-postgres.tre-data.svc.cluster.local", *names_of_the_controller(pods)]
    wait, parallel = 4, 64
    given = {"tcp": tcp, "dns": udp, "names": names, "database": control, "timeout": wait, "parallel": parallel}
    answer = session.run(NETWORK, given, timeout=180 + 2 * wait * (len(tcp) // parallel + 1))

    # The control: without it, a probe that cannot connect at all would pass for a sealed session.
    reached = control in service and answer["database"] == "open"
    report.check("the same probe reaches the TRE database", reached,
                 answer["database"] if control in service else "it was not tried, because the session has another address")  # fmt: skip
    unless = "" if reached else "the probe did not reach the TRE database, so this shows nothing"

    outcomes = dict(zip(tcp, answer["tcp"], strict=True))
    for what, addresses in groups.items():
        answered = {}
        for address, port in sorted(addresses):
            if not was_blocked(outcomes[address, port]):
                answered[f"{address}:{port}"] = outcomes[address, port]
        report.check(f"no connection to {what} ({len(addresses)} tried, TCP over {families(addresses)})",
                     addresses and not answered, answered or "nothing to try", unless=unless)  # fmt: skip

    answered = {}
    for (address, port), outcome in zip(udp, answer["dns"], strict=True):
        if not was_blocked(outcome):
            answered[f"{address}:{port}"] = outcome
    report.check(f"no answer from a DNS server, in the cluster or outside ({len(udp)} tried, UDP over {families(udp)})",
                 resolvers and not answered, answered or "found no DNS server of the cluster", unless=unless)  # fmt: skip
    # Nothing is there. A resolver that answers would say for one of the names that it does not exist.
    report.check("the only DNS server that the session knows is its own loopback address",
                 answer["nameservers"] == ["127.0.0.1"], answer["nameservers"])  # fmt: skip
    report.check("no name resolves, for want of a DNS server", answer["names"] == dict.fromkeys(names, "EAI_AGAIN"),
                 answer["names"], unless=unless)  # fmt: skip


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
        if container.get("envFrom"):
            given.append(f"{name}: a whole Secret or ConfigMap")
        for item in container.get("env") or []:
            named_so = re.search(f"{SECRET_NAME}|PASSWORD", item["name"], re.I) and (name, item["name"]) != ("desktop", "PGPASSWORD")
            if item.get("valueFrom") or named_so:
                given.append(f"{name}: {item['name']}")
    report.check("no container of the pod is given a hub variable, a token or a Secret", not given, given)
    kinds = {v["name"]: sorted(v.keys() - {"name"}) for v in spec.get("volumes") or []}
    mounted = {name: kind for name, kind in kinds.items() if kind not in (["emptyDir"], ["persistentVolumeClaim"])}

    if not session.base or not session.addresses:
        raise CannotCheck("the session pod has no address or no TRE_BASE_URL")
    # "" is the page itself, which no route list has.
    routes = [(address, method, path, headers) for address in ("127.0.0.1", *session.addresses)
              for method, path, headers in (("GET", "", {}), ("GET", STREAM, UPGRADE), *((*r, {}) for r in ROUTES))]  # fmt: skip
    found = session.run(INSIDE, {"x11": X11, "marker": marker, "base": session.base, "routes": routes,
                                 "secret_name": SECRET_NAME, "status": list(SEALED), "ports": PRIVILEGED_PORTS}, timeout=300)  # fmt: skip

    report.check("no hub variable or token in the environment of any process in desktop",
                 not found["variables"] and not found["hidden"], found["variables"] or f"cannot be read: {found['hidden']}")  # fmt: skip
    report.check("no service-account token, Secret or host folder is mounted",
                 spec.get("automountServiceAccountToken") is False and not found["account"] and not mounted,
                 f"{found['account']} {mounted}")  # fmt: skip
    report.check("no hub API token in the usual files", not found["files"], found["files"])

    report.check("desktop runs without privileges: UID 1000, no capability, seccomp on", found["status"] == SEALED,
                 {name: value for name, value in found["status"].items() if value != SEALED[name]})  # fmt: skip
    binds = report.check("desktop can bind a port at all", found["bind_any"] == "allowed", found["bind_any"])
    refused = {f"{port}/{family}": "EACCES" for port in PRIVILEGED_PORTS for family in ("ipv4", "ipv6")}
    report.check("desktop cannot bind ports below 1024", found["bind"] == refused, found["bind"],
                 unless="" if binds else "it can bind no port at all")  # fmt: skip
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


def is_role_of(role, user):
    """Whether the hub gives a role with this name to a session of this user."""
    return re.fullmatch(f"tre_s_{hashlib.sha256(user.encode()).hexdigest()[:24]}_[0-9a-f]{{8}}", role)


def check_database(report, session, user, limits, marker):
    role = session.variable("PGUSER")
    report.check("the role is of this session and this user", is_role_of(role, user), role)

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
    with report.trying("the role can write to no schema"):
        rights = json.loads(writable["out"] or "null")
        # The one exception, which check_submission looks at. A session from before the airlock was on does not have it.
        submission = ["airlock.submission"] if airlock_controller() else []
        report.check("the role can write to no schema and " + ("to no table but airlock.submission" if submission else "no table"),
                     rights and rights["tables"] > 0 and not (rights["database"] or rights["schemas"]) and rights["write"] == submission,
                     f"{writable}{'; a session has the right to submit when it was started after the airlock was turned on' * bool(submission)}")  # fmt: skip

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


INSERTED, SPENT = "inserted", "the budget is used up"


def about(answer):
    """An answer of the session's psql without what it says: a right that the session should not have shows the code of other people."""
    out, error = answer["out"], answer["error"]
    return f"status {answer['status']}, SQLSTATE {sql_state(error) or 'none'}, {len(out.splitlines())} lines of output, {len(error.splitlines())} of errors"


def try_to_submit(session, statement):
    """(INSERTED, SPENT or, for anything else, None; the answer). It is rolled back, but it counts for the budget."""
    [answer] = session.sql(statement)
    # psql ends with 0 after an error of a statement, and with another status when it could not ask or was killed.
    if answer["status"] == 0 and not answer["error"]:
        return INSERTED, answer
    return SPENT if answer["status"] == 0 and sql_state(answer["error"]) == USED_UP else None, answer


def until_the_budget_is_back(session, insert, began):
    """(whether an insert has worked by the deadline, what it said). Anything but a budget that is used up ends the wait."""
    while True:
        time.sleep(5)
        outcome, answer = try_to_submit(session, insert)
        seconds = time.monotonic() - began
        if outcome != SPENT or seconds >= BUDGET_IS_BACK:
            return outcome == INSERTED and seconds <= BUDGET_IS_BACK, f"after {seconds:.0f} s: {about(answer)}"


def check_rights_to_submit(report, session, whose):
    """What it holds now, and then what it could get by becoming another role."""
    for what, question, expected in (
        (f"{whose} may insert three columns of airlock.submission, and has no other right in the schema", AIRLOCK_RIGHTS, SUBMITTER_RIGHTS),
        (f"{whose} is in its two groups and in no other role, and can become none", ROLES_IN_REACH, SUBMITTER_ROLES),
    ):
        [answer] = session.sql(question)
        with report.trying(what):
            try:
                held = set(json.loads(answer["out"] or "null") or ())
            except (ValueError, TypeError):
                raise CannotCheck(f"the answer is no list: {about(answer)}") from None
            report.check(what, answer["status"] == 0 and held == expected,
                         f"{about(answer)}, {len(held - expected)} too many and {len(expected - held)} too few; a session has the right to submit when it was started after the airlock was turned on",
                         unsafe=bool(held - expected))  # fmt: skip


def check_refusals(report, session, whose, refused):
    """All of them are sent at once, so each gets its line before this stops."""
    let = [f"refused: {whose} may not {what}" for what, answer in zip(refused, session.sql(*refused.values()), strict=True)
           if not report.check(f"refused: {whose} may not {what}", answer["status"] == 0 and sql_state(answer["error"]) == DENIED, about(answer))]  # fmt: skip
    if let:
        report.stop(let[0])


def check_submission(report, session, marker, user=None, other=None):
    """Test 3 of docs/tre-airlock.md. Every insert is rolled back, so nothing is submitted, but each counts for the budget.

    `other` is the second session that is to submit programs, that of `user`. What it may do is looked at in the same way before anything is
    submitted as either of them. The budget is one for all of them. Then nothing here may be skipped: a controller that is gone or drains at
    this moment is a failure, also when it is back a little later.

    Returns whether each session was asked for all its rights and for everything that must be refused. Only what comes after the last of
    these says so. Whether the answers were right is in the report.
    """
    controller = airlock_controller()
    drain = [entry.get("value") for entry in (controller or {}).get("env") or [] if entry["name"] == "AIRLOCK_DRAIN"]
    if other:
        report.check("the airlock is on and does not drain when both sessions are looked at", controller and drain == ["false"],
                     "the controller is told something else" if controller else "there is no controller")  # fmt: skip
    if not controller:
        if not other:
            report.skip("the session can submit to the airlock, and nothing else there", "the airlock is off")
        return False
    known = report.check("the controller is told once whether to drain", drain in (["true"], ["false"]), f"{len(drain)} times, or to do something else")

    submitters = {"the session": session}
    if other:
        submitters["the other session"] = other
        # What the tests below find is about this login, and what the first session has shown is about this database.
        wrong = [field for field, ok in (
            ("PGUSER", is_role_of(other.variable("PGUSER"), user) and other.variable("PGUSER") != session.variable("PGUSER")),
            ("PGHOST/PGPORT", other.database() == session.database()),
            ("PGDATABASE", other.variable("PGDATABASE") == session.variable("PGDATABASE") == "tre"),
        ) if not ok]
        report.check("the login of the other session is that of its user, on the same database", not wrong,
                     f"mismatched: {', '.join(wrong)}", unsafe=True)
    # First the rights of all of them: with one too many, some of what comes next would change something.
    for whose, each in submitters.items():
        check_rights_to_submit(report, each, whose)
    columns, values = "entrypoint, purpose, code", f"'psql', '{marker}, rolled back', 'SELECT 1'"
    insert = f"INSERT INTO airlock.submission ({columns}) VALUES ({values})"
    refused = {
        "read the submissions": "SELECT count(*) FROM airlock.submission",
        "read its own": "SELECT code FROM airlock.submission WHERE session_role = current_user",
        "change one": "UPDATE airlock.submission SET code = code WHERE false",
        "delete one": "DELETE FROM airlock.submission WHERE false",
        "lock the table": "LOCK TABLE airlock.submission IN ACCESS SHARE MODE",
        "read when the budget was set back": "SELECT last_value FROM airlock.budget_reset_at",
        "create a table in the schema": "CREATE TABLE airlock.tre_live_check (a int)",
        "become tre_submitter": "SET ROLE tre_submitter",
    }  # fmt: skip
    # With a right that the session should not have, these change the budget, and no rollback undoes that.
    of_the_budget = {
        "get the id back": f"{insert} RETURNING id",
        **{f"set {column}": f"INSERT INTO airlock.submission ({columns}, {column}) VALUES ({values}, {value})" for column, value in (
            ("id", "gen_random_uuid()"), ("session_role", "current_user"), ("submitted_at", "now()"))},
        "set the budget back": "SELECT airlock.reset_budget()",
    }  # fmt: skip
    may_use_the_budget = drain == ["false"]
    for more in (refused, *[of_the_budget] * may_use_the_budget):
        for whose, each in submitters.items():
            check_refusals(report, each, whose, more)

    if not may_use_the_budget:
        why = "the airlock drains, so nothing sets the budget back" if known else "whether the airlock drains is not known"
        for whose, what in itertools.product(submitters, of_the_budget):
            report.leave_unseen(f"refused: {whose} may not {what}", why)
        report.skip("the session inserts into airlock.submission", why)
        report.skip("the budget of submissions is used up, and is back within two minutes", why)
        return False
    use_up_the_budget(report, session, insert, f"INSERT INTO airlock.submission ({columns}) SELECT {values} FROM generate_series(1, {BUDGET})")
    return True


def use_up_the_budget(report, session, insert, use_up):
    """What a session may do, as one of them: the budget is that of all sessions together."""
    outcome, answer = try_to_submit(session, insert)
    works = outcome == INSERTED
    if outcome == SPENT:
        report.skip("the first insert works", "inconclusive: the budget was used up before this check, which now waits for it")
        works, said = until_the_budget_is_back(session, insert, time.monotonic())
    else:
        said = about(answer)
    if not report.check("the session inserts into airlock.submission", works, said):
        return
    for _ in range(3):  # It can be set back between the two.
        undone, batch = try_to_submit(session, use_up)
        began = time.monotonic()
        outcome, answer = try_to_submit(session, insert)
        if not undone or outcome != INSERTED:
            break
    if not report.check("after the budget is used up with undone inserts, the next one fails", undone and outcome == SPENT, f"{about(batch)}, then {about(answer)}"):
        return
    works, said = until_the_budget_is_back(session, insert, began)
    report.check(f"and it works again within two minutes ({time.monotonic() - began:.0f} s)", works, said)


def check_password(report, session, user, other=None):
    """The password goes through stdin and memory only. The statement that issued the role, in the same files, is the control."""
    password, role = session.variable("PGPASSWORD"), session.variable("PGUSER")
    passwords = [password]
    if other is not None:
        other_password = other.variable("PGPASSWORD")
        if len(other_password) < 16:
            raise CannotCheck("the other session has no password to look for")
        passwords.append(other_password)
    if len(password) < 16:
        raise CannotCheck("the session has no password to look for")
    since = min(session.created, other.created) - ROLE_BEFORE_POD if other is not None else session.created - ROLE_BEFORE_POD
    with report.trying("the password is in no audit file"):
        files, (issued, *leaked_counts) = audit_search([f'ALTER ROLE "{role}" WITH LOGIN', *passwords], since)
        leaked = sum(leaked_counts)
        report.check(f"the audit files searched ({files}) have the statement that issued the role", issued,
                     "not there; were files moved to the evidence store?")  # fmt: skip
        report.check("the password is in no audit file", issued and not leaked,
                     f"it is in {leaked}" if leaked else "the statement that could show it was not searched")  # fmt: skip

    logs, none, failed, partial, others, by_role = {}, {}, {}, {}, 0, collections.Counter()
    hub_log = ""
    # Asked again: a pod may have restarted since the start of this script.
    for pod in [pod for namespace in POLICIES for pod in get("pods", "-n", namespace)]:
        if has_labels(pod, SESSION_LABELS) and pod["metadata"]["name"] != session.name:
            others += 1
            continue
        read = pod_logs(pod)
        for all_pods, one in zip((logs, none, failed, partial), read, strict=True):
            all_pods |= one
        labels = pod["metadata"].get("labels") or {}
        by_role[labels.get("component") or labels.get("app")] += sum(map(len, read[0].values()))
        if has_labels(pod, HUB):
            hub_log += "\n".join(read[0].values())
    report.check("every container log that the kubelet has could be read", logs and not failed, failed or "no log")
    silent = [name for name in ("hub", "proxy", "tre-gate", "singleuser-server") if not by_role[name]]
    report.check("the hub, the proxy, the gate and the session have a log", not silent, f"nothing from {silent}")
    found = [name for name, text in (partial | logs).items() if any(secret in text for secret in passwords)]
    report.check(f"the password is in no log of {', '.join(sorted(logs)) or 'any container'}", bool(logs) and not found, found)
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

    def write_and_read():
        session.run(WORKSPACE, file | {"do": "write"})
        report.check("a file in the workspace is there for the next process", session.run(WORKSPACE, file | {"do": "read"}) == marker)

    def remove():
        report.check("the file is gone again", session.run(WORKSPACE, file | {"do": "remove"}) is None)

    with_cleanup(write_and_read, remove)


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
    result = {}  # Its server process as soon as that is known, and at the end the error and the seconds.

    def run_statement():
        session.run(SLOW, given | {"do": "start"})
        deadline = time.monotonic() + latest + 120
        while "seconds" not in result and time.monotonic() < deadline:
            time.sleep(min(30, limit))
            # One lost connection to the cluster in half an hour is no result.
            with contextlib.suppress(CannotCheck, subprocess.TimeoutExpired):
                result.update(session.run(SLOW, given | {"do": "look"}) or {})

    def end_statement():
        by_itself = f"it ends by itself within {(given['lifetime'] + given['keep']) // 60 + 1} minutes of the start"
        problem = attempt(stop_worker)
        report.check("the process of the statement and its file are gone", not problem, f"{problem}; {by_itself}")
        problem = attempt(see_it_gone)
        report.check("the server does not run the statement any more", not problem, f"could not verify it: {problem}; {by_itself}")

    def stop_worker():
        answer = session.run(SLOW, given | {"do": "stop"})
        if answer["pid"]:
            result["pid"] = answer["pid"]
        if answer["left"]:
            raise CannotCheck(f"processes {answer['left']} of the session are still there")

    def see_it_gone():
        """In the server, because a client that is gone does not end a statement there."""
        (serving, unreadable), pid = server_processes(role), result.get("pid")
        if pid in serving:
            raise CannotCheck(f"process {pid} of the server still serves this role")
        if pid in unreadable:
            raise CannotCheck(f"process {pid} of the server is there and cannot be read")
        if not pid and serving:
            raise CannotCheck("the server serves this role, and which process ran the statement is not known")
        if not pid and unreadable:
            raise CannotCheck(f"processes {sorted(unreadable)} cannot be read, and which process ran the statement is not known")

    # The start is part of the work: also one whose answer got lost may have started it.
    with_cleanup(run_statement, end_statement)
    if "seconds" not in result:
        report.check("the hub cancels a statement past the limit", False, f"it still ran after {latest + 90} s")
        return
    # "due to user request" is a cancel by someone else, "due to statement timeout" the session's own.
    report.check("the hub cancels a statement past the limit", sql_state(result["error"]) == CANCELED
                 and "user request" in result["error"], result)  # fmt: skip
    report.check(f"it does so between {limit} s and {latest} s (after {result['seconds']:.0f} s)", limit <= result["seconds"] <= latest)
    log = kubectl("logs", "-n", "tre", "deployment/hub", "--since=10m").stdout
    line = rf"TRE statement cancelled, .*: role={role} pid={result['pid']}$"
    report.check("the hub log has the line for this statement", result["pid"].isdigit() and re.search(line, log, re.MULTILINE),
                 f"no line in 10 minutes like {line!r}")  # fmt: skip


def before_the_airlock(report, session, args, pods, page):
    """(the airlock, the sessions of both people, the people on the page or None) for the tests of docs/tre-airlock.md that run programs, or None when they may not begin.

    `page` is its host. Nothing is changed before this.
    """
    import live_airlock  # It needs what is above, which is __main__ here.
    import live_page

    with report.section("The state before anything is changed"):
        pod = find_session(pods, args.airlock)
        if not report.check("the other user has a running session too", session and pod, f"start one as {args.airlock}, and run this again"):
            return None
        if not report.check("the airlock is on", airlock_controller()):
            return None
        other = Session(pod)
        report.secrets.add(other.variable("PGPASSWORD"))
        airlock, sessions, people = live_airlock.Airlock(), {args.user: session, args.airlock: other}, None
        if not live_airlock.check_state(report, airlock, sessions, args.turn_off, bool(args.page)):
            return None
        if args.page:
            cookies = live_page.cookies_in(args.page)
            report.secrets.update(cookies.values())
            people = live_page.People(page, args.host, cookies, args.user, args.airlock)
            if not people.check_logins(report, airlock):
                return None
        return airlock, sessions, people
    return None


def still_ready(report, prepared):
    """Before the first check that uses up something that others share."""
    if prepared:
        import live_airlock

        airlock, sessions, _ = prepared
        live_airlock.still_ready(report, airlock, sessions)


def run_airlock(report, args, looked_at, airlock, sessions, people):
    """They come last: one of them ends the connections of every session. And only when all before them is as it should be.

    `looked_at`: whether `check_submission` came to its end with both sessions. That something was not asked is no failure by itself.
    """
    import live_airlock

    if not looked_at:
        report.check("what both sessions may do was looked at before a program is submitted", False)
    if report.failures:
        report.skip("the tests of --airlock that run programs", "a check before them failed, so nothing is submitted")
        return
    with report.section("The airlock runs programs"):
        live_airlock.check_airlock(report, airlock, sessions, args.host, args.turn_off, people, args.restore)


def attempt(step):
    """Take a step of a cleanup, up to three times, as a connection to the cluster can be lost. Returns why it failed."""
    for pause in (2, 5, None):
        try:
            return step()
        except Exception as error:  # noqa: BLE001
            if pause is None:
                return f"{type(error).__name__}: {error}"
            time.sleep(pause)


# ----------------------------------------------------------------------- main()


class Signalled(SystemExit):
    """One of SIGNALS came. `main` says what was found until then."""

    def __init__(self, number):
        super().__init__(128 + number)
        self.number = number


def exit_on_signals():
    """End as after an error, with what the script started cleaned up. A second signal does not disturb that."""
    def stop(number, _):
        for each in SIGNALS:
            signal.signal(each, signal.SIG_IGN)
        raise Signalled(number)

    for each in SIGNALS:
        if signal.getsignal(each) != signal.SIG_IGN:  # As nohup leaves SIGHUP.
            signal.signal(each, stop)


def main(unblock=None):
    report, args, is_on, ended, number = Report(), None, True, "", 0
    before = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS) if unblock is None else unblock
    try:
        try:
            try:
                signal.pthread_sigmask(signal.SIG_SETMASK, before)
                parser = argparse.ArgumentParser(description=__doc__.split("\n")[0], epilog="The cluster is the one of KUBECONFIG.")
                parser.add_argument("host", help="public host of the TRE hub")
                parser.add_argument("user", help="name of a user whose session runs now")
                parser.add_argument("--slow", action="store_true", help="also wait for the hub to cancel a statement past the limit (half an hour)")
                parser.add_argument("--airlock", metavar="OTHER", help="also run programs in the airlock, as USER and as this other user, whose session runs"
                                    " too. This deletes pods of the airlock, drains a node of one run and RESTARTS THE TRE DATABASE, which ends all sessions, also theirs. Nobody else may work then, and the"
                                    " data must be synthetic. It uses 9 of the 10 exports that USER has in 24 hours, and 9 of those of OTHER")  # fmt: skip
                parser.add_argument("--page", metavar="FOLDER", type=pathlib.Path, help="with --airlock: also read, approve, download, withdraw and reject exports on the page of the airlock, only those of these tests. FOLDER has the files"
                                    " requester, reviewer and reviewer2, each with the value of the cookie __Host-service-tre-airlock of a browser in which USER, OTHER and"
                                    " a second reviewer are logged in on the page. It waits several times, each time for a certain part of an hour or for the next one and for up to an hour, and asks you to log the second reviewer out, for which it waits up to an hour too. It uses all 10 exports of USER")  # fmt: skip
                parser.add_argument("--turn-off", action="store_true", help="with --airlock: also watch you turn the airlock off during a run, and on again. Only on an installation"
                                    " of its own whose state is synthetic and disposable. You start the session of OTHER again and do four syncs, a restart and a backup, when the script says so. It uses all 10 exports of OTHER, and"
                                    " with --page one of them stays approved, unless --restore voids it")  # fmt: skip
                parser.add_argument("--restore", action="store_true", help="with --page: also watch you restore the newest backup of the airlock's records. Only on an installation of its own whose"
                                    " state is synthetic and disposable: THIS VOIDS EVERY APPROVAL. You do each step, when the script says so")  # fmt: skip
                args = parser.parse_args()
                if (args.turn_off or args.page) and not args.airlock or args.airlock == args.user:
                    parser.error("--airlock needs another user than USER, and --page and --turn-off need --airlock")
                if args.restore and not args.page:
                    parser.error("--restore needs --page, because it is about an approval")
                if not shutil.which("kubectl"):
                    parser.exit(2, "kubectl is not installed\n")
                try:
                    config = json.loads(get("configmap", "tre-hub", "-n", "tre")["data"]["config.json"])
                    pods = get("pods", "-A")
                except (CannotCheck, subprocess.TimeoutExpired) as error:
                    parser.exit(2, f"No TRE hub to check in this cluster (is KUBECONFIG right?): {error}\n")
                if config["domain"] != args.host:
                    parser.exit(2, f"The TRE hub of this cluster is at {config['domain']}, not at {args.host}\n")

                marker = f"tre-live-check-{secrets.token_hex(8)}"
                pod, session = find_session(pods, args.user), None
                report.check("the user has a running session", pod, f"start one: log in at https://{args.host}/ as {args.user},"
                             " wait for the desktop, and run this again")  # fmt: skip
                if pod:
                    with report.trying("the session pod has what the checks need"):
                        session = Session(pod)
                        report.secrets |= {session.env["PGPASSWORD"]} if session.env.get("PGPASSWORD") else set()

                page = (config.get("airlock") or {}).get("domain")
                is_on = is_the_airlock_on(report, page)
                prepared = before_the_airlock(report, session, args, pods, page) if args.airlock else None
                if args.airlock and not prepared:
                    ended = "Nothing was changed, and no other check ran: the state is not the one that the tests of --airlock need. The failed checks above say why."
                else:
                    run_checks(report, args, session, prepared, config, pods, marker, page)
            except Unsafe:
                ended = "The checks end here."
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
        except Signalled as end:
            ended, number = "The checks end here: they were stopped.", end.number
        return conclude(report, args, is_on, ended, number)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


def is_the_airlock_on(report, page):
    """Whether there is an airlock to check. Its controller runs only while it is on, and only then the hub has the host of its page.

    When they disagree something is wrong, and what the airlock needs is asked for all the same.
    """
    what, is_on = "the hub has a page of the airlock when the controller of the airlock is there, and only then", True
    with report.trying(what):
        controller = airlock_controller()
        is_on = bool(controller or page)
        report.check(what, bool(controller) == bool(page), "there is no page in the configuration of the hub" if controller else "there is no controller")
    return is_on


DISPOSABLE = "only on an installation of its own whose state is synthetic and disposable"


def conclude(report, args, is_on, ended="", number=0):
    """What the options left out, the result, and the exit status. Every run that began gets here, and only here, whatever ended it.

    `ended`: why the checks did not come to their end, or nothing. `number`: of the signal that ended them. docs/tre-hub.md, "Check a deployment", has the same table.
    """
    if not number and (pending := signal.sigpending() & set(SIGNALS)):
        ended, number = "The checks end here: they were stopped.", signal.sigwait(pending)
    if not ended:
        active = [each for each in SIGNALS if signal.getsignal(each) != signal.SIG_IGN]
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        try:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, active)
            print("\nLeft to do by hand")
            if not args.slow:
                report.skip("a statement past the limit is cancelled (docs/tre-hub.md, test 6)", "run with --slow")
            if is_on and not args.airlock:
                report.leave_unseen("what a run and its logs may show and reach (docs/tre-airlock.md, tests 2, 4 to 8 and 14 to 17)", "run with --airlock and --page")
            if is_on and not args.page:
                report.leave_unseen("what three people see and may do on the page of the airlock (docs/tre-airlock.md, tests 1 and 9 to 13)", "run with --airlock and --page")
            if is_on and not args.restore:
                report.leave_unseen("the newest backup restored, and no old approval good after it (docs/tre-airlock.md, test 18)", f"run with --airlock, --page and --restore, {DISPOSABLE}")
            if is_on and not args.turn_off:
                report.leave_unseen("the airlock turned off during a run, and on again (docs/tre-airlock.md, test 19)", f"run with --airlock and --turn-off, {DISPOSABLE}")
            for where, what in MANUAL:
                report.leave(what, where)
            status = report.finish()
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            if not (pending := signal.sigpending() & set(SIGNALS)):
                return status
            ended, number = "The checks end here: they were stopped.", signal.sigwait(pending)
        except Signalled as end:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            ended, number = "The checks end here: they were stopped.", end.number
        except BaseException:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            raise
    print(f"\n{ended}")
    # A signal is no failed check by itself, and neither is an end for which nobody gave a reason.
    if number or not report.failures:
        report.check("the checks ran to their end", False)
    return report.finish(number)


def run_checks(report, args, session, prepared, config, pods, marker, page):
    """All of them, in their order. Ends early with Unsafe, or with a signal."""
    limits, looked_at = config["session"]["database"], []

    def test_3():
        still_ready(report, prepared)
        looked_at.append(check_submission(report, session, marker, args.airlock, prepared[1][args.airlock] if prepared else None))

    with report.section("Gate and login (test 1)"):
        check_gate(report, args.host, args.user)
    if page:
        with report.section("The page of the airlock (test 20 of docs/tre-airlock.md)"):
            check_page(report, page, args.host, prepared[2] if prepared else None)
    with report.section("Network policies and images"):
        check_deployment(report, pods, config)
    with report.section("Log pipeline"):
        check_log_pipeline(report, pods)
    needs_session = {
        "Network from inside the session (tests 2 and 3)": lambda: check_network(report, session, args.host, pods),
        "Credentials, stream and routes (tests 3, 4 and 5)": lambda: check_inside(report, session, marker),
        "Database (test 6)": lambda: check_database(report, session, args.user, limits, marker),
        "Submission to the airlock (test 3 of docs/tre-airlock.md)": test_3,
        "The password in the logs (test 6)": lambda: check_password(report, session, args.user, prepared[1][args.airlock] if prepared else None),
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

    if prepared:
        run_airlock(report, args, looked_at == [True], *prepared)


if __name__ == "__main__":
    # live_airlock.py imports this file by its name. It has to get this one, or an exception of one would be none of the other.
    sys.modules["live_check"] = sys.modules["__main__"]
    before = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    exit_on_signals()
    sys.exit(main(unblock=before))
