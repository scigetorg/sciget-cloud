"""Run only inside check_desktop_kernels.py's disposable, network-isolated container."""

import asyncio
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
from urllib import error, request
from uuid import uuid4

from jupyter_server.services.kernels.connection.base import (
    deserialize_msg_from_ws_v1,
    serialize_msg_to_ws_v1,
)
from tornado.httpclient import HTTPRequest
from tornado.websocket import websocket_connect


CGROUP = Path("/sys/fs/cgroup")
URL = "http://127.0.0.1:8888/user/trainee/"
SCOPE = "access:servers!server=trainee/"
HEADERS = {"Authorization": "token " + secrets.token_hex(32), "Content-Type": "application/json"}


class TestHub(BaseHTTPRequestHandler):
    """The real single-user server asks a loopback Hub for version, identity and activity."""

    def do_GET(self):
        if self.path.rstrip("/") == "/hub/api":
            data = {"version": "5.5.5"}
        elif self.path == "/hub/api/user" and self.headers.get("Authorization") == HEADERS["Authorization"]:
            data = {"kind": "user", "name": "trainee", "admin": False, "groups": [], "roles": [], "scopes": [SCOPE]}
        else:
            self.send_error(403)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-JupyterHub-Version", "5.5.5")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_POST(self):
        if self.path != "/hub/api/users/trainee/activity":
            self.send_error(404)
            return
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


def api(path, body=None, method=None):
    data = None if body is None else json.dumps(body).encode()
    req = request.Request(URL + path, headers=HEADERS, data=data, method=method)
    with request.urlopen(req, timeout=30) as response:
        return json.loads(response.read() or b"null")


def wait_for_server(server):
    for _ in range(240):
        if server.poll() is not None:
            raise RuntimeError(f"Single-user server exited with {server.returncode}")
        try:
            return api("api/status")["started"]
        except error.HTTPError:
            raise
        except (error.URLError, ConnectionError):
            time.sleep(0.5)
    raise TimeoutError("Single-user server did not start")


def check_policy():
    for path in ("files/getting-started.ipynb", "nbconvert/html/getting-started.ipynb"):
        try:
            api(path)
        except error.HTTPError as exc:
            if exc.code == 403:
                continue
            raise
        raise RuntimeError(f"Expected download policy denial for {path}")


async def execute(kernel_id, kernel):
    """Open a new JupyterLab protocol connection, execute and wait for idle."""
    session = uuid4().hex
    endpoint = f"ws{URL[4:]}api/kernels/{kernel_id}/channels?session_id={session}"
    ws = await websocket_connect(HTTPRequest(endpoint, headers=HEADERS, connect_timeout=30),
                                 subprotocols=["v1.kernel.websocket.jupyter.org"])
    try:
        header = {
            "msg_id": uuid4().hex, "msg_type": "execute_request", "session": session,
            "username": "trainee", "date": datetime.now(timezone.utc).isoformat(), "version": "5.3",
        }
        code = "import psycopg\n6 * 7" if kernel == "omop" else "6 * 7"
        content = dict(code=code, silent=False, store_history=False, allow_stdin=False,
                       stop_on_error=True, user_expressions={})
        message = dict(header=header, parent_header={}, metadata={}, content=content)
        await ws.write_message(serialize_msg_to_ws_v1(message, "shell", lambda x: json.dumps(x).encode()), binary=True)
        result = reply = idle = False
        while not (result and reply and idle):
            raw = await ws.read_message()
            if raw is None:
                raise RuntimeError("Kernel disconnected")
            _, parts = deserialize_msg_from_ws_v1(raw)
            if json.loads(parts[1]).get("msg_id") != header["msg_id"]:
                continue
            kind = json.loads(parts[0])["msg_type"]
            payload = json.loads(parts[3])
            if kind == "execute_result":
                result = payload["data"]["text/plain"] == "42"
            elif kind == "execute_reply":
                if payload["status"] != "ok":
                    raise RuntimeError(f"{kernel} execution failed: {payload.get('ename')}")
                reply = True
            elif kind == "status" and payload["execution_state"] == "idle":
                idle = True
    finally:
        ws.close()


def memory_peak():
    return int((CGROUP / "memory.peak").read_text())


def server_anon(server):
    """Anonymous resident bytes, excluding shared libraries and file cache."""
    status = Path(f"/proc/{server.pid}/status").read_text()
    for line in status.splitlines():
        if line.startswith("RssAnon:"):
            return int(line.split()[1]) * 1024
    raise RuntimeError("No memory sample for the single-user server")


async def exercise(server, kernels):
    started = wait_for_server(server)
    check_policy()
    samples = []
    for kernel in kernels:
        source = Path("/tmp/longitudinal.ipynb" if kernel == "omop" else
                      "/etc/scidesktop/home-defaults/getting-started.ipynb")
        notebook = json.loads(source.read_bytes())
        if notebook["metadata"]["kernelspec"]["name"] != kernel:
            raise RuntimeError(f"Unexpected kernel selection in {source.name}")
        path = f"probe-{kernel}.ipynb"
        api("api/contents/" + path, {"type": "notebook", "format": "json", "content": notebook}, "PUT")
        for mode in ("notebook", "console"):
            item = api("api/sessions", {
                "type": mode, "path": path if mode == "notebook" else f"console-{kernel}",
                "name": "", "kernel": {"name": kernel},
            })
            kid = item["kernel"]["id"]
            for index in range(10):
                if index == 5:
                    api(f"api/kernels/{kid}/interrupt", {})
                    api(f"api/kernels/{kid}/restart", {})
                await asyncio.wait_for(execute(kid, kernel), timeout=45)
                samples.append(server_anon(server))
                # The failing configuration doubled the pending list on each
                # channel attachment. Bound the check well below the 8 GB cap.
                if memory_peak() > 2_000_000_000:
                    raise RuntimeError("Kernel startup exceeded the 2 GB smoke-test budget")
                if len(samples) > 10 and samples[-1] > samples[9] + 128 * 1024 * 1024:
                    raise RuntimeError("Server anonymous memory grew by over 128 MiB after warm-up")
            api("api/sessions/" + item["id"], method="DELETE")
            status = api("api/status")
            if status["started"] != started or status["kernels"] != 0:
                raise RuntimeError("Server changed or a test kernel remained running")
            print(f"{kernel} {mode}: 10 connections, restart, result 42 and idle. "
                  f"Server RssAnon {samples[-1]} bytes. Peak {memory_peak()} bytes.")
        api("api/contents/" + path, method="DELETE")
    check_policy()
    if int(dict(line.split() for line in (CGROUP / "memory.events").read_text().splitlines())["oom_kill"]):
        raise RuntimeError("A process was killed for lack of memory")


def main():
    limit, *kernels = sys.argv[1:]
    if limit not in ("8000000000", "16000000000") or (
        (CGROUP / "memory.max").read_text().strip() != limit
        or (CGROUP / "memory.swap.max").read_text().strip() != "0"
    ):
        raise RuntimeError("The probe requires its isolated cgroup v2 container without swap")
    if kernels not in (["python3"], ["python3", "omop"]):
        raise RuntimeError("Missing or unexpected kernel list")
    with ThreadingHTTPServer(("127.0.0.1", 0), TestHub) as hub:
        threading.Thread(target=hub.serve_forever, daemon=True).start()
        env = dict(os.environ, JUPYTERHUB_API_TOKEN=secrets.token_hex(32), JUPYTERHUB_USER="trainee",
                   JUPYTERHUB_API_URL=f"http://127.0.0.1:{hub.server_port}/hub/api",
                   JUPYTERHUB_CLIENT_ID="jupyterhub-user-trainee", JUPYTERHUB_BASE_URL="/",
                   JUPYTERHUB_SERVICE_PREFIX="/user/trainee/", JUPYTERHUB_SERVICE_URL=URL,
                   JUPYTERHUB_OAUTH_CALLBACK_URL="/user/trainee/oauth_callback",
                   JUPYTERHUB_OAUTH_ACCESS_SCOPES=json.dumps([SCOPE]))
        server = subprocess.Popen(["/usr/local/bin/start.sh", "start-singleuser.py"],
                                  env=env, stdin=subprocess.DEVNULL)
        try:
            asyncio.run(exercise(server, kernels))
        finally:
            print(f"Container peak {memory_peak()} bytes", flush=True)
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            hub.shutdown()


if __name__ == "__main__":
    main()
