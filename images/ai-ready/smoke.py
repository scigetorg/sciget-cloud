#!/usr/bin/env python3
"""Check the stack through Jupyter's authenticated proxy, including a nested URL."""

import glob
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


BASE = os.environ.get("AI_READY_TEST_URL", "http://127.0.0.1:18888/user/ai-ready-smoke/")
ORIGIN = "{0.scheme}://{0.netloc}".format(urlsplit(BASE))
TOKEN = "ai-ready-smoke"


def run_kernel_check():
    """Run inside the container to verify a real notebook kernel's widgets and MLflow URI."""
    from jupyter_client import KernelManager

    env = None
    for cmdline_path in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            cmdline = [arg for arg in Path(cmdline_path).read_bytes().split(b"\0") if arg]
        except OSError:
            continue
        if b"--config=/opt/ai-ready/jupyter_server_config.py" in cmdline:
            raw = Path(cmdline_path).with_name("environ").read_bytes()
            env = dict(
                item.decode().split("=", 1)
                for item in raw.split(b"\0")
                if b"=" in item
            )
            break
    assert env is not None, "JupyterLab server process not found"

    expected_uri = BASE.rstrip("/") + "/mlflow"
    km = KernelManager(kernel_name="python3")
    km.start_kernel(env=env)
    kc = km.client()
    kc.start_channels()
    try:
        kc.wait_for_ready(timeout=30)
        code = f"""
import io, os, tempfile, warnings
from contextlib import redirect_stdout
from tqdm import TqdmWarning

with warnings.catch_warnings():
    warnings.simplefilter("error", TqdmWarning)
    import ipywidgets
    import tqdm.auto
    import tqdm.notebook
    import shap
    import stmol

assert tqdm.notebook.IProgress is not None
prog = tqdm.notebook.IProgress(min=0, max=10)
assert prog._model_module_version.startswith("2."), prog._model_module_version

import mlflow
expected_uri = {expected_uri!r}
assert mlflow.get_tracking_uri() == expected_uri, mlflow.get_tracking_uri()

buf = io.StringIO()
mlflow.set_experiment("neurocloud-kernel-smoke")
with redirect_stdout(buf):
    with mlflow.start_run() as run:
        mlflow.log_param("check", "ok")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("hello-mlflow")
            tmp_path = f.name
        try:
            mlflow.log_artifact(tmp_path, artifact_path="smoke")
        finally:
            os.unlink(tmp_path)

printed = buf.getvalue()
assert expected_uri in printed, printed
assert "127.0.0.1:5000" not in printed, printed

downloaded = mlflow.artifacts.download_artifacts(
    run_id=run.info.run_id,
    artifact_path="smoke/" + os.path.basename(tmp_path),
)
assert open(downloaded).read() == "hello-mlflow"
print("KERNEL_CHECK_OK")
"""
        msg_id = kc.execute(code)
        outputs = []
        while True:
            msg = kc.get_iopub_msg(timeout=60)
            if msg["parent_header"].get("msg_id") != msg_id:
                continue
            mtype = msg["msg_type"]
            content = msg["content"]
            if mtype == "stream":
                outputs.append((content["name"], content["text"]))
            elif mtype == "error":
                raise RuntimeError(
                    f"Kernel error: {content['ename']}: {content['evalue']}\n"
                    + "\n".join(content["traceback"])
                )
            elif mtype == "status" and content["execution_state"] == "idle":
                break
        assert any("KERNEL_CHECK_OK" in text for _, text in outputs), outputs
        assert not any("TqdmWarning" in text for _, text in outputs), outputs
        print("Notebook kernel ipywidgets/tqdm and public MLflow tracking URI: OK", flush=True)
    finally:
        kc.stop_channels()
        km.shutdown_kernel(now=True)


if "--kernel-check" in sys.argv[1:]:
    run_kernel_check()
    sys.exit(0)

# Reach the session under a non-loopback hostname when AI_READY_TEST_URL uses
# .test, because MLflow treats loopback origins more leniently.
_getaddrinfo = socket.getaddrinfo
socket.getaddrinfo = lambda host, *args, **kwargs: _getaddrinfo(
    "127.0.0.1" if isinstance(host, str) and host.endswith(".test") else host, *args, **kwargs
)


def request(path, data=None, authenticated=True, method=None, backend_token=None, origin=None):
    headers = {"Authorization": f"token {TOKEN}"} if authenticated else {}
    if origin:
        headers["Origin"] = origin
    if backend_token:
        headers["Authorization"] = f"Bearer {backend_token}"
        path += ("&" if "?" in path else "?") + f"token={TOKEN}"
    if data is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    with urlopen(Request(BASE + path, data=data, headers=headers, method=method), timeout=60) as response:
        return response.status, response.read(), response.url


def wait_for(path):
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            status, body, url = request(path)
            assert status == 200, (path, status)
            return body
        except (HTTPError, OSError):
            time.sleep(2)
    raise RuntimeError(f"Timed out waiting for {path}")


wait_for("api/status")
_, dashboard, dashboard_url = request("")
assert dashboard_url == BASE + "ai-ready/", dashboard_url
base_path = urlsplit(BASE).path.encode()
assert set(re.findall(rb'href="([^"]+)" target="_blank"', dashboard)) == {
    base_path + path for path in (b"lab", b"airflow/", b"mlflow/")
}, dashboard_url
print("Dashboard opens all three tools in new tabs: OK", flush=True)

_, body, _ = request("jupyterlab-app-launcher", {"method": "init_launcher"})
tiles = [tile for tile in json.loads(body) if tile.get("catalog") == "AI Ready"]
assert len(tiles) == 4, [tile["title"] for tile in tiles]
assert {tile["title"]: tile["source"] for tile in tiles} == {
    title: urlsplit(BASE).path + path
    for title, path in (
        ("Workshop dashboard", "ai-ready/"), ("JupyterLab", "lab"),
        ("Airflow", "airflow/"), ("MLflow", "mlflow/"),
    )
}
for tile in tiles:
    assert "<svg" in tile["icon"] and "%" not in tile["icon"], tile["title"]
    assert tile["args"]["createNewWindow"], tile["title"]
print("JupyterLab Launcher has four AI Ready icons and per-user links: OK", flush=True)

_, body, _ = request("lab/extensions/@jupyter-widgets/jupyterlab-manager/package.json")
widget_ext = json.loads(body)
assert widget_ext["name"] == "@jupyter-widgets/jupyterlab-manager", widget_ext
assert widget_ext["version"].startswith("5."), widget_ext["version"]
print("JupyterLab widgets manager extension (ipywidgets 8): OK", flush=True)

for path in ("api/status", "ai-ready/", "lab", "airflow/", "mlflow/"):
    body = wait_for(path)
    assert body, path
    print(f"Authenticated {path}: OK", flush=True)
    try:
        status, body, url = request(path, authenticated=False)
        assert "/login" in url, (path, status, url)
    except HTTPError as error:
        assert error.code in (401, 403), (path, error.code)
    print(f"Unauthenticated {path}: denied", flush=True)

experiment = "neurocloud-smoke"
try:
    _, body, _ = request("mlflow/api/2.0/mlflow/experiments/create", {"name": experiment})
    print("MLflow experiment created:", json.loads(body)["experiment_id"], flush=True)
except HTTPError as error:
    # The same check runs after restart to prove that Postgres retained the data.
    assert error.code == 400 and b"RESOURCE_ALREADY_EXISTS" in error.read()
_, body, _ = request("mlflow/api/2.0/mlflow/experiments/get-by-name?experiment_name=" + experiment)
found_experiment = json.loads(body)["experiment"]
assert found_experiment["name"] == experiment
experiment_id = found_experiment["experiment_id"]

# Browser POST requests (such as listing runs and writing tags) send Origin.
# MLflow must accept the session's public origin and reject any other origin.
request("mlflow/api/2.0/mlflow/runs/search", {"experiment_ids": [experiment_id]}, origin=ORIGIN)
request("mlflow/api/2.0/mlflow/experiments/set-experiment-tag",
        {"experiment_id": experiment_id, "key": "smoke", "value": "1"}, origin=ORIGIN)
try:
    request("mlflow/api/2.0/mlflow/runs/search", {"experiment_ids": [experiment_id]},
            origin="https://elsewhere.example.org")
    raise AssertionError("MLflow accepted a browser POST from another origin")
except HTTPError as error:
    assert error.code == 403, f"expected 403 for foreign origin, got {error.code}"
print("MLflow browser Origin enforcement: OK", flush=True)

_, body, _ = request("api/contents/notebooks")
assert any(item["name"].endswith(".ipynb") for item in json.loads(body)["content"])
print("MLflow persistence and workshop notebooks: OK", flush=True)

# Run a real workshop DAG through the same proxy used by the browser. This
# checks the scheduler, task execution API, dependencies, and MLflow together.
_, body, _ = request("airflow/auth/token")
airflow_token = json.loads(body)["access_token"]
dag_path = "airflow/api/v2/dags/pathogenicity_training"
deadline = time.monotonic() + 300
while time.monotonic() < deadline:
    try:
        request(dag_path, {"is_paused": False}, method="PATCH", backend_token=airflow_token)
        break
    except HTTPError as error:
        if error.code != 404:
            raise
        time.sleep(2)
else:
    raise RuntimeError("Workshop DAG was not registered")
run_id = "neurocloud-smoke-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
request(dag_path + "/dagRuns", {"dag_run_id": run_id, "logical_date": None},
        backend_token=airflow_token)
while time.monotonic() < deadline:
    _, body, _ = request(dag_path + "/dagRuns/" + run_id, backend_token=airflow_token)
    state = json.loads(body)["state"]
    if state == "success":
        print("Workshop training DAG and MLflow integration: OK", flush=True)
        break
    if state == "failed":
        raise RuntimeError("Workshop training DAG failed")
    time.sleep(2)
else:
    raise RuntimeError("Workshop training DAG did not finish within 300 seconds")
