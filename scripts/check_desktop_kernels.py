#!/usr/bin/env python3
"""Check a pinned SciDesktop image with the Hub's mounted Jupyter policies."""

import argparse
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

import yaml


ROOT = Path(__file__).resolve().parents[1]
IMAGE = re.compile(r"ghcr\.io/scigetorg/([a-z0-9_-]+desktop)(?::[\w.-]+)?@sha256:[0-9a-f]{64}", re.ASCII)
POLICIES = {
    "jupyter-disable-download-ui": ("jupyter_server_config.py", "sciget_download_policy.py", "page_config.json"),
    "jupyter-activity-keepalive": ("jupyter_server_config.py", "sciget_keepalive.py", "keepalive.json"),
}


def render_policies(work):
    manifests = subprocess.check_output([
        "helm", "template", "jupyter", str(ROOT / "charts/jupyter"),
        "--set", "disableDownloadUI.enabled=true,disableDownloadUI.blockFileRoutes=true,activityKeepalive.enabled=true",
        "--show-only", "templates/disable-download-ui.yml",
        "--show-only", "templates/activity-keepalive.yml",
    ])
    configs = {doc["metadata"]["name"]: doc["data"] for doc in yaml.safe_load_all(manifests)}
    for name, filenames in POLICIES.items():
        destination = work / name
        destination.mkdir()
        for filename in filenames:
            (destination / filename).write_text(configs[name][filename], encoding="utf-8")


def run(image, memory_gb=8):
    match = IMAGE.fullmatch(image)
    if not match:
        raise ValueError("Expected a ghcr.io/scigetorg/*desktop image pinned with @sha256:<digest>")
    if memory_gb not in (8, 16):
        raise ValueError("Select the 8 GB release check or the 16 GB diagnostic run")
    limit = memory_gb * 1_000_000_000
    name = "sciget-kernels-" + uuid.uuid4().hex
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        render_policies(work)
        download = "/etc/sciget/jupyter-download-policy"
        activity = "/etc/sciget/jupyter-activity-keepalive"
        files = work / "jupyter-disable-download-ui"
        mounts = {
            files: download,
            files / "page_config.json": "/etc/jupyter/labconfig/page_config.d/sciget-download.json",
            work / "jupyter-activity-keepalive": activity,
        }
        kernels = ["python3"]
        if match[1] == "omopdesktop":
            kernels.append("omop")
            mounts[ROOT / "examples/omop-vre/workshop/Longitudinal exercises.ipynb"] = "/tmp/longitudinal.ipynb"
        # A fresh runner may spend much longer fetching the image than
        # exercising it. A cached digest also works entirely offline.
        cached = subprocess.run(["docker", "image", "inspect", image], timeout=30,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if cached.returncode:
            subprocess.run(["docker", "pull", "--quiet", image], check=True, timeout=1800)
        command = [
            "docker", "run", "--pull=never", "--rm", "-i", "--name", name, "--network", "none",
            "--no-healthcheck", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user", "1000:100", "--cpus=4", "--pids-limit=640", "--shm-size=1g",
            f"--memory={limit}", f"--memory-swap={limit}",
            "--env", f"JUPYTER_CONFIG_PATH={activity}:{download}",
            "--env", "SCIDESKTOP_DISABLE_DOWNLOADS=true", "--env", "NEURODESKTOP_DISABLE_DOWNLOADS=true",
        ]
        for source, destination in mounts.items():
            command.extend(["--mount", f"type=bind,src={source},dst={destination},readonly"])
        command.extend(["--entrypoint", "/opt/conda/bin/python", image, "-u", "-", str(limit), *kernels])
        # Transfer just the probe. No real home, Hub, browser state or Docker socket.
        with Path(__file__).with_name("desktop_kernel_probe.py").open("rb") as source:
            try:
                subprocess.run(command, stdin=source, timeout=600, check=True)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                subprocess.run(["docker", "stop", "--time", "5", name], timeout=30, check=False)
                raise


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--image", required=True, help="Immutable SciDesktop image reference")
    cli.add_argument("--memory-gb", choices=(8, 16), type=int, default=8,
                     help="Use 8 GB for releases, 16 GB only for comparing a larger limit")
    args = cli.parse_args()
    try:
        run(args.image, args.memory_gb)
    except ValueError as error:
        cli.error(str(error))
