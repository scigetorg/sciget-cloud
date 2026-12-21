from pathlib import Path
import shutil
import subprocess

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[3]
HELM = shutil.which("helm")
pytestmark = pytest.mark.skipif(HELM is None, reason="Helm is required")


def render_mounts(overrides=(), values_file=None):
    command = [
        HELM, "template", "mounts", str(ROOT / "charts/mounts"), "-n", "mounts",
        "--kube-version", "1.35.3", "--set-string",
        "cvmfs-csi.server=https://repo.example.test/cvmfs/@fqrn@",
    ]
    if values_file is not None:
        command.extend(["-f", str(values_file)])
    for value in overrides:
        command.extend(["--set", value])
    result = subprocess.run(command, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    items = []
    for document in yaml.safe_load_all(result.stdout):
        if document:
            items.extend(document["items"] if document["kind"] == "List" else [document])
    return {(item["kind"], item["metadata"]["name"]): item for item in items}


def test_lxcfs_disabled_by_default():
    assert ("DaemonSet", "lxcfs") not in render_mounts()


def test_lxcfs_daemonset_preserves_safety_invariants_and_node_selector(tmp_path):
    values_file = tmp_path / "lxcfs.yaml"
    values_file.write_text(yaml.safe_dump({
        "lxcfs": {
            "enabled": True,
            "nodeSelector": {
                "capi.stackhpc.com/node-group": "app-worker-200g",
            },
        }
    }))
    rendered = render_mounts(values_file=values_file)
    ds = rendered["DaemonSet", "lxcfs"]
    assert ds["spec"]["updateStrategy"] == {"type": "OnDelete"}
    pod = ds["spec"]["template"]["spec"]
    assert pod["automountServiceAccountToken"] is False
    assert pod["hostPID"] is True
    assert pod["priorityClassName"] == "system-node-critical"
    assert pod["nodeSelector"] == {"capi.stackhpc.com/node-group": "app-worker-200g"}

    container = pod["containers"][0]
    assert container["image"].startswith("ghcr.io/scigetorg/sciget-cloud/lxcfs:")
    assert "@sha256:" in container["image"]
    assert container["imagePullPolicy"] == "IfNotPresent"
    assert container["securityContext"]["privileged"] is True
    assert "command" not in container
    assert "livenessProbe" not in container

    env = {item["name"]: item["value"] for item in container["env"]}
    assert env["LXCFS_MOUNT_PATH"] == "/var/lib/neurocloud-lxcfs/mnt"

    probe = container["readinessProbe"]
    assert probe["timeoutSeconds"] == 5
    probe_script = probe["exec"]["command"][-1]
    assert "fuse.lxcfs" in probe_script
    for suffix in ("/proc/meminfo", "/proc/cpuinfo", "/proc/stat", "/sys/devices/system/cpu/online"):
        assert suffix in probe_script
    assert "^[0-9]+([-,][0-9]+)*$" in probe_script

    mounts = {m["name"]: m for m in container["volumeMounts"]}
    # HostPath mounts the stable parent directory, NOT the FUSE endpoint itself.
    assert mounts["lxcfs-root"]["mountPath"] == "/var/lib/neurocloud-lxcfs"
    assert mounts["lxcfs-root"]["mountPropagation"] == "Bidirectional"
    assert mounts["cgroup"]["mountPath"] == "/sys/fs/cgroup"
    assert mounts["cgroup"]["readOnly"] is True
    volumes = {v["name"]: v for v in pod["volumes"]}
    assert volumes["lxcfs-root"]["hostPath"] == {
        "path": "/var/lib/neurocloud-lxcfs",
        "type": "DirectoryOrCreate",
    }


def test_lxcfs_node_selector_matches_notebook_nodes():
    cfg = yaml.safe_load((ROOT / "examples/openstack-magnum/config.yaml").read_text())
    srv = yaml.safe_load((ROOT / "examples/openstack-magnum/server.yaml").read_text())
    assert cfg["lxcfs"]["nodeSelector"] == srv["jupyter"]["singleuserNodeSelector"]


@pytest.mark.parametrize(
    "bad_path",
    [
        "relative/path",
        "/var/lib/../lxcfs/mnt",
        "/var/lib/neurocloud-lxcfs/./mnt",
        "/var/lib//neurocloud-lxcfs/mnt",
        "/lxcfs",
        "/var/lib/bad path/mnt",
    ],
)
def test_lxcfs_rejects_unsafe_mount_paths(bad_path):
    result = subprocess.run(
        [
            HELM, "template", "mounts", str(ROOT / "charts/mounts"), "-n", "mounts",
            "--kube-version", "1.35.3", "--set-string",
            "cvmfs-csi.server=https://repo.example.test/cvmfs/@fqrn@",
            "--set", "lxcfs.enabled=true",
            "--set-string", f"lxcfs.mountPath={bad_path}",
        ],
        text=True, capture_output=True,
    )
    assert result.returncode != 0
    assert "lxcfs.mountPath" in result.stderr
