"""KubeSpawner that builds the sealed two-container session pod."""

import asyncio
import ipaddress
import socket

from kubernetes_asyncio.client.models import V1EnvVar, V1PodSpec
from kubespawner import KubeSpawner
from traitlets import default

SESSION_PORT = 80
X11_DIR = "/tmp/.X11-unix"
UPSTREAM_ACCESS_LABEL = "hub.jupyter.org/network-access-"


class SecretEnvVar(V1EnvVar):
    """KubeSpawner logs the whole pod when the API refuses it; hide the value there."""

    def to_dict(self, *args, **kwargs):
        return {"name": self.name, "value": "[redacted]"}


def _locked_down(uid, gid, **extra):
    return {
        "runAsUser": uid,
        "runAsGroup": gid,
        "runAsNonRoot": uid != 0,
        "privileged": False,
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
        **extra,
    }


def session_pod_spec(placement, settings, base_url, database, claim_name, max_age_seconds):
    """Return the complete spec of a session pod.

    Only scheduling is taken from `placement`, the spec KubeSpawner built.
    Everything else is written here, so neither a KubeSpawner setting nor the
    options a user sends with a start request can change a session.
    """
    session = settings["session"]
    gateway = {
        "name": "gateway",
        "image": settings["image"],
        "imagePullPolicy": "IfNotPresent",
        # args, not command: the image's entrypoint is its init process.
        "args": ["/opt/tre/gateway.sh"],
        "restartPolicy": "Always",
        "env": [{"name": "TRE_BASE_URL", "value": base_url}],
        "ports": [{"name": "stream", "containerPort": SESSION_PORT, "protocol": "TCP"}],
        "startupProbe": {
            "tcpSocket": {"port": SESSION_PORT},
            "periodSeconds": 2,
            "failureThreshold": 60,
        },
        "readinessProbe": {"tcpSocket": {"port": SESSION_PORT}, "periodSeconds": 10},
        "resources": session["gateway"]["resources"],
        "securityContext": _locked_down(
            0,
            0,
            readOnlyRootFilesystem=True,
            capabilities={"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]},
        ),
        "volumeMounts": [
            {"name": "x11", "mountPath": X11_DIR},
            {"name": "gateway-run", "mountPath": "/run/tre"},
            {"name": "gateway-tmp", "mountPath": "/tmp"},
        ],
    }
    desktop = {
        "name": "desktop",
        "image": settings["image"],
        "imagePullPolicy": "IfNotPresent",
        "args": ["/opt/tre/session.sh"],
        "env": [
            {"name": "PGHOST", "value": database["host"]},
            {"name": "PGPORT", "value": str(database["port"])},
            {"name": "PGDATABASE", "value": database["name"]},
            {"name": "PGUSER", "value": database["user"]},
            {"name": "PGSSLMODE", "value": "require"},
            {"name": "PGCHANNELBINDING", "value": "require"},
            SecretEnvVar(name="PGPASSWORD", value=database["password"]),
        ],
        "resources": session["desktop"]["resources"],
        "securityContext": _locked_down(1000, 100),
        "volumeMounts": [
            {"name": "x11", "mountPath": X11_DIR, "readOnly": True},
            {"name": "workspace", "mountPath": "/home/jovyan"},
            {"name": "desktop-shm", "mountPath": "/dev/shm"},
        ],
    }
    return V1PodSpec(
        node_selector=placement.node_selector,
        affinity=placement.affinity,
        tolerations=placement.tolerations,
        restart_policy="OnFailure",
        # The kubelet ends the session then, whether or not the hub is up.
        active_deadline_seconds=max_age_seconds,
        automount_service_account_token=False,
        enable_service_links=False,
        host_network=False,
        host_pid=False,
        host_ipc=False,
        share_process_namespace=False,
        # No resolver at all: the policy drops DNS, and this makes lookups fail
        # at once instead of timing out.
        dns_policy="None",
        dns_config={"nameservers": ["127.0.0.1"]},
        security_context={
            "fsGroup": 100,
            "fsGroupChangePolicy": "OnRootMismatch",
            "seccompProfile": {"type": "RuntimeDefault"},
            "sysctls": [
                {"name": "net.ipv4.ip_unprivileged_port_start", "value": "1024"}
            ],
        },
        init_containers=[gateway],
        containers=[desktop],
        volumes=[
            {"name": "x11", "emptyDir": {"sizeLimit": "1Mi"}},
            {"name": "gateway-run", "emptyDir": {"sizeLimit": "64Mi"}},
            {"name": "gateway-tmp", "emptyDir": {"sizeLimit": "256Mi"}},
            # For the researcher's own programs. The default has 64 MiB.
            {"name": "desktop-shm", "emptyDir": {"medium": "Memory", "sizeLimit": "1Gi"}},
            {"name": "workspace", "persistentVolumeClaim": {"claimName": claim_name}},
        ],
    )


def session_url(spawner, pod):
    ip = pod["status"]["podIP"]
    host = f"[{ip}]" if ipaddress.ip_address(ip).version == 6 else ip
    return f"http://{host}:{SESSION_PORT}"


def finished_exit_code(pod):
    """Exit code of a session pod that has ended, or None while it runs."""
    if pod is None or pod["status"].get("phase") not in ("Succeeded", "Failed"):
        return None
    for status in pod["status"].get("containerStatuses") or []:
        terminated = status["state"].get("terminated")
        if status["name"] == "desktop" and terminated:
            return terminated["exitCode"]
    return 1


class TRESpawner(KubeSpawner):
    # Set once by tre_hub.configure().
    settings = None
    broker = None
    max_age_seconds = None

    _database = None

    @default("get_pod_url")
    def _default_get_pod_url(self):
        return session_url

    def get_env(self):
        # The base class would put the server's hub token in here.
        return {}

    async def run_pre_spawn_hook(self):
        # KubeSpawner acts on some options, and the hub replays the last ones.
        self.user_options = {}
        postgres = self.settings["postgres"]
        addresses = await asyncio.get_running_loop().getaddrinfo(
            postgres["host"], postgres["port"], type=socket.SOCK_STREAM
        )
        credentials = await self.broker.open_session(self.user.name)
        self._database = {
            "host": addresses[0][4][0],
            "port": postgres["port"],
            "name": postgres["database"],
            "user": credentials.role,
            "password": credentials.password,
        }

    async def _start(self):
        try:
            return await super()._start()
        finally:
            await self.broker.start_finished(self.user.name)

    async def run_post_stop_hook(self):
        self._database = None
        await self.broker.close_session(self.user.name)

    async def get_pod_manifest(self):
        pod = await super().get_pod_manifest()
        pod.spec = session_pod_spec(
            placement=pod.spec,
            settings=self.settings,
            base_url=self.server.base_url,
            database=self._database,
            claim_name=self.pvc_name,
            max_age_seconds=self.max_age_seconds,
        )
        # Upstream's own network policies would select on these. Ours do not.
        pod.metadata.labels = {
            name: value for name, value in pod.metadata.labels.items()
            if not name.startswith(UPSTREAM_ACCESS_LABEL)
        }
        return pod

    async def poll(self):
        # KubeSpawner looks for a container named "notebook" to notice an exit.
        status = await super().poll()
        if status is not None:
            return status
        pod = self.pod_reflector.pods.get(f"{self.namespace}/{self.pod_name}")
        exit_code = finished_exit_code(pod)
        if exit_code is not None:
            await self.stop(now=True)
        return exit_code
