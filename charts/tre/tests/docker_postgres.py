"""The TRE database in Docker, started the way templates/postgres.yaml starts it."""
import contextlib
import pathlib
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass

CHART = pathlib.Path(__file__).resolve().parents[1]


def docker(*args, **kwargs):
    """Run docker and return its output, stderr included."""
    return subprocess.run(
        ["docker", *map(str, args)],
        text=True, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs,
    ).stdout  # fmt: skip


def make_readable(root):
    """Containers run as other users; a strict umask must not hide the files."""
    for path in (root, *root.rglob("*")):
        path.chmod(0o755 if path.is_dir() else 0o644)


@dataclass
class Server:
    name: str
    network: str
    files: pathlib.Path
    bootstrap_log: str
    data: str  # the name of the data volume
    start: list  # docker run arguments that start one more server on the volumes


@contextlib.contextmanager
def postgres(image, passwords):
    """Bootstrap twice, start the server and yield it on its own network."""
    run = f"tre-verify-{uuid.uuid4().hex[:8]}"
    data, audit, temp, tls = (f"{run}-{part}" for part in ("data", "audit", "temp", "tls"))
    settings = passwords | {
        "TRE_DATA_CLASSIFICATION": "synthetic-and-open-only",
        "TRE_TEST_FIXTURE": "true",
    }
    env = [arg for key, value in settings.items() for arg in ("-e", f"{key}={value}")]
    with tempfile.TemporaryDirectory() as scratch:
        files = pathlib.Path(scratch) / "files"
        shutil.copytree(CHART / "files", files)
        make_readable(pathlib.Path(scratch))
        server_args = [
            "--user", "999:999", "--cap-drop", "ALL", "--read-only",
            "--security-opt", "no-new-privileges", "--entrypoint", "bash",
            "--tmpfs", "/var/run/postgresql:uid=999,mode=0775", "--tmpfs", "/tmp",
            "-v", f"{data}:/var/lib/postgresql/data",
            "-v", f"{audit}:/var/log/tre-audit",
            "-v", f"{tls}:/etc/tre-postgres-tls:ro",
            "-v", f"{files}/postgres:/opt/tre-postgres:ro",
            "-v", f"{files}/postgres:/etc/tre-postgres:ro",
        ]  # fmt: skip
        try:
            docker("network", "create", run)
            for volume in (data, tls):
                docker("volume", "create", volume)
            # Small and separate, so that a test can fill it.
            docker("volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
                   "--opt", "o=size=128m,uid=999,gid=999", audit)  # fmt: skip
            # Owned as fsGroup leaves a volume.
            docker("volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
                   "--opt", "o=size=64m,gid=999,mode=2775", temp)  # fmt: skip
            # A volume in memory is empty again when no container has it. A claim is not.
            docker("run", "-d", "--name", f"{run}-hold", "-v", f"{temp}:/temp", "--entrypoint", "sleep", image, "infinity")
            # The files, owner and mode that cert-manager and the kubelet produce.
            docker("run", "--rm", "-v", f"{data}:/d", "-v", f"{tls}:/t", "--entrypoint", "bash", image, "-ec",
                   "chown 999:999 /d; cd /t; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256"
                   " -nodes -days 2 -subj /CN=tre-postgres -keyout tls.key -out tls.crt 2>/dev/null;"
                   " chown 0:999 tls.*; chmod 0440 tls.*")  # fmt: skip
            log = "".join(
                docker("run", "--rm", "--network", "none", "-v", f"{temp}:/temp", *server_args, *env, image,
                       "/opt/tre-postgres/bootstrap.sh")
                for _ in range(2)
            )  # fmt: skip
            start = ["-v", f"{temp}:/var/lib/postgresql/data/pgdata/base/pgsql_tmp", "--mount",
                     f"type=volume,src={temp},dst=/var/lib/postgresql/data/pgdata/pg_notify,volume-subpath=pg_notify",
                     *server_args, image, "/opt/tre-postgres/server.sh"]  # fmt: skip
            docker("run", "-d", "--name", run, "--network", run, "--network-alias",
                   "tre-postgres.tre-data.svc.cluster.local", *start)  # fmt: skip
            docker("exec", run, "bash", "-c",
                   "for i in $(seq 60); do pg_isready -q -h /var/run/postgresql && exit;"
                   " sleep 0.5; done; exit 1")  # fmt: skip
            yield Server(run, run, files, log, data, start)
        finally:
            for command in (["rm", "-f", run, f"{run}-hold"], ["volume", "rm", data, audit, temp, tls], ["network", "rm", run]):
                subprocess.run(["docker", *command], capture_output=True, check=False)
