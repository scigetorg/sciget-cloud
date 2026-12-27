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


def wait_until_ready(name, sessions=True):
    """The server answers, and also lets research sessions in, which server.sh does a little later."""
    docker("exec", name, "bash", "-c", "for i in $(seq 60); do"
           " pg_isready -q -h /var/run/postgresql && exit; sleep 0.5; done; exit 1")  # fmt: skip
    if sessions:
        # As server.sh looks at it: the login is asked for a password when the rule for sessions is in force.
        docker("exec", name, "bash", "-c", "for i in $(seq 60); do psql -Xwc '' 'host=localhost dbname=tre user=tre_reader sslmode=require' 2>&1"
               " | grep -q 'no password supplied' && exit; sleep 0.5; done; exit 1")  # fmt: skip


@dataclass
class Server:
    name: str
    network: str
    files: pathlib.Path
    bootstrap_log: str
    data: str  # the name of the data volume
    temp: str  # the name of the volume for temporary files
    bootstrap: list  # docker run arguments for one more bootstrap on the volumes
    start: list  # and for one more server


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
            # Small and separate, so that a test can fill it. The attacks on the catalogs write whole
            # statements there, faster on a faster host, and server.sh stops the server at 90%.
            docker("volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
                   "--opt", "o=size=256m,uid=999,gid=999", audit)  # fmt: skip
            # Owned as fsGroup leaves a volume.
            docker("volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
                   "--opt", "o=size=64m,gid=999,mode=2775", temp)  # fmt: skip
            # A volume in memory is empty again when no container has it. A claim is not.
            docker("run", "-d", "--name", f"{run}-hold", "-v", f"{temp}:/temp", "-v", f"{audit}:/audit", "--entrypoint", "sleep", image, "infinity")
            # What a crash left under the earlier charts, which mounted the whole volume: it is full, and
            # the names of the files are longer than the 2 MiB that Linux passes to one command.
            docker("exec", "-u", "999:999", f"{run}-hold", "bash", "-c", "set -eo pipefail; cd /temp;"
                   " seq -f 'pgsql_tmp6.%0200.0f' 12000 | xargs touch; [ $(ls | wc -l) = 12000 ];"
                   " mkdir pgsql_tmp8.0.fileset pg_notify; echo x"
                   " | tee pgsql_tmp8.0.fileset/i0of1.p0.0 pg_notify/0001; cat /dev/zero > pgsql_tmp7.0 2>/dev/null || true; ! echo x > pgsql_tmp7.1 2>/dev/null")
            # The files, owner and mode that cert-manager and the kubelet produce.
            docker("run", "--rm", "-v", f"{data}:/d", "-v", f"{tls}:/t", "--entrypoint", "bash", image, "-ec",
                   "chown 999:999 /d; cd /t; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256"
                   " -nodes -days 2 -subj /CN=tre-postgres -keyout tls.key -out tls.crt 2>/dev/null;"
                   " chown 0:999 tls.*; chmod 0440 tls.*")  # fmt: skip
            bootstrap = ["--rm", "--network", "none", "-v", f"{temp}:/temp", *server_args, *env, image,
                         "/opt/tre-postgres/bootstrap.sh"]  # fmt: skip
            log = "".join(docker("run", *bootstrap) for _ in range(2))
            mounts = [
                arg for directory, part in (("base/pgsql_tmp", "pgsql_tmp"), ("pg_notify", "pgsql_tmp.notify"))
                for arg in ("--mount", f"type=volume,src={temp},dst=/var/lib/postgresql/data/pgdata/{directory},volume-subpath={part}")
            ]  # fmt: skip
            start = [*mounts, *server_args, image, "/opt/tre-postgres/server.sh"]
            docker("run", "-d", "--name", run, "--network", run, "--network-alias",
                   "tre-postgres.tre-data.svc.cluster.local", *start)  # fmt: skip
            wait_until_ready(run)
            yield Server(run, run, files, log, data, temp, bootstrap, start)
        except subprocess.CalledProcessError:
            # Or nobody could see why, because the container goes away.
            print(subprocess.run(["docker", "logs", "--tail", "20", run], text=True, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout)
            raise
        finally:
            for command in (["rm", "-f", run, f"{run}-hold"], ["volume", "rm", data, audit, temp, tls], ["network", "rm", run]):
                subprocess.run(["docker", *command], capture_output=True, check=False)
