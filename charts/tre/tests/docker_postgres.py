"""The TRE database in Docker, started the way templates/postgres.yaml starts it."""
import contextlib
import pathlib
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass

import safe

CHART = pathlib.Path(__file__).resolve().parents[1]


# Seconds for one docker command. The longest are the scripts of verify_postgres.py.
DOCKER_DEADLINE = 300


def docker(*args, timeout=DOCKER_DEADLINE, **kwargs):
    """Run docker and return its output, stderr included."""
    return safe.raw(subprocess.run(
        ["docker", *map(str, args)],
        text=True, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **kwargs,
    )).stdout  # fmt: skip


# What docker says when one of the things that a command removes is not there, by the first word of the command. `{}` is its name.
NOT_THERE = {"rm": "No such container: {}", "volume": "get {}: no such volume", "network": "network {} not found", "rmi": "No such image: {}"}


def is_not_there(command, line):
    """Whether this line says it of one that this command names."""
    # `docker volume` and `docker network` have a word more before the names.
    form, names = NOT_THERE[command[0]], [word for word in command[1 + (command[0] in ("volume", "network")):] if not word.startswith("-")]
    said = [form.format(name) for name in names]
    if command[:2] == ["network", "disconnect"]:
        # The network, and then the container that is to leave it.
        said = [form.format(names[0]), f"endpoint {names[1]} not found"]
    return any(line == what or line.endswith(f": {what}") for what in said)


def clean_up(*commands):
    """Each of these docker commands, whatever becomes of the others. One that did not work is an error after the last one.

    What is not there does not have to be removed, but only when docker says so of each thing that it did not remove, and ends
    by itself. Python keeps an earlier failure as the context of this one.
    """
    failed = []
    for command in commands:
        try:
            done = safe.raw(subprocess.run(["docker", *command], text=True, capture_output=True, check=False, timeout=60))
        except subprocess.TimeoutExpired:
            failed.append(safe.Plain(f"docker {command[0]}: no end within 60 seconds"))
            continue
        # Some commands write their status as well.
        why = [line for line in done.stderr.splitlines() if line.strip() and line != f"exit status {done.returncode}"]
        if done.returncode and not (done.returncode == 1 and why and all(is_not_there(command, line) for line in why)):
            failed.append((safe.Plain(f"docker {command[0]}: status {done.returncode}"), done.stderr))
    if failed:
        raise safe.Failed("docker did not remove everything", failed)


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
    settings: pathlib.Path  # the environment of the bootstrap, a line for each variable
    bootstrap_log: str
    # Names of volumes
    data: str
    audit: str
    temp: str  # for temporary files
    socket: str  # only for the superuser
    bootstrap: list  # docker run arguments for one more bootstrap on the volumes
    start: list  # and for one more server


@contextlib.contextmanager
def postgres(image, passwords, audit_size="256m", on_failure=lambda name: None):
    """Bootstrap twice, start the server and yield it on its own network.

    `on_failure` gets the name of the container when a command has failed. The log of it is not printed here,
    because the scripts of the airlock may not show one.
    """
    run = f"tre-verify-{uuid.uuid4().hex[:8]}"
    data, audit, temp, tls, socket = (f"{run}-{part}" for part in ("data", "audit", "temp", "tls", "socket"))
    settings = passwords | {
        "TRE_DATA_CLASSIFICATION": "synthetic-and-open-only",
        "TRE_TEST_FIXTURE": "true",
    }
    with tempfile.TemporaryDirectory() as scratch:
        files = pathlib.Path(scratch) / "files"
        shutil.copytree(CHART / "files", files)
        make_readable(pathlib.Path(scratch))
        # Not as arguments: a command that fails is printed.
        environment = pathlib.Path(scratch) / "bootstrap.env"
        environment.write_text("".join(f"{key}={value}\n" for key, value in settings.items()))
        server_args = [
            "--user", "999:999", "--cap-drop", "ALL", "--read-only",
            "--security-opt", "no-new-privileges", "--entrypoint", "bash",
            "-v", f"{socket}:/var/run/postgresql", "--tmpfs", "/tmp",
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
                   "--opt", f"o=size={audit_size},uid=999,gid=999", audit)  # fmt: skip
            # Empty again at each start, unless a test shares it.
            docker("volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt", "o=uid=999,mode=0775", socket)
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
            bootstrap = ["--rm", "--network", "none", "-v", f"{temp}:/temp", *server_args, "--env-file", environment, image,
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
            yield Server(run, run, files, environment, log, data, audit, temp, socket, bootstrap, start)
        except subprocess.CalledProcessError:
            # Or nobody could see why, because the container goes away.
            on_failure(run)
            raise
        finally:
            clean_up(["rm", "-fv", run, f"{run}-hold"], ["volume", "rm", data, audit, temp, tls, socket], ["network", "rm", run])
