"""The database of the airlock's records in Docker, started the way templates/airlock-postgres.yaml starts it."""
import contextlib
import os
import pathlib
import secrets
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field

import safe
from docker_postgres import CHART, clean_up, docker, make_readable

ROLES = ("airlock_controller", "airlock_web", "airlock_backup")
# Seconds for one container that ends by itself.
DEADLINE = 120
# As the Service in the cluster.
HOST = "airlock-postgres"


@dataclass
class Airlock:
    image: str
    name: str
    files: pathlib.Path
    passwords: dict = field(default_factory=lambda: {role: secrets.token_hex(32) for role in ROLES})
    logs: str = ""

    LOCKED = (
        "--user", "999:999", "--cap-drop", "ALL", "--read-only", "--security-opt", "no-new-privileges",
    )  # fmt: skip

    def volume(self, part):
        return f"{self.name}-{part}"

    def server_args(self, data):
        return [
            *self.LOCKED, "-v", f"{self.volume(data)}:/var/lib/postgresql/data", "-v", f"{self.volume('run')}:/var/run/postgresql",
            "-v", f"{self.volume('tls')}:/etc/airlock-postgres-tls:ro", "-v", f"{self.files}/airlock:/opt/airlock-postgres:ro",
        ]  # fmt: skip

    def bootstrap(self, data="data", passwords=None):
        """(exit status, output) of the init container."""
        env = {f"{role.upper()}_PASSWORD": value for role, value in (self.passwords if passwords is None else passwords).items()}
        # Without the values: a command that fails is printed.
        names = [arg for name in env for arg in ("-e", name)]
        done = safe.raw(subprocess.run(
            ["docker", "run", "--rm", "--network", "none", *self.server_args(data), *names, "--entrypoint", "bash", self.image,
             "/opt/airlock-postgres/bootstrap.sh"],
            env=os.environ | env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, timeout=DEADLINE,
        ))  # fmt: skip
        self.logs += done.stdout
        return done.returncode, done.stdout

    def start(self, data="data"):
        """Bootstrap and start the server, as each start of the pod does."""
        status, output = self.bootstrap(data)
        if status:
            raise safe.Failed("the bootstrap failed", output)
        self.serve(data)

    def serve(self, data="data"):
        """The server without a bootstrap."""
        docker("run", "-d", "--name", self.name, "--network", self.name, "--network-alias", HOST,
               "--network-alias", f"{HOST}.tre-airlock.svc.cluster.local", *self.server_args(data),
               "--entrypoint", "postgres", self.image, "-c", "config_file=/opt/airlock-postgres/postgresql.conf")  # fmt: skip
        docker("exec", self.name, "bash", "-c",
               "for i in $(seq 120); do pg_isready -q -h /var/run/postgresql && exit; sleep 0.25; done; exit 1")  # fmt: skip

    def stop(self):
        docker("stop", "--time", "60", self.name)
        self.logs += docker("logs", self.name)
        docker("rm", self.name)

    def psql(self, sql, database="airlock"):
        """As the superuser, through the socket of the pod."""
        return docker("exec", "-i", self.name, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-h", "/var/run/postgresql",
                      "-U", "postgres", "-d", database, input=sql).strip()  # fmt: skip

    def client(self, role, command, *args, password=None, wait=True):
        """`command` in a container that logs in as `role`, as the backup does. `args` are for docker run.

        Returns (exit status, output), or without `wait` the process.
        """
        process = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--name", f"{self.name}-client-{uuid.uuid4().hex[:6]}", "--network", self.name, *self.LOCKED,
             "-e", f"PGHOST={HOST}", "-e", "PGDATABASE=airlock", "-e", f"PGUSER={role}", "-e", "PGSSLMODE=require",
             "-e", "PGCHANNELBINDING=require", "-e", "PGPASSWORD", *args, "--entrypoint", command[0], self.image, *command[1:]],
            env=os.environ | {"PGPASSWORD": self.passwords.get(role, "") if password is None else password},
            text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )  # fmt: skip
        if not wait:
            return process
        output, _ = process.communicate(timeout=DEADLINE)
        return process.returncode, safe.Raw(output)

    def backup(self, *args, volume="backup", **options):
        """The container of the CronJob."""
        return self.client(
            "airlock_backup", ["bash", "/opt/airlock-backup/backup.sh"], "-v", f"{self.volume(volume)}:/backup",
            "-v", f"{self.files}/airlock/backup.sh:/opt/airlock-backup/backup.sh:ro", *args, **options,
        )  # fmt: skip


@contextlib.contextmanager
def airlock_postgres(image):
    """A server on empty volumes, bootstrapped twice."""
    name = f"tre-records-{uuid.uuid4().hex[:8]}"
    volumes = [f"{name}-{part}" for part in ("data", "data2", "run", "tls", "backup", "small")]
    with tempfile.TemporaryDirectory() as scratch:
        files = pathlib.Path(scratch) / "files"
        shutil.copytree(CHART / "files", files)
        make_readable(pathlib.Path(scratch))
        airlock = Airlock(image, name, files)
        try:
            docker("network", "create", name)
            for volume in volumes[:-1]:
                docker("volume", "create", volume)
            # Small, so that a test can fill it. A volume in memory is empty again when no container has it,
            # and Docker resets the owner of one without a file.
            docker("volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt", "o=size=48m", volumes[-1])
            docker("run", "-d", "--name", f"{name}-hold", "-v", f"{volumes[-1]}:/small", "--entrypoint", "bash", image, "-c",
                   "chown 999:999 /small && touch /small/.keep && sleep infinity")  # fmt: skip
            # The owners that fsGroup gives the volumes (Docker resets that of an empty one), and the files that cert-manager and the kubelet produce.
            mounts = [arg for volume in volumes[:-1] for arg in ("-v", f"{volume}:/v/{volume.removeprefix(name + '-')}")]
            docker("run", "--rm", *mounts, "--entrypoint", "bash", image, "-ec",
                   "chown 999:999 /v/*; touch /v/backup/.keep; cd /v/tls; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256"
                   " -nodes -days 2 -subj /CN=airlock-postgres -keyout tls.key -out tls.crt 2>/dev/null;"
                   " chown 0:999 tls.*; chmod 0440 tls.*")  # fmt: skip
            status, output = airlock.bootstrap()
            if status:
                raise safe.Failed("the first bootstrap failed", output)
            airlock.start()
            yield airlock
        finally:
            left, problem = [name, f"{name}-hold"], None
            try:
                # A client that hangs or was killed is among them.
                left = docker("ps", "-aq", "--filter", f"name={name}", timeout=60).split() or left
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                problem = error
            clean_up(["rm", "-fv", *left], ["volume", "rm", *volumes], ["network", "rm", name])
            if problem:
                raise safe.Failed("docker did not say which containers are left", problem)
