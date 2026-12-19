#!/usr/local/bin/python
"""Run one user's AI Ready services, stopping the session if a service exits."""

import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
import psycopg2
from psycopg2 import sql


UPSTREAM = Path("/opt/ai-ready-upstream")
AIRFLOW = "/opt/airflow-env/bin/airflow"
PROCESSES = []
UNKNOWN_ALEMBIC_REVISION_MARKERS = (
    "Can't locate revision identified by",
    "No such revision or branch",
)


def resolve_state_dir(home, environ=None):
    env = os.environ if environ is None else environ
    override = (env.get("AI_READY_STATE_DIR") or "").strip()
    return Path(override).expanduser() if override else home / ".ai-ready"


def is_unknown_alembic_revision(output):
    if not output:
        return False
    return any(marker in output for marker in UNKNOWN_ALEMBIC_REVISION_MARKERS)


def reset_airflow_database(password, state):
    connection = psycopg2.connect(host="127.0.0.1", user="aiready", password=password,
                                  dbname="postgres", connect_timeout=5)
    try:
        connection.autocommit = True
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = %s AND pid <> pg_backend_pid()",
                ("airflow",),
            )
            cursor.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier("airflow")))
            cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier("airflow")))
    finally:
        connection.close()
    (state / "airflow-variables-imported").unlink(missing_ok=True)


def migrate_airflow_database(env, password, state, airflow=AIRFLOW):
    result = subprocess.run(
        [airflow, "db", "migrate"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if result.stdout:
        print(result.stdout, end="", flush=True)
    if result.returncode == 0:
        return
    if not is_unknown_alembic_revision(result.stdout):
        raise subprocess.CalledProcessError(result.returncode, result.args, output=result.stdout)
    print(
        "[ai-ready] Existing Airflow metadata database uses an unknown Alembic revision "
        "(for example from a newer Airflow version such as DataDesktop). Recreating only "
        "the Airflow database while preserving MLflow runs and ~/ai-ready files.",
        flush=True,
    )
    reset_airflow_database(password, state)
    subprocess.run([airflow, "db", "migrate"], env=env, check=True)


def start(name, command, env):
    print(f"Starting {name}", flush=True)
    process = subprocess.Popen(command, env=env, start_new_session=True)
    PROCESSES.append((name, process))
    return process


def check_services():
    for name, process in PROCESSES:
        if process.poll() is not None:
            raise RuntimeError(f"{name} exited with status {process.returncode}")


def wait_for_database(password):
    for _ in range(120):
        check_services()
        try:
            return psycopg2.connect(host="127.0.0.1", user="aiready", password=password,
                                    dbname="postgres", connect_timeout=2)
        except psycopg2.OperationalError:
            time.sleep(1)
    raise RuntimeError("Postgres did not become ready within 120 seconds")


def main():
    os.umask(0o077)
    home = Path.home()
    state = resolve_state_dir(home)
    state.mkdir(parents=True, exist_ok=True)
    content = home / "ai-ready"
    # Seed missing examples without replacing notebooks or datasets users edited.
    for source in (UPSTREAM / "content").rglob("*"):
        target = content / source.relative_to(UPSTREAM / "content")
        if source.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif not target.exists():
            shutil.copyfile(source, target)

    credentials_file = state / "credentials.json"
    if not credentials_file.exists():
        credentials_file.write_text(json.dumps({
            "postgres": secrets.token_hex(32),
            "jwt": secrets.token_hex(32),
            "api": secrets.token_hex(32),
            "fernet": Fernet.generate_key().decode(),
        }))
    os.chmod(credentials_file, 0o600)
    credentials = json.loads(credentials_file.read_text())
    password_file = state / "postgres-password"
    pgdata = state / "postgres"
    if not (pgdata / "PG_VERSION").exists():
        password_file.write_text(credentials["postgres"])
        os.chmod(password_file, 0o600)
        try:
            subprocess.run(["initdb", "-D", str(pgdata), "-U", "aiready",
                            "--auth-local=trust", "--auth-host=scram-sha-256",
                            f"--pwfile={password_file}"], check=True)
        finally:
            password_file.unlink(missing_ok=True)
    elif password_file.exists():
        password_file.unlink(missing_ok=True)

    prefix = os.environ.get("JUPYTERHUB_SERVICE_PREFIX", "/").rstrip("/") + "/"
    origin = os.environ.get("AI_READY_PUBLIC_ORIGIN", "http://127.0.0.1:8888").rstrip("/")
    mlflow_path = prefix + "mlflow"
    airflow_path = prefix + "airflow"
    env = os.environ.copy()
    env.update({
        "AIRFLOW_HOME": str(state / "airflow"),
        "AIRFLOW__CORE__EXECUTOR": "LocalExecutor",
        "AIRFLOW__CORE__LOAD_EXAMPLES": "false",
        "AIRFLOW__CORE__DAGS_FOLDER": str(content / "dags"),
        "AIRFLOW__CORE__FERNET_KEY": credentials["fernet"],
        "AIRFLOW__CORE__PARALLELISM": "1",
        "AIRFLOW__CORE__MAX_ACTIVE_RUNS_PER_DAG": "1",
        "AIRFLOW__CORE__SIMPLE_AUTH_MANAGER_ALL_ADMINS": "true",
        "AIRFLOW__CORE__EXECUTION_API_SERVER_URL": f"http://127.0.0.1:8080{airflow_path}/execution/",
        "AIRFLOW__DATABASE__SQL_ALCHEMY_CONN": f"postgresql+psycopg2://aiready:{credentials['postgres']}@127.0.0.1:5432/airflow",
        "AIRFLOW__API__BASE_URL": origin + airflow_path,
        "AIRFLOW__API__SECRET_KEY": credentials["api"],
        "AIRFLOW__API_AUTH__JWT_SECRET": credentials["jwt"],
        "AIRFLOW__DAG_PROCESSOR__PARSING_PROCESSES": "1",
        # Expose the public Hub URL as MLFLOW_TRACKING_URI so notebooks and
        # MLflow's printed links are clickable in the browser, while
        # ai_ready_mlflow_loopback routes in-container requests to loopback.
        "MLFLOW_TRACKING_URI": origin + mlflow_path,
        "MLFLOW_EXTERNAL_URL": origin + mlflow_path,
        "AI_READY_MLFLOW_LOCAL_URI": f"http://127.0.0.1:5000{mlflow_path}",
        "PYTHONPATH": str(content / "src"),
    })

    with tempfile.TemporaryDirectory(prefix="ai-ready-postgres-") as socket_dir:
        start("Postgres", ["postgres", "-D", str(pgdata), "-h", "127.0.0.1",
                           "-k", socket_dir, "-c", "shared_buffers=64MB",
                           "-c", "max_connections=40"], env)
        connection = wait_for_database(credentials["postgres"])
        connection.autocommit = True
        with connection.cursor() as cursor:
            for database in ("airflow", "mlflow"):
                cursor.execute("SELECT 1 FROM pg_database WHERE datname = %s", (database,))
                if cursor.fetchone() is None:
                    cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
        connection.close()

        migrate_airflow_database(env, credentials["postgres"], state)
        # Import workshop defaults once, so later starts preserve UI edits.
        defaults_marker = state / "airflow-variables-imported"
        if not defaults_marker.exists():
            subprocess.run([AIRFLOW, "variables", "import",
                            str(UPSTREAM / "docker/airflow/variables.json")], env=env, check=True)
            defaults_marker.touch()
        service_secret_keys = {
            "AIRFLOW__CORE__FERNET_KEY",
            "AIRFLOW__DATABASE__SQL_ALCHEMY_CONN",
            "AIRFLOW__API__SECRET_KEY",
            "AIRFLOW__API_AUTH__JWT_SECRET",
        }
        mlflow_env = {
            k: v for k, v in env.items()
            if k not in ({"MLFLOW_TRACKING_URI", "AI_READY_MLFLOW_LOCAL_URI"} | service_secret_keys)
        }
        mlflow_env["MLFLOW_BACKEND_STORE_URI"] = (
            f"postgresql+psycopg2://aiready:{credentials['postgres']}@127.0.0.1:5432/mlflow"
        )
        start("MLflow", ["mlflow", "server", "--host", "127.0.0.1", "--port", "5000",
                         "--workers", "1", "--static-prefix", mlflow_path,
                         "--allowed-hosts", f"127.0.0.1:5000,localhost:5000,{urlsplit(origin).netloc}",
                         # Browser POST requests (e.g. runs/search and writes) send Origin,
                         # which MLflow validates separately from --allowed-hosts.
                         "--cors-allowed-origins", origin,
                         "--artifacts-destination", str(state / "mlflow-artifacts")], mlflow_env)
        start("Airflow API", [AIRFLOW, "api-server", "--host", "127.0.0.1",
                              "--port", "8080", "--workers", "1", "--proxy-headers"], env)
        for service in ("scheduler", "dag-processor", "triggerer"):
            start(f"Airflow {service}", [AIRFLOW, service], env)
        # Export the same endpoints into notebook kernels and terminals, without
        # leaking internal Airflow/PostgreSQL service secrets into kernel env.
        command = sys.argv[1:] or ["jupyterhub-singleuser"]
        jupyter_env = {
            **{k: v for k, v in env.items() if k not in service_secret_keys},
            "PYTHONPATH": f"/opt/ai-ready:{env['PYTHONPATH']}",
            "JUPYTERHUB_SERVICE_PREFIX": prefix,
        }
        start("JupyterLab", command + ["--config=/opt/ai-ready/jupyter_server_config.py"], jupyter_env)
        while True:
            check_services()
            time.sleep(1)


def stop(signum, frame):
    raise InterruptedError(f"Received signal {signum}")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        main()
    except InterruptedError:
        pass
    finally:
        # Stop dependents before Postgres. SIGINT requests a fast clean DB shutdown.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        for name, process in reversed(PROCESSES):
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGINT if name == "Postgres" else signal.SIGTERM)
        deadline = time.monotonic() + 25
        for name, process in reversed(PROCESSES):
            try:
                process.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
