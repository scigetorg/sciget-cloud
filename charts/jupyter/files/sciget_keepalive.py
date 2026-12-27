"""Report jupyter-scheduler jobs and scigent.ai agent runs as Jupyter Server activity.

The JupyterHub idle culler reads the server's last activity, which includes any
web_app.settings key ending in "_last_activity". A source that cannot be read
counts as idle, so a fault can only leave normal culling in place.
"""

import asyncio
import json
import math
import os
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

# A home directory can carry rows written on a node whose clock runs ahead.
# Start times further in the future are ignored, or they would never expire.
CLOCK_SKEW_SECONDS = 300
DEFAULTS = {"maxHours": 168, "pollSeconds": 60}


def _query(db_path, sql, params=()):
    try:
        uri = Path(db_path).absolute().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            return db.execute(sql, params).fetchall()
    except (sqlite3.Error, OSError):
        return []


def jupyter_scheduler_busy(now, max_age_seconds, env):
    data_dir = env.get("JUPYTER_DATA_DIR")
    if not data_dir:
        from jupyter_core.paths import jupyter_data_dir

        data_dir = jupyter_data_dir()
    # jupyter-scheduler stores start_time in milliseconds.
    return bool(_query(
        Path(data_dir, "scheduler.sqlite"),
        "SELECT 1 FROM jobs WHERE status = 'IN_PROGRESS' AND start_time BETWEEN ? AND ? LIMIT 1",
        (
            (now.timestamp() - max_age_seconds) * 1000,
            (now.timestamp() + CLOCK_SKEW_SECONDS) * 1000,
        ),
    ))


def _started_within(text, now, max_age_seconds):
    try:
        started = datetime.fromisoformat(text.replace("Z", "+00:00"))
        age = (now - started).total_seconds()
    except (AttributeError, TypeError, ValueError):
        return False
    return -CLOCK_SKEW_SECONDS <= age <= max_age_seconds


def _expand_home(raw_path, env):
    if raw_path == "~" or raw_path.startswith("~/"):
        user_home = env.get("HOME") or os.path.expanduser("~")
        return user_home if raw_path == "~" else os.path.join(user_home, raw_path[2:])
    return os.path.expanduser(raw_path)


def scigent_busy(now, max_age_seconds, env):
    raw_home = env.get("T3CODE_HOME") or env.get("NEURODESKTOP_T3_CODE_HOME")
    home = (
        _expand_home(raw_home, env)
        if raw_home
        else os.path.join(env.get("HOME") or os.path.expanduser("~"), ".t3")
    )
    rows = _query(
        Path(home, "userdata", "statev2.sqlite"),
        "SELECT r.requested_at FROM orchestration_v2_projection_runs r "
        "JOIN orchestration_v2_projection_threads t ON t.thread_id = r.thread_id "
        # The first term repeats the predicate of T3's partial recovery index so
        # SQLite uses it instead of scanning every run and its payload.
        "WHERE r.status IN ('queued', 'preparing', 'starting', 'running', 'waiting') "
        "AND r.status <> 'queued' AND t.deleted_at IS NULL",
    )
    return any(_started_within(requested_at, now, max_age_seconds) for (requested_at,) in rows)


SOURCES = {
    "jupyter-scheduler": jupyter_scheduler_busy,
    "scigent": scigent_busy,
}


def busy_sources(now, max_age_seconds, env):
    return tuple(name for name, probe in SOURCES.items() if probe(now, max_age_seconds, env))


def load_settings(path):
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}

    def positive(value):
        return type(value) in (int, float) and 0 < value < math.inf

    return {key: raw[key] if positive(raw.get(key)) else default for key, default in DEFAULTS.items()}


def _jupyter_server_extension_points():
    return [{"module": "sciget_keepalive"}]


def effective_max_age(now, started, max_age_seconds):
    """Work cannot outlive the server that ran it, so rows from before this
    server started are leftovers of a pod that was stopped or killed."""
    return min(max_age_seconds, (now - started).total_seconds() + CLOCK_SKEW_SECONDS)


def make_poll(serverapp, settings, now):
    max_age_seconds = settings["maxHours"] * 3600
    state = {"previous": (), "running": False}

    async def poll():
        # Tornado before 6.2 does not wait for an async callback, so a hung
        # home directory would otherwise stack up reads.
        if state["running"]:
            return
        state["running"] = True
        try:
            app_settings = serverapp.web_app.settings
            # Off the event loop: the home directory can be a slow NFS mount.
            busy = await asyncio.get_running_loop().run_in_executor(
                None,
                busy_sources,
                now(),
                effective_max_age(now(), app_settings["started"], max_age_seconds),
                os.environ,
            )
            if busy:
                app_settings["sciget_keepalive_last_activity"] = now()
            if busy != state["previous"]:
                serverapp.log.info("sciget keepalive: busy sources: %s", ", ".join(busy) or "none")
                state["previous"] = busy
        finally:
            state["running"] = False

    return poll


def _load_jupyter_server_extension(serverapp):
    from jupyter_server._tz import utcnow
    from tornado.ioloop import PeriodicCallback

    settings = load_settings(Path(__file__).with_name("keepalive.json"))
    PeriodicCallback(make_poll(serverapp, settings, utcnow), settings["pollSeconds"] * 1000).start()
