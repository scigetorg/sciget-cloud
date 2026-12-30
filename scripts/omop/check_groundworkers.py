#!/usr/bin/env python3
"""Bounded smoke check for the local Groundworkers stdio MCP pilot in omopdesktop.

Run it as the session user in an OMOP desktop terminal that opted in to the pilot:

    python3 -I scripts/omop/check_groundworkers.py
    python3 -I scripts/omop/check_groundworkers.py --vocab-mode full --min-concepts 100000

It starts /opt/omop-agents/bin/omop-groundworkers-mcp and makes these requests:

  1. initialize
  2. tools/list: concept_get must be offered, and every tool must be read-only
  3. system_vocabulary_catalogue:
     - starter (default): must report the 445-concept starter vocabulary
     - full: must report at least the operator-supplied --min-concepts (> 445)
  4. concept_get(1112807): must return RxNorm Aspirin
  5. absent concept lookup:
     - starter (default): concept_get(32020) must return NOT_FOUND
     - full: concept_get(999999999) must return NOT_FOUND

The launcher, tools and arguments are constants. No option changes the launcher
or target database. The server configuration must have the shape charts/omop
agentAssetsJob publishes, so no model, provider or plugin can be configured.

Server text, stderr, configuration values and environment values are never
printed. Failures use fixed messages. The check opens no network connection and
reads no credential itself. Groundworkers connects to the CDM database with the
session's PGPASSFILE.

Exit status: 0 passed, 1 check failed, 2 prerequisite missing (nothing checked).
See docs/omop-groundworkers-pilot.md and docs/omop-athena-upgrade.md.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from typing import Any, BinaryIO, Iterator, Mapping, Sequence

LAUNCHER = "/opt/omop-agents/bin/omop-groundworkers-mcp"
GROUNDWORKERS_VERSION = "0.19.1"
PROTOCOL_VERSION = "2025-06-18"
PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26", PROTOCOL_VERSION, "2025-11-25"})

CATALOGUE_TOOL = "system_vocabulary_catalogue"
LOOKUP_TOOL = "concept_get"
STARTER_CONCEPTS = 445
FULL_VOCAB_MIN_CONCEPTS = 10_000
VOCAB_MODES = ("starter", "full")
# Eunomia GiBleed 5.5 row, as concept_get serialises it.
STARTER_CONCEPT = {
    "concept_id": 1112807,
    "concept_name": "Aspirin",
    "vocabulary_id": "RxNorm",
    "domain_id": "Drug",
    "concept_code": "1191",
    "concept_class_id": "Ingredient",
    "standard_concept": True,
}
# "EHR" condition type: used by the GiBleed events but absent from its vocabulary.
ABSENT_CONCEPT_ID = 32020
# Guaranteed absent OMOP concept_id across both starter and full Athena vocabularies.
FULL_ABSENT_CONCEPT_ID = 999999999

DEFAULT_TIMEOUT = 180
MAX_TIMEOUT = 600
MAX_LINE_BYTES = 4 * 1024 * 1024
MAX_STDOUT_BYTES = 16 * 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024
MAX_MESSAGES = 200
MAX_TOOL_PAGES = 10
MAX_CONFIG_BYTES = 64 * 1024
SHUTDOWN_GRACE = 5.0

_TRUTHY = {"1", "true", "yes", "on"}
# Never hand model, provider or cloud credentials to the server.
_SECRET_ENV = re.compile(
    r"API_?KEY|TOKEN|SECRET|CREDENTIAL|ACCESS_KEY|PRIVATE_KEY|PASSWORD|PASSWD", re.IGNORECASE
)
# Groundworkers error codes that may be echoed; anything else is "unknown".
_ERROR_CODES = frozenset({
    "NOT_FOUND", "INVALID_INPUT", "FORBIDDEN", "POLICY_DENIED", "BACKEND_UNAVAIL",
    "QUERY_ERROR", "QUERY_TIMEOUT", "MISSING_DEPENDENCY", "INTERNAL_ERROR",
})

BACKEND_HELP = (
    "The vocabulary backend is unavailable. Check, in order: (1) the omop-graph "
    "relationship_class and relationship_mapping tables exist in the CDM schema (the starter "
    "load does not create them); (2) omop_reader has SELECT on them and on the vocabulary "
    "schema; (3) the CDM database is reachable from this desktop; (4) PGPASSFILE has an "
    "omop_reader entry. See docs/omop-groundworkers-pilot.md"
)

# (text in launcher or server stderr, fixed message). The text is matched, never printed.
_STDERR_HINTS = (
    ("groundworkers MCP disabled", "The launcher reports that the pilot is disabled."),
    ("requires OMOP_GROUNDWORKERS_TRANSPORT=stdio", "The launcher requires the stdio transport."),
    ("refusing to launch groundworkers MCP as root", "The launcher refuses to run as root."),
    ("refusing to launch groundworkers stdio MCP",
     "The launcher rejected the agent assets directory, configuration file or version pin."),
    ("not found in omop catalog",
     f"Groundworkers {GROUNDWORKERS_VERSION} is not in the sciget omop catalog."),
    ("no groundworkers container found", "Groundworkers is not in the sciget omop catalog."),
    ("sciget find", "The sciget omop catalog could not be read."),
    ("failed to query sciget", "The sciget omop catalog could not be read."),
    ("sciget binary not executable", "sciget is not installed in this desktop."),
    ("Could not initialize Groundworkers CDM database",
     "Groundworkers could not open the CDM database. Check credentials, schemas and access."),
    ("Extra inputs are not permitted", "Groundworkers rejected the configuration schema."),
    ("Configuration at", "Groundworkers rejected the configuration file."),
    ("Configuration file not found", "Groundworkers could not find the configuration file."),
)


class CheckFailed(Exception):
    """The server did something other than what this check requires."""


class Prerequisite(Exception):
    """The pilot is not active or not configured, so nothing was checked."""


# --- Prerequisites ----------------------------------------------------------


def _table(parent: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise Prerequisite(f"The Groundworkers configuration has no [{key}] table.")
    return value


def check_config(path: Path) -> None:
    """Accept only the model-free shape rendered by agent-assets-job.yaml."""
    try:
        import tomllib
    except ImportError:
        raise Prerequisite("Python 3.11 or newer is required.") from None
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_CONFIG_BYTES + 1)
        if len(raw) > MAX_CONFIG_BYTES:
            raise Prerequisite("The Groundworkers configuration file is too large.")
        config = tomllib.loads(raw.decode("utf-8"))
    except OSError:
        raise Prerequisite("The Groundworkers configuration file is not readable.") from None
    except ValueError:
        raise Prerequisite("The Groundworkers configuration file is not valid TOML.") from None

    if set(config) - {"connections", "databases", "tools"}:
        raise Prerequisite(
            "The configuration has top-level sections beyond connections, databases and tools. "
            "This check runs only without models, vector stores and plugins."
        )
    tools = _table(config, "tools")
    settings = _table(tools, "groundworkers")
    if set(tools) != {"groundworkers"} or set(settings) != {"cdm_db", "mcp_transport"}:
        raise Prerequisite(
            "[tools.groundworkers] must be the only tool and set only cdm_db and mcp_transport, "
            "as agentAssetsJob publishes it."
        )
    if settings["mcp_transport"] != "stdio":
        raise Prerequisite("tools.groundworkers.mcp_transport must be stdio.")
    databases = _table(config, "databases")
    if settings["cdm_db"] != "cdm_db" or databases != {"cdm_db": {
        "kind": "cdm", "connection": "omop_cdm", "cdm_schema": "cdm", "vocab_schema": "vocab"
    }}:
        raise Prerequisite("Use the standard starter CDM and vocabulary schemas only.")
    connections = _table(config, "connections")
    connection = _table(connections, "omop_cdm")
    if (set(connections) != {"omop_cdm"} or
            set(connection) != {"dialect", "host", "port", "user", "database_name"} or
            connection["dialect"] != "postgresql+psycopg" or
            connection["user"] != "omop_reader" or connection["database_name"] != "omop_cdm" or
            connection["port"] != 5432 or not isinstance(connection["host"], str) or
            not re.fullmatch(r"[a-zA-Z0-9.-]+", connection["host"])):
        raise Prerequisite("Use the generated reader connection. Credentials belong in PGPASSFILE.")


def check_prerequisites(env: Mapping[str, str], launcher: Sequence[str]) -> None:
    if os.name != "posix":
        raise Prerequisite("Run this check inside an OMOP desktop (Linux).")
    if os.geteuid() == 0:
        raise Prerequisite("Run this check as the desktop session user, not root.")
    if not os.access(launcher[0], os.X_OK):
        raise Prerequisite(f"{LAUNCHER} is not installed. Run this check inside an OMOP desktop.")
    if env.get("OMOP_AGENTS_ENABLE", "").strip().lower() not in _TRUTHY:
        raise Prerequisite(
            "The Groundworkers pilot is inactive (OMOP_AGENTS_ENABLE is not set). This is the "
            "default. Enable it through the deployment after the governance review."
        )
    if env.get("OMOP_GROUNDWORKERS_TRANSPORT", "").strip().lower() != "stdio":
        raise Prerequisite("OMOP_GROUNDWORKERS_TRANSPORT must be stdio.")
    if env.get("OMOP_GROUNDWORKERS_VERSION") != GROUNDWORKERS_VERSION:
        raise Prerequisite(
            f"OMOP_GROUNDWORKERS_VERSION must pin {GROUNDWORKERS_VERSION}. Without the pin the "
            "launcher picks another catalog version."
        )
    assets = env.get("OMOP_AGENT_ASSETS_DIR", "")
    if not assets:
        raise Prerequisite(
            "OMOP_AGENT_ASSETS_DIR is not set. The read-only agent assets are not mounted, or the "
            "desktop startup checks rejected them."
        )
    # Same default as the launcher.
    check_config(Path(env.get("OA_CONFIG_PATH") or Path(assets) / "omop-config.toml"))


def server_env(env: Mapping[str, str]) -> dict[str, str]:
    """Drop secrets by name. PGPASSFILE is a path and stays."""
    return {name: value for name, value in env.items() if not _SECRET_ENV.search(name)}


# --- MCP over stdio ---------------------------------------------------------


@dataclass
class Session:
    """One bounded JSON-RPC conversation with a child process."""

    process: subprocess.Popen[bytes]
    deadline: float
    max_messages: int = MAX_MESSAGES
    _inbox: queue.Queue = field(init=False)
    _stderr: bytearray = field(default_factory=bytearray)
    _threads: list[threading.Thread] = field(default_factory=list)
    _next_id: int = 0
    _messages: int = 0

    def __post_init__(self) -> None:
        self._inbox = queue.Queue(maxsize=self.max_messages)
        for target, stream in (
            (self._read_stdout, self.process.stdout),
            (self._read_stderr, self.process.stderr),
        ):
            thread = threading.Thread(target=target, args=(stream,), daemon=True)
            thread.start()
            self._threads.append(thread)

    def _offer(self, item: bytes | CheckFailed | None) -> bool:
        try:
            self._inbox.put(item, timeout=max(0.0, self.deadline - time.monotonic()))
            return True
        except queue.Full:
            return False

    def _read_stdout(self, stream: BinaryIO) -> None:
        total = 0
        try:
            while line := stream.readline(MAX_LINE_BYTES + 1):
                total += len(line)
                if len(line) > MAX_LINE_BYTES or total > MAX_STDOUT_BYTES:
                    self._offer(CheckFailed("The server sent more output than this check allows."))
                    return
                if not self._offer(line):
                    return
        except (OSError, ValueError):
            pass  # The pipe was closed during shutdown.
        self._offer(None)

    def _read_stderr(self, stream: BinaryIO) -> None:
        try:
            while chunk := stream.read1(8192):
                # Keep the start and the end; drain everything so the child never blocks.
                self._stderr += chunk
                if len(self._stderr) > 2 * MAX_STDERR_BYTES:
                    del self._stderr[MAX_STDERR_BYTES:-MAX_STDERR_BYTES]
        except (OSError, ValueError):
            pass

    def _exit_message(self) -> str:
        self._threads[1].join(timeout=1.0)
        text = bytes(self._stderr).decode("utf-8", "replace")
        for needle, message in _STDERR_HINTS:
            if needle in text:
                return message
        return (
            "The server closed the connection. Run the launcher in a terminal to see its "
            "diagnostics, which may contain connection details."
        )

    def _send(self, message: dict[str, Any]) -> None:
        try:
            self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
            self.process.stdin.flush()
        except (OSError, ValueError):
            raise CheckFailed(self._exit_message()) from None

    def notify(self, method: str) -> None:
        self._send({"method": method})

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        self._send({"id": request_id, "method": method, "params": params})
        while True:
            message = self._receive(method)
            if "method" in message:
                self._answer(message)
                continue
            if type(message.get("id")) is not int or message["id"] != request_id:
                raise CheckFailed("The server sent a response this check did not ask for.")
            if "error" in message:
                raise CheckFailed(f"{method} returned a JSON-RPC error.")
            if not isinstance(message.get("result"), dict):
                raise CheckFailed(f"{method} returned no result object.")
            return message["result"]

    def _receive(self, method: str) -> dict[str, Any]:
        self._messages += 1
        if self._messages > self.max_messages:
            raise CheckFailed("The server sent more messages than this check allows.")
        try:
            item = self._inbox.get(timeout=max(0.0, self.deadline - time.monotonic()))
        except queue.Empty:
            raise CheckFailed(f"Timed out waiting for {method}.") from None
        if item is None:
            raise CheckFailed(self._exit_message())
        if isinstance(item, CheckFailed):
            raise item
        try:
            message = json.loads(item)
        except (ValueError, RecursionError):
            raise CheckFailed("The server wrote something other than JSON-RPC to stdout.") from None
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise CheckFailed("The server wrote something other than JSON-RPC to stdout.")
        return message

    def _answer(self, message: dict[str, Any]) -> None:
        """Answer pings, decline every other server request, ignore notifications."""
        if "id" not in message:
            return
        if message["method"] == "ping":
            self._send({"id": message["id"], "result": {}})
        else:
            self._send({"id": message["id"], "error": {"code": -32601, "message": "Unsupported"}})

    def close(self) -> None:
        """Stop the child's own process group, and nothing else."""
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=SHUTDOWN_GRACE)
        except subprocess.TimeoutExpired:
            pass
        # Also reaches children the launcher left behind after it exited.
        for signum in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(self.process.pid, signum)
            except (ProcessLookupError, PermissionError):
                break
            try:
                self.process.wait(timeout=SHUTDOWN_GRACE)
            except subprocess.TimeoutExpired:
                continue
            if signum == signal.SIGTERM:
                time.sleep(0.2)
        for thread in self._threads:
            thread.join(timeout=1.0)
        for thread, stream in zip(self._threads, (self.process.stdout, self.process.stderr)):
            if not thread.is_alive():  # Closing a pipe that is being read can block.
                stream.close()


# --- Reusable MCP helpers & checks ------------------------------------------


@contextmanager
def open_session(
    env: Mapping[str, str],
    timeout: float,
    *,
    launcher: Sequence[str] = (LAUNCHER,),
    max_messages: int = MAX_MESSAGES,
) -> Iterator[Session]:
    """Validate prerequisites, start the bounded stdio MCP server, and always close it."""
    check_prerequisites(env, launcher)
    try:
        process = subprocess.Popen(
            list(launcher),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=server_env(env),
            cwd="/",
            start_new_session=True,
        )
    except OSError:
        raise Prerequisite("The launcher could not be started.") from None

    session = Session(process, time.monotonic() + timeout, max_messages=max_messages)
    try:
        yield session
    finally:
        session.close()


def initialize_session(
    session: Session, *, client_name: str = "omop-groundworkers-check", client_version: str = "1"
) -> str:
    result = session.request("initialize", {
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {"name": client_name, "version": client_version},
    })
    if result.get("protocolVersion") not in PROTOCOL_VERSIONS:
        raise CheckFailed("The server chose an unsupported MCP protocol version.")
    capabilities, info = result.get("capabilities"), result.get("serverInfo")
    if not isinstance(capabilities, dict) or not isinstance(capabilities.get("tools"), dict):
        raise CheckFailed("The server does not offer MCP tools.")
    if not isinstance(info, dict) or info.get("name") != "groundworkers":
        raise CheckFailed("The server did not identify itself as groundworkers.")
    session.notify("notifications/initialized")
    return f"groundworkers, MCP {result['protocolVersion']}"


def list_tools(session: Session) -> dict[str, dict[str, Any]]:
    """Return every advertised tool, rejecting any tool not marked read-only."""
    tools: dict[str, dict[str, Any]] = {}
    params: dict[str, Any] = {}
    for _ in range(MAX_TOOL_PAGES):
        result = session.request("tools/list", params)
        page = result.get("tools")
        if not isinstance(page, list):
            raise CheckFailed("tools/list returned no tool list.")
        for tool in page:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                raise CheckFailed("tools/list returned a malformed tool.")
            tools[tool["name"]] = tool
        cursor = result.get("nextCursor")
        if cursor is None:
            break
        if not isinstance(cursor, str):
            raise CheckFailed("tools/list returned a malformed cursor.")
        params = {"cursor": cursor}
    else:
        raise CheckFailed("tools/list returned more pages than this check allows.")

    for tool in tools.values():
        annotations = tool.get("annotations")
        if not isinstance(annotations, dict) or annotations.get("readOnlyHint") is not True:
            raise CheckFailed("The server offers a tool that is not marked read-only.")
    return tools


def call_tool(session: Session, tool: str, arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Return (is_error, payload) for an MCP tools/call invocation."""
    result = session.request("tools/call", {"name": tool, "arguments": arguments})
    payload = result.get("structuredContent")
    if not isinstance(payload, dict):
        content = result.get("content")
        try:
            (block,) = content
            payload = json.loads(block["text"])
        except (TypeError, ValueError, KeyError, RecursionError):
            payload = None
    if not isinstance(payload, dict):
        raise CheckFailed(f"{tool} returned an unreadable result.")
    return result.get("isError") is True or payload.get("error") is True, payload


def safe_error_code(payload: Mapping[str, Any]) -> str:
    """Return an allowlisted Groundworkers error code or 'unknown'."""
    code = payload.get("code")
    return code if isinstance(code, str) and code in _ERROR_CODES else "unknown"


def tool_error(tool: str, payload: Mapping[str, Any]) -> CheckFailed:
    code = safe_error_code(payload)
    detail = f" {BACKEND_HELP}" if code == "BACKEND_UNAVAIL" else ""
    return CheckFailed(f"{tool} failed with code {code}.{detail}")


def vocabulary_catalogue_counts(session: Session) -> tuple[int, int]:
    """Return (total_concepts, vocabulary_count) from system_vocabulary_catalogue."""
    is_error, payload = call_tool(session, CATALOGUE_TOOL, {})
    if is_error:
        raise tool_error(CATALOGUE_TOOL, payload)
    rows = payload.get("vocabularies")
    counts = [row.get("concept_count") if isinstance(row, dict) else None
              for row in rows] if isinstance(rows, list) else [None]
    if any(type(count) is not int or count < 0 for count in counts):
        raise CheckFailed(f"{CATALOGUE_TOOL} returned malformed counts.")
    return sum(counts), len(counts)


def _initialize(session: Session) -> str:
    return initialize_session(session)


def _list_tools(session: Session) -> str:
    tools = list_tools(session)
    if not {LOOKUP_TOOL, CATALOGUE_TOOL} <= set(tools):
        # Groundworkers hides tools whose backend probe failed.
        raise CheckFailed(f"{LOOKUP_TOOL} or {CATALOGUE_TOOL} is not offered. {BACKEND_HELP}")
    schema = tools[LOOKUP_TOOL].get("inputSchema")
    if not isinstance(schema, dict) or schema.get("required") != ["concept_id"]:
        raise CheckFailed(f"{LOOKUP_TOOL} does not take exactly one required concept_id.")
    return f"{len(tools)} tools, all marked read-only"


def _call(session: Session, tool: str, arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    return call_tool(session, tool, arguments)


def _tool_error(tool: str, payload: dict[str, Any]) -> CheckFailed:
    return tool_error(tool, payload)


def _starter_vocabulary(session: Session) -> str:
    total, _ = vocabulary_catalogue_counts(session)
    if total != STARTER_CONCEPTS:
        raise CheckFailed(
            f"The vocabulary has {total} concepts, not the {STARTER_CONCEPTS} of the "
            "synthetic starter set. No concept was looked up."
        )
    return f"{STARTER_CONCEPTS} concepts"


def _full_vocabulary(session: Session, min_concepts: int) -> str:
    total, vocab_count = vocabulary_catalogue_counts(session)
    if total < min_concepts:
        raise CheckFailed(
            f"The vocabulary has {total} concepts, below the --vocab-mode full threshold "
            f"of {min_concepts}. Confirm full Athena vocabulary loading before retrying."
        )
    return f"{total} concepts across {vocab_count} vocabularies (>= {min_concepts})"


def _lookup(session: Session, *, vocab_mode: str = "starter") -> str:
    is_error, payload = call_tool(session, LOOKUP_TOOL, {"concept_id": STARTER_CONCEPT["concept_id"]})
    if is_error:
        raise tool_error(LOOKUP_TOOL, payload)
    if vocab_mode == "starter":
        wrong = sorted(
            key for key, value in STARTER_CONCEPT.items()
            if type(payload.get(key)) is not type(value) or payload[key] != value
        )
    else:
        wrong = []
        for key, value in STARTER_CONCEPT.items():
            actual = payload.get(key)
            if key == "concept_name":
                if not isinstance(actual, str) or actual.strip().lower() != value.lower():
                    wrong.append(key)
            elif type(actual) is not type(value) or actual != value:
                wrong.append(key)
        wrong.sort()
    if wrong:
        raise CheckFailed(f"{LOOKUP_TOOL} returned unexpected values for: {', '.join(wrong)}.")
    return "concept 1112807 is RxNorm Aspirin"


def _absent_lookup(session: Session, concept_id: int = ABSENT_CONCEPT_ID) -> str:
    is_error, payload = call_tool(session, LOOKUP_TOOL, {"concept_id": concept_id})
    if not is_error:
        raise CheckFailed(
            f"{LOOKUP_TOOL} returned concept {concept_id}, which is expected to be absent."
        )
    if payload.get("code") != "NOT_FOUND":
        raise tool_error(LOOKUP_TOOL, payload)
    return f"concept {concept_id} is NOT_FOUND"


CHECKS = (
    ("initialize", _initialize),
    ("tools/list", _list_tools),
    ("starter vocabulary", _starter_vocabulary),
    ("concept lookup", _lookup),
    ("absent concept", _absent_lookup),
)


def _checks_for_mode(vocab_mode: str, min_concepts: int | None) -> tuple[tuple[str, Any], ...]:
    if vocab_mode not in VOCAB_MODES:
        raise ValueError(f"Unsupported vocab_mode: {vocab_mode}")
    if vocab_mode == "starter":
        if min_concepts is not None:
            raise Prerequisite("--min-concepts is only valid with --vocab-mode full.")
        return CHECKS
    if min_concepts is None:
        raise Prerequisite(
            f"--min-concepts is required with --vocab-mode full (must be > {STARTER_CONCEPTS})."
        )
    if min_concepts <= STARTER_CONCEPTS:
        raise Prerequisite(
            f"--min-concepts in full mode must be greater than {STARTER_CONCEPTS}."
        )
    return (
        ("initialize", _initialize),
        ("tools/list", _list_tools),
        ("full vocabulary", lambda session: _full_vocabulary(session, min_concepts)),
        ("concept lookup", lambda session: _lookup(session, vocab_mode="full")),
        ("absent concept", lambda session: _absent_lookup(session, FULL_ABSENT_CONCEPT_ID)),
    )


def run(
    env: Mapping[str, str],
    timeout: float,
    *,
    launcher: Sequence[str] = (LAUNCHER,),
    vocab_mode: str = "starter",
    min_concepts: int | None = None,
) -> int:
    """Run every check. ``launcher`` is replaced only by tests, never by an option."""
    try:
        checks = _checks_for_mode(vocab_mode, min_concepts)
        check_prerequisites(env, launcher)
    except Prerequisite as exc:
        print(f"NOT RUN  {exc}")
        return 2

    try:
        with open_session(env, timeout, launcher=launcher) as session:
            name = ""
            try:
                for name, check in checks:
                    print(f"PASS  {name}: {check(session)}", flush=True)
            except CheckFailed as exc:
                print(f"FAIL  {name}: {exc}")
                return 1
    except Prerequisite as exc:
        print(f"NOT RUN  {exc}")
        return 2
    print(f"Groundworkers smoke check passed ({vocab_mode} vocabulary mode).")
    return 0


def _timeout(raw: str) -> int:
    value = int(raw)
    if not 1 <= value <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_TIMEOUT}")
    return value


def _positive_int(raw: str) -> int:
    value = int(raw)
    if value < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Smoke-check the local Groundworkers stdio pilot (starter or full Athena vocabulary)."
    )
    parser.add_argument(
        "--timeout", type=_timeout, default=DEFAULT_TIMEOUT, metavar="SECONDS",
        help=f"limit for the whole conversation (default {DEFAULT_TIMEOUT}, max {MAX_TIMEOUT})",
    )
    parser.add_argument(
        "--vocab-mode", choices=VOCAB_MODES, default="starter",
        help="vocabulary expectation: strict 445-concept 'starter' (default) or 'full' Athena load",
    )
    parser.add_argument(
        "--min-concepts", type=_positive_int, default=None, metavar="N",
        help=f"minimum concept count (required with --vocab-mode full, must be > {STARTER_CONCEPTS})",
    )
    args = parser.parse_args(argv)
    return run(
        os.environ,
        args.timeout,
        vocab_mode=args.vocab_mode,
        min_concepts=args.min_concepts,
    )


if __name__ == "__main__":
    sys.exit(main())
