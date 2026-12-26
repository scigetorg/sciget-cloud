"""The controller of the airlock: takes the submissions of the sessions into the records, starts
and ends their runs, and closes and removes what a run leaves.

One process. Contract: docs/tre-airlock.md, "Submission" and "The controller". It logs
ids, states and roles, and an exception by its type only: the text of one can carry the
code or the purpose of a submission.
"""

import json
import logging
import os
import pathlib
import re
import signal
import sys
import threading
import time

import psycopg2
from airlock_execution import Executions
from airlock_kubernetes import Kubernetes
from airlock_runs import Reaper, sweep, without_kubernetes
from tre_db import connect, role_prefix

CONFIG = pathlib.Path("/etc/airlock-controller/config.json")
# Checked here too, because the chart cannot see Secrets the operator created.
STRONG = r"[!-~]{32,}"
PASSWORDS = ("AIRLOCK_CONTROLLER_PASSWORD", "TRE_AIRLOCK_PASSWORD")
LOGINS = {"records": ("airlock_controller", PASSWORDS[0]), "tre": ("tre_airlock", PASSWORDS[1])}

PASS_SECONDS = 10
WATCH_SECONDS = 5
ROWS_IN_A_PASS = 100
LINE_LENGTH = 200
TAB_LENGTH = 8
# Of the airlock's database. 1 is that of the limits, in records.sql.
CONTROLLER_LOCK = 2
# How the TRE database tells the connection of a main loop from that of a reaper.
MAIN_LOOP, REAPER = "airlock-controller", "airlock-reaper"
# How long to wait until the connection of a former holder of the lock is gone.
FORMER_SECONDS = 5
# For each statement of a reaper that has no shorter limit, such as a look at pg_stat_activity.
REAPER_SETTINGS = " -c statement_timeout=5000"
# Both ends give up a connection whose other end is gone. So the lock of a controller
# that was lost with its node is free again within about a minute.
KEEPALIVE = {"keepalives_idle": 30, "keepalives_interval": 10, "keepalives_count": 3}
SERVER_KEEPALIVE = " ".join(f"-c tcp_{name}={value}" for name, value in KEEPALIVE.items())

SESSION_ROLE = re.compile(r"tre_s_[0-9a-f]{24}_[0-9a-f]{8}")
CODE = re.compile(r"[\x20-\x7e\n\t]*")
# ASCII without the controls, and Latin letters: U+00D7 and U+00F7 are signs.
PURPOSE = re.compile(r"[\x20-\x7e\n\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u017f]*")

log = logging.getLogger("airlock")


def read_passwords(environ):
    wrong = [name for name in PASSWORDS if not re.fullmatch(STRONG, environ.get(name, ""))]
    if wrong:
        raise SystemExit(
            "passwords that are missing, too short, or contain a space or line break:"
            f" {', '.join(wrong)}. See docs/tre-airlock.md"
        )
    return {name: environ[name] for name in PASSWORDS}


def requester(role, allowed_users):
    """The user to whom the hub gave this role, or None."""
    if not SESSION_ROLE.fullmatch(role):
        return None
    return next((name for name in allowed_users if role.startswith(role_prefix(name) + "_")), None)


def fault(code, purpose):
    """Why this text is not allowed, without a part of it, or None."""
    if not CODE.fullmatch(code):
        return "the code has a character that is not allowed"
    if any(len(line) + (TAB_LENGTH - 1) * line.count("\t") > LINE_LENGTH for line in code.split("\n")):
        return f"the code has a line of more than {LINE_LENGTH} characters"
    if not PURPOSE.fullmatch(purpose):
        return "the purpose has a character that is not allowed"
    return None


class Controller:
    def __init__(self, settings, passwords, drain, kubernetes):
        self.settings = settings
        self.passwords = passwords
        self.drain = drain
        self.allowed_users = settings["allowedUsers"]
        self.kubernetes = kubernetes
        self.executions = Executions(settings, kubernetes)
        # Open between two passes. Every statement is its own transaction, so when a call
        # has returned it is committed, and no snapshot is kept open.
        self.records = self.tre = None
        # The submissions that stay for an operator, each logged once.
        self.refused = set()

    def connect(self, name, application=MAIN_LOOP):
        """A new connection to "tre" or "records"."""
        user, password = LOGINS[name]
        connection = connect(
            **self.settings[name], user=user, password=self.passwords[password],
            application_name=application, settings=SERVER_KEEPALIVE + (REAPER_SETTINGS if application == REAPER else ""), **KEEPALIVE,
        )
        connection.autocommit = True
        return connection

    def close(self):
        for connection in (self.records, self.tre):
            if connection:
                connection.close()
        self.records = self.tre = None

    def run_once(self):
        """One pass. False when another controller is at work."""
        if not self.records:
            records = self.connect("records")
            with records.cursor() as cursor:
                cursor.execute("SELECT pg_try_advisory_lock(%s)", (CONTROLLER_LOCK,))
                if not cursor.fetchone()[0]:
                    records.close()
                    return False
            self.records = records
        with self.records.cursor() as records:
            self.fail_removed(records)
            # New after each time that this one got the lock, because `close` ends both.
            if not self.tre:
                try:
                    self.tre = self.connect("tre")
                except psycopg2.OperationalError:
                    self.executions.give_up(records)
                    raise
                self.end_former_holder(records)
            left = sweep(self.tre, self.records, self.kubernetes)
            with self.tre.cursor() as tre:
                if self.drain:
                    self.executions.drain(records, tre)
                else:
                    self.take_in(records, tre)
                    with without_kubernetes("nothing more is started"):
                        self.executions.start(records, tre, self.prove_lock)
                    self.executions.finish(records, tre)
            if left:
                log.error("pass ended with Jobs that could not be deleted, the next one tries again: jobs=%s", left)
        return True

    def end_former_holder(self, records):
        """End what another main loop has in the TRE database, and wait until it is gone.

        One that lost the lock can be anywhere in a pass. It cannot write after this, because it
        gets a new connection only in a pass that has the lock: whatever it did, it did before
        the first step of this one.

        This one can have lost the lock too. So it proves the lock after it has listed the others:
        whoever is in the list is not the holder, and one that comes later is not ended.
        """
        others = ("FROM pg_stat_activity WHERE usename = current_user AND application_name = %s"
                  " AND pid <> pg_backend_pid()")  # fmt: skip
        with self.tre.cursor() as tre:
            tre.execute(f"SELECT pid, backend_start {others}", (MAIN_LOOP,))
            former = tre.fetchall()
            self.prove_lock(records)
            for pid, started in former:
                tre.execute("SELECT pg_terminate_backend(pid, %s) FROM pg_stat_activity WHERE pid = %s AND backend_start = %s",
                            (FORMER_SECONDS * 1000, pid, started))  # fmt: skip
                for [ended] in tre.fetchall():
                    log.warning("connection of a former controller %s: pid=%s", "ended" if ended else "is still there", pid)
            tre.execute(f"SELECT count(*) {others}", (MAIN_LOOP,))
            if tre.fetchone()[0]:
                raise RuntimeError("the connection of a former controller is still there")

    @staticmethod
    def prove_lock(records):
        """An error if the lock is gone: it lives exactly as long as this connection."""
        records.execute("SELECT 1")

    def fail_removed(self, records):
        """End what waits of a person who is not in the list any more."""
        records.execute("SELECT id, requester FROM airlock.export_state WHERE state = 'submitted' ORDER BY received_at, id")
        for export, person in records.fetchall():
            if person not in self.allowed_users:
                records.execute(
                    "SELECT airlock.fail(%s, 'system', 'the requester is not in allowedUsers any more', NULL)", (export,))
                log.warning("export failed, its requester is not allowed any more: export=%s", export)

    def take_in(self, records, tre):
        """Move submissions into the records, oldest first, then have the budget set back."""
        tre.execute(
            # The time as text: Python has no date for each one of Postgres.
            "SELECT id::text, session_role::text, submitted_at::text, entrypoint, purpose, code"
            " FROM airlock.submission ORDER BY submission.submitted_at, submission.id LIMIT %s", (ROWS_IN_A_PASS,))
        all_gone = True
        for submission, role, submitted_at, entrypoint, purpose, code in tre.fetchall():
            person = requester(role, self.allowed_users)
            if person is None:
                # The next controller can have another list of users.
                self.prove_lock(records)
                log.warning("submission dropped, not from a session of an allowed user: submission=%s role=%s", submission, role)
            else:
                why = fault(code, purpose)
                try:
                    records.execute(
                        "SELECT airlock.take_in(%s, %s, %s, %s, %s, %s, %s, %s)",
                        (submission, person, role, submitted_at, entrypoint, purpose, psycopg2.Binary(code.encode()), why))
                except psycopg2.errors.UniqueViolation:
                    all_gone = False
                    if submission not in self.refused:
                        self.refused.add(submission)
                        log.error("submission stays for an operator, another one with its id is on record:"
                                  " submission=%s role=%s", submission, role)
                    continue
                [export] = records.fetchone()
                if export is None:
                    log.warning("submission dropped, beyond the limit of its user: submission=%s role=%s", submission, role)
                else:
                    log.info("submission taken in: submission=%s role=%s export=%s%s", submission, role, export,
                             " state=failed" if why else "")
            # Only now. After a crash before this, the same row gives the same export.
            tre.execute("DELETE FROM airlock.submission WHERE id = %s", (submission,))
        if all_gone:
            self.prove_lock(records)
            tre.execute("SELECT airlock.reset_budget()")

    def run_forever(self):
        waiting = False
        while True:
            try:
                working = self.run_once()
                if not working and not waiting:
                    log.warning("another controller is at work, waiting")
                waiting = not working
            except Exception as error:
                log.error("pass ended, trying again: %s", type(error).__name__)
                self.close()
            time.sleep(PASS_SECONDS)


def main():
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)s %(message)s")
    # Process 1 gets no default action for a signal. A pass may stop at any point.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit())
    loaded = CONFIG.read_bytes()
    kubernetes = Kubernetes(os.environ["KUBERNETES_SERVICE_HOST"], os.environ["KUBERNETES_SERVICE_PORT"])
    controller = Controller(json.loads(loaded), read_passwords(os.environ), os.environ["AIRLOCK_DRAIN"] == "true", kubernetes)
    log.info("controller starts: drain=%s", controller.drain)
    # The deadlines hold without the lock and without the records.
    reaper = Reaper(lambda: controller.connect("tre", REAPER), controller.settings["statementTimeout"])
    threads = [threading.Thread(target=loop, daemon=True) for loop in (controller.run_forever, reaper.run_forever)]
    for thread in threads:
        thread.start()
    # Neither ends by itself. Without one of them the process ends, and Kubernetes starts it again.
    while all(thread.is_alive() for thread in threads):
        time.sleep(WATCH_SECONDS)
        if CONFIG.read_bytes() != loaded:
            log.info("the configuration changed, starting again")
            return


if __name__ == "__main__":
    main()
