#!/usr/bin/env python3
"""Check simultaneous read-only notebook connections on synthetic OMOP CDM.

Run with the OMOP desktop's Python and its existing libpq environment.
By default this opens one connection and checks headroom only in strict
``starter`` mode (2,694 people, 445 concepts). Pass ``--vocab-mode full`` with
explicit ``--expect-people`` and ``--expect-min-concepts`` after a full Athena
vocabulary load. ``--exercise`` opens one connection per seat for one
aggregate query, then closes them.

No Hub servers are launched. PostgreSQL connection headroom alone does not
establish cluster node CPU, RAM, ephemeral storage, or FUSE seat capacity.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import math
from threading import Barrier, BrokenBarrierError
from time import monotonic

VOCAB_MODES = ("starter", "full")
STARTER_PEOPLE = 2694
STARTER_CONCEPTS = 445
FULL_DEFAULT_MIN_CONCEPTS = 10_000
CHART_DEFAULT_READER_LIMIT = 40

PREFLIGHT = """
SELECT current_user, current_setting('transaction_read_only'),
       (SELECT value FROM cdm.sciget_vre_metadata WHERE key='data_classification'),
       (SELECT count(*) FROM cdm.person),
       (SELECT count(*) FROM vocab.concept),
       (SELECT rolconnlimit FROM pg_roles WHERE rolname = current_user),
       current_setting('max_connections')::int
         - current_setting('superuser_reserved_connections')::int
         - coalesce(current_setting('reserved_connections', true)::int, 0),
       count(*) FILTER (WHERE usename=current_user),
       count(*)
FROM pg_stat_activity
WHERE (backend_type='client backend' OR backend_type IS NULL) AND pid <> pg_backend_pid()
"""
QUERY = """
SELECT pg_backend_pid(), current_user, current_setting('transaction_read_only'),
       count(DISTINCT person_id), count(*)
FROM cdm.drug_exposure WHERE drug_concept_id=19059056
"""
FULL_QUERY = """
SELECT pg_backend_pid(), current_user, current_setting('transaction_read_only'),
       count(DISTINCT person_id), count(*)
FROM cdm.person
"""


class CheckFailed(Exception):
    pass


def connect():
    import psycopg

    return psycopg.connect(
        connect_timeout=5, application_name="omop-workshop-check",
        options="-c default_transaction_read_only=on -c statement_timeout=5000 "
                "-c lock_timeout=1000 -c idle_in_transaction_session_timeout=20000",
    )


def _validate_mode_args(vocab_mode, expect_people, expect_min_concepts):
    if vocab_mode not in VOCAB_MODES:
        raise CheckFailed(f"Unsupported --vocab-mode {vocab_mode!r}; use starter or full.")
    if vocab_mode == "starter":
        if expect_people is not None or expect_min_concepts is not None:
            raise CheckFailed(
                "--expect-people and --expect-min-concepts are only valid with --vocab-mode full."
            )
        return STARTER_PEOPLE, STARTER_CONCEPTS
    if expect_people is None or expect_min_concepts is None:
        raise CheckFailed(
            "--expect-people and --expect-min-concepts are both required with --vocab-mode full."
        )
    if expect_people < 1:
        raise CheckFailed("--expect-people must be >= 1.")
    if expect_min_concepts <= STARTER_CONCEPTS:
        raise CheckFailed(
            f"--expect-min-concepts in full mode must be greater than {STARTER_CONCEPTS}."
        )
    return expect_people, expect_min_concepts


def check(
    seats,
    exercise=False,
    opener=connect,
    *,
    vocab_mode="starter",
    expect_people=None,
    expect_min_concepts=None,
):
    if not 1 <= seats <= 50:
        raise CheckFailed("Use 1 to 50 seats.")
    target_people, min_concepts = _validate_mode_args(
        vocab_mode, expect_people, expect_min_concepts
    )
    with opener() as conn:
        role, ro, classification, people, concepts, cap, slots, readers, clients = (
            conn.execute(PREFLIGHT).fetchone()
        )
    if (role, ro, classification) != ("omop_reader", "on", "synthetic-and-open-only"):
        raise CheckFailed("Expected the read-only workshop role and synthetic dataset classification.")
    if vocab_mode == "starter":
        if (people, concepts) != (STARTER_PEOPLE, STARTER_CONCEPTS):
            raise CheckFailed("Expected the read-only workshop role and synthetic starter dataset.")
    else:
        if target_people is not None and people != target_people:
            raise CheckFailed(
                f"Expected {target_people} people in cdm.person, found {people}."
            )
        if people < 1:
            raise CheckFailed("Expected a populated synthetic CDM (cdm.person has 0 rows).")
        if concepts < min_concepts:
            raise CheckFailed(
                f"Expected at least {min_concepts} concepts in vocab.concept for --vocab-mode full, "
                f"found {concepts}."
            )

    free_server_slots = slots - clients
    if cap < 1:
        raise CheckFailed(
            f"omop_reader rolconnlimit is {cap} (must be >= {seats}). Set "
            "cdmPostgres.roleLimits.readerConnectionLimit >= requested seats, enable "
            "cdmPostgres.bootstrapJob.enabled=true, and bump cdmPostgres.bootstrapJob.revision "
            "on an existing PVC."
        )
    if cap < seats:
        default_note = (
            f" (charts/omop defaults cdmPostgres.roleLimits.readerConnectionLimit to "
            f"{CHART_DEFAULT_READER_LIMIT})"
            if cap <= CHART_DEFAULT_READER_LIMIT
            else ""
        )
        raise CheckFailed(
            f"Insufficient role connection limit for {seats} seats: PostgreSQL omop_reader "
            f"rolconnlimit is {cap}{default_note} ({readers} busy, {free_server_slots} server "
            f"slots free). Raise cdmPostgres.roleLimits.readerConnectionLimit (for example to "
            f"{seats + 5}) and, on an existing PVC, run cdmPostgres.bootstrapJob.enabled=true "
            "with a bumped cdmPostgres.bootstrapJob.revision so ALTER ROLE applies. Note: DB "
            "connection headroom alone does not establish node CPU, RAM, or FUSE seat capacity."
        )
    # Leave at least twenty ordinary slots available to other applications,
    # in addition to the server's reserved connections.
    if cap - readers < seats or free_server_slots < seats + 20:
        raise CheckFailed(
            f"Insufficient headroom for {seats} readers "
            f"(role limit {cap}, {readers} busy, {free_server_slots} server slots free)."
        )
    if not exercise:
        return (
            f"Headroom for {seats} readers (mode={vocab_mode}, people={people}, "
            f"concepts={concepts}, role limit={cap}, {readers} busy, "
            f"{free_server_slots} server slots free). No concurrent queries were run. "
            "DB headroom alone does not establish node CPU, RAM, or FUSE seat capacity."
        )

    gate = Barrier(seats, timeout=12)
    exercise_sql = QUERY if vocab_mode == "starter" else FULL_QUERY
    expected_counts = (1927, 4380) if vocab_mode == "starter" else (people, people)

    def query(_):
        try:
            with opener() as conn:
                conn.execute("SELECT 1")
                gate.wait()  # Every session must be connected at the same time.
                start = monotonic()
                pid, user, mode, distinct_people, records = conn.execute(exercise_sql).fetchone()
                ms = (monotonic() - start) * 1000
                if (user, mode, distinct_people, records) != ("omop_reader", "on", *expected_counts):
                    raise CheckFailed(
                        "Unexpected role, transaction mode or aggregate counts."
                    )
                return pid, ms
        except BrokenBarrierError:
            return None
        except Exception:
            gate.abort()
            raise

    with ThreadPoolExecutor(max_workers=seats) as pool:
        results = list(pool.map(query, range(seats)))
    if len({row[0] for row in results if row}) != seats:
        raise CheckFailed("Could not confirm one simultaneous database session per seat.")
    times = sorted(row[1] for row in results)
    p95 = times[math.ceil(seats * .95) - 1]
    if vocab_mode == "starter":
        return (
            f"{seats} simultaneous readers returned 1927 people and 4380 records each. "
            f"Query p95 {p95:.0f} ms, max {max(times):.0f} ms. "
            "DB headroom alone does not establish node CPU, RAM, or FUSE seat capacity."
        )
    return (
        f"{seats} simultaneous readers returned {people} people across {concepts} concepts "
        f"(mode=full). Query p95 {p95:.0f} ms, max {max(times):.0f} ms. "
        "DB headroom alone does not establish node CPU, RAM, or FUSE seat capacity."
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seats", default=50, type=int)
    parser.add_argument("--exercise", action="store_true")
    parser.add_argument(
        "--vocab-mode",
        choices=VOCAB_MODES,
        default="starter",
        help="strict 445-concept 'starter' (default) or 'full' Athena vocabulary mode",
    )
    parser.add_argument(
        "--expect-people",
        type=int,
        default=None,
        help="expected cdm.person row count (required with --vocab-mode full)",
    )
    parser.add_argument(
        "--expect-min-concepts",
        type=int,
        default=None,
        help=f"minimum vocab.concept row count (required with --vocab-mode full, must be > {STARTER_CONCEPTS})",
    )
    args = parser.parse_args(argv)
    try:
        print(
            check(
                args.seats,
                args.exercise,
                vocab_mode=args.vocab_mode,
                expect_people=args.expect_people,
                expect_min_concepts=args.expect_min_concepts,
            )
        )
    except CheckFailed as exc:
        parser.exit(1, f"{exc}\n")
    except ImportError:
        parser.exit(1, "Use /opt/omop-env/bin/python with psycopg installed.\n")
    except Exception as exc:
        # libpq errors can include host names and login details.
        parser.exit(1, f"Database check failed ({type(exc).__name__}).\n")


if __name__ == "__main__":
    main()
