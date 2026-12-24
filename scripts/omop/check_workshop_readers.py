#!/usr/bin/env python3
"""Check simultaneous read-only notebook connections on synthetic GiBleed.

Run with the OMOP desktop's Python and its existing libpq environment.
By default this opens one connection and checks headroom only. --exercise
opens one connection per seat for one aggregate query, then closes them.
No Hub servers are launched. This checks PostgreSQL, not desktop capacity.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import math
from threading import Barrier, BrokenBarrierError
from time import monotonic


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


class CheckFailed(Exception):
    pass


def connect():
    import psycopg

    return psycopg.connect(
        connect_timeout=5, application_name="omop-workshop-check",
        options="-c default_transaction_read_only=on -c statement_timeout=5000 "
                "-c lock_timeout=1000 -c idle_in_transaction_session_timeout=20000",
    )


def check(seats, exercise=False, opener=connect):
    if not 1 <= seats <= 50:
        raise CheckFailed("Use 1 to 50 seats.")
    with opener() as conn:
        role, ro, classification, people, concepts, cap, slots, readers, clients = (
            conn.execute(PREFLIGHT).fetchone()
        )
    if (role, ro, classification, people, concepts) != (
        "omop_reader", "on", "synthetic-and-open-only", 2694, 445
    ):
        raise CheckFailed("Expected the read-only workshop role and synthetic starter dataset.")
    # Leave at least twenty ordinary slots available to other applications,
    # in addition to the server's reserved connections.
    if cap < 1 or cap - readers < seats or slots - clients < seats + 20:
        raise CheckFailed(f"Insufficient headroom for {seats} readers "
                          f"(role limit {cap}, {readers} busy, {slots - clients} server slots free).")
    if not exercise:
        return f"Headroom for {seats} readers. No concurrent queries were run."

    gate = Barrier(seats, timeout=12)

    def query(_):
        try:
            with opener() as conn:
                conn.execute("SELECT 1")
                gate.wait()  # Every session must be connected at the same time.
                start = monotonic()
                pid, user, mode, people, records = conn.execute(QUERY).fetchone()
                ms = (monotonic() - start) * 1000
                if (user, mode, people, records) != ("omop_reader", "on", 1927, 4380):
                    raise CheckFailed("Unexpected role, transaction mode or aspirin counts.")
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
    return (f"{seats} simultaneous readers returned 1927 people and 4380 records each. "
            f"Query p95 {times[math.ceil(seats * .95) - 1]:.0f} ms, max {max(times):.0f} ms.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seats", default=50, type=int)
    parser.add_argument("--exercise", action="store_true")
    args = parser.parse_args()
    try:
        print(check(args.seats, args.exercise))
    except CheckFailed as exc:
        parser.exit(1, f"{exc}\n")
    except ImportError:
        parser.exit(1, "Use /opt/omop-env/bin/python with psycopg installed.\n")
    except Exception as exc:
        # libpq errors can include host names and login details.
        parser.exit(1, f"Database check failed ({type(exc).__name__}).\n")


if __name__ == "__main__":
    main()
