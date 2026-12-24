import contextlib
import itertools
import unittest
from unittest.mock import Mock

from scripts.omop import check_workshop_readers as readers


class ReadersTest(unittest.TestCase):
    def setUp(self):
        self.preflight = ["omop_reader", "on", "synthetic-and-open-only", 2694, 445,
                          55, 97, 0, 2]
        self.sessions = itertools.count()
        self.closed = []
        self.counts = (1927, 4380)

    @contextlib.contextmanager
    def session(self):
        pid = next(self.sessions)
        try:
            conn = Mock()
            row = (pid, "omop_reader", "on", *self.counts) if pid else self.preflight
            conn.execute.return_value.fetchone.return_value = row
            yield conn
        finally:
            self.closed.append(pid)

    def test_default_is_one_preflight_without_load(self):
        self.assertIn("No concurrent", readers.check(50, opener=self.session))
        self.assertEqual(self.closed, [0])

    def test_bounds_fail_before_connecting(self):
        for seats in (0, 51):
            with self.assertRaises(readers.CheckFailed):
                readers.check(seats, True, self.session)
        self.assertFalse(self.closed)

    def test_wrong_source_access_and_insufficient_capacity_abort(self):
        for i, wrong in enumerate(["postgres", "off", "other", 1000, 999, 40, 66, 6, 28]):
            with self.subTest(column=i):
                self.setUp()
                self.preflight[i] = wrong
                with self.assertRaises(readers.CheckFailed):
                    readers.check(50, True, self.session)
                self.assertEqual(self.closed, [0])

    def test_every_connection_closes(self):
        result = readers.check(5, True, self.session)
        self.assertIn("5 simultaneous readers", result)
        self.assertCountEqual(self.closed, range(6))

    def test_every_worker_must_see_the_reference_counts(self):
        self.counts = (1927, 0)
        with self.assertRaises(readers.CheckFailed):
            readers.check(4, True, self.session)
        self.assertCountEqual(self.closed, range(5))

    def test_login_failure_releases_the_other_workers(self):
        def failed_login():
            if len(self.closed) and not failed_login.triggered:
                failed_login.triggered = True
                raise ConnectionError
            return self.session()

        failed_login.triggered = False
        with self.assertRaises(ConnectionError):
            readers.check(4, True, failed_login)
        # Pending work may be cancelled before opening a connection.
        self.assertCountEqual(self.closed, range(next(self.sessions)))
