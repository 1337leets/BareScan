"""PostgreSQL shows whether it offers SSL, which matters for a database that takes connections in the clear.
The probe was checked against a real PostgreSQL in Termux, which answered N."""

import unittest
from unittest import mock

import barescan
from tests.helpers import FakeServer, postgres_ssl
from tests.test_pipeline import run


class PostgresSsl(unittest.TestCase):

    def test_no_ssl(self):
        with FakeServer(postgres_ssl(b"N")) as srv:
            r = run(srv, 5432)
        self.assertEqual(r.text, "Postgres ssl=no")
        self.assertEqual(r.fp["fp_product"], "PostgreSQL")

    def test_ssl_offered(self):
        with FakeServer(postgres_ssl(b"S")) as srv:
            r = run(srv, 5432)
        self.assertEqual(r.text, "Postgres ssl=yes")

    def test_console_line_shows_it(self):
        with FakeServer(postgres_ssl(b"N")) as srv:
            with mock.patch.object(barescan, "priority_probe", lambda port: barescan._PROBES_BY_NAME["postgres-ssl"]):
                rec = barescan.tcp_scan_one("127.0.0.1", srv.port, 0.5, 1, True, "127.0.0.1", False)
        self.assertIn("Postgres ssl=no", barescan.format_line(rec))


if __name__ == "__main__":
    unittest.main()
