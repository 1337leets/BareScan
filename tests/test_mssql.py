"""MSSQL version detection via TDS PRELOGIN."""

import unittest

import barescan
from tests.helpers import FakeServer, tds_prelogin_response, tds_server
from tests.test_pipeline import run


class Mssql(unittest.TestCase):

    def test_mssql_version_and_year(self):
        with FakeServer(tds_server(tds_prelogin_response(15, 0, 2000))) as srv:
            r = run(srv, 1433)
        self.assertEqual(r.service, "MSSQL")
        self.assertEqual(r.probe, "mssql-prelogin")
        self.assertEqual(r.text, "Microsoft SQL Server 15.0.2000 (2019) encryption=off")
        self.assertEqual(r.fp, {"fp_service": "MSSQL", "fp_product": "Microsoft SQL Server",
                                "fp_version": "15.0.2000"})

    def test_mssql_request_is_prelogin(self):
        h = tds_server(tds_prelogin_response(15, 0, 2000))
        with FakeServer(h) as srv:
            run(srv, 1433)
        req = h.requests[0]
        self.assertEqual(req[0], 0x12)
        self.assertEqual(int.from_bytes(req[2:4], "big"), len(req))

    def test_mssql_unknown_major(self):
        with FakeServer(tds_server(tds_prelogin_response(17, 0, 100))) as srv:
            r = run(srv, 1433)
        self.assertEqual(r.text, "Microsoft SQL Server 17.0.100 encryption=off")

    def test_mssql_encryption_required(self):
        with FakeServer(tds_server(tds_prelogin_response(16, 0, 1000, encryption=3))) as srv:
            r = run(srv, 1433)
        self.assertEqual(r.text, "Microsoft SQL Server 16.0.1000 (2022) encryption=required")

    def test_mssql_truncations(self):
        full = tds_prelogin_response(15, 0, 2000)
        for n in range(len(full)):
            r = barescan._parse_tds_prelogin(full[:n])
            if r.fp:
                self.assertIn(r.fp["fp_version"], ("", "15.0.2000"))
        self.assertEqual(barescan._parse_tds_prelogin(full).fp["fp_version"], "15.0.2000")

    def test_mssql_deep_odd_port(self):
        with FakeServer(tds_server(tds_prelogin_response(14, 0, 1000))) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "MSSQL")
        self.assertIn("14.0.1000 (2017)", r.text)


if __name__ == "__main__":
    unittest.main()
