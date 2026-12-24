"""Oracle TNS listener detection."""

import unittest

import barescan
from tests.helpers import FakeServer, tns_packet, tns_server
from tests.test_pipeline import run

REFUSE_19C = (b"(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=1189)"
              b"(ERROR_STACK=(ERROR=(CODE=1189)(EMFI=4))))")


class Oracle(unittest.TestCase):

    def test_oracle_old_text_truncations(self):
        full = tns_packet(2, b"TNSLSNR for Linux: Version 11.2.0.2.0 - Production")
        for n in range(len(full)):
            r = barescan._parse_tns_reply(full[:n])
            if r.fp:
                self.assertIn(r.fp["fp_version"], ("", "11.2.0.2.0"), n)

    def test_oracle_vsnnum_decode(self):
        self.assertEqual(barescan.oracle_vsnnum(0x0B200200), "11.2.0.2.0")
        self.assertEqual(barescan.oracle_vsnnum(186647296), "11.2.0.3.0")
        self.assertEqual(barescan.oracle_vsnnum(318767104), "19.0.0.0.0")

    def test_oracle_refuse_with_vsnnum(self):
        with FakeServer(tns_server(4, REFUSE_19C)) as srv:
            r = run(srv, 1521)
        self.assertEqual(r.service, "Oracle")
        self.assertEqual(r.probe, "oracle-tns")
        self.assertEqual(r.text, "Oracle TNS listener 19.0.0.0.0")
        self.assertEqual(r.fp, {"fp_service": "Oracle TNS", "fp_product": "Oracle TNS listener",
                                "fp_version": "19.0.0.0.0"})

    def test_oracle_request_is_version_connect(self):
        h = tns_server(4, REFUSE_19C)
        with FakeServer(h) as srv:
            run(srv, 1521)
        req = h.requests[0]
        self.assertEqual(int.from_bytes(req[:2], "big"), len(req))
        self.assertEqual(req[58:], b"(CONNECT_DATA=(COMMAND=version))")

    def test_oracle_old_version_text(self):
        data = b"TNSLSNR for Linux: Version 11.2.0.2.0 - Production"
        with FakeServer(tns_server(2, data)) as srv:
            r = run(srv, 1521)
        self.assertEqual(r.text, "Oracle TNS listener 11.2.0.2.0")

    def test_oracle_no_version(self):
        with FakeServer(tns_server(4, b"(DESCRIPTION=(ERR=12514))")) as srv:
            r = run(srv, 1521)
        self.assertEqual(r.service, "Oracle")
        self.assertEqual(r.text, "Oracle TNS listener")

    def test_oracle_truncations(self):
        full = tns_packet(4, REFUSE_19C)
        for n in range(len(full)):
            r = barescan._parse_tns_reply(full[:n])
            if r.fp:
                self.assertIn(r.fp["fp_version"], ("", "19.0.0.0.0"), n)
        self.assertEqual(barescan._parse_tns_reply(full).fp["fp_version"], "19.0.0.0.0")

    def test_oracle_deep_odd_port(self):
        with FakeServer(tns_server(4, REFUSE_19C)) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "Oracle")


if __name__ == "__main__":
    unittest.main()
