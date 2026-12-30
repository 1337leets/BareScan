"""Erlang epmd: one NAMES request lists the Erlang nodes on the host and their ports, without any login."""

import struct
import unittest

import barescan
from tests.helpers import FakeServer, recorder
from tests.test_pipeline import run

REPLY = struct.pack(">I", 4369) + b"name rabbit at port 25672\nname couch at port 9100\n"


class Epmd(unittest.TestCase):

    def test_request_is_names_req(self):
        h = recorder(REPLY)
        with FakeServer(h) as srv:
            run(srv, 4369)
        self.assertEqual(h.requests[0], b"\x00\x01n")

    def test_nodes_are_listed(self):
        with FakeServer(recorder(REPLY, b"\x00\x01n")) as srv:
            r = run(srv, 4369)
        self.assertEqual(r.service, "EPMD")
        self.assertEqual(r.text, "epmd rabbit=25672 couch=9100")
        self.assertEqual(r.fp["fp_product"], "Erlang epmd")

    def test_no_nodes(self):
        with FakeServer(recorder(struct.pack(">I", 4369), b"\x00\x01n")) as srv:
            r = run(srv, 4369)
        self.assertEqual(r.text, "epmd (no nodes registered)")

    def test_other_replies_are_not_epmd(self):
        for raw in (b"HTTP/1.1 400 Bad Request\r\n\r\n", b"\x00\x00", b"\x12\x34\x56\x78name x"):
            self.assertNotEqual(barescan._parse_epmd(raw).service, "EPMD", raw)

    def test_truncations(self):
        for n in range(len(REPLY)):
            self.assertIsInstance(barescan._parse_epmd(REPLY[:n]), barescan.ProbeResult)

    def test_deep_odd_port(self):
        with FakeServer(recorder(REPLY, b"\x00\x01n")) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "EPMD")


if __name__ == "__main__":
    unittest.main()
