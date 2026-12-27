"""AMQP detection from the Connection.Start frame."""

import unittest

import barescan
from tests.helpers import FakeServer, amqp_connection_start, amqp_longstr, amqp_table, recorder
from tests.test_pipeline import run

RABBIT = [
    (b"capabilities", b"F", amqp_table([(b"publisher_confirms", b"t", b"\x01")])),
    (b"cluster_name", b"S", amqp_longstr(b"rabbit@host")),
    (b"product", b"S", amqp_longstr(b"RabbitMQ")),
    (b"version", b"S", amqp_longstr(b"3.12.10")),
]
START = amqp_connection_start(RABBIT)


class Amqp(unittest.TestCase):

    def test_amqp_product_version(self):
        with FakeServer(recorder(START, b"AMQP")) as srv:
            r = run(srv, 5672)
        self.assertEqual(r.service, "AMQP")
        self.assertEqual(r.probe, "amqp-header")
        self.assertEqual(r.text, "AMQP RabbitMQ 3.12.10")
        self.assertEqual(r.fp, {"fp_service": "AMQP", "fp_product": "RabbitMQ", "fp_version": "3.12.10"})

    def test_amqp_request_bytes(self):
        h = recorder(START)
        with FakeServer(h) as srv:
            run(srv, 5672)
        self.assertEqual(h.requests[0], b"AMQP\x00\x00\x09\x01")

    def test_amqp_version_refused(self):
        with FakeServer(recorder(b"AMQP\x00\x00\x09\x01", b"AMQP")) as srv:
            r = run(srv, 5672)
        self.assertEqual(r.service, "AMQP")
        self.assertEqual(r.text, "AMQP (version refused)")
        self.assertEqual(r.fp["fp_version"], "")

    def test_amqp_unknown_type_stops(self):
        frame = amqp_connection_start([(b"odd", b"?", b"\x00"), (b"product", b"S", amqp_longstr(b"RabbitMQ"))])
        with FakeServer(recorder(frame, b"AMQP")) as srv:
            r = run(srv, 5672)
        self.assertEqual(r.service, "AMQP")
        self.assertEqual(r.fp["fp_product"], "")

    def test_amqp_truncations(self):
        for n in range(len(START)):
            r = barescan._parse_amqp(START[:n])
            self.assertIsInstance(r, barescan.ProbeResult)

    def test_amqp_deep_odd_port(self):
        with FakeServer(recorder(START, b"AMQP")) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "AMQP")


if __name__ == "__main__":
    unittest.main()
