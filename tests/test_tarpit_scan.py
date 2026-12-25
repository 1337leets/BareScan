"""tcp_scan_one consults the tarpit detector before probing."""

import socket
import time
import unittest
from unittest import mock

import barescan
from barescan import TarpitDetector
from tests.helpers import FakeServer, banner


def suspected_detector():
    d = TarpitDetector()
    for _ in range(barescan.TARPIT_MIN_SILENT):
        d.port_done("open")
        d.probe_done(False)
    assert d.suspected
    return d


def recording_silent():
    def h(sock, srv):
        sock.settimeout(1.0)
        try:
            while True:
                b = sock.recv(4096)
                if not b:
                    break
                h.received.append(b)
        except OSError:
            pass
    h.received = []
    return h


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TarpitScan(unittest.TestCase):

    def test_skips_probe_on_uncommon_port_when_suspected(self):
        d = suspected_detector()
        h = recording_silent()
        with FakeServer(h) as srv:
            self.assertNotIn(srv.port, barescan.COMMON_PORTS)
            start = time.monotonic()
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1", tarpit=d)
            elapsed = time.monotonic() - start
            time.sleep(0.2)
            conns = srv.connections
        self.assertEqual(r["state"], "open")
        self.assertIs(r["responsive"], False)
        self.assertEqual(r["note"], "probing skipped (tarpit suspected)")
        self.assertEqual(h.received, [])
        self.assertEqual(conns, 1)
        self.assertLess(elapsed, 0.5)
        self.assertEqual(d.stats()["skipped"], 1)

    def test_common_port_still_probed_after_suspicion(self):
        d = suspected_detector()
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            ports = dict(barescan.COMMON_PORTS)
            ports[srv.port] = "SSH"
            with mock.patch.object(barescan, "COMMON_PORTS", ports):
                r = barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1", tarpit=d)
        self.assertEqual(r["service"], "SSH")
        self.assertNotIn("note", r)
        self.assertEqual(d.stats()["skipped"], 0)

    def test_reports_to_detector(self):
        d = TarpitDetector()
        with FakeServer(recording_silent()) as srv:
            for _ in range(barescan.TARPIT_MIN_SILENT):
                barescan.tcp_scan_one("127.0.0.1", srv.port, 0.3, 1, True, "127.0.0.1", tarpit=d)
        self.assertTrue(d.suspected)
        d2 = TarpitDetector()
        barescan.tcp_scan_one("127.0.0.1", closed_port(), 0.3, 1, True, "127.0.0.1", tarpit=d2)
        self.assertEqual(d2._finished, 1)
        self.assertEqual(d2._open, 0)

    def test_data_port_reported_as_data(self):
        d = TarpitDetector()
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1", tarpit=d)
        self.assertEqual((d._probed, d._silent), (1, 0))

    def test_no_detector_unchanged(self):
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1")
        self.assertEqual(r["service"], "SSH")


if __name__ == "__main__":
    unittest.main()
