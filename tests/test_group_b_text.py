"""Default port list, Memcached and RTSP detection."""

import unittest

import barescan
from tests.helpers import FakeServer, recorder
from tests.test_pipeline import run

MEMCACHED = b"VERSION 1.6.21\r\n"
RTSP = (b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: GStreamer RTSP server 1.22.0\r\n"
        b"Public: OPTIONS, DESCRIBE\r\n\r\n")
RTSP_BARE = b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS\r\n\r\n"


class DefaultPorts(unittest.TestCase):

    def test_default_ports_include_group_b(self):
        ports = barescan.parse_ports("")
        for p in (554, 2375, 5672, 9200, 11211, 27017):
            self.assertIn(p, ports)
        self.assertEqual(len(ports), 43)


class Memcached(unittest.TestCase):

    def test_memcached_version(self):
        with FakeServer(recorder(MEMCACHED, b"version")) as srv:
            r = run(srv, 11211)
        self.assertEqual(r.service, "Memcached")
        self.assertEqual(r.probe, "memcached-version")
        self.assertEqual(r.text, "Memcached 1.6.21")
        self.assertEqual(r.fp["fp_product"], "Memcached")
        self.assertEqual(r.fp["fp_version"], "1.6.21")

    def test_memcached_request_bytes(self):
        h = recorder(MEMCACHED)
        with FakeServer(h) as srv:
            run(srv, 11211)
        self.assertEqual(h.requests[0], b"version\r\n")

    def test_memcached_error_not_identified(self):
        with FakeServer(recorder(b"ERROR\r\n")) as srv:
            r = run(srv, 11211)
        self.assertEqual(r.service, "")

    def test_memcached_truncations(self):
        for n in range(len(MEMCACHED)):
            r = barescan._parse_memcached(MEMCACHED[:n])
            self.assertIsInstance(r, barescan.ProbeResult)

    def test_memcached_deep_odd_port(self):
        with FakeServer(recorder(MEMCACHED, b"version")) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "Memcached")


class Rtsp(unittest.TestCase):

    def test_rtsp_server_header(self):
        with FakeServer(recorder(RTSP, b"OPTIONS")) as srv:
            r = run(srv, 554)
        self.assertEqual(r.service, "RTSP")
        self.assertEqual(r.probe, "rtsp-options")
        self.assertEqual(r.fp["fp_product"], "GStreamer")
        self.assertEqual(r.fp["fp_version"], "1.22.0")
        self.assertEqual(r.text, "RTSP GStreamer 1.22.0")

    def test_rtsp_server_header_product_only(self):
        rep = b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision-Webs\r\n\r\n"
        with FakeServer(recorder(rep, b"OPTIONS")) as srv:
            r = run(srv, 554)
        self.assertEqual(r.fp["fp_product"], "Hikvision-Webs")
        self.assertEqual(r.fp["fp_version"], "")

    def test_rtsp_version_before_comment(self):
        raw = b"RTSP/1.0 200 OK\r\nServer: VLC/3.0.18 (LIVE555 Streaming Media v2016.11.28)\r\n\r\n"
        fp = barescan._parse_rtsp(raw).fp
        self.assertEqual((fp["fp_product"], fp["fp_version"]), ("VLC", "3.0.18"))

    def test_rtsp_no_server_header(self):
        with FakeServer(recorder(RTSP_BARE, b"OPTIONS")) as srv:
            r = run(srv, 554)
        self.assertEqual(r.service, "RTSP")
        self.assertEqual(r.text, "RTSP")

    def test_rtsp_request_bytes(self):
        h = recorder(RTSP)
        with FakeServer(h) as srv:
            run(srv, 554)
        self.assertEqual(h.requests[0],
                         b"OPTIONS rtsp://127.0.0.1:554/ RTSP/1.0\r\nCSeq: 1\r\n"
                         b"User-Agent: barescan/1.0\r\n\r\n")

    def test_rtsp_truncations(self):
        for n in range(len(RTSP)):
            r = barescan._parse_rtsp(RTSP[:n])
            self.assertIsInstance(r, barescan.ProbeResult)

    def test_rtsp_deep_odd_port(self):
        with FakeServer(recorder(RTSP, b"OPTIONS")) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "RTSP")


if __name__ == "__main__":
    unittest.main()
