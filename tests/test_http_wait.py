"""HTTP ports wait longer for a slow first reply, other ports keep the short wait."""

import time
import unittest

import barescan
from tests.helpers import HAVE_TLS, FakeServer, _drain
from tests.test_pipeline import run

HTTP_OK = b"HTTP/1.1 200 OK\r\nServer: LiteSpeed\r\nContent-Length: 0\r\n\r\n"


def slow_http(delay):
    """Answer a GET only after delay seconds, like a site that builds its front page on every request."""
    def h(sock, srv):
        if sock.recv(4096).startswith(b"GET"):
            time.sleep(delay)
            sock.sendall(HTTP_OK)
        _drain(sock)
    return h


def ctx(t):
    return barescan.ProbeCtx(host_header="h", timeout=t)


class ReplyWait(unittest.TestCase):

    def test_http_port_waits_three_times_the_timeout_up_to_three_seconds(self):
        http = barescan._PROBES_BY_NAME["http-get"]
        self.assertEqual(barescan._reply_wait(http, 80, ctx(1.0)), 3.0)
        self.assertAlmostEqual(barescan._reply_wait(http, 443, ctx(0.3)), 0.9)
        self.assertEqual(barescan._reply_wait(http, 8080, ctx(5.0)), 5.0)
        self.assertEqual(barescan._reply_wait(barescan._PROBES_BY_NAME["docker-version"], 2375, ctx(1.0)), 3.0)

    def test_other_ports_keep_the_short_wait(self):
        http = barescan._PROBES_BY_NAME["http-get"]
        self.assertEqual(barescan._reply_wait(http, 4000, ctx(1.0)), 1.0)
        self.assertEqual(barescan._reply_wait(http, None, ctx(0.2)), 0.5)
        self.assertEqual(barescan._reply_wait(barescan._PROBES_BY_NAME["redis-info"], 6379, ctx(1.0)), 1.0)

    def test_slow_site_on_port_80_is_found_by_the_get(self):
        with FakeServer(slow_http(1.0)) as srv:
            r = run(srv, 80)
        self.assertEqual(r.service, "HTTP")
        self.assertEqual(r.probe, "http-get")
        self.assertEqual(r.connections, 1)

    def test_fast_site_does_not_wait(self):
        with FakeServer(slow_http(0.0)) as srv:
            start = time.monotonic()
            r = run(srv, 80)
            elapsed = time.monotonic() - start
        self.assertEqual(r.service, "HTTP")
        self.assertLess(elapsed, 1.0)

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_slow_site_inside_tls_on_443(self):
        with FakeServer(slow_http(1.0), tls=True) as srv:
            r = run(srv, 443)
        self.assertEqual(r.service, "HTTPS")
        self.assertEqual(r.probe, "tls+http-get")


if __name__ == "__main__":
    unittest.main()
