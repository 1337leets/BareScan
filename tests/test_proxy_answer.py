"""The SYN proxy check sends a small HTTP request to silent ports, so a target that accepts every port
by design (such as portquiz.net) is told apart from a network that fakes the handshake."""

import time
import unittest
from unittest import mock

import barescan
from tests.helpers import FakeServer, silent, _drain
from tests.test_cidr_cli import Run


def http_after_request(sock, srv):
    """Says nothing until the client speaks, then answers like a web server."""
    if sock.recv(4096).startswith(b"GET"):
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    _drain(sock)


class ProxyAnswer(unittest.TestCase):

    def test_request_gets_an_answer(self):
        with FakeServer(http_after_request) as srv:
            self.assertEqual(barescan._proxy_probe("127.0.0.1", srv.port, 1.0), "answered")

    def test_silent_after_request_is_still_silent_open(self):
        with FakeServer(silent) as srv:
            self.assertEqual(barescan._proxy_probe("127.0.0.1", srv.port, 1.0), "silent_open")

    def test_accept_all_target_is_not_a_proxy(self):
        with FakeServer(http_after_request) as a, FakeServer(http_after_request) as b:
            res = barescan.proxy_check("127.0.0.1", [a.port, b.port], 1.0)
        self.assertFalse(res["suspected"])
        self.assertTrue(res["accepts_all"])
        # The first line of each answer is kept, so a captive portal redirect can be seen in the JSON.
        self.assertEqual(res["answers"], ["HTTP/1.1 200 OK", "HTTP/1.1 200 OK"])

    def test_silent_pair_is_still_suspected_and_runs_in_parallel(self):
        with FakeServer(silent) as a, FakeServer(silent) as b:
            start = time.monotonic()
            res = barescan.proxy_check("127.0.0.1", [a.port, b.port], 1.0)
            elapsed = time.monotonic() - start
        self.assertTrue(res["suspected"])
        self.assertFalse(res["accepts_all"])
        # each port waits twice, one after the other these would take four waits
        self.assertLess(elapsed, barescan.PROXY_DATA_WAIT * 3.2)

    def test_accept_all_notice_in_the_scan(self):
        out, _ = Run(proxy_result={"results": ["answered"] * 2, "suspected": False,
                                   "accepts_all": True})("127.0.0.1")
        self.assertIn(barescan.ACCEPT_ALL_NOTICE, out)
        self.assertIn("or something on the way to it", barescan.ACCEPT_ALL_NOTICE)
        self.assertNotIn("SYN proxy", out)
        summary = out.split("--- Scan summary ---")[1]
        self.assertIn("[!] The target, or something on the way to it, accepts every port", summary)


if __name__ == "__main__":
    unittest.main()
