"""run_probes: the wait / priority probe / TLS / deep pipeline."""

import socket
import time
import unittest

import barescan
from tests.helpers import (
    HAVE_TLS, FakeServer, banner, close_now, connect, endless, reply_after, silent, stop_after_first,
)

T = 0.5
HTTP_OK = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n"


def run(srv, port, deep=False, timeout=T):
    first = connect(srv)
    try:
        return barescan.run_probes(
            port,
            barescan.ProbeCtx(host_header="127.0.0.1", timeout=timeout),
            first,
            lambda: socket.create_connection(("127.0.0.1", srv.port), 2),
            deep=deep,
        )
    finally:
        first.close()


class Pipeline(unittest.TestCase):

    def test_ssh_on_nonstandard_port(self):
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            r = run(srv, 2222)
        self.assertEqual(r.service, "SSH")
        self.assertEqual(r.probe, "null")
        self.assertEqual(r.connections, 1)
        self.assertIn("OpenSSH_9.6", r.text)

    def test_http_on_nonstandard_port(self):
        with FakeServer(reply_after(b"GET", HTTP_OK)) as srv:
            r = run(srv, 8081)
        self.assertEqual(r.service, "HTTP")
        self.assertEqual(r.probe, "http-get")
        self.assertIn("nginx/1.24.0", r.text)

    def test_smtp_banner_then_ehlo_on_same_socket(self):
        def smtp(sock, srv):
            sock.sendall(b"220 mail.test ESMTP Postfix\r\n")
            if sock.recv(100).startswith(b"EHLO"):
                sock.sendall(b"250-mail.test\r\n250 STARTTLS\r\n")
        with FakeServer(smtp) as srv:
            r = run(srv, 25)
        self.assertEqual(r.service, "SMTP")
        self.assertIn("Postfix", r.text)
        self.assertEqual(r.connections, 1)

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_tls_http_on_nonstandard_port(self):
        with FakeServer(reply_after(b"GET", HTTP_OK), tls=True) as srv:
            r = run(srv, 4443)
        self.assertEqual(r.service, "HTTPS")
        self.assertEqual(r.probe, "tls+http-get")
        self.assertEqual(r.tls["subject"]["CN"], "lab-router.local")
        self.assertEqual(r.connections, 2)

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_tls_first_on_known_tls_port(self):
        with FakeServer(reply_after(b"GET", HTTP_OK), tls=True) as srv:
            r = run(srv, 443)
        self.assertEqual(r.service, "HTTPS")
        self.assertEqual(r.connections, 1)

    def test_plain_http_on_tls_port_falls_back(self):
        with FakeServer(reply_after(b"GET", HTTP_OK)) as srv:
            r = run(srv, 443)
        self.assertEqual(r.service, "HTTP")
        self.assertLessEqual(r.connections, 2)

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_tls_only_silent(self):
        with FakeServer(silent, tls=True) as srv:
            r = run(srv, 4443)
        self.assertEqual(r.service, "TLS")
        self.assertTrue(r.text.startswith("TLS "))
        self.assertTrue(r.raw)

    def test_default_budget_silent_port(self):
        with FakeServer(silent) as srv:
            r = run(srv, 9999)
            time.sleep(0.2)
            self.assertLessEqual(srv.connections, 3)
        self.assertLessEqual(r.connections, 3)
        self.assertEqual(r.service, "")

    def test_deep_finds_redis_on_odd_port(self):
        redis = reply_after(b"INFO", b"$20\r\n# Server\r\nredis_version:7.2.4\r\n")
        with FakeServer(redis) as srv:
            self.assertEqual(run(srv, 7000).service, "")
        with FakeServer(redis) as srv:
            r = run(srv, 7000, deep=True)
        self.assertEqual(r.service, "Redis")
        self.assertEqual(r.probe, "redis-info")

    # --- Review Focus ---

    def test_close_immediately(self):
        with FakeServer(close_now) as srv:
            r = run(srv, 9998)
        self.assertEqual(r.service, "")
        self.assertEqual(r.raw, b"")

    def test_endless_stream_bounded(self):
        with FakeServer(endless) as srv:
            start = time.time()
            r = run(srv, 19)
            elapsed = time.time() - start
        self.assertLess(elapsed, T + 2)
        self.assertLessEqual(len(r.raw), barescan.MAX_BANNER_BYTES)

    def test_tls_handshake_hangs(self):
        with FakeServer(silent) as srv:
            start = time.time()
            r = run(srv, 443)
            elapsed = time.time() - start
        self.assertLess(elapsed, min(T + 1.5, 5.0) + 1 + 2 * max(0.5, T))
        self.assertEqual(r.service, "")

    def test_second_connection_refused(self):
        with FakeServer(stop_after_first) as srv:
            r = run(srv, 9997, deep=True)
        self.assertEqual(r.service, "")


if __name__ == "__main__":
    unittest.main()
