"""run_probes: the wait / priority probe / TLS / deep pipeline."""

import socket
import time
import unittest

import barescan
from tests.helpers import (
    HAVE_TLS, FakeServer, banner, close_now, connect, endless, reply_after, silent, stop_after_first,
    tls_or_plain,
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
            start = time.monotonic()
            r = run(srv, 19)
            elapsed = time.monotonic() - start
        self.assertLess(elapsed, T + 2)
        self.assertLessEqual(len(r.raw), barescan.MAX_BANNER_BYTES)

    def test_tls_handshake_hangs(self):
        with FakeServer(silent) as srv:
            start = time.monotonic()
            r = run(srv, 443)
            elapsed = time.monotonic() - start
        http_wait = barescan._reply_wait(barescan._PROBES_BY_NAME["http-get"], 443,
                                         barescan.ProbeCtx(host_header="h", timeout=T))
        self.assertLess(elapsed, min(T + 1.5, 5.0) + 1 + max(0.5, T) + http_wait)
        self.assertEqual(r.service, "")

    def test_second_connection_refused(self):
        with FakeServer(stop_after_first) as srv:
            r = run(srv, 9997, deep=True)
        self.assertEqual(r.service, "")


class ReviewFixes(unittest.TestCase):

    def test_minimal_smtp_banner_on_port_25_is_smtp(self):
        # RFC 5321 does not require the word SMTP in the greeting
        for greeting in (b"220 mx1.example.net ready\r\n", b"220 ****************\r\n"):
            def smtp(sock, srv, g=greeting):
                sock.sendall(g)
                if sock.recv(100).startswith(b"EHLO"):
                    sock.sendall(b"250-mx1.example.net\r\n250 8BITMIME\r\n")
            with FakeServer(smtp) as srv:
                r = run(srv, 25)
            self.assertEqual(r.service, "SMTP", greeting)

    def test_ftp_banner_on_port_21_stays_ftp(self):
        with FakeServer(banner(b"220 ready\r\n")) as srv:
            r = run(srv, 21)
        self.assertEqual(r.service, "FTP")

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_inner_tls_probe_uses_port_probe(self):
        # Redis behind TLS on its usual port: the TLS session must get INFO, not GET
        redis = reply_after(b"INFO", b"$20\r\n# Server\r\nredis_version:7.2.4\r\n")
        with FakeServer(redis, tls=True) as srv:
            r = run(srv, 6379)
        self.assertEqual(r.service, "Redis/TLS")
        self.assertEqual(r.probe, "tls+redis-info")

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_tls_alert_reply_still_tries_tls(self):
        # Java / SChannel style: answer a plaintext request with a TLS alert record
        with FakeServer(tls_or_plain(b"\x15\x03\x01\x00\x02\x02\x46")) as srv:
            r = run(srv, 4443)
        self.assertEqual(r.service, "HTTPS")
        self.assertIn("nginx/1.24.0", r.text)
        self.assertLessEqual(r.connections, 3)

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_plain_http_to_https_port_message_tries_tls(self):
        # nginx: "400 The plain HTTP request was sent to HTTPS port"
        msg = (b"HTTP/1.1 400 Bad Request\r\nServer: nginx\r\n\r\n"
               b"<center>The plain HTTP request was sent to HTTPS port</center>")
        with FakeServer(tls_or_plain(msg)) as srv:
            r = run(srv, 4443)
        self.assertEqual(r.service, "HTTPS")
        self.assertIsNotNone(r.tls)


if __name__ == "__main__":
    unittest.main()
