"""
Characterization tests: what tcp_probe_banner recognises on each service's
standard port. They pin the behaviour that the probe pipeline must keep.
"""

import unittest

import barescan
from tests.helpers import (
    HAVE_TLS, FakeServer, banner, mysql_handshake, postgres_ssl, probe_old, rdp, reply_after,
)

HTTP_OK = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n"
IMAP_OK = b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n"
POP3_OK = b"+OK Dovecot ready.\r\n"


class StandardPorts(unittest.TestCase):

    def check(self, port, handler, marker, tls=False, timeout=1.0):
        with FakeServer(handler, tls=tls) as srv:
            text, raw = probe_old(port, srv, timeout)
        self.assertIn(marker, text)
        self.assertTrue(raw)

    def test_http_standard_port(self):
        self.check(80, reply_after((b"HEAD", b"GET"), HTTP_OK), "nginx/1.24.0")

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_https_standard_port(self):
        self.check(443, reply_after((b"HEAD", b"GET"), HTTP_OK), "nginx/1.24.0", tls=True)

    def test_smtp_standard_port(self):
        self.check(25, banner(b"220 mail.test ESMTP Postfix\r\n"), "Postfix")

    def test_ftp_standard_port(self):
        self.check(21, banner(b"220 (vsFTPd 3.0.5)\r\n"), "vsFTPd")

    def test_ssh_standard_port(self):
        self.check(22, banner(b"SSH-2.0-OpenSSH_9.6\r\n"), "OpenSSH_9.6")

    def test_telnet_standard_port(self):
        self.check(23, banner(b"\xff\xfd\x18\xff\xfd\x20login: "), "login:")

    def test_pop3_standard_port(self):
        self.check(110, banner(POP3_OK), "Dovecot")

    def test_imap_standard_port(self):
        self.check(143, banner(IMAP_OK), "IMAP4rev1")

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_imaps_standard_port(self):
        self.check(993, banner(IMAP_OK), "IMAP4rev1", tls=True)

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_pop3s_standard_port(self):
        self.check(995, banner(POP3_OK), "+OK", tls=True)

    def test_mysql_standard_port(self):
        self.check(3306, mysql_handshake, "8.0.36")

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_rdp_credssp_standard_port(self):
        self.check(3389, rdp(selected=2), "RDP security=CredSSP")

    def test_rdp_failure_standard_port(self):
        self.check(3389, rdp(failure=2), "SSL_NOT_ALLOWED_BY_SERVER")

    def test_redis_standard_port(self):
        self.check(6379, reply_after(b"INFO", b"$20\r\n# Server\r\nredis_version:7.2.4\r\n"), "redis_version")

    def test_vnc_standard_port(self):
        self.check(5900, banner(b"RFB 003.008\n"), "RFB 003.008")

    def test_postgres_standard_port(self):
        self.check(5432, postgres_ssl(b"N"), "Postgres SSLResponse: N")

    def test_sip_standard_port(self):
        self.check(5060, reply_after(b"OPTIONS", b"SIP/2.0 200 OK\r\nServer: Asterisk PBX 20.5.0\r\n\r\n"), "Asterisk")


class NonstandardPorts(unittest.TestCase):
    """The same services on a random port that no table knows about."""

    def probe(self, handler, deep=True, timeout=0.5):
        with FakeServer(handler) as srv:
            return barescan.tcp_probe("127.0.0.1", srv.port, timeout, None, deep=deep)

    def test_mysql_nonstandard_port(self):
        r = self.probe(mysql_handshake)
        self.assertEqual(r.service, "MySQL")
        self.assertIn("8.0.36", r.text)

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_rdp_nonstandard_port(self):
        r = self.probe(rdp(selected=2))
        self.assertEqual(r.service, "RDP")
        self.assertIn("RDP security=CredSSP", r.text)
        self.assertEqual(r.tls["subject"]["CN"], "lab-router.local")

    def test_postgres_nonstandard_port(self):
        r = self.probe(postgres_ssl(b"S"))
        self.assertEqual(r.service, "Postgres")
        self.assertIn("Postgres SSLResponse: S", r.text)


if __name__ == "__main__":
    unittest.main()
