"""Probe table and response matchers. Pure functions, no network."""

import os
import unittest
import warnings

import barescan
from tests.helpers import mysql_greeting


class MatchBanner(unittest.TestCase):

    def test_ssh(self):
        self.assertEqual(barescan.match_banner(b"SSH-2.0-OpenSSH_9.6\r\n"), "SSH")

    def test_ftp(self):
        self.assertEqual(barescan.match_banner(b"220 (vsFTPd 3.0.5)\r\n"), "FTP")

    def test_smtp_vs_ftp(self):
        self.assertEqual(barescan.match_banner(b"220 mail.test ESMTP Postfix\r\n"), "SMTP")

    def test_pop3(self):
        self.assertEqual(barescan.match_banner(b"+OK Dovecot ready.\r\n"), "POP3")

    def test_imap(self):
        self.assertEqual(barescan.match_banner(b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n"), "IMAP")

    def test_telnet_iac(self):
        self.assertEqual(barescan.match_banner(b"\xff\xfd\x18\xff\xfd\x20login: "), "TELNET")

    def test_vnc(self):
        self.assertEqual(barescan.match_banner(b"RFB 003.008\n"), "VNC")

    def test_mysql(self):
        self.assertEqual(barescan.match_banner(mysql_greeting()), "MySQL")

    def test_http(self):
        self.assertEqual(barescan.match_banner(b"HTTP/1.1 400 Bad Request\r\n\r\n"), "HTTP")

    def test_redis(self):
        self.assertEqual(barescan.match_banner(b"$20\r\n# Server\r\nredis_version:7.2.4\r\n"), "Redis")
        self.assertEqual(barescan.match_banner(b"-NOAUTH Authentication required.\r\n"), "Redis")

    def test_sip(self):
        self.assertEqual(barescan.match_banner(b"SIP/2.0 200 OK\r\n"), "SIP")

    def test_rdp_connection_confirm(self):
        cc = b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x1f\x08\x00\x02\x00\x00\x00"
        self.assertEqual(barescan.match_banner(cc), "RDP")

    def test_empty(self):
        self.assertEqual(barescan.match_banner(b""), "")

    def test_binary_garbage_is_unknown(self):
        # Review Focus 4: random bytes must not crash or match
        for _ in range(50):
            junk = b"\x00" + os.urandom(63)
            self.assertEqual(barescan.match_banner(junk), "")


class Table(unittest.TestCase):

    def test_probe_names_unique(self):
        names = [p.name for p in barescan.PROBES]
        self.assertEqual(len(names), len(set(names)))

    def test_table_order_starts_with_null(self):
        self.assertEqual(barescan.PROBES[0].name, "null")
        self.assertIsNone(barescan.PROBES[0].payload)

    def test_priority_probe(self):
        self.assertEqual(barescan.priority_probe(25).name, "smtp-ehlo")
        self.assertEqual(barescan.priority_probe(6379).name, "redis-info")
        self.assertEqual(barescan.priority_probe(2222).name, "http-get")

    def test_http_payload_uses_host_header(self):
        p = barescan.priority_probe(80)
        data = p.payload(barescan.ProbeCtx(host_header="example.test", timeout=1.0))
        self.assertTrue(data.startswith(b"GET / HTTP/1.0\r\n"))
        self.assertIn(b"Host: example.test\r\n", data)
        self.assertIn(b"User-Agent: barescan/1.0\r\n", data)

    def test_tls_ports(self):
        self.assertEqual(barescan.TLS_PORTS[443], "http-get")
        self.assertEqual(barescan.TLS_PORTS[993], "imap-capability")

    def test_tls_service_name(self):
        self.assertEqual(barescan.tls_service_name("HTTP"), "HTTPS")
        self.assertEqual(barescan.tls_service_name("IMAP"), "IMAPS")
        self.assertEqual(barescan.tls_service_name(""), "TLS")
        self.assertEqual(barescan.tls_service_name("SSH"), "SSH/TLS")


class TlsContext(unittest.TestCase):

    def test_context_emits_no_warnings(self):
        # barescan runs as __main__, where DeprecationWarning is shown to the user
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            barescan._scanner_tls_context()


if __name__ == "__main__":
    unittest.main()
