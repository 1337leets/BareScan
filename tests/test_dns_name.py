"""DNS names for UDP 53 queries: trailing dot, non-ASCII names, empty names, and when the check runs."""

import contextlib
import io
import struct
import sys
import unittest
from unittest import mock

import barescan


def qname_labels(query: bytes):
    """Read the question name back out of a query built by build_dns_query_qname."""
    pos, labels = 12, []
    while query[pos]:
        n = query[pos]
        labels.append(query[pos + 1:pos + 1 + n])
        pos += 1 + n
    return labels, query[pos + 1:]


class BuildQuery(unittest.TestCase):

    def test_trailing_dot_gives_the_same_query(self):
        self.assertEqual(barescan.build_dns_query_qname("example.com."), barescan.build_dns_query_qname("example.com"))

    def test_non_ascii_name_is_sent_as_punycode(self):
        labels, tail = qname_labels(barescan.build_dns_query_qname("ğ.com"))
        self.assertEqual(labels, ["ğ".encode("idna"), b"com"])
        self.assertEqual(tail, struct.pack(">HH", 1, 1))

    def test_valid_names(self):
        self.assertTrue(barescan._valid_dns_name("example.com."))
        self.assertTrue(barescan._valid_dns_name("ğ.com"))
        for bad in ("", ".", "a" * 64 + ".com", "bad..name", "x." * 127 + "com"):
            self.assertFalse(barescan._valid_dns_name(bad), bad)


class FlagCheck(unittest.TestCase):

    def run_main(self, *args, resolve=lambda h: "127.0.0.1"):
        argv = ["barescan.py", "127.0.0.1", "-t", "0.3", "-p", "53", "--udp"] + list(args)
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(barescan, "resolve_target", resolve), \
                mock.patch.object(barescan, "tcp_scan_one", side_effect=AssertionError("scan started")), \
                contextlib.redirect_stdout(buf):
            barescan.main()
        return buf.getvalue()

    def test_empty_dns_domain_is_refused(self):
        self.assertIn("[!] --dns-domain is not a valid domain name", self.run_main("--dns-domain", ""))

    def test_flag_is_checked_before_resolving_the_target(self):
        def fail(host):
            raise OSError("no such host")
        out = self.run_main("--dns-domain", "bad..name", resolve=fail)
        self.assertIn("[!] --dns-domain is not a valid domain name", out)
        self.assertNotIn("Could not resolve", out)


if __name__ == "__main__":
    unittest.main()
