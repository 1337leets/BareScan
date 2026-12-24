"""DNS version.bind probe over TCP."""

import unittest

import barescan
from tests.helpers import FakeServer, dns_tcp_reply, dns_tcp_server
from tests.test_pipeline import run


class DnsTcp(unittest.TestCase):

    def test_dns_bind_version(self):
        with FakeServer(dns_tcp_server(0, b"9.18.24-1-Debian")) as srv:
            r = run(srv, 53)
        self.assertEqual(r.service, "DNS")
        self.assertEqual(r.probe, "dns-version")
        self.assertEqual(r.text, "DNS BIND 9.18.24-1-Debian")
        self.assertEqual(r.fp["fp_product"], "BIND")
        self.assertEqual(r.fp["fp_version"], "9.18.24-1-Debian")

    def test_dns_request_is_chaos_txt_version_bind(self):
        h = dns_tcp_server(0, b"9.18.24")
        with FakeServer(h) as srv:
            run(srv, 53)
        req = h.requests[0]
        self.assertEqual(int.from_bytes(req[:2], "big"), len(req) - 2)
        self.assertTrue(req[14:].startswith(b"\x07version\x04bind\x00\x00\x10\x00\x03"))

    def test_dns_dnsmasq(self):
        with FakeServer(dns_tcp_server(0, b"dnsmasq-2.89")) as srv:
            r = run(srv, 53)
        self.assertEqual(r.fp["fp_product"], "dnsmasq")
        self.assertEqual(r.fp["fp_version"], "2.89")
        self.assertEqual(r.text, "DNS dnsmasq 2.89")

    def test_dns_refused(self):
        with FakeServer(dns_tcp_server(5, None)) as srv:
            r = run(srv, 53)
        self.assertEqual(r.service, "DNS")
        self.assertEqual(r.text, "DNS (version hidden)")

    def test_dns_notimp(self):
        with FakeServer(dns_tcp_server(4, None)) as srv:
            r = run(srv, 53)
        self.assertEqual(r.text, "DNS (version hidden)")

    def test_dns_wrong_id_ignored(self):
        with FakeServer(dns_tcp_server(0, b"9.18.24", qid=0x1111)) as srv:
            r = run(srv, 53)
        self.assertEqual(r.service, "")

    def test_dns_truncations(self):
        query = barescan._dns_version_query()[2:]
        full = dns_tcp_reply(query, 0, b"9.18.24-1-Debian")
        for n in range(len(full)):
            r = barescan._parse_dns_version_reply(full[:n])
            if r.fp:
                self.assertIn(r.fp["fp_version"], ("", "9.18.24-1-Debian"), n)
        self.assertEqual(barescan._parse_dns_version_reply(full).fp["fp_product"], "BIND")

    def test_dns_deep_odd_port(self):
        with FakeServer(dns_tcp_server(0, b"9.18.24")) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "DNS")


if __name__ == "__main__":
    unittest.main()
