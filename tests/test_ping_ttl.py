"""Operating system hint from the TTL of a ping reply."""

import contextlib
import io
import json
import os
import socket
import struct
import sys
import tempfile
import unittest
from unittest import mock

import barescan
from tests.test_cidr_cli import Run


class FakePing:
    """Stands in for an ICMP socket. Linux hands the TTL over as ancillary data, macOS inside the IP header."""

    def __init__(self, ttl, with_header=False):
        self.ttl, self.with_header = ttl, with_header

    def __call__(self, *a, **k):
        return self

    def settimeout(self, t):
        pass

    def setsockopt(self, *a):
        pass

    def connect(self, addr):
        pass

    def send(self, data):
        return len(data)

    def recvmsg(self, n, anc):
        reply = b"\x00\x00\x00\x00\x00\x01\x00\x01"
        if self.with_header:
            header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, self.ttl, 1, 0, b"\x0a\0\0\x01", b"\x0a\0\0\x02")
            return header + reply, [], 0, ("10.0.0.1", 0)
        return reply, [(socket.IPPROTO_IP, 2, struct.pack("i", self.ttl))], 0, ("10.0.0.1", 0)

    def close(self):
        pass


class TtlHint(unittest.TestCase):

    def test_hint_table(self):
        self.assertEqual(barescan.ttl_hint(128), {"ttl": 128, "initial_ttl": 128, "hops": 0, "os_hint": "Windows"})
        self.assertEqual(barescan.ttl_hint(61)["initial_ttl"], 64)
        self.assertEqual(barescan.ttl_hint(61)["hops"], 3)
        self.assertEqual(barescan.ttl_hint(61)["os_hint"], "Linux, Android, macOS or iOS")
        self.assertEqual(barescan.ttl_hint(250)["os_hint"], "Network device such as a router, or Solaris")
        for bad in (None, 0, -1, 256):
            self.assertIsNone(barescan.ttl_hint(bad))

    def test_ttl_from_ancillary_data(self):
        with mock.patch.object(barescan.socket, "socket", FakePing(117)):
            self.assertEqual(barescan.icmp_ping("10.0.0.1", 0.2), (True, 117))

    def test_ttl_from_ip_header(self):
        with mock.patch.object(barescan.socket, "socket", FakePing(52, with_header=True)):
            self.assertEqual(barescan.icmp_ping("10.0.0.1", 0.2), (True, 52))

    def test_real_loopback(self):
        ok, ttl = barescan.icmp_ping("127.0.0.1", 1.0)
        if ok is None:
            self.skipTest("ICMP sockets are not allowed here")
        self.assertEqual(ttl, 64)


def run_single(ping, records):
    by_port = {r["port"]: r for r in records}
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "o.json")
        argv = ["barescan.py", "127.0.0.1", "-p", ",".join(str(p) for p in by_port), "-t", "0.3",
                "--no-retry-filtered", "--no-proxy-check", "--json", out]
        calls = []

        def fake_ping(ip, timeout):
            calls.append(ip)
            return ping

        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(barescan, "icmp_ping", fake_ping), \
                mock.patch.object(barescan, "tcp_scan_one", lambda ip, port, *a, **k: dict(by_port[port])), \
                contextlib.redirect_stdout(buf):
            barescan.main()
        return buf.getvalue(), json.load(open(out)), calls


CLOSED = {"proto": "tcp", "port": 22, "service": "", "state": "closed", "banner": ""}


class InTheScan(unittest.TestCase):

    def test_single_target_pings_once_and_guesses_from_ttl(self):
        out, data, calls = run_single((True, 128), [CLOSED])
        self.assertEqual(calls, ["127.0.0.1"])
        self.assertIn("OS guess: Windows (from ping TTL 128, 0 hops)", out)
        self.assertEqual(data["ping"]["os_hint"], "Windows")

    def test_better_guess_wins(self):
        smb = {"proto": "tcp", "port": 445, "service": "SMB", "state": "open", "banner": "",
               "smb_os": "Windows 10 22H2", "smb_os_build": "10.0.19045", "smb_name": "PC"}
        out, data, _ = run_single((True, 61), [smb])
        self.assertIn("OS guess: Windows 10 22H2 (build 10.0.19045)", out)
        self.assertEqual(data["ping"]["ttl"], 61)

    def test_no_reply_gives_no_ping_key(self):
        out, data, _ = run_single((False, None), [CLOSED])
        self.assertNotIn("ping", data)
        self.assertNotIn("OS guess", out)

    def test_range_header_shows_ttl_and_no_second_ping(self):
        def discover(ips, timeout, trust_open, found, ttls=None):
            found["10.9.0.2"] = "icmp"
            ttls["10.9.0.2"] = 128
            return dict(found)

        pings = []
        with mock.patch.object(barescan, "icmp_ping", lambda ip, t: pings.append(ip) or (True, 64)):
            out, data = Run(discover=discover)("10.9.0.0/29")
        self.assertIn("=== 10.9.0.2 (icmp, ttl 128) ===", out)
        self.assertEqual(pings, [])
        self.assertEqual(data["hosts"][0]["ping"]["ttl"], 128)


if __name__ == "__main__":
    unittest.main()
