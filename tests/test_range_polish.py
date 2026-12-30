"""Range scan polish: discovery progress, this device, quieter blocks, --open, JSON without copies, ping edge cases."""

import struct
import unittest
from unittest import mock

import barescan
from tests.test_cidr_cli import Run

UP3 = {"10.9.0.1": "icmp", "10.9.0.2": "icmp", "10.9.0.3": "tcp-reset"}


def open_on(ip_port):
    return lambda ip, port: "open" if (ip, port) in ip_port else "closed"


class DiscoveryProgress(unittest.TestCase):

    def test_progress_callback_reaches_the_end(self):
        seen = []
        with mock.patch.multiple(barescan, icmp_ping=lambda ip, t: (ip == "10.0.0.1", 64),
                                 _discovery_connect=lambda ip, port, t: "none"):
            barescan.discover_hosts(["10.0.0.1", "10.0.0.2"], 0.1, progress=lambda *a: seen.append(a))
        self.assertEqual(seen[-1], (10, 10, 1))
        self.assertEqual([d for d, _, _ in seen], sorted(d for d, _, _ in seen))


class RangeOutput(unittest.TestCase):

    def test_this_device_is_marked(self):
        out, _ = Run(up=UP3, local=lambda ip: ip if ip == "10.9.0.2" else "10.0.0.99")("10.9.0.0/29")
        self.assertIn("=== 10.9.0.2 (icmp, this device) ===", out)
        self.assertIn("=== 10.9.0.1 (icmp) ===", out)

    def test_ctrl_c_with_open_still_shows_the_interrupt(self):
        def scan_host(args, ip, *a, state=None, **k):
            print("[!] Interrupted by user.")
            state.update(interrupted=True, open=0)
            return {"ip": ip, "results": []}

        out, _ = Run(up=UP3, scan_host=scan_host)("10.9.0.0/29", "--open")
        self.assertIn("Interrupted by user", out)
        self.assertIn("=== 10.9.0.1 (icmp) ===", out)

    def test_no_target_line_per_host(self):
        out, _ = Run(up=UP3)("10.9.0.0/29")
        self.assertNotIn("Target: 10.9.0.1", out)

    def test_closed_ports_hidden_but_kept_in_json(self):
        r = Run(up=UP3, tcp_state=open_on({("10.9.0.1", 22)}))
        out, data = r("10.9.0.0/29", "-p", "22,80")
        self.assertIn("[OPEN", out)
        self.assertNotIn("[CLOSED", out)
        self.assertIn("TCP open: 1, closed: 1, filtered: 0", out)
        first = data["hosts"][0]
        self.assertEqual(sorted(x["port"] for x in first["results"]), [22, 80])

    def test_open_flag_hides_hosts_without_open_ports(self):
        r = Run(up=UP3, tcp_state=open_on({("10.9.0.3", 22)}))
        out, data = r("10.9.0.0/29", "--open")
        self.assertNotIn("=== 10.9.0.1", out)
        self.assertNotIn("=== 10.9.0.2", out)
        self.assertIn("=== 10.9.0.3 (tcp-reset) ===", out)
        self.assertIn("Hosts: 6 addresses, 3 up, 3 scanned", out)

    def test_no_host_up_is_short(self):
        out, _ = Run(up={})("10.9.0.0/29")
        self.assertNotIn("Hosts up: 0", out)
        self.assertIn("No host answered. Use --no-discovery to scan every address anyway.", out)

    def test_host_json_has_no_copies_of_the_network_checks(self):
        _, data = Run(up=UP3)("10.9.0.0/29")
        self.assertIn("syn_proxy", data)
        for h in data["hosts"]:
            self.assertNotIn("syn_proxy", h)
            self.assertNotIn("dns_intercept", h)

    def test_single_target_still_prints_closed_ports(self):
        out, _ = Run()("127.0.0.1")
        self.assertIn("[CLOSED", out)
        self.assertIn("Target: 127.0.0.1", out)


class IcmpEdgeCases(unittest.TestCase):

    def test_icmp_not_permitted_gives_none(self):
        def deny(*a, **k):
            raise PermissionError(13, "Permission denied")
        with mock.patch.object(barescan.socket, "socket", deny):
            self.assertIsNone(barescan.icmp_echo("10.0.0.1", 0.1))

    def test_reply_with_ip_header_counts(self):
        ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 1, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
        reply = ip_header + b"\x00\x00\x00\x00\x00\x01\x00\x01"
        calls = []

        class Sock:
            def __init__(self, *a, **k):
                pass

            def settimeout(self, t):
                pass

            def setsockopt(self, *a):
                pass

            def connect(self, addr):
                calls.append(addr)

            def send(self, data):
                return len(data)

            def recv(self, n):
                return reply

            def close(self):
                pass

        with mock.patch.object(barescan.socket, "socket", Sock):
            self.assertTrue(barescan.icmp_echo("10.0.0.1", 0.1))
        # A connected socket only sees replies from the address it pinged.
        self.assertEqual(calls, [("10.0.0.1", 0)])


if __name__ == "__main__":
    unittest.main()
