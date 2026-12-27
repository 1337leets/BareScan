"""Separate default UDP port list, --udp-ports and the UDP summary line."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

import barescan
from tests.test_udp_states import UdpListener, free_udp_port

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cli(*args):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "o.json")
        p = subprocess.run([sys.executable, os.path.join(REPO, "barescan.py"), "127.0.0.1", "-t", "0.5",
                            "--json", out] + list(args),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        assert p.returncode == 0, p.stderr.decode()
        with open(out) as f:
            return p.stdout.decode(), json.load(f)


class PortLists(unittest.TestCase):

    def test_scan_port_lists_defaults(self):
        tcp, udp = barescan.scan_port_lists("", None, True, True)
        self.assertEqual(tcp, sorted(barescan.COMMON_PORTS))
        self.assertEqual(udp, sorted(barescan.UDP_PORTS))
        self.assertEqual(len(udp), 16)

    def test_scan_port_lists_explicit_p_both(self):
        self.assertEqual(barescan.scan_port_lists("22,53", None, True, True), ([22, 53], [22, 53]))

    def test_scan_port_lists_udp_spec_overrides(self):
        self.assertEqual(barescan.scan_port_lists("22", "161,500", True, True), ([22], [161, 500]))
        self.assertEqual(barescan.scan_port_lists("", "161", True, True)[1], [161])

    def test_scan_port_lists_tcp_only_has_no_udp(self):
        tcp, udp = barescan.scan_port_lists("", None, True, False)
        self.assertEqual(udp, [])
        self.assertEqual(barescan.scan_port_lists("", None, False, True)[0], [])


class UdpCli(unittest.TestCase):

    def test_explicit_p_applies_to_udp(self):
        port = free_udp_port()
        _, data = cli("--udp-only", "-p", str(port))
        udp = [r for r in data["results"] if r["proto"] == "udp"]
        self.assertEqual([r["port"] for r in udp], [port])
        self.assertEqual(udp[0]["state"], "closed")

    def test_cli_udp_summary_four_states(self):
        closed = free_udp_port()
        with UdpListener(None) as silent, UdpListener(b"pong") as talker:
            out, data = cli("--udp-only", "--no-retry-filtered", "--udp-ports",
                            f"{closed},{silent.port},{talker.port}")
        self.assertIn("UDP open: 1, closed: 1, filtered: 0, open|filtered: 1", out)
        self.assertEqual(data["summary"]["udp_closed"], 1)
        self.assertEqual(data["summary"]["udp_open_filtered"], 1)


if __name__ == "__main__":
    unittest.main()
