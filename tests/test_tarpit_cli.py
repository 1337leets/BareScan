"""CLI against 30 silent listeners: the tarpit warning, summary line, JSON key and --probe-all."""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

import barescan
from tests.helpers import FakeServer, banner, silent

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_NOTE = "probing skipped (tarpit suspected)"


def cli(ports, *extra):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "out.json")
        p = subprocess.run(
            [sys.executable, os.path.join(REPO, "barescan.py"), "127.0.0.1",
             "-p", ",".join(str(x) for x in ports), "-t", "0.3", "--banner", "--json", out, *extra],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
        assert p.returncode == 0, p.stderr.decode()
        with open(out) as f:
            data = json.load(f)
    return p.stdout.decode(), data


class TarpitCli(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.servers = [FakeServer(silent) for _ in range(30)]
        for s in cls.servers:
            s.__enter__()
        cls.ports = [s.port for s in cls.servers]
        assert not set(cls.ports) & set(barescan.COMMON_PORTS)
        cls.out, cls.data = cli(cls.ports, "-T", "4", "--no-adaptive")
        cls.out_all, cls.data_all = cli(cls.ports, "-T", "4", "--no-adaptive", "--probe-all")

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers:
            s.__exit__(None, None, None)

    def test_warning_and_summary(self):
        self.assertEqual(self.out.count("[!] Tarpit suspected after"), 1)
        self.assertRegex(self.out, r"\[!\] Tarpit suspected after \d+ probed open ports, uncommon ports not probed yet will be skipped")
        self.assertRegex(self.out, re.compile(r"^Tarpit: probing skipped on \d+ open ports$", re.M))
        self.assertIs(self.data["tarpit"]["suspected"], True)
        self.assertGreaterEqual(self.data["tarpit"]["skipped"], 1)
        notes = [r for r in self.data["results"] if r.get("note") == SKIP_NOTE]
        self.assertEqual(len(notes), self.data["tarpit"]["skipped"])

    def test_json_tarpit_key(self):
        self.assertEqual(set(self.data["tarpit"]), {"suspected", "after_probed_ports", "skipped"})

    def test_probe_all_flag(self):
        self.assertIs(self.data_all["tarpit"]["suspected"], False)
        self.assertNotIn("Tarpit", self.out_all)
        self.assertFalse(any(r.get("note") == SKIP_NOTE for r in self.data_all["results"]))

    def test_normal_host_no_tarpit(self):
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            out, data = cli([srv.port])
        self.assertIs(data["tarpit"]["suspected"], False)
        self.assertNotIn("Tarpit", out)


if __name__ == "__main__":
    unittest.main()
