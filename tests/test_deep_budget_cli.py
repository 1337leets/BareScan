"""CLI: --deep on 10 silent listeners, the budget line, JSON key, note and --probe-all."""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

import barescan
from tests.helpers import FakeServer, silent

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_NOTE = "deep skipped (many silent ports)"


def cli(ports, *extra):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "out.json")
        p = subprocess.run(
            [sys.executable, os.path.join(REPO, "barescan.py"), "127.0.0.1",
             "-p", ",".join(str(x) for x in ports), "-t", "0.3", "-T", "4", "--no-adaptive",
             "--json", out, *extra],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
        assert p.returncode == 0, p.stderr.decode()
        with open(out) as f:
            data = json.load(f)
    return p.stdout.decode(), data


def notes(data):
    return [r.get("note") for r in data["results"] if r.get("proto") == "tcp"]


class DeepBudgetCli(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.servers = [FakeServer(silent) for _ in range(10)]
        for s in cls.servers:
            s.__enter__()
        cls.ports = [s.port for s in cls.servers]
        assert not set(cls.ports) & set(barescan.COMMON_PORTS)
        cls.out, cls.data = cli(cls.ports, "--deep")
        cls.all_out, cls.all_data = cli(cls.ports, "--deep", "--probe-all")
        cls.plain_out, cls.plain_data = cli(cls.ports[:2], "--banner")

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers:
            s.__exit__(None, None, None)

    def test_budget_line_and_json(self):
        self.assertRegex(self.out, re.compile(r"^Deep: skipped on 2 silent ports \(budget 8\)$", re.M))
        self.assertEqual(self.data["deep"], {"budget": 8, "silent_probed": 8, "skipped": 2})
        self.assertEqual(notes(self.data).count(SKIP_NOTE), 2)

    def test_probe_all_lifts_budget(self):
        self.assertNotIn("Deep:", self.all_out)
        self.assertEqual(self.all_data["deep"], {"budget": None, "silent_probed": 10, "skipped": 0})
        self.assertNotIn(SKIP_NOTE, notes(self.all_data))

    def test_no_deep_no_key(self):
        self.assertNotIn("Deep:", self.plain_out)
        self.assertNotIn("deep", self.plain_data)


if __name__ == "__main__":
    unittest.main()
