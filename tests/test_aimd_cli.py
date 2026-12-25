"""CLI: adaptive concurrency header, summary line, JSON key and --no-adaptive."""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

from tests.helpers import FakeServer, banner

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cli(port, *extra):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "out.json")
        p = subprocess.run(
            [sys.executable, os.path.join(REPO, "barescan.py"), "127.0.0.1", "-p", str(port),
             "-t", "1", "--fingerprint", "--json", out, *extra],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        assert p.returncode == 0, p.stderr.decode()
        with open(out) as f:
            data = json.load(f)
    return p.stdout.decode(), data


class AimdCli(unittest.TestCase):

    def setUp(self):
        self.srv = FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n"))
        self.srv.__enter__()

    def tearDown(self):
        self.srv.__exit__(None, None, None)

    def test_header_adaptive(self):
        out, _ = cli(self.srv.port)
        self.assertIn("Threads: adaptive (max 200)", out)

    def test_summary_concurrency_line(self):
        out, _ = cli(self.srv.port)
        self.assertRegex(out, re.compile(r"^Concurrency: min \d+, max \d+, slowdowns \d+$", re.M))

    def test_json_concurrency(self):
        _, data = cli(self.srv.port)
        c = data["concurrency"]
        self.assertEqual(set(c), {"adaptive", "ceiling", "start", "min_window", "max_window", "slowdowns"})
        self.assertIs(c["adaptive"], True)
        self.assertEqual(c["ceiling"], 200)

    def test_no_adaptive_flag(self):
        out, data = cli(self.srv.port, "--no-adaptive", "-T", "50")
        self.assertIn("Threads: 50", out)
        self.assertNotIn("adaptive", out)
        self.assertNotIn("Concurrency:", out)
        self.assertIs(data["concurrency"]["adaptive"], False)

    def test_results_unchanged(self):
        for extra in ((), ("--no-adaptive",)):
            out, data = cli(self.srv.port, *extra)
            self.assertRegex(out, r"\[OPEN\s*\] TCP\s+%d \(SSH" % self.srv.port)
            self.assertEqual(data["results"][0]["state"], "open")


if __name__ == "__main__":
    unittest.main()
