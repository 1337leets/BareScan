"""main() with silence detection: stop on a confirmed block, keep going on request, no check without answers.

Loopback cannot produce timeouts, so tcp_scan_one is replaced: ports 1 to 5 answer closed at once and
the rest come back filtered after a short delay. canary_answers is replaced too.
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

import barescan

WARN = "[!] Target stopped answering"
HEADER = "--- Retry of filtered ports ---"


def scan_fn(answering=range(1, 6)):
    answering = set(answering)

    def scan(ip, port, *a, **kw):
        if port in answering:
            return {"proto": "tcp", "port": port, "service": "", "state": "closed", "banner": ""}
        time.sleep(0.05)
        return {"proto": "tcp", "port": port, "service": "", "state": "filtered", "banner": ""}
    return scan


def run_main(canary, *extra, scan=None, ports="1-60"):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "out.json")
        argv = ["barescan.py", "127.0.0.1", "-p", ports, "-t", "0.5", "-T", "4", "--no-adaptive",
                "--json", path, *extra]
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(barescan, "tcp_scan_one", scan or scan_fn()), \
                mock.patch.object(barescan, "canary_answers", lambda *a, **k: canary), \
                mock.patch.object(barescan, "retry_timeout", lambda t: 0.1), \
                contextlib.redirect_stdout(buf):
            barescan.main()
        with open(path) as f:
            data = json.load(f)
    return buf.getvalue(), data


class SilenceCli(unittest.TestCase):

    def test_block_stops_scan(self):
        out, data = run_main(False)
        self.assertIn(WARN, out)
        self.assertIn("stopping. Use --keep-going to scan the rest anyway", out)
        self.assertNotIn(HEADER, out)
        self.assertTrue(data["silence"]["confirmed"])
        skipped = [r for r in data["results"] if r["state"] == "not_scanned"]
        self.assertGreater(len(skipped), 0)
        self.assertTrue(all(r["note"] == "not scanned (target stopped answering)" for r in skipped))
        self.assertEqual(data["silence"]["not_scanned"], len(skipped))
        self.assertIn(f"{len(skipped)} not scanned (checked port ", out)
        self.assertIn("Silence: target stopped answering after ", out)
        self.assertEqual(len(data["results"]), 60)

    def test_run_ports_marked(self):
        _, data = run_main(False)
        marked = [r for r in data["results"] if r.get("note") == "target stopped answering"]
        self.assertGreaterEqual(len(marked), 20)
        self.assertTrue(all(r["state"] == "filtered" for r in marked))

    def test_canary_answers_no_stop(self):
        out, data = run_main(True)
        self.assertNotIn(WARN, out)
        self.assertFalse(any(r["state"] == "not_scanned" for r in data["results"]))
        self.assertIn(HEADER, out)
        self.assertFalse(data["silence"]["confirmed"])
        self.assertGreaterEqual(data["silence"]["checks"], 1)
        self.assertEqual(data["silence"]["not_scanned"], 0)

    def test_keep_going(self):
        out, data = run_main(False, "--keep-going")
        self.assertIn("scanning the rest anyway", out)
        self.assertNotIn(HEADER, out)
        self.assertFalse(any(r["state"] == "not_scanned" for r in data["results"]))
        last = [r for r in data["results"] if r["port"] == 60][0]
        self.assertEqual(last["note"], "target stopped answering")

    def test_keep_going_block_lifts(self):
        # ports 1-5 answer, 6-40 filtered (block), 41-45 answer again, 46-60 filtered
        out, data = run_main(False, "--keep-going", scan=scan_fn(answering=list(range(1, 6)) + list(range(41, 46))))
        self.assertIn("scanning the rest anyway", out)
        self.assertFalse(data["silence"]["confirmed"])
        self.assertEqual(data["silence"]["lifted"], 1)
        self.assertIn(HEADER, out)
        self.assertIn("answered again later", out)

    def test_all_filtered_no_silence_key(self):
        _, data = run_main(False, scan=scan_fn(answering=()), ports="1-30")
        self.assertNotIn("silence", data)

    def test_not_scanned_not_printed(self):
        out, _ = run_main(False)
        self.assertNotIn("NOT_SCANNED", out)


if __name__ == "__main__":
    unittest.main()
