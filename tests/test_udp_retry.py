"""One slow retry of silent UDP ports when ICMP is known to get through."""

import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import barescan


def rec(port, state):
    return {"proto": "udp", "port": port, "service": "", "state": state, "banner": ""}


def run_main(scan, ports, *extra):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "o.json")
        argv = ["barescan.py", "127.0.0.1", "--udp-only", "--udp-ports", ports, "-t", "0.3", "--json", out] + list(extra)
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(barescan, "udp_scan_one", scan), \
                contextlib.redirect_stdout(buf):
            barescan.main()
        with open(out) as f:
            return buf.getvalue(), json.load(f)


class PickAndRun(unittest.TestCase):

    def test_pick_needs_a_closed_port(self):
        self.assertEqual(barescan.pick_udp_retry([rec(1, "open|filtered"), rec(2, "open")]), [])
        self.assertEqual(barescan.pick_udp_retry([rec(1, "open|filtered"), rec(2, "closed")]), [1])

    def test_retry_udp_cap(self):
        recs = [rec(p, "open|filtered") for p in range(1000, 1100)] + [rec(5, "closed")]
        picked = barescan.pick_udp_retry(recs)
        self.assertEqual(len(picked), 64)
        self.assertEqual(picked, list(range(1000, 1064)))

    def test_retry_udp_runs_two_at_a_time(self):
        lock = threading.Lock()
        state = {"now": 0, "peak": 0}

        def scan(ip, port, *a, **k):
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(0.05)
            with lock:
                state["now"] -= 1
            return rec(port, "closed")

        with mock.patch.object(barescan, "udp_scan_one", scan):
            out = barescan.retry_udp("127.0.0.1", list(range(1, 11)), 0.3, None, False)
        self.assertEqual(sorted(out), list(range(1, 11)))
        self.assertEqual(state["peak"], 2)


class RetryInMain(unittest.TestCase):

    def test_udp_retry_skipped_without_closed(self):
        calls = []

        def scan(ip, port, *a, **k):
            calls.append(port)
            return rec(port, "open|filtered")

        _, data = run_main(scan, "7001,7002")
        self.assertNotIn("udp_retry", data)
        self.assertEqual(sorted(calls), [7001, 7002])

    def test_udp_retry_changes_record(self):
        seen = {}

        def scan(ip, port, *a, **k):
            seen[port] = seen.get(port, 0) + 1
            if port == 7001:
                return rec(port, "closed")
            return rec(port, "open|filtered" if seen[port] == 1 else "closed")

        out, data = run_main(scan, "7001,7002")
        states = {r["port"]: r["state"] for r in data["results"]}
        self.assertEqual(states[7002], "closed")
        self.assertEqual(data["udp_retry"], {"tried": 1, "changed": 1})
        self.assertIn("UDP open: 0, closed: 2, filtered: 0, open|filtered: 0", out)

    def test_udp_retry_disabled_by_flag(self):
        def scan(ip, port, *a, **k):
            return rec(port, "closed" if port == 7001 else "open|filtered")

        _, data = run_main(scan, "7001,7002", "--no-retry-filtered")
        self.assertNotIn("udp_retry", data)


if __name__ == "__main__":
    unittest.main()
