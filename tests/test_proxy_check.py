"""SYN proxy check: two random high target ports that connect and stay silent mean the network answers itself."""

import contextlib
import io
import json
import os
import random
import sys
import tempfile
import time
import unittest
from unittest import mock

import barescan
from tests.helpers import FakeServer, banner, silent


def free_port():
    with FakeServer(silent) as srv:
        return srv.port


class PickProxyPorts(unittest.TestCase):

    def test_pick_in_range_distinct(self):
        got = barescan.pick_proxy_ports([22, 80])
        self.assertEqual(len(got), 2)
        self.assertNotEqual(got[0], got[1])
        self.assertTrue(all(40000 <= p <= 65000 for p in got))

    def test_pick_avoids_scan_ports(self):
        got = barescan.pick_proxy_ports(list(range(40000, 65000)), n=1, rng=random.Random(1))
        self.assertEqual(got, [65000])

    def test_pick_full_range_falls_back(self):
        got = barescan.pick_proxy_ports(list(range(1, 65536)))
        self.assertEqual(len(got), 2)
        self.assertTrue(all(40000 <= p <= 65000 for p in got))


class ProxyCheck(unittest.TestCase):

    def test_two_silent_suspected(self):
        with FakeServer(silent) as a, FakeServer(silent) as b:
            res = barescan.proxy_check("127.0.0.1", [a.port, b.port], 0.5)
        self.assertEqual(res["results"], ["silent_open", "silent_open"])
        self.assertTrue(res["suspected"])
        self.assertEqual(res["ports"], [a.port, b.port])

    def test_one_silent_one_closed(self):
        closed = free_port()
        with FakeServer(silent) as a:
            res = barescan.proxy_check("127.0.0.1", [a.port, closed], 0.5)
        self.assertEqual(res["results"], ["silent_open", "closed"])
        self.assertFalse(res["suspected"])

    def test_banner_not_silent(self):
        with FakeServer(banner(b"SSH-2.0-x\r\n")) as a, FakeServer(silent) as b:
            res = barescan.proxy_check("127.0.0.1", [a.port, b.port], 0.5)
        self.assertEqual(res["results"], ["data", "silent_open"])
        self.assertFalse(res["suspected"])

    def test_parallel_duration(self):
        with FakeServer(silent) as a, FakeServer(silent) as b:
            start = time.monotonic()
            barescan.proxy_check("127.0.0.1", [a.port, b.port], 1.0)
            elapsed = time.monotonic() - start
        # a silent port waits twice (before and after the request), two in a row would take four waits
        self.assertLess(elapsed, barescan.PROXY_DATA_WAIT * 3.2)


def run_main(check_ports, *extra):
    """Scan one closed port with the proxy check pointed at check_ports."""
    scan_port = free_port()
    calls = []
    real = barescan.proxy_check

    def spy(*a, **k):
        calls.append(a)
        return real(*a, **k)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "out.json")
        argv = ["barescan.py", "127.0.0.1", "-p", str(scan_port), "-t", "0.5", "--json", path, *extra]
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(barescan, "pick_proxy_ports", lambda *a, **k: list(check_ports)), \
                mock.patch.object(barescan, "proxy_check", spy), contextlib.redirect_stdout(buf):
            barescan.main()
        with open(path) as f:
            data = json.load(f)
    return buf.getvalue(), data, calls


class ProxyCheckCli(unittest.TestCase):

    def test_warning_printed(self):
        with FakeServer(silent) as a, FakeServer(silent) as b:
            out, data, _ = run_main([a.port, b.port])
        self.assertIn(barescan.PROXY_WARNING, out)
        first_result = out.index("[CLOSED")
        self.assertLess(out.index(barescan.PROXY_WARNING), first_result)
        self.assertTrue(data["syn_proxy"]["suspected"])
        self.assertEqual(data["syn_proxy"]["ports"], [a.port, b.port])

    def test_no_warning_on_closed(self):
        out, data, _ = run_main([free_port(), free_port()])
        self.assertNotIn(barescan.PROXY_WARNING, out)
        self.assertFalse(data["syn_proxy"]["suspected"])

    def test_flag_disables(self):
        out, data, calls = run_main([free_port(), free_port()], "--no-proxy-check")
        self.assertEqual(calls, [])
        self.assertNotIn("syn_proxy", data)

    def test_udp_only_no_check(self):
        out, data, calls = run_main([free_port(), free_port()], "--udp-only")
        self.assertEqual(calls, [])
        self.assertNotIn("syn_proxy", data)


if __name__ == "__main__":
    unittest.main()
