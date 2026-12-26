"""SYN proxy check: two random high target ports that connect and stay silent mean the network answers itself."""

import random
import time
import unittest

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
        self.assertLess(elapsed, 1.2)


if __name__ == "__main__":
    unittest.main()
