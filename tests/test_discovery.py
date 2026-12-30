"""Finding live hosts with an unprivileged ping and a few TCP connects."""

import threading
import time
import unittest
from unittest import mock

import barescan


def patched(icmp, connect):
    """Discovery pings through icmp_ping, so a yes or no answer from icmp is wrapped with a TTL."""
    def ping(ip, timeout):
        r = icmp(ip, timeout)
        return r, (64 if r else None)
    return mock.patch.multiple(barescan, icmp_ping=ping, _discovery_connect=connect)


class Discovery(unittest.TestCase):

    def test_icmp_echo_loopback(self):
        r = barescan.icmp_echo("127.0.0.1", 1.0)
        if r is None:
            self.skipTest("ICMP sockets are not allowed here")
        self.assertTrue(r)

    def test_reset_counts(self):
        with patched(lambda ip, t: False, lambda ip, port, t: "reset" if port == 445 else "none"):
            up = barescan.discover_hosts(["10.0.0.1"], 0.2)
        self.assertEqual(up, {"10.0.0.1": "tcp-reset"})

    def test_icmp_counts(self):
        with patched(lambda ip, t: ip == "10.0.0.2", lambda ip, port, t: "none"):
            up = barescan.discover_hosts(["10.0.0.1", "10.0.0.2"], 0.2)
        self.assertEqual(up, {"10.0.0.2": "icmp"})

    def test_dead_host(self):
        with patched(lambda ip, t: False, lambda ip, port, t: "none"):
            self.assertEqual(barescan.discover_hosts(["10.0.0.1"], 0.2), {})

    def test_discovery_without_icmp(self):
        with patched(lambda ip, t: None, lambda ip, port, t: "open" if port == 80 else "none"):
            up = barescan.discover_hosts(["10.0.0.3"], 0.2)
        self.assertEqual(up, {"10.0.0.3": "tcp-open"})

    def test_discovery_ignores_open_when_proxy_suspected(self):
        with patched(lambda ip, t: False, lambda ip, port, t: "open"):
            self.assertEqual(barescan.discover_hosts(["10.0.0.4"], 0.2, trust_open=False), {})
        with patched(lambda ip, t: False, lambda ip, port, t: "reset" if port == 22 else "open"):
            self.assertEqual(barescan.discover_hosts(["10.0.0.4"], 0.2, trust_open=False), {"10.0.0.4": "tcp-reset"})

    def test_no_icmp_skips_the_ping(self):
        pings = []
        with patched(lambda ip, t: pings.append(ip) or True, lambda ip, port, t: "reset"):
            up = barescan.discover_hosts(["10.0.0.1"], 0.2, use_icmp=False)
        self.assertEqual(pings, [])
        self.assertEqual(up, {"10.0.0.1": "tcp-reset"})

    def test_pool_size(self):
        lock = threading.Lock()
        state = {"now": 0, "peak": 0}

        def slow(*a):
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(0.02)
            with lock:
                state["now"] -= 1
            return False if len(a) == 2 else "none"

        with patched(slow, slow):
            barescan.discover_hosts([f"10.0.{i // 250}.{i % 250 + 1}" for i in range(100)], 0.2)
        self.assertLessEqual(state["peak"], barescan.DISCOVERY_WORKERS)
        self.assertGreater(state["peak"], 8)


if __name__ == "__main__":
    unittest.main()


class DiscoveryInterrupt(unittest.TestCase):

    def test_ctrl_c_stops_quickly_and_keeps_found_hosts(self):
        calls = {"n": 0}
        lock = threading.Lock()

        def icmp(ip, t):
            with lock:
                calls["n"] += 1
                n = calls["n"]
            if n == 1:
                return True
            if n == 80:
                raise KeyboardInterrupt
            time.sleep(0.3)
            return False

        ips = [f"10.1.0.{i}" for i in range(1, 255)]
        found = {}
        start = time.monotonic()
        with patched(icmp, lambda ip, port, t: (time.sleep(0.3), "none")[1]):
            with self.assertRaises(KeyboardInterrupt):
                barescan.discover_hosts(ips, 0.3, found=found)
        self.assertLess(time.monotonic() - start, 2.5)
        self.assertEqual(len(found), 1)
