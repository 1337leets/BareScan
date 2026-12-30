"""Finding live hosts with an unprivileged ping and a few TCP connects."""

import threading
import time
import unittest
from unittest import mock

import barescan


def patched(icmp, connect):
    return mock.patch.multiple(barescan, icmp_echo=icmp, _discovery_connect=connect)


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
