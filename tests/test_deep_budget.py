"""--deep budget: only the first few completely silent ports get every probe."""

import threading
import unittest

import barescan
from barescan import DeepBudget
from tests.helpers import FakeServer, banner, silent

SKIP_NOTE = "deep skipped (many silent ports)"


class DeepBudgetTest(unittest.TestCase):

    def test_constant(self):
        self.assertEqual(barescan.DEEP_SILENT_BUDGET, 8)

    def test_first_eight_then_no(self):
        b = DeepBudget()
        got = [b.take() for _ in range(10)]
        self.assertEqual(got, [True] * 8 + [False] * 2)
        self.assertEqual(b.stats(), {"budget": 8, "silent_probed": 8, "skipped": 2})

    def test_disabled_unlimited(self):
        b = DeepBudget(enabled=False)
        self.assertTrue(all(b.take() for _ in range(20)))
        self.assertEqual(b.stats(), {"budget": None, "silent_probed": 20, "skipped": 0})

    def test_tarpit_suspected_says_no(self):
        for enabled in (True, False):
            b = DeepBudget(enabled=enabled)
            self.assertFalse(b.take(tarpit_suspected=True))
            self.assertEqual(b.stats()["skipped"], 1)
            self.assertEqual(b.stats()["silent_probed"], 0)

    def test_thread_safe(self):
        b = DeepBudget()
        got = []
        lock = threading.Lock()

        def worker():
            for _ in range(10):
                r = b.take()
                with lock:
                    got.append(r)
        ts = [threading.Thread(target=worker) for _ in range(16)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(got.count(True), 8)
        self.assertEqual(b.stats()["skipped"], 152)


class DeepGatePipeline(unittest.TestCase):

    def probe(self, handler, gate):
        with FakeServer(handler) as srv:
            return barescan.tcp_probe("127.0.0.1", srv.port, 0.3, deep=True, deep_gate=gate)

    def test_gate_refuses_skips_loop(self):
        res = self.probe(silent, lambda: False)
        self.assertTrue(res.deep_skipped)
        self.assertLessEqual(res.connections, 3)

    def test_gate_allows_runs_loop(self):
        res = self.probe(silent, lambda: True)
        self.assertFalse(res.deep_skipped)
        self.assertGreater(res.connections, 3)

    def test_noisy_port_ignores_budget(self):
        calls = []

        def gate():
            calls.append(1)
            return False
        res = self.probe(banner(b"\x00\x01garbage"), gate)
        self.assertEqual(res.service, "")
        self.assertEqual(calls, [])
        self.assertGreater(res.connections, 3)
        self.assertFalse(res.deep_skipped)

    def test_single_silent_port_gets_deep(self):
        b = DeepBudget()
        with FakeServer(silent) as srv:
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 0.3, 1, True, "127.0.0.1", deep=True, deep_budget=b)
        self.assertNotIn("note", r)
        self.assertEqual(b.stats()["silent_probed"], 1)

    def test_spent_budget_sets_note(self):
        b = DeepBudget(limit=0)
        with FakeServer(silent) as srv:
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 0.3, 1, True, "127.0.0.1", deep=True, deep_budget=b)
        self.assertEqual(r["note"], SKIP_NOTE)
        self.assertEqual(b.stats()["skipped"], 1)

    def test_identified_port_never_asks(self):
        b = DeepBudget()
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 0.3, 1, True, "127.0.0.1", deep=True, deep_budget=b)
        self.assertEqual(r["state"], "open")
        self.assertEqual(b.stats(), {"budget": 8, "silent_probed": 0, "skipped": 0})

    def test_retry_passes_budget(self):
        b = DeepBudget(limit=0)
        with FakeServer(silent) as srv:
            out = barescan.retry_filtered("127.0.0.1", [srv.port], 0.3, True, "127.0.0.1", True, deep_budget=b)
        self.assertEqual(out[srv.port]["note"], SKIP_NOTE + ", recovered on retry")


if __name__ == "__main__":
    unittest.main()
