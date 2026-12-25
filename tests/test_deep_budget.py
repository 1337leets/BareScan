"""--deep budget: only the first few completely silent ports get every probe."""

import threading
import unittest

import barescan
from barescan import DeepBudget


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


if __name__ == "__main__":
    unittest.main()
