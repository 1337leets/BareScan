"""AdaptiveLimiter: baseline-aware AIMD window for the connect phase."""

import threading
import time
import unittest

import barescan
from barescan import AdaptiveLimiter


def feed(lim, outcome, n, rtt=0.01, trace=None):
    for _ in range(n):
        tk = lim.acquire()
        lim.release(outcome, rtt if outcome == "answer" else None, tk)
        if trace is not None:
            trace.append(lim.window)


class Limiter(unittest.TestCase):

    def test_starts_at_16_capped_by_ceiling(self):
        self.assertEqual(AdaptiveLimiter(200).window, 16)
        self.assertEqual(barescan.AIMD_START, 16)
        self.assertEqual(barescan.AIMD_FLOOR, 4)
        self.assertEqual(barescan.AIMD_SILENT_CAP, 64)

    def test_ceiling_below_start(self):
        lim = AdaptiveLimiter(4)
        trace = []
        feed(lim, "answer", 200, trace=trace)
        self.assertLessEqual(max(trace + [lim.window]), 4)

    def test_clean_network_grows_to_ceiling(self):
        lim = AdaptiveLimiter(200)
        feed(lim, "answer", 2000)
        self.assertEqual(lim.window, 200)
        self.assertEqual(lim.stats()["slowdowns"], 0)

    def test_silent_host_grows_to_cap(self):
        lim = AdaptiveLimiter(200)
        feed(lim, "timeout", 1000)
        self.assertEqual(lim.window, 64)
        self.assertEqual(lim.stats()["slowdowns"], 0)

    def test_timeout_spike_halves(self):
        lim = AdaptiveLimiter(200)
        feed(lim, "answer", 64)
        w = lim.window
        trace = []
        feed(lim, "timeout", max(w, 16), trace=trace)
        self.assertEqual(lim.stats()["slowdowns"], 1)
        self.assertEqual(min(trace), w // 2)

    def test_rtt_inflation_halves(self):
        lim = AdaptiveLimiter(200)
        feed(lim, "answer", 64, rtt=0.01)
        feed(lim, "answer", 64, rtt=0.5)
        self.assertGreaterEqual(lim.stats()["slowdowns"], 1)

    def test_floor(self):
        lim = AdaptiveLimiter(200)
        trace = []
        feed(lim, "local", 300, trace=trace)
        self.assertEqual(min(trace), 4)
        self.assertEqual(lim.window, 4)

    def test_drop_region_rebaselines(self):
        lim = AdaptiveLimiter(200)
        feed(lim, "answer", 100)
        trace = []
        before = lim.stats()["slowdowns"]
        feed(lim, "timeout", 2000, trace=trace)
        self.assertLessEqual(lim.stats()["slowdowns"] - before, 2)
        self.assertGreater(lim.window, min(trace))

    def test_local_error_halves_immediately(self):
        lim = AdaptiveLimiter(200)
        t1, t2 = lim.acquire(), lim.acquire()
        lim.release("local", None, t1)
        self.assertEqual(lim.window, 8)
        # a second error from a connect started before the slowdown changes nothing
        lim.release("local", None, t2)
        self.assertEqual(lim.window, 8)
        # an error from a connect started after it halves again
        feed(lim, "local", 1)
        self.assertEqual(lim.window, 4)

    def test_release_without_ticket_still_adapts(self):
        lim = AdaptiveLimiter(200)
        for _ in range(2000):
            lim.acquire()
            lim.release("answer", 0.01)
        self.assertEqual(lim.window, 200)

    def test_fixed_mode(self):
        lim = AdaptiveLimiter(200, adaptive=False)
        feed(lim, "timeout", 500)
        feed(lim, "local", 50)
        self.assertEqual(lim.window, 200)
        st = lim.stats()
        self.assertIs(st["adaptive"], False)
        self.assertEqual(st["slowdowns"], 0)
        self.assertEqual(set(st), {"adaptive", "ceiling", "start", "min_window", "max_window", "slowdowns"})

    def test_acquire_respects_window_under_threads(self):
        lim = AdaptiveLimiter(200)
        lock = threading.Lock()
        state = {"cur": 0, "bad": 0, "max": 0}

        def worker():
            lim.acquire()
            with lock:
                state["cur"] += 1
                state["max"] = max(state["max"], state["cur"])
                if state["cur"] > lim.window:
                    state["bad"] += 1
            time.sleep(0.01)
            with lock:
                state["cur"] -= 1
            lim.release("answer", 0.01)

        ts = [threading.Thread(target=worker) for _ in range(60)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertEqual(state["bad"], 0)
        self.assertLessEqual(state["max"], 200)
        self.assertEqual(lim.in_flight, 0)


if __name__ == "__main__":
    unittest.main()
