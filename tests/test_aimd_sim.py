"""Event-driven simulation of the limiter: answers return fast, timeouts take the full timeout."""

import heapq
import random
import unittest

from barescan import AdaptiveLimiter

TIMEOUT = 1.0


def simulate(lim, n, fn):
    """fn(i, in_flight) -> (outcome, duration, rtt). Returns (sim seconds, windows after each release)."""
    heap, t, i, seq, windows = [], 0.0, 0, 0, []
    while i < n or heap:
        while i < n and lim.in_flight < lim.window:
            tk = lim.acquire()
            outcome, dur, rtt = fn(i, lim.in_flight)
            heapq.heappush(heap, (t + dur, seq, outcome, rtt, tk))
            seq += 1
            i += 1
        t, _, outcome, rtt, tk = heapq.heappop(heap)
        if tk is None:
            lim.release(outcome, rtt if rtt is not None else 0.0)
        else:
            lim.release(outcome, rtt, tk)
        windows.append(lim.window)
    return t, windows


def lossy(p, seed, rtt=0.03):
    rng = random.Random(seed)

    def fn(i, inflight):
        if rng.random() < p:
            return "timeout", TIMEOUT, None
        return "answer", rtt, rtt
    return fn


def fixed_time(n, fn):
    return simulate(AdaptiveLimiter(200, adaptive=False), n, fn)[0]


class Simulation(unittest.TestCase):

    def check_loss(self, p):
        for seed in range(3):
            lim = AdaptiveLimiter(200)
            t, _ = simulate(lim, 5000, lossy(p, seed))
            base = fixed_time(5000, lossy(p, seed))
            self.assertLessEqual(lim.stats()["slowdowns"], 3, (p, seed))
            self.assertLessEqual(t, 2.0 * base, (p, seed, t, base))

    def test_random_loss_10pct(self):
        self.check_loss(0.10)

    def test_random_loss_20pct(self):
        self.check_loss(0.20)

    def test_random_loss_30pct(self):
        self.check_loss(0.30)

    def test_rtt_outlier_near_hop(self):
        def fn(i, inflight):
            if i < 3:
                return "answer", 0.015, 0.015
            return "answer", 0.25, 0.25
        lim = AdaptiveLimiter(200)
        simulate(lim, 5000, fn)
        self.assertEqual(lim.stats()["slowdowns"], 0)

    def test_silent_host(self):
        lim = AdaptiveLimiter(200)
        t, _ = simulate(lim, 5000, lambda i, f: ("timeout", TIMEOUT, None))
        self.assertEqual(lim.stats()["slowdowns"], 0)
        self.assertLessEqual(t, 90)

    def test_drop_region(self):
        def fn(i, inflight):
            return ("answer", 0.03, 0.03) if i < 300 else ("timeout", TIMEOUT, None)
        lim = AdaptiveLimiter(200)
        _, windows = simulate(lim, 5000, fn)
        self.assertLessEqual(lim.stats()["slowdowns"], 2)
        self.assertGreater(windows[-1], min(windows))

    def test_bufferbloat_settles_above_floor(self):
        # RTT grows with load: a real congestion signal, so cuts are right, but the
        # window should settle where the queueing delay is tolerable, not at the floor
        lim = AdaptiveLimiter(200)
        _, windows = simulate(lim, 5000, lambda i, f: ("answer", 0.03 + 0.005 * f, 0.03 + 0.005 * f))
        late = windows[len(windows) // 2:]
        self.assertGreaterEqual(min(late), 16)
        self.assertLess(max(late), 200)


if __name__ == "__main__":
    unittest.main()
