"""--deep waits at most half a second per probe on ports that sent nothing at all."""

import time
import unittest
from unittest import mock

import barescan
from tests.helpers import FakeServer, banner, silent


class DeepWaitPipeline(unittest.TestCase):

    def record(self, handler, timeout, deep_wait):
        """Run the pipeline and return (probe name, ctx.timeout) for every _run_one call."""
        seen = []

        def fake_run_one(sock, probe, ctx, port=None):
            seen.append((probe.name, ctx.timeout))
            return barescan.ProbeResult()

        with mock.patch.object(barescan, "_run_one", fake_run_one), \
                mock.patch.object(barescan, "_tls_session", lambda *a, **k: False):
            with FakeServer(handler) as srv:
                barescan.tcp_probe("127.0.0.1", srv.port, timeout, deep=True, deep_wait=deep_wait)
        return seen

    def test_constant(self):
        self.assertEqual(barescan.DEEP_SILENT_WAIT, 0.5)

    def test_silent_port_capped(self):
        seen = self.record(silent, 3.0, 0.5)
        self.assertGreater(len(seen), 3)
        self.assertEqual(seen[0], ("http-get", 3.0))
        self.assertTrue(all(t == 0.5 for _, t in seen[1:]), seen)

    def test_noisy_port_full_wait(self):
        seen = self.record(banner(b"\x00\x01garbage"), 0.6, 0.5)
        self.assertGreater(len(seen), 3)
        self.assertTrue(all(t == 0.6 for _, t in seen), seen)

    def test_none_full_wait(self):
        seen = self.record(silent, 0.6, None)
        self.assertGreater(len(seen), 3)
        self.assertTrue(all(t == 0.6 for _, t in seen), seen)

    def test_small_timeout_not_raised(self):
        seen = self.record(silent, 0.3, 0.5)
        self.assertGreater(len(seen), 3)
        self.assertTrue(all(t == 0.3 for _, t in seen), seen)

    def test_silent_deep_is_fast(self):
        # The deep loop has 16 probes, so a full wait costs about 16 s at -t 1
        # and the cap about 8 to 10 s. Measure it against the same pipeline without deep.
        def run(deep):
            with FakeServer(silent) as srv:
                start = time.monotonic()
                barescan.tcp_probe("127.0.0.1", srv.port, 1.0, deep=deep, deep_wait=0.5)
                return time.monotonic() - start
        extra = run(True) - run(False)
        self.assertLess(extra, 14.0)


class DeepWaitScanOne(unittest.TestCase):

    def wait_passed(self, deep, budget):
        got = {}

        def fake_tcp_probe(*a, **k):
            got.update(k)
            return barescan.ProbeResult()

        with mock.patch.object(barescan, "tcp_probe", fake_tcp_probe):
            with FakeServer(silent) as srv:
                barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1",
                                      deep=deep, deep_budget=budget)
        self.assertIn("deep_wait", got)
        return got["deep_wait"]

    def test_budget_enabled_caps(self):
        self.assertEqual(self.wait_passed(True, barescan.DeepBudget()), 0.5)

    def test_probe_all_full_wait(self):
        self.assertIsNone(self.wait_passed(True, barescan.DeepBudget(enabled=False)))

    def test_no_deep_no_cap(self):
        self.assertIsNone(self.wait_passed(False, None))


if __name__ == "__main__":
    unittest.main()
