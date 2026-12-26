"""Silence detection: a target that stops answering mid-scan is checked once and then stops the scan."""

import errno
import threading
import time
import unittest
from unittest import mock

import barescan
from barescan import SilenceDetector
from tests.helpers import FakeServer, silent


def tcp(port, state):
    return {"proto": "tcp", "port": port, "state": state}


def feed(det, recs):
    return [det.note(r) for r in recs]


class SilenceDetectorTest(unittest.TestCase):

    def test_constant(self):
        self.assertEqual(barescan.SILENCE_RUN, 20)

    def test_run_after_answer_triggers(self):
        d = SilenceDetector()
        got = feed(d, [tcp(1, "closed")] + [tcp(100 + i, "filtered") for i in range(20)])
        self.assertEqual(got, [False] * 20 + [True])
        self.assertEqual(d.canary_port, 1)
        self.assertEqual(d.run_ports, [100 + i for i in range(20)])

    def test_prefers_open(self):
        d = SilenceDetector()
        feed(d, [tcp(10, "open"), tcp(11, "closed")] + [tcp(100 + i, "filtered") for i in range(20)])
        self.assertEqual(d.canary_port, 10)

    def test_answer_resets_run(self):
        d = SilenceDetector()
        recs = [tcp(1, "closed")] + [tcp(100 + i, "filtered") for i in range(19)]
        recs += [tcp(2, "closed")] + [tcp(200 + i, "filtered") for i in range(19)]
        self.assertFalse(any(feed(d, recs)))

    def test_no_answer_no_check(self):
        d = SilenceDetector()
        self.assertFalse(any(feed(d, [tcp(i, "filtered") for i in range(1, 51)])))
        self.assertIsNone(d.canary_port)

    def test_udp_ignored(self):
        d = SilenceDetector()
        recs = [tcp(1, "closed")]
        recs += [{"proto": "udp", "port": i, "state": "closed/filtered"} for i in range(100, 130)]
        recs += [{"proto": "udp", "port": 53, "state": "open"}]
        self.assertFalse(any(feed(d, recs)))
        self.assertEqual(d.run_ports, [])
        self.assertEqual(d.canary_port, 1)

    def test_errors_ignored(self):
        d = SilenceDetector()
        recs = [tcp(1, "closed")] + [tcp(100 + i, "error") for i in range(30)]
        self.assertFalse(any(feed(d, recs)))

    def test_check_answered_resets(self):
        d = SilenceDetector()
        feed(d, [tcp(1, "closed")] + [tcp(100 + i, "filtered") for i in range(20)])
        d.check(True, 25)
        self.assertFalse(d.confirmed)
        self.assertEqual(d.run_ports, [])
        # the next check needs a longer run (see test_backoff_after_answered_check)
        self.assertFalse(any(feed(d, [tcp(200 + i, "filtered") for i in range(20)])))
        self.assertEqual(d.stats()["checks"], 1)

    def test_check_silent_confirms(self):
        d = SilenceDetector()
        feed(d, [tcp(1, "closed")] + [tcp(100 + i, "filtered") for i in range(20)])
        d.check(False, 25)
        self.assertTrue(d.confirmed)
        self.assertEqual(d.stats(), {"checks": 1, "confirmed": True, "canary_port": 1, "after_finished": 25, "lifted": 0})
        self.assertFalse(any(feed(d, [tcp(300 + i, "filtered") for i in range(40)])))

    def test_backoff_after_answered_check(self):
        # a firewalled host with one open port must not get a canary every 20 ports
        d = SilenceDetector()
        feed(d, [tcp(22, "open")] + [tcp(100 + i, "filtered") for i in range(20)])
        d.check(True, 21)
        got = feed(d, [tcp(200 + i, "filtered") for i in range(40)])
        self.assertEqual(got, [False] * 39 + [True])
        d.check(True, 61)
        got = feed(d, [tcp(300 + i, "filtered") for i in range(80)])
        self.assertEqual(got, [False] * 79 + [True])

    def test_answer_after_confirm_ignored_without_recover(self):
        d = SilenceDetector()
        feed(d, [tcp(1, "closed")] + [tcp(100 + i, "filtered") for i in range(20)])
        d.check(False, 21)
        d.note(tcp(5, "open"))
        self.assertTrue(d.confirmed)

    def test_recover_lifts_block(self):
        d = SilenceDetector(recover=True)
        feed(d, [tcp(1, "closed")] + [tcp(100 + i, "filtered") for i in range(20)])
        d.check(False, 21)
        self.assertFalse(d.note(tcp(5, "open")))
        self.assertFalse(d.confirmed)
        self.assertEqual(d.stats()["lifted"], 1)


class CanaryTest(unittest.TestCase):

    def test_canary_closed_port_answers(self):
        with FakeServer(silent) as srv:
            port = srv.port
        self.assertTrue(barescan.canary_answers("127.0.0.1", port, 0.5))

    def test_canary_open_port_answers(self):
        with FakeServer(silent) as srv:
            self.assertTrue(barescan.canary_answers("127.0.0.1", srv.port, 0.5))

    def test_canary_timeout_is_silent(self):
        class FakeSock:
            def __init__(self, *a, **k):
                pass

            def settimeout(self, t):
                pass

            def connect_ex(self, addr):
                return errno.ETIMEDOUT

            def close(self):
                pass
        with mock.patch.object(barescan.socket, "socket", FakeSock):
            self.assertFalse(barescan.canary_answers("127.0.0.1", 9, 0.5))

    def test_canary_tries_twice(self):
        # one lost SYN must not decide the stop
        results = [errno.ETIMEDOUT, 0]
        calls = []

        class FakeSock:
            def __init__(self, *a, **k):
                pass

            def settimeout(self, t):
                pass

            def connect_ex(self, addr):
                calls.append(addr)
                return results[len(calls) - 1]

            def close(self):
                pass
        with mock.patch.object(barescan.socket, "socket", FakeSock), mock.patch.object(barescan.time, "sleep"):
            self.assertTrue(barescan.canary_answers("127.0.0.1", 9, 0.5))
        self.assertEqual(len(calls), 2)

    def test_canary_timeout_exception_is_silent(self):
        import socket as _s

        class FakeSock:
            def __init__(self, *a, **k):
                pass

            def settimeout(self, t):
                pass

            def connect_ex(self, addr):
                raise _s.timeout("timed out")

            def close(self):
                pass
        with mock.patch.object(barescan.socket, "socket", FakeSock):
            self.assertFalse(barescan.canary_answers("127.0.0.1", 9, 0.5))


class LimiterStopTest(unittest.TestCase):

    def test_acquire_after_stop_raises(self):
        lim = barescan.AdaptiveLimiter(4)
        lim.stop()
        with self.assertRaises(barescan.ScanStopped):
            lim.acquire()

    def test_waiter_wakes_with_stopped(self):
        lim = barescan.AdaptiveLimiter(2, adaptive=False)
        lim.acquire()
        lim.acquire()
        got = []

        def waiter():
            try:
                lim.acquire()
                got.append("acquired")
            except barescan.ScanStopped:
                got.append("stopped")
        t = threading.Thread(target=waiter)
        t.start()
        time.sleep(0.1)
        self.assertEqual(got, [])
        lim.stop()
        t.join(1.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(got, ["stopped"])


if __name__ == "__main__":
    unittest.main()
