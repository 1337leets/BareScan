"""Retry of filtered TCP ports: candidate selection and the slow one-shot runner."""

import threading
import time
import unittest
from unittest import mock

import barescan
from tests.helpers import FakeServer, banner


def recs(pairs):
    return [{"port": p, "state": s} for p, s in pairs]


def closed(start, n):
    return [(p, "closed") for p in range(start, start + n)]


class PickFilteredRetry(unittest.TestCase):

    def test_constants(self):
        self.assertEqual(barescan.RETRY_MAX_PORTS, 256)
        self.assertEqual(barescan.RETRY_THREADS, 8)
        self.assertEqual(barescan.RETRY_FILTERED_SHARE, 0.5)
        self.assertEqual(barescan.RETRY_TIMEOUT_CAP, 10.0)

    def test_no_filtered_gives_nothing(self):
        r = recs([(22, "open"), (5000, "closed")])
        self.assertEqual(barescan.pick_filtered_retry(r), ([], False))

    def test_few_filtered_all_retried(self):
        r = recs(closed(5000, 10) + [(6000, "filtered"), (22, "filtered")])
        self.assertEqual(barescan.pick_filtered_retry(r), ([22, 6000], False))

    def test_scan_order_kept_within_groups(self):
        r = recs(closed(5000, 10) + [(7000, "filtered"), (443, "filtered"), (6000, "filtered"), (80, "filtered")])
        self.assertEqual(barescan.pick_filtered_retry(r)[0], [443, 80, 7000, 6000])

    def test_mostly_filtered_only_common(self):
        uncommon = [(p, "filtered") for p in range(7000, 7008)]
        r = recs([(22, "filtered"), (80, "filtered")] + uncommon + closed(5000, 2))
        self.assertEqual(barescan.pick_filtered_retry(r), ([22, 80], True))

    def test_mostly_filtered_uncommon_gives_nothing(self):
        r = recs([(p, "filtered") for p in range(7000, 7010)] + [(5000, "open")])
        self.assertEqual(barescan.pick_filtered_retry(r), ([], True))

    def test_exactly_half_is_not_mostly(self):
        f = [(p, "filtered") for p in range(7000, 7005)]
        r = recs(f + closed(5000, 5))
        self.assertEqual(barescan.pick_filtered_retry(r), ([p for p, _ in f], False))

    def test_errors_not_counted(self):
        f = [(p, "filtered") for p in range(7000, 7003)]
        err = [(p, "error") for p in range(9000, 9010)]
        # 3 of 4 finished ports are filtered, the 10 errors must not dilute that share
        r = recs(f + closed(5000, 1) + err)
        self.assertEqual(barescan.pick_filtered_retry(r), ([], True))

    def test_nothing_answered_gives_nothing(self):
        # default port list on a dead host: every port is common and filtered
        r = recs([(p, "filtered") for p in sorted(barescan.COMMON_PORTS)])
        self.assertEqual(barescan.pick_filtered_retry(r), ([], True))

    def test_cap(self):
        f = [(p, "filtered") for p in range(20000, 20300)]
        r = recs(f + closed(30000, 400))
        ports, common_only = barescan.pick_filtered_retry(r)
        self.assertFalse(common_only)
        self.assertEqual(ports, list(range(20000, 20256)))


def filtered_rec(port):
    return {"proto": "tcp", "port": port, "service": "", "state": "filtered", "banner": ""}


class Recorder:
    """Stands in for tcp_scan_one and remembers every call."""

    def __init__(self, result=None, delay=0.0, exc=None):
        self.calls = []
        self.result = result or filtered_rec
        self.delay = delay
        self.exc = exc
        self.lock = threading.Lock()
        self.active = 0
        self.max_active = 0

    def __call__(self, ip, port, timeout, retries, need_banner, host_header, deep=False, limiter=None, tarpit=None,
                 deep_budget=None):
        with self.lock:
            self.calls.append(dict(port=port, timeout=timeout, retries=retries, need_banner=need_banner,
                                   limiter=limiter, tarpit=tarpit))
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                time.sleep(self.delay)
            if self.exc:
                raise self.exc
            return self.result(port)
        finally:
            with self.lock:
                self.active -= 1


def run(rec, ports, timeout=1.0, need_banner=True, tarpit=None):
    with mock.patch.object(barescan, "tcp_scan_one", rec):
        return barescan.retry_filtered("127.0.0.1", ports, timeout, need_banner, "127.0.0.1", False, tarpit)


class RetryFiltered(unittest.TestCase):

    def test_timeout_rule(self):
        self.assertEqual(barescan.retry_timeout(1.0), 2.0)
        self.assertEqual(barescan.retry_timeout(7.0), 10.0)
        self.assertEqual(barescan.retry_timeout(12.0), 12.0)
        self.assertEqual(barescan.retry_timeout(0.3), 0.6)

    def test_args_passed(self):
        rec = Recorder()
        out = run(rec, [7000, 7001, 22])
        self.assertEqual(sorted(out), [22, 7000, 7001])
        self.assertEqual(len(rec.calls), 3)
        for c in rec.calls:
            self.assertEqual((c["timeout"], c["retries"], c["limiter"], c["tarpit"]), (2.0, 1, None, None))
            self.assertTrue(c["need_banner"])
        for r in out.values():
            self.assertIs(r["retried"], True)
            self.assertNotIn("note", r)

    def test_concurrency_capped(self):
        rec = Recorder(delay=0.1)
        run(rec, list(range(7000, 7040)))
        self.assertLessEqual(rec.max_active, 8)
        self.assertGreaterEqual(rec.max_active, 2)

    def test_recovered_gets_note(self):
        with FakeServer(banner(b"SSH-2.0-x\r\n")) as srv:
            out = barescan.retry_filtered("127.0.0.1", [srv.port], 1.0, True, "127.0.0.1")
        r = out[srv.port]
        self.assertEqual(r["state"], "open")
        self.assertTrue(r["banner"].startswith("SSH-2.0"))
        self.assertEqual(r["note"], "recovered on retry")
        self.assertIs(r["retried"], True)

    def test_existing_note_kept(self):
        rec = Recorder(result=lambda p: {"proto": "tcp", "port": p, "state": "open", "banner": "", "note": "x"})
        out = run(rec, [7000])
        self.assertEqual(out[7000]["note"], "x, recovered on retry")

    def test_tarpit_gate(self):
        d = barescan.TarpitDetector()
        for _ in range(25):
            d.port_done("open")
            d.probe_done(False)
        self.assertTrue(d.suspected)
        before = d.stats()
        rec = Recorder()
        run(rec, [7000, 22], tarpit=d)
        nb = {c["port"]: c["need_banner"] for c in rec.calls}
        self.assertEqual(nb, {7000: False, 22: True})
        self.assertEqual(d.stats(), before)

    def test_tarpit_skip_marked(self):
        d = barescan.TarpitDetector()
        for _ in range(25):
            d.port_done("open")
            d.probe_done(False)
        skipped = d.stats()["skipped"]
        rec = Recorder(result=lambda p: {"proto": "tcp", "port": p, "state": "open", "banner": ""})
        out = run(rec, [7000], tarpit=d)
        self.assertIs(out[7000]["responsive"], False)
        self.assertEqual(out[7000]["note"], "probing skipped (tarpit suspected), recovered on retry")
        self.assertEqual(d.stats()["skipped"], skipped + 1)

    def test_worker_exception(self):
        out = run(Recorder(exc=RuntimeError("boom")), [7000])
        self.assertEqual(out[7000]["state"], "error")
        self.assertIs(out[7000]["retried"], True)

    def test_interrupt_keeps_finished(self):
        def result(port):
            if port == 7001:
                time.sleep(0.3)
                raise KeyboardInterrupt
            return {"proto": "tcp", "port": port, "state": "open", "banner": ""}
        partial = {}
        with mock.patch.object(barescan, "tcp_scan_one", Recorder(result=result)):
            with self.assertRaises(KeyboardInterrupt):
                barescan.retry_filtered("127.0.0.1", [7000, 7001], 1.0, False, "127.0.0.1", results=partial)
        self.assertEqual(list(partial), [7000])
        self.assertEqual(partial[7000]["note"], "recovered on retry")

    def test_empty(self):
        rec = Recorder()
        self.assertEqual(run(rec, []), {})
        self.assertEqual(rec.calls, [])


if __name__ == "__main__":
    unittest.main()
