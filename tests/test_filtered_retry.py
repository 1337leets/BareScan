"""Retry of filtered TCP ports: candidate selection and the slow one-shot runner."""

import unittest

import barescan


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

    def test_cap(self):
        f = [(p, "filtered") for p in range(20000, 20300)]
        r = recs(f + closed(30000, 400))
        ports, common_only = barescan.pick_filtered_retry(r)
        self.assertFalse(common_only)
        self.assertEqual(ports, list(range(20000, 20256)))


if __name__ == "__main__":
    unittest.main()
