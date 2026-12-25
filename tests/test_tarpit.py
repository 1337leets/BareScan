"""TarpitDetector: notice SYN-proxy / tarpit behaviour while the scan runs."""

import threading
import unittest

import barescan
from barescan import TarpitDetector


def silent_open(d, n):
    for _ in range(n):
        d.port_done("open")
        d.probe_done(False)


class Detector(unittest.TestCase):

    def test_constants(self):
        self.assertEqual(barescan.TARPIT_MIN_SILENT, 20)
        self.assertEqual(barescan.TARPIT_SILENT_SHARE, 0.80)
        self.assertEqual(barescan.TARPIT_OPEN_SHARE, 0.30)

    def test_full_tarpit_suspected(self):
        d = TarpitDetector()
        silent_open(d, 25)
        self.assertTrue(d.suspected)
        self.assertEqual(d.stats()["after_probed_ports"], 20)

    def test_count_is_probed_ports_not_connected_ports(self):
        # 200 connects finish at once, probes finish seconds later one by one
        d = TarpitDetector()
        for _ in range(200):
            d.port_done("open")
        for _ in range(20):
            d.probe_done(False)
        self.assertTrue(d.suspected)
        self.assertEqual(d.stats()["after_probed_ports"], 20)

    def test_filtered_ports_count_in_denominator(self):
        d = TarpitDetector()
        for _ in range(100):
            d.port_done("filtered")
        silent_open(d, 20)
        self.assertFalse(d.suspected)

    def test_should_probe_common_only_after_suspicion(self):
        d = TarpitDetector()
        self.assertTrue(d.should_probe(22))
        self.assertTrue(d.should_probe(31337))
        silent_open(d, 20)
        self.assertTrue(d.should_probe(22))
        self.assertFalse(d.should_probe(31337))

    def test_many_silent_ports_low_open_share_not_suspected(self):
        d = TarpitDetector()
        for _ in range(30):
            for _ in range(67):
                d.port_done("closed")
            silent_open(d, 1)
        self.assertFalse(d.suspected)

    def test_data_ports_prevent_suspicion(self):
        d2 = TarpitDetector()
        for _ in range(10):
            d2.port_done("open")
            d2.probe_done(True)
        silent_open(d2, 20)
        self.assertFalse(d2.suspected)

    def test_error_state_not_counted(self):
        d = TarpitDetector()
        for _ in range(1000):
            d.port_done("error")
        silent_open(d, 20)
        self.assertTrue(d.suspected)

    def test_stays_suspected(self):
        d = TarpitDetector()
        silent_open(d, 20)
        for _ in range(100):
            d.port_done("open")
            d.probe_done(True)
        self.assertTrue(d.suspected)

    def test_disabled(self):
        d = TarpitDetector(enabled=False)
        silent_open(d, 100)
        self.assertFalse(d.suspected)
        self.assertTrue(d.should_probe(31337))
        self.assertEqual(d.stats(), {"suspected": False, "after_probed_ports": None, "skipped": 0})

    def test_thread_safety(self):
        d = TarpitDetector()
        ts = [threading.Thread(target=silent_open, args=(d, 500)) for _ in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertTrue(d.suspected)
        self.assertGreaterEqual(d.stats()["after_probed_ports"], 20)

    def test_stats_skipped(self):
        d = TarpitDetector()
        for _ in range(3):
            d.note_skipped()
        self.assertEqual(d.stats()["skipped"], 3)


if __name__ == "__main__":
    unittest.main()
