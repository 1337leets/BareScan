"""Small polish: progress throttling and Ctrl-C, retry breakdown in ranges, readable previews, TTL family, helpers."""

import threading
import time
import unittest
from unittest import mock

import barescan
from tests.helpers import FakeServer, ntlm_challenge, smb2_session_setup_response, smb_ntlm_server
from tests.test_cidr_cli import Run


class Throttle(unittest.TestCase):

    def test_throttle_skips_fast_updates_but_keeps_the_last(self):
        seen = []
        show = barescan._throttled(lambda d, n, u: seen.append(d), interval=10.0)
        for d in range(1, 101):
            show(d, 100, 0)
        self.assertEqual(seen, [1, 100])


class DiscoveryCtrlC(unittest.TestCase):

    def test_no_progress_after_ctrl_c(self):
        calls = []
        lock = threading.Lock()

        def icmp(ip, t):
            with lock:
                calls.append(("job", time.monotonic()))
                n = len(calls)
            if n == 5:
                raise KeyboardInterrupt
            time.sleep(0.2)
            return False, None

        updates = []
        with mock.patch.multiple(barescan, icmp_ping=icmp, _discovery_connect=lambda ip, p, t: "none"):
            with self.assertRaises(KeyboardInterrupt):
                barescan.discover_hosts([f"10.2.0.{i}" for i in range(1, 60)], 0.2,
                                        progress=lambda *a: updates.append(time.monotonic()))
            stopped = time.monotonic()
            time.sleep(0.5)
        self.assertFalse([t for t in updates if t > stopped], "progress was shown after Ctrl-C")


class RangeRetry(unittest.TestCase):

    def test_retry_line_says_what_the_answers_were(self):
        seen = {}

        def state(ip, port):
            seen[(ip, port)] = seen.get((ip, port), 0) + 1
            if port == 22:
                return "closed"
            return "filtered" if seen[(ip, port)] == 1 else "closed"

        r = Run(up={"10.9.0.1": "icmp"}, tcp_state=state, retry=True)
        out, _ = r("10.9.0.0/29", "-p", "22,23,25")
        self.assertIn("Retried 2 filtered ports, 2 answered (2 closed)", out)


class Previews(unittest.TestCase):

    def test_binary_bytes_show_as_dots_and_utf8_letters_stay(self):
        self.assertEqual(barescan._readable(b"\xa1\xff\x00ok"), "...ok")
        self.assertEqual(barescan._readable("Çalışma".encode()), "Çalışma")


class TtlFamily(unittest.TestCase):

    def test_short_family_and_long_hint(self):
        h = barescan.ttl_hint(64)
        self.assertEqual(h["os_family"], "Unix-like")
        self.assertEqual(h["os_hint"], "Linux, Android, macOS or iOS")
        self.assertEqual(barescan.ttl_hint(128)["os_family"], "Windows")
        self.assertEqual(barescan.ttl_hint(255)["os_family"], "Network device")


class Helpers(unittest.TestCase):

    def test_local_address_for_loopback(self):
        self.assertEqual(barescan._local_address_for("127.0.0.1"), "127.0.0.1")

    def test_smb_fields_reach_the_scan_record(self):
        setup = smb2_session_setup_response(ntlm_challenge())
        with FakeServer(smb_ntlm_server(setup)) as srv:
            with mock.patch.object(barescan, "COMMON_PORTS", dict(barescan.COMMON_PORTS)):
                rec = barescan.tcp_scan_one("127.0.0.1", srv.port, 0.5, 1, True, "127.0.0.1", True)
        self.assertEqual(rec["smb_name"], "DESKTOP-LAB")
        self.assertEqual(rec["smb_os_build"], "10.0.19045")


if __name__ == "__main__":
    unittest.main()
