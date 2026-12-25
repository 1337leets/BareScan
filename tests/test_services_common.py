"""Shared plumbing for service handlers: framed reads, probe fingerprints, TLS context."""

import threading
import time
import unittest
import warnings

import barescan
from tests.helpers import FakeServer, connect, endless
from tests.test_pipeline import run


def _len_prefixed(b):
    return 4 + int.from_bytes(b[:4], "big") if len(b) >= 4 else None


class RecvFrame(unittest.TestCase):

    def test_recv_frame_joins_split_reply(self):
        def split(sock, srv):
            sock.sendall(b"\x00\x00\x00\x08ABCD")
            time.sleep(0.3)
            sock.sendall(b"EFGH")
            time.sleep(1)
        with FakeServer(split) as srv:
            s = connect(srv)
            try:
                data = barescan._recv_frame(s, 2.0, _len_prefixed)
            finally:
                s.close()
        self.assertEqual(data, b"\x00\x00\x00\x08ABCDEFGH")

    def test_recv_frame_timeout_returns_partial(self):
        def header_only(sock, srv):
            sock.sendall(b"\x00\x00\x00\x64")
            time.sleep(3)
        with FakeServer(header_only) as srv:
            s = connect(srv)
            try:
                start = time.monotonic()
                data = barescan._recv_frame(s, 0.5, _len_prefixed)
                elapsed = time.monotonic() - start
            finally:
                s.close()
        self.assertEqual(data, b"\x00\x00\x00\x64")
        self.assertLess(elapsed, 1.0)


class ProbeField(unittest.TestCase):

    def test_probe_empty_when_unidentified(self):
        with FakeServer(endless) as srv:
            r = run(srv, 19)
        self.assertEqual(r.service, "")
        self.assertEqual(r.probe, "")


class TlsContext(unittest.TestCase):

    def test_tls_context_cached(self):
        self.assertIs(barescan._scanner_tls_context(), barescan._scanner_tls_context())
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")

            def worker():
                for _ in range(50):
                    barescan._scanner_tls_context()
            threads = [threading.Thread(target=worker) for _ in range(50)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(caught, [])


class ProbeFingerprint(unittest.TestCase):

    def test_probe_fp_not_in_json(self):
        rec = {"proto": "tcp", "port": 9, "service": "X", "state": "open", "banner": "b",
               "_probe_fp": {"fp_service": "X", "fp_product": "P", "fp_version": "1"}}
        self.assertNotIn("_probe_fp", barescan.sanitize_for_json(rec))

    def test_probe_result_has_fp_field(self):
        self.assertIsNone(barescan.ProbeResult().fp)


if __name__ == "__main__":
    unittest.main()
