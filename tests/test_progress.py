"""Progress line on a terminal while ordered output waits for a slow port."""

import contextlib
import io
import os
import sys
import time
import unittest
from unittest import mock

import barescan
from tests.helpers import FakeServer, silent


class Stream(io.StringIO):
    """Records every write separately."""

    def __init__(self, tty=False):
        super().__init__()
        self.tty = tty
        self.writes = []

    def write(self, s):
        self.writes.append(s)
        return super().write(s)

    def isatty(self):
        return self.tty


class ProgressTest(unittest.TestCase):

    def setUp(self):
        p = mock.patch.object(barescan.shutil, "get_terminal_size", return_value=os.terminal_size((80, 24)))
        p.start()
        self.addCleanup(p.stop)

    def test_show_writes_cr(self):
        s = Stream()
        barescan.Progress(s, enabled=True).show("abc")
        self.assertEqual(s.writes, ["\rabc\x1b[K"])

    def test_shorter_text_padded(self):
        s = Stream()
        p = barescan.Progress(s, enabled=True)
        p.show("abcd")
        p.show("ab")
        self.assertEqual(s.writes[-1], "\rab\x1b[K")

    def test_clear_once(self):
        s = Stream()
        p = barescan.Progress(s, enabled=True)
        p.show("abc")
        p.clear()
        self.assertEqual(s.writes[-1], "\r\x1b[K")
        n = len(s.writes)
        p.clear()
        self.assertEqual(len(s.writes), n)

    def test_erase_after_wider_text(self):
        # a narrower terminal or an echoed ^C must not leave old characters behind
        s = Stream()
        p = barescan.Progress(s, enabled=True)
        p.show("a" * 50)
        p.show("b")
        p.clear()
        self.assertEqual(s.writes[1:], ["\rb\x1b[K", "\r\x1b[K"])

    def test_disabled_silent(self):
        s = Stream(tty=True)
        p = barescan.Progress(s, enabled=False)
        p.show("abc")
        p.clear()
        self.assertEqual(s.getvalue(), "")

    def test_default_disabled_without_tty(self):
        s = Stream()
        p = barescan.Progress(s)
        p.show("abc")
        p.clear()
        self.assertEqual(s.getvalue(), "")

    def test_default_enabled_on_tty(self):
        s = Stream(tty=True)
        barescan.Progress(s).show("abc")
        self.assertEqual(s.getvalue(), "\rabc\x1b[K")

    def test_cut_to_width(self):
        s = Stream()
        with mock.patch.object(barescan.shutil, "get_terminal_size", return_value=os.terminal_size((10, 20))):
            barescan.Progress(s, enabled=True).show("x" * 30)
        self.assertEqual(s.writes, ["\r" + "x" * 9 + "\x1b[K"])

    def test_width_from_own_stream(self):
        # stdout redirected (shutil falls back to 80 columns), stderr is a 10 column terminal
        s = Stream()
        s.fileno = lambda: 99

        def size(fd):
            if fd == 99:
                return os.terminal_size((10, 24))
            raise OSError
        with mock.patch.object(barescan.os, "get_terminal_size", side_effect=size):
            barescan.Progress(s, enabled=True).show("x" * 30)
        self.assertEqual(s.writes, ["\r" + "x" * 9 + "\x1b[K"])

    def test_zero_width_falls_back(self):
        # some ptys report 0 columns, which must not cut the line to nothing
        s = Stream()
        s.fileno = lambda: 99
        with mock.patch.object(barescan.os, "get_terminal_size", return_value=os.terminal_size((0, 0))):
            barescan.Progress(s, enabled=True).show("abc")
        self.assertEqual(s.writes, ["\rabc\x1b[K"])


def closed_port():
    with FakeServer(silent) as srv:
        return srv.port


class ProgressWiring(unittest.TestCase):

    def test_retry_progress_calls(self):
        ports = [closed_port() for _ in range(3)]
        calls = []
        barescan.retry_filtered("127.0.0.1", ports, 0.3, False, "127.0.0.1",
                                progress=lambda d, n: calls.append((d, n)))
        self.assertEqual(calls, [(1, 3), (2, 3), (3, 3)])

    def run_main(self, tty):
        # port 1 is slow and port 2 answers at once, so port 2's line is held back
        def scan(ip, port, *a, **kw):
            time.sleep(0.3 if port == 1 else 0.0)
            return {"proto": "tcp", "port": port, "service": "", "state": "closed", "banner": ""}
        err = Stream(tty=tty)
        out = io.StringIO()
        argv = ["barescan.py", "127.0.0.1", "-p", "1,2", "-t", "0.5", "--no-retry-filtered"]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(barescan, "tcp_scan_one", scan), \
                mock.patch.object(barescan.shutil, "get_terminal_size", return_value=os.terminal_size((80, 24))), \
                contextlib.redirect_stdout(out):
            barescan.main()
        return out.getvalue(), err, [1, 2]

    def test_waiting_line_shown(self):
        _, err, ports = self.run_main(True)
        self.assertIn(f"1/2 done, waiting for TCP {ports[0]}", err.getvalue())

    def test_cleared_at_end(self):
        _, err, _ = self.run_main(True)
        last = err.writes[-1]
        self.assertEqual(last, "\r\x1b[K", err.writes)

    def test_stdout_clean(self):
        out, _, _ = self.run_main(True)
        self.assertNotIn("\r", out)

    def test_no_line_when_nothing_held_back(self):
        # ports finish in order, so no result ever waits for a slower one
        def scan(ip, port, *a, **kw):
            time.sleep(0.2 if port == 2 else 0.0)
            return {"proto": "tcp", "port": port, "service": "", "state": "closed", "banner": ""}
        err = Stream(tty=True)
        argv = ["barescan.py", "127.0.0.1", "-p", "1,2", "-t", "0.5", "--no-retry-filtered"]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(barescan, "tcp_scan_one", scan), contextlib.redirect_stdout(io.StringIO()):
            barescan.main()
        self.assertNotIn("waiting", err.getvalue())

    def test_no_tty_no_progress(self):
        _, err, _ = self.run_main(False)
        self.assertEqual(err.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
