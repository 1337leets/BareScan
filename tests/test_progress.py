"""Progress line on a terminal while ordered output waits for a slow port."""

import io
import os
import unittest
from unittest import mock

import barescan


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
        self.assertEqual(s.writes, ["\rabc"])

    def test_shorter_text_padded(self):
        s = Stream()
        p = barescan.Progress(s, enabled=True)
        p.show("abcd")
        p.show("ab")
        self.assertEqual(s.writes[-1], "\rab  ")

    def test_clear_once(self):
        s = Stream()
        p = barescan.Progress(s, enabled=True)
        p.show("abc")
        p.clear()
        self.assertEqual(s.writes[-1], "\r   \r")
        n = len(s.writes)
        p.clear()
        self.assertEqual(len(s.writes), n)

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
        self.assertEqual(s.getvalue(), "\rabc")

    def test_cut_to_width(self):
        s = Stream()
        with mock.patch.object(barescan.shutil, "get_terminal_size", return_value=os.terminal_size((10, 20))):
            barescan.Progress(s, enabled=True).show("x" * 30)
        self.assertEqual(s.writes, ["\r" + "x" * 9])


if __name__ == "__main__":
    unittest.main()
