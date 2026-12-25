"""tcp_scan_one reports each connect outcome to the limiter."""

import errno
import socket
import unittest
from unittest import mock

import barescan
from tests.helpers import FakeServer, banner


class RecordingLimiter(barescan.AdaptiveLimiter):
    def __init__(self):
        super().__init__(200)
        self.seen = []

    def release(self, outcome, rtt=None, ticket=None):
        self.seen.append((outcome, rtt))
        super().release(outcome, rtt, ticket)


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


REAL_SOCKET = socket.socket


def failing_socket(exc_factory, times):
    calls = {"n": 0}

    def fake(*a, **kw):
        calls["n"] += 1
        if times is None or calls["n"] <= times:
            raise exc_factory()
        return REAL_SOCKET(*a, **kw)
    return fake


class Outcomes(unittest.TestCase):

    def test_outcome_mapping(self):
        f = barescan._connect_outcome
        for e in (0, errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNRESET):
            self.assertEqual(f(e), "answer", e)
        for e in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ETIMEDOUT):
            self.assertEqual(f(e), "timeout", e)
        for e in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.EADDRNOTAVAIL, errno.ENOMEM):
            self.assertEqual(f(e), "local", e)
        self.assertEqual(f(None), "answer")

    def test_open_port_reports_answer(self):
        lim = RecordingLimiter()
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1", limiter=lim)
        self.assertEqual(r["state"], "open")
        self.assertEqual([o for o, _ in lim.seen], ["answer"])
        self.assertGreaterEqual(lim.seen[0][1], 0.0)
        self.assertEqual(lim.in_flight, 0)

    def test_closed_port_reports_answer(self):
        lim = RecordingLimiter()
        r = barescan.tcp_scan_one("127.0.0.1", closed_port(), 1.0, 1, False, "127.0.0.1", limiter=lim)
        self.assertEqual(r["state"], "closed")
        self.assertEqual([o for o, _ in lim.seen], ["answer"])

    def test_local_error_retried_once(self):
        lim = RecordingLimiter()
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            fake = failing_socket(lambda: OSError(errno.EMFILE, "Too many open files"), 1)
            with mock.patch.object(barescan.socket, "socket", fake):
                r = barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, False, "127.0.0.1", limiter=lim)
        self.assertEqual(r["state"], "open")
        self.assertEqual([o for o, _ in lim.seen], ["local", "answer"])

    def test_local_error_twice_is_error_state(self):
        lim = RecordingLimiter()
        port = closed_port()
        fake = failing_socket(lambda: OSError(errno.EMFILE, "Too many open files"), None)
        with mock.patch.object(barescan.socket, "socket", fake):
            r = barescan.tcp_scan_one("127.0.0.1", port, 1.0, 1, False, "127.0.0.1", limiter=lim)
        self.assertEqual(r["state"], "error")
        self.assertIn("_err", r)
        self.assertEqual([o for o, _ in lim.seen], ["local", "local"])

    def test_permit_released_on_exception(self):
        lim = RecordingLimiter()
        port = closed_port()
        fake = failing_socket(lambda: socket.gaierror(-2, "Name or service not known"), None)
        with mock.patch.object(barescan.socket, "socket", fake):
            barescan.tcp_scan_one("127.0.0.1", port, 1.0, 2, False, "127.0.0.1", limiter=lim)
        self.assertEqual(lim.in_flight, 0)
        self.assertEqual(len(lim.seen), 2)

    def test_rtt_only_for_target_answers(self):
        lim = RecordingLimiter()
        r = barescan.tcp_scan_one("127.0.0.1", closed_port(), 1.0, 1, False, "127.0.0.1", limiter=lim)
        self.assertIsInstance(lim.seen[-1][1], float)            # RST from the target
        port = closed_port()
        fake = failing_socket(lambda: socket.gaierror(-2, "Name or service not known"), None)
        with mock.patch.object(barescan.socket, "socket", fake):
            barescan.tcp_scan_one("127.0.0.1", port, 1.0, 1, False, "127.0.0.1", limiter=lim)
        self.assertIsNone(lim.seen[-1][1])                        # not an answer from the target

    def test_ticket_passed_back(self):
        tickets = []

        class TicketLimiter(barescan.AdaptiveLimiter):
            def acquire(self):
                t = super().acquire()
                tickets.append(("acq", t))
                return t

            def release(self, outcome, rtt=None, ticket=None):
                tickets.append(("rel", ticket))
                super().release(outcome, rtt, ticket)

        barescan.tcp_scan_one("127.0.0.1", closed_port(), 1.0, 1, False, "127.0.0.1", limiter=TicketLimiter(200))
        self.assertEqual(tickets[0][1], tickets[1][1])
        self.assertIsNotNone(tickets[1][1])

    def test_no_limiter_unchanged(self):
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1")
        self.assertEqual(r["state"], "open")
        self.assertEqual(r["service"], "SSH")


if __name__ == "__main__":
    unittest.main()
