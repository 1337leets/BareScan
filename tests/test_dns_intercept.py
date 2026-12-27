"""DNS interception check against an unused test address."""

import errno
import socket
import unittest
from unittest import mock

import barescan
from tests.test_udp_states import UdpListener


def answer_to(query: bytes) -> bytes:
    return query[:2] + b"\x81\x80" + query[4:]


class EchoAnswer(UdpListener):
    """Answers each DNS query with the same packet marked as a response."""

    def _loop(self):
        while not self._stop.is_set():
            try:
                q, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            self.sock.sendto(self.reply(q) if callable(self.reply) else answer_to(q), addr)


def check_against(listener, timeout=0.5):
    with mock.patch.object(barescan, "DNS_CHECK_TARGET", ("127.0.0.1", listener.port)):
        return barescan.dns_intercept_check("kein.com", timeout)


class DnsIntercept(unittest.TestCase):

    def test_check_default_target_is_test_net(self):
        self.assertEqual(barescan.DNS_CHECK_TARGET, ("192.0.2.1", 53))

    def test_check_answered(self):
        with EchoAnswer() as lst:
            r = check_against(lst)
        self.assertEqual(r, {"address": "127.0.0.1", "answered": True})

    def test_check_silent(self):
        with UdpListener(None) as lst:
            r = check_against(lst, 0.3)
        self.assertFalse(r["answered"])

    def test_check_ignores_non_answers(self):
        for make in (lambda q: b"\x99\x99\x81\x80" + q[4:],   # wrong id
                     lambda q: q,                            # QR bit clear
                     lambda q: b"\x12\x34\x81"):              # too short
            with EchoAnswer(make) as lst:
                r = check_against(lst, 0.3)
            self.assertFalse(r["answered"])

    def test_check_send_error(self):
        class Fail:
            def __init__(self, *a, **k):
                pass

            def settimeout(self, t):
                pass

            def sendto(self, data, addr):
                raise OSError(errno.EPERM, "Operation not permitted")

            def close(self):
                pass

        with mock.patch.object(barescan.socket, "socket", Fail):
            r = barescan.dns_intercept_check("kein.com", 0.3)
        self.assertFalse(r["answered"])


if __name__ == "__main__":
    unittest.main()
