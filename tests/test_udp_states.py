"""UDP states read from ICMP errors on a connected socket."""

import errno
import socket
import threading
import unittest
from unittest import mock

import barescan


def free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class UdpListener:
    """A UDP socket on 127.0.0.1 that answers every datagram with reply, or stays silent when reply is None."""

    def __init__(self, reply=None):
        self.reply = reply
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                _, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            if self.reply is not None:
                self.sock.sendto(self.reply, addr)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._t.join(1)
        self.sock.close()


class FakeUdpSocket:
    """Stands in for socket.socket. Sending works unless send_err is given, and recv raises err."""

    def __init__(self, err, send_err=None):
        self.err = err
        self.send_err = send_err

    def settimeout(self, t):
        pass

    def setsockopt(self, *a):
        pass

    def sendto(self, data, addr):
        if self.send_err:
            raise self.send_err
        return len(data)

    def recvfrom(self, n):
        raise self.err

    def connect(self, addr):
        pass

    def send(self, data):
        if self.send_err:
            raise self.send_err
        return len(data)

    def recv(self, n):
        raise self.err

    def close(self):
        pass


def scan_with_error(err):
    with mock.patch.object(barescan.socket, "socket", lambda *a, **k: FakeUdpSocket(err)):
        return barescan.udp_scan_one("127.0.0.1", 40000, 0.3)


class UdpStates(unittest.TestCase):

    def test_udp_open_on_listener(self):
        with UdpListener(b"pong") as lst:
            r = barescan.udp_scan_one("127.0.0.1", lst.port, 1.0)
        self.assertEqual(r["state"], "open")
        self.assertEqual(r["banner"], "pong")

    def test_udp_closed_without_listener(self):
        r = barescan.udp_scan_one("127.0.0.1", free_udp_port(), 1.0)
        self.assertEqual(r["state"], "closed")

    def test_udp_silent_listener_open_filtered(self):
        with UdpListener(None) as lst:
            r = barescan.udp_scan_one("127.0.0.1", lst.port, 0.3)
        self.assertEqual(r["state"], "open|filtered")

    def test_udp_filtered_errnos(self):
        for code in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            r = scan_with_error(OSError(code, "x"))
            self.assertEqual(r["state"], "filtered", errno.errorcode[code])

    def test_udp_rare_icmp_errnos_are_filtered(self):
        for code in (errno.ENOPROTOOPT, errno.EHOSTDOWN, errno.ENONET):
            r = scan_with_error(OSError(code, "x"))
            self.assertEqual(r["state"], "filtered", errno.errorcode[code])

    def test_udp_local_send_error_is_not_filtered(self):
        for code in (errno.EACCES, errno.EPERM, errno.ENETUNREACH):
            fake = FakeUdpSocket(socket.timeout(), send_err=OSError(code, "local"))
            with mock.patch.object(barescan.socket, "socket", lambda *a, **k: fake):
                r = barescan.udp_scan_one("127.0.0.1", 40000, 0.3)
            self.assertEqual(r["state"], "error", errno.errorcode[code])
            self.assertIn("_err", r)

    def test_udp_error_then_nothing(self):
        r = scan_with_error(ConnectionRefusedError(errno.ECONNREFUSED, "refused"))
        self.assertEqual(r["state"], "closed")
        r = scan_with_error(socket.timeout())
        self.assertEqual(r["state"], "open|filtered")

    def test_udp_unknown_errno(self):
        r = scan_with_error(OSError(errno.EMSGSIZE, "too long"))
        self.assertEqual(r["state"], "error")
        self.assertIn("_err", r)

    def test_udp_record_keys_unchanged(self):
        with UdpListener(b"pong") as lst:
            r = barescan.udp_scan_one("127.0.0.1", lst.port, 1.0)
        self.assertEqual(set(r), {"proto", "port", "service", "state", "banner", "_raw_banner"})

    def test_udp_service_name_from_udp_ports(self):
        r = scan_with_error(socket.timeout())
        self.assertEqual(barescan.UDP_PORTS[1900], "SSDP")
        with mock.patch.object(barescan.socket, "socket", lambda *a, **k: FakeUdpSocket(socket.timeout())):
            r = barescan.udp_scan_one("127.0.0.1", 1900, 0.3)
        self.assertEqual(r["service"], "SSDP")

    @unittest.skipUnless(barescan._udp_recverr_supported(), "IP_RECVERR is Linux only")
    def test_udp_reply_from_other_address_kept(self):
        other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        other.bind(("127.0.0.2", 0))

        class Relay(UdpListener):
            def _loop(self):
                while not self._stop.is_set():
                    try:
                        _, addr = self.sock.recvfrom(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        return
                    other.sendto(b"pong", addr)

        try:
            with Relay() as lst:
                r = barescan.udp_scan_one("127.0.0.1", lst.port, 1.0)
        finally:
            other.close()
        self.assertEqual(r["state"], "open")
        self.assertEqual(r.get("note"), "udp response from 127.0.0.2")

    def test_udp_falls_back_to_connect_without_recverr(self):
        with mock.patch.object(barescan, "_udp_recverr_supported", lambda: False):
            r = barescan.udp_scan_one("127.0.0.1", free_udp_port(), 1.0)
        self.assertEqual(r["state"], "closed")

    def test_format_line_open_filtered(self):
        line = barescan.format_line({"proto": "udp", "port": 1900, "service": "SSDP", "state": "open|filtered"})
        self.assertIn("[OPEN|FILTERED", line)


if __name__ == "__main__":
    unittest.main()
