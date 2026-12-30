"""VNC shows which security types the server offers, so an open desktop without a password stands out.
Found against a real TigerVNC, where a server without a password looked the same as one with a password."""

import struct
import unittest

import barescan
from tests.helpers import FakeServer, _drain
from tests.test_pipeline import run


def vnc(version: bytes, security: bytes):
    """Speaks first with its version, waits for the client's version, then sends its security types."""
    def h(sock, srv):
        sock.sendall(version)
        got = sock.recv(64)
        h.client.append(got)
        if got.startswith(b"RFB "):
            sock.sendall(security)
        _drain(sock)
    h.client = []
    return h


class VncSecurity(unittest.TestCase):

    def test_no_password(self):
        with FakeServer(vnc(b"RFB 003.008\n", b"\x01\x01")) as srv:
            r = run(srv, 5900)
        self.assertEqual(r.service, "VNC")
        self.assertEqual(r.text, "VNC 3.8 security=None (no password)")
        self.assertEqual(r.fp["fp_version"], "3.8")

    def test_password_and_tls(self):
        with FakeServer(vnc(b"RFB 003.008\n", b"\x02\x02\x13")) as srv:
            r = run(srv, 5900)
        self.assertEqual(r.text, "VNC 3.8 security=VNC,VeNCrypt")

    def test_client_answers_with_the_server_version_up_to_3_8(self):
        h = vnc(b"RFB 003.889\n", b"\x01\x02")
        with FakeServer(h) as srv:
            run(srv, 5900)
        self.assertEqual(h.client[0], b"RFB 003.008\n")

    def test_version_3_3_sends_one_type(self):
        with FakeServer(vnc(b"RFB 003.003\n", struct.pack(">I", 2))) as srv:
            r = run(srv, 5900)
        self.assertEqual(r.text, "VNC 3.3 security=VNC")

    def test_refused_connection_with_reason(self):
        reason = b"Too many security failures"
        with FakeServer(vnc(b"RFB 003.008\n", b"\x00" + struct.pack(">I", len(reason)) + reason)) as srv:
            r = run(srv, 5900)
        self.assertEqual(r.text, "VNC 3.8 refused: Too many security failures")

    def test_odd_port_without_deep(self):
        with FakeServer(vnc(b"RFB 003.008\n", b"\x01\x01")) as srv:
            r = run(srv, 15900)
        self.assertIn("security=None", r.text)

    def test_truncations(self):
        for n in range(3):
            self.assertIsInstance(barescan._vnc_security_text(b"\x02\x02\x13"[:n], (3, 8)), str)


if __name__ == "__main__":
    unittest.main()
