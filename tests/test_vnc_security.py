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
        sock.settimeout(1.5)
        try:
            got = sock.recv(64)
        except OSError:
            got = b""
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
        self.assertEqual(r.text, "VNC 3.8 security=VncAuth,VeNCrypt")

    def test_client_answers_with_the_server_version_up_to_3_8(self):
        h = vnc(b"RFB 003.889\n", b"\x01\x02")
        with FakeServer(h) as srv:
            run(srv, 5900)
        self.assertEqual(h.client[0], b"RFB 003.008\n")

    def test_version_3_3_sends_one_type(self):
        with FakeServer(vnc(b"RFB 003.003\n", struct.pack(">I", 2))) as srv:
            r = run(srv, 5900)
        self.assertEqual(r.text, "VNC 3.3 security=VncAuth")

    def test_refused_connection_with_reason(self):
        reason = b"Too many security failures"
        with FakeServer(vnc(b"RFB 003.008\n", b"\x00" + struct.pack(">I", len(reason)) + reason)) as srv:
            r = run(srv, 5900)
        self.assertEqual(r.text, "VNC 3.8 refused: Too many security failures")

    def test_odd_port_without_deep(self):
        with FakeServer(vnc(b"RFB 003.008\n", b"\x01\x01")) as srv:
            r = run(srv, 15900)
        self.assertIn("security=None", r.text)

    def test_only_vencrypt_says_sub_types_are_not_checked(self):
        self.assertEqual(barescan._vnc_security_text(b"\x01\x13", (3, 8)),
                         "security=VeNCrypt (sub-types not checked)")

    def test_apple_range(self):
        self.assertEqual(barescan._vnc_security_text(b"\x02\x1e\x23", (3, 8)), "security=Apple,Apple")

    def test_long_reason_is_capped(self):
        reason = b"x" * 60000
        text = barescan._vnc_security_text(b"\x00" + struct.pack(">I", len(reason)) + reason, (3, 8))
        self.assertLessEqual(len(text), 220)

    def test_split_writes_are_read_whole(self):
        def split(sock, srv):
            sock.sendall(b"RFB 003.008\n")
            sock.recv(64)
            sock.sendall(b"\x02")
            import time
            time.sleep(0.2)
            sock.sendall(b"\x01\x02")
            _drain(sock)
        with FakeServer(split) as srv:
            r = run(srv, 5900)
        self.assertEqual(r.text, "VNC 3.8 security=None,VncAuth (no password)")

    def test_repeater_banner_gets_no_answer(self):
        h = vnc(b"RFB 000.000\n", b"")
        with FakeServer(h) as srv:
            r = run(srv, 5900)
        self.assertEqual(h.client, [b""])
        self.assertNotIn("VNC 0.0", r.text)

    def test_truncations(self):
        for n in range(3):
            self.assertIsInstance(barescan._vnc_security_text(b"\x02\x02\x13"[:n], (3, 8)), str)


if __name__ == "__main__":
    unittest.main()
