"""Windows version, host and domain names from the NTLM challenge of an SMB server, before any login."""

import struct
import unittest

import barescan
from tests.helpers import (FakeServer, ntlm_challenge, smb2_session_setup_response, smb_ntlm_server)
from tests.test_pipeline import run

SETUP = smb2_session_setup_response(b"\xa1\x81\x00junk" + ntlm_challenge())


class Request(unittest.TestCase):

    def test_negotiate_message_asks_for_the_version(self):
        msg = barescan._ntlm_negotiate()
        self.assertTrue(msg.startswith(b"NTLMSSP\x00\x01\x00\x00\x00"))
        flags, = struct.unpack("<I", msg[12:16])
        self.assertTrue(flags & 0x02000000)     # NEGOTIATE_VERSION
        self.assertTrue(flags & 0x00800000)     # NEGOTIATE_TARGET_INFO

    def test_session_setup_is_sent_after_negotiate_and_never_authenticates(self):
        h = smb_ntlm_server(SETUP)
        with FakeServer(h) as srv:
            run(srv, 445)
        self.assertEqual(len(h.requests), 2)
        setup = h.requests[1][4:]
        self.assertEqual(setup[:4], b"\xfeSMB")
        self.assertEqual(struct.unpack("<H", setup[12:14])[0], 1)   # SESSION_SETUP
        self.assertIn(b"NTLMSSP\x00\x01\x00\x00\x00", setup)
        self.assertIn(b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a", setup)   # NTLMSSP mech OID
        self.assertNotIn(b"NTLMSSP\x00\x03", setup)


class Challenge(unittest.TestCase):

    def test_full_challenge(self):
        info = barescan.parse_ntlm_challenge(b"prefix" + ntlm_challenge())
        self.assertEqual(info, {"smb_os": "Windows 10 22H2", "smb_os_build": "10.0.19045",
                                "smb_name": "DESKTOP-LAB", "smb_domain": "WORKGROUP",
                                "smb_dns_name": "desktop-lab", "smb_dns_domain": "lab.local"})

    def test_release_names(self):
        self.assertEqual(barescan.windows_release(10, 0, 22631), "Windows 11 23H2")
        self.assertEqual(barescan.windows_release(10, 0, 20348), "Windows Server 2022")
        self.assertEqual(barescan.windows_release(6, 1, 7601), "Windows 7 SP1 / Server 2008 R2 SP1")
        self.assertEqual(barescan.windows_release(10, 0, 30000), "Windows 10.0 build 30000")

    def test_build_zero_is_not_windows(self):
        info = barescan.parse_ntlm_challenge(ntlm_challenge(version=(6, 1, 0)))
        self.assertNotIn("smb_os", info)
        self.assertNotIn("smb_os_build", info)
        self.assertEqual(info["smb_name"], "DESKTOP-LAB")
        info = barescan.parse_ntlm_challenge(ntlm_challenge(version=None))
        self.assertNotIn("smb_os", info)

    def test_unicode_names(self):
        info = barescan.parse_ntlm_challenge(ntlm_challenge(names={1: "ÇALIŞMA-PC", 2: "EV"}))
        self.assertEqual(info["smb_name"], "ÇALIŞMA-PC")

    def test_challenge_truncations(self):
        full = ntlm_challenge()
        for n in range(len(full)):
            self.assertIsInstance(barescan.parse_ntlm_challenge(full[:n]), dict)
        bad = bytearray(full)
        struct.pack_into("<HHI", bad, 40, 500, 500, 9999)      # target info past the end
        self.assertIsInstance(barescan.parse_ntlm_challenge(bytes(bad)), dict)


class InTheScan(unittest.TestCase):

    def test_smb_result_carries_windows_details(self):
        with FakeServer(smb_ntlm_server(SETUP)) as srv:
            r = run(srv, 445)
            seen = srv.connections
        self.assertEqual(seen, 1)   # the challenge comes over the negotiate connection
        self.assertEqual(r.service, "SMB")
        self.assertIn("signing=optional", r.text)
        self.assertIn("os=Windows 10 22H2 (build 10.0.19045)", r.text)
        self.assertIn("name=DESKTOP-LAB", r.text)
        self.assertEqual(r.extra["smb_os_build"], "10.0.19045")

    def test_session_setup_refused_keeps_smb_result(self):
        for reply in (None, smb2_session_setup_response(b"", status=0xC0000022),
                      smb2_session_setup_response(b"no ntlm here")):
            with FakeServer(smb_ntlm_server(reply)) as srv:
                r = run(srv, 445)
            self.assertEqual(r.text, "SMB 3.1.1 signing=optional")
            self.assertFalse(r.extra)

    def test_ntlm_over_netbios(self):
        with FakeServer(smb_ntlm_server(SETUP, netbios=True)) as srv:
            r = run(srv, 139)
        self.assertIn("os=Windows 10 22H2", r.text)


if __name__ == "__main__":
    unittest.main()


class Record(unittest.TestCase):

    def test_scan_record_and_json_carry_the_fields(self):
        with FakeServer(smb_ntlm_server(SETUP)) as srv:
            res = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(res.extra["smb_name"], "DESKTOP-LAB")
