"""Windows version and names from the NTLM challenge an RDP server sends inside CredSSP, before any login."""

import unittest

import barescan
from tests.helpers import HAVE_TLS, FakeServer, ntlm_challenge, rdp, rdp_credssp
from tests.test_pipeline import run


class TsRequest(unittest.TestCase):

    def test_first_tsrequest_carries_only_the_ntlm_negotiate(self):
        req = barescan._credssp_negotiate()
        self.assertEqual(req[0], 0x30)
        self.assertIn(b"\xa0\x03\x02\x01", req)                     # version
        self.assertIn(b"NTLMSSP\x00\x01\x00\x00\x00", req)
        self.assertNotIn(b"NTLMSSP\x00\x03", req)
        self.assertNotIn(b"\xa2", req[:8])                           # no authInfo


class Prefix(unittest.TestCase):

    def test_parse_with_rdp_prefix(self):
        info = barescan.parse_ntlm_challenge(ntlm_challenge(), prefix="rdp_")
        self.assertEqual(info["rdp_os"], "Windows 10 22H2")
        self.assertEqual(info["rdp_name"], "DESKTOP-LAB")
        self.assertNotIn("smb_os", info)


@unittest.skipUnless(HAVE_TLS, "openssl missing")
class InTheScan(unittest.TestCase):

    def test_credssp_gives_windows_details(self):
        h = rdp_credssp(ntlm_challenge())
        with FakeServer(h) as srv:
            r = run(srv, 3389)
            seen = srv.connections
        self.assertEqual(seen, 1)
        self.assertEqual(r.service, "RDP")
        self.assertIn("security=CredSSP", r.text)
        self.assertIn("os=Windows 10 22H2 (build 10.0.19045)", r.text)
        self.assertIn("name=DESKTOP-LAB", r.text)
        self.assertEqual(r.extra["rdp_os_build"], "10.0.19045")
        self.assertIn(b"NTLMSSP\x00\x01", h.requests[0])

    def test_no_answer_keeps_the_old_result(self):
        with FakeServer(rdp_credssp(None)) as srv:
            r = run(srv, 3389)
        self.assertTrue(r.text.startswith("RDP security=CredSSP"))
        self.assertNotIn("os=", r.text)
        self.assertFalse(r.extra)

    def test_tls_only_server_gets_no_credssp(self):
        h = rdp_credssp(ntlm_challenge(), selected=1)
        with FakeServer(h) as srv:
            r = run(srv, 3389)
        self.assertIn("security=TLS", r.text)
        self.assertNotIn("os=", r.text)
        self.assertEqual(h.requests, [b""])

    def test_old_rdp_helper_still_works(self):
        with FakeServer(rdp(selected=2)) as srv:
            r = run(srv, 3389)
        self.assertTrue(r.text.startswith("RDP security=CredSSP"))


@unittest.skipUnless(HAVE_TLS, "openssl missing")
class Record(unittest.TestCase):

    def test_record_and_console_line_show_the_details(self):
        from unittest import mock
        with FakeServer(rdp_credssp(ntlm_challenge(version=(10, 0, 20348)))) as srv:
            with mock.patch.object(barescan, "priority_probe", lambda port: barescan._PROBES_BY_NAME["rdp-x224"]):
                rec = barescan.tcp_scan_one("127.0.0.1", srv.port, 0.5, 1, True, "127.0.0.1", False)
        self.assertEqual(rec["rdp_os"], "Windows Server 2022")
        line = barescan.format_line(rec)
        self.assertIn("os=Windows Server 2022 (build 10.0.20348)", line)


class OsGuess(unittest.TestCase):

    def test_rdp_build_is_used_when_there_is_no_smb(self):
        from tests.test_ntlm import OsGuess as SmbOsGuess
        rdp_rec = {"proto": "tcp", "port": 3389, "service": "RDP", "state": "open", "banner": "",
                   "rdp_os": "Windows Server 2022", "rdp_os_build": "10.0.20348", "rdp_name": "SRV1"}
        out, data = SmbOsGuess.run_main(self, [rdp_rec])
        self.assertIn("OS guess: Windows Server 2022 (build 10.0.20348)", out)
        self.assertEqual(data["os_guess"]["os_version_note"], "from RDP")

    def test_rdp_names_do_not_drive_the_banner_guess(self):
        rec = {"rdp_name": "UBUNTU-BOX"}
        self.assertEqual(barescan._os_guess_text(rec, "RDP ... name=UBUNTU-BOX"), "")


if __name__ == "__main__":
    unittest.main()
