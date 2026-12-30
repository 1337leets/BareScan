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
        # Releases shipped as enablement packages can report the build of the release they sit on.
        self.assertEqual(barescan.windows_release(10, 0, 19041), "Windows 10 2004 to 22H2")
        self.assertEqual(barescan.windows_release(10, 0, 19045), "Windows 10 22H2")
        self.assertEqual(barescan.windows_release(10, 0, 22621), "Windows 11 22H2 or 23H2")
        self.assertEqual(barescan.windows_release(10, 0, 20348), "Windows Server 2022")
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
        line = barescan.format_line({"proto": "tcp", "port": 445, "state": "open", "service": "SMB",
                                     "probe_summary": "SMB 3.1.1 name=ÇALIŞMA-PC"})
        self.assertIn("name=ÇALIŞMA-PC", line)
        self.assertEqual(barescan._sanitize_console("a\x1b[31mb\u202ec"), "a.[31mb.c")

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

    def test_standalone_machine_domain_not_repeated_and_not_cut(self):
        names = {1: "DESKTOP-7JDC46N", 2: "DESKTOP-7JDC46N", 3: "DESKTOP-7JDC46N", 4: "DESKTOP-7JDC46N"}
        setup = smb2_session_setup_response(ntlm_challenge(version=(10, 0, 19041), names=names))
        with FakeServer(smb_ntlm_server(setup)) as srv:
            r = run(srv, 445)
        self.assertTrue(r.text.endswith("name=DESKTOP-7JDC46N"), r.text)
        line = barescan.format_line({"proto": "tcp", "port": 445, "state": "open", "service": "SMB",
                                     "probe_summary": r.text})
        self.assertIn("name=DESKTOP-7JDC46N", line)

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



class Record(unittest.TestCase):

    def test_scan_record_and_json_carry_the_fields(self):
        with FakeServer(smb_ntlm_server(SETUP)) as srv:
            res = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(res.extra["smb_name"], "DESKTOP-LAB")


class OsGuess(unittest.TestCase):

    def run_main(self, records):
        import contextlib, io, json, os, sys, tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o.json")
            argv = ["barescan.py", "127.0.0.1", "-p", ",".join(str(r["port"]) for r in records), "-t", "0.3",
                    "--no-retry-filtered", "--no-proxy-check", "--json", out]
            by_port = {r["port"]: r for r in records}
            buf = io.StringIO()
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(barescan, "tcp_scan_one", lambda ip, port, *a, **k: dict(by_port[port])), \
                    contextlib.redirect_stdout(buf):
                barescan.main()
            return buf.getvalue(), json.load(open(out))

    def test_smb_build_sets_the_os_guess_before_banners(self):
        smb = {"proto": "tcp", "port": 445, "service": "SMB", "state": "open", "banner": "",
               "smb_os": "Windows 10 22H2", "smb_os_build": "10.0.19045", "smb_name": "DESKTOP-LAB"}
        web = {"proto": "tcp", "port": 80, "service": "HTTP", "state": "open",
               "banner": "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/8.5\r\n\r\n"}
        out, data = self.run_main([smb, web])
        self.assertIn("OS guess: Windows 10 22H2 (build 10.0.19045)", out)
        self.assertEqual(data["os_guess"]["os_version_note"], "from SMB")
        rec = [r for r in data["results"] if r["port"] == 445][0]
        self.assertEqual(rec["smb_name"], "DESKTOP-LAB")


class Names(unittest.TestCase):

    def test_release_names_are_written_out(self):
        self.assertEqual(barescan.windows_release(6, 1, 7601), "Windows 7 SP1 / Windows Server 2008 R2 SP1")
        self.assertEqual(barescan.windows_release(6, 0, 6000), "Windows Vista")
        self.assertEqual(barescan.windows_release(10, 0, 14393), "Windows 10 1607 / Windows Server 2016")
        self.assertEqual(barescan.windows_release(10, 0, 26100), "Windows 11 24H2 or 25H2 / Windows Server 2025")
        self.assertEqual(barescan.windows_release(10, 0, 26200), "Windows 11 25H2")
        for name in barescan._WINDOWS_BUILDS.values():
            for part in name.split(" / "):
                self.assertTrue(part.startswith("Windows "), name)

    def test_iis_versions_map_to_windows(self):
        cases = {"5.1": "Windows XP (NT 5.1)", "6.0": "Windows Server 2003 (NT 5.2)",
                 "7.5": "Windows 7 / Windows Server 2008 R2 (NT 6.1)",
                 "8.5": "Windows 8.1 / Windows Server 2012 R2 (NT 6.3)",
                 "10.0": "Windows 10 / Windows 11 / Windows Server 2016 or later (NT 10.0)"}
        for iis, name in cases.items():
            g = barescan.os_guess_from_banners([f"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/{iis}\r\n"])
            self.assertEqual(g["os_version"], name, iis)
        g = barescan.os_guess_from_banners(["Server: Microsoft-IIS/11.0"])
        self.assertEqual(g["os_version"], "Windows (IIS 11.0)")

    def test_samba_host_name_does_not_drive_the_os_guess(self):
        names = {1: "UBUNTU-OLD", 2: "WORKGROUP"}
        setup = smb2_session_setup_response(ntlm_challenge(version=(6, 1, 0), names=names))
        with FakeServer(smb_ntlm_server(setup)) as srv:
            r = run(srv, 445)
        self.assertIn("name=UBUNTU-OLD", r.text)
        rec = {"proto": "tcp", "port": 445, "state": "open", "service": "SMB",
               "banner": r.text, "probe_summary": r.text, **(r.extra or {})}
        self.assertEqual(barescan._os_guess_text(rec, r.text), "")


if __name__ == "__main__":
    unittest.main()
