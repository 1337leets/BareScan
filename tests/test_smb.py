"""SMB dialect and signing detection over direct TCP (445) and NetBIOS (139)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

import barescan
from tests.helpers import (
    FakeServer, smb1_negotiate_response, smb1_response, smb2_error_response, smb2_negotiate_response,
    smb_multi_server, smb_server,
)
from tests.test_pipeline import run

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POSITIVE = b"\x82\x00\x00\x00"
NEGATIVE = b"\x83\x00\x00\x01\x82"


class Smb(unittest.TestCase):

    def test_smb_445_dialect_and_signing(self):
        with FakeServer(smb_server(smb2_negotiate_response(0x0311, True))) as srv:
            r = run(srv, 445)
        self.assertEqual(r.service, "SMB")
        self.assertEqual(r.probe, "smb-negotiate")
        self.assertEqual(r.text, "SMB 3.1.1 signing=required")
        self.assertEqual(r.fp["fp_product"], "SMB")
        self.assertEqual(r.fp["fp_version"], "3.1.1")

    def test_smb_request_offers_311_with_preauth_context(self):
        h = smb_server(smb2_negotiate_response(0x0311, True))
        with FakeServer(h) as srv:
            run(srv, 445)
        req = h.requests[0]
        self.assertIn(b"\x11\x03", req)                  # dialect 0x0311 offered
        self.assertIn(b"\x01\x00\x26\x00", req)          # PREAUTH context, 38 data bytes

    def test_smb_signing_optional(self):
        with FakeServer(smb_server(smb2_negotiate_response(0x0210, False))) as srv:
            r = run(srv, 445)
        self.assertEqual(r.text, "SMB 2.1 signing=optional")

    def test_smb_139_netbios_then_smb(self):
        with FakeServer(smb_server(smb2_negotiate_response(0x0302, True), netbios=POSITIVE)) as srv:
            r = run(srv, 139)
        self.assertEqual(r.service, "SMB")
        self.assertEqual(r.text, "SMB 3.0.2 signing=required")

    def test_smb_139_negative_session(self):
        h = smb_server(smb2_negotiate_response(0x0302, True), netbios=NEGATIVE)
        with FakeServer(h) as srv:
            r = run(srv, 139)
        self.assertEqual(r.service, "NetBIOS-SSN")
        self.assertEqual(r.text, "NetBIOS session refused")
        self.assertEqual(h.after, [b""])                 # no SMB packet after the refusal

    def test_smb1_only(self):
        with FakeServer(smb_server(smb1_response())) as srv:
            r = run(srv, 445)
        self.assertEqual(r.service, "SMB")
        self.assertEqual(r.text, "SMB 1 only")

    def test_smb_truncations(self):
        full = smb2_negotiate_response(0x0311, True)
        for n in range(len(full)):
            r = barescan._parse_smb_reply(full[:n])
            if r.fp:
                self.assertIn(r.fp["fp_version"], ("", "3.1.1"))
        self.assertEqual(barescan._parse_smb_reply(full).fp["fp_version"], "3.1.1")

    def test_smb_deep_odd_port(self):
        with FakeServer(smb_server(smb2_negotiate_response(0x0300, False))) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "SMB")
        self.assertEqual(r.text, "SMB 3.0 signing=optional")

    def test_cli_uses_probe_fp(self):
        with FakeServer(smb_server(smb2_negotiate_response(0x0311, True))) as srv, \
                tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o.json")
            p = subprocess.run([sys.executable, os.path.join(REPO, "barescan.py"), "127.0.0.1",
                                "-p", str(srv.port), "-t", "0.5", "--deep", "--fingerprint", "--json", out],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            with open(out) as f:
                rec = [r for r in json.load(f)["results"] if r["proto"] == "tcp"][0]
        self.assertEqual(rec["service"], "SMB")
        self.assertEqual(rec["fp_product"], "SMB")
        self.assertEqual(rec["fp_version"], "3.1.1")
        self.assertNotIn("_probe_fp", rec)


class SmbReviewFixes(unittest.TestCase):

    def test_smb2_error_not_reported_as_signing_optional(self):
        h = smb_multi_server(smb2_error_response(0xC00000BB), None)
        with FakeServer(h) as srv:
            r = run(srv, 445)
        self.assertEqual(r.service, "SMB")
        self.assertEqual(r.text, "SMB (negotiate refused, status 0xc00000bb)")
        self.assertNotIn("signing", r.text)
        self.assertEqual(r.fp["fp_version"], "")

    def test_smb1_only_server_drops_smb2(self):
        h = smb_multi_server(None, smb1_negotiate_response(0, 0x0F))
        with FakeServer(h) as srv:
            r = run(srv, 445)
        self.assertEqual(r.service, "SMB")
        self.assertEqual(r.text, "SMB 1 only signing=required")
        self.assertEqual(r.fp["fp_version"], "1")
        self.assertEqual(h.kinds, [b"\xfeSMB", b"\xffSMB"])
        self.assertLessEqual(r.connections, 3)

    def test_samba_nt1_error_then_smb1(self):
        h = smb_multi_server(smb2_error_response(0xC0000002), smb1_negotiate_response(0, 0x03))
        with FakeServer(h) as srv:
            r = run(srv, 445)
        self.assertEqual(r.text, "SMB 1 only signing=optional")

    def test_smb1_fallback_over_netbios_139(self):
        h = smb_multi_server(None, smb1_negotiate_response(0, 0x03), netbios=POSITIVE)
        with FakeServer(h) as srv:
            r = run(srv, 139)
        self.assertEqual(r.text, "SMB 1 only signing=optional")

    def test_smb2_success_needs_no_fallback(self):
        h = smb_multi_server(smb2_negotiate_response(0x0311, True), smb1_negotiate_response(0, 0x03))
        with FakeServer(h) as srv:
            r = run(srv, 445)
        self.assertEqual(r.text, "SMB 3.1.1 signing=required")
        self.assertEqual(h.kinds, [b"\xfeSMB"])

    def test_smb1_reply_truncations(self):
        full = smb1_negotiate_response(0, 0x0F)
        for n in range(len(full)):
            r = barescan._parse_smb1_reply(full[:n])
            if r.fp:
                self.assertIn(r.fp["fp_version"], ("", "1"))


if __name__ == "__main__":
    unittest.main()
