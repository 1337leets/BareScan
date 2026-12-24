"""Decoded probe summaries (SMB signing, MSSQL encryption, AD domain ...) reach console and JSON."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

import barescan
from tests.helpers import (
    FakeServer, banner, ldap_rootdse_server, smb2_negotiate_response, smb_multi_server,
    tds_prelogin_response, tds_server,
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AD = {"defaultNamingContext": ["DC=lab,DC=local"], "dnsHostName": ["dc1.lab.local"],
      "domainControllerFunctionality": ["7"]}


def cli(port, *extra):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "out.json")
        p = subprocess.run(
            [sys.executable, os.path.join(REPO, "barescan.py"), "127.0.0.1", "-p", str(port),
             "-t", "1", "--deep", "--json", out, *extra],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        assert p.returncode == 0, p.stderr.decode()
        with open(out) as f:
            rec = [r for r in json.load(f)["results"] if r.get("proto") == "tcp"][0]
    return p.stdout.decode(), rec


class SummaryOutput(unittest.TestCase):

    def test_scan_one_keeps_handler_summary(self):
        with FakeServer(tds_server(tds_prelogin_response(15, 0, 2000))) as srv:
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1", deep=True)
        self.assertEqual(r["probe_summary"], "Microsoft SQL Server 15.0.2000 (2019) encryption=off")

    def test_text_banner_gets_no_summary(self):
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1")
        self.assertNotIn("probe_summary", r)

    def test_format_line_shows_summary(self):
        rec = {"proto": "tcp", "port": 445, "service": "SMB", "state": "open", "responsive": True,
               "fp_product": "SMB", "fp_version": "3.1.1", "fp_proto_version": "3.1.1",
               "probe_summary": "SMB 3.1.1 signing=required"}
        self.assertTrue(barescan.format_line(rec).endswith("(SMB / 3.1.1)  / SMB 3.1.1 signing=required"))

    def test_format_line_without_summary_unchanged(self):
        rec = {"proto": "tcp", "port": 22, "service": "SSH", "state": "open", "responsive": True,
               "fp_product": "OpenSSH", "fp_version": "9.6"}
        self.assertTrue(barescan.format_line(rec).endswith("(SSH)  / OpenSSH 9.6"))

    def test_cli_smb_signing_visible(self):
        with FakeServer(smb_multi_server(smb2_negotiate_response(0x0311, True), None)) as srv:
            out, rec = cli(srv.port, "--fingerprint")
        self.assertIn("SMB 3.1.1 signing=required", out)
        self.assertEqual(rec["probe_summary"], "SMB 3.1.1 signing=required")

    def test_cli_ldap_domain_visible_without_fingerprint_flag(self):
        with FakeServer(ldap_rootdse_server(AD)) as srv:
            out, rec = cli(srv.port, "--banner")
        self.assertIn("domain=lab.local host=dc1.lab.local", out)
        self.assertEqual(rec["probe_summary"], "LDAP Active Directory domain=lab.local host=dc1.lab.local")


if __name__ == "__main__":
    unittest.main()
