"""Scan integration: tcp_scan_one, fingerprint hint, JSON fields and the CLI."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

import barescan
from tests.helpers import FakeServer, banner, mysql_greeting, silent

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ScanOne(unittest.TestCase):

    def test_scan_one_ssh_on_odd_port(self):
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            self.assertNotIn(srv.port, barescan.COMMON_PORTS)
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 1.0, 1, True, "127.0.0.1")
        self.assertEqual(r["state"], "open")
        self.assertTrue(r["responsive"])
        self.assertEqual(r["service"], "SSH")
        self.assertEqual(r["probe"], "null")
        self.assertNotIn("tls", r)

    def test_scan_one_without_banner_does_not_probe(self):
        with FakeServer(silent) as srv:
            r = barescan.tcp_scan_one("127.0.0.1", srv.port, 0.5, 1, False, "127.0.0.1")
        self.assertEqual(r["state"], "open")
        self.assertNotIn("probe", r)


class ServiceName(unittest.TestCase):

    def test_service_name_kept_for_alt_port(self):
        self.assertEqual(barescan._merge_service_name("HTTP-Alt", "HTTP"), "HTTP-Alt")
        self.assertEqual(barescan._merge_service_name("SMTP-Sub", "SMTP"), "SMTP-Sub")

    def test_service_name_replaced_when_wrong(self):
        self.assertEqual(barescan._merge_service_name("", "SSH"), "SSH")
        self.assertEqual(barescan._merge_service_name("HTTP", "SSH"), "SSH")

    def test_service_name_kept_when_nothing_detected(self):
        self.assertEqual(barescan._merge_service_name("Redis", ""), "Redis")


class FingerprintHint(unittest.TestCase):

    def test_fingerprint_mysql_hint(self):
        # With the hint an odd port must fingerprint exactly like 3306 does
        g = mysql_greeting(plugin=b"caching_sha2_password")
        self.assertIsNone(barescan.fingerprint_banner(13306, g.decode("latin-1"), g))
        hinted = barescan.fingerprint_banner(13306, g.decode("latin-1"), g, service_hint="MySQL")
        standard = barescan.fingerprint_banner(3306, g.decode("latin-1"), g)
        self.assertEqual(hinted, standard)
        self.assertEqual(hinted["fp_service"], "MySQL")
        self.assertEqual(hinted["fp_version"], "8.0.36")

    def test_fingerprint_without_hint_unchanged(self):
        g = mysql_greeting()
        info = barescan.fingerprint_banner(3306, g.decode("latin-1"), g)
        self.assertEqual(info["fp_product"], "MySQL")


class JsonFields(unittest.TestCase):

    def test_json_has_probe_and_tls(self):
        rec = {"proto": "tcp", "port": 4443, "service": "HTTPS", "state": "open", "banner": "x",
               "probe": "tls+http-get", "tls": {"subject": {"CN": "lab-router.local"}}}
        out = barescan.sanitize_for_json(rec, include_banner=True)
        self.assertEqual(out["probe"], "tls+http-get")
        self.assertEqual(out["tls"]["subject"]["CN"], "lab-router.local")
        json.dumps(out)


class Cli(unittest.TestCase):

    def test_cli_deep_flag(self):
        with FakeServer(silent) as srv, tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "out.json")
            p = subprocess.run(
                [sys.executable, os.path.join(REPO, "barescan.py"), "127.0.0.1",
                 "-p", str(srv.port), "-t", "0.5", "--deep", "--banner", "--json", out],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
            )
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            self.assertEqual(p.stderr, b"")
            with open(out) as f:
                data = json.load(f)
        recs = [r for r in data["results"] if r.get("proto") == "tcp"]
        self.assertEqual(len(recs), 1)
        self.assertIn("probe", recs[0])

    def test_cli_version(self):
        self.assertEqual(barescan.__version__, "0.3.0")


if __name__ == "__main__":
    unittest.main()
