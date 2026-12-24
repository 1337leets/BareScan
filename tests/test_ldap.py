"""LDAP rootDSE probe and LDAPS."""

import unittest

import barescan
from tests.helpers import HAVE_TLS, FakeServer, ldap_rootdse_reply, ldap_rootdse_server
from tests.test_pipeline import run

AD = {
    "defaultNamingContext": ["DC=example,DC=local"],
    "dnsHostName": ["dc1.example.local"],
    "domainControllerFunctionality": ["7"],
    "supportedLDAPVersion": ["3", "2"],
}


class Ldap(unittest.TestCase):

    def test_ldap_active_directory(self):
        with FakeServer(ldap_rootdse_server(AD)) as srv:
            r = run(srv, 389)
        self.assertEqual(r.service, "LDAP")
        self.assertEqual(r.probe, "ldap-rootdse")
        self.assertEqual(r.text, "LDAP Active Directory domain=example.local host=dc1.example.local")
        self.assertEqual(r.fp["fp_product"], "Active Directory")

    def test_ldap_request_is_anonymous_rootdse_search(self):
        h = ldap_rootdse_server(AD)
        with FakeServer(h) as srv:
            run(srv, 389)
        req = h.requests[0]
        self.assertNotIn(b"\x60", req[:8])           # no BindRequest
        self.assertIn(b"\x87\x0bobjectClass", req)   # present filter
        self.assertIn(b"defaultNamingContext", req)

    def test_ldap_vendor(self):
        attrs = {"vendorName": ["OpenLDAP"], "vendorVersion": ["2.6"], "defaultNamingContext": ["dc=lab,dc=test"]}
        with FakeServer(ldap_rootdse_server(attrs)) as srv:
            r = run(srv, 389)
        self.assertEqual(r.text, "LDAP OpenLDAP 2.6")
        self.assertEqual(r.fp["fp_product"], "OpenLDAP")
        self.assertEqual(r.fp["fp_version"], "2.6")

    def test_ldap_domain_only(self):
        with FakeServer(ldap_rootdse_server({"defaultNamingContext": ["dc=lab,dc=test"]})) as srv:
            r = run(srv, 389)
        self.assertEqual(r.text, "LDAP domain=lab.test")

    def test_ldap_rootdse_refused(self):
        with FakeServer(ldap_rootdse_server(None, result_code=50)) as srv:
            r = run(srv, 389)
        self.assertEqual(r.service, "LDAP")
        self.assertEqual(r.text, "LDAP (rootDSE not readable)")

    def test_ldap_sends_unbind(self):
        h = ldap_rootdse_server(AD)
        with FakeServer(h) as srv:
            run(srv, 389)
        self.assertEqual(h.after, [b"\x30\x05\x02\x01\x02\x42\x00"])

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_ldaps_636(self):
        with FakeServer(ldap_rootdse_server(AD), tls=True) as srv:
            r = run(srv, 636)
        self.assertEqual(r.service, "LDAPS")
        self.assertIn("Active Directory", r.text)
        self.assertEqual(r.tls["subject"]["CN"], "lab-router.local")
        self.assertEqual(r.fp["fp_product"], "Active Directory")

    def test_ldap_truncations(self):
        full = ldap_rootdse_reply(AD)
        for n in range(len(full)):
            r = barescan._parse_ldap_rootdse(full[:n])
            if r.fp:
                self.assertIn(r.fp["fp_product"], ("LDAP", "Active Directory"), n)
        self.assertEqual(barescan._parse_ldap_rootdse(full).fp["fp_product"], "Active Directory")

    def test_ldap_deep_odd_port(self):
        with FakeServer(ldap_rootdse_server(AD)) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "LDAP")


if __name__ == "__main__":
    unittest.main()
