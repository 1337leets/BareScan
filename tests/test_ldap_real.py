"""OpenLDAP names itself through the objectClass of its root DSE and gives its suffix in namingContexts.
Found against a real OpenLDAP 2.6, which came out only as "LDAP"."""

import unittest

import barescan
from tests.helpers import FakeServer, ldap_rootdse_server
from tests.test_pipeline import run

OPENLDAP = {"objectClass": ["top", "OpenLDAProotDSE"], "namingContexts": ["dc=lab,dc=local"],
            "supportedLDAPVersion": ["3"]}


class OpenLdap(unittest.TestCase):

    def test_request_asks_for_object_class_and_naming_contexts(self):
        req = barescan._ldap_rootdse_request()
        self.assertIn(b"objectClass", req)
        self.assertIn(b"namingContexts", req)

    def test_openldap_is_named_with_its_suffix(self):
        with FakeServer(ldap_rootdse_server(OPENLDAP)) as srv:
            r = run(srv, 389)
        self.assertEqual(r.text, "LDAP OpenLDAP domain=lab.local")
        self.assertEqual(r.fp["fp_product"], "OpenLDAP")

    def test_naming_contexts_without_openldap_class(self):
        attrs = {"namingContexts": ["dc=example,dc=org"], "supportedLDAPVersion": ["3"]}
        with FakeServer(ldap_rootdse_server(attrs)) as srv:
            r = run(srv, 389)
        self.assertEqual(r.text, "LDAP domain=example.org")


if __name__ == "__main__":
    unittest.main()
