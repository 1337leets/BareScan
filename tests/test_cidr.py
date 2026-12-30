"""CIDR targets: expanding the range and refusing ranges that are too large or malformed."""

import unittest

import barescan


class ParseCidr(unittest.TestCase):

    def test_parse_cidr_24(self):
        ips = barescan.parse_cidr("192.168.1.0/24")
        self.assertEqual(len(ips), 254)
        self.assertEqual((ips[0], ips[-1]), ("192.168.1.1", "192.168.1.254"))

    def test_parse_cidr_32_and_31(self):
        self.assertEqual(barescan.parse_cidr("10.0.0.5/32"), ["10.0.0.5"])
        self.assertEqual(barescan.parse_cidr("10.0.0.4/31"), ["10.0.0.4", "10.0.0.5"])

    def test_parse_cidr_20_ok_19_refused(self):
        self.assertEqual(len(barescan.parse_cidr("10.0.0.0/20")), 4094)
        with self.assertRaises(ValueError) as cm:
            barescan.parse_cidr("10.0.0.0/19")
        self.assertEqual(str(cm.exception),
                         "[!] Ranges larger than /20 (4096 addresses) are not scanned. "
                         "Split the range into smaller parts.")

    def test_parse_cidr_bad_inputs(self):
        for bad in ("10.0.0.0/33", "300.1.1.1/24", "10.0.0.0/255.0.255.0"):
            with self.assertRaises(ValueError, msg=bad):
                barescan.parse_cidr(bad)
        for not_cidr in ("kein.com", "10.0.0.1", "https://kein.com/path", "kein.com/24", "fe80::/64",
                         "192.168.1.1/admin", "192.168.1.1/login.html", "10.0.0.0/abc"):
            self.assertIsNone(barescan.parse_cidr(not_cidr), not_cidr)

    def test_parse_cidr_dotted_mask(self):
        self.assertEqual(len(barescan.parse_cidr("10.0.0.0/255.255.255.0")), 254)

    def test_parse_cidr_host_bits(self):
        self.assertEqual(barescan.parse_cidr("10.0.0.7/30"), ["10.0.0.5", "10.0.0.6"])


if __name__ == "__main__":
    unittest.main()
