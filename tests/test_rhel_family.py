"""Rocky Linux and the rest of the Red Hat family from banners: distribution names in Apache's Server
header and the el8 or el9 package suffix that names the major release. These are banner examples, not
scans of real servers."""

import unittest

import barescan


def guess(*banners):
    return barescan.os_guess_from_banners(list(banners))


class RhelFamily(unittest.TestCase):

    def test_names_from_apache_headers(self):
        cases = {"Server: Apache/2.4.57 (Rocky Linux) OpenSSL/3.0.7": "Rocky Linux",
                 "Server: Apache/2.4.57 (AlmaLinux)": "AlmaLinux",
                 "Server: Apache/2.4.57 (Red Hat Enterprise Linux)": "Red Hat Enterprise Linux",
                 "Server: Apache/2.4.37 (Oracle Linux Server)": "Oracle Linux",
                 "Server: Apache/2.4.58 (Fedora Linux)": "Fedora",
                 "Server: Apache/2.4.37 (CentOS Stream)": "CentOS Stream",
                 "Server: Apache/2.4.6 (CentOS)": "CentOS"}
        for banner, distro in cases.items():
            g = guess(banner)
            self.assertEqual((g["os_family"], g["os_distro"]), ("Linux", distro), banner)

    def test_el_suffix_gives_the_major_release(self):
        g = guess("Server: Apache/2.4.57 (Rocky Linux)", "SSH-2.0-OpenSSH_8.7 openssh-8.7p1-38.el9_4.x86_64")
        self.assertEqual((g["os_distro"], g["os_version"]), ("Rocky Linux", "9.4"))

    def test_el_suffix_alone_names_the_family(self):
        g = guess("X-Powered-By: PHP/8.0.30-1.el8")
        self.assertEqual((g["os_distro"], g["os_version"]), ("RHEL family", "8"))

    def test_fedora_suffix(self):
        g = guess("Server: Apache/2.4.58 (Fedora Linux)", "package 1.2-3.fc39")
        self.assertEqual(g["os_version"], "39")

    def test_old_centos_versions_still_work(self):
        g = guess("Server: Apache/2.2.15 (CentOS release 6.10)")
        self.assertEqual((g["os_distro"], g["os_version"]), ("CentOS", "6.10"))

    def test_no_false_match(self):
        self.assertIsNone(guess("Server: nginx", "model8 shell9 relevel8"))


if __name__ == "__main__":
    unittest.main()
