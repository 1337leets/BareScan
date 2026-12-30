"""main() with a CIDR target: discovery, one block per live host, prechecks once, JSON layout, Ctrl-C."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

import barescan


def rec(proto, ip, port, state):
    return {"proto": proto, "port": port, "service": "", "state": state, "banner": "", "_ip": ip}


class Run:
    def __init__(self, up=None, scan_host=None, proxy_suspected=False, discover=None, tcp_state=None, local=None,
                 retry=False, proxy_result=None):
        self.retry = retry
        self.proxy_result = proxy_result
        self.discover = discover
        self.tcp_state = tcp_state or (lambda ip, port: "closed")
        self.local = local
        self.up = up if up is not None else {}
        self.scan_host = scan_host
        self.proxy_suspected = proxy_suspected
        self.proxy_calls = []
        self.discovery_calls = []
        self.scanned = []

    def __call__(self, *args):
        def proxy(ip, ports, timeout):
            self.proxy_calls.append(ip)
            if self.proxy_result is not None:
                return dict(self.proxy_result, ports=list(ports))
            return {"ports": list(ports), "results": [], "suspected": self.proxy_suspected}

        def discover(ips, timeout, trust_open=True, found=None, progress=None, ttls=None, use_icmp=True):
            self.discovery_calls.append((len(ips), trust_open))
            self.discovery_kwargs = {"use_icmp": use_icmp}
            if self.discover is not None:
                return self.discover(ips, timeout, trust_open, found, ttls=ttls)
            hit = {ip: r for ip, r in self.up.items() if ip in ips}
            if found is not None:
                found.update(hit)
            return hit

        def tcp(ip, port, *a, **k):
            self.scanned.append(ip)
            return rec("tcp", ip, port, self.tcp_state(ip, port))

        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o.json")
            argv = (["barescan.py"] + list(args[:1]) + ["-t", "0.3", "-p", "22", "--json", out]
                    + ([] if self.retry else ["--no-retry-filtered"]) + list(args[1:]))
            buf = io.StringIO()
            patches = [mock.patch.object(sys, "argv", argv),
                       mock.patch.object(barescan, "proxy_check", proxy),
                       mock.patch.object(barescan, "discover_hosts", discover),
                       mock.patch.object(barescan, "tcp_scan_one", tcp),
                       mock.patch.object(barescan, "_local_address_for",
                                         self.local if callable(self.local) else (lambda ip: self.local))]
            if self.scan_host is not None:
                patches.append(mock.patch.object(barescan, "scan_host", self.scan_host))
            with contextlib.ExitStack() as st:
                for pt in patches:
                    st.enter_context(pt)
                st.enter_context(contextlib.redirect_stdout(buf))
                barescan.main()
            data = json.load(open(out)) if os.path.exists(out) else None
        return buf.getvalue(), data


class CidrCli(unittest.TestCase):

    def test_cidr_scans_only_live_hosts(self):
        r = Run(up={"10.9.0.2": "icmp", "10.9.0.5": "tcp-reset"})
        out, data = r("10.9.0.0/29")
        self.assertEqual(sorted(set(r.scanned)), ["10.9.0.2", "10.9.0.5"])
        self.assertIn("=== 10.9.0.2 (icmp) ===", out)
        self.assertLess(out.index("=== 10.9.0.2"), out.index("=== 10.9.0.5"))
        self.assertIn("Hosts: 6 addresses, 2 up, 2 scanned", out)
        self.assertEqual(data["network"], "10.9.0.0/29")
        self.assertEqual(data["addresses"], 6)
        self.assertEqual(data["discovery"], {"up": {"10.9.0.2": "icmp", "10.9.0.5": "tcp-reset"}, "skipped": False})
        self.assertEqual([h["ip"] for h in data["hosts"]], ["10.9.0.2", "10.9.0.5"])

    def test_no_discovery_scans_all(self):
        r = Run()
        out, data = r("10.9.0.0/30", "--no-discovery")
        self.assertEqual(r.discovery_calls, [])
        self.assertEqual(sorted(set(r.scanned)), ["10.9.0.1", "10.9.0.2"])
        self.assertTrue(data["discovery"]["skipped"])
        self.assertIn("Hosts: 2 addresses, 2 scanned", out)

    def test_too_large_range_refused(self):
        r = Run()
        out, data = r("10.0.0.0/16")
        self.assertIn("[!] Ranges larger than /20 (4096 addresses) are not scanned.", out)
        self.assertIsNone(data)
        self.assertEqual(r.scanned, [])

    def test_prechecks_run_once(self):
        r = Run(up={"10.9.0.1": "icmp", "10.9.0.2": "icmp", "10.9.0.3": "icmp"}, proxy_suspected=True)
        out, data = r("10.9.0.0/29")
        self.assertEqual(len(r.proxy_calls), 1)
        self.assertEqual(out.count("[!] Two random high ports"), 1)
        self.assertEqual(r.discovery_calls, [(6, False)])
        self.assertTrue(data["syn_proxy"]["suspected"])

    def test_udp_only_range_still_checks_for_a_proxy(self):
        r = Run(up={}, proxy_suspected=True)
        r("10.9.0.0/29", "--udp-only")
        self.assertEqual(len(r.proxy_calls), 1)
        self.assertEqual(r.discovery_calls, [(6, False)])

    def test_proxy_warning_not_repeated_per_host(self):
        r = Run(up={"10.9.0.1": "icmp", "10.9.0.2": "icmp", "10.9.0.3": "icmp"}, proxy_suspected=True)
        out, _ = r("10.9.0.0/29")
        self.assertEqual(out.count("probably answers every TCP connection itself"), 2)
        self.assertLess(out.rindex("probably answers every TCP connection itself"), out.index("Hosts: 6 addresses"))

    def test_ctrl_c_during_discovery_reports_found_hosts(self):
        def discover(ips, timeout, trust_open, found, ttls=None):
            found["10.9.0.3"] = "icmp"
            raise KeyboardInterrupt

        out, data = Run(discover=discover)("10.9.0.0/29")
        self.assertIn("Interrupted by user", out)
        self.assertIn("Hosts: 6 addresses, 1 up, 0 scanned", out)
        self.assertEqual(data["discovery"]["up"], {"10.9.0.3": "icmp"})

    def test_ctrl_c_between_hosts(self):
        calls = []

        def scan_host(args, ip, *a, **k):
            calls.append(ip)
            if len(calls) == 2:
                raise KeyboardInterrupt
            return {"ip": ip, "results": []}

        r = Run(up={"10.9.0.1": "icmp", "10.9.0.2": "icmp", "10.9.0.3": "icmp"}, scan_host=scan_host)
        out, data = r("10.9.0.0/29")
        self.assertEqual(calls, ["10.9.0.1", "10.9.0.2"])
        self.assertIn("Interrupted by user", out)
        self.assertEqual([h["ip"] for h in data["hosts"]], ["10.9.0.1"])

    def test_ctrl_c_inside_a_host_stops_the_range(self):
        calls = []

        def scan_host(args, ip, *a, state=None, **k):
            calls.append(ip)
            state["interrupted"] = True
            return {"ip": ip, "results": []}

        r = Run(up={"10.9.0.1": "icmp", "10.9.0.2": "icmp"}, scan_host=scan_host)
        _, data = r("10.9.0.0/29")
        self.assertEqual(calls, ["10.9.0.1"])
        self.assertEqual(len(data["hosts"]), 1)

    def test_no_host_up(self):
        r = Run(up={})
        out, data = r("10.9.0.0/29")
        self.assertIn("No host answered. Use --no-discovery to scan every address anyway.", out)
        self.assertNotIn("===", out)
        self.assertEqual(data["hosts"], [])
        self.assertIn("Hosts: 6 addresses, 0 up, 0 scanned", out)

    def test_single_target_json_unchanged(self):
        r = Run()
        _, data = r("127.0.0.1")
        self.assertNotIn("hosts", data)
        self.assertEqual(data["ip"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
