"""main() with the DNS interception check: warning, UDP 53 note, JSON, flag and timing."""

import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

import barescan


def udp_rec(port, state):
    return {"proto": "udp", "port": port, "service": "", "state": state, "banner": ""}


def tcp_rec(port):
    return {"proto": "tcp", "port": port, "service": "", "state": "closed", "banner": ""}


def run_main(args, answered=True, udp_state="open", dns_sleep=0.0, proxy_sleep=0.0, udp=None):
    calls = []

    def dns(name, timeout):
        calls.append(name)
        time.sleep(dns_sleep)
        return {"address": "192.0.2.1", "answered": answered}

    def proxy(ip, ports, timeout):
        time.sleep(proxy_sleep)
        return {"ports": list(ports), "results": ["closed"] * len(ports), "suspected": False}

    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "o.json")
        argv = ["barescan.py", "127.0.0.1", "-t", "0.3", "--json", out] + list(args)
        if udp is None:
            argv.append("--no-retry-filtered")
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(barescan, "dns_intercept_check", dns), \
                mock.patch.object(barescan, "proxy_check", proxy), \
                mock.patch.object(barescan, "udp_scan_one", udp or (lambda ip, port, *a, **k: udp_rec(port, udp_state))), \
                mock.patch.object(barescan, "tcp_scan_one", lambda ip, port, *a, **k: tcp_rec(port)), \
                contextlib.redirect_stdout(buf):
            barescan.main()
        with open(out) as f:
            return buf.getvalue(), json.load(f), calls


def udp53(data):
    return [r for r in data["results"] if r["proto"] == "udp" and r["port"] == 53][0]


class DnsInterceptCli(unittest.TestCase):

    def test_warning_and_note_when_answered(self):
        out, data, _ = run_main(["--udp-only", "--udp-ports", "53,161"])
        self.assertIn(barescan.DNS_INTERCEPT_WARNING, out)
        self.assertLess(out.index(barescan.DNS_INTERCEPT_WARNING), out.index("UDP    53"))
        self.assertIn("answer may come from the network", udp53(data).get("note", ""))
        self.assertEqual(data["dns_intercept"], {"address": "192.0.2.1", "answered": True})

    def test_no_warning_when_not_answered(self):
        out, data, _ = run_main(["--udp-only", "--udp-ports", "53"], answered=False)
        self.assertNotIn(barescan.DNS_INTERCEPT_WARNING, out)
        self.assertNotIn("note", udp53(data))
        self.assertEqual(data["dns_intercept"]["answered"], False)

    def test_no_check_without_udp53(self):
        for args in (["-p", "53"], ["--udp-only", "--udp-ports", "161"]):
            _, data, calls = run_main(args)
            self.assertEqual(calls, [], args)
            self.assertNotIn("dns_intercept", data)

    def test_note_only_on_open_udp53(self):
        for state in ("open|filtered", "closed"):
            _, data, _ = run_main(["--udp-only", "--udp-ports", "53"], udp_state=state)
            self.assertNotIn("note", udp53(data), state)

    def test_flag_disables_dns_check(self):
        _, data, calls = run_main(["--udp", "-p", "53", "--no-proxy-check"])
        self.assertEqual(calls, [])
        self.assertNotIn("dns_intercept", data)

    def test_note_survives_udp_retry(self):
        seen = {}

        def udp(ip, port, *a, **k):
            seen[port] = seen.get(port, 0) + 1
            if port == 161:
                return udp_rec(port, "closed")
            return udp_rec(port, "open|filtered" if seen[port] == 1 else "open")

        out, data, _ = run_main(["--udp-only", "--udp-ports", "53,161"], udp=udp)
        self.assertEqual(udp53(data)["state"], "open")
        self.assertIn("answer may come from the network", udp53(data).get("note", ""))
        self.assertIn("answer may come from the network", out.split("Retry of silent UDP ports")[1])

    def test_checks_run_concurrently(self):
        start = time.monotonic()
        run_main(["--udp", "-p", "53"], dns_sleep=0.6, proxy_sleep=0.6)
        # one after the other would take at least 1.2 s
        self.assertLess(time.monotonic() - start, 1.0)


if __name__ == "__main__":
    unittest.main()
