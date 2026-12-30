"""Small fixes: --udp-ports turns UDP on, --dns-domain check, URL port, JSON port lists, warnings in the summary."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

import barescan


def rec(proto, port, state):
    return {"proto": proto, "port": port, "service": "", "state": state, "banner": ""}


def run_main(args, proxy_suspected=False, dns_answered=False, target="127.0.0.1", udp_state="open|filtered"):
    def proxy(ip, ports, timeout):
        return {"ports": list(ports), "results": [], "suspected": proxy_suspected}

    def dns(name, timeout):
        return {"address": "192.0.2.1", "answered": dns_answered}

    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "o.json")
        argv = ["barescan.py", target, "-t", "0.3", "--no-retry-filtered", "--json", out] + list(args)
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(barescan, "proxy_check", proxy), \
                mock.patch.object(barescan, "dns_intercept_check", dns), \
                mock.patch.object(barescan, "resolve_target", lambda h: "127.0.0.1"), \
                mock.patch.object(barescan, "tcp_scan_one", lambda ip, port, *a, **k: rec("tcp", port, "closed")), \
                mock.patch.object(barescan, "udp_scan_one", lambda ip, port, *a, **k: rec("udp", port, udp_state)), \
                contextlib.redirect_stdout(buf):
            barescan.main()
        data = None
        if os.path.exists(out):
            with open(out) as f:
                data = json.load(f)
        return buf.getvalue(), data


def ports_of(data, proto):
    return sorted(r["port"] for r in data["results"] if r["proto"] == proto)


class UdpPortsFlag(unittest.TestCase):

    def test_udp_ports_alone_turns_udp_on(self):
        out, data = run_main(["-p", "22", "--udp-ports", "161"])
        self.assertIn("Scan type: TCP+UDP", out)
        self.assertEqual(ports_of(data, "tcp"), [22])
        self.assertEqual(ports_of(data, "udp"), [161])


class DnsDomainCheck(unittest.TestCase):

    def test_bad_dns_domain_is_refused(self):
        for bad in ("a" * 64 + ".com", "x." * 130 + "com", "bad..name"):
            out, data = run_main(["--udp", "-p", "53", "--dns-domain", bad])
            self.assertIn("[!] --dns-domain is not a valid domain name", out, bad)
            self.assertIsNone(data, bad)

    def test_good_dns_domain_is_kept(self):
        out, data = run_main(["--udp", "-p", "53", "--dns-domain", "example.org"])
        self.assertNotIn("not a valid domain name", out)
        self.assertIsNotNone(data)


class UrlPort(unittest.TestCase):

    def test_url_port_is_tcp_only(self):
        _, data = run_main(["--udp"], target="https://kein.example:8443/")
        self.assertEqual(ports_of(data, "tcp"), [8443])
        self.assertEqual(ports_of(data, "udp"), sorted(barescan.UDP_PORTS))


class UrlPortReviewFixes(unittest.TestCase):

    def test_host_port_without_scheme_applies_to_both(self):
        _, data = run_main(["--udp"], target="10.0.0.1:53")
        self.assertEqual(ports_of(data, "tcp"), [53])
        self.assertEqual(ports_of(data, "udp"), [53])

    def test_port_is_kept_in_a_udp_only_scan(self):
        for target in ("10.0.0.1:53", "http://kein.example:5060/"):
            _, data = run_main(["--udp-only"], target=target)
            self.assertEqual(ports_of(data, "udp"), [int(target.rstrip("/").rsplit(":", 1)[1])], target)


class RtspNoWarning(unittest.TestCase):

    def test_rtsp_parse_prints_no_deprecation_warning(self):
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            barescan._parse_rtsp(b"RTSP/1.0 200 OK\r\nServer: X/1.0\r\n\r\n")


class JsonPortLists(unittest.TestCase):

    def test_tcp_and_udp_port_lists_in_json(self):
        _, data = run_main(["--udp", "-p", "22,53", "--udp-ports", "53,161"])
        self.assertEqual(data["tcp_ports"], [22, 53])
        self.assertEqual(data["udp_ports"], [53, 161])
        self.assertEqual(data["ports"], [22, 53, 161])

    def test_tcp_only_has_empty_udp_list(self):
        _, data = run_main(["-p", "22"])
        self.assertEqual(data["tcp_ports"], [22])
        self.assertEqual(data["udp_ports"], [])


class WarningsInSummary(unittest.TestCase):

    def test_proxy_and_dns_warnings_repeat_in_summary(self):
        out, _ = run_main(["--udp", "-p", "53"], proxy_suspected=True, dns_answered=True, udp_state="open")
        summary = out.split("--- Scan summary ---")[1]
        self.assertIn("[!] The local network probably answers every TCP connection itself (SYN proxy), so open TCP ports may be fake", summary)
        self.assertIn("[!] The local network answered a DNS query itself, so a UDP 53 answer may not come from the target", summary)

    def test_dns_summary_line_only_when_udp53_open(self):
        out, _ = run_main(["--udp-only", "-p", "53"], dns_answered=True)
        summary = out.split("--- Scan summary ---")[1]
        self.assertNotIn("answered a DNS query itself", summary)

    def test_no_summary_warning_without_findings(self):
        out, _ = run_main(["--udp", "-p", "53"])
        summary = out.split("--- Scan summary ---")[1]
        self.assertNotIn("SYN proxy suspected", summary)
        self.assertNotIn("answered a DNS query itself", summary)


class MatcherFixes(unittest.TestCase):

    def test_mongodb_sentence_in_a_web_page_is_http(self):
        page = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>" + b"x" * 600
                + b"<p>It looks like you are trying to access MongoDB over HTTP on the native driver port.</p>"
                + b"</body></html>")
        self.assertEqual(barescan.match_banner(page), "HTTP")

    def test_mongodb_short_reply_still_matched(self):
        raw = (b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 85\r\n\r\n"
               b"It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n")
        self.assertEqual(barescan.match_banner(raw), "MongoDB")

    def test_rtsp_bare_newlines(self):
        raw = b"RTSP/1.0 200 OK\nCSeq: 1\nServer: GStreamer RTSP server 1.22.0\n\n"
        fp = barescan._parse_rtsp(raw).fp
        self.assertEqual((fp["fp_product"], fp["fp_version"]), ("GStreamer", "1.22.0"))


if __name__ == "__main__":
    unittest.main()
