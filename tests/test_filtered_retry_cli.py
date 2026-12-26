"""main() with the filtered-port retry: separate block, summary, JSON and the off switch.

Loopback cannot produce a real filtered port (closed ports answer with RST at once), so a wrapper
around tcp_scan_one reports chosen ports as filtered on the first try.
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

import barescan
from tests.helpers import FakeServer, banner, silent

REAL_SCAN = barescan.tcp_scan_one
HEADER = "--- Retry of filtered ports ---"


def filtered_rec(port):
    return {"proto": "tcp", "port": port, "service": "", "state": "filtered", "banner": ""}


def flaky(first_only=(), always=(), first_all=False):
    seen = set()

    def scan(ip, port, *a, **kw):
        first = port not in seen
        seen.add(port)
        if port in always or (first and (first_all or port in first_only)):
            return filtered_rec(port)
        return REAL_SCAN(ip, port, *a, **kw)
    return scan


_USED_PORTS = set()


def closed_ports(n, exclude=()):
    """Ports that were just free, never repeated within this module and never in exclude.

    A port freed here can be handed out again by the kernel, so a test that also runs a
    server passes its port as exclude and asks for closed ports while the server is up.
    """
    out = []
    while len(out) < n:
        with FakeServer(silent) as srv:
            port = srv.port
        if port in _USED_PORTS or port in exclude:
            continue
        _USED_PORTS.add(port)
        out.append(port)
    return out


def run_main(ports, scan, *extra):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "out.json")
        argv = ["barescan.py", "127.0.0.1", "-p", ",".join(str(p) for p in ports), "-t", "0.5",
                "--json", path, *extra]
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(barescan, "tcp_scan_one", scan), \
                contextlib.redirect_stdout(buf):
            barescan.main()
        with open(path) as f:
            data = json.load(f)
    return buf.getvalue(), data


def record(data, port):
    return [r for r in data["results"] if r.get("proto") == "tcp" and r["port"] == port][0]


class FilteredRetryCli(unittest.TestCase):

    def test_recovered_port_is_probed(self):
        with FakeServer(banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
            closed = closed_ports(3, exclude={srv.port})
            out, data = run_main([srv.port] + closed, flaky(first_only={srv.port}), "--banner", "--fingerprint")
        self.assertIn(HEADER, out)
        self.assertLess(out.index(HEADER), out.index("--- Scan summary ---"))
        block = out[out.index(HEADER):out.index("--- Scan summary ---")]
        line = [ln for ln in block.splitlines() if str(srv.port) in ln][0]
        self.assertIn("recovered on retry", line)
        self.assertIn("Retried 1 filtered ports, 1 answered", block)
        self.assertIn("TCP open: 1, closed: 3, filtered: 0", out)
        r = record(data, srv.port)
        self.assertEqual(r["state"], "open")
        self.assertIs(r["retried"], True)
        self.assertTrue(r["fp_service"])
        self.assertEqual(data["filtered_retry"], {"retried": 1, "answered": 1, "common_only": False})

    def test_still_filtered(self):
        closed = closed_ports(3)
        port = closed_ports(1)[0]
        out, data = run_main([port] + closed, flaky(always={port}))
        self.assertIn(HEADER, out)
        self.assertIn("Retried 1 filtered ports, 0 answered", out)
        self.assertIn("filtered: 1", out)
        r = record(data, port)
        self.assertIs(r["retried"], True)
        self.assertNotIn("note", r)
        self.assertEqual(data["filtered_retry"], {"retried": 1, "answered": 0, "common_only": False})

    def test_no_filtered_no_block(self):
        out, data = run_main(closed_ports(2), flaky())
        self.assertNotIn(HEADER, out)
        self.assertNotIn("Retried", out)
        self.assertEqual(data["filtered_retry"], {"retried": 0, "answered": 0, "common_only": False})

    def test_error_on_retry_keeps_filtered(self):
        closed = closed_ports(3)
        port = closed_ports(1)[0]
        seen = set()

        def scan(ip, p, *a, **kw):
            if p == port:
                if p in seen:
                    return {"proto": "tcp", "port": p, "service": "", "state": "error", "_err": "ENOBUFS", "banner": ""}
                seen.add(p)
                return filtered_rec(p)
            return REAL_SCAN(ip, p, *a, **kw)
        out, data = run_main([port] + closed, scan)
        self.assertIn("Retried 1 filtered ports, 0 answered", out)
        self.assertIn("filtered: 1", out)
        r = record(data, port)
        self.assertEqual(r["state"], "filtered")
        self.assertIs(r["retried"], True)

    def test_disabled(self):
        with FakeServer(banner(b"SSH-2.0-x\r\n")) as srv:
            closed = closed_ports(3, exclude={srv.port})
            out, data = run_main([srv.port] + closed, flaky(first_only={srv.port}), "--no-retry-filtered")
        self.assertNotIn(HEADER, out)
        r = record(data, srv.port)
        self.assertEqual(r["state"], "filtered")
        self.assertNotIn("retried", r)
        self.assertNotIn("filtered_retry", data)

    def test_common_only_suffix(self):
        with FakeServer(banner(b"SSH-2.0-x\r\n")) as srv:
            closed = closed_ports(2, exclude={srv.port})
            out, data = run_main([srv.port] + closed, flaky(first_all=True))
        self.assertNotIn(HEADER, out)
        self.assertEqual(data["filtered_retry"], {"retried": 0, "answered": 0, "common_only": True})

    def test_open_flag_prints_only_open(self):
        with FakeServer(banner(b"SSH-2.0-x\r\n")) as srv:
            closed = closed_ports(3, exclude={srv.port})
            gone = closed_ports(1, exclude={srv.port})[0]
            out, data = run_main([srv.port, gone] + closed, flaky(first_only={srv.port}, always={gone}), "--open")
        block = out[out.index(HEADER):out.index("--- Scan summary ---")]
        self.assertTrue(any(str(srv.port) in ln for ln in block.splitlines() if ln.startswith("[")))
        self.assertFalse(any(str(gone) in ln for ln in block.splitlines() if ln.startswith("[")))
        self.assertIn("Retried 2 filtered ports, 1 answered", block)

    def test_udp_only_has_no_retry(self):
        out, data = run_main(closed_ports(1), flaky(first_all=True), "--udp-only")
        self.assertNotIn(HEADER, out)
        self.assertNotIn("filtered_retry", data)


if __name__ == "__main__":
    unittest.main()
