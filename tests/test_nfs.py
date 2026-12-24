"""NFS detection via an ONC RPC NULL call."""

import struct
import unittest

import barescan
from tests.helpers import FakeServer, rpc_reply, rpc_server
from tests.test_pipeline import run


class Nfs(unittest.TestCase):

    def test_nfs_v3_accepted(self):
        with FakeServer(rpc_server(0)) as srv:
            r = run(srv, 2049)
        self.assertEqual(r.service, "NFS")
        self.assertEqual(r.probe, "nfs-null")
        self.assertEqual(r.text, "NFS (RPC accepted, v3)")
        self.assertEqual(r.fp["fp_version"], "3")

    def test_nfs_request_is_null_call(self):
        h = rpc_server(0)
        with FakeServer(h) as srv:
            run(srv, 2049)
        req = h.requests[0]
        mark, xid, mtype, rpcvers, prog, vers, proc = struct.unpack(">IIIIIII", req[:28])
        self.assertEqual(mark & 0x7FFFFFFF, len(req) - 4)
        self.assertEqual((xid, mtype, rpcvers, prog, vers, proc), (0x42530001, 0, 2, 100003, 3, 0))
        self.assertEqual(req[28:], b"\x00" * 16)     # AUTH_NULL credential and verifier

    def test_nfs_prog_mismatch(self):
        with FakeServer(rpc_server(2, mismatch=(4, 4))) as srv:
            r = run(srv, 2049)
        self.assertEqual(r.service, "NFS")
        self.assertEqual(r.text, "NFS (v3 not supported, versions 4-4)")

    def test_rpc_prog_unavail(self):
        with FakeServer(rpc_server(1)) as srv:
            r = run(srv, 2049)
        self.assertEqual(r.service, "RPC")
        self.assertEqual(r.text, "RPC (NFS not registered)")

    def test_nfs_wrong_xid_ignored(self):
        with FakeServer(rpc_server(0, xid=0x11111111)) as srv:
            r = run(srv, 2049)
        self.assertEqual(r.service, "")

    def test_nfs_truncations(self):
        full = rpc_reply(0x42530001, 2, (4, 4))
        for n in range(len(full)):
            r = barescan._parse_rpc_reply(full[:n])
            if r.fp:
                self.assertEqual(r.fp["fp_version"], "", n)
        self.assertEqual(barescan._parse_rpc_reply(full).service, "NFS")

    def test_nfs_deep_odd_port(self):
        with FakeServer(rpc_server(0)) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "NFS")


if __name__ == "__main__":
    unittest.main()
