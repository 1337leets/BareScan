"""MongoDB detection through an OP_MSG buildInfo command."""

import struct
import threading
import unittest

import barescan
from tests.helpers import FakeServer, _drain, mongo_reply, mongo_server
from tests.test_pipeline import run

DOC = [("gitVersion", "abc123"), ("maxBsonObjectSize", 16777216), ("buildEnvironment", {"distarch": "x86_64"}),
       ("version", "7.0.5"), ("ok", 1.0)]
REPLY = mongo_reply(DOC, 0x42530001)


class MongoDb(unittest.TestCase):

    def test_mongodb_version(self):
        with FakeServer(mongo_server(DOC)) as srv:
            r = run(srv, 27017)
        self.assertEqual(r.service, "MongoDB")
        self.assertEqual(r.probe, "mongodb-buildinfo")
        self.assertEqual(r.text, "MongoDB 7.0.5")
        self.assertEqual(r.fp, {"fp_service": "MongoDB", "fp_product": "MongoDB", "fp_version": "7.0.5"})

    def test_mongodb_request_is_op_msg_buildinfo(self):
        h = mongo_server(DOC)
        with FakeServer(h) as srv:
            run(srv, 27017)
        req = h.requests[0]
        length, rid, rto, op = struct.unpack("<iiii", req[:16])
        self.assertEqual((length, rid, rto, op), (len(req), 0x42530001, 0, 2013))
        self.assertEqual(req[16:21], b"\x00\x00\x00\x00\x00")
        doc = req[21:]
        self.assertIn(b"\x10buildInfo\x00\x01\x00\x00\x00", doc)
        self.assertIn(b"\x02$db\x00\x06\x00\x00\x00admin\x00", doc)

    def test_mongodb_error_reply(self):
        with FakeServer(mongo_server([("ok", 0.0), ("errmsg", "no such command")])) as srv:
            r = run(srv, 27017)
        self.assertEqual(r.service, "MongoDB")
        self.assertEqual(r.text, "MongoDB")
        self.assertEqual(r.fp["fp_version"], "")

    def test_mongodb_wrong_response_to_ignored(self):
        with FakeServer(mongo_server(DOC, response_to=99)) as srv:
            r = run(srv, 27017)
        self.assertEqual(r.service, "")

    def test_mongodb_http_message_matched(self):
        raw = (b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n"
               b"It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n")
        self.assertEqual(barescan.match_banner(raw), "MongoDB")

    def test_mongodb_truncations(self):
        for n in range(len(REPLY)):
            r = barescan._parse_mongodb(REPLY[:n])
            self.assertIsInstance(r, barescan.ProbeResult)

    def test_bson_bad_nested_length_stops(self):
        for ln in (0, -5, -20, 3):
            doc = b"\x00\x00\x00\x00" + b"\x03sub\x00" + struct.pack("<i", ln) + b"\x02version\x00\x02\x00\x00\x00x\x00\x00"
            t = threading.Thread(target=barescan._bson_top_strings, args=(doc,), daemon=True)
            t.start()
            t.join(1)
            self.assertFalse(t.is_alive(), f"loop on nested length {ln}")

    def test_mongodb_deep_odd_port(self):
        with FakeServer(mongo_server(DOC)) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "MongoDB")



class FollowUp(unittest.TestCase):
    """Found against a real MongoDB 7.0.14: on an unusual port the HTTP probe named it, and no version came."""

    def test_buildinfo_follows_the_http_message(self):
        msg = (b"HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 85\r\n\r\n"
               b"It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n")

        def mongo(sock, srv):
            req = sock.recv(4096)
            if req.startswith(b"GET"):
                sock.sendall(msg)
                return
            if len(req) >= 16 and struct.unpack("<i", req[12:16])[0] == 2013:
                sock.sendall(mongo_reply(DOC, struct.unpack("<i", req[4:8])[0]))
            _drain(sock)

        with FakeServer(mongo) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "MongoDB")
        self.assertEqual(r.fp["fp_version"], "7.0.5")
        self.assertEqual(r.text, "MongoDB 7.0.5")


if __name__ == "__main__":
    unittest.main()
