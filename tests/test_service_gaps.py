"""Small service gaps: AMQP 1.0 brokers, RTSP products with spaces, old MongoDB, HTTP bodies in pieces."""

import json
import struct
import time
import unittest

import barescan
from tests.helpers import FakeServer, _drain, bson, recorder
from tests.test_pipeline import run


class Amqp10(unittest.TestCase):

    def test_amqp_1_0_header_names_the_version(self):
        r = barescan._parse_amqp(b"AMQP\x00\x01\x00\x00")
        self.assertEqual(r.service, "AMQP")
        self.assertEqual(r.text, "AMQP 1.0 (0-9-1 refused)")
        self.assertEqual(r.fp["fp_service"], "AMQP 1.0")

    def test_amqp_1_0_sasl_header(self):
        self.assertEqual(barescan._parse_amqp(b"AMQP\x03\x01\x00\x00").text, "AMQP 1.0 (0-9-1 refused)")

    def test_own_header_back_is_still_refused(self):
        self.assertEqual(barescan._parse_amqp(b"AMQP\x00\x00\x09\x01").text, "AMQP (version refused)")


class RtspNames(unittest.TestCase):

    def fp(self, server):
        return barescan._parse_rtsp(b"RTSP/1.0 200 OK\r\nServer: " + server + b"\r\n\r\n").fp

    def test_product_with_spaces_before_the_slash(self):
        fp = self.fp(b"Dahua Rtsp Server/3.0")
        self.assertEqual((fp["fp_product"], fp["fp_version"]), ("Dahua Rtsp Server", "3.0"))

    def test_earlier_cases_still_hold(self):
        self.assertEqual(self.fp(b"VLC/3.0.18 (LIVE555 Streaming Media v2016.11.28)")["fp_version"], "3.0.18")
        fp = self.fp(b"GStreamer RTSP server 1.22.0")
        self.assertEqual((fp["fp_product"], fp["fp_version"]), ("GStreamer", "1.22.0"))
        self.assertEqual(self.fp(b"Hikvision-Webs")["fp_version"], "")


def old_mongo(sock, srv):
    """MongoDB before 3.6: closes on OP_MSG, answers OP_QUERY with OP_REPLY."""
    req = sock.recv(4096)
    if len(req) < 16:
        return
    rid, opcode = struct.unpack("<i", req[4:8])[0], struct.unpack("<i", req[12:16])[0]
    old_mongo.opcodes.append(opcode)
    if opcode != 2004:
        return
    doc = bson([("version", "3.4.24"), ("ok", 1.0)])
    body = struct.pack("<iqii", 0, 0, 0, 1) + doc
    sock.sendall(struct.pack("<iiii", 16 + len(body), 9, rid, 1) + body)
    _drain(sock)


class OldMongo(unittest.TestCase):

    def test_falls_back_to_op_query_when_the_server_closes(self):
        old_mongo.opcodes = []
        with FakeServer(old_mongo) as srv:
            r = run(srv, 27017)
        self.assertEqual(r.service, "MongoDB")
        self.assertEqual(r.text, "MongoDB 3.4.24")
        self.assertEqual(old_mongo.opcodes, [2013, 2004])

    def test_silent_port_gets_no_second_connection(self):
        def silent(sock, srv):
            _drain(sock)
        with FakeServer(silent) as srv:
            r = run(srv, 27017, timeout=0.3)
            seen = srv.connections
        self.assertEqual(r.service, "")
        # The pipeline already tries TLS on a second connection, and the MongoDB fallback adds none.
        self.assertEqual(seen, 2)


def split_http(body: bytes, ctype=b"application/json"):
    """Headers first, the body a moment later in a second write."""
    def h(sock, srv):
        if not sock.recv(4096).startswith(b"GET"):
            return
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype + b"\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\n\r\n")
        time.sleep(0.2)
        sock.sendall(body)
        _drain(sock)
    return h


ES_BODY = json.dumps({"cluster_name": "c", "version": {"number": "8.11.1"},
                      "tagline": "You Know, for Search"}).encode()


class SplitHttp(unittest.TestCase):

    def test_json_body_that_comes_later_is_read(self):
        with FakeServer(split_http(ES_BODY)) as srv:
            r = run(srv, 9200)
        self.assertEqual(r.service, "Elasticsearch")

    def test_html_page_does_not_wait_for_its_body(self):
        with FakeServer(split_http(b"<html>" + b"x" * 5000, ctype=b"text/html")) as srv:
            r = run(srv, 80)
        self.assertEqual(r.service, "HTTP")


if __name__ == "__main__":
    unittest.main()
