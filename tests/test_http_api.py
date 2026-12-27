"""Elasticsearch, OpenSearch and Docker read from the JSON body of an HTTP reply."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

import barescan
from tests.helpers import HAVE_TLS, FakeServer, recorder, reply_after
from tests.test_pipeline import run

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def http(body: bytes, status: bytes = b"200 OK", ctype: bytes = b"application/json") -> bytes:
    return (b"HTTP/1.1 " + status + b"\r\nContent-Type: " + ctype
            + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


ES = http(json.dumps({"name": "node-1", "cluster_name": "prod", "version": {"number": "8.11.1"},
                      "tagline": "You Know, for Search"}).encode())
OPENSEARCH = http(json.dumps({"name": "n", "cluster_name": "search",
                              "version": {"distribution": "opensearch", "number": "2.11.0"},
                              "tagline": "The OpenSearch Project: https://opensearch.org/"}).encode())
DOCKER = http(json.dumps({"Version": "24.0.7", "ApiVersion": "1.43", "Os": "linux", "Arch": "amd64"}).encode())


class HttpApi(unittest.TestCase):

    def test_elasticsearch_version(self):
        with FakeServer(reply_after(b"GET", ES)) as srv:
            r = run(srv, 9200)
        self.assertEqual(r.service, "Elasticsearch")
        self.assertEqual(r.text, "Elasticsearch 8.11.1 cluster=prod")
        self.assertEqual(r.fp, {"fp_service": "Elasticsearch", "fp_product": "Elasticsearch",
                                "fp_version": "8.11.1"})

    def test_opensearch_distribution(self):
        with FakeServer(reply_after(b"GET", OPENSEARCH)) as srv:
            r = run(srv, 9200)
        self.assertEqual(r.service, "OpenSearch")
        self.assertEqual(r.fp["fp_product"], "OpenSearch")
        self.assertEqual(r.fp["fp_version"], "2.11.0")

    def test_docker_version(self):
        h = recorder(DOCKER, b"GET")
        with FakeServer(h) as srv:
            r = run(srv, 2375)
        self.assertTrue(h.requests[0].startswith(b"GET /version HTTP/1.0\r\n"))
        self.assertEqual(r.service, "Docker")
        self.assertEqual(r.probe, "docker-version")
        self.assertEqual(r.text, "Docker 24.0.7 (API 1.43, linux/amd64)")
        self.assertEqual(r.fp["fp_version"], "24.0.7")

    def test_http_api_plain_http_untouched(self):
        with FakeServer(reply_after(b"GET", http(b"<html>hi</html>", ctype=b"text/html"))) as srv:
            r = run(srv, 9200)
        self.assertEqual(r.service, "HTTP")

    def test_http_api_es_401(self):
        body = json.dumps({"error": {"type": "security_exception"}, "status": 401}).encode()
        with FakeServer(reply_after(b"GET", http(body, b"401 Unauthorized"))) as srv:
            r = run(srv, 9200)
        self.assertEqual(r.service, "HTTP")

    def test_http_api_bad_json(self):
        self.assertIsNone(barescan._http_api(http(b'{"Version":')))
        self.assertIsNone(barescan._http_api(http(b'[1, 2]')))
        self.assertIsNone(barescan._http_api(b"HTTP/1.1 200 OK\r\n"))

    def test_http_api_deep_nesting_is_not_an_error(self):
        self.assertIsNone(barescan._http_api(http(b"[" * 50000)))

    @unittest.skipUnless(HAVE_TLS, "openssl missing")
    def test_http_api_inside_tls(self):
        with FakeServer(reply_after(b"GET", ES), tls=True) as srv:
            r = run(srv, 9200)
        self.assertEqual(r.service, "Elasticsearch/TLS")
        self.assertEqual(r.fp["fp_version"], "8.11.1")

    def test_cli_json_has_fp(self):
        with FakeServer(reply_after(b"GET", ES)) as srv, tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o.json")
            p = subprocess.run([sys.executable, os.path.join(REPO, "barescan.py"), "127.0.0.1",
                                "-p", str(srv.port), "-t", "0.5", "--deep", "--fingerprint", "--json", out],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            with open(out) as f:
                rec = [r for r in json.load(f)["results"] if r["proto"] == "tcp"][0]
        self.assertEqual(rec["service"], "Elasticsearch")
        self.assertEqual(rec["fp_product"], "Elasticsearch")
        self.assertEqual(rec["fp_version"], "8.11.1")


if __name__ == "__main__":
    unittest.main()
