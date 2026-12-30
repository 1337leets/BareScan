"""Redis version from INFO, the auth-required case, and --deep asking INFO after another probe named Redis.
Found against a real Redis 8.0.6, where the version came out as the os line."""

import unittest

import barescan
from tests.helpers import FakeServer, _drain
from tests.test_pipeline import run

INFO = (b"# Server\r\nredis_version:8.0.6\r\nredis_git_sha1:00000000\r\nredis_mode:standalone\r\n"
        b"os:Linux 5.4.274 aarch64\r\narch_bits:64\r\n")
INFO_REPLY = b"$" + str(len(INFO)).encode() + b"\r\n" + INFO + b"\r\n"


def redis(auth=False):
    """Answers INFO like Redis, and any other line with the error Redis gives for unknown commands."""
    def h(sock, srv):
        while True:
            try:
                req = sock.recv(4096)
            except OSError:
                return
            if not req:
                return
            if auth:
                sock.sendall(b"-NOAUTH Authentication required.\r\n")
            elif req.upper().startswith(b"INFO"):
                sock.sendall(INFO_REPLY)
            else:
                sock.sendall(b"-ERR unknown command '" + req.split()[0][:20] + b"'\r\n")
    return h


class RedisVersion(unittest.TestCase):

    def test_version_comes_from_redis_version_not_the_os_line(self):
        with FakeServer(redis()) as srv:
            r = run(srv, 6379)
        self.assertEqual(r.service, "Redis")
        self.assertEqual(r.fp, {"fp_service": "Redis", "fp_product": "Redis", "fp_version": "8.0.6"})
        self.assertEqual(r.text, "Redis 8.0.6 mode=standalone")

    def test_auth_required(self):
        with FakeServer(redis(auth=True)) as srv:
            r = run(srv, 6379)
        self.assertEqual(r.service, "Redis")
        self.assertEqual(r.text, "Redis (authentication required)")
        self.assertEqual(r.fp["fp_version"], "")

    def test_info_follows_when_the_http_probe_names_redis(self):
        with FakeServer(redis()) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.5, None, deep=True)
        self.assertEqual(r.service, "Redis")
        self.assertEqual(r.fp["fp_version"], "8.0.6")

    def test_info_truncations(self):
        for n in range(len(INFO_REPLY)):
            self.assertIsInstance(barescan._parse_redis(INFO_REPLY[:n]), barescan.ProbeResult)



class ReviewFixes(unittest.TestCase):

    def test_http_on_6379_is_still_named(self):
        from tests.helpers import reply_after
        with FakeServer(reply_after(b"INFO", b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")) as srv:
            r = run(srv, 6379)
        self.assertEqual(r.service, "HTTP")

    def test_deep_loop_follow_up_when_get_gets_nothing(self):
        def quiet_to_get(sock, srv):
            while True:
                try:
                    req = sock.recv(4096)
                except OSError:
                    return
                if not req:
                    return
                if req.startswith(b"GET"):
                    continue
                if req.upper().startswith(b"INFO"):
                    sock.sendall(INFO_REPLY)
                else:
                    sock.sendall(b"-ERR unknown command\r\n")
        with FakeServer(quiet_to_get) as srv:
            r = barescan.tcp_probe("127.0.0.1", srv.port, 0.4, None, deep=True)
        self.assertEqual(r.service, "Redis")
        self.assertEqual(r.fp["fp_version"], "8.0.6")

    def test_acl_and_loading_replies_are_redis(self):
        for raw in (b"-NOPERM this user has no permissions to run the 'info' command\r\n",
                    b"-LOADING Redis is loading the dataset in memory\r\n"):
            self.assertEqual(barescan._parse_redis(raw).service, "Redis", raw)
            self.assertEqual(barescan.match_banner(raw), "Redis", raw)

    def test_valkey_and_dragonfly_names(self):
        valkey = INFO_REPLY.replace(b"redis_mode", b"valkey_version:8.1.0\r\nserver_name:valkey\r\nredis_mode")
        r = barescan._parse_redis(valkey)
        self.assertEqual((r.fp["fp_product"], r.fp["fp_version"]), ("Valkey", "8.1.0"))
        df = INFO_REPLY.replace(b"redis_mode", b"dragonfly_version:df-v1.21.0\r\nredis_mode")
        self.assertEqual(barescan._parse_redis(df).fp["fp_product"], "Dragonfly")


if __name__ == "__main__":
    unittest.main()
