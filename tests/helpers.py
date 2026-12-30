"""
Test helpers: local fake servers that imitate real services closely enough
for the probes to recognise them. Everything listens on 127.0.0.1 only.
"""

import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
from typing import Callable, Optional, Tuple

import barescan

_CERT_CACHE: Optional[Tuple[str, str]] = None
_CERT_TRIED = False


def make_test_cert() -> Optional[Tuple[str, str]]:
    """Throwaway self-signed cert made with the openssl CLI. None if openssl is missing."""
    global _CERT_CACHE, _CERT_TRIED
    if _CERT_TRIED:
        return _CERT_CACHE
    _CERT_TRIED = True
    if not shutil.which("openssl"):
        return None
    d = tempfile.mkdtemp(prefix="barescan-test-")
    cert, key = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", key, "-out", cert, "-days", "2",
             "-subj", "/CN=lab-router.local/O=Test Lab/C=TR"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    _CERT_CACHE = (cert, key)
    return _CERT_CACHE


HAVE_TLS = make_test_cert() is not None


class FakeServer:
    """
    Context manager running `handler(sock, server)` for every accepted
    connection in a daemon thread. With tls=True the socket is wrapped
    server-side before the handler sees it.
    """

    def __init__(self, handler: Callable[[socket.socket, "FakeServer"], None], tls: bool = False):
        self.handler = handler
        self.tls = tls
        self.connections = 0
        self._lock = threading.Lock()
        self._ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._ls.bind(("127.0.0.1", 0))
        self._ls.listen(32)
        self.port = self._ls.getsockname()[1]
        self._ctx: Optional[ssl.SSLContext] = None
        pair = make_test_cert()
        if pair:
            self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._ctx.load_cert_chain(*pair)
        self._closed = threading.Event()
        # Only the accept thread touches the listener. Closing it from another
        # thread races with accept(): the freed fd number can be handed to the
        # next test's listener and this server would answer that test's clients.
        self._ls.settimeout(0.05)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def wrap_tls(self, sock: socket.socket) -> ssl.SSLSocket:
        if self._ctx is None:
            raise RuntimeError("no test certificate (openssl missing)")
        return self._ctx.wrap_socket(sock, server_side=True)

    def stop_listening(self) -> None:
        self._closed.set()
        if threading.current_thread() is not self._thread:
            self._thread.join(timeout=2)

    def _loop(self) -> None:
        try:
            while not self._closed.is_set():
                try:
                    c, _ = self._ls.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                if self._closed.is_set():
                    c.close()
                    return
                with self._lock:
                    self.connections += 1
                threading.Thread(target=self._serve, args=(c,), daemon=True).start()
        finally:
            self._ls.close()

    def _serve(self, c: socket.socket) -> None:
        try:
            c.settimeout(10)
            if self.tls:
                c = self.wrap_tls(c)
            self.handler(c, self)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def __enter__(self) -> "FakeServer":
        return self

    def __exit__(self, *exc) -> None:
        self.stop_listening()


# ------------------------
# Canned handlers
# ------------------------

def banner(data: bytes):
    """Speak first, then read until the client goes away."""
    def h(sock, srv):
        sock.sendall(data)
        _drain(sock)
    return h


def reply_after(expect_prefix, data: bytes):
    """Wait for the client, reply only if its bytes start with expect_prefix (bytes or tuple)."""
    def h(sock, srv):
        got = sock.recv(4096)
        if got.startswith(expect_prefix):
            sock.sendall(data)
        _drain(sock)
    return h


def silent(sock, srv):
    """Accept and never send anything."""
    _drain(sock)


def close_now(sock, srv):
    """Close right after accept (the FakeServer closes the socket on return)."""
    return


def endless(sock, srv):
    """Stream bytes forever, like chargen or a tarpit."""
    chunk = b"x" * 4096
    while True:
        sock.sendall(chunk)


def stop_after_first(sock, srv):
    """Silent, and refuses any further connection."""
    srv.stop_listening()
    _drain(sock)


_X224_CC = b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00"


def rdp(selected: Optional[int] = None, failure: Optional[int] = None, legacy: bool = False):
    """X.224 Connection Confirm, then TLS when a TLS-based protocol was selected."""
    def h(sock, srv):
        req = sock.recv(64)
        if not req.startswith(b"\x03\x00"):
            return
        if legacy:
            sock.sendall(b"\x03\x00\x00\x0b\x06\xd0\x00\x00\x12\x34\x00")
            return
        if failure is not None:
            sock.sendall(_X224_CC + b"\x03\x00\x08\x00" + struct.pack("<I", failure))
            return
        sock.sendall(_X224_CC + b"\x02\x1f\x08\x00" + struct.pack("<I", selected or 0))
        if selected:
            t = srv.wrap_tls(sock)
            try:
                _drain(t)
            finally:
                t.close()
    return h


def mysql_greeting(version: bytes = b"8.0.36", plugin: bytes = b"mysql_native_password") -> bytes:
    """A protocol 10 handshake packet as a MySQL server sends on connect."""
    payload = (
        b"\x0a" + version + b"\x00"
        + struct.pack("<I", 42)          # thread id
        + b"abcdefgh" + b"\x00"          # auth data part 1 + filler
        + b"\xff\xf7"                    # capability flags (lower)
        + b"\x21"                        # charset
        + b"\x02\x00"                    # status
        + b"\xff\xdf"                    # capability flags (upper)
        + b"\x15"                        # auth data length
        + b"\x00" * 10                   # reserved
        + b"ijklmnopqrst\x00"            # auth data part 2
        + plugin + b"\x00"
    )
    return struct.pack("<I", len(payload))[:3] + b"\x00" + payload


def mysql_handshake(sock, srv):
    sock.sendall(mysql_greeting())
    _drain(sock)


def postgres_ssl(answer: bytes):
    """Answer a PostgreSQL SSLRequest with b'S' or b'N'."""
    def h(sock, srv):
        req = sock.recv(8)
        if req == b"\x00\x00\x00\x08\x04\xd2\x16\x2f":
            sock.sendall(answer)
        _drain(sock)
    return h


def tls_or_plain(plain_reply: bytes):
    """
    A TLS service that answers plaintext clients with plain_reply (an alert record
    or an error page) and serves HTTP to TLS clients.
    """
    def h(sock, srv):
        first = sock.recv(1, socket.MSG_PEEK)
        if first == b"\x16":
            t = srv.wrap_tls(sock)
            try:
                if t.recv(4096).startswith((b"GET", b"HEAD")):
                    t.sendall(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n")
                _drain(t)
            finally:
                t.close()
        else:
            sock.recv(4096)
            sock.sendall(plain_reply)
    return h


# ------------------------
# SMB
# ------------------------

def _nbss(payload: bytes) -> bytes:
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def smb2_negotiate_response(dialect: int, signing_required: bool) -> bytes:
    """NBSS-framed SMB2 NEGOTIATE response as a server sends it (MS-SMB2 2.2.4)."""
    header = (b"\xfeSMB" + struct.pack("<HHIHHIIQII", 64, 0, 0, 0, 1, 1, 0, 0, 0, 0)
              + struct.pack("<Q", 0) + b"\x00" * 16)
    assert len(header) == 64
    sec_mode = 0x01 | (0x02 if signing_required else 0)
    body = (struct.pack("<HHHH", 65, sec_mode, dialect, 0) + b"G" * 16
            + struct.pack("<IIII", 0x7F, 8388608, 8388608, 8388608)
            + struct.pack("<QQ", 0, 0) + struct.pack("<HHI", 128, 0, 0))
    return _nbss(header + body)


def smb1_response() -> bytes:
    """An SMB1 negotiate response header, as from a server that only speaks SMB1."""
    return _nbss(b"\xffSMB\x72" + b"\x00" * 27 + b"\x11\x00\x00")


def smb_server(reply: bytes, netbios: Optional[bytes] = None):
    """
    SMB server. With netbios set, a 0x81 session request is answered with those
    bytes first. Bytes the client sends after a negative answer land in h.after.
    """
    def h(sock, srv):
        if netbios is not None:
            req = sock.recv(4096)
            if not req.startswith(b"\x81"):
                return
            sock.sendall(netbios)
            if not netbios.startswith(b"\x82"):
                sock.settimeout(1.0)
                try:
                    extra = sock.recv(4096)
                except OSError:
                    extra = b""
                h.after.append(extra)
                return
        req = sock.recv(4096)
        if len(req) < 8 or req[4:8] != b"\xfeSMB":
            return
        h.requests.append(req)
        sock.sendall(reply)
        _drain(sock)
    h.after = []
    h.requests = []
    return h


def smb2_error_response(status: int) -> bytes:
    """SMB2 ERROR response to NEGOTIATE (MS-SMB2 2.2.2), e.g. from an SMB1-only Samba."""
    header = (b"\xfeSMB" + struct.pack("<HHIHHIIQII", 64, 0, status, 0, 1, 1, 0, 0, 0, 0)
              + struct.pack("<Q", 0) + b"\x00" * 16)
    body = struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"
    return _nbss(header + body)


def smb1_negotiate_response(dialect_index: int, security_mode: int) -> bytes:
    """SMB1 NEGOTIATE response with NT LM 0.12 parameters (17 words)."""
    header = b"\xffSMB\x72" + b"\x00" * 4 + b"\x98\x01\xc8" + b"\x00" * 20
    words = struct.pack("<HBHHIIIIQhB", dialect_index, security_mode, 50, 1, 16644, 65536, 0,
                        0x8000E3FD, 0, 0, 0)
    return _nbss(header + bytes([len(words) // 2]) + words + b"\x00\x00")


def smb_multi_server(on_smb2: Optional[bytes], on_smb1: Optional[bytes], netbios: Optional[bytes] = None):
    """
    Per connection: optional NetBIOS session, then answer an SMB2 request with
    on_smb2 and an SMB1 request with on_smb1. None means close without a reply,
    like old srv.sys does with SMB2. Request kinds land in h.kinds.
    """
    def h(sock, srv):
        if netbios is not None:
            req = sock.recv(4096)
            if not req.startswith(b"\x81"):
                return
            sock.sendall(netbios)
            if not netbios.startswith(b"\x82"):
                return
        req = sock.recv(4096)
        kind = req[4:8]
        h.kinds.append(kind)
        reply = on_smb2 if kind == b"\xfeSMB" else on_smb1 if kind == b"\xffSMB" else None
        if reply is None:
            return
        sock.sendall(reply)
        _drain(sock)
    h.kinds = []
    return h


# ------------------------
# MSSQL (TDS)
# ------------------------

def tds_prelogin_response(major: int, minor: int, build: int, encryption: int = 0) -> bytes:
    """TDS PRELOGIN response (MS-TDS 2.2.6.5): option table, then VERSION and ENCRYPTION data."""
    version = struct.pack(">BBHH", major, minor, build, 0)
    enc = bytes([encryption])
    table_len = 5 * 2 + 1
    table = (b"\x00" + struct.pack(">HH", table_len, len(version))
             + b"\x01" + struct.pack(">HH", table_len + len(version), 1) + b"\xff")
    payload = table + version + enc
    return struct.pack(">BBHHBB", 0x04, 0x01, 8 + len(payload), 0, 1, 0) + payload


def tds_server(reply: bytes):
    def h(sock, srv):
        req = sock.recv(4096)
        if req[:1] != b"\x12":
            return
        h.requests.append(req)
        sock.sendall(reply)
        _drain(sock)
    h.requests = []
    return h


# ------------------------
# LDAP (BER)
# ------------------------

def ber(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        return bytes([tag, n]) + value
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + value


def ldap_rootdse_reply(attrs, result_code: int = 0, msg_id: int = 1) -> bytes:
    """SearchResultEntry for the root DSE (unless attrs is None), then SearchResultDone."""
    out = b""
    mid = ber(0x02, bytes([msg_id]))
    if attrs is not None:
        attr_list = b"".join(
            ber(0x30, ber(0x04, k.encode()) + ber(0x31, b"".join(ber(0x04, v.encode()) for v in vals)))
            for k, vals in attrs.items())
        out += ber(0x30, mid + ber(0x64, ber(0x04, b"") + ber(0x30, attr_list)))
    out += ber(0x30, mid + ber(0x65, ber(0x0A, bytes([result_code])) + ber(0x04, b"") + ber(0x04, b"")))
    return out


def ldap_rootdse_server(attrs, result_code: int = 0):
    """Answers a SearchRequest with the root DSE. Whatever the client sends next lands in h.after."""
    def h(sock, srv):
        req = sock.recv(4096)
        if req[:1] != b"\x30" or b"\x63" not in req[:8]:
            return
        h.requests.append(req)
        sock.sendall(ldap_rootdse_reply(attrs, result_code))
        sock.settimeout(1.0)
        try:
            h.after.append(sock.recv(4096))
        except OSError:
            h.after.append(b"")
    h.requests = []
    h.after = []
    return h


# ------------------------
# Oracle TNS
# ------------------------

def tns_packet(packet_type: int, data: bytes) -> bytes:
    """TNS reply. REFUSE (4) carries reasons and a data length before the text."""
    if packet_type == 4:
        body = b"\x22\x00" + struct.pack(">H", len(data)) + data
    else:
        body = struct.pack(">H", len(data)) + data
    return struct.pack(">HHBBH", 8 + len(body), 0, packet_type, 0, 0) + body


def tns_server(packet_type: int, data: bytes):
    def h(sock, srv):
        req = sock.recv(4096)
        if len(req) < 8 or req[4] != 0x01:
            return
        h.requests.append(req)
        sock.sendall(tns_packet(packet_type, data))
        _drain(sock)
    h.requests = []
    return h


# ------------------------
# DNS over TCP
# ------------------------

def dns_tcp_reply(query: bytes, rcode: int, txt: Optional[bytes], qid: Optional[int] = None) -> bytes:
    """Answer a CHAOS TXT query (query without its 2-byte length prefix)."""
    rid = struct.unpack(">H", query[:2])[0] if qid is None else qid
    question = query[12:]
    msg = struct.pack(">HHHHHH", rid, 0x8400 | rcode, 1, 1 if txt is not None else 0, 0, 0) + question
    if txt is not None:
        rdata = bytes([len(txt)]) + txt
        msg += b"\xc0\x0c" + struct.pack(">HHIH", 16, 3, 0, len(rdata)) + rdata
    return struct.pack(">H", len(msg)) + msg


def dns_tcp_server(rcode: int, txt: Optional[bytes], qid: Optional[int] = None):
    def h(sock, srv):
        req = sock.recv(4096)
        if len(req) < 14:
            return
        h.requests.append(req)
        sock.sendall(dns_tcp_reply(req[2:], rcode, txt, qid))
        _drain(sock)
    h.requests = []
    return h


# ------------------------
# ONC RPC / NFS
# ------------------------

def rpc_reply(xid: int, accept_stat: int, mismatch: Optional[Tuple[int, int]] = None) -> bytes:
    """Accepted RPC reply (RFC 5531) with a TCP record mark."""
    body = struct.pack(">IIIIII", xid, 1, 0, 0, 0, accept_stat)
    if accept_stat == 2 and mismatch:
        body += struct.pack(">II", *mismatch)
    return struct.pack(">I", 0x80000000 | len(body)) + body


def rpc_server(accept_stat: int, mismatch: Optional[Tuple[int, int]] = None, xid: Optional[int] = None):
    def h(sock, srv):
        req = sock.recv(4096)
        if len(req) < 12 or not req[0] & 0x80:
            return
        h.requests.append(req)
        rx = struct.unpack(">I", req[4:8])[0] if xid is None else xid
        sock.sendall(rpc_reply(rx, accept_stat, mismatch))
        _drain(sock)
    h.requests = []
    return h


def _drain(sock) -> None:
    try:
        while sock.recv(4096):
            pass
    except Exception:
        pass


# ------------------------
# Probe callers
# ------------------------

def connect(srv: FakeServer, timeout: float = 2.0) -> socket.socket:
    return socket.create_connection(("127.0.0.1", srv.port), timeout)


def probe_old(logical_port: int, srv: FakeServer, timeout: float = 1.0) -> Tuple[str, bytes]:
    """Run tcp_probe_banner as if the server listened on logical_port."""
    s = connect(srv, timeout)
    try:
        return barescan.tcp_probe_banner("127.0.0.1", logical_port, timeout, None, existing_sock=s)
    finally:
        s.close()


def recorder(reply, expect_prefix: bytes = b""):
    """Record the first request and answer it with reply, which is either bytes or a function of the request."""
    def h(sock, srv):
        req = sock.recv(65536)
        if not req.startswith(expect_prefix):
            _drain(sock)
            return
        h.requests.append(req)
        out = reply(req) if callable(reply) else reply
        if out:
            sock.sendall(out)
        _drain(sock)
    h.requests = []
    return h


def amqp_longstr(v: bytes) -> bytes:
    return struct.pack(">I", len(v)) + v


def amqp_table(entries) -> bytes:
    """Build a field table from (name, type character, encoded value) triples."""
    body = b"".join(bytes([len(n)]) + n + t + v for n, t, v in entries)
    return struct.pack(">I", len(body)) + body


def amqp_connection_start(entries) -> bytes:
    """Build the Connection.Start frame a broker sends first, carrying the given server properties."""
    payload = (struct.pack(">HHBB", 10, 10, 0, 9) + amqp_table(entries)
               + amqp_longstr(b"PLAIN AMQPLAIN") + amqp_longstr(b"en_US"))
    return struct.pack(">BHI", 1, 0, len(payload)) + payload + b"\xce"


def bson(pairs) -> bytes:
    """Encode a small BSON document. Only strings, int32 values, floats, booleans and nested dicts are needed here."""
    body = b""
    for k, v in pairs:
        key = k.encode() + b"\x00"
        if isinstance(v, bool):
            body += b"\x08" + key + (b"\x01" if v else b"\x00")
        elif isinstance(v, int):
            body += b"\x10" + key + struct.pack("<i", v)
        elif isinstance(v, float):
            body += b"\x01" + key + struct.pack("<d", v)
        elif isinstance(v, str):
            raw = v.encode() + b"\x00"
            body += b"\x02" + key + struct.pack("<i", len(raw)) + raw
        elif isinstance(v, dict):
            body += b"\x03" + key + bson(list(v.items()))
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def mongo_reply(doc_pairs, response_to: int) -> bytes:
    """Build an OP_MSG reply whose single body section holds the given document."""
    msg = struct.pack("<I", 0) + b"\x00" + bson(doc_pairs)
    return struct.pack("<iiii", 16 + len(msg), 7, response_to, 2013) + msg


def mongo_server(doc_pairs, response_to: Optional[int] = None):
    def reply(req):
        rid = struct.unpack("<i", req[4:8])[0] if response_to is None else response_to
        return mongo_reply(doc_pairs, rid)
    return recorder(reply)


def ntlm_challenge(version=(10, 0, 19045), names=None) -> bytes:
    """NTLMSSP CHALLENGE (MS-NLMP 2.2.1.2) with a Version field and NetBIOS/DNS names as AV pairs."""
    names = {1: "DESKTOP-LAB", 2: "WORKGROUP", 3: "desktop-lab", 4: "lab.local"} if names is None else names
    info = b"".join(struct.pack("<HH", k, len(v.encode("utf-16-le"))) + v.encode("utf-16-le")
                    for k, v in names.items()) + b"\x00\x00\x00\x00"
    target = "WORKGROUP".encode("utf-16-le")
    flags = 0x00000001 | 0x00000004 | 0x00000200 | 0x00800000 | (0x02000000 if version else 0)
    head_len = 56
    ver = struct.pack("<BBHBBBB", version[0], version[1], version[2], 0, 0, 0, 15) if version else b"\x00" * 8
    return (b"NTLMSSP\x00" + struct.pack("<I", 2)
            + struct.pack("<HHI", len(target), len(target), head_len) + struct.pack("<I", flags)
            + b"C" * 8 + b"\x00" * 8
            + struct.pack("<HHI", len(info), len(info), head_len + len(target)) + ver
            + target + info)


def smb2_session_setup_response(blob: bytes, status: int = 0xC0000016) -> bytes:
    """SESSION_SETUP response carrying a security blob (MS-SMB2 2.2.6)."""
    header = (b"\xfeSMB" + struct.pack("<HHIHHIIQII", 64, 0, status, 1, 1, 1, 0, 1, 0, 0)
              + struct.pack("<Q", 0x1234) + b"\x00" * 16)
    body = struct.pack("<HHHH", 9, 0, 72, len(blob)) + blob
    return _nbss(header + body)


def smb_ntlm_server(setup_reply: Optional[bytes], dialect: int = 0x0311, netbios: bool = False):
    """SMB server that answers NEGOTIATE and then SESSION_SETUP, recording both requests."""
    def h(sock, srv):
        if netbios:
            if not sock.recv(4096).startswith(b"\x81"):
                return
            sock.sendall(b"\x82\x00\x00\x00")
        req = sock.recv(4096)
        if req[4:8] != b"\xfeSMB":
            return
        h.requests.append(req)
        sock.sendall(smb2_negotiate_response(dialect, False))
        sock.settimeout(2)
        try:
            req2 = sock.recv(8192)
        except OSError:
            return
        if req2:
            h.requests.append(req2)
            if setup_reply:
                sock.sendall(setup_reply)
        _drain(sock)
    h.requests = []
    return h


def _der(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        return bytes([tag, n]) + value
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + value


def rdp_credssp(challenge: Optional[bytes], selected: int = 2):
    """RDP server that picks CredSSP, finishes TLS and answers the first TSRequest with an NTLM challenge."""
    def h(sock, srv):
        req = sock.recv(64)
        if not req.startswith(b"\x03\x00"):
            return
        sock.sendall(_X224_CC + b"\x02\x1f\x08\x00" + struct.pack("<I", selected))
        t = srv.wrap_tls(sock)
        try:
            t.settimeout(2)
            try:
                got = t.recv(4096)
            except OSError:
                got = b""
            h.requests.append(got)
            if got and challenge is not None:
                token = _der(0x30, _der(0xA0, _der(0x04, challenge)))
                t.sendall(_der(0x30, _der(0xA0, b"\x02\x01\x06") + _der(0xA1, _der(0x30, token))))
            _drain(t)
        finally:
            t.close()
    h.requests = []
    return h
