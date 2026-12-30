#!/usr/bin/env python3
"""
BareScan — Minimal, low-noise service fingerprinting via conservative banner grabbing.

Features:
  - Banner grabbing (--banner)
  - Service fingerprinting (--fingerprint)
  - JSON output (--json), with optional base64 raw banner (--raw)
  - Centralized PRODUCT_PATTERNS and mapping tables for easy extension
  - Debian package token -> Debian version mapping (debNN -> Debian NN)
  - Preservation of packaging/revision tokens in fp_version (parentheses)
  - Recognition of common services (Dovecot, OpenSSH, Caddy, Apache, IIS, MariaDB, etc.)
  - Evidence-based TCP state model: open / closed / filtered via connect() errno
  - OPEN/NO-DATA: handshake completed but no application data (responsive flag)
  - Network-interference hints: upstream SYN-proxy/tarpit and ISP transparent-proxy

Responsible use:
  - Run only against systems you own or are explicitly authorized to test.
"""

from __future__ import annotations

__version__ = "0.3.0"

import argparse
import base64
import concurrent.futures
import io
import contextlib
import errno
import ipaddress
import json
import math
import os
import random
import re
import select
import shutil
import socket
import ssl
import struct
import sys
import dataclasses
import threading
import time
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional, Dict, Any, List, Tuple, Union

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP",
    137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 162: "SNMPTRAP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 514: "SYSLOG", 587: "SMTP-Sub", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    2049: "NFS", 3306: "MySQL", 3389: "RDP", 5060: "SIP",
    5432: "Postgres", 5900: "VNC", 6379: "Redis", 8000: "HTTP-Alt",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    554: "RTSP", 2375: "Docker", 5672: "AMQP", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}

# UDP has its own default list, because most TCP services have nothing listening on the same UDP port
UDP_PORTS = {
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 123: "NTP", 137: "NetBIOS-NS",
    138: "NetBIOS-DGM", 161: "SNMP", 162: "SNMPTRAP", 500: "IKE", 514: "SYSLOG",
    520: "RIP", 1900: "SSDP", 4500: "IPsec-NAT-T", 5060: "SIP", 5353: "mDNS",
}

# ------------------------
# Centralized patterns & mappings
# ------------------------
# PRODUCT_PATTERNS -> list of tuples (regex, canonical_name, version_group_index or None)
PRODUCT_PATTERNS: List[Tuple[re.Pattern, str, Optional[int]]] = [
    (re.compile(r"apache(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "Apache", 1),
    (re.compile(r"openresty(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "OpenResty", 1),
    (re.compile(r"nginx(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "nginx", 1),
    (re.compile(r"litespeed(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "LiteSpeed", 1),
    (re.compile(r"microsoft-iis(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "IIS", 1),
    (re.compile(r"caddy(?:/|\s)?([0-9]+\.[0-9]+\.[0-9]+|[0-9]+\.[0-9]+)?", re.I), "Caddy", 1),
    (re.compile(r"mariadb[^\d]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "MariaDB", 1),
    (re.compile(r"mysql[^\d]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "MySQL", 1),
    (re.compile(r"vsftpd(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)?", re.I), "vsftpd", 1),
    (re.compile(r"proftpd(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)?", re.I), "ProFTPD", 1),
    (re.compile(r"pure[-_]?ftpd(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)?", re.I), "Pure-FTPd", 1),
    (re.compile(r"openssh[_\-/ ]?([0-9A-Za-z\.\-p]+)", re.I), "OpenSSH", 1),
    (re.compile(r"dovecot(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)?", re.I), "Dovecot", 1),
    (re.compile(r"exim(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)?", re.I), "Exim", 1),
    # CDN / edge / LB platforms — no meaningful version exposed, g=None
    (re.compile(r"\bcloudflare\b", re.I), "Cloudflare", None),
    (re.compile(r"\bvercel\b", re.I), "Vercel", None),
    (re.compile(r"\bakamai\b", re.I), "Akamai", None),
    (re.compile(r"\bfastly\b", re.I), "Fastly", None),
    (re.compile(r"\bawselb\b", re.I), "AWS ELB", None),
    (re.compile(r"\bawsalb\b", re.I), "AWS ALB", None),
    (re.compile(r"\bnginx-cloudfront\b", re.I), "CloudFront", None),
    (re.compile(r"\bcloudfront\b", re.I), "CloudFront", None),
    # add more as needed
]

# Common IIS -> Windows mapping for os_guess
# IIS version, as the Server header shows it, to the Windows release it shipped with
IIS_TO_WINDOWS = {
    "5.0": "Windows 2000 (NT 5.0)",
    "5.1": "Windows XP (NT 5.1)",
    "6.0": "Windows Server 2003 (NT 5.2)",
    "7.0": "Windows Vista / Windows Server 2008 (NT 6.0)",
    "7.5": "Windows 7 / Windows Server 2008 R2 (NT 6.1)",
    "8.0": "Windows 8 / Windows Server 2012 (NT 6.2)",
    "8.5": "Windows 8.1 / Windows Server 2012 R2 (NT 6.3)",
    "10.0": "Windows 10 / Windows 11 / Windows Server 2016 or later (NT 10.0)",
}

# ------------------------
# Utilities
# ------------------------
def parse_ports(spec: str) -> List[int]:
    if not spec:
        return sorted(COMMON_PORTS.keys())
    out = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = map(int, part.split("-", 1))
            if a > b:
                a, b = b, a
            a = max(1, min(65535, a)); b = max(1, min(65535, b))
            out.update(range(a, b+1))
        else:
            v = int(part)
            if 1 <= v <= 65535:
                out.add(v)
    return sorted(out)

def scan_port_lists(ports_spec: str, udp_spec: Optional[str], scan_tcp: bool,
                    scan_udp: bool) -> Tuple[List[int], List[int]]:
    """
    Pick the TCP and UDP port lists. Without -p each protocol gets its own default
    list, an explicit -p applies to both, and --udp-ports replaces the UDP list.
    """
    tcp = parse_ports(ports_spec) if scan_tcp else []
    if not scan_udp:
        udp: List[int] = []
    elif udp_spec:
        udp = parse_ports(udp_spec)
    elif ports_spec:
        udp = parse_ports(ports_spec)
    else:
        udp = sorted(UDP_PORTS)
    return tcp, udp

MAX_CIDR_ADDRESSES = 4096
_CIDR_LIKE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/(?:\d+|\d{1,3}(?:\.\d{1,3}){3})$")


def parse_cidr(target: str) -> Optional[List[str]]:
    """
    Expand an IPv4 range such as 192.168.1.0/24 into its host addresses, leaving out the
    network and broadcast address. Anything that does not look like an IPv4 range gives
    None, so hostnames, URLs and single addresses keep working as before.
    """
    if not _CIDR_LIKE.match(target.strip()):
        return None
    try:
        net = ipaddress.IPv4Network(target.strip(), strict=False)
    except ValueError:
        raise ValueError(f"[!] Not a valid IPv4 range: {target}")
    if net.num_addresses > MAX_CIDR_ADDRESSES:
        raise ValueError("[!] Ranges larger than /20 (4096 addresses) are not scanned. "
                         "Split the range into smaller parts.")
    # Older Pythons give no hosts for /32 and leave both ends out of a /31, so those are listed whole.
    addrs = net if net.prefixlen >= 31 else net.hosts()
    return [str(ip) for ip in addrs]


def _parse_timeout(value: str) -> float:
    """Parse timeout; accept '.' or ',' decimal separator and require >0."""
    try:
        v = value.replace(",", ".")
        t = float(v)
        if t <= 0:
            raise argparse.ArgumentTypeError("timeout must be positive")
        return t
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid timeout value: {value}")

def resolve_target(host: str) -> str:
    return socket.gethostbyname(host)

def parse_target_url(raw: str) -> dict:
    """
    Parse a raw target string that may be a URL, hostname, or IP.
    Returns dict with:
      'host'   : clean hostname or IP (no scheme, no path, no port)
      'scheme' : 'https' | 'http' | '' 
      'port'   : int port from URL (e.g. 8080) or None
    Examples:
      'https://google.com'                    → host='google.com',  scheme='https', port=None
      'http://example.com:8080/path?q=1'      → host='example.com', scheme='http',  port=8080
      'https://rp-tamganews.vercel.app'       → host='rp-tamganews.vercel.app', scheme='https', port=None
      'google.com'                            → host='google.com',  scheme='',      port=None
      '192.168.1.1'                           → host='192.168.1.1', scheme='',      port=None
      'google.com:9090'                       → host='google.com',  scheme='',      port=9090
    """
    scheme = ""
    port = None

    # strip leading/trailing whitespace
    s = raw.strip()

    # extract scheme if present
    m_scheme = re.match(r"^(https?)://(.+)$", s, flags=re.I)
    if m_scheme:
        scheme = m_scheme.group(1).lower()
        s = m_scheme.group(2)   # everything after '://'

    # strip path and query: keep only host[:port]
    s = s.split("/")[0]    # drop /path
    s = s.split("?")[0]    # drop ?query (shouldn't survive split above but be safe)
    s = s.split("#")[0]    # drop #fragment

    # extract port if present (handle IPv6 [::1]:port separately)
    if s.startswith("["):
        # IPv6 literal: [::1] or [::1]:port
        m_v6 = re.match(r"^\[([^\]]+)\](?::(\d+))?$", s)
        if m_v6:
            s = m_v6.group(1)
            if m_v6.group(2):
                port = int(m_v6.group(2))
    else:
        parts = s.rsplit(":", 1)
        if len(parts) == 2 and parts[1].isdigit():
            s = parts[0]
            port = int(parts[1])

    return {"host": s, "scheme": scheme, "port": port}

def _parse_mysql_handshake_raw(raw: bytes) -> dict:
    """
    Robust MySQL handshake parser:
     - handles binary length/seq header prefixes,
     - finds proto marker like '5.5.5-<ver>-MariaDB',
     - finds version strings like '8.0.43-34' and packaging tokens,
     - returns dict: { 'proto': <proto_marker or None>, 'version': <version or None>, 'pack': <pack or None>, 'product': <'MariaDB'|'MySQL'|''> }
    """
    try:
        if not raw:
            return {}
        # decode latin-1 to preserve bytes
        s = raw.decode("latin-1", errors="ignore")

        # Strategy:
        # 1. Try to locate a printable area likely to contain version: find first occurrence of a digit followed by digit+dot pattern
        # 2. Extract a window around it and run regexes to capture proto/version/pack/product.

        # find index of first digit that is part of x.y.z pattern
        m_start = re.search(r"[0-9]+\.[0-9]+\.[0-9]+", s)
        search_area = s
        if m_start:
            idx = max(0, m_start.start() - 16)  # include some bytes before
            search_area = s[idx: idx + 200]     # window of interest

        # 1) proto marker like '5.5.5-10.11.10-MariaDB'
        m = re.search(r"\b(5\.5\.5)-([0-9]+\.[0-9]+\.[0-9]+)-mariadb", search_area, flags=re.I)
        if m:
            return {"proto": m.group(1), "version": m.group(2), "pack": None, "product": "MariaDB"}

        # 2) "5.5.5-<ver>-MariaDB" but in other formats (looser)
        m = re.search(r"\b(5\.5\.5)-([0-9]+\.[0-9]+\.[0-9]+)[-_A-Za-z0-9]*mariadb", search_area, flags=re.I)
        if m:
            return {"proto": m.group(1), "version": m.group(2), "pack": None, "product": "MariaDB"}

        # 3) version first then -MariaDB e.g. '11.8.3-MariaDB' or '11.8.3-MariaDB-log'
        m = re.search(r"\b([0-9]+\.[0-9]+\.[0-9]+)[-_A-Za-z0-9]*mariadb", search_area, flags=re.I)
        if m:
            return {"proto": None, "version": m.group(1), "pack": None, "product": "MariaDB"}

        # 4) common pattern '8.0.43-34' optionally near 'mysql' or within handshake
        m = re.search(r"\b([0-9]+\.[0-9]+\.[0-9]+)(?:-([0-9A-Za-z\.\+\-]+))?", search_area)
        if m:
            # determine product hint by looking near the match for 'mariadb' or 'mysql'
            prod_hint_area = search_area.lower()
            product = ""
            if "mariadb" in prod_hint_area:
                product = "MariaDB"
            elif "mysql" in prod_hint_area:
                product = "MySQL"
            version = m.group(1)
            pack = m.group(2) if m.group(2) else None
            return {"proto": None, "version": version, "pack": pack, "product": product}

        # 5) as fallback, try to extract any X.Y or X.Y.Z
        m = re.search(r"([0-9]+\.[0-9]+(?:\.[0-9]+)?)", s)
        if m:
            product = "MariaDB" if "mariadb" in s.lower() else ("MySQL" if "mysql" in s.lower() else "")
            return {"proto": None, "version": m.group(1), "pack": None, "product": product}

    except Exception:
        pass
    return {}

def _dns_wire_labels(name: str) -> Optional[List[bytes]]:
    """
    Split a name into the labels a query carries. A trailing dot is dropped, and a name
    with non-ASCII letters is sent in its punycode form, as resolvers expect. Returns None
    for a name that cannot be sent, such as an empty label or one over 63 bytes.
    """
    name = name.rstrip(".")
    if not name:
        return None
    try:
        labels = [label.encode("idna") for label in name.split(".")]
    except UnicodeError:
        return None
    if any(not 0 < len(label) <= 63 for label in labels) or sum(len(x) + 1 for x in labels) + 1 > 255:
        return None
    return labels


def _valid_dns_name(name: str) -> bool:
    return _dns_wire_labels(name) is not None


def build_dns_query_qname(name: Optional[str] = None) -> bytes:
    labels = _dns_wire_labels(name or "") or _dns_wire_labels("www.example.com")
    header = b"\x12\x34" + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00"
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return header + qname + b"\x00\x01\x00\x01"

def _parse_ntp_response(data: bytes) -> Dict[str, Any]:
    """
    48-byte NTP response → structured fields + readable summary.
    Returns dict with 'summary' (str) and parsed numeric fields, or empty dict on failure.
    """
    if not data or len(data) < 4:
        return {}
    try:
        import struct
        li_vn_mode = data[0]
        li      = (li_vn_mode >> 6) & 0x3
        vn      = (li_vn_mode >> 3) & 0x7
        mode    = li_vn_mode & 0x7
        stratum = data[1]
        out: Dict[str, Any] = {
            "ntp_li": li, "ntp_version": vn, "ntp_mode": mode, "ntp_stratum": stratum,
        }
        if len(data) >= 16:
            ref_id = data[12:16]
            # Stratum 0/1: ASCII identifier (GPS, PPS, ATOM, etc.)
            # Stratum >=2: upstream server IPv4
            if stratum <= 1:
                try:
                    ref_str = ref_id.decode("ascii").rstrip("\x00").strip()
                    if not ref_str or not all(c.isprintable() for c in ref_str):
                        ref_str = ".".join(str(b) for b in ref_id)
                except Exception:
                    ref_str = ".".join(str(b) for b in ref_id)
            else:
                ref_str = ".".join(str(b) for b in ref_id)
            out["ntp_ref"] = ref_str
        if len(data) >= 12:
            poll = data[2]
            out["ntp_poll"] = poll
        # Build readable summary
        summary = f"NTPv{vn} stratum={stratum}"
        if out.get("ntp_ref"):
            summary += f" ref={out['ntp_ref']}"
        out["summary"] = summary
        return out
    except Exception:
        return {}

def _parse_dns_response(data: bytes, query_for: str = "") -> Dict[str, Any]:
    """
    DNS response → first A/AAAA record + summary.
    Returns dict with 'summary' (str) and parsed fields, or empty dict on failure.
    """
    if not data or len(data) < 12:
        return {}
    try:
        import struct
        flags   = struct.unpack(">H", data[2:4])[0]
        qdcount = struct.unpack(">H", data[4:6])[0]
        ancount = struct.unpack(">H", data[6:8])[0]
        rcode   = flags & 0x000f
        rcode_names = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
                       4: "NOTIMP", 5: "REFUSED"}
        out: Dict[str, Any] = {
            "dns_qdcount": qdcount, "dns_ancount": ancount,
            "dns_rcode": rcode, "dns_rcode_name": rcode_names.get(rcode, str(rcode)),
        }
        if ancount == 0:
            if rcode != 0:
                out["summary"] = f"DNS {out['dns_rcode_name']}"
            else:
                out["summary"] = f"DNS response (no answers)"
            return out

        # Skip question section: walk qname, then qtype(2) + qclass(2)
        pos = 12
        for _ in range(qdcount):
            while pos < len(data):
                l = data[pos]
                if l == 0:
                    pos += 1
                    break
                elif (l & 0xc0) == 0xc0:   # compression pointer
                    pos += 2
                    break
                pos += 1 + l
            pos += 4   # qtype + qclass

        # Parse first answer
        answers = []
        for _ in range(ancount):
            if pos >= len(data):
                break
            # answer name (may be pointer or labels)
            l = data[pos]
            if (l & 0xc0) == 0xc0:
                pos += 2
            else:
                while pos < len(data) and data[pos] != 0:
                    if (data[pos] & 0xc0) == 0xc0:
                        pos += 2
                        break
                    pos += 1 + data[pos]
                else:
                    pos += 1
            if pos + 10 > len(data):
                break
            rtype  = struct.unpack(">H", data[pos:pos+2])[0]
            rclass = struct.unpack(">H", data[pos+2:pos+4])[0]
            ttl    = struct.unpack(">I", data[pos+4:pos+8])[0]
            rdlen  = struct.unpack(">H", data[pos+8:pos+10])[0]
            pos   += 10
            if pos + rdlen > len(data):
                break
            rdata = data[pos:pos+rdlen]
            pos += rdlen
            if rtype == 1 and rdlen == 4:   # A
                ip = ".".join(str(b) for b in rdata)
                answers.append(("A", ip))
            elif rtype == 28 and rdlen == 16:   # AAAA
                groups = [rdata[i:i+2].hex() for i in range(0, 16, 2)]
                answers.append(("AAAA", ":".join(groups)))

        out["dns_answers"] = answers
        if answers:
            first_type, first_val = answers[0]
            if query_for:
                out["summary"] = f"{query_for} → {first_val} ({first_type})"
            else:
                out["summary"] = f"{first_val} ({first_type})"
        else:
            out["summary"] = f"DNS response ({ancount} answer{'s' if ancount>1 else ''})"
        return out
    except Exception:
        return {}

# ------------------------
# Improved Debian/Ubuntu token extractors
# ------------------------
def _extract_debian_from_text(s: str) -> Optional[str]:
    """
    Prefer 'debNN' packaging token (deb11, deb10u2, etc.) as the Debian major version.
    Fallback to 'Debian NN' (whitespace only) — hyphen-separated 'Debian-7' is a
    package revision number, NOT a Debian release, so it is intentionally excluded.
    Returns numeric major version as string (e.g. '11') or None.
    """
    if not s:
        return None
    # Primary: deb11, deb12u3, etc.
    m = re.search(r"deb(\d{1,2})(?=[^\d]|$)", s, flags=re.I)
    if m:
        return m.group(1)
    # Fallback: 'Debian 11' or 'Debian GNU/Linux 12' — whitespace separator only
    m2 = re.search(r"\bDebian\s+(?:GNU/Linux\s+)?([0-9]{1,2})\b", s, flags=re.I)
    if m2:
        return m2.group(1)
    return None

def _extract_ubuntu_from_text(s: str) -> Optional[str]:
    """
    Extract Ubuntu release only when it's clearly a release like 'Ubuntu-18.04' or 'Ubuntu 20.04'.
    Avoid treating packaging tokens like 'Ubuntu-2ubuntu2.13' as a release.
    Returns release string (e.g. '18.04') or None.
    """
    if not s:
        return None
    # require major.minor (two-digit major like 18,20 etc) to consider it a real Ubuntu release
    m = re.search(r"\bUbuntu[-_\s/]*([0-9]{2}\.[0-9]+(?:\.[0-9]+)?)\b", s, flags=re.I)
    if m:
        return m.group(1)
    m2 = re.search(r"\bUbuntu(?:/|\s|-)([0-9]{2}\.[0-9]+)\b", s, flags=re.I)
    if m2:
        return m2.group(1)
    return None

# ------------------------
# Banner probing
# ------------------------

# Upper bound for one read, so a chargen-style or tarpit service cannot keep us reading
MAX_BANNER_BYTES = 65536


def _recv_select_wait(sock: socket.socket, timeout: float, bufsize: int = 8192) -> bytes:
    """
    Waits with select until the socket is readable (for at most `timeout` seconds in total),
    reads when the first data arrives, then collects extra bytes with a short 'drain'.
    Works on plain and TLS sockets. The socket's original timeout is restored afterwards.
    Return: the received bytes (may be empty).
    """
    if timeout is None or timeout <= 0:
        timeout = 1.0
    end = time.time() + float(timeout)
    out = b""
    try:
        prev_timeout = sock.gettimeout()
    except Exception:
        prev_timeout = None
    # Loop: use small growing waits (minimize busy-wait, total time is the timeout)
    while time.time() < end:
        remaining = max(0.01, end - time.time())
        # A TLS socket can hold already-decrypted bytes that select() cannot see
        pending = 0
        if isinstance(sock, ssl.SSLSocket):
            try:
                pending = sock.pending()
            except Exception:
                pending = 0
        if not pending:
            rlist, _, _ = select.select([sock], [], [], remaining)
            if not rlist:
                # select timed out, try again until the deadline
                continue
        try:
            part = sock.recv(bufsize)
            if not part:
                # connection closed by peer
                break
            out += part
            # try to get the remaining data within a short time as well (drain)
            try:
                sock.setblocking(0)
                while len(out) < MAX_BANNER_BYTES:
                    try:
                        more = sock.recv(bufsize)
                        if not more:
                            break
                        out += more
                    except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                        break
                    except Exception:
                        break
            finally:
                try:
                    # setblocking(1) would drop the timeout and leave the socket able to hang
                    sock.settimeout(prev_timeout)
                except Exception:
                    pass
            break
        except socket.timeout:
            continue
        except BlockingIOError:
            continue
        except Exception:
            break
    return out[:MAX_BANNER_BYTES]


def _recv_frame(sock: socket.socket, timeout: float,
                total_len: Callable[[bytes], Optional[int]]) -> bytes:
    """
    Read a length-framed reply (SMB, TDS, TNS, RPC, DNS over TCP all announce
    their size in a header). Keeps reading until total_len(buf) bytes are in,
    the peer closes, or the timeout passes. total_len returns None while the
    header is still incomplete. A slow link that splits the reply into several
    segments therefore still yields the whole frame.
    """
    end = time.time() + max(float(timeout or 0), 0.01)
    buf = b""
    while len(buf) < MAX_BANNER_BYTES:
        try:
            need = total_len(buf)
        except (IndexError, ValueError, struct.error):
            need = None
        if need is not None and len(buf) >= need:
            break
        remaining = end - time.time()
        if remaining <= 0:
            break
        pending = 0
        if isinstance(sock, ssl.SSLSocket):
            try:
                pending = sock.pending()
            except Exception:
                pending = 0
        if not pending:
            try:
                rlist, _, _ = select.select([sock], [], [], remaining)
            except (OSError, ValueError):
                break
            if not rlist:
                break
        try:
            part = sock.recv(8192)
        except (socket.timeout, BlockingIOError, ssl.SSLWantReadError):
            continue
        except OSError:
            break
        if not part:
            break
        buf += part
    return buf[:MAX_BANNER_BYTES]


# ------------------------
# TLS and certificate helpers
# ------------------------

_TLS_CTX: Optional[ssl.SSLContext] = None
_TLS_CTX_LOCK = threading.Lock()


def _scanner_tls_context() -> ssl.SSLContext:
    """
    Shared scanner TLS context, built once. Building it per probe raced on the
    process-global warnings filters under many threads, and an SSLContext is
    safe to share between threads.
    """
    global _TLS_CTX
    with _TLS_CTX_LOCK:
        if _TLS_CTX is None:
            _TLS_CTX = _build_scanner_tls_context()
        return _TLS_CTX


def _build_scanner_tls_context() -> ssl.SSLContext:
    """
    TLS context for a scanner, not for a client that trusts what it reads.
    Certificate and hostname checks are disabled so self-signed, expired or
    mismatched certificates (routers, lab hosts, RDP) still complete the
    handshake. Old protocol versions and ciphers are allowed where the local
    OpenSSL build permits it, since legacy devices are exactly what we want to see.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        # Newer Pythons flag TLSv1 as deprecated. Allowing it is deliberate here,
        # so keep that warning off the user's console.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ValueError, AttributeError):
        pass
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


def _tls_server_name(host: Optional[str]) -> Optional[str]:
    """SNI must be a hostname. For a bare IP we send no SNI at all."""
    if not host:
        return None
    try:
        socket.inet_aton(host)
        return None
    except OSError:
        return host


def _der_read(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """Read one DER TLV header. Return (tag, value_start, value_end)."""
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(buf):
        raise ValueError("truncated DER")
    return tag, pos, end


_DN_OIDS = {
    b"\x55\x04\x03": "CN",
    b"\x55\x04\x0a": "O",
    b"\x55\x04\x06": "C",
}


def _der_name(buf: bytes, start: int, end: int) -> Dict[str, str]:
    """Pull CN / O / C out of an X.509 Name (SEQUENCE OF SET OF AttributeTypeAndValue)."""
    out: Dict[str, str] = {}
    pos = start
    while pos < end:
        _, set_s, set_e = _der_read(buf, pos)
        pos = set_e
        p = set_s
        while p < set_e:
            _, atv_s, atv_e = _der_read(buf, p)
            p = atv_e
            t, oid_s, oid_e = _der_read(buf, atv_s)
            if t != 0x06:
                continue
            key = _DN_OIDS.get(buf[oid_s:oid_e])
            if not key or key in out:
                continue
            _, v_s, v_e = _der_read(buf, oid_e)
            out[key] = buf[v_s:v_e].decode("latin-1", errors="replace")
    return out


def _der_time(buf: bytes, pos: int) -> Tuple[str, int]:
    """Decode UTCTime / GeneralizedTime to YYYY-MM-DD. Return (date, next_pos)."""
    tag, s, e = _der_read(buf, pos)
    txt = buf[s:e].decode("ascii", errors="replace")
    if tag == 0x17 and len(txt) >= 6:          # UTCTime YYMMDD...
        yy = int(txt[:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        return f"{year:04d}-{txt[2:4]}-{txt[4:6]}", e
    if tag == 0x18 and len(txt) >= 8:          # GeneralizedTime YYYYMMDD...
        return f"{txt[:4]}-{txt[4:6]}-{txt[6:8]}", e
    return txt, e


def parse_cert_der(der: bytes) -> Dict[str, Any]:
    """
    Minimal X.509 reader using only the stdlib. getpeercert() returns an empty
    dict when verification is disabled, so we parse the binary form ourselves.
    Returns subject / issuer CN, O, C, validity dates and a self-signed flag.
    """
    info: Dict[str, Any] = {}
    try:
        _, cert_s, _ = _der_read(der, 0)                 # Certificate
        _, tbs_s, tbs_e = _der_read(der, cert_s)         # TBSCertificate
        pos = tbs_s
        tag, _, e = _der_read(der, pos)
        if tag == 0xA0:                                  # [0] version (optional)
            pos = e
        _, _, pos = _der_read(der, pos)                  # serialNumber
        _, _, pos = _der_read(der, pos)                  # signature algorithm
        _, iss_s, iss_e = _der_read(der, pos)            # issuer
        pos = iss_e
        _, val_s, val_e = _der_read(der, pos)            # validity
        pos = val_e
        _, sub_s, sub_e = _der_read(der, pos)            # subject
        issuer = _der_name(der, iss_s, iss_e)
        subject = _der_name(der, sub_s, sub_e)
        not_before, p = _der_time(der, val_s)
        not_after, _ = _der_time(der, p)
        info = {
            "subject": subject,
            "issuer": issuer,
            "not_before": not_before,
            "not_after": not_after,
            "self_signed": der[iss_s:iss_e] == der[sub_s:sub_e],
        }
    except (IndexError, ValueError):
        pass
    return info


def _tls_peer_summary(ss: ssl.SSLSocket) -> Tuple[str, Dict[str, Any], bytes]:
    """
    One-line TLS summary, structured cert info and the raw DER certificate.
    Call it right after the handshake, since the peer may close the connection later.
    """
    try:
        der = ss.getpeercert(binary_form=True) or b""
    except Exception:
        der = b""
    cert = parse_cert_der(der) if der else {}
    parts = []
    try:
        ver = ss.version()
        if ver:
            parts.append(ver)
    except Exception:
        pass
    cn = cert.get("subject", {}).get("CN")
    if cn:
        parts.append(f"CN={cn}")
    if cert.get("self_signed"):
        parts.append("self-signed")
    elif cert.get("issuer", {}).get("CN"):
        parts.append(f"issuer={cert['issuer']['CN']}")
    if cert.get("not_after"):
        parts.append(f"expires {cert['not_after']}")
    return " ".join(parts), cert, der


# ------------------------
# RDP negotiation
# ------------------------

# TPKT + X.224 Connection Request + RDP_NEG_REQ asking for TLS | CredSSP.
# Classic RDP security is always implied, so this is what a normal client sends.
RDP_X224_CR = (
    b"\x03\x00\x00\x13"              # TPKT v3, total length 19
    b"\x0e\xe0\x00\x00\x00\x00\x00"  # X.224 CR, dst-ref 0, src-ref 0, class 0
    b"\x01\x00\x08\x00\x03\x00\x00\x00"  # RDP_NEG_REQ, requested = SSL | HYBRID
)

_RDP_PROTOCOLS = {0: "RDP", 1: "TLS", 2: "CredSSP", 4: "RDSTLS", 8: "CredSSP-EX"}
_RDP_NEG_FAILURES = {
    1: "SSL_REQUIRED_BY_SERVER",
    2: "SSL_NOT_ALLOWED_BY_SERVER",
    3: "SSL_CERT_NOT_ON_SERVER",
    4: "INCONSISTENT_FLAGS",
    5: "HYBRID_REQUIRED_BY_SERVER",
    6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
}


def parse_rdp_x224_cc(data: bytes) -> Dict[str, Any]:
    """
    Parse the X.224 Connection Confirm. Returns
      {"rdp": True, "selected": "TLS"|..., "selected_code": int} on RDP_NEG_RSP,
      {"rdp": True, "failure": "..."} on RDP_NEG_FAILURE,
      {"rdp": True, "selected": "RDP", "legacy": True} if no negotiation data
      (old servers that only speak classic RDP security), or {} if not RDP.
    """
    if len(data) < 11 or data[0] != 0x03 or data[5] & 0xF0 != 0xD0:
        return {}
    out: Dict[str, Any] = {"rdp": True}
    if len(data) >= 19:
        neg_type = data[11]
        value = int.from_bytes(data[15:19], "little")
        if neg_type == 0x02:
            out["selected_code"] = value
            out["selected"] = _RDP_PROTOCOLS.get(value, f"0x{value:x}")
        elif neg_type == 0x03:
            out["failure"] = _RDP_NEG_FAILURES.get(value, f"0x{value:x}")
    else:
        out["selected"] = "RDP"
        out["legacy"] = True
    return out


# ------------------------
# Probe table
# ------------------------
# Every open port goes through the same pipeline (see run_probes): wait for the
# server to speak, send the port's priority probe, try TLS if nothing came back,
# and with --deep walk the rest of this table. Adding a service means adding a
# row here, not another branch somewhere else.

# With --deep, a port that sent nothing at all waits this long for each answer
# (a probe that reads twice, like mysql or the SMB fallback, can take twice that)
DEEP_SILENT_WAIT = 0.5


@dataclass(frozen=True)
class ProbeCtx:
    host_header: str
    timeout: float
    # run_probes sets this so a handler can open one more counted connection
    dial: Optional[Callable[[], socket.socket]] = None
    # the port being probed, for handlers that act differently on their own port
    port: Optional[int] = None


@dataclass
class ProbeResult:
    service: str = ""
    probe: str = ""
    text: str = ""
    raw: bytes = b""
    tls: Optional[Dict[str, Any]] = None
    connections: int = 0
    fp: Optional[Dict[str, str]] = None
    deep_skipped: bool = False
    # Extra fields a handler adds to the port record, such as the Windows details from SMB.
    extra: Optional[Dict[str, str]] = None


@dataclass(frozen=True)
class Probe:
    name: str
    payload: Union[None, bytes, Callable[[ProbeCtx], bytes]]
    ports: Tuple[int, ...]
    match: Callable[[bytes], str]
    rare: bool = False
    handler: Optional[Callable[[socket.socket, ProbeCtx], "ProbeResult"]] = None


_SMTP_WORDS = ("smtp", "esmtp", "postfix", "exim", "sendmail", "mail service")


def _looks_like_mysql_greeting(raw: bytes) -> bool:
    """Protocol 10 handshake: 3-byte length, seq, 0x0a, then a NUL-terminated printable version."""
    if len(raw) < 10 or raw[4] != 0x0A:
        return False
    end = raw.find(b"\x00", 5)
    if end <= 5 or end - 5 > 64:
        return False
    version = raw[5:end]
    return version[:1].isdigit() and all(0x20 < c < 0x7F for c in version)


def match_banner(raw: bytes) -> str:
    """Name the service behind a response, or return "" when unsure."""
    if not raw:
        return ""
    if raw.startswith(b"SSH-"):
        return "SSH"
    if raw[0] == 0xFF and len(raw) > 1 and 251 <= raw[1] <= 254:
        return "TELNET"
    if raw[:2] == b"\x03\x00" and parse_rdp_x224_cc(raw):
        return "RDP"
    if _looks_like_mysql_greeting(raw):
        return "MySQL"

    text = raw[:4096].decode("latin-1")
    lower = text.lower()
    # MongoDB answers HTTP with one short plain sentence. A long page that quotes it is a web page.
    if "trying to access mongodb over http" in lower and len(raw) < 512:
        return "MongoDB"
    if text.startswith(("HTTP/1.", "HTTP/2")):
        return "HTTP"
    if text.startswith("SIP/2.0"):
        return "SIP"
    if text.startswith("RTSP/1.0"):
        return "RTSP"
    if re.match(r"VERSION \d", text):
        return "Memcached"
    if text.startswith("RFB "):
        return "VNC"
    if text.startswith("220"):
        first_line = lower.split("\n", 1)[0]
        if any(w in first_line for w in _SMTP_WORDS):
            return "SMTP"
        return "FTP"
    if text.startswith("+OK"):
        return "POP3"
    if text.startswith(("* OK", "* PREAUTH")):
        return "IMAP"
    if "redis_version" in lower or text.startswith(("-NOAUTH", "-ERR", "-DENIED", "-NOPERM", "-LOADING")):
        return "Redis"
    return ""


def _match_postgres(raw: bytes) -> str:
    """Reply to an SSLRequest is exactly one byte, S or N."""
    return "Postgres" if raw in (b"S", b"N") else ""


def _http_get_payload(ctx: ProbeCtx) -> bytes:
    return (f"GET / HTTP/1.0\r\nHost: {ctx.host_header}\r\n"
            f"User-Agent: barescan/1.0\r\nConnection: close\r\n\r\n").encode()


def _sip_options_payload(ctx: ProbeCtx) -> bytes:
    h = ctx.host_header
    callid = f"barescan-{int(time.time() * 1000)}"
    return (
        f"OPTIONS sip:{h} SIP/2.0\r\n"
        f"Via: SIP/2.0/TCP {h};branch=z9hG4bK{callid}\r\n"
        f"From: <sip:barescan@{h}>;tag=mt{callid}\r\n"
        f"To: <sip:{h}>\r\n"
        f"Call-ID: {callid}\r\n"
        f"CSeq: 1 OPTIONS\r\n"
        f"Contact: <sip:barescan@{h}>\r\n"
        f"Max-Forwards: 70\r\n"
        f"Content-Length: 0\r\n\r\n"
    ).encode()


def _handle_mysql(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    """MySQL speaks first, but a busy server can be slow: one longer read, then one more."""
    raw = _recv_select_wait(sock, min(max(ctx.timeout, 0.5), 2.0))
    if not raw:
        raw = _recv_select_wait(sock, ctx.timeout)
    return ProbeResult(service=match_banner(raw) if raw else "", text=_preview(raw), raw=raw)


# PostgreSQL SSLRequest: length 8, code 80877103
_PG_SSLREQUEST = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"


def _handle_postgres(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    """Send an SSLRequest. The server answers one byte, S (TLS available) or N."""
    try:
        sock.sendall(_PG_SSLREQUEST)
    except OSError:
        return ProbeResult()
    raw = _recv_select_wait(sock, max(0.5, ctx.timeout), bufsize=8)
    if _match_postgres(raw):
        ssl_text = "yes" if raw == b"S" else "no"
        return ProbeResult(service="Postgres", text=f"Postgres ssl={ssl_text}", raw=raw,
                           fp={"fp_service": "Postgres", "fp_product": "PostgreSQL", "fp_version": ""})
    return ProbeResult(text=_preview(raw), raw=raw)


def _handle_rdp(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    """
    RDP does not start with TLS. The client first sends an X.224 Connection
    Request with an RDP_NEG_REQ, the server answers with a Connection Confirm
    naming the security protocol it picked, and only then (for TLS or CredSSP)
    does the TLS handshake start on the same connection. With CredSSP one more
    message carries only the first NTLM step, and the scan stops at the
    challenge, so no credentials are ever sent.
    """
    try:
        sock.sendall(RDP_X224_CR)
    except OSError:
        return ProbeResult()
    raw = _recv_select_wait(sock, max(0.5, ctx.timeout))
    neg = parse_rdp_x224_cc(raw) if raw else {}
    if not neg:
        return ProbeResult(text=_preview(raw), raw=raw)
    res = ProbeResult(service="RDP", raw=raw)
    if neg.get("failure"):
        res.text = f"RDP negotiation failure: {neg['failure']}"
    elif neg.get("legacy"):
        res.text = "RDP (classic RDP security only, no TLS negotiation)"
    elif neg.get("selected_code", 0) == 0:
        res.text = "RDP security=RDP (server declined TLS)"
    else:
        res.text = f"RDP security={neg['selected']}"
        try:
            sock.settimeout(min(ctx.timeout + 1.5, 5.0))
            ss = _scanner_tls_context().wrap_socket(sock, server_hostname=None)
        except (OSError, ValueError):
            res.text += " (TLS handshake failed)"
            return res
        try:
            line, cert, _ = _tls_peer_summary(ss)
            res.tls = dict(cert)
            try:
                res.tls["version"] = ss.version()
            except Exception:
                pass
            # With CredSSP the first NTLM round trip names the Windows build and the host.
            if neg.get("selected_code") in (2, 8):
                try:
                    # The handshake used a longer timeout. Without the short one a TLS 1.3 session
                    # ticket, which makes the socket readable, would let one read block that long.
                    ss.settimeout(max(0.5, ctx.timeout))
                    ss.sendall(_credssp_negotiate())
                    reply = _recv_select_wait(ss, max(0.5, ctx.timeout))
                except (OSError, ValueError):
                    reply = b""
                info = parse_ntlm_challenge(reply, prefix="rdp_")
                if info:
                    res.extra = info
                    res.text += " " + _ntlm_summary(info, "rdp_")
            # The certificate details come last, so that a long certificate name cannot push
            # the Windows details off the console line.
            if line:
                res.text += f" TLS {line}"
        finally:
            try:
                ss.close()
            except OSError:
                pass
    return res


# ------------------------
# SMB (MS-SMB2) and NetBIOS session service
# ------------------------

_SMB2_DIALECTS = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1"}


def _nbss_len(buf: bytes) -> Optional[int]:
    """Total size of a NetBIOS session frame: 4-byte header with a 17-bit length."""
    if len(buf) < 4:
        return None
    return 4 + (((buf[1] & 0x01) << 16) | (buf[2] << 8) | buf[3])


def _smb2_negotiate_request() -> bytes:
    """
    SMB2 NEGOTIATE offering 2.0.2 to 3.1.1. Dialect 3.1.1 requires a pre-auth
    integrity context, so one (SHA-512, random salt) is appended. No session
    setup ever follows, so nothing is authenticated.
    """
    header = (b"\xfeSMB" + struct.pack("<HHIHHIIQII", 64, 0, 0, 0, 1, 0, 0, 0, 0xFEFF, 0)
              + struct.pack("<Q", 0) + b"\x00" * 16)
    dialects = list(_SMB2_DIALECTS)
    ctx_offset = 64 + 36 + 2 * len(dialects)
    pad = (-ctx_offset) % 8
    ctx_offset += pad
    body = struct.pack("<HHHHI", 36, len(dialects), 0x01, 0, 0) + os.urandom(16)
    body += struct.pack("<IHH", ctx_offset, 1, 0)
    body += b"".join(struct.pack("<H", d) for d in dialects) + b"\x00" * pad
    salt = os.urandom(32)
    data = struct.pack("<HHH", 1, len(salt), 0x0001) + salt
    context = struct.pack("<HHI", 0x0001, len(data), 0) + data
    msg = header + body + context
    return b"\x00" + len(msg).to_bytes(3, "big") + msg


def _smb_signing(required: bool) -> str:
    return "required" if required else "optional"


def _parse_smb_reply(data: bytes) -> ProbeResult:
    """Read dialect and signing requirement from an NBSS-framed SMB2 negotiate reply."""
    smb = data[4:]
    if smb.startswith(b"\xffSMB"):
        return _parse_smb1_reply(data)
    if not smb.startswith(b"\xfeSMB"):
        return ProbeResult(text=_preview(data), raw=data)
    generic = ProbeResult(service="SMB", text="SMB", raw=data,
                          fp={"fp_service": "SMB", "fp_product": "SMB", "fp_version": ""})
    if len(smb) < 16:
        return generic
    status, command = struct.unpack("<IH", smb[8:14])
    if status != 0:
        # ERROR response, e.g. a Samba limited to NT1 or a server rejecting the contexts
        return ProbeResult(service="SMB", text=f"SMB (negotiate refused, status 0x{status:08x})", raw=data,
                           fp={"fp_service": "SMB", "fp_product": "SMB", "fp_version": ""})
    body = smb[64:]
    if command != 0 or len(body) < 6 or struct.unpack("<H", body[:2])[0] != 65:
        return generic
    sec_mode, dialect = struct.unpack("<HH", body[2:6])
    version = _SMB2_DIALECTS.get(dialect, f"0x{dialect:04x}")
    return ProbeResult(service="SMB", text=f"SMB {version} signing={_smb_signing(bool(sec_mode & 0x02))}",
                       raw=data, fp={"fp_service": f"SMB {version}", "fp_product": "SMB", "fp_version": version})


def _smb1_negotiate_request() -> bytes:
    """SMB1 NEGOTIATE offering NT LM 0.12 plus the SMB2 upgrade dialects, as old clients send."""
    header = b"\xffSMB\x72" + struct.pack("<IBHH", 0, 0x18, 0x4003, 0) + b"\x00" * 8 + struct.pack("<HHHHH", 0, 0, 0xFEFF, 0, 0)
    dialects = b"".join(b"\x02" + d + b"\x00" for d in (b"NT LM 0.12", b"SMB 2.002", b"SMB 2.???"))
    return _nbss_frame(header + b"\x00" + struct.pack("<H", len(dialects)) + dialects)


def _nbss_frame(payload: bytes) -> bytes:
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def _parse_smb1_reply(data: bytes) -> ProbeResult:
    """SMB1 NEGOTIATE response: dialect index and security mode from the parameter words."""
    smb = data[4:]
    if not smb.startswith(b"\xffSMB") or len(smb) < 5 or smb[4] != 0x72:
        return ProbeResult(text=_preview(data), raw=data)
    text = "SMB 1 only"
    if len(smb) >= 36 and smb[32] >= 1:
        index, = struct.unpack("<H", smb[33:35])
        if index == 0xFFFF:
            text = "SMB 1 (no common dialect)"
        elif smb[32] >= 17 and len(smb) >= 36:
            text += f" signing={_smb_signing(bool(smb[35] & 0x08))}"
    return ProbeResult(service="SMB", text=text, raw=data,
                       fp={"fp_service": "SMB 1", "fp_product": "SMB", "fp_version": "1"})


def _smb_send(sock: socket.socket, ctx: ProbeCtx, packet: bytes) -> bytes:
    try:
        sock.sendall(packet)
    except OSError:
        return b""
    return _recv_frame(sock, max(0.5, ctx.timeout), _nbss_len)


def _smb_needs_fallback(res: ProbeResult) -> bool:
    """SMB1-only servers drop an SMB2 negotiate or answer it with an error status."""
    return not res.raw or res.text.startswith("SMB (negotiate refused")


# ------------------------
# NTLM challenge over SMB2 (MS-NLMP, MS-SMB2 2.2.5)
# ------------------------
# Before any login, a Windows server answers the first NTLM message with a challenge that
# names its build, its host name and its domain. Only that first message is sent, and the
# connection is closed after the challenge, so no credentials ever leave the scanner.

_NTLMSSP_OID = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"
_SPNEGO_OID = b"\x06\x06\x2b\x06\x01\x05\x05\x02"
_NTLM_FLAGS = (0x00000001 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00080000
               | 0x00800000 | 0x02000000 | 0x20000000 | 0x80000000)
_NTLM_AV_NAMES = {1: "name", 2: "domain", 3: "dns_name", 4: "dns_domain"}

# Builds that name one release. A build shared by a client and a server release names both.
# Releases that came as enablement packages (Windows 10 20H2 to 22H2, Windows 11 23H2 and 25H2) can
# still report the build they sit on, so those base builds name the whole range.
_WINDOWS_BUILDS = {
    6000: "Windows Vista", 6001: "Windows Vista SP1 / Windows Server 2008",
    6002: "Windows Vista SP2 / Windows Server 2008 SP2", 6003: "Windows Server 2008 SP2",
    7600: "Windows 7 / Windows Server 2008 R2", 7601: "Windows 7 SP1 / Windows Server 2008 R2 SP1",
    9200: "Windows 8 / Windows Server 2012", 9600: "Windows 8.1 / Windows Server 2012 R2",
    10240: "Windows 10 1507", 10586: "Windows 10 1511", 14393: "Windows 10 1607 / Windows Server 2016",
    15063: "Windows 10 1703", 16299: "Windows 10 1709", 17134: "Windows 10 1803",
    17763: "Windows 10 1809 / Windows Server 2019", 18362: "Windows 10 1903", 18363: "Windows 10 1909",
    19041: "Windows 10 2004 to 22H2", 19042: "Windows 10 20H2", 19043: "Windows 10 21H1",
    19044: "Windows 10 21H2", 19045: "Windows 10 22H2", 20348: "Windows Server 2022",
    22000: "Windows 11 21H2", 22621: "Windows 11 22H2 or 23H2", 22631: "Windows 11 23H2",
    26100: "Windows 11 24H2 or 25H2 / Windows Server 2025", 26200: "Windows 11 25H2",
}


def windows_release(major: int, minor: int, build: int) -> str:
    return _WINDOWS_BUILDS.get(build, f"Windows {major}.{minor} build {build}")


def _ntlm_negotiate() -> bytes:
    """NTLMSSP NEGOTIATE without domain or workstation, asking for the version and target info."""
    return b"NTLMSSP\x00" + struct.pack("<II", 1, _NTLM_FLAGS) + b"\x00" * 16 + b"\x00" * 8


def _spnego_init(token: bytes) -> bytes:
    """GSS-API wrapper with an SPNEGO NegTokenInit that offers NTLMSSP only."""
    mech_types = _ber(0xA0, _ber(0x30, _NTLMSSP_OID))
    mech_token = _ber(0xA2, _ber(0x04, token))
    return _ber(0x60, _SPNEGO_OID + _ber(0xA0, _ber(0x30, mech_types + mech_token)))


def _smb2_session_setup_request(blob: bytes) -> bytes:
    header = (b"\xfeSMB" + struct.pack("<HHIHHIIQII", 64, 0, 0, 1, 1, 0, 0, 1, 0xFEFF, 0)
              + struct.pack("<Q", 0) + b"\x00" * 16)
    body = struct.pack("<HBBIIHHQ", 25, 0, 0x01, 0, 0, 64 + 24, len(blob), 0) + blob
    return _nbss_frame(header + body)


def parse_ntlm_challenge(blob: bytes, prefix: str = "smb_") -> Dict[str, str]:
    """
    Pick the CHALLENGE message out of a security blob and read its Version field and the
    names in its target info. A build of 0 comes from servers such as Samba that only copy
    the layout, so it is not reported as a Windows version.
    """
    out: Dict[str, str] = {}
    start = blob.find(b"NTLMSSP\x00\x02\x00\x00\x00")
    if start < 0:
        return out
    msg = blob[start:]
    try:
        flags, = struct.unpack("<I", msg[20:24])
        if flags & 0x02000000 and len(msg) >= 56:
            major, minor, build = struct.unpack("<BBH", msg[48:52])
            if build:
                out[prefix + "os"] = windows_release(major, minor, build)
                out[prefix + "os_build"] = f"{major}.{minor}.{build}"
        length, _, offset = struct.unpack("<HHI", msg[40:48])
        info = msg[offset:offset + length]
        pos = 0
        while pos + 4 <= len(info):
            av_id, av_len = struct.unpack("<HH", info[pos:pos + 4])
            if av_id == 0:
                break
            value = info[pos + 4:pos + 4 + av_len]
            if av_id in _NTLM_AV_NAMES and len(value) == av_len:
                out[prefix + _NTLM_AV_NAMES[av_id]] = value.decode("utf-16-le", "replace")
            pos += 4 + av_len
    except struct.error:
        pass
    return out


def _ntlm_summary(info: Dict[str, str], prefix: str) -> str:
    parts = [f"os={info[prefix + 'os']} (build {info[prefix + 'os_build']})"] if prefix + "os" in info else []
    parts += [f"name={info[prefix + 'name']}"] if info.get(prefix + "name") else []
    # A machine outside a domain reports its own name as the domain.
    if info.get(prefix + "domain") and info.get(prefix + "domain") != info.get(prefix + "name"):
        parts.append(f"domain={info[prefix + 'domain']}")
    return " ".join(parts)


def _credssp_negotiate() -> bytes:
    """
    The first CredSSP TSRequest (MS-CSSP 2.2.1) with the NTLM NEGOTIATE as its only token.
    Windows answers with the NTLM challenge, and the scan stops there.
    """
    token = _ber(0x30, _ber(0xA0, _ber(0x04, _ntlm_negotiate())))
    # Version 6 is what patched clients send since the CredSSP fix of 2018, so a server that
    # refuses old clients still answers. The nonce that version needs only comes with pubKeyAuth,
    # which is never sent here.
    return _ber(0x30, _ber(0xA0, b"\x02\x01\x06") + _ber(0xA1, _ber(0x30, token)))


def _smb_ntlm_details(sock: socket.socket, ctx: ProbeCtx) -> Dict[str, str]:
    reply = _smb_send(sock, ctx, _smb2_session_setup_request(_spnego_init(_ntlm_negotiate())))
    return parse_ntlm_challenge(reply[4:]) if reply[4:8] == b"\xfeSMB" else {}


def _smb_probe(sock: socket.socket, ctx: ProbeCtx, netbios: bool) -> ProbeResult:
    if netbios:
        refused = _netbios_session(sock, ctx)
        if refused is not None:
            return refused
    res = _parse_smb_reply(_smb_send(sock, ctx, _smb2_negotiate_request()))
    if res.fp and res.fp.get("fp_version") not in ("", "1"):
        info = _smb_ntlm_details(sock, ctx)
        if info:
            res.extra = info
            res.text += " " + _ntlm_summary(info, "smb_")
    if not _smb_needs_fallback(res) or ctx.dial is None:
        return res
    # one more connection: ask in SMB1, the only dialect such servers answer
    try:
        s2 = ctx.dial()
    except OSError:
        return res
    if netbios and _netbios_session(s2, ctx) is not None:
        return res
    r1 = _parse_smb_reply(_smb_send(s2, ctx, _smb1_negotiate_request()))
    return r1 if r1.service else res


def _handle_smb(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    """Direct SMB over TCP (445)."""
    return _smb_probe(sock, ctx, netbios=False)


def _nb_name(name: str, suffix: int) -> bytes:
    """NetBIOS first-level encoding (RFC 1002): 16 bytes, each nibble as a letter."""
    raw = name.upper().ljust(15)[:15].encode("ascii") + bytes([suffix])
    enc = b"".join(bytes([0x41 + (c >> 4), 0x41 + (c & 0x0F)]) for c in raw)
    return b"\x20" + enc + b"\x00"


def _netbios_session(sock: socket.socket, ctx: ProbeCtx) -> Optional[ProbeResult]:
    """NetBIOS session request (RFC 1002). None when accepted, otherwise the result to report."""
    payload = _nb_name("*SMBSERVER", 0x20) + _nb_name("BARESCAN", 0x00)
    try:
        sock.sendall(b"\x81\x00" + struct.pack(">H", len(payload)) + payload)
    except OSError:
        return ProbeResult()
    reply = _recv_frame(sock, max(0.5, ctx.timeout), _nbss_len)
    if not reply:
        return ProbeResult()
    if reply[0] == 0x83:
        return ProbeResult(service="NetBIOS-SSN", text="NetBIOS session refused", raw=reply)
    if reply[0] != 0x82:
        return ProbeResult(text=_preview(reply), raw=reply)
    return None


def _handle_netbios_smb(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    """SMB over the NetBIOS session service (139): session request first, then negotiate."""
    return _smb_probe(sock, ctx, netbios=True)


# ------------------------
# MSSQL (MS-TDS PRELOGIN)
# ------------------------

MSSQL_RELEASES = {11: "2012", 12: "2014", 13: "2016", 14: "2017", 15: "2019", 16: "2022"}
_TDS_ENCRYPTION = {0: "off", 1: "on", 2: "not supported", 3: "required"}


def _tds_prelogin_request() -> bytes:
    """PRELOGIN with VERSION, ENCRYPTION (not supported), INSTOPT, THREADID and MARS."""
    options = [(0x00, b"\x00" * 6), (0x01, b"\x02"), (0x02, b"\x00"), (0x03, b"\x00" * 4), (0x04, b"\x00")]
    offset = 5 * len(options) + 1
    table, data = b"", b""
    for token, value in options:
        table += bytes([token]) + struct.pack(">HH", offset + len(data), len(value))
        data += value
    payload = table + b"\xff" + data
    return struct.pack(">BBHHBB", 0x12, 0x01, 8 + len(payload), 0, 0, 0) + payload


def _tds_len(buf: bytes) -> Optional[int]:
    return int.from_bytes(buf[2:4], "big") if len(buf) >= 4 else None


def _parse_tds_prelogin(data: bytes) -> ProbeResult:
    """Server version and encryption setting from a PRELOGIN response (packet type 0x04)."""
    if len(data) < 9 or data[0] != 0x04:
        return ProbeResult(text=_preview(data), raw=data)
    payload = data[8:]
    opts: Dict[int, bytes] = {}
    i = 0
    while i < len(payload) and payload[i] != 0xFF:
        if i + 5 > len(payload):
            break
        token = payload[i]
        off, length = struct.unpack(">HH", payload[i + 1:i + 5])
        opts[token] = payload[off:off + length]
        i += 5
    version = ""
    v = opts.get(0x00, b"")
    if len(v) >= 4:
        major, minor, build = v[0], v[1], int.from_bytes(v[2:4], "big")
        version = f"{major}.{minor}.{build}"
    text = "Microsoft SQL Server"
    if version:
        text += f" {version}"
        year = MSSQL_RELEASES.get(int(version.split(".")[0]))
        if year:
            text += f" ({year})"
    enc = opts.get(0x01, b"")
    if enc:
        text += f" encryption={_TDS_ENCRYPTION.get(enc[0], hex(enc[0]))}"
    return ProbeResult(service="MSSQL", text=text, raw=data,
                       fp={"fp_service": "MSSQL", "fp_product": "Microsoft SQL Server", "fp_version": version})


def _handle_mssql(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(_tds_prelogin_request())
    except OSError:
        return ProbeResult()
    return _parse_tds_prelogin(_recv_frame(sock, max(0.5, ctx.timeout), _tds_len))


# ------------------------
# LDAP (RFC 4511): anonymous root DSE read
# ------------------------

def _ber(tag: int, value: bytes) -> bytes:
    """Encode one BER TLV with a definite length."""
    n = len(value)
    if n < 0x80:
        return bytes([tag, n]) + value
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + value


_LDAP_ROOTDSE_ATTRS = ("defaultNamingContext", "dnsHostName", "vendorName", "vendorVersion",
                       "domainControllerFunctionality", "supportedLDAPVersion", "namingContexts", "objectClass")
# UnbindRequest, message 2: ends the session politely after the read
_LDAP_UNBIND = b"\x30\x05\x02\x01\x02\x42\x00"


def _ldap_rootdse_request() -> bytes:
    """SearchRequest: base "", scope base, filter (objectClass=*), no bind before it."""
    attrs = _ber(0x30, b"".join(_ber(0x04, a.encode()) for a in _LDAP_ROOTDSE_ATTRS))
    search = (_ber(0x04, b"") + _ber(0x0A, b"\x00") + _ber(0x0A, b"\x00")
              + _ber(0x02, b"\x00") + _ber(0x02, b"\x00") + _ber(0x01, b"\x00")
              + _ber(0x87, b"objectClass") + attrs)
    return _ber(0x30, _ber(0x02, b"\x01") + _ber(0x63, search))


def _ldap_messages(buf: bytes) -> List[Tuple[int, bytes]]:
    """Split complete LDAPMessages into (protocolOp tag, protocolOp value)."""
    out = []
    pos = 0
    while pos < len(buf):
        try:
            tag, s, e = _der_read(buf, pos)
            if tag != 0x30:
                break
            _, _, id_end = _der_read(buf, s)             # messageID
            op_tag, op_s, op_e = _der_read(buf, id_end)
        except (IndexError, ValueError):
            break
        out.append((op_tag, buf[op_s:op_e]))
        pos = e
    return out


def _ldap_done_len(buf: bytes) -> Optional[int]:
    """Frame ends after SearchResultDone ([APPLICATION 5])."""
    pos = 0
    while pos < len(buf):
        try:
            tag, s, e = _der_read(buf, pos)
            _, _, id_end = _der_read(buf, s)
            op_tag = buf[id_end]
        except (IndexError, ValueError):
            return None
        if op_tag == 0x65:
            return e
        pos = e
    return None


def _ldap_attrs(entry: bytes) -> Dict[str, List[str]]:
    """Attributes of a SearchResultEntry value: objectName, then SEQUENCE OF (type, SET OF values)."""
    attrs: Dict[str, List[str]] = {}
    _, _, pos = _der_read(entry, 0)                      # objectName
    _, list_s, list_e = _der_read(entry, pos)
    p = list_s
    while p < list_e:
        _, a_s, a_e = _der_read(entry, p)
        p = a_e
        _, t_s, t_e = _der_read(entry, a_s)
        name = entry[t_s:t_e].decode("latin-1")
        _, v_s, v_e = _der_read(entry, t_e)
        vals, q = [], v_s
        while q < v_e:
            _, x_s, x_e = _der_read(entry, q)
            vals.append(entry[x_s:x_e].decode("utf-8", errors="replace"))
            q = x_e
        attrs[name] = vals
    return attrs


def _dn_to_domain(dn: str) -> str:
    parts = [p.split("=", 1)[1] for p in dn.split(",") if p.strip().lower().startswith("dc=")]
    return ".".join(x.strip() for x in parts)


def _parse_ldap_rootdse(data: bytes) -> ProbeResult:
    msgs = _ldap_messages(data)
    if not msgs or msgs[0][0] not in (0x64, 0x65):
        return ProbeResult(text=_preview(data), raw=data)
    attrs: Dict[str, List[str]] = {}
    for op, value in msgs:
        if op == 0x64:
            try:
                attrs = _ldap_attrs(value)
            except (IndexError, ValueError):
                attrs = {}
            break
    if not attrs:
        return ProbeResult(service="LDAP", text="LDAP (rootDSE not readable)", raw=data,
                           fp={"fp_service": "LDAP", "fp_product": "LDAP", "fp_version": ""})
    first = lambda k: (attrs.get(k) or [""])[0]
    # Active Directory names its domain in defaultNamingContext, other servers list their suffix in namingContexts.
    domain = _dn_to_domain(first("defaultNamingContext") or first("namingContexts"))
    if "domainControllerFunctionality" in attrs:
        product, version = "Active Directory", ""
        text = "LDAP Active Directory"
        if domain:
            text += f" domain={domain}"
        if first("dnsHostName"):
            text += f" host={first('dnsHostName')}"
    elif first("vendorName"):
        product, version = first("vendorName"), first("vendorVersion")
        text = f"LDAP {product}" + (f" {version}" if version else "")
    elif any(c.lower() == "openldaprootdse" for c in attrs.get("objectClass", [])):
        product, version = "OpenLDAP", ""
        text = "LDAP OpenLDAP" + (f" domain={domain}" if domain else "")
    else:
        product, version = "LDAP", ""
        text = f"LDAP domain={domain}" if domain else "LDAP"
    return ProbeResult(service="LDAP", text=text, raw=data,
                       fp={"fp_service": "LDAP", "fp_product": product, "fp_version": version})


def _handle_ldap(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(_ldap_rootdse_request())
    except OSError:
        return ProbeResult()
    data = _recv_frame(sock, max(0.5, ctx.timeout), _ldap_done_len)
    res = _parse_ldap_rootdse(data)
    if res.service:
        try:
            sock.sendall(_LDAP_UNBIND)
        except OSError:
            pass
    return res


# ------------------------
# Oracle TNS listener
# ------------------------

_TNS_CONNECT_DATA = b"(CONNECT_DATA=(COMMAND=version))"
_TNS_DATA_OFFSET = 58


def _tns_connect_request() -> bytes:
    """TNS CONNECT asking the listener for its version. No service name, no login."""
    total = _TNS_DATA_OFFSET + len(_TNS_CONNECT_DATA)
    header = struct.pack(">HHBBH", total, 0, 0x01, 0, 0)
    body = struct.pack(">HHHHHHHHHHIBB", 0x0136, 0x012C, 0, 0x0800, 0x7FFF, 0x7F08, 0, 0x0100,
                       len(_TNS_CONNECT_DATA), _TNS_DATA_OFFSET, 0, 0x41, 0x41)
    pad = _TNS_DATA_OFFSET - len(header) - len(body)
    return header + body + b"\x00" * pad + _TNS_CONNECT_DATA


def _tns_len(buf: bytes) -> Optional[int]:
    return int.from_bytes(buf[:2], "big") if len(buf) >= 2 else None


def oracle_vsnnum(n: int) -> str:
    """VSNNUM from a listener reply: hex digits AABCCDEE give AA.B.CC.D.EE in decimal."""
    h = f"{n:08x}"
    return ".".join(str(int(x, 16)) for x in (h[0:2], h[2], h[3:5], h[5], h[6:8]))


def _parse_tns_reply(data: bytes) -> ProbeResult:
    """ACCEPT (2), REFUSE (4) or REDIRECT (5) all mean a TNS listener answered."""
    if len(data) < 8 or data[4] not in (0x02, 0x04, 0x05) or int.from_bytes(data[:2], "big") < 8:
        return ProbeResult(text=_preview(data), raw=data)
    text_part = data[8:].decode("latin-1")
    complete = len(data) >= int.from_bytes(data[:2], "big")
    version = ""
    m = re.search(r"VSNNUM=(\d+)\)", text_part)
    if m:
        try:
            version = oracle_vsnnum(int(m.group(1)))
        except ValueError:
            version = ""
    else:
        m = re.search(r"Version\s+(\d+(?:\.\d+){1,4})", text_part)
        if m and complete:
            version = m.group(1)
    text = "Oracle TNS listener" + (f" {version}" if version else "")
    return ProbeResult(service="Oracle", text=text, raw=data,
                       fp={"fp_service": "Oracle TNS", "fp_product": "Oracle TNS listener", "fp_version": version})


def _handle_oracle(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(_tns_connect_request())
    except OSError:
        return ProbeResult()
    return _parse_tns_reply(_recv_frame(sock, max(0.5, ctx.timeout), _tns_len))


# ------------------------
# DNS over TCP: CHAOS TXT version.bind
# ------------------------

_DNS_VERSION_ID = 0x4253
_DNS_PRODUCTS = (("dnsmasq", "dnsmasq"), ("unbound", "Unbound"), ("powerdns", "PowerDNS"),
                 ("microsoft", "Microsoft DNS"))


def _dns_version_query() -> bytes:
    """version.bind TXT in class CHAOS, with the 2-byte TCP length prefix."""
    msg = (struct.pack(">HHHHHH", _DNS_VERSION_ID, 0x0000, 1, 0, 0, 0)
           + b"\x07version\x04bind\x00" + struct.pack(">HH", 16, 3))
    return struct.pack(">H", len(msg)) + msg


def _dns_tcp_len(buf: bytes) -> Optional[int]:
    return 2 + int.from_bytes(buf[:2], "big") if len(buf) >= 2 else None


def _dns_skip_name(msg: bytes, pos: int) -> int:
    """Position after a (possibly compressed) domain name."""
    while True:
        n = msg[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + n


def _parse_dns_version_reply(data: bytes) -> ProbeResult:
    msg = data[2:]
    if len(msg) < 12:
        return ProbeResult(text=_preview(data), raw=data)
    qid, flags, qd, an = struct.unpack(">HHHH", msg[:8])
    if qid != _DNS_VERSION_ID or not flags & 0x8000:
        return ProbeResult(text=_preview(data), raw=data)
    hidden = ProbeResult(service="DNS", text="DNS (version hidden)", raw=data,
                         fp={"fp_service": "DNS", "fp_product": "", "fp_version": ""})
    if flags & 0x000F or an == 0:
        return hidden
    try:
        pos = 12
        for _ in range(qd):
            pos = _dns_skip_name(msg, pos) + 4
        pos = _dns_skip_name(msg, pos)
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
        rdata = msg[pos + 10:pos + 10 + rdlen]
        if rtype != 16 or len(rdata) < rdlen:
            return hidden
        parts, i = [], 0
        while i < len(rdata):
            ln = rdata[i]
            parts.append(rdata[i + 1:i + 1 + ln])
            i += 1 + ln
        txt = b"".join(parts).decode("latin-1").strip()
    except (IndexError, struct.error):
        return hidden
    if not txt:
        return hidden
    lower = txt.lower()
    product = next((name for key, name in _DNS_PRODUCTS if key in lower), "")
    if product:
        m = re.search(r"(\d+(?:\.\d+)+\S*)", txt)
        version = m.group(1) if m else ""
    elif txt[0].isdigit():
        product, version = "BIND", txt
    else:
        product, version = txt, ""
    text = f"DNS {product} {version}" if version else f"DNS {txt}"
    return ProbeResult(service="DNS", text=text, raw=data,
                       fp={"fp_service": "DNS", "fp_product": product, "fp_version": version})


def _handle_dns_tcp(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(_dns_version_query())
    except OSError:
        return ProbeResult()
    return _parse_dns_version_reply(_recv_frame(sock, max(0.5, ctx.timeout), _dns_tcp_len))


# ------------------------
# NFS: ONC RPC NULL call (RFC 5531)
# ------------------------

_RPC_XID = 0x42530001
_NFS_PROGRAM = 100003


def _rpc_null_call() -> bytes:
    """NULL procedure of NFS v3 with AUTH_NULL. It does nothing on the server."""
    body = struct.pack(">IIIIII", _RPC_XID, 0, 2, _NFS_PROGRAM, 3, 0) + b"\x00" * 16
    return struct.pack(">I", 0x80000000 | len(body)) + body


def _rpc_len(buf: bytes) -> Optional[int]:
    return 4 + (int.from_bytes(buf[:4], "big") & 0x7FFFFFFF) if len(buf) >= 4 else None


def _parse_rpc_reply(data: bytes) -> ProbeResult:
    body = data[4:]
    if len(body) < 12:
        return ProbeResult(text=_preview(data), raw=data)
    xid, mtype, reply_stat = struct.unpack(">III", body[:12])
    if xid != _RPC_XID or mtype != 1:
        return ProbeResult(text=_preview(data), raw=data)
    if reply_stat != 0:
        return ProbeResult(service="RPC", text="RPC (call denied)", raw=data)
    if len(body) < 24:
        return ProbeResult(service="RPC", text="RPC", raw=data)
    verf_len = struct.unpack(">I", body[16:20])[0]
    pos = 20 + ((verf_len + 3) & ~3)
    if len(body) < pos + 4:
        return ProbeResult(service="RPC", text="RPC", raw=data)
    accept_stat = struct.unpack(">I", body[pos:pos + 4])[0]
    if accept_stat == 0:
        return ProbeResult(service="NFS", text="NFS (RPC accepted, v3)", raw=data,
                           fp={"fp_service": "NFS 3", "fp_product": "NFS", "fp_version": "3"})
    if accept_stat == 2:
        text = "NFS (v3 not supported)"
        if len(body) >= pos + 12:
            low, high = struct.unpack(">II", body[pos + 4:pos + 12])
            text = f"NFS (v3 not supported, versions {low}-{high})"
        return ProbeResult(service="NFS", text=text, raw=data,
                           fp={"fp_service": "NFS", "fp_product": "NFS", "fp_version": ""})
    if accept_stat == 1:
        return ProbeResult(service="RPC", text="RPC (NFS not registered)", raw=data)
    return ProbeResult(service="RPC", text="RPC", raw=data)


def _handle_nfs(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(_rpc_null_call())
    except OSError:
        return ProbeResult()
    return _parse_rpc_reply(_recv_frame(sock, max(0.5, ctx.timeout), _rpc_len))


# ------------------------
# Memcached and RTSP
# ------------------------

def _parse_memcached(raw: bytes) -> ProbeResult:
    m = re.match(rb"VERSION (\d[\w.\-]*)", raw)
    if not m:
        return ProbeResult(text=_preview(raw), raw=raw)
    version = m.group(1).decode("latin-1")
    return ProbeResult(service="Memcached", text=f"Memcached {version}", raw=raw,
                       fp={"fp_service": "Memcached", "fp_product": "Memcached", "fp_version": version})


def _handle_memcached(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(b"version\r\n")
    except OSError:
        return ProbeResult()
    return _parse_memcached(_recv_select_wait(sock, max(0.5, ctx.timeout)))


def _rtsp_options_payload(ctx: ProbeCtx) -> bytes:
    return (f"OPTIONS rtsp://{ctx.host_header}:554/ RTSP/1.0\r\nCSeq: 1\r\n"
            f"User-Agent: barescan/1.0\r\n\r\n").encode()


def _parse_rtsp(raw: bytes) -> ProbeResult:
    if not raw.startswith(b"RTSP/1.0"):
        return ProbeResult(text=_preview(raw), raw=raw)
    head = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)[0].decode("latin-1")
    server = ""
    for line in head.splitlines()[1:]:
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "server":
            server = value.strip()
            break
    product, version = server, ""
    # "Dahua Rtsp Server/3.0" keeps its spaces before the slash, "GStreamer RTSP server 1.22.0" has no slash.
    m = re.match(r"^([^/(]+?)/v?(\d[\w.\-]*)", server)
    if m and (not m.group(1).strip() or re.search(r"(?:^|\s)v?\d", m.group(1))):
        m = None    # a version already stands before the slash, as in "GStreamer RTSP server 1.22.0 libfoo/2.0"
    m = m or re.match(r"^([^/\s]+)[/ ](?:.*?\s)??v?(\d[\w.\-]*)", server)
    if m:
        product, version = m.group(1).strip(), m.group(2)
    text = " ".join(x for x in ("RTSP", product, version) if x)
    return ProbeResult(service="RTSP", text=text, raw=raw,
                       fp={"fp_service": "RTSP", "fp_product": product, "fp_version": version})


def _handle_rtsp(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(_rtsp_options_payload(ctx))
    except OSError:
        return ProbeResult()
    return _parse_rtsp(_recv_select_wait(sock, max(0.5, ctx.timeout)))


# ------------------------
# AMQP 0-9-1
# ------------------------

_AMQP_HEADER = b"AMQP\x00\x00\x09\x01"
_AMQP_FIXED = {"t": 1, "b": 1, "B": 1, "s": 2, "u": 2, "I": 4, "i": 4, "f": 4,
               "l": 8, "L": 8, "d": 8, "T": 8, "D": 5, "V": 0}


def _amqp_frame_len(buf: bytes) -> Optional[int]:
    if buf.startswith(b"AMQP"):
        return 8
    return 7 + struct.unpack(">I", buf[3:7])[0] + 1 if len(buf) >= 7 else None


def _amqp_strings(table: bytes) -> Dict[str, str]:
    """
    Read the long-string fields of an AMQP field table. Parsing stops at the first
    type whose size is unknown, but keeps whatever it has already read.
    """
    out: Dict[str, str] = {}
    pos = 0
    try:
        while pos < len(table):
            n = table[pos]
            name = table[pos + 1:pos + 1 + n].decode("latin-1")
            pos += 1 + n
            kind = chr(table[pos])
            pos += 1
            if kind in "SFAx":
                ln = struct.unpack(">I", table[pos:pos + 4])[0]
                value = table[pos + 4:pos + 4 + ln]
                if len(value) < ln:
                    break
                if kind == "S":
                    out[name] = value.decode("utf-8", "replace")
                pos += 4 + ln
            elif kind in _AMQP_FIXED:
                pos += _AMQP_FIXED[kind]
            else:
                break
    except (IndexError, struct.error):
        pass
    return out


def _parse_amqp(raw: bytes) -> ProbeResult:
    empty = {"fp_service": "AMQP", "fp_product": "", "fp_version": ""}
    if raw.startswith(b"AMQP") and len(raw) >= 8:
        # An AMQP 1.0 broker answers with its own header, protocol 0 (plain), 2 (TLS) or 3 (SASL).
        if raw[4] in (0, 2, 3) and raw[5:8] == b"\x01\x00\x00":
            return ProbeResult(service="AMQP", text="AMQP 1.0 (0-9-1 refused)", raw=raw,
                               fp={"fp_service": "AMQP 1.0", "fp_product": "", "fp_version": ""})
        return ProbeResult(service="AMQP", text="AMQP (version refused)", raw=raw, fp=empty)
    if len(raw) < 11 or raw[0] != 1 or raw[7:11] != b"\x00\x0a\x00\x0a":
        return ProbeResult(text=_preview(raw), raw=raw)
    props: Dict[str, str] = {}
    if len(raw) >= 17:
        ln = struct.unpack(">I", raw[13:17])[0]
        props = _amqp_strings(raw[17:17 + ln])
    product, version = props.get("product", ""), props.get("version", "")
    text = " ".join(x for x in ("AMQP", product, version) if x)
    return ProbeResult(service="AMQP", text=text, raw=raw,
                       fp={"fp_service": "AMQP", "fp_product": product, "fp_version": version})


def _handle_amqp(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(_AMQP_HEADER)
    except OSError:
        return ProbeResult()
    return _parse_amqp(_recv_frame(sock, max(0.5, ctx.timeout), _amqp_frame_len))


# ------------------------
# MongoDB
# ------------------------

_MONGO_REQUEST_ID = 0x42530001
_BSON_FIXED = {0x01: 8, 0x07: 12, 0x08: 1, 0x09: 8, 0x0A: 0, 0x10: 4, 0x11: 8, 0x12: 8, 0x13: 16}


def _bson_doc(pairs: List[Tuple[str, Union[str, int]]]) -> bytes:
    body = b""
    for k, v in pairs:
        key = k.encode() + b"\x00"
        if isinstance(v, int):
            body += b"\x10" + key + struct.pack("<i", v)
        else:
            raw = v.encode() + b"\x00"
            body += b"\x02" + key + struct.pack("<i", len(raw)) + raw
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def _bson_top_strings(doc: bytes) -> Dict[str, str]:
    """
    Collect the top-level string fields of a BSON document and skip everything else.
    Parsing stops at a type it cannot size or at a length that would move backwards.
    """
    out: Dict[str, str] = {}
    pos = 4
    try:
        while pos < len(doc):
            kind = doc[pos]
            if kind == 0:
                break
            end = doc.index(b"\x00", pos + 1)
            name = doc[pos + 1:end].decode("latin-1")
            pos = end + 1
            if kind == 0x02:
                ln = struct.unpack("<i", doc[pos:pos + 4])[0]
                value = doc[pos + 4:pos + 4 + ln]
                if ln < 1 or len(value) < ln:
                    break
                out[name] = value[:-1].decode("utf-8", "replace")
                pos += 4 + ln
            elif kind in (0x03, 0x04, 0x05):
                ln = struct.unpack("<i", doc[pos:pos + 4])[0]
                if ln < (0 if kind == 0x05 else 5):
                    break
                pos += ln + (5 if kind == 0x05 else 0)
            elif kind in _BSON_FIXED:
                pos += _BSON_FIXED[kind]
            else:
                break
    except (IndexError, ValueError, struct.error):
        pass
    return out


def _mongo_request() -> bytes:
    msg = struct.pack("<I", 0) + b"\x00" + _bson_doc([("buildInfo", 1), ("$db", "admin")])
    return struct.pack("<iiii", 16 + len(msg), _MONGO_REQUEST_ID, 0, 2013) + msg


def _mongo_len(buf: bytes) -> Optional[int]:
    return struct.unpack("<i", buf[:4])[0] if len(buf) >= 4 else None


def _parse_mongodb(raw: bytes) -> ProbeResult:
    if len(raw) < 21:
        return ProbeResult(text=_preview(raw), raw=raw)
    _, _, response_to, opcode = struct.unpack("<iiii", raw[:16])
    if response_to != _MONGO_REQUEST_ID or opcode != 2013 or raw[20] != 0:
        return ProbeResult(text=_preview(raw), raw=raw)
    version = _bson_top_strings(raw[21:]).get("version", "")
    text = f"MongoDB {version}" if version else "MongoDB"
    return ProbeResult(service="MongoDB", text=text, raw=raw,
                       fp={"fp_service": "MongoDB", "fp_product": "MongoDB", "fp_version": version})


def _peer_closed(sock: socket.socket) -> bool:
    # A TLS socket cannot peek, and a plain fallback connection would be wrong for it anyway.
    if isinstance(sock, ssl.SSLSocket):
        return False
    try:
        readable, _, _ = select.select([sock], [], [], 0)
        return bool(readable) and sock.recv(1, socket.MSG_PEEK) == b""
    except OSError:
        return True


def _mongo_legacy_request() -> bytes:
    """OP_QUERY with buildinfo on admin.$cmd, the only form servers before 3.6 understand."""
    body = (struct.pack("<i", 0) + b"admin.$cmd\x00" + struct.pack("<ii", 0, -1)
            + _bson_doc([("buildinfo", 1)]))
    return struct.pack("<iiii", 16 + len(body), _MONGO_REQUEST_ID, 0, 2004) + body


def _parse_mongodb_legacy(raw: bytes) -> ProbeResult:
    if len(raw) < 41:
        return ProbeResult(text=_preview(raw), raw=raw)
    _, _, response_to, opcode = struct.unpack("<iiii", raw[:16])
    if response_to != _MONGO_REQUEST_ID or opcode != 1:
        return ProbeResult(text=_preview(raw), raw=raw)
    version = _bson_top_strings(raw[36:]).get("version", "")
    text = f"MongoDB {version}" if version else "MongoDB"
    return ProbeResult(service="MongoDB", text=text, raw=raw,
                       fp={"fp_service": "MongoDB", "fp_product": "MongoDB", "fp_version": version})


def _handle_mongodb(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(_mongo_request())
    except OSError:
        return ProbeResult()
    reply = _recv_frame(sock, max(0.5, ctx.timeout), _mongo_len)
    res = _parse_mongodb(reply)
    # MongoDB before 3.6 does not answer OP_MSG. On its own port the old OP_QUERY form is then
    # tried on one more connection. On other ports, which --deep also probes, that only happens
    # when the server closed the connection, so a port that just stays silent costs nothing extra.
    if res.service or reply or ctx.dial is None or isinstance(sock, ssl.SSLSocket):
        return res
    own_port = ctx.port in _PROBES_BY_NAME["mongodb-buildinfo"].ports
    if not own_port and not _peer_closed(sock):
        return res
    try:
        s2 = ctx.dial()
        s2.sendall(_mongo_legacy_request())
    except OSError:
        return res
    legacy = _parse_mongodb_legacy(_recv_frame(s2, max(0.5, ctx.timeout), _mongo_len))
    return legacy if legacy.service else res


# ------------------------
# JSON APIs over HTTP (Elasticsearch, OpenSearch, Docker)
# ------------------------

def _docker_version_payload(ctx: ProbeCtx) -> bytes:
    return (f"GET /version HTTP/1.0\r\nHost: {ctx.host_header}\r\n"
            f"User-Agent: barescan/1.0\r\nConnection: close\r\n\r\n").encode()


def _complete_json_body(sock: socket.socket, raw: bytes, wait: float) -> bytes:
    """
    Read the rest of a JSON body that the headers announced but that came in a later
    segment. Other bodies are left as they are, so a large web page costs no extra wait.
    """
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return raw
    lower = head.lower()
    m = re.search(rb"\r\ncontent-length:[ \t]*(\d+)", lower)
    if not re.search(rb"\r\ncontent-type:[^\r\n]*json", lower) or not m:
        return raw
    missing = int(m.group(1)) - len(body)
    if missing <= 0 or len(raw) + missing > MAX_BANNER_BYTES:
        return raw
    more = _recv_frame(sock, wait, lambda buf: missing)
    return (raw + more)[:MAX_BANNER_BYTES]


def _http_api(raw: bytes) -> Optional[Tuple[str, str, Dict[str, str]]]:
    """
    Return the service, summary text and fingerprint when the body of an HTTP reply
    comes from Elasticsearch, OpenSearch or Docker, and None for anything else.
    """
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep or not head.startswith(b"HTTP/"):
        return None
    try:
        doc = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    ver = doc.get("version")
    if isinstance(ver, dict) and isinstance(ver.get("number"), str):
        opensearch = ver.get("distribution") == "opensearch"
        if opensearch or doc.get("tagline") == "You Know, for Search":
            product = "OpenSearch" if opensearch else "Elasticsearch"
            number = ver["number"]
            text = f"{product} {number}"
            if isinstance(doc.get("cluster_name"), str):
                text += f" cluster={doc['cluster_name']}"
            return product, text, {"fp_service": product, "fp_product": product, "fp_version": number}
    if isinstance(doc.get("ApiVersion"), str) and isinstance(doc.get("Version"), str):
        number = doc["Version"]
        extra = []
        if doc["ApiVersion"]:
            extra.append(f"API {doc['ApiVersion']}")
        plat = "/".join(x for x in (doc.get("Os"), doc.get("Arch")) if isinstance(x, str) and x)
        if plat:
            extra.append(plat)
        text = f"Docker {number}" + (f" ({', '.join(extra)})" if extra else "")
        return "Docker", text, {"fp_service": "Docker", "fp_product": "Docker", "fp_version": number}
    return None


# ------------------------
# Redis: INFO
# ------------------------

def _redis_bulk_len(buf: bytes) -> Optional[int]:
    """A bulk reply announces its size in the first line, $<n>, error replies are one line."""
    end = buf.find(b"\r\n")
    if end < 0:
        return None
    if buf[:1] == b"$" and buf[1:end].isdigit():
        return end + 2 + int(buf[1:end]) + 2
    return end + 2


def _parse_redis(raw: bytes) -> ProbeResult:
    text = raw[:8192].decode("latin-1")
    fp = {"fp_service": "Redis", "fp_product": "Redis", "fp_version": ""}
    m = re.search(r"\bredis_version:([0-9][\w.\-]*)", text)
    if m:
        product, version = "Redis", m.group(1)
        # Valkey and Dragonfly speak the same protocol and also send a redis_version line.
        for name, key in (("Valkey", "valkey_version"), ("Dragonfly", "dragonfly_version")):
            other = re.search(rf"\b{key}:(?:df-)?v?([0-9][\w.\-]*)", text)
            if other:
                product, version = name, other.group(1)
        fp.update(fp_product=product, fp_version=version)
        mode = re.search(r"\bredis_mode:(\w+)", text)
        summary = f"{product} {version}" + (f" mode={mode.group(1)}" if mode else "")
        return ProbeResult(service="Redis", text=summary, raw=raw, fp=fp)
    if text.startswith("-NOAUTH"):
        return ProbeResult(service="Redis", text="Redis (authentication required)", raw=raw, fp=fp)
    if text.startswith("-DENIED"):
        return ProbeResult(service="Redis", text="Redis (protected mode, remote clients refused)", raw=raw, fp=fp)
    if text.startswith("-NOPERM"):
        return ProbeResult(service="Redis", text="Redis (INFO not allowed for this user)", raw=raw, fp=fp)
    if text.startswith("-LOADING"):
        return ProbeResult(service="Redis", text="Redis (loading its dataset)", raw=raw, fp=fp)
    if text.startswith("-ERR"):
        return ProbeResult(service="Redis", text="Redis", raw=raw, fp=fp)
    # Something else on the port, such as a web server, is still named from its reply.
    return ProbeResult(service=match_banner(raw) if raw else "", text=_preview(raw), raw=raw)


def _handle_redis(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(b"INFO\r\n")
    except OSError:
        return ProbeResult()
    return _parse_redis(_recv_frame(sock, max(0.5, ctx.timeout), _redis_bulk_len))


# ------------------------
# Erlang epmd: NAMES request
# ------------------------
# The Erlang port mapper lists every Erlang node on the host (RabbitMQ, CouchDB, Elixir apps)
# with its distribution port. Reaching those ports is the first step to talking to a node.

def _parse_epmd(raw: bytes) -> ProbeResult:
    """The reply is epmd's own port as four bytes, then one line per registered node."""
    if len(raw) < 4 or raw[:2] != b"\x00\x00":
        return ProbeResult(text=_preview(raw), raw=raw)
    rest = raw[4:].decode("latin-1")
    nodes = re.findall(r"name (\S+) at port (\d+)", rest)
    if rest.strip() and not nodes:
        return ProbeResult(text=_preview(raw), raw=raw)
    text = "epmd " + " ".join(f"{n}={p}" for n, p in nodes) if nodes else "epmd (no nodes registered)"
    return ProbeResult(service="EPMD", text=text, raw=raw,
                       fp={"fp_service": "EPMD", "fp_product": "Erlang epmd", "fp_version": ""})


def _handle_epmd(sock: socket.socket, ctx: ProbeCtx) -> ProbeResult:
    try:
        sock.sendall(b"\x00\x01n")
    except OSError:
        return ProbeResult()
    # epmd closes the connection after the list, so the read ends there or at the timeout.
    return _parse_epmd(_recv_frame(sock, max(0.5, ctx.timeout), lambda buf: None))

# ------------------------
# VNC (RFB): security types
# ------------------------
# After the server's version line the client answers with its own, and the server then lists
# the security types it accepts. "None" means anyone who reaches the port sees the desktop.
# No type is picked, so nothing is authenticated.

_VNC_TYPES = {1: "None", 2: "VncAuth", 5: "RA2", 6: "RA2ne", 16: "Tight", 17: "Ultra", 18: "TLS",
              19: "VeNCrypt", **{n: "Apple" for n in range(30, 36)}}
# These types carry their own list of sub-types, which can also be without a password.
_VNC_WRAPPER_TYPES = {"Tight", "VeNCrypt"}


def _vnc_version(banner: bytes) -> Optional[Tuple[int, int]]:
    m = re.match(rb"RFB (\d{3})\.(\d{3})", banner)
    return (int(m.group(1)), int(m.group(2))) if m else None


def _vnc_security_text(data: bytes, version: Tuple[int, int]) -> str:
    def reason(buf: bytes) -> str:
        n = int.from_bytes(buf[:4], "big") if len(buf) >= 4 else 0
        return "refused: " + _readable(buf[4:4 + min(n, 200)]) if n else "refused"
    try:
        if version < (3, 7):
            if len(data) < 4:
                return ""
            kind = int.from_bytes(data[:4], "big")
            if kind == 0:
                return reason(data[4:])
            names = [_VNC_TYPES.get(kind, str(kind))]
        else:
            if not data:
                return ""
            if data[0] == 0:
                return reason(data[1:])
            names = [_VNC_TYPES.get(t, str(t)) for t in data[1:1 + data[0]]]
            if not names:
                return ""
    except (IndexError, ValueError):
        return ""
    text = "security=" + ",".join(names)
    if "None" in names:
        return text + " (no password)"
    if all(n in _VNC_WRAPPER_TYPES for n in names):
        return text + " (sub-types not checked)"
    return text


def _vnc_security_len(buf: bytes, minor: int) -> Optional[int]:
    """How long the security reply is, so that a reply in several segments is read whole."""
    if minor < 7:
        if len(buf) < 4:
            return None
        if int.from_bytes(buf[:4], "big") != 0:
            return 4
        return 8 + min(int.from_bytes(buf[4:8], "big"), 4096) if len(buf) >= 8 else None
    if not buf:
        return None
    if buf[0] != 0:
        return 1 + buf[0]
    return 5 + min(int.from_bytes(buf[1:5], "big"), 4096) if len(buf) >= 5 else None


def _vnc_details(sock: socket.socket, banner: bytes, ctx: ProbeCtx) -> Optional[ProbeResult]:
    version = _vnc_version(banner)
    # A repeater announces 000.000 and expects something else than a client version.
    if version is None or version[0] == 0:
        return None
    # The client answers with the highest version it knows that the server also speaks.
    minor = 8 if version >= (3, 8) else 7 if version >= (3, 7) else 3
    try:
        sock.sendall(b"RFB 003.%03d\n" % minor)
        data = _recv_frame(sock, max(0.5, ctx.timeout), lambda buf: _vnc_security_len(buf, minor))
    except (OSError, ValueError):
        return None
    shown = f"{version[0]}.{version[1]}"
    detail = _vnc_security_text(data, (3, minor))
    text = f"VNC {shown}" + (f" {detail}" if detail else "")
    return ProbeResult(service="VNC", probe="null", text=text, raw=(banner + data)[:MAX_BANNER_BYTES],
                       fp={"fp_service": "VNC", "fp_product": "VNC", "fp_version": shown})

# When another probe's reply already names a service, as when Redis answers an HTTP request
# with -ERR or MongoDB with its plain text note, this probe then asks the question that gives
# the version.
_FOLLOW_UP_PROBES = {"Redis": "redis-info", "MongoDB": "mongodb-buildinfo"}

PROBES: List[Probe] = [
    Probe("null", None, (), match_banner),
    Probe("http-get", _http_get_payload, (80, 8000, 8080, 8888, 443, 8443, 9200), match_banner),
    Probe("smtp-ehlo", b"EHLO scanner.example\r\n", (25, 587), match_banner),
    Probe("ftp-crlf", b"\r\n", (21,), match_banner),
    Probe("pop3-quit", b"QUIT\r\n", (110, 995), match_banner),
    Probe("imap-capability", b"A001 CAPABILITY\r\n", (143, 993), match_banner),
    Probe("redis-info", None, (6379,), match_banner, handler=_handle_redis),
    Probe("vnc-version", b"RFB 003.003\n", (5900,), match_banner, rare=True),
    Probe("sip-options", _sip_options_payload, (5060,), match_banner, rare=True),
    Probe("postgres-ssl", None, (5432,), _match_postgres, rare=True, handler=_handle_postgres),
    Probe("rdp-x224", None, (3389,), match_banner, rare=True, handler=_handle_rdp),
    Probe("mysql-wait", None, (3306,), match_banner, handler=_handle_mysql),
    Probe("smb-negotiate", None, (445,), match_banner, handler=_handle_smb),
    Probe("netbios-smb", None, (139,), match_banner, handler=_handle_netbios_smb),
    Probe("mssql-prelogin", None, (1433,), match_banner, handler=_handle_mssql),
    Probe("ldap-rootdse", None, (389,), match_banner, handler=_handle_ldap),
    Probe("oracle-tns", None, (1521,), match_banner, handler=_handle_oracle),
    Probe("dns-version", None, (53,), match_banner, handler=_handle_dns_tcp),
    Probe("nfs-null", None, (2049,), match_banner, handler=_handle_nfs),
    Probe("memcached-version", None, (11211,), match_banner, handler=_handle_memcached),
    Probe("rtsp-options", None, (554,), match_banner, handler=_handle_rtsp),
    Probe("amqp-header", None, (5672,), match_banner, handler=_handle_amqp),
    Probe("mongodb-buildinfo", None, (27017,), match_banner, handler=_handle_mongodb),
    Probe("docker-version", _docker_version_payload, (2375,), match_banner),
    Probe("epmd-names", None, (4369,), match_banner, handler=_handle_epmd),
]

_PROBES_BY_NAME: Dict[str, Probe] = {p.name: p for p in PROBES}

# TLS-first ports and the probe to run inside the TLS session
TLS_PORTS: Dict[int, str] = {443: "http-get", 8443: "http-get", 993: "imap-capability", 995: "pop3-quit",
                             636: "ldap-rootdse"}

_TLS_NAMES = {"HTTP": "HTTPS", "IMAP": "IMAPS", "POP3": "POP3S", "SMTP": "SMTPS", "LDAP": "LDAPS"}


def tls_service_name(inner: str) -> str:
    """Name of a service found inside TLS: HTTP gives HTTPS, nothing gives TLS."""
    if not inner:
        return "TLS"
    return _TLS_NAMES.get(inner, f"{inner}/TLS")


def priority_probe(port: int) -> Probe:
    """The probe sent first on this port. Unknown ports get an HTTP GET."""
    for p in PROBES[1:]:
        if port in p.ports:
            return p
    return _PROBES_BY_NAME["http-get"]


# Probes that add detail even after the banner already named the service
_DETAIL_PROBES = ("smtp-ehlo", "imap-capability")


def _preview(raw: bytes) -> str:
    return raw.decode("latin-1").strip()


# Replies that TLS servers give to a plaintext client
_TLS_COMPLAINTS = (
    b"plain http request was sent to https port",      # nginx
    b"http request to an https server",                # Go net/http
    b"speaking plain http to an ssl-enabled server",   # Apache
)


def _hints_tls(raw: bytes) -> bool:
    """True if a plaintext reply says the server actually expects TLS."""
    if not raw:
        return False
    if raw[0] == 0x15 and raw[1:2] == b"\x03":   # TLS alert record
        return True
    lower = raw[:4096].lower()
    return any(c in lower for c in _TLS_COMPLAINTS)


def _exchange(sock: socket.socket, probe: Probe, ctx: ProbeCtx, wait: float) -> bytes:
    """Send a probe's payload (if any) and collect the reply."""
    payload = probe.payload(ctx) if callable(probe.payload) else probe.payload
    if payload:
        try:
            sock.sendall(payload)
        except OSError:
            return b""
    try:
        return _recv_select_wait(sock, wait)
    except (OSError, ValueError):
        return b""


# A web server always answers a GET, but a site that builds its front page on every request can
# take longer than the scan timeout. On the ports where HTTP is expected the wait is therefore
# three times the timeout, capped at a few seconds. Elsewhere the short wait stays, so that a
# network that accepts every connection does not slow the whole scan down.
SLOW_REPLY_PROBES = ("http-get", "docker-version")
SLOW_REPLY_CAP = 3.0


def _reply_wait(probe: Probe, port: Optional[int], ctx: ProbeCtx) -> float:
    base = max(0.5, ctx.timeout)
    if probe.name in SLOW_REPLY_PROBES and port in probe.ports:
        return max(base, min(3 * ctx.timeout, SLOW_REPLY_CAP))
    return base


def _run_one(sock: socket.socket, probe: Probe, ctx: ProbeCtx, port: Optional[int] = None) -> ProbeResult:
    """Run one probe on a socket and return what it found (service may be empty)."""
    if probe.handler is not None:
        r = probe.handler(sock, ctx)
        r.probe = r.probe or probe.name
        return r
    raw = _exchange(sock, probe, ctx, _reply_wait(probe, port, ctx))
    service = probe.match(raw) if raw else ""
    if service == "HTTP":
        raw = _complete_json_body(sock, raw, max(0.5, ctx.timeout))
        api = _http_api(raw)
        if api:
            return ProbeResult(service=api[0], probe=probe.name, text=api[1], raw=raw, fp=api[2])
    return ProbeResult(service=service, probe=probe.name, text=_preview(raw), raw=raw)


def _tls_session(sock: socket.socket, ctx: ProbeCtx, inner: Probe, res: ProbeResult,
                 keep: List[socket.socket], port: Optional[int] = None) -> bool:
    """
    Try TLS on sock. On success fill res (service, tls, text, raw) and return True.
    The wrapped socket is appended to keep so the caller closes it.
    """
    try:
        sock.settimeout(min(ctx.timeout + 1.5, 5.0))
        ss = _scanner_tls_context().wrap_socket(sock, server_hostname=_tls_server_name(ctx.host_header))
    except (OSError, ValueError):
        return False
    keep.append(ss)
    try:
        ss.settimeout(min(max(ctx.timeout, 0.5), 10.0))
    except OSError:
        pass
    line, cert, der = _tls_peer_summary(ss)
    tls_info: Dict[str, Any] = dict(cert)
    try:
        tls_info["version"] = ss.version()
    except Exception:
        pass
    res.tls = tls_info

    name = "null"
    try:
        raw = _recv_select_wait(ss, min(ctx.timeout, 0.5))
    except (OSError, ValueError):
        raw = b""
    if not raw and inner.handler is not None:
        # binary protocols (LDAP inside LDAPS ...) run their own exchange
        try:
            r = inner.handler(ss, ctx)
        except (OSError, ValueError):
            r = ProbeResult()
        if r.service:
            res.raw, res.text, res.fp, res.extra = r.raw, r.text, r.fp, r.extra
            res.service, res.probe = tls_service_name(r.service), f"tls+{inner.name}"
            return True
        raw = r.raw
        name = inner.name
    elif not raw:
        raw = _exchange(ss, inner, ctx, _reply_wait(inner, port, ctx))
        if inner.match(raw) == "HTTP":
            raw = _complete_json_body(ss, raw, max(0.5, ctx.timeout))
        name = inner.name
    if raw:
        res.raw, res.text = raw, _preview(raw)
        res.service = tls_service_name(inner.match(raw) or match_banner(raw))
        res.probe = f"tls+{name}"
        api = _http_api(raw) if res.service == "HTTPS" else None
        if api:
            res.service, res.text, res.fp = tls_service_name(api[0]), api[1], api[2]
    else:
        # The handshake itself is the server's answer, so the port is not silent
        res.raw, res.text = der, f"TLS {line}" if line else "TLS"
        res.service, res.probe = "TLS", "tls"
    return True


def run_probes(port: int, ctx: ProbeCtx, first_sock: socket.socket,
               dial: Callable[[], socket.socket], deep: bool = False,
               deep_gate: Optional[Callable[[], bool]] = None,
               deep_wait: Optional[float] = None) -> ProbeResult:
    """Identify the service on an open TCP port (see _run_probes)."""
    res = _run_probes(port, ctx, first_sock, dial, deep, deep_gate, deep_wait)
    if not res.service:
        # probe names the probe that identified the service, so nothing here
        res.probe = ""
    return res


def _run_probes(port: int, ctx: ProbeCtx, first_sock: socket.socket,
                dial: Callable[[], socket.socket], deep: bool = False,
                deep_gate: Optional[Callable[[], bool]] = None,
                deep_wait: Optional[float] = None) -> ProbeResult:
    """
    Identify the service on an open TCP port.

    1. Known TLS port: TLS on first_sock. If the handshake fails, continue in
       plain text on one new connection and skip step 4.
    2. Wait for the server to speak (SSH, FTP, SMTP, MySQL ... talk first).
    3. Send the port's priority probe on the same socket (HTTP GET on unknown ports).
    4. Nothing at all came back: try TLS on a new connection.
    5. With deep=True, try every remaining probe, one connection each. A port that
       sent nothing at all asks deep_gate first and skips this step if it says no,
       and waits at most deep_wait per probe (None keeps the full timeout).

    Default mode uses at most 3 connections. first_sock belongs to the caller,
    every socket dialled here is closed here.
    """
    res = ProbeResult(connections=1)
    opened: List[socket.socket] = []
    tried = set()

    def new_conn() -> socket.socket:
        s = dial()
        opened.append(s)
        res.connections += 1
        return s

    ctx = dataclasses.replace(ctx, dial=new_conn, port=port)

    def follow_up(r: ProbeResult, pctx: ProbeCtx) -> ProbeResult:
        follow = _FOLLOW_UP_PROBES.get(r.service)
        if not follow or follow in tried or r.fp:
            return r
        tried.add(follow)
        try:
            r2 = _run_one(new_conn(), _PROBES_BY_NAME[follow], pctx)
        except (OSError, ValueError):
            return r
        return r2 if r2.service == r.service and r2.fp else r
    try:
        sock = first_sock
        skip_tls = False
        if port in TLS_PORTS:
            if _tls_session(first_sock, ctx, _PROBES_BY_NAME[TLS_PORTS[port]], res, opened, port):
                return res
            skip_tls = True
            try:
                sock = new_conn()
            except OSError:
                return res

        # 2. wait
        tried.add("null")
        try:
            raw = _recv_select_wait(sock, min(ctx.timeout, 0.5))
        except (OSError, ValueError):
            raw = b""
        prio = priority_probe(port)
        if raw:
            res.raw, res.text, res.service, res.probe = raw, _preview(raw), match_banner(raw), "null"
            if res.service == "VNC":
                vnc = _vnc_details(sock, raw, ctx)
                if vnc is not None:
                    res.text, res.raw, res.fp = vnc.text, vnc.raw, vnc.fp
                return res
            if res.service and prio.name not in _DETAIL_PROBES:
                return res

        # 3. priority probe on the same connection
        tried.add(prio.name)
        r = _run_one(sock, prio, ctx, port)
        if r.service:
            r = follow_up(r, ctx)
        if r.raw:
            if res.raw:
                # banner plus the probe's reply, e.g. SMTP greeting then EHLO capabilities
                res.raw = (res.raw + r.raw)[:MAX_BANNER_BYTES]
                res.text = _preview(res.raw)
                if not res.service:
                    res.service, res.probe = r.service, r.probe
                elif prio.name == "smtp-ehlo" and r.raw.startswith(b"250"):
                    # A bare "220 host ready" greeting reads as FTP, but only an
                    # SMTP server answers EHLO with 250
                    res.service = "SMTP"
            else:
                res.service, res.probe, res.text, res.raw = r.service, r.probe, r.text, r.raw
            if r.tls:
                res.tls = r.tls
            if r.fp and res.service == r.service:
                res.fp = r.fp
            if r.extra and res.service == r.service:
                res.extra = r.extra
        tls_hint = _hints_tls(res.raw)
        if res.service and not tls_hint:
            return res

        # 4. TLS on a new connection. Also when the plaintext reply was a TLS
        # server complaining about plaintext (alert record or "use HTTPS" page).
        if (not res.raw or tls_hint) and not skip_tls:
            tried.add("tls")
            try:
                s = new_conn()
            except OSError:
                s = None
            if s is not None and _tls_session(s, ctx, prio, res, opened, port):
                return res
            if res.service:
                return res

        # 5. deep: the rest of the table, one connection per probe
        if deep and not res.raw and deep_gate is not None and not deep_gate():
            res.deep_skipped = True
            return res
        if deep:
            dctx = ctx
            if deep_wait is not None and not res.raw:
                dctx = dataclasses.replace(ctx, timeout=min(ctx.timeout, deep_wait))
            for p in PROBES:
                if p.name in tried:
                    continue
                try:
                    s = new_conn()
                except OSError:
                    break
                try:
                    r = _run_one(s, p, dctx)
                except (OSError, ValueError):
                    continue
                if r.service:
                    r = follow_up(r, dctx)
                    res.service, res.probe, res.text, res.raw = r.service, r.probe, r.text, r.raw
                    res.tls, res.fp, res.extra = r.tls or res.tls, r.fp, r.extra
                    return res
        return res
    finally:
        for s in opened:
            try:
                s.close()
            except OSError:
                pass


def tcp_probe(ip: str, port: int, timeout: float, host_header: Optional[str] = None,
              existing_sock: Optional[socket.socket] = None, deep: bool = False,
              deep_gate: Optional[Callable[[], bool]] = None,
              deep_wait: Optional[float] = None) -> ProbeResult:
    """
    Run the probe pipeline against ip:port. If existing_sock is given it is used
    as the first connection and stays open (the caller owns it). Otherwise a
    connection is opened here and closed afterwards.
    """
    ctx = ProbeCtx(host_header=host_header or ip, timeout=timeout)
    sock_timeout = min(max(timeout, 0.1), 10.0)

    def dial() -> socket.socket:
        return socket.create_connection((ip, port), sock_timeout)

    owns = existing_sock is None
    try:
        first = existing_sock if existing_sock is not None else dial()
    except OSError:
        return ProbeResult()
    try:
        try:
            first.settimeout(sock_timeout)
        except OSError:
            pass
        return run_probes(port, ctx, first, dial, deep=deep, deep_gate=deep_gate, deep_wait=deep_wait)
    except Exception:
        return ProbeResult()
    finally:
        if owns:
            try:
                first.close()
            except OSError:
                pass


def tcp_probe_banner(ip: str, port: int, timeout: float, host_header: Optional[str] = None,
                     existing_sock: Optional[socket.socket] = None, deep: bool = False) -> Tuple[str, bytes]:
    """Text preview and raw bytes from tcp_probe, for callers that need only those."""
    r = tcp_probe(ip, port, timeout, host_header, existing_sock, deep)
    return (r.text[:4000], r.raw)

# ------------------------
# Fingerprinting helpers & improved logic
# ------------------------
def fingerprint_banner(port: int, banner_text: str, raw_bytes: Optional[bytes] = None,
                       service_hint: str = "") -> Optional[Dict[str, Any]]:
    """
    Return fingerprint dict:
      {
        'fp_service': "HTTP 1.1" or "SSH 2.0",
        'fp_product': "OpenSSH",
        'fp_version': "8.4p1 (Debian-5+deb11u5)" or "6.6.1p1 (Ubuntu-2ubuntu2.13)"
      }
    or None when nothing confidently detected.

    Important: fp_version preserves the raw parenthetical distro token if present (so user sees original packaging/revision).
    Meanwhile, os guessing logic elsewhere will use debNN/Ubuntu-X.Y extraction to map to distro versions.
    """
    if not banner_text:
        return None
    b = banner_text
    lower = b.lower()

    # find proto versions
    proto_ver = None
    if re.search(r"(?m)^HTTP/([0-9\.]+)", b, flags=re.I):
        m = re.search(r"(?m)^HTTP/([0-9\.]+)", b, flags=re.I)
        proto_ver = m.group(1)
    if re.search(r"(?m)^SSH-([0-9\.]+)-", b, flags=re.I):
        m = re.search(r"(?m)^SSH-([0-9\.]+)-", b, flags=re.I)
        proto_ver = m.group(1)

    # 1) Server header preferred for HTTP-like products
    m_srv = re.search(r"(?m)^Server:\s*([^\r\n]+)", b, flags=re.I)
    if m_srv:
        server_hdr = m_srv.group(1).strip()
        # extract parenthetical distro if any (preserve raw)
        mm_paren = re.search(r"\(([^)]+)\)", server_hdr)
        distro_raw = mm_paren.group(1).strip() if mm_paren else ""

        # try product patterns against server header
        for pat, canon, g in PRODUCT_PATTERNS:
            m = pat.search(server_hdr)
            if m:
                ver = ""
                try:
                    if g is not None and m.group(g):
                        ver = m.group(g).strip()
                except Exception:
                    ver = ""
                # "?" only when version group exists but couldn't be captured.
                # If g is None the product genuinely has no version (e.g. Cloudflare).
                ver = ver or ("?" if g is not None else "")
                # build fp_version with packaging/distrib token if present
                display_paren = ""
                if distro_raw:
                    display_paren = distro_raw  # preserve full raw token for display
                fp_version = ver
                if display_paren:
                    fp_version = f"{ver} ({display_paren})"
                # fp_service: HTTP + proto_ver if known
                fp_service = f"HTTP {proto_ver}" if proto_ver else "HTTP"
                return {"fp_service": fp_service, "fp_product": canon, "fp_version": fp_version, "raw_distro": distro_raw}

        # fallback: if none matched, parse generically 'Name/Version (Distro)'
        m_generic = re.match(r"([^\s/]+)(?:/([0-9A-Za-z\.\-]+))?", server_hdr)
        if m_generic:
            prod = m_generic.group(1)
            ver = m_generic.group(2) or "?"
            fp_version = ver
            if distro_raw:
                fp_version = f"{ver} ({distro_raw})"
            fp_service = f"HTTP {proto_ver}" if proto_ver else "HTTP"
            # normalize product tokens a bit
            prod_l = prod.lower()
            if "apache" in prod_l:
                prod = "Apache"
            elif "nginx" in prod_l:
                prod = "nginx"
            elif "iis" in prod_l or "microsoft" in prod_l:
                prod = "IIS"
            return {"fp_service": fp_service, "fp_product": prod, "fp_version": fp_version, "raw_distro": distro_raw}

    # 2) HTTP response without a Server header (for example some LB/CDN/backends)
    if proto_ver and re.search(r"(?m)^HTTP/", b, flags=re.I) and not m_srv:
        # Status code + reason phrase
        m_status = re.search(r"(?m)^HTTP/[0-9\.]+ (\d{3})([ \t]+([^\r\n]+))?", b, flags=re.I)
        if m_status:
            code   = m_status.group(1)
            reason = (m_status.group(3) or "").strip()
            status_str = f"{code} {reason}".strip()
        else:
            status_str = ""
        fp_service = f"HTTP {proto_ver}"
        # Location header takes priority over bare status for the note
        m_loc = re.search(r"(?m)^Location:\s*([^\r\n]+)", b, flags=re.I)
        if m_loc:
            note = f"→ {m_loc.group(1).strip()}"
        elif status_str:
            note = f"→ {status_str}"
        else:
            note = ""
        return {"fp_service": fp_service, "fp_product": "", "fp_version": "",
                "raw_distro": "", "fp_note": note, "fp_status": status_str}

    # 3) token scanning in body/banners
    for pat, canon, g in PRODUCT_PATTERNS:
        m = pat.search(b)
        if m:
            ver = ""
            try:
                if g is not None and m.group(g):
                    ver = m.group(g).strip()
            except Exception:
                ver = ""
            ver = ver or ("?" if g is not None else "")
            # special OpenSSH handling: include raw packaging token in parentheses (if present)
            if canon == "OpenSSH":
                raw_distro_token = ""
                # Find raw Debian token-ish substring (preserve)
                mm_deb_raw = re.search(r"(Debian[-_\w\+]*\d+[^ \r\n]*)", b, flags=re.I)
                if mm_deb_raw:
                    raw_distro_token = mm_deb_raw.group(1)
                else:
                    mm_ub_raw = re.search(r"(Ubuntu[-_\w\+]*[0-9]+(?:\.[0-9]+)?)", b, flags=re.I)
                    if mm_ub_raw:
                        raw_distro_token = mm_ub_raw.group(1)
                # Use helper to extract canonical packaging target for OS guess if possible
                distro_token_for_os = ""
                ddeb = _extract_debian_from_text(b)
                if ddeb:
                    distro_token_for_os = f"deb{ddeb}"
                else:
                    dub = _extract_ubuntu_from_text(b)
                    if dub:
                        distro_token_for_os = f"Ubuntu-{dub}"
                fp_version = ver
                if raw_distro_token:
                    # preserve full raw token inside parentheses for display
                    fp_version = f"{ver} ({raw_distro_token})"
                proto_sv = ""
                mproto = re.search(r"(?m)^SSH-([0-9\.]+)-", b, flags=re.I)
                if mproto:
                    proto_sv = mproto.group(1)
                fp_service = f"SSH {proto_sv}" if proto_sv else "SSH"
                # raw_distro returns the raw token (for display); the OS guesser uses debNN/dub separately
                return {"fp_service": fp_service, "fp_product": "OpenSSH", "fp_version": fp_version, "raw_distro": raw_distro_token}
            # generic
            fp_service = ""
            if canon in ("Apache", "nginx", "OpenResty", "LiteSpeed", "IIS", "Caddy"):
                fp_service = f"HTTP {proto_ver}" if proto_ver else "HTTP"
            return {"fp_service": fp_service, "fp_product": canon, "fp_version": ver, "raw_distro": ""}

    # 3) FTP banners
    if port == 21 or service_hint == "FTP" or "ftp" in lower:
        first = b.splitlines()[0].strip() if b.splitlines() else ""
        if "vsftpd" in lower:
            mm = re.search(r"vsftpd[/ ]?([0-9\.]+)?", lower)
            return {"fp_service": "FTP", "fp_product": "vsftpd", "fp_version": (mm.group(1) if mm and mm.group(1) else "?"), "raw_distro": ""}
        if "proftpd" in lower:
            mm = re.search(r"proftpd[/ ]?([0-9\.]+)?", lower)
            return {"fp_service": "FTP", "fp_product": "ProFTPD", "fp_version": (mm.group(1) if mm and mm.group(1) else "?"), "raw_distro": ""}
        if "microsoft ftp" in lower or "microsoft-ftp" in lower:
            return {"fp_service": "FTP", "fp_product": "Microsoft FTP", "fp_version": "?", "raw_distro": ""}
        # fallback: prefer first numeric-like product/version on first line
        mm = re.search(r"([A-Za-z0-9_\-]+)[/ ]([0-9]+\.[0-9]+(?:\.[0-9]+)?)", first)
        if mm:
            prod = mm.group(1)
            ver = mm.group(2)
            return {"fp_service": "FTP", "fp_product": prod, "fp_version": ver, "raw_distro": ""}
        return {"fp_service": "FTP", "fp_product": "", "fp_version": "?", "raw_distro": ""}

    # 4) SSH generic
    if port == 22 or service_hint == "SSH" or "ssh" in lower:
        m_open = re.search(r"OpenSSH[_\-/ ]?([0-9A-Za-z\.\-p]+)", b, flags=re.I)
        if m_open:
            ver = m_open.group(1)
            # preserve raw token for display if exists
            mm_deb_raw = re.search(r"(Debian[-_\w\+]*\d+[^ \r\n]*)", b, flags=re.I)
            mm_ub_raw = re.search(r"(Ubuntu[-_\w\+]*[0-9]+(?:\.[0-9]+)?)", b, flags=re.I)
            raw_token = mm_deb_raw.group(1) if mm_deb_raw else (mm_ub_raw.group(1) if mm_ub_raw else "")
            # determine canonical token for os guess separately (debNN or Ubuntu-X.Y)
            ddeb = _extract_debian_from_text(b)
            dub = _extract_ubuntu_from_text(b)
            fp_version = ver
            if raw_token:
                fp_version = f"{ver} ({raw_token})"
            # proto version may exist in SSH banner
            mproto = re.search(r"(?m)^SSH-([0-9\.]+)-", b, flags=re.I)
            proto_sv = mproto.group(1) if mproto else ""
            fp_service = f"SSH {proto_sv}" if proto_sv else "SSH"
            return {"fp_service": fp_service, "fp_product": "OpenSSH", "fp_version": fp_version, "raw_distro": raw_token}
        # generic SSH banner like 'SSH-2.0-ServerName'
        m2 = re.search(r"(?m)^SSH-([0-9\.]+)-([^\s\r\n]+)", b, flags=re.I)
        if m2:
            proto_sv = m2.group(1)
            prod = m2.group(2)
            return {"fp_service": f"SSH {proto_sv}", "fp_product": prod, "fp_version": "?", "raw_distro": ""}

    # 5) SMTP heuristics
    if port in (25, 587) or service_hint == "SMTP" or "smtp" in lower:
        if "exim" in lower:
            mm = re.search(r"exim/?\s*([0-9\.]+)?", lower)
            return {"fp_service": "SMTP", "fp_product": "Exim", "fp_version": (mm.group(1) if mm and mm.group(1) else "?"), "raw_distro": ""}
        if "postfix" in lower:
            return {"fp_service": "SMTP", "fp_product": "Postfix", "fp_version": "?", "raw_distro": ""}
        # Microsoft ESMTP (IIS/Exchange SMTP). Banner form:
        #   "220 host Microsoft ESMTP MAIL Service, Version: 6.0.2600.5512 ready at ..."
        if "microsoft" in lower and ("esmtp" in lower or "smtp" in lower):
            mm = re.search(r"version:\s*([0-9]+(?:\.[0-9]+)+)", b, flags=re.I)
            ver = mm.group(1) if mm else "?"
            return {"fp_service": "SMTP", "fp_product": "Microsoft ESMTP", "fp_version": ver, "raw_distro": ""}
        if "sendmail" in lower:
            mm = re.search(r"sendmail[/ ]?([0-9\.]+)?", lower)
            return {"fp_service": "SMTP", "fp_product": "Sendmail", "fp_version": (mm.group(1) if mm and mm.group(1) else "?"), "raw_distro": ""}
        # fallback
        first = b.splitlines()[0].strip() if b.splitlines() else ""
        return {"fp_service": "SMTP", "fp_product": "", "fp_version": "?", "raw_distro": ""}

    # 5b) Telnet: identify by the IAC (0xFF) option-negotiation prefix. If a text login
    # banner follows, use it. Otherwise, infer the server from the IAC option SET itself:
    # the combination/order of negotiated options differs per implementation, so it works
    # as a passive fingerprint even when no banner text is sent (common on Windows tlntsvr,
    # which withholds its login screen until the client answers the negotiation).
    #
    # Guard: a lone 0xFF byte is not enough (it appears in binary protocols too). Require a
    # real IAC command triplet (0xFF followed by WILL/WONT/DO/DONT 0xFB-0xFE) within the head.
    _bhead = (raw_bytes[:16] if raw_bytes else b[:16].encode("latin-1", errors="ignore"))
    _has_iac_cmd = any(
        _bhead[i] == 0xff and i + 1 < len(_bhead) and _bhead[i+1] in (0xfb, 0xfc, 0xfd, 0xfe)
        for i in range(len(_bhead))
    )
    if port == 23 or service_hint == "TELNET" or _has_iac_cmd:
        has_iac = _has_iac_cmd
        # Extract any trailing text banner by structurally removing IAC triplets from the
        # raw bytes (option bytes like 0x24 '$' or 0x27 ' are printable, so a char-class
        # strip would leave them behind as noise). Walk the bytes, skip 3-byte IAC commands
        # and 2-byte IAC controls, keep the rest.
        _src = (raw_bytes if raw_bytes else b.encode("latin-1", errors="ignore"))
        _kept = bytearray()
        _i = 0
        while _i < len(_src):
            if _src[_i] == 0xff and _i + 1 < len(_src):
                c = _src[_i+1]
                if c in (0xfb, 0xfc, 0xfd, 0xfe):   # WILL/WONT/DO/DONT + option
                    _i += 3
                    continue
                _i += 2                              # other IAC command (2 bytes)
                continue
            _kept.append(_src[_i])
            _i += 1
        text_after = _kept.decode("latin-1", errors="ignore")
        text_after = re.sub(r"[\x00-\x08\x0e-\x1f]", "", text_after)
        text_after = re.sub(r"\s+", " ", text_after).strip()
        # explicit text banner wins when present
        if "microsoft telnet" in text_after.lower() or (has_iac and (port == 23 or service_hint == "TELNET") and "microsoft" in lower):
            return {"fp_service": "Telnet", "fp_product": "Microsoft Telnet", "fp_version": "?", "raw_distro": ""}
        if "telnetd" in text_after.lower() or "bsd" in text_after.lower():
            mm = re.search(r"telnetd[/ ]?([0-9\.]+)?", text_after, flags=re.I)
            return {"fp_service": "Telnet", "fp_product": "telnetd", "fp_version": (mm.group(1) if mm and mm.group(1) else "?"), "raw_distro": ""}
        # Known BBS software banners (telnet is still the transport for the BBS scene).
        # Synchronet: "Synchronet BBS for Linux  Version 3.20"
        if "synchronet" in text_after.lower():
            mm = re.search(r"synchronet.*?version\s+([0-9][0-9a-z.\-]*)", text_after, flags=re.I)
            return {"fp_service": "Telnet", "fp_product": "Synchronet BBS", "fp_version": (mm.group(1) if mm else "?"), "raw_distro": ""}
        if "mystic bbs" in text_after.lower() or "mystic" in text_after.lower() and "bbs" in text_after.lower():
            mm = re.search(r"mystic.*?bbs\s+([0-9][0-9a-z.\-]*)", text_after, flags=re.I)
            return {"fp_service": "Telnet", "fp_product": "Mystic BBS", "fp_version": (mm.group(1) if mm else "?"), "raw_distro": ""}
        if "wwiv" in text_after.lower():
            return {"fp_service": "Telnet", "fp_product": "WWIV BBS", "fp_version": "?", "raw_distro": ""}
        if has_iac:
            # No recognized text banner: infer from the IAC option set. Parse (cmd, option)
            # triplets from the raw bytes (raw_bytes is lossless; fall back to latin-1 view).
            src_bytes = raw_bytes if raw_bytes else b.encode("latin-1", errors="ignore")
            opts = set()
            i = 0
            while i + 2 < len(src_bytes):
                if src_bytes[i] == 0xff and src_bytes[i+1] in (0xfb, 0xfc, 0xfd, 0xfe):
                    opts.add(src_bytes[i+2])
                    i += 3
                else:
                    i += 1
            product = "Telnet"
            note = ""
            # MUD extension options: MCCP (0x55/0x56), MSDP (0x45), GMCP/ATCP (0xC8/0xC9).
            # These only appear on MUD servers, so they're a strong family signature.
            mud_opts = opts & {0x45, 0x55, 0x56, 0xc8, 0xc9}
            if mud_opts:
                product = "MUD (telnet)"
                # try to pull a name from the ASCII art welcome, if any
                mm = re.search(r"welcome to ([A-Za-z0-9 '\-]{3,40})", text_after, flags=re.I)
                note = f"MUD IAC ext options {sorted(hex(o) for o in mud_opts)}"
                if mm:
                    note = f"Welcome to {mm.group(1).strip()}"
            # Windows tlntsvr signature: proactively negotiates AUTHENTICATION (0x25)
            # and NEW-ENVIRON (0x27) — Unix telnetd typically does not open with AUTH.
            elif 0x25 in opts and 0x27 in opts:
                product = "Microsoft Telnet"
                note = "IAC signature: DO AUTH + NEW-ENVIRON (Windows tlntsvr)"
            elif 0x25 in opts:
                # AUTHENTICATION offered but not the full MS set — likely Windows-family
                product = "Microsoft Telnet"
                note = "IAC signature: DO AUTH"
            else:
                # keep any genuine trailing text as a note
                note = text_after if len(text_after) >= 4 and text_after.isprintable() else ""
            return {"fp_service": "Telnet", "fp_product": product, "fp_version": "?", "raw_distro": note[:60]}



    # 6) MySQL/MariaDB handshake parsing
    # If we have raw bytes (handshake), try strict parse first (most reliable for MySQL/MariaDB)
    if raw_bytes and (port == 3306 or service_hint == "MySQL" or "mysql" in (banner_text or "").lower() or "mariadb" in (banner_text or "").lower()):
        parsed = _parse_mysql_handshake_raw(raw_bytes)
        if parsed:
            proto = parsed.get("proto")  # may be None or '5.5.5'
            version = parsed.get("version") or "?"
            pack = parsed.get("pack")
            product = parsed.get("product") or ""
            # build fp_version preserving packaging/revision token in parentheses if present
            fp_version = version
            if pack:
                fp_version = f"{version} (pkg-{pack})"
            # choose displayed product name
            display_product = "MariaDB" if "mariadb" in product.lower() else ("MySQL Community Server" if "mysql" in product.lower() and pack else ("MySQL" if "mysql" in product.lower() else product))
            # build fp_service with proto marker if present
            fp_service = f"MySQL {proto}" if proto else "MySQL"
            return {
                "fp_service": fp_service,
                "fp_protocol": "MySQL",
                "fp_proto_version": proto or "",
                "fp_product": display_product,
                "fp_version": fp_version,
                "raw_distro": pack or ""
            }
    if port == 3306 or service_hint == "MySQL" or "mysql" in lower or "mariadb" in lower:
        # 1) explicit proto-marker + version + -MariaDB (e.g. '5.5.5-10.3.29-MariaDB')
        m = re.search(r"\b([0-9]+\.[0-9]+\.[0-9]+)-([0-9]+\.[0-9]+\.[0-9]+)-mariadb", b, flags=re.I)
        if m:
            proto_marker = m.group(1)
            version = m.group(2)
            fp_service = f"MySQL {proto_marker}"
            return {"fp_service": fp_service, "fp_product": "MariaDB", "fp_version": version, "raw_distro": ""}

        # 2) If proto-marker appears somewhere else (e.g. '... 5.5.5 ... 11.8.3-MariaDB ...'),
        #    try to detect a standalone '5.5.5' token first and then extract version nearby.
        proto_marker_any = None
        m_any_proto = re.search(r"\b5\.5\.5\b", b, flags=re.I)
        if m_any_proto:
            proto_marker_any = m_any_proto.group(0)

        # 3) version-before-MariaDB e.g. '11.8.3-MariaDB-log' or similar
        m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)[-_A-Za-z0-9]*mariadb", b, flags=re.I)
        if m:
            version = m.group(1)
            if proto_marker_any:
                fp_service = f"MySQL {proto_marker_any}"
            else:
                # try to find a proto marker of form X.Y.Z-<ver>-mariadb (if existed earlier)
                mproto = re.search(r"\b([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+\.[0-9]+\.[0-9]+-mariadb", b, flags=re.I)
                proto_marker = mproto.group(1) if mproto else None
                fp_service = f"MySQL {proto_marker}" if proto_marker else "MySQL"
            return {"fp_service": fp_service, "fp_product": "MariaDB", "fp_version": version, "raw_distro": ""}

        # 4) older pattern '5.5.5-<ver>-MariaDB' (catch if earlier missed)
        m = re.search(r"5\.5\.5-([0-9]+\.[0-9]+\.[0-9]+)-mariadb", b, flags=re.I)
        if m:
            version = m.group(1)
            return {"fp_service": "MySQL 5.5.5", "fp_product": "MariaDB", "fp_version": version, "raw_distro": ""}

        # 5) 'MariaDB 10.5.12' or 'mariadb-10.5.12' variants
        m = re.search(r"mariadb[^\d]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", b, flags=re.I)
        if m:
            version = m.group(1)
            if proto_marker_any:
                fp_service = f"MySQL {proto_marker_any}"
            else:
                fp_service = "MySQL"
            return {"fp_service": fp_service, "fp_product": "MariaDB", "fp_version": version, "raw_distro": ""}

        # 6) MySQL fallback 'MySQL 5.7.31' etc.
        m = re.search(r"(?:mysql)[^\d]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", b, flags=re.I)
        if m:
            version = m.group(1)
            if proto_marker_any:
                fp_service = f"MySQL {proto_marker_any}"
            else:
                fp_service = "MySQL"
            return {"fp_service": fp_service, "fp_product": "MySQL", "fp_version": version, "raw_distro": ""}

        # 7) last-resort binary/embedded search
        m = re.search(r"[\x00-\x20]*([0-9]+\.[0-9]+\.[0-9]+)[-_A-Za-z0-9]*mariadb", b, flags=re.I)
        if m:
            version = m.group(1)
            fp_service = f"MySQL {proto_marker_any}" if proto_marker_any else "MySQL"
            return {"fp_service": fp_service, "fp_product": "MariaDB", "fp_version": version, "raw_distro": ""}

        # fallback: unknown MySQL-like service
        return {"fp_service": "MySQL", "fp_product": "", "fp_version": "?", "raw_distro": ""}

    # 7) IMAP / Dovecot
    if "dovecot" in lower:
        mm = re.search(r"dovecot(?:/|\s)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)?", lower)
        v = mm.group(1) if mm and mm.group(1) else "?"
        return {"fp_service": "IMAP", "fp_product": "Dovecot", "fp_version": v, "raw_distro": ""}

    # 8) generic product/version fallback
    mm = re.search(r"([A-Za-z0-9_\-\.]+)[/ ]([0-9]+\.[0-9]+(?:\.[0-9]+)?)", b)
    if mm:
        prod_raw = mm.group(1)
        ver = mm.group(2)
        if prod_raw.lower() in ("http", "httpd"):
            return None
        # normalize a bit
        prod = prod_raw
        if "iis" in prod_raw.lower() or "microsoft" in prod_raw.lower():
            prod = "IIS"
        return {"fp_service": f"{proto_ver or ''}".strip(), "fp_product": prod, "fp_version": ver, "raw_distro": ""}

    return None

# OpenSSH version prefix → likely Debian release (heuristic, not authoritative)
# Debian unstable/sid packages often lack +debNNuX suffix — use SSH version as fallback signal.
OPENSSH_DEBIAN_HINTS: List[Tuple[str, str]] = [
    ("10.", "13"),   # Trixie / sid (2024+)
    ("9.8", "13"),
    ("9.7", "13"),
    ("9.6", "13"),
    ("9.2", "12"),   # Bookworm
    ("8.9", "12"),
    ("8.4", "11"),   # Bullseye
    ("7.9", "10"),   # Buster
    ("7.4", "9"),    # Stretch
    ("6.7", "8"),    # Jessie
]

# ------------------------
# OS guess (improved)
# ------------------------
# Red Hat family names as banners spell them, the more specific first.
_RHEL_NAMES = ((r"rocky\s*linux", "Rocky Linux"), (r"almalinux", "AlmaLinux"),
               (r"red\s*hat\s+enterprise\s+linux", "Red Hat Enterprise Linux"), (r"oracle\s+linux", "Oracle Linux"),
               (r"centos\s+stream", "CentOS Stream"), (r"\bfedora\b", "Fedora"), (r"\bcentos\b", "CentOS"),
               (r"red\s*hat", "Red Hat Enterprise Linux"), (r"\brhel\b", "Red Hat Enterprise Linux"))


def os_guess_from_banners(all_banners_texts: List[str]) -> Optional[Dict[str, str]]:
    joined = "\n".join([t for t in all_banners_texts if t])
    lower = joined.lower()
    if not lower:
        return None

    # Debian: prefer debNN tokens (deb11, deb12u3, etc.) — most reliable
    m_deb_pack = re.search(r"\bdeb(\d{1,2})(?=[^\d]|$)", lower, flags=re.I)
    if m_deb_pack:
        return {"os_family": "Linux", "os_distro": "Debian", "os_version": m_deb_pack.group(1)}

    # Fallback: 'Debian 11' or 'Debian GNU/Linux 12' with whitespace separator only.
    # NOTE: 'Debian-7' (hyphen) is a package revision number, NOT a Debian release — excluded.
    m_debian = re.search(r"\bdebian\s+(?:gnu/linux\s+)?([0-9]{1,2})\b", lower, flags=re.I)
    if m_debian:
        return {"os_family": "Linux", "os_distro": "Debian", "os_version": m_debian.group(1)}

    # 'debian' is present but version couldn't be extracted from packaging tokens.
    # Try to infer Debian release from OpenSSH version (heuristic).
    if "debian" in lower:
        m_ssh = re.search(r"\bopenssh[_\-/ ]?([0-9]+\.[0-9]+)", joined, flags=re.I)
        if m_ssh:
            ssh_ver = m_ssh.group(1)  # e.g. "10.0"
            inferred = None
            for prefix, deb_rel in OPENSSH_DEBIAN_HINTS:
                if ssh_ver.startswith(prefix) or (ssh_ver + ".").startswith(prefix):
                    inferred = deb_rel
                    break
            if inferred:
                return {"os_family": "Linux", "os_distro": "Debian",
                        "os_version": inferred, "os_version_note": f"~{inferred}, inferred from OpenSSH {ssh_ver}"}
        # debian detected but no version signal at all
        return {"os_family": "Linux", "os_distro": "Debian", "os_version": ""}

    # Ubuntu: prefer explicit 'Ubuntu X.Y'
    m_ub = re.search(r"ubuntu[^\d]*([0-9]{2}\.[0-9]+)", lower)
    if m_ub:
        return {"os_family": "Linux", "os_distro": "Ubuntu", "os_version": m_ub.group(1)}
    if "ubuntu" in lower:
        # presence of 'ubuntu' but no clear version -> report distro without version
        return {"os_family": "Linux", "os_distro": "Ubuntu", "os_version": ""}

    # Windows: via IIS header mapping
    m_iis = re.search(r"microsoft[- ]?iis/?\s*([0-9\.]+)", joined, flags=re.I)
    if m_iis:
        v = m_iis.group(1)
        mapped = IIS_TO_WINDOWS.get(v, f"Windows (IIS {v})")
        return {"os_family": "Windows", "os_distro": "Windows", "os_version": mapped}

    # Red Hat family: the distribution name comes from banners such as Apache's "(Rocky Linux)",
    # and the major release from the el8 or el9 suffix that package versions carry.
    name = next((n for key, n in _RHEL_NAMES if re.search(key, lower)), "")
    m_el = re.search(r"\.el(\d{1,2})(?:_(\d+))?\b", lower)
    m_fc = re.search(r"\.fc(\d{2})\b", lower)
    if name or m_el:
        version = ""
        m = re.search(r"\((?:centos|red\s*hat|rocky|almalinux|oracle)[^)]{0,40}?(\d{1,2}(?:\.\d+)?)[^)]*\)", joined, flags=re.I)
        if not m:
            m = re.search(r"(?:centos|red\s*hat)\s+(?:linux\s+|enterprise\s+linux\s+|release\s+)?(\d{1,2}(?:\.\d+)?)\b",
                          joined, flags=re.I)
        if m:
            version = m.group(1)
        elif name == "Fedora" and m_fc:
            version = m_fc.group(1)
        elif m_el:
            version = m_el.group(1) + (f".{m_el.group(2)}" if m_el.group(2) else "")
        return {"os_family": "Linux", "os_distro": name or "RHEL family", "os_version": version}

    # Alpine
    if "alpine" in lower:
        m = re.search(r"alpine[^\d]*([0-9]+\.[0-9]+)?", lower)
        return {"os_family": "Linux", "os_distro": "Alpine", "os_version": m.group(1) if m and m.group(1) else ""}

    # BSD
    if "freebsd" in lower:
        return {"os_family": "BSD", "os_distro": "FreeBSD", "os_version": ""}
    if "openbsd" in lower:
        return {"os_family": "BSD", "os_distro": "OpenBSD", "os_version": ""}

    return None

# ------------------------
# Presentation helpers
# ------------------------
def console_preview_from_banner(banner_text: str, port: int) -> str:
    if not banner_text:
        return ""
    info = fingerprint_banner(port, banner_text)
    if info and info.get("fp_product"):
        prod = info.get("fp_product", "").strip()
        ver = info.get("fp_version", "?")
        s = f"{prod} {ver}".strip()
        if len(s) > 80:
            s = s[:77] + "..."
        return s
    first = banner_text.splitlines()[0].strip()
    first = re.sub(r"\s{2,}", " ", first)
    if len(first) > 80:
        first = first[:77] + "..."
    return first

def _readable(raw: bytes) -> str:
    """Bytes as text for a preview. Invalid UTF-8 and control characters show as dots."""
    text = raw.decode("utf-8", "replace")
    return "".join(c if c.isprintable() and c != "\ufffd" else "." for c in text)


def _sanitize_console(s: str, max_len: int = 100) -> str:
    """Replace control and formatting characters for safe terminal display. Letters such as ç stay."""
    return "".join(c if c.isprintable() else "." for c in s)[:max_len]

def format_line(rec: Dict[str, Any], show_preview: bool = False, preview_text: str = "") -> str:
    proto = rec.get("proto", "?").upper()
    state = rec.get("state", "?")
    port = rec.get("port", 0)
    svc = rec.get("service", "")
    proto_ver = rec.get("fp_proto_version", "") or ""
    # responsive=False: TCP handshake succeeded but zero bytes received.
    # Display as OPEN/NO-DATA to mirror CLOSED/FILTERED ambiguity pattern.
    # Could be: SYN-proxy / ISP tarpit, or a real service that waits for client first.
    display_state = state.upper()
    if state == "open" and rec.get("responsive") is False:
        display_state = "OPEN/NO-DATA"
    service_part = f"({svc}" + (f" / {proto_ver}" if proto_ver else "") + ")"
    base = f"[{display_state:15}] {proto:3} {port:5d} {service_part}"
    if rec.get("probe_summary"):
        base += f"  / {_sanitize_console(rec.get('probe_summary'), 200)}"
    elif rec.get("fp_product"):
        ver = rec.get("fp_version", "")
        prod_str = rec.get("fp_product")
        base += f"  / {prod_str}" + (f" {ver}" if ver else "")
    elif rec.get("fp_note"):
        # No product but we have a note (e.g. HTTP status/redirect with no Server header)
        base += f"  {rec.get('fp_note')}"
    else:
        if show_preview and preview_text:
            base += f"  banner: {_sanitize_console(preview_text)}"
    if rec.get("note"):
        base += f"  note: {rec.get('note')}"
    return base

def sanitize_for_json(rec: Dict[str, Any], dns_query_for: Optional[str] = None, include_banner: bool = False, include_b64: bool = False, preview_max: int = 200) -> Dict[str, Any]:
    r = dict(rec)
    raw = r.pop("_raw_banner", None)
    r.pop("_probe_fp", None)
    banner = r.get("banner", "")
    banner_preview = r.get("_console_preview", "")
    banner_b64 = None
    banner_len = 0
    banner_is_binary = False

    if raw:
        banner_len = len(raw)
        banner_is_binary = True
        if include_banner:
            try:
                text = raw.decode("latin-1")
            except Exception:
                text = repr(raw)
            r["banner_text"] = text
            preview = text
            banner_preview = preview[:preview_max] + ("..." if len(preview) > preview_max else "")
        if include_b64:
            try:
                banner_b64 = base64.b64encode(raw).decode("ascii")
            except Exception:
                banner_b64 = base64.b64encode(repr(raw).encode()).decode("ascii")
    else:
        if banner:
            if include_banner:
                r["banner_text"] = banner
            preview = banner
            banner_preview = preview[:preview_max] + ("..." if len(preview) > preview_max else "")
            banner_len = len(banner)
            banner_is_binary = not all((ch.isprintable() or ch.isspace()) for ch in banner)

    if include_b64 and banner_b64 is not None:
        r["banner_b64"] = banner_b64
    if include_banner:
        r["banner_preview"] = banner_preview
    if include_banner or include_b64:
        r["banner_len"] = banner_len
        r["banner_is_binary"] = bool(banner_is_binary)

    # ensure fingerprint fields exist
    r["fp_service"] = r.get("fp_service", "")
    r["fp_product"] = r.get("fp_product", "")
    r["fp_version"] = r.get("fp_version", "")
    r["fp_protocol"] = r.get("fp_protocol", "")
    r["fp_proto_version"] = r.get("fp_proto_version", "")

    if (include_banner or include_b64) and r.get("proto") == "udp" and r.get("port") == 53:
        r["dns_query_for"] = dns_query_for or "www.example.com"

    if "banner" in r:
        del r["banner"]
    if "_console_preview" in r:
        del r["_console_preview"]
    return r

# ------------------------
# Scanning workers
# ------------------------
def _merge_service_name(port_name: str, detected: str) -> str:
    """
    Service label for the result. The port table's name stays when the detected
    service is the same family (8080 stays HTTP-Alt), otherwise what the server
    actually answered wins (SSH on 2222 is reported as SSH).
    """
    if not detected:
        return port_name
    if port_name and detected.upper() in port_name.upper():
        return port_name
    return detected


# ------------------------
# Adaptive concurrency (AIMD) for the connect phase
# ------------------------

AIMD_START = 16
AIMD_FLOOR = 4
AIMD_SILENT_CAP = 64
_AIMD_MIN_ROUND = 16
_AIMD_TIMEOUT_MARGIN = 0.20
_AIMD_REBASELINE_DROP = 0.10
_AIMD_MIN_TIMEOUTS = 3
_AIMD_MIN_RTT_ANSWERS = 5
_AIMD_HISTORY = 8


def _median(values: List[float]) -> float:
    v = sorted(values)
    return v[len(v) // 2]


class _Round:
    __slots__ = ("size", "issued", "done", "timeouts", "rtts", "closed", "stale")

    def __init__(self, size: int) -> None:
        self.size = size
        self.issued = 0
        self.done = 0
        self.timeouts = 0
        self.rtts: List[float] = []
        self.closed = False     # no more connects are tagged with this round
        self.stale = False      # issued before the last slowdown, so it says nothing about the new load


class ScanStopped(Exception):
    """Raised by AdaptiveLimiter.acquire() once the scan has been stopped."""


class AdaptiveLimiter:
    """
    Limits how many connect() calls are in flight. The window grows while the
    target behaves as usual and halves when it stops doing so: more timeouts
    than the target normally produces, slower answers, or local resource errors.

    Every connect is tagged with the round it was started in, and a round is
    judged only when all of its connects have finished. Fast answers and slow
    timeouts of the same round are therefore counted together, and rounds
    started before a slowdown are not used to judge the slowed-down load.
    A target that never answers is treated as a firewall, not as congestion,
    and is scanned at a moderate pace (AIMD_SILENT_CAP).
    """

    def __init__(self, ceiling: int, start: int = AIMD_START, floor: int = AIMD_FLOOR,
                 adaptive: bool = True) -> None:
        self.ceiling = max(1, int(ceiling))
        self.adaptive = adaptive
        self.start = min(start, self.ceiling) if adaptive else self.ceiling
        self.floor = max(1, min(floor, self.ceiling))
        self._window = self.start
        self._in_flight = 0
        self._cond = threading.Condition()
        self._min_w = self._max_w = self._window
        self._slowdowns = 0
        self._slow_start = True
        self._seen_answer = False
        self._ratios: List[float] = []      # timeout ratios of recent normal rounds
        self._rtt_medians: List[float] = [] # median answer RTT of recent normal rounds
        self._after_cut = False
        self._cut_ratio: Optional[float] = None
        self._cut_rtt: Optional[float] = None
        self._rounds: Dict[int, _Round] = {}
        self._next_id = 0
        self._issue_id = self._open_round()
        self._stopped = False

    @property
    def window(self) -> int:
        return self._window

    @property
    def in_flight(self) -> int:
        return self._in_flight

    def acquire(self) -> int:
        """Wait for a free slot. Returns a ticket to hand back to release()."""
        with self._cond:
            while self._in_flight >= self._window and not self._stopped:
                self._cond.wait()
            if self._stopped:
                raise ScanStopped()
            self._in_flight += 1
            rid = self._issue_id
            rnd = self._rounds[rid]
            rnd.issued += 1
            if rnd.issued >= rnd.size:
                rnd.closed = True
                self._issue_id = self._open_round()
            return rid

    def release(self, outcome: str, rtt: Optional[float] = None, ticket: Optional[int] = None) -> None:
        """
        outcome is "answer", "timeout" or "local". rtt is the connect duration in
        seconds when the target itself answered (SYN-ACK or RST), otherwise None.
        """
        with self._cond:
            self._in_flight = max(0, self._in_flight - 1)
            if self.adaptive:
                if ticket is None:
                    # caller without a ticket: charge the oldest round still waiting for results
                    ticket = next((rid for rid in sorted(self._rounds)
                                   if self._rounds[rid].done < self._rounds[rid].issued), self._issue_id)
                self._record(outcome, rtt, ticket)
            self._cond.notify_all()

    def stop(self) -> None:
        """Wake every waiting worker with ScanStopped and refuse new slots."""
        with self._cond:
            self._stopped = True
            self._cond.notify_all()

    def stats(self) -> Dict[str, Any]:
        return {"adaptive": self.adaptive, "ceiling": self.ceiling, "start": self.start,
                "min_window": self._min_w, "max_window": self._max_w, "slowdowns": self._slowdowns}

    # -- internals, called with the lock held --

    def _open_round(self) -> int:
        rid = self._next_id
        self._next_id += 1
        self._rounds[rid] = _Round(max(self._window, _AIMD_MIN_ROUND))
        return rid

    def _set_window(self, w: int) -> None:
        self._window = w
        self._min_w = min(self._min_w, w)
        self._max_w = max(self._max_w, w)

    def _cap(self) -> int:
        return self.ceiling if self._seen_answer else min(self.ceiling, AIMD_SILENT_CAP)

    def _slow_down(self, ratio: Optional[float], rtt: Optional[float]) -> None:
        self._set_window(max(self.floor, self._window // 2))
        self._slowdowns += 1
        self._slow_start = False
        self._after_cut = True
        self._cut_ratio, self._cut_rtt = ratio, rtt
        # everything already started ran under the old load
        for rnd in self._rounds.values():
            rnd.stale = True
            rnd.closed = True
        self._issue_id = self._open_round()

    def _record(self, outcome: str, rtt: Optional[float], rid: int) -> None:
        rnd = self._rounds.get(rid)
        if rnd is None:
            return
        rnd.done += 1
        if outcome == "timeout":
            rnd.timeouts += 1
        elif outcome == "local":
            if not rnd.stale:
                self._slow_down(None, None)
        else:
            self._seen_answer = True
            if rtt is not None:
                rnd.rtts.append(rtt)
        # judge finished rounds in the order they were started
        while self._rounds:
            first_id = min(self._rounds)
            first = self._rounds[first_id]
            if not first.closed or first.done < first.issued:
                break
            del self._rounds[first_id]
            self._judge(first)

    def _judge(self, rnd: _Round) -> None:
        if rnd.stale or rnd.done == 0:
            return
        ratio = rnd.timeouts / rnd.done
        rtt_med = _median(rnd.rtts) if len(rnd.rtts) >= _AIMD_MIN_RTT_ANSWERS else None
        base = _median(self._ratios) if self._ratios else None
        ratio_sig = (base is not None and ratio > base + _AIMD_TIMEOUT_MARGIN
                     and rnd.timeouts >= _AIMD_MIN_TIMEOUTS)
        ref = min(self._rtt_medians) if self._rtt_medians else None
        rtt_sig = rtt_med is not None and ref is not None and rtt_med > max(3 * ref, ref + 0.2)
        if self._after_cut:
            # first round started after a slowdown: did halving the load help?
            self._after_cut = False
            if ratio_sig and (self._cut_ratio is None or ratio > self._cut_ratio - _AIMD_REBASELINE_DROP):
                self._ratios = []       # no: this is how the target behaves (e.g. a firewall)
                ratio_sig = False
            if rtt_sig and self._cut_rtt is not None and rtt_med is not None and rtt_med > 0.9 * self._cut_rtt:
                self._rtt_medians = []  # no: the path is simply slower now
                rtt_sig = False
        if ratio_sig or rtt_sig:
            self._slow_down(ratio, rtt_med)
            return
        if self._slow_start:
            self._set_window(min(self._cap(), self._window * 2))
        else:
            self._set_window(min(self._cap(), self._window + 1))
        self._ratios = (self._ratios + [ratio])[-_AIMD_HISTORY:]
        if rtt_med is not None:
            self._rtt_medians = (self._rtt_medians + [rtt_med])[-_AIMD_HISTORY:]


# ------------------------
# Tarpit / SYN-proxy detection
# ------------------------

TARPIT_MIN_SILENT = 20
TARPIT_SILENT_SHARE = 0.80
TARPIT_OPEN_SHARE = 0.30


class TarpitDetector:
    """
    A SYN proxy or tarpit completes the handshake on (almost) every port and then
    says nothing. Probing all of those ports costs several connections each and
    finds nothing, so once that pattern is clear only COMMON_PORTS keep full probing.
    """

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self._lock = threading.Lock()
        self._finished = 0      # TCP ports with a definite state
        self._open = 0
        self._probed = 0        # open ports whose probing finished
        self._silent = 0        # ... and that sent nothing
        self._suspected = False
        self._after_probed: Optional[int] = None
        self._skipped = 0

    @property
    def suspected(self) -> bool:
        return self._suspected

    def port_done(self, state: str) -> None:
        if state not in ("open", "closed", "filtered"):
            return
        with self._lock:
            self._finished += 1
            if state == "open":
                self._open += 1
            self._check()

    def probe_done(self, got_data: bool) -> None:
        with self._lock:
            self._probed += 1
            if not got_data:
                self._silent += 1
            self._check()

    def should_probe(self, port: int) -> bool:
        return not self._suspected or port in COMMON_PORTS

    def note_skipped(self) -> None:
        with self._lock:
            self._skipped += 1

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {"suspected": self._suspected, "after_probed_ports": self._after_probed, "skipped": self._skipped}

    def _check(self) -> None:
        if not self.enabled or self._suspected:
            return
        if (self._silent >= TARPIT_MIN_SILENT
                and self._silent >= TARPIT_SILENT_SHARE * self._probed
                and self._open >= TARPIT_OPEN_SHARE * self._finished):
            self._suspected = True
            self._after_probed = self._probed


# ------------------------
# Filtered-port retry
# ------------------------
# A filtered port may only have lost a packet while the link was busy. These ports get one more,
# slower try at the end. When most ports are filtered a firewall is probably dropping everything,
# so only common ports are worth another connect.
RETRY_MAX_PORTS = 256
RETRY_THREADS = 8
RETRY_FILTERED_SHARE = 0.5
RETRY_TIMEOUT_CAP = 10.0


def pick_filtered_retry(tcp_results: List[Dict[str, Any]]) -> Tuple[List[int], bool]:
    """Return (ports to retry, common_only) from TCP results in scan order."""
    finished = [r for r in tcp_results if r.get("state") in ("open", "closed", "filtered")]
    filtered = [r["port"] for r in finished if r.get("state") == "filtered"]
    if not filtered:
        return [], False
    if len(filtered) == len(finished):
        # nothing answered at all, a dead host or a drop-all firewall, another try only adds noise
        return [], True
    common_only = len(filtered) > RETRY_FILTERED_SHARE * len(finished)
    common = [p for p in filtered if p in COMMON_PORTS]
    if common_only:
        ports = common
    else:
        ports = common + [p for p in filtered if p not in COMMON_PORTS]
    return ports[:RETRY_MAX_PORTS], common_only


def retry_timeout(timeout: float) -> float:
    """Twice the scan timeout, capped at RETRY_TIMEOUT_CAP, but never shorter than the scan timeout."""
    return max(timeout, min(2 * timeout, RETRY_TIMEOUT_CAP))


def retry_filtered(ip: str, ports: List[int], timeout: float, need_banner: bool, host_header: str,
                   deep: bool = False, tarpit: Optional["TarpitDetector"] = None,
                   results: Optional[Dict[int, Dict[str, Any]]] = None,
                   deep_budget: Optional["DeepBudget"] = None,
                   progress: Optional[Callable[[int, int], None]] = None) -> Dict[int, Dict[str, Any]]:
    """One more connect per port, a few at a time, with a longer timeout.

    Retried results feed neither the limiter nor the tarpit detector. A suspected tarpit still
    keeps uncommon ports from being probed. Results are filled into `results` as they finish, so
    a caller that passes it keeps the finished ones when the user interrupts.
    """
    out: Dict[int, Dict[str, Any]] = results if results is not None else {}
    if not ports:
        return out
    t = retry_timeout(timeout)

    def one(port: int) -> Dict[str, Any]:
        gated = need_banner and tarpit is not None and not tarpit.should_probe(port)
        # looked up at call time so the scan function can be swapped out in tests
        r = tcp_scan_one(ip, port, t, 1, need_banner and not gated, host_header, deep, None, None, deep_budget)
        if gated and r.get("state") == "open":
            # same marking as an open port skipped in the main scan
            r["responsive"] = False
            r["note"] = "probing skipped (tarpit suspected)"
            tarpit.note_skipped()
        return r

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(RETRY_THREADS, len(ports)))
    futs: Dict[Any, int] = {}
    finished = 0
    try:
        futs = {ex.submit(one, p): p for p in ports}
        for fut in concurrent.futures.as_completed(futs):
            port = futs[fut]
            try:
                r = fut.result()
            except Exception as e:
                r = {"proto": "tcp", "port": port, "service": COMMON_PORTS.get(port, ""), "state": "error",
                     "_err": str(e), "banner": ""}
            r["retried"] = True
            if r.get("state") not in ("filtered", "error"):
                r["note"] = f"{r['note']}, recovered on retry" if r.get("note") else "recovered on retry"
            out[port] = r
            finished += 1
            if progress is not None:
                progress(finished, len(futs))
    except KeyboardInterrupt:
        for f in futs:
            f.cancel()
        raise
    finally:
        ex.shutdown(wait=False)
    return out


# ------------------------
# Progress line
# ------------------------
class Progress:
    """
    One status line at the bottom of a terminal, rewritten in place with a
    carriage return. Silent unless the stream is a terminal, so redirected
    output never sees it. Discovery also calls it from its worker threads, one at a time under its lock.
    """

    def __init__(self, stream: Any = None, enabled: Optional[bool] = None) -> None:
        self.stream = stream if stream is not None else sys.stderr
        if enabled is None:
            try:
                enabled = bool(self.stream.isatty())
            except (AttributeError, ValueError, OSError):
                enabled = False
        self.enabled = enabled
        self._shown = False

    def _write(self, text: str) -> None:
        try:
            self.stream.write(text)
            self.stream.flush()
        except (OSError, ValueError):
            pass

    def show(self, text: str) -> None:
        if not self.enabled:
            return
        # one column less than the width, so the cursor never wraps to a new line
        try:
            # the line goes to this stream, which may be a terminal while stdout is redirected
            cols = os.get_terminal_size(self.stream.fileno()).columns
        except (AttributeError, ValueError, OSError):
            cols = 0
        if cols <= 0:
            cols = shutil.get_terminal_size((80, 24)).columns
        width = max(cols - 1, 1)
        # ESC [ K erases to the end of the row, so a longer old line, a narrower
        # terminal after rotation or an echoed ^C leaves nothing behind
        self._write("\r" + text[:width] + "\x1b[K")
        self._shown = True

    def clear(self) -> None:
        if not self.enabled or not self._shown:
            return
        self._write("\r\x1b[K")
        self._shown = False


# ------------------------
# SYN proxy check before the scan
# ------------------------
# Some mobile carriers complete every TCP handshake themselves, so every port looks open and
# none of them sends anything. Two random high ports on the target that both accept and stay
# silent are a strong sign of that, because a real host almost never has them open.
PROXY_CHECK_PORTS = 2
PROXY_CHECK_RANGE = (40000, 65000)
PROXY_DATA_WAIT = 0.5

ACCEPT_ALL_NOTICE = ("[!] Two random high ports on the target accepted a connection and answered. "
                     "The target, or something on the way to it such as a login page on public Wi-Fi, "
                     "accepts every port, so the open ports below say little about which services "
                     "really run there.")
PROXY_WARNING = ("[!] Two random high ports on the target accepted a connection and sent nothing. "
                 "The local network probably answers every TCP connection itself (SYN proxy), "
                 "so open ports below may be fake. Try another network.")


def pick_proxy_ports(scan_ports: List[int], n: int = PROXY_CHECK_PORTS,
                     rng: Optional[random.Random] = None) -> List[int]:
    """n distinct random ports in PROXY_CHECK_RANGE, outside the scan list when possible."""
    rng = rng or random.Random()
    lo, hi = PROXY_CHECK_RANGE
    taken = set(scan_ports)
    free = [p for p in range(lo, hi + 1) if p not in taken]
    if len(free) < n:
        free = list(range(lo, hi + 1))
    return rng.sample(free, n)


def _proxy_probe(ip: str, port: int, timeout: float, answers: Optional[List[str]] = None) -> str:
    """
    One connect: silent_open, data, answered, closed or timeout. The first line of any reply
    goes into answers, so that a login page redirect on public Wi-Fi can be seen in the JSON.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        try:
            err = s.connect_ex((ip, port))
        except socket.timeout:
            return "timeout"
        except OSError as e:
            err = e.errno if isinstance(e.errno, int) else None
        if err != 0:
            return "timeout" if _connect_outcome(err) == "timeout" else "closed"
        try:
            data = _recv_select_wait(s, PROXY_DATA_WAIT)
            if data:
                if answers is not None:
                    answers.append(_readable(data.split(b"\r\n", 1)[0][:200]))
                return "data"
            # Many real services wait for the client, so one small request follows. A network
            # that fakes the handshake has no server behind it, and nothing comes back.
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            data = _recv_select_wait(s, PROXY_DATA_WAIT)
        except (OSError, ValueError):
            data = b""
        if data and answers is not None:
            answers.append(_readable(data.split(b"\r\n", 1)[0][:200]))
        return "answered" if data else "silent_open"
    finally:
        try:
            s.close()
        except OSError:
            pass


def proxy_check(ip: str, ports: List[int], timeout: float) -> Dict[str, Any]:
    """
    Probe the ports in parallel. Suspected when every one accepted and stayed silent even after a
    request, and accepts_all when every one answered, which points at the target itself.
    """
    results: List[str] = ["closed"] * len(ports)
    answer_lists: List[List[str]] = [[] for _ in ports]

    def run(i: int, port: int) -> None:
        try:
            results[i] = _proxy_probe(ip, port, timeout, answer_lists[i])
        except Exception:
            results[i] = "closed"

    threads = [threading.Thread(target=run, args=(i, p), daemon=True) for i, p in enumerate(ports)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    suspected = bool(ports) and all(r == "silent_open" for r in results)
    accepts_all = bool(ports) and all(r in ("data", "answered") for r in results)
    answers = [a for lst in answer_lists for a in lst]
    return {"ports": list(ports), "results": results, "suspected": suspected, "accepts_all": accepts_all,
            "answers": answers}


# ------------------------
# Finding live hosts in a range
# ------------------------
# A host counts as up when it answers a ping, refuses a connection with a reset, or accepts
# one. On a network that accepts every connection itself, only the first two are evidence.
DISCOVERY_PORTS = (22, 80, 443, 445)
DISCOVERY_WORKERS = 64


# Python does not export this Linux option, which hands the TTL of each reply over as ancillary data.
_IP_RECVTTL = getattr(socket, "IP_RECVTTL", 12)


def icmp_ping(ip: str, timeout: float) -> Tuple[Optional[bool], Optional[int]]:
    """
    Send one echo request through an unprivileged ICMP socket and return whether a reply
    came and its TTL. Linux and Android allow these sockets without root when the system
    permits it, and the first value is None when such sockets are not available here.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except (OSError, AttributeError):
        return None, None
    ttl: Optional[int] = None
    try:
        s.settimeout(timeout)
        if _udp_recverr_supported():
            try:
                s.setsockopt(socket.IPPROTO_IP, _IP_RECVTTL, 1)
            except OSError:
                pass
        # Connected, the socket only receives replies from ip. On macOS an ICMP socket
        # otherwise sees the replies of every other ping running at the same time.
        s.connect((ip, 0))
        s.send(b"\x08\x00\x00\x00\x00\x00\x00\x01barescan")
        recvmsg = getattr(s, "recvmsg", None)
        if recvmsg is not None:
            data, anc, _, _ = recvmsg(1024, socket.CMSG_SPACE(4))
            for level, kind, value in anc:
                if level == socket.IPPROTO_IP and kind == 2 and len(value) >= 4:   # IP_TTL
                    ttl = struct.unpack("i", value[:4])[0]
        else:
            data = s.recv(1024)
        # macOS hands back the IP header too, Linux only the ICMP message.
        if len(data) >= 20 and data[0] >> 4 == 4:
            ttl = data[8]
            data = data[(data[0] & 0x0F) * 4:]
        if not data or data[0] != 0:
            return False, None
        return True, ttl
    except OSError:
        return False, None
    finally:
        s.close()


def icmp_echo(ip: str, timeout: float) -> Optional[bool]:
    """Only whether the ping was answered, for callers that do not need the TTL."""
    return icmp_ping(ip, timeout)[0]


_TTL_HINTS = ((64, "Unix-like", "Linux, Android, macOS or iOS"), (128, "Windows", "Windows"),
              (255, "Network device", "Network device such as a router, or Solaris"))


def ttl_hint(ttl: Optional[int]) -> Optional[Dict[str, Any]]:
    """
    Guess the starting TTL of a reply as the smallest common default at or above it. The
    difference is the number of routers on the way, so this is only a rough hint.
    """
    if ttl is None or not 0 < ttl <= 255:
        return None
    initial, family, hint = next(row for row in _TTL_HINTS if ttl <= row[0])
    return {"ttl": ttl, "initial_ttl": initial, "hops": initial - ttl, "os_family": family, "os_hint": hint}


def _discovery_connect(ip: str, port: int, timeout: float) -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return "none"
    try:
        s.settimeout(timeout)
        err = s.connect_ex((ip, port))
    except OSError:
        return "none"
    finally:
        s.close()
    if err == 0:
        return "open"
    return "reset" if err == errno.ECONNREFUSED else "none"


def _throttled(show: Callable[[int, int, int], None], interval: float = 0.1) -> Callable[[int, int, int], None]:
    """Pass at most one update per interval to show, but always the first and the last one."""
    last = [-1e9]

    def call(done: int, total: int, up: int) -> None:
        now = time.monotonic()
        if done >= total or now - last[0] >= interval:
            last[0] = now
            show(done, total, up)
    return call


def _local_address_for(ip: str) -> Optional[str]:
    """The address this device would use to reach ip. Connecting a UDP socket sends nothing."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return None
    try:
        s.connect((ip, 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def discover_hosts(ips: List[str], timeout: float, trust_open: bool = True,
                   found: Optional[Dict[str, str]] = None,
                   progress: Optional[Callable[[int, int, int], None]] = None,
                   ttls: Optional[Dict[str, int]] = None, use_icmp: bool = True) -> Dict[str, str]:
    """
    Hosts are written into found as they turn up, so that after Ctrl-C the caller still
    knows them. The jobs that have not started yet are dropped at that point.
    """
    up: Dict[str, str] = found if found is not None else {}
    lock = threading.Lock()
    stop = threading.Event()

    done = [0]

    def job(ip: str, port: Optional[int]) -> None:
        try:
            run(ip, port)
        finally:
            with lock:
                done[0] += 1
                if progress is not None and not stop.is_set():
                    progress(done[0], len(jobs), len(up))

    def run(ip: str, port: Optional[int]) -> None:
        with lock:
            if ip in up or stop.is_set():
                return
        if port is None:
            answered, ttl = icmp_ping(ip, timeout)
            reason = "icmp" if answered else ""
            if answered and ttl is not None and ttls is not None:
                with lock:
                    ttls[ip] = ttl
        else:
            outcome = _discovery_connect(ip, port, timeout)
            reason = {"reset": "tcp-reset", "open": "tcp-open" if trust_open else ""}.get(outcome, "")
        if reason:
            with lock:
                up.setdefault(ip, reason)

    jobs = ([(ip, None) for ip in ips] if use_icmp else []) + [(ip, port) for port in DISCOVERY_PORTS for ip in ips]
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=DISCOVERY_WORKERS)
    futs = [ex.submit(job, ip, port) for ip, port in jobs]
    try:
        for fut in futs:
            fut.result()
    except KeyboardInterrupt:
        # Under the lock, so that no worker writes the progress line after this point.
        with lock:
            stop.set()
        for fut in futs:
            fut.cancel()
        ex.shutdown(wait=False)
        raise
    ex.shutdown(wait=True)
    return {ip: up[ip] for ip in ips if ip in up}


# ------------------------
# DNS interception check before the scan
# ------------------------
# Some networks answer every DNS query themselves, whatever address it was sent to. A query to
# an address reserved for documentation (RFC 5737) reaches no real host, so any answer to it
# must come from the network in between.
DNS_CHECK_TARGET = ("192.0.2.1", 53)
DNS_INTERCEPT_WARNING = ("[!] A DNS query to an unused test address (192.0.2.1) got an answer. "
                         "The local network probably answers DNS itself, so a UDP 53 answer below "
                         "may not come from the target.")


def dns_intercept_check(name: str, timeout: float) -> Dict[str, Any]:
    query = build_dns_query_qname(name)
    answered = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return {"address": DNS_CHECK_TARGET[0], "answered": False}
    try:
        s.settimeout(timeout)
        s.sendto(query, DNS_CHECK_TARGET)
        data, _ = s.recvfrom(4096)
        answered = len(data) >= 12 and data[:2] == query[:2] and bool(data[2] & 0x80)
    except OSError:
        pass
    finally:
        s.close()
    return {"address": DNS_CHECK_TARGET[0], "answered": answered}


# ------------------------
# Target going silent mid-scan
# ------------------------
# Some networks block a destination after a burst of connects. From then on every connect times
# out and every port would read as filtered. After a run of filtered ports, one connect to a port
# that answered earlier tells a real filtered range from a target that stopped answering.
SILENCE_RUN = 20


class SilenceDetector:
    """Sees finished results in completion order. Used from the main thread only."""

    def __init__(self, run_limit: int = SILENCE_RUN, recover: bool = False) -> None:
        self.run_limit = run_limit
        # with --keep-going an answer after a confirmed block means the block has lifted
        self.recover = recover
        self._lifted = 0
        self.canary_port: Optional[int] = None
        self._canary_open = False
        self.run_ports: List[int] = []
        self.confirmed = False
        self._checks = 0
        self._after: Optional[int] = None

    def note(self, rec: Dict[str, Any]) -> bool:
        """Record one result. True when a canary check is due."""
        if rec.get("proto") != "tcp":
            return False
        state = rec.get("state")
        if state in ("open", "closed") and self.confirmed:
            if self.recover:
                self.confirmed = False
                self._lifted += 1
                self.run_ports = []
            return False
        if state in ("open", "closed"):
            # an open port is the better canary, it answers with a full handshake
            if state == "open" or not self._canary_open:
                self.canary_port = rec.get("port")
                self._canary_open = state == "open"
            self.run_ports = []
            return False
        if state != "filtered" or self.canary_port is None or self.confirmed:
            return False
        self.run_ports.append(rec.get("port"))
        return len(self.run_ports) >= self.run_limit

    def check(self, answered: bool, finished: int) -> None:
        """Result of the canary connect. finished is how many tasks had finished by then."""
        self._checks += 1
        if answered:
            # those ports really are filtered. Wait for a longer run before the next check, so a
            # firewalled host with one open port does not get a canary every few ports
            self.run_ports = []
            self.run_limit *= 2
        else:
            self.confirmed = True
            self._after = finished

    def stats(self) -> Dict[str, Any]:
        return {"checks": self._checks, "confirmed": self.confirmed, "canary_port": self.canary_port,
                "after_finished": self._after, "lifted": self._lifted}


def canary_answers(ip: str, port: int, timeout: float, attempts: int = 2) -> bool:
    """Up to attempts connects with the retry timeout. False only when every one times out,
    so a single lost packet does not stop the scan."""
    for i in range(max(1, attempts)):
        if i:
            time.sleep(0.5)
        if _canary_once(ip, port, timeout):
            return True
    return False


def _canary_once(ip: str, port: int, timeout: float) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(retry_timeout(timeout))
        try:
            err = s.connect_ex((ip, port))
        except socket.timeout:
            return False
        except OSError as e:
            err = e.errno if isinstance(e.errno, int) else None
        except Exception:
            err = None
        return _connect_outcome(err) != "timeout"
    finally:
        try:
            s.close()
        except OSError:
            pass


# ------------------------
# --deep budget for silent ports
# ------------------------
# Behind a SYN proxy or tarpit dozens of open ports send nothing at all, and trying every probe
# on each of them costs hundreds of connections. Only the first few silent ports get the full
# table. Ports that sent some bytes are not limited.
DEEP_SILENT_BUDGET = 8


class DeepBudget:
    """Scan-wide, thread-safe count of silent ports that got every probe."""

    def __init__(self, limit: int = DEEP_SILENT_BUDGET, enabled: bool = True) -> None:
        self.limit = limit
        self.enabled = enabled
        self._lock = threading.Lock()
        self._used = 0
        self._skipped = 0

    def take(self, tarpit_suspected: bool = False) -> bool:
        with self._lock:
            if tarpit_suspected or (self.enabled and self._used >= self.limit):
                self._skipped += 1
                return False
            self._used += 1
            return True

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {"budget": self.limit if self.enabled else None,
                    "silent_probed": self._used, "skipped": self._skipped}


_LOCAL_ERRNOS = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.EADDRNOTAVAIL, errno.ENOMEM}
_TIMEOUT_ERRNOS = {errno.EAGAIN, errno.EWOULDBLOCK, errno.ETIMEDOUT}


def _connect_outcome(err: Optional[int]) -> str:
    """Classify a connect() result for the limiter: "answer", "timeout" or "local"."""
    if err in _TIMEOUT_ERRNOS:
        return "timeout"
    if err in _LOCAL_ERRNOS:
        return "local"
    # success, RST, ICMP unreachable and anything unknown all came from the network
    return "answer"


def tcp_scan_one(ip: str, port: int, timeout: float, retries: int, need_banner: bool, host_header: str,
                 deep: bool = False, limiter: Optional[AdaptiveLimiter] = None,
                 tarpit: Optional[TarpitDetector] = None,
                 deep_budget: Optional[DeepBudget] = None) -> Dict[str, Any]:
    r: Dict[str, Any] = {"proto": "tcp", "port": port, "service": COMMON_PORTS.get(port, ""), "state": "closed", "banner": ""}
    last_err: Union[int, str, None] = None
    attempt = 0
    local_retried = False
    while attempt < max(1, retries):
        s = None
        exc: Optional[BaseException] = None
        err: Optional[int] = None
        ticket = limiter.acquire() if limiter is not None else None
        released = False
        try:
            t0 = time.monotonic()
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout)
                err = s.connect_ex((ip, port))
            except Exception as e:
                exc = e
                err = e.errno if isinstance(e, OSError) and isinstance(e.errno, int) else None
            outcome = _connect_outcome(err)
            if limiter is not None:
                # only a SYN-ACK or RST from the target says how fast the target answers
                rtt = time.monotonic() - t0 if exc is None and err in (0, errno.ECONNREFUSED) else None
                limiter.release(outcome, rtt, ticket)
                released = True
        finally:
            if limiter is not None and not released:
                limiter.release("answer", None, ticket)

        if outcome == "local":
            # our own resources ran out, the port was never really tried
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
            if not local_retried:
                local_retried = True
                time.sleep(0.05)
                continue
            r["state"] = "error"
            r["_err"] = str(exc) if exc is not None else os.strerror(err or 0)
            return r
        local_retried = False
        attempt += 1

        if exc is not None:
            last_err = str(exc)
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
            continue
        if err == 0:
            r["state"] = "open"
            if tarpit is not None:
                tarpit.port_done("open")
            if need_banner and tarpit is not None and not tarpit.should_probe(port):
                # SYN proxy / tarpit suspected: one connection is all this port gets
                r["responsive"] = False
                r["note"] = "probing skipped (tarpit suspected)"
                tarpit.note_skipped()
            elif need_banner:
                # Default: the handshake completed but no data has arrived yet.
                # This is the main signal for SYN-proxy / ISP tarpit detection.
                r["responsive"] = False
                try:
                    # The open socket becomes the pipeline's first connection
                    gate = None
                    wait = None
                    if deep and deep_budget is not None:
                        gate = lambda: deep_budget.take(tarpit is not None and tarpit.suspected)
                        # --probe-all disables the budget and keeps the full wait too
                        if deep_budget.enabled:
                            wait = DEEP_SILENT_WAIT
                    res = tcp_probe(ip, port, timeout, host_header, existing_sock=s, deep=deep,
                                    deep_gate=gate, deep_wait=wait)
                    if res.deep_skipped:
                        r["note"] = "deep skipped (many silent ports)"
                    r["banner"] = res.text[:4000]
                    r["probe"] = res.probe
                    r["service"] = _merge_service_name(r["service"], res.service)
                    if res.tls is not None:
                        r["tls"] = res.tls
                    if res.fp:
                        r["_probe_fp"] = res.fp
                        # decoded binary reply: keep the readable summary (signing, encryption, domain ...)
                        r["probe_summary"] = res.text
                    if res.extra:
                        r.update(res.extra)
                        r.setdefault("probe_summary", res.text)
                    if res.raw:
                        r["_raw_banner"] = res.raw
                        r["responsive"] = True   # we got real bytes, so there is an application layer
                except Exception:
                    r["banner"] = r.get("banner", "")
                if tarpit is not None:
                    tarpit.probe_done(bool(r.get("responsive")))
            try:
                s.close()
            except Exception:
                pass
            return r
        last_err = err
        try:
            s.close()
        except Exception:
            pass
    # Map last errno to a more precise state:
    #   ECONNREFUSED       → "closed"   (real RST from target)
    #   EAGAIN/EWOULDBLOCK → "filtered" (Python translates connect timeout to this)
    #   ETIMEDOUT          → "filtered" (kernel-level connect timeout)
    #   EHOSTUNREACH/ENETUNREACH → "filtered" (ICMP unreach received)
    # Anything else (or non-int from exception path) stays "closed" as a conservative
    # default, but we keep the raw error in _err so post-hoc analysis is possible.
    if last_err is not None:
        r["_err"] = str(last_err)
        if isinstance(last_err, int):
            if last_err == errno.ECONNREFUSED:
                r["state"] = "closed"
            elif last_err in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ETIMEDOUT,
                              errno.EHOSTUNREACH, errno.ENETUNREACH):
                r["state"] = "filtered"
            # else: leave as "closed" default
    if tarpit is not None:
        tarpit.port_done(r["state"])
    return r

# Errors the kernel derives from ICMP unreachable messages other than port unreachable
_UDP_FILTERED_ERRNOS = (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENOPROTOOPT,
                        errno.EHOSTDOWN, getattr(errno, "ENONET", errno.EHOSTUNREACH))
# Python does not export this Linux socket option, and the number means something else on BSD
_IP_RECVERR = getattr(socket, "IP_RECVERR", 11)


def _udp_recverr_supported() -> bool:
    return sys.platform.startswith(("linux", "android"))


def _udp_error_state(err: OSError) -> str:
    """
    The kernel reports an ICMP error for our datagram on the next send or recv.
    Port unreachable means nothing listens, while host or network unreachable
    and admin prohibited mean that a filter is in the way.
    """
    if err.errno == errno.ECONNREFUSED:
        return "closed"
    if err.errno in _UDP_FILTERED_ERRNOS:
        return "filtered"
    return "error"


def udp_scan_one(ip: str, port: int, timeout: float, dns_query_for: Optional[str] = None, need_banner: bool = False) -> Dict[str, Any]:
    r: Dict[str, Any] = {"proto": "udp", "port": port, "service": UDP_PORTS.get(port) or COMMON_PORTS.get(port, ""),
                         "state": "open|filtered", "banner": ""}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as e:
        r["state"], r["_err"] = "error", str(e)
        return r
    try:
        s.settimeout(timeout)
        payload = b"\x00"
        if port == 53:
            payload = build_dns_query_qname(dns_query_for)
        elif port == 123:
            payload = b"\x1b" + b"\x00" * 47
        elif port == 161:
            payload = b"\x30\x0c\x02\x01\x01\x04\x06public\xa0\x00\x02\x01\x00"
        elif port == 69:
            payload = b"\x00\x01" + b"test" + b"\x00" + b"octet" + b"\x00"
        # With IP_RECVERR an unconnected socket still learns about ICMP errors and
        # also accepts a reply from another address of a multihomed host. Without
        # it, a connected socket is the portable way to see the errors.
        recverr = False
        if _udp_recverr_supported():
            try:
                s.setsockopt(socket.IPPROTO_IP, _IP_RECVERR, 1)
                recverr = True
            except OSError:
                pass
        # A failure while sending is local (no route, a local firewall, a broadcast
        # address) and says nothing about the port, so it is reported as an error.
        try:
            if recverr:
                s.sendto(payload, (ip, port))
            else:
                s.connect((ip, port))
                s.send(payload)
        except OSError as e:
            r["state"], r["_err"] = "error", str(e)
            return r
        try:
            if recverr:
                data, addr = s.recvfrom(4096)
                if addr and addr[0] != ip:
                    r["note"] = f"udp response from {addr[0]}"
            else:
                data = s.recv(4096)
        except socket.timeout:
            return r
        except OSError as e:
            r["state"] = _udp_error_state(e)
            if r["state"] == "error":
                r["_err"] = str(e)
            return r
        if data:
            r["state"] = "open"
            r["_raw_banner"] = data

            # Protocol-specific parsing for readable banner
            if port == 53:
                parsed = _parse_dns_response(data, dns_query_for or "")
                if parsed:
                    r["banner"] = parsed.get("summary", "")
                    # Stash structured fields for JSON
                    for k in ("dns_rcode_name", "dns_ancount", "dns_answers"):
                        if k in parsed:
                            r[k] = parsed[k]
                else:
                    r["banner"] = data.decode("latin-1").strip()[:4000]
            elif port == 123:
                parsed = _parse_ntp_response(data)
                if parsed:
                    r["banner"] = parsed.get("summary", "")
                    for k in ("ntp_version", "ntp_stratum", "ntp_mode", "ntp_ref"):
                        if k in parsed:
                            r[k] = parsed[k]
                else:
                    r["banner"] = data.decode("latin-1").strip()[:4000]
            else:
                try:
                    r["banner"] = data.decode("latin-1").strip()[:4000]
                except Exception:
                    r["banner"] = repr(data)[:200]

    except Exception as e:
        r["state"] = "error"
        r["_err"] = str(e)
    finally:
        try:
            s.close()
        except OSError:
            pass
    return r

# ------------------------
# Retry of silent UDP ports
# ------------------------

UDP_RETRY_MAX = 64
UDP_RETRY_WORKERS = 2


def pick_udp_retry(udp_results: List[Dict[str, Any]]) -> List[int]:
    """
    Hosts rate-limit their ICMP errors, so a quick scan can leave closed ports
    looking silent. A retry only makes sense once some port came back closed,
    because that shows ICMP gets through at all.
    """
    if not any(r.get("state") == "closed" for r in udp_results):
        return []
    silent = sorted(r["port"] for r in udp_results if r.get("state") == "open|filtered")
    return silent[:UDP_RETRY_MAX]


def retry_udp(ip: str, ports: List[int], timeout: float, dns_query_for: Optional[str],
              need_banner: bool, results: Optional[Dict[int, Dict[str, Any]]] = None) -> Dict[int, Dict[str, Any]]:
    """
    Records are written into results as they finish, so that after Ctrl-C the
    caller still has the ports that were done. Queued ports are cancelled then.
    """
    out = results if results is not None else {}
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=UDP_RETRY_WORKERS)
    futs = {ex.submit(udp_scan_one, ip, port, timeout, dns_query_for, need_banner): port for port in ports}
    try:
        for fut in concurrent.futures.as_completed(futs):
            out[futs[fut]] = fut.result()
    except KeyboardInterrupt:
        for fut in futs:
            fut.cancel()
        ex.shutdown(wait=False)
        raise
    ex.shutdown(wait=True)
    return out


# ------------------------
# Main
# ------------------------
def _os_guess_text(rec: Dict[str, Any], banner_text: str) -> str:
    """
    The text a record adds to the banner OS guess. An SMB summary with host and domain names
    adds nothing, so that a machine called UBUNTU-OLD is not taken for an Ubuntu host.
    """
    if any(rec.get(k) for k in ("smb_name", "smb_domain", "rdp_name", "rdp_domain")):
        return ""
    return banner_text


def render_record(rec: Dict[str, Any], args: argparse.Namespace, clean_host: str,
                  all_banner_texts: List[str]) -> str:
    """Fill fingerprint and preview fields of a result and return its console line."""
    # prepare banner_text for fingerprinting/preview
    banner_text = rec.get("banner","") or ""
    if not banner_text and rec.get("_raw_banner") is not None:
        try:
            banner_text = rec["_raw_banner"].decode("latin-1")
        except Exception:
            banner_text = repr(rec["_raw_banner"])

    guess_text = _os_guess_text(rec, banner_text)
    if guess_text:
        all_banner_texts.append(guess_text)

    # fingerprinting when requested
    if args.fingerprint:
        # a handler that decoded a binary reply already knows the answer
        info = rec.pop("_probe_fp", None) or fingerprint_banner(
            rec.get("port"), banner_text, rec.get("_raw_banner"),
            service_hint=rec.get("service", ""))
        if info:
            rec["fp_service"] = info.get("fp_service","")
            rec["fp_product"] = info.get("fp_product","")
            rec["fp_version"] = info.get("fp_version","?")
            mproto = None
            if info.get("fp_service"):
                mproto = re.search(r"([A-Za-z]+)\s*([0-9\.]+)", info.get("fp_service"))
            if mproto:
                rec["fp_protocol"] = mproto.group(1)
                rec["fp_proto_version"] = mproto.group(2)
            else:
                rec["fp_protocol"] = ""
                rec["fp_proto_version"] = ""
            # also take fp_note if present (the HTTP no-Server branch)
            if info.get("fp_note"):
                rec["fp_note"] = info.get("fp_note")
        else:
            rec.setdefault("fp_service", "")
            rec.setdefault("fp_product", "")
            rec.setdefault("fp_version", "")
            rec.setdefault("fp_protocol", "")
            rec.setdefault("fp_proto_version", "")

        # ISP transparent-proxy / aile filtresi tespiti:
        # if the Location header of a 30x reply points to a host unrelated to the target,
        # there is an interceptor at the edge.
        note = rec.get("fp_note", "") or ""
        m_redir = re.search(r"https?://([^/\s]+)", note)
        if m_redir:
            redir_host = m_redir.group(1).split(":")[0].lower()
            tgt = (clean_host or "").lower()
            # suspicious unless it is tgt itself or a subdomain of it
            if tgt and redir_host != tgt \
               and not redir_host.endswith("." + tgt) \
               and not tgt.endswith("." + redir_host):
                rec["isp_intercept_suspected"] = True
                rec["isp_intercept_redirect"] = redir_host

    # --- Build the console preview ---
    # format_line uses fp_product directly if present, so
    # console_preview only matters without fp_product (banner fallback).
    console_preview = ""
    show_preview_flag = False

    # for UDP DNS/NTP the parser already made a readable summary, use it directly
    if rec.get("proto") == "udp" and rec.get("port") in (53, 123) and rec.get("banner"):
        console_preview = rec.get("banner", "")
        show_preview_flag = True
    elif not rec.get("fp_product") and args.banner:
        # no fp_product, try to show something from the banner
        if rec.get("port") == 3306:
            # MySQL/MariaDB: binary handshake'ten okunabilir preview üret
            raw_hs = rec.get("_raw_banner")
            if raw_hs:
                try:
                    parsed = _parse_mysql_handshake_raw(raw_hs)
                    if parsed:
                        p   = parsed.get("proto")
                        ver = parsed.get("version") or parsed.get("pack") or "?"
                        prod = parsed.get("product") or "MySQL"
                        console_preview = (
                            f"MySQL / {p}  / {prod} {ver}" if p else f"{prod} {ver}"
                        )
                        show_preview_flag = True
                except Exception:
                    pass
        if not console_preview:
            raw = rec.get("_raw_banner")
            shown = _readable(raw) if isinstance(raw, bytes) and raw else banner_text
            console_preview = console_preview_from_banner(shown, rec.get("port"))
            show_preview_flag = bool(console_preview)

    # attach console preview for JSON
    rec["_console_preview"] = console_preview
    return format_line(rec, show_preview_flag, console_preview)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Ordered TCP/UDP scanner with fingerprint and banner options.")
    p.add_argument("target", help="domain, IP, URL, or an IPv4 range such as 192.168.1.0/24")
    p.add_argument("-p", "--ports", default="", help="comma list or range e.g. '22,80' or '1-1024' (default: common set)")
    p.add_argument("--udp", action="store_true", help="scan both TCP and UDP (TCP+UDP)")
    p.add_argument("--udp-only", action="store_true", help="scan only UDP (no TCP)")
    p.add_argument("--udp-ports", default=None,
                   help="UDP ports to scan, same syntax as -p (default: -p if given, else the common UDP set)")
    p.add_argument("--timeout", "-t", type=_parse_timeout, default=1.0, help="per-port timeout (s)")
    p.add_argument("--threads", "-T", type=int, default=200, help="worker threads (upper limit for adaptive concurrency)")
    p.add_argument("--no-adaptive", action="store_true",
                   help="use a fixed number of concurrent connects (--threads) instead of adapting to the network")
    p.add_argument("--fingerprint", action="store_true", help="run banner-based fingerprinting (console + JSON fields)")
    p.add_argument("--banner", action="store_true", help="grab full banners (JSON); console shows short preview only when fingerprint not used")
    p.add_argument("--raw", action="store_true", help="include raw banner bytes (base64) in JSON output (use with --banner)")
    p.add_argument("--retries", type=int, default=1, help="connect retries")
    p.add_argument("--deep", action="store_true",
                   help="try every probe on ports that stay unidentified, completely silent ports only for the first "
                        f"{DEEP_SILENT_BUDGET} and with a short wait per probe (more connections)")
    p.add_argument("--probe-all", action="store_true",
                   help="probe every open port even when a tarpit or SYN proxy is suspected, and lift the --deep "
                        "limit and short wait for silent ports (more connections, slower)")
    p.add_argument("--no-retry-filtered", action="store_true",
                   help="do not retry filtered TCP ports once more at the end")
    p.add_argument("--no-proxy-check", action="store_true",
                   help="skip the checks for a local network that answers TCP connections or DNS queries itself")
    p.add_argument("--no-ping", action="store_true",
                   help="send no ICMP at all, so no TTL hint and, in a range scan, discovery by TCP only")
    p.add_argument("--no-discovery", action="store_true",
                   help="with a range target, scan every address instead of only the hosts that answered")
    p.add_argument("--keep-going", action="store_true",
                   help="keep scanning when the target stops answering mid-scan (default is to stop)")
    p.add_argument("--open", action="store_true", help="print only open ports")
    p.add_argument("--json", help="write results to JSON file")
    p.add_argument("--dns-domain", default=None, help="custom domain used for UDP/53 queries (overrides using target if specified)")
    return p


def write_json(path: str, out: Dict[str, Any]) -> None:
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(out, f, ensure_ascii=False, indent=2)
        print(f"Results written to {path}")
    except Exception as e:
        print(f"[!] JSON write failed: {e}")


def scan_host(args: argparse.Namespace, ip: str, clean_host: str, display_target: str,
              scan_tcp: bool, scan_udp: bool, tcp_ports: List[int], udp_ports: List[int],
              prechecks: Optional[Dict[str, Any]] = None,
              state: Optional[Dict[str, Any]] = None, range_mode: bool = False,
              ping: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """
    Scan one address and print its results. Returns the JSON object for the scan when
    --json is given. In a range scan the network checks ran once before, and prechecks
    carries their results so that they are neither repeated nor printed again.
    """
    # host_header for HTTP probes: use clean hostname (not raw URL)
    host_header = clean_host

    domain_for_query = args.dns_domain if args.dns_domain else (clean_host if "." in clean_host else "www.example.com")
    if not _valid_dns_name(domain_for_query):
        domain_for_query = "www.example.com"
    ports = sorted(set(tcp_ports) | set(udp_ports))

    ordered_keys = []
    tcp_set, udp_set = set(tcp_ports), set(udp_ports)
    for port in ports:
        if port in tcp_set:
            ordered_keys.append(("tcp", port))
        if port in udp_set:
            ordered_keys.append(("udp", port))

    results_map: Dict[Tuple[str,int], Optional[Dict[str,Any]]] = {k: None for k in ordered_keys}
    total_tasks = len(ordered_keys)

    scan_type_str = "UDP only" if (scan_udp and not scan_tcp) else ("TCP+UDP" if (scan_udp and scan_tcp) else "TCP only")
    if not range_mode:
        print(f"Target: {display_target} → {ip}")
    limiter = AdaptiveLimiter(args.threads, adaptive=not args.no_adaptive)
    threads_str = str(args.threads) if args.no_adaptive else f"adaptive (max {args.threads})"
    print(f"Scan type: {scan_type_str}  Ports: {len(ports)}  Threads: {threads_str}  Timeout: {args.timeout}s")
    start_ts = datetime.now(timezone.utc).isoformat()
    start_time = time.time()

    # --deep only makes sense with probing, so it switches probing on by itself
    need_banner_flag = (args.banner or args.fingerprint or args.deep)
    tarpit = TarpitDetector(enabled=not args.probe_all) if need_banner_flag else None
    deep_budget = DeepBudget(enabled=not args.probe_all) if args.deep else None
    tarpit_warned = False
    interrupted = False
    retry_stats: Optional[Dict[str, Any]] = None

    future_to_key: Dict[Any, Tuple[str,int]] = {}
    all_banner_texts: List[str] = []

    actual_threads = min(args.threads, total_tasks) if total_tasks > 0 else 1
    progress = Progress()
    done_tasks = 0
    silence = SilenceDetector(recover=args.keep_going) if scan_tcp else None
    stop_event = threading.Event()

    def not_scanned_rec(proto: str, port: int) -> Dict[str, Any]:
        return {"proto": proto, "port": port, "service": COMMON_PORTS.get(port, ""), "state": "not_scanned",
                "banner": "", "note": "not scanned (target stopped answering)"}

    def guarded(fn: Callable[..., Dict[str, Any]], proto: str, port: int, *a: Any) -> Dict[str, Any]:
        # tasks that start after a confirmed stop, or that were waiting for a limiter slot, never connect
        if stop_event.is_set():
            return not_scanned_rec(proto, port)
        try:
            return fn(*a)
        except ScanStopped:
            return not_scanned_rec(proto, port)

    def mark_silent(rec: Optional[Dict[str, Any]]) -> None:
        if rec is None or rec.get("state") != "filtered":
            return
        note = "target stopped answering"
        if note not in rec.get("note", ""):
            rec["note"] = f"{rec['note']}, {note}" if rec.get("note") else note

    proxy_res: Optional[Dict[str, Any]] = None
    dns_res: Optional[Dict[str, Any]] = None
    ping_box: Dict[str, Any] = {}
    ping_thread: Optional[threading.Thread] = None

    def mark_dns_intercept(rec: Optional[Dict[str, Any]]) -> None:
        if not (dns_res and dns_res["answered"] and rec and rec.get("proto") == "udp"
                and rec.get("port") == 53 and rec.get("state") == "open"):
            return
        note = "answer may come from the network"
        rec["note"] = f"{rec['note']}, {note}" if rec.get("note") else note

    try:
        # One ping gives the TTL for a rough OS hint. A range scan already has it from discovery.
        if not range_mode and not args.no_ping:
            ping_thread = threading.Thread(target=lambda: ping_box.update(res=icmp_ping(ip, args.timeout)), daemon=True)
            ping_thread.start()
        # The DNS check runs in its own thread, so that it overlaps with the proxy check when TCP is scanned too.
        dns_box: Dict[str, Any] = {}
        dns_thread = None
        if prechecks is not None:
            proxy_res, dns_res = prechecks.get("syn_proxy"), prechecks.get("dns_intercept")
        if 53 in udp_ports and not args.no_proxy_check and prechecks is None:
            dns_thread = threading.Thread(
                target=lambda: dns_box.update(res=dns_intercept_check(domain_for_query, args.timeout)),
                daemon=True)
            dns_thread.start()
        if scan_tcp and not args.no_proxy_check and prechecks is None:
            proxy_res = proxy_check(ip, pick_proxy_ports(tcp_ports), args.timeout)
            if proxy_res["suspected"]:
                print(PROXY_WARNING)
            elif proxy_res.get("accepts_all"):
                print(ACCEPT_ALL_NOTICE)
        if dns_thread is not None:
            dns_thread.join()
            dns_res = dns_box.get("res")
            if dns_res and dns_res["answered"]:
                print(DNS_INTERCEPT_WARNING)
        with concurrent.futures.ThreadPoolExecutor(max_workers=actual_threads) as ex:
            for proto, port in ordered_keys:
                if proto == "tcp":
                    fut = ex.submit(guarded, tcp_scan_one, proto, port, ip, port, args.timeout, args.retries,
                                    need_banner_flag, host_header, args.deep, limiter, tarpit, deep_budget)
                else:
                    fut = ex.submit(guarded, udp_scan_one, proto, port, ip, port, args.timeout, domain_for_query,
                                    need_banner_flag)
                future_to_key[fut] = (proto, port)

            next_index = 0
            for fut in concurrent.futures.as_completed(future_to_key):
                key = future_to_key[fut]
                try:
                    r = not_scanned_rec(*key) if fut.cancelled() else fut.result()
                except Exception as e:
                    r = {"proto": key[0], "port": key[1], "service": COMMON_PORTS.get(key[1], ""), "state": "error", "_err": str(e), "banner": ""}
                results_map[key] = r
                done_tasks += 1
                mark_dns_intercept(r)

                if silence is not None and silence.confirmed and r.get("proto") == "tcp" \
                        and r.get("state") == "filtered":
                    mark_silent(r)
                elif silence is not None and silence.note(r):
                    progress.clear()
                    silence.check(canary_answers(ip, silence.canary_port, args.timeout), done_tasks)
                    if silence.confirmed:
                        for run_port in silence.run_ports:
                            mark_silent(results_map.get(("tcp", run_port)))
                        what = ("scanning the rest anyway" if args.keep_going
                                else "stopping. Use --keep-going to scan the rest anyway")
                        print(f"[!] Target stopped answering (port {silence.canary_port} no longer answers), {what}")
                        if not args.keep_going:
                            stop_event.set()
                            limiter.stop()
                            for f in future_to_key:
                                f.cancel()

                # flush ready results in order
                while next_index < total_tasks:
                    k = ordered_keys[next_index]
                    if results_map[k] is None:
                        break
                    rec = results_map[k]
                    next_index += 1

                    if rec.get("state") == "not_scanned":
                        # counted in the summary, listed in JSON, not printed one by one
                        continue
                    if (args.open or range_mode) and rec.get("state") != "open":
                        continue


                    progress.clear()
                    if tarpit is not None and tarpit.suspected and not tarpit_warned:
                        tarpit_warned = True
                        # probes already running when this was noticed still finish normally
                        print(f"[!] Tarpit suspected after {tarpit.stats()['after_probed_ports']} probed open ports, "
                              f"uncommon ports not probed yet will be skipped")
                    print(render_record(rec, args, clean_host, all_banner_texts))
                # only when a finished result is actually held back by a slower port
                if next_index < total_tasks and done_tasks > next_index:
                    wp, wport = ordered_keys[next_index]
                    progress.show(f"... {done_tasks}/{total_tasks} done, waiting for {wp.upper()} {wport}")

    except KeyboardInterrupt:
        interrupted = True
        progress.clear()
        print("\n[!] Interrupted by user.")
    except Exception as e:
        progress.clear()
        print(f"[!] Runtime error: {e}")
    progress.clear()

    # one slower try for filtered TCP ports, printed as its own block
    # retrying ports of a target that stopped answering only adds load
    silence_confirmed = silence is not None and silence.confirmed
    if scan_tcp and not args.no_retry_filtered and not interrupted and not silence_confirmed:
        tcp_results = [results_map[k] for k in ordered_keys if k[0] == "tcp" and results_map[k] is not None]
        retry_ports, common_only = pick_filtered_retry(tcp_results)
        answered = 0
        if retry_ports:
            print("\n--- Retry of filtered ports ---")
            retried: Dict[int, Dict[str, Any]] = {}
            try:
                retry_filtered(ip, retry_ports, args.timeout, need_banner_flag, host_header,
                               args.deep, tarpit, results=retried, deep_budget=deep_budget,
                               progress=lambda d, n: progress.show(f"... retry {d}/{n} done"))
            except KeyboardInterrupt:
                interrupted = True
                progress.clear()
                print("\n[!] Interrupted by user.")
            progress.clear()
            answer_states: Dict[str, int] = {}
            for port in ports:
                rec = retried.get(port)
                if rec is None:
                    continue
                if rec.get("state") == "error":
                    # a local error says nothing about the port, keep the filtered result
                    results_map[("tcp", port)]["retried"] = True
                    continue
                results_map[("tcp", port)] = rec
                if rec.get("state") == "filtered":
                    continue
                answered += 1
                answer_states[rec.get("state", "")] = answer_states.get(rec.get("state", ""), 0) + 1
                if (args.open or range_mode) and rec.get("state") != "open":
                    continue
                print(render_record(rec, args, clean_host, all_banner_texts))
            suffix = " (common ports only)" if common_only else ""
            # A range block lists no closed ports, so it says what the answers were instead.
            if range_mode and answer_states:
                suffix = " (" + ", ".join(f"{n} {st}" for st, n in sorted(answer_states.items())) + ")" + suffix
            print(f"Retried {len(retry_ports)} filtered ports, {answered} answered{suffix}")
        retry_stats = {"retried": len(retry_ports), "answered": answered, "common_only": common_only}

    udp_retry_stats: Optional[Dict[str, int]] = None
    if scan_udp and not args.no_retry_filtered and not interrupted and not silence_confirmed:
        udp_results = [results_map[k] for k in ordered_keys if k[0] == "udp" and results_map[k] is not None]
        udp_retry_ports = pick_udp_retry(udp_results)
        if udp_retry_ports:
            again: Dict[int, Dict[str, Any]] = {}
            try:
                progress.show(f"... retrying {len(udp_retry_ports)} silent UDP ports")
                retry_udp(ip, udp_retry_ports, args.timeout, domain_for_query, need_banner_flag, results=again)
            except KeyboardInterrupt:
                interrupted = True
                progress.clear()
                print("\n[!] Interrupted by user.")
            progress.clear()
            changed = [p for p in udp_retry_ports
                       if p in again and again[p].get("state") not in ("open|filtered", "error")]
            print("\n--- Retry of silent UDP ports ---")
            if changed:
                for port in changed:
                    mark_dns_intercept(again[port])
                    results_map[("udp", port)] = again[port]
                    if (args.open or range_mode) and again[port].get("state") != "open":
                        continue
                    print(render_record(again[port], args, clean_host, all_banner_texts))
            tried = len(again) if interrupted else len(udp_retry_ports)
            print(f"Retried {tried} silent UDP ports, {len(changed)} answered")
            udp_retry_stats = {"tried": tried, "changed": len(changed)}
            if interrupted:
                udp_retry_stats["interrupted"] = True

    end_time = time.time()
    finish_ts = datetime.now(timezone.utc).isoformat()

    # The ping ran next to the port scan, so its answer is only collected now.
    if ping_thread is not None:
        ping_thread.join()
        answered, ttl = ping_box.get("res", (None, None))
        ping = ttl_hint(ttl) if answered else None

    # OS guess
    os_guess = os_guess_from_banners(all_banner_texts) if all_banner_texts else None
    # The ping TTL is the roughest hint, so it only counts when no banner gave a guess.
    if os_guess is None and ping is not None:
        hops = f"{ping['hops']} hop" + ("" if ping["hops"] == 1 else "s")
        os_guess = {"os_family": ping["os_family"], "os_distro": "", "os_version": ping["os_hint"],
                    "os_version_note": f"from ping TTL {ping['ttl']}, {hops}"}
    # The build a Windows server reports over SMB or RDP is more exact than anything a banner
    # shows. SMB comes last in the loop, so its answer wins when both are there.
    for prefix, source in (("rdp_", "RDP"), ("smb_", "SMB")):
        win = next((r for r in results_map.values() if r and r.get(prefix + "os_build")), None)
        if win:
            os_guess = {"os_family": "Windows", "os_distro": "Windows",
                        "os_version": f"{win[prefix + 'os']} (build {win[prefix + 'os_build']})",
                        "os_version_note": f"from {source}"}
    if os_guess:
        family = os_guess.get("os_family", "")
        distro = os_guess.get("os_distro", "")
        ver = os_guess.get("os_version", "")
        note = os_guess.get("os_version_note", "")
        if family == "Windows" and distro == "Windows" and ver:
            print(f"\nOS guess: {ver}")
        elif distro:
            ver_str = f" {note}" if note else (f" {ver}" if ver else "")
            print(f"\nOS guess: {family} ({distro}{ver_str})")
        else:
            print(f"\nOS guess: {ver or family}" + (f" ({note})" if note else ""))

    # summary
    open_tcp = sum(1 for k,r in results_map.items() if r and r.get("proto")=="tcp" and r.get("state")=="open")
    if state is not None:
        state["interrupted"] = interrupted
        state["open"] = open_tcp + sum(1 for r in results_map.values()
                                       if r and r.get("proto") == "udp" and r.get("state") == "open")
    udp_count = lambda st: sum(1 for r in results_map.values() if r and r.get("proto") == "udp" and r.get("state") == st)
    open_udp, closed_udp, filtered_udp, open_filtered_udp = (
        udp_count("open"), udp_count("closed"), udp_count("filtered"), udp_count("open|filtered"))
    udp_line = f"UDP open: {open_udp}, closed: {closed_udp}, filtered: {filtered_udp}, open|filtered: {open_filtered_udp}"
    closed_tcp = sum(1 for k,r in results_map.items() if r and r.get("proto")=="tcp" and r.get("state")=="closed")
    filtered_tcp = sum(1 for k,r in results_map.items() if r and r.get("proto")=="tcp" and r.get("state")=="filtered")
    responsive_tcp = sum(
        1 for k,r in results_map.items()
        if r and r.get("proto")=="tcp" and r.get("state")=="open" and r.get("responsive") is True
    )
    handshake_only_tcp = sum(
        1 for k,r in results_map.items()
        if r and r.get("proto")=="tcp" and r.get("state")=="open" and r.get("responsive") is False
    )
    intercept_flagged = sum(
        1 for k,r in results_map.items()
        if r and r.get("isp_intercept_suspected")
    )
    print("\n--- Scan summary ---")
    if scan_tcp and not scan_udp:
        if args.open:
            print(f"TCP open: {open_tcp}")
        else:
            print(f"TCP open: {open_tcp}, closed: {closed_tcp}, filtered: {filtered_tcp}")
    elif scan_udp and not scan_tcp:
        if args.open:
            print(f"UDP open: {open_udp}")
        else:
            print(udp_line)
    else:
        if args.open:
            print(f"TCP open: {open_tcp}, UDP open: {open_udp}")
        else:
            print(f"TCP open: {open_tcp}, closed: {closed_tcp}, filtered: {filtered_tcp}; {udp_line}")
    # Responsive split is only meaningful when banner-grabbing is on.
    if args.banner and scan_tcp:
        print(f"TCP responsive: {responsive_tcp}, no-data: {handshake_only_tcp}")
        if handshake_only_tcp > 0 and responsive_tcp < handshake_only_tcp:
            print(f"[!] Many no-data ports - upstream SYN-proxy or tarpit likely.")
    if intercept_flagged > 0:
        print(f"[!] ISP intercept suspected: {intercept_flagged} port(s) redirected off-target.")
    # The warnings from before the scan can scroll away in a long scan, so they are repeated here.
    # In a range scan the range repeats this once at the end instead of after every host.
    if proxy_res is not None and proxy_res["suspected"] and prechecks is None:
        print("[!] The local network probably answers every TCP connection itself (SYN proxy), "
              "so open TCP ports may be fake")
    elif proxy_res is not None and proxy_res.get("accepts_all") and prechecks is None:
        print("[!] The target, or something on the way to it, accepts every port, so open TCP ports say little")
    udp53 = results_map.get(("udp", 53))
    if dns_res is not None and dns_res["answered"] and udp53 and udp53.get("state") == "open":
        print("[!] The local network answered a DNS query itself, so a UDP 53 answer may not come from the target")
    if tarpit is not None and scan_tcp and tarpit.stats()["skipped"] > 0:
        print(f"Tarpit: probing skipped on {tarpit.stats()['skipped']} open ports")
    if deep_budget is not None and scan_tcp and deep_budget.stats()["skipped"] > 0:
        print(f"Deep: skipped on {deep_budget.stats()['skipped']} silent ports (budget {deep_budget.limit})")
    not_scanned = sum(1 for r in results_map.values() if r and r.get("state") == "not_scanned")
    if silence_confirmed:
        sst = silence.stats()
        print(f"Silence: target stopped answering after {sst['after_finished']} finished ports, "
              f"{not_scanned} not scanned (checked port {sst['canary_port']})")
    elif silence is not None and silence.stats()["lifted"]:
        print(f"Silence: target stopped answering for a while and answered again later "
              f"(checked port {silence.stats()['canary_port']})")
    if scan_tcp and not args.no_adaptive:
        st = limiter.stats()
        print(f"Concurrency: min {st['min_window']}, max {st['max_window']}, slowdowns {st['slowdowns']}")
    print(f"Duration: {end_time - start_time:.2f}s")

    # JSON output
    if args.json:
        ordered_results = [
            results_map[k] for k in ordered_keys
            if results_map[k] is not None and (not args.open or results_map[k].get("state") == "open")
        ]
        include_banner = args.banner
        include_b64 = args.raw and args.banner
        sanitized = [sanitize_for_json(r, dns_query_for=domain_for_query, include_banner=include_banner, include_b64=include_b64) for r in ordered_results]

        summary = {
            "tcp_open": open_tcp,
            "udp_open": open_udp,
            "udp_closed": closed_udp,
            "udp_filtered": filtered_udp,
            "udp_open_filtered": open_filtered_udp,
            "total_results": len(results_map),
            "ports_scanned": ports,
            "scan_type": scan_type_str,
            "duration_s": round(end_time - start_time, 3)
        }

        out = {
            "target": clean_host,
            "ip": ip,
            "started_at_utc": start_ts,
            "finished_at_utc": finish_ts,
            "duration_s": round(end_time - start_time, 3),
            "summary": summary,
            "ports": ports,
            "tcp_ports": tcp_ports,
            "udp_ports": udp_ports,
            "scan_type": scan_type_str,
            "results": sanitized,
            "os_guess": os_guess or {}
        }
        if scan_tcp:
            out["concurrency"] = limiter.stats()
        if scan_tcp and tarpit is not None:
            out["tarpit"] = tarpit.stats()
        if retry_stats is not None:
            out["filtered_retry"] = retry_stats
        if udp_retry_stats is not None:
            out["udp_retry"] = udp_retry_stats
        if scan_tcp and deep_budget is not None:
            out["deep"] = deep_budget.stats()
        # A range scan keeps the network checks once at the top of its own file.
        if proxy_res is not None and not range_mode:
            out["syn_proxy"] = proxy_res
        if dns_res is not None and not range_mode:
            out["dns_intercept"] = dns_res
        if ping is not None:
            out["ping"] = ping
        if silence is not None and silence.stats()["checks"] > 0:
            out["silence"] = dict(silence.stats(), not_scanned=not_scanned)
        return out
    return None


def scan_range(args: argparse.Namespace, ips: List[str], scan_tcp: bool, scan_udp: bool) -> None:
    """
    Scan a CIDR range. The network checks run once, discovery picks the hosts that answer,
    and each of them then gets the normal scan in address order, one after another.
    """
    tcp_ports, udp_ports = scan_port_lists(args.ports, args.udp_ports, scan_tcp, scan_udp)
    if not tcp_ports and not udp_ports:
        print("[!] No ports to scan.")
        return
    print(f"Network: {args.target} ({len(ips)} addresses)")
    domain = args.dns_domain or "www.example.com"
    prechecks: Dict[str, Any] = {"syn_proxy": None, "dns_intercept": None}
    hosts: List[Dict[str, Any]] = []
    up: Dict[str, str] = {}
    ttls: Dict[str, int] = {}
    scanned = 0
    try:
        if not args.no_proxy_check:
            # Discovery makes TCP connects even in a UDP-only scan, so it needs the proxy check too.
            if scan_tcp or not args.no_discovery:
                prechecks["syn_proxy"] = proxy_check(ips[0], pick_proxy_ports(tcp_ports), args.timeout)
                if prechecks["syn_proxy"]["suspected"]:
                    print(PROXY_WARNING)
                elif prechecks["syn_proxy"].get("accepts_all"):
                    print(ACCEPT_ALL_NOTICE)
            if 53 in udp_ports:
                prechecks["dns_intercept"] = dns_intercept_check(domain, args.timeout)
                if prechecks["dns_intercept"]["answered"]:
                    print(DNS_INTERCEPT_WARNING)
        if args.no_discovery:
            targets = list(ips)
        else:
            # On a network that answers every connection itself, an accepted connection proves nothing.
            proxy = prechecks["syn_proxy"]
            progress = Progress()
            try:
                discover_hosts(ips, args.timeout, trust_open=not (proxy and proxy["suspected"]), found=up,
                               progress=_throttled(lambda d, n, u: progress.show(f"... discovery {d}/{n} done, {u} up")),
                               ttls=ttls, use_icmp=not args.no_ping)
            finally:
                progress.clear()
            up = {ip: up[ip] for ip in ips if ip in up}
            targets = list(up)
            if up:
                print(f"Hosts up: {len(up)}")
            else:
                print("No host answered. Use --no-discovery to scan every address anyway.")
        for ip in targets:
            tags = [up[ip]] if ip in up else []
            if ip in ttls:
                tags.append(f"ttl {ttls[ip]}")
            # A connect to one of this device's own addresses picks that address as the source.
            if _local_address_for(ip) == ip:
                tags.append("this device")
            label = f"{ip} ({', '.join(tags)})" if tags else ip
            state: Dict[str, Any] = {}
            # With --open a host without open ports is left out, so its block is held back until
            # the scan of that host shows whether it has any.
            buf = io.StringIO() if args.open else None
            try:
                with contextlib.redirect_stdout(buf) if buf is not None else contextlib.nullcontext():
                    print(f"\n=== {label} ===")
                    out = scan_host(args, ip, ip, ip, scan_tcp, scan_udp, tcp_ports, udp_ports,
                                    prechecks=prechecks, state=state, range_mode=True,
                                    ping=ttl_hint(ttls.get(ip)))
            finally:
                if buf is not None and (state.get("open") or "open" not in state or state.get("interrupted")):
                    print(buf.getvalue(), end="")
            scanned += 1
            if out is not None:
                hosts.append(out)
            if state.get("interrupted"):
                break
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
    up = {ip: up[ip] for ip in ips if ip in up}
    if prechecks["syn_proxy"] and prechecks["syn_proxy"]["suspected"]:
        print("\n[!] The local network probably answers every TCP connection itself (SYN proxy), "
              "so open TCP ports may be fake")
    if args.no_discovery:
        print(f"\nHosts: {len(ips)} addresses, {scanned} scanned")
    else:
        print(f"\nHosts: {len(ips)} addresses, {len(up)} up, {scanned} scanned")
    if args.json:
        write_json(args.json, {"network": args.target, "addresses": len(ips),
                               "discovery": {"up": up, "skipped": bool(args.no_discovery)},
                               "syn_proxy": prechecks["syn_proxy"], "dns_intercept": prechecks["dns_intercept"],
                               "hosts": hosts})


def main() -> None:
    args = build_parser().parse_args()

    scan_udp = False; scan_tcp = True
    if args.udp_only:
        scan_udp = True; scan_tcp = False
    elif args.udp or args.udp_ports:
        # Giving UDP ports is a request to scan UDP, so it turns UDP on next to TCP.
        scan_udp = True; scan_tcp = True

    # --- URL parsing ---
    # args.target may be a full URL (https://example.com), plain host, or IP.
    # Extract clean host, scheme, and any explicit port from the URL.
    parsed = parse_target_url(args.target)
    clean_host = parsed["host"]          # e.g. "google.com"
    url_scheme = parsed["scheme"]        # "https" | "http" | ""
    url_port   = parsed["port"]          # int or None

    # If user gave a raw URL, show both original and resolved form
    display_target = args.target if args.target != clean_host else clean_host

    # A port in an http or https URL names a web service, so in a TCP+UDP scan it replaces only
    # the TCP list. A bare host:port, or any port in a UDP-only scan, works like -p.
    url_tcp_ports = None
    if url_port and not args.ports:
        if url_scheme and not args.udp_only:
            url_tcp_ports = [url_port]
        else:
            args.ports = str(url_port)

    # A bad flag is reported before anything goes on the network, even a name lookup.
    if args.dns_domain is not None and not _valid_dns_name(args.dns_domain):
        print("[!] --dns-domain is not a valid domain name")
        return

    try:
        range_ips = parse_cidr(args.target)
    except ValueError as e:
        print(e)
        return
    if range_ips is not None:
        scan_range(args, range_ips, scan_tcp, scan_udp)
        return

    try:
        ip = resolve_target(clean_host)
    except Exception as e:
        print(f"[!] Could not resolve target: {e}")
        return

    tcp_ports, udp_ports = scan_port_lists(args.ports, args.udp_ports, scan_tcp, scan_udp)
    if url_tcp_ports and scan_tcp:
        tcp_ports = url_tcp_ports
    if not tcp_ports and not udp_ports:
        print("[!] No ports to scan.")
        return

    out = scan_host(args, ip, clean_host, display_target, scan_tcp, scan_udp, tcp_ports, udp_ports)
    if args.json and out is not None:
        write_json(args.json, out)

if __name__ == "__main__":
    main()
