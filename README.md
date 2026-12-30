# BareScan

Minimal, low-noise network service fingerprinting tool using conservative banner grabbing and lightweight protocol probes.

> **Warning / Responsible use:** Run BareScan **only** against systems you own or are explicitly authorized to test. Unauthorized scanning can be illegal and cause service disruption. See **Security & Responsible Use** below.

## Features

- Conservative banner grabbing (HTTP GET, SMTP EHLO, FTP newline, SSH banner capture, MySQL handshake parsing, Redis INFO, etc.)
- Service detection from the response rather than the port number, so SSH on 2222 or HTTP on 8081 is still recognised
- TLS is tried on unknown ports that stay silent, and the certificate subject, issuer, expiry and self-signed status are reported
- RDP security negotiation (classic RDP, TLS, CredSSP or a negotiation failure) without sending any credentials
- Adaptive concurrency that slows down when the network or the target starts dropping connection attempts
- Tarpit and SYN proxy detection that stops probing uncommon ports once many ports look open and almost all of them stay silent
- Filtered TCP ports are retried once at the end with fewer connections and a longer timeout, which recovers ports that only lost a packet on a busy link
- Optional `--deep` mode that tries every probe on ports that stay unidentified
- SMB dialect and whether signing is required (445, and 139 through a NetBIOS session)
- Windows version, build, host name and domain from the NTLM challenge an SMB or RDP server sends before any login, which is also used for the OS guess
- A rough operating system hint from the TTL of a ping reply, used only when nothing better is known
- Microsoft SQL Server version, release year and encryption setting from the TDS pre-login reply
- LDAP and LDAPS root DSE read without a bind, which shows Active Directory, the domain and the host name
- Oracle TNS listener version when the listener reports it
- DNS server software and version from a `version.bind` query over TCP
- NFS detection through an RPC NULL call
- Memcached version from the `version` command over TCP
- RTSP servers and the product named in their `Server` header
- AMQP brokers such as RabbitMQ with product and version from the first frame the broker sends
- MongoDB version from a `buildInfo` command, which works without logging in
- Elasticsearch and OpenSearch version and cluster name from the JSON reply to `GET /`
- Docker Engine API version, API level and platform from `GET /version` on port 2375
- Erlang nodes and their ports from the epmd port mapper on 4369, as RabbitMQ, CouchDB and Elixir applications run it
- The default port list includes 554, 2375, 5672, 9200, 11211 and 27017, because an exposed database, broker or Docker API is worth finding even in a quick scan
- Service fingerprinting with canonical product/version extraction
- Preservation of packaging/revision tokens (e.g. `Debian-5+deb11u5`) in displayed versions
- **Evidence-based TCP state model** — distinguishes `open`, `closed`, and `filtered` using the actual `connect()` errno, instead of lumping every non-open port into one bucket
- **`OPEN/NO-DATA` detection** — separates ports that completed a TCP handshake *and sent application data* from ports that only completed the handshake but stayed silent
- **Network-environment awareness** — flags upstream SYN-proxies / tarpits and ISP transparent-proxy interception, so you can tell a target's real posture apart from your own network's interference
- Telnet identification from the IAC option negotiation, which can tell Microsoft Telnet, MUD servers and some BBS software (Synchronet, Mystic, WWIV) apart even when no login banner is sent
- SMTP fingerprints for Microsoft ESMTP and Sendmail
- Lightweight UDP probes (DNS, NTP, SNMP, TFTP) for low-noise discovery
- JSON output with optional base64 raw banner inclusion
- Single-file, stdlib-first implementation — no non-stdlib dependencies

## Quickstart

```bash
# clone
git clone https://github.com/1337leets/BareScan.git
cd BareScan

# run (python 3.8+ recommended)
python3 barescan.py example.com -p 22,80,3306 --fingerprint --banner --json results.json
```

## Requirements

Python 3.8+ (uses `ssl`, `socket`, `concurrent.futures`, `select`, `errno`, etc.). No non-stdlib dependencies required for baseline usage.

## TCP state model

BareScan reports four TCP outcomes. The distinction matters because a port that is silently dropped is a very different signal from one that actively refuses you.

| State | Console label | Meaning |
|-------|---------------|---------|
| open (responsive) | `[OPEN]` | Handshake completed and the service sent data (banner / protocol response) |
| open (silent) | `[OPEN/NO-DATA]` | Handshake completed but no bytes arrived within the timeout. Either a service that waits for the client to speak first (TLS ports, Redis, ...), or an upstream proxy/tarpit accepting the SYN on the target's behalf |
| closed | `[CLOSED]` | The target sent a TCP RST (`ECONNREFUSED`) — nothing is listening |
| filtered | `[FILTERED]` | No response at all within the timeout (`EAGAIN`/`ETIMEDOUT`/ICMP unreach) — a firewall is dropping the packet |

UDP has no reset packet of its own. A host with nothing listening on a UDP port answers with an ICMP port unreachable message instead, and the kernel hands that error to the scanning socket without any special privileges. On Linux and Android BareScan turns on `IP_RECVERR` for this, which also keeps a reply that comes back from another address, for example from a host with several addresses. Elsewhere it uses a connected socket.

| UDP state | Console label | Meaning |
|-----------|---------------|---------|
| open | `[OPEN]` | The service answered |
| closed | `[CLOSED]` | ICMP port unreachable came back, so nothing is listening |
| filtered | `[FILTERED]` | ICMP host or network unreachable or administratively prohibited came back |
| open\|filtered | `[OPEN\|FILTERED]` | Nothing came back. Many UDP services ignore a packet they do not understand, so the port may be open, or a firewall may have dropped the packet |

A datagram that cannot even leave the scanning device, for example without a network connection, is reported as an error rather than as filtered. Hosts limit how fast they send ICMP errors, so in a quick scan some closed ports can still show as open|filtered. Many mobile data networks drop ICMP entirely, and there most UDP ports stay open|filtered.

## Reading the network around the target

A scan result is only as trustworthy as the path it traveled. BareScan surfaces two common sources of distortion:

- **Upstream SYN-proxy / tarpit.** If many more ports come back `OPEN/NO-DATA` than `OPEN`, something between you and the target is completing handshakes it shouldn't. This is common on mobile carrier CGN, some hosting edges, and CDN front-ends. The summary prints a hint when this pattern dominates. (Tip: the *cause* is usually visible in the responsive ports — if they all fingerprint as one CDN such as Cloudflare, the no-data ports are CDN edge artifacts rather than real services.)
- **ISP transparent proxy.** If an HTTP response redirects to a host unrelated to the target (for example an ISP "safe internet" / family-filter page), BareScan flags `isp_intercept_suspected` on that port and notes the redirect host. That response came from your ISP, not the target.

Because of this, scanning the same target from two different vantage points and diffing the JSON is a reliable way to separate target-side behavior from network-side interference.

## Usage & options (highlights)

```
usage: barescan.py target|CIDR [-p PORTS] [--udp] [--udp-only] [--udp-ports PORTS] [-t TIMEOUT] [-T THREADS] [--no-adaptive] [--probe-all]
                         [--fingerprint] [--banner] [--raw] [--retries N] [--deep] [--no-retry-filtered] [--keep-going] [--no-proxy-check] [--no-discovery] [--no-ping]
                         [--open] [--json FILE] [--dns-domain DOMAIN]
```

Key flags:

- `-p`, `--ports` — comma list or ranges, e.g. `22,80,1-1024`. Default: common ports set in `COMMON_PORTS`.
- `--udp`, `--udp-only` — include UDP scanning (UDP is optional by default).
- `--udp-ports` — UDP ports to scan, with the same syntax as `-p`. Without `-p` or `--udp-ports`, UDP scans its own common set (`UDP_PORTS`, 16 ports such as DNS, NTP, SNMP, IKE, SSDP and mDNS) instead of the TCP list, because most TCP services have nothing listening on the same UDP port. An explicit `-p` still applies to both protocols. Giving `--udp-ports` without `--udp` or `--udp-only` turns UDP on next to TCP. A port in an http or https URL such as `https://host:8443` only replaces the TCP list, while a bare `host:port` target, or any target port in a `--udp-only` scan, works like `-p`. An explicit `-p` wins over a port in the target. The JSON output lists the ports of each protocol under `tcp_ports` and `udp_ports`, and `ports` holds both together as before.
- `-t`, `--timeout` — per-port timeout in seconds (accepts `,` or `.` decimal).
- `-T`, `--threads` — worker threads (default 200). With adaptive concurrency this is the upper limit.
- `--no-adaptive` — keep `--threads` connection attempts in flight all the time, as older versions did.
- `--fingerprint` — attempt fingerprint extraction (adds `fp_*` fields to JSON).
- `--banner` — include banner text in JSON output. Required for the responsive / no-data distinction.
- `--raw` — include raw banner bytes as base64 (only with `--banner`).
- `--deep` — try every probe on ports that stay unidentified. Uses one extra connection per probe and turns probing on by itself. Ports that send nothing at all get this only for the first 8 of them, and wait about half a second for each answer.
- `--probe-all` — keep probing every open port even when a tarpit or SYN proxy is suspected, and lift the `--deep` limit and short wait for silent ports.
- `--no-retry-filtered` — do not retry filtered TCP ports once more at the end.
- `--keep-going` — keep scanning when the target stops answering in the middle of a scan.
- `--no-ping` — send no ICMP at all. There is then no TTL hint, and a range scan finds hosts by TCP only.
- `--no-discovery` — with a range target, scan every address instead of only the hosts that answered discovery.
- `--no-proxy-check` — skip the checks for a local network that answers TCP connections or DNS queries itself.
- `--open` — print only open ports to console.
- `--json` — save full output to specified JSON file.
- `--dns-domain` — override domain used for UDP/53 queries. A name that is not a valid domain name is refused before the scan starts.

## Example console output

```
[OPEN           ] TCP    22 (SSH / 2.0)  / OpenSSH 8.9p1
[OPEN           ] TCP    80 (HTTP / 1.1)  / Apache 2.4.52 (Ubuntu)
[OPEN/NO-DATA   ] TCP   993 (IMAPS)
[CLOSED         ] TCP    23 (TELNET)
[FILTERED       ] TCP  3389 (RDP)

--- Scan summary ---
TCP open: 3, closed: 1, filtered: 1
TCP responsive: 2, no-data: 1
```

Results are printed in port order, so one slow port holds back the lines after it even when those ports have already finished. While that happens a status line such as `... 31/74 done, waiting for TCP 22` is shown at the bottom, and the retry block shows `... retry 5/28 done`. The line is written to stderr only when it is a terminal and is erased before the next result, so redirected output and the JSON file never contain it.

## Adaptive concurrency

BareScan does not open 200 connections at once from the start. It begins with 16 connection attempts in flight. Every attempt belongs to the round in which it was started, and a round is judged only after all of its attempts have finished, so quick answers and slow timeouts are counted together. A round is at least 16 attempts. Until the first slowdown the number of attempts in flight doubles after every normal round, and after that it grows by one per round. It is halved when the share of timed out attempts rises clearly above what the last rounds showed, or when the target answers much more slowly than it did before. Running out of local sockets halves it at once and the affected port is tried again. Rounds that were already running when the number was halved are not used to judge the new pace. It never drops below 4, or below `--threads` if that is smaller, and never exceeds `--threads`.

A target that never answers at all is most likely behind a firewall that drops everything, so its timeouts are not read as congestion. Such a target is scanned with up to 64 attempts in flight. If halving does not bring the timeout share or the answer time down, BareScan treats the new level as the normal behaviour of the target or the path and grows again. Answer times are only taken from the target itself (an accepted connection or a reset), so a nearby router that rejects a few ports quickly does not set the reference. The point of all this is to put less load on slow or lossy links, such as a phone on mobile data or a VPN, and to avoid ports being reported as filtered only because the link was overloaded. The summary line `Concurrency: min A, max B, slowdowns C` and the `concurrency` key in the JSON output show what happened during a scan.

## Scanning a range

The target can also be an IPv4 range in CIDR form, such as `192.168.1.0/24`. Ranges up to 4096 addresses (a /20) are accepted, and a larger one is refused with a request to split it, so that a typing mistake such as `/8` cannot send packets to millions of addresses. The network and broadcast addresses are left out, except in a /31 or /32.

A range scan first looks for hosts that are up. Every address gets up to one ping and one connection attempt to each of the ports 22, 80, 443 and 445, and once an address has answered its remaining attempts are dropped. A host counts as up when it answers the ping, refuses a connection with a reset, or accepts one. A firewall that rejects connections on behalf of addresses that do not exist makes those addresses look up as well. The ping uses the unprivileged ICMP socket that Linux and Android offer, so it needs no root, and where such sockets are not allowed discovery uses the TCP attempts alone. A host behind a firewall that silently drops all of this is not found, and `--no-discovery` scans every address in the range instead. The SYN proxy check runs first, against the first address of the range, and when it says the local network accepts every connection itself, an accepted connection is not taken as a sign of life and only pings and resets count. This also holds for a `--udp-only` range scan, because discovery uses TCP either way.

The hosts that are up are then scanned one after another in address order with the normal scan, each in its own block that starts with a line such as `=== 192.168.1.10 (icmp) ===`. Scanning one host at a time keeps the load on the network low, at the cost of a longer run on a busy range. To keep a long run readable, a block lists only the open ports, so closed, filtered and UDP open|filtered ports are left out, while the summary of each host still counts them and the JSON output keeps every port. When the retry at the end turns filtered ports into answers, the count line says what they became, for example `(16 closed)`. The address of the scanning device itself is marked `this device` in its block header, and with `--open` a host without any open port gets no block at all. While discovery runs, a progress line on the terminal shows how many attempts are done and how many hosts are up so far. The SYN proxy and DNS checks run once at the start instead of once per host, and the SYN proxy warning is repeated once at the end of the run instead of after every host. The run ends with a line such as `Hosts: 254 addresses, 5 up, 5 scanned`. With `--json` the file holds `network`, `addresses`, `discovery` with the hosts that were up and how each was found, the two network checks, and `hosts` with one entry per scanned host in the same layout as a single-target scan, except that the two network checks appear only once at the top. A Ctrl-C stops the run, also during discovery, and the JSON output still lists the hosts found so far and the hosts that were scanned, the last one possibly only in part.

A range scan touches every device on the network, so only scan networks that are yours or that you have permission to test. Being connected to a network, such as a public or shared Wi-Fi, is not the same as permission to scan it.

## Operating system hint from the ping TTL

A single-target scan sends one ping at the start, which runs next to the port scan and only adds time when the port scan is over before the ping has an answer or times out, and a range scan reads the TTL from its discovery ping, so no extra packet is sent there. With `--no-discovery` a range scan sends no ping and has no TTL, and `--no-ping` turns off ICMP entirely, so there is no TTL hint and range discovery uses only the TCP attempts. On Linux and Android the TTL comes from the unprivileged ping socket, and on macOS from the IP header in the reply. The usual starting values are 64 for Linux, Android, macOS and iOS, 128 for Windows and 255 for network devices such as routers, and each router on the way lowers the value by one, so the hint takes the nearest starting value at or above the TTL and also reports the number of hops. An administrator can change the starting value, and some VPNs and routers rewrite it, so this is only a hint. It is used for the OS guess only when neither SMB nor a banner gives one, and the JSON output has a `ping` key with the TTL, the assumed starting value, the hops and the hint. In a range scan the TTL is also shown in the block header.

## Tarpit and SYN proxy detection

Some firewalls complete the TCP handshake on every port and then never send anything. To a connect scan every port then looks open, and probing each of them costs a few seconds and two or three connections while finding nothing. BareScan keeps count while it scans. Once at least 20 open ports have been probed without a single byte coming back, at least 80 percent of the probed open ports were silent, and at least 30 percent of all finished ports look open, it decides that a tarpit or SYN proxy is likely. Probes that are already running at that moment still finish, and with many threads that can be a couple of hundred ports. Every open port that has not been probed yet is then reported after a single connection with the note `probing skipped (tarpit suspected)`, except the ports in `COMMON_PORTS`, so a real SSH or web server behind the proxy is still found. Because of this a port list no longer than the thread count is always probed in full. The open share condition keeps hosts that simply have many quiet ports, such as Windows RPC endpoints, from being flagged. A large range of forwarded ports that are open but silent can still be flagged, and the note and `--probe-all` make that easy to see and undo. A warning is printed once when this happens, the summary shows how many ports were skipped, and the JSON output has a `tarpit` key.

On some mobile data connections every TCP handshake is completed by the network itself, whatever the destination and port, and no data comes through. To catch this before the first result, a TCP scan starts with one connection to each of two random target ports between 40000 and 65000 that are not in the port list. A real host rarely has both of them open. When a port accepts the connection and sends nothing within half a second, it gets one small HTTP request, because many real services wait for the client to speak. When both ports still stay silent, a warning says the local network probably answers every connection itself and that the open ports below may be fake. When both answer, either unprompted or to the request, the target or something on the way to it accepts every port. That can be a port testing site, but also a login page on public Wi-Fi that answers every request, so a different note says this, the summary repeats it, and the first line of each answer is kept in the JSON output under `answers`. The scan then runs as usual, and the `syn_proxy` key in the JSON output shows the ports and what each one did. A target that accepts every port but never answers, such as some protection services or honeypots, still looks like a SYN proxy, and scanning again from another network tells the two cases apart. The check costs two connections and up to the timeout plus one second at the start, and `--no-proxy-check` turns it off. Because the warning can scroll away in a long scan, the summary repeats it in one line, and the same holds for the DNS warning below.

Some networks also catch every DNS query and answer it themselves, whatever server it was sent to. Such an answer would make UDP 53 on the target look open. When UDP 53 is in the scan, BareScan therefore also sends one DNS query to 192.0.2.1, an address reserved for documentation that no real host uses, so the packet reaches nobody unless the network in between picks it up. If an answer comes back, a warning is printed before the scan, the UDP 53 result gets the note `answer may come from the network`, and the JSON output has a `dns_intercept` key. When TCP ports are scanned too, this check runs at the same time as the SYN proxy check and adds no time of its own. In a UDP only scan it can add up to one timeout before the first result. No answer does not prove that the network leaves DNS alone, because a network may only catch queries to real addresses. `--no-proxy-check` turns this check off as well.

## Retry of filtered ports

A port is reported as filtered when nothing came back before the timeout. On a busy or lossy link that can simply mean one packet was lost, and an immediate retry at the same speed often runs into the same congestion. After the main scan BareScan therefore tries the filtered TCP ports once more, at most 8 at a time and with twice the timeout up to 10 seconds. A longer timeout that was set by hand is kept as it is. At most 256 ports are retried, and common ports go first. When more than half of the finished ports are filtered, a firewall is most likely dropping everything, so only filtered ports from `COMMON_PORTS` get another connection and the count line says `(common ports only)`. When no TCP port answered at all the host is probably down or fully firewalled, and nothing is retried. Ports that answer are probed as usual, with the same tarpit rule as the main scan, and printed in a separate block after the main output with the note `recovered on retry`, so such a port can show up twice on screen, first as filtered and then with its final state. The summary counts and the JSON records show the final state, every retried record has `retried` set to true, and the JSON output has a `filtered_retry` key with the counts. `--no-retry-filtered` turns the retry off.

UDP ports that stayed silent get the same kind of second try, but only when at least one UDP port came back closed, which shows that ICMP errors reach the scanner. Up to 64 of them are sent again at the end, two at a time, so that a host that rate-limits its ICMP errors has time to answer. `--no-retry-filtered` turns this off as well, and the JSON output records it under `udp_retry`.

## Target that stops answering

Some networks block a destination for a while after a burst of connects. From then on every connect times out, so every remaining port would be reported as filtered while the scan keeps sending connects into the block. BareScan watches for this. Once at least one TCP port has answered, open or closed, and the next 20 TCP ports to finish all come back filtered, it connects to a port that answered before, an open one if there is one, and tries a second time half a second later if the first try times out. If that port still answers, the filtered ports are taken as real and the scan goes on, and the next check waits for a run twice as long, so a firewalled host with one open port gets only a handful of these connections. If both tries time out, the target is taken to have stopped answering. A warning is printed, the scan stops, and the ports that were never tried are left out of the console output and listed in the JSON with the state `not_scanned`. The filtered ports from that run and any that finish afterwards get the note `target stopped answering`, the retry of filtered ports is skipped, and the summary and the `silence` key in the JSON output say how many ports were not scanned. With `--keep-going` the detection and the notes stay the same but the scan runs to the end. If a port answers again after that, the block is taken to have lifted, later filtered ports are not marked, the summary says the target answered again, and the retry of filtered ports runs as usual. A target that never answers at all is not covered, because there is no earlier port to check against. UDP results do not count, because a silent UDP port is normal.

## How probing works

Every open TCP port goes through the same steps, and the service is named from what the server sends back.

1. Wait briefly on the open connection, because SSH, FTP, SMTP, POP3, IMAP, MySQL and VNC speak first.
2. Send the probe registered for that port on the same connection. Unknown ports get an HTTP GET, since HTTP is the most common service on odd ports.
3. If nothing at all came back, or the reply was a TLS server complaining about plaintext (a TLS alert record or an error page such as nginx's "plain HTTP request was sent to HTTPS port"), open a second connection and try TLS. When the handshake works the first two steps run again inside the TLS session, so HTTPS on 4443 is reported as HTTPS together with its certificate.
4. With `--deep`, every remaining probe in the table is tried on its own connection until one matches.

Behind a SYN proxy or tarpit many open ports send nothing at all, and the full table would cost about 16 connections on each of them. Ports that sent some bytes always get the full table, but among the ports that stayed completely silent only the first 8 to finish the default steps get it, so which ones they are can change between runs. The others keep the result of the default steps with the note `deep skipped (many silent ports)`, and the summary and the `deep` key in the JSON output show how many were skipped. When a tarpit is already suspected, silent ports are not deep probed at all. The limit saves connections more than time, because ports are probed in parallel and the scan still waits for the slowest port that does get the full table. A single port scanned with `-p` and `--deep` always gets the full table, and `--probe-all` removes the limit.

On a silent port these extra probes also wait about half a second for each answer instead of the full timeout, even when only one port is scanned. In a local test against a silent server at `-t 1` this cut the time `--deep` added on that port from about 19 seconds to about 10, and the saving grows with a longer timeout. This shortens a `--deep` scan where many ports are silent, since the scan waits for the slowest port. A service that only answers one of these probes and takes longer than half a second to do so is missed, which can happen on a slow link. Ports that sent some bytes keep the full timeout, and `--probe-all` keeps it for every port.

On the ports where HTTP is expected (80, 443, 8000, 8080, 8443, 8888, 9200 and the Docker API on 2375) the HTTP request waits up to three times the timeout for its answer, but never more than 3 seconds or less than the timeout itself. A site that builds its front page on every request can take longer than one second to answer, and with the short wait such a port showed up as plain TLS or was only named after extra connections. A fast server is not slowed down, because the wait ends as soon as the answer arrives. Other ports keep the short wait, so a network that accepts every connection does not slow the whole scan down.

Known TLS ports (443, 8443, 993, 995) start with TLS directly and fall back to plain text if the handshake fails. In the default mode a port costs at most three connections. Probes never send credentials or try to log in. RDP stops after the TLS handshake, or with CredSSP after the NTLM challenge described below.

The probes live in one table (`PROBES` in `barescan.py`), so adding a service means adding one row with its payload, its usual ports and a matcher for the reply.

With `--banner` the JSON output has two more fields per TCP port. `probe` names the probe that got the answer (for example `null` for a banner sent on connect or `tls+http-get`), and `tls` holds the certificate subject, issuer, validity dates, self-signed flag and TLS version when a handshake happened. When the detected service differs from the port's usual name the `service` field follows the detection, so SSH on 2222 is reported as SSH while 8080 stays `HTTP-Alt`.

## Implementation notes & heuristics

Protocol-specific probes are intentionally gentle (e.g. GET for HTTP, EHLO for SMTP, INFO for Redis).

- MySQL/MariaDB: parses the binary handshake to extract proto marker and packaging tokens (`5.5.5-...-MariaDB`, `8.0.XX-YY`).
- Debian/Ubuntu packaging tokens (`debNN`, `Ubuntu X.Y`) are extracted conservatively for OS guessing.
- Red Hat family: Rocky Linux, AlmaLinux, Red Hat Enterprise Linux, Oracle Linux, CentOS Stream, CentOS and Fedora are named from banners such as Apache's default `Server: Apache/2.4.57 (Rocky Linux)`. The major release comes from the `el8` or `el9` suffix of package versions, and such a suffix alone is shown as `RHEL family`. This was checked against banner examples, not against real servers. Note that `Debian-N` in an OpenSSH banner is a *package revision*, not an OS release.
- Banner collection uses latin-1 decoding to preserve byte values 1:1 (UTF-8 with `errors=ignore` silently corrupts binary handshakes).
- TCP state is derived from the `connect()` errno, not from a single open/closed flag.
- Telnet servers start with IAC option negotiation. BareScan reads that first burst without answering it, removes the IAC commands to find any text banner, and otherwise guesses the server from the set of options it offered. For example the Windows telnet service asks for AUTHENTICATION and NEW-ENVIRON, which Unix telnetd usually does not.
- SMB: one SMB2 NEGOTIATE offering dialects 2.0.2 to 3.1.1. On 139 a NetBIOS session request comes first. Servers that only speak SMB1 tend to drop that request or answer it with an error, so in that case one SMB1 NEGOTIATE follows on a second connection. Neither of them is followed by a login, so nothing is authenticated.
- SMB and Windows: after the negotiate, the same connection carries one SESSION_SETUP with only the first NTLM message. Windows answers it with a challenge that holds its version number and its host and domain names, and BareScan closes the connection right there, so no second NTLM message and no credentials are ever sent. Well-known build numbers are shown with their release name, for example 19045 as Windows 10 22H2, and an unknown build only with its number. Releases that came as an update on top of an earlier one, such as Windows 10 20H2 to 22H2, can report the build of the release below them, so such a base build is shown as a range, for example 19041 as Windows 10 2004 to 22H2. Servers that report build 0, as Samba does, are not given a Windows version.
- RDP and Windows: when the server picks CredSSP (Network Level Authentication), the TLS session carries one CredSSP message with only the first NTLM step, the same one the SMB probe sends, and BareScan closes the connection at the challenge. The fields are named `rdp_os`, `rdp_os_build`, `rdp_name`, `rdp_domain`, `rdp_dns_name` and `rdp_dns_domain`. A server that only offers TLS or classic RDP security gets no such message. For the OS guess an SMB answer comes first, then RDP, then banners, then the ping TTL. On a Windows 10 computer with Network Level Authentication the RDP answer gave the same build and host name as the SMB answer from the same machine.
- PostgreSQL: one SSLRequest, which the server answers with a single byte, so the line shows `ssl=yes` or `ssl=no`. A database that accepts connections without encryption is worth knowing about. The version is only sent after a login, so it is not shown.
- MSSQL: one TDS PRELOGIN packet. The reply carries the server version and encryption setting before any login.
- LDAP: an anonymous search of the root DSE followed by an unbind. No bind request is sent. On 636 the same search runs inside TLS. Active Directory is recognised from its domain controller attributes and OpenLDAP from the `OpenLDAProotDSE` object class, and the domain comes from `defaultNamingContext` or, on other servers, from `namingContexts`. Against a real OpenLDAP 2.6 this gave its product and suffix.
- Oracle: a TNS CONNECT that asks only for the listener version. Newer listeners refuse it but still include an encoded version number, which BareScan decodes.
- DNS: a CHAOS class TXT query for `version.bind`. Many servers hide or refuse it, which is reported as version hidden.
- NFS: the NULL procedure of NFS version 3. It has no effect on the server and only shows whether the RPC program answers.
- Redis: one `INFO` command. The version and mode come from the `redis_version` and `redis_mode` lines, and a server that asks for a password or refuses remote clients is reported as such. When another probe's reply already shows Redis, for example its error to an HTTP request on an unusual port, the `INFO` question follows on one more connection. Valkey and Dragonfly, which speak the same protocol, are shown under their own names.
- Erlang epmd: one `NAMES` request on 4369. The port mapper answers with every Erlang node on the host and its distribution port, such as `rabbit=25672` for RabbitMQ, which shows what else can be reached there. Against a real RabbitMQ 4.4.1 the AMQP probe named the broker and its version, and the epmd probe listed its node.
- VNC: after the server's version line BareScan answers with its own version and reads the list of security types the server accepts, without picking one. `security=None (no password)` means the server does not ask for a password, although some servers still let the local user accept or refuse the connection. Tight and VeNCrypt carry their own list of sub-types, which can also be without a password, and that inner list is not read, so a server that only offers them is shown with `(sub-types not checked)`. Against a real TigerVNC this told a server without a password apart from one with a password.
- Memcached: the `version` command over TCP. The UDP `stats` request is never sent, because its large reply is what makes Memcached useful for amplification attacks.
- RTSP: one `OPTIONS` request, the simplest request in the protocol. The product and version come from the `Server` header, also when the product name has spaces, as in `Dahua Rtsp Server/3.0`.
- AMQP: the AMQP 0-9-1 protocol header. The broker answers with a Connection.Start frame that lists its product and version. The connection is closed before any login. A broker that only speaks AMQP 1.0 answers with its own protocol header instead, as the AMQP 1.0 specification describes, and is shown as `AMQP 1.0 (0-9-1 refused)`.
- MongoDB: one `buildInfo` command sent as an OP_MSG message. A MongoDB 7.0 server started with authentication turned on still answered it with its version. When another probe's reply already shows MongoDB, such as its plain text note to an HTTP request on an unusual port, the `buildInfo` question follows on one more connection. A server that refuses it is still reported as MongoDB, without a version. Servers older than 3.6 do not answer OP_MSG, so when port 27017 gives no answer, one more connection asks the same question in the older OP_QUERY form. With `--deep` other ports only get that second connection when they closed the first one, so a port that just stays silent costs nothing extra.
- Elasticsearch and OpenSearch: the normal `GET /` request. A server that asks for a password answers with an error instead of its version and is shown as plain HTTP. When the `Content-Type` header says JSON and the announced body arrives in a later packet, the rest is read within the timeout, also inside TLS, while other bodies are not waited for. A chunked body is not put back together.
- Docker: one `GET /version` request on 2375. Port 2376 uses TLS with client certificates, so BareScan does not try to identify Docker there.

These probes are all read only and follow the protocol specifications. They have been tested against simulated servers built from those specifications, not against every real implementation, so an unusual server may answer in a way that is not recognised yet.

## Testing

The tests use only the standard library and start small fake servers on 127.0.0.1. Run them from the repository root.

```bash
python3 -m unittest discover -s tests -t . -v
```

TLS tests create a throwaway self-signed certificate with the `openssl` command at run time and are skipped if `openssl` is not installed.

## Security & Responsible Use

- Do not scan networks you do not own or lack explicit authorization for.
- Use appropriate rate limits and timeouts; high concurrency can resemble hostile scanning.
- If you discover a vulnerability, follow a responsible disclosure process (vendor/security contact, CERT, or coordinated disclosure).
- Consider running scans from an isolated lab network (and notify affected parties if scanning production infrastructure).

## License

Apache-2.0. See [LICENSE](LICENSE).
