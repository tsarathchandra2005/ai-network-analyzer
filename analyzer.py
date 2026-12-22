"""
Network Analyzer v2 - capture with validated protocol detection

Run from an Administrator terminal (venv active):
    python analyzer.py --list-ifaces              show capture interfaces
    python analyzer.py                            capture on the default interface
    python analyzer.py --iface 3                  capture on interface number 3
    python analyzer.py --pcap saved.pcap          analyze a Wireshark/tcpdump file
    python analyzer.py --count 500 --csv out.csv  stop after 500 packets

Stop a live capture with Ctrl+C. A summary is printed at the end.
Only capture traffic on networks you own or have permission to monitor.
"""
import argparse
import csv
import functools
import ipaddress
import socket
from collections import Counter
from datetime import datetime

import ja4  # TLS client fingerprints

from scapy.all import (sniff, conf,
                       Ether, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, ARP, Raw)

FIELDS = ["epoch", "time", "proto", "service", "layer", "src", "sport",
          "dst", "dport", "size", "payload", "ttl", "flags", "dir", "scope", "info", "smac", "process",
          "seq", "ack", "win"]
# smac = the frame's source hardware (MAC) address: identifies LAN devices (new-device and ARP-spoofing checks)
# process = the program on this PC that owns the connection (live captures only, see procs.py)
# seq, ack, win = TCP sequence number, acknowledgment number and receive window (TCP health: tcphealth.py)

FLOW_IDLE_SECONDS = 120     # forget flows idle for this long (bounds memory)
EVICT_EVERY = 2000          # packets between idle-flow sweeps

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")

# Port-based hints. These are GUESSES, kept separate from the validated 'proto'.
TCP_SERVICES = {20: "ftp-data", 21: "ftp", 22: "ssh", 25: "smtp", 53: "dns", 80: "http",
                110: "pop3", 143: "imap", 443: "https", 445: "smb", 465: "smtps",
                587: "smtp-submission", 853: "dns-over-tls", 993: "imaps", 995: "pop3s",
                3389: "rdp", 8080: "http-alt", 8443: "https-alt"}
UDP_SERVICES = {53: "dns", 67: "dhcp", 68: "dhcp", 123: "ntp", 137: "netbios",
                138: "netbios", 443: "quic", 1900: "ssdp", 5353: "mdns", 5355: "llmnr"}

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
             33: "SRV", 65: "HTTPS", 255: "ANY"}

TLS_VERSIONS = {0x0304: "TLS1.3", 0x0303: "TLS1.2", 0x0302: "TLS1.1", 0x0301: "TLS1.0"}

ICMP_TYPES = {0: "echo-reply", 3: "dest-unreachable", 5: "redirect",
              8: "echo-request", 11: "time-exceeded"}
ICMPV6_NAMES = {"ICMPv6EchoRequest": "echo-request", "ICMPv6EchoReply": "echo-reply",
                "ICMPv6ND_NS": "neighbor-solicitation", "ICMPv6ND_NA": "neighbor-advertisement",
                "ICMPv6ND_RS": "router-solicitation", "ICMPv6ND_RA": "router-advertisement",
                "ICMPv6ND_Redirect": "redirect", "ICMPv6PacketTooBig": "packet-too-big",
                "ICMPv6TimeExceeded": "time-exceeded", "ICMPv6DestUnreach": "dest-unreachable",
                "ICMPv6MLReport2": "mld-report", "ICMPv6MLQuery2": "mld-query"}


# --------------------------------------------------------------------------
# Addresses and interfaces
# --------------------------------------------------------------------------
@functools.lru_cache(maxsize=65536)            # a capture repeats the same few addresses thousands of times
def norm(addr):
    """Canonical text form of an IP so IPv6 strings compare reliably."""
    try:
        return ipaddress.ip_address(str(addr).split("%")[0]).compressed
    except ValueError:
        return ""


def get_local_ips():
    """Every IPv4/IPv6 address on this machine, across all interfaces."""
    ips = set()
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6):
                    ips.add(norm(a.address))
    except ImportError:
        pass  # fall back to the methods below
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(norm(info[4][0]))
    except OSError:
        pass
    # asking the OS which source address it would use (no packet is sent)
    for family, target in ((socket.AF_INET, ("8.8.8.8", 80)),
                           (socket.AF_INET6, ("2001:4860:4860::8888", 80))):
        try:
            s = socket.socket(family, socket.SOCK_DGRAM)
            s.connect(target)
            ips.add(norm(s.getsockname()[0]))
            s.close()
        except OSError:
            pass
    ips.discard("")
    return ips


def l4_payload_len(pkt, l4, ip=None, ip6=None, layer=None):
    """Bytes of TCP/UDP payload (the flow-feature models use this, not the frame size). The layers can be passed
    in when already looked up: each pkt[X] lookup walks the packet again (profiled: a third of the per-packet
    time went into repeated lookups)."""
    try:
        if ip is None and ip6 is None:
            ip, ip6 = pkt.getlayer(IP), pkt.getlayer(IPv6)
        layer = layer if layer is not None else pkt.getlayer(l4)
        if l4 is TCP:
            if ip is not None:
                return max(0, ip.len - ip.ihl * 4 - layer.dataofs * 4)
            if ip6 is not None:
                return max(0, ip6.plen - layer.dataofs * 4)
        elif l4 is UDP:
            return max(0, layer.len - 8)
    except (TypeError, AttributeError):
        pass
    return 0


@functools.lru_cache(maxsize=65536)
def ip_scope(addr):
    if addr == "255.255.255.255":
        return "broadcast"
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return ""
    if ip.is_multicast:
        return "multicast"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_private:
        return "private"
    return "public"


def list_interfaces():
    """Print every capture interface with its FULL name (scapy's own table truncates it)."""
    default = conf.iface
    print(f"{'#':>3}  {'':1} {'NAME':<44} {'IPv4':<16} IPv6")
    for i in sorted(conf.ifaces.values(), key=lambda x: x.index or 0):
        v4 = ", ".join(i.ips.get(4, [])[:1])
        v6 = ", ".join(i.ips.get(6, [])[:1])
        mark = "*" if i == default else ""
        label = i.description or i.name
        print(f"{i.index:>3}  {mark:1} {label[:44]:<44} {v4:<16} {v6}")
    print("\n* = default. Use the number: python analyzer.py --iface 3")
    print("Addresses starting 169.254 mean the adapter has no real network connection.")


def resolve_interface(value):
    """--iface accepts the number from --list-ifaces or the interface name."""
    if value and str(value).isdigit():
        return conf.ifaces.dev_from_index(int(value))
    return value


# --------------------------------------------------------------------------
# TLS ClientHello / ServerHello parsing
# --------------------------------------------------------------------------
def u16(d, p):
    if p + 2 > len(d):
        raise IndexError
    return (d[p] << 8) | d[p + 1]


def parse_client_hello(data):
    """Parse a (possibly partial) TLS ClientHello. Fields stay None if not reached yet."""
    rec_len = u16(data, 3)
    hello = {"complete": len(data) >= 5 + rec_len, "sni": None, "version": None, "alpn": None,
             "legacy_version": None, "ciphers": None, "extensions": [], "supported_versions": [], "sig_algs": []}
    try:
        pos = 9 + 2 + 32                                  # record(5) + hs header(4) + version + random
        hello["legacy_version"] = u16(data, 9)
        hello["version"] = TLS_VERSIONS.get(u16(data, 9))
        pos += 1 + data[pos]                              # session id
        n = u16(data, pos)                                # cipher suites (kept for the JA4 fingerprint)
        hello["ciphers"] = [u16(data, pos + 2 + i) for i in range(0, n - 1, 2)]
        pos += 2 + n
        pos += 1 + data[pos]                              # compression methods
        ext_end = pos + 2 + u16(data, pos)
        pos += 2
        while pos + 4 <= min(ext_end, len(data)):
            etype, elen = u16(data, pos), u16(data, pos + 2)
            if pos + 4 + elen > len(data):
                break                                     # extension not fully here yet
            body = data[pos + 4: pos + 4 + elen]
            hello["extensions"].append(etype)
            if etype == 13 and len(body) >= 2:            # signature_algorithms, in the client's order
                hello["sig_algs"] = [u16(body, 2 + i) for i in range(0, u16(body, 0) - 1, 2) if 4 + i <= len(body)]
            if etype == 0 and len(body) >= 5:             # server_name
                hello["sni"] = body[5: 5 + u16(body, 3)].decode("ascii", "ignore")
            elif etype == 43 and body:                    # supported_versions
                versions = [u16(body, i) for i in range(1, 1 + body[0], 2) if i + 2 <= len(body)]
                hello["supported_versions"] = versions
                real = [v for v in versions if (v & 0x0F0F) != 0x0A0A]   # drop GREASE values
                if real:
                    hello["version"] = TLS_VERSIONS.get(max(real), hello["version"])
            elif etype == 16 and len(body) > 3:           # ALPN
                hello["alpn"] = body[3: 3 + body[2]].decode("ascii", "ignore")
            pos += 4 + elen
    except IndexError:
        pass                                              # partial data: keep what we have
    return hello


def describe_client_hello(h):
    parts = ["ClientHello", f"SNI={h['sni']}" if h["sni"] else "no-SNI"]
    if h["version"]:
        parts.append(h["version"])
    if h["alpn"]:
        parts.append(f"ALPN={h['alpn']}")
    fp = ja4.ja4(h)
    if fp:
        parts.append(f"JA4={fp}")                         # fingerprint of the client program (ja4.py)
    return " ".join(parts)


def sniff_protocol(data):
    """Inspect the first reassembled bytes of a TCP stream.
    Returns (state, info, final); state None means 'need more bytes'."""
    if len(data) < 6:
        return None, "", False
    if data[0] == 0x16 and data[1] == 0x03:                # TLS handshake record
        if data[5] == 0x01:
            h = parse_client_hello(data)
            if h["complete"]:
                return "tls", describe_client_hello(h), True
            if h["sni"]:
                # The name is known, but keep reading: the JA4 fingerprint needs the whole hello. Seen live:
                # Chrome's hello (post-quantum key share, ~1.9 KB) spans two segments, and stopping at the
                # name lost half of all fingerprints.
                return "tls", describe_client_hello(h) + " (first part)", False
            return "tls", "ClientHello (partial)", False
        if data[5] == 0x02:
            return "tls", "ServerHello", True
        return "other", "", True
    if data.startswith(HTTP_METHODS) or data.startswith(b"HTTP/1."):
        end = data.find(b"\r\n")
        if end == -1:
            return None, "", False                         # first line not complete yet
        line = data[:end].decode("latin-1")[:80]
        if "HTTP/1." in line:
            return "http", line, True
        return "other", "", True
    if data.startswith(b"SSH-"):
        return "ssh", data.split(b"\r\n")[0].decode("latin-1")[:40], True
    return "other", "", True


# --------------------------------------------------------------------------
# QUIC validation
# --------------------------------------------------------------------------
QUIC_VERSIONS = {0x00000001: "v1", 0x6B3343CF: "v2", 0x00000000: "version-negotiation"}
QUIC_V1_TYPES = {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"}


def parse_quic_long_header(p):
    """Return a description if p looks like a QUIC long-header packet, else None."""
    if len(p) < 7 or (p[0] & 0xC0) != 0xC0:                # header-form + fixed bits
        return None
    version = int.from_bytes(p[1:5], "big")
    name = QUIC_VERSIONS.get(version)
    if name is None:
        if (version & 0xFFFFFF00) == 0xFF000000:
            name = f"draft-{version & 0xFF}"
        elif (version & 0x0F0F0F0F) == 0x0A0A0A0A:
            name = "greased"
        else:
            return None
    if name in ("v1", "v2") and p[5] > 20:                 # connection ID max length is 20
        return None
    kind = QUIC_V1_TYPES.get((p[0] & 0x30) >> 4, "") if name == "v1" else ""
    return f"{name} {kind}".strip()


# --------------------------------------------------------------------------
# Bounded TCP stream reassembly
# --------------------------------------------------------------------------
class Stream:
    """Reassembles the first MAX_BYTES of one direction of a TCP connection.
    Handles out-of-order segments and retransmissions; stops caring once the
    protocol is identified."""
    MAX_BYTES = 16384

    def __init__(self):
        self.base = None
        self.chunks = {}
        self.size = 0
        self.done = False

    def set_isn(self, isn):
        self.base = isn & 0xFFFFFFFF

    def add(self, seq, payload):
        if self.base is None:
            self.base = seq                                # capture started mid-stream
        offset = (seq - self.base) & 0xFFFFFFFF
        if offset > self.MAX_BYTES:                        # before our start, or too far ahead
            return
        if offset not in self.chunks:
            self.chunks[offset] = payload
            self.size += len(payload)

    def assembled(self):
        out = bytearray()
        for off in sorted(self.chunks):
            if off > len(out):
                break                                      # gap: segment missing or still in flight
            out += self.chunks[off][len(out) - off:]
        return bytes(out)

    def finish(self):
        self.done = True
        self.chunks.clear()


# --------------------------------------------------------------------------
# How devices on the LAN name themselves: DHCP, mDNS, NetBIOS, SSDP
# --------------------------------------------------------------------------
DHCP_TYPES = {1: "discover", 2: "offer", 3: "request", 4: "decline", 5: "ack", 6: "nak", 7: "release", 8: "inform"}
# mDNS service types that say what kind of device announced them
MDNS_KINDS = {"_googlecast": "Chromecast or Google TV", "_airplay": "AirPlay (Apple TV or speaker)",
              "_raop": "AirPlay speaker", "_companion-link": "Apple device", "_apple-mobdev2": "iPhone or iPad",
              "_ipp": "printer", "_ipps": "printer", "_printer": "printer", "_pdl-datastream": "printer",
              "_hap": "HomeKit device", "_amzn-wplay": "Fire TV", "_spotify-connect": "Spotify speaker",
              "_sonos": "Sonos speaker", "_androidtvremote2": "Android TV", "_smb": "file share",
              "_device-info": "", "_workstation": "computer"}
SSDP_KINDS = (("roku", "Roku"), ("samsung", "Samsung TV"), ("lg", "LG TV"), ("sonos", "Sonos speaker"),
              ("chromecast", "Chromecast"), ("xbox", "Xbox"), ("playstation", "PlayStation"),
              ("printer", "printer"), ("windows", "Windows PC"), ("router", "router"), ("igd", "router"))


def _text(value):
    """Bytes or str from the network -> short printable text without our separator."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return "".join(c for c in str(value) if c.isprintable()).replace("|", "/").strip()[:60]


def local_announcement(pkt, sport, dport):
    """(proto, info) for packets in which a LAN device names itself, else None. info uses ' | ' separators:
    'DHCP request | host=Galaxy-S23 | vendor=android-dhcp-14', 'mDNS announce | names=Family-iPhone | kind=...'."""
    from scapy.layers.dhcp import DHCP
    if pkt.haslayer(DHCP):
        opts = {o[0]: o[1] for o in pkt[DHCP].options if isinstance(o, tuple) and len(o) >= 2}
        parts = [f"DHCP {DHCP_TYPES.get(opts.get('message-type'), 'message')}"]
        if opts.get("hostname"):
            parts.append(f"host={_text(opts['hostname'])}")
        if opts.get("vendor_class_id"):
            parts.append(f"vendor={_text(opts['vendor_class_id'])}")
        return "DHCP", " | ".join(parts)
    if 5353 in (sport, dport) and pkt.haslayer(DNS):
        d = pkt[DNS]
        if d.qr == 0:
            q = _text(pkt[DNSQR].qname).rstrip(".") if pkt.haslayer(DNSQR) else ""
            return "mDNS", f"query {q}" if q else "query"
        names, kinds = [], []
        for rr in list(d.an or []) + list(d.ar or []):
            rrtype, rrname = getattr(rr, "type", 0), _text(getattr(rr, "rrname", b"")).rstrip(".")
            if rrtype in (1, 28):                                   # A / AAAA: a host name
                names.append(rrname)
            elif rrtype == 12:                                      # PTR: a service instance
                target = _text(getattr(rr, "rdata", b"")).rstrip(".")
                service = next((k for k in MDNS_KINDS if f"{k}." in target + "."), None)
                if service and MDNS_KINDS[service]:
                    kinds.append(MDNS_KINDS[service])
                if service and "._" in target:
                    names.append(target.split("._")[0])             # "Living Room TV._googlecast._tcp.local"
        clean = []
        for n in names:
            n = n[:-6] if n.lower().endswith(".local") else n
            if n and "@" not in n and ":" not in n and not n.startswith("_") and n not in clean and len(n) <= 40:
                clean.append(n)
        info = "mDNS announce"
        if clean:
            info += " | names=" + ", ".join(clean[:4])
        if kinds:
            info += " | kind=" + sorted(set(kinds))[0]
        return "mDNS", info
    if 137 in (sport, dport):
        from scapy.layers.netbios import NBNSRegistrationRequest
        if pkt.haslayer(NBNSRegistrationRequest):
            name = _text(pkt[NBNSRegistrationRequest].QUESTION_NAME).strip()
            return "NetBIOS", f"NetBIOS register | host={name}"
        return None
    if dport == 1900 and pkt.haslayer(Raw):
        payload = bytes(pkt[Raw].load)
        if payload.startswith(b"NOTIFY"):
            server = next((l.split(b":", 1)[1] for l in payload.split(b"\r\n") if l.upper().startswith(b"SERVER:")), b"")
            server = _text(server)
            kind = next((k for key, k in SSDP_KINDS if key in server.lower()), "")
            return "SSDP", "SSDP notify" + (f" | server={server}" if server else "") + (f" | kind={kind}" if kind else "")
    return None


# --------------------------------------------------------------------------
# The analyzer
# --------------------------------------------------------------------------
class Analyzer:
    def __init__(self, local_ips, writer, quiet=False, out=None, procs=None):
        self.local_ips = local_ips
        self.procs = procs                                 # procs.ProcessMap, or None (pcap files, tests)
        self.writer = writer
        self.out = out                                     # file handle, flushed so dashboards can follow live
        self.quiet = quiet
        self.flows = {}
        self.packets = 0
        self.proto_count, self.proto_bytes = Counter(), Counter()
        self.host_tx, self.host_rx = Counter(), Counter()
        self.bytes_in = self.bytes_out = 0
        self.unverified = 0                                # port-based guess never validated

    # ---- flow table ----
    def get_flow(self, key, epoch):
        f = self.flows.get(key)
        if f is None:
            f = self.flows[key] = {"state": "unknown", "streams": {}, "last": epoch}
        f["last"] = epoch
        return f

    def evict_idle(self, now):
        for k in [k for k, f in self.flows.items() if now - f["last"] > FLOW_IDLE_SECONDS]:
            del self.flows[k]

    # ---- per-protocol classification ----
    def classify_tcp(self, pkt, src, dst, sport, dport, flags, epoch):
        tcp = pkt[TCP]
        key = ("tcp",) + tuple(sorted([(src, sport), (dst, dport)]))
        flow = self.get_flow(key, epoch)
        st = flow["streams"].setdefault((src, sport), Stream())
        if "S" in flags:
            st.set_isn(tcp.seq + 1)                        # SYN consumes one sequence number

        info = ""
        payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
        if payload and not st.done:
            st.add(tcp.seq, payload)
            state, detail, final = sniff_protocol(st.assembled())
            if state and state != "other":
                flow["state"] = state
            elif state == "other" and flow["state"] == "unknown":
                flow["state"] = "other"
            info = detail
            if final or st.size >= Stream.MAX_BYTES:
                st.finish()

        labels = {"tls": "TLS", "http": "HTTP", "ssh": "SSH"}
        proto = labels.get(flow["state"], "TCP")
        return proto, ("L7" if proto != "TCP" else "L4"), info

    def classify_udp(self, pkt, src, dst, sport, dport, epoch):
        key = ("udp",) + tuple(sorted([(src, sport), (dst, dport)]))
        flow = self.get_flow(key, epoch)
        payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
        quic = parse_quic_long_header(payload) if payload else None
        if quic:
            flow["state"] = "quic"
            return "QUIC", "L4", quic
        if flow["state"] == "quic":                        # short-header packet on a validated flow
            return "QUIC", "L4", "short header"
        return "UDP", "L4", ""

    def classify(self, pkt, names, src, dst, sport, dport, flags, epoch):
        if pkt.haslayer(ARP):
            a = pkt[ARP]
            info = (f"who-has {a.pdst} tell {a.psrc} ({a.hwsrc})" if a.op == 1
                    else f"{a.psrc} is-at {a.hwsrc}")             # both name the MAC that claims psrc
            return "ARP", "L2", info
        icmp6 = next((n for n in names if n.startswith("ICMPv6")), None)
        if icmp6:
            return "ICMPv6", "L3", ICMPV6_NAMES.get(icmp6, icmp6[6:].lower())
        if pkt.haslayer(UDP):
            named = local_announcement(pkt, sport, dport)        # DHCP, mDNS, NetBIOS, SSDP
            if named:
                return named[0], "L7", named[1]
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            name = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
            if pkt[DNS].qr == 0:
                qtype = DNS_TYPES.get(pkt[DNSQR].qtype, str(pkt[DNSQR].qtype))
                return "DNS", "L7", f"query {name} {qtype}"            # type: A, AAAA, TXT... (tunnels use TXT)
            rc = {0: "", 2: " (SERVFAIL)", 3: " (NXDOMAIN)", 5: " (REFUSED)"}
            return "DNS", "L7", f"response {name}{rc.get(pkt[DNS].rcode, ' (error)')}"
        if pkt.haslayer(ICMP):
            i = pkt[ICMP]
            label = ICMP_TYPES.get(i.type, f"type-{i.type}")
            extra = f" id={i.id} seq={i.seq}" if i.type in (0, 8) else ""
            return "ICMP", "L3", label + extra
        if pkt.haslayer(TCP):
            return self.classify_tcp(pkt, src, dst, sport, dport, flags, epoch)
        if pkt.haslayer(UDP):
            return self.classify_udp(pkt, src, dst, sport, dport, epoch)
        return "OTHER", "?", ""

    # ---- main per-packet handler ----
    def handle(self, pkt):
        epoch = float(pkt.time)                            # capture timestamp, not processing time
        names = [c.__name__ for c in pkt.layers()]

        # look each layer up once (every pkt[X] walks the packet again)
        ip = pkt.getlayer(IP)
        ip6 = pkt.getlayer(IPv6) if ip is None else None
        src = dst = ttl = ""
        if ip is not None:
            src, dst, ttl = ip.src, ip.dst, ip.ttl
        elif ip6 is not None:
            src, dst, ttl = ip6.src, ip6.dst, ip6.hlim
        elif pkt.haslayer(ARP):
            src, dst = pkt[ARP].psrc, pkt[ARP].pdst

        sport = dport = ""
        flags = ""
        seq = ack = win = ""
        l4layer = pkt.getlayer(TCP)
        l4 = TCP if l4layer is not None else None
        if l4layer is None:
            l4layer = pkt.getlayer(UDP)
            l4 = UDP if l4layer is not None else None
        if l4 is not None:
            sport, dport = l4layer.sport, l4layer.dport
            if l4 is TCP:
                flags = str(l4layer.flags)
                seq, ack, win = l4layer.seq, l4layer.ack, l4layer.window

        proto, layer, info = self.classify(pkt, names, src, dst, sport, dport, flags, epoch)

        table = TCP_SERVICES if l4 is TCP else UDP_SERVICES
        service = table.get(dport) or table.get(sport) or ""
        if service in ("https", "quic") and proto not in ("TLS", "QUIC"):
            self.unverified += 1

        src_n, dst_n = norm(src), norm(dst)
        if src_n in self.local_ips:
            direction, remote = "OUT", dst
        elif dst_n in self.local_ips:
            direction, remote = "IN", src
        else:
            direction, remote = "FWD", dst                 # not to/from us: routed, mirrored, multicast

        original = getattr(pkt, "original", None)         # the captured bytes: no need to rebuild the packet
        size = len(original) if original else len(pkt)
        ether = pkt.getlayer(Ether)
        row = {
            "epoch": f"{epoch:.6f}",
            "time": datetime.fromtimestamp(epoch).strftime("%H:%M:%S.%f")[:-3],
            "proto": proto, "service": service, "layer": layer,
            "src": src, "sport": sport, "dst": dst, "dport": dport,
            "size": size, "payload": l4_payload_len(pkt, l4, ip, ip6, l4layer) if l4 is not None else 0,
            "ttl": ttl, "flags": flags,
            "dir": direction, "scope": ip_scope(remote), "info": info,
            "smac": ether.src if ether is not None else "",
            "process": self.process_of(l4, direction, sport, dport, flags),
            "seq": seq, "ack": ack, "win": win,
        }
        self.writer.writerow(row)                          # streamed to disk, not kept in memory
        self.last_row = row                                # the monitor's evidence ring reads src/dst from it

        self.packets += 1
        self.proto_count[proto] += 1
        self.proto_bytes[proto] += size
        if src:
            self.host_tx[src] += size
        if dst:
            self.host_rx[dst] += size
        if direction == "IN":
            self.bytes_in += size
        elif direction == "OUT":
            self.bytes_out += size
        if self.out and self.packets % 10 == 0:
            self.out.flush()
        if self.packets % EVICT_EVERY == 0:
            self.evict_idle(epoch)

        if not self.quiet:
            s = f"{src}:{sport}" if sport != "" else src
            d = f"{dst}:{dport}" if dport != "" else dst
            print(f"{row['time']:<12} {proto:<7} {layer:<3} {direction:<3} {s:<24} {d:<24} "
                  f"{size:>5} {flags:<5} {info}")

    def process_of(self, l4, direction, sport, dport, flags):
        """Name of the program on this PC that owns this packet's connection ('' if unknown)."""
        if self.procs is None or l4 is None or direction not in ("IN", "OUT"):
            return ""
        port = sport if direction == "OUT" else dport
        opening = direction == "OUT" and ("S" in flags or l4 is UDP)   # a new socket may not be listed yet
        return self.procs.lookup("tcp" if l4 is TCP else "udp", port, refresh_on_miss=opening)

    def summary(self, csv_path):
        print("\n" + "=" * 64)
        print(f"Captured {self.packets} packets   (tracking {len(self.flows)} active flows)")
        print(f"Incoming: {self.bytes_in:,} bytes   Outgoing: {self.bytes_out:,} bytes")

        print("\nProtocol breakdown (validated by inspecting the traffic):")
        for proto, n in self.proto_count.most_common():
            print(f"  {proto:<8} {n:>7} packets   {self.proto_bytes[proto]:>11,} bytes")
        if self.unverified:
            print(f"  note: {self.unverified} packets used a web port (443) but could not be "
                  "validated as TLS/QUIC\n        (handshake/ACK-only packets, or capture started mid-connection)")

        print("\nTop remote hosts   (SENT = bytes the host sent, RECEIVED = bytes it received)")
        print(f"  {'HOST':<40} {'SCOPE':<10} {'SENT':>10} {'RECEIVED':>10}")
        remote = [h for h in set(self.host_tx) | set(self.host_rx) if norm(h) not in self.local_ips]
        remote.sort(key=lambda h: self.host_tx[h] + self.host_rx[h], reverse=True)
        for h in remote[:8]:
            print(f"  {h:<40} {ip_scope(h):<10} {self.host_tx[h]:>10,} {self.host_rx[h]:>10,}")
        print(f"\nSaved packets to {csv_path}")


def main():
    ap = argparse.ArgumentParser(description="Network analyzer")
    ap.add_argument("--iface", help="interface number or name (see --list-ifaces)")
    ap.add_argument("--list-ifaces", action="store_true", help="show interfaces and exit")
    ap.add_argument("--pcap", help="analyze a saved .pcap/.pcapng instead of capturing live")
    ap.add_argument("--count", type=int, default=0, help="stop after N packets (0 = unlimited)")
    ap.add_argument("--timeout", type=int, default=None, help="stop after N seconds")
    ap.add_argument("--csv", default="capture.csv", help="CSV output file")
    ap.add_argument("--quiet", action="store_true", help="do not print each packet")
    ap.add_argument("--no-processes", action="store_true", help="do not record which program owns each connection")
    ap.add_argument("--save-pcap", metavar="FILE", help="also save every packet to a .pcap file (opens in Wireshark)")
    args = ap.parse_args()

    if args.list_ifaces:
        list_interfaces()
        return
    iface = resolve_interface(args.iface)

    local_ips = get_local_ips()
    shown = sorted(local_ips)[:6]
    print(f"Local addresses ({len(local_ips)}): {', '.join(shown)}{' ...' if len(local_ips) > 6 else ''}")
    if args.pcap:
        print(f"Reading {args.pcap}\n")
    else:
        print(f"Interface: {iface or conf.iface}   (change with --iface NUMBER)")
        print("Capturing... press Ctrl+C to stop\n")

    header = (f"{'TIME':<12} {'PROTO':<7} {'LYR':<3} {'DIR':<3} {'SOURCE':<24} "
              f"{'DESTINATION':<24} {'SIZE':>5} {'FLAGS':<5} INFO")
    if not args.quiet:
        print(header)
        print("-" * len(header))

    kwargs = {"store": False, "count": args.count}
    if args.pcap:
        kwargs["offline"] = args.pcap
    else:
        if iface:
            kwargs["iface"] = iface
        if args.timeout:
            kwargs["timeout"] = args.timeout

    with open(args.csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        pm = None
        if not args.pcap and not args.no_processes:
            import procs
            pm = procs.start_if_possible()
        analyzer = Analyzer(local_ips, writer, args.quiet, out=f, procs=pm)
        handler = analyzer.handle
        pcap_out = None
        if args.save_pcap:
            from scapy.utils import PcapWriter
            pcap_out = PcapWriter(args.save_pcap, append=False, sync=False)

            def handler(pkt):                              # noqa: F811 - the CSV row and the raw packet
                analyzer.handle(pkt)
                pcap_out.write(pkt)
        try:
            sniff(prn=handler, **kwargs)
        except KeyboardInterrupt:
            pass
        finally:
            if pm:
                pm.stop()
            if pcap_out:
                pcap_out.close()
        f.flush()
    analyzer.summary(args.csv)
    if pm and pm.lookups:
        print(f"Program names found for {100 * pm.hits / pm.lookups:.0f}% of this PC's TCP/UDP packets.")


if __name__ == "__main__":
    main()