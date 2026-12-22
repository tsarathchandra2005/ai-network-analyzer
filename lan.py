"""
The local network (LAN) as seen in a capture: which devices are present, ARP conflicts (possible ARP spoofing)
and sweeps (one device probing many others on the LAN).

Works on the DataFrame from report.load(). Needs the `smac` column (source MAC, recorded by analyzer.py since
the LAN checks were added); older captures still get the ARP checks, which only need the ARP rows.

What a PC can see: on Wi-Fi a computer receives its own traffic plus broadcast and multicast from everyone
else. Every device sends ARP broadcasts within minutes of joining, so devices do show up, but their traffic
to the internet does not.
"""
import ipaddress
import re
from collections import Counter, defaultdict

SWEEP_HOSTS = 15        # a sweep = one device probing this many different LAN addresses...
SWEEP_WINDOW = 10.0     # ...within this many seconds

_ARP = re.compile(r"^(?:who-has (?P<target>\S+) tell (?P<rip>\S+) \((?P<rmac>[0-9a-f:]{17})\)"
                  r"|(?P<aip>\S+) is-at (?P<amac>[0-9a-f:]{17}))$")
_ARP_TARGET = re.compile(r"^who-has (\S+) tell")
_NOT_A_DEVICE = {"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


def real_mac(mac):
    """False for addresses no sender can have. Seen live: some Wi-Fi drivers hand over multicast frames with the
    LLC/SNAP header (AA AA 03 ...) where the source MAC should be, which would look like a new device."""
    if not mac or mac in _NOT_A_DEVICE or mac.startswith("aa:aa:03:"):
        return False
    try:
        return not int(mac[:2], 16) & 0x01           # the multicast bit is never set on a sender's address
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Addresses and vendors
# --------------------------------------------------------------------------
def is_lan_ip(addr):
    """A unicast address on the local network: private or link-local, not broadcast, multicast or 0.0.0.0."""
    try:
        ip = ipaddress.ip_address(str(addr).split("%")[0])
    except ValueError:
        return False
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or str(ip) == "255.255.255.255":
        return False
    return ip.is_private or ip.is_link_local


def randomized(mac):
    """Phones and laptops often use a random ('private') MAC per Wi-Fi network: the locally-administered bit."""
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except ValueError:
        return False


_vendor_cache = {}


def vendor(mac):
    """Manufacturer from the MAC prefix (Wireshark's list, via scapy). '' when unknown."""
    if not real_mac(mac):
        return ""
    if randomized(mac):
        return "randomized address"
    prefix = mac[:8]
    if prefix not in _vendor_cache:
        try:
            from scapy.all import conf
            name = conf.manufdb._get_manuf(mac)
            _vendor_cache[prefix] = "" if name.lower().startswith(prefix) else name
        except Exception:
            _vendor_cache[prefix] = ""
    return _vendor_cache[prefix]


def describe(mac):
    v = vendor(mac)
    return f"{mac} ({v})" if v else mac


# --------------------------------------------------------------------------
# Devices
# --------------------------------------------------------------------------
def arp_claims(df):
    """(t, ip, mac) for every ARP packet: each says 'this IP is at this MAC' (requests via the sender fields)."""
    out = []
    for t, info in df.loc[df["proto"] == "ARP", ["t", "info"]].itertuples(index=False):
        m = _ARP.match(info)
        if not m:
            continue                                   # captures from before the MAC was recorded in requests
        ip, mac = (m["rip"], m["rmac"]) if m["rip"] else (m["aip"], m["amac"])
        if ip != "0.0.0.0" and real_mac(mac):
            out.append((t, ip, mac))
    return out


def lan_devices(df):
    """One entry per MAC seen on the LAN: {mac: {"ips", "first", "last", "packets"}}.
    Sources: ARP claims, and frames whose sender IP is a LAN address (frames from the internet carry the
    router's MAC with a public IP, so they are not counted)."""
    devices = {}

    def add(mac, ip, t, n=1):
        d = devices.setdefault(mac, {"ips": set(), "first": t, "last": t, "packets": 0})
        if ip:
            d["ips"].add(ip)
        d["first"], d["last"] = min(d["first"], t), max(d["last"], t)
        d["packets"] += n

    for t, ip, mac in arp_claims(df):
        add(mac, ip, t)
    for mac, (names, kind) in device_names(df).items():
        if mac in devices:
            devices[mac]["names"], devices[mac]["kind"] = names, kind
    if "smac" in df.columns:
        ok = {m: real_mac(m) for m in df["smac"].unique()}
        rows = df[df["smac"].map(ok).astype(bool) & (df["proto"] != "ARP")]
        lan = {s: is_lan_ip(s) for s in rows["src"].unique()}
        rows = rows[rows["src"].map(lan).astype(bool)]
        for (mac, ip), g in rows.groupby(["smac", "src"])["t"]:
            add(mac, ip, float(g.min()), len(g))
            add(mac, ip, float(g.max()), 0)
    for d in devices.values():
        d.setdefault("names", [])
        d.setdefault("kind", "")
    return devices


def _fields(info):
    """'mDNS announce | names=A, B | kind=TV' -> {'names': 'A, B', 'kind': 'TV'}"""
    out = {}
    for part in str(info).split(" | ")[1:]:
        key, _, value = part.partition("=")
        out[key.strip()] = value.strip()
    return out


def device_names(df):
    """{mac: (names, kind)} from the ways devices name themselves (recorded by analyzer.py): DHCP host names,
    mDNS host and service names, NetBIOS computer names, SSDP server strings. Most frequent name first."""
    if "smac" not in df.columns:
        return {}
    rows = df[df["proto"].isin(["DHCP", "mDNS", "NetBIOS", "SSDP"]) & df["info"].str.contains("=", regex=False)]
    names, kinds = defaultdict(Counter), defaultdict(Counter)
    for mac, proto, info in zip(rows["smac"], rows["proto"], rows["info"]):
        if not real_mac(mac):
            continue
        f = _fields(info)
        for n in [f.get("host", "")] + f.get("names", "").split(", "):
            n = n.strip()
            if n and n.lower() not in ("localhost", "android", "unknown"):
                names[mac][n] += 1
        kind = f.get("kind") or (("Android device" if "android" in f.get("vendor", "").lower() else
                                  "Windows PC" if f.get("vendor", "").startswith("MSFT") else "")
                                 if proto == "DHCP" else "")
        if kind:
            kinds[mac][kind] += 1
        if proto == "NetBIOS":
            kinds[mac]["Windows PC"] += 1
    return {mac: ([n for n, _ in names[mac].most_common(4)],
                  kinds[mac].most_common(1)[0][0] if kinds[mac] else "") for mac in set(names) | set(kinds)}


ASK_TYPES = ["_services._dns-sd._udp.local", "_googlecast._tcp.local", "_airplay._tcp.local",
             "_companion-link._tcp.local", "_ipp._tcp.local", "_spotify-connect._tcp.local", "_device-info._tcp.local",
             "_hap._tcp.local", "_androidtvremote2._tcp.local"]


def ask_names():
    """Send ONE standard mDNS service-discovery query to the LAN (224.0.0.251:5353), the same question phones
    and PCs ask whenever you open a cast or print dialog. Devices that offer services answer with their names,
    which the analyzer then records like any other announcement. Returns True if it was sent."""
    import random
    import socket
    import struct
    questions = b""
    for name in ASK_TYPES:
        questions += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack(">HH", 12, 1)
    packet = struct.pack(">HHHHHH", random.randrange(65536), 0, len(ASK_TYPES), 0, 0, 0) + questions
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:      # which address reaches the internet?
            probe.connect(("8.8.8.8", 80))                                    # (no packet is sent)
            local_ip = probe.getsockname()[0]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)       # never leaves the LAN
            # Without this Windows may send multicast out of a virtual adapter (seen live: Hyper-V), where no
            # device can hear it.
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            s.sendto(packet, ("224.0.0.251", 5353))
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------
# ARP conflicts (possible spoofing)
# --------------------------------------------------------------------------
def find_arp_conflicts(df):
    """IPs claimed by more than one MAC in this capture: [(ip, [(mac, count), ...], first_t, last_t)].
    An attacker doing ARP spoofing claims someone else's IP (usually the router's) with its own MAC, so the
    victims send it their traffic (man-in-the-middle). Other causes: two devices given the same IP."""
    by_ip = defaultdict(Counter)
    times = defaultdict(list)
    for t, ip, mac in arp_claims(df):
        by_ip[ip][mac] += 1
        times[ip].append(t)
    return [(ip, macs.most_common(), min(times[ip]), max(times[ip]))
            for ip, macs in by_ip.items() if len(macs) >= 2]


# --------------------------------------------------------------------------
# Sweeps
# --------------------------------------------------------------------------
def sweep_probes(df):
    """(t, source, target, kind) for packets that ask 'are you there?' of a LAN address:
    TCP SYN, ping request, ARP who-has."""
    out = []
    d = df[df["proto"].isin(["TCP", "ICMP", "ARP"]) | (df["flags"] != "")]
    for r in d.itertuples(index=False):
        if r.proto == "ARP":
            m = _ARP_TARGET.match(r.info)
            if m:
                out.append((r.t, r.src, m.group(1), "ARP"))
        elif r.flags and "S" in r.flags and "A" not in r.flags:
            out.append((r.t, r.src, r.dst, "TCP"))
        elif r.info.startswith("echo-request"):
            out.append((r.t, r.src, r.dst, "ping"))
    return [p for p in out if p[1] != p[2] and is_lan_ip(p[2]) and p[1] not in ("", "0.0.0.0")]


def find_sweeps(df):
    """[(source, n_hosts, span_s, kinds, targets)] where one source probed SWEEP_HOSTS+ LAN addresses within
    SWEEP_WINDOW seconds. Unlike a port scan (many ports, one host) this is many hosts: an infected or
    compromised device looking for others to attack, or a network inventory tool."""
    by_src = defaultdict(list)
    for t, src, dst, kind in sweep_probes(df):
        by_src[src].append((t, dst, kind))
    found = []
    for src, probes in by_src.items():
        probes.sort()
        sessions, cur = [], [probes[0]]
        for p in probes[1:]:
            if p[0] - cur[-1][0] > SWEEP_WINDOW:
                sessions.append(cur)
                cur = []
            cur.append(p)
        sessions.append(cur)
        for sess in sessions:
            counts, lo, peak = Counter(), 0, 0
            for t, dst, _ in sess:
                counts[dst] += 1
                while t - sess[lo][0] > SWEEP_WINDOW:
                    counts[sess[lo][1]] -= 1
                    if counts[sess[lo][1]] == 0:
                        del counts[sess[lo][1]]
                    lo += 1
                peak = max(peak, len(counts))
            if peak >= SWEEP_HOSTS:
                targets = {dst for _, dst, _ in sess}
                kinds = sorted({k for _, _, k in sess})
                found.append((src, len(targets), sess[-1][0] - sess[0][0], kinds, targets))
    return found
