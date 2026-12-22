"""
Blind spots: traffic this tool cannot look into, said out loud instead of silently missed.

  encrypted DNS   DNS over HTTPS (DoH: a normal-looking HTTPS connection to a DNS provider), DNS over TLS
                  (DoT, TCP 853) and DNS over QUIC (DoQ, UDP 853). The program's lookups travel encrypted, so the
                  DNS, tunnelling and blocklist name checks never see them. Browsers and some malware do this.
  VPNs/tunnels    WireGuard (recognised by its handshake: a 148-byte request answered by 92 bytes), OpenVPN,
                  IPsec, Tailscale, ZeroTier. Everything inside the tunnel is hidden.

Only real two-way conversations count (data sent AND answered): on my captures, ports 853 and 500 appeared only
in my own port scan of the router, and 51820 (WireGuard's port) once as a random source port.
"""
from collections import defaultdict

import flows as flowlib

DOH_NAMES = ("dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "doh.opendns.com",
             "dns.nextdns.io", "dns.adguard-dns.com", "dns.adguard.com", "doh.cleanbrowsing.org", "doh.dns.sb",
             "dns.mullvad.net", "dns.controld.com", "doh.libredns.gr", "dns.alidns.com", "doh.pub")
DOH_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222",
           "208.67.220.220", "94.140.14.14", "94.140.15.15", "45.90.28.0", "185.228.168.168", "2606:4700:4700::1111",
           "2001:4860:4860::8888"}
VPN_PORTS = {("udp", 1194): "OpenVPN", ("tcp", 1194): "OpenVPN", ("udp", 500): "IPsec", ("udp", 4500): "IPsec",
             ("udp", 41641): "Tailscale", ("udp", 9993): "ZeroTier", ("udp", 51820): "WireGuard"}


def _is_doh(name):
    name = (name or "").lower()
    return any(name == d or name.endswith("." + d) for d in DOH_NAMES)


def find(df, fl=None):
    """{"encrypted_dns": [...], "vpn": [...]}: each item {kind, server, port, programs, bytes, connections}."""
    out = {"encrypted_dns": defaultdict(lambda: {"programs": set(), "bytes": 0, "connections": 0}),
           "vpn": defaultdict(lambda: {"programs": set(), "bytes": 0, "connections": 0})}
    fl = flowlib.build_flows(df) if fl is None else fl
    if not fl.empty:
        two_way = (fl["Total Length of Fwd Packets"] > 0) & (fl["Total Length of Bwd Packets"] > 0)
        for r in fl[two_way].itertuples(index=False):
            port, transport, sni = int(r.server_port), r.transport, r.sni or ""
            kind = None
            if transport == "tcp" and port == 443 and (_is_doh(sni) or (not sni and r.server_ip in DOH_IPS)):
                kind, group = "DNS over HTTPS", "encrypted_dns"
            elif port == 853:
                kind, group = ("DNS over TLS" if transport == "tcp" else "DNS over QUIC"), "encrypted_dns"
            elif (transport, port) in VPN_PORTS:
                kind, group = VPN_PORTS[(transport, port)], "vpn"
            if kind:
                e = out[group][(kind, sni or r.server_ip, port)]
                e["programs"].add(r.process or "")
                e["bytes"] += int(r.bytes)
                e["connections"] += 1
    # WireGuard on any port: its handshake is a 148-byte request answered by a 92-byte reply
    udp = df[df["dport"].notna() & (df["proto"] == "UDP")]
    req = udp[(udp["dir"] == "OUT") & (udp["payload"] == 148)]
    rep = udp[(udp["dir"] == "IN") & (udp["payload"] == 92)]
    for (dst, dport), g in req.groupby(["dst", "dport"]):
        if ((rep["src"] == dst) & (rep["sport"] == dport)).any():
            e = out["vpn"][("WireGuard", dst, int(dport))]
            e["programs"] |= set(g.get("process", []))
            e["connections"] += 1
    return {group: [{"kind": k, "server": s, "port": p, "programs": sorted(x for x in v["programs"] if x),
                     "bytes": v["bytes"], "connections": v["connections"]} for (k, s, p), v in items.items()]
            for group, items in out.items()}


def describe(group, items):
    parts = [f"{i['kind']} to {i['server']}" + (f" by {', '.join(i['programs'])}" if i["programs"] else "")
             for i in items[:3]]
    more = f" and {len(items) - 3} more" if len(items) > 3 else ""
    if group == "encrypted_dns":
        return (f"Encrypted DNS in use: {'; '.join(parts)}{more}. These programs' lookups are hidden from the DNS, "
                "DNS-tunnel and blocklist name checks (their connections are still checked). Browsers do this for "
                "privacy; an unknown program doing it is worth a look.")
    return (f"VPN or tunnel in use: {'; '.join(parts)}{more}. Everything inside it is hidden from this tool. If you "
            "did not set up a VPN, find the program that did.")
