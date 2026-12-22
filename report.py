"""
Network Analyzer - Step 2: flows, latency and troubleshooting report

Reads a CSV produced by analyzer.py and reports:
  - TCP connections: handshake time (SYN -> SYN-ACK) and time to first byte
  - DNS lookups: latency and unanswered queries
  - Findings: plain-English diagnosis of problems (rule-based)

Usage:
    python report.py capture.csv
"""
import io
import os
import re
import sys
from collections import Counter, defaultdict, deque

import numpy as np
import pandas as pd

import beacon  # regular check-ins (beaconing)
import blindspots  # encrypted DNS and VPNs this tool cannot see into
import dnstunnel  # data hidden in DNS names
import flood  # unsolicited floods
import intel  # threat-intelligence blocklists
import uploads  # large uploads (data theft)
import tcphealth  # retransmissions, zero window, latency spikes
import lan  # LAN devices, ARP conflicts, sweeps

HIGH_RTT_MS = 150      # handshake slower than this is flagged
SLOW_DNS_MS = 200      # average DNS lookup slower than this is flagged
SCAN_PORTS = 20        # a port scan = this many different ports on ONE host...
SCAN_WINDOW = 10.0     # ...within this many seconds
SLOW_SCAN_PORTS = 12   # slow scan: this many different ports on one host anywhere in the analysed window...
                       # (none of my normal captures has even 5 different ports probed on one host)
SLOW_SCAN_FAILED = 0.8 # ...nearly all of them unanswered or refused (normal programs reuse a few ports that work)
SLOW_SCAN_SPAN = 60.0  # ...spread over at least a minute (a burst is the fast rule's, or a flood's)
RESET_MIN = 5          # established connections reset by the other side: at least this many...
RESET_SHARE = 0.20     # ...and at least this share of all established connections
HTTP_METHODS = ("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ")


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------
def to_seconds(t):
    h, m, s = t.split(":")
    return int(h) * 3600 + int(m) * 60 + float(s)


def load(path):
    df = pd.read_csv(path, on_bad_lines="skip", low_memory=False)   # whole file at once: no mixed-type guessing
    df["size"] = pd.to_numeric(df["size"], errors="coerce")
    df = df.dropna(subset=["size", "proto", "dir"]).reset_index(drop=True)   # drop half-written rows
    for col in ("service", "layer", "scope", "ttl", "flags", "info", "smac", "process"):   # absent in older CSVs
        if col not in df.columns:
            df[col] = ""
    for col in ("sport", "dport", "seq", "ack", "win"):            # seq/ack/win: absent in older CSVs
        df[col] = pd.to_numeric(df[col], errors="coerce") if col in df.columns else float("nan")
    for col in ("flags", "info", "src", "dst", "dir", "proto", "smac", "process"):
        df[col] = df[col].astype(object).fillna("").astype(str)
    if "payload" in df.columns:
        df["payload"] = pd.to_numeric(df["payload"], errors="coerce").fillna(0)
    else:                                          # captures from before payload sizes were recorded: estimate
        df["payload"] = (df["size"] - np.where(df["flags"] != "", 54, 42)).clip(lower=0)
    if "epoch" in df.columns:                      # v2 captures: exact capture timestamps
        df["t"] = pd.to_numeric(df["epoch"], errors="coerce")
    else:                                          # older CSVs: wall-clock text only
        df["t"] = df["time"].astype(str).map(to_seconds)
    return df


def load_tail(path, minutes, max_bytes=40_000_000):
    """The last `minutes` of a (possibly huge, still growing) capture CSV, reading at most the last max_bytes.
    For the dashboard's live view: re-reading a 100 MB file every few seconds would be far too slow."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        header = f.readline()
        if size > max_bytes:
            f.seek(size - max_bytes)
            f.readline()                          # skip the partial line we landed in
        body = f.read()
    df = load(io.BytesIO(header + body))
    if not df.empty and minutes:
        df = df[df["t"] >= df["t"].max() - minutes * 60].reset_index(drop=True)
    return df


# --------------------------------------------------------------------------
# TCP flows
# --------------------------------------------------------------------------
def build_tcp_flows(df):
    """Group TCP packets into bidirectional connections."""
    flows = {}
    tcp = df[(df["flags"] != "") & df["sport"].notna() & df["dport"].notna()]

    for r in tcp.itertuples(index=False):
        a = (r.src, int(r.sport))
        b = (r.dst, int(r.dport))
        key = tuple(sorted([a, b]))

        f = flows.get(key)
        if f is None:
            f = flows[key] = {
                "client": a, "server": b,
                "packets": 0, "bytes": 0,
                "syns": [], "synack": None,
                "rst": 0, "rst_from_server": False,
                "request": None, "request_t": None, "first_data_t": None,
                "sni": None, "process": "",
            }

        is_syn = "S" in r.flags and "A" not in r.flags
        is_synack = "S" in r.flags and "A" in r.flags

        # the sender of the first SYN is the client
        if is_syn and not f["syns"]:
            f["client"], f["server"] = a, b
        from_client = (a == f["client"])

        f["packets"] += 1
        f["bytes"] += int(r.size)

        if is_syn and from_client:
            f["syns"].append(r.t)
        elif is_synack and not from_client and f["synack"] is None:
            f["synack"] = r.t

        if "R" in r.flags:
            f["rst"] += 1
            if not from_client:
                f["rst_from_server"] = True

        if not f["process"] and getattr(r, "process", ""):
            f["process"] = r.process                # the program on this PC that owns the connection
        if from_client and f["sni"] is None and "SNI=" in r.info:
            f["sni"] = r.info.split("SNI=")[1].split()[0]

        if from_client and f["request"] is None and r.info.startswith(HTTP_METHODS):
            f["request"], f["request_t"] = r.info, r.t
        elif (f["request_t"] is not None and not from_client
              and f["first_data_t"] is None and int(r.size) > 60):
            f["first_data_t"] = r.t  # first server packet that carries data

    return flows


def handshake_ms(f):
    if f["synack"] is None or not f["syns"]:
        return None
    last_syn = max(t for t in f["syns"] if t <= f["synack"])
    return (f["synack"] - last_syn) * 1000


def fmt_ms(x):
    return "-" if x is None else str(round(x))


def ttfb_ms(f):
    if f["request_t"] is None or f["first_data_t"] is None:
        return None
    return (f["first_data_t"] - f["request_t"]) * 1000


def group_by_server(flows):
    """Combine connections to the same server ip:port."""
    groups = {}
    for f in flows.values():
        hs = handshake_ms(f)
        if hs is None and not f["request"]:
            continue
        g = groups.setdefault(f["server"], {"n": 0, "hs": [], "ttfb": [], "packets": 0,
                                            "bytes": 0, "request": None, "name": None})
        g["n"] += 1
        g["packets"] += f["packets"]
        g["bytes"] += f["bytes"]
        if hs is not None:
            g["hs"].append(hs)
        tf = ttfb_ms(f)
        if tf is not None:
            g["ttfb"].append(tf)
        g["request"] = g["request"] or f["request"]
        g["name"] = g["name"] or f["sni"]
    return groups


def mean(values):
    return sum(values) / len(values) if values else None


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------
def analyze_dns(df):
    """Match DNS queries to responses using the client port."""
    pending = defaultdict(deque)
    stats = defaultdict(lambda: {"sent": 0, "answered": 0, "lat": []})

    dns = df[(df["proto"] == "DNS") & df["sport"].notna() & df["dport"].notna()]
    for r in dns.itertuples(index=False):
        parts = r.info.split()
        domain = parts[1] if len(parts) > 1 else "?"
        if int(r.dport) == 53:  # query: client -> server
            pending[(r.src, int(r.sport), r.dst)].append((r.t, domain))
            stats[(domain, r.dst)]["sent"] += 1
        elif int(r.sport) == 53:  # response: server -> client
            queue = pending[(r.dst, int(r.dport), r.src)]
            if queue:
                t0, d0 = queue.popleft()
                s = stats[(d0, r.src)]
                s["answered"] += 1
                s["lat"].append((r.t - t0) * 1000)
    return stats


def analyze_ping(df):
    """Match ICMP echo requests to replies (by target, id, seq) to get RTT and loss."""
    pending = {}
    stats = defaultdict(lambda: {"sent": 0, "rtt": []})
    for r in df[df["proto"] == "ICMP"].itertuples(index=False):
        m = re.match(r"echo-(request|reply) id=(\d+) seq=(\d+)", r.info)
        if not m:
            continue
        kind, ident, seq = m.groups()
        if kind == "request" and r.dir == "OUT":
            pending[(r.dst, ident, seq)] = r.t
            stats[r.dst]["sent"] += 1
        elif kind == "reply" and r.dir == "IN":
            t0 = pending.pop((r.src, ident, seq), None)
            if t0 is not None:
                stats[r.src]["rtt"].append((r.t - t0) * 1000)
    return stats


def find_port_scans(flows):
    """Host-level view: one client opening connections to many different ports of one server in seconds.
    A per-flow classifier cannot see this, because each probe on its own looks like a failed connection."""
    by_pair = defaultdict(list)
    for f in flows.values():
        if f["syns"]:
            by_pair[(f["client"][0], f["server"][0])].append((f["syns"][0], f["server"][1], f["synack"] is not None))
    scans = []
    for (client, server), probes in by_pair.items():
        probes.sort()
        sessions, cur = [], [probes[0]]
        for probe in probes[1:]:                       # a burst ends after SCAN_WINDOW seconds of quiet
            if probe[0] - cur[-1][0] > SCAN_WINDOW:
                sessions.append(cur)
                cur = []
            cur.append(probe)
        sessions.append(cur)
        found = False
        for sess in sessions:
            counts, lo, peak = Counter(), 0, 0         # most distinct ports inside any SCAN_WINDOW seconds
            for t, port, _ in sess:
                counts[port] += 1
                while t - sess[lo][0] > SCAN_WINDOW:
                    counts[sess[lo][1]] -= 1
                    if counts[sess[lo][1]] == 0:
                        del counts[sess[lo][1]]
                    lo += 1
                peak = max(peak, len(counts))
            if peak >= SCAN_PORTS:
                ports = {p for _, p, _ in sess}
                answered = sorted({p for _, p, ok in sess if ok})
                scans.append((client, server, len(ports), sess[-1][0] - sess[0][0], answered))
                found = True
        # A slow scan spaces its probes to stay under SCAN_PORTS per SCAN_WINDOW (the detection lab's 1 port per
        # 15 s got through). Over the whole window it still touches many ports, nearly all of them failing.
        ports = {p for _, p, _ in probes}
        answered = sorted({p for _, p, ok in probes if ok})
        slow_span = probes[-1][0] - probes[0][0] >= SLOW_SCAN_SPAN
        if not found and slow_span and len(ports) >= SLOW_SCAN_PORTS and 1 - len(answered) / len(ports) >= SLOW_SCAN_FAILED:
            scans.append((client, server, len(ports), probes[-1][0] - probes[0][0], answered))
    return scans


# --------------------------------------------------------------------------
# Troubleshooting rules
# --------------------------------------------------------------------------
def finding(level, rule, key, subjects, text):
    """One diagnosis. rule + key identify it across re-analyses (live mode uses this to avoid repeat alerts);
    subjects are the hosts / names involved (used by the allowlist)."""
    return {"level": level, "rule": rule, "key": (rule,) + tuple(key), "subjects": list(subjects), "text": text}


def programs(flows_list):
    """' (by chrome.exe, curl.exe)' for the programs on this PC behind these connections, or ''."""
    names = Counter(f["process"] for f in flows_list if f.get("process"))
    return f" (by {', '.join(n for n, _ in names.most_common(3))})" if names else ""


def top_resetters(resets, n=3):
    """'4.2.2.2:53 (15), x:443 (2)' - who sent the resets, so the alert says where to look."""
    counts = Counter(f"{f['server'][0]}:{f['server'][1]}" + (f" {f['sni']}" if f["sni"] else "") for f in resets)
    return ", ".join(f"{k} ({v})" for k, v in counts.most_common(n))


def tcp_health_findings(df, flows):
    out = []
    conns = tcphealth.analyze(df)
    tot = tcphealth.totals(conns)
    if tot["data"] >= tcphealth.RETRANS_MIN_SEGMENTS and tot["retrans_rate"] >= tcphealth.RETRANS_RATE:
        worst = [r for r in tcphealth.by_server(conns) if r["data segments"] >= tcphealth.SERVER_MIN_SEGMENTS]
        worst = sorted(worst, key=lambda r: -r["retrans %"])[:3]
        shown = ", ".join(f"{r['name'] or r['server']} {r['retrans %']:.1f}%"
                          + (f" ({r['programs']})" if r["programs"] else "") for r in worst)
        rate = lambda k: 100 * tot[f"{k}_retrans"] / tot[f"{k}_data"] if tot[f"{k}_data"] else 0.0
        out.append(finding("WARN", "tcp_retrans", (), [],
                           f"{100 * tot['retrans_rate']:.1f}% of TCP data packets had to be sent again "
                           f"({tot['retrans']:,} of {tot['data']:,}): packets are being lost. Received by this PC: "
                           f"{rate('in'):.1f}%, sent by it: {rate('out'):.1f}%. Worst: {shown}. Under 1% is normal; "
                           "loss usually comes from weak Wi-Fi, a congested line, or a faulty cable or router. "
                           "Try a cable or moving closer to the router, and see if other devices suffer too."))
    ours = [c for c in conns.values() if c["up"].zerowin and c["up"].dir == "OUT"
            or c["down"].zerowin and c["down"].dir == "OUT"]
    if ours:
        n = sum(d.zerowin for c in ours for d in (c["up"], c["down"]) if d.dir == "OUT")
        progs = sorted({c["process"] for c in ours if c["process"]})
        out.append(finding("INFO", "zero_window_local", (), [],
                           f"This PC told {len(ours)} connection(s) to pause {n} time(s) (zero window)"
                           f"{' in ' + ', '.join(progs[:3]) if progs else ''}: the program was not reading incoming "
                           "data fast enough (busy CPU or disk, or a slow app). That is a computer problem, not a "
                           "network one."))
    theirs = [c for c in conns.values() if c["up"].zerowin and c["up"].dir == "IN"
              or c["down"].zerowin and c["down"].dir == "IN"]
    if theirs:
        names = sorted({c["sni"] or c["server"][0] for c in theirs})
        out.append(finding("INFO", "zero_window_remote", (), names,
                           f"{len(theirs)} remote side(s) told this PC to pause (zero window): {', '.join(names[:3])}. "
                           "They could not take data as fast as it was sent (a busy server or a slow upload "
                           "target)."))
    spikes = tcphealth.latency_spikes(group_by_server(flows))
    if spikes:
        shown = ", ".join(f"{name or ip} {lo:.0f}-{hi:.0f} ms" for ip, port, name, lo, hi, n in spikes[:3])
        out.append(finding("INFO", "latency_spikes", (), [ip for ip, *_ in spikes],
                           f"Response time to the same server jumped a lot for {len(spikes)} server(s) ({shown}). "
                           "When the fastest answers are quick but others are several times slower, the path was "
                           "congested at times; at home this is often the router or modem queueing too much while "
                           "something else downloads or uploads (\"bufferbloat\"; routers fix it with SQM or QoS)."))
    return out


def lan_base(name):
    """Base domain of a DNS name (see dnstunnel.base_domain)."""
    return dnstunnel.base_domain(name)


def find_problems(flows, dns, ping, df=None):
    """Findings as (level, text) pairs, for printing and the dashboard."""
    return [(f["level"], f["text"]) for f in find_findings(flows, dns, ping, df)]


def find_findings(flows, dns, ping, df=None):
    """Findings as dicts (see finding()), most useful first. With the packet table `df` the LAN checks
    (ARP conflicts, sweeps) run too."""
    out = []
    flooding = None

    # Floods (flood.py): far more unsolicited traffic than this PC asked for
    if df is not None:
        f = flooding = flood.find(df)
        if f:
            # few senders (block them) and many (new public IP) need different answers: separate alerts
            kind = "few" if f["sources"] <= flood.FEW_SOURCES else "many"
            out.append(finding("WARN", "inbound_flood", (kind,), [s for s, _ in f["top_sources"]], flood.describe(f)))

    # DNS tunnelling (dnstunnel.py): data hidden in many long, random-looking names under one domain
    if df is not None:
        for d in dnstunnel.find(df):
            out.append(finding("WARN", "dns_tunnel", (d["base"],), [d["base"]] + d["processes"] + d["sources"],
                               dnstunnel.describe(d)))

    # Blind spots (blindspots.py): encrypted DNS and VPNs hide traffic from the other checks; say so
    if df is not None:
        for group, items in blindspots.find(df).items():
            if items:
                out.append(finding("INFO", group, (), [i["server"] for i in items] + sorted({p for i in items for p in i["programs"]}),
                                   blindspots.describe(group, items)))

    # Large uploads (uploads.py): a program sending a lot out and getting little back
    if df is not None:
        big = uploads.find(df)
        if big:
            shown = " ".join(uploads.describe(t) for t in big[:3])
            out.append(finding("INFO", "big_uploads", (), [t["destination"] for t in big] + [t["process"] for t in big],
                               f"{len(big)} large upload(s): {shown} Backups and file sharing do this; so does data "
                               "theft. Check any program or destination you do not recognise."))

    # Learned normal (normal.py): connections unlike anything this PC usually does (only once learned)
    if df is not None:
        import flows as flowlib
        import normal
        try:
            model = normal.default()
        except Exception:                       # an old or broken model must not stop the report
            model = None
        if model is not None:
            odd = model.unusual(flowlib.build_flows(df), top=5)
            if odd:
                out.append(finding("INFO", "unusual_connections", (), [u["server"] for u in odd],
                                   "Connections unlike this PC's normal traffic (learned model, most unusual first): "
                                   + " | ".join(normal.describe(u) for u in odd[:3])
                                   + ". First-time apps and big downloads show up here too; check what you do not "
                                   "recognise."))

    # Beaconing (beacon.py): programs contacting the same place on a timer. Shown for information: normal apps
    # do it too; the live monitor learns your usual ones and alerts only on new ones.
    if df is not None:
        found = beacon.analyze(df)
        if found:
            shown = "; ".join(beacon.describe(b) for b in found[:3])
            out.append(finding("INFO", "beaconing", (), [b["name"] or b["ip"] for b in found],
                               f"{len(found)} regular check-in(s) (beaconing): {shown}"
                               f"{' and more' if len(found) > 3 else ''}. Chat, sync and update tools do this "
                               "normally; malware does it to fetch commands. Check any program or destination you "
                               "do not recognise."))

    # TCP health (tcphealth.py): packet loss, programs or servers that cannot keep up, latency spikes
    if df is not None:
        out += tcp_health_findings(df, flows)

    # Blocklists (intel.py): this PC talked to an address listed as malicious
    if df is not None:
        lists = intel.default()
        import safebrowsing                       # Google, only when an API key is configured
        for h in intel.find_hits(df, lists, safebrowsing.default()):
            out.append(finding("WARN", "blocklist", (h["indicator"],), [h["indicator"]] + h["processes"],
                               intel.describe(h)))
        stale = lists.stale_sources()
        if stale:
            out.append(finding("INFO", "blocklist_stale", (), [],
                               f"The blocklists ({', '.join(intel.SOURCES[s]['name'] for s in stale)}) are more "
                               f"than {intel.STALE_DAYS} days old, so new malicious addresses are missed. "
                               "Run: python intel.py update"))

    # LAN rules (lan.py): an IP claimed by two MACs (possible ARP spoofing); one device probing many others
    sweeps = []
    if df is not None:
        for ip, macs, t0, t1 in lan.find_arp_conflicts(df):
            shown = ", ".join(f"{lan.describe(m)} x{n}" for m, n in macs[:4])
            out.append(finding("WARN", "arp_conflict", (ip,), [ip] + [m for m, _ in macs],
                               f"{ip} was claimed by {len(macs)} different devices ({shown}) within {t1 - t0:.0f} s. "
                               "If this is your router's address, another device may be impersonating it to "
                               "intercept traffic (ARP spoofing). It can also be two devices given the same IP."))
        sweeps = lan.find_sweeps(df)
        for src, n_hosts, span, kinds, _ in sweeps:
            out.append(finding("WARN", "lan_sweep", (src,), [src],
                               f"{src} probed {n_hosts} different addresses on your local network over "
                               f"{f'{span:.0f} s' if span >= 1 else 'under 1 s'} ({', '.join(kinds)}). One device "
                               "contacting many others is typical of a network scan: an inventory tool, or an "
                               "infected device looking for targets."))

    # Rule 1: SYN sent repeatedly, no SYN-ACK. Grouped per server, and left out when a scan or sweep explains them.
    scans = find_port_scans(flows)
    scanned = {(c, srv) for c, srv, *_ in scans} | {(src, dst) for src, *_, targets in sweeps for dst in targets}
    refused, silent = defaultdict(list), defaultdict(list)
    for f in flows.values():
        if len(f["syns"]) >= 2 and f["synack"] is None and (f["client"][0], f["server"][0]) not in scanned:
            (refused if f["rst_from_server"] else silent)[f["server"][0]].append(f)
    for ip, group in refused.items():
        ports = sorted({f["server"][1] for f in group})
        out.append(finding("ERROR", "refused", (ip,), [ip],
                           f"{ip} refused connections on port(s) {', '.join(map(str, ports[:6]))}{programs(group)} "
                           "(RST in reply to SYN). The port is closed or a firewall rejected it."))
    for ip, group in silent.items():
        ports = sorted({f["server"][1] for f in group})
        syns = sum(len(f["syns"]) for f in group)
        span = max(f["syns"][-1] for f in group) - min(f["syns"][0] for f in group)
        shown = ", ".join(map(str, ports[:6])) + (f" and {len(ports) - 6} more" if len(ports) > 6 else "")
        out.append(finding("ERROR", "syn_unanswered", (ip,), [ip],
                           f"{ip} never answered {syns} SYN packets on port(s) {shown} over {span:.0f}s"
                           f"{programs(group)}. "
                           "Host is down, unreachable, or traffic is filtered."))

    # Rule 2: DNS name never answered by any server
    by_domain = defaultdict(lambda: {"sent": 0, "answered": 0, "servers": set()})
    for (domain, server), s in dns.items():
        d = by_domain[domain]
        d["sent"] += s["sent"]
        d["answered"] += s["answered"]
        d["servers"].add(server)
    for domain, d in by_domain.items():
        if d["sent"] >= 2 and d["answered"] == 0:
            out.append(finding("ERROR", "dns_unanswered", (domain,), [domain, *sorted(d["servers"])],
                               f"No DNS answer for '{domain}' from any of {len(d['servers'])} "
                               f"server(s) ({d['sent']} queries). "
                               "If other names resolve fine, this name is being blocked or dropped on the path."))

    # Rule 3: slow DNS, summarised in one line (seen live: one line per name buried a DNS-tunnel finding
    # under 29 "slow DNS" lines, one for each tunnel name)
    tunnels = {f["key"][1] for f in out if f["rule"] == "dns_tunnel"}
    slow_dns = []
    for (domain, server), s in dns.items():
        if s["lat"] and lan_base(domain) not in tunnels:
            avg = sum(s["lat"]) / len(s["lat"])
            if avg > SLOW_DNS_MS:
                slow_dns.append((avg, domain, server))
    if slow_dns:
        slow_dns.sort(reverse=True)
        shown = ", ".join(f"'{d}' {ms:.0f} ms via {srv}" for ms, d, srv in slow_dns[:3])
        servers = sorted({srv for _, _, srv in slow_dns})
        out.append(finding("INFO", "slow_dns", (), [d for _, d, _ in slow_dns[:3]] + servers,
                           f"{len(slow_dns)} DNS lookup(s) took over {SLOW_DNS_MS} ms (slowest: {shown}). Often a "
                           "first lookup the server must resolve recursively; many slow ones mean a slow or "
                           "overloaded DNS server (try 1.1.1.1 or 8.8.8.8)."))

    # Rule 4: high handshake latency, summarised in one line
    slow = []
    for (ip, port), g in group_by_server(flows).items():
        if g["hs"] and mean(g["hs"]) > HIGH_RTT_MS:
            slow.append((mean(g["hs"]), ip, g["name"]))
    if slow:
        slow.sort(reverse=True)
        worst = ", ".join(f"{ip} ({name}) {ms:.0f} ms" if name else f"{ip} {ms:.0f} ms"
                          for ms, ip, name in slow[:3])
        out.append(finding("INFO", "slow_handshake", (), [ip for _, ip, _ in slow],
                           f"{len(slow)} server(s) have handshake latency above {HIGH_RTT_MS} ms "
                           f"(slowest: {worst}). Likely distant servers; nearby ones answer in under 30 ms."))

    # Rule 7: port scan (host-level, complements the per-flow ML model)
    for client, server, n_ports, span, answered in scans:
        # During a flood its senders hit random ports too; that is the flood alert, not one scan alert per sender
        # (the detection lab saw a 500-machine flood turn into 500 "slow scans")
        if flooding and (client in {s for s, _ in flooding["top_sources"]}
                         or (flooding["sources"] > flood.FEW_SOURCES and not lan.is_lan_ip(client))):
            continue
        shown = ", ".join(map(str, answered[:6])) or "none"
        by = programs([f for f in flows.values() if (f["client"][0], f["server"][0]) == (client, server)])
        out.append(finding("WARN", "port_scan", (client, server), [client, server],
                           f"Possible port scan: {client}{by} probed {n_ports} different ports on {server} over "
                           f"{f'{span:.0f} s' if span >= 1 else 'under 1 s'} ({n_ports - len(answered)} got no reply; ports that answered: {shown}). "
                           + ("Many different ports on one host in seconds is typical of a scan." if span <= 60 else
                            "Probes spread out over minutes, nearly all failing: a slow scan, paced to stay under "
                            "the usual scan detectors.")))

    # Rule 6: ping loss
    for target, s in ping.items():
        lost = s["sent"] - len(s["rtt"])
        if s["sent"] >= 3 and lost > 0:
            out.append(finding("WARN", "ping_loss", (target,), [target],
                               f"{lost} of {s['sent']} pings to {target} got no reply "
                               f"({100 * lost / s['sent']:.0f}% loss): unstable link, or the host blocks ping."))

    # Rule 5: established connections reset by the OTHER side (a server, or a firewall in between).
    # Resets sent by this PC are normal (browsers abort connections they no longer need: 0-26% of connections
    # in my own captures), so they are not counted. Connections a port scan opened are part of that scan.
    established = [f for f in flows.values() if f["synack"] is not None
                   and (f["client"][0], f["server"][0]) not in scanned]
    resets = [f for f in established if f["rst_from_server"]]
    if len(resets) >= RESET_MIN and len(resets) >= RESET_SHARE * len(established):
        out.append(finding("WARN", "many_resets", (), sorted({f["server"][0] for f in resets}),
                           f"{len(resets)} of {len(established)} connections were reset by the other side (RST from "
                           f"the server or a firewall in between), mostly by {top_resetters(resets)}. Can mean a "
                           "firewall or filter cutting connections, a server refusing that kind of request, "
                           "or an unstable link."))

    return out


# --------------------------------------------------------------------------
# Printing
# --------------------------------------------------------------------------
def print_report(df, flows, dns, ping, findings):
    duration = df["t"].max() - df["t"].min()
    print("=" * 72)
    print(f"CAPTURE SUMMARY: {len(df)} packets over {duration:.1f}s, "
          f"{int(df['size'].sum()):,} bytes")
    print("=" * 72)
    print("Protocols: " + ", ".join(f"{p} {n}" for p, n in Counter(df["proto"]).most_common()))
    print(f"Incoming: {int(df[df['dir'] == 'IN']['size'].sum()):,} bytes   "
          f"Outgoing: {int(df[df['dir'] == 'OUT']['size'].sum()):,} bytes")

    # top remote hosts
    remote = Counter()
    for r in df.itertuples(index=False):
        if r.dir == "IN":
            remote[r.src] += int(r.size)
        elif r.dir == "OUT":
            remote[r.dst] += int(r.size)
    print("\nTop remote hosts (bytes):")
    for ip, b in remote.most_common(5):
        print(f"  {ip:<40} {b:>10,}")

    # DNS table
    print("\nDNS LOOKUPS")
    print(f"  {'DOMAIN':<34} {'SERVER':<16} {'SENT':>4} {'ANS':>4} {'AVG ms':>7}")
    rows = sorted(dns.items(), key=lambda kv: (kv[1]["answered"] > 0, kv[0][0]))
    for (domain, server), s in rows[:15]:
        avg = f"{sum(s['lat']) / len(s['lat']):.0f}" if s["lat"] else "-"
        print(f"  {domain[:34]:<34} {server[:16]:<16} {s['sent']:>4} {s['answered']:>4} {avg:>7}")
    if len(rows) > 15:
        print(f"  ... {len(rows) - 15} more")

    # Ping table
    if ping:
        print("\nPING (ICMP echo)")
        print(f"  {'TARGET':<40} {'SENT':>4} {'RECV':>4} {'LOSS':>5} {'MIN':>5} {'AVG':>5} {'MAX':>5}  ms")
        for target, s in ping.items():
            r = s["rtt"]
            lost = 100 * (s["sent"] - len(r)) / s["sent"] if s["sent"] else 0
            lo, av, hi = (f"{min(r):.0f}", f"{sum(r) / len(r):.0f}", f"{max(r):.0f}") if r else ("-",) * 3
            print(f"  {target:<40} {s['sent']:>4} {len(r):>4} {lost:>4.0f}% {lo:>5} {av:>5} {hi:>5}")

    # TCP table (grouped per server)
    groups = sorted(group_by_server(flows).items(),
                    key=lambda kv: (kv[1]["request"] is None, -kv[1]["bytes"]))
    print("\nTCP CONNECTIONS (grouped by server)")
    print(f"  {'REMOTE':<24} {'CONNS':>5} {'HS ms':>6} {'TTFB ms':>8} {'BYTES':>9}  REQUEST / SERVER NAME")
    for (ip, port), g in groups[:10]:
        print(f"  {ip + ':' + str(port):<24} {g['n']:>5} {fmt_ms(mean(g['hs'])):>6} "
              f"{fmt_ms(mean(g['ttfb'])):>8} {g['bytes']:>9,}  {(g['request'] or g['name'] or '')[:40]}")
    print("  (HS = SYN to SYN-ACK. TTFB = time from HTTP request to first data back.)")

    # findings
    print("\nFINDINGS")
    if not findings:
        print("  [OK] No problems detected.")
    for level, msg in sorted(findings, key=lambda x: ["ERROR", "WARN", "INFO"].index(x[0])):
        print(f"  [{level}] {msg}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python report.py capture.csv")
        sys.exit(1)
    df = load(sys.argv[1])
    if df.empty:
        print(f"{sys.argv[1]} has no packets. Run analyzer.py first and let it capture some traffic.")
        sys.exit(1)
    flows = build_tcp_flows(df)
    dns = analyze_dns(df)
    ping = analyze_ping(df)
    print_report(df, flows, dns, ping, find_problems(flows, dns, ping, df))


if __name__ == "__main__":
    main()
