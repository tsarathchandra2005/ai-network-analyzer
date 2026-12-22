"""
TCP health: is the network losing packets, and who is the bottleneck?

Works on the DataFrame from report.load() for captures that recorded TCP sequence/ack/window numbers (made by
analyzer.py since TCP health was added). For each direction of each connection it counts, the way Wireshark's
TCP analysis does:

  retransmission   a data segment sent again with a sequence number already seen: the first copy was lost
                   (or its acknowledgment was). Captured on this PC, outgoing copies are exactly what we sent.
  out of order     data that fills an earlier gap (arrived late, or was re-sent cut into different pieces)
  duplicate ACK    the same acknowledgment repeated with no new data: the receiver is reporting a gap
  zero window      "stop sending, my buffer is full": the receiving PROGRAM is not reading fast enough. This
                   is a slow application or computer, not a slow network.
  keep-alive       0-1 byte probes just below the next sequence number; ignored (they look like retransmissions)
  duplicate        the same segment again sooner than a round trip after the first copy: the frame was delivered
                   twice (Wi-Fi drivers do this), so it is not counted as loss

Rule of thumb for retransmissions on a healthy connection: under 1% is normal, 2-3% or more hurts throughput.
"""
from collections import defaultdict

import numpy as np

MOD = 2 ** 32
RETRANS_RATE = 0.02         # finding: at least this share of data segments sent again...
RETRANS_MIN_SEGMENTS = 300  # ...over at least this many data segments (a few losses in a small capture mean little)
SERVER_MIN_SEGMENTS = 30    # per-server rates need at least this many segments to be shown
MIN_RETRANS_GAP = 0.001    # seconds: a repeat sooner than this (or than RTT_SHARE x the round trip) is a
RTT_SHARE = 0.8            # duplicate copy of the same frame, not a retransmission
SPIKE_MIN_HANDSHAKES = 3    # latency spikes: at least this many handshakes to one server...
SPIKE_FACTOR, SPIKE_EXTRA_MS = 3.0, 100.0   # ...with the slowest >= 3x and >= 100 ms above the fastest


class _Dir:
    """One direction of one connection."""
    __slots__ = ("base", "max_end", "starts", "data", "retrans", "ooo", "dupack", "zerowin", "last_ack", "keepalive",
                 "dir", "dup")

    def __init__(self):
        self.dir = ""                          # OUT = sent by this PC, IN = received (from analyzer.py)
        self.base = None
        self.max_end = 0
        self.starts = {}                       # relative sequence number -> when first seen
        self.data = self.retrans = self.ooo = self.dupack = self.zerowin = self.keepalive = self.dup = 0
        self.last_ack = None


def analyze(df):
    """{(client, server): stats} for TCP connections with sequence numbers. client/server are (ip, port);
    stats has per-direction counts under "up" (client -> server) and "down" (server -> client), plus
    "process" and "sni"."""
    if "seq" not in df.columns:
        return {}
    t = df[(df["flags"] != "") & df["seq"].notna() & df["sport"].notna() & df["dport"].notna()]
    if t.empty:
        return {}
    conns = {}
    for r in t.itertuples(index=False):
        a, b = (r.src, int(r.sport)), (r.dst, int(r.dport))
        key = tuple(sorted([a, b]))
        c = conns.get(key)
        syn = "S" in r.flags
        if c is None:
            client, server = (a, b) if (syn and "A" not in r.flags) else (b, a) if syn else _guess(a, b)
            c = conns[key] = {"client": client, "server": server, "up": _Dir(), "down": _Dir(),
                              "process": "", "sni": "", "syn_t": None, "rtt": None}
        if not c["process"] and getattr(r, "process", ""):
            c["process"] = r.process
        if not c["sni"] and "SNI=" in r.info:
            c["sni"] = r.info.split("SNI=")[1].split()[0]
        d = c["up"] if a == c["client"] else c["down"]
        seq, payload = int(r.seq), int(r.payload) if r.payload == r.payload else 0
        if d.base is None:
            d.base = (seq + 1) % MOD if syn else seq
            d.dir = r.dir
        if syn:
            if "A" not in r.flags and c["syn_t"] is None:
                c["syn_t"] = r.t
            elif "A" in r.flags and c["syn_t"] is not None and c["rtt"] is None:
                c["rtt"] = r.t - c["syn_t"]        # round trip, from the handshake
            continue
        rel = (seq - d.base) % MOD
        if rel > MOD // 2:                     # before the start of what we saw (capture began mid-stream)
            continue
        if "R" not in r.flags and r.win == 0:
            d.zerowin += 1
        if payload > 0:
            d.last_ack = None                  # data in between: the next ACK is not a duplicate
            end = rel + payload
            if payload <= 1 and rel == d.max_end - 1:
                d.keepalive += 1               # keep-alive / zero-window probe, not a retransmission
            elif rel in d.starts:
                # A real retransmission comes at least about one round trip after the original: the sender
                # first has to learn the copy was lost. A repeat sooner than that is the same frame delivered
                # twice (seen live on Wi-Fi: 0.00-0.01 ms apart), not loss on the network.
                gap = r.t - d.starts[rel]
                if gap < max(MIN_RETRANS_GAP, RTT_SHARE * (c["rtt"] or 0)):
                    d.dup += 1
                else:
                    d.retrans += 1
                    d.data += 1
            elif end <= d.max_end:
                d.ooo += 1
                d.data += 1
            else:
                d.starts[rel] = r.t
                d.max_end = end
                d.data += 1
        elif r.flags == "A" and r.ack == r.ack:
            ack = int(r.ack)
            if d.last_ack == (ack, r.win):
                d.dupack += 1
            d.last_ack = (ack, r.win)
        if r.flags != "A":
            d.last_ack = None                  # only pure ACKs in a row count as duplicates
    for c in conns.values():
        for side in ("up", "down"):
            c[side].starts = None              # free memory; counts are what matter now
    return {(c["client"], c["server"]): c for c in conns.values()}


def _guess(a, b):
    """No SYN seen: the side with a well-known port is the server."""
    return (b, a) if a[1] < 1024 <= b[1] else (a, b)


def totals(conns):
    keys = ("data", "retrans", "ooo", "dupack", "zerowin", "keepalive", "dup")
    out = {f"{side}_{k}": 0 for side in ("up", "down") for k in keys}
    for c in conns.values():
        for side in ("up", "down"):
            for k in keys:
                out[f"{side}_{k}"] += getattr(c[side], k)
    for k in keys:                             # by who sent it: this PC (out) or the other side (in)
        out[f"out_{k}"] = out[f"in_{k}"] = 0
    for c in conns.values():
        for side in ("up", "down"):
            d = c[side]
            if d.dir in ("OUT", "IN"):
                for k in keys:
                    out[f"{d.dir.lower()}_{k}"] += getattr(d, k)
    data = out["up_data"] + out["down_data"]
    out["data"] = data
    out["retrans"] = out["up_retrans"] + out["down_retrans"]
    out["retrans_rate"] = out["retrans"] / data if data else 0.0
    return out


def by_server(conns):
    """Rows for a table: one per server ip:port."""
    g = defaultdict(lambda: {"connections": 0, "data": 0, "retrans": 0, "ooo": 0, "dupack": 0,
                             "zerowin_from_us": 0, "zerowin_from_server": 0, "name": "", "programs": set()})
    for c in conns.values():
        s = g[c["server"]]
        s["connections"] += 1
        for side in ("up", "down"):
            d = c[side]
            s["data"] += d.data
            s["retrans"] += d.retrans
            s["ooo"] += d.ooo
            s["dupack"] += d.dupack
        s["zerowin_from_us"] += c["up"].zerowin      # the client is this PC for connections it opened
        s["zerowin_from_server"] += c["down"].zerowin
        s["name"] = s["name"] or c["sni"]
        if c["process"]:
            s["programs"].add(c["process"])
    rows = []
    for (ip, port), s in g.items():
        rows.append({"server": f"{ip}:{port}", "name": s["name"], "programs": ", ".join(sorted(s["programs"])),
                     "connections": s["connections"], "data segments": s["data"], "retransmitted": s["retrans"],
                     "retrans %": round(100 * s["retrans"] / s["data"], 2) if s["data"] else 0.0,
                     "out of order": s["ooo"], "duplicate ACKs": s["dupack"],
                     "zero window (client)": s["zerowin_from_us"],
                     "zero window (server)": s["zerowin_from_server"]})
    return sorted(rows, key=lambda r: -r["data segments"])


def latency_spikes(groups):
    """Servers whose handshake time varies a lot: [(ip, port, name, fastest_ms, slowest_ms, n)].
    groups: report.group_by_server(). The same server answering in 20 ms and then 250 ms points to congestion
    on the path, often an overfull queue in the router or modem ("bufferbloat")."""
    out = []
    for (ip, port), g in groups.items():
        hs = g["hs"]
        if len(hs) >= SPIKE_MIN_HANDSHAKES:
            lo, hi = min(hs), max(hs)
            if hi >= SPIKE_FACTOR * lo and hi - lo >= SPIKE_EXTRA_MS:
                out.append((ip, port, g["name"], lo, hi, len(hs)))
    return sorted(out, key=lambda x: -(x[4] - x[3]))


def median(values):
    return float(np.median(values)) if values else None
