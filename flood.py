"""
Floods: far more UNSOLICITED traffic arriving than this PC asked for.

At home the realistic case is a flood aimed at your public IP address (gamers and streamers get DDoSed): the
connection becomes unusable. This PC sees unsolicited packets: connection requests (TCP SYN) it never asked for,
packets to ports it is not using, or a storm of pings and "unreachable" messages. Replies to its own
connections are not counted.

Measured on my captures: at most 2.8 unsolicited packets per second over 10 seconds (9 in a single second),
mostly late packets of connections that had already closed. Rule: 100+ per second sustained for 10 seconds,
about 35 times that.

What to do depends on how many senders there are:
  a few (DoS)       block them (respond.py does it; one attacker can be blocked)
  many (DDoS)       blocking cannot keep up. If your provider gives you a changing address, restarting the
                    router usually gives you a new public IP, which the attacker does not know; also tell
                    your internet provider, who can filter it before it reaches you.
Limits: a flood that only fills your line upstream of the router may never reach this PC, so it shows only
as latency spikes and packet loss (tcphealth.py), not here.
"""
import numpy as np

FLOOD_PPS = 100          # unsolicited packets per second...
FLOOD_SECONDS = 10       # ...sustained this long
FEW_SOURCES = 5          # up to this many senders: a DoS that blocking can stop


def unsolicited(df):
    """Inbound packets this PC did not ask for."""
    d = df[df["dir"] == "IN"]
    if d.empty:
        return d
    out_ports = set(df.loc[df["dir"] == "OUT", "sport"].dropna().astype(int))
    syn = d["flags"].str.contains("S") & ~d["flags"].str.contains("A")
    icmp = (d["proto"] == "ICMP") & d["info"].str.startswith(("echo-request", "dest-unreachable"))
    stray = d["dport"].notna() & ~d["dport"].fillna(-1).astype(int).isin(out_ports)
    u = d[syn | icmp | stray].copy()
    u["kind"] = np.where(syn[u.index], "TCP SYN", np.where(icmp[u.index], "ICMP", "to unused ports"))
    return u


def find(df):
    """The most recent sustained flood in the capture, or None. Most recent, not strongest: when two floods are in
    the window, the one going on now is the one to act on (the detection lab found a DDoS reported 4.5 minutes
    late because an earlier, equally strong DoS from three machines was still in the window)."""
    u = unsolicited(df)
    if len(u) < FLOOD_PPS * FLOOD_SECONDS:
        return None
    sec = np.floor(u["t"]).astype(int)
    per_s = u.groupby(sec).size()
    per_s = per_s.reindex(range(per_s.index.min(), per_s.index.max() + 1), fill_value=0)
    avg = per_s.rolling(FLOOD_SECONDS).mean()
    if avg.isna().all() or avg.max() < FLOOD_PPS:        # shorter than FLOOD_SECONDS, or too slow
        return None
    end = int(avg[avg >= FLOOD_PPS].index.max())
    start = end - FLOOD_SECONDS + 1
    while start - 1 in avg.index and per_s.get(start - 1, 0) >= FLOOD_PPS:  # extend to the whole flood
        start -= 1
    stop = end
    while stop + 1 in per_s.index and per_s[stop + 1] >= FLOOD_PPS:
        stop += 1
    burst = u[(sec >= start) & (sec <= stop)]
    sources = burst["src"].value_counts()
    return {"peak_pps": int(per_s.loc[start:stop].max()), "avg_pps": float(avg[end]), "seconds": stop - start + 1,
            "packets": int(len(burst)), "sources": int(len(sources)),
            "top_sources": [(s, int(n)) for s, n in sources.head(5).items()],
            "kinds": burst["kind"].value_counts().to_dict(), "target_ports": burst["dport"].dropna().nunique()}


def describe(f):
    kinds = ", ".join(f"{k} {n:,}" for k, n in f["kinds"].items())
    top = ", ".join(f"{s} ({n:,})" for s, n in f["top_sources"][:3])
    if f["sources"] <= FEW_SOURCES:
        advice = ("Few senders: blocking them stops it (python respond.py block <ip>, or the monitor's response "
                  "in auto mode).")
    else:
        advice = ("Many senders (a DDoS): blocking cannot keep up. If your provider gives you a changing address, "
                  "restarting the router usually gives you a new public IP the attacker does not know; tell your "
                  "internet provider too, who can filter it before it reaches you.")
    return (f"Possible flood: {f['packets']:,} unsolicited packets in {f['seconds']} s (up to {f['peak_pps']:,} per "
            f"second) from {f['sources']:,} sender(s), e.g. {top}; {kinds}. {advice}")
