"""
Connection-quality history: evidence for your internet provider.

"The internet is bad in the evenings" is easy to dismiss; "on 14 of the last 30 evenings between 20:00 and
23:00, 8-15% of connections to every server failed to open, while DNS and this PC were fine" is not.

Every check of the live monitor (and every 5 minutes of an older capture, with backfill) stores one row in a
small SQLite database (quality.db):

  handshake_ms / handshake_p95   time for internet servers to answer a new connection (median / slowest 5%)
  handshake_fail_pct             connections that got no answer at all
  dns_ms / dns_fail_pct          DNS lookup time and unanswered lookups
  retrans_pct                    TCP data sent again (lost on the way)
  down_mbps / up_mbps            traffic seen (what was used, not a speed test; fast transfers can be undercounted)
  ping_ms / ping_loss_pct        only when pings were captured

  python quality.py backfill [CSV ...]          add older captures (default: captures/*.csv)
  python quality.py report [--days 7] [--png chart.png] [--csv rows.csv]
                                                hourly table, the bad periods with a likely cause, and a
                                                summary you can send to your provider
"""
import argparse
import glob
import ipaddress
import os
import sqlite3
import sys
from datetime import datetime

import numpy as np
import pandas as pd

DB_FILE = "quality.db"
SLICE_SECONDS = 300
MIN_CONNECTIONS = 5                  # fewer new connections in a period: too little to judge handshakes
COLUMNS = ["ts", "seconds", "connections", "handshake_ms", "handshake_p95", "handshake_fail_pct", "failed_servers",
           "dns_queries",
           "dns_ms", "dns_fail_pct", "retrans_pct", "down_mbps", "up_mbps", "ping_ms", "ping_loss_pct", "source"]
# a period is bad when any of these is crossed
BAD = {"handshake_fail_pct": 5.0, "dns_fail_pct": 5.0, "handshake_p95": 600.0, "retrans_pct": 3.0,
       "ping_loss_pct": 5.0}


def _public(ip):
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    return a.is_global


def measure(df):
    """One row of quality numbers for a packet table (report.load), or None if it holds nothing to measure."""
    import report
    import tcphealth
    if df is None or df.empty:
        return None
    t0, t1 = float(df["t"].min()), float(df["t"].max())
    seconds = max(t1 - t0, 1.0)
    row = {"ts": t0, "seconds": round(seconds, 1)}
    # new outgoing connections to internet servers: answered (handshake time) or not
    hs, failed, opened, dead = [], 0, 0, set()
    for f in report.build_tcp_flows(df).values():
        if not f["syns"] or not _public(f["server"][0]):
            continue
        if f["syns"][0] > t1 - 3:                    # too new to tell whether it will be answered
            continue
        opened += 1
        ms = report.handshake_ms(f)
        if ms is not None:
            hs.append(ms)
        # unanswered = only the PC's SYNs, nothing else. A refusal (RST) is an answer, and so is any other
        # packet: at high speed the capture can miss the SYN-ACK itself.
        elif f["packets"] <= len(f["syns"]) and not f.get("rst"):
            failed += 1
            dead.add(f["server"][0])
    row["connections"] = opened
    enough = opened >= MIN_CONNECTIONS
    row["handshake_ms"] = round(float(np.median(hs)), 1) if hs and enough else None
    row["handshake_p95"] = round(float(np.percentile(hs, 95)), 1) if hs and enough else None
    row["handshake_fail_pct"] = round(100 * failed / opened, 1) if enough else None
    row["failed_servers"] = len(dead)
    # DNS
    sent = answered = 0
    lat = []
    for s in report.analyze_dns(df).values():
        sent += s["sent"]
        answered += s["answered"]
        lat += s["lat"]
    row["dns_queries"] = sent
    row["dns_ms"] = round(float(np.median(lat)), 1) if lat else None
    row["dns_fail_pct"] = round(100 * (sent - answered) / sent, 1) if sent >= 3 else None
    # retransmissions
    tot = tcphealth.totals(tcphealth.analyze(df)) if "seq" in df else {"data": 0}
    row["retrans_pct"] = round(100 * tot["retrans_rate"], 2) if tot.get("data", 0) >= 100 else None
    # traffic with the internet
    pub = df[df["scope"] == "public"] if "scope" in df else df.iloc[:0]
    row["down_mbps"] = round(float(pub.loc[pub["dir"] == "IN", "size"].sum()) * 8 / seconds / 1e6, 3)
    row["up_mbps"] = round(float(pub.loc[pub["dir"] == "OUT", "size"].sum()) * 8 / seconds / 1e6, 3)
    # pings, if any
    ping = report.analyze_ping(df)
    psent = sum(s["sent"] for s in ping.values())
    rtts = [x for s in ping.values() for x in s["rtt"]]
    row["ping_ms"] = round(float(np.median(rtts)), 1) if rtts else None
    row["ping_loss_pct"] = round(100 * (psent - len(rtts)) / psent, 1) if psent >= 3 else None
    if not opened and not sent and not psent:
        return None
    return row


class Store:
    def __init__(self, path=DB_FILE):
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False)
        cols = ", ".join(f"{c} {'TEXT' if c == 'source' else 'REAL'}" for c in COLUMNS)
        self.db.execute(f"CREATE TABLE IF NOT EXISTS samples ({cols}, UNIQUE(ts, source))")
        self.db.commit()

    def add(self, row, source="live"):
        if row is None:
            return False
        vals = [row.get(c) if c != "source" else source for c in COLUMNS]
        cur = self.db.execute(f"INSERT OR IGNORE INTO samples VALUES ({', '.join('?' * len(COLUMNS))})", vals)
        self.db.commit()
        return cur.rowcount > 0

    def frame(self, since=None):
        q, args = "SELECT * FROM samples", ()
        if since is not None:
            q, args = q + " WHERE ts >= ?", (since,)
        df = pd.read_sql_query(q + " ORDER BY ts", self.db, params=args)
        df["time"] = pd.to_datetime(df["ts"], unit="s", utc=True).dt.tz_convert(None) + _utc_offset()
        return df

    def close(self):
        self.db.close()


def _utc_offset():
    import time
    return pd.Timedelta(seconds=time.localtime().tm_gmtoff)


def slices(df, seconds=SLICE_SECONDS):
    """Split a capture into periods of `seconds` (by capture time)."""
    if df.empty:
        return
    start = float(df["t"].min())
    idx = ((df["t"] - start) // seconds).astype(int)
    for _, part in df.groupby(idx):
        yield part


def backfill(paths, store, log=print):
    import report
    added = 0
    for p in paths:
        try:
            df = report.load(p)
        except Exception as e:
            log(f"  skipped {p}: {type(e).__name__}: {e}")
            continue
        if "epoch" not in df.columns:
            log(f"  skipped {p}: no capture timestamps (older format)")
            continue
        n = sum(store.add(measure(part), source=os.path.basename(p)) for part in slices(df))
        added += n
        log(f"  {os.path.basename(p)}: {n} period(s)")
    return added


# --------------------------------------------------------------------------
# Reading the history
# --------------------------------------------------------------------------
def bad_periods(df):
    """Rows crossing a BAD threshold, each with what was wrong and the likely cause."""
    out = []
    for r in df.itertuples(index=False):
        wrong = [f"{k.replace('_pct', '').replace('_', ' ')} {getattr(r, k):g}{'%' if k.endswith('pct') else ' ms'}"
                 for k, limit in BAD.items() if pd.notna(getattr(r, k)) and getattr(r, k) > limit]
        if wrong:
            out.append({"time": r.time, "problems": wrong, "cause": cause(r)})
    return out


def cause(r):
    hs_bad = pd.notna(r.handshake_fail_pct) and r.handshake_fail_pct > BAD["handshake_fail_pct"]
    slow = pd.notna(r.handshake_p95) and r.handshake_p95 > BAD["handshake_p95"]
    dns_bad = pd.notna(r.dns_fail_pct) and r.dns_fail_pct > BAD["dns_fail_pct"]
    loss = pd.notna(r.retrans_pct) and r.retrans_pct > BAD["retrans_pct"]
    few = pd.notna(r.failed_servers) and r.failed_servers <= 2
    if dns_bad and not (slow or loss) and (not hs_bad or few):
        return "the DNS server (connections were fine): try another one such as 1.1.1.1"
    if hs_bad and few and not loss:
        return "one or two servers not answering (not your line): the service, not the provider"
    if hs_bad or loss:
        if (r.up_mbps or 0) + (r.down_mbps or 0) > 20:
            return "heavy use of the line at the same time (congestion at home or on the provider's side)"
        return "the line or the provider (losses while the line was not busy)"
    if slow:
        return "slow answers: a congested line, or Wi-Fi far from the router"
    return "unclear"


def hourly(df):
    if df.empty:
        return df
    g = df.groupby(df["time"].dt.floor("h"))
    out = g.agg(periods=("ts", "size"), handshake_ms=("handshake_ms", "median"),
                handshake_p95=("handshake_p95", "max"), handshake_fail_pct=("handshake_fail_pct", "mean"),
                dns_ms=("dns_ms", "median"), dns_fail_pct=("dns_fail_pct", "mean"),
                retrans_pct=("retrans_pct", "mean"), down_mbps=("down_mbps", "mean"))
    return out.round(1)


def provider_summary(df, bad):
    if df.empty:
        return "No measurements yet."
    first, last = df["time"].min(), df["time"].max()
    days = sorted({b["time"].date() for b in bad})
    hours = pd.Series([b["time"].hour for b in bad]).value_counts()
    worst_hours = ", ".join(f"{h:02d}:00-{(h + 1) % 24:02d}:00" for h in hours.index[:3]) if len(hours) else ""
    causes = pd.Series([b["cause"] for b in bad]).value_counts()
    lines = [f"Measured from {first:%Y-%m-%d %H:%M} to {last:%Y-%m-%d %H:%M}: {len(df)} periods of about "
             f"{SLICE_SECONDS // 60} minutes.",
             f"Periods with problems: {len(bad)} ({100 * len(bad) / len(df):.0f}%), on {len(days)} day(s)."]
    if len(bad):
        lines.append(f"Most often at: {worst_hours}.")
        lines.append(f"Most likely cause: {causes.index[0]} ({causes.iloc[0]} of {len(bad)}).")
    good = df[~df["time"].isin([b["time"] for b in bad])]
    if len(good):
        lines.append(f"In good periods: connections answered in {good['handshake_ms'].median():.0f} ms (median), "
                     f"DNS in {good['dns_ms'].median():.0f} ms.")
    return "\n".join(lines)


def chart(df, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    # no line across hours without measurements: a blank row in each gap breaks it
    df = df.sort_values("time").reset_index(drop=True)
    gaps = df["time"].diff() > pd.Timedelta(seconds=3 * SLICE_SECONDS)
    if gaps.any():
        blanks = pd.DataFrame({"time": df.loc[gaps, "time"] - pd.Timedelta(seconds=1)})
        df = pd.concat([df, blanks], ignore_index=True).sort_values("time")
    fig, ax = plt.subplots(3, 1, figsize=(10, 7), sharex=True)
    ax[0].plot(df["time"], df["handshake_ms"], ".-", label="median", color="#2a6fdb")
    ax[0].plot(df["time"], df["handshake_p95"], ".", label="slowest 5%", color="#e0a030")
    ax[0].set_ylabel("Answer time (ms)")
    ax[0].legend(loc="upper left", frameon=False)
    ax[1].plot(df["time"], df["handshake_fail_pct"], ".-", label="connections unanswered", color="#d64545")
    ax[1].plot(df["time"], df["dns_fail_pct"], ".-", label="DNS unanswered", color="#8a5cd6")
    ax[1].plot(df["time"], df["retrans_pct"], ".-", label="data resent", color="#3a9a5b")
    ax[1].set_ylabel("Percent")
    ax[1].legend(loc="upper left", frameon=False)
    ax[2].plot(df["time"], df["down_mbps"], ".-", label="download", color="#2a6fdb")
    ax[2].plot(df["time"], df["up_mbps"], ".-", label="upload", color="#e0a030")
    ax[2].set_ylabel("Traffic (Mbit/s)")
    ax[2].legend(loc="upper left", frameon=False)
    for a in ax:
        a.spines[["top", "right"]].set_visible(False)
        a.grid(alpha=.25)
    fig.suptitle("Connection quality history")
    fig.tight_layout()
    fig.savefig(path, dpi=110)
    plt.close(fig)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Connection-quality history: evidence for your internet provider.")
    ap.add_argument("--db", default=DB_FILE)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backfill")
    b.add_argument("csv", nargs="*")
    r = sub.add_parser("report")
    r.add_argument("--days", type=float, default=7)
    r.add_argument("--png")
    r.add_argument("--csv")
    args = ap.parse_args(argv)
    store = Store(args.db)
    try:
        if args.cmd == "backfill":
            paths = args.csv or sorted(glob.glob(os.path.join("captures", "*.csv")))
            print(f"Adding {len(paths)} capture(s) to {args.db} in {SLICE_SECONDS // 60}-minute periods...")
            print(f"Added {backfill(paths, store)} period(s).")
            return 0
        df = store.frame(since=datetime.now().timestamp() - args.days * 86400)
        if df.empty:
            print(f"No measurements in the last {args.days:g} day(s). Run the live monitor, or: python quality.py backfill")
            return 0
        bad = bad_periods(df)
        pd.set_option("display.width", 200)
        print("Per hour:")
        print(hourly(df).to_string())
        print(f"\nPeriods with problems ({len(bad)}):")
        for x in bad[-20:]:
            print(f"  {x['time']:%Y-%m-%d %H:%M}  {', '.join(x['problems'])}  -> likely: {x['cause']}")
        print("\nSummary for your provider:\n" + provider_summary(df, bad))
        if args.png:
            chart(df, args.png)
            print(f"\nChart: {args.png}")
        if args.csv:
            df.drop(columns=["time"]).to_csv(args.csv, index=False)
            print(f"Rows: {args.csv}")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
