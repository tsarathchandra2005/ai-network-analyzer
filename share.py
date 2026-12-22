"""
A shareable report: one self-contained web page for a capture, to send to your internet provider, an IT team
or the police. It opens in any browser, needs no install, and prints to PDF from the browser.

  python share.py capture.csv                          -> capture.report.html
  python share.py capture.csv -o report.html --mask    private addresses and MAC addresses hidden
  python share.py capture.csv --title "Evening outages, 3 Dec"

Contents: summary, a traffic-over-time chart, problems and alerts (security first), connection quality,
programs, remote hosts, uploads, encrypted DNS / VPNs, unusual connections, devices, and the SHA-256 of the
capture file, so anyone can check that the report belongs to an unchanged capture.
Built from the same read-only lookups as Ask (ask.py). Without --mask it contains your addresses and device
names: share it only with people who should see them.
"""
import argparse
import base64
import hashlib
import html
import io
import os
import re
import sys
from datetime import datetime

import pandas as pd

SECTIONS = ["summary", "findings", "programs", "top_hosts", "uploads", "blind_spots", "unusual", "devices",
            "beacons", "tls_fingerprints"]
_MAC = re.compile(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", re.I)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def mask(text):
    import explain
    return _MAC.sub("<MAC>", explain.sanitize(str(text)))


def traffic_chart(df):
    """PNG (base64) of traffic per 10 seconds, in and out."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    d = df[df["dir"].isin(["IN", "OUT"])]
    if d.empty:
        return ""
    t0 = d["t"].min()
    b = ((d["t"] - t0) // 10).astype(int)
    g = d.groupby([b, "dir"])["size"].sum().unstack(fill_value=0) * 8 / 10 / 1e6
    fig, ax = plt.subplots(figsize=(9, 2.6))
    for col, color, label in (("IN", "#2a6fdb", "download"), ("OUT", "#e0a030", "upload")):
        if col in g:
            ax.plot(g.index * 10 / 60, g[col], color=color, label=label)
    ax.set_xlabel("minutes from start")
    ax.set_ylabel("Mbit/s")
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(alpha=.25)
    ax.legend(frameon=False, loc="upper left")
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=100)
    plt.close(fig)
    return base64.b64encode(buf.getvalue()).decode()


def table_html(table, masked):
    if table is None or not len(table):
        return "<p class='none'>Nothing found.</p>"
    t = table.head(30).copy()
    for c in t.columns:
        t[c] = t[c].map(lambda v: html.escape(mask(v) if masked else str(v)))
    head = "".join(f"<th>{html.escape(str(c))}</th>" for c in t.columns)
    rows = "".join("<tr>" + "".join(f"<td>{v}</td>" for v in r) + "</tr>" for r in t.itertuples(index=False))
    more = f"<p class='none'>First 30 of {len(table)} rows.</p>" if len(table) > 30 else ""
    return f"<table><tr>{head}</tr>{rows}</table>{more}"


def build(path, title=None, masked=False):
    import ask
    import quality
    import report
    df = report.load(path)
    parts = []
    for name in SECTIONS:
        try:
            heading, table = ask.LOOKUPS[name](df)
        except Exception as e:                  # one failing section must not lose the report
            heading, table = name, pd.DataFrame({"Error": [f"{type(e).__name__}: {e}"]})
        parts.append(f"<h2>{html.escape(heading)}</h2>{table_html(table, masked)}")
        if name == "summary":
            png = traffic_chart(df)
            if png:
                parts.append(f"<img alt='traffic over time' src='data:image/png;base64,{png}'>")
        if name == "findings":
            q = quality.measure(df)
            if q:
                rows = [("Servers answered new connections in (median)", q["handshake_ms"], "ms"),
                        ("Slowest 5% answered in", q["handshake_p95"], "ms"),
                        ("Connections never answered", q["handshake_fail_pct"], "%"),
                        ("DNS lookups answered in (median)", q["dns_ms"], "ms"),
                        ("DNS lookups never answered", q["dns_fail_pct"], "%"),
                        ("Data resent (lost on the way)", q["retrans_pct"], "%")]
                qt = pd.DataFrame([(a, "-" if v is None else f"{v:g} {u}") for a, v, u in rows],
                                  columns=["Connection quality", "Value"])
                parts.append("<h2>Connection quality</h2>" + table_html(qt, False))
    t0, t1 = df["t"].min(), df["t"].max()
    when = (f"{datetime.fromtimestamp(t0):%Y-%m-%d %H:%M:%S} to {datetime.fromtimestamp(t1):%H:%M:%S}"
            if "epoch" in df.columns and pd.notna(t0) else "unknown")
    title = title or f"Network report: {os.path.basename(path)}"
    meta = (f"<p class='meta'>Capture: {html.escape(os.path.basename(path))} &middot; {when} &middot; "
            f"SHA-256 {sha256(path)} &middot; made {datetime.now():%Y-%m-%d %H:%M} by the AI-Powered Network "
            f"Analyzer{' &middot; private addresses masked' if masked else ''}</p>")
    style = ("body{font-family:Segoe UI,Arial,sans-serif;max-width:1050px;margin:2em auto;color:#222;"
             "line-height:1.4}h1{color:#1f3a5f}h2{color:#1f3a5f;border-bottom:2px solid #dde4ee;margin-top:1.6em}"
             "table{border-collapse:collapse;width:100%;font-size:13px}th{background:#1f3a5f;color:#fff;"
             "text-align:left}td,th{border:1px solid #d5dbe3;padding:4px 6px;vertical-align:top}"
             "tr:nth-child(even) td{background:#f4f7fb}.meta{color:#666;font-size:12px;word-break:break-all}"
             ".none{color:#777;font-style:italic}img{max-width:100%}@media print{h2{page-break-after:avoid}}")
    return (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
            f"<style>{style}</style></head><body><h1>{html.escape(title)}</h1>{meta}{''.join(parts)}</body></html>")


def main(argv=None):
    ap = argparse.ArgumentParser(description="One self-contained web page for a capture, to share.")
    ap.add_argument("csv")
    ap.add_argument("-o", "--out")
    ap.add_argument("--title")
    ap.add_argument("--mask", action="store_true", help="hide private addresses and MAC addresses")
    args = ap.parse_args(argv)
    out = args.out or os.path.splitext(args.csv)[0] + ".report.html"
    page = build(args.csv, args.title, args.mask)
    with open(out, "w", encoding="utf-8") as f:
        f.write(page)
    print(f"Saved {out} ({len(page) // 1024} KB). Open it in a browser; print to PDF from there if needed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
