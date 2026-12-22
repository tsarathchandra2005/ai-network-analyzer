"""
Digest: one short summary of the last day or week, so you need not open the dashboard.

  python digest.py                      print the last day's digest
  python digest.py --days 7 --send      the last week, sent to your channels (pop-up + webhook from monitor.toml)
  python digest.py --html digest.html   also save it as a small web page

What it sums up, from the files the live monitor keeps:
  alerts.jsonl    alerts per kind, the security ones listed
  devices.json    devices first seen in the period
  responses.jsonl blocks done or recommended
  quality.db      share of 5-minute periods with connection problems, and the likely cause
Start with Windows (autostart.py) can send it every morning.
"""
import argparse
import html
import json
import os
import sys
import time
from collections import Counter
from datetime import datetime

SECURITY = {"port_scan", "lan_sweep", "arp_conflict", "blocklist", "new_device", "new_beacon", "dns_tunnel",
            "large_upload", "inbound_flood", "ml_alert"}


def _jsonl(path, since):
    out = []
    if not path or not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                a = json.loads(line)
            except ValueError:
                continue                         # half-written line
            if float(a.get("time", 0)) >= since:
                out.append(a)
    return out


def collect(since, until=None, alerts="alerts.jsonl", devices="devices.json", responses="responses.jsonl",
            quality_db="quality.db"):
    until = until or time.time()
    d = {"since": since, "until": until}
    al = [a for a in _jsonl(alerts, since) if a["time"] <= until and a.get("rule") not in ("test", "response")]
    d["alerts"] = Counter(a["rule"] for a in al)
    d["security"] = [a for a in al if a["rule"] in SECURITY]
    d["new_devices"] = []
    if devices and os.path.exists(devices):
        with open(devices, encoding="utf-8") as f:
            known = json.load(f)
        known.pop("_meta", None)
        d["new_devices"] = sorted(({"mac": m, **e} for m, e in known.items()
                                   if since <= float(e.get("first_seen", 0)) <= until), key=lambda e: e["first_seen"])
    d["responses"] = len(_jsonl(responses, since))
    d["quality"] = None
    if quality_db and os.path.exists(quality_db):
        import quality
        store = quality.Store(quality_db)
        h = store.frame(since=since)
        store.close()
        h = h[h["ts"] <= until]
        if len(h):
            bad = quality.bad_periods(h)
            causes = Counter(b["cause"] for b in bad)
            d["quality"] = {"periods": len(h), "bad": len(bad),
                            "handshake_ms": None if h["handshake_ms"].isna().all() else float(h["handshake_ms"].median()),
                            "cause": causes.most_common(1)[0][0] if bad else ""}
    return d


def verdict(d):
    if d["security"]:
        return f"{len(d['security'])} security alert(s): have a look."
    if d["quality"] and d["quality"]["bad"]:
        return "No security alerts; some connection problems."
    return "All quiet."


def text(d):
    span = (d["until"] - d["since"]) / 86400
    lines = [f"Network digest, last {span:.0f} day(s) ({datetime.fromtimestamp(d['since']):%d %b %H:%M} - "
             f"{datetime.fromtimestamp(d['until']):%d %b %H:%M}): {verdict(d)}"]
    if d["alerts"]:
        lines.append("Alerts: " + ", ".join(f"{r.replace('_', ' ')} {n}" for r, n in d["alerts"].most_common()))
    for a in d["security"][:5]:
        first = a["text"].split(". ")[0].rstrip(".")
        lines.append(f"  - {a['when']} {first[:200]}.")
    if len(d["security"]) > 5:
        lines.append(f"  - and {len(d['security']) - 5} more (dashboard, Live alerts tab)")
    if d["new_devices"]:
        lines.append("New devices: " + ", ".join(
            (e.get("name") or e.get("vendor") or e["mac"]) + f" ({', '.join(e.get('ips', [])[:1]) or e['mac']})"
            for e in d["new_devices"][:6]))
    if d["responses"]:
        lines.append(f"Responses (blocks done or recommended): {d['responses']}")
    q = d["quality"]
    if q:
        s = f"Connection: {q['bad']} of {q['periods']} five-minute periods had problems"
        if q["bad"]:
            s += f" (likely: {q['cause']})"
        if q["handshake_ms"] is not None:
            s += f"; servers answered in {q['handshake_ms']:.0f} ms (median)"
        lines.append(s + ".")
    if len(lines) == 1:
        lines.append("Nothing recorded in this period (is the live monitor running?).")
    return "\n".join(lines)


def to_html(d):
    body = "".join(f"<p>{html.escape(l)}</p>" if not l.startswith("  - ") else f"<li>{html.escape(l[4:])}</li>"
                   for l in text(d).splitlines())
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Network digest</title><style>"
            "body{font-family:Segoe UI,Arial,sans-serif;max-width:760px;margin:2em auto;color:#222;line-height:1.45}"
            "li{margin:.2em 0 .2em 1.5em}</style></head><body><h2>Network digest</h2>" + body + "</body></html>")


def send(d, cfg):
    """To the configured pop-up and webhook (not the alert log: a digest is not an alert)."""
    import monitor
    msg = {"time": d["until"], "when": datetime.fromtimestamp(d["until"]).strftime("%Y-%m-%d %H:%M:%S"),
           "level": "INFO", "rule": "digest", "key": ["digest"], "subjects": [], "text": text(d)}
    a = cfg["alerts"]
    sent = []
    if a["toast"] and sys.platform == "win32":
        monitor.ToastChannel("all").send([{**msg, "text": verdict(d) + " Details: python digest.py"}])
        sent.append("pop-up")
    if a["webhook_url"]:
        monitor.WebhookChannel(a["webhook_url"], a["webhook_mask_private"]).send([msg])
        sent.append("webhook")
    return sent


def main(argv=None):
    ap = argparse.ArgumentParser(description="A short summary of the last day or week.")
    ap.add_argument("--days", type=float, default=1)
    ap.add_argument("--config", default="monitor.toml" if os.path.exists("monitor.toml") else None)
    ap.add_argument("--send", action="store_true", help="send to the pop-up and webhook from the config")
    ap.add_argument("--html", help="also save as a web page")
    args = ap.parse_args(argv)
    import monitor
    cfg = monitor.load_config(args.config)
    d = collect(time.time() - args.days * 86400, alerts=cfg["alerts"]["log"], devices=cfg["devices"]["file"],
                quality_db=cfg["quality"]["file"])
    print(text(d))
    if args.html:
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(to_html(d))
        print(f"Saved: {args.html}")
    if args.send:
        sent = send(d, cfg)
        print("Sent to: " + (", ".join(sent) or "nothing (no pop-up or webhook configured)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
