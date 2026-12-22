"""
Ask your capture: plain-English questions answered from your own data, with read-only lookups.

    python ask.py capture.csv "which program uploaded the most?"
    python ask.py capture.csv "what devices are on my network?" --ai      (Ollama or Claude, see explain.py)

How it stays safe and honest:
  - The answer always comes from a fixed set of LOOKUPS (top hosts, programs, DNS, devices, findings,
    connections, beacons, TLS fingerprints, protocols, summary). They only read; nothing runs code or changes
    anything.
  - Built-in mode (default, offline): words in the question pick the lookup. Nothing leaves your PC.
  - AI mode: the AI only CHOOSES a lookup from the list (its reply is checked strictly; anything else falls back
    to the built-in choice), and then words the answer from the lookup's results only, so it cannot invent data.
    Private LAN addresses are masked before anything is sent.
"""
import json
import re
import sys
from collections import Counter

import numpy as np
import pandas as pd

MAX_ROWS = 15


# --------------------------------------------------------------------------
# The lookups: each takes the capture and simple arguments, returns (title, DataFrame)
# --------------------------------------------------------------------------
def _local(df):
    return df[df["dir"].isin(["IN", "OUT"])]


def summary(df, **_):
    d = _local(df)
    span = df["t"].max() - df["t"].min() if len(df) else 0
    rows = [("Packets", f"{len(df):,}"), ("Duration", f"{span:.0f} s"),
            ("Downloaded", f"{int(d[d['dir'] == 'IN']['size'].sum()):,} bytes"),
            ("Uploaded", f"{int(d[d['dir'] == 'OUT']['size'].sum()):,} bytes"),
            ("Remote hosts", f"{pd.concat([d[d['dir'] == 'OUT']['dst'], d[d['dir'] == 'IN']['src']]).nunique():,}")]
    return "Capture summary", pd.DataFrame(rows, columns=["What", "Value"])


def top_hosts(df, direction="both", n=10, **_):
    d = _local(df)
    remote = d["dst"].where(d["dir"] == "OUT", d["src"])
    names = {}
    for info, dst in zip(df["info"], df["dst"]):
        if "SNI=" in info and dst not in names:
            names[dst] = info.split("SNI=")[1].split()[0]
    t = pd.DataFrame({"host": remote, "dir": d["dir"], "size": d["size"]})
    if direction in ("upload", "download"):
        t = t[t["dir"] == ("OUT" if direction == "upload" else "IN")]
    g = t.groupby("host")["size"].sum().sort_values(ascending=False).head(int(n))
    out = pd.DataFrame({"Host": g.index, "Name": [names.get(h, "") for h in g.index], "Bytes": g.values.astype(int)})
    return f"Remote hosts by bytes ({direction})", out


def programs(df, direction="both", n=10, **_):
    d = _local(df)
    d = d[d["process"] != ""] if "process" in d else d.iloc[0:0]
    if direction in ("upload", "download"):
        d = d[d["dir"] == ("OUT" if direction == "upload" else "IN")]
    g = d.groupby("process")["size"].agg(["sum", "count"]).sort_values("sum", ascending=False).head(int(n))
    out = pd.DataFrame({"Program": g.index, "Bytes": g["sum"].astype(int).values, "Packets": g["count"].values})
    return f"Programs on this PC by bytes ({direction})", out


def dns_lookups(df, contains="", unanswered=False, **_):
    import report
    stats = report.analyze_dns(df)
    rows = [(dom, srv, s["sent"], s["answered"], round(float(np.mean(s["lat"])), 1) if s["lat"] else None)
            for (dom, srv), s in stats.items() if contains.lower() in dom.lower()
            and (not unanswered or s["answered"] == 0)]
    out = pd.DataFrame(rows, columns=["Name", "Server", "Asked", "Answered", "Avg ms"])
    return ("DNS lookups" + (" never answered" if unanswered else "")), out.sort_values("Asked", ascending=False)


def devices(df, **_):
    import lan
    rows = [(", ".join(d.get("names", [])[:2]), d.get("kind", ""), mac, lan.vendor(mac), ", ".join(sorted(d["ips"])[:2]))
            for mac, d in lan.lan_devices(df).items()]
    return "Devices on the local network", pd.DataFrame(rows, columns=["Name", "Kind", "MAC", "Vendor", "Addresses"])


SECURITY = {"port_scan", "lan_sweep", "arp_conflict", "blocklist", "new_device", "new_beacon", "dns_tunnel",
            "inbound_flood", "ml_alert", "tcp_retrans", "large_upload"}


def findings(df, **_):
    """Most important first: security alerts, then connection problems, then information."""
    import report
    f = report.find_findings(report.build_tcp_flows(df), report.analyze_dns(df), report.analyze_ping(df), df)
    kind = lambda x: ("security" if x["rule"] in SECURITY else "connection problem" if x["level"] == "ERROR"
                      else "information" if x["level"] == "INFO" else "warning")
    order = {"security": 0, "connection problem": 1, "warning": 2, "information": 3}
    rows = sorted(((kind(x), x["rule"], x["text"]) for x in f), key=lambda r: order[r[0]])
    return "Problems and alerts found", pd.DataFrame(rows, columns=["Kind", "Rule", "Finding"])


def connections(df, program="", host="", port=None, **_):
    import flows
    fl = flows.build_flows(df)
    if program:
        fl = fl[fl["process"].fillna("").str.lower().str.contains(program.lower(), regex=False)]
    if host:
        h = host.lower()
        fl = fl[fl["server_ip"].str.contains(h, regex=False) | fl["client_ip"].str.contains(h, regex=False)
                | fl["sni"].fillna("").str.lower().str.contains(h, regex=False)]
    if port:
        fl = fl[fl["server_port"] == int(port)]
    out = fl[["client_ip", "server_ip", "server_port", "app", "sni", "process", "packets", "bytes"]]
    out.columns = ["From", "To", "Port", "Protocol", "Server name", "Program", "Packets", "Bytes"]
    return "Connections" + "".join(f" {k}={v}" for k, v in (("program", program), ("host", host), ("port", port)) if v), \
        out.sort_values("Bytes", ascending=False)


def beacons(df, **_):
    import beacon
    rows = [(b["process"], b["name"] or f"{b['ip']}:{b['port']}", round(b["interval"], 1), b["events"], b["score"])
            for b in beacon.analyze(df, min_score=0.6)]
    return "Regular check-ins (beaconing)", pd.DataFrame(rows, columns=["Program", "Destination", "Every (s)",
                                                                        "Check-ins", "Score"])


def tls_fingerprints(df, **_):
    import ja4
    rows = [(f["ja4"], ", ".join(f["programs"]), ", ".join(f["servers"]), f["connections"]) for f in ja4.fingerprints(df)]
    return "TLS fingerprints (JA4)", pd.DataFrame(rows, columns=["JA4", "Programs", "Example servers", "Connections"])


def unusual(df, **_):
    import flows as flowlib
    import normal
    m = normal.default()
    if m is None:
        return "Unusual connections (no learned model yet: python normal.py learn)", pd.DataFrame()
    rows = [(u["process"], f"{u['server']}:{u['port']}/{u['transport']}", u["bytes_out"], u["bytes_in"], u["seconds"],
             "; ".join(u["reasons"]) or "unusual mix of size, timing and direction")
            for u in m.unusual(flowlib.build_flows(df), top=20)]
    return "Connections unlike this PC's normal", pd.DataFrame(rows, columns=["Program", "Destination", "Bytes out",
                                                                              "Bytes in", "Seconds", "Why"])


def uploads_by_program(df, **_):
    import uploads
    rows = [(t["process"], t["destination"], round(t["sent"] / uploads.MB, 2), round(t["received"] / uploads.MB, 2))
            for t in uploads.totals(df)[:20]]
    return "Uploads per program and destination", pd.DataFrame(rows, columns=["Program", "Destination", "Sent MB",
                                                                             "Received MB"])


def blind_spots(df, **_):
    import blindspots
    found = blindspots.find(df)
    rows = [(i["kind"], i["server"], i["port"], ", ".join(i["programs"]), i["connections"])
            for group in ("encrypted_dns", "vpn") for i in found[group]]
    return "Encrypted DNS and VPNs (traffic this tool cannot look into)", pd.DataFrame(
        rows, columns=["Kind", "Server", "Port", "Programs", "Connections"])


def protocols(df, **_):
    g = df.groupby("proto")["size"].agg(["count", "sum"]).sort_values("sum", ascending=False)
    return "Protocols", pd.DataFrame({"Protocol": g.index, "Packets": g["count"].values, "Bytes": g["sum"].astype(int).values})


LOOKUPS = {"summary": summary, "top_hosts": top_hosts, "programs": programs, "dns_lookups": dns_lookups,
           "devices": devices, "findings": findings, "connections": connections, "beacons": beacons,
           "tls_fingerprints": tls_fingerprints, "protocols": protocols, "unusual": unusual,
           "uploads": uploads_by_program, "blind_spots": blind_spots}
ARGS = {"top_hosts": {"direction": ("upload", "download", "both"), "n": int},
        "programs": {"direction": ("upload", "download", "both"), "n": int},
        "dns_lookups": {"contains": str, "unanswered": bool},
        "connections": {"program": str, "host": str, "port": int}}
DESCRIPTIONS = {
    "summary": "packets, duration, bytes up and down, number of remote hosts",
    "top_hosts": "remote hosts by bytes; args: direction (upload|download|both), n",
    "programs": "programs on this PC by bytes; args: direction (upload|download|both), n",
    "dns_lookups": "names looked up; args: contains (text), unanswered (true/false)",
    "devices": "devices on the local network with names, kinds and vendors",
    "findings": "problems and security alerts found by the rules",
    "connections": "connections; args: program, host (IP or name), port",
    "beacons": "programs contacting a place on a regular timer",
    "tls_fingerprints": "TLS client fingerprints (JA4) and which programs used them",
    "protocols": "traffic per protocol",
    "unusual": "connections unlike this PC's learned normal traffic, with reasons",
    "uploads": "how much each program sent to each internet destination (possible data theft)",
    "blind_spots": "encrypted DNS (DoH/DoT) and VPNs that hide traffic from the checks"}


# --------------------------------------------------------------------------
# Choosing a lookup: built-in (offline) and AI
# --------------------------------------------------------------------------
def choose(question):
    """Built-in, offline choice of (lookup, args) from the words in the question."""
    q = question.lower()
    direction = "upload" if re.search(r"upload|sent|send", q) else "download" if re.search(r"download|receiv", q) else "both"
    ip = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", q)
    exe = re.search(r"\b([\w.-]+\.exe)\b", q)
    port = re.search(r"\bport\s+(\d{1,5})\b", q)
    if exe and re.search(r"connect|talk|contact|where|what did|server", q):
        return "connections", {"program": exe.group(1)}
    if ip:
        return "connections", {"host": ip.group(0)}
    if port:
        return "connections", {"port": int(port.group(1))}
    if re.search(r"unusual|anomal|odd|strange|weird|out of the ordinary|not normal", q):
        return "unusual", {}
    if re.search(r"vpn|tunnel|encrypted dns|doh|dns over|blind ?spot|hidden", q):
        return "blind_spots", {}
    if re.search(r"(upload|sent|send).*(destination|where|to whom|steal|theft|exfil)|data theft|exfiltrat", q):
        return "uploads", {}
    if re.search(r"fingerprint|ja4|tls client", q):
        return "tls_fingerprints", {}
    if re.search(r"beacon|check[- ]?in|regular|timer|heartbeat", q):
        return "beacons", {}
    if re.search(r"device|phone|who is on|who's on|laptop|tv\b|printer|connected to my", q):
        return "devices", {}
    if re.search(r"dns|look ?up|lookup|domain|name.*resolv", q):
        return "dns_lookups", {"unanswered": bool(re.search(r"unanswer|fail|not answer|blocked", q))}
    if re.search(r"suspicious|problem|wrong|attack|alert|threat|safe|malware|slow|issue", q):
        return "findings", {}
    if re.search(r"program|app\b|application|process|which software", q):
        return "programs", {"direction": direction}
    if re.search(r"host|server|site|ip|talk|most data|bandwidth|traffic to", q):
        return "top_hosts", {"direction": direction}
    if re.search(r"protocol|quic|tcp|udp", q):
        return "protocols", {}
    return "summary", {}


def validate(choice):
    """The AI's choice, checked strictly: a known lookup and only its allowed arguments. None if invalid."""
    if not isinstance(choice, dict) or choice.get("lookup") not in LOOKUPS:
        return None
    name, args, clean = choice["lookup"], choice.get("args") or {}, {}
    if not isinstance(args, dict):
        return None
    for key, value in args.items():
        kind = ARGS.get(name, {}).get(key)
        if kind is None:
            return None
        if isinstance(kind, tuple):
            if value not in kind:
                return None
            clean[key] = value
        elif kind is bool:
            clean[key] = bool(value)
        elif kind is int:
            try:
                clean[key] = int(value)
            except (TypeError, ValueError):
                return None
            if not 0 < clean[key] <= 65535:
                return None
        else:
            clean[key] = str(value)[:80]
    return name, clean


def run(df, name, args):
    title, table = LOOKUPS[name](df, **args)
    return title, table.head(MAX_ROWS).reset_index(drop=True)


def built_in_answer(question, name, title, table):
    if table.empty:
        return f"Nothing found for that in this capture ({title.lower()})."
    first = table.iloc[0]
    lead = {"programs": lambda r: f"{r['Program']} moved the most data: {r['Bytes']:,} bytes.",
            "top_hosts": lambda r: f"The busiest remote host was {r['Name'] or r['Host']}: {r['Bytes']:,} bytes.",
            "devices": lambda r: f"{len(table)} device(s) seen on the local network.",
            "findings": lambda r: (", ".join(f"{n} {k}" for k, n in Counter(table["Kind"]).items())
                                   + f". Most important: {r['Finding'][:160]}"),
            "beacons": lambda r: f"{len(table)} regular check-in(s); strongest: {r['Program']} -> {r['Destination']} "
                                 f"every {r['Every (s)']} s.",
            "tls_fingerprints": lambda r: f"{len(table)} TLS fingerprint(s); most used: {r['JA4']} ({r['Programs']}).",
            "dns_lookups": lambda r: f"{len(table)} name(s); most asked: {r['Name']}.",
            "connections": lambda r: f"{len(table)} connection(s) shown; largest: {r['From']} -> {r['To']}:{r['Port']}.",
            "protocols": lambda r: f"Most bytes: {r['Protocol']}."}.get(name)
    return lead(first) if lead else f"{title}."


CHOOSE_PROMPT = ("You map a question about a network capture to ONE lookup. Reply with JSON only, like "
                 '{{"lookup": "programs", "args": {{"direction": "upload"}}}}. Lookups:\n{lookups}\n\nQuestion: {question}')
ANSWER_SYSTEM = ("You answer a question about a network capture using ONLY the lookup results given. Be brief (at "
                 "most 120 words), plain English, and say when the results do not answer the question. Never invent "
                 "hosts, programs or numbers.")


def ask(df, question, use_ai=False, explain_fn=None, **ai):
    """Returns {question, lookup, args, title, table, answer, by, sent}. sent = text sent to the AI (masked)."""
    import explain
    explain_fn = explain_fn or explain.explain
    name, args = choose(question)
    by, sent = "built-in", ""
    if use_ai:
        lookups = "\n".join(f"- {k}: {v}" for k, v in DESCRIPTIONS.items())
        prompt = CHOOSE_PROMPT.format(lookups=lookups, question=explain.sanitize(question))
        try:
            reply, _ = explain_fn(prompt, system="Reply with JSON only.", **ai)
            match = re.search(r"\{.*\}", reply, re.DOTALL)
            picked = validate(json.loads(match.group(0))) if match else None
            if picked:
                name, args = picked
        except Exception:
            pass                                                      # keep the built-in choice
    title, table = run(df, name, args)
    answer = built_in_answer(question, name, title, table)
    if use_ai:
        sent = explain.sanitize(f"Question: {question}\nLookup: {name} {args}\n{title}:\n{table.to_string(index=False)}")
        try:
            answer, by = explain_fn(sent, system=ANSWER_SYSTEM, **ai)
        except Exception as e:
            answer, by = f"{answer} (AI not available: {e})", "built-in"
    return {"question": question, "lookup": name, "args": args, "title": title, "table": table, "answer": answer,
            "by": by, "sent": sent}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 2:
        print(__doc__)
        return 1
    import report
    use_ai = "--ai" in argv
    path, question = argv[0], " ".join(a for a in argv[1:] if a != "--ai")
    r = ask(report.load(path), question, use_ai=use_ai)
    print(f"Lookup: {r['lookup']} {r['args'] or ''}\n\n{r['title']}:\n{r['table'].to_string(index=False)}\n\n"
          f"Answer ({r['by']}): {r['answer']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
