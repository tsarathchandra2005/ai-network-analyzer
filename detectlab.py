"""
Detection lab: does the monitor actually catch attacks, how fast, and where are its limits?

Security teams test their detections the way programmers test code: they run known attacks and check that the
right alert fires (this is called detection engineering, or purple teaming). This lab does that for the live
monitor, safely and repeatably, without touching the network:

  1. Background: one of your real captures (real programs, real noise).
  2. Attacks: built as real packets with Scapy, then turned into rows by the analyzer's own parser, exactly as
     if they had been captured, and mixed into the background at chosen times.
  3. Everything is replayed through the live monitor's engine (the same code that runs live: the same rules,
     learning periods, cooldowns and 30-second checks).
  4. For every scenario: caught or not, by which alert, how long after the attack began (time to detect), and
     how many alerts it caused. The background alone is replayed first to count false alarms on real traffic.

Each scenario is mapped to MITRE ATT&CK, the public catalogue of attacker techniques that security teams use as
a common language. Evasion variants (slow scans, jittered beacons, low-and-slow tunnels) show where the
detections stop working: knowing a tool's blind spots is part of using it.

  python detectlab.py                                  default background capture
  python detectlab.py --background captures\\x.csv
Writes reports/detectlab.md, reports/detectlab.json and reports/attack_navigator_layer.json (open it at
https://mitre-attack.github.io/attack-navigator/ : Open Existing Layer, Upload from local).
"""
import argparse
import csv
import io
import json
import os
import random
import string
import sys
import time
from collections import Counter

LEARN_MINUTES = 3                     # devices, check-ins and uploads are learned for this long first
ATTACKS_FROM = 5 * 60                 # first attack this many seconds after the background starts
SPACING = 45                          # seconds between attack start times (longest scenarios first)
TAIL = 3 * 60                         # replay this long after the last attack ends

ATTACKER_NET = "192.168.1."


def mac(n):
    return f"02:1a:b0:00:00:{n:02x}"


# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------
# id, name, ATT&CK technique id, technique name, tactic, expected rule, evasion variant?, generator, parameters
SCENARIOS = [
    ("scan", "Port scan of this PC", "T1046", "Network Service Discovery", "Discovery", "port_scan", False,
     "port_scan", {"ip": 61, "ports": 200, "gap": 0.05}),
    ("sweep", "ARP sweep of the LAN", "T1018", "Remote System Discovery", "Discovery", "lan_sweep", False,
     "lan_sweep", {"ip": 62, "hosts": 40, "gap": 0.2}),
    ("arpspoof", "ARP spoofing of the router", "T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning",
     "Credential Access", "arp_conflict", False, "arp_spoof", {"ip": 63, "count": 30, "gap": 2}),
    ("newdevice", "Unknown device joins the network", "T1200", "Hardware Additions", "Initial Access",
     "new_device", False, "new_device", {"ip": 64}),
    ("dnstunnel", "Data hidden in DNS lookups", "T1071.004", "Application Layer Protocol: DNS",
     "Command and Control", "dns_tunnel", False, "dns_tunnel", {"count": 80, "gap": 0.5, "base": "lab-tunnel.xyz"}),
    ("beacon", "Malware checking in every 30 s", "T1071.001", "Application Layer Protocol: Web Protocols",
     "Command and Control", "new_beacon", False, "beacon", {"dst": "198.51.100.77", "every": 30, "count": 14,
                                                            "jitter": 0.0, "program": "updater.exe"}),
    ("exfil", "80 MB uploaded to an unknown server", "T1048", "Exfiltration Over Alternative Protocol",
     "Exfiltration", "large_upload", False, "exfil", {"dst": "203.0.113.50", "mb": 80, "seconds": 60,
                                                       "program": "svch0st.exe"}),
    ("badip", "Connection to a known malicious server", "T1071", "Application Layer Protocol (known C2 address)",
     "Command and Control", "blocklist", False, "connect", {"dst": "203.0.113.66"}),
    ("flood", "SYN flood from 3 machines", "T1498", "Network Denial of Service", "Impact", "inbound_flood", False,
     "flood", {"sources": 3, "pps": 300, "seconds": 20, "prefix": "198.18."}),
    # evasion variants: the same techniques done carefully
    ("scan_slow", "Slow port scan (1 port / 15 s)", "T1046", "Network Service Discovery", "Discovery",
     "port_scan", True, "port_scan", {"ip": 71, "ports": 40, "gap": 15}),
    ("sweep_slow", "Slow ARP sweep (1 host / 3 s)", "T1018", "Remote System Discovery", "Discovery",
     "lan_sweep", True, "lan_sweep", {"ip": 72, "hosts": 30, "gap": 3}),
    ("beacon_jitter", "Beacon with 50% random jitter", "T1071.001", "Application Layer Protocol: Web Protocols",
     "Command and Control", "new_beacon", True, "beacon", {"dst": "198.51.100.88", "every": 30, "count": 14,
                                                           "jitter": 0.5, "program": "helper.exe"}),
    ("dnstunnel_slow", "Low-and-slow DNS tunnel (15 names / 5 min)", "T1071.004", "Application Layer Protocol: DNS",
     "Command and Control", "dns_tunnel", True, "dns_tunnel", {"count": 15, "gap": 20, "base": "slow-tunnel.xyz"}),
    ("exfil_slow", "Slow exfiltration (40 MB over 10 min)", "T1048", "Exfiltration Over Alternative Protocol",
     "Exfiltration", "large_upload", True, "exfil", {"dst": "203.0.113.51", "mb": 40, "seconds": 600,
                                                      "program": "backup_x.exe"}),
    ("flood_wide", "SYN flood from 500 machines", "T1498", "Network Denial of Service", "Impact",
     "inbound_flood", True, "flood", {"sources": 500, "pps": 300, "seconds": 20, "prefix": "198.19."}),
]
BAD_IP = "203.0.113.66"               # TEST-NET address, put on a lab-only blocklist for the 'badip' scenario
# Simulated internet servers use reserved documentation and benchmark ranges, so no real address is ever named.
# Python (correctly) counts those ranges as non-public; the lab marks them public, standing in for the internet.
SIM_INTERNET = ("203.0.113.", "198.51.100.", "198.18.", "198.19.")


class Net:
    """Addresses taken from the background capture."""

    def __init__(self, me, me_mac, router, router_mac, dns):
        self.me, self.me_mac, self.router, self.router_mac, self.dns = me, me_mac, router, router_mac, dns


def learn_net(rows):
    out = Counter(r["src"] for r in rows if r["dir"] == "OUT")
    me = out.most_common(1)[0][0]
    me_mac = Counter(r["smac"] for r in rows if r["src"] == me and r.get("smac")).most_common(1)
    dns = Counter(r["dst"] for r in rows if r["dir"] == "OUT" and r["dport"] in ("53", "53.0")).most_common(1)
    prefix = me.rsplit(".", 1)[0] + "."
    router = prefix + "1"
    rmac = Counter(r["smac"] for r in rows if r["src"] == router and r.get("smac")).most_common(1)
    return Net(me, me_mac[0][0] if me_mac else "02:00:00:00:00:01", router,
               rmac[0][0] if rmac else "02:00:00:00:00:fe", dns[0][0] if dns else router)


def _rand(n, rng):
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def generate(kind, p, t0, net, rng):
    """Scapy packets (with .time) for one scenario starting at t0, and {local port: program} for the analyzer."""
    from scapy.all import ARP, DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw
    pk, progs = [], {}
    lan = net.me.rsplit(".", 1)[0] + "."

    def add(pkt, t):
        pkt.time = t
        pk.append(pkt)

    if kind == "port_scan":
        att, amac = lan + str(p["ip"]), mac(p["ip"])
        for i in range(p["ports"]):
            t, port = t0 + i * p["gap"], 1 + (i * 7) % 1024
            add(Ether(src=amac, dst=net.me_mac) / IP(src=att, dst=net.me) / TCP(sport=41000 + i, dport=port, flags="S"), t)
            add(Ether(src=net.me_mac, dst=amac) / IP(src=net.me, dst=att) / TCP(sport=port, dport=41000 + i, flags="RA"), t + .0005)
    elif kind == "lan_sweep":
        att, amac = lan + str(p["ip"]), mac(p["ip"])
        for i in range(p["hosts"]):
            add(Ether(src=amac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=amac, psrc=att, pdst=lan + str(100 + i)),
                t0 + i * p["gap"])
    elif kind == "arp_spoof":
        amac = mac(p["ip"])
        for i in range(p["count"]):
            add(Ether(src=amac, dst=net.me_mac) / ARP(op=2, hwsrc=amac, psrc=net.router, hwdst=net.me_mac, pdst=net.me),
                t0 + i * p["gap"])
    elif kind == "new_device":
        ip, dmac = lan + str(p["ip"]), mac(p["ip"])
        for i in range(6):
            add(Ether(src=dmac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=dmac, psrc=ip, pdst=net.router), t0 + i * 20)
    elif kind == "dns_tunnel":
        for i in range(p["count"]):
            t, sport = t0 + i * p["gap"], 52000 + i
            q = DNSQR(qname=f"{_rand(40, rng)}.{p['base']}", qtype="TXT")
            add(Ether(src=net.me_mac, dst=net.router_mac) / IP(src=net.me, dst=net.dns) / UDP(sport=sport, dport=53)
                / DNS(id=i, rd=1, qd=q), t)
            add(Ether(src=net.router_mac, dst=net.me_mac) / IP(src=net.dns, dst=net.me) / UDP(sport=53, dport=sport)
                / DNS(id=i, qr=1, rd=1, ra=1, qd=q, an=DNSRR(rrname=q.qname, type="TXT", rdata="ok")), t + .03)
            progs[("udp", sport)] = "python.exe"
    elif kind == "beacon":
        sport, seq, ack = 53000 + int(p["dst"].rsplit(".", 1)[1]), 1000, 5000
        progs[("tcp", sport)] = p["program"]
        e = Ether(src=net.me_mac, dst=net.router_mac) / IP(src=net.me, dst=p["dst"])
        r = Ether(src=net.router_mac, dst=net.me_mac) / IP(src=p["dst"], dst=net.me)
        add(e / TCP(sport=sport, dport=443, flags="S", seq=seq - 1), t0)
        add(r / TCP(sport=443, dport=sport, flags="SA", seq=ack - 1, ack=seq), t0 + .04)
        t = t0 + .05
        for i in range(p["count"]):
            add(e / TCP(sport=sport, dport=443, flags="PA", seq=seq, ack=ack) / Raw(b"\x17\x03\x03" + bytes(177)), t)
            add(r / TCP(sport=443, dport=sport, flags="PA", seq=ack, ack=seq + 180) / Raw(b"\x17\x03\x03" + bytes(87)), t + .04)
            seq, ack = seq + 180, ack + 90
            t += p["every"] * (1 + rng.uniform(-p["jitter"], p["jitter"]))
    elif kind == "exfil":
        sport, seq = 54000 + int(p["dst"].rsplit(".", 1)[1]), 1
        progs[("tcp", sport)] = p["program"]
        e = Ether(src=net.me_mac, dst=net.router_mac) / IP(src=net.me, dst=p["dst"])
        r = Ether(src=net.router_mac, dst=net.me_mac) / IP(src=p["dst"], dst=net.me)
        add(e / TCP(sport=sport, dport=443, flags="S", seq=0), t0)
        add(r / TCP(sport=443, dport=sport, flags="SA", seq=0, ack=1), t0 + .03)
        n = int(p["mb"] * 2**20 / 1400)
        every = 40                                   # only every 40th segment is "captured", as on a fast line
        for i in range(0, n, every):
            t = t0 + .05 + p["seconds"] * i / n
            add(e / TCP(sport=sport, dport=443, flags="PA", seq=1 + i * 1400, ack=1) / Raw(bytes(1400)), t)
            add(r / TCP(sport=443, dport=sport, flags="A", seq=1, ack=1 + (i + 1) * 1400), t + .02)
    elif kind == "connect":
        sport = 55000
        progs[("tcp", sport)] = "invoice_viewer.exe"
        e = Ether(src=net.me_mac, dst=net.router_mac) / IP(src=net.me, dst=p["dst"])
        r = Ether(src=net.router_mac, dst=net.me_mac) / IP(src=p["dst"], dst=net.me)
        add(e / TCP(sport=sport, dport=443, flags="S", seq=0), t0)
        add(r / TCP(sport=443, dport=sport, flags="SA", seq=0, ack=1), t0 + .05)
        add(e / TCP(sport=sport, dport=443, flags="PA", seq=1, ack=1) / Raw(bytes(300)), t0 + .06)
        add(r / TCP(sport=443, dport=sport, flags="PA", seq=1, ack=301) / Raw(bytes(900)), t0 + .12)
    elif kind == "flood":
        n = int(p["pps"] * p["seconds"])
        for i in range(n):
            s = p["sources"]
            src = f"{p['prefix']}{(i % s) // 250}.{1 + (i % s) % 250}"
            add(Ether(src=net.router_mac, dst=net.me_mac) / IP(src=src, dst=net.me)
                / TCP(sport=1024 + rng.randrange(60000), dport=rng.randrange(1, 65535), flags="S"), t0 + i / p["pps"])
    else:
        raise ValueError(kind)
    return pk, progs


def span(kind, p):
    """Seconds the scenario lasts."""
    return {"port_scan": p.get("ports", 0) * p.get("gap", 0), "lan_sweep": p.get("hosts", 0) * p.get("gap", 0),
            "arp_spoof": p.get("count", 0) * p.get("gap", 0), "new_device": 100,
            "dns_tunnel": p.get("count", 0) * p.get("gap", 0), "beacon": p.get("count", 0) * p.get("every", 0),
            "exfil": p.get("seconds", 0), "connect": 1, "flood": p.get("seconds", 0)}[kind]


class _Programs:
    def __init__(self, ports):
        self.ports = ports

    def lookup(self, proto, port, refresh_on_miss=False):
        return self.ports.get((proto, port), "")


def to_rows(packets, local_ips, programs):
    """Packets -> analyzer rows (dicts of strings), through the analyzer's real parser."""
    import analyzer
    from scapy.all import Ether
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=analyzer.FIELDS)
    w.writeheader()
    a = analyzer.Analyzer(set(local_ips), w, quiet=True, out=None, procs=_Programs(programs))
    for p in sorted(packets, key=lambda x: x.time):
        raw = Ether(bytes(p))                       # as captured: .original set, sizes real
        raw.time = p.time
        a.handle(raw)
    buf.seek(0)
    rows = list(csv.DictReader(buf))
    for r in rows:
        if r["src"].startswith(SIM_INTERNET) or r["dst"].startswith(SIM_INTERNET):
            r["scope"] = "public"
    return rows


# --------------------------------------------------------------------------
# Running
# --------------------------------------------------------------------------
class Collect:
    def __init__(self):
        self.alerts = []

    def send(self, alerts):
        self.alerts += alerts


def make_engine():
    import monitor
    cfg = monitor.load_config(None)
    cfg["alerts"].update(console=False, log="", toast=False, webhook_url="")
    for section in ("devices", "beacons", "uploads"):
        cfg[section]["file"] = ""
        cfg[section]["learn_minutes"] = LEARN_MINUTES
    cfg["quality"]["file"] = ""
    cfg["response"]["mode"] = "off"
    cfg["analysis"]["ml"] = False
    import contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        engine = monitor.make_engine(cfg)
    engine.devices.log = engine.beacons[1].log = engine.uploads.log = lambda *_: None
    sink = Collect()
    engine.alerts.channels = [sink]
    return engine, sink


def replay(rows, engine):
    import monitor
    last = None
    for r in rows:
        epoch = float(r["epoch"])
        engine.buffer.writerow(r)
        engine.maybe_tick(epoch)
        last = epoch
    if last is not None:
        engine.tick(last + monitor.SETTLE_SECONDS + 1)


def lab_intel():
    """The real blocklists plus one lab-only entry, and no Safe Browsing calls during the lab."""
    import intel
    import safebrowsing
    bl = intel.load(intel.DIR) if os.path.isdir(intel.DIR) else intel.Blocklist()
    bl.add("custom", {BAD_IP: "lab: simulated command-and-control server"}, [], {})
    intel.default = lambda directory=None: bl
    safebrowsing.default = lambda: None


def load_background(path, until=None):
    import analyzer
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            try:
                e = float(r["epoch"])
            except (KeyError, TypeError, ValueError):
                continue
            if until is not None and e > until:
                break
            rows.append({k: (r.get(k) or "") for k in analyzer.FIELDS})
    return rows


def matches(alert, sc_rule, subjects):
    if alert["rule"] != sc_rule:
        return False
    if sc_rule == "inbound_flood":                 # few senders or many: the alert's key says which flood it is
        return len(alert["key"]) > 1 and alert["key"][1] in subjects
    text = " ".join(map(str, alert["subjects"])) + " " + " ".join(map(str, alert["key"])) + " " + alert["text"]
    return any(s and s in text for s in subjects)


def is_related(alert, subjects):
    """The alert is about this scenario: one of its subjects or key parts is a scenario subject (an address
    range like '198.18.' matches its addresses)."""
    vals = [str(v) for v in list(alert["subjects"]) + list(alert["key"])[1:]]
    return any(v == s or (s.endswith(".") and v.startswith(s)) for s in subjects if s for v in vals)


def scenario_subjects(kind, p, net):
    lan = net.me.rsplit(".", 1)[0] + "."
    return {"port_scan": [lan + str(p.get("ip"))], "lan_sweep": [lan + str(p.get("ip")), mac(p.get("ip", 0))],
            "arp_spoof": [mac(p.get("ip", 0)), net.router], "new_device": [mac(p.get("ip", 0)), lan + str(p.get("ip"))],
            "dns_tunnel": [p.get("base", "")], "beacon": [p.get("dst", ""), p.get("program", "")],
            "exfil": [p.get("dst", ""), p.get("program", "")], "connect": [p.get("dst", "")],
            "flood": ["few" if p.get("sources", 0) <= 5 else "many", p.get("prefix", "")]}[kind]


def run(background, seed=1, log=print, only=None):
    rng = random.Random(seed)
    scen = [s for s in SCENARIOS if not only or s[0] in only]
    head = load_background(background, None)
    t_start = float(head[0]["epoch"])
    net = learn_net(head)
    order = sorted(scen, key=lambda s: -span(s[7], s[8]))           # long ones first: they fit the background
    starts = {s[0]: t_start + ATTACKS_FROM + i * SPACING for i, s in enumerate(order)}
    end = max(starts[s[0]] + span(s[7], s[8]) for s in scen) + TAIL
    bg = [r for r in head if float(r["epoch"]) <= end]
    log(f"Background: {os.path.basename(background)}, {len(bg):,} packets over {(end - t_start) / 60:.0f} min; "
        f"this PC {net.me}, router {net.router}, DNS {net.dns}")
    lab_intel()

    # 1. the background alone: false alarms on real traffic
    t = time.time()
    engine, sink = make_engine()
    replay(bg, engine)
    baseline = [a for a in sink.alerts if a["level"] in ("WARN", "ERROR")]
    log(f"Background alone: {len(baseline)} alert(s) at WARN or above in {(end - t_start) / 60:.0f} min "
        f"({time.time() - t:.0f} s to replay)")

    # 2. background + attacks
    attack_rows, sizes = [], {}
    for sid, name, tech, tname, tactic, rule, evasion, kind, p in scen:
        pk, progs = generate(kind, p, starts[sid], net, rng)
        rows = to_rows(pk, {net.me}, progs)
        sizes[sid] = len(rows)
        attack_rows += rows
    merged = sorted(bg + attack_rows, key=lambda r: float(r["epoch"]))
    log(f"Attacks: {len(scen)} scenario(s), {len(attack_rows):,} packets mixed in")
    t = time.time()
    engine, sink = make_engine()
    replay(merged, engine)
    log(f"Replayed in {time.time() - t:.0f} s")
    base_keys = {tuple(a["key"]) for a in baseline}
    results, claimed = [], set()
    for sid, name, tech, tname, tactic, rule, evasion, kind, p in scen:
        subj = scenario_subjects(kind, p, net)
        hits = [a for a in sink.alerts if matches(a, rule, subj)]
        related = [a for a in sink.alerts if is_related(a, subj)
                   and a["level"] in ("WARN", "ERROR") and tuple(a["key"]) not in base_keys]
        claimed |= {id(a) for a in related}
        first = min((a["time"] for a in hits), default=None)
        results.append({
            "id": sid, "scenario": name, "technique": tech, "technique_name": tname, "tactic": tactic,
            "expected_rule": rule, "evasion": evasion, "packets": sizes[sid], "lasts_s": round(span(kind, p)),
            "detected": first is not None,
            "time_to_detect_s": round(first - starts[sid], 1) if first is not None else None,
            "alerts": len(related), "other_rules": sorted({a["rule"] for a in related} - {rule}),
            "first_alert": next((a["text"] for a in hits if a["time"] == first), "")})
    unexplained = [a for a in sink.alerts if a["level"] in ("WARN", "ERROR") and id(a) not in claimed
                   and tuple(a["key"]) not in base_keys]
    return {"background": os.path.basename(background), "minutes": round((end - t_start) / 60, 1),
            "background_packets": len(bg), "baseline_alerts": len(baseline),
            "baseline_rules": dict(Counter(a["rule"] for a in baseline)),
            "unexplained_alerts": [{"rule": a["rule"], "text": a["text"][:200]} for a in unexplained],
            "results": results, "seed": seed}


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
def markdown(res):
    lines = [f"# Detection lab\n", f"Background: `{res['background']}` ({res['background_packets']:,} real packets, "
             f"{res['minutes']} min). False alarms on the background alone: **{res['baseline_alerts']}**"
             + (f" ({', '.join(f'{k} {v}' for k, v in res['baseline_rules'].items())})" if res["baseline_rules"] else "")
             + ".\n", "| Scenario | ATT&CK | Expected alert | Caught | Time to detect | Alerts |",
             "|---|---|---|---|---:|---:|"]
    for r in res["results"]:
        lines.append(f"| {'(evasion) ' if r['evasion'] else ''}{r['scenario']} | {r['technique']} | "
                     f"{r['expected_rule']} | {'yes' if r['detected'] else 'NO'} | "
                     f"{'' if r['time_to_detect_s'] is None else str(r['time_to_detect_s']) + ' s'} | {r['alerts']} |")
    main = [r for r in res["results"] if not r["evasion"]]
    ev = [r for r in res["results"] if r["evasion"]]
    ttd = sorted(r["time_to_detect_s"] for r in main if r["detected"])
    lines.append(f"\nCaught {sum(r['detected'] for r in main)} of {len(main)} attacks"
                 + (f" (median time to detect {ttd[len(ttd) // 2]:.0f} s)" if ttd else "")
                 + f" and {sum(r['detected'] for r in ev)} of {len(ev)} evasion variants.")
    if res["unexplained_alerts"]:
        lines.append(f"\nOther new alerts during the attacks: {len(res['unexplained_alerts'])}")
    return "\n".join(lines) + "\n"


def navigator_layer(res):
    """An ATT&CK Navigator layer: green = caught, amber = caught only in the plain form, red = missed."""
    by = {}
    for r in res["results"]:
        by.setdefault(r["technique"], []).append(r)
    techs = []
    for tid, rs in by.items():
        plain = [r for r in rs if not r["evasion"]]
        ev = [r for r in rs if r["evasion"]]
        caught_plain = all(r["detected"] for r in plain) if plain else False
        caught_ev = all(r["detected"] for r in ev) if ev else True
        score = 100 if caught_plain and caught_ev else 50 if caught_plain else 0
        color = {100: "#5cb85c", 50: "#f0ad4e", 0: "#d9534f"}[score]
        comment = "; ".join(f"{r['scenario']}: " + (f"caught in {r['time_to_detect_s']} s by {r['expected_rule']}"
                                                     if r["detected"] else "missed") for r in rs)
        techs.append({"techniqueID": tid, "score": score, "color": color, "comment": comment, "enabled": True})
    return {"name": "Network analyzer: detection lab", "versions": {"layer": "4.5", "navigator": "5.1.0"},
            "domain": "enterprise-attack",
            "description": f"Simulated attacks over real background traffic ({res['background']}). "
                           "Green: caught, including evasion variants. Amber: caught, but an evasion variant was "
                           "missed. Red: missed.",
            "techniques": techs, "gradient": {"colors": ["#d9534f", "#f0ad4e", "#5cb85c"], "minValue": 0,
                                              "maxValue": 100},
            "legendItems": [{"label": "caught (also evasion variants)", "color": "#5cb85c"},
                            {"label": "caught; an evasion variant missed", "color": "#f0ad4e"},
                            {"label": "missed", "color": "#d9534f"}]}


def chart(res, path):
    """Horizontal bars: time to detect per scenario; missed ones shown as a red 'missed' label."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    rs = res["results"]
    fig, ax = plt.subplots(figsize=(9, 0.42 * len(rs) + 1.2))
    names = [("(evasion) " if r["evasion"] else "") + r["scenario"] + f"  [{r['technique']}]" for r in rs]
    y = list(range(len(rs)))[::-1]
    top = max([r["time_to_detect_s"] or 0 for r in rs] + [60])
    for yi, r in zip(y, rs):
        if r["detected"]:
            ax.barh(yi, max(r["time_to_detect_s"], 1), color="#7a9cc6" if r["evasion"] else "#2a6fdb", height=.6)
            ax.text(max(r["time_to_detect_s"], 1) + top * .01, yi, f"{r['time_to_detect_s']:.0f} s", va="center",
                    fontsize=8.5)
        else:
            ax.text(top * .01, yi, "missed", va="center", color="#c0392b", fontsize=8.5, fontweight="bold")
    ax.set_yticks(y)
    ax.set_yticklabels(names, fontsize=8.5)
    ax.set_xlim(0, top * 1.12)
    ax.set_xlabel("seconds from attack start to alert (checks every 30 s)")
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="x", alpha=.25)
    fig.tight_layout()
    fig.savefig(path, dpi=110)
    plt.close(fig)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Replay simulated attacks over real traffic through the live engine.")
    ap.add_argument("--background", default=os.path.join("captures", "live-20261204-102601.csv"))
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--only", nargs="*", help="scenario ids to run (default: all)")
    ap.add_argument("--out", default="reports")
    args = ap.parse_args(argv)
    if not os.path.exists(args.background):
        sys.exit(f"No background capture {args.background}: pass one with --background")
    res = run(args.background, args.seed, only=args.only)
    os.makedirs(args.out, exist_ok=True)
    md = markdown(res)
    with open(os.path.join(args.out, "detectlab.md"), "w", encoding="utf-8") as f:
        f.write(md)
    with open(os.path.join(args.out, "detectlab.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    with open(os.path.join(args.out, "attack_navigator_layer.json"), "w", encoding="utf-8") as f:
        json.dump(navigator_layer(res), f, indent=1)
    try:
        chart(res, os.path.join(args.out, "detectlab.png"))
    except Exception as e:                       # the chart is a bonus; the numbers are what matter
        print(f"(no chart: {e})")
    print("\n" + md)
    print(f"Saved {args.out}/detectlab.md, detectlab.json and attack_navigator_layer.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
