"""
Attack response: for an alert, identify the source, contain it, keep the evidence, and make every step undoable.

    python respond.py list                         active blocks and pins
    python respond.py undo 3                       undo one action (or: undo all)
    python respond.py block 203.0.113.7 --minutes 60 [--both]
    python respond.py pin-arp 192.168.1.1 aa:bb:cc:dd:ee:ff     keep the router's real MAC (until reboot)
    python respond.py expire                       remove actions whose time is up

The live monitor calls this for every alert (monitor.toml [response]). Three modes:
  off        nothing
  recommend  (default) write an incident report with the evidence and the exact command to run
  auto       also carry out the actions that are safe to automate (blocking an attacker's IP); actions that can
             cut your own connection (pinning the router's MAC) are always left to you

What each alert gets (the "playbook"):
  port_scan, lan_sweep   block the scanning address inbound. If the scan came from this PC, nothing is blocked:
                         the report names the program instead.
  blocklist              block the listed address both ways (for a domain, the addresses this PC reached it on),
                         and name the program that contacted it, with the command to stop it.
  arp_conflict           pin the router's known MAC address (static ARP entry until reboot) so an impostor's
                         ARP replies are ignored, and block the impostor's own IP.
  new_device             advice only: check it in the router; block it there if you do not know it.
  (flood on your public IP: restarting the router usually gives a new public IP; not detected yet.)

Safety: addresses that must keep working are never blocked (this PC, the router, the DNS servers this PC uses,
local multicast/broadcast, and the monitor's allowlist). Every block expires (default 60 min), all actions are
logged in responses.jsonl, `undo` reverses any of them, and the monitor removes its blocks when it stops.
Only firewall rules named NetAnalyzer-* are ever touched. Changing the firewall needs Administrator rights.
"""
import argparse
import csv
import ipaddress
import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime

STATE_FILE = "responses.json"
AUDIT_LOG = "responses.jsonl"
INCIDENT_DIR = "incidents"
RULE_PREFIX = "NetAnalyzer-"
DEFAULT_MINUTES = 60
MAX_ACTIVE = 50                     # a burst of alerts must not fill the firewall

PLAYBOOK = {
    "port_scan": {"block": "in", "auto": True},
    "lan_sweep": {"block": "in", "auto": True},
    "blocklist": {"block": "both", "auto": True},
    "arp_conflict": {"block": "in", "pin_arp": True, "auto": True},     # the pin itself is never automatic
    "new_device": {"block": None, "auto": False},
    "dns_tunnel": {"block": None, "auto": False},
    "large_upload": {"block": "out", "auto": False},
    "inbound_flood": {"block": "in", "auto": True},
    "ml_alert": {"block": "in", "auto": False},
}


# --------------------------------------------------------------------------
# The system: Windows Firewall and the ARP table, through netsh
# --------------------------------------------------------------------------
class Netsh:
    def is_admin(self):
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def run(self, args):
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=20)
            out = (p.stdout + p.stderr).strip()
            return p.returncode == 0 and "requires elevation" not in out.lower(), out
        except Exception as e:
            return False, f"{type(e).__name__}: {e}"


def block_cmds(name, ip, direction):
    dirs = ["in", "out"] if direction == "both" else [direction]
    add = [["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}-{d}", f"dir={d}", "action=block",
            f"remoteip={ip}", f"description=Added by the network analyzer; undo: python respond.py undo"]
           for d in dirs]
    undo = [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}-{d}"] for d in dirs]
    return add, undo


def pin_cmds(interface, ip, mac):
    neighbor = mac.replace(":", "-")
    add = [["netsh", "interface", "ipv4", "add", "neighbors", f"interface={interface}", f"address={ip}",
            f"neighbor={neighbor}", "store=active"]]                       # active = gone after a reboot
    undo = [["netsh", "interface", "ipv4", "delete", "neighbors", f"interface={interface}", f"address={ip}"]]
    return add, undo


def show(cmd):
    """A command as you would type it."""
    return " ".join(f'"{a}"' if " " in a else a for a in cmd)


# --------------------------------------------------------------------------
# Who is on the other side
# --------------------------------------------------------------------------
def owner(ip, fetch=None):
    """Public IP -> {network, country, abuse email} from the regional internet registries (RDAP)."""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return {}
    except ValueError:
        return {}
    try:
        if fetch is None:
            import urllib.request
            req = urllib.request.Request(f"https://rdap.org/ip/{ip}",
                                         headers={"Accept": "application/rdap+json", "User-Agent": "netanalyzer/1.0"})
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.loads(r.read().decode())
        else:
            data = fetch(ip)
    except Exception as e:
        return {"error": f"{type(e).__name__}"}
    info = {"network": data.get("name", ""), "country": data.get("country", ""), "abuse": ""}
    for ent in data.get("entities", []) + [e for x in data.get("entities", []) for e in x.get("entities", [])]:
        if "abuse" in ent.get("roles", []):
            for field in ent.get("vcardArray", [None, []])[1]:
                if field and field[0] == "email":
                    info["abuse"] = field[3]
    return info


# --------------------------------------------------------------------------
# The responder
# --------------------------------------------------------------------------
class Responder:
    def __init__(self, mode="recommend", minutes=DEFAULT_MINUTES, protected=(), devices=None, gateway=None,
                 interface=None, lookup_owner=True, system=None, clock=time.time, base_dir=".",
                 owner_fetch=None, log=print):
        assert mode in ("off", "recommend", "auto")
        self.mode, self.minutes, self.clock, self.log = mode, minutes, clock, log
        self.system = system or Netsh()
        self.devices = devices if devices is not None else {}    # MAC -> entry, from the monitor's devices.json
        self.gateway, self.interface = gateway, interface
        self.lookup_owner, self.owner_fetch = lookup_owner, owner_fetch
        self.base = base_dir
        self.protected = set()
        self.protected_nets = []
        for p in protected:
            try:
                self.protected_nets.append(ipaddress.ip_network(p, strict=False))
            except ValueError:
                pass
        self.state = self._load()

    # ---- state ----
    def _path(self, name):
        return os.path.join(self.base, name)

    def _load(self):
        try:
            with open(self._path(STATE_FILE), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {"next_id": 1, "actions": []}

    def _save(self):
        tmp = self._path(STATE_FILE) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f, indent=1)
        os.replace(tmp, self._path(STATE_FILE))

    def _audit(self, event, **data):
        with open(self._path(AUDIT_LOG), "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": self.clock(), "event": event, **data}) + "\n")

    def active(self):
        return [a for a in self.state["actions"] if a["status"] == "active"]

    # ---- safety ----
    def is_protected(self, ip, extra=()):
        """True for addresses that must never be blocked."""
        try:
            a = ipaddress.ip_address(str(ip).split("%")[0])
        except ValueError:
            return True                                 # not an IP: nothing to block
        if a.is_loopback or a.is_multicast or a.is_unspecified or str(a) == "255.255.255.255":
            return True
        if str(a) in self.protected or str(a) in extra or str(a) == self.gateway:
            return True
        return any(a.version == n.version and a in n for n in self.protected_nets)

    # ---- actions ----
    def do(self, kind, target, commands, undo, reason, incident="", auto=True):
        """Carry out (or, in recommend mode / without admin rights, just describe) one action."""
        if any(a["kind"] == kind and a["target"] == target for a in self.active()):
            return {"status": "already", "target": target}
        if self.mode != "auto" or not auto:
            return {"status": "recommended", "target": target, "commands": [show(c) for c in commands]}
        if len(self.active()) >= MAX_ACTIVE:
            return {"status": "recommended", "target": target, "commands": [show(c) for c in commands],
                    "why": f"{MAX_ACTIVE} actions are already active"}
        if not self.system.is_admin():
            return {"status": "recommended", "target": target, "commands": [show(c) for c in commands],
                    "why": "needs an Administrator terminal"}
        outputs = []
        for c in commands:
            ok, out = self.system.run(c)
            outputs.append(out)
            if not ok:
                for u in undo:                          # leave nothing half-done
                    self.system.run(u)
                self._audit("failed", kind=kind, target=target, output=out)
                return {"status": "failed", "target": target, "output": out}
        now = self.clock()
        action = {"id": self.state["next_id"], "kind": kind, "target": target, "created": now,
                  "expires": now + self.minutes * 60 if kind == "block" else None, "reason": reason,
                  "incident": incident, "undo": undo, "status": "active"}
        self.state["next_id"] += 1
        self.state["actions"].append(action)
        self._save()
        self._audit("done", **{k: v for k, v in action.items() if k != "undo"})
        return {"status": "done", "target": target, "id": action["id"], "expires": action["expires"]}

    def block(self, ip, direction="in", reason="manual", incident="", auto=True, extra_protected=()):
        if self.is_protected(ip, extra_protected):
            return {"status": "protected", "target": ip}
        name = f"{RULE_PREFIX}{self.state['next_id']}"
        add, undo = block_cmds(name, ip, direction)
        return self.do("block", ip, add, undo, reason, incident, auto)

    def pin_arp(self, ip, mac, reason="manual", incident=""):
        if not self.interface:
            return {"status": "unavailable", "target": ip, "why": "LAN interface not known"}
        add, undo = pin_cmds(self.interface, ip, mac)
        return self.do("pin_arp", ip, add, undo, reason, incident, auto=False)

    def undo(self, action_id):
        for a in self.state["actions"]:
            if a["status"] == "active" and (action_id == "all" or a["id"] == action_id):
                for u in a["undo"]:
                    self.system.run(u)
                a["status"] = "undone"
                self._audit("undone", id=a["id"], target=a["target"])
        self._save()

    def expire(self):
        now = self.clock()
        gone = [a for a in self.active() if a["expires"] and a["expires"] <= now]
        for a in gone:
            for u in a["undo"]:
                self.system.run(u)
            a["status"] = "expired"
            self._audit("expired", id=a["id"], target=a["target"])
        if gone:
            self._save()
        return gone

    # ---- the playbook ----
    def handle(self, alert, rows=(), local_ips=(), dns_servers=(), ring=None):
        """Respond to one alert. rows: the packet rows of the analysis window (evidence). Returns a message
        for the alert channels, or '' when the alert needs no response."""
        rule = alert["rule"]
        play = PLAYBOOK.get(rule)
        if play is None or self.mode == "off":
            return ""
        protected = set(local_ips) | set(dns_servers)
        subjects = list(alert.get("subjects", []))
        lines, targets, pair = [], [], None

        if rule in ("port_scan", "lan_sweep", "ml_alert"):
            src = subjects[0] if subjects else ""
            # evidence = the traffic between the two sides (a sweep: from the source to local addresses)
            dst = subjects[1] if rule == "port_scan" and len(subjects) > 1 else "LAN" if rule == "lan_sweep" else None
            targets, pair = [src], ((src, dst) if dst else None)
            if src in local_ips:
                progs = _programs(rows, src, dst)
                lines.append(f"The scan came from this PC{' (' + progs + ')' if progs else ''}: nothing blocked. "
                             "If you did not start it, find that program and remove it.")
            else:
                lines.append(self._say(self.block(src, play["block"], rule, auto=play["auto"],
                                                  extra_protected=protected), f"block {src} inbound"))
        elif rule == "blocklist":
            indicator = subjects[0] if subjects else ""
            ips = ([indicator] if _is_ip(indicator) else
                   _ips_for_ja4(rows, indicator) if _is_ja4(indicator) else _ips_for_name(rows, indicator))
            targets = ips or [indicator]
            for ip in ips:
                lines.append(self._say(self.block(ip, "both", rule, auto=play["auto"], extra_protected=protected),
                                       f"block {ip} both ways"))
            if not ips:
                lines.append(f"No address of {indicator} was contacted yet; nothing to block.")
            progs = [p for p in subjects[1:] if p and not _is_ip(p)]
            if progs:
                lines.append("Program(s) involved: " + ", ".join(progs) + ". If you do not trust one, stop it "
                             f"(taskkill /IM {progs[0]} /F) and run a malware scan.")
        elif rule == "arp_conflict":
            ip, macs = subjects[0], [m for m in subjects[1:] if ":" in str(m)]
            real = self._known_mac(ip, macs)
            targets = [ip] + macs
            if real:
                lines.append(self._say(self.pin_arp(ip, real, rule), f"pin {ip} to its known MAC {real}"))
                for mac in macs:
                    if mac != real:
                        for own_ip in self.devices.get(mac, {}).get("ips", []):
                            if _is_ip(own_ip) and ":" not in own_ip:
                                lines.append(self._say(self.block(own_ip, "in", rule, extra_protected=protected),
                                                       f"block the impostor at {own_ip}"))
            else:
                lines.append(f"Cannot tell which MAC really owns {ip} (none was known before the conflict): "
                             "check the MAC printed on your router, then: python respond.py pin-arp "
                             f"{ip} <router MAC>.")
        elif rule == "inbound_flood":
            import flood
            sources = [s for s in subjects if _is_ip(s)]
            targets = sources
            if len(sources) <= flood.FEW_SOURCES and sources:
                for ip in sources:
                    lines.append(self._say(self.block(ip, "in", rule, auto=play["auto"], extra_protected=protected),
                                           f"block {ip} inbound"))
            else:
                lines.append("Too many senders to block one by one. Restart your router: if your provider gives you "
                             "a changing address, you get a new public IP the attacker does not know. If it keeps "
                             "happening, ask your internet provider to filter it.")
        elif rule == "dns_tunnel":
            base = subjects[0] if subjects else ""
            progs = [p for p in subjects[1:] if p and not _is_ip(p)]
            sources = [p for p in subjects[1:] if _is_ip(p)]
            targets = [base] + sources
            lines.append(f"Windows Firewall cannot block a domain name, and blocking your DNS server would cut the "
                         f"whole internet: block {base} in your router or DNS filter (for example Pi-hole or your "
                         "router's parental controls).")
            if progs and progs != ["svchost.exe"]:
                lines.append("Program(s) involved: " + ", ".join(progs) + f". If you do not trust one, stop it "
                             f"(taskkill /IM {progs[0]} /F) and run a malware scan.")
            else:
                lines.append("The lookups came through the Windows DNS service, which hides the real program: check "
                             "recently installed software and run a malware scan.")
        elif rule == "large_upload":
            dest = subjects[0] if subjects else ""
            prog = subjects[1] if len(subjects) > 1 else ""
            ips = [s for s in subjects[2:] if _is_ip(s)]
            targets = [dest] + ips
            for ip in ips[:5]:
                lines.append(self._say(self.block(ip, "out", rule, auto=play["auto"], extra_protected=protected),
                                       f"stop uploads to {ip}"))
            if prog:
                lines.append(f"Program: {prog}. If you did not start this upload, stop it (taskkill /IM {prog} /F), "
                             "disconnect from the network and run a malware scan; check what files it could read.")
        elif rule == "new_device":
            targets = subjects[:2]
            lines.append("Check your router's list of connected devices. If you do not recognise it, block it "
                         "there and change the Wi-Fi password.")

        incident = self.write_incident(alert, rows, targets, lines, pair, ring, set(local_ips))
        return f"Response to {rule}: " + " ".join(l for l in lines if l) + f" Evidence: {incident}"

    def _say(self, result, what):
        s = result["status"]
        if s == "done":
            until = datetime.fromtimestamp(result["expires"]).strftime("%H:%M") if result.get("expires") else "reboot"
            return f"Done: {what} until {until} (undo: python respond.py undo {result['id']})."
        if s == "recommended":
            why = f" ({result['why']})" if result.get("why") else ""
            return f"Recommended{why}: {what}: " + " ; ".join(result["commands"]) + "."
        if s == "protected":
            return f"Not blocking {result['target']}: it is protected (this PC, the router, DNS or allowlisted)."
        if s == "already":
            return f"{result['target']} is already handled."
        return f"Could not {what}: {result.get('output') or result.get('why', '')}."

    def _known_mac(self, ip, macs):
        """The MAC that had this IP before: earliest first-seen among known devices claiming it."""
        known = [(self.devices[m]["first_seen"], m) for m in macs
                 if m in self.devices and ip in self.devices[m].get("ips", [])]
        return min(known)[1] if known else None

    # ---- evidence ----
    def write_incident(self, alert, rows, targets, lines, pair=None, ring=None, local_ips=frozenset()):
        stamp = datetime.fromtimestamp(alert.get("time", self.clock())).strftime("%Y%m%d-%H%M%S")
        folder = self._path(os.path.join(INCIDENT_DIR, f"{stamp}-{alert['rule']}"))
        os.makedirs(folder, exist_ok=True)
        ips = {t for t in targets if _is_ip(t)}
        if pair:
            evidence = [r for r in rows if _between(r, *pair)]
        else:
            evidence = [r for r in rows if r.get("src") in ips or r.get("dst") in ips
                        or any(t in str(r.get("info", "")) for t in targets if t and not _is_ip(t))]
        if evidence:
            with open(os.path.join(folder, "packets.csv"), "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=list(evidence[0].keys()))
                w.writeheader()
                w.writerows(evidence)
        n_pcap = 0
        if ring is not None:                    # the raw packets too, for Wireshark
            import lan
            import pcapfile
            if pair:
                raw = ring.select(pair=pair, lan_ip=lan.is_lan_ip)
            else:                               # the addresses in the evidence rows, apart from this PC
                parties = ips | {r.get(k) for r in evidence for k in ("src", "dst")}
                raw = ring.select(ips=parties - set(local_ips) - {"", None})
            if raw:
                n_pcap = pcapfile.write_pcap(os.path.join(folder, "evidence.pcap"), raw)
        profile = []
        for t in targets:
            if not t:
                continue
            if _is_ip(t) and self.lookup_owner:
                o = owner(t, self.owner_fetch)
                if o and not o.get("error"):
                    profile.append(f"- **{t}**: network {o['network'] or '?'}, country {o['country'] or '?'}"
                                   + (f", report abuse to {o['abuse']}" if o["abuse"] else ""))
                    continue
            dev = self.devices.get(t)
            if dev:
                name = f" \"{dev['name']}\"" if dev.get("name") else ""
                profile.append(f"- **{t}**{name}: {dev.get('vendor') or 'unknown vendor'}, "
                               f"addresses {', '.join(dev.get('ips', []))}")
            else:
                profile.append(f"- **{t}**")
        times = [float(r["epoch"]) for r in evidence if r.get("epoch")]
        span = (f"{datetime.fromtimestamp(min(times)):%H:%M:%S} to {datetime.fromtimestamp(max(times)):%H:%M:%S}"
                if times else "not in the current window")
        report = [f"# Incident: {alert['rule'].replace('_', ' ')}", "",
                  f"- **When:** {alert.get('when', stamp)}", f"- **Level:** {alert.get('level', '')}",
                  f"- **Alert:** {alert.get('text', '')}", "", "## Who", *(profile or ["- unknown"]), "",
                  "## Evidence", f"- {len(evidence)} packets ({span}) saved in `packets.csv`" if evidence
                  else "- no packets of these addresses in the analysis window",
                  f"- {n_pcap} raw packets in `evidence.pcap` (open it in Wireshark)" if n_pcap
                  else "- no raw packets kept (the monitor keeps recent ones when pcap_megabytes > 0)", "",
                  "## Response", *[f"- {l}" for l in lines if l], "",
                  "Reports name the immediate source only. Attackers often use VPNs, hijacked machines or forged "
                  "addresses, so this is where the traffic came from, not who is behind it."]
        with open(os.path.join(folder, "report.md"), "w", encoding="utf-8") as f:
            f.write("\n".join(report) + "\n")
        return folder


def _is_ip(text):
    try:
        ipaddress.ip_address(str(text).split("%")[0])
        return True
    except ValueError:
        return False


def _is_ja4(text):
    import re
    return bool(re.fullmatch(r"[tqd][0-9a-z]{2}[di]\d{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}", str(text)))


def _ips_for_ja4(rows, fp):
    """Addresses this PC reached with a TLS fingerprint."""
    return sorted({r["dst"] for r in rows if f"JA4={fp}" in str(r.get("info", "")) and _is_ip(r.get("dst"))})


def _ips_for_name(rows, name):
    """Addresses this PC opened TLS to for a server name (from the SNI in its ClientHello)."""
    return sorted({r["dst"] for r in rows if f"SNI={name}" in str(r.get("info", "")) and _is_ip(r.get("dst"))})


def _between(r, a, b):
    """Is this packet between a and b? b == "LAN": from a to any local address."""
    if b == "LAN":
        import lan
        return r.get("src") == a and lan.is_lan_ip(r.get("dst"))
    return {r.get("src"), r.get("dst")} == {a, b}


def _programs(rows, src, dst=None):
    """Programs behind this PC's packets to dst (all of src's packets when dst is None)."""
    names = {r.get("process") for r in rows if r.get("process") and r.get("src") == src
             and (dst is None or _between(r, src, dst))}
    return ", ".join(sorted(names)[:3])


def dns_servers(rows):
    """Servers this PC sent DNS queries to: they must keep working."""
    return {r["dst"] for r in rows if str(r.get("dport")) in ("53", "53.0") and r.get("dir") == "OUT"}


def lan_context():
    """(gateway IP, LAN interface name) of this PC, or (None, None)."""
    try:
        from scapy.all import conf
        import psutil
        gw = conf.route.route("0.0.0.0")[2]
        for alias, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET and a.netmask and \
                        ipaddress.ip_address(gw) in ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False):
                    return gw, alias
        return gw, None
    except Exception:
        return None, None


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description="Attack response: block, pin, undo")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    u = sub.add_parser("undo")
    u.add_argument("id")
    b = sub.add_parser("block")
    b.add_argument("ip")
    b.add_argument("--minutes", type=int, default=DEFAULT_MINUTES)
    b.add_argument("--both", action="store_true", help="block outgoing too")
    p = sub.add_parser("pin-arp")
    p.add_argument("ip")
    p.add_argument("mac")
    sub.add_parser("expire")
    args = ap.parse_args(argv)

    gw, iface = lan_context()
    import analyzer
    r = Responder(mode="auto", minutes=getattr(args, "minutes", DEFAULT_MINUTES), gateway=gw, interface=iface,
                  protected=analyzer.get_local_ips())
    if args.cmd == "list":
        acts = r.active()
        if not acts:
            print("No active blocks or pins.")
        for a in acts:
            until = datetime.fromtimestamp(a["expires"]).strftime("%Y-%m-%d %H:%M") if a["expires"] else "reboot"
            print(f"#{a['id']:<4} {a['kind']:<8} {a['target']:<20} until {until:<17} ({a['reason']})")
    elif args.cmd == "undo":
        r.undo("all" if args.id == "all" else int(args.id))
        print("Undone.")
    elif args.cmd == "expire":
        print(f"{len(r.expire())} expired action(s) removed.")
    elif args.cmd == "block":
        print(r._say(r.block(args.ip, "both" if args.both else "in"), f"block {args.ip}"))
    elif args.cmd == "pin-arp":
        r_auto = r
        add, undo = pin_cmds(iface or "Wi-Fi", args.ip, args.mac)
        res = r_auto.do("pin_arp", args.ip, add, undo, "manual", auto=True) if iface else \
            {"status": "unavailable", "why": "LAN interface not found"}
        print(r._say(res, f"pin {args.ip} to {args.mac}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
