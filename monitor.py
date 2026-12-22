"""
Live monitor: capture continuously, analyse the last few minutes every N seconds, and alert.

    python monitor.py --iface 3                     live (Administrator terminal), Ctrl+C to stop
    python monitor.py --config monitor.toml         settings, allowlist and webhook from a file
    python monitor.py --csv scan1.csv               replay a saved analyzer CSV through the same pipeline
    python monitor.py --pcap saved.pcap             replay a Wireshark file (no Administrator needed)
    python monitor.py --test-alert                  send one test alert to every configured channel

How it works
  Capture   Same validated parsing as analyzer.py. Packets go to rotating CSV files in captures/ (a new file
            every N minutes or MB, only the newest K kept, so the disk never fills) and to an in-memory buffer
            of the last `window` seconds.
  Analysis  Every `interval` seconds the rules in report.py run over that window. With ml = true the trained
            model also runs, but only flows the trust layer rates "high" reliability can alert.
  Alerts    De-duplicated (the same problem alerts again only after `cooldown_minutes`), filtered by an
            allowlist, then sent to the console, alerts.jsonl, a Windows notification and/or a webhook.

Only capture traffic on networks you own or have permission to monitor.
"""
import argparse
import copy
import csv
import glob
import io
import ipaddress
import json
import os
import subprocess
import sys
import threading
import time
import tomllib
import urllib.request
from collections import deque
from datetime import datetime

import analyzer
import beacon
import uploads
import intel
import lan
import respond
import report

LEVEL_RANK = {"INFO": 0, "WARN": 1, "ERROR": 2}
SETTLE_SECONDS = 5.0      # requests younger than this are not judged yet: their reply may still be on its way
USER_AGENT = "netanalyzer-monitor/1.0"

DEFAULTS = {
    "capture": {"iface": "", "out_dir": "captures", "rotate_minutes": 60, "rotate_mb": 100, "keep_files": 24},
    "analysis": {"interval": 30, "window": 300, "max_packets": 300_000,
                 "ml": False, "ml_model": "", "ml_min_confidence": 0.90},
    "alerts": {"min_level": "WARN", "cooldown_minutes": 30, "console": True, "log": "alerts.jsonl",
               "toast": sys.platform == "win32", "toast_rules": "security", "webhook_url": "", "webhook_mask_private": True},
    "devices": {"file": "devices.json", "learn_minutes": 10, "ask_names_minutes": 30},
    "beacons": {"file": "beacons.json", "learn_minutes": 30},
    "uploads": {"file": "uploads.json", "learn_minutes": 60, "min_mb": 50},
    "quality": {"file": "quality.db"},
    "intel": {"auto_update": True, "safebrowsing_key": ""},
    "response": {"mode": "recommend", "minutes": 60, "lookup_owner": True, "remove_on_exit": True,
                 "never_block": [], "pcap_megabytes": 64},
    "allowlist": {"hosts": [], "domains": [], "rules": []},
}


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
def load_config(path=None, env=os.environ):
    """Defaults, overridden by a TOML file, then by NETANALYZER_WEBHOOK. Unknown keys are errors (catches typos)."""
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        with open(path, "rb") as f:
            user = tomllib.load(f)
        for section, values in user.items():
            if section not in cfg or not isinstance(values, dict):
                raise ValueError(f"{path}: unknown section [{section}]")
            for key, value in values.items():
                if key not in cfg[section]:
                    raise ValueError(f"{path}: unknown setting '{key}' in [{section}]")
                cfg[section][key] = value
    if env.get("NETANALYZER_WEBHOOK"):
        cfg["alerts"]["webhook_url"] = env["NETANALYZER_WEBHOOK"]
    if cfg["alerts"]["min_level"] not in LEVEL_RANK:
        raise ValueError(f"min_level must be one of {', '.join(LEVEL_RANK)}")
    return cfg


# --------------------------------------------------------------------------
# Storage: rotating CSV files + in-memory window
# --------------------------------------------------------------------------
class RotatingCsv:
    """analyzer.py's CSV format, split into files of bounded age and size; only the newest `keep` are kept."""
    CHECK_EVERY = 500                           # rows between size checks

    def __init__(self, out_dir, rotate_seconds, rotate_bytes, keep, clock=time.time):
        self.out_dir, self.rotate_seconds, self.rotate_bytes = out_dir, rotate_seconds, rotate_bytes
        self.keep, self.clock = max(1, int(keep)), clock
        os.makedirs(out_dir, exist_ok=True)
        self.f = None
        self._open()

    def _open(self):
        stamp = datetime.fromtimestamp(self.clock()).strftime("%Y%m%d-%H%M%S")
        path, n = os.path.join(self.out_dir, f"live-{stamp}.csv"), 1
        while os.path.exists(path):
            n += 1
            path = os.path.join(self.out_dir, f"live-{stamp}-{n}.csv")
        self.path = path
        self.f = open(path, "w", newline="", encoding="utf-8")
        self.w = csv.DictWriter(self.f, fieldnames=analyzer.FIELDS)
        self.w.writeheader()
        self.opened, self.rows = self.clock(), 0
        self._prune()

    def _prune(self):
        files = sorted(glob.glob(os.path.join(self.out_dir, "live-*.csv")), key=os.path.getmtime)
        for old in files[:-self.keep]:
            if os.path.abspath(old) != os.path.abspath(self.path):
                try:
                    os.remove(old)
                except OSError:
                    pass                        # e.g. open in Excel; try again next rotation

    def _due(self):
        if self.clock() - self.opened >= self.rotate_seconds:
            return True
        if self.rows % self.CHECK_EVERY == 0:
            self.f.flush()
            return os.fstat(self.f.fileno()).st_size >= self.rotate_bytes
        return False

    def writerow(self, row):
        if self.rows and self._due():
            self.close()
            self._open()
        self.w.writerow(row)
        self.rows += 1

    def flush(self):
        self.f.flush()

    def close(self):
        if self.f:
            self.f.close()
            self.f = None


class PacketBuffer:
    """The last few minutes of packet rows, shared between the capture thread and the analysis loop."""

    def __init__(self, max_rows):
        self.rows = deque(maxlen=int(max_rows))
        self.lock = threading.Lock()
        self.dropped = 0                        # rows pushed out because the window held too many packets

    def writerow(self, row):
        with self.lock:
            if len(self.rows) == self.rows.maxlen:
                self.dropped += 1
            self.rows.append(row)

    def flush(self):
        pass

    def window(self, start, end):
        """Rows with start <= epoch <= end; also forgets rows older than start."""
        with self.lock:
            while self.rows and float(self.rows[0]["epoch"]) < start:
                self.rows.popleft()
            return [r for r in self.rows if float(r["epoch"]) <= end]


class Tee:
    """Lets analyzer.Analyzer write each row to several sinks."""

    def __init__(self, *sinks):
        self.sinks = sinks

    def writerow(self, row):
        for s in self.sinks:
            s.writerow(row)

    def flush(self):
        for s in self.sinks:
            s.flush()


def _is_request(row):
    """Packets that start something whose answer we wait for: TCP SYN, DNS query, ping request."""
    flags, info = row.get("flags", ""), row.get("info", "")
    return (("S" in flags and "A" not in flags) or (row.get("proto") == "DNS" and info.startswith("query"))
            or info.startswith("echo-request"))


def to_frame(rows, now, settle=SETTLE_SECONDS):
    """Rows -> the DataFrame report.load() makes. Requests from the last `settle` seconds are left out, so a
    reply that simply has not arrived yet is never reported as missing; their replies alone match nothing."""
    cutoff = now - settle
    keep = [r for r in rows if float(r["epoch"]) <= cutoff or not _is_request(r)]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=analyzer.FIELDS)
    w.writeheader()
    w.writerows(keep)
    buf.seek(0)
    return report.load(buf)


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------
class MLDetector:
    """The trained flow model, gated by the trust layer: only complete, high-reliability, confident alerts."""

    def __init__(self, model_path, min_confidence):
        import detector
        import trust
        self.detector, self.trust = detector, trust
        self.bundle = detector.load_model(model_path or None)      # "" = the default (safe format)
        self.profile = trust.load_profile()
        self.min_confidence = min_confidence

    def findings(self, df):
        import flows as flowlib
        table = flowlib.build_flows(df)
        if table.empty:
            return []
        scored = self.trust.assess(self.detector.score(table, self.bundle), self.bundle, self.profile)
        hits = scored[scored["flagged"].astype(bool) & scored["complete"].astype(bool)
                      & (scored["reliability"] == "high") & (scored["confidence"] >= self.min_confidence)]
        out = []
        for r in hits.itertuples(index=False):
            where = f"{r.server_ip}:{r.server_port}" + (f" ({r.sni})" if r.sni else "")
            out.append(report.finding(
                "WARN", "ml_alert", (r.client_ip, r.server_ip, int(r.server_port), r.prediction),
                [r.sni or r.server_ip, r.client_ip, r.server_ip],
                f"ML model: {r.client_ip} -> {where} looks like {r.prediction} "
                f"(confidence {r.confidence:.2f}, reliability high). Treat as a lead to check, not proof."))
        return out


def detect(df, ml=None):
    flows = report.build_tcp_flows(df)
    found = report.find_findings(flows, report.analyze_dns(df), report.analyze_ping(df), df)
    if ml is not None:
        found += ml.findings(df)
    return found


# --------------------------------------------------------------------------
# Alerts: allowlist, de-duplication, channels
# --------------------------------------------------------------------------
class Allowlist:
    """hosts: IPs or networks (CIDR); domains: a name and all its subdomains; rules: rule names to mute.
    A finding is suppressed when its rule is muted or its FIRST subject (what it is about) is allowlisted."""

    def __init__(self, hosts=(), domains=(), rules=()):
        self.nets = [ipaddress.ip_network(h, strict=False) for h in hosts]
        self.domains = [d.lower().strip(".") for d in domains]
        self.rules = set(rules)

    def suppresses(self, finding):
        if finding["rule"] in self.rules:
            return True
        if not finding["subjects"]:
            return False
        subject = str(finding["subjects"][0]).lower().strip(".")
        try:
            ip = ipaddress.ip_address(subject)
            return any(ip.version == n.version and ip in n for n in self.nets)
        except ValueError:
            return any(subject == d or subject.endswith("." + d) for d in self.domains)


class AlertManager:
    def __init__(self, min_level, cooldown_seconds, allowlist, channels, log=print):
        self.min_rank = LEVEL_RANK[min_level]
        self.cooldown = cooldown_seconds
        self.allow = allowlist
        self.channels = channels
        self.last = {}                          # finding key -> when it last alerted
        self.forget_after = cooldown_seconds    # Engine raises this to cooldown + window
        self.log = log

    def process(self, findings, now, recheck=None):
        """Send the findings that are new, or whose cooldown expired AND that are seen again in traffic newer
        than their last alert (recheck(since) -> keys found in packets after `since`). Without that second
        condition a finished scan still inside the analysis window would alert again when the cooldown ends.
        Returns the alerts sent."""
        self.last = {k: t for k, t in self.last.items() if now - t < self.forget_after}
        alerts = []
        for f in findings:
            if LEVEL_RANK[f["level"]] < self.min_rank or self.allow.suppresses(f):
                continue
            since = self.last.get(f["key"])
            if since is not None and (now - since < self.cooldown
                                      or (recheck is not None and f["key"] not in recheck(since))):
                continue
            self.last[f["key"]] = now
            alerts.append({"time": now, "when": datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S"),
                           "level": f["level"], "rule": f["rule"], "key": list(f["key"]),
                           "subjects": f["subjects"], "text": f["text"]})
        if alerts:
            self.send(alerts)
        return alerts

    def send(self, alerts):
        for ch in self.channels:
            try:
                ch.send(alerts)
            except Exception as e:              # one broken channel must not stop the others or the capture
                self.log(f"  ! {type(ch).__name__} failed: {type(e).__name__}: {e}")


class ConsoleChannel:
    def send(self, alerts):
        for a in alerts:
            print(f"[{a['when']}] {a['level']:<5} {a['rule']}: {a['text']}", flush=True)


class JsonlChannel:
    """alerts.jsonl: the dashboard's Alerts tab reads it. Contains IP addresses and names: keep it private."""

    def __init__(self, path):
        self.path = path

    def send(self, alerts):
        with open(self.path, "a", encoding="utf-8") as f:
            for a in alerts:
                f.write(json.dumps(a) + "\n")


def summarize(alerts, limit):
    title = (f"Network alert: {alerts[0]['rule'].replace('_', ' ')}" if len(alerts) == 1
             else f"{len(alerts)} new network alerts")
    body = "\n".join(f"[{a['level']}] {a['text']}" for a in alerts)
    return title, (body if len(body) <= limit else body[:limit - 1] + "…")


_TOAST_PS = r"""
$ErrorActionPreference = 'Stop'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$t = [Security.SecurityElement]::Escape($env:NA_TITLE)
$b = [Security.SecurityElement]::Escape($env:NA_BODY)
$x = New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>")
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))
"""


SECURITY_RULES = {"port_scan", "lan_sweep", "arp_conflict", "blocklist", "new_device", "new_beacon", "dns_tunnel",
                  "large_upload", "inbound_flood", "ml_alert", "test"}


class ToastChannel:
    """Windows notification through built-in PowerShell (so Windows shows "Windows PowerShell" as the sender).
    The text comes from the network (domain names), so it is passed in environment variables and XML-escaped,
    never pasted into the script. By default only security alerts pop up: everyday failed connections (a
    background app that cannot reach its server) are logged and shown in the dashboard, not pushed to you."""

    def __init__(self, rules="security"):
        self.rules = rules

    def send(self, alerts):
        if self.rules == "security":
            alerts = [a for a in alerts if a["rule"] in SECURITY_RULES]
            if not alerts:
                return
        title, body = summarize(alerts, 250)
        env = dict(os.environ, NA_TITLE=title, NA_BODY=body)
        subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command", _TOAST_PS], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def webhook_payload(url, alerts, mask_private=True):
    """JSON body for Discord, Slack, or anything else that accepts {"text": ...}."""
    title, body = summarize(alerts, 1800)
    text = f"{title}\n{body}"
    if mask_private:
        import explain
        text = explain.sanitize(text)
    if "discord.com/api/webhooks" in url or "discordapp.com/api/webhooks" in url:
        return {"content": text, "allowed_mentions": {"parse": []}}     # names from the network can't ping anyone
    if "hooks.slack.com" in url:
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")   # no <!channel> tricks
        return {"text": text}
    return {"text": text, "alerts": alerts}


class WebhookChannel:
    """Sends alert text (IPs, domain names) to an outside service. Private LAN addresses are masked by default."""

    def __init__(self, url, mask_private=True):
        self.url, self.mask_private = url, mask_private

    def send(self, alerts):
        body = json.dumps(webhook_payload(self.url, alerts, self.mask_private)).encode()
        req = urllib.request.Request(self.url, body, {"Content-Type": "application/json", "User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=10):
            pass


def build_channels(acfg):
    channels = []
    if acfg["console"]:
        channels.append(ConsoleChannel())
    if acfg["log"]:
        channels.append(JsonlChannel(acfg["log"]))
    if acfg["toast"] and sys.platform == "win32":
        channels.append(ToastChannel(acfg["toast_rules"]))
    if acfg["webhook_url"]:
        channels.append(WebhookChannel(acfg["webhook_url"], acfg["webhook_mask_private"]))
    return channels


# --------------------------------------------------------------------------
# Devices on the LAN: remembered between runs, new ones alert
# --------------------------------------------------------------------------
class DeviceTracker:
    """Remembers every device (MAC) seen on the LAN in a JSON file and reports the ones it has never seen.
    With no file yet, it first learns quietly for `learn_seconds`, so the first run does not alert on every
    device you already own. Learning time is saved and added up across runs: a monitor stopped after 25 s
    (seen live) must not leave a half-learned list that then reports every other device as new.
    path "" = remember nothing between runs (used for replays and tests)."""
    SAVE_EVERY = 600                            # seconds between saves when only last-seen times changed
    NAME_WAIT = 90                              # seconds a new device without a name gets to announce one

    def __init__(self, path, learn_seconds, log=print, own_ips=()):
        self.path, self.learn_seconds, self.log = path, learn_seconds, log
        self.own_ips = set(own_ips)             # this PC's addresses: its own adapters are never "new devices"
        self.known = {}
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.known = json.load(f)
        meta = self.known.pop("_meta", None)
        # files from before learning time was saved: a non-empty list counts as fully learned
        self.learned = (meta or {}).get("learned_seconds", learn_seconds if (self.known and meta is None) else 0)
        self.learning = self.learned < learn_seconds
        self.prev = None
        self.saved_at = None
        self.pending = {}                       # new MACs waiting NAME_WAIT seconds for a name -> since when

    def same_device(self, mac, names):
        """A known device (another MAC) that announced one of these names: a phone that changed its private
        address keeps its name, so this is the same phone, not a new one."""
        wanted = {n.lower() for n in names}
        for other, e in self.known.items():
            if other != mac and wanted & {n.lower() for n in e.get("names", [])}:
                return other
        return None

    def update(self, df, now):
        if self.prev is None and self.learning:
            left = (self.learn_seconds - self.learned) / 60
            self.log(f"Learning the devices on your network for {left:.0f} more min (no new-device alerts "
                     "until then).")
        found, changed = [], False
        for mac, d in lan.lan_devices(df).items():
            ips = sorted(d["ips"])
            entry = self.known.get(mac)
            names, kind = d.get("names", []), d.get("kind", "")
            if entry is None:
                mine = bool(self.own_ips & set(ips))
                entry = self.known[mac] = {"first_seen": d["first"], "last_seen": d["last"], "ips": ips,
                                           "vendor": lan.vendor(mac), "name": "this PC" if mine else "",
                                           "names": names, "kind": kind}
                changed = True
                if not self.learning and not mine:
                    self.pending[mac] = now             # decided below: a name may reveal a known device
            else:
                entry["last_seen"] = max(entry["last_seen"], d["last"])
                new_ips = [ip for ip in ips if ip not in entry["ips"]]
                if new_ips:
                    entry["ips"] = (entry["ips"] + new_ips)[-10:]
                    changed = True
                new_names = [n for n in names if n not in entry.get("names", [])]
                if new_names or (kind and not entry.get("kind")):
                    entry["names"] = (entry.get("names", []) + new_names)[-6:]
                    entry["kind"] = entry.get("kind") or kind
                    changed = True
        for mac, since in list(self.pending.items()):
            entry = self.known[mac]
            twin = self.same_device(mac, entry.get("names", []))
            if twin:                                    # same name as a known device: it changed its address
                entry["same_as"] = twin
                entry["name"] = entry["name"] or self.known[twin].get("name", "")
                self.log(f"{mac} is {twin} ({entry['names'][0]}) with a new private address: not a new device.")
                del self.pending[mac]
                changed = True
            elif entry.get("names") or now - since >= self.NAME_WAIT:
                found.append(self._finding(mac, entry))
                del self.pending[mac]
        if self.learning:
            if self.prev is not None:
                self.learned += now - self.prev
            if self.learned >= self.learn_seconds:
                self.learning = False
                self.log(f"Learned {len(self.known)} device(s); from now on a device not seen before raises "
                         "an alert.")
                changed = True
            else:
                changed = True                  # keep the learning progress on disk (every check)
        self.prev = now
        if changed or (self.saved_at is not None and now - self.saved_at >= self.SAVE_EVERY):
            self.save(now)
        return found

    def _finding(self, mac, e):
        where = ", ".join(e["ips"][:3]) or "no IP seen yet"
        extra = (" It uses a randomized (private) address, typical of phones and laptops." if lan.randomized(mac)
                 else "")
        label = ", ".join(x for x in (e["vendor"], e.get("kind", "")) if x)
        who = f"{mac} ({label})" if label else mac
        if e.get("names"):
            who = f"'{e['names'][0]}', {who}"
        return report.finding("WARN", "new_device", (mac,), [mac] + e["ips"],
                              f"New device on your network: {who} at {where}. If you do not recognise it, check "
                              f"your router's list of connected devices; to name it, edit "
                              f"{self.path or 'devices.json'}." + extra)

    def save(self, now):
        self.saved_at = now
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({**self.known, "_meta": {"learned_seconds": round(self.learned, 1),
                                               "learn_seconds": self.learn_seconds}}, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)               # never leaves a half-written file


def print_devices(path):
    if not path or not os.path.exists(path):
        print(f"No device list yet ({path or 'none configured'}). Run the monitor first.")
        return
    with open(path, encoding="utf-8") as f:
        known = json.load(f)
    meta = known.pop("_meta", {})
    if meta and meta["learned_seconds"] < meta["learn_seconds"]:
        print(f"Still learning: {meta['learned_seconds'] / 60:.0f} of {meta['learn_seconds'] / 60:.0f} min done.\n")
    print(f"{'MAC':<18} {'NAME':<22} {'KIND / VENDOR':<26} {'LAST SEEN':<17} IPs")
    for mac, e in sorted(known.items(), key=lambda kv: -kv[1]["last_seen"]):
        seen = datetime.fromtimestamp(e["last_seen"]).strftime("%Y-%m-%d %H:%M")
        name = e.get("name") or ", ".join(e.get("names", [])[:2])
        if e.get("same_as"):
            name = f"{name} (= {e['same_as'][-8:]})"
        print(f"{mac:<18} {name[:22]:<22} {(e.get('kind') or e.get('vendor', ''))[:26]:<26} {seen:<17} "
              f"{', '.join(e['ips'][-3:])}")
    print(f"\n{len(known)} device(s). Give one a name by editing \"name\" in {path}.")


# --------------------------------------------------------------------------
# The engine: buffer -> periodic analysis -> alerts
# --------------------------------------------------------------------------
class Engine:
    def __init__(self, cfg, buffer, alerts, ml=None, verbose=False, devices=None, responder=None,
                 local_ips=(), beacons=None, uploads=None, quality=None):
        a = cfg["analysis"]
        self.interval, self.window = float(a["interval"]), float(a["window"])
        self.buffer, self.alerts, self.ml, self.verbose = buffer, alerts, ml, verbose
        self.devices = devices
        self.ring = None                        # recent raw packets for evidence.pcap (pcapfile.PacketRing)
        self.beacons = beacons                  # (beacon.Tracker, beacon.Memory) or None
        self.uploads = uploads                  # uploads.Memory or None
        self.quality = quality                  # quality.Store or None (one row per 5 minutes)
        self.quality_since = None
        self.responder, self.local_ips = responder, set(local_ips)
        alerts.forget_after = alerts.cooldown + self.window    # by then nothing alerted on is still in the window
        self.next_tick = None
        self.ticks = self.sent = 0

    def maybe_tick(self, now):
        if self.next_tick is None:
            self.next_tick = now + self.interval
        elif now >= self.next_tick:
            self.tick(now)
            self.next_tick = now + self.interval

    def tick(self, now):
        rows = self.buffer.window(now - self.window, now)
        self.ticks += 1
        if not rows:
            return []
        cache = {}

        def recheck(since):                     # findings in the packets captured after an earlier alert
            if since not in cache:
                newer = [r for r in rows if float(r["epoch"]) > since]
                cache[since] = {f["key"] for f in detect(to_frame(newer, now), self.ml)} if newer else set()
            return cache[since]

        df = to_frame(rows, now)
        found = detect(df, self.ml)
        if self.devices is not None:
            found += self.devices.update(df, now)
        if self.beacons is not None:            # check-ins are remembered across checks (slow beacons too)
            tracker, memory = self.beacons
            tracker.ingest(beacon.packets_from_rows(rows))
            found += memory.check(tracker.beacons(), now)
        if self.uploads is not None:
            found += self.uploads.check(df, now)
        sent = self.alerts.process(found, now, recheck)
        self.record_quality(rows, now)
        self.sent += len(sent)
        if self.responder is not None:
            self.respond(sent, rows, now)
        if self.verbose:
            print(f"  [{datetime.fromtimestamp(now):%H:%M:%S}] checked {len(rows):,} packets from the last "
                  f"{self.window:.0f} s: {len(sent)} new alert(s)", flush=True)
        return sent

    def record_quality(self, rows, now):
        import quality
        if self.quality is None:
            return
        if self.quality_since is None:
            self.quality_since = now
            return
        if now - self.quality_since < quality.SLICE_SECONDS:
            return
        part = [r for r in rows if float(r["epoch"]) > self.quality_since]
        try:                                    # a measurement problem must never stop the monitoring
            self.quality.add(quality.measure(to_frame(part, now, settle=0)), "live")
        except Exception as e:
            print(f"  (quality history: {type(e).__name__}: {e})", flush=True)
        self.quality_since = now

    def respond(self, sent, rows, now):
        """Run the response playbook for new alerts and send what was done (or recommended) to the same channels."""
        self.responder.expire()
        servers = respond.dns_servers(rows)
        out = []
        for a in sent:
            try:
                msg = self.responder.handle(a, rows, self.local_ips, servers, ring=self.ring)
            except Exception as e:                      # a failed response must never stop the monitoring
                msg = f"Response to {a['rule']} failed: {type(e).__name__}: {e}"
            if msg:
                out.append({"time": now, "when": a["when"], "level": "INFO", "rule": "response",
                            "key": ["response"] + list(a["key"]), "subjects": a["subjects"], "text": msg})
        if out:
            self.alerts.send(out)


def make_engine(cfg, verbose=False):
    a = cfg["alerts"]
    allow = Allowlist(**cfg["allowlist"])
    manager = AlertManager(a["min_level"], float(a["cooldown_minutes"]) * 60, allow, build_channels(a))
    ml = None
    if cfg["analysis"]["ml"]:
        ml = MLDetector(cfg["analysis"]["ml_model"], cfg["analysis"]["ml_min_confidence"])
    buffer = PacketBuffer(cfg["analysis"]["max_packets"])
    d = cfg["devices"]
    local_ips = analyzer.get_local_ips() if d["file"] else set()     # replays: not this PC's traffic
    devices = DeviceTracker(d["file"], float(d["learn_minutes"]) * 60, own_ips=local_ips)
    r = cfg["response"]
    responder = None
    if r["mode"] != "off":
        gateway, interface = respond.lan_context()
        responder = respond.Responder(
            mode=r["mode"], minutes=float(r["minutes"]), devices=devices.known, gateway=gateway,
            interface=interface, lookup_owner=r["lookup_owner"],
            protected=list(local_ips) + list(cfg["allowlist"]["hosts"]) + list(r["never_block"]))
    b = cfg["beacons"]
    beacons = (beacon.Tracker(), beacon.Memory(b["file"], float(b["learn_minutes"]) * 60))
    u = cfg["uploads"]
    upl = uploads.Memory(u["file"], float(u["learn_minutes"]) * 60, min_mb=float(u["min_mb"]))
    q = None
    if cfg["quality"]["file"]:
        import quality
        q = quality.Store(cfg["quality"]["file"])
    engine = Engine(cfg, buffer, manager, ml, verbose, devices, responder, local_ips, beacons, upl, q)
    if responder is not None and float(r.get("pcap_megabytes", 0)) > 0:
        import pcapfile
        engine.ring = pcapfile.PacketRing(int(float(r["pcap_megabytes"]) * 2**20))
    return engine


def replay_csv(path, engine):
    """Feed an analyzer CSV through the engine using the packets' own timestamps."""
    last = None
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            try:
                epoch = float(row["epoch"])
            except (KeyError, TypeError, ValueError):
                continue                        # half-written or pre-v2 row
            row = {k: (row.get(k) or "") for k in analyzer.FIELDS}
            engine.buffer.writerow(row)
            engine.maybe_tick(epoch)
            last = epoch
    if last is not None:
        engine.tick(last + SETTLE_SECONDS + 1)  # judge the tail of the capture too


def start_name_queries(every_minutes):
    """Ask the LAN 'who offers services?' (one standard mDNS query) now and every N minutes, so devices that
    answer with their names (TVs, printers, Apple devices) get named. 0 = never ask, only listen."""
    if not every_minutes:
        return

    def loop():
        while True:
            lan.ask_names()
            time.sleep(every_minutes * 60)
    threading.Thread(target=loop, name="ask-names", daemon=True).start()


def start_intel_updates(check_every=3600):
    """Keep the blocklists fresh in the background: download when missing or older than a day."""
    def loop():
        while True:
            try:
                if intel.needs_update():
                    print("Updating blocklists...", flush=True)
                    intel.update(log=lambda m: print(m, flush=True))
            except Exception as e:                     # no internet right now: try again later
                print(f"  ! blocklist update failed: {type(e).__name__}: {e}", flush=True)
            time.sleep(check_every)
    threading.Thread(target=loop, name="intel-update", daemon=True).start()


def should_stop(stop_file=None, heartbeat_file=None, idle_stop=0, parent_pid=None, now=None):
    """Why the monitor should stop now, or '' to keep going."""
    now = now or time.time()
    if stop_file and os.path.exists(stop_file):
        return "Stop requested (stop file): shutting down."
    if parent_pid:
        import psutil
        if not psutil.pid_exists(parent_pid):
            return "The dashboard was closed: shutting down."
    if heartbeat_file and idle_stop and os.path.exists(heartbeat_file) \
            and now - os.path.getmtime(heartbeat_file) > idle_stop:
        return f"The dashboard page has not been open for {idle_stop:.0f} s: shutting down."
    return ""


def run_capture(cfg, engine, pcap=None, stop_file=None, heartbeat_file=None, idle_stop=0, parent_pid=None):
    """Live capture (or a .pcap replay) through analyzer.Analyzer, writing rotating CSVs."""
    from scapy.all import AsyncSniffer, sniff
    c = cfg["capture"]
    store = RotatingCsv(c["out_dir"], float(c["rotate_minutes"]) * 60, float(c["rotate_mb"]) * 1e6, c["keep_files"])
    sink = Tee(store, engine.buffer)
    pm = None
    if not pcap:
        import procs
        pm = procs.start_if_possible()
    an = analyzer.Analyzer(analyzer.get_local_ips(), sink, quiet=True, out=sink, procs=pm)
    errors, last = 0, None

    ring = engine.ring

    def handle(pkt):
        nonlocal errors, last
        try:
            an.handle(pkt)
            if ring is not None:                # the raw bytes, for evidence.pcap
                r = an.last_row
                ring.append(float(pkt.time), r["src"], r["dst"], getattr(pkt, "original", None) or bytes(pkt))
        except Exception:                       # one malformed packet must not stop a long capture
            errors += 1
        if pcap:
            last = float(pkt.time)
            engine.maybe_tick(last)

    try:
        if pcap:
            sniff(offline=pcap, prn=handle, store=False)
            if last is not None:
                engine.tick(last + SETTLE_SECONDS + 1)    # judge the tail of the capture too
            return an.packets, errors
        iface = analyzer.resolve_interface(c["iface"]) if c["iface"] != "" else None
        kwargs = {"prn": handle, "store": False}
        if iface:
            kwargs["iface"] = iface
        sniffer = AsyncSniffer(**kwargs)
        sniffer.start()
        print(f"Monitoring {iface or analyzer.conf.iface}. Writing {c['out_dir']}{os.sep}live-*.csv. "
              f"Ctrl+C to stop.\n", flush=True)
        if stop_file and os.path.exists(stop_file):
            os.remove(stop_file)                  # left over from an earlier run
        while True:
            time.sleep(1)
            why = should_stop(stop_file, heartbeat_file, idle_stop, parent_pid)
            if why:
                print(why, flush=True)
                break
            if sniffer.thread is not None and not sniffer.thread.is_alive():
                raise RuntimeError("capture stopped unexpectedly (is Npcap installed and is this an "
                                   "Administrator terminal?)")
            engine.maybe_tick(time.time())
    except KeyboardInterrupt:
        pass
    finally:
        if pm:
            pm.stop()
        if engine.responder is not None and cfg["response"]["remove_on_exit"] and engine.responder.active():
            engine.responder.undo("all")
            print("Removed the monitor's firewall blocks and ARP pins (remove_on_exit).", flush=True)
        if not pcap:
            try:
                sniffer.stop()
            except Exception:
                pass
        store.close()
    return an.packets, errors


def main():
    ap = argparse.ArgumentParser(description="Live network monitor with alerts")
    ap.add_argument("--config", help="TOML settings file (see monitor.example.toml)")
    ap.add_argument("--iface", help="interface number or name (see analyzer.py --list-ifaces)")
    ap.add_argument("--csv", help="replay a saved analyzer CSV instead of capturing")
    ap.add_argument("--pcap", help="replay a saved .pcap/.pcapng instead of capturing")
    ap.add_argument("--ml", action="store_true", help="also alert on high-reliability ML detections")
    ap.add_argument("--no-toast", action="store_true", help="no Windows notifications")
    ap.add_argument("--test-alert", action="store_true", help="send a test alert to every channel and exit")
    ap.add_argument("-v", "--verbose", action="store_true", help="print a line after every analysis")
    ap.add_argument("--devices", action="store_true", help="list the devices the monitor knows and exit")
    ap.add_argument("--stop-file", help="stop cleanly when this file appears (used by the dashboard)")
    ap.add_argument("--heartbeat-file", help="stop when this file is not touched for --idle-stop seconds")
    ap.add_argument("--idle-stop", type=float, default=0, help="see --heartbeat-file")
    ap.add_argument("--parent-pid", type=int, help="stop when this process (the dashboard) has exited")
    args = ap.parse_args()

    if args.config and not os.path.exists(args.config):
        sys.exit(f"Config file '{args.config}' not found. Create it from the template:\n"
                 f"    copy monitor.example.toml {args.config}\n"
                 "or leave out --config to use the defaults.")
    try:
        cfg = load_config(args.config)
        if cfg["intel"]["safebrowsing_key"] and not os.environ.get("GOOGLE_SAFE_BROWSING_KEY"):
            os.environ["GOOGLE_SAFE_BROWSING_KEY"] = cfg["intel"]["safebrowsing_key"]   # read by safebrowsing.py
    except (ValueError, tomllib.TOMLDecodeError) as e:
        sys.exit(f"Problem in the config file: {e}")
    if args.iface:
        cfg["capture"]["iface"] = args.iface
    if args.ml:
        cfg["analysis"]["ml"] = True
    if args.no_toast or args.csv or args.pcap:
        cfg["alerts"]["toast"] = False          # replays shouldn't pop up a notification per old alert
    if args.csv or args.pcap:
        cfg["alerts"]["log"] = ""               # ...or mix old alerts into the live alert log
        cfg["beacons"]["file"] = ""
        cfg["uploads"]["file"] = ""
        cfg["quality"]["file"] = ""             # ...or old periods into the live quality history
        cfg["devices"]["file"] = ""             # ...or add old devices to the live device list
        cfg["response"]["mode"] = "off"         # ...or block anything because of old traffic

    if args.devices:
        print_devices(cfg["devices"]["file"])
        return
    if args.test_alert:
        channels = build_channels(cfg["alerts"])
        AlertManager("INFO", 0, Allowlist(), channels).send([{
            "time": time.time(), "when": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "level": "INFO",
            "rule": "test", "key": ["test"], "subjects": [],
            "text": "Test alert from the network monitor. If you can read this, this channel works."}])
        print(f"Sent a test alert to: {', '.join(type(c).__name__ for c in channels) or 'no channels'}")
        return

    engine = make_engine(cfg, args.verbose)
    a = cfg["analysis"]
    print(f"Every {a['interval']} s, checking the last {a['window']} s of traffic"
          f"{' (rules + ML)' if engine.ml else ' (rules)'}; alerts at {cfg['alerts']['min_level']} or above, "
          f"repeats muted for {cfg['alerts']['cooldown_minutes']} min.", flush=True)
    if args.csv:
        replay_csv(args.csv, engine)
        errors = 0
    else:
        if not args.pcap:
            start_name_queries(float(cfg["devices"]["ask_names_minutes"]))
        if cfg["intel"]["auto_update"] and not args.pcap:
            start_intel_updates()
        _, errors = run_capture(cfg, engine, pcap=args.pcap, stop_file=args.stop_file,
                                heartbeat_file=args.heartbeat_file, idle_stop=args.idle_stop,
                                parent_pid=args.parent_pid)
    print(f"\nDone: {engine.ticks} analyses, {engine.sent} alert(s) sent"
          f"{f', {errors} packet(s) could not be parsed' if errors else ''}"
          f"{f', {engine.buffer.dropped:,} packets beyond max_packets were not analysed' if engine.buffer.dropped else ''}.")


if __name__ == "__main__":
    main()
