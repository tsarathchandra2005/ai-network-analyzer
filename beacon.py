"""
Beaconing: a program on this PC contacting the same destination on a regular timer.

Malware "checks in" with its command-and-control server every N seconds, so a steady rhythm is a classic sign
of infection. But chat apps, sync tools, telemetry and keep-alives do it too, so a rhythm alone is not an
alarm. This module scores rhythms the way RITA (an open-source beacon hunter) does, simplified:

  interval regularity  how tightly the gaps between check-ins cluster around their median (interquartile
                       range / median): a timer gives ~0, a person browsing gives a lot
  size regularity      whether each check-in sends about the same number of bytes
  consistency          whether it keeps happening without long gaps

score = 0.5 x interval + 0.25 x size + 0.25 x consistency, from 0 to 1; 0.8 or more counts as a beacon.

A "check-in" is a burst of data this PC sends to one destination (remote IP and port), from the same program:
packets with data closer together than BURST_GAP seconds form one burst. Pure ACKs carry no data and are
ignored, so a download is not mistaken for a rhythm; one long upload is a single burst, not a rhythm.

The live monitor keeps check-in times across its checks (up to HISTORY seconds), so slow beacons (every few
minutes) are found too, and it remembers known beacons in beacons.json: after a learning period it alerts
only on a NEW program -> destination rhythm. That is what newly installed malware looks like; your usual apps'
heartbeats are learned once and left alone.

Limits: a beacon that changes destination IP each time (behind a big CDN) is split into several weaker ones;
random jitter added on purpose by advanced malware lowers the score; captures shorter than a few intervals
cannot show a rhythm.
"""
import json
import os
from collections import defaultdict, deque

import numpy as np

BURST_GAP = 1.0         # seconds: data packets closer than this belong to one check-in
MIN_EVENTS = 6          # at least this many check-ins...
MIN_INTERVAL = 1.0      # ...at least this far apart (median seconds): faster is streaming, not a timer...
MIN_SPAN = 60.0         # ...lasting at least this long: retries (seen live: 6 NetBIOS retries 1.5 s apart) stop
BEACON_SCORE = 0.8      # score that counts as a beacon
HISTORY = 3600.0        # the live monitor remembers check-ins this long
MAX_EVENTS = 400        # per destination
# DNS lookups go to your DNS server, whoever the program wants to reach: a program resolving names on a timer is
# not a check-in with the resolver (the detection lab found NVIDIA Overlay flagged for exactly this). C2 hidden in
# DNS is the DNS-tunnel check's job (dnstunnel.py).
DNS_PORTS = {53, 853}


def score(times, sizes):
    """Beacon score of check-ins at `times` (seconds) sending `sizes` bytes; None if too few to judge."""
    if len(times) < MIN_EVENTS:
        return None
    t = np.sort(np.asarray(times, dtype=float))
    iv = np.diff(t)
    med = float(np.median(iv))
    if med < MIN_INTERVAL or t[-1] - t[0] < MIN_SPAN:
        return None
    q1, q3 = np.percentile(iv, [25, 75])
    jitter = float((q3 - q1) / med)
    interval_score = max(0.0, 1.0 - jitter)
    s = np.asarray(sizes, dtype=float)
    s1, s3, sm = np.percentile(s, 25), np.percentile(s, 75), float(np.median(s))
    size_score = max(0.0, 1.0 - float((s3 - s1) / max(sm, 1.0)))
    span = float(t[-1] - t[0])
    expected = span / med + 1
    consistency = min(1.0, len(t) / expected) if expected > 0 else 0.0
    total = 0.5 * interval_score + 0.25 * size_score + 0.25 * consistency
    return {"score": round(total, 3), "interval": med, "jitter": round(jitter, 3), "events": len(t),
            "span": span, "bytes_median": sm, "interval_score": round(interval_score, 3),
            "size_score": round(size_score, 3), "consistency": round(consistency, 3)}


class Tracker:
    """Turns this PC's outgoing data packets into check-ins per (program, protocol, remote IP, remote port)."""

    def __init__(self, history=HISTORY):
        self.history = history
        self.pairs = {}                     # key -> {"events": deque[(t, bytes)], "last": t, "open": bytes}
        self.names = {}                     # remote IP -> server name (TLS SNI) seen
        self.last_t = float("-inf")         # newest packet already ingested

    def ingest(self, packets):
        """packets: iterable of (t, process, proto, remote_ip, remote_port, payload_bytes, sni) for packets this
        PC SENT, in time order. Packets not newer than what was already seen are skipped."""
        for t, process, proto, ip, port, payload, sni in packets:
            if sni:
                self.names[ip] = sni
            if t <= self.last_t or payload <= 0:
                continue
            self.last_t = t
            if int(port) in DNS_PORTS:
                continue        # lookups sent to the DNS server: their timer is the program's, not a C2 channel
            key = (process or "", proto, ip, int(port))
            p = self.pairs.get(key)
            if p is None:
                p = self.pairs[key] = {"events": deque(maxlen=MAX_EVENTS), "last": -1e18}
            if t - p["last"] > BURST_GAP:
                p["events"].append([t, payload])            # a new check-in
            else:
                p["events"][-1][1] += payload               # same burst
            p["last"] = t
        self._forget()

    def _forget(self):
        horizon = self.last_t - self.history
        for key in [k for k, p in self.pairs.items() if p["last"] < horizon]:
            del self.pairs[key]
        for p in self.pairs.values():
            while p["events"] and p["events"][0][0] < horizon:
                p["events"].popleft()

    def beacons(self, min_score=BEACON_SCORE):
        """Destinations contacted on a rhythm: list of dicts, strongest first."""
        out = []
        for (process, proto, ip, port), p in self.pairs.items():
            ev = list(p["events"])
            s = score([e[0] for e in ev], [e[1] for e in ev])
            if s and s["score"] >= min_score:
                out.append({"process": process, "proto": proto, "ip": ip, "port": port,
                            "name": self.names.get(ip, ""), "first": ev[0][0], **s})
        return sorted(out, key=lambda b: (-b["score"], b["interval"]))


def _block(ip):
    """'162.159' for 162.159.133.234: the network block a service's servers usually share."""
    parts = str(ip).split(".")
    return ".".join(parts[:2]) if len(parts) == 4 else str(ip)


def packets_from_df(df):
    """This PC's outgoing data packets from a report.load() DataFrame, as Tracker.ingest wants them."""
    d = df[(df["dir"] == "OUT") & df["dport"].notna()].sort_values("t", kind="stable")
    if d.empty:
        return []
    proto = np.where(d["flags"] != "", "tcp", "udp")
    sni = d["info"].str.extract(r"SNI=(\S+)")[0].fillna("")
    proc = d["process"] if "process" in d.columns else [""] * len(d)
    return zip(d["t"], proc, proto, d["dst"], d["dport"].astype(int), d["payload"].fillna(0).astype(int), sni)


def packets_from_rows(rows):
    """The same from the monitor's buffer rows (dicts of strings)."""
    out = []
    for r in rows:
        if r.get("dir") != "OUT" or r.get("dport") in ("", None):
            continue
        info = str(r.get("info", ""))
        sni = info.split("SNI=")[1].split()[0] if "SNI=" in info else ""
        try:
            out.append((float(r["epoch"]), r.get("process", ""), "tcp" if r.get("flags") else "udp", r["dst"],
                        int(float(r["dport"])), int(float(r.get("payload") or 0)), sni))
        except (TypeError, ValueError):
            continue
    out.sort(key=lambda p: p[0])
    return out


def analyze(df, min_score=BEACON_SCORE):
    tr = Tracker(history=float("inf"))
    tr.ingest(packets_from_df(df))
    return tr.beacons(min_score)


def describe(b):
    where = b["name"] or f"{b['ip']}:{b['port']}"
    who = b["process"] or "a program (name not recorded)"
    return (f"{who} -> {where} every {b['interval']:.0f} s ({b['events']} check-ins over {b['span'] / 60:.0f} min, "
            f"about {b['bytes_median']:.0f} bytes each, score {b['score']:.2f})")


# --------------------------------------------------------------------------
# The monitor's memory: known beacons, and alerts for new ones
# --------------------------------------------------------------------------
class Memory:
    """Remembers program -> destination rhythms in a JSON file. With no file yet it learns quietly for
    `learn_seconds`; afterwards a rhythm it has never seen raises an alert once. path "" = no file."""

    def __init__(self, path, learn_seconds, log=print):
        self.path, self.learn_seconds, self.log = path, learn_seconds, log
        self.known = {}
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.known = json.load(f)
        meta = self.known.pop("_meta", None)
        # learning time is saved and added up across runs (stopping early must not end the learning)
        self.learned = (meta or {}).get("learned_seconds", learn_seconds if (self.known and meta is None) else 0)
        self.learning = self.learned < learn_seconds
        self.learn_until = None                 # when learning ended (rhythms that began before are not new)
        self.prev = None
        self.saved_at = None

    @staticmethod
    def key(b):
        return f"{b['process']}|{b['name'] or b['ip']}|{b['port']}"

    def is_known(self, b):
        """Known if seen before, or if the same named program already beat on this port to the same network
        block (services such as Discord move between servers of one block when they reconnect)."""
        if self.key(b) in self.known:
            return True
        return bool(b["process"]) and any(
            e["process"] == b["process"] and e["port"] == b["port"] and _block(e.get("ip", "")) == _block(b["ip"])
            for e in self.known.values())

    def check(self, beacons, now):
        import report
        if self.prev is None:
            if self.learning:
                self.log(f"Learning this PC's regular check-ins for {(self.learn_seconds - self.learned) / 60:.0f} "
                         "more min (no beacon alerts until then).")
            else:
                self.learn_until = now
        found, changed = [], False
        for b in beacons:
            k = self.key(b)
            if k in self.known:
                self.known[k]["last_seen"] = now
                continue
            known_service = self.is_known(b)
            # A slow rhythm (Discord's 41 s heartbeat) needs minutes to show 6 check-ins, so it may only be
            # recognised after learning ended. If its first check-in was during learning, it is not new.
            started_during_learning = self.learning or b.get("first", now) < self.learn_until
            self.known[k] = {"first_seen": now, "last_seen": now, "interval": round(b["interval"], 1),
                             "process": b["process"], "destination": b["name"] or b["ip"], "ip": b["ip"],
                             "port": b["port"]}
            changed = True
            if not self.learning and not known_service and not started_during_learning:
                found.append(report.finding(
                    "WARN", "new_beacon", (b["process"], b["name"] or b["ip"], b["port"]),
                    [b["name"] or b["ip"], b["process"], b["ip"]],
                    f"New regular check-in: {describe(b)}. This program had not contacted this destination on a "
                    "timer before. Chat, sync and update tools do this normally; malware does it to receive "
                    "commands. If you do not recognise the program or the destination, investigate it."))
        if self.learning:
            if self.prev is not None:
                self.learned += now - self.prev
            if self.learned >= self.learn_seconds:
                self.learning = False
                self.learn_until = now
                self.log(f"Learned {len(self.known)} regular check-in(s); a new one now raises an alert.")
                changed = True
            else:
                changed = True                  # keep the learning progress on disk (every check)
        self.prev = now
        if changed and self.path:
            self.saved_at = now
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({**self.known, "_meta": {"learned_seconds": round(self.learned, 1),
                                                   "learn_seconds": self.learn_seconds}}, f, indent=1,
                          sort_keys=True)
            os.replace(tmp, self.path)
        elif changed:
            self.saved_at = now
        return found
