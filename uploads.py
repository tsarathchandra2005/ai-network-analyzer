"""
Large uploads: a program sending far more data out to the internet than it ever has (data theft).

Stealing data means uploading it. Ransomware gangs copy files out before encrypting; spyware sends documents and
screenshots. Each looks like one program sending tens or hundreds of megabytes to one destination while
receiving little back.

  report (whole capture)  INFO for any program that sent >= UPLOAD_MB to one internet destination and got at
                          most a third of that back. Cloud backup and video uploads do this too.
  live monitor            learns how much each program normally uploads in a check window (Memory, uploads.json)
                          and alerts (WARN large_upload) when one sends >= max(UPLOAD_MB, 3 x its usual most).
                          A program never seen uploading counts as usual most 0. Big windows do not raise the
                          learned value, so a repeat is alerted again; allowlist the destination if it is yours.
"""
import json
import os

import pandas as pd

UPLOAD_MB = 50           # in one 5-minute window ~1.3 Mbit/s sustained: far above browsing, chat or sync
RATIO = 3                # sent at least 3x what came back (a video call sends and receives about equally)
GROWTH = 3               # live: alert above 3x the program's learned usual most
MB = 1024 * 1024


def totals(df):
    """[{process, destination, ips, sent, received}] per program and internet destination, biggest upload first."""
    if df is None or df.empty or "scope" not in df:
        return []
    pub = df[(df["scope"] == "public") & df["dir"].isin(["OUT", "IN"])].copy()
    if pub.empty:
        return []
    pub["peer"] = pub["dst"].where(pub["dir"] == "OUT", pub["src"])
    if "process" not in pub:
        pub["process"] = ""
    pub["process"] = pub["process"].fillna("").astype(str)
    # name each peer by the SNI its connections announced (one name per IP)
    names = {}
    for peer, info in pub.loc[pub["info"].astype(str).str.contains("SNI=", regex=False), ["peer", "info"]].values:
        names.setdefault(peer, str(info).split("SNI=")[1].split()[0])
    pub["destination"] = pub["peer"].map(lambda p: names.get(p, p))
    # incoming packets carry no program when the capture missed it: take the program of the same peer
    owner = pub[pub["process"] != ""].groupby("peer")["process"].agg(lambda s: s.value_counts().index[0])
    pub.loc[pub["process"] == "", "process"] = pub.loc[pub["process"] == "", "peer"].map(owner).astype(object).fillna("")
    pay = pub["payload"].fillna(0).astype(float)
    pub["sent"] = pay.where(pub["dir"] == "OUT", 0)
    pub["received"] = pay.where(pub["dir"] == "IN", 0)
    g = pub.groupby(["process", "destination"]).agg(sent=("sent", "sum"), received=("received", "sum"),
                                                    ips=("peer", lambda s: sorted(set(s))))
    # At high speed the capture misses packets (Scapy keeps up with a few thousand a second), so the payload
    # sum falls short. TCP sequence numbers count every byte sent, caught or not: use them when bigger.
    for col, d in (("sent", "OUT"), ("received", "IN")):
        by_seq = seq_bytes(pub[pub["dir"] == d])
        if not by_seq.empty:
            g[col] = pd.concat([g[col], by_seq.reindex(g.index).fillna(0)], axis=1).max(axis=1)
    out = [{"process": p, "destination": d, "ips": r.ips, "sent": int(r.sent), "received": int(r.received)}
           for (p, d), r in g.iterrows()]
    return sorted(out, key=lambda x: -x["sent"])


def seq_bytes(rows):
    """Bytes per (process, destination) from TCP sequence numbers: per connection the highest sequence number
    reached (plus that packet's payload) minus the lowest, allowing for the 32-bit wrap."""
    if "seq" not in rows or rows.empty:
        return pd.Series(dtype=float)
    t = rows[rows["seq"].notna() & rows["sport"].notna()]
    if t.empty:
        return pd.Series(dtype=float)
    t = t.assign(seq=t["seq"].astype("int64"), payload=t["payload"].fillna(0).astype("int64"))
    out = {}
    for (proc, dest, *_), c in t.groupby(["process", "destination", "src", "sport", "dst", "dport"]):
        rel = (c["seq"] - c["seq"].iloc[0]) % 2**32
        rel = rel.where(rel < 2**31, rel - 2**32)          # a little before the first packet (reordering)
        span = (rel + c["payload"]).max() - rel.min()
        out[(proc, dest)] = out.get((proc, dest), 0) + max(0, int(span))
    return pd.Series(out, dtype=float)


def upload_heavy(t, min_bytes):
    return t["sent"] >= min_bytes and t["sent"] >= RATIO * t["received"]


def find(df, min_mb=UPLOAD_MB):
    """Whole-capture check: the upload-heavy (program, destination) pairs above min_mb."""
    return [t for t in totals(df) if upload_heavy(t, min_mb * MB)]


def describe(t, usual=None):
    who = t["process"] or "an unknown program"
    s = (f"{who} uploaded {t['sent'] / MB:.0f} MB to {t['destination']} and received only "
         f"{t['received'] / MB:.1f} MB back")
    if usual:
        s += f" (its usual most was {usual / MB:.1f} MB)"
    elif usual is not None:
        s += " (it had not uploaded this much before)"
    return s + "."


class Memory:
    """Per program, the most it uploaded to one destination in a check window. Learns quietly for learn_seconds
    (saved across runs like beacon.Memory), then alerts on uploads far above that. path "" = no file."""

    def __init__(self, path, learn_seconds, log=print, min_mb=UPLOAD_MB):
        self.path, self.learn_seconds, self.log, self.min_bytes = path, learn_seconds, log, min_mb * MB
        self.usual = {}
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.usual = json.load(f)
        meta = self.usual.pop("_meta", None) or {}
        self.learned = meta.get("learned_seconds", 0)
        self.learning = self.learned < learn_seconds
        self.prev = None

    def limit(self, process):
        return max(self.min_bytes, GROWTH * self.usual.get(process, 0))

    def check(self, df, now):
        import report
        if self.prev is None and self.learning:
            self.log(f"Learning this PC's usual uploads for {(self.learn_seconds - self.learned) / 60:.0f} more min "
                     "(no large-upload alerts until then).")
        found, changed = [], False
        for t in totals(df):
            p, sent = t["process"], t["sent"]
            if not self.learning and upload_heavy(t, self.limit(p)):
                usual = self.usual.get(p, 0)
                found.append(report.finding(
                    "WARN", "large_upload", (p, t["destination"]), [t["destination"], p] + t["ips"],
                    f"Large upload: {describe(t, usual)} Data theft looks like this (ransomware copies files out "
                    "before encrypting them). If it is your backup, cloud sync or a file you are sending, add "
                    f"{t['destination']} to the allowlist; if you do not recognise it, disconnect and check the "
                    "program."))
            # learn: anything while learning; afterwards only programs already known, and only below the alert
            # limit. A program first seen later must not teach itself its own normal: the detection lab caught an
            # 80 MB theft whose first 40 MB window had been learned as "usual", hiding the rest.
            elif sent > self.usual.get(p, 0) and (self.learning or (p in self.usual and sent < self.limit(p))):
                self.usual[p] = sent
                changed = True
        if self.learning:
            if self.prev is not None:
                self.learned += now - self.prev
            if self.learned >= self.learn_seconds:
                self.learning = False
                self.log(f"Learned the usual uploads of {len(self.usual)} program(s); a far bigger one now raises "
                         "an alert.")
            changed = True
        self.prev = now
        if changed and self.path:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({**self.usual, "_meta": {"learned_seconds": round(self.learned, 1)}}, f, indent=1,
                          sort_keys=True)
            os.replace(tmp, self.path)
        return found
