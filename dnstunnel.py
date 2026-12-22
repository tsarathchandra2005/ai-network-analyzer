"""
DNS tunnelling: data hidden inside the names a device looks up.

DNS is let through almost everywhere, so malware uses it as a hidden channel: to send data out, it looks up
names like  mzxw6ytboi2dqnzrgu3tsojs.evil-example.com  where the random-looking part IS the data (base32, hex),
and the attacker's own name server (the one for evil-example.com) receives every lookup. Replies, often TXT
records, carry commands back. Tools: iodine, dnscat2, and many malware families.

What gives it away, per base domain (the part the attacker owns, e.g. evil-example.com):
  - many DIFFERENT names: each lookup carries a new chunk, so names never repeat
  - long, random-looking labels: 30 to 63 characters with high entropy (letters and digits evenly mixed)
  - unusual record types (TXT, NULL) in volume

What looks similar but is not a tunnel, measured on my own captures: video and CDN servers
(rr1---sn-xmjpuxa-cage.googlevideo.com; 42-character hex names at a streaming CDN), antivirus reputation lookups
that encode file hashes in names, and devices announcing themselves on the LAN (mDNS, .local). On my captures
the busiest benign domain had 14 different names and 7 long random ones. An attacker must own the base domain
to receive the data, so names under big shared providers cannot be a tunnel and are skipped; local names too.

Rule: 20+ different long (30+ characters, entropy 3.5+ bits per character) names under one base domain, or
60+ different names under one base domain, within the analysed window.
"""
import math
from collections import Counter, defaultdict

LONG_LABEL = 30          # characters of subdomain text (dots removed) that count as "long"
MIN_ENTROPY = 3.5        # bits per character: random base32/hex/base64 text is 3.7 to 5
LONG_UNIQUE = 20         # tunnel: this many different long, random names under one base domain...
MANY_UNIQUE = 60         # ...or this many different names of any length

LOCAL_SUFFIXES = (".local", ".arpa", ".lan", ".home", ".internal", ".localdomain", ".invalid-local")
# Shared providers: anyone can make names under them, but nobody else can receive lookups of them.
BENIGN_BASES = {
    "googlevideo.com", "gvt1.com", "gvt2.com", "1e100.net", "cloudfront.net", "akamaiedge.net", "akamai.net",
    "akamaihd.net", "edgekey.net", "edgesuite.net", "amazonaws.com", "azureedge.net", "azurefd.net",
    "trafficmanager.net", "windows.net", "fastly.net", "fastlylb.net", "cloudflare.net", "live-video.net",
    "mcafee.com", "mcafee.net", "trellix.com", "sophosxl.net", "spamhaus.org", "surbl.org", "uribl.com",
    "e5.sk", "apple-dns.net", "aaplimg.com", "llnwd.net", "steamcontent.com",
}
TWO_PART_SUFFIXES = {"co", "com", "net", "org", "ac", "gov", "edu", "ne", "or"}   # example.co.uk, example.com.au


def base_domain(name):
    """The part someone registered: www.a.example.co.uk -> example.co.uk (approximate public-suffix rule)."""
    parts = name.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in TWO_PART_SUFFIXES and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def entropy(text):
    """Shannon entropy in bits per character: 'aaaa' -> 0, random base32 -> about 4.5 to 5."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def analyze(df):
    """Per base domain: {base, queries, unique, long_unique, max_len, txt, example, processes, sources}."""
    if df.empty:
        return []
    q = df[(df["proto"] == "DNS") & df["info"].str.startswith("query ") & (df["dport"] == 53)]
    if q.empty:
        return []
    parts = q["info"].str.split()
    stats = defaultdict(lambda: {"queries": 0, "names": set(), "long": set(), "max_len": 0, "txt": 0,
                                 "processes": Counter(), "sources": Counter(), "example": ""})
    for name, qtype, proc, src in zip(parts.str[1], parts.str[2].astype(object).fillna(""), q.get("process", [""] * len(q)),
                                      q["src"]):
        name = str(name).lower().strip(".")
        if not name or "." not in name or name.endswith(LOCAL_SUFFIXES):
            continue
        base = base_domain(name)
        if base in BENIGN_BASES:
            continue
        s = stats[base]
        s["queries"] += 1
        s["names"].add(name)
        sub = name[: -len(base)].rstrip(".").replace(".", "")
        s["max_len"] = max(s["max_len"], len(sub))
        if len(sub) >= LONG_LABEL and entropy(sub) >= MIN_ENTROPY:
            s["long"].add(name)
            if len(name) > len(s["example"]):
                s["example"] = name
        if qtype in ("TXT", "NULL", "ANY"):
            s["txt"] += 1
        if proc:
            s["processes"][proc] += 1
        s["sources"][src] += 1
    out = []
    for base, s in stats.items():
        out.append({"base": base, "queries": s["queries"], "unique": len(s["names"]), "long_unique": len(s["long"]),
                    "max_len": s["max_len"], "txt": s["txt"], "example": s["example"],
                    "processes": [p for p, _ in s["processes"].most_common(3)],
                    "sources": [x for x, _ in s["sources"].most_common(3)]})
    return sorted(out, key=lambda d: (-d["long_unique"], -d["unique"]))


def find(df):
    """Base domains that look like a DNS tunnel."""
    return [d for d in analyze(df) if d["long_unique"] >= LONG_UNIQUE or d["unique"] >= MANY_UNIQUE]


def describe(d):
    who = f" by {', '.join(d['processes'])}" if d["processes"] else ""
    src = f" from {', '.join(d['sources'])}" if d["sources"] else ""
    example = f" (e.g. {d['example'][:80]})" if d["example"] else ""
    txt = f"; {d['txt']} asked for TXT/NULL records, which tunnels use to receive commands" if d["txt"] else ""
    return (f"Possible DNS tunnel to {d['base']}: {d['queries']} lookups of {d['unique']} different names{src}{who}, "
            f"{d['long_unique']} of them long and random-looking{example}{txt}. Data can be hidden in DNS names "
            "to slip past firewalls. On Windows the lookups usually come from the DNS service (svchost.exe), which "
            "hides the real program: check what was running, and block the domain in your router or DNS filter.")
