"""
Threat-intelligence blocklists: is this PC talking to known-malicious addresses?

    python intel.py update                 download the lists into intel/ (also done by the monitor, daily)
    python intel.py status                 what is loaded and how old it is
    python intel.py check capture.csv      check a saved capture against the lists
    python intel.py lookup 1.2.3.4         is one IP or domain listed?

Sources (free, no account; only the lists are downloaded, nothing about you or your traffic is sent):
  Feodo Tracker (abuse.ch)       botnet command-and-control servers (IPs)
  Spamhaus DROP                  IP ranges controlled by criminals ("do not route or peer")
  URLhaus, via malware-filter    sites spreading malware (hostnames)
  OpenPhish community feed       phishing sites (hostnames)
  intel/custom.txt               your own IPs, networks or domains (a domain also covers its subdomains)

What is checked: every remote IP this PC exchanged packets with, every name it looked up in DNS, and every
TLS server name (SNI). A match means "this address is on a list", not proof of infection: lists contain
mistakes and shared hosting. Phishing pages often sit on big shared platforms (docs.google.com and so on), so
those hostnames are never flagged by the public lists.
"""
import ipaddress
import json
import os
import sys
import time
import urllib.request
from collections import defaultdict

DIR = "intel"
USER_AGENT = "netanalyzer-intel/1.0"
MAX_AGE_HOURS = 24          # the monitor refreshes lists older than this
STALE_DAYS = 7              # older than this, results say the lists are out of date

SOURCES = {
    "feodo": {"url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json", "file": "feodo.json",
              "name": "Feodo Tracker", "what": "a botnet command-and-control server"},
    "spamhaus": {"url": "https://www.spamhaus.org/drop/drop_v4.json", "file": "spamhaus_drop.json",
                 "name": "Spamhaus DROP", "what": "an IP range controlled by criminals"},
    "urlhaus": {"url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
                "file": "urlhaus_hosts.txt", "name": "URLhaus", "what": "a site spreading malware"},
    "openphish": {"url": "https://openphish.com/feed.txt", "file": "openphish.txt",
                  "name": "OpenPhish", "what": "a phishing site"},
}
CUSTOM_FILE = "custom.txt"
CUSTOM_TEMPLATE = """# Your own blocklist: one IP, network (CIDR) or domain per line; a domain also matches its subdomains.
# A TLS client fingerprint goes on a line starting with ja4: (for example from a threat report).
# Text after # is a note shown in the alert. Examples:
#   ja4:t13d190900_9dc949149365_97f8aa674fd9   # a known malware toolkit's fingerprint
#   203.0.113.7            # seen in a phishing email
#   198.51.100.0/24
#   bad-example.test       # also matches www.bad-example.test
"""

# Shared platforms where one user's phishing page must not flag everyone's normal use of the platform.
SHARED_HOSTS = {
    "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle", "storage.googleapis.com",
    "firebasestorage.googleapis.com", "forms.office.com", "onedrive.live.com", "1drv.ms",
    "sharepoint.com", "dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com", "github.com",
    "raw.githubusercontent.com", "gist.github.com", "objects.githubusercontent.com", "cdn.discordapp.com",
    "discord.com", "t.me", "telegra.ph", "bit.ly", "tinyurl.com", "ipfs.io", "web.archive.org",
    "pages.dev", "netlify.app", "vercel.app", "github.io", "web.app", "firebaseapp.com", "glitch.me",
    "wixsite.com", "weebly.com", "blogspot.com", "wordpress.com", "notion.site", "canva.com",
    "www.google.com", "google.com", "www.microsoft.com", "login.microsoftonline.com", "amazonaws.com",
    "s3.amazonaws.com", "cloudfront.net", "azureedge.net", "windows.net", "linktr.ee",
}


def _host_of(url):
    url = url.strip()
    if "://" in url:
        url = url.split("://", 1)[1]
    return url.split("/", 1)[0].split(":", 1)[0].lower().strip(".")


# --------------------------------------------------------------------------
# Parsing each source
# --------------------------------------------------------------------------
def _parse(source, text):
    """-> (ips {ip: detail}, nets [(network, detail)], domains {domain: detail})"""
    ips, nets, domains = {}, [], {}
    if source == "feodo":
        for e in json.loads(text):
            detail = f"{e.get('malware') or 'botnet'}, last online {e.get('last_online') or 'unknown'}"
            ips[e["ip_address"]] = detail
    elif source == "spamhaus":
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("{"):
                e = json.loads(line)
                if "cidr" in e:
                    nets.append((ipaddress.ip_network(e["cidr"], strict=False), e.get("sblid", "")))
    elif source == "urlhaus":
        for line in text.splitlines():
            parts = line.split("#", 1)[0].split()
            if len(parts) >= 2:
                domains[parts[1].lower().strip(".")] = ""
    elif source == "openphish":
        for line in text.splitlines():
            host = _host_of(line)
            if host:
                domains[host] = ""
    return ips, nets, domains


def _parse_custom(text):
    ips, nets, domains = {}, [], {}
    for line in text.splitlines():
        entry, _, note = line.partition("#")
        entry, note = entry.strip(), note.strip()
        if not entry:
            continue
        if entry.lower().startswith("ja4:"):
            domains["ja4:" + entry[4:].strip().lower()] = note        # kept with the names, under a prefix
            continue
        try:
            if "/" in entry:
                nets.append((ipaddress.ip_network(entry, strict=False), note))
            else:
                ips[str(ipaddress.ip_address(entry))] = note
        except ValueError:
            domains[entry.lower().strip(".")] = note
    return ips, nets, domains


# --------------------------------------------------------------------------
# The loaded lists
# --------------------------------------------------------------------------
class Blocklist:
    def __init__(self):
        self.ips = {}           # ip -> (source, detail)
        self.nets = []          # (network, source, detail)
        self.domains = {}       # exact hostname -> (source, detail)
        self.suffixes = {}      # custom domains: match subdomains too
        self.loaded = {}        # source -> {"entries": n, "age_hours": h}

    def add(self, source, ips, nets, domains):
        for ip, d in ips.items():
            self.ips.setdefault(ip, (source, d))
        self.nets += [(n, source, d) for n, d in nets]
        for dom, d in domains.items():
            if source == "custom":
                self.suffixes[dom] = (source, d)
            elif dom not in SHARED_HOSTS:          # exact platform names only: a user's own site
                self.domains.setdefault(dom, (source, d))   # (x.netlify.app) can still be flagged

    def __len__(self):
        return len(self.ips) + len(self.nets) + len(self.domains) + len(self.suffixes)

    def match_ip(self, addr):
        try:
            ip = ipaddress.ip_address(str(addr).split("%")[0])
        except ValueError:
            return None
        # public lists never cover private or local addresses; your own list can name any address
        public_ok = not (ip.is_private or ip.is_multicast or ip.is_loopback or ip.is_link_local)
        hit = self.ips.get(str(ip))
        if hit and (public_ok or hit[0] == "custom"):
            return hit
        for net, source, d in self.nets:
            if ip.version == net.version and ip in net and (public_ok or source == "custom"):
                return source, f"{net}{f' {d}' if d else ''}"
        return None

    def match_domain(self, name):
        name = str(name).lower().strip(".")
        if not name:
            return None
        if name in self.domains:
            return self.domains[name]
        parts = name.split(".")
        for i in range(len(parts) - 1):
            hit = self.suffixes.get(".".join(parts[i:]))
            if hit:
                return hit
        return None

    def stale_sources(self):
        return [s for s, info in self.loaded.items() if s != "custom" and info["age_hours"] > STALE_DAYS * 24]


def load(directory=DIR):
    bl = Blocklist()
    now = time.time()
    for source, meta in list(SOURCES.items()) + [("custom", {"file": CUSTOM_FILE})]:
        path = os.path.join(directory, meta["file"])
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                parsed = _parse_custom(f.read()) if source == "custom" else _parse(source, f.read())
        except (ValueError, KeyError, OSError):
            continue                              # a damaged file must not stop the analysis
        bl.add(source, *parsed)
        bl.loaded[source] = {"entries": sum(len(p) for p in parsed),
                             "age_hours": (now - os.path.getmtime(path)) / 3600}
    return bl


_cache = {"key": None, "bl": None}


def default(directory=DIR):
    """The lists in intel/, reloaded when a file there changes (cheap to call on every analysis)."""
    try:
        key = tuple(sorted((f, os.path.getmtime(os.path.join(directory, f))) for f in os.listdir(directory)))
    except OSError:
        key = ()
    if key != _cache["key"]:
        _cache["key"], _cache["bl"] = key, load(directory)
    return _cache["bl"]


def update(directory=DIR, log=print):
    """Download every source. A failed download keeps the previous copy. Returns {source: entries or error}."""
    os.makedirs(directory, exist_ok=True)
    custom = os.path.join(directory, CUSTOM_FILE)
    if not os.path.exists(custom):
        with open(custom, "w", encoding="utf-8") as f:
            f.write(CUSTOM_TEMPLATE)
    result = {}
    for source, meta in SOURCES.items():
        try:
            req = urllib.request.Request(meta["url"], headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=60) as r:
                text = r.read().decode("utf-8", "replace")
            parsed = _parse(source, text)
            n = sum(len(p) for p in parsed)
            if n == 0:
                raise ValueError("no entries (the format may have changed)")
            path = os.path.join(directory, meta["file"])
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(path + ".tmp", path)
            result[source] = n
            log(f"  {meta['name']:<14} {n:>6,} entries")
        except Exception as e:
            result[source] = f"{type(e).__name__}: {e}"
            log(f"  {meta['name']:<14} not updated ({type(e).__name__}: {e}); keeping the previous copy")
    return result


def needs_update(directory=DIR, max_age_hours=MAX_AGE_HOURS):
    bl = load(directory)
    return any(s not in bl.loaded or bl.loaded[s]["age_hours"] > max_age_hours for s in SOURCES)


# --------------------------------------------------------------------------
# Checking a capture
# --------------------------------------------------------------------------
def find_hits(df, bl, sb=None):
    """[{indicator, kind, source, detail, first, packets, processes, how}] for listed addresses in a capture
    (the DataFrame from report.load). sb: an optional safebrowsing.SafeBrowsing client, asked about every name
    this PC looked up or opened TLS to."""
    if df.empty or ((bl is None or not len(bl)) and sb is None):
        return []
    bl = bl if bl is not None else Blocklist()
    hits = {}

    def hit(indicator, kind, match, rows, how):
        h = hits.setdefault(indicator, {"indicator": indicator, "kind": kind, "source": match[0],
                                        "detail": match[1], "first": float(rows["t"].min()), "packets": 0,
                                        "processes": set(), "how": set()})
        h["first"] = min(h["first"], float(rows["t"].min()))
        h["packets"] += len(rows)
        h["processes"] |= {p for p in rows.get("process", []) if p}
        h["how"].add(how)

    d = df[df["dir"].isin(["IN", "OUT"])]
    remote = d["dst"].where(d["dir"] == "OUT", d["src"])
    for ip, rows in d.groupby(remote):
        m = bl.match_ip(ip)
        if m:
            ports = sorted({int(p) for p in rows["dport"].where(rows["dir"] == "OUT", rows["sport"]).dropna()})[:4]
            hit(ip, "ip", m, rows, "traffic" + (f" on port {', '.join(map(str, ports))}" if ports else ""))

    info = df["info"]
    dns = df[(df["proto"] == "DNS") & info.str.startswith(("query ", "response "))]
    names = dns["info"].str.split().str[1]
    for name, rows in dns.groupby(names):
        m = bl.match_domain(name)
        if m:
            hit(name.lower().strip("."), "domain", m, rows, "DNS lookup")
    if any(k.startswith("ja4:") for k in bl.suffixes):        # your own list of bad TLS fingerprints
        fps = df[info.str.contains("JA4=", regex=False)]
        for fp, rows in fps.groupby(fps["info"].str.extract(r"JA4=(\S+)")[0]):
            m = bl.suffixes.get("ja4:" + fp.lower())
            if m:
                hit(fp, "ja4", m, rows, "TLS fingerprint (JA4)")
    tls = df[info.str.contains("SNI=", regex=False)]
    snis = tls["info"].str.extract(r"SNI=(\S+)")[0]
    for name, rows in tls.groupby(snis):
        m = bl.match_domain(name)
        if m:
            hit(name.lower().strip("."), "domain", m, rows, "encrypted connection (TLS)")
    if sb is not None:
        rows_by_name = {}
        for name, rows in list(dns.groupby(names)) + list(tls.groupby(snis)):
            n = name.lower().strip(".")
            if n and n not in hits:
                how = "DNS lookup" if rows["proto"].iloc[0] == "DNS" else "encrypted connection (TLS)"
                rows_by_name.setdefault(n, []).append((rows, how))
        if rows_by_name:
            import safebrowsing
            for name, types in sb.check(rows_by_name).items():
                for rows, how in rows_by_name[name]:
                    hit(name, "domain", ("google", safebrowsing.describe_threats(types)), rows, how)
    for h in hits.values():
        h["processes"], h["how"] = sorted(h["processes"]), sorted(h["how"])
    return sorted(hits.values(), key=lambda h: h["first"])


def describe(h):
    meta = SOURCES.get(h["source"])
    if h["source"] == "google":
        listed = f"Google Safe Browsing lists it as {h['detail']}"
    else:
        listed = (f"{meta['name']} lists it as {meta['what']}" if meta
                  else "It is on your own blocklist (intel/custom.txt)")
    if h["detail"] and h["source"] != "google":
        listed += f" ({h['detail']})"
    by = f" by {', '.join(h['processes'])}" if h["processes"] else ""
    if h["kind"] == "ja4":
        return (f"A program on this PC{by} opened encrypted connections with the TLS fingerprint {h['indicator']} "
                f"({h['packets']} times). {listed}. The fingerprint identifies the kind of program, not the site: "
                "check which program it was.")
    return (f"This PC contacted {h['indicator']}{by} ({', '.join(h['how'])}; {h['packets']} packets). {listed}. "
            "Check which program did it: if you do not trust it, disconnect it and run a malware scan. "
            "Lists can be wrong, so treat this as a strong lead, not proof.")


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------
def _status(bl):
    if not bl.loaded:
        print("No blocklists yet. Run: python intel.py update")
        return
    for source, info in bl.loaded.items():
        name = SOURCES.get(source, {}).get("name", "your custom list")
        age = info["age_hours"]
        print(f"  {name:<18} {info['entries']:>6,} entries, updated {age:.0f} h ago"
              + ("  (out of date: run python intel.py update)" if source in bl.stale_sources() else ""))


def main(argv):
    if not argv or argv[0] not in ("update", "status", "check", "lookup"):
        print(__doc__)
        return 1
    cmd = argv[0]
    if cmd == "update":
        print(f"Downloading blocklists into {DIR}{os.sep}")
        update()
        return 0
    bl = load()
    if cmd == "status":
        _status(bl)
    elif cmd == "lookup":
        for item in argv[1:]:
            m = bl.match_ip(item) or bl.match_domain(item)
            print(f"{item}: " + (f"LISTED by {SOURCES.get(m[0], {}).get('name', 'custom list')} {m[1]}" if m
                                 else "not listed"))
    elif cmd == "check":
        import report
        _status(bl)
        for path in argv[1:]:
            found = find_hits(report.load(path), bl)
            print(f"\n{path}: {len(found)} listed address(es)")
            for h in found:
                print("  - " + describe(h))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
