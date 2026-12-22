"""
Google Safe Browsing (API v5): is a site this PC contacted known to Google as malware or phishing?

Privacy by design: no site name is sent to Google. For each name, the SHA-256 hashes of its Safe Browsing
"expressions" (www.example.com/, example.com/) are computed locally and only the first 4 bytes of each hash are
sent; Google answers with the full hashes of dangerous sites that share those prefixes, and the comparison
happens here. Thousands of sites share each prefix. Answers (including "nothing known") are cached for as long
as Google says, so the same names are not asked about again and again.

Setup: create a free API key (Google Cloud Console -> enable "Safe Browsing API" -> Credentials -> API key),
then either set the environment variable GOOGLE_SAFE_BROWSING_KEY, or put it in monitor.toml:
    [intel]
    safebrowsing_key = "..."
Treat the key like a password: never commit it.

    python safebrowsing.py check example.com testsafebrowsing.appspot.com     check names now

If the API cannot be reached, names are treated as unknown (not as safe or dangerous) and checked next time.
"""
import base64
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request

API = "https://safebrowsing.googleapis.com/v5/hashes:search"
ENV_KEY = "GOOGLE_SAFE_BROWSING_KEY"
CACHE_FILE = os.path.join("intel", "safebrowsing_cache.json")
BATCH = 500                     # prefixes per request (the API allows 1000)
EMPTY_CACHE_SECONDS = 3600      # "nothing known" is kept this long if Google does not say (at most 24 h allowed)
RETRY_AFTER_ERROR = 300         # seconds to wait after a failed request before asking again
THREATS = {"MALWARE": "malware", "SOCIAL_ENGINEERING": "phishing or another deceptive site",
           "UNWANTED_SOFTWARE": "unwanted software", "POTENTIALLY_HARMFUL_APPLICATION": "a harmful app"}


def expressions(target):
    """Safe Browsing lookup expressions. For a bare host name (what the monitor sees: HTTPS hides paths): the
    host and up to four parent names (from the last five components), each with the path '/'. For a full URL
    (the command line), also its path prefixes: '/', up to three leading directories, the path, path?query."""
    target = target.strip()
    url = urllib.parse.urlsplit(target if "://" in target else "http://" + target)
    host = (url.hostname or "").lower().strip(".")
    if not host:
        return []
    parts = host.split(".")
    if parts[-1].isdigit() or ":" in host:              # an IP address
        hosts = [host]
    else:
        hosts = [host]
        tail = parts[-5:]
        for i in range(len(tail) - 1):
            name = ".".join(tail[i:])
            if name != host and name.count(".") >= 1:
                hosts.append(name)
    paths = ["/"]
    if url.path not in ("", "/"):
        dirs = [d for d in url.path.split("/")[1:-1] if d]
        paths += ["/" + "/".join(dirs[:i]) + "/" for i in range(1, min(len(dirs), 3) + 1)]
        paths.append(url.path)
        if url.query:
            paths.append(f"{url.path}?{url.query}")
    return [h + p for h in dict.fromkeys(hosts) for p in dict.fromkeys(paths)]


def _hash(expr):
    return hashlib.sha256(expr.encode()).digest()


def _fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "netanalyzer-safebrowsing/1.0"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


class SafeBrowsing:
    def __init__(self, key, cache_path=CACHE_FILE, fetch=_fetch, clock=time.time):
        self.key, self.cache_path, self.fetch, self.clock = key, cache_path, fetch, clock
        self.cache = {}         # prefix (base64) -> {"expires": t, "hashes": {full hash (base64): [threat types]}}
        self.last_error = ""
        self.retry_at = 0.0
        self.requests = 0
        if cache_path and os.path.exists(cache_path):
            try:
                with open(cache_path, encoding="utf-8") as f:
                    self.cache = json.load(f)
            except (OSError, ValueError):
                self.cache = {}

    def check(self, hosts):
        """{host: [threat types]} for the hosts Google lists. Unknown and safe hosts are left out."""
        now = self.clock()
        exprs = {h: [(_hash(e), e) for e in expressions(h)] for h in set(hosts)}
        wanted = {base64.b64encode(full[:4]).decode() for pairs in exprs.values() for full, _ in pairs}
        missing = sorted(p for p in wanted if self.cache.get(p, {}).get("expires", 0) <= now)
        if missing and now >= self.retry_at:
            self._ask(missing, now)
        found = {}
        for host, pairs in exprs.items():
            types = set()
            for full, _ in pairs:
                entry = self.cache.get(base64.b64encode(full[:4]).decode())
                if entry:
                    types |= set(entry["hashes"].get(base64.b64encode(full).decode(), []))
            if types:
                found[host] = sorted(types)
        return found

    def _ask(self, prefixes, now):
        for i in range(0, len(prefixes), BATCH):
            chunk = prefixes[i:i + BATCH]
            query = [("key", self.key), ("$alt", "json")] + [("hashPrefixes", p) for p in chunk]
            try:
                self.requests += 1
                answer = self.fetch(f"{API}?{urllib.parse.urlencode(query)}")
            except Exception as e:                       # offline, bad key, quota: check again later
                self.last_error = f"{type(e).__name__}: {e}"
                self.retry_at = now + RETRY_AFTER_ERROR
                return
            self.last_error = ""
            seconds = _duration(answer.get("cacheDuration"))
            by_prefix = {p: {} for p in chunk}
            for fh in answer.get("fullHashes", []):
                full = fh.get("fullHash", "")
                prefix = base64.b64encode(base64.b64decode(full)[:4]).decode()
                types = [d.get("threatType", "") for d in fh.get("fullHashDetails", []) if d.get("threatType")]
                by_prefix.setdefault(prefix, {})[full] = types
            for p, hashes in by_prefix.items():
                ttl = seconds if hashes or seconds else EMPTY_CACHE_SECONDS
                self.cache[p] = {"expires": now + min(ttl or EMPTY_CACHE_SECONDS, 86400), "hashes": hashes}
        self._save(now)

    def _save(self, now):
        if not self.cache_path:
            return
        self.cache = {p: e for p, e in self.cache.items() if e["expires"] > now}
        os.makedirs(os.path.dirname(self.cache_path) or ".", exist_ok=True)
        tmp = self.cache_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.cache, f)
        os.replace(tmp, self.cache_path)


def _duration(text):
    """'300s' or '300.5s' -> 300.5"""
    try:
        return float(str(text).rstrip("s"))
    except ValueError:
        return 0.0


_default = {"key": None, "sb": None}


def default():
    """A SafeBrowsing client when a key is configured (environment variable), else None."""
    key = os.environ.get(ENV_KEY, "").strip()
    if not key:
        return None
    if _default["key"] != key:
        _default["key"], _default["sb"] = key, SafeBrowsing(key)
    return _default["sb"]


def describe_threats(types):
    return ", ".join(THREATS.get(t, t.lower().replace("_", " ")) for t in types)


def main(argv):
    if len(argv) < 2 or argv[0] != "check":
        print(__doc__)
        return 1
    sb = default()
    if sb is None:
        print(f"No API key: set {ENV_KEY} first (see the top of this file).")
        return 1
    found = sb.check(argv[1:])
    if sb.last_error:
        print(f"Could not reach Google Safe Browsing: {sb.last_error}")
        return 1
    for host in argv[1:]:
        print(f"{host}: " + (f"LISTED as {describe_threats(found[host])}" if host in found else "not listed"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
