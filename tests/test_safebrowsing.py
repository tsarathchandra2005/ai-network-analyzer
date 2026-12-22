"""Google Safe Browsing v5: expressions, hash-prefix privacy, caching, errors, and alerts. Google is never called."""
import base64
import hashlib
import urllib.parse

from conftest import packets

import intel
import safebrowsing

BAD = "login-bank.phish.test"


def full_b64(expr):
    return base64.b64encode(hashlib.sha256(expr.encode()).digest()).decode()


class FakeGoogle:
    """Answers like hashes:search: the full hashes of listed expressions whose 4-byte prefix was asked for."""

    def __init__(self, listed=None, fail=False):
        self.listed = listed or {f"{BAD}/": "SOCIAL_ENGINEERING"}
        self.fail = fail
        self.urls = []

    def __call__(self, url):
        self.urls.append(url)
        if self.fail:
            raise OSError("offline")
        asked = set(urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["hashPrefixes"])
        out = []
        for expr, threat in self.listed.items():
            fh = full_b64(expr)
            if base64.b64encode(base64.b64decode(fh)[:4]).decode() in asked:
                out.append({"fullHash": fh, "fullHashDetails": [{"threatType": threat}]})
        return {"fullHashes": out, "cacheDuration": "300s"}


def client(fake, t=None):
    clock = t or [1000.0]
    return safebrowsing.SafeBrowsing("KEY", cache_path="", fetch=fake, clock=lambda: clock[0]), clock


def test_expressions_for_a_host():
    assert safebrowsing.expressions("a.b.c.d.e.f.example.com") == [
        "a.b.c.d.e.f.example.com/", "d.e.f.example.com/", "e.f.example.com/", "f.example.com/", "example.com/"]
    assert safebrowsing.expressions("Example.COM.") == ["example.com/"]
    assert safebrowsing.expressions("192.0.2.7") == ["192.0.2.7/"]


def test_listed_name_found_and_only_hash_prefixes_leave_the_pc():
    fake = FakeGoogle()
    sb, _ = client(fake)
    assert sb.check([BAD, "www.wikipedia.org"]) == {BAD: ["SOCIAL_ENGINEERING"]}
    (url,) = fake.urls
    assert "phish" not in url and "wikipedia" not in url            # no names, only 4-byte prefixes
    q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    assert q["$alt"] == ["json"] and q["key"] == ["KEY"]
    assert all(len(base64.b64decode(p)) == 4 for p in q["hashPrefixes"])


def test_parent_domain_listing_covers_subdomains():
    sb, _ = client(FakeGoogle({"evil.test/": "MALWARE"}))
    assert sb.check(["cdn.evil.test"]) == {"cdn.evil.test": ["MALWARE"]}


def test_answers_are_cached_until_they_expire():
    fake = FakeGoogle()
    sb, clock = client(fake)
    sb.check([BAD, "safe.test"])
    sb.check([BAD, "safe.test"])
    assert len(fake.urls) == 1                                    # "nothing known" is cached too
    clock[0] += 301
    sb.check([BAD])
    assert len(fake.urls) == 2


def test_errors_mean_unknown_and_retry_later():
    fake = FakeGoogle(fail=True)
    sb, clock = client(fake)
    assert sb.check([BAD]) == {} and "offline" in sb.last_error
    sb.check([BAD])
    assert len(fake.urls) == 1                                    # not hammering an unreachable API
    fake.fail = False
    clock[0] += safebrowsing.RETRY_AFTER_ERROR + 1
    assert sb.check([BAD]) == {BAD: ["SOCIAL_ENGINEERING"]}


def test_cache_file_round_trip(tmp_path):
    path = str(tmp_path / "cache.json")
    fake = FakeGoogle()
    t = [1000.0]
    safebrowsing.SafeBrowsing("KEY", cache_path=path, fetch=fake, clock=lambda: t[0]).check([BAD])
    again = safebrowsing.SafeBrowsing("KEY", cache_path=path, fetch=fake, clock=lambda: t[0])
    assert again.check([BAD]) == {BAD: ["SOCIAL_ENGINEERING"]} and len(fake.urls) == 1


def test_capture_hit_becomes_a_described_alert():
    sb, _ = client(FakeGoogle())
    df = packets([(0, "192.168.1.20", 51000, "1.1.1.1", 53, "", "DNS", f"query {BAD}", 0, "OUT"),
                  (1, "192.168.1.20", 50000, "93.184.216.34", 443, "PA", "TLS", f"ClientHello SNI={BAD} TLS1.3", 0, "OUT")])
    df["process"] = ["svchost.exe", "chrome.exe"]
    (h,) = intel.find_hits(df, None, sb)
    assert h["source"] == "google" and h["how"] == ["DNS lookup", "encrypted connection (TLS)"]
    text = intel.describe(h)
    assert "Google Safe Browsing lists it as phishing or another deceptive site" in text
    assert "by chrome.exe, svchost.exe" in text


def test_names_already_on_a_local_list_are_not_sent_to_google(tmp_path):
    (tmp_path / intel.CUSTOM_FILE).write_text(BAD + "\n", encoding="utf-8")
    fake = FakeGoogle()
    sb, _ = client(fake)
    df = packets([(0, "192.168.1.20", 51000, "1.1.1.1", 53, "", "DNS", f"query {BAD}", 0, "OUT")])
    (h,) = intel.find_hits(df, intel.load(str(tmp_path)), sb)
    assert h["source"] == "custom" and fake.urls == []


def test_full_urls_add_path_expressions():
    assert safebrowsing.expressions("https://testsafebrowsing.appspot.com/s/phishing.html") == [
        "testsafebrowsing.appspot.com/", "testsafebrowsing.appspot.com/s/", "testsafebrowsing.appspot.com/s/phishing.html",
        "appspot.com/", "appspot.com/s/", "appspot.com/s/phishing.html"]
    sb, _ = client(FakeGoogle({"testsafebrowsing.appspot.com/s/phishing.html": "SOCIAL_ENGINEERING"}))
    url = "https://testsafebrowsing.appspot.com/s/phishing.html"
    assert sb.check([url]) == {url: ["SOCIAL_ENGINEERING"]}
    assert sb.check(["testsafebrowsing.appspot.com"]) == {}       # host alone: that listing is path-specific
