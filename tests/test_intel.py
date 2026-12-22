"""Blocklists: parsing each source, matching, shared platforms, capture checks, updates."""
import json
import os
import time
import urllib.request

import pytest
from conftest import packets

import intel
import report

FEODO = json.dumps([{"ip_address": "50.16.16.211", "port": 443, "malware": "QakBot", "last_online": "2026-11-30"}])
SPAMHAUS = '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n{"type":"metadata","records":1}\n'
URLHAUS = "# Title: Malicious Hosts Blocklist\n0.0.0.0 malware.example-bad.test\n0.0.0.0 docs.google.com\n"
OPENPHISH = "https://login-bank.example-phish.test/x\nhttps://docs.google.com/forms/d/abc\nhttp://my-shop.netlify.app/pay\n"
CUSTOM = "203.0.113.7   # from a phishing email\n198.51.100.0/24\nwatch-me.test   # my test entry\n"


@pytest.fixture
def lists(tmp_path):
    for source, text in (("feodo", FEODO), ("spamhaus", SPAMHAUS), ("urlhaus", URLHAUS), ("openphish", OPENPHISH)):
        (tmp_path / intel.SOURCES[source]["file"]).write_text(text, encoding="utf-8")
    (tmp_path / intel.CUSTOM_FILE).write_text(CUSTOM, encoding="utf-8")
    return str(tmp_path)


def test_every_source_parses(lists):
    bl = intel.load(lists)
    assert set(bl.loaded) == {"feodo", "spamhaus", "urlhaus", "openphish", "custom"}
    assert bl.match_ip("50.16.16.211") == ("feodo", "QakBot, last online 2026-11-30")
    assert bl.match_ip("1.10.20.9")[0] == "spamhaus"                     # inside 1.10.16.0/20
    assert bl.match_domain("malware.example-bad.test")[0] == "urlhaus"
    assert bl.match_domain("login-bank.example-phish.test")[0] == "openphish"
    assert bl.match_ip("203.0.113.7") == ("custom", "from a phishing email")
    assert bl.match_ip("198.51.100.200")[0] == "custom"


def test_shared_platforms_are_never_flagged_but_user_sites_are(lists):
    bl = intel.load(lists)
    assert bl.match_domain("docs.google.com") is None                    # listed by both feeds, still skipped
    assert bl.match_domain("my-shop.netlify.app")[0] == "openphish"       # one person's site on a platform


def test_custom_domains_cover_subdomains_public_lists_do_not(lists):
    bl = intel.load(lists)
    assert bl.match_domain("www.watch-me.test")[0] == "custom"
    assert bl.match_domain("cdn.malware.example-bad.test") is None
    assert bl.match_domain("notwatch-me.test") is None


def test_private_and_unlisted_addresses(lists):
    bl = intel.load(lists)
    for addr in ("192.168.1.1", "10.0.0.5", "8.8.8.8", "not-an-ip"):
        assert bl.match_ip(addr) is None


def test_damaged_file_is_skipped(lists):
    with open(os.path.join(lists, intel.SOURCES["feodo"]["file"]), "w") as f:
        f.write("{ broken")
    bl = intel.load(lists)
    assert "feodo" not in bl.loaded and bl.match_domain("malware.example-bad.test")


def test_capture_hits_by_ip_dns_and_sni(lists):
    me = "192.168.1.20"
    df = packets([
        (0, me, 50000, "50.16.16.211", 443, "S", "TCP", "", 0, "OUT"),
        (0.1, "50.16.16.211", 443, me, 50000, "SA", "TCP", "", 0, "IN"),
        (1, me, 51000, "1.1.1.1", 53, "", "DNS", "query malware.example-bad.test", 0, "OUT"),
        (2, me, 50001, "93.184.216.34", 443, "PA", "TLS", "ClientHello SNI=login-bank.example-phish.test TLS1.3", 0, "OUT"),
        (3, me, 50002, "8.8.8.8", 443, "S", "TCP", "", 0, "OUT"),
    ])
    df["process"] = ["evil.exe", "evil.exe", "svchost.exe", "chrome.exe", "chrome.exe"]
    hits = {h["indicator"]: h for h in intel.find_hits(df, intel.load(lists))}
    assert set(hits) == {"50.16.16.211", "malware.example-bad.test", "login-bank.example-phish.test"}
    ip = hits["50.16.16.211"]
    assert ip["packets"] == 2 and ip["processes"] == ["evil.exe"] and ip["how"] == ["traffic on port 443"]
    text = intel.describe(ip)
    assert "by evil.exe" in text and "Feodo Tracker lists it as a botnet command-and-control server" in text
    assert hits["login-bank.example-phish.test"]["how"] == ["encrypted connection (TLS)"]


def test_blocklist_becomes_a_finding(lists, monkeypatch):
    monkeypatch.setattr(intel, "default", lambda directory=None: intel.load(lists))
    df = packets([(0, "192.168.1.20", 50000, "203.0.113.7", 443, "S", "TCP", "", 0, "OUT")])
    found = report.find_findings({}, {}, {}, df)
    assert [f["rule"] for f in found] == ["blocklist"] and found[0]["key"] == ("blocklist", "203.0.113.7")
    assert "It is on your own blocklist" in found[0]["text"] and "from a phishing email" in found[0]["text"]


def test_stale_lists_are_reported(lists, monkeypatch):
    old = time.time() - (intel.STALE_DAYS + 1) * 86400
    for meta in intel.SOURCES.values():
        os.utime(os.path.join(lists, meta["file"]), (old, old))
    monkeypatch.setattr(intel, "default", lambda directory=None: intel.load(lists))
    found = report.find_findings({}, {}, {}, packets([(0, "192.168.1.20", 1, "8.8.8.8", 53, "", "UDP")]))
    assert [(f["level"], f["rule"]) for f in found] == [("INFO", "blocklist_stale")]
    assert intel.needs_update(lists)


def test_update_keeps_previous_copy_when_a_download_fails(lists, monkeypatch):
    class Resp:
        def __init__(self, body):
            self.body = body

        def read(self):
            return self.body.encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout):
        if "feodotracker" in req.full_url:
            raise OSError("offline")
        if "spamhaus" in req.full_url:
            return Resp("")                                  # empty: format changed or broken download
        assert req.get_header("User-agent") == intel.USER_AGENT
        return Resp(URLHAUS.replace("malware.example-bad.test", "new-bad.test") if "urlhaus" in req.full_url
                    else OPENPHISH)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    result = intel.update(lists, log=lambda *_: None)
    assert isinstance(result["feodo"], str) and isinstance(result["spamhaus"], str)
    bl = intel.load(lists)
    assert bl.match_ip("50.16.16.211") and bl.match_ip("1.10.20.9")            # old copies kept
    assert bl.match_domain("new-bad.test") and not bl.match_domain("malware.example-bad.test")


def test_default_reloads_when_files_change(lists):
    first = intel.default(lists)
    assert intel.default(lists) is first                                  # cached
    p = os.path.join(lists, intel.CUSTOM_FILE)
    with open(p, "a") as f:
        f.write("added-later.test\n")
    t = time.time() + 5
    os.utime(p, (t, t))
    assert intel.default(lists).match_domain("added-later.test")


def test_custom_list_can_name_a_lan_device_public_lists_cannot(tmp_path):
    (tmp_path / intel.CUSTOM_FILE).write_text("192.168.1.66  # the unknown box\n", encoding="utf-8")
    (tmp_path / intel.SOURCES["spamhaus"]["file"]).write_text('{"cidr":"192.168.0.0/16","sblid":"X"}\n')
    bl = intel.load(str(tmp_path))
    assert bl.match_ip("192.168.1.66") == ("custom", "the unknown box")
    assert bl.match_ip("192.168.1.5") is None             # a (bogus) public entry covering the LAN is ignored
