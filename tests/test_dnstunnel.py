"""DNS tunnelling: what is caught, what must not be (CDNs, video servers, LAN announcements), and the response."""
import base64
import glob
import os

from conftest import packets

import dnstunnel
import report
import respond

ME, RESOLVER = "192.168.1.8", "4.2.2.1"


def lookups(names, qtype="A", process="svchost.exe", dport=53):
    df = packets([(i * 0.5, ME, 50000 + i, RESOLVER, dport, "", "DNS", f"query {n} {qtype}", 40, "OUT")
                  for i, n in enumerate(names)])
    df["process"] = process
    return df


def tunnel_names(n, base="evil-example.com"):
    data = base64.b32encode(os.urandom(40 * n)).decode().lower().rstrip("=")
    return [f"{i:02d}.{data[i * 50:i * 50 + 25]}.{data[i * 50 + 25:i * 50 + 50]}.{base}" for i in range(n)]


def test_base_domain_and_entropy():
    assert dnstunnel.base_domain("a.b.www.example.co.uk") == "example.co.uk"
    assert dnstunnel.base_domain("rr1---sn-xmjpuxa-cage.googlevideo.com") == "googlevideo.com"
    assert dnstunnel.entropy("aaaa") == 0
    assert dnstunnel.entropy(base64.b32encode(os.urandom(60)).decode().lower()) > 4.3


def test_a_tunnel_is_found_with_program_and_txt():
    df = lookups(tunnel_names(25), qtype="TXT", process="python.exe")
    (d,) = dnstunnel.find(df)
    assert d["base"] == "evil-example.com" and d["long_unique"] == 25 and d["txt"] == 25
    text = dnstunnel.describe(d)
    assert "Possible DNS tunnel to evil-example.com: 25 lookups of 25 different names" in text
    assert "by python.exe" in text and "TXT/NULL" in text


def test_many_short_unique_names_count_too():
    assert dnstunnel.find(lookups([f"x{i}.evil-example.com" for i in range(60)]))


def test_below_the_limits_and_repeats_are_not_tunnels():
    assert dnstunnel.find(lookups(tunnel_names(19))) == []                  # 19 long names: below 20
    assert dnstunnel.find(lookups(["www.example.com"] * 200)) == []         # one name repeated


def test_cdn_video_and_local_names_are_not_tunnels():
    hexy = [f"{os.urandom(6).hex()}.{os.urandom(6).hex()}.j.cloudfront.hls.live-video.net" for _ in range(40)]
    video = [f"rr{i}---sn-{os.urandom(16).hex()}.googlevideo.com" for i in range(40)]
    mdns = [f"{os.urandom(20).hex()}._tcp.local" for _ in range(40)]
    assert dnstunnel.find(lookups(hexy + video + mdns)) == []
    assert dnstunnel.find(lookups(tunnel_names(25), dport=5353)) == []      # multicast DNS on the LAN


def test_none_of_my_captures_looks_like_a_tunnel(root):
    files = glob.glob(os.path.join(root, "*.csv")) + glob.glob(os.path.join(root, "captures", "live-*.csv"))
    for f in files:
        try:
            df = report.load(f)
        except Exception:
            continue
        assert dnstunnel.find(df) == [], f


def test_finding_and_advice_only_response(tmp_path):
    df = lookups(tunnel_names(25))
    found = [f for f in report.find_findings({}, {}, {}, df) if f["rule"] == "dns_tunnel"]
    assert len(found) == 1 and found[0]["level"] == "WARN"
    r = respond.Responder(mode="auto", base_dir=str(tmp_path), lookup_owner=False, log=lambda *_: None)
    alert = {"time": 1.7e9, "when": "now", "level": "WARN", "rule": "dns_tunnel", "key": ["dns_tunnel"],
             "subjects": found[0]["subjects"], "text": found[0]["text"]}
    msg = r.handle(alert, [], {ME})
    assert "cannot block a domain name" in msg and "Windows DNS service" in msg and r.active() == []
