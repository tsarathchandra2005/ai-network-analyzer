"""JA4 TLS fingerprints: a real ClientHello checked against Wireshark, stability, and use in alerts."""
import os
import random
import struct

from conftest import packets

import analyzer
import intel
import ja4
import report
import respond


def real_hello(root):
    with open(os.path.join(root, "tests", "data", "curl_wikipedia_clienthello.hex")) as f:
        return bytes.fromhex(f.read().strip())


def test_real_curl_hello_matches_wireshark(root):
    """curl -> www.wikipedia.org, captured live; Wireshark 4.6.10 computed the same JA4."""
    h = analyzer.parse_client_hello(real_hello(root))
    assert h["complete"] and h["sni"] == "www.wikipedia.org"
    assert ja4.ja4(h) == "t13d2013h1_2b729b4bf6f3_e24568c0d440"


def build_hello(ciphers, exts, sigs, sni="example.com", alpn=b"h2"):
    """A ClientHello with the given cipher suites, extension types (in order) and signature algorithms."""
    body_ext = b""
    for e in exts:
        if e == 0:
            s = sni.encode()
            data = struct.pack(">HBH", len(s) + 3, 0, len(s)) + s
        elif e == 16:
            data = struct.pack(">HB", len(alpn) + 1, len(alpn)) + alpn
        elif e == 13:
            data = struct.pack(">H", 2 * len(sigs)) + b"".join(struct.pack(">H", x) for x in sigs)
        elif e == 43:
            data = b"\x04" + struct.pack(">HH", 0x0A0A, 0x0304)
        else:
            data = b""
        body_ext += struct.pack(">HH", e, len(data)) + data
    cs = b"".join(struct.pack(">H", c) for c in ciphers)
    body = (b"\x03\x03" + bytes(32) + b"\x00" + struct.pack(">H", len(cs)) + cs + b"\x01\x00"
            + struct.pack(">H", len(body_ext)) + body_ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def test_grease_and_extension_order_do_not_change_the_fingerprint():
    """Chrome adds random GREASE values and shuffles its extensions on every connection."""
    ciphers, sigs = [0x1301, 0x1302, 0xC02B], [0x0403, 0x0804]
    exts = [0, 10, 11, 13, 16, 23, 43, 45, 51]
    base = ja4.ja4(analyzer.parse_client_hello(build_hello(ciphers, exts, sigs)))
    shuffled = exts[:]
    random.Random(3).shuffle(shuffled)
    grease = build_hello([0x3A3A] + ciphers, [0x1A1A] + shuffled + [0xFAFA], sigs)
    assert ja4.ja4(analyzer.parse_client_hello(grease)) == base
    assert base.startswith("t13d0309h2_")                  # TLS 1.3, SNI, 3 ciphers, 9 extensions, ALPN h2


def test_no_sni_and_no_alpn():
    fp = ja4.ja4(analyzer.parse_client_hello(build_hello([0x1301], [10, 13, 43], [0x0403])))
    assert fp.startswith("t13i0103" + "00_")


def test_fingerprints_table_and_custom_blocklist(tmp_path):
    fp = "t13d2013h1_2b729b4bf6f3_e24568c0d440"
    df = packets([(0, "192.168.1.9", 50000, "185.15.59.224", 443, "PA", "TLS",
                   f"ClientHello SNI=www.wikipedia.org TLS1.3 ALPN=http/1.1 JA4={fp}", 459, "OUT")])
    df["process"] = "curl.exe"
    (row,) = ja4.fingerprints(df)
    assert row == {"ja4": fp, "programs": ["curl.exe"], "servers": ["www.wikipedia.org"], "connections": 1}
    (tmp_path / intel.CUSTOM_FILE).write_text(f"ja4:{fp}   # test entry\n", encoding="utf-8")
    hits = intel.find_hits(df, intel.load(str(tmp_path)))
    (h,) = [x for x in hits if x["kind"] == "ja4"]
    assert "by curl.exe" in intel.describe(h) and "TLS fingerprint" in intel.describe(h)
    r = respond.Responder(mode="recommend", base_dir=str(tmp_path), lookup_owner=False, log=lambda *_: None)
    rows = [{"epoch": "1", "src": "192.168.1.9", "dst": "185.15.59.224", "info": df["info"][0], "process": "curl.exe",
             "dir": "OUT", "dport": "443", "proto": "TLS", "flags": "PA"}]
    alert = {"time": 1.7e9, "when": "now", "level": "WARN", "rule": "blocklist", "key": ["blocklist", fp],
             "subjects": [fp, "curl.exe"], "text": "t"}
    assert "Recommended: block 185.15.59.224 both ways" in r.handle(alert, rows, {"192.168.1.9"})


def test_split_hello_still_gets_a_fingerprint():
    """Seen live: Chrome's ~1.9 KB hello spans two segments; stopping at the server name lost the fingerprint."""
    hello = build_hello([0x1301] * 2, [0, 10, 13, 16, 43], [0x0403])
    first, rest = hello[:80], hello[80:]                  # the server name is in the first part
    s = analyzer.Stream()
    s.set_isn(1)
    s.add(1, first)
    state, info, final = analyzer.sniff_protocol(s.assembled())
    assert state == "tls" and not final and "SNI=example.com" in info and "(first part)" in info
    s.add(1 + len(first), rest)
    state, info, final = analyzer.sniff_protocol(s.assembled())
    assert final and "JA4=" in info
