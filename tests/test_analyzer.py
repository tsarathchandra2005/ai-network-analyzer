"""Protocol validation and stream reassembly in analyzer.py."""
from conftest import client_hello

import analyzer


# ---- TLS -------------------------------------------------------------------
def test_client_hello_fields():
    h = analyzer.parse_client_hello(client_hello("www.example.com"))
    assert h["complete"]
    assert h["sni"] == "www.example.com"
    assert h["version"] == "TLS1.3"          # GREASE value ignored, real max version used
    assert h["alpn"] == "h2"


def test_partial_client_hello_needs_more_bytes():
    ch = client_hello("www.example.com")
    state, info, final = analyzer.sniff_protocol(ch[:200])     # SNI not reached yet
    assert state == "tls" and not final
    state, info, final = analyzer.sniff_protocol(ch)
    assert state == "tls" and final and "SNI=www.example.com" in info


def test_server_hello():
    assert analyzer.sniff_protocol(b"\x16\x03\x03\x00\x30\x02" + b"\x00" * 50)[:2] == ("tls", "ServerHello")


# ---- HTTP / SSH / other -----------------------------------------------------
def test_http_request_line():
    state, info, final = analyzer.sniff_protocol(b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n")
    assert (state, info, final) == ("http", "GET /index.html HTTP/1.1", True)


def test_http_waits_for_complete_first_line():
    assert analyzer.sniff_protocol(b"GET /index.ht")[0] is None


def test_http_method_without_version_is_not_http():
    assert analyzer.sniff_protocol(b"GET something else\r\n")[0] == "other"


def test_ssh_banner():
    state, info, _ = analyzer.sniff_protocol(b"SSH-2.0-OpenSSH_9.6\r\n")
    assert state == "ssh" and info.startswith("SSH-2.0")


def test_port_443_bytes_that_are_not_tls():
    assert analyzer.sniff_protocol(b"\x17\x03\x03\x00\x20" + b"\xaa" * 40)[0] == "other"


# ---- QUIC ------------------------------------------------------------------
def test_quic_v1_initial():
    pkt = bytes([0xC3]) + (1).to_bytes(4, "big") + b"\x08" + b"\x01" * 8 + b"\x00" * 50
    assert analyzer.parse_quic_long_header(pkt) == "v1 Initial"


def test_quic_rejects_short_header_and_random_bytes():
    assert analyzer.parse_quic_long_header(b"\x43" + b"\x07" * 30) is None
    assert analyzer.parse_quic_long_header(b"\x12\x34random-not-quic") is None


def test_quic_rejects_unknown_version_and_oversized_cid():
    assert analyzer.parse_quic_long_header(bytes([0xC3]) + b"\x12\x34\x56\x78" + b"\x08" + b"\x00" * 20) is None
    assert analyzer.parse_quic_long_header(bytes([0xC3]) + (1).to_bytes(4, "big") + b"\x30" + b"\x00" * 60) is None


# ---- Reassembly ------------------------------------------------------------
def test_stream_out_of_order_and_retransmission():
    s = analyzer.Stream()
    s.set_isn(1001)
    s.add(1006, b"WORLD")                       # arrives first
    assert s.assembled() == b""                 # gap: nothing usable yet
    s.add(1001, b"HELLO")
    s.add(1001, b"HELLO")                       # retransmission ignored
    assert s.assembled() == b"HELLOWORLD"


def test_stream_ignores_data_beyond_limit():
    s = analyzer.Stream()
    s.set_isn(0)
    s.add(analyzer.Stream.MAX_BYTES + 10, b"far ahead")
    assert s.chunks == {}


# ---- Addresses -------------------------------------------------------------
def test_ip_scope():
    assert analyzer.ip_scope("192.168.1.1") == "private"
    assert analyzer.ip_scope("8.8.8.8") == "public"
    assert analyzer.ip_scope("224.0.0.251") == "multicast"
    assert analyzer.ip_scope("255.255.255.255") == "broadcast"
    assert analyzer.ip_scope("fe80::1") == "link-local"
    assert analyzer.ip_scope("not-an-ip") == ""


def test_norm_makes_ipv6_comparable():
    assert analyzer.norm("2001:DB8:0:0::1") == analyzer.norm("2001:db8::1")
    assert analyzer.norm("fe80::1%12") == "fe80::1"
