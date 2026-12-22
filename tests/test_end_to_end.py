"""End to end: make_test_pcap.py builds tricky packets, analyzer.py reads them offline, check every label."""
import os
import subprocess
import sys

import pytest

import report


@pytest.fixture(scope="module")
def capture(tmp_path_factory, request):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    work = tmp_path_factory.mktemp("e2e")
    run = dict(cwd=work, capture_output=True, text=True, timeout=120)
    made = subprocess.run([sys.executable, os.path.join(root, "make_test_pcap.py")], **run)
    assert made.returncode == 0, made.stderr
    out = subprocess.run([sys.executable, os.path.join(root, "analyzer.py"), "--pcap", "test.pcap",
                          "--csv", "out.csv", "--quiet"], **run)
    assert out.returncode == 0, out.stderr
    return report.load(str(work / "out.csv"))


def rows(df, **match):
    m = df
    for col, val in match.items():
        m = m[m[col] == val]
    return m


def test_tls_sni_found_even_with_out_of_order_segments(capture):
    info = " ".join(rows(capture, proto="TLS")["info"])
    assert "SNI=www.example-ooo.com" in info
    assert "SNI=api.github.com" in info and "ALPN=h2" in info and "TLS1.3" in info


def test_http_request_line(capture):
    assert "GET /index.html HTTP/1.1" in set(rows(capture, proto="HTTP")["info"])


def test_midconnection_port_443_is_not_called_tls(capture):
    assert set(rows(capture, src="9.9.9.9")["proto"]) == {"TCP"}


def test_quic_only_when_validated(capture):
    assert set(rows(capture, dst="142.250.2.2")["proto"]) == {"QUIC"}
    assert set(rows(capture, src="142.250.2.2")["proto"]) == {"QUIC"}      # short header on a QUIC flow
    assert set(rows(capture, dst="5.5.5.5")["proto"]) == {"UDP"}           # short-header lookalike, no QUIC flow
    assert set(rows(capture, dst="6.6.6.6")["proto"]) == {"UDP"}


def test_dns_icmp_icmpv6_arp(capture):
    dns = set(rows(capture, proto="DNS")["info"])
    assert "query nope.invalid A" in dns and "response nope.invalid (NXDOMAIN)" in dns
    assert "neighbor-solicitation" in set(rows(capture, proto="ICMPv6")["info"])
    assert "echo-request id=1 seq=1" in set(rows(capture, proto="ICMP")["info"])
    assert any(i.startswith("who-has 192.168.1.1") for i in rows(capture, proto="ARP")["info"])


def test_csv_has_capture_timestamps_and_payload(capture):
    assert capture["t"].notna().all() and capture["t"].min() > 1_600_000_000
    assert "payload" in capture.columns
