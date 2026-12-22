"""Blind spots: encrypted DNS and VPNs are named; scans and random ports are not."""
from conftest import packets

import blindspots
import report

ME = "192.168.1.9"


def tcp_conv(server, port, sni="", t=0.0, cport=50000):
    info = f"SNI={sni}" if sni else ""
    return [(t, ME, cport, server, port, "S", "TCP", "", 0, "OUT"),
            (t + .02, server, port, ME, cport, "SA", "TCP", "", 0, "IN"),
            (t + .03, ME, cport, server, port, "PA", "TLS", info, 300, "OUT"),
            (t + .05, server, port, ME, cport, "PA", "TLS", "", 1200, "IN"),
            (t + .06, ME, cport, server, port, "FA", "TCP", "", 0, "OUT"),
            (t + .07, server, port, ME, cport, "FA", "TCP", "", 0, "IN")]


def test_doh_by_name_dot_and_normal_https():
    df = packets(tcp_conv("104.16.248.249", 443, "cloudflare-dns.com")
                 + tcp_conv("203.0.113.5", 853, t=1, cport=50001)
                 + tcp_conv("142.250.1.1", 443, "www.google.com", t=2, cport=50002))
    r = blindspots.find(df)
    kinds = sorted(i["kind"] for i in r["encrypted_dns"])
    assert kinds == ["DNS over HTTPS", "DNS over TLS"]
    assert r["vpn"] == []


def test_port_scan_probes_are_not_blind_spots():
    rows = []
    for i, port in enumerate([500, 853, 1194, 4500]):
        rows += [(i, ME, 40000 + i, "192.168.1.1", port, "S", "TCP", "", 0, "OUT"),
                 (i + .01, "192.168.1.1", port, ME, 40000 + i, "RA", "TCP", "", 0, "IN")]
    r = blindspots.find(packets(rows))
    assert r == {"encrypted_dns": [], "vpn": []}


def test_wireguard_handshake_on_any_port():
    rows = [(0, ME, 51000, "198.51.100.7", 6000, "", "UDP", "", 148, "OUT"),
            (0.05, "198.51.100.7", 6000, ME, 51000, "", "UDP", "", 92, "IN")]
    r = blindspots.find(packets(rows))
    assert [i["kind"] for i in r["vpn"]] == ["WireGuard"]


def test_one_way_wireguard_sized_packet_is_ignored():
    rows = [(0, ME, 51000, "198.51.100.7", 6000, "", "UDP", "", 148, "OUT")]
    assert blindspots.find(packets(rows))["vpn"] == []


def test_findings_include_encrypted_dns_info():
    df = packets(tcp_conv("8.8.8.8", 443, "dns.google"))
    f = report.find_findings(report.build_tcp_flows(df), report.analyze_dns(df), report.analyze_ping(df), df)
    hit = [x for x in f if x["rule"] == "encrypted_dns"]
    assert hit and hit[0]["level"] == "INFO" and "dns.google" in hit[0]["text"]
