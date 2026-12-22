"""Measurements and rule-based diagnosis in report.py, including the port-scan rule's false-alarm cases."""
from conftest import packets

import report

ME, ROUTER, SERVER = "192.168.1.14", "192.168.1.1", "34.223.124.45"


def errors(findings, level="ERROR"):
    return [text for lvl, text in findings if lvl == level]


def silent_probes(ports, start=0.0, gap=0.03):
    """Each probe: two SYNs one second apart, nothing back (a router silently dropping them)."""
    rows = []
    for i, port in enumerate(ports):
        t = start + i * gap
        rows += [(t, ME, 40000 + i, ROUTER, port, "S"), (t + 1.0, ME, 40000 + i, ROUTER, port, "S")]
    return packets(rows)


# ---- latency ----------------------------------------------------------------
def test_handshake_time():
    df = packets([(0.0, ME, 50000, SERVER, 443, "S"), (0.215, SERVER, 443, ME, 50000, "SA")])
    f = next(iter(report.build_tcp_flows(df).values()))
    assert abs(report.handshake_ms(f) - 215) < 0.01


def test_dns_latency_and_unanswered_name():
    df = packets([
        (0.000, ME, 51000, "1.1.1.1", 53, "", "DNS", "query github.com"),
        (0.012, "1.1.1.1", 53, ME, 51000, "", "DNS", "response github.com", 0, "IN"),
        (1.000, ME, 51001, "8.8.8.8", 53, "", "DNS", "query example.com"),
        (2.000, ME, 51002, "1.1.1.1", 53, "", "DNS", "query example.com"),
    ])
    dns = report.analyze_dns(df)
    assert dns[("github.com", "1.1.1.1")]["answered"] == 1
    assert abs(dns[("github.com", "1.1.1.1")]["lat"][0] - 12) < 0.01
    found = errors(report.find_problems({}, dns, {}))
    assert len(found) == 1 and "example.com" in found[0] and "2 server(s)" in found[0]


def test_ping_rtt_and_loss():
    rows = []
    for seq in range(1, 5):
        rows.append((seq, ME, None, "8.8.8.8", None, "", "ICMP", f"echo-request id=1 seq={seq}", 0, "OUT"))
        if seq != 3:                                                     # one lost
            rows.append((seq + 0.017, "8.8.8.8", None, ME, None, "", "ICMP", f"echo-reply id=1 seq={seq}", 0, "IN"))
    ping = report.analyze_ping(packets(rows))
    assert ping["8.8.8.8"]["sent"] == 4 and len(ping["8.8.8.8"]["rtt"]) == 3
    assert any("1 of 4 pings" in t for t in errors(report.find_problems({}, {}, ping), "WARN"))


# ---- connection rules -------------------------------------------------------
def test_syn_never_answered():
    df = packets([(t, ME, 50000, SERVER, 80, "S") for t in (0, 1, 3, 7, 15)])
    found = errors(report.find_problems(report.build_tcp_flows(df), {}, {}))
    assert len(found) == 1 and "never answered 5 SYN" in found[0]


def test_connection_refused():
    df = packets([(0, ME, 50000, SERVER, 81, "S"), (0.02, SERVER, 81, ME, 50000, "RA"),
                  (0.5, ME, 50000, SERVER, 81, "S"), (0.52, SERVER, 81, ME, 50000, "RA")])
    found = errors(report.find_problems(report.build_tcp_flows(df), {}, {}))
    assert len(found) == 1 and "refused" in found[0]


# ---- port scan --------------------------------------------------------------
def test_port_scan_is_one_finding_not_one_per_port():
    flows = report.build_tcp_flows(silent_probes(range(1, 1025)))
    scans = report.find_port_scans(flows)
    assert len(scans) == 1 and scans[0][:3] == (ME, ROUTER, 1024)
    findings = report.find_problems(flows, {}, {})
    assert errors(findings) == []                       # silent probes are explained by the scan
    assert len([t for t in errors(findings, "WARN") if "port scan" in t]) == 1


def test_slow_trickle_of_failing_ports_is_a_slow_scan():
    # Once "not a scan" (fewer than 20 ports in any 10 s). Since the detection lab showed a 1-port-per-15-s scan
    # getting through, 20+ different ports on one host with nearly all probes failing count as a slow scan.
    scans = report.find_port_scans(report.build_tcp_flows(silent_probes(range(1, 40), gap=2.0)))
    assert len(scans) == 1 and scans[0][2] == 39 and scans[0][4] == []


def test_many_connections_to_few_ports_is_not_a_scan():
    ports = [80, 443, 8080] * 50
    assert report.find_port_scans(report.build_tcp_flows(silent_probes(ports, gap=0.05))) == []


def test_two_separate_scans_are_two_alerts():
    df = silent_probes(range(1, 101))
    df2 = silent_probes(range(1, 101), start=300.0)
    df2["sport"] += 1000
    scans = report.find_port_scans(report.build_tcp_flows(report.pd.concat([df, df2], ignore_index=True)))
    assert len(scans) == 2


def test_scan_resets_are_not_a_second_alert():
    """Seen live: scanning the router, the open ports answered and were reset, which also fired many_resets."""
    rows = []
    for i, port in enumerate(range(1, 101)):
        t, sport = i * 0.03, 40000 + i
        rows.append((t, ME, sport, ROUTER, port, "S"))
        if port in (21, 80, 443, 8080, 8443, 22):                   # open: SYN-ACK, then the scanner resets
            rows += [(t + 0.005, ROUTER, port, ME, sport, "SA"), (t + 0.006, ME, sport, ROUTER, port, "RA")]
        else:
            rows.append((t + 1.0, ME, sport, ROUTER, port, "S"))
    findings = report.find_findings(report.build_tcp_flows(packets(rows)), {}, {})
    assert [f["rule"] for f in findings] == ["port_scan"]


def established(i, reset_by=None, port=443):
    """One connection; reset_by is None, 'client' or 'server'."""
    sport, t = 50000 + i, i * 0.5
    rows = [(t, ME, sport, SERVER, port, "S"), (t + 0.02, SERVER, port, ME, sport, "SA")]
    if reset_by == "client":
        rows.append((t + 0.1, ME, sport, SERVER, port, "RA"))
    elif reset_by == "server":
        rows.append((t + 0.1, SERVER, port, ME, sport, "R"))
    return rows


def resets_finding(rows):
    return [f for f in report.find_findings(report.build_tcp_flows(packets(rows)), {}, {})
            if f["rule"] == "many_resets"]


def test_resets_sent_by_this_pc_are_normal():
    rows = sum((established(i, "client" if i < 15 else None) for i in range(20)), [])
    assert resets_finding(rows) == []


def test_many_resets_from_the_other_side_alert():
    rows = sum((established(i, "server" if i < 8 else None) for i in range(20)), [])
    found = resets_finding(rows)
    assert len(found) == 1 and "8 of 20 connections were reset by the other side" in found[0]["text"]
    assert f"mostly by {SERVER}:443 (8)" in found[0]["text"]


def test_a_few_server_resets_among_many_connections_are_normal():
    rows = sum((established(i, "server" if i < 6 else None) for i in range(100)), [])
    assert resets_finding(rows) == []                     # 6% of connections, like my live captures


def test_old_captures_without_newer_columns_still_load_and_report(tmp_path):
    """Seen with the netanalyzer command: a capture from before payload sizes were recorded crashed the report."""
    old = tmp_path / "old.csv"
    old.write_text("time,proto,src,sport,dst,dport,size,flags,dir,info\n"
                   "10:00:00.000,TCP,192.168.1.10,50000,8.8.8.8,443,60,S,OUT,\n"
                   "10:00:00.020,TCP,8.8.8.8,443,192.168.1.10,50000,60,SA,IN,\n", encoding="utf-8")
    df = report.load(str(old))
    assert list(df["payload"]) == [6, 6]                          # estimated from the frame size
    report.find_findings(report.build_tcp_flows(df), report.analyze_dns(df), report.analyze_ping(df), df)


def test_slow_scan_spread_over_minutes_is_found_but_working_ports_are_not():
    import report
    from conftest import packets
    slow = []
    for i in range(25):                              # one port every 12 s: never 20 ports within 10 s
        slow += [(i * 12.0, "192.168.1.66", 41000 + i, "192.168.1.8", 100 + i, "S"),
                 (i * 12.0 + .001, "192.168.1.8", 100 + i, "192.168.1.66", 41000 + i, "RA")]
    scans = report.find_port_scans(report.build_tcp_flows(packets(slow)))
    assert [(c, s, n) for c, s, n, *_ in scans] == [("192.168.1.66", "192.168.1.8", 25)]
    ok = []                                          # 25 ports that all answer: a service, not a scan
    for i in range(25):
        ok += [(i * 12.0, "192.168.1.9", 42000 + i, "10.0.0.5", 8000 + i, "S"),
               (i * 12.0 + .001, "10.0.0.5", 8000 + i, "192.168.1.9", 42000 + i, "SA")]
    assert report.find_port_scans(report.build_tcp_flows(packets(ok))) == []
