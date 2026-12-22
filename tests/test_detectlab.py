"""Detection lab: generated attacks parse like real captures, results are attributed correctly, and the
ATT&CK Navigator layer is well formed. (The full lab replays minutes of traffic: run it with detectlab.py.)"""
import random

import detectlab as L
import report

NET = L.Net("192.168.1.8", "f0:68:e3:00:00:01", "192.168.1.1", "aa:bb:cc:00:00:01", "4.2.2.1")
SC = {s[0]: s for s in L.SCENARIOS}


def frame(sid, t0=1_700_000_000.0):
    pk, progs = L.generate(SC[sid][7], SC[sid][8], t0, NET, random.Random(1))
    rows = L.to_rows(pk, {NET.me}, progs)
    import monitor
    return rows, monitor.to_frame(rows, t0 + 3600, settle=0)


def rules(df):
    return {f["rule"] for f in report.find_findings(report.build_tcp_flows(df), report.analyze_dns(df),
                                                   report.analyze_ping(df), df)}


def test_every_scenario_is_mapped_to_att_and_ck_and_has_a_generator():
    for sid, name, tech, tname, tactic, rule, evasion, kind, p in L.SCENARIOS:
        assert tech.startswith("T1") and tactic and rule
        pk, _ = L.generate(kind, p, 0.0, NET, random.Random(0))
        assert pk and all(hasattr(x, "time") for x in pk)


def test_generated_attacks_trip_the_real_rules():
    assert "port_scan" in rules(frame("scan")[1])
    assert "lan_sweep" in rules(frame("sweep")[1])
    from scapy.all import ARP, Ether
    import monitor
    real = Ether(src=NET.router_mac, dst=NET.me_mac) / ARP(op=2, hwsrc=NET.router_mac, psrc=NET.router,
                                                           hwdst=NET.me_mac, pdst=NET.me)
    real.time = 1_699_999_990.0                    # the router's real MAC, seen first (the background does this)
    rows = L.to_rows([real], {NET.me}, {}) + frame("arpspoof")[0]
    assert "arp_conflict" in rules(monitor.to_frame(rows, 1_700_003_600, settle=0))
    assert "dns_tunnel" in rules(frame("dnstunnel")[1])
    assert "inbound_flood" in rules(frame("flood")[1])


def test_rows_look_captured_program_names_and_simulated_internet():
    rows, df = frame("exfil")
    out = [r for r in rows if r["dir"] == "OUT"]
    assert out and {r["process"] for r in out} == {"svch0st.exe"} and {r["scope"] for r in rows} == {"public"}
    import uploads
    t = uploads.totals(df)[0]
    assert 79 * uploads.MB < t["sent"] < 81 * uploads.MB          # counted from sequence numbers: 1 in 40 kept


def test_alert_matching_uses_the_flood_kind_and_subjects():
    few = {"rule": "inbound_flood", "key": ["inbound_flood", "few"], "subjects": ["198.18.0.1"], "text": ""}
    assert L.matches(few, "inbound_flood", ["few", "198.18."]) and not L.matches(few, "inbound_flood", ["many"])
    scan = {"rule": "port_scan", "key": ["port_scan", "192.168.1.61"], "subjects": ["192.168.1.61"], "text": ""}
    assert L.matches(scan, "port_scan", ["192.168.1.61"]) and not L.matches(scan, "port_scan", ["192.168.1.71"])


def test_navigator_layer_and_markdown():
    res = {"background": "bg.csv", "minutes": 19, "background_packets": 10, "baseline_alerts": 0, "baseline_rules": {},
           "unexplained_alerts": [], "results": [
               {"scenario": "scan", "technique": "T1046", "expected_rule": "port_scan", "evasion": False,
                "detected": True, "time_to_detect_s": 31.0, "alerts": 1},
               {"scenario": "slow scan", "technique": "T1046", "expected_rule": "port_scan", "evasion": True,
                "detected": False, "time_to_detect_s": None, "alerts": 0},
               {"scenario": "tunnel", "technique": "T1071.004", "expected_rule": "dns_tunnel", "evasion": False,
                "detected": True, "time_to_detect_s": 16.0, "alerts": 1}]}
    layer = L.navigator_layer(res)
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
    score = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert score == {"T1046": 50, "T1071.004": 100}                # amber: the slow variant was missed
    md = L.markdown(res)
    assert "| scan | T1046 | port_scan | yes | 31.0 s | 1 |" in md and "Caught 2 of 2 attacks" in md
