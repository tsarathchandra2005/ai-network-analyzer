"""Floods: unsolicited traffic, few senders (block) versus many (new public IP), and no false alarms."""
import glob
import os

import numpy as np
import pandas as pd
from conftest import packets

import flood
import report
import respond

ME = "192.168.1.9"


def flood_rows(seconds, pps, sources, start=0.0, flags="S", port=None):
    rng = np.random.default_rng(1)
    rows = []
    for i in range(int(seconds * pps)):
        src = f"203.0.113.{1 + i % sources}" if sources <= 250 else f"198.51.{(i // 250) % 250}.{1 + i % 250}"
        rows.append((start + i / pps, src, 40000 + i % 20000, ME, port or int(rng.integers(1, 65535)), flags,
                     "TCP", "", 0, "IN"))
    return rows


def normal_rows(n=50):
    out = []
    for i in range(n):
        out += [(i, ME, 50000 + i, "142.250.1.1", 443, "S", "TCP", "", 0, "OUT"),
                (i + 0.02, "142.250.1.1", 443, ME, 50000 + i, "SA", "TCP", "", 0, "IN")]
    return out


def test_replies_to_this_pc_are_not_unsolicited():
    assert flood.unsolicited(packets(normal_rows())).empty


def test_a_ddos_is_found_and_advises_a_new_public_ip():
    df = packets(normal_rows() + flood_rows(15, 400, sources=1000))
    f = flood.find(df)
    assert f and f["sources"] > flood.FEW_SOURCES and f["seconds"] >= 14 and f["peak_pps"] >= 380
    assert "restarting the router" in flood.describe(f)


def test_a_dos_from_one_sender_advises_blocking():
    f = flood.find(packets(flood_rows(12, 300, sources=1)))
    assert f["sources"] == 1 and "blocking them stops it" in flood.describe(f)


def test_short_or_slow_bursts_are_not_floods():
    assert flood.find(packets(flood_rows(5, 500, sources=50))) is None        # 5 s: too short
    assert flood.find(packets(flood_rows(60, 50, sources=50))) is None        # 50 per second: too slow


def test_none_of_my_captures_has_a_flood(root):
    for f in glob.glob(os.path.join(root, "*.csv")) + glob.glob(os.path.join(root, "captures", "live-*.csv")):
        try:
            df = report.load(f)
        except Exception:
            continue
        assert flood.find(df) is None, f


def test_finding_and_response(tmp_path):
    df = packets(flood_rows(12, 300, sources=2))
    (f,) = [x for x in report.find_findings({}, {}, {}, df) if x["rule"] == "inbound_flood"]
    r = respond.Responder(mode="recommend", base_dir=str(tmp_path), lookup_owner=False, log=lambda *_: None)
    alert = {"time": 1.7e9, "when": "now", "level": "WARN", "rule": "inbound_flood", "key": ["inbound_flood"],
             "subjects": f["subjects"], "text": f["text"]}
    msg = r.handle(alert, [], {ME})
    assert msg.count("Recommended: block 203.0.113.") == 2
    many = dict(alert, subjects=[f"198.51.100.{i}" for i in range(20)])
    assert "Restart your router" in r.handle(many, [], {ME})


def test_a_ddos_after_a_dos_is_a_separate_alert():
    few = [f for f in report.find_findings({}, {}, {}, packets(normal_rows() + flood_rows(15, 400, sources=3)))
           if f["rule"] == "inbound_flood"]
    many = [f for f in report.find_findings({}, {}, {}, packets(normal_rows() + flood_rows(15, 400, sources=1000)))
            if f["rule"] == "inbound_flood"]
    assert few[0]["key"] == ("inbound_flood", "few") and many[0]["key"] == ("inbound_flood", "many")


def test_the_flood_going_on_now_is_reported_not_an_earlier_one():
    df = packets(normal_rows() + flood_rows(15, 300, sources=3) + flood_rows(15, 300, sources=1000, start=60))
    f = flood.find(df)
    assert f["sources"] > flood.FEW_SOURCES and f["seconds"] == 15        # the later, many-sender one


def test_a_flood_does_not_also_raise_a_scan_alert_per_sender():
    for n in (3, 1000):
        df = packets(normal_rows() + flood_rows(15, 400, sources=n))
        rules = [f["rule"] for f in report.find_findings(report.build_tcp_flows(df), {}, {}, df)]
        assert rules.count("inbound_flood") == 1 and "port_scan" not in rules
