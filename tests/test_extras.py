"""Digest, start with Windows, shareable report, drift check and fast capture."""
import json
import os
import time

import numpy as np
import pandas as pd
from conftest import packets

import autostart
import digest
import drift
import fastcap
import share

ME = "192.168.1.9"


# ---------------------------------------------------------------- digest
def test_digest_sums_up_the_period(tmp_path):
    now = time.time()
    alerts = tmp_path / "alerts.jsonl"
    with open(alerts, "w", encoding="utf-8") as f:
        for t, rule, text in ((now - 3600, "port_scan", "Possible port scan: 192.168.1.66 probed 40 ports. More."),
                              (now - 1800, "syn_unanswered", "x never answered"),
                              (now - 9 * 86400, "port_scan", "old one"),
                              (now - 60, "test", "test alert")):
            f.write(json.dumps({"time": t, "when": "w", "level": "WARN", "rule": rule, "subjects": [], "text": text}) + "\n")
        f.write("{half a line")
    devices = tmp_path / "devices.json"
    devices.write_text(json.dumps({"aa:bb:cc:00:00:01": {"first_seen": now - 100, "ips": ["192.168.1.66"],
                                                          "name": "Galaxy-S23", "vendor": ""},
                                   "aa:bb:cc:00:00:02": {"first_seen": now - 30 * 86400, "ips": ["192.168.1.2"]},
                                   "_meta": {"learned_seconds": 600}}))
    d = digest.collect(now - 86400, alerts=str(alerts), devices=str(devices), responses="", quality_db="")
    assert d["alerts"] == {"port_scan": 1, "syn_unanswered": 1} and len(d["security"]) == 1
    t = digest.text(d)
    assert "1 security alert(s)" in t and "Possible port scan: 192.168.1.66 probed 40 ports." in t
    assert "Galaxy-S23 (192.168.1.66)" in t and "old one" not in t
    assert "<li>" in digest.to_html(d)


def test_digest_with_nothing_says_so(tmp_path):
    d = digest.collect(time.time() - 86400, alerts="", devices="", responses="", quality_db="")
    assert digest.verdict(d) == "All quiet." and "Nothing recorded" in digest.text(d)


# ---------------------------------------------------------------- start with Windows
def test_autostart_uses_the_startup_folder_without_admin_and_a_task_for_the_digest():
    mon, dig = autostart.commands("08:30", python=r"C:\venv\pythonw.exe", folder=r"C:\Startup")
    assert mon[0] == "powershell" and "NetAnalyzer Monitor.lnk" in mon[-1] and "run-monitor" in mon[-1]
    assert "WindowStyle=7" in mon[-1]                                  # minimised, no window in the way
    assert dig[:6] == ["schtasks", "/Create", "/F", "/TN", "NetAnalyzer\\Digest", "/SC"]
    assert "DAILY" in dig and "08:30" in dig and dig[-1].endswith("run-digest")
    adm, wk = autostart.commands("09:00", weekly=True, admin=True, python="py")
    assert "ONLOGON" in adm and "HIGHEST" in adm
    assert "WEEKLY" in wk and wk[-2:] == ["/D", "MON"] and "--days 7" in wk[wk.index("/TR") + 1]
    assert len(autostart.commands("", python="py")) == 1


def test_shortcut_paths_with_quotes_are_escaped():
    cmd = autostart.shortcut_command(python="C:\\it's\\pythonw.exe", folder="C:\\x")
    assert "C:\\it''s\\pythonw.exe" in cmd[-1]


# ---------------------------------------------------------------- shareable report
def test_share_report_is_self_contained_masked_and_hashed(tmp_path):
    rows = [(i * 0.5, ME, 50000 + i, "142.250.1.1", 443, "S", "TCP", "", 0, "OUT") for i in range(10)]
    rows += [(i * 0.5 + .02, "142.250.1.1", 443, ME, 50000 + i, "SA", "TCP", "", 0, "IN") for i in range(10)]
    rows += [(6, "192.168.1.1", 0, "ff:ff", 0, "", "ARP", "who-has aa:bb:cc:dd:ee:ff", 0, "IN")]
    df = packets(rows)
    df["epoch"] = df["t"] + 1_700_000_000
    df["scope"] = "public"
    path = tmp_path / "cap.csv"
    df.to_csv(path, index=False)
    page = share.build(str(path), title="Test <report>", masked=True)
    assert page.startswith("<!DOCTYPE html>") and "Test &lt;report&gt;" in page
    assert share.sha256(str(path)) in page and "192.168.1." not in page and "aa:bb:cc:dd:ee:ff" not in page
    assert "<h2>Capture summary</h2>" in page and "data:image/png;base64," in page
    assert "http://" not in page and "https://" not in page                 # nothing loaded from outside


# ---------------------------------------------------------------- drift
def test_drift_share_and_verdicts():
    profile = {"p005": {"a": 0.0, "b": 0.0}, "p995": {"a": 1.0, "b": 1.0}, "ood_threshold": 2}
    fl = pd.DataFrame({"a": [0.5, 5, 5, -1], "b": [0.5, 5, 0.5, -1]})
    assert drift.ood_share(fl, profile, ["a", "b"]) == 0.5
    t = pd.DataFrame({"unusual": [0.02, 0.03], "new_programs": [0.01, 0.0], "unlike_training": [0.02, 0.03]})
    v = drift.verdicts(t, expected_ood=0.02)
    assert v[0].startswith("Learned normal: still fits") and v[1].startswith("Trained classifier: fits")
    t2 = pd.DataFrame({"unusual": [0.3], "new_programs": [0.4], "unlike_training": [0.2]})
    v2 = drift.verdicts(t2, expected_ood=0.02)
    assert "out of date" in v2[0] and "less trust" in v2[1]


# ---------------------------------------------------------------- fast capture
class FakeMap:
    def __init__(self):
        self.ports, self.names, self.calls = {}, {}, 0
        self.namer = lambda pid: {1: "curl.exe", 2: ""}[pid]

    def refresh(self):
        self.calls += 1
        self.ports = {("tcp", 50000): (1, 0)} if self.calls == 1 else {("udp", 5353): (2, 0)}


def test_recorded_programs_remember_ports_after_the_connection_closed():
    r = fastcap.RecordedPrograms(FakeMap())
    r.snapshot()
    r.snapshot()                                        # the connection is gone from the live table now
    assert r.lookup("tcp", 50000) == "curl.exe" and r.lookup("udp", 5353) == ""
    assert (r.lookups, r.hits) == (2, 1)


def test_saved_packets_become_the_usual_csv_with_program_names(tmp_path, monkeypatch):
    from scapy.all import IP, TCP, Ether, Raw, wrpcap
    import analyzer
    import report
    monkeypatch.setattr(analyzer, "get_local_ips", lambda: {ME})
    pk = [Ether() / IP(src=ME, dst="142.250.1.1") / TCP(sport=50000, dport=443, flags="S", seq=1),
          Ether() / IP(src="142.250.1.1", dst=ME) / TCP(sport=443, dport=50000, flags="SA", seq=7, ack=2),
          Ether() / IP(src=ME, dst="142.250.1.1") / TCP(sport=50000, dport=443, flags="PA", seq=2) / Raw(b"x" * 500)]
    for i, p in enumerate(pk):
        p.time = 1_700_000_000 + i * 0.01
    pcap = str(tmp_path / "f.pcap")
    wrpcap(pcap, pk)
    r = fastcap.RecordedPrograms(FakeMap())
    r.snapshot()
    out = str(tmp_path / "f.csv")
    assert fastcap.to_csv(pcap, out, r, log=lambda *_: None) == 3
    df = report.load(out)
    assert list(df["dir"]) == ["OUT", "IN", "OUT"] and set(df["process"]) == {"curl.exe"}
    assert df["payload"].tolist()[-1] == 500 and np.isclose(df["t"].iloc[0], 1_700_000_000)
