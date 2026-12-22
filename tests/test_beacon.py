"""Beaconing: scoring, what counts as a check-in, learning known rhythms, and slow beacons in the live monitor."""
import json

import numpy as np
import pandas as pd
from conftest import packets

import beacon
import monitor
import report

ME, C2, CDN = "192.168.1.8", "45.155.205.233", "104.16.124.96"


def checkins(times, ip=C2, port=443, process="evil.exe", size=200, per_burst=1, proto_flags="PA"):
    rows = []
    for t in times:
        for k in range(per_burst):                                   # a check-in can be several packets
            rows.append((t + k * 0.05, ME, 50000, ip, port, proto_flags, "TLS", "", size, "OUT"))
    df = packets(rows)
    df["process"] = process
    return df


def test_a_timer_scores_high():
    b = beacon.score(np.arange(0, 600, 30.0), [200] * 20)
    assert b["score"] >= 0.99 and b["interval"] == 30 and b["events"] == 20


def test_jitter_lowers_the_score_and_human_timing_is_not_a_beacon():
    rng = np.random.default_rng(1)
    jittered = np.cumsum(30 * (1 + rng.uniform(-0.1, 0.1, 30)))           # +/-10%: still a timer
    assert beacon.score(jittered, [200] * 30)["score"] >= beacon.BEACON_SCORE
    human = np.cumsum(rng.exponential(30, 30))                           # someone clicking around
    assert beacon.score(human, rng.integers(100, 5000, 30))["score"] < beacon.BEACON_SCORE


def test_too_few_too_fast_or_too_short_is_not_judged():
    assert beacon.score(np.arange(0, 150, 30.0), [1] * 5) is None             # 5 check-ins
    assert beacon.score(np.arange(0, 60, 0.1), [1] * 600) is None             # streaming
    assert beacon.score(np.arange(0, 9, 1.5), [50] * 6) is None               # retries over 7.5 s (seen live)


def test_one_burst_is_one_checkin_and_downloads_do_not_count():
    df = checkins(np.arange(0, 300, 20.0), per_burst=4)                   # 4 packets per check-in
    (b,) = beacon.analyze(df)
    assert b["events"] == 15 and b["interval"] == 20 and b["bytes_median"] == 800
    acks = checkins(np.arange(0, 300, 20.0), size=0, proto_flags="A")    # pure ACKs of a download
    assert beacon.analyze(acks) == []


def test_name_from_tls_and_description():
    df = checkins(np.arange(0, 300, 20.0), ip=CDN, process="python.exe")
    df.loc[0, "info"] = "ClientHello SNI=www.cloudflare.com TLS1.3"
    (b,) = beacon.analyze(df)
    assert b["name"] == "www.cloudflare.com"
    assert beacon.describe(b).startswith("python.exe -> www.cloudflare.com every 20 s (15 check-ins")


def test_memory_learns_then_alerts_once_and_remembers(tmp_path):
    path = str(tmp_path / "beacons.json")
    known = {"process": "claude.exe", "proto": "tcp", "ip": "160.79.104.10", "port": 443, "name": "",
             **beacon.score(np.arange(0, 120, 1.0), [1] * 120)}
    new = {**known, "process": "evil.exe", "ip": C2, "interval": 30.0}
    m = beacon.Memory(path, learn_seconds=600, log=lambda *_: None)
    assert m.check([known], now=0) == [] and m.learning
    assert m.check([known], now=700) == [] and not m.learning
    (f,) = m.check([known, new], now=800)
    assert f["rule"] == "new_beacon" and f["key"] == ("new_beacon", "evil.exe", C2, 443)
    assert "New regular check-in: evil.exe" in f["text"]
    assert m.check([known, new], now=900) == []
    again = beacon.Memory(path, learn_seconds=600, log=lambda *_: None)
    assert not again.learning and again.check([known, new], now=1000) == []
    assert set(json.load(open(path))) - {"_meta"} == {"claude.exe|160.79.104.10|443", f"evil.exe|{C2}|443"}


def rows_for(times, ip=C2, process="evil.exe"):
    out = []
    for t in times:
        r = {k: "" for k in monitor.analyzer.FIELDS}
        r.update(epoch=f"{t:.6f}", src=ME, sport="50000", dst=ip, dport="443", flags="PA", proto="TLS",
                 size="254", payload="200", dir="OUT", process=process)
        out.append(r)
    return out


def test_monitor_finds_a_slow_beacon_its_5_minute_window_alone_cannot_show(tmp_path):
    """Every 2 minutes for 20 minutes: each 5-minute check sees only 2-3 check-ins; the tracker remembers them."""
    cfg = monitor.load_config(None, env={})

    class Collect:
        alerts = []

        def send(self, alerts):
            self.alerts += alerts

    ch = Collect()
    manager = monitor.AlertManager("WARN", 1800, monitor.Allowlist(), [ch])
    eng = monitor.Engine(cfg, monitor.PacketBuffer(100_000), manager,
                         beacons=(beacon.Tracker(), beacon.Memory("", learn_seconds=0, log=lambda *_: None)))
    t0 = 1_700_000_000.0
    background = rows_for(t0 + np.array([0.0, 7, 19, 26, 41, 58, 63]), ip="142.250.1.1", process="firefox.exe")
    bot = rows_for(t0 + 100 + np.arange(0, 1200, 120.0))       # installed after the monitor started
    for r in sorted(background + bot, key=lambda r: float(r["epoch"])):
        eng.buffer.writerow(r)
        eng.maybe_tick(float(r["epoch"]))
    eng.tick(t0 + 1310)
    rules = [a["rule"] for a in ch.alerts]
    assert rules == ["new_beacon"] and "evil.exe -> 45.155.205.233:443 every 120 s" in ch.alerts[0]["text"]


def test_report_shows_beacons_as_information_only():
    df = checkins(np.arange(0, 300, 20.0))
    found = report.find_findings(report.build_tcp_flows(df), {}, {}, df)
    beacons = [f for f in found if f["rule"] == "beaconing"]
    assert len(beacons) == 1 and beacons[0]["level"] == "INFO" and "evil.exe" in beacons[0]["text"]


def _b(process, ip, interval, first, port=443, name=""):
    return {"process": process, "proto": "tcp", "ip": ip, "port": port, "name": name, "first": first,
            **beacon.score(np.arange(0, 600, interval), [100] * len(np.arange(0, 600, interval)))}


def test_slow_heartbeat_that_began_during_learning_is_learned_not_alerted():
    """Seen live: Discord's 41 s heartbeat needs ~4 min to show 6 check-ins, so it appeared after a 3 min learning
    period and was reported as new."""
    m = beacon.Memory("", learn_seconds=180, log=lambda *_: None)
    m.check([], now=0)
    m.check([], now=190)                                                        # learning over
    discord = _b("Discord.exe", "162.159.133.234", 41.25, first=20)            # beating since t=20
    assert m.check([discord], now=250) == []
    bot = _b("python.exe", "104.16.123.96", 5, first=200)                      # started after learning
    assert [f["rule"] for f in m.check([discord, bot], now=300)] == ["new_beacon"]


def test_known_program_moving_to_another_server_of_its_service_is_not_new():
    m = beacon.Memory("", learn_seconds=0, log=lambda *_: None)
    m.check([_b("Discord.exe", "162.159.133.234", 41.25, first=0)], now=0)      # learned
    moved = _b("Discord.exe", "162.159.138.232", 41.25, first=500)             # reconnected elsewhere
    assert m.check([moved], now=600) == []
    other_net = _b("Discord.exe", "45.155.205.233", 30, first=700)             # same program, another network
    assert [f["rule"] for f in m.check([other_net], now=800)] == ["new_beacon"]
    unnamed = _b("", "162.159.140.1", 60, first=900)                           # no program name: exact match only
    assert [f["rule"] for f in m.check([unnamed], now=1000)] == ["new_beacon"]


def test_beacon_learning_adds_up_across_runs(tmp_path):
    path = str(tmp_path / "beacons.json")
    m = beacon.Memory(path, learn_seconds=600, log=lambda *_: None)
    m.check([], now=0)
    m.check([], now=100)                                               # stopped after 100 s
    again = beacon.Memory(path, learn_seconds=600, log=lambda *_: None)
    assert again.learning and again.learned == 100
    bot = _b("python.exe", "104.16.123.96", 5, first=5000)
    assert again.check([bot], now=5000) == []                          # learned: still in the learning period


def test_timed_dns_lookups_are_not_beacons_to_the_resolver():
    import beacon as b
    tr = b.Tracker(history=float("inf"))
    tr.ingest([(i * 163.0, "NVIDIA Overlay.exe", "udp", "4.2.2.1", 53, 40, "") for i in range(8)])
    tr.ingest([(2000 + i * 30.0, "evil.exe", "tcp", "198.51.100.7", 443, 180, "") for i in range(8)])
    found = tr.beacons()
    assert [x["port"] for x in found] == [443]
