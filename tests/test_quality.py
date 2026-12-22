"""Connection-quality history: measuring a period, storing it once, and naming the likely cause."""
import pandas as pd
from conftest import packets

import quality

ME = "192.168.1.9"


def connections(n, answered, servers=None, t0=0.0, rtt=0.02):
    rows = []
    for i in range(n):
        srv = (servers or [f"142.250.{i}.1"])[i % len(servers or [1])] if servers else f"142.250.{i}.1"
        t = t0 + i
        rows.append((t, ME, 50000 + i, srv, 443, "S", "TCP", "", 0, "OUT"))
        if i < answered:
            rows += [(t + rtt, srv, 443, ME, 50000 + i, "SA", "TCP", "", 0, "IN"),
                     (t + rtt + .001, ME, 50000 + i, srv, 443, "A", "TCP", "", 0, "OUT")]
    return rows


def dns(n, answered, t0=0.0):
    rows = []
    for i in range(n):
        rows.append((t0 + i, ME, 40000 + i, "1.1.1.1", 53, "", "DNS", f"query example{i}.com A", 30, "OUT"))
        if i < answered:
            rows.append((t0 + i + .01, "1.1.1.1", 53, ME, 40000 + i, "", "DNS", f"answer example{i}.com", 60, "IN"))
    return rows


def test_measure_counts_unanswered_connections_and_dns():
    r = quality.measure(packets(connections(20, 18) + dns(10, 9) + [(60, ME, 1, ME, 1, "", "UDP")]))
    assert r["connections"] == 20 and r["handshake_fail_pct"] == 10.0 and r["failed_servers"] == 2
    assert abs(r["handshake_ms"] - 20) < 1 and r["dns_fail_pct"] == 10.0 and abs(r["dns_ms"] - 10) < 1


def test_a_reply_after_a_missed_syn_ack_still_counts_as_answered():
    rows = [(0, ME, 50000, "142.250.0.1", 443, "S", "TCP", "", 0, "OUT"),
            (.05, "142.250.0.1", 443, ME, 50000, "PA", "TLS", "", 1200, "IN")] + connections(5, 5, t0=1)
    r = quality.measure(packets(rows + [(60, ME, 1, ME, 1, "", "UDP")]))
    assert r["handshake_fail_pct"] == 0.0


def test_store_keeps_each_period_once(tmp_path):
    s = quality.Store(str(tmp_path / "q.db"))
    row = {"ts": 1_700_000_000.0, "seconds": 300, "connections": 10, "handshake_ms": 20}
    assert s.add(row, "a.csv") and not s.add(row, "a.csv") and s.add(row, "live")
    assert len(s.frame()) == 2
    s.close()


def frame(**cols):
    base = {c: [None] for c in quality.COLUMNS}
    base.update({"ts": [0.0], "up_mbps": [0.1], "down_mbps": [1.0], "source": ["x"]})
    base.update({k: [v] for k, v in cols.items()})
    df = pd.DataFrame(base)
    df["time"] = pd.to_datetime(df["ts"], unit="s")
    return df.astype({c: float for c in quality.BAD} | {"failed_servers": float})


def test_causes():
    dns_only = quality.bad_periods(frame(dns_fail_pct=30, handshake_fail_pct=0, failed_servers=0))
    assert "DNS server" in dns_only[0]["cause"]
    one_server = quality.bad_periods(frame(handshake_fail_pct=20, failed_servers=1))
    assert "not your line" in one_server[0]["cause"]
    line = quality.bad_periods(frame(handshake_fail_pct=20, failed_servers=9, retrans_pct=6))
    assert "provider" in line[0]["cause"]
    busy = quality.bad_periods(frame(retrans_pct=6, down_mbps=80))
    assert "heavy use" in busy[0]["cause"]
    assert quality.bad_periods(frame(handshake_fail_pct=1, dns_fail_pct=0, retrans_pct=0.5)) == []


def test_summary_and_backfill_from_a_capture(tmp_path):
    rows = connections(30, 30) + dns(10, 10) + connections(30, 20, t0=400)
    df = packets(rows)
    df["epoch"] = df["t"] + 1_700_000_000
    path = tmp_path / "cap.csv"
    df.to_csv(path, index=False)
    s = quality.Store(str(tmp_path / "q.db"))
    assert quality.backfill([str(path)], s, log=lambda *_: None) == 2
    hist = s.frame()
    bad = quality.bad_periods(hist)
    assert len(hist) == 2 and len(bad) == 1
    text = quality.provider_summary(hist, bad)
    assert "Periods with problems: 1 (50%)" in text
    s.close()


def test_live_monitor_writes_one_row_per_five_minutes(tmp_path):
    import analyzer
    import monitor
    cfg = monitor.load_config(None)
    for section in ("devices", "beacons", "uploads"):
        cfg[section]["file"] = ""
    cfg["quality"]["file"] = str(tmp_path / "q.db")
    cfg["response"]["mode"] = "off"
    cfg["alerts"].update(log="", toast=False)
    engine = monitor.make_engine(cfg)
    t0 = 1_700_000_000.0
    for i in range(700):                          # a connection every second for ~12 minutes
        t, srv = t0 + i, f"142.250.{i % 200}.1"
        for dt, src, sp, dst, dp, fl, d in ((0, ME, 50000 + i, srv, 443, "S", "OUT"),
                                            (.02, srv, 443, ME, 50000 + i, "SA", "IN"),
                                            (.03, ME, 50000 + i, srv, 443, "A", "OUT")):
            row = {k: "" for k in analyzer.FIELDS}
            row.update(epoch=f"{t + dt:.6f}", time="00:00:00", proto="TCP", src=src, sport=str(sp), dst=dst,
                       dport=str(dp), size="54", payload="0", flags=fl, dir=d, scope="public")
            engine.buffer.writerow(row)
        engine.maybe_tick(t + .05)
    hist = engine.quality.frame()
    assert len(hist) == 2 and set(hist["source"]) == {"live"}
    assert (hist["handshake_fail_pct"] == 0).all() and (abs(hist["handshake_ms"] - 20) < 1).all()
    engine.quality.close()
