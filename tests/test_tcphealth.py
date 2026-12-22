"""TCP health: retransmissions vs duplicate frames, keep-alives, zero window, latency spikes."""
from conftest import packets

import report
import tcphealth

ME, SRV = "192.168.1.20", "104.16.123.96"


def conn(segments, rtt=0.020, port=50000, win=65535, process="chrome.exe", start=0.0):
    """A download: handshake, then server data segments [(t, rel_seq, length)] and this PC's ACKs."""
    rows = [(start, ME, port, SRV, 443, "S", "TCP", "", 0, "OUT"),
            (start + rtt, SRV, 443, ME, port, "SA", "TCP", "", 0, "IN"),
            (start + rtt + 0.001, ME, port, SRV, 443, "A", "TCP", "", 0, "OUT")]
    seqs = [1000, 5000, 1001]                               # client ISN 1000, server ISN 5000
    acks = [0, 1001, 5001]
    wins = [win, 65535, win]
    for t, rel, n in segments:
        rows.append((start + t, SRV, 443, ME, port, "PA", "TLS", "", n, "IN"))
        seqs.append(5001 + rel)
        acks.append(1001)
        wins.append(65535)
    df = packets(rows)
    df["seq"], df["ack"], df["win"], df["process"] = seqs, acks, wins, process
    return df


def stats(df):
    return tcphealth.totals(tcphealth.analyze(df))


def test_clean_download():
    t = stats(conn([(0.1 + i * 0.001, i * 1000, 1000) for i in range(50)]))
    assert (t["in_data"], t["retrans"], t["up_dup"] + t["down_dup"]) == (50, 0, 0)


def test_real_retransmission_comes_after_a_round_trip():
    segs = [(0.1, 0, 1000), (0.101, 1000, 1000), (0.4, 0, 1000)]       # resent 300 ms later (RTT 20 ms)
    t = stats(conn(segs))
    assert t["in_retrans"] == 1 and t["down_dup"] == 0


def test_same_frame_twice_within_microseconds_is_not_loss():
    """Seen live on Wi-Fi: repeats 0.00-0.01 ms apart, half of an apparent 3.9% 'loss'."""
    segs = [(0.1, 0, 1000), (0.10001, 0, 1000), (0.101, 1000, 1000), (0.11, 1000, 1000)]   # 10 ms < RTT
    t = stats(conn(segs))
    assert t["retrans"] == 0 and t["down_dup"] == 2


def test_keepalives_are_not_retransmissions():
    segs = [(0.1, 0, 1000)] + [(1.0 + i, 999, 1) for i in range(10)]   # 1 byte just below the next sequence
    t = stats(conn(segs))
    assert t["retrans"] == 0 and t["down_keepalive"] == 10


def test_out_of_order_data_fills_a_gap():
    t = stats(conn([(0.1, 0, 1000), (0.102, 2000, 1000), (0.103, 1000, 1000)]))
    assert t["down_ooo"] == 1 and t["retrans"] == 0


def test_old_captures_without_sequence_numbers():
    df = packets([(0, ME, 50000, SRV, 443, "S")])
    assert tcphealth.analyze(df) == {}
    assert tcphealth.analyze(df.assign(seq=float("nan"))) == {}


def findings(df):
    return {f["rule"]: f for f in report.find_findings(report.build_tcp_flows(df), {}, {}, df)}


def test_loss_finding_needs_enough_data_and_rate():
    segs = [(0.1 + i * 0.001, i * 1000, 1000) for i in range(400)]
    lossy = segs + [(1.0 + i * 0.01, i * 1000, 1000) for i in range(12)]       # 12 of 412 resent: 2.9%
    f = findings(conn(lossy))
    assert "tcp_retrans" in f and f["tcp_retrans"]["level"] == "WARN"
    assert "2.9% of TCP data packets had to be sent again (12 of 412)" in f["tcp_retrans"]["text"]
    assert "(chrome.exe)" in f["tcp_retrans"]["text"] and "Received by this PC: 2.9%" in f["tcp_retrans"]["text"]
    healthy = segs + [(1.0 + i * 0.01, i * 1000, 1000) for i in range(3)]      # 0.7%
    assert "tcp_retrans" not in findings(conn(healthy))
    small = segs[:100] + [(1.0 + i * 0.01, i * 1000, 1000) for i in range(10)]  # 9% but only 110 segments
    assert "tcp_retrans" not in findings(conn(small))


def test_zero_window_from_this_pc_blames_the_program_not_the_network():
    f = findings(conn([(0.1, 0, 1000)], win=0, process="python.exe"))
    assert f["zero_window_local"]["level"] == "INFO"
    assert "in python.exe" in f["zero_window_local"]["text"] and "not a network one" in f["zero_window_local"]["text"]


def test_latency_spikes_to_the_same_server():
    import pandas as pd
    df = pd.concat([conn([], rtt=rtt, port=50000 + i, start=i * 5.0) for i, rtt in enumerate([0.017, 0.020, 0.124])],
                   ignore_index=True)
    f = findings(df)
    assert "latency_spikes" in f and "17-124 ms" in f["latency_spikes"]["text"]
    steady = pd.concat([conn([], rtt=rtt, port=50000 + i, start=i * 5.0) for i, rtt in enumerate([0.017, 0.020, 0.030])],
                       ignore_index=True)
    assert "latency_spikes" not in findings(steady)
