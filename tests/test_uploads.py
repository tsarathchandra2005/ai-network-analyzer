"""Large uploads: per-program totals, the whole-capture check, the learned live check and the response."""
import pandas as pd

import report
import respond
import uploads

ME, CLOUD, EVIL = "192.168.1.9", "142.250.1.1", "45.155.205.233"
MB = uploads.MB


def frame(rows):
    """rows: (t, src, dst, dir, payload, process, info)."""
    return pd.DataFrame([{"t": t, "src": s, "dst": d, "dir": di, "payload": p, "process": pr, "info": inf,
                          "scope": "public", "sport": 50000, "dport": 443, "flags": "PA", "proto": "TLS",
                          "size": p + 54}
                         for t, s, d, di, p, pr, inf in rows])


def upload(dst, mb, process="rclone.exe", back_mb=0.5, sni=""):
    rows = [(0, ME, dst, "OUT", 300, process, f"SNI={sni}" if sni else "")]
    n = int(mb * MB / 1400)
    rows += [(i * 0.001, ME, dst, "OUT", 1400, process, "") for i in range(n)]
    rows += [(i * 0.01, dst, ME, "IN", 1000, "", "") for i in range(int(back_mb * MB / 1000))]
    return rows


def test_totals_name_the_destination_and_credit_replies_to_the_program():
    t = uploads.totals(frame(upload(EVIL, 2, sni="files.example.net")))
    assert t[0]["process"] == "rclone.exe" and t[0]["destination"] == "files.example.net"
    assert t[0]["sent"] > 1.9 * MB and 0.4 * MB < t[0]["received"] < 0.6 * MB
    assert t[0]["ips"] == [EVIL]


def test_download_heavy_and_balanced_traffic_is_not_an_upload():
    df = frame(upload(CLOUD, 60, process="teams.exe", back_mb=60))      # a video call: both ways
    assert uploads.find(df) == []
    assert uploads.find(frame(upload(EVIL, 60))) != []


def test_report_shows_big_uploads_as_info():
    df = frame(upload(EVIL, 60))
    f = [x for x in report.find_findings({}, {}, {}, df) if x["rule"] == "big_uploads"]
    assert f and f[0]["level"] == "INFO" and "rclone.exe uploaded" in f[0]["text"]


def test_memory_learns_then_alerts_on_far_bigger_uploads(tmp_path):
    path = str(tmp_path / "uploads.json")
    m = uploads.Memory(path, learn_seconds=60, log=lambda *_: None, min_mb=5)
    assert m.check(frame(upload(CLOUD, 8, process="onedrive.exe")), 0) == []      # learning: no alerts
    assert m.check(frame([]), 61) == []
    assert not m.learning and m.usual["onedrive.exe"] > 7 * MB
    # the same program uploading about as much as usual is fine; 3x more is not
    assert m.check(frame(upload(CLOUD, 10, process="onedrive.exe")), 90) == []
    found = m.check(frame(upload(CLOUD, 40, process="onedrive.exe")), 120)
    assert [f["rule"] for f in found] == ["large_upload"] and found[0]["level"] == "WARN"
    # a new program goes straight to the minimum
    found = m.check(frame(upload(EVIL, 6, process="svch0st.exe")), 150)
    assert found and found[0]["subjects"][:2] == [EVIL, "svch0st.exe"]
    # an alerting upload does not become the new usual, and learning progress survives a restart
    again = uploads.Memory(path, learn_seconds=60, log=lambda *_: None, min_mb=5)
    assert not again.learning and "svch0st.exe" not in again.usual
    assert again.usual["onedrive.exe"] < 12 * MB


def test_response_recommends_blocking_outbound_and_names_the_program(tmp_path):
    r = respond.Responder(mode="recommend", minutes=60, protected=[ME], gateway="192.168.1.1", interface="Wi-Fi",
                          lookup_owner=False, base_dir=str(tmp_path), log=lambda *_: None)
    a = {"time": 1.0, "when": "now", "level": "WARN", "rule": "large_upload", "key": ["large_upload"],
         "subjects": ["files.example.net", "svch0st.exe", EVIL], "text": "t"}
    msg = r.handle(a, [], {ME})
    assert "dir=out" in msg and f"remoteip={EVIL}" in msg and "taskkill /IM svch0st.exe" in msg


def test_sequence_numbers_count_bytes_the_capture_missed():
    # 20 MB sent, but only every 10th packet captured (a fast upload outruns the capture); seq wraps past 2**32
    start = 2**32 - 5000
    rows = [{"t": i * .001, "src": ME, "dst": EVIL, "dir": "OUT", "payload": 1400, "process": "x.exe", "info": "",
             "scope": "public", "sport": 50000, "dport": 443, "flags": "PA", "proto": "TLS", "size": 1454,
             "seq": (start + i * 1400) % 2**32}
            for i in range(0, int(20 * MB / 1400), 10)]
    t = uploads.totals(pd.DataFrame(rows))
    assert 19.9 * MB < t[0]["sent"] < 20.1 * MB


def test_a_new_program_cannot_teach_itself_its_normal(tmp_path):
    m = uploads.Memory("", learn_seconds=0, log=lambda *_: None, min_mb=50)
    m.learning = False
    assert m.check(frame(upload(EVIL, 40, process="svch0st.exe")), 10) == []      # under the minimum
    assert "svch0st.exe" not in m.usual
    found = m.check(frame(upload(EVIL, 80, process="svch0st.exe")), 40)
    assert [f["rule"] for f in found] == ["large_upload"]
