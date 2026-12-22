"""Live monitor: windowed analysis, de-duplication, allowlist, settle time, file rotation, channels, config."""
import copy
import csv
import json
import os

import pytest

import analyzer
import monitor

ME, ROUTER = "192.168.1.14", "192.168.1.1"


class Collect:
    """A channel that just remembers what it was sent."""

    def __init__(self):
        self.alerts = []

    def send(self, alerts):
        self.alerts += alerts


def row(t, src, sport, dst, dport, flags="", proto=None, info=""):
    r = {k: "" for k in analyzer.FIELDS}
    r.update(epoch=f"{t:.6f}", time="00:00:00.000", proto=proto or ("TCP" if flags else "UDP"), src=src,
             sport=sport, dst=dst, dport=dport, flags=flags, size=60, payload=0, dir="OUT", info=info)
    return r


def scan_rows(start, ports=range(1, 101), gap=0.03):
    out = []
    for i, p in enumerate(ports):
        t = start + i * gap
        out += [row(t, ME, 40000 + i, ROUTER, p, "S"), row(t + 1, ME, 40000 + i, ROUTER, p, "S")]
    return out


def engine(cooldown_minutes=30, **allow):
    cfg = monitor.load_config(None, env={})
    cfg["analysis"].update(interval=30, window=300)
    ch = Collect()
    manager = monitor.AlertManager("WARN", cooldown_minutes * 60, monitor.Allowlist(**allow), [ch])
    return monitor.Engine(cfg, monitor.PacketBuffer(100_000), manager), ch


def feed(eng, rows):
    for r in sorted(rows, key=lambda r: float(r["epoch"])):
        eng.buffer.writerow(r)
        eng.maybe_tick(float(r["epoch"]))


def test_scan_seen_by_several_analyses_alerts_once():
    eng, ch = engine()
    feed(eng, scan_rows(0) + [row(t, ME, 5000, "192.168.1.255", 5353) for t in range(0, 200, 5)])   # background
    eng.tick(210)
    assert eng.ticks >= 5
    assert [a["rule"] for a in ch.alerts] == ["port_scan"]


def test_same_problem_alerts_again_after_cooldown():
    eng, ch = engine(cooldown_minutes=1)
    feed(eng, scan_rows(0))
    eng.tick(10)
    feed(eng, scan_rows(400))                  # outside the 300 s window and after the 60 s cooldown
    eng.tick(410)
    assert [a["rule"] for a in ch.alerts] == ["port_scan", "port_scan"]


def test_allowlisted_scanner_and_muted_rule_are_silent():
    for allow in ({"hosts": ["192.168.1.0/28"]}, {"rules": ["port_scan"]}):
        eng, ch = engine(**allow)
        feed(eng, scan_rows(0))
        eng.tick(10)
        assert ch.alerts == []


def test_allowlist_matches_subdomains_but_not_lookalikes():
    allow = monitor.Allowlist(domains=["example.com"])
    f = lambda name: {"rule": "dns_unanswered", "subjects": [name]}
    assert allow.suppresses(f("example.com")) and allow.suppresses(f("cdn.example.com"))
    assert not allow.suppresses(f("badexample.com"))


def test_info_findings_do_not_alert_at_warn_level():
    eng, ch = engine()
    rows = [row(0, ME, 51000, "1.1.1.1", 53, proto="DNS", info="query slow.com"),
            row(0.4, "1.1.1.1", 53, ME, 51000, proto="DNS", info="response slow.com")]   # 400 ms = slow_dns (INFO)
    feed(eng, rows)
    assert eng.tick(10) == []


def test_requests_too_recent_to_judge_are_ignored():
    pings = [row(t, ME, "", "8.8.8.8", "", proto="ICMP", info=f"echo-request id=1 seq={t}") for t in (100, 101, 102)]
    df = monitor.to_frame(pings, now=103)           # replies could still arrive
    assert df.empty or not (df["info"].str.startswith("echo-request")).any()
    df = monitor.to_frame(pings, now=110)           # 8+ seconds later and still no reply: now they count
    assert (df["info"].str.startswith("echo-request")).sum() == 3


def test_unanswered_dns_alerts_only_after_settle_time():
    eng, ch = engine()
    q = [row(t, ME, 51000 + i, "1.1.1.1", 53, proto="DNS", info="query blocked.test") for i, t in enumerate((50, 51))]
    feed(eng, q)
    assert eng.tick(53) == []
    assert [a["rule"] for a in eng.tick(60)] == ["dns_unanswered"]


def test_rotating_csv_rotates_and_keeps_newest(tmp_path):
    clock = [1_700_000_000.0]
    store = monitor.RotatingCsv(str(tmp_path), rotate_seconds=60, rotate_bytes=10**9, keep=2, clock=lambda: clock[0])
    for i in range(4):
        store.writerow(row(clock[0], ME, 1, ROUTER, 2, "S"))
        clock[0] += 61
    store.writerow(row(clock[0], ME, 1, ROUTER, 2, "S"))
    store.close()
    files = sorted(os.listdir(tmp_path))
    assert len(files) == 2 and all(f.startswith("live-") for f in files)
    with open(tmp_path / files[-1], newline="", encoding="utf-8") as f:
        assert list(csv.DictReader(f))[0]["dst"] == ROUTER       # header written, readable by report.load


def test_rotating_csv_rotates_on_size(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor.RotatingCsv, "CHECK_EVERY", 1)
    store = monitor.RotatingCsv(str(tmp_path), rotate_seconds=10**9, rotate_bytes=300, keep=100)
    for i in range(20):
        store.writerow(row(i, ME, 1, ROUTER, 2, "S"))
    store.close()
    assert len(os.listdir(tmp_path)) > 1


def test_csv_replay_end_to_end(tmp_path):
    path = tmp_path / "cap.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=analyzer.FIELDS)
        w.writeheader()
        w.writerows(scan_rows(1_700_000_000))
    eng, ch = engine()
    monitor.replay_csv(str(path), eng)
    assert [a["rule"] for a in ch.alerts] == ["port_scan"]


def test_broken_channel_does_not_stop_others():
    class Broken:
        def send(self, alerts):
            raise OSError("no network")
    good, logged = Collect(), []
    manager = monitor.AlertManager("WARN", 60, monitor.Allowlist(), [Broken(), good], log=logged.append)
    finding = {"level": "WARN", "rule": "port_scan", "key": ("port_scan", "a", "b"), "subjects": ["a"], "text": "t"}
    manager.process([finding], now=0)
    assert len(good.alerts) == 1 and "Broken failed" in logged[0]


def test_webhook_payloads_are_safe():
    alerts = [{"level": "WARN", "rule": "x", "text": "192.168.1.14 scanned 8.8.8.8 <!channel> @everyone"}]
    discord = monitor.webhook_payload("https://discord.com/api/webhooks/1/abc", alerts)
    assert discord["allowed_mentions"] == {"parse": []}
    assert "192.168.1.14" not in discord["content"] and "8.8.8.8" in discord["content"]
    slack = monitor.webhook_payload("https://hooks.slack.com/services/T/B/C", alerts)
    assert "<!channel>" not in slack["text"] and "&lt;!channel&gt;" in slack["text"]
    unmasked = monitor.webhook_payload("https://example.invalid/hook", alerts, mask_private=False)
    assert "192.168.1.14" in unmasked["text"]


def test_jsonl_log(tmp_path):
    path = tmp_path / "alerts.jsonl"
    manager = monitor.AlertManager("WARN", 60, monitor.Allowlist(), [monitor.JsonlChannel(str(path))])
    manager.process([{"level": "ERROR", "rule": "refused", "key": ("refused", "1.2.3.4"),
                      "subjects": ["1.2.3.4"], "text": "t"}], now=1_700_000_000)
    entry = json.loads(path.read_text().strip())
    assert entry["rule"] == "refused" and entry["key"] == ["refused", "1.2.3.4"] and entry["when"].startswith("2023")


def test_config_file_env_and_typos(tmp_path):
    good = tmp_path / "ok.toml"
    good.write_text('[alerts]\ncooldown_minutes = 5\n[allowlist]\nrules = ["slow_dns"]\n')
    cfg = monitor.load_config(str(good), env={"NETANALYZER_WEBHOOK": "https://hooks.slack.com/x"})
    assert cfg["alerts"]["cooldown_minutes"] == 5 and cfg["allowlist"]["rules"] == ["slow_dns"]
    assert cfg["alerts"]["webhook_url"] == "https://hooks.slack.com/x"
    assert cfg["analysis"]["interval"] == 30                       # untouched defaults kept
    typo = tmp_path / "typo.toml"
    typo.write_text("[alerts]\ncooldown_minute = 5\n")
    with pytest.raises(ValueError, match="cooldown_minute"):
        monitor.load_config(str(typo), env={})


def test_example_config_matches_defaults(root):
    # The example file is written for Windows, where pop-up notifications default to on; elsewhere they default
    # to off (there is no Windows notification centre), so compare with the Windows defaults on every platform.
    expected = copy.deepcopy(monitor.DEFAULTS)
    expected["alerts"]["toast"] = True
    assert monitor.load_config(os.path.join(root, "monitor.example.toml"), env={}) == expected


def test_finished_scan_still_in_window_does_not_realert_after_cooldown():
    eng, ch = engine(cooldown_minutes=1)                # cooldown (60 s) shorter than the window (300 s)
    feed(eng, scan_rows(0))
    for t in range(10, 200, 10):                        # keep analysing while the old scan stays in the window
        eng.tick(t)
    assert [a["rule"] for a in ch.alerts] == ["port_scan"]
    feed(eng, scan_rows(200, ports=range(200, 300)))    # a NEW scan inside the window, after the cooldown
    eng.tick(215)
    assert [a["rule"] for a in ch.alerts] == ["port_scan", "port_scan"]


def test_stop_reasons(tmp_path):
    hb = tmp_path / "hb"
    hb.write_text("x")
    now = os.path.getmtime(hb)
    assert monitor.should_stop(heartbeat_file=str(hb), idle_stop=180, now=now + 60) == ""
    assert "has not been open for 180 s" in monitor.should_stop(heartbeat_file=str(hb), idle_stop=180, now=now + 200)
    assert "dashboard was closed" in monitor.should_stop(parent_pid=999999)
    assert monitor.should_stop(parent_pid=os.getpid()) == ""
    stop = tmp_path / "stop"
    stop.write_text("x")
    assert "Stop requested" in monitor.should_stop(stop_file=str(stop))


def test_only_security_alerts_pop_up(monkeypatch):
    calls = []
    monkeypatch.setattr(monitor.subprocess, "Popen", lambda *a, **k: calls.append(k["env"]["NA_TITLE"]))
    noise = {"rule": "syn_unanswered", "level": "ERROR", "text": "192.168.65.1 never answered (com.docker.backend.exe)"}
    scan = {"rule": "port_scan", "level": "WARN", "text": "scan"}
    monitor.ToastChannel("security").send([noise])
    assert calls == []                                         # everyday failure: logged, not popped up
    monitor.ToastChannel("security").send([noise, scan])
    assert calls == ["Network alert: port scan"]               # only the security alert, alone
    monitor.ToastChannel("all").send([noise])
    assert len(calls) == 2
