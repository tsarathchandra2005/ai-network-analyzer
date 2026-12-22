"""Dashboard's live monitor control: start in the background, see it running, stop it cleanly; tail loading."""
import csv
import os
import time

import analyzer
import livecontrol
import report

FAKE_MONITOR = '''
import os, sys, time
stop = sys.argv[sys.argv.index("--stop-file") + 1]
print("fake monitor running", sys.argv[1:], flush=True)
while not os.path.exists(stop):
    time.sleep(0.1)
print("stopped cleanly", flush=True)
'''

STUBBORN = '''
import time
print("ignoring stop requests", flush=True)
while True:
    time.sleep(0.1)
'''


def test_start_status_and_graceful_stop(tmp_path):
    (tmp_path / "fake_monitor.py").write_text(FAKE_MONITOR)
    info = livecontrol.start(iface="3", base=str(tmp_path), script="fake_monitor.py", config="missing.toml")
    try:
        assert livecontrol.status(str(tmp_path))["pid"] == info["pid"]
        assert livecontrol.start(base=str(tmp_path), script="fake_monitor.py")["pid"] == info["pid"]   # no second
        time.sleep(1.0)
        assert "--iface', '3'" in livecontrol.log_tail(str(tmp_path))
        assert "--config" not in info["command"]                     # missing config file: defaults
    finally:
        result = livecontrol.stop(str(tmp_path), timeout=10)
    assert result == "stopped"
    assert "stopped cleanly" in livecontrol.log_tail(str(tmp_path))
    assert livecontrol.status(str(tmp_path)) is None
    assert not os.path.exists(tmp_path / "captures" / livecontrol.PID_FILE)


def test_a_monitor_that_ignores_the_stop_request_is_terminated(tmp_path):
    (tmp_path / "stubborn.py").write_text(STUBBORN)
    livecontrol.start(base=str(tmp_path), script="stubborn.py")
    assert livecontrol.stop(str(tmp_path), timeout=1) == "terminated"
    assert livecontrol.status(str(tmp_path)) is None


def test_stale_pid_file_is_not_running(tmp_path):
    (tmp_path / "captures").mkdir()
    (tmp_path / "captures" / livecontrol.PID_FILE).write_text('{"pid": 999999, "create_time": 1, "started": 1}')
    assert livecontrol.status(str(tmp_path)) is None
    assert livecontrol.stop(str(tmp_path)) == "not running"


def test_newest_live_file_ignores_files_from_before_the_start(tmp_path):
    d = tmp_path / "captures"
    d.mkdir()
    old = d / "live-20260101-000000.csv"
    old.write_text("x")
    os.utime(old, (1000, 1000))
    assert livecontrol.newest_live_file(str(tmp_path), since=time.time()) is None
    new = d / "live-20261203-120000.csv"
    new.write_text("x")
    assert livecontrol.newest_live_file(str(tmp_path), since=time.time() - 5).endswith(new.name)


def test_load_tail_reads_only_the_last_minutes(tmp_path):
    path = tmp_path / "live.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=analyzer.FIELDS)
        w.writeheader()
        for i in range(2000):                                  # 2000 packets, one per second
            r = {k: "" for k in analyzer.FIELDS}
            r.update(epoch=f"{1_700_000_000 + i:.6f}", time="00:00:00", proto="UDP", src="192.168.1.8",
                     sport=5000, dst="8.8.8.8", dport=53, size=60, payload=10, dir="OUT")
            w.writerow(r)
    df = report.load_tail(str(path), minutes=5)
    assert len(df) == 301 and df["t"].min() == 1_700_000_000 + 1699
    small = report.load_tail(str(path), minutes=60, max_bytes=5000)   # partial first line skipped, rest parses
    assert 0 < len(small) < 100 and small["t"].is_monotonic_increasing


LAUNCHER = r'''
import subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c", "import time\nwhile True: time.sleep(0.1)"])
open("child.pid", "w").write(str(child.pid))
while True:
    time.sleep(0.1)
'''


def test_forced_stop_ends_the_whole_process_tree(tmp_path):
    """The venv's python.exe is a launcher that starts the real Python as a child: killing only the launcher
    would leave the real monitor running."""
    import psutil
    (tmp_path / "launcher.py").write_text(LAUNCHER)
    livecontrol.start(base=str(tmp_path), script="launcher.py")
    for _ in range(50):
        if (tmp_path / "child.pid").exists() and (tmp_path / "child.pid").read_text():
            break
        time.sleep(0.1)
    child = int((tmp_path / "child.pid").read_text())
    assert livecontrol.stop(str(tmp_path), timeout=1) == "terminated"
    time.sleep(0.5)
    assert not psutil.pid_exists(child) or psutil.Process(child).status() == psutil.STATUS_ZOMBIE


def test_monitor_started_from_the_dashboard_gets_stop_conditions(tmp_path):
    (tmp_path / "fake_monitor.py").write_text(FAKE_MONITOR)
    info = livecontrol.start(base=str(tmp_path), script="fake_monitor.py")
    try:
        cmd = info["command"]
        assert cmd[cmd.index("--parent-pid") + 1] == str(os.getpid())
        assert cmd[cmd.index("--idle-stop") + 1] == str(livecontrol.IDLE_STOP)
        assert os.path.exists(tmp_path / "captures" / livecontrol.HEARTBEAT_FILE)
    finally:
        livecontrol.stop(str(tmp_path), timeout=10)
    kept = livecontrol.start(base=str(tmp_path), script="fake_monitor.py", keep_running=True)
    try:
        assert "--parent-pid" not in kept["command"] and kept["keep_running"]
    finally:
        livecontrol.stop(str(tmp_path), timeout=10)
