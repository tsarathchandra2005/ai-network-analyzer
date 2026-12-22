"""
Start and stop the live monitor (monitor.py) in the background: used by the dashboard's Live monitor button.

The monitor runs as its own process, so it keeps capturing while the dashboard page reloads, and even if the
dashboard is closed. Its process id is kept in captures/monitor.pid so any dashboard can see and stop it.

Stopping is graceful: the dashboard creates captures/monitor.stop, the monitor notices it within a second and
shuts down normally (it closes its file and removes its firewall blocks). Only if it does not exit in time is
the process terminated.
"""
import glob
import json
import os
import subprocess
import sys
import time

DIR = "captures"
PID_FILE, STOP_FILE, LOG_FILE, HEARTBEAT_FILE = "monitor.pid", "monitor.stop", "monitor.log", "monitor.heartbeat"
IDLE_STOP = 180          # seconds without an open dashboard page before the monitor stops itself


def _p(base, name):
    return os.path.join(base, DIR, name)


def status(base="."):
    """{"pid", "started", "iface"} if the monitor started from here is still running, else None."""
    try:
        with open(_p(base, PID_FILE), encoding="utf-8") as f:
            info = json.load(f)
        import psutil
        proc = psutil.Process(info["pid"])
        if abs(proc.create_time() - info["create_time"]) < 1 and proc.is_running() \
                and proc.status() != psutil.STATUS_ZOMBIE:
            return info
    except Exception:                            # no file, or the process is gone (or the PID was reused)
        pass
    return None


def start(iface=None, config="monitor.toml", base=".", script="monitor.py", python=None, keep_running=False,
          idle_stop=IDLE_STOP):
    """Launch the monitor in the background (does nothing if one is already running). Returns its info.
    Unless keep_running, it stops by itself when this process (the dashboard) exits or when no dashboard page
    has been open for idle_stop seconds (pages call heartbeat() while they show the live view)."""
    running = status(base)
    if running:
        return running
    os.makedirs(os.path.join(base, DIR), exist_ok=True)
    if os.path.exists(_p(base, STOP_FILE)):
        os.remove(_p(base, STOP_FILE))
    cmd = [python or sys.executable, "-u", script, "--stop-file", os.path.join(DIR, STOP_FILE)]
    if config and os.path.exists(os.path.join(base, config)):
        cmd += ["--config", config]
    if iface not in (None, ""):
        cmd += ["--iface", str(iface)]
    if not keep_running:
        heartbeat(base)
        cmd += ["--heartbeat-file", os.path.join(DIR, HEARTBEAT_FILE), "--idle-stop", str(idle_stop),
                "--parent-pid", str(os.getpid())]
    log = open(_p(base, LOG_FILE), "w", encoding="utf-8")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(cmd, cwd=base, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                            creationflags=flags)
    log.close()                                  # the child keeps its own handle
    import psutil
    info = {"pid": proc.pid, "create_time": psutil.Process(proc.pid).create_time(), "started": time.time(),
            "iface": "" if iface is None else str(iface), "keep_running": keep_running, "command": cmd}
    with open(_p(base, PID_FILE), "w", encoding="utf-8") as f:
        json.dump(info, f)
    return info


def stop(base=".", timeout=20):
    """Ask the monitor to stop and wait for it. Returns "stopped", "terminated" or "not running"."""
    info = status(base)
    if info is None:
        _cleanup(base)
        return "not running"
    with open(_p(base, STOP_FILE), "w") as f:
        f.write("stop")
    import psutil
    proc = psutil.Process(info["pid"])
    try:
        proc.wait(timeout=timeout)
        result = "stopped"
    except psutil.TimeoutExpired:
        # On Windows the venv's python.exe is a launcher that starts the real Python as a child: end the tree,
        # or the real monitor would keep running.
        family = proc.children(recursive=True) + [proc]
        for p in family:
            try:
                p.terminate()
            except psutil.NoSuchProcess:
                pass
        _, alive = psutil.wait_procs(family, timeout=5)
        for p in alive:
            p.kill()
        result = "terminated"
    _cleanup(base)
    return result


def heartbeat(base="."):
    """Called by an open dashboard page: 'someone is still watching'."""
    os.makedirs(os.path.join(base, DIR), exist_ok=True)
    with open(_p(base, HEARTBEAT_FILE), "w") as f:
        f.write(str(time.time()))


def _cleanup(base):
    for name in (PID_FILE, STOP_FILE):
        try:
            os.remove(_p(base, name))
        except OSError:
            pass


def newest_live_file(base=".", since=0.0):
    """The newest captures/live-*.csv changed after `since` (the monitor's start), or None."""
    files = [f for f in glob.glob(os.path.join(base, DIR, "live-*.csv")) if os.path.getmtime(f) >= since - 1]
    return max(files, key=os.path.getmtime) if files else None


def log_tail(base=".", lines=12):
    try:
        with open(_p(base, LOG_FILE), encoding="utf-8", errors="replace") as f:
            return "".join(f.readlines()[-lines:])
    except OSError:
        return ""
