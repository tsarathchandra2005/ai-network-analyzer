"""
Start with Windows: the live monitor at logon (no window), and the digest every morning.

  python autostart.py install [--digest 09:00] [--weekly] [--admin] [--dry-run]
  python autostart.py status
  python autostart.py stop          stop the running monitor cleanly (it starts again at the next logon)
  python autostart.py remove

Nothing is installed beyond:
  a shortcut "NetAnalyzer Monitor" in your Startup folder: at logon, pythonw (no console window) runs the
      monitor with monitor.toml, output to captures\\autostart.log. Needs no admin rights.
  a Task Scheduler task NetAnalyzer\\Digest: daily (or weekly, Mondays) at the given time, digest.py --send.
--admin instead starts the monitor from a Task Scheduler logon task with full rights, needed only if response
mode is "auto" (firewall changes). Windows allows creating that task only from an administrator terminal
(tested: "Access is denied" otherwise).
"""
import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = "NetAnalyzer"
MONITOR, DIGEST = f"{FOLDER}\\Monitor", f"{FOLDER}\\Digest"
SHORTCUT = "NetAnalyzer Monitor.lnk"
STOP_FILE = os.path.join(HERE, "captures", "autostart.stop")
LOG_FILE = os.path.join(HERE, "captures", "autostart.log")


def pythonw():
    """The windowless Python next to the running one (the project's venv)."""
    w = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    return w if os.path.exists(w) else sys.executable


def startup_folder():
    return os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs", "Startup")


def _q(text):
    return str(text).replace("'", "''")             # inside a single-quoted PowerShell string


def shortcut_command(python=None, folder=None):
    """PowerShell that creates the Startup-folder shortcut (WScript.Shell, built into Windows)."""
    path = os.path.join(folder or startup_folder(), SHORTCUT)
    args = f'"{os.path.join(HERE, "autostart.py")}" run-monitor'
    ps = (f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{_q(path)}');"
          f"$s.TargetPath='{_q(python or pythonw())}';$s.Arguments='{_q(args)}';"
          f"$s.WorkingDirectory='{_q(HERE)}';$s.WindowStyle=7;"
          "$s.Description='Network analyzer live monitor';$s.Save()")
    return ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps]


def commands(digest_time="09:00", weekly=False, admin=False, python=None, folder=None):
    py = python or pythonw()
    run = os.path.join(HERE, "autostart.py")
    if admin:
        mon = ["schtasks", "/Create", "/F", "/TN", MONITOR, "/SC", "ONLOGON", "/RL", "HIGHEST",
               "/TR", f'"{py}" "{run}" run-monitor']
    else:
        mon = shortcut_command(py, folder)
    if not digest_time:
        return [mon]
    dig = ["schtasks", "/Create", "/F", "/TN", DIGEST, "/SC", "WEEKLY" if weekly else "DAILY", "/ST", digest_time,
           "/TR", f'"{py}" "{run}" run-digest' + (" --days 7" if weekly else "")]
    if weekly:
        dig += ["/D", "MON"]
    return [mon, dig]


def run(cmd, runner=None):
    if runner:
        return runner(cmd)
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode == 0, (p.stdout + p.stderr).strip()


def _quiet_log():
    os.makedirs(os.path.join(HERE, "captures"), exist_ok=True)
    sys.stdout = sys.stderr = open(LOG_FILE, "a", encoding="utf-8", buffering=1)   # pythonw has no console


def run_monitor():
    """What runs at logon: the monitor in this folder, quietly, stoppable with the stop file."""
    os.chdir(HERE)
    sys.path.insert(0, HERE)
    _quiet_log()
    if os.path.exists(STOP_FILE):
        os.remove(STOP_FILE)
    import monitor
    args = ["--stop-file", STOP_FILE]
    if os.path.exists("monitor.toml"):
        args = ["--config", "monitor.toml"] + args
    sys.argv = ["monitor.py"] + args
    return monitor.main()


def run_digest(days):
    os.chdir(HERE)
    sys.path.insert(0, HERE)
    _quiet_log()
    import digest
    return digest.main(["--send", "--days", str(days)])


def main(argv=None):
    ap = argparse.ArgumentParser(description="Start the monitor with Windows and send a daily digest.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install")
    i.add_argument("--digest", default="09:00", help="time of the daily digest, HH:MM ('' = none)")
    i.add_argument("--weekly", action="store_true", help="weekly digest on Mondays instead")
    i.add_argument("--admin", action="store_true", help="monitor with full rights (for response mode auto)")
    i.add_argument("--dry-run", action="store_true", help="only show what would be done")
    for name in ("status", "stop", "remove", "run-monitor"):
        sub.add_parser(name)
    r = sub.add_parser("run-digest")
    r.add_argument("--days", type=float, default=1)
    args = ap.parse_args(argv)

    if args.cmd == "run-monitor":
        return run_monitor()
    if args.cmd == "run-digest":
        return run_digest(args.days)
    if sys.platform != "win32":
        sys.exit("Start-with-Windows uses the Windows Startup folder and Task Scheduler.")
    lnk = os.path.join(startup_folder(), SHORTCUT)
    if args.cmd == "install":
        for c in commands(args.digest, args.weekly, args.admin):
            print(" ".join(c) if c[0] == "schtasks" else f"Create the shortcut {lnk}")
            if not args.dry_run:
                ok, out = run(c)
                print(f"  {'ok' if ok else 'FAILED'}{': ' + out if out else ''}")
                if not ok:
                    return 1
        if not args.dry_run:
            print(f"The monitor starts at your next logon (log: {LOG_FILE}). Stop it: python autostart.py stop")
    elif args.cmd == "status":
        print(f"Startup shortcut: {'installed' if os.path.exists(lnk) else 'not installed'}")
        for t in (MONITOR, DIGEST):
            ok, out = run(["schtasks", "/Query", "/TN", t, "/FO", "LIST"])
            state = next((l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("Status")), "")
            print(f"{t}: {state or 'ready'}" if ok else f"{t}: not installed")
    elif args.cmd == "stop":
        os.makedirs(os.path.dirname(STOP_FILE), exist_ok=True)
        open(STOP_FILE, "w").close()
        print("Asked the monitor to stop (it finishes the current check first).")
    elif args.cmd == "remove":
        if os.path.exists(lnk):
            os.remove(lnk)
            print("Startup shortcut: removed")
        for t in (MONITOR, DIGEST):
            if run(["schtasks", "/Query", "/TN", t])[0]:
                ok, out = run(["schtasks", "/Delete", "/F", "/TN", t])
                print(f"{t}: {'removed' if ok else out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
