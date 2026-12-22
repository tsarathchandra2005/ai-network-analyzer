"""
netanalyzer: one command for the whole project.

    netanalyzer check                         is everything installed and up to date?
    netanalyzer dashboard                     open the dashboard (Start live monitor is in its sidebar)
    netanalyzer monitor [--config monitor.toml] [-v]     the live monitor in this terminal
    netanalyzer capture --iface 3 --timeout 60 --csv cap.csv
    netanalyzer report cap.csv                text report of a capture
    netanalyzer ask cap.csv "which program uploaded the most?" [--ai]
    netanalyzer devices                       devices the monitor has learned (names, kinds, addresses)
    netanalyzer respond list | undo all | block <ip>
    netanalyzer intel update | status | check cap.csv | lookup <ip or name>
    netanalyzer safebrowsing check <name or URL>
    netanalyzer train [--install]             train on CIC-IDS2017 + CSE-CIC-IDS2018 (train_multi.py)
    netanalyzer model convert <file.joblib>   write a model in the safe format
    netanalyzer normal learn | check cap.csv | evaluate     learn this PC's normal traffic
    netanalyzer quality report [--days 30] | backfill      connection-quality history for your provider
    netanalyzer digest [--days 7] [--send]               summary of the last day or week
    netanalyzer share cap.csv [--mask]                   one web page to share (provider, IT, police)
    netanalyzer drift                                    do the models still fit your traffic?
    netanalyzer fastcap --seconds 60 --csv cap.csv       capture fast lines without dropping packets
    netanalyzer autostart install | status | stop | remove    start the monitor with Windows
    netanalyzer lab                                      detection lab: simulated attacks, ATT&CK coverage
    netanalyzer bench                         speed and memory benchmark
    netanalyzer test                          run the automated tests
    netanalyzer demo beacon | dns-tunnel | zero-window | portscan <router ip>

Install once, inside the project's virtual environment:  pip install -e .
Paths in the commands are relative to the project folder.
"""
import inspect
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# command -> (module, arguments put in front of yours)
MODULES = {"check": ("check_setup", []), "monitor": ("monitor", []), "capture": ("analyzer", []),
           "report": ("report", []), "devices": ("monitor", ["--devices"]), "respond": ("respond", []),
           "intel": ("intel", []), "safebrowsing": ("safebrowsing", []), "train": ("train_multi", ["--drop-families", "Other"]),
           "train-2017": ("train_model", []), "model": ("detector", []), "bench": ("bench", []),
           "ask": ("ask", []), "normal": ("normal", []), "quality": ("quality", []),
           "digest": ("digest", []), "share": ("share", []), "drift": ("drift", []), "fastcap": ("fastcap", []),
           "autostart": ("autostart", []), "lab": ("detectlab", [])}
DEMOS = {"beacon": "beacon_demo.py", "dns-tunnel": "dns_tunnel_demo.py", "zero-window": "zero_window_demo.py",
         "portscan": "portscan_demo.py"}


def run_module(name, args):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    module = __import__(name)
    sys.argv = [f"{name}.py"] + args
    params = inspect.signature(module.main).parameters
    result = module.main(args) if params else module.main()
    return result if isinstance(result, int) else 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    if os.path.abspath(os.getcwd()) != HERE:
        os.chdir(HERE)                          # models/, captures/, intel/ ... live in the project folder
    cmd, rest = argv[0], argv[1:]
    if cmd == "dashboard":
        return subprocess.call([sys.executable, "-m", "streamlit", "run", os.path.join(HERE, "dashboard.py"),
                                "--server.address", "localhost"] + rest)
    if cmd == "test":
        return subprocess.call([sys.executable, "-m", "pytest", "-q"] + rest)
    if cmd == "demo":
        if not rest or rest[0] not in DEMOS:
            print(f"Demos: {', '.join(DEMOS)}")
            return 1
        return subprocess.call([sys.executable, os.path.join(HERE, DEMOS[rest[0]])] + rest[1:])
    if cmd not in MODULES:
        print(f"Unknown command '{cmd}'.\n{__doc__}")
        return 1
    module, prefix = MODULES[cmd]
    if cmd == "devices" and rest[:1] != ["--config"] and os.path.exists("monitor.toml"):
        prefix = prefix + ["--config", "monitor.toml"]
    return run_module(module, prefix + rest)


if __name__ == "__main__":
    sys.exit(main())
