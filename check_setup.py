"""
Checks that the project files are the latest versions and the packages are installed.
Run from the project folder with the virtual environment active:   python check_setup.py
"""
import importlib
import os
import sys

# file -> (text that only the latest version contains, what it enables)
FILES = {
    "analyzer.py":    ('"smac"', "capture with payload sizes and device (MAC) addresses"),
    "report.py":      ("refused, silent", "report and dashboard analysis"),
    "flows.py":       ("ECN-safe", "per-flow feature extraction"),
    "detector.py":    ("def score", "applying the trained model"),
    "train_model.py": ("\"flags\": FLAG_FEATURES", "training, scanning and the experiment options"),
    "dashboard.py":   ("Where this analysis may be wrong", "the dashboard with the ML tab"),
    "trust.py":       ("DEFINITION_SENSITIVE", "reliability checks: says where the model may be wrong"),
    "feedback.py":    ("def record", "saving your corrections"),
    "monitor.py":     ("class DeviceTracker", "live monitoring with alerts"),
    "lan.py":         ("def find_arp_conflicts", "LAN devices, ARP-spoofing and sweep checks"),
    "procs.py":       ("class ProcessMap", "which program owns each connection"),
    "intel.py":       ("SHARED_HOSTS", "blocklists of known-malicious addresses"),
    "tcphealth.py":   ("MIN_RETRANS_GAP", "TCP health: packet loss, zero window, latency spikes"),
    "safebrowsing.py": ("hashes:search", "Google Safe Browsing (optional, needs a free API key)"),
    "respond.py":     ("class Responder", "attack response: block, pin, evidence, undo"),
    "livecontrol.py": ("def newest_live_file", "the dashboard's Live monitor button"),
    "beacon.py":      ("MIN_SPAN", "beaconing: regular check-ins"),
    "dnstunnel.py":   ("LONG_UNIQUE", "DNS tunnelling: data hidden in DNS names"),
    "flood.py":       ("FLOOD_PPS", "floods aimed at this PC or your connection"),
    "ja4.py":         ("def ja4(", "TLS client fingerprints (JA4)"),
    "blindspots.py":  ("def find(", "encrypted DNS and VPN detection (blind spots)"),
    "uploads.py":     ("class Memory", "large-upload (data theft) check"),
    "normal.py":      ("class Model", "learned-normal anomaly model"),
    "quality.py":     ("def measure(", "connection-quality history"),
    "digest.py":      ("def collect(", "daily / weekly digest"),
    "autostart.py":   ("def commands(", "start with Windows"),
    "share.py":       ("def build(", "shareable HTML report"),
    "drift.py":       ("def verdicts(", "model drift check"),
    "fastcap.py":     ("class RecordedPrograms", "fast capture with dumpcap"),
    "detectlab.py":   ("def navigator_layer(", "detection lab (simulated attacks, ATT&CK coverage)"),
    "pcapfile.py":    ("class PacketRing", "raw packets saved as evidence.pcap"),
    "ask.py":         ("def validate(", "plain-English questions about a capture"),
    "train_multi.py": ("family2018", "training on CIC-IDS2017 + CSE-CIC-IDS2018 + your own traffic"),
    "monitor.example.toml": ("[allowlist]", "monitor settings template"),
    "explain.py":     ("SYSTEM_OVERVIEW", "AI explanations (local Ollama or Claude)"),
    "Modelfile":      ("FROM llama3.2", "the custom local model: ollama create net-analyzer -f Modelfile"),
    "make_test_pcap.py": ("wrpcap", "synthetic test packets for checking the parser"),
}
PACKAGES = ["scapy", "psutil", "pandas", "numpy", "plotly", "streamlit", "sklearn", "xgboost", "joblib",
            "matplotlib", "anthropic"]
PIP_NAME = {"sklearn": "scikit-learn"}


def main():
    problems = 0
    print(f"Python {sys.version.split()[0]}  |  folder: {os.getcwd()}\n")
    print("Project files")
    for name, (marker, purpose) in FILES.items():
        if not os.path.exists(name):
            print(f"  MISSING   {name:<16} needed for: {purpose}")
            problems += 1
            continue
        text = open(name, encoding="utf-8", errors="ignore").read()
        if marker in text:
            print(f"  ok        {name}")
        else:
            print(f"  OUTDATED  {name:<16} download the newest copy (needed for: {purpose})")
            problems += 1

    print("\nPackages")
    missing = []
    for pkg in PACKAGES:
        try:
            mod = importlib.import_module(pkg)
            print(f"  ok        {pkg:<12} {getattr(mod, '__version__', '')}")
        except ImportError:
            print(f"  MISSING   {pkg}")
            missing.append(PIP_NAME.get(pkg, pkg))
    if missing:
        problems += len(missing)
        print(f"\n  fix: pip install {' '.join(missing)}")

    print("\nData and models")
    ds = os.path.join("dataset", "MachineLearningCVE")
    n = len([f for f in os.listdir(ds) if f.endswith(".csv")]) if os.path.isdir(ds) else 0
    print(f"  {'ok       ' if n == 8 else 'note     '} CIC-IDS2017 files in {ds}: {n} (expected 8)")
    safe = os.path.exists(os.path.join("models", "flow_classifier.model.json"))
    has_model = safe or os.path.exists(os.path.join("models", "flow_classifier.joblib"))
    print(f"  {'ok       ' if has_model else 'note     '} trained model "
          f"{'models/flow_classifier.model.json (safe format)' if safe else 'models/flow_classifier.joblib (pickle)'}: "
          f"{'found' if has_model else 'not found (run train_model.py cic ...)'}")
    try:
        import intel
        bl = intel.load()
        if bl.loaded:
            oldest = max(i["age_hours"] for s, i in bl.loaded.items() if s != "custom") if len(bl.loaded) > 1 else 0
            print(f"  {'ok       ' if not bl.stale_sources() else 'note     '} blocklists: {len(bl):,} entries, "
                  f"oldest {oldest:.0f} h old{'' if not bl.stale_sources() else ' (run python intel.py update)'}")
        else:
            print("  note      blocklists: none yet (run python intel.py update)")
    except Exception as e:
        print(f"  note      blocklists: could not load ({type(e).__name__})")
    key = os.environ.get("GOOGLE_SAFE_BROWSING_KEY")
    print(f"  {'ok       ' if key else 'note     '} Google Safe Browsing: "
          f"{'API key set' if key else 'no API key (optional; see safebrowsing.py)'}")
    captures = [f for f in os.listdir(".") if f.endswith(".csv") and os.path.getsize(f) > 300]
    print(f"  ok        capture files with data: {', '.join(captures) or 'none yet'}")

    print("\n" + ("Everything is in place." if problems == 0 else f"{problems} problem(s) to fix, listed above."))


if __name__ == "__main__":
    main()
