"""
Fast capture: no dropped packets on fast connections.

analyzer.py handles every packet in Python as it arrives; above a few thousand packets a second it falls behind
and the operating system drops the rest (a 100 Mbit/s upload: 7,080 of about 45,000 packets caught). Here
Wireshark's capture engine, dumpcap (written in C), writes every packet to a file at full speed, while this
program records which program owns each port. Afterwards the same analyzer turns the file into the usual CSV,
with program names, at its own pace. The result is complete; the price is that it is analysed after the capture,
not live.

  python fastcap.py --seconds 60 --csv big.csv           (also keeps big.pcapng for Wireshark)
  python fastcap.py --iface 5 --seconds 120 --csv x.csv

Needs Wireshark (dumpcap.exe) installed; Npcap comes with it.
"""
import argparse
import csv
import os
import shutil
import subprocess
import sys
import threading
import time

DUMPCAP_PATHS = [r"C:\Program Files\Wireshark\dumpcap.exe", r"C:\Program Files (x86)\Wireshark\dumpcap.exe"]


def find_dumpcap():
    for p in DUMPCAP_PATHS:
        if os.path.exists(p):
            return p
    return shutil.which("dumpcap")


class RecordedPrograms:
    """Program names seen per local port during the capture, kept after the connection closes, so an analysis
    run later can still name them. Looks like procs.ProcessMap to the analyzer."""

    def __init__(self, pm):
        self.pm, self.seen = pm, {}
        self.lookups = self.hits = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def snapshot(self):
        self.pm.refresh()
        for (proto, port), (pid, _) in list(self.pm.ports.items()):
            if pid not in self.pm.names:
                self.pm.names[pid] = self.pm.namer(pid)
            if self.pm.names[pid]:
                self.seen[(proto, port)] = self.pm.names[pid]

    def _run(self):
        while not self._stop.wait(0.5):
            self.snapshot()

    def start(self):
        self.snapshot()
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self.snapshot()

    def lookup(self, proto, port, refresh_on_miss=False):
        self.lookups += 1
        name = self.seen.get((proto, port), "")
        self.hits += bool(name)
        return name


def capture(dumpcap, iface, seconds, pcap_path, log=print):
    cmd = [dumpcap, "-q", "-i", iface, "-a", f"duration:{int(seconds)}", "-w", pcap_path]
    log(f"Capturing with dumpcap for {seconds:g} s on {iface} ...")
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or f"dumpcap exited with {p.returncode}")
    return p.stderr.strip()                      # dumpcap's own summary: packets captured / dropped


def to_csv(pcap_path, csv_path, programs=None, log=print):
    """The analyzer over the saved file, with recorded program names. Returns the number of packets."""
    from scapy.all import PcapNgReader, PcapReader
    import analyzer
    local_ips = analyzer.get_local_ips()
    n = 0
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=analyzer.FIELDS)
        w.writeheader()
        a = analyzer.Analyzer(local_ips, w, quiet=True, out=f, procs=programs)
        reader = PcapNgReader if pcap_path.endswith(".pcapng") else PcapReader
        with reader(pcap_path) as packets:
            for pkt in packets:
                a.handle(pkt)
                n += 1
    log(f"Analysed {n:,} packets -> {csv_path}")
    return n


def main(argv=None):
    ap = argparse.ArgumentParser(description="Capture at full speed with dumpcap, then analyse (no dropped packets).")
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--iface", help="interface number or name (see analyzer.py --list-ifaces); default: the main one")
    ap.add_argument("--csv", default="fastcap.csv")
    ap.add_argument("--pcap", help="where to keep the raw packets (default: next to the CSV, .pcapng)")
    ap.add_argument("--no-processes", action="store_true")
    args = ap.parse_args(argv)
    dumpcap = find_dumpcap()
    if not dumpcap:
        sys.exit("dumpcap not found: install Wireshark (https://www.wireshark.org), or use analyzer.py.")
    import analyzer
    from scapy.all import conf
    iface = analyzer.resolve_interface(args.iface) or conf.iface
    name = getattr(iface, "network_name", None) or str(iface)
    pcap_path = args.pcap or os.path.splitext(args.csv)[0] + ".pcapng"
    programs = None
    if not args.no_processes:
        import procs
        pm = procs.start_if_possible(log=lambda *_: None)
        if pm is not None:
            pm.stop()                            # its own poller is not needed: RecordedPrograms polls
            programs = RecordedPrograms(pm).start()
    t = time.time()
    try:
        summary = capture(dumpcap, name, args.seconds, pcap_path)
    finally:
        if programs:
            programs.stop()
    print(summary or "")
    print(f"Captured in {time.time() - t:.0f} s; analysing (this can take longer than the capture) ...")
    to_csv(pcap_path, args.csv, programs)
    if programs and programs.lookups:
        print(f"Program names found for {100 * programs.hits / programs.lookups:.0f}% of this PC's TCP/UDP packets.")
    print(f"Raw packets: {pcap_path} (opens in Wireshark)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
