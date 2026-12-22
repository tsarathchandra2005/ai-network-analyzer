"""
Speed and memory benchmark: does the analyzer keep up?

    python bench.py                  (or: netanalyzer bench)
    python bench.py --packets 30000

1. Capture: raw frames are decoded by Scapy and handled by analyzer.Analyzer (protocol checks, reassembly,
   program lookup off, CSV row written), exactly the work done per packet during a live capture.
2. Checks: one monitor check (all rules, LAN checks, TCP health, beaconing, DNS tunnelling, floods, blocklists)
   on windows of 10,000 to 300,000 packets. The monitor checks every 30 seconds, so a check must take well
   under 30 seconds at the traffic you actually have.
3. Memory: the process's peak memory.

The traffic is synthetic but shaped like real use: TLS and plain HTTP connections with handshakes, data and
ACKs, DNS lookups, QUIC and ARP. Results: reports/benchmark.json and docs/benchmark.png.
"""
import argparse
import csv
import io
import json
import os
import platform
import struct
import time

import numpy as np
import psutil

PROC = psutil.Process()
peak = [0]


def rss():
    r = PROC.memory_info().rss
    peak[0] = max(peak[0], r)
    return r


def client_hello(sni):
    s = sni.encode()
    ext = struct.pack(">HH", 0, len(s) + 5) + struct.pack(">HBH", len(s) + 3, 0, len(s)) + s
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def make_frames(n, seed=1):
    """About n raw Ethernet frames of realistic mixed traffic."""
    from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, Ether, Raw
    rng = np.random.default_rng(seed)
    me, mac = "192.168.1.9", "f0:68:e3:00:00:01"
    frames = []
    conn = 0
    while len(frames) < n:
        kind = rng.choice(["tls", "tls", "tls", "http", "dns", "quic", "arp"])
        port = 40000 + conn % 20000
        server = f"142.250.{conn % 250}.{1 + conn % 200}"
        conn += 1
        if kind in ("tls", "http"):
            dport = 443 if kind == "tls" else 80
            first = client_hello(f"site{conn}.example.com") if kind == "tls" else b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
            seq, ack = 1000, 5000
            frames.append(Ether(src=mac) / IP(src=me, dst=server) / TCP(sport=port, dport=dport, flags="S", seq=seq - 1))
            frames.append(Ether() / IP(src=server, dst=me) / TCP(sport=dport, dport=port, flags="SA", seq=ack - 1, ack=seq))
            frames.append(Ether(src=mac) / IP(src=me, dst=server) / TCP(sport=port, dport=dport, flags="PA", seq=seq, ack=ack) / Raw(first))
            for i in range(int(rng.integers(4, 30))):                   # the server's answer, with our ACKs
                frames.append(Ether() / IP(src=server, dst=me) / TCP(sport=dport, dport=port, flags="A", seq=ack + i * 1400,
                                                                       ack=seq + len(first)) / Raw(bytes(1400)))
                if i % 2:
                    frames.append(Ether(src=mac) / IP(src=me, dst=server) / TCP(sport=port, dport=dport, flags="A",
                                                                                seq=seq + len(first), ack=ack + (i + 1) * 1400))
            frames.append(Ether(src=mac) / IP(src=me, dst=server) / TCP(sport=port, dport=dport, flags="FA", seq=seq + len(first), ack=ack))
        elif kind == "dns":
            name = f"host{conn}.example.org"
            frames.append(Ether(src=mac) / IP(src=me, dst="4.2.2.1") / UDP(sport=port, dport=53) / DNS(id=conn % 65536, qd=DNSQR(qname=name)))
            frames.append(Ether() / IP(src="4.2.2.1", dst=me) / UDP(sport=53, dport=port) / DNS(id=conn % 65536, qr=1, qd=DNSQR(qname=name)))
        elif kind == "quic":
            for i in range(int(rng.integers(5, 40))):
                frames.append(Ether() / IP(src=server, dst=me) / UDP(sport=443, dport=port) / Raw(b"\x43" + bytes(1200)))
        else:
            frames.append(Ether(src="f4:6d:2f:00:00:01") / ARP(op=1, psrc="192.168.1.1", pdst=me, hwsrc="f4:6d:2f:00:00:01"))
    return [bytes(f) for f in frames[:n]]


def bench_capture(raw):
    """Decode + handle every frame; returns (packets per second, CSV text)."""
    from scapy.all import Ether
    import analyzer
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=analyzer.FIELDS)
    writer.writeheader()
    an = analyzer.Analyzer({"192.168.1.9"}, writer, quiet=True)
    t0, start = time.perf_counter(), 1_800_000_000.0
    for i, b in enumerate(raw):
        pkt = Ether(b)
        pkt.time = start + i * 0.002                    # 500 packets per second of capture time
        an.handle(pkt)
    elapsed = time.perf_counter() - t0
    rss()
    return len(raw) / elapsed, out.getvalue()


def window(rows, size):
    """`size` packets made from the base rows, shifted in time and ports so connections stay distinct."""
    reps = int(np.ceil(size / len(rows)))
    parts = []
    span = rows["epoch"].astype(float).max() - rows["epoch"].astype(float).min() + 1
    for k in range(reps):
        part = rows.copy()
        part["epoch"] = (part["epoch"].astype(float) + k * span).map("{:.6f}".format)
        for col in ("sport", "dport"):
            v = part[col].replace("", np.nan).astype(float)
            part[col] = np.where(v >= 40000, (v - 40000 + k * 977) % 20000 + 40000, v)
            part[col] = part[col].map(lambda x: "" if x != x else str(int(x)))
        parts.append(part)
    import pandas as pd
    return pd.concat(parts, ignore_index=True).head(size)


def bench_checks(csv_text, sizes):
    import pandas as pd
    import monitor
    import report
    base = pd.read_csv(io.StringIO(csv_text), dtype=str, keep_default_na=False)
    results = []
    for size in sizes:
        rows = window(base, size)
        buf = io.StringIO()
        rows.to_csv(buf, index=False)
        buf.seek(0)
        t0 = time.perf_counter()
        df = report.load(buf)
        monitor.detect(df)
        seconds = time.perf_counter() - t0
        rss()
        results.append({"packets": size, "seconds": round(seconds, 2)})
        print(f"  one check over {size:>7,} packets: {seconds:6.2f} s")
    return results


def chart(capture_pps, checks, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(7, 3.6))
    xs = [c["packets"] / 1000 for c in checks]
    ax.plot(xs, [c["seconds"] for c in checks], marker="o", color="#1F3A5F", label="one monitor check")
    ax.axhline(30, color="#C0392B", linestyle="--", linewidth=1, label="time between checks (30 s)")
    ax.set_xlabel("packets in the 5-minute window (thousands)")
    ax.set_ylabel("seconds")
    ax.set_title(f"Analysis time per check  |  capture: {capture_pps:,.0f} packets/s decoded")
    ax.legend(frameon=False)
    ax.grid(alpha=0.3)
    fig.tight_layout()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fig.savefig(path, dpi=130)


def main():
    ap = argparse.ArgumentParser(description="Speed and memory benchmark")
    ap.add_argument("--packets", type=int, default=30000, help="frames for the capture test (default 30000)")
    ap.add_argument("--sizes", type=int, nargs="+", default=[10_000, 50_000, 100_000, 200_000, 300_000])
    args = ap.parse_args()
    base_rss = rss()
    print(f"Building {args.packets:,} synthetic frames ...")
    raw = make_frames(args.packets)
    print("1. Capture: decode + analyse every frame")
    pps, csv_text = bench_capture(raw)
    print(f"  {pps:,.0f} packets per second ({1e6 / pps:.0f} microseconds each)")
    print("2. Monitor checks")
    checks = bench_checks(csv_text, args.sizes)
    result = {"when": time.strftime("%Y-%m-%d %H:%M"), "cpu": platform.processor(), "cores": os.cpu_count(),
              "python": platform.python_version(), "capture_packets_per_second": round(pps),
              "checks": checks, "peak_memory_mb": round(peak[0] / 2**20), "start_memory_mb": round(base_rss / 2**20)}
    print(f"3. Memory: peak {result['peak_memory_mb']} MB (started at {result['start_memory_mb']} MB)")
    os.makedirs("reports", exist_ok=True)
    with open(os.path.join("reports", "benchmark.json"), "w") as f:
        json.dump(result, f, indent=2)
    chart(pps, checks, os.path.join("docs", "benchmark.png"))
    print("Saved reports/benchmark.json and docs/benchmark.png")


if __name__ == "__main__":
    main()
