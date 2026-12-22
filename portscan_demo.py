"""
Port-scan demo for testing the detector on YOUR OWN network.

    python portscan_demo.py 192.168.1.1
    python portscan_demo.py 192.168.1.1 --ports 1-1024

ONLY scan devices you own (your router, your phone, your own PC on another address).
Scanning other people's devices can be illegal. For safety this script:
  - refuses any address outside private ranges (192.168.x.x, 10.x.x.x, 172.16-31.x.x),
  - scans at most 1,024 ports,
  - asks you to type YES to confirm you own the device.

Use it while the analyzer records, then score the capture with train_model.py scan (no --benign).
"""
import argparse
import ipaddress
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

MAX_PORTS = 1024


def probe(host, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return port if s.connect_ex((host, port)) == 0 else None
    finally:
        s.close()


def parse_ports(text):
    lo, _, hi = text.partition("-")
    lo, hi = int(lo), int(hi or lo)
    if not (1 <= lo <= hi <= 65535):
        sys.exit("Ports must satisfy 1 <= low <= high <= 65535.")
    if hi - lo + 1 > MAX_PORTS:
        sys.exit(f"At most {MAX_PORTS} ports per run.")
    return range(lo, hi + 1)


def main():
    ap = argparse.ArgumentParser(description="Port-scan demo for your own devices")
    ap.add_argument("host", help="private IP address of a device you own")
    ap.add_argument("--ports", default="1-1024", help="range, default 1-1024")
    ap.add_argument("--timeout", type=float, default=1.5, help="seconds to wait per port (default 1.5)")
    args = ap.parse_args()

    try:
        ip = ipaddress.ip_address(args.host)
    except ValueError:
        sys.exit("Please give an IP address, for example 192.168.1.1")
    if ip.version != 4 or not ip.is_private:
        sys.exit("Refusing: only private IPv4 addresses (192.168.x.x, 10.x.x.x, 172.16-31.x.x) are allowed.")
    ports = parse_ports(args.ports)

    if input(f"Do you own the device at {args.host}? Type YES to scan {len(ports)} ports: ").strip() != "YES":
        sys.exit("Cancelled.")
    start = time.time()
    with ThreadPoolExecutor(max_workers=50) as pool:
        open_ports = sorted(p for p in pool.map(lambda p: probe(args.host, p, args.timeout), ports) if p)
    print(f"Scanned {len(ports)} ports on {args.host} in {time.time() - start:.1f} s. "
          f"Open: {open_ports or 'none'}")


if __name__ == "__main__":
    main()
