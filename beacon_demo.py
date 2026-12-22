"""
Beacon demo: behave like malware checking in with its server, harmlessly.

    python beacon_demo.py                       every 5 s for 3 minutes
    python beacon_demo.py --interval 20 --minutes 10

Every --interval seconds it opens a new HTTPS connection to Cloudflare's tiny diagnostics page
(www.cloudflare.com/cdn-cgi/trace, about 200 bytes) and closes it, like a bot polling for commands. Run it while
the live monitor runs (after its learning period): expected alert "new_beacon: New regular check-in:
python.exe -> www.cloudflare.com every 5 s ...". Nothing else is sent or installed.
"""
import argparse
import socket
import ssl
import time

HOST, PATH = "www.cloudflare.com", "/cdn-cgi/trace"


def main():
    ap = argparse.ArgumentParser(description="Harmless beacon for testing the beaconing detector")
    ap.add_argument("--interval", type=float, default=5.0, help="seconds between check-ins (default 5)")
    ap.add_argument("--minutes", type=float, default=3.0, help="how long to run (default 3)")
    args = ap.parse_args()
    ip = socket.gethostbyname(HOST)             # resolve once: a real bot keeps talking to the same address
    ctx = ssl.create_default_context()
    end, n = time.time() + args.minutes * 60, 0
    print(f"Checking in with {HOST} ({ip}) every {args.interval:g} s for {args.minutes:g} min. Ctrl+C to stop.")
    while time.time() < end:
        start = time.time()
        try:
            with socket.create_connection((ip, 443), timeout=10) as raw, \
                    ctx.wrap_socket(raw, server_hostname=HOST) as s:
                s.sendall(f"GET {PATH} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: beacon-demo\r\n"
                          "Connection: close\r\n\r\n".encode())
                while s.recv(4096):
                    pass
            n += 1
            print(f"  check-in {n} at {time.strftime('%H:%M:%S')}", flush=True)
        except OSError as e:
            print(f"  check-in failed: {e}", flush=True)
        time.sleep(max(0.0, args.interval - (time.time() - start)))
    print(f"Done: {n} check-ins.")


if __name__ == "__main__":
    main()
