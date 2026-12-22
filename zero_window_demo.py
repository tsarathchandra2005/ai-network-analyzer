"""
Zero-window demo: download slowly with a tiny receive buffer, so this PC has to tell the server to pause.

    python zero_window_demo.py

Run it while the analyzer or the monitor captures. Expected finding (INFO, shown in the dashboard and report):
"This PC told 1 connection(s) to pause N time(s) (zero window) in python.exe: the program was not reading
incoming data fast enough ... a computer problem, not a network one."
It reads only about 150 KB from Cloudflare's public speed-test server over 15 seconds.
"""
import socket
import ssl
import time

HOST, PATH = "speed.cloudflare.com", "/__down?bytes=20000000"

raw = socket.socket()
raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)      # tiny buffer: fills up almost at once
raw.settimeout(10)
raw.connect((HOST, 443))
s = ssl.create_default_context().wrap_socket(raw, server_hostname=HOST)
s.sendall(f"GET {PATH} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: zero-window-demo\r\nConnection: close\r\n\r\n".encode())
got, t0 = 0, time.time()
while time.time() - t0 < 15:
    chunk = s.recv(512)                                         # read slowly: 512 bytes every 50 ms
    if not chunk:
        break
    got += len(chunk)
    time.sleep(0.05)
s.close()
print(f"Read {got:,} bytes in 15 s on purpose slowly. Now look for the zero-window finding.")
