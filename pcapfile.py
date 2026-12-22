"""
Raw packets as evidence: a memory-capped ring of recent packets, and a .pcap writer.

The CSV rows describe packets; an investigator wants the packets themselves. The live monitor keeps the last
packets it captured (up to `max_bytes`, 64 MB by default: about five minutes of ordinary home traffic) and, for
every incident, writes the packets between the parties to evidence.pcap, which opens in Wireshark.

The .pcap format is simple (a 24-byte file header, then a 16-byte header before each packet), so it is written
here directly: no extra library, and nothing in it is interpreted.
"""
import struct
import threading
from collections import deque

LINKTYPE_ETHERNET = 1


def write_pcap(path, packets, linktype=LINKTYPE_ETHERNET):
    """packets: iterable of (timestamp seconds, raw frame bytes). Returns how many were written."""
    n = 0
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for t, raw in packets:
            sec = int(t)
            usec = int(round((t - sec) * 1e6))
            if usec >= 1_000_000:
                sec, usec = sec + 1, usec - 1_000_000
            f.write(struct.pack("<IIII", sec, usec, len(raw), len(raw)))
            f.write(raw)
            n += 1
    return n


class PacketRing:
    """The most recent packets, (time, src, dst, raw bytes), using at most max_bytes of memory.
    Filled by the capture thread, read by the analysis thread."""

    def __init__(self, max_bytes=64 * 2**20):
        self.max_bytes = max_bytes
        self.items = deque()
        self.size = 0
        self.lock = threading.Lock()

    def append(self, t, src, dst, raw):
        with self.lock:
            self.items.append((t, src, dst, raw))
            self.size += len(raw)
            while self.size > self.max_bytes and self.items:
                self.size -= len(self.items.popleft()[3])

    def select(self, ips=(), pair=None, lan_ip=None):
        """Packets between pair = (a, b) (b == "LAN": from a to any local address, via lan_ip(address)), or with
        src or dst in ips."""
        ips = set(ips)
        with self.lock:
            items = list(self.items)
        out = []
        for t, src, dst, raw in items:
            if pair:
                a, b = pair
                if b == "LAN":
                    hit = src == a and lan_ip is not None and lan_ip(dst)
                else:
                    hit = {src, dst} == {a, b}
            else:
                hit = src in ips or dst in ips
            if hit:
                out.append((t, raw))
        return out

    def oldest(self):
        with self.lock:
            return self.items[0][0] if self.items else None
