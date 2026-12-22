"""Shared helpers. Tests never capture live traffic: they use hand-built packet tables or a synthetic .pcap."""
import os
import sys

import pandas as pd
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

COLUMNS = ["t", "src", "sport", "dst", "dport", "flags", "proto", "info", "size", "payload", "dir"]


def packets(rows):
    """Build a packet table shaped like report.load() output.
    Each row: (t, src, sport, dst, dport, flags[, proto, info, payload, dir])."""
    full = []
    for r in rows:
        t, src, sport, dst, dport, flags, *rest = r
        proto = rest[0] if len(rest) > 0 else ("TCP" if flags else "UDP")
        info = rest[1] if len(rest) > 1 else ""
        payload = rest[2] if len(rest) > 2 else 0
        direction = rest[3] if len(rest) > 3 else "OUT"
        full.append((t, src, sport, dst, dport, flags, proto, info, payload + 54, payload, direction))
    return pd.DataFrame(full, columns=COLUMNS)


def client_hello(sni, pad=1500):
    """A minimal TLS ClientHello with padding first, so the SNI lands late in the record."""
    def ext(typ, body):
        return typ.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body
    s = sni.encode()
    exts = (ext(21, b"\x00" * pad)
            + ext(0, (len(s) + 3).to_bytes(2, "big") + b"\x00" + len(s).to_bytes(2, "big") + s)
            + ext(43, b"\x04\x0a\x0a\x03\x04")           # GREASE + TLS1.3
            + ext(16, b"\x00\x03\x02h2"))
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32
            + b"\x00\x04\x13\x01\x13\x02" + b"\x01\x00" + len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


@pytest.fixture(scope="session")
def root():
    return ROOT


@pytest.fixture(autouse=True)
def no_downloaded_blocklists(monkeypatch, request):
    """Rule tests must not depend on whatever lists happen to be in intel/; test_intel.py passes its own."""
    if request.module.__name__.endswith("test_intel"):
        return
    import intel
    import safebrowsing
    monkeypatch.setattr(intel, "default", lambda directory=None: intel.Blocklist())
    monkeypatch.setattr(safebrowsing, "default", lambda: None)   # never call Google from tests
    import normal
    if not request.module.__name__.endswith("test_normal"):
        monkeypatch.setattr(normal, "default", lambda path=None: None)   # nor depend on a learned normal.npz
