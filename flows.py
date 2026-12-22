"""
Flow feature extraction (CICFlowMeter-style)
 
Turns the per-packet CSV written by analyzer.py into ONE ROW PER FLOW (a "conversation" between two
endpoints) with a subset of the features used by the CIC-IDS2017 dataset. The same extractor is used for
training-time column matching and for scoring your own captures, so the model sees comparable features.
 
Conventions (same as CICFlowMeter):
  - "Forward" = from the client (the side that opened the flow) to the server; "Backward" = the reply.
  - Packet lengths are L4 payload bytes, durations and inter-arrival times are in microseconds.
  - If the capture began mid-connection, the endpoint with the well-known port is taken as the server.
  - A flow ends at an RST, after a FIN in both directions, or after 120 s without packets.
A TCP flow is "complete" only if it was seen from the opening SYN to an RST or FIN in both directions; flows
cut off at the start or end of a capture are fragments (complete = False) and look unlike anything in CIC-IDS2017.
Flows with fewer than 2 packets or zero duration cannot be scored (rates are undefined) and are marked
scorable = False, exactly as such rows are dropped when cleaning CIC-IDS2017.
"""
import numpy as np
import pandas as pd
 
# Names match the CIC-IDS2017 "MachineLearningCVE" CSV columns (after stripping spaces).
FEATURES = [
    "Destination Port", "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
]
META = ["start", "client_ip", "client_port", "server_ip", "server_port", "transport",
        "app", "sni", "process", "packets", "bytes", "scorable", "complete"]
 
 
def _std(values):
    return float(np.std(values, ddof=1)) if len(values) > 1 else 0.0
 
 
def _len_stats(values):
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    return float(max(values)), float(min(values)), float(np.mean(values)), _std(values)
 
 
def _finish(f):
    times = np.array(f["times"])
    duration_us = float((times.max() - times.min()) * 1e6)
    n_fwd, n_bwd = len(f["fwd"]), len(f["bwd"])
    total = n_fwd + n_bwd
    scorable = total >= 2 and duration_us > 0
    secs = duration_us / 1e6
    iat = np.diff(np.sort(times)) * 1e6 if total > 1 else np.array([])
    fmax, fmin, fmean, fstd = _len_stats(f["fwd"])
    bmax, bmin, bmean, bstd = _len_stats(f["bwd"])
    row = {
        "start": float(times.min()), "client_ip": f["client"][0], "client_port": f["client"][1],
        "server_ip": f["server"][0], "server_port": f["server"][1], "transport": f["transport"],
        "app": f["app"], "sni": f["sni"], "process": f["process"], "packets": total, "bytes": f["bytes"], "scorable": scorable,
        "complete": f["transport"] == "udp" or (f["syn_start"] and f["closed"]),
        "Destination Port": f["server"][1], "Flow Duration": duration_us,
        "Total Fwd Packets": n_fwd, "Total Backward Packets": n_bwd,
        "Total Length of Fwd Packets": float(sum(f["fwd"])), "Total Length of Bwd Packets": float(sum(f["bwd"])),
        "Fwd Packet Length Max": fmax, "Fwd Packet Length Min": fmin,
        "Fwd Packet Length Mean": fmean, "Fwd Packet Length Std": fstd,
        "Bwd Packet Length Max": bmax, "Bwd Packet Length Min": bmin,
        "Bwd Packet Length Mean": bmean, "Bwd Packet Length Std": bstd,
        "Flow Bytes/s": (sum(f["fwd"]) + sum(f["bwd"])) / secs if secs > 0 else np.nan,
        "Flow Packets/s": total / secs if secs > 0 else np.nan,
        "Flow IAT Mean": float(iat.mean()) if len(iat) else 0.0,
        "Flow IAT Std": _std(iat) if len(iat) else 0.0,
        "Flow IAT Max": float(iat.max()) if len(iat) else 0.0,
        "Flow IAT Min": float(iat.min()) if len(iat) else 0.0,
        "FIN Flag Count": f["flags"]["F"], "SYN Flag Count": f["flags"]["S"],
        "RST Flag Count": f["flags"]["R"], "PSH Flag Count": f["flags"]["P"], "ACK Flag Count": f["flags"]["A"],
    }
    return row
 
 
def build_flows(df, idle_timeout=120.0):
    """df comes from report.load(). Returns a DataFrame: META columns + FEATURES, one row per flow."""
    empty = pd.DataFrame(columns=META + FEATURES)
    d = df[df["sport"].notna() & df["dport"].notna()].copy()
    if d.empty:
        return empty
    is_tcp = d["flags"].astype(str) != ""
    if "payload" in d.columns and d["payload"].notna().any():
        d["payload"] = pd.to_numeric(d["payload"], errors="coerce").fillna(0)
    else:                                   # older CSVs: estimate from frame size minus typical headers
        d["payload"] = (d["size"] - np.where(is_tcp, 54, 42)).clip(lower=0)
    d = d.sort_values("t", kind="stable")
 
    active, finished = {}, []
    for r in d.itertuples(index=False):
        a, b = (r.src, int(r.sport)), (r.dst, int(r.dport))
        tcp = r.flags != ""
        key = ("tcp" if tcp else "udp",) + tuple(sorted([a, b]))
        f = active.get(key)
        if f is not None and r.t - f["last"] > idle_timeout:
            finished.append(f)
            f = None
        if f is None:
            client, server = (b, a) if ("S" in r.flags and "A" in r.flags) else (a, b)   # began mid-handshake (SYN-ACK, ECN-safe)
            # No handshake seen (capture started mid-connection): if the first packet came from the side with a
            # well-known port (< 1024) and the other side has an ordinary port, that side is the server.
            midflow = (not tcp) or ("S" not in r.flags)
            if midflow and a[1] < 1024 <= b[1]:
                client, server = b, a
            f = active[key] = {"client": client, "server": server, "transport": key[0], "times": [],
                               "fwd": [], "bwd": [], "bytes": 0, "app": key[0].upper(), "sni": "", "process": "",
                               "flags": {"F": 0, "S": 0, "R": 0, "P": 0, "A": 0}, "fin_dirs": set(), "last": r.t,
                               "syn_start": tcp and "S" in r.flags and "A" not in r.flags, "closed": False}
        forward = (a == f["client"])
        f["times"].append(r.t)
        f["last"] = r.t
        f["bytes"] += int(r.size)
        (f["fwd"] if forward else f["bwd"]).append(float(r.payload))
        if r.proto not in ("TCP", "UDP", "OTHER"):
            f["app"] = r.proto
        if not f["process"] and getattr(r, "process", ""):
            f["process"] = r.process
        if not f["sni"] and "SNI=" in str(r.info):
            f["sni"] = str(r.info).split("SNI=")[1].split()[0]
        if tcp:
            for ch in f["flags"]:
                f["flags"][ch] += r.flags.count(ch)
            if "F" in r.flags:
                f["fin_dirs"].add(forward)
            if "R" in r.flags or len(f["fin_dirs"]) == 2:             # flow is over
                f["closed"] = True
                finished.append(f)
                del active[key]
    finished.extend(active.values())
    if not finished:
        return empty
    out = pd.DataFrame([_finish(f) for f in finished])
    return out.sort_values("start").reset_index(drop=True)[META + FEATURES]
 