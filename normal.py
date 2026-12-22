"""
Learn your normal: an anomaly model of THIS PC's own traffic.

The trained model (detector.py) knows the attacks in two public datasets. This one knows nothing about attacks:
it learns what your connections usually look like (how long, how much each way, how fast, which programs use
which ports) and points at the ones unlike anything it has seen. It catches what no list or dataset has, at
the price of also showing harmless first-times (a new game, a big download), so it explains each pick.

  learn     python normal.py learn [CSV ...]          (default: every capture in captures/)
            Flows that the rules flag (scans, sweeps, floods, tunnels, blocklist hits) are left out, so a
            capture with an attack in it does not teach the attack as normal.
  check     python normal.py check capture.csv        the most unusual connections, with the reasons
  evaluate  python normal.py evaluate                 learn on older captures, test on the newest ones and
                                                      on attacks (your scan capture, CIC-IDS2017)

Model: an Isolation Forest (scikit-learn): random cuts isolate rare points in few steps, common ones take many.
Stored safely: normal.npz holds only numbers and strings (no pickle, so loading it cannot run code); the forest
is rebuilt from them with a fixed seed when loaded, which takes about a second.
"""
import argparse
import glob
import os
import sys

import numpy as np
import pandas as pd

import flows as flowlib

MODEL_FILE = "normal.npz"
MAX_ROWS = 20000                    # learned connections kept (a random sample beyond that)
UNUSUAL_PERCENT = 0.1               # threshold: as unusual as the rarest 0.1% of what was learned
NONE = "<none>"                     # stored name for "no program known" (incoming or old captures)
SEED = 0
FEATURES = ["log duration ms", "log packets out", "log packets in", "log bytes out", "log bytes in",
            "log avg size out", "log avg size in", "log gap ms", "in/out ratio", "SYN", "RST", "UDP", "port class"]
FLAGGED_RULES = {"port_scan", "lan_sweep", "inbound_flood", "dns_tunnel", "blocklist", "arp_conflict"}


def port_class(port):
    return 0 if port < 1024 else (1 if port < 49152 else 2)


def features(fl):
    """Flow table (flows.build_flows) -> feature matrix (n x len(FEATURES))."""
    f = fl
    out = pd.DataFrame({
        "log duration ms": np.log1p(f["Flow Duration"].astype(float) / 1000),
        "log packets out": np.log1p(f["Total Fwd Packets"].astype(float)),
        "log packets in": np.log1p(f["Total Backward Packets"].astype(float)),
        "log bytes out": np.log1p(f["Total Length of Fwd Packets"].astype(float)),
        "log bytes in": np.log1p(f["Total Length of Bwd Packets"].astype(float)),
        "log avg size out": np.log1p(f["Fwd Packet Length Mean"].astype(float)),
        "log avg size in": np.log1p(f["Bwd Packet Length Mean"].astype(float)),
        "log gap ms": np.log1p(f["Flow IAT Mean"].astype(float) / 1000),
        "SYN": f["SYN Flag Count"].astype(float).clip(0, 5),
        "RST": f["RST Flag Count"].astype(float).clip(0, 5),
        "UDP": (f["transport"] == "udp").astype(float) if "transport" in f else 0.0,
        "port class": f["Destination Port"].astype(int).map(port_class).astype(float),
    })
    out["in/out ratio"] = out["log bytes in"] - out["log bytes out"]
    return out[FEATURES].fillna(0).to_numpy(np.float32)


def _pairs(fl):
    proc = fl["process"].fillna("").astype(str) if "process" in fl else pd.Series("", index=fl.index)
    return proc, proc + "|" + fl["transport"].astype(str) + "|" + fl["server_port"].astype(int).astype(str)


def flagged_hosts(df):
    """Addresses the rules flag as attacks in this capture (left out of learning)."""
    import report
    hosts = set()
    for f in report.find_findings(report.build_tcp_flows(df), report.analyze_dns(df), report.analyze_ping(df), df):
        if f["rule"] in FLAGGED_RULES:
            hosts |= {str(s) for s in f["subjects"]}
    return hosts


def own_flows(paths, clean=True, log=print):
    """Scorable flows from analyzer CSVs; with clean, minus flows to or from addresses the rules flag."""
    import report
    parts = []
    for p in paths:
        try:
            df = report.load(p)
        except Exception as e:
            log(f"  skipped {p}: {type(e).__name__}: {e}")
            continue
        fl = flowlib.build_flows(df)
        if fl.empty:
            continue
        fl = fl[fl["scorable"]]
        if clean and len(fl):
            bad = flagged_hosts(df)
            if bad:
                drop = fl["server_ip"].isin(bad) | fl["client_ip"].isin(bad)
                log(f"  {os.path.basename(p)}: left out {int(drop.sum())} flagged connection(s)")
                fl = fl[~drop]
        parts.append(fl)
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame()


class Model:
    def __init__(self, X, programs, pairs, threshold=None):
        from sklearn.ensemble import IsolationForest
        self.X, self.programs, self.pairs = X, set(programs), set(pairs)
        self.forest = IsolationForest(n_estimators=200, random_state=SEED).fit(X)
        train = self.forest.score_samples(X)
        self.threshold = float(np.percentile(train, UNUSUAL_PERCENT)) if threshold is None else threshold
        self.high = np.percentile(X, 99.5, axis=0)
        self.low = np.percentile(X, 0.5, axis=0)

    @classmethod
    def learn(cls, fl):
        X = features(fl)
        if len(X) > MAX_ROWS:
            X = X[np.random.default_rng(SEED).choice(len(X), MAX_ROWS, replace=False)]
        proc, pairs = _pairs(fl)
        return cls(X, sorted(set(proc)), sorted(set(pairs)))

    def save(self, path=MODEL_FILE):
        np.savez_compressed(path, X=self.X,
                            programs=np.array(sorted(p or NONE for p in self.programs) or [""], dtype=str),
                            pairs=np.array(sorted(self.pairs) or [""], dtype=str),
                            threshold=np.array([self.threshold]), features=np.array(FEATURES, dtype=str))

    @classmethod
    def load(cls, path=MODEL_FILE):
        with np.load(path, allow_pickle=False) as z:          # numbers and strings only: cannot run code
            if list(z["features"]) != FEATURES:
                raise ValueError(f"{path} was made by another version; learn again: python normal.py learn")
            return cls(z["X"], ["" if p == NONE else p for p in z["programs"] if p], [p for p in z["pairs"] if p],
                       float(z["threshold"][0]))

    def scores(self, fl):
        return self.forest.score_samples(features(fl)) if len(fl) else np.array([])

    def new_port(self, fl):
        """True where a program seen before (or 'no program', as in old captures) uses a port it never used:
        rare in normal use (0.15% of my newer connections), typical of scans (89% of my scan's probes)."""
        proc, pairs = _pairs(fl)
        return (proc.isin(self.programs) & ~pairs.isin(self.pairs)).to_numpy()

    def sends_far_more(self, fl):
        """True where a connection sent e (2.7) times more than the top of what was learned (data going out):
        none of my newer normal connections, my 60 MB test upload did."""
        j = FEATURES.index("log bytes out")
        return features(fl)[:, j] > self.high[j] + 1 if len(fl) else np.array([], bool)

    def is_unusual(self, fl):
        """The forest's verdict, or a known program on a new port, or far more data sent than ever."""
        if not len(fl):
            return np.array([], bool)
        return (self.scores(fl) < self.threshold) | self.new_port(fl) | self.sends_far_more(fl)

    def reasons(self, fl):
        """Plain-language reasons per flow: first-time programs/ports and values outside the learned range."""
        X = features(fl)
        proc, pairs = _pairs(fl)
        out = []
        for i in range(len(fl)):
            r = []
            p = proc.iloc[i]
            port = f"{fl['transport'].iloc[i].upper()} port {int(fl['server_port'].iloc[i])}"
            if p not in self.programs:
                r.append(f"{p} was never seen before")
            elif pairs.iloc[i] not in self.pairs:
                r.append(f"{p} never used {port} before" if p else f"{port} was never used before")
            for j, name in enumerate(FEATURES):
                if name in ("SYN", "RST", "UDP", "port class"):
                    continue
                if X[i, j] > self.high[j] + 0.5:
                    r.append(f"{name.replace('log ', '')} unusually high")
                elif X[i, j] < self.low[j] - 0.5:
                    r.append(f"{name.replace('log ', '')} unusually low")
            out.append(r)
        return out

    def unusual(self, fl, top=10):
        """The flows scoring below the threshold, most unusual first, with reasons."""
        if fl.empty:
            return []
        fl = fl[fl["scorable"]].reset_index(drop=True)
        s = self.scores(fl)
        flag = self.is_unusual(fl)
        idx = [i for i in np.argsort(s) if flag[i]][:top]
        why = self.reasons(fl.iloc[idx].reset_index(drop=True)) if idx else []
        return [{"score": round(float(s[i]), 3), "process": fl["process"].iloc[i], "server": fl["sni"].iloc[i]
                 or fl["server_ip"].iloc[i], "server_ip": fl["server_ip"].iloc[i],
                 "port": int(fl["server_port"].iloc[i]), "transport": fl["transport"].iloc[i],
                 "bytes_out": int(fl["Total Length of Fwd Packets"].iloc[i]),
                 "bytes_in": int(fl["Total Length of Bwd Packets"].iloc[i]),
                 "seconds": round(float(fl["Flow Duration"].iloc[i]) / 1e6, 1), "reasons": why[k]}
                for k, i in enumerate(idx)]


def describe(u):
    who = u["process"] or "a program"
    why = "; ".join(u["reasons"]) or "an unusual mix of size, timing and direction"
    return (f"{who} -> {u['server']}:{u['port']}/{u['transport']} ({u['bytes_out']:,} B out, {u['bytes_in']:,} B in, "
            f"{u['seconds']} s): {why}")


def default(path=MODEL_FILE):
    """The learned model if there is one, else None (cached per process)."""
    global _cached
    if not os.path.exists(path):
        return None
    mtime = os.path.getmtime(path)
    if _cached is None or _cached[0] != (path, mtime):
        _cached = ((path, mtime), Model.load(path))
    return _cached[1]


_cached = None


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------
CIC_COLUMNS = {"Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
               "Total Length of Bwd Packets", "Fwd Packet Length Mean", "Bwd Packet Length Mean", "Flow IAT Mean",
               "SYN Flag Count", "RST Flag Count", "Destination Port"}


def cic_flows(folder, per_label=2000):
    """A sample of CIC-IDS2017 flows per label, shaped like build_flows output (transport unknown: tcp)."""
    parts = []
    for path in sorted(glob.glob(os.path.join(folder, "*.csv"))):
        d = pd.read_csv(path, low_memory=False)
        d.columns = d.columns.str.strip()
        d = d.replace([np.inf, -np.inf], np.nan).dropna(subset=list(CIC_COLUMNS))
        d = d[d["Flow Duration"] > 0]
        d["Label"] = d["Label"].astype(str).str.replace("�", "-", regex=False).str.strip()
        for label, g in d.groupby("Label"):
            parts.append(g.sample(min(per_label, len(g)), random_state=SEED))
    d = pd.concat(parts, ignore_index=True)
    d = pd.concat([g.sample(min(per_label, len(g)), random_state=SEED) for _, g in d.groupby("Label")])
    # programs are unknown there: a name never seen, so only the forest and the size rule decide
    d["transport"], d["process"], d["server_port"] = "tcp", "<other network>", d["Destination Port"]
    return d.reset_index(drop=True)


def attack_flows(spec):
    """'capture.csv' = the connections the rules flag in it; 'capture.csv:prog.exe' = that program's connections."""
    import report
    path, prog = (spec, "") if os.path.exists(spec) else spec.rsplit(":", 1)
    df = report.load(path)
    fl = flowlib.build_flows(df)
    fl = fl[fl["scorable"]]
    if prog:
        return fl[fl["process"] == prog]
    bad = flagged_hosts(df)
    return fl[fl["server_ip"].isin(bad) | fl["client_ip"].isin(bad)]


def evaluate(paths, attacks=(), cic_folder=None, test_share=0.3, log=print):
    """Learn on the oldest connections of your captures, test on the newest (time order, as in real use), then
    on attacks. Returns {name: {flows, unusual}}."""
    fl = own_flows(paths, log=log).sort_values("start").reset_index(drop=True)
    cut = int(len(fl) * (1 - test_share))
    model = Model.learn(fl.iloc[:cut])
    log(f"Learned {len(model.X):,} of your oldest connections ({len(model.programs)} programs); "
        f"testing on the newest {len(fl) - cut:,}.")
    res = {}

    def rate(f, name):
        if f.empty:
            return
        res[name] = {"flows": len(f), "unusual": float(model.is_unusual(f).mean())}
        log(f"  {name:<44} {len(f):>6,} connections  {100 * res[name]['unusual']:5.1f}% marked unusual")

    log("Your newer normal traffic (lower is better):")
    rate(fl.iloc[cut:], "own newer connections")
    if attacks:
        log("Attacks and first-time behaviour (higher is better):")
        for spec in attacks:
            rate(attack_flows(spec), os.path.basename(spec))
    if cic_folder and os.path.isdir(cic_folder):
        log("CIC-IDS2017, a different network (even its BENIGN traffic is unlike yours):")
        for label, g in cic_flows(cic_folder).groupby("Label"):
            rate(g, f"CIC {label}")
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description="Learn this PC's normal traffic and point at unusual connections.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("learn")
    a.add_argument("csv", nargs="*")
    a.add_argument("--model", default=MODEL_FILE)
    c = sub.add_parser("check")
    c.add_argument("csv")
    c.add_argument("--model", default=MODEL_FILE)
    c.add_argument("--top", type=int, default=10)
    e = sub.add_parser("evaluate")
    e.add_argument("--attack", nargs="*", default=["scan1.csv"],
                   help="capture.csv (its flagged part) or capture.csv:program.exe")
    e.add_argument("--cic", default=os.path.join("dataset", "MachineLearningCVE"))
    e.add_argument("--test-share", type=float, default=0.3, help="share of the newest connections held out")
    args = ap.parse_args(argv)

    if args.cmd == "learn":
        paths = args.csv or sorted(glob.glob(os.path.join("captures", "*.csv")))
        if not paths:
            sys.exit("No captures to learn from: run the live monitor or analyzer.py first.")
        print(f"Learning from {len(paths)} capture(s)...")
        fl = own_flows(paths)
        if len(fl) < 200:
            sys.exit(f"Only {len(fl)} connections: capture more normal use first (an hour or more).")
        m = Model.learn(fl)
        m.save(args.model)
        print(f"Learned {len(m.X):,} connections from {len(m.programs)} programs -> {args.model}")
    elif args.cmd == "check":
        import report
        if not os.path.exists(args.model):
            sys.exit(f"No {args.model} yet: python normal.py learn")
        m = Model.load(args.model)
        fl = flowlib.build_flows(report.load(args.csv))
        found = m.unusual(fl, args.top)
        n = int(fl["scorable"].sum()) if len(fl) else 0
        print(f"{len(found)} unusual connection(s) of {n} scored" + (":" if found else "."))
        for u in found:
            print(f"  [{u['score']:.3f}] {describe(u)}")
    else:
        paths = sorted(glob.glob(os.path.join("captures", "*.csv")))
        if not paths:
            sys.exit("No captures to evaluate on.")
        attacks = [x for x in args.attack if os.path.exists(x) or os.path.exists(x.rsplit(":", 1)[0])]
        evaluate(paths, attacks, args.cic, args.test_share)


if __name__ == "__main__":
    main()
