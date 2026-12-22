"""
Drift check: are the models still a good fit for your traffic?

Traffic changes: new programs get installed, apps update their protocols, you move to a new router or provider.
A model that fitted last month can quietly stop fitting. This check says when, per capture, for both models:

  learned normal (normal.py)    share of connections marked unusual, and of programs it has never seen.
                                At learning time about 3.5% of my newer connections were unusual; well above
                                that means: learn again (python normal.py learn).
  trained classifier            share of connections unlike its training data: several features outside the
                                range seen in CIC-IDS2017 (the same test as the trust layer). The profile
                                records how often CIC's own benign traffic does that; well above means the
                                model's answers on your traffic deserve less trust.

  python drift.py                    the captures in captures/
  python drift.py a.csv b.csv        chosen captures
"""
import argparse
import glob
import os
import sys
from datetime import datetime

import numpy as np
import pandas as pd

NORMAL_LIMIT = 0.10                  # more than 10% unusual: the learned normal is out of date
NEW_PROGRAMS_LIMIT = 0.20            # more than 20% of connections from programs it never saw
MODEL_FACTOR = 3                     # unlike the training data 3x more often than CIC's own benign traffic
MIN_FLOWS = 30                       # fewer connections in a capture: too few to judge


def ood_share(fl, profile, features):
    """Share of scorable flows with at least the profile's threshold of features outside CIC's 0.5-99.5% range."""
    if fl.empty:
        return None
    lo = np.array([profile["p005"][f] for f in features], dtype=float)
    hi = np.array([profile["p995"][f] for f in features], dtype=float)
    X = fl[features].astype(float).to_numpy()
    outside = ((X < lo) | (X > hi)).sum(axis=1)
    return float((outside >= int(profile.get("ood_threshold", 3))).mean())


def check(paths, normal_model=None, profile=None, model_features=None, log=print):
    import normal
    rows = []
    for p in paths:
        # scorable connections minus those the rules flag (an attack is not drift); errors are logged and skipped
        fl = normal.own_flows([p], clean=True, log=lambda *_: None)
        if fl.empty:
            continue
        r = {"capture": os.path.basename(p), "when": datetime.fromtimestamp(os.path.getmtime(p)),
             "connections": len(fl), "unusual": None, "new_programs": None, "unlike_training": None}
        if len(fl) >= MIN_FLOWS:
            if normal_model is not None:
                r["unusual"] = float(normal_model.is_unusual(fl).mean())
                procs = fl["process"].fillna("").astype(str)
                r["new_programs"] = float((~procs.isin(normal_model.programs)).mean())
            if profile is not None and model_features:
                complete = fl[fl["complete"].astype(bool)]
                r["unlike_training"] = ood_share(complete, profile, model_features) if len(complete) else None
        rows.append(r)
    return pd.DataFrame(rows)


def verdicts(table, expected_ood=None):
    out = []
    recent = table.dropna(subset=["unusual"]).tail(3)
    if len(recent):
        u, n = recent["unusual"].mean(), recent["new_programs"].mean()
        if u > NORMAL_LIMIT or n > NEW_PROGRAMS_LIMIT:
            out.append(f"Learned normal: out of date ({100 * u:.0f}% of recent connections unusual, {100 * n:.0f}% "
                       "from programs it never saw). Learn again: python normal.py learn")
        else:
            out.append(f"Learned normal: still fits ({100 * u:.1f}% unusual, {100 * n:.0f}% from new programs).")
    else:
        out.append("Learned normal: not checked (no normal.npz, or too few connections).")
    recent = table.dropna(subset=["unlike_training"]).tail(3)
    if len(recent) and expected_ood is not None:
        o = recent["unlike_training"].mean()
        if o > MODEL_FACTOR * expected_ood:
            out.append(f"Trained classifier: your traffic is unlike its training data {100 * o:.1f}% of the time "
                       f"({o / max(expected_ood, 1e-9):.0f}x CIC's own benign traffic, {100 * expected_ood:.1f}%). "
                       "Its answers deserve less trust; the trust layer marks those flows.")
        else:
            out.append(f"Trained classifier: fits ({100 * o:.1f}% unlike its training data; CIC's own benign "
                       f"traffic {100 * expected_ood:.1f}%).")
    else:
        out.append("Trained classifier: not checked (no model profile, or no complete connections).")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Are the models still a good fit for your traffic?")
    ap.add_argument("csv", nargs="*")
    args = ap.parse_args(argv)
    import normal
    import trust
    paths = args.csv or sorted(glob.glob(os.path.join("captures", "*.csv")))
    m = normal.Model.load() if os.path.exists(normal.MODEL_FILE) else None
    profile = trust.load_profile()
    feats = None
    if profile is not None:
        import detector
        try:
            feats = [f for f in detector.load_model()["features"] if f in profile["p005"]]
        except Exception:
            feats = [f for f in profile["features"] if f in profile["p005"]]
    t = check(paths, m, profile, feats)
    if t.empty:
        print("No captures to check.")
        return 0
    show = t.copy()
    for c in ("unusual", "new_programs", "unlike_training"):
        show[c] = show[c].map(lambda v: "-" if pd.isna(v) else f"{100 * v:.1f}%")
    show["when"] = show["when"].dt.strftime("%Y-%m-%d %H:%M")
    print(show.to_string(index=False))
    expected = profile.get("benign_share_over_threshold") if profile else None
    print()
    for v in verdicts(t, expected):
        print(v)
    return 0


if __name__ == "__main__":
    sys.exit(main())
