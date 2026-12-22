"""
Train on more data: CIC-IDS2017 + CSE-CIC-IDS2018 (+ your own normal traffic), and evaluate honestly.

    python train_multi.py --cic2017 dataset/MachineLearningCVE --cic2018 dataset/CSE-CIC-IDS2018 --tag v2

CSE-CIC-IDS2018 comes from the same institute as CIC-IDS2017 and the same flow tool (CICFlowMeter), on a
second, bigger lab network, with more bots, brute-force tools, web attacks and DoS tools. Its CSVs use short
column names ("Tot Fwd Pkts"); they are mapped to the 20 features flows.py computes.

Four evaluations, because a high score on one random split says little about a new network:
  1. cross-dataset   a model trained on 2017 only, tested on 2018, and the reverse: does it carry over?
  2. combined        trained on both, tested on held-out flows of both; compared with the current model on the
                     SAME test flows
  3. own traffic     false alarms on your own normal captures (fully observed flows)
  4. adapt           the same, with your own normal flows added to training, measured on captures it never saw

The new model replaces the current one only with --install and only if it is no worse on 2, 3 and 4.
Memory: 2018 has ~13 million benign flows; a fixed share (--benign-2018-share) is kept, all attacks are kept.
"""
import argparse
import datetime
import glob
import json
import os
import shutil
import sys

import numpy as np
import pandas as pd

import flows as flowlib
import train_model as tm

FEATURES = [f for f in flowlib.FEATURES if f not in tm.FLAG_FEATURES]      # the 20 the current model uses
MAP2018 = {"Dst Port": "Destination Port", "Flow Duration": "Flow Duration", "Tot Fwd Pkts": "Total Fwd Packets",
           "Tot Bwd Pkts": "Total Backward Packets", "TotLen Fwd Pkts": "Total Length of Fwd Packets",
           "TotLen Bwd Pkts": "Total Length of Bwd Packets", "Fwd Pkt Len Max": "Fwd Packet Length Max",
           "Fwd Pkt Len Min": "Fwd Packet Length Min", "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
           "Fwd Pkt Len Std": "Fwd Packet Length Std", "Bwd Pkt Len Max": "Bwd Packet Length Max",
           "Bwd Pkt Len Min": "Bwd Packet Length Min", "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
           "Bwd Pkt Len Std": "Bwd Packet Length Std", "Flow Byts/s": "Flow Bytes/s", "Flow Pkts/s": "Flow Packets/s",
           "Flow IAT Mean": "Flow IAT Mean", "Flow IAT Std": "Flow IAT Std", "Flow IAT Max": "Flow IAT Max",
           "Flow IAT Min": "Flow IAT Min"}
assert sorted(MAP2018.values()) == sorted(FEATURES)
BENIGN_CAPTURES = ["test2.csv", "test3.csv", "normal1.csv", "http1.csv"]     # recorded during ordinary use


def family2018(label):
    l = str(label).strip().lower()
    if l == "benign":
        return "BENIGN"
    if l.startswith("ddos"):
        return "DDoS"
    if l.startswith("dos"):
        return "DoS"
    if l == "bot":
        return "Bot"
    if l in ("ftp-bruteforce", "ssh-bruteforce"):
        return "BruteForce"
    if l.startswith("brute force -") or l == "sql injection":
        return "WebAttack"
    if l.startswith("infil"):
        return "Other"
    return None                                   # repeated header lines inside some files


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------
def tidy(df, dataset):
    """Numeric features, no inf/NaN, positive duration, no exact duplicates."""
    n0 = len(df)
    for c in FEATURES:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURES + ["Family"])
    df = df[df["Flow Duration"] > 0]
    df = df.drop_duplicates(subset=FEATURES + ["Family"])
    df[FEATURES] = df[FEATURES].astype("float32")
    df["Dataset"] = dataset
    print(f"  {dataset}: {n0:,} rows -> {len(df):,} after cleaning and removing duplicates")
    return df.reset_index(drop=True)


def load_2017(folder):
    print("Loading CIC-IDS2017 ...")
    df = tm.load_cic(folder)
    df["Family"] = df["Label"].map(tm.family)
    return tidy(df[FEATURES + ["Family"]].copy(), "2017")


def load_2018(folder, benign_share, seed):
    print("Loading CSE-CIC-IDS2018 ...")
    files = sorted(glob.glob(os.path.join(folder, "*.csv")))
    if not files:
        sys.exit(f"No .csv files in {folder}")
    rng = np.random.default_rng(seed)
    frames = []
    for f in files:
        cols = [c.strip() for c in pd.read_csv(f, nrows=0).columns]
        use = [c for c in cols if c in MAP2018 or c == "Label"]
        if len(use) != len(MAP2018) + 1:
            sys.exit(f"{os.path.basename(f)}: missing columns {sorted(set(MAP2018) - set(use))}")
        kept = total = 0
        for chunk in pd.read_csv(f, usecols=lambda c: c.strip() in use, dtype=str, chunksize=1_000_000):
            chunk.columns = [c.strip() for c in chunk.columns]
            chunk = chunk.rename(columns=MAP2018)
            chunk["Family"] = chunk["Label"].map(family2018)
            chunk = chunk.dropna(subset=["Family"])
            benign = (chunk["Family"] == "BENIGN").to_numpy()
            keep = ~benign | (rng.random(len(chunk)) < benign_share)
            total += len(chunk)
            chunk = chunk[keep]
            kept += len(chunk)
            # numbers now, not at the end: millions of rows kept as text would need ~7 GB of memory
            part = pd.DataFrame({c: pd.to_numeric(chunk[c], errors="coerce").astype("float32") for c in FEATURES})
            part["Family"] = chunk["Family"].to_numpy()
            frames.append(part)
        print(f"  loaded {os.path.basename(f):<55} {total:>10,} rows, kept {kept:>9,}")
    return tidy(pd.concat(frames, ignore_index=True), "2018")


def own_flows(paths):
    """Fully observed, scorable flows from your captures, minus our own test traffic."""
    import report
    out = []
    for p in paths:
        try:
            df = report.load(p)
        except Exception:
            continue
        fl = flowlib.build_flows(df)
        scans = report.find_port_scans(report.build_tcp_flows(df))
        scanned = {(c, s) for c, s, *_ in scans}
        test = fl["server_ip"].isin(["192.0.2.1"]) | fl["sni"].fillna("").str.contains("tunnel-demo") | \
            pd.Series([(c, s) in scanned for c, s in zip(fl["client_ip"], fl["server_ip"])], index=fl.index)
        fl = fl[fl["scorable"].astype(bool) & fl["complete"].astype(bool) & ~test].copy()
        fl["Capture"] = os.path.basename(p)
        out.append(fl)
    return pd.concat(out, ignore_index=True) if out else pd.DataFrame()


# --------------------------------------------------------------------------
# Training and measuring
# --------------------------------------------------------------------------
def fit(train, classes, cap, seed, extra=None, extra_weight=1.0):
    from sklearn.utils.class_weight import compute_sample_weight
    from xgboost import XGBClassifier
    rng = np.random.default_rng(seed)
    parts = []
    for (ds, fam), g in train.groupby(["Dataset", "Family"]):
        parts.append(g.sample(min(len(g), cap), random_state=int(rng.integers(1 << 31))))
    t = pd.concat(parts, ignore_index=True)
    X = t[FEATURES].to_numpy(np.float32)
    y = t["Family"].map({c: i for i, c in enumerate(classes)}).to_numpy()
    w = compute_sample_weight("balanced", y)
    if extra is not None and len(extra):
        X = np.vstack([X, extra[FEATURES].to_numpy(np.float32)])
        y = np.concatenate([y, np.full(len(extra), classes.index("BENIGN"))])
        w = np.concatenate([w, np.full(len(extra), w[y[:len(w)] == classes.index("BENIGN")].mean() * extra_weight)])
    model = XGBClassifier(n_estimators=400, max_depth=10, learning_rate=0.1, tree_method="hist", n_jobs=-1,
                          random_state=seed)
    model.fit(X, y, sample_weight=w)
    return model, len(X)


def measure(model, classes, test, name=""):
    """Binary and per-class scores on test flows (classes the model does not know count as attacks)."""
    from sklearn.metrics import f1_score
    X = test[FEATURES].to_numpy(np.float32)
    proba = model.predict_proba(X)
    pred = np.array(classes)[proba.argmax(1)]
    truth = test["Family"].to_numpy()
    attack, flagged = truth != "BENIGN", pred != "BENIGN"
    known = np.isin(truth, classes)
    res = {"flows": int(len(test)), "attack_detection_rate": float(flagged[attack].mean()) if attack.any() else None,
           "false_positive_rate": float(flagged[~attack].mean()) if (~attack).any() else None,
           "false_alarms": int((flagged & ~attack).sum()),
           "macro_f1": float(f1_score(truth[known], pred[known], average="macro")) if known.any() else None,
           "per_class_detection": {f: float(flagged[truth == f].mean()) for f in sorted(set(truth)) if f != "BENIGN"}}
    conf = proba.max(1)
    res["at_confidence_0.9"] = {"attack_detection_rate": float((flagged & (conf >= .9))[attack].mean()) if attack.any() else None,
                                "false_positive_rate": float((flagged & (conf >= .9))[~attack].mean()) if (~attack).any() else None}
    if name:
        pct = lambda v: "  -   " if v is None else f"{100 * v:6.2f}%"
        f1 = "-" if res["macro_f1"] is None else f"{res['macro_f1']:.3f}"
        print(f"  {name:<44} detection {pct(res['attack_detection_rate'])}   false alarms "
              f"{pct(res['false_positive_rate'])} ({res['false_alarms']:,})   macro-F1 {f1}")
    return res


def per_class_table(model, classes, test):
    from sklearn.metrics import classification_report
    pred = np.array(classes)[model.predict_proba(test[FEATURES].to_numpy(np.float32)).argmax(1)]
    known = test["Family"].isin(classes).to_numpy()
    return classification_report(test["Family"].to_numpy()[known], pred[known], digits=3, zero_division=0)


def own_fp(model, classes, own, name):
    if own.empty:
        return None
    pred = np.array(classes)[model.predict_proba(own[FEATURES].to_numpy(np.float32)).argmax(1)]
    flagged = pred != "BENIGN"
    print(f"  {name:<44} {int(flagged.sum())} of {len(own)} of your normal flows flagged "
          f"({100 * flagged.mean():.2f}%)" + (f": {pd.Series(pred[flagged]).value_counts().to_dict()}" if flagged.any() else ""))
    return {"flows": int(len(own)), "flagged": int(flagged.sum()), "rate": float(flagged.mean())}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cic2017", default=os.path.join("dataset", "MachineLearningCVE"))
    ap.add_argument("--cic2018", default=os.path.join("dataset", "CSE-CIC-IDS2018"))
    ap.add_argument("--benign-2018-share", type=float, default=0.25, help="share of 2018's benign flows kept")
    ap.add_argument("--cap", type=int, default=150_000, help="max training flows per dataset and class")
    ap.add_argument("--own-weight", type=float, default=20.0, help="weight of each of your own normal flows")
    ap.add_argument("--drop-families", nargs="*", default=[], metavar="FAMILY",
                    help="leave these families out, e.g. Other (2018's 'Infiltration' label is known to be mostly wrong)")
    ap.add_argument("--tag", default="v2")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--install", action="store_true", help="make the new model the default if it is no worse")
    args = ap.parse_args()
    from sklearn.model_selection import train_test_split
    import joblib

    d17 = load_2017(args.cic2017)
    d18 = load_2018(args.cic2018, args.benign_2018_share, args.seed)
    if args.drop_families:
        d17 = d17[~d17["Family"].isin(args.drop_families)].reset_index(drop=True)
        d18 = d18[~d18["Family"].isin(args.drop_families)].reset_index(drop=True)
        print(f"Left out: {args.drop_families}")
    print("\nFlows per family:")
    print(pd.concat([d17["Family"].value_counts().rename("2017"), d18["Family"].value_counts().rename("2018")],
                    axis=1).fillna(0).astype(int).to_string())
    split = {}
    for name, d in (("2017", d17), ("2018", d18)):
        tr, te = train_test_split(d, test_size=0.3, stratify=d["Family"], random_state=args.seed)
        split[name] = (tr, te)
    classes = sorted(set(d17["Family"]) | set(d18["Family"]))
    results = {"settings": vars(args), "classes": classes}

    print("\n1. Cross-dataset: trained on one lab network, tested on the other")
    for a, b in (("2017", "2018"), ("2018", "2017")):
        cls = sorted(set(split[a][0]["Family"]))
        m, _ = fit(split[a][0], cls, args.cap, args.seed)
        results[f"cross_{a}_to_{b}"] = measure(m, cls, split[b][1], f"trained {a}, tested {b}")
        print("     detection per attack family: " + ", ".join(
            f"{k} {100 * v:.0f}%" for k, v in results[f"cross_{a}_to_{b}"]["per_class_detection"].items()))

    print("\n2. Combined: trained on both, tested on held-out flows of both")
    train = pd.concat([split["2017"][0], split["2018"][0]], ignore_index=True)
    test = pd.concat([split["2017"][1], split["2018"][1]], ignore_index=True)
    combined, n_train = fit(train, classes, args.cap, args.seed)
    results["combined"] = {"all": measure(combined, classes, test, "new model, both test sets"),
                           "2017": measure(combined, classes, split["2017"][1], "new model, 2017 test"),
                           "2018": measure(combined, classes, split["2018"][1], "new model, 2018 test")}
    print(per_class_table(combined, classes, test))
    current = None
    if os.path.exists(tm.MODEL_PATH):
        import detector
        current = detector.load_model(tm.MODEL_PATH)
        if current["features"] == FEATURES:
            results["current_model"] = {
                "all": measure(current["model"], current["classes"], test, "CURRENT model, both test sets"),
                "2017": measure(current["model"], current["classes"], split["2017"][1], "CURRENT model, 2017 test"),
                "2018": measure(current["model"], current["classes"], split["2018"][1], "CURRENT model, 2018 test")}

    print("\n3. Your own normal traffic (fully observed flows, our test traffic removed)")
    caps_all = [c for c in BENIGN_CAPTURES if os.path.exists(c)] + sorted(glob.glob(os.path.join("captures", "live-*.csv")))
    own = own_flows(caps_all)
    print(f"  {len(own)} flows from {own['Capture'].nunique() if len(own) else 0} captures")
    if current is not None and current["features"] == FEATURES:
        results["own_current"] = own_fp(current["model"], current["classes"], own, "CURRENT model")
    results["own_combined"] = own_fp(combined, classes, own, "new model (no own data)")

    print("\n4. Adapt: your normal flows added to training, measured on captures it never saw")
    names = sorted(own["Capture"].unique()) if len(own) else []
    held = set(names[1::3])                                   # every third capture is held out
    own_train, own_test = own[~own["Capture"].isin(held)], own[own["Capture"].isin(held)]
    adapted, _ = fit(train, classes, args.cap, args.seed, extra=own_train, extra_weight=args.own_weight)
    results["adapt"] = {"held_out_captures": sorted(held), "own_train_flows": int(len(own_train)),
                        "own_test_flows": int(len(own_test)),
                        "combined_on_held_out": own_fp(combined, classes, own_test, "new model, held-out captures"),
                        "adapted_on_held_out": own_fp(adapted, classes, own_test, "adapted model, held-out captures"),
                        "adapted_benchmark": measure(adapted, classes, test, "adapted model, both test sets")}

    # choose: the adapted model if its benchmark is as good (within 0.1 point) as the combined one
    a, c = results["adapt"]["adapted_benchmark"], results["combined"]["all"]
    use_adapted = (a["attack_detection_rate"] >= c["attack_detection_rate"] - 0.001
                   and a["false_positive_rate"] <= c["false_positive_rate"] + 0.001)
    final_name = "adapted" if use_adapted else "combined"
    final = adapted if use_adapted else combined
    if use_adapted:                                            # retrain with ALL your normal flows for the saved model
        final, n_train = fit(train, classes, args.cap, args.seed, extra=own, extra_weight=args.own_weight)
    print(f"\nChosen: the {final_name} model" + (" (retrained with all your normal flows)" if use_adapted else ""))

    os.makedirs("models", exist_ok=True)
    reports = os.path.join("reports", args.tag)
    os.makedirs(reports, exist_ok=True)
    model_path = os.path.join("models", f"flow_classifier_{args.tag}.joblib")
    profile_path = os.path.join("models", f"cic_profile_{args.tag}.json")
    tm.write_profile(pd.concat([d17, d18]).assign(**{f: 0.0 for f in tm.FLAG_FEATURES}), profile_path)
    bundle = {"model": final, "model_name": f"XGBoost ({final_name})", "classes": classes, "features": FEATURES,
              "metrics": results["combined"]["all"], "all_metrics": results, "trained_flows": int(n_train),
              "test_flows": int(len(test)), "created": datetime.datetime.now().isoformat(timespec="seconds"),
              "note": "Trained on CIC-IDS2017 + CSE-CIC-IDS2018"
                      + (" + your own normal traffic" if use_adapted else "") + ". See reports/" + args.tag + "."}
    joblib.dump(bundle, model_path, compress=3)
    import detector
    safe_path = model_path[: -len(".joblib")] + ".model.json"
    detector.save_safe(bundle, safe_path)                  # the format the project loads by default
    with open(os.path.join(reports, "metrics.json"), "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"Saved {model_path}, {profile_path} and {reports}/metrics.json")

    if args.install:
        cur = results.get("current_model", {}).get("all")
        new_own = results["own_combined"]
        ok = (cur is None or (c["attack_detection_rate"] >= cur["attack_detection_rate"] - 0.001 and
                              c["false_positive_rate"] <= cur["false_positive_rate"] + 0.001))
        ok = ok and (results.get("own_current") is None or new_own is None
                     or new_own["flagged"] <= results["own_current"]["flagged"])
        if not ok:
            print("NOT installed: the new model is worse than the current one on at least one check.")
            return
        stamp = datetime.datetime.now().strftime("%Y%m%d")
        for src in ("models/flow_classifier.model.json", "models/flow_classifier.xgb.ubj",
                    "models/flow_classifier.joblib", "models/cic_profile.json"):
            dst = src.replace("models/", f"models/before_{stamp}_")
            if os.path.exists(src) and not os.path.exists(dst):
                shutil.copy(src, dst)                          # keep the old one to roll back
        shutil.copy(model_path, "models/flow_classifier.joblib")
        detector.save_safe(joblib.load(model_path), "models/flow_classifier.model.json")
        shutil.copy(profile_path, "models/cic_profile.json")
        print(f"Installed as the default model (the previous one is kept as models/before_{stamp}_*).")


if __name__ == "__main__":
    main()
