"""
Train YOUR OWN network-flow classifier on CIC-IDS2017, then try it on your own captures.

    python train_model.py cic  <folder with the CIC-IDS2017 MachineLearningCVE CSV files>
    python train_model.py scan <capture.csv> [more.csv ...]

`cic` cleans the data, splits it, trains Random Forest and XGBoost, evaluates on a held-out test set that keeps
the natural class balance, writes reports (metrics.json, confusion matrix, feature importance) to reports/ and
saves the best model to models/flow_classifier.joblib.

`scan` runs that model over capture CSVs made by analyzer.py. If those captures are normal traffic, anything
it flags is a false positive: a sanity check you should always report.
"""
import argparse
import datetime
import glob
import json
import os
import sys

import numpy as np
import pandas as pd

import flows as flowlib

FEATURES = flowlib.FEATURES
import detector as _detector
MODEL_PATH = _detector.MODEL_PATH              # the safe .model.json when it exists
# a few CIC-IDS2017 files spell columns slightly differently
ALIASES = {"total fwd packets": ["total fwd packet"], "total backward packets": ["total bwd packets", "total bwd packet"],
           "total length of fwd packets": ["total length of fwd packet"],
           "total length of bwd packets": ["total length of bwd packet"]}


def norm_col(c):
    return " ".join(str(c).strip().lower().split())


def family(label):
    """Group the 15 raw CIC-IDS2017 labels into families."""
    l = str(label).strip().lower()
    if l == "benign":
        return "BENIGN"
    if l.startswith("dos"):
        return "DoS"
    if l == "ddos":
        return "DDoS"
    if l == "portscan":
        return "PortScan"
    if l.endswith("patator"):
        return "BruteForce"
    if l.startswith("web attack"):
        return "WebAttack"
    if l == "bot":
        return "Bot"
    return "Other"            # Infiltration, Heartbleed: too rare to learn separately


# --------------------------------------------------------------------------
# Loading and cleaning
# --------------------------------------------------------------------------
def load_cic(folder):
    files = sorted(glob.glob(os.path.join(folder, "*.csv")))
    if not files:
        sys.exit(f"No .csv files found in {folder}")
    wanted = {norm_col(c): c for c in FEATURES}
    frames = []
    for f in files:
        head = pd.read_csv(f, nrows=0, encoding="latin-1")
        cols = {norm_col(c): c for c in head.columns}
        pick, missing = {}, []
        for n in list(wanted) + ["label"]:
            found = n if n in cols else next((a for a in ALIASES.get(n, []) if a in cols), None)
            if found is None:
                missing.append(n)
            else:
                pick[found] = n
        if missing:
            sys.exit(f"{os.path.basename(f)} is missing columns {missing}.\nColumns found: {list(cols)[:12]} ...\n"
                     "Use the 'MachineLearningCVE' CSV files from the CIC-IDS2017 download.")
        df = pd.read_csv(f, usecols=[cols[c] for c in pick], encoding="latin-1", low_memory=False)
        df.columns = [pick[norm_col(c)] for c in df.columns]
        df = df.rename(columns={norm_col(c): c for c in FEATURES} | {"label": "Label"})
        df["Source file"] = os.path.basename(f)
        print(f"  loaded {os.path.basename(f):<60} {len(df):>9,} rows")
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def clean(df):
    n0 = len(df)
    for c in FEATURES:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURES + ["Label"])
    n1 = len(df)
    df = df[df["Flow Duration"] > 0]                       # zero/negative durations cannot be scored (and are known errors)
    n2 = len(df)
    df = df.drop_duplicates(subset=FEATURES + ["Label"])
    print(f"  cleaning: {n0:,} rows -> {n1:,} after dropping inf/NaN -> {n2:,} after dropping duration<=0 "
          f"-> {len(df):,} after dropping duplicates")
    df["Family"] = df["Label"].map(family)
    return df.reset_index(drop=True)


# --------------------------------------------------------------------------
# Training and evaluation
# --------------------------------------------------------------------------
def cap_per_class(X, y, cap, seed, caps=None):
    """Limit each class to `cap` training flows (caps={class_index: cap} overrides it for chosen classes)."""
    rng = np.random.default_rng(seed)
    keep = []
    for cls in np.unique(y):
        idx = np.flatnonzero(y == cls)
        limit = (caps or {}).get(int(cls), cap)
        keep.append(rng.choice(idx, limit, replace=False) if len(idx) > limit else idx)
    keep = np.sort(np.concatenate(keep))
    return X[keep], y[keep]


def explain_false_positives(y_te, pred, classes, precision_below=0.5):
    """For classes with poor precision, show what the wrongly predicted flows really were."""
    for k, name in enumerate(classes):
        predicted = pred == k
        if predicted.sum() == 0:
            continue
        precision = (y_te[predicted] == k).mean()
        if precision < precision_below:
            actual = pd.Series(np.array(classes)[y_te[predicted]]).value_counts()
            print(f"  why is '{name}' precision only {precision:.2f}? {int(predicted.sum()):,} flows were predicted "
                  f"as {name}; their true labels: " + ", ".join(f"{a} {n:,}" for a, n in actual.head(4).items()))


def plot_confusion(cm, classes, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    norm = cm / cm.sum(axis=1, keepdims=True).clip(min=1)
    fig, ax = plt.subplots(figsize=(7, 6))
    im = ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(classes)), classes, rotation=45, ha="right")
    ax.set_yticks(range(len(classes)), classes)
    for i in range(len(classes)):
        for j in range(len(classes)):
            ax.text(j, i, f"{norm[i, j]:.2f}", ha="center", va="center",
                    color="white" if norm[i, j] > 0.5 else "black", fontsize=8)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual (row-normalised)")
    ax.set_title("Confusion matrix on the held-out test set")
    fig.colorbar(im)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_importance(model, path, features):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    imp = pd.Series(model.feature_importances_, index=features).sort_values()
    fig, ax = plt.subplots(figsize=(7, 7))
    imp.plot.barh(ax=ax)
    ax.set_title("Feature importance")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    imp.sort_values(ascending=False).to_csv(path.replace(".png", ".csv"), header=["importance"])


def cmd_cic(args):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import classification_report, confusion_matrix, f1_score
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import LabelEncoder
    from sklearn.utils.class_weight import compute_sample_weight
    import joblib

    print("Loading CIC-IDS2017 ...")
    df = clean(load_cic(args.folder))
    write_profile(df)                                     # lets trust.py compare flows with the training data
    counts = df["Family"].value_counts()
    print("\nClass counts after cleaning:\n" + counts.to_string())
    too_few = counts[counts < 10].index.tolist()
    if too_few:
        print(f"Dropping classes with fewer than 10 flows: {too_few}")
        df = df[~df["Family"].isin(too_few)]

    groups = {"flags": FLAG_FEATURES, "port": ["Destination Port"]}       # shortcuts: --drop flags port
    args.drop = [f for name in args.drop for f in groups.get(name, [name])]
    unknown = [f for f in args.drop if f not in FEATURES]
    if unknown:
        sys.exit(f"Unknown feature(s) to drop: {unknown}\nValid names: {FEATURES}")
    features = [f for f in FEATURES if f not in args.drop]
    if args.drop:
        print(f"\nTraining WITHOUT: {args.drop}  ({len(features)} features left)")
    enc = LabelEncoder().fit(df["Family"])
    classes = list(enc.classes_)
    X, y = df[features].astype("float32").values, enc.transform(df["Family"])
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.3, stratify=y, random_state=args.seed)
    benign_idx = classes.index("BENIGN")
    caps = {benign_idx: args.cap_benign} if args.cap_benign else None
    X_fit, y_fit = cap_per_class(X_tr, y_tr, args.cap, args.seed, caps)
    weighted = args.weights == "balanced"
    print(f"\nTrain: {len(X_tr):,} flows (using {len(X_fit):,} after capping each class at {args.cap:,}"
          f"{f', benign at {args.cap_benign:,}' if args.cap_benign else ''}); "
          f"Test: {len(X_te):,} flows with the natural class balance. Class weights: {args.weights}")

    models = {"RandomForest": RandomForestClassifier(n_estimators=100, max_depth=18, min_samples_leaf=3, n_jobs=-1,
                                                      class_weight="balanced_subsample" if weighted else None,
                                                      random_state=args.seed)}
    try:
        from xgboost import XGBClassifier
        models["XGBoost"] = XGBClassifier(n_estimators=200, max_depth=8, learning_rate=0.1, tree_method="hist",
                                          n_jobs=-1, random_state=args.seed)
    except ImportError:
        print("xgboost not installed: training Random Forest only (pip install xgboost)")

    tag = f"_{args.tag}" if args.tag else ""
    reports_dir = os.path.join("reports", args.tag) if args.tag else "reports"
    model_path = os.path.join("models", f"flow_classifier{tag}.joblib")
    os.makedirs(reports_dir, exist_ok=True)
    os.makedirs("models", exist_ok=True)
    results, fitted = {}, {}
    benign = classes.index("BENIGN")
    for name, model in models.items():
        print(f"\nTraining {name} ...")
        if name == "XGBoost":
            model.fit(X_fit, y_fit, sample_weight=compute_sample_weight("balanced", y_fit) if weighted else None)
        else:
            model.fit(X_fit, y_fit)
        pred = model.predict(X_te)
        is_attack = y_te != benign
        results[name] = {
            "macro_f1": float(f1_score(y_te, pred, average="macro")),
            "weighted_f1": float(f1_score(y_te, pred, average="weighted")),
            "attack_detection_rate": float((pred[is_attack] != benign).mean()),
            "false_positive_rate": float((pred[~is_attack] != benign).mean()),
        }
        conf = model.predict_proba(X_te).max(axis=1)
        table = []
        for t in (0.5, 0.7, 0.8, 0.9, 0.95):
            hit = (pred != benign) & (conf >= t)
            table.append({"min_confidence": t, "attack_detection_rate": float(hit[is_attack].mean()),
                          "false_positive_rate": float(hit[~is_attack].mean()),
                          "false_alarms": int(hit[~is_attack].sum())})
        results[name]["by_confidence"] = table
        fitted[name] = (model, pred)
        print(classification_report(y_te, pred, target_names=classes, digits=4, zero_division=0))
        print(f"  attack detection rate {results[name]['attack_detection_rate']:.4f}   "
              f"false positive rate {results[name]['false_positive_rate']:.4f}   macro-F1 {results[name]['macro_f1']:.4f}   "
              f"false alarms on benign test flows: {int((pred[~is_attack] != benign).sum()):,}")
        explain_false_positives(y_te, pred, classes)
        print("  flag only when confidence is at least:   attacks caught   false alarms (rate)")
        for row in table:
            print(f"      {row['min_confidence']:.2f}                                  {row['attack_detection_rate']:.4f}"
                  f"          {row['false_alarms']:>6,} ({row['false_positive_rate']:.4f})")

    best = max(results, key=lambda n: results[n]["macro_f1"])
    model, pred = fitted[best]
    plot_confusion(confusion_matrix(y_te, pred, labels=range(len(classes))), classes, os.path.join(reports_dir, "confusion_matrix.png"))
    rf = fitted.get("RandomForest", (None,))[0]
    if rf is not None:
        plot_importance(rf, os.path.join(reports_dir, "feature_importance.png"), features)
    bundle = {"model": model, "model_name": best, "classes": classes, "features": features, "metrics": results[best],
              "all_metrics": results, "trained_flows": int(len(X_fit)), "test_flows": int(len(X_te)),
              "created": datetime.datetime.now().isoformat(timespec="seconds"),
              "note": "Trained on CIC-IDS2017 with features computed by flows.py. Random split, so scores are optimistic."}
    joblib.dump(bundle, model_path, compress=3)
    if best == "XGBoost":                        # also in the safe format (loading it cannot run code)
        _detector.save_safe(bundle, model_path[: -len(".joblib")] + ".model.json")
    with open(os.path.join(reports_dir, "metrics.json"), "w") as f:
        json.dump({"best": best, "settings": {"cap": args.cap, "cap_benign": args.cap_benign, "weights": args.weights, "dropped": args.drop},
                   "models": results, "classes": classes, "train_flows": int(len(X_fit)),
                   "test_flows": int(len(X_te)), "class_counts": {k: int(v) for k, v in counts.items()}}, f, indent=2)
    print(f"\nBest model: {best}. Saved {model_path} ({os.path.getsize(model_path) / 1e6:.1f} MB) and {reports_dir}/ .")
    print(f"Next: python train_model.py scan <your capture.csv> --model {model_path}")


def cmd_scan(args):
    import detector
    import report
    if not os.path.exists(args.model):
        sys.exit(f"No model at {args.model}. Train one first: python train_model.py cic <folder>")
    bundle = detector.load_model(args.model)
    print(f"Model: {bundle['model_name']}, trained {bundle['created']}, classes {bundle['classes']}")
    for path in args.captures:
        fl = flowlib.build_flows(report.load(path))
        sc = detector.score(fl, bundle)
        scored = sc[sc["scorable"]]
        full = scored[scored["complete"]]
        flagged = scored[scored["flagged"]]
        flagged_full = full[full["flagged"]]
        print(f"\n{path}: {len(sc)} flows, {len(scored)} scorable, {len(full)} of those fully observed "
              f"(handshake to close, or UDP)")
        print(f"  flagged among all scorable flows:   {len(flagged):>3} ({100 * len(flagged) / max(len(scored), 1):.1f}%)")
        print(f"  flagged among fully observed flows: {len(flagged_full):>3} ({100 * len(flagged_full) / max(len(full), 1):.1f}%)"
              "   <- the fair comparison")
        counts = scored["prediction"].value_counts()
        print("  predicted class of every scorable flow: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
        silent = scored[scored["Total Backward Packets"] == 0]
        if len(silent) >= 20 and "p_PortScan" in scored:
            print(f"  {len(silent)} flows got no reply at all; model said: "
                  + ", ".join(f"{k} {v}" for k, v in silent["prediction"].value_counts().items())
                  + f"  (average P(PortScan) = {silent['p_PortScan'].mean():.3f})")
        if len(flagged):
            cols = ["client_ip", "server_ip", "server_port", "app", "sni", "packets", "complete", "prediction", "confidence"]
            print(flagged.sort_values("confidence", ascending=False)[cols].head(args.top).to_string(index=False))
        if args.benign:
            print("  (you said these captures are benign, so every flag above is a false positive)")


FLAG_FEATURES = ["FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count"]


def write_profile(df, path=os.path.join("models", "cic_profile.json")):
    """Describe the training data: typical values and the usual range of every feature. Used by trust.py."""
    X = df[FEATURES]
    benign = df[df["Family"] == "BENIGN"][FEATURES]
    p005, p995 = X.quantile(0.005), X.quantile(0.995)
    # how many features of a normal CIC flow fall outside the usual range? Doubt a flow only if it is beyond
    # what 95% of known-benign flows show, so that "unlike the training data" is not raised for ordinary traffic.
    n_out = ((benign < p005) | (benign > p995)).sum(axis=1)
    threshold = int(max(3, np.percentile(n_out, 95) + 1))
    prof = {"created": datetime.datetime.now().isoformat(timespec="seconds"), "n_flows": int(len(df)),
            "features": FEATURES, "median": X.median().to_dict(), "benign_median": benign.median().to_dict(),
            "p005": p005.to_dict(), "p995": p995.to_dict(), "ood_threshold": threshold,
            "benign_share_over_threshold": float((n_out >= threshold).mean()),
            "value_shares": {f: {str(k): float(v) for k, v in df[f].value_counts(normalize=True).head(6).items()}
                             for f in FLAG_FEATURES}}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(prof, f, indent=1)
    return path


def cmd_profile(args):
    df = clean(load_cic(args.folder))
    path = write_profile(df)
    prof = json.load(open(path))
    print(f"\nSaved {path}: typical values and ranges of {len(FEATURES)} features over {len(df):,} flows.")
    print(f"Out-of-range rule: doubt a flow when {prof['ood_threshold']}+ features are outside the usual range "
          f"(true of {100 * prof['benign_share_over_threshold']:.1f}% of known-benign CIC flows).")


def cmd_mismatch(args):
    """Compare your own flows with the CIC-IDS2017 training data, feature by feature."""
    import report
    import trust
    prof = trust.load_profile()
    if prof is None:
        sys.exit("models/cic_profile.json is missing. Run: python train_model.py profile <CIC folder>")
    fl = pd.concat([flowlib.build_flows(report.load(p)) for p in args.captures], ignore_index=True)
    fl = fl[fl["scorable"] & fl["complete"]]
    print(f"{len(fl)} fully observed flows from {len(args.captures)} capture(s)\n")
    rows = []
    for f in FEATURES:
        v = fl[f]
        rows.append((f, prof["median"][f], prof["p005"][f], prof["p995"][f], v.median(),
                     100 * ((v < prof["p005"][f]) | (v > prof["p995"][f])).mean()))
    table = pd.DataFrame(rows, columns=["feature", "CIC median", "CIC low (0.5%)", "CIC high (99.5%)",
                                        "your median", "% of your flows outside"]).sort_values(
        "% of your flows outside", ascending=False)
    print(table.head(args.top).to_string(index=False, float_format=lambda x: f"{x:,.4g}"))
    shares = prof.get("value_shares")
    if not shares:
        print("\n(Re-run 'python train_model.py profile ...' to also compare the flag-count values.)")
        return
    print("\nFlag counts: how often each value occurs in CIC-IDS2017 vs in your flows")
    for f in FLAG_FEATURES:
        mine = fl[f].value_counts(normalize=True).head(6)
        print(f"  {f:16} CIC: " + ", ".join(f"{k}={100 * v:.0f}%" for k, v in shares[f].items())
              + "   |   yours: " + ", ".join(f"{int(k)}={100 * v:.0f}%" for k, v in mine.items()))


def cmd_shape(args):
    """How does CIC-IDS2017 label flows that look like a given shape (default: your silent port-scan probes)?"""
    df = clean(load_cic(args.folder))
    lo, hi = args.min_ms * 1000, args.max_ms * 1000
    same = df[(df["Total Fwd Packets"] == args.fwd) & (df["Total Backward Packets"] == args.bwd)
              & df["Flow Duration"].between(lo, hi)]
    print(f"\nCIC-IDS2017 flows with {args.fwd} forward and {args.bwd} backward packets lasting "
          f"{args.min_ms}-{args.max_ms} ms: {len(same):,} of {len(df):,}")
    if len(same):
        print("their labels:\n" + same["Family"].value_counts().to_string())
    ps = df[df["Family"] == "PortScan"]
    print(f"\nHow CIC-IDS2017 PortScan flows look ({len(ps):,} after cleaning):")
    print(f"  got no reply at all: {100 * (ps['Total Backward Packets'] == 0).mean():.1f}%   "
          f"median duration: {ps['Flow Duration'].median():,.0f} microseconds   "
          f"lasting over 0.5 s: {100 * (ps['Flow Duration'] > 5e5).mean():.2f}%")
    shapes = ps.groupby(["Total Fwd Packets", "Total Backward Packets"]).size().sort_values(ascending=False).head(5)
    print("  most common (forward, backward) packet counts: "
          + ", ".join(f"({a},{b}): {100 * n / len(ps):.1f}%" for (a, b), n in shapes.items()))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cic", help="train on CIC-IDS2017")
    c.add_argument("folder")
    c.add_argument("--cap", type=int, default=60000, help="max training flows per class (default 60000)")
    c.add_argument("--cap-benign", type=int, default=None, help="separate, usually larger, cap for BENIGN flows")
    c.add_argument("--weights", choices=["balanced", "none"], default="balanced",
                   help="class weighting on top of the cap (default balanced)")
    c.add_argument("--drop", nargs="+", default=[], metavar="FEATURE",
                   help='train without these features. Shortcuts: "flags" (the 5 flag counts, whose CIC meaning we cannot '
                        'reproduce) and "port". Example: --drop flags --tag noflags')
    c.add_argument("--tag", default="", help="name this experiment so its model and reports are kept separately")
    c.add_argument("--seed", type=int, default=42)
    c.set_defaults(fn=cmd_cic)
    mm = sub.add_parser("mismatch", help="compare your flows with the CIC-IDS2017 training data")
    mm.add_argument("captures", nargs="+")
    mm.add_argument("--top", type=int, default=12)
    mm.set_defaults(fn=cmd_mismatch)
    p = sub.add_parser("profile", help="describe the CIC-IDS2017 training data (needed by the trust checks)")
    p.add_argument("folder")
    p.set_defaults(fn=cmd_profile)
    h = sub.add_parser("shape", help="how does CIC-IDS2017 label flows of a given shape?")
    h.add_argument("folder")
    h.add_argument("--fwd", type=int, default=2, help="forward packets (default 2)")
    h.add_argument("--bwd", type=int, default=0, help="backward packets (default 0)")
    h.add_argument("--min-ms", type=int, default=900)
    h.add_argument("--max-ms", type=int, default=1200)
    h.set_defaults(fn=cmd_shape)
    s = sub.add_parser("scan", help="score capture CSVs from analyzer.py")
    s.add_argument("captures", nargs="+")
    s.add_argument("--model", default=MODEL_PATH)
    s.add_argument("--top", type=int, default=10)
    s.add_argument("--benign", action="store_true", help="treat the captures as normal traffic")
    s.set_defaults(fn=cmd_scan)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
