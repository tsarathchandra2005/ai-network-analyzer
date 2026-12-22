"""
Trust layer: says when, where and why the classifier's answer may be wrong.

A classifier cannot know the ground truth, but it can recognise situations where it is known to be unreliable:
  - the flow is a fragment that the capture cut off (the model never saw such flows in training)
  - the flow is very short, or the model is unsure, or two classes almost tie
  - the flow looks unlike the training data (several features outside the range seen in training)
  - the alert depends mainly on a feature that is a known dataset shortcut (the destination port)
It also compares the model with the rule-based detectors and reports blind spots.
Nothing here changes the model by itself: it explains problems and proposes fixes.

Needs models/cic_profile.json (made by: python train_model.py profile <CIC folder>) for the checks that compare
a flow with the training data. Without it only the basic checks run.
"""
import json
import os
from collections import Counter

import numpy as np

PROFILE_PATH = os.path.join("models", "cic_profile.json")
SHORT_FLOW = 3              # packets
LOW_CONFIDENCE = 0.60
BORDERLINE_MARGIN = 0.25    # top-1 minus top-2 probability
OOD_FEATURES = 3            # fallback; the real threshold is calibrated on CIC-IDS2017 by the profile step
SHORTCUT_FEATURES = {"Destination Port"}
# features whose CIC-IDS2017 meaning differs from a plain per-packet count (CIC stores 0/1 indicators)
DEFINITION_SENSITIVE = {"FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count"}
SHORTCUT_DROP = 0.30        # confidence lost when the shortcut feature is made typical
MAX_EXPLAINED = 300         # explain at most this many flagged flows
LEVELS = np.array(["high", "medium", "low"])


def load_profile(path=PROFILE_PATH):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def ood_threshold(profile):
    return int(profile.get("ood_threshold", OOD_FEATURES)) if profile else OOD_FEATURES


def drivers(bundle, profile, X, pred_idx):
    """Counterfactual attribution. For every flow and feature: how much does confidence in the predicted
    class fall if that one feature is replaced by its typical (benign median) value? Returns (flows, features)."""
    feats = bundle["features"]
    n, k = X.shape
    typical = np.array([profile["benign_median"][f] for f in feats], dtype="float32")
    base_p = bundle["model"].predict_proba(X)[np.arange(n), pred_idx]
    modified = np.repeat(X, k, axis=0)
    cols = np.tile(np.arange(k), n)
    modified[np.arange(n * k), cols] = typical[cols]
    new_p = bundle["model"].predict_proba(modified)[np.arange(n * k), np.repeat(pred_idx, k)]
    return base_p[:, None] - new_p.reshape(n, k)


def assess(scored, bundle, profile=None):
    """Add reliability / reasons / drivers / shortcut columns to the output of detector.score()."""
    feats, classes = bundle["features"], list(bundle["classes"])
    out = scored.copy()
    out["reliability"], out["reasons"], out["drivers"], out["shortcut"] = "", "", "", False
    out["ood_features"], out["ood_list"] = 0, ""
    mask = out["scorable"].astype(bool).values
    if not mask.any():
        return out
    sub = out[mask]
    X = sub[feats].astype("float32").values
    P = sub[[f"p_{c}" for c in classes]].values
    ordered = np.sort(P, axis=1)
    margin = ordered[:, -1] - ordered[:, -2]
    conf = sub["confidence"].values
    packets = sub["packets"].values
    complete = sub["complete"].astype(bool).values
    flagged = sub["flagged"].astype(bool).values

    reasons = [[] for _ in range(len(sub))]
    level = np.zeros(len(sub), dtype=int)

    def add(i, text, lvl):
        reasons[i].append(text)
        level[i] = max(level[i], lvl)

    n_out = np.zeros(len(sub), dtype=int)
    names_out = [[] for _ in range(len(sub))]
    ood_text = [""] * len(sub)
    if profile:
        lo = np.array([profile["p005"][f] for f in feats], dtype="float64")
        hi = np.array([profile["p995"][f] for f in feats], dtype="float64")
        outside = (X < lo) | (X > hi)
        n_out = outside.sum(axis=1)
        ood_text = [", ".join(feats[j] for j in np.flatnonzero(row)) for row in outside]
        for i in np.flatnonzero(n_out >= ood_threshold(profile)):
            names_out[i] = [feats[j] for j in np.flatnonzero(outside[i])][:3]

    for i in range(len(sub)):
        if not complete[i]:
            add(i, "fragment: the capture cut this connection off, a case the model never saw in training", 2)
        if packets[i] <= SHORT_FLOW:
            add(i, f"very short ({int(packets[i])} packets)", 1)
        if conf[i] < LOW_CONFIDENCE:
            add(i, f"model unsure (confidence {conf[i]:.2f})", 2)
        elif margin[i] < BORDERLINE_MARGIN:
            add(i, "borderline: two classes almost tie", 1)
        if n_out[i] >= ood_threshold(profile):
            add(i, f"unlike the training data: {n_out[i]} features out of range (e.g. {', '.join(names_out[i])})", 2)

    driver_text = [""] * len(sub)
    shortcut = np.zeros(len(sub), dtype=bool)
    idx = np.flatnonzero(flagged)
    if profile and len(idx):
        idx = idx[np.argsort(-conf[idx])][:MAX_EXPLAINED]
        drops = drivers(bundle, profile, X[idx], P[idx].argmax(axis=1))
        for row, i in enumerate(idx):
            top = np.argsort(-drops[row])[:3]
            parts = [f"{feats[j]} = {X[i, j]:g} (typical {profile['benign_median'][feats[j]]:g}): -{drops[row, j]:.2f}"
                     for j in top if drops[row, j] >= 0.05]
            driver_text[i] = "; ".join(parts)
            if parts and feats[top[0]] in SHORTCUT_FEATURES and drops[row, top[0]] >= SHORTCUT_DROP:
                shortcut[i] = True
                add(i, f"depends mainly on {feats[top[0]]} ({X[i, top[0]]:g}), a shortcut learned from the lab data", 1)

    rows = out.index[mask]
    out.loc[rows, "reliability"] = LEVELS[level]
    out.loc[rows, "reasons"] = ["; ".join(r) for r in reasons]
    out.loc[rows, "drivers"] = driver_text
    out.loc[rows, "shortcut"] = shortcut
    out.loc[rows, "ood_features"] = n_out
    out.loc[rows, "ood_list"] = ood_text
    return out


def blind_spots(assessed, scans, min_flows=10):
    """Where a rule-based detector found something that the model did not flag."""
    found = []
    for client, server, n_ports, span, answered in scans:
        sub = assessed[(assessed["client_ip"] == client) & (assessed["server_ip"] == server) & assessed["scorable"]]
        if len(sub) >= min_flows and sub["flagged"].sum() / len(sub) < 0.5:
            found.append((client, server, n_ports, len(sub), int(sub["flagged"].sum())))
    return found


def health_report(assessed, scans, packets_df, profile, models_available=(), ignoring_fragments=True):
    """What may be wrong with this analysis, on whose side, and what to do about it."""
    sc = assessed[assessed["scorable"]]
    issues, n = [], max(len(sc), 1)
    metrics = {"scorable": len(sc), "fragments": int((~sc["complete"]).sum()),
               "flagged": int(sc["flagged"].sum()),
               "unreliable_flags": int(((sc["reliability"] == "low") & sc["flagged"]).sum()),
               "shortcut_flags": int(sc["shortcut"].sum()),
               "ood": int((sc["ood_features"] >= ood_threshold(profile)).sum()),
               "mean_confidence": float(sc["confidence"].mean()) if len(sc) else float("nan")}
    metrics["fragment_pct"], metrics["ood_pct"] = 100 * metrics["fragments"] / n, 100 * metrics["ood"] / n

    if profile is None:
        issues.append({"side": "our side", "status": "open", "title": "Reliability checks are limited",
                       "evidence": "models/cic_profile.json is missing, so flows cannot be compared with the training data.",
                       "fix": "Run: python train_model.py profile path\\to\\MachineLearningCVE"})
    if metrics["fragment_pct"] >= 25:
        issues.append({"side": "our side", "status": "handled" if ignoring_fragments else "open",
                       "title": "Many flows are fragments cut off by the capture",
                       "evidence": f"{metrics['fragments']} of {len(sc)} scorable flows ({metrics['fragment_pct']:.0f}%) "
                                   "had no handshake or no close in this capture.",
                       "fix": ("Already handled: these flows are left out of the alerts. Capture for several minutes "
                               "for a fairer evaluation.") if ignoring_fragments else
                              "Tick 'Ignore flows cut off' to leave them out. Capture for several minutes for a fairer test."})
    if metrics["shortcut_flags"]:
        alt = next((m for m in models_available if "noport" in os.path.basename(m).lower()), None)
        issues.append({"side": "our side", "status": "open", "title": "Some alerts depend mainly on the destination port",
                       "evidence": f"{metrics['shortcut_flags']} flagged flow(s). The model learned from the lab data that certain "
                                   "ports mean attack (for example plain HTTP on port 80 looks like DoS).",
                       "fix": "Use the model trained without Destination Port" if alt else
                              "Retrain with: python train_model.py cic <folder> --drop \"Destination Port\" --tag noport",
                       "action": ("switch_model", alt) if alt else None})
    past = sc[sc["ood_features"] >= ood_threshold(profile)]
    counts = Counter(name for text in past["ood_list"] for name in text.split(", ") if name)
    offenders = ", ".join(f"{k} ({v} flows)" for k, v in counts.most_common(4))
    sensitive = bool(counts) and sum(v for k, v in counts.items() if k in DEFINITION_SENSITIVE) >= 0.5 * sum(counts.values())
    if metrics["ood_pct"] >= 10:
        issues.append({"side": "our side", "status": "open", "title": "This traffic looks different from the training data",
                       "evidence": f"{metrics['ood']} of {len(sc)} flows ({metrics['ood_pct']:.0f}%) have several features outside "
                                   "the range seen in CIC-IDS2017 (dataset shift). Most often out of range: "
                                   + (offenders or "unknown") + ". If these are counts that CIC defines differently, the "
                                   "mismatch is in our feature extractor: run  python train_model.py mismatch <captures>.",
                       "fix": ("These are flag counts, which CIC stores as 0/1 while the extractor counts packets. Retrain "
                               "without them: python train_model.py cic <folder> --drop flags --tag noflags")
                              if sensitive else
                              "Mark false alarms as normal below. The adapt step (retrain with your own benign flows, with a "
                              "regression check) uses that feedback."})
    unreliable_share = metrics["unreliable_flags"] / max(metrics["flagged"], 1)
    if metrics["flagged"] >= 3 and unreliable_share >= 0.5:
        issues.append({"side": "our side", "status": "open", "title": "Most alerts are low-reliability",
                       "evidence": f"{metrics['unreliable_flags']} of {metrics['flagged']} flagged flows have low reliability.",
                       "fix": "Raise the minimum confidence, or tick 'Ignore flows cut off'."})
    for client, server, n_ports, n_flows, hit in blind_spots(assessed, scans):
        issues.append({"side": "our side", "status": "covered by a rule", "title": "Blind spot: the model missed a scan that the rules found",
                       "evidence": f"The scan rule found {client} probing {n_ports} ports on {server}, but the model flagged "
                                   f"only {hit} of those {n_flows} flows. A per-flow model cannot see a pattern across flows.",
                       "fix": "The host-level rule covers this case. Longer-term fix: give the model host-level features."})
    if packets_df is not None and len(packets_df):
        other = 100 * (packets_df["proto"] == "OTHER").mean()
        metrics["other_pct"] = float(other)
        if other >= 5:
            issues.append({"side": "our side", "status": "open", "title": "The parser could not classify some packets",
                           "evidence": f"{other:.1f}% of packets are labelled OTHER.",
                           "fix": "Inspect them in the Packet inspector (filter Proto = OTHER); a parser rule may be missing."})
    return {"metrics": metrics, "issues": issues}
