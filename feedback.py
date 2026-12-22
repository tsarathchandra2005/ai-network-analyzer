"""
Your corrections: mark an alert as normal traffic (false positive) or a real attack (true positive).
Stored in feedback.jsonl together with the flow's features, so a later step can retrain with them.
The file contains IP addresses and server names: it is listed in .gitignore, do not publish it.
"""
import json
import os
import time

import pandas as pd

PATH = "feedback.jsonl"
KEYS = ["client_ip", "client_port", "server_ip", "server_port", "app", "sni", "start"]


def record(rows, verdict, capture, model_name, features, path=PATH):
    """rows: flows (DataFrame) with the feature columns and prediction/confidence. verdict: false_positive | true_positive."""
    assert verdict in ("false_positive", "true_positive")
    with open(path, "a", encoding="utf-8") as f:
        for r in rows.to_dict("records"):
            entry = {"time": time.time(), "capture": capture, "model": model_name, "verdict": verdict,
                     "prediction": str(r.get("prediction", "")), "confidence": float(r.get("confidence", float("nan"))),
                     "features": {k: float(r[k]) for k in features}}
            entry.update({k: (r[k] if isinstance(r[k], str) else float(r[k])) for k in KEYS})
            f.write(json.dumps(entry) + "\n")
    return len(rows)


def load(path=PATH):
    """All reviews, latest verdict per flow."""
    if not os.path.exists(path):
        return pd.DataFrame()
    with open(path, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    df = pd.DataFrame(rows)
    return df.drop_duplicates(subset=["capture"] + KEYS, keep="last").reset_index(drop=True) if len(df) else df


def summary(df):
    if df is None or df.empty:
        return {"reviewed": 0, "false_positive": 0, "true_positive": 0}
    counts = df["verdict"].value_counts().to_dict()
    return {"reviewed": len(df), "false_positive": counts.get("false_positive", 0),
            "true_positive": counts.get("true_positive", 0)}
