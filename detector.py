"""
Apply a trained flow classifier (made by train_model.py or train_multi.py) to the flows of a capture.

Model files
  models/flow_classifier.model.json + .xgb.ubj   the default: XGBoost's own format plus a readable JSON file with
                                                 the classes, features and scores. Loading them cannot run code.
  models/*.joblib                                older models (pickles). Loading a pickle CAN run code hidden in
                                                 it, so only load .joblib files you made yourself.

    python detector.py convert models/flow_classifier.joblib     write the safe format next to a pickle
"""
import json
import os
import sys

import numpy as np

SAFE_PATH = os.path.join("models", "flow_classifier.model.json")
LEGACY_PATH = os.path.join("models", "flow_classifier.joblib")
MODEL_PATH = SAFE_PATH if os.path.exists(SAFE_PATH) else LEGACY_PATH


def load_model(path=None):
    path = path or MODEL_PATH
    if path.endswith(".model.json"):
        from xgboost import XGBClassifier
        with open(path, encoding="utf-8") as f:
            bundle = json.load(f)
        model = XGBClassifier()
        model.load_model(os.path.join(os.path.dirname(path), bundle["booster_file"]))
        bundle["model"] = model
        return bundle
    import joblib                               # a pickle: only files you created yourself
    return joblib.load(path)


def save_safe(bundle, path):
    """Write bundle (an XGBoost model and its details) as path (*.model.json) + the booster (*.xgb.ubj)."""
    if not path.endswith(".model.json"):
        raise ValueError("path must end with .model.json")
    if not hasattr(bundle["model"], "get_booster"):
        raise TypeError("only XGBoost models can be saved in the safe format (this one stays a .joblib)")
    folder = os.path.dirname(path) or "."
    booster_file = os.path.basename(path)[: -len(".model.json")] + ".xgb.ubj"
    bundle["model"].save_model(os.path.join(folder, booster_file))
    meta = {k: v for k, v in bundle.items() if k != "model"}
    meta.update({"booster_file": booster_file, "format": "xgboost-ubj + json"})
    with open(path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o))
    return path


def score(flows, bundle):
    """Add prediction / confidence / flagged columns. Unscorable flows are left unclassified."""
    out = flows.copy()
    out["prediction"] = ""
    out["confidence"] = np.nan
    out["flagged"] = False
    mask = out["scorable"].astype(bool)
    if mask.any():
        X = out.loc[mask, bundle["features"]].astype("float32").values
        proba = bundle["model"].predict_proba(X)
        classes = np.array(bundle["classes"])
        idx = proba.argmax(axis=1)
        out.loc[mask, "prediction"] = classes[idx]
        out.loc[mask, "confidence"] = proba.max(axis=1)
        out.loc[mask, "flagged"] = classes[idx] != "BENIGN"
        for k, name in enumerate(classes):                 # probability of every class, for diagnostics
            out.loc[mask, f"p_{name}"] = proba[:, k]
    return out


def main(argv):
    if len(argv) != 2 or argv[0] != "convert":
        print(__doc__)
        return 1
    src = argv[1]
    bundle = load_model(src)
    dst = src[: -len(".joblib")] + ".model.json" if src.endswith(".joblib") else src + ".model.json"
    save_safe(bundle, dst)
    check = load_model(dst)
    X = np.random.default_rng(0).random((500, len(bundle["features"]))).astype("float32") * 1e4
    same = bool(np.allclose(bundle["model"].predict_proba(X), check["model"].predict_proba(X)))
    print(f"Wrote {dst} (+ {check['booster_file']}); identical predictions: {same}")
    return 0 if same else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
