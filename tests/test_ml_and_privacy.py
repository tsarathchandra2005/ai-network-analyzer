"""Model scoring, the review log, and what the AI explainer is allowed to send."""
import json
import os

import numpy as np
import pytest
from conftest import packets

import detector
import explain
import feedback
import flows


def sample_flows():
    C, S = "192.168.1.10", "93.184.216.34"
    return flows.build_flows(packets([
        (0.000, C, 50000, S, 443, "S"), (0.020, S, 443, C, 50000, "SA"),
        (0.030, C, 50000, S, 443, "PA", "TLS", "", 200), (0.060, S, 443, C, 50000, "PA", "TLS", "", 900),
        (0.070, C, 50000, S, 443, "FA"), (0.080, S, 443, C, 50000, "FA"),
        (1.000, C, 50001, S, 80, "S"),                    # single packet: not scorable
    ]))


def tiny_bundle():
    from sklearn.tree import DecisionTreeClassifier
    features = ["Destination Port", "Flow Duration"]
    X = np.array([[443, 80_000], [80, 1]], dtype="float32")
    model = DecisionTreeClassifier(random_state=0).fit(X, ["BENIGN", "DoS"])
    return {"model": model, "features": features, "classes": list(model.classes_)}


def test_score_leaves_unscorable_flows_unclassified():
    out = detector.score(sample_flows(), tiny_bundle())
    scorable = out[out.scorable.astype(bool)]
    assert len(scorable) == 1 and scorable.iloc[0].prediction == "BENIGN" and not scorable.iloc[0].flagged
    rest = out[~out.scorable.astype(bool)]
    assert (rest.prediction == "").all() and rest.confidence.isna().all()
    assert {"p_BENIGN", "p_DoS"} <= set(out.columns)


@pytest.mark.skipif(not os.path.exists(detector.MODEL_PATH), reason="no trained model in models/")
def test_shipped_model_loads_and_scores(root):
    """Catches library upgrades that break the pickled model (see the pinned requirements.txt)."""
    bundle = detector.load_model(os.path.join(root, detector.MODEL_PATH))
    assert set(bundle["features"]) <= set(flows.FEATURES)
    out = detector.score(sample_flows(), bundle)
    assert out.loc[out.scorable.astype(bool), "confidence"].between(0, 1).all()


def test_feedback_round_trip_keeps_latest_verdict(tmp_path):
    path = tmp_path / "feedback.jsonl"
    scored = detector.score(sample_flows(), tiny_bundle())
    row = scored[scored.scorable.astype(bool)]
    feedback.record(row, "true_positive", "cap.csv", "m", ["Destination Port"], path=str(path))
    feedback.record(row, "false_positive", "cap.csv", "m", ["Destination Port"], path=str(path))
    df = feedback.load(str(path))
    assert len(df) == 1 and df.iloc[0].verdict == "false_positive"
    assert json.loads(path.read_text().splitlines()[0])["features"] == {"Destination Port": 443.0}
    assert feedback.summary(df) == {"reviewed": 1, "false_positive": 1, "true_positive": 0}


def test_sanitize_masks_private_addresses_only():
    text = "192.168.1.14 10.0.0.5 172.20.1.1 169.254.3.4 fe80::1:2 -> 8.8.8.8 172.32.0.1 github.com"
    out = explain.sanitize(text)
    for private in ("192.168.1.14", "10.0.0.5", "172.20.1.1", "169.254.3.4", "fe80::1:2"):
        assert private not in out
    # documented behaviour: public addresses and names are NOT masked
    for public in ("8.8.8.8", "172.32.0.1", "github.com"):
        assert public in out


def test_safe_model_format_round_trip(tmp_path):
    """The default model format is XGBoost's own plus JSON: loading it cannot run code, unlike a pickle."""
    from xgboost import XGBClassifier
    X = np.random.default_rng(0).random((200, 2)).astype("float32")
    y = (X[:, 0] > 0.5).astype(int)
    bundle = {"model": XGBClassifier(n_estimators=5).fit(X, y), "classes": ["BENIGN", "DoS"],
              "features": ["Destination Port", "Flow Duration"], "metrics": {"macro_f1": np.float32(0.5)}}
    path = str(tmp_path / "m.model.json")
    detector.save_safe(bundle, path)
    loaded = detector.load_model(path)
    assert loaded["classes"] == ["BENIGN", "DoS"] and loaded["metrics"]["macro_f1"] == 0.5
    assert np.allclose(loaded["model"].predict_proba(X), bundle["model"].predict_proba(X))
    assert json.load(open(path))["booster_file"] == "m.xgb.ubj"                 # readable, no code


def test_default_model_is_the_safe_one_when_present(root):
    if os.path.exists(os.path.join(root, detector.SAFE_PATH)):
        assert detector.MODEL_PATH == detector.SAFE_PATH
