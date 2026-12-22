"""Multi-dataset training: label mapping, column mapping, cleaning and measuring (no datasets needed)."""
import numpy as np
import pandas as pd

import train_multi as T


def test_2018_labels_map_to_the_same_families_as_2017():
    cases = {"Benign": "BENIGN", "DDoS attacks-LOIC-HTTP": "DDoS", "DDOS attack-HOIC": "DDoS",
             "DoS attacks-Hulk": "DoS", "DoS attacks-SlowHTTPTest": "DoS", "Bot": "Bot",
             "FTP-BruteForce": "BruteForce", "SSH-Bruteforce": "BruteForce", "Brute Force -Web": "WebAttack",
             "Brute Force -XSS": "WebAttack", "SQL Injection": "WebAttack", "Infilteration": "Other", "Label": None}
    for raw, fam in cases.items():
        assert T.family2018(raw) == fam, raw


def test_every_feature_has_a_2018_column():
    assert sorted(T.MAP2018.values()) == sorted(T.FEATURES) and len(T.FEATURES) == 20


def test_tidy_removes_bad_rows_and_duplicates():
    row = {f: 1.0 for f in T.FEATURES}
    df = pd.DataFrame([row, row, {**row, "Flow Duration": 0}, {**row, "Flow Bytes/s": np.inf},
                       {**row, "Flow Bytes/s": "x"}, {**row, "Total Fwd Packets": 2}])
    df["Family"] = "BENIGN"
    out = T.tidy(df, "2018")
    assert len(out) == 2 and set(out["Dataset"]) == {"2018"} and out["Flow Duration"].dtype == np.float32


def test_measure_counts_unknown_attack_families_as_attacks():
    class Always:                                   # a "model" that calls everything DoS
        def predict_proba(self, X):
            return np.tile([0.0, 1.0], (len(X), 1))
    test = pd.DataFrame([{f: 0.0 for f in T.FEATURES}] * 4)
    test["Family"] = ["BENIGN", "DoS", "Bot", "BENIGN"]          # Bot is unknown to this model
    r = T.measure(Always(), ["BENIGN", "DoS"], test)
    assert r["attack_detection_rate"] == 1.0 and r["false_positive_rate"] == 1.0 and r["false_alarms"] == 2
    assert r["per_class_detection"] == {"Bot": 1.0, "DoS": 1.0}
