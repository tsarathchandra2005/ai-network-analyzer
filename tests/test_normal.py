"""Learn your normal: the three rules, safe storage, reasons, and the report/Ask hooks."""
import numpy as np
import pandas as pd
import pytest

import ask
import normal


def flows(n, rng, process="chrome.exe", port=443, out_kb=(1, 50), in_kb=(5, 500), transport="tcp"):
    out = rng.uniform(*out_kb, n) * 1024
    inn = rng.uniform(*in_kb, n) * 1024
    pk_out, pk_in = np.maximum(2, out // 1000), np.maximum(2, inn // 1300)
    return pd.DataFrame({
        "start": np.arange(n, dtype=float), "client_ip": "192.168.1.9", "client_port": 50000,
        "server_ip": [f"142.250.{i % 50}.1" for i in range(n)], "server_port": port, "transport": transport,
        "app": "TLS", "sni": "", "process": process, "packets": pk_out + pk_in, "bytes": out + inn,
        "scorable": True, "complete": True, "Destination Port": port,
        "Flow Duration": rng.uniform(0.2, 30, n) * 1e6, "Total Fwd Packets": pk_out, "Total Backward Packets": pk_in,
        "Total Length of Fwd Packets": out, "Total Length of Bwd Packets": inn,
        "Fwd Packet Length Mean": out / pk_out, "Bwd Packet Length Mean": inn / pk_in,
        "Flow IAT Mean": rng.uniform(1, 200, n) * 1000, "SYN Flag Count": 2, "RST Flag Count": 0})


@pytest.fixture(scope="module")
def model():
    rng = np.random.default_rng(1)
    train = pd.concat([flows(1500, rng), flows(300, rng, "spotify.exe", 4070),
                       flows(200, rng, "svchost.exe", 123, (0.05, 0.1), (0.05, 0.1), "udp")], ignore_index=True)
    return normal.Model.learn(train)


def test_ordinary_connections_are_rarely_unusual(model):
    rng = np.random.default_rng(2)
    assert model.is_unusual(flows(500, rng)).mean() < 0.03


def test_known_program_on_a_new_port_is_unusual_with_a_reason(model):
    f = flows(3, np.random.default_rng(3), "chrome.exe", 4444)
    assert model.is_unusual(f).all()
    u = model.unusual(f)
    assert "chrome.exe never used TCP port 4444 before" in u[0]["reasons"]


def test_sending_far_more_than_ever_is_unusual(model):
    f = flows(1, np.random.default_rng(4), out_kb=(60_000, 60_001), in_kb=(1, 2))
    assert model.sends_far_more(f).all() and model.is_unusual(f).all()
    assert "bytes out unusually high" in model.reasons(f)[0]


def test_a_new_program_is_named_but_not_flagged_by_novelty_alone(model):
    f = flows(5, np.random.default_rng(5), "ollama.exe")
    assert not model.new_port(f).any()
    assert "ollama.exe was never seen before" in model.reasons(f)[0]


def test_saved_model_has_no_pickle_and_gives_the_same_scores(model, tmp_path):
    path = str(tmp_path / "normal.npz")
    model.save(path)
    with np.load(path, allow_pickle=False) as z:          # would raise if anything needed unpickling
        assert set(z.files) == {"X", "programs", "pairs", "threshold", "features"}
    again = normal.Model.load(path)
    f = flows(50, np.random.default_rng(6))
    assert np.allclose(again.scores(f), model.scores(f)) and again.threshold == model.threshold
    assert again.programs == model.programs and again.pairs == model.pairs


def test_ask_routes_questions_to_the_new_lookups():
    assert ask.choose("anything unusual today?")[0] == "unusual"
    assert ask.choose("is any app using a VPN or DNS over HTTPS?")[0] == "blind_spots"
    assert ask.choose("is anyone doing data theft from my pc")[0] == "uploads"
