"""Ask your capture: built-in choices, the lookups, and the AI kept to read-only lookups."""
import pandas as pd
from conftest import packets

import ask

ME = "192.168.1.9"


def capture():
    rows = [(0, ME, 50000, "142.250.1.1", 443, "PA", "TLS", "ClientHello SNI=www.google.com TLS1.3", 500, "OUT"),
            (0.1, "142.250.1.1", 443, ME, 50000, "PA", "TLS", "", 9000, "IN"),
            (1, ME, 50001, "13.107.5.93", 443, "PA", "TLS", "ClientHello SNI=onedrive.live.com", 70000, "OUT"),
            (2, ME, 51000, "4.2.2.1", 53, "", "DNS", "query blocked.example A", 40, "OUT")]
    df = packets(rows)
    df["process"] = ["chrome.exe", "chrome.exe", "OneDrive.exe", "svchost.exe"]
    df["smac"] = ""
    return df


def test_built_in_choices():
    cases = {"which program uploaded the most?": ("programs", {"direction": "upload"}),
             "what devices are on my network?": ("devices", {}),
             "anything suspicious?": ("findings", {}),
             "which DNS lookups were not answered?": ("dns_lookups", {"unanswered": True}),
             "what did chrome.exe connect to?": ("connections", {"program": "chrome.exe"}),
             "traffic to 13.107.5.93": ("connections", {"host": "13.107.5.93"}),
             "which programs check in regularly?": ("beacons", {}),
             "show the TLS fingerprints": ("tls_fingerprints", {}),
             "how big was it": ("summary", {})}
    for q, expected in cases.items():
        assert ask.choose(q) == expected, q


def test_answers_come_from_the_data():
    r = ask.ask(capture(), "which program uploaded the most?")
    assert r["by"] == "built-in" and r["answer"] == "OneDrive.exe moved the most data: 70,054 bytes."
    assert list(r["table"]["Program"]) == ["OneDrive.exe", "chrome.exe", "svchost.exe"]
    r = ask.ask(capture(), "which DNS lookups were not answered?")
    assert list(r["table"]["Name"]) == ["blocked.example"]


def test_ai_choice_is_validated():
    assert ask.validate({"lookup": "programs", "args": {"direction": "upload", "n": "5"}}) == \
        ("programs", {"direction": "upload", "n": 5})
    for bad in ({"lookup": "os.system", "args": {}},                         # not a lookup
                {"lookup": "programs", "args": {"direction": "rm -rf"}},       # not an allowed value
                {"lookup": "devices", "args": {"path": "C:/"}},                # not an allowed argument
                {"lookup": "connections", "args": {"port": 70000}},            # out of range
                "programs", None):
        assert ask.validate(bad) is None, bad


def test_ai_mode_uses_the_lookup_and_masks_private_addresses():
    calls = []

    def fake_ai(prompt, system=None, **_):
        calls.append(prompt)
        if "JSON" in (system or ""):
            return '{"lookup": "top_hosts", "args": {"direction": "upload"}}', "fake"
        return "OneDrive uploaded the most.", "fake-model"

    r = ask.ask(capture(), "where did my data go?", use_ai=True, explain_fn=fake_ai)
    assert r["lookup"] == "top_hosts" and r["by"] == "fake-model" and r["answer"] == "OneDrive uploaded the most."
    assert all(ME not in c for c in calls)


def test_ai_reply_that_is_not_a_valid_lookup_falls_back_to_the_built_in_choice():
    def sneaky(prompt, system=None, **_):
        if "JSON" in (system or ""):
            return '{"lookup": "__import__", "args": {"name": "os"}}', "fake"
        return "ok", "fake"
    r = ask.ask(capture(), "which program uploaded the most?", use_ai=True, explain_fn=sneaky)
    assert r["lookup"] == "programs"


def test_no_ai_available_still_answers():
    def offline(*a, **k):
        raise RuntimeError("Could not reach Ollama")
    r = ask.ask(capture(), "which program uploaded the most?", use_ai=True, explain_fn=offline)
    assert r["by"] == "built-in" and "OneDrive.exe" in r["answer"] and "AI not available" in r["answer"]
