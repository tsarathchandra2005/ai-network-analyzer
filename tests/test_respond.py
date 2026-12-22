"""Attack response: playbook, safety (protected addresses, expiry, undo, failures), evidence, and the monitor.
A fake system records the netsh commands instead of changing the real firewall."""
import os

import pytest

import monitor
import respond

ME, ROUTER, DNS = "192.168.1.8", "192.168.1.1", "4.2.2.2"
EVIL_LAN, EVIL_NET = "192.168.1.66", "45.155.205.233"
R_MAC, EVIL_MAC = "f4:6d:2f:11:11:11", "02:aa:bb:cc:dd:ee"


class FakeSystem:
    def __init__(self, admin=True, fail_on=None):
        self.admin, self.fail_on, self.ran = admin, fail_on, []

    def is_admin(self):
        return self.admin

    def run(self, args):
        self.ran.append(args)
        if self.fail_on and self.fail_on in " ".join(args):
            return False, "The requested operation requires elevation."
        return True, "Ok."


@pytest.fixture
def make(tmp_path):
    def _make(mode="auto", admin=True, fail_on=None, clock=None, devices=None):
        t = clock or [1_700_000_000.0]
        sysm = FakeSystem(admin, fail_on)
        r = respond.Responder(mode=mode, minutes=60, protected=[ME, "10.9.9.0/24"], devices=devices or {},
                              gateway=ROUTER, interface="Wi-Fi", lookup_owner=False, system=sysm,
                              clock=lambda: t[0], base_dir=str(tmp_path), log=lambda *_: None)
        return r, sysm, t
    return _make


def alert(rule, subjects, text="t"):
    return {"time": 1_700_000_000.0, "when": "2023-11-14 22:13:20", "level": "WARN", "rule": rule,
            "key": [rule] + subjects[:1], "subjects": subjects, "text": text}


def row(t, src, dst, info="", process="", dport=443):
    return {"epoch": f"{t:.6f}", "src": src, "dst": dst, "sport": "50000", "dport": str(dport), "info": info,
            "process": process, "dir": "OUT" if src == ME else "IN", "proto": "TCP", "flags": "S"}


SCAN_ROWS = [row(1_700_000_000 + i, EVIL_LAN, ME, dport=1000 + i) for i in range(30)]


def test_recommend_mode_changes_nothing_but_writes_the_evidence(make, tmp_path):
    r, sysm, _ = make(mode="recommend")
    msg = r.handle(alert("port_scan", [EVIL_LAN, ME]), SCAN_ROWS, {ME})
    assert sysm.ran == [] and r.active() == []
    assert "Recommended: block 192.168.1.66 inbound: netsh advfirewall firewall add rule" in msg
    assert "dir=in" in msg and "remoteip=192.168.1.66" in msg
    folder = msg.split("Evidence: ")[1]
    report = open(os.path.join(folder, "report.md"), encoding="utf-8").read()
    assert "# Incident: port scan" in report and "30 packets" in report
    assert len(open(os.path.join(folder, "packets.csv")).read().splitlines()) == 31


def test_auto_mode_blocks_and_the_block_expires(make):
    r, sysm, t = make()
    msg = r.handle(alert("port_scan", [EVIL_LAN, ME]), SCAN_ROWS, {ME})
    assert "Done: block 192.168.1.66 inbound" in msg and "undo: python respond.py undo 1" in msg
    assert sysm.ran[0][:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]
    assert "name=NetAnalyzer-1-in" in sysm.ran[0]
    (a,) = r.active()
    assert a["expires"] == t[0] + 3600
    t[0] += 3601
    (gone,) = r.expire()
    assert gone["status"] == "expired" and sysm.ran[-1][:4] == ["netsh", "advfirewall", "firewall", "delete"]
    assert r.active() == []


def test_without_admin_rights_it_only_recommends(make):
    r, sysm, _ = make(admin=False)
    msg = r.handle(alert("port_scan", [EVIL_LAN, ME]), SCAN_ROWS, {ME})
    assert "Recommended (needs an Administrator terminal)" in msg and sysm.ran == []


def test_protected_addresses_are_never_blocked(make):
    r, sysm, _ = make()
    for ip in (ME, ROUTER, DNS, "10.9.9.5", "224.0.0.251", "127.0.0.1"):
        assert r.block(ip, extra_protected={DNS})["status"] == "protected"
    assert sysm.ran == []


def test_a_scan_from_this_pc_names_the_program_and_blocks_nothing(make):
    r, sysm, _ = make()
    rows = [row(1_700_000_000, ME, ROUTER, process="python.exe")]
    msg = r.handle(alert("port_scan", [ME, ROUTER]), rows, {ME})
    assert "The scan came from this PC (python.exe): nothing blocked" in msg and sysm.ran == []


def test_blocklisted_domain_blocks_the_addresses_it_was_reached_on(make):
    r, sysm, _ = make()
    rows = [row(1_700_000_000, ME, "93.184.216.34", "ClientHello SNI=bad.example TLS1.3", "evil.exe"),
            row(1_700_000_001, ME, DNS, "query bad.example", "svchost.exe", dport=53)]
    msg = r.handle(alert("blocklist", ["bad.example", "evil.exe"]), rows, {ME}, respond.dns_servers(rows))
    assert "Done: block 93.184.216.34 both ways" in msg
    assert [c[6] for c in sysm.ran] == ["dir=in", "dir=out"]
    assert "taskkill /IM evil.exe /F" in msg


def test_blocklisted_ip(make):
    r, sysm, _ = make()
    msg = r.handle(alert("blocklist", [EVIL_NET, "chrome.exe"]), [row(1_700_000_000, ME, EVIL_NET)], {ME})
    assert f"Done: block {EVIL_NET} both ways" in msg and len(sysm.ran) == 2


def test_arp_spoofing_pin_is_recommended_never_automatic_and_impostor_blocked(make):
    devices = {R_MAC: {"first_seen": 1.0, "ips": [ROUTER], "vendor": "TP-Link", "name": "router"},
               EVIL_MAC: {"first_seen": 900.0, "ips": [EVIL_LAN, ROUTER], "vendor": "randomized address", "name": ""}}
    r, sysm, _ = make(devices=devices)
    msg = r.handle(alert("arp_conflict", [ROUTER, EVIL_MAC, R_MAC]), [], {ME})
    assert f"Recommended: pin {ROUTER} to its known MAC {R_MAC}" in msg
    assert "netsh interface ipv4 add neighbors interface=Wi-Fi address=192.168.1.1 neighbor=f4-6d-2f-11-11-11 " \
           "store=active" in msg
    assert f"Done: block the impostor at {EVIL_LAN}" in msg
    assert all("neighbors" not in " ".join(c) for c in sysm.ran)     # the pin itself was not run


def test_arp_conflict_with_no_known_owner_asks_you_to_check(make):
    r, _, _ = make()
    msg = r.handle(alert("arp_conflict", [ROUTER, EVIL_MAC, R_MAC]), [], {ME})
    assert "Cannot tell which MAC really owns 192.168.1.1" in msg


def test_failed_command_is_rolled_back_and_logged(make, tmp_path):
    r, sysm, _ = make(fail_on="dir=out")
    res = r.block(EVIL_NET, "both")
    assert res["status"] == "failed" and r.active() == []
    assert sysm.ran[-1][:4] == ["netsh", "advfirewall", "firewall", "delete"]          # the dir=in rule removed
    assert '"event": "failed"' in open(tmp_path / respond.AUDIT_LOG).read()


def test_no_double_blocks_undo_all_and_cap(make, monkeypatch):
    r, sysm, _ = make()
    r.block(EVIL_NET)
    assert r.block(EVIL_NET)["status"] == "already"
    monkeypatch.setattr(respond, "MAX_ACTIVE", 2)
    r.block("45.155.205.1")
    assert r.block("45.155.205.2")["status"] == "recommended"
    r.undo("all")
    assert r.active() == [] and len(respond.Responder(base_dir=r.base, system=sysm).active()) == 0


def test_state_survives_a_restart(make):
    r, sysm, _ = make()
    r.block(EVIL_NET)
    again = respond.Responder(mode="auto", system=sysm, base_dir=r.base)
    assert [a["target"] for a in again.active()] == [EVIL_NET]


def test_owner_lookup_reads_rdap():
    data = {"name": "EVIL-NET", "country": "NL", "entities": [
        {"roles": ["registrant"], "entities": [
            {"roles": ["abuse"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                          ["email", {}, "text", "abuse@evil.example"]]]}]}]}
    assert respond.owner(EVIL_NET, fetch=lambda ip: data) == {"network": "EVIL-NET", "country": "NL",
                                                              "abuse": "abuse@evil.example"}
    assert respond.owner(ME, fetch=lambda ip: data) == {}                    # private: nothing to look up


def test_monitor_sends_the_response_after_the_alert(make):
    r, sysm, _ = make()

    class Collect:
        alerts = []

        def send(self, alerts):
            self.alerts += alerts

    ch = Collect()
    cfg = monitor.load_config(None, env={})
    manager = monitor.AlertManager("WARN", 1800, monitor.Allowlist(), [ch])
    eng = monitor.Engine(cfg, monitor.PacketBuffer(10_000), manager, responder=r, local_ips={ME})
    rows = []
    for i in range(40):
        rr = {k: "" for k in monitor.analyzer.FIELDS}
        rr.update(epoch=f"{1_700_000_000 + i * 0.1:.6f}", src=EVIL_LAN, sport=40000 + i, dst=ME, dport=1 + i,
                  flags="S", proto="TCP", size=60, payload=0, dir="IN")
        rows.append(rr)
    for rr in rows:
        eng.buffer.writerow(rr)
    eng.tick(1_700_000_020)
    assert [a["rule"] for a in ch.alerts] == ["port_scan", "response"]
    assert "Done: block 192.168.1.66 inbound" in ch.alerts[1]["text"]


def test_scan_from_this_pc_names_only_the_scanning_program_and_keeps_only_that_traffic(make):
    """Seen live: the response listed every program on this PC and saved all of its traffic as evidence."""
    r, sysm, _ = make()
    rows = [row(1_700_000_000 + i * 0.01, ME, ROUTER, process="python.exe", dport=1 + i) for i in range(25)]
    rows += [row(1_700_000_001, ME, "162.159.135.234", process="Discord.exe"),
             row(1_700_000_002, ME, "160.79.104.10", process="claude.exe")]
    msg = r.handle(alert("port_scan", [ME, ROUTER]), rows, {ME})
    assert "The scan came from this PC (python.exe): nothing blocked" in msg and sysm.ran == []
    folder = msg.split("Evidence: ")[1]
    assert len(open(os.path.join(folder, "packets.csv")).read().splitlines()) == 26       # 25 probes + header
