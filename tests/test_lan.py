"""LAN checks: devices, ARP conflicts (spoofing), sweeps, and the monitor's new-device memory."""
import json
import os
import subprocess
import sys

import pytest
from conftest import packets

import lan
import monitor
import report

ROUTER, PC, EVIL = "192.168.1.1", "192.168.1.20", "192.168.1.66"
R_MAC, PC_MAC, EVIL_MAC = "f4:6d:2f:11:11:11", "3c:52:82:22:22:22", "02:aa:bb:cc:dd:ee"


def arp_table(rows):
    """rows: (t, kind, ip, mac[, target]) with kind 'req' or 'rep'."""
    out = []
    for t, kind, ip, mac, *target in rows:
        info = (f"who-has {target[0] if target else ROUTER} tell {ip} ({mac})" if kind == "req"
                else f"{ip} is-at {mac}")
        out.append((t, ip, None, target[0] if target else "", None, "", "ARP", info))
    df = packets(out)
    df["smac"] = [r[3] for r in rows]
    return df


# ---- addresses and vendors --------------------------------------------------
def test_lan_addresses():
    assert lan.is_lan_ip("192.168.1.5") and lan.is_lan_ip("10.0.0.1") and lan.is_lan_ip("fe80::1")
    for addr in ("8.8.8.8", "224.0.0.251", "255.255.255.255", "0.0.0.0", "127.0.0.1", "nonsense"):
        assert not lan.is_lan_ip(addr)


def test_vendor_and_randomized_mac():
    assert "tp-link" in lan.vendor(R_MAC).lower()
    assert lan.randomized(EVIL_MAC) and lan.vendor(EVIL_MAC) == "randomized address"
    assert not lan.randomized(R_MAC)


# ---- ARP conflicts ----------------------------------------------------------
def test_arp_spoofing_of_the_router_is_found():
    df = arp_table([(0, "rep", ROUTER, R_MAC), (1, "req", PC, PC_MAC), (5, "rep", ROUTER, EVIL_MAC),
                    (6, "rep", ROUTER, EVIL_MAC)])
    (ip, macs, t0, t1), = lan.find_arp_conflicts(df)
    assert ip == ROUTER and dict(macs) == {EVIL_MAC: 2, R_MAC: 1}
    found = report.find_findings({}, {}, {}, df)
    assert [f["rule"] for f in found] == ["arp_conflict"] and "ARP spoofing" in found[0]["text"]


def test_normal_arp_has_no_conflict():
    df = arp_table([(t, "rep", ROUTER, R_MAC) for t in range(5)] + [(9, "req", PC, PC_MAC), (10, "req", "0.0.0.0", PC_MAC)])
    assert lan.find_arp_conflicts(df) == []


# ---- sweeps -----------------------------------------------------------------
def sweep(n, gap=0.2, kind="ARP"):
    if kind == "ARP":
        return arp_table([(i * gap, "req", EVIL, EVIL_MAC, f"192.168.1.{100 + i}") for i in range(n)])
    return packets([(i * gap, EVIL, 40000 + i, f"192.168.1.{100 + i}", 445, "S") for i in range(n)])


def test_sweep_threshold():
    assert lan.find_sweeps(sweep(lan.SWEEP_HOSTS - 1)) == []
    (src, n, span, kinds, targets), = lan.find_sweeps(sweep(lan.SWEEP_HOSTS))
    assert src == EVIL and n == lan.SWEEP_HOSTS and kinds == ["ARP"]


def test_slow_sweep_is_ignored():
    assert lan.find_sweeps(sweep(40, gap=1.0)) == []          # 10 hosts per 10 s at most


def test_tcp_sweep_is_one_finding_not_one_error_per_host():
    df = sweep(30, kind="TCP")
    df = report.pd.concat([df, df.assign(t=df["t"] + 1.0)], ignore_index=True)   # each SYN retried once
    found = report.find_findings(report.build_tcp_flows(df), {}, {}, df)
    assert [f["rule"] for f in found] == ["lan_sweep"]


def test_internet_hosts_are_not_a_lan_sweep():
    df = packets([(i * 0.1, PC, 50000 + i, f"142.250.{i}.1", 443, "S") for i in range(40)])   # a busy web page
    assert lan.find_sweeps(df) == []


# ---- devices ----------------------------------------------------------------
def test_devices_from_arp_and_lan_traffic_but_not_internet():
    df = packets([(0, ROUTER, 53, PC, 51000, "", "DNS", "response x"),
                  (1, "142.250.1.1", 443, PC, 50000, "PA"),          # from the internet: router's MAC, public IP
                  (2, PC, 51000, ROUTER, 53, "", "DNS", "query x")])
    df["smac"] = [R_MAC, R_MAC, PC_MAC]
    devices = lan.lan_devices(report.pd.concat([df, arp_table([(3, "req", EVIL, EVIL_MAC)])], ignore_index=True))
    assert set(devices) == {R_MAC, PC_MAC, EVIL_MAC}
    assert devices[R_MAC]["ips"] == {ROUTER} and devices[EVIL_MAC]["ips"] == {EVIL}


def test_tracker_learns_quietly_then_alerts_once_and_remembers(tmp_path):
    path = str(tmp_path / "devices.json")
    tr = monitor.DeviceTracker(path, learn_seconds=600, log=lambda *_: None)
    tr.NAME_WAIT = 0                                   # these tests are not about naming
    home = arp_table([(0, "rep", ROUTER, R_MAC), (1, "req", PC, PC_MAC)])
    assert tr.update(home, now=10) == [] and tr.learning
    assert tr.update(home, now=700) == [] and not tr.learning
    joined = report.pd.concat([home, arp_table([(800, "req", EVIL, EVIL_MAC)])], ignore_index=True)
    (f,) = tr.update(joined, now=810)
    assert f["rule"] == "new_device" and f["key"] == ("new_device", EVIL_MAC) and EVIL in f["text"]
    assert "randomized" in f["text"]
    assert tr.update(joined, now=840) == []                            # known now
    saved = json.load(open(path))
    assert set(saved) - {"_meta"} == {R_MAC, PC_MAC, EVIL_MAC} and saved[EVIL_MAC]["ips"] == [EVIL]
    again = monitor.DeviceTracker(path, learn_seconds=600, log=lambda *_: None)
    assert not again.learning and again.update(joined, now=900) == []   # no re-learning, no repeat alert


# ---- end to end: pcap -> analyzer -> monitor ---------------------------------
@pytest.fixture(scope="module")
def attack_csv(tmp_path_factory, root):
    from scapy.all import ARP, IP, UDP, Ether, Raw, wrpcap
    pkts = []

    def add(t, p):
        p.time = 1_700_000_000 + t
        pkts.append(p)

    for t in range(0, 900, 5):                                 # ordinary home traffic for 15 minutes
        add(t, Ether(src=PC_MAC, dst=R_MAC) / IP(src=PC, dst=ROUTER) / UDP(sport=50000, dport=1900) / Raw(b"x"))
        if t % 60 == 0:
            add(t + 1, Ether(src=R_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=ROUTER, hwsrc=R_MAC, pdst=PC))
            add(t + 1.01, Ether(src=PC_MAC, dst=R_MAC) / ARP(op=2, psrc=PC, hwsrc=PC_MAC, pdst=ROUTER, hwdst=R_MAC))
    add(700, Ether(src=EVIL_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=EVIL, hwsrc=EVIL_MAC, pdst=ROUTER))
    for i in range(3):                                         # "192.168.1.1 is at my MAC", to the PC
        add(720 + i, Ether(src=EVIL_MAC, dst=PC_MAC) / ARP(op=2, psrc=ROUTER, hwsrc=EVIL_MAC, pdst=PC, hwdst=PC_MAC))
    for i in range(40):                                        # then sweep the LAN
        add(760 + i * 0.1, Ether(src=EVIL_MAC, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, psrc=EVIL, hwsrc=EVIL_MAC, pdst=f"192.168.1.{100 + i}"))
    work = tmp_path_factory.mktemp("lan")
    wrpcap(str(work / "attack.pcap"), sorted(pkts, key=lambda p: p.time))
    run = subprocess.run([sys.executable, os.path.join(root, "analyzer.py"), "--pcap", "attack.pcap",
                          "--csv", "attack.csv", "--quiet"], cwd=work, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    return str(work / "attack.csv")


class Collect:
    def __init__(self):
        self.alerts = []

    def send(self, alerts):
        self.alerts += alerts


def test_attack_replay_alerts_new_device_spoofing_and_sweep(attack_csv):
    cfg = monitor.load_config(None, env={})
    ch = Collect()
    manager = monitor.AlertManager("WARN", 1800, monitor.Allowlist(), [ch])
    eng = monitor.Engine(cfg, monitor.PacketBuffer(100_000), manager,
                         devices=monitor.DeviceTracker("", 600, log=lambda *_: None))
    monitor.replay_csv(attack_csv, eng)
    rules = sorted(a["rule"] for a in ch.alerts)
    assert rules == ["arp_conflict", "lan_sweep", "new_device"]
    by_rule = {a["rule"]: a for a in ch.alerts}
    assert EVIL_MAC in by_rule["new_device"]["text"]
    assert ROUTER in by_rule["arp_conflict"]["text"] and EVIL_MAC in by_rule["arp_conflict"]["text"]
    assert by_rule["lan_sweep"]["text"].startswith(f"{EVIL} probed 40 different addresses")
    assert all(a["time"] >= 1_700_000_000 + 700 for a in ch.alerts)    # nothing during the quiet first 10 min


def test_analyzer_records_source_mac(attack_csv):
    df = report.load(attack_csv)
    assert set(df["smac"]) >= {PC_MAC, R_MAC, EVIL_MAC}
    assert any(i.startswith(f"who-has {ROUTER} tell {EVIL} ({EVIL_MAC})") for i in df["info"])


def test_impossible_source_macs_are_not_devices():
    """Seen live: Apple multicast frames delivered with the LLC/SNAP header in the source-MAC position."""
    assert not lan.real_mac("aa:aa:03:00:00:00") and not lan.real_mac("01:00:5e:00:00:fb")
    assert lan.real_mac("16:0d:70:aa:bb:cc") and lan.real_mac(R_MAC)
    df = packets([(0, "192.168.1.8", 5353, "224.0.0.251", 5353, "", "DNS", "query x.local"),
                  (1, "192.168.1.8", 5353, "224.0.0.251", 5353, "", "DNS", "query y.local")])
    df["smac"] = ["16:0d:70:aa:bb:cc", "aa:aa:03:00:00:00"]
    assert set(lan.lan_devices(df)) == {"16:0d:70:aa:bb:cc"}


def test_this_pcs_own_adapters_are_never_new_devices():
    """Seen live: capturing on the Hyper-V adapter reported this PC's own virtual NIC as a new device."""
    tr = monitor.DeviceTracker("", learn_seconds=0, log=lambda *_: None, own_ips={"172.29.176.1", PC})
    tr.NAME_WAIT = 0                                   # these tests are not about naming
    tr.update(arp_table([(0, "rep", ROUTER, R_MAC)]), now=0)                    # learning ends at once
    hyperv = arp_table([(1, "req", "172.29.176.1", "00:15:5d:09:fb:92")])
    assert tr.update(hyperv, now=10) == []
    assert tr.known["00:15:5d:09:fb:92"]["name"] == "this PC"
    assert [f["rule"] for f in tr.update(arp_table([(2, "req", EVIL, EVIL_MAC)]), now=20)] == ["new_device"]


def test_learning_stopped_early_continues_on_the_next_run(tmp_path):
    """Seen live: a monitor stopped 25 s into its 10-minute learning left a 2-device list; the next run took it as
    complete and reported every phone in the house as new. Learning time now adds up across runs."""
    path = str(tmp_path / "devices.json")
    home = arp_table([(0, "rep", ROUTER, R_MAC), (1, "req", PC, PC_MAC)])
    first = monitor.DeviceTracker(path, learn_seconds=600, log=lambda *_: None)
    first.update(home, now=0)
    first.update(home, now=25)                                         # stopped after 25 s
    second = monitor.DeviceTracker(path, learn_seconds=600, log=lambda *_: None)
    second.NAME_WAIT = 0                                   # these tests are not about naming
    assert second.learning and second.learned == 25
    phone = arp_table([(1000, "req", "192.168.1.5", "16:0d:70:aa:bb:cc")])
    assert second.update(phone, now=1000) == []                         # still learning: no alert
    second.update(phone, now=1600)                                     # 25 + 600 s: learning complete
    assert not second.learning
    assert [f["rule"] for f in second.update(arp_table([(1700, "req", EVIL, EVIL_MAC)]), now=1700)] == ["new_device"]
    monitor.print_devices(path)                                        # the _meta entry is not listed as a device


def test_old_device_files_without_learning_record_count_as_learned(tmp_path):
    path = tmp_path / "devices.json"
    path.write_text(json.dumps({R_MAC: {"first_seen": 0, "last_seen": 0, "ips": [ROUTER], "vendor": "", "name": ""}}))
    assert not monitor.DeviceTracker(str(path), learn_seconds=600, log=lambda *_: None).learning


def named(mac, ip, name, t, kind=""):
    """An mDNS announcement in which a device names itself."""
    df = packets([(t, ip, 5353, "224.0.0.251", 5353, "", "mDNS",
                   f"mDNS announce | names={name}" + (f" | kind={kind}" if kind else ""), 50, "OUT")])
    df["smac"] = mac
    return report.pd.concat([df, arp_table([(t, "req", ip, mac)])], ignore_index=True)


def test_device_names_from_dhcp_mdns_netbios_ssdp():
    rows = [(0, "0.0.0.0", 68, "255.255.255.255", 67, "", "DHCP",
             "DHCP request | host=Galaxy-S23 | vendor=android-dhcp-14", 300, "OUT"),
            (1, "192.168.1.7", 5353, "224.0.0.251", 5353, "", "mDNS",
             "mDNS announce | names=Living Room TV | kind=Chromecast or Google TV", 80, "OUT"),
            (2, "192.168.1.20", 137, "192.168.1.255", 137, "", "NetBIOS", "NetBIOS register | host=DESKTOP-AB12CD", 90, "OUT")]
    df = packets(rows)
    df["smac"] = ["02:11:11:11:11:11", "f4:f5:d8:00:00:01", "3c:52:82:22:22:22"]
    names = lan.device_names(df)
    assert names["02:11:11:11:11:11"] == (["Galaxy-S23"], "Android device")
    assert names["f4:f5:d8:00:00:01"] == (["Living Room TV"], "Chromecast or Google TV")
    assert names["3c:52:82:22:22:22"] == (["DESKTOP-AB12CD"], "Windows PC")


def test_phone_with_a_new_private_address_but_a_known_name_is_not_new():
    """The noisiest alert before device names: phones rotate their random MAC."""
    tr = monitor.DeviceTracker("", learn_seconds=10, log=lambda *_: None)
    tr.update(named("16:0d:70:aa:bb:cc", "192.168.1.5", "Family-iPhone", 0), now=0)        # learning
    tr.update(named("16:0d:70:aa:bb:cc", "192.168.1.5", "Family-iPhone", 20), now=20)      # learned
    assert tr.update(named("4e:f3:00:aa:bb:cc", "192.168.1.7", "Family-iPhone", 100), now=100) == []
    assert tr.known["4e:f3:00:aa:bb:cc"]["same_as"] == "16:0d:70:aa:bb:cc"
    assert tr.update(named("4e:f3:00:aa:bb:cc", "192.168.1.7", "Family-iPhone", 300), now=300) == []


def test_new_device_waits_briefly_for_a_name_then_alerts_with_it():
    tr = monitor.DeviceTracker("", learn_seconds=10, log=lambda *_: None)
    for t in (0, 20):                                                                        # learn the router
        tr.update(arp_table([(t, "rep", ROUTER, R_MAC)]), now=t)
    assert tr.update(arp_table([(100, "req", EVIL, EVIL_MAC)]), now=100) == []             # no name yet: wait
    (f,) = tr.update(named(EVIL_MAC, EVIL, "kali", 130, kind=""), now=130)                 # a new name: alert
    assert "'kali'" in f["text"]
    silent = monitor.DeviceTracker("", learn_seconds=10, log=lambda *_: None)
    for t in (0, 20):
        silent.update(arp_table([(t, "rep", ROUTER, R_MAC)]), now=t)
    assert silent.update(arp_table([(100, "req", EVIL, EVIL_MAC)]), now=100) == []
    assert [x["rule"] for x in silent.update(arp_table([(195, "req", EVIL, EVIL_MAC)]), now=195)] == ["new_device"]
