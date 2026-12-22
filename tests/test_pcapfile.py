"""Raw-packet evidence: the .pcap writer, the memory-capped ring, incident files, and analyzer --save-pcap."""
import os
import subprocess
import sys

from scapy.all import IP, TCP, Ether, Raw, rdpcap

import pcapfile
import respond

ME, EVIL, OTHER = "192.168.1.9", "192.168.1.66", "142.250.1.1"


def frame(src, dst, n=100):
    return bytes(Ether() / IP(src=src, dst=dst) / TCP(sport=40000, dport=445, flags="S") / Raw(bytes(n)))


def test_written_pcap_reads_back_byte_for_byte(tmp_path):
    pkts = [(1_700_000_000.123456, frame(EVIL, ME)), (1_700_000_001.999999, frame(ME, OTHER, 500))]
    path = tmp_path / "x.pcap"
    assert pcapfile.write_pcap(path, pkts) == 2
    back = rdpcap(str(path))
    assert [bytes(p) for p in back] == [raw for _, raw in pkts]
    assert abs(float(back[0].time) - 1_700_000_000.123456) < 1e-6 and back[1][IP].dst == OTHER


def test_ring_keeps_only_the_newest_packets_within_its_memory():
    ring = pcapfile.PacketRing(max_bytes=1000)
    for i in range(20):
        ring.append(i, EVIL, ME, bytes(100))
    assert ring.size <= 1000 and len(ring.items) == 10 and ring.oldest() == 10


def test_ring_selects_the_traffic_between_two_parties_or_to_the_lan():
    ring = pcapfile.PacketRing()
    ring.append(1, EVIL, ME, frame(EVIL, ME))
    ring.append(2, ME, OTHER, frame(ME, OTHER))
    ring.append(3, ME, EVIL, frame(ME, EVIL))
    assert [t for t, _ in ring.select(pair=(EVIL, ME))] == [1, 3]
    assert [t for t, _ in ring.select(pair=(ME, "LAN"), lan_ip=lambda ip: ip.startswith("192.168."))] == [3]
    assert [t for t, _ in ring.select(ips={OTHER})] == [2]


def test_incident_folder_gets_evidence_pcap(tmp_path):
    ring = pcapfile.PacketRing()
    rows = []
    for i in range(30):
        raw = frame(EVIL, ME)
        ring.append(1_700_000_000 + i, EVIL, ME, raw)
        rows.append({"epoch": f"{1_700_000_000 + i}", "src": EVIL, "dst": ME, "dport": "445", "info": "",
                     "process": "", "dir": "IN", "proto": "TCP", "flags": "S"})
    ring.append(1_700_000_050, ME, OTHER, frame(ME, OTHER))                     # unrelated: left out
    r = respond.Responder(mode="recommend", base_dir=str(tmp_path), lookup_owner=False, log=lambda *_: None)
    alert = {"time": 1_700_000_100.0, "when": "now", "level": "WARN", "rule": "port_scan",
             "key": ["port_scan"], "subjects": [EVIL, ME], "text": "scan"}
    folder = r.handle(alert, rows, {ME}, ring=ring).split("Evidence: ")[1]
    pkts = rdpcap(os.path.join(folder, "evidence.pcap"))
    assert len(pkts) == 30 and all(p[IP].src == EVIL for p in pkts)
    assert "30 raw packets in `evidence.pcap`" in open(os.path.join(folder, "report.md"), encoding="utf-8").read()


def test_analyzer_save_pcap(tmp_path, root):
    run = dict(cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert subprocess.run([sys.executable, os.path.join(root, "make_test_pcap.py")], **run).returncode == 0
    out = subprocess.run([sys.executable, os.path.join(root, "analyzer.py"), "--pcap", "test.pcap", "--csv",
                          "out.csv", "--quiet", "--save-pcap", "copy.pcap"], **run)
    assert out.returncode == 0, out.stderr
    original, copy = rdpcap(str(tmp_path / "test.pcap")), rdpcap(str(tmp_path / "copy.pcap"))
    assert [bytes(p) for p in copy] == [bytes(p) for p in original]
