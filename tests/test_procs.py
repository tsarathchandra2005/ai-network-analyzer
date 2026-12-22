"""Process attribution: which program on this PC owns each connection."""
import socket
from collections import namedtuple

from conftest import packets

import procs
import report

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "laddr raddr pid type")
NAMES = {100: "chrome.exe", 200: "curl.exe", 300: "svchost.exe"}


class FakeOS:
    """What psutil.net_connections would return; tests change .conns between refreshes."""

    def __init__(self, conns):
        self.conns, self.calls = conns, 0

    def __call__(self):
        self.calls += 1
        return list(self.conns)


def pmap(conns, clock=None):
    t = clock or [0.0]
    fake = FakeOS(conns)
    return procs.ProcessMap(provider=fake, namer=NAMES.get, clock=lambda: t[0]), fake, t


def tcp(port, pid):
    return Conn(Addr("192.168.1.20", port), Addr("1.2.3.4", 443), pid, socket.SOCK_STREAM)


def udp(port, pid):
    return Conn(Addr("0.0.0.0", port), (), pid, socket.SOCK_DGRAM)


def test_lookup_by_protocol_and_local_port():
    m, _, _ = pmap([tcp(50000, 100), udp(50000, 300)])
    m.refresh()
    assert m.lookup("tcp", 50000) == "chrome.exe"
    assert m.lookup("udp", 50000) == "svchost.exe"           # same port number, other protocol
    assert m.lookup("tcp", 1) == ""
    assert (m.lookups, m.hits) == (3, 2)


def test_closed_socket_is_remembered_for_a_while_then_forgotten():
    m, fake, t = pmap([tcp(50000, 200)])
    m.refresh()
    fake.conns = []                                          # curl finished
    t[0] = 60
    m.refresh()
    assert m.lookup("tcp", 50000) == "curl.exe"              # its last FIN/RST packets still get a name
    t[0] = 60 + procs.KEEP + 1
    m.refresh()
    assert m.lookup("tcp", 50000) == ""


def test_new_connection_found_by_refresh_on_miss_but_rate_limited():
    m, fake, t = pmap([])
    m.refresh()
    fake.conns = [tcp(50001, 100)]                           # opened after the last poll
    t[0] = 1.0
    assert m.lookup("tcp", 50001, refresh_on_miss=True) == "chrome.exe"
    calls = fake.calls
    assert m.lookup("tcp", 59999, refresh_on_miss=True) == ""     # same instant: no second refresh
    assert fake.calls == calls


def test_os_errors_keep_the_old_table():
    m, fake, _ = pmap([tcp(50000, 100)])
    m.refresh()

    def broken():
        raise OSError("transient")
    m.provider = broken
    m.refresh()
    assert m.lookup("tcp", 50000) == "chrome.exe"


def test_analyzer_names_only_this_pcs_packets():
    import analyzer
    from scapy.all import TCP, UDP
    m, _, _ = pmap([tcp(50000, 100), udp(53000, 300)])
    m.refresh()
    an = analyzer.Analyzer({"192.168.1.20"}, writer=None, procs=m)
    assert an.process_of(TCP, "OUT", 50000, 443, "S") == "chrome.exe"
    assert an.process_of(TCP, "IN", 443, 50000, "SA") == "chrome.exe"   # replies: local port is the destination
    assert an.process_of(UDP, "OUT", 53000, 53, "") == "svchost.exe"
    assert an.process_of(TCP, "FWD", 50000, 443, "S") == ""            # not this PC's traffic
    assert analyzer.Analyzer(set(), writer=None).process_of(TCP, "OUT", 50000, 443, "S") == ""


def test_findings_name_the_program():
    me, server = "192.168.1.20", "34.223.124.45"
    rows = [(t, me, 50000, server, 80, "S") for t in (0, 1, 3)]
    df = packets(rows)
    df["process"] = "curl.exe"
    found = report.find_findings(report.build_tcp_flows(df), {}, {}, df)
    assert "(by curl.exe)" in found[0]["text"]


def test_flows_carry_the_program():
    import flows
    df = packets([(0, "192.168.1.20", 50000, "1.2.3.4", 443, "S"), (0.02, "1.2.3.4", 443, "192.168.1.20", 50000, "SA")])
    df["process"] = ["", "chrome.exe"]
    assert flows.build_flows(df).iloc[0].process == "chrome.exe"
