"""Flow extraction (flows.py): direction, completeness, scorability, features."""
from conftest import packets

import flows

C, S = "192.168.1.10", "93.184.216.34"


def full_connection(syn="S", synack="SA"):
    return packets([
        (0.000, C, 50000, S, 443, syn),
        (0.020, S, 443, C, 50000, synack),
        (0.021, C, 50000, S, 443, "A"),
        (0.030, C, 50000, S, 443, "PA", "TLS", "", 200),
        (0.060, S, 443, C, 50000, "PA", "TLS", "", 900),
        (0.070, C, 50000, S, 443, "FA"),
        (0.080, S, 443, C, 50000, "FA"),
    ])


def test_complete_flow_features():
    f = flows.build_flows(full_connection()).iloc[0]
    assert (f.client_ip, f.server_ip, f.server_port) == (C, S, 443)
    assert f.complete and f.scorable
    assert f["Total Fwd Packets"] == 4 and f["Total Backward Packets"] == 3
    assert f["Total Length of Fwd Packets"] == 200 and f["Total Length of Bwd Packets"] == 900
    assert abs(f["Flow Duration"] - 80_000) < 1          # microseconds
    assert f["Destination Port"] == 443


def test_ecn_handshake_is_complete():
    f = flows.build_flows(full_connection(syn="SEC", synack="SAE")).iloc[0]
    assert f.client_ip == C and f.complete


def test_capture_starting_at_synack_keeps_direction():
    f = flows.build_flows(full_connection().iloc[1:]).iloc[0]
    assert f.client_ip == C and not f.complete


def test_midflow_capture_uses_well_known_port_as_server():
    df = packets([
        (0.0, S, 443, C, 50000, "PA", "TCP", "", 500),     # first packet seen is from the server
        (0.1, C, 50000, S, 443, "A"),
    ])
    f = flows.build_flows(df).iloc[0]
    assert (f.client_ip, f.server_port) == (C, 443)
    assert not f.complete                                    # no SYN seen: a fragment


def test_single_packet_flow_is_not_scorable():
    f = flows.build_flows(packets([(0.0, C, 50000, S, 80, "S")])).iloc[0]
    assert not f.scorable


def test_reset_ends_flow_and_new_connection_starts_fresh():
    df = packets([
        (0.0, C, 50000, S, 80, "S"), (0.01, S, 80, C, 50000, "RA"),
        (5.0, C, 50000, S, 80, "S"), (5.01, S, 80, C, 50000, "SA"),
    ])
    assert len(flows.build_flows(df)) == 2


def test_idle_timeout_splits_flows():
    df = packets([(0.0, C, 5353, S, 5353, ""), (0.5, S, 5353, C, 5353, ""), (500.0, C, 5353, S, 5353, "")])
    assert len(flows.build_flows(df, idle_timeout=120)) == 2


def test_sni_is_picked_up():
    df = full_connection()
    df.loc[3, "info"] = "ClientHello SNI=www.example.com TLS1.3"
    assert flows.build_flows(df).iloc[0].sni == "www.example.com"
