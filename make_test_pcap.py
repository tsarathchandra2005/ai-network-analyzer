from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, ARP, Raw, wrpcap
from scapy.layers.inet6 import ICMPv6ND_NS
 
pkts, t = [], 1_700_000_000.0
def add(p, dt=0.01):
    global t
    t += dt; p.time = t; pkts.append(p)
 
def ext(typ, body): return typ.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body
def client_hello(sni, pad=1500):
    s = sni.encode()
    exts = (ext(21, b"\x00" * pad)                                   # padding first -> SNI lands in segment 2
            + ext(0, (len(s) + 3).to_bytes(2, "big") + b"\x00" + len(s).to_bytes(2, "big") + s)
            + ext(43, b"\x04\x0a\x0a\x03\x04")                       # GREASE + TLS1.3
            + ext(16, b"\x00\x03\x02h2"))
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32
            + b"\x00\x04\x13\x01\x13\x02" + b"\x01\x00" + len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
 
ME, ME6 = "192.168.1.10", "fe80::aaaa"
eth = lambda: Ether()
 
def tcp_handshake(dst, sport, dport, isn=1000, sisn=5000):
    add(eth()/IP(src=ME, dst=dst)/TCP(sport=sport, dport=dport, flags="S", seq=isn))
    add(eth()/IP(src=dst, dst=ME)/TCP(sport=dport, dport=sport, flags="SA", seq=sisn, ack=isn+1), 0.02)
    add(eth()/IP(src=ME, dst=dst)/TCP(sport=sport, dport=dport, flags="A", seq=isn+1, ack=sisn+1), 0.001)
 
# A) TLS, ClientHello split in 2, segments ARRIVE OUT OF ORDER
ch = client_hello("www.example-ooo.com"); a, b = ch[:1400], ch[1400:]
tcp_handshake("142.250.1.1", 50000, 443)
add(eth()/IP(src=ME, dst="142.250.1.1")/TCP(sport=50000, dport=443, flags="PA", seq=1001+len(a), ack=5001)/Raw(b))
add(eth()/IP(src=ME, dst="142.250.1.1")/TCP(sport=50000, dport=443, flags="PA", seq=1001, ack=5001)/Raw(a))
# B) TLS in order, different SNI
ch = client_hello("api.github.com"); a, b = ch[:1400], ch[1400:]
tcp_handshake("140.82.112.21", 50001, 443)
add(eth()/IP(src=ME, dst="140.82.112.21")/TCP(sport=50001, dport=443, flags="PA", seq=1001, ack=5001)/Raw(a))
add(eth()/IP(src=ME, dst="140.82.112.21")/TCP(sport=50001, dport=443, flags="PA", seq=1001+len(a), ack=5001)/Raw(b))
add(eth()/IP(src="140.82.112.21", dst=ME)/TCP(sport=443, dport=50001, flags="PA", seq=5001, ack=1001+len(ch))/Raw(b"\x16\x03\x03\x00\x30\x02" + b"\x00"*50))
# C) plain HTTP
tcp_handshake("34.1.1.1", 50002, 80)
req = b"GET /index.html HTTP/1.1\r\nHost: test.local\r\n\r\n"
add(eth()/IP(src=ME, dst="34.1.1.1")/TCP(sport=50002, dport=80, flags="PA", seq=1001, ack=5001)/Raw(req))
add(eth()/IP(src="34.1.1.1", dst=ME)/TCP(sport=80, dport=50002, flags="PA", seq=5001, ack=1001+len(req))/Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), 0.05)
# D) port 443 but capture started mid-connection (encrypted app data, no handshake)
add(eth()/IP(src="9.9.9.9", dst=ME)/TCP(sport=443, dport=50003, flags="PA", seq=777777, ack=1)/Raw(b"\x17\x03\x03\x00\x20" + b"\xaa"*40))
# E) QUIC: valid long header, short header on same flow, then random UDP/443 that is NOT QUIC
q_init = bytes([0xC3]) + (1).to_bytes(4, "big") + b"\x08" + b"\x01"*8 + b"\x00" + b"\x00"*1200
add(eth()/IP(src=ME, dst="142.250.2.2")/UDP(sport=60000, dport=443)/Raw(q_init))
add(eth()/IP(src="142.250.2.2", dst=ME)/UDP(sport=443, dport=60000)/Raw(bytes([0x43]) + b"\x01"*30))
add(eth()/IP(src=ME, dst="5.5.5.5")/UDP(sport=60001, dport=443)/Raw(b"\x43" + b"\x07"*30))
add(eth()/IP(src=ME, dst="6.6.6.6")/UDP(sport=60002, dport=443)/Raw(b"\x12\x34random-not-quic-traffic"))
# F) DNS query and NXDOMAIN response
add(eth()/IP(src=ME, dst="1.1.1.1")/UDP(sport=51000, dport=53)/DNS(id=7, qd=DNSQR(qname="nope.invalid")))
add(eth()/IP(src="1.1.1.1", dst=ME)/UDP(sport=53, dport=51000)/DNS(id=7, qr=1, rcode=3, qd=DNSQR(qname="nope.invalid")), 0.02)
# G) ICMPv6 + ICMP
add(Ether()/IPv6(src=ME6, dst="ff02::1:ff00:2")/ICMPv6ND_NS(tgt="fe80::2"))
add(eth()/IP(src=ME, dst="8.8.8.8")/ICMP(type=8, id=1, seq=1))
add(eth()/IP(src="8.8.8.8", dst=ME)/ICMP(type=0, id=1, seq=1), 0.02)
# H) ARP
add(Ether()/ARP(op=1, psrc=ME, pdst="192.168.1.1"))
wrpcap("test.pcap", pkts)
print(len(pkts), "packets written")
 