from scapy.all import sniff

sniff(count=5, prn=lambda p: print(p.summary()))