# Detection lab

Background: `live-20261204-102601.csv` (162,408 real packets, 18.8 min). False alarms on the background alone: **2** (new_device 1, syn_unanswered 1).

| Scenario | ATT&CK | Expected alert | Caught | Time to detect | Alerts |
|---|---|---|---|---:|---:|
| Port scan of this PC | T1046 | port_scan | yes | 31.0 s | 2 |
| ARP sweep of the LAN | T1018 | lan_sweep | yes | 16.0 s | 2 |
| ARP spoofing of the router | T1557.002 | arp_conflict | yes | 15.8 s | 2 |
| Unknown device joins the network | T1200 | new_device | yes | 105.8 s | 1 |
| Data hidden in DNS lookups | T1071.004 | dns_tunnel | yes | 15.9 s | 1 |
| Malware checking in every 30 s | T1071.001 | new_beacon | yes | 150.5 s | 1 |
| 80 MB uploaded to an unknown server | T1048 | large_upload | yes | 60.9 s | 1 |
| Connection to a known malicious server | T1071 | blocklist | yes | 1.1 s | 1 |
| SYN flood from 3 machines | T1498 | inbound_flood | yes | 30.9 s | 4 |
| (evasion) Slow port scan (1 port / 15 s) | T1046 | port_scan | yes | 180.4 s | 3 |
| (evasion) Slow ARP sweep (1 host / 3 s) | T1018 | lan_sweep | NO |  | 1 |
| (evasion) Beacon with 50% random jitter | T1071.001 | new_beacon | NO |  | 0 |
| (evasion) Low-and-slow DNS tunnel (15 names / 5 min) | T1071.004 | dns_tunnel | NO |  | 0 |
| (evasion) Slow exfiltration (40 MB over 10 min) | T1048 | large_upload | NO |  | 0 |
| (evasion) SYN flood from 500 machines | T1498 | inbound_flood | yes | 15.9 s | 1 |

Caught 9 of 9 attacks (median time to detect 31 s) and 2 of 6 evasion variants.
