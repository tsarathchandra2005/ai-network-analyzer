# AI-Powered Network Analyzer

[![tests](https://github.com/tsarathchandra2005/ai-network-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/tsarathchandra2005/ai-network-analyzer/actions/workflows/tests.yml)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A home network monitor for Windows, built from scratch in Python. It captures live traffic, recognises
protocols from the packets themselves, explains why the internet is slow, and watches for attacks: port scans,
ARP spoofing, unknown devices, malware check-ins (beaconing), data hidden in DNS, data theft and floods. It
names the program behind each connection, fingerprints TLS clients (JA4), scores flows with an XGBoost model
trained on two public intrusion datasets, says when that model should not be trusted, and can respond
(firewall blocks that expire, incident reports with Wireshark-ready evidence). A Streamlit dashboard, a live
monitor with Windows pop-ups and Discord/Slack alerts, and plain-English explanations from a local or cloud LLM
tie it together.

> Only capture traffic on networks you own or have permission to monitor, and only scan devices you own.

## Highlights (all measured, see Results)

| | |
|---|---|
| **Detection lab** | 15 simulated attacks mapped to MITRE ATT&CK, replayed over 19 minutes of my real traffic through the live engine: **9 of 9 attacks caught, median 31 s**, 2 of 6 evasion variants; no false security alarm on the real background. The lab found 4 bugs (a false alarm, baseline poisoning in the data-theft check, a muted DDoS, slow-scan evasion), all fixed with tests. |
| **ML on two datasets** | XGBoost on CIC-IDS2017 + CSE-CIC-IDS2018 (6.4 million flows): **99.93% of attacks detected, 0.64% false alarms** on 1.87 million held-out flows; 0 false alarms on my own 1,915 normal flows. Cross-dataset tests (44% / 30%) show why a trust layer is needed. |
| **JA4 TLS fingerprints** | Identical to Wireshark on **34 of 34** live handshakes, after fixing Chrome's two-packet post-quantum ClientHello. |
| **Data theft under packet loss** | A 60 MB upload measured as **60.1 MB** from TCP sequence numbers although the live capture caught one packet in six; `fastcap.py` (dumpcap) catches all 46,089. |
| **Engineering** | 230 automated tests (Windows + Linux CI), safe model format (no pickle), every response reversible, private addresses masked before anything leaves the PC. |

![Detection lab: time to detect per attack](docs/detectlab.png)

**Contents:** [What it does](#what-it-does) · [Quick start](#quick-start-windows) ·
[Live monitoring](#live-monitoring) · [Detection lab](#detection-lab-does-it-actually-catch-attacks) ·
[Results](#results) · [Limitations](#limitations) · [Files](#files) · Full write-up from scratch, with every
mistake and fix: [Network_Analyzer_From_Scratch_v2.pdf](Network_Analyzer_From_Scratch_v2.pdf)

## What it does

| Area | Details |
|---|---|
| **Capture and parsing** | Scapy + Npcap on Windows. Streams every packet to CSV (bounded memory). Uses capture timestamps, all local IPv4/IPv6 addresses, selectable interface. Can also analyze Wireshark `.pcap` files. |
| **Validated protocol detection** | TLS is recognised from a real ClientHello/ServerHello (SNI, TLS version, ALPN), QUIC from a valid long header, HTTP from a parsed request/response line. Port numbers are kept as a separate "hint" column. Also DNS (with NXDOMAIN/SERVFAIL), ICMP, ICMPv6, ARP. |
| **TCP reassembly** | Bounded reassembly of the first 16 KB of each stream, handling out-of-order segments and retransmissions. |
| **Performance measurement** | TCP handshake time, time to first byte, DNS lookup latency, ping round-trip time and loss. |
| **Rule-based diagnosis** | Unanswered SYNs, DNS names no server answers, refused connections, slow servers, ping loss, connection resets, and **port scans** (host-level rule). |
| **Beaconing** | Programs that contact the same destination on a timer (how malware fetches commands), scored like RITA; the live monitor learns your apps' normal heartbeats and alerts only on new ones. |
| **DNS tunnelling** | Many long, random-looking names under one domain (data hidden in DNS lookups), with TXT/NULL record counts; CDNs, video servers and LAN announcements are excluded. |
| **TCP health** | Retransmissions (packet loss), zero window (a slow program, not a slow network), duplicate ACKs, and latency spikes to the same server (bufferbloat), per server and program. |
| **Attack response** | Per alert: block the attacker in Windows Firewall, pin the router's MAC after ARP spoofing, name the program, and write an incident report with the evidence. Recommend-only by default; blocks expire and can be undone. |
| **Programs and blocklists** | Which program on this PC owns each connection (live captures), and alerts when this PC talks to an address on a threat-intelligence blocklist (botnet servers, criminal IP ranges, malware and phishing sites, or your own list). |
| **LAN security** | New devices on your network (remembered between runs), **ARP spoofing** (one IP claimed by two devices) and **LAN sweeps** (one device probing many others), with vendor names from the MAC address. |
| **ML flow classifier** | Flow features extracted from my own captures; XGBoost trained on CIC-IDS2017 + CSE-CIC-IDS2018 (Random Forest compared), evaluated across datasets and on my own traffic, stored in a safe format (no pickle). |
| **Trust layer ("where is it wrong")** | Every alert gets a reliability rating and the reasons to doubt it: fragment, very short, model unsure, unlike the training data, or driven by one suspicious feature (counterfactual: "if this feature were typical, confidence drops by 0.70"). A health panel lists problems on our side, with evidence and a fix or status. |
| **Review loop** | Mark alerts as normal traffic or a real attack; reviews are stored with the flow's features for later retraining. |
| **Live monitor + alerts** | `monitor.py` captures continuously into rotating, size-capped files, re-runs the rules (and optionally the ML model, gated by the trust layer) on the last 5 minutes every 30 s, and alerts by console, Windows notification, a log the dashboard shows, and/or a Discord/Slack webhook. Each problem alerts once per cooldown; an allowlist mutes hosts, domains or rules you have checked. |
| **Data theft, blind spots, your normal** | Large uploads per program (counted from TCP sequence numbers, so dropped packets still count), encrypted DNS and VPNs named as blind spots, and an anomaly model learned from this PC's own traffic. |
| **TLS fingerprints and evidence** | JA4 fingerprints of every TLS client (verified against Wireshark), and a Wireshark-ready `evidence.pcap` in every incident folder. |
| **Everyday use** | Connection-quality history as evidence for your provider, a daily digest, start with Windows, one-page shareable reports (SHA-256 of the capture, addresses masked), a model-drift check, and a zero-drop capture mode for fast lines. |
| **Detection lab** | Simulated attacks mapped to MITRE ATT&CK, replayed over real traffic through the live engine to measure coverage and time to detect; writes an ATT&CK Navigator layer. |
| **Dashboard** | Overview, Latency & DNS, Threat detection (ML), Packet inspector, Findings, Live alerts. Live view by following a CSV that the analyzer or monitor is writing. |
| **AI explanations** | "Explain this finding / capture" using a local Ollama model (a custom model built from `Modelfile`) or the Claude API. Nothing is sent until you click, and you can preview the exact text first. Private LAN addresses are masked; public IPs and server names are not, so with the Claude backend they are sent to Anthropic (use Ollama to keep everything local). |

## How the pieces fit

```
analyzer.py  --(packets.csv)-->  report.py     rules, latency, DNS, ping, port-scan detection
                                 flows.py      packets -> one row per flow (CIC-style features)
                                 train_model.py  train / scan / profile / mismatch / shape  ->  models/*.model.json
                                 detector.py   apply a trained model to flows
                                 trust.py      reliability checks, drivers, health report
                                 feedback.py   your reviews of alerts
                                 dashboard.py  Streamlit UI (uses all of the above)
                                 explain.py    LLM explanations (Ollama or Claude)
monitor.py   capture -> rotating captures/live-*.csv + last 5 min in memory -> report.py rules (+ ML)
             every 30 s -> de-duplicate, allowlist -> console / Windows notification / alerts.jsonl / webhook
```

## Quick start (Windows)

1. Install Python 3.12 and [Wireshark](https://www.wireshark.org/) (it installs Npcap; keep "WinPcap API-compatible mode" ticked).
2. In the project folder:
   ```
   py -3.12 -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   python check_setup.py
   pip install -r requirements-dev.txt     # optional: tests
   python -m pytest
   pip install -e .                         # optional: the single "netanalyzer" command (netanalyzer --help)
   ```
3. Capture (Administrator terminal) and look at the result:
   ```
   python analyzer.py --list-ifaces
   python analyzer.py --iface 3 --timeout 60 --quiet --csv capture1.csv
   python report.py capture1.csv
   streamlit run dashboard.py --server.address localhost
   ```
   Or skip the capture command: in the dashboard, press **Start live monitor** in the sidebar. It captures in
   the background (`monitor.py`, settings from `monitor.toml`), the page follows the newest capture and
   refreshes on its own (reading only the last few minutes of the file so it stays fast), and **Stop live
   monitor** shuts it down cleanly (closing the file and removing any firewall blocks). The monitor runs only
   while you use it: it stops by itself about 3 minutes after the dashboard page is closed, or at once when the
   dashboard itself is stopped, unless "Keep monitoring after this page is closed" is ticked. Pop-up
   notifications are only for security alerts (scans, sweeps, ARP spoofing, blocklist hits, new devices, new
   beacons); everyday failed connections of background apps are logged and shown in the dashboard instead.
4. Optional, train your own model: download the CIC-IDS2017 `MachineLearningCSV.zip`
   ([dataset page](https://www.unb.ca/cic/datasets/ids-2017.html)), unzip it, then
   ```
   python train_model.py cic path\to\MachineLearningCVE --drop flags --tag noflags
   python train_model.py profile path\to\MachineLearningCVE
   python train_model.py scan capture1.csv --benign --model models\flow_classifier_noflags.model.json
   python train_model.py mismatch capture1.csv
   ```
   `--drop flags` leaves out the five TCP flag-count features (see Results, section 2).
5. Optional, local AI explanations: install [Ollama](https://ollama.com), then
   `ollama pull llama3.2` and `ollama create net-analyzer -f Modelfile`.
6. Optional, run continuously with alerts (Administrator terminal):
   ```
   copy monitor.example.toml monitor.toml        # then edit: interface, webhook, allowlist
   python monitor.py --config monitor.toml --test-alert
   python monitor.py --config monitor.toml
   ```
   Replays use the same pipeline and need no Administrator rights: `python monitor.py --csv scan1.csv`
   or `--pcap file.pcap`. Add `--ml` to include high-reliability model alerts.

## Live monitoring

Each analysis looks at the last `window` seconds (default 300) every `interval` seconds (default 30). Choices
made so it can run for days without crying wolf:

- **One alert per problem per cooldown.** Each finding has a stable key (rule plus host or name), so a scan
  seen by ten consecutive analyses alerts once. Replaying `scan1.csv`: 3 analyses, 1 alert. After the cooldown
  a problem alerts again only if it shows up in traffic captured *after* its last alert, so a finished scan
  that is still inside the window is not reported twice.
- **No judging too early.** Requests younger than 5 s (SYN, DNS query, ping) are left out of each analysis,
  so a reply that is still on its way is never reported as missing.
- **ML only when trustworthy.** With `ml = true`, a model alert is raised only for complete flows that the trust
  layer rates high reliability, at confidence 0.90 or more. On my four benign captures and the scan capture
  this produced 0 ML alerts (the model cannot see the scan; the rule alerts instead).
- **Allowlist** of hosts (IPs or CIDR), domains (with subdomains) and rule names. It matches what an alert is
  *about* (the scanning host, the unanswered name), so allowlisting your router does not hide a scan *of* it.
- **Bounded disk and memory.** Files rotate every 60 min or 100 MB and only the newest 24 are kept; the
  in-memory window is capped at 300,000 packets (the summary reports any that were skipped).
- **Safe notifications.** Domain names come from the network, so they are passed to the Windows notification
  as data, never as script text. Discord messages cannot mention anyone, and Slack control sequences are
  escaped. Webhooks receive public IPs and names; private LAN addresses are masked by default.

### Tested live on my network

With the monitor running (checks every 10 s, 2-minute cooldown) I generated each problem on purpose. Every
alert arrived 10 to 20 s after the traffic, and normal traffic in between (about 30 checks, up to 43,000
packets) raised nothing:

| What I did | Alert |
|---|---|
| `Test-NetConnection 192.0.2.1 -Port 80` (a reserved address nobody answers) | `syn_unanswered`, once |
| `ping -n 5 192.0.2.1` | `ping_loss`, once |
| `nslookup google.com 192.0.2.1` | `dns_unanswered` for `google.com`, and for `google.com.bbrouter` (the router's DNS search suffix that nslookup also tries) |
| Port scan of my router (1,024 ports, 32 s) | `port_scan` 15 s after the scan started, while it was still running |
| A second scan inside the cooldown | nothing; one reminder when the cooldown ended, since scanning had continued |
| A third scan after that | `port_scan` again |
| `ping` with `192.0.2.1` in the allowlist | nothing |

Two problems were found only by running it live, and fixed:

- **Two alerts for one scan.** The scanner's connections to the router's open ports ended with resets, which
  also fired the "many resets" rule. Connections explained by a scan are now left out of that rule.
- **"Many resets" was noise on a normal PC.** In my captures 0 to 26% of connections end with a reset, almost
  all sent by my own PC (browsers abort connections they no longer need). The rule now counts only resets from
  the *other* side (a server, or a firewall in between) and needs at least 5 of them and at least 20% of
  connections. On my captures the highest real value was 6 of 98 (6%).

Replaying all my captures with the default settings now gives only real events: `test2`, `normal1` and `http1`
0 alerts; `test3` 1 (the unanswered `example.com` lookups described in the project write-up); `scan1` 1 (the
port scan); the two live sessions, only the tests listed above.

## LAN checks: new devices, ARP spoofing, sweeps

`lan.py` looks at the local network itself. `analyzer.py` records each frame's source hardware (MAC) address,
and the vendor is looked up from the MAC prefix (Wireshark's list, through scapy).

| Check | Fires when | Why it matters |
|---|---|---|
| **New device** (`new_device`, live monitor) | A MAC never seen before appears. The monitor remembers devices in `devices.json`; with no file yet it learns quietly for 10 minutes first. | An unknown device on your Wi-Fi: a neighbour with your password, or a device you forgot about. |
| **ARP conflict** (`arp_conflict`) | One IP is claimed by two or more MACs in the window. | The classic sign of ARP spoofing: a device claims to be the router so others send it their traffic (man-in-the-middle). Also two devices given the same IP. |
| **LAN sweep** (`lan_sweep`) | One device probes 15+ different local addresses (TCP SYN, ping or ARP) within 10 s. | An infected device looking for others to attack, or an inventory tool. Unlike a port scan (many ports, one host) this is many hosts. Its unanswered SYNs are folded into this one alert. |

`python monitor.py --devices` lists the devices the monitor knows; give one a name by editing `devices.json`.
The dashboard has a **LAN devices** tab with vendor, addresses and whether the monitor already knows each one.

**Tested.** A synthetic attack (`tests/test_lan.py`) goes through the real analyzer and monitor: 15 minutes of
normal home traffic, then a new device joins, claims the router's IP, and sweeps 40 addresses. The monitor
raises exactly three alerts (new device, ARP conflict on the router's IP, sweep) and nothing during the learning
period. On all my real captures the LAN rules raise nothing: no ARP conflicts, and no device contacted more than
8 local addresses (the sweep threshold is 15). A 3-minute live run learned the 5 real devices on my network
(router, this PC, and three others including a phone with a randomized address) and found one bug: some
multicast frames arrive with the Wi-Fi LLC/SNAP header (`aa:aa:03:00:00:00`) where the sender's MAC should be,
which would have created a fake "new device". Addresses no sender can have are now ignored.

**Limits.** On Wi-Fi a PC only sees broadcasts from other devices, so a device that stays silent is not seen,
and phones that use a randomized ("private") address can show up as new again when they change it (the alert
says so). Spoofing that never sends ARP to this PC is invisible from here. I did not run a real ARP-spoofing
attack on my network: it would intercept other people's traffic, so the attack is simulated.

## Beaconing: programs checking in on a timer

Malware "checks in" with its command server every N seconds, so a steady rhythm is a classic sign of
infection. `beacon.py` scores every this-PC-to-destination rhythm the way RITA (an open-source beacon hunter)
does, simplified: how tightly the gaps between check-ins cluster (interquartile range / median), whether each
check-in sends the same number of bytes, and whether it keeps going. A check-in is a burst of data this PC
sends (packets closer than 1 s), per program and destination, so downloads (pure ACKs) and long uploads (one
burst) are not mistaken for rhythms. A score of 0.8 or more, over 6+ check-ins and at least a minute, counts.

The hard part is that normal apps beacon too. Calibrating on my own captures found:

| Rhythm | Score | What it is |
|---|---|---|
| claude.exe to two servers, every 1.0 s | 0.94 to 1.00 | the desktop app's 1-byte keep-alives |
| firefox.exe to 35.237.69.59, every 5.0 s | 0.99 | a web page polling: the 5-second upload spikes I had noticed in the live dashboard |
| firefox.exe to push.services.mozilla.com, every 1 s | 0.92 | Firefox push notifications |
| System to 192.0.2.1:137, every 1.5 s | 1.00 | **not a beacon**: six NetBIOS retries over 7.5 s during a test. Rhythms must now last 60 s. |

So the report and dashboard list rhythms for information, and the live monitor **learns your usual ones**
(`beacons.json`, 30 minutes on the first run) and alerts only on a **new** program-to-destination rhythm,
which is what freshly installed malware looks like. Check-in times are kept for an hour across checks, so slow
beacons (every few minutes) are found even though each check looks at only 5 minutes; a test with a
2-minute beacon over 20 minutes confirms it. `beacon_demo.py` imitates a bot harmlessly (fetches Cloudflare's
200-byte trace page every 5 s) for testing. Limits: a beacon that changes IP each time (big CDNs) splits into
weaker ones, and deliberate random jitter lowers the score.

**Tested live.** The monitor learned for 3 minutes, then `beacon_demo.py` started. It was caught 60 s later,
the minimum history a rhythm needs: "New regular check-in: python.exe -> www.cloudflare.com every 5 s (17
check-ins over 2 min, score 0.82)". The same run raised two false alarms, both Discord: its gateway heartbeat
(every 41 s, the interval Discord is known for) needs about 4 minutes to show 6 check-ins, so it was first
recognised after the 3-minute learning period ended. Two fixes: a rhythm whose first check-in happened during
learning is learned, not alerted; and a named program beating on the same port to another server of the same
network block (Discord's servers change when it reconnects) is not new. Replaying the same capture through
the fixed code gives exactly one alert, the demo bot.

A second live run found one more bug, in both learned memories (devices and beacons): a monitor stopped 25 s
into its learning period left a two-device list, and the next run treated it as complete, so every phone in
the house was reported as a new device and the demo bot, run during the real learning period, was learned
quietly. Learning time is now saved and added up across runs. After deleting the half-learned files and a
clean 3-minute learning run, the demo bot raised its `new_beacon` alert and the household's devices did not.

## DNS tunnelling: data hidden in DNS names

DNS is let through almost everywhere, so malware hides data in the names it looks up
(`mzxw6ytboi2dqnzr.evil-example.com`: the random part is the data) and gets commands back in TXT records.
`dnstunnel.py` looks, per base domain, for many different, long (30+ characters), random-looking (entropy 3.5+
bits per character) names; the analyzer now records each query's record type so TXT/NULL lookups are counted.
Calibrated on my captures: the busiest benign domain had 14 different names, and the longest random-looking
ones were 42-character hex names of a video CDN (7 of them) and a 72-character mDNS announcement of a phone on
the LAN. The rule needs 20 long random names (or 60 names of any length) under one domain; local names and big
shared providers (YouTube's googlevideo.com, CDNs, antivirus reputation lookups) are skipped, because an
attacker must own the domain to receive the data. None of my captures triggers it.

**Tested live:** `dns_tunnel_demo.py` encodes a test sentence in base32 into 40 TXT lookups under the reserved
name `tunnel-demo.invalid` (nothing can be delivered). Result: "Possible DNS tunnel to tunnel-demo.invalid: 40
lookups of 40 different names by python.exe, 40 of them long and random-looking; 40 asked for TXT/NULL
records". The run also exposed an old weakness: the slow-DNS rule wrote one line per name, so 29 "slow DNS"
lines buried the tunnel finding. Slow lookups are now one summary line (count and the 3 slowest), and names
under a detected tunnel are left out of it. Windows Firewall cannot block a domain name, so the response is
advice (block it in the router or a DNS filter, find the program; on Windows the DNS service `svchost.exe`
usually hides which program asked).

## TCP health: why is the connection slow?

`tcphealth.py` follows both directions of every TCP connection using the sequence, acknowledgment and window
numbers that `analyzer.py` now records, the way Wireshark's TCP analysis does:

| Signal | Meaning | Finding |
|---|---|---|
| **Retransmission** | data sent again because the first copy was lost | `tcp_retrans` (alert) when 2%+ of 300+ data packets were resent; names the worst servers and programs |
| **Zero window** | "stop sending, my buffer is full" | `zero_window_local` when this PC says it: the program was too slow, which is a computer problem, not a network one |
| **Latency spikes** | the same server answering in 17 ms and later 124 ms | `latency_spikes`: congestion on the path, often an overfull router queue ("bufferbloat") |
| Duplicate ACKs, out of order, keep-alives | supporting detail | shown in the dashboard's TCP health table |

**Tested live, and a false alarm caught.** A 70-second capture showed 3.9% "retransmissions", above the alert
level. Looking at the time between each original and its repeat: 7 to 8 repeats came **0.00 to 0.01 ms**
apart, faster than any server could notice a loss (the round trip was 17 ms or more). They were the Wi-Fi
driver delivering the same frame twice. A repeat now counts as a retransmission only if it comes at least
about one round trip (from that connection's handshake) after the original, as Wireshark does; faster repeats
are counted as duplicate frames. The real rate was 1.0% (and 0.26% in a second run): healthy, no alert.
Another 400-plus repeats were 1-byte keep-alives that `claude.exe` sends every second, already left out.

A deliberately slow reader (a Python download reading 512 bytes every 50 ms with a 4 KB buffer) produced
"This PC told 1 connection to pause 26 times (zero window) in python.exe: the program was not reading
incoming data fast enough", which separates a slow program from a slow network. The same run found a real
latency spike to Cloudflare (17 to 124 ms over Wi-Fi), and a download server (`speedtest.tele2.net`) that never
answers from my network at all.

## Which program, and is the other side known to be malicious?

**Program names** (`procs.py`). While capturing live, a background thread asks Windows which process owns each
TCP/UDP socket (through psutil, about 1.5 ms for 100 sockets, every 0.25 s) and each packet of this PC gets a
`process` column. Alerts name the program ("never answered 4 SYN packets on port 80 (by curl.exe)"), and the
dashboard shows bytes per program. In a 25-second live test **97% of this PC's packets were attributed**,
including `curl.exe` and `python.exe` for test requests, and `lsass.exe` fetching a certificate revocation list
(`GET /51.crl` from Let's Encrypt), which is where Windows' own TLS checks revocation. Short connections that
open and close between two polls can be missed, and saved `.pcap` files carry no process information.

**Blocklists** (`intel.py`). Every remote IP this PC exchanged packets with, every DNS name it looked up, and
every TLS server name is checked against free threat-intelligence lists (only the lists are downloaded;
nothing about you is sent):

| List | What it contains | Entries (Dec 2026) |
|---|---|---|
| Feodo Tracker (abuse.ch) | botnet command-and-control servers | 5 |
| Spamhaus DROP | IP ranges controlled by criminals | 1,758 |
| URLhaus, via the malware-filter mirror | sites spreading malware | 2,317 |
| OpenPhish | phishing sites | 293 |
| `intel/custom.txt` | your own IPs, networks or domains | - |

`python intel.py update` downloads them; the monitor refreshes them daily in the background. URLhaus's own
export needs a key since October 2026, so the project uses the malware-filter mirror of it, which does not.
Phishing pages often sit on shared platforms, so hostnames such as `docs.google.com` are never flagged by the
public lists (a person's own site on a platform, like `x.netlify.app`, still is). Public lists are ignored for
private addresses; your custom list can name any address, including a LAN device.

**Tested.** None of my 8 captures matches any list. A live end-to-end test put `wikipedia.org` on the custom
list, ran the monitor and fetched a Wikipedia page with curl. The alert arrived at the next check:
"This PC contacted en.wikipedia.org by curl.exe, svchost.exe (DNS lookup, encrypted connection (TLS))", which
also shows that Windows' DNS service (`svchost.exe`) did the lookup and curl made the connection.

## Google Safe Browsing (optional)

`safebrowsing.py` asks Google's Safe Browsing API (v5, `hashes:search`) about every name this PC looked up or
opened TLS to, the same list Chrome uses. **No site name is sent to Google**: each name's SHA-256 hashes are
computed locally and only their first 4 bytes are sent; Google returns the full hashes of dangerous sites
sharing those prefixes and the comparison happens on this PC (a test checks that no name ever appears in the
request). Answers, including "nothing known", are cached as long as Google allows; if the API cannot be
reached, names count as unknown and are checked again later. Names already on a local list are not sent at all.

Setup: create a free key (Google Cloud Console, enable "Safe Browsing API", Credentials, API key) and set
`GOOGLE_SAFE_BROWSING_KEY`, or `safebrowsing_key` in `monitor.toml`. Check it works:
`python safebrowsing.py check https://testsafebrowsing.appspot.com/s/phishing.html` (Google's own test page).

## Attack response: identify, contain, keep evidence, undo

`respond.py` turns an alert into a response, run by the monitor (`[response]` in `monitor.toml`) or by hand:

| Alert | Response |
|---|---|
| Port scan, LAN sweep | block the scanning address inbound (Windows Firewall). If the scan came from this PC, nothing is blocked and the program is named instead. |
| Blocklist hit | block the listed address both ways (for a domain, the addresses this PC reached it on) and name the program, with the command to stop it |
| ARP spoofing | pin the router's previously known MAC (static ARP entry, gone after a reboot) and block the impostor's own IP |
| New device | advice: check it in the router, block it there, change the Wi-Fi password |

Every response writes `incidents/<time>-<rule>/report.md` (who, when, the owner and abuse contact of a public
address from the internet registries, what was done) and `packets.csv` with only the traffic between the parties.

**Safety rules**, because alerts can be wrong and a bad block cuts your own connection:

- **Recommend by default.** `mode = "recommend"` prints the exact command; `"auto"` carries out blocks, and only
  in an Administrator terminal. Pinning the router's MAC is never automatic: a wrong pin breaks the internet.
- **Never blocked:** this PC, the router, the DNS servers this PC uses, multicast/broadcast, and the allowlist.
- **Every block expires** (default 60 min), the monitor removes its blocks when it stops, `python respond.py
  undo <id>|all` reverses anything, at most 50 actions are active, and a half-failed action is rolled back.
- Everything is logged in `responses.jsonl`; only firewall rules named `NetAnalyzer-*` are ever touched.

On rotating your IP when attacked: a LAN attacker finds a new LAN address in seconds, and malware on the PC
connects outward, so a new address does not stop either; blocking and stopping the program does. A new public
IP (restarting the router) does help against a flood aimed at your connection, which is not detected yet.

**Tested live.** With the monitor in recommend mode I scanned my router from this PC. The response came 10 s
later: "The scan came from this PC (python.exe): nothing blocked". The first live run found two bugs that the
synthetic tests (an outside attacker) had missed: it listed every program on this PC (Discord, NVIDIA Overlay,
claude.exe) and saved all 3,084 of its packets as evidence. It now names only the programs talking to the
scanned host and keeps only the 2,113 packets between the two. Without Administrator rights, `respond.py block`
refuses and prints the command; the router's address is refused as protected. Real firewall changes are covered
by tests with a fake system and still need one run in an Administrator terminal.

## Device names, floods, safe model files, one command, speed

**Device names.** `analyzer.py` now reads how devices name themselves: DHCP host names when a device joins
(`Galaxy-S23`, vendor `android-dhcp-14`), mDNS host and service names (`Family-iPhone`, "Living Room TV" with
kind *Chromecast*), NetBIOS computer names and SSDP server strings (*Roku*, *Samsung TV*). Until now mDNS
announcements without a question section were recorded as plain UDP and their names lost. A phone that changes
its private MAC but keeps its name is recognised as the same device instead of raising a "new device" alert,
and a new device without a name gets 90 seconds to announce one first. The monitor also asks the LAN once
every 30 minutes "who offers services?" (one standard mDNS query, `ask_names_minutes`), as phones do when you
open a cast dialog. Live, the query first went out of the Hyper-V virtual adapter, where nobody could hear it;
it is now sent through the adapter that reaches the internet. On my network the one phone that answered gave
only a random service code (modern Android hides its name there), so names here come mainly from DHCP when a
device joins: a real limit of passive naming.

**Floods** (`flood.py`). Far more unsolicited traffic (connection requests this PC never asked for, packets to
ports it is not using, ping storms) than normal: on my captures at most 2.8 per second over 10 seconds; the
rule needs 100 per second for 10 seconds. A few senders (DoS) are blocked by the response system; many (DDoS)
cannot be, so the advice is to restart the router for a new public IP, which is where changing your address
does help. A flood that only fills the line before the router shows up as packet loss and latency instead.

**Safe model files.** Models are now saved in XGBoost's own format (`.xgb.ubj`) plus a readable JSON file
(`.model.json`) instead of a pickle, so loading a model cannot run code. Every converted model gives identical
predictions; `python detector.py convert <file.joblib>` converts others. The Random Forest experiment cannot be
converted and stays a pickle.

**One command.** `pip install -e .` installs `netanalyzer` with subcommands for everything (`netanalyzer
dashboard`, `monitor`, `devices`, `report cap.csv`, `respond list`, `intel update`, `train`, `bench`, `test`,
`demo beacon` ...). Trying it found a real bug: reports on captures made before payload sizes were recorded
crashed in the beaconing check; old captures now get estimated payload sizes again.

**Speed** (`python bench.py`, on this PC: 16 cores, Python 3.12):

| | Result |
|---|---|
| Capture: decode with Scapy and analyse every packet | 5,574 packets per second |
| One monitor check (all rules) over 10,000 / 100,000 / 300,000 packets | 0.46 / 3.05 / 8.44 s (checks run every 30 s) |
| Peak memory | 547 MB |

![Benchmark](docs/benchmark.png)

Profiling showed the analyzer's own work cost as much as Scapy's decoding: every `pkt[IP]` walks the packet
again, the same addresses were parsed for every packet, and `len(pkt)` rebuilt the packet. Looking each layer
up once, caching address parsing and using the captured bytes' length made capture 29% faster (4,799 to 6,212
packets per second on the same 20,000 frames) with byte-for-byte identical output. The limit is Python: a fast
download (100 Mbit/s is about 8,500 packets per second) can outrun the capture, so very busy links would need
sampling or a compiled capture tool.

## Evidence packets, TLS fingerprints, and asking questions

**Evidence as .pcap** (`pcapfile.py`). The monitor keeps the most recent raw packets (64 MB by default, about
five minutes of home traffic; `pcap_megabytes`) and every incident folder now also gets `evidence.pcap` with
only the traffic between the parties, which opens in Wireshark. Live test: scanning my router produced an
incident whose evidence.pcap held 729 packets, and Wireshark's conversation list showed exactly one
conversation, this PC and the router. The file is a snapshot at the moment of the alert. `analyzer.py
--save-pcap file.pcap` saves a whole capture too.

**TLS fingerprints: JA4** (`ja4.py`). Every TLS client offers its own mix of cipher suites, extensions and
signature algorithms in the unencrypted ClientHello; JA4 (FoxIO's open method, also built into Wireshark)
turns it into a fingerprint such as `t13d1517h2_8daaf6152771_cb7bf5808d99` (Chrome). Checked against Wireshark
4.6.10 on a live capture: all 34 ClientHellos gave identical fingerprints, and a real curl hello is kept as a
test. The check first matched only 17 of 34: Chrome's ClientHello now carries a post-quantum key share (about
1.9 KB) and spans two packets, and the analyzer stopped reading once it had the server name. It now reads the
whole hello. The dashboard lists each fingerprint with the programs that used it (Chrome, curl.exe,
python.exe ...), and `intel/custom.txt` accepts `ja4:<fingerprint>` lines for known-bad ones. The public JA4
database is no longer freely downloadable, so fingerprints are not named automatically.

**Ask your capture** (`ask.py`, the dashboard's Ask tab, `netanalyzer ask cap.csv "..."`). Plain-English
questions ("which program uploaded the most?", "anything suspicious?", "what did chrome.exe connect to?")
answered by a fixed set of read-only lookups. The built-in mode picks the lookup from the words of the question
and works offline. With an AI backend, the AI only chooses a lookup from the list (checked strictly: an unknown
lookup or argument falls back to the built-in choice) and then words the answer from the lookup's results only;
private addresses are masked and the exact text sent is shown. Results are ordered by importance: security
alerts first, then connection problems, then information.

## Blind spots, data theft, your own normal, and quality history

**Blind spots** (`blindspots.py`). Some traffic cannot be looked into, and the tool now says so instead of
missing it silently: encrypted DNS (DNS over HTTPS to known providers, DNS over TLS/QUIC on port 853) and VPNs
or tunnels (WireGuard, recognised by its 148-byte handshake answered by 92 bytes on any port; OpenVPN, IPsec,
Tailscale, ZeroTier). Only two-way conversations count: on my captures ports 853 and 500 had appeared only in
my own port scan of the router. Live test: `curl --doh-url` to Cloudflare and Google was reported as "DNS over
HTTPS to cloudflare-dns.com by curl.exe" (INFO).

**Large uploads / data theft** (`uploads.py`). Stealing data means uploading it. Per program and internet
destination the tool counts what was sent and what came back. The report shows any program that sent 50 MB or
more and received at most a third of that (`big_uploads`, INFO: backups do this too). The live monitor learns
each program's usual most per 5-minute window for an hour (`uploads.json`), then alerts (`large_upload`, WARN,
pop-up) above max(50 MB, 3x the usual); the response recommends an outbound block and names the program.
Live test: a 60 MB upload to Cloudflare's speed test at about 100 Mbit/s. The capture caught only 7,080 of
about 45,000 packets (Scapy cannot keep up at that speed), so the payload sum said 9 MB; the count now uses
TCP sequence numbers, which include the missed packets, and measured 60.1 MB. Replayed through the monitor it
raised the alert.

**Learn your normal** (`normal.py`, `netanalyzer normal learn|check|evaluate`). An anomaly model of this PC's
own connections: an Isolation Forest on 13 per-connection features, plus two plain rules: a known program on a
port it never used, and a connection sending e (2.7) times more than anything learned. Flows the rules flag
(scans, floods, tunnels, blocklist hits) are left out of learning. Stored in `normal.npz` as numbers and
strings only (no pickle). Evaluation on my captures, learning on the oldest 70% of connections and testing on
the newest 30%:

| Traffic | Connections | Marked unusual |
|---|---:|---:|
| my newer normal connections | 566 | 3.5% |
| my port scan of the router | 1,146 | 89.3% |
| my 60 MB test upload | 1 | 100% |
| CIC-IDS2017 attacks (DoS, brute force, web attacks, bot) | 2,000 per family | 0% (Infiltration 8%) |

The last row is the honest limit: one connection at a time, a DoS or brute-force request looks like an
ordinary web connection; the rules (which count across connections) and the trained classifier cover those.
This model adds the first-times. The report lists the most unusual connections with reasons, e.g. "Code.exe
-> vscode.download.prss.microsoft.com: bytes in unusually high" (a 41 MB update) or "svchost.exe never used
UDP port 5355 before".

**Connection-quality history** (`quality.py`, `netanalyzer quality report`). Every 5 minutes the live monitor
stores one row in `quality.db` (SQLite): time for servers to answer new connections (median and slowest 5%),
connections never answered and how many different servers that was, DNS time and failures, retransmissions,
traffic, and ping when present. `python quality.py backfill` adds older captures. `python quality.py report
--days 30 --png quality.png` prints an hourly table, the bad periods with a likely cause (the DNS server; one
or two servers not answering, which is not your line; heavy use at the time; or the line/provider) and a
summary to send to your provider. The dashboard shows the same under Latency & DNS. On my captures, two of the
"bad" periods first looked like line problems; looking closer, one was 11 retries to a single unresponsive
server and the other the provider's DNS server, so the cause now depends on how many different servers
failed. A SYN-ACK the capture missed no longer counts as a failure when any other reply arrived.

![Connection quality history](docs/quality.png)

## Everyday use: digest, start with Windows, sharing, drift, fast capture

**Digest** (`digest.py`, `netanalyzer digest [--days 7] [--send]`). One short summary of the last day or week
from the monitor's own files: alerts per kind with the security ones listed, devices first seen, responses,
and the share of 5-minute periods with connection problems. `--send` sends it as a pop-up and to your
webhook; `--html` saves it as a page. On my files: *"11 security alert(s): have a look. ... Connection: 3 of 17
five-minute periods had problems."*

**Start with Windows** (`autostart.py install | status | stop | remove`). A shortcut in your Startup folder
starts the monitor at logon with the windowless Python (no console; output in `captures\autostart.log`), and a
Task Scheduler task sends the digest every morning (`--digest 08:30`, or `--weekly`). No admin rights are
needed: Windows refuses logon tasks without them ("Access is denied", tested), which is why the monitor uses the
Startup folder. `--admin` (from an administrator terminal) uses a logon task with full rights instead, for
response mode "auto". `autostart.py stop` stops the monitor cleanly through its stop file (tested: started
windowless, logged, stopped after the current check, no process left).

**Shareable report** (`share.py cap.csv [--mask]`, or the dashboard's Overview button). One self-contained web
page for your provider, an IT team or the police: summary, traffic chart, problems (security first), connection
quality, programs, hosts, uploads, encrypted DNS / VPNs, unusual connections, devices, beacons and TLS
fingerprints, plus the capture file's SHA-256 so anyone can check that the report belongs to an unchanged
capture. `--mask` hides private addresses and MAC addresses. Nothing is loaded from the internet; print to PDF
from the browser.

**Drift check** (`drift.py`). Per capture: how many connections the learned normal finds unusual and how many
come from programs it never saw, and how often connections fall outside the trained classifier's training
range (compared with CIC's own benign traffic, 2.4%). Connections the rules flag are left out (an attack is not
drift). On my captures both still fit (2.0% unusual; 3.3% unlike the training data).

**Fast capture** (`fastcap.py --seconds 60 --csv cap.csv`). Wireshark's capture engine (dumpcap, written in C)
writes every packet to a file while program names are recorded per port; the analyzer then converts the file to
the usual CSV. Same 60 MB upload at about 100 Mbit/s:

| Capture | curl's packets caught | Dropped | Upload counted from packets |
|---|---:|---:|---:|
| analyzer.py (Scapy, live) | 7,080 | most | 9.2 MB |
| fastcap.py (dumpcap, then analysed) | 46,089 | 0 of 51,679 | 60.1 MB |

Program names were found for 100% of packets. The price: analysis happens after the capture, not live.

## Detection lab: does it actually catch attacks?

`detectlab.py` (`netanalyzer lab`) tests the detections the way security teams do (detection engineering /
purple teaming): attacks are built as real packets with Scapy, parsed by the analyzer's own parser, mixed into
a real 19-minute capture of my PC (162,408 packets of browsing, updates and downloads) and replayed through the
live monitor's engine, the same code, learning periods and 30-second checks as live. Each scenario is mapped to
MITRE ATT&CK. Simulated internet servers use reserved documentation ranges, so no real address is named.

| Scenario | ATT&CK | Caught | Time to detect |
|---|---|---|---:|
| Port scan of this PC | T1046 | yes | 31 s |
| ARP sweep of the LAN | T1018 | yes | 16 s |
| ARP spoofing of the router | T1557.002 | yes | 16 s |
| Unknown device joins the network | T1200 | yes | 106 s |
| Data hidden in DNS lookups | T1071.004 | yes | 16 s |
| Malware checking in every 30 s | T1071.001 | yes | 150 s |
| 80 MB uploaded to an unknown server | T1048 | yes | 61 s |
| Connection to a known malicious server | T1071 | yes | 1 s |
| SYN flood from 3 machines | T1498 | yes | 31 s |
| (evasion) slow port scan, 1 port / 15 s | T1046 | yes | 180 s |
| (evasion) SYN flood from 500 machines | T1498 | yes | 16 s |
| (evasion) slow ARP sweep, jittered beacon, low-and-slow DNS tunnel, slow exfiltration | | no | |

9 of 9 attacks caught (median 31 s), 2 of 6 evasion variants. The background alone raised two alerts in 19
minutes, both true (a device that really joined, a connection that really got no answer), and after one fix
(below) no false security alarm. The lab writes `reports/detectlab.md`, `detectlab.json`, a chart and
`reports/attack_navigator_layer.json` for the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).

What the lab found and what was fixed, each with a test:
- **False alarm**: NVIDIA Overlay resolving names every 163 s was reported as a "new check-in" to the DNS server.
  DNS lookups no longer count as check-ins with the resolver (C2 in DNS is the tunnel check's job).
- **Missed data theft**: an 80 MB upload's first 40 MB window was learned as that new program's "usual", so the
  rest stayed under 3x usual. A program first seen after learning can no longer teach itself its normal.
- **Muted DDoS**: a DDoS after a DoS shared the DoS's alert key and was silenced by the 30-minute cooldown, then
  reported 4.5 minutes late because the earlier flood was picked first. Few-sender and many-sender floods are
  separate alerts, and the flood going on now is the one reported (16 s).
- **Slow scans**: one port every 15 s never reached 20 ports in 10 s. 12+ different ports on one host over at
  least a minute, nearly all failing, now count (none of my normal captures has even 5). Re-running the lab then
  showed this change turning a 500-machine flood into **501 alerts** (every sender "scanned"); a flood's senders
  are now part of the flood alert. The lab is a regression test as much as a measurement.

## Results

All numbers below were measured by me. They come from one home network and a small number of captures,
so treat them as evidence, not as general claims.

### 1. Benchmark on CIC-IDS2017

2,830,743 flows were loaded; 2,414,839 remained after dropping infinite values, non-positive durations and
15% duplicates. Stratified 70/30 split; training capped at 60,000 flows per class; the test set (724,452
flows) keeps the natural class balance.

| Model | Features | Attack detection | False alarms on benign test flows | Macro-F1 |
|---|---|---|---|---|
| **XGBoost (used)** | 20 (no flag counts) | 99.94% | 7,122 (1.19%) | 0.795 |
| Random Forest | 20 | 99.91% | 12,237 (2.05%) | 0.765 |
| XGBoost | 25 (with flag counts) | 99.96% | 7,068 (1.18%) | 0.795 |
| Random Forest, also without `Destination Port` | 24 | 99.74% | 25,367 (4.25%) | 0.698 |

- DDoS, DoS, PortScan and BruteForce are learned well (F1 0.97 to 0.999). **Bot (precision 0.12) and WebAttack
  (0.31) are poor**: 75% of the used model's false alarms are benign flows labelled Bot or WebAttack.
- Requiring a minimum confidence trades detection for fewer false alarms. For the used model: 0.90 gives
  99.54% detection with 0.69% false alarms; 0.95 gives 99.35% with 0.58%.
- The split is random, so these scores are optimistic. CIC-IDS2017 also has known labelling problems.

### 1b. More data: CIC-IDS2017 + CSE-CIC-IDS2018 (+ my own traffic)

`train_multi.py` adds CSE-CIC-IDS2018 (same institute and flow tool, a second and bigger lab network; 6.9 GB,
public on Amazon S3; its short column names are mapped to the same 20 features). After cleaning: 2.4 million
2017 flows and 4.0 million 2018 flows (a quarter of 2018's 13 million benign flows kept; all attacks kept).
It brings 74 times more bot traffic (144,000 flows), 10 times more brute force and 6 times more DDoS.

**Cross-dataset test first** (trained on one network, tested on the other): trained on 2017 it caught only
44% of 2018's attacks (DoS 15%); trained on 2018 it caught 30% of 2017's. A 99.9% benchmark score says little
about a new network, which is the strongest argument for more varied data and for the trust layer.

**A label problem found on the way.** The first combined model flagged 38% of 2018's normal flows and 263 of
my 1,915 normal flows, almost all as "Other": 2018's "Infiltration" label, which published reviews describe as
mostly wrong (ordinary-looking traffic). Its precision was 0.106. Training without that class fixed it.

| Same 1.87 million held-out test flows (both datasets) | Previous model (2017 only) | **New model** |
|---|---|---|
| Attacks detected | 59.25% | **99.93%** |
| False alarms on normal flows | 2.06% | **0.64%** |
| Macro-F1 | 0.596 | **0.890** |
| 2017 test only: detection / false alarms | 99.96% / 1.18% | 99.90% / 0.97% |
| 2018 test only: detection | 44.95% | **99.95%** |
| My own normal traffic, 1,915 fully observed flows | 1 flagged | **0 flagged** |

Bot precision went from 0.12 to 0.965; WebAttack is still weak (precision 0.23, only 876 test flows in both
datasets together). The model was also trained with my own normal flows (the "adapt" step, weighted 20x); it
made no measurable difference on held-out captures (0 false alarms with or without), so the gain comes from the
second dataset. The previous model is kept as `models/flow_classifier_before_v2.model.json` to roll back. The port
scan of my router is still invisible to the model (all 1,024 probes benign): a scan is a pattern across flows,
which the host-level rule catches.

### 2. The model's own warnings led to a real bug in my feature extractor

My first model flagged 19 of 314 fully observed flows from four benign captures of my own traffic
(18 were the same plain-HTTP request to `info.cern.ch` repeated). I first blamed a "port 80 shortcut". That was
wrong. The dashboard's trust layer had already pointed elsewhere: the top driver of that alert was
`FIN Flag Count = 2`, and 56% to 66% of my flows had several features outside the CIC training range.

The `mismatch` command compared my flows with the training data and found the cause:

| Flag count | Values in CIC-IDS2017 | Values in my flows |
|---|---|---|
| FIN | 0 (97%) or 1 (3%) | 2 (63%) |
| SYN | 0 (95%) or 1 (5%) | 2 (66%) |
| PSH | 0 or 1 | typically 8 |
| ACK | 0 or 1 | typically 19 to 20 |

CIC stores these as 0/1 indicators; my extractor counted every packet. I cannot reliably reproduce what the
CIC columns mean (for example RST is almost always 0 even in flows with resets), so I **dropped the five
features and retrained**. The benchmark did not change (table above), and on my own traffic:

| Model | Flagged among fully observed benign flows |
|---|---|
| XGBoost, 25 features | 19 of 314 (6.1%) |
| Random Forest without `Destination Port` | 1 of 314 (0.3%), but 3.6x more false alarms on the benchmark |
| **XGBoost, 20 features (used)** | **0 of 314** |

Zero of 314 is encouraging but not proof of zero: the 95% upper bound on the false-alarm rate is about 1%
("rule of three"), and the HTTP flows are only two distinct request shapes repeated. The model still contains
`Destination Port`, so the port was never the cause, and removing it only changed the model's behaviour
without fixing the problem.

Two more bugs in my first extractor were also found only by testing on real captures:

- **Reversed direction.** When a capture starts mid-connection, guessing the client from the first packet
  mirrored 23% to 39% of flows (41 of 130, 47 of 122, 40 of 175). Fixed by treating the well-known-port
  side as the server when no handshake was seen.
- **Capture-boundary fragments.** Flows cut off at the start or end of a capture (no SYN, no close, often
  zero payload) get flagged: 3 of 446 scorable flows are still flagged by the final model, all fragments.
  Flows are now marked `complete` only if seen from SYN to close, and fragments are excluded from the fair
  comparison (and by default in the dashboard).

### 3. A real port scan

I scanned my own router (1,024 ports; ports 21, 80 and 443 open; the router silently dropped the other 1,021
probes) while recording.

- **The ML model does not detect it.** Of the 1,024 scan flows, 1,023 were called benign and one BruteForce;
  the average PortScan probability was 0.000. Earlier models behaved the same.
- **Why:** 98.4% of CIC-IDS2017's PortScan flows are exactly one packet each way with a median duration of
  50 microseconds, and only 0.1% went unanswered. Flows shaped like my silent probes (2 packets forward,
  none back, about 1 s) are 97.5% benign in CIC-IDS2017 and none are PortScan. A per-flow classifier cannot
  see a scan, which is a pattern across many flows.
- **Fix:** a host-level rule that alerts when one client contacts 20 or more different ports on one host
  within 10 seconds. It reported the scan correctly (1,024 ports over 30 s, answered ports 21, 80, 443),
  stayed silent on all four benign captures, and ignored a slow trickle of ports and many connections to a
  few ports. The dashboard also reports the gap itself: "the model flagged only 0 of those 1024 flows".

## Limitations

- Own-traffic evidence comes from one home network and a handful of short captures, mostly benign. The only
  real attack tested is one port scan.
- My feature extractor approximates CICFlowMeter. The flag counts proved incompatible and are excluded; the
  remaining 20 features agree with CIC far better (at most 3.5% of my flows fall outside the training range
  for any feature), but small differences may remain. Flows with fewer than 2 packets or zero duration cannot
  be scored. The "unlike the training data" check is calibrated so that only about 1.4% of known-benign
  CIC flows trigger it.
- Encrypted DNS and VPNs hide what is inside them; the tool reports that they are in use (blind spots) but
  cannot see through them. Above a few thousand packets a second the live capture misses packets (fastcap.py does not, but analyses afterwards); uploads and
  quality use TCP sequence numbers where they can, other counts are lower than the truth.
- HTTPS payloads are encrypted, and QUIC hides the server name, so only metadata is available.
  Reassembly only goes deep enough to identify the protocol; IP fragmentation is not handled.
- The detection rule thresholds (20 ports in 10 s) were chosen by me and tuned on little data.
- LLM explanations can be wrong. The local model is a **customised** Llama 3.2 (instructions in `Modelfile`),
  not a model I trained.
- Models load from XGBoost's own format by default; older `.joblib` files are pickles: only load ones you created yourself.

## Ideas for next steps

- Retrain with my own confirmed-benign flows (from the review loop), with a regression check that refuses a
  model that gets worse on the benchmark or on held-out captures.
- Feed host-level features (distinct ports and hosts contacted per source in a time window) to the classifier.
- Evaluate with a time-based split, on the corrected CIC-IDS2017 release, and on traffic from other networks.
- Calibrate probabilities and choose the confidence cut-off from measured trade-offs.
- Fine-tune a small LLM (LoRA) on diagnosis explanations instead of only customising one.

## Files

`analyzer.py` capture, `lan.py` LAN devices / ARP spoofing / sweeps, `procs.py` program names, `intel.py` blocklists, `tcphealth.py` TCP health, `beacon.py` beaconing, `dnstunnel.py` DNS tunnelling, `safebrowsing.py` Google Safe Browsing, `respond.py` attack response, `flood.py` floods, `cli.py` + `pyproject.toml` the netanalyzer command, `bench.py` speed, `pcapfile.py` evidence packets, `ja4.py` TLS fingerprints, `ask.py` questions, `blindspots.py` encrypted DNS and VPNs, `uploads.py` large uploads, `normal.py` learned normal, `quality.py` quality history, `digest.py` digest, `autostart.py` start with Windows, `share.py` shareable report, `drift.py` drift check, `fastcap.py` fast capture, `detectlab.py` detection lab, `monitor.py` live monitoring and alerts (`monitor.example.toml` settings), `report.py` analysis, `flows.py` features, `train_model.py` training/scanning,
`detector.py` scoring, `trust.py` reliability checks, `feedback.py` alert reviews, `dashboard.py` UI, `explain.py` AI explanations, `portscan_demo.py` test scanner
(private addresses only), `check_setup.py` setup checker, `make_test_pcap.py` synthetic test packets,
`Modelfile` custom local model.

## Data and credit

The CIC-IDS2017 data is not included. Dataset: Sharafaldin, Lashkari and Ghorbani, "Toward Generating a New
Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018. Labelling problems in it
are described by Engelen, Rimmer and Joosen (2021).

## License

MIT, see [LICENSE](LICENSE).
