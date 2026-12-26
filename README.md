# AI-Powered Network Analyzer

[![tests](https://github.com/tsarathchandra2005/ai-network-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/tsarathchandra2005/ai-network-analyzer/actions/workflows/tests.yml)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A network monitor for Windows, written in Python. It watches your PC's traffic, tells you why the connection is
slow, and warns you about attacks such as port scans, ARP spoofing, malware check-ins and data theft. Alerts
are in plain English and name the program behind the connection.

## Results

| Test | Result |
|---|---|
| 9 simulated attacks, replayed over 19 minutes of my real traffic | **9 of 9 caught**, median 31 s to the alert |
| 6 harder versions, done slowly or spread out to avoid detection | 2 of 6 caught |
| ML model on 1.87 million held-out flows from two public datasets | 99.93% of attacks caught, 0.64% false alarms |
| ML model trained on one dataset, tested on the other | only 30% to 44% of attacks caught |
| TLS fingerprints (JA4) compared with Wireshark | 34 of 34 identical |

A model that scores 99.9% on familiar data can still fail on a new network. So live alerts come from rules and
learned baselines, the ML model is optional, and each of its results carries a reliability rating with reasons.

Time from the start of each simulated attack to its alert (codes are
[MITRE ATT&CK](https://attack.mitre.org/) technique IDs):

<img src="docs/detectlab.png" width="620" alt="Seconds from the start of each simulated attack to the alert">

## What it does

- **Explains a slow connection:** DNS delays, packet loss, slow servers, or a program that is not keeping up.
- **Detects attacks:** port scans, ARP spoofing, unknown devices, malware check-ins, data hidden in DNS, unusual
  uploads, floods, and contact with known malicious sites.
- **Scores connections with ML:** an XGBoost model trained on CIC-IDS2017 and CSE-CIC-IDS2018.
- **Responds with care:** recommends a firewall block by default. Blocks expire and can be undone, and the
  evidence is saved for Wireshark.
- **Keeps you informed:** a dashboard, Windows, Discord or Slack alerts, a daily digest, and optional AI
  explanations.

## How it works

```mermaid
flowchart LR
    A["Capture<br/>Npcap + Scapy"] --> B["Decode<br/>protocol, program"]
    B --> C["Detect<br/>rules, baselines, ML"]
    C --> D["Filter<br/>repeats, allowlist"]
    D --> E["Act<br/>alert, report, block"]
```

The live monitor checks the last 5 minutes of traffic every 30 seconds.

## Quick start

You need Windows, Python 3.12 and [Wireshark](https://www.wireshark.org/) (it installs the Npcap capture driver).
In a terminal opened as Administrator:

```
git clone https://github.com/tsarathchandra2005/ai-network-analyzer.git
cd ai-network-analyzer
py -3.12 -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python check_setup.py
streamlit run dashboard.py --server.address localhost
```

Then press **Start live monitor** in the sidebar.

> Only capture traffic on networks you own or have permission to monitor.

## Limitations

- Tested on one home network, and the attacks in the table are simulated.
- Slow, patient attacks can still get through.
- On Wi-Fi it sees this PC's traffic and network broadcasts, not other devices' private traffic.
- Very fast transfers outrun the live capture. `fastcap.py` records them in full and analyses them afterwards.

## Read more

- [How each check works and how it was tested](docs/DETAILS.md)
- [The detection lab, and the bugs it found](docs/DETAILS.md#detection-lab-does-it-actually-catch-attacks)
- [Machine learning results in full](docs/DETAILS.md#results)
- [What each file does](docs/DETAILS.md#files)

The datasets are not included; see [data and credit](docs/DETAILS.md#data-and-credit). Licensed under
[MIT](LICENSE).
