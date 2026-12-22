"""
Part 24: blind spots, data theft, your own normal, and connection-quality history. Appends to the v2 PDF.

    python docs/pdf/part24.py         (needs: pip install reportlab pypdf)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from style import BLUE, C, GREEN, PDF, YELLOW, Doc, append_part  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

d = Doc()
d.part("Part 24: Blind spots, data theft, your normal, and quality history",
       "Four additions aimed at real use at home: saying what the tool cannot see, noticing data leaving the PC, "
       "learning what is normal for this PC, and keeping evidence of a bad internet connection.")
d.note("Numbers in this part are current: <b>211</b> automated tests (Part 23 said 188). One idea that Part 23 "
       "listed as not built, a model that learns your own normal traffic, is built here (section 3).", BLUE)

# ---------------------------------------------------------------- 1
d.h2("1. Blind spots: encrypted DNS and VPNs")
d.p("Several checks read DNS names: the DNS-tunnel check (Part 17), the blocklist name check (Part 14) and the "
    "server names in reports. A program that sends its lookups <b>encrypted</b> skips all of them. Browsers do "
    "this for privacy with <b>DNS over HTTPS</b> (DoH: the lookup travels inside a normal-looking HTTPS "
    "connection to a DNS provider), and some malware does it to hide. <b>DNS over TLS</b> and <b>DNS over "
    "QUIC</b> use port 853. A <b>VPN</b> hides everything inside its tunnel. None of this is an attack, but a "
    "security tool should say what it cannot see rather than look clean.")
d.p(C("blindspots.py") + " reports, as information, which programs use them:")
d.table([["Seen as", "How it is recognised"],
         ["DNS over HTTPS", "An HTTPS connection whose server name is a known DNS provider (cloudflare-dns.com, "
          "dns.google, dns.quad9.net, NextDNS, AdGuard ...), or one of their addresses when no name was sent"],
         ["DNS over TLS / QUIC", "A conversation on TCP or UDP port 853"],
         ["WireGuard", "Its handshake on any port: a 148-byte message answered by exactly 92 bytes"],
         ["OpenVPN, IPsec, Tailscale, ZeroTier", "Their standard ports (1194, 500/4500, 41641, 9993)"]], [2.1, 4.9])
d.p("Only real two-way conversations count, data sent and answered. That rule came from the captures: before "
    "writing the check, a search of all of them found port 853 and port 500 only in my own port scan of the router "
    "(a probe answered by a refusal), and WireGuard's port 51820 once, as a random source port.")
d.p("<b>Tested live:</b> during a capture, " + C("curl --doh-url https://cloudflare-dns.com/dns-query") + " and "
    "the same with dns.google. The report said: <i>'Encrypted DNS in use: DNS over HTTPS to cloudflare-dns.com "
    "by curl.exe; DNS over HTTPS to dns.google by curl.exe.'</i> No earlier capture produced a blind-spot line.")

# ---------------------------------------------------------------- 2
d.h2("2. Large uploads: noticing data theft")
d.p("Stealing data means uploading it. Ransomware gangs copy files out before encrypting them; spyware sends "
    "documents and screenshots. On the network this looks like one program sending tens or hundreds of megabytes "
    "to one destination while receiving little back. " + C("uploads.py") + " counts, per program and internet "
    "destination, what was sent and what came back.")
d.bullets([
    "<b>Report</b> (any capture): a program that sent 50 MB or more to one destination and got at most a third of "
    "that back is listed (" + C("big_uploads") + ", information: cloud backup and video uploads do this too). A "
    "video call is not listed: it sends and receives about equally.",
    "<b>Live monitor</b>: for the first hour it learns each program's usual most per 5-minute window (kept in "
    + C("uploads.json") + "). After that, an upload above the larger of 50 MB and three times the usual raises "
    + C("large_upload") + " (warning, with a Windows pop-up). An upload that alerted is not learned as the new "
    "usual, so a repeat alerts again; allowlist the destination if it is your backup.",
    "<b>Response</b> (Part 18): recommends an <i>outbound</i> block of the destination and names the program, with "
    "the command to stop it. Never automatic: a blocked backup is a nuisance, not a defence."])
d.h2("A real test, and a lesson about fast traffic")
d.p("A 60 MB file was uploaded to Cloudflare's speed-test endpoint (made for exactly this) while capturing. It took "
    "under 5 seconds, about 100 Mbit/s. The first result said curl.exe had sent <b>9.2 MB</b>. The cause: the "
    "capture had caught only <b>7,080 of about 45,000 packets</b>. Scapy handles each packet in Python and cannot "
    "keep up with tens of thousands per second, so the rest were dropped before the analyzer saw them.")
d.p("TCP itself has the answer. Every byte sent has a <b>sequence number</b>, so the highest number reached minus "
    "the first, per connection, is the amount sent, whether or not every packet was caught (allowing for the "
    "number wrapping around at 4 GB). With that the same capture measured <b>60.1 MB</b>, and replayed through the "
    "live monitor it raised the alert: <i>'Large upload: curl.exe uploaded 60 MB to speed.cloudflare.com and "
    "received only 0.0 MB back (it had not uploaded this much before).'</i> A test simulates a capture that keeps "
    "only every tenth packet, across the wrap-around point.")
d.note("The dropped packets matter beyond this check: any count of packets or bytes from a fast transfer is lower "
       "than the truth. The quality history (section 4) also avoids depending on single packets where it can.",
       YELLOW)

# ---------------------------------------------------------------- 3
d.h2("3. Learn your normal")
d.p("The trained classifier (Parts 6 and 21) knows the attacks in two public datasets and nothing else. "
    + C("normal.py") + " is the opposite: it knows nothing about attacks and learns what <b>this PC's</b> "
    "connections usually look like. Whatever is unlike that is shown, with the reason. It can notice things no "
    "list or dataset has; the price is that harmless first-times (a new game, a big update) show up too.")
d.p("Three parts decide together:")
d.bullets([
    "<b>An Isolation Forest</b> (scikit-learn) on 13 numbers per connection: duration, packets and bytes each way, "
    "average packet sizes, the gap between packets, the in/out balance, SYN and RST counts, UDP or not, and the "
    "port range. It builds random cuts through the data; a rare connection is isolated in a few cuts, a common "
    "one needs many. The cut-off is the rarest 0.1% of what was learned.",
    "<b>A known program on a port it never used.</b> In my newer normal traffic this was 0.15% of connections; "
    "in my port scan, 89% of the probes.",
    "<b>Far more data sent than ever:</b> e (2.7) times beyond the top of what was learned. None of my newer "
    "normal connections; my 60 MB upload did."])
d.p("Connections that the rules flag (scans, sweeps, floods, tunnels, blocklist hits) are left out of learning, "
    "so a capture with an attack in it does not teach the attack as normal. That mattered at once: three of my "
    "older captures held my own scan demos, and more than 4,400 connections were left out.")
d.p("<b>Stored safely.</b> " + C("normal.npz") + " holds only numbers and text (loaded with pickle switched off, "
    "so it cannot run code, the same rule as the safe model format in Part 22). The forest is rebuilt from the "
    "stored connections with a fixed seed when loaded, in about a second, and gives the same scores (a test "
    "checks).")
d.h2("How well it works, honestly")
d.p("Learning on the oldest 70% of my connections and testing on the newest 30% (time order, as in real use):")
d.table([["Traffic", "Connections", "Marked unusual"],
         ["My newer normal connections (lower is better)", "566", "3.5%"],
         ["My port scan of the router", "1,146", "89.3%"],
         ["My 60 MB test upload", "1", "100%"],
         ["DNS over HTTPS by curl (not an attack)", "7", "0%"],
         ["CIC-IDS2017 benign (another network)", "2,000", "0%"],
         ["CIC-IDS2017 attacks: DoS, DDoS, brute force, web attacks, bot, port scan", "2,000 per family", "0%"],
         ["CIC-IDS2017 Infiltration", "36", "8.3%"]], [4.2, 1.4, 1.4])
d.p("The CIC rows are the honest limit. Taken one connection at a time, a DoS request or a password guess looks "
    "like an ordinary web connection; what makes them attacks is how many there are, which the rules count "
    "(Part 4) and the trained classifier learned. A first version of this evaluation showed 100% on the CIC "
    "attacks; the reason was that CIC flows carry no program name, so the 'new port' rule fired on every one. "
    "Scored fairly, without that rule, it is 0%. The 3.5% of normal connections came mostly from programs "
    "installed after the learning period (Docker, Ollama): a learned normal needs re-learning now and then "
    "(" + C("python normal.py learn") + ").")
d.p("In use, the report lists the most unusual connections with reasons in plain words, for example:")
d.code("Code.exe -> vscode.download.prss.microsoft.com:443/tcp (2,695 B out, 41,706,934 B in, 11.5 s):\n"
       "    packets in unusually high; bytes in unusually high          (a 41 MB update)\n"
       "svchost.exe -> 224.0.0.252:5355/udp: svchost.exe never used UDP port 5355 before")

# ---------------------------------------------------------------- 4
d.h2("4. Connection-quality history: evidence for your provider")
d.p("'The internet is bad in the evenings' is easy for a provider to dismiss. 'On 14 of the last 30 evenings, "
    "8-15% of connections to every server got no answer while DNS and this PC were fine' is not. " + C("quality.py")
    + " keeps that evidence: every 5 minutes the live monitor stores one row in a small SQLite database, "
    + C("quality.db") + ".")
d.table([["Column", "Meaning"],
         ["handshake_ms, handshake_p95", "How long internet servers took to answer a new connection (median, "
          "and the slowest 5%)"],
         ["handshake_fail_pct, failed_servers", "Connections that got no answer at all, and how many different "
          "servers that was"],
         ["dns_ms, dns_fail_pct", "DNS lookup time and unanswered lookups"],
         ["retrans_pct", "TCP data sent again because it was lost (Part 15)"],
         ["down_mbps, up_mbps", "Traffic seen (what was used, not a speed test)"],
         ["ping_ms, ping_loss_pct", "Only when pings were captured"]], [2.4, 4.6])
d.p(C("python quality.py backfill") + " adds older captures in 5-minute periods. " + C("python quality.py report "
    "--days 30 --png quality.png") + " prints an hourly table, each bad period with a likely cause, and a summary "
    "to send to the provider. A period is bad when more than 5% of connections or DNS lookups went unanswered, "
    "the slowest 5% took over 600 ms, or more than 3% of data was resent. The likely causes: the DNS server "
    "(connections were fine), one or two servers not answering (the service, not your line), heavy use of the "
    "line at the time, or the line or provider itself.")
d.h2("Checking the verdicts against the packets")
d.p("Backfilling my captures gave 17 periods and three bad ones. Two were first blamed on the line. Looking at "
    "the packets: one was <b>11 retries to a single unresponsive server</b> used by VS Code, the other the "
    "provider's <b>DNS server</b> not answering lookups over TCP. Neither is the line. The cause now depends on "
    "how many different servers failed (one or two: the service). A second fix: a connection counts as "
    "unanswered only if <i>nothing</i> came back, because at high speed the capture can miss the server's reply "
    "to the opening packet while catching the data after it. The third period, 8 failures across 7 different "
    "servers within 5 quiet minutes, stays 'line or provider', a plausible short outage.")
d.image(os.path.join(ROOT, "docs", "quality.png"), 6.6, 4.2)
d.p("The chart has dots, not lines, between days: my captures are short and days apart, and a line across a gap "
    "would suggest measurements that do not exist. With the monitor running all day the dots join into lines. "
    "The dashboard shows the same history under <b>Latency &amp; DNS</b>.")

# ---------------------------------------------------------------- 5
d.h2("5. Everywhere else")
d.bullets([
    "<b>Ask your capture</b> (Part 23) has three new lookups: <i>'anything unusual?'</i> (the learned normal), "
    "<i>'is any app using a VPN or DNS over HTTPS?'</i> (blind spots) and <i>'is anyone doing data theft?'</i> "
    "(uploads per program and destination).",
    "<b>Dashboard</b>: the Threat detection tab shows unusual connections, uploads and blind spots; Latency &amp; "
    "DNS shows the quality history.",
    "<b>One command</b>: " + C("netanalyzer normal learn|check|evaluate") + " and " + C("netanalyzer quality "
    "report|backfill") + ". " + C("check_setup.py") + ", monitor.example.toml (" + C("[uploads]") + ", "
    + C("[quality]") + ") and .gitignore (uploads.json, normal.npz, quality.db: they describe your own use) "
    "were updated.",
    "<b>Tests</b>: 23 new ones, 211 in all, including the WireGuard handshake on an odd port, scans not counted "
    "as blind spots, a video call not counted as an upload, safe loading of the learned model, and the live "
    "monitor writing exactly one quality row per 5 minutes."])

d.h2("What would help most next")
d.bullets([
    "<b>A daily or weekly digest</b>: one message (pop-up, Discord or e-mail) summing up new devices, alerts, "
    "uploads and quality, so you need not open the dashboard.",
    "<b>Start with Windows</b>: a tray icon and a scheduled task, so the monitor runs without a terminal open.",
    "<b>A shareable report</b>: one HTML or PDF file for a capture or an incident, for a provider, an employer's IT "
    "team or a police report.",
    "<b>A faster capture</b> for fast lines: section 2 showed Scapy dropping most packets at 100 Mbit/s. Reading "
    "packets through tshark or a compiled helper would keep up.",
    "<b>A drift check</b> that tells you when the learned normal or the trained model no longer fits your traffic "
    "and should be learned again."])

d.h2("Summary")
d.bullets([
    "The tool now names its blind spots: encrypted DNS and VPNs, by program. Checked live with curl's DoH.",
    "A data-theft check counts uploads per program from TCP sequence numbers, which survive dropped packets: a 60 MB "
    "test upload measured 60.1 MB although the capture caught one packet in six.",
    "A model of this PC's own normal catches first-times: 89% of a port scan, the 60 MB upload, at 3.5% of normal "
    "connections. It does not catch the CIC attacks one connection at a time, and this part says so.",
    "A quality history keeps 5-minute evidence for your provider, and its causes were corrected after checking "
    "them against the real packets.",
    "A resume line that is true: <i>'Added data-exfiltration detection robust to capture loss (TCP sequence "
    "accounting; 60.1 MB measured for a 60 MB upload with 84% of packets dropped), a per-host anomaly model with "
    "a time-split evaluation, and an SQLite connection-quality history with cause attribution.'</i>"])

d.h2("New words")
d.table([["Term", "Meaning"],
         ["DoH / DoT / DoQ", "DNS over HTTPS / TLS / QUIC: DNS lookups sent encrypted"],
         ["Exfiltration", "Copying data out of a computer or network without permission"],
         ["Isolation Forest", "An anomaly model that isolates rare points with random cuts; rare points need few"],
         ["Concept drift", "Traffic changing over time (new programs), so a learned normal goes out of date"],
         ["Sequence number", "TCP's count of bytes sent on a connection; gaps and totals can be read from it"],
         ["SQLite", "A small database kept in one file, built into Python"],
         ["Time-split evaluation", "Learning on older data and testing on newer, as happens in real use"],
         ["WireGuard", "A modern VPN; its handshake has fixed sizes (148 and 92 bytes)"]], [1.9, 5.1])

if __name__ == "__main__":
    from pypdf import PdfReader
    first = len(PdfReader(PDF).pages) + 1
    out = d.build(os.path.join(HERE, "part24.pdf"), first)
    n = append_part(out, "Part 24: Blind spots, data theft, your normal, and quality history", "New words (Part 24)")
    os.remove(out)
    print(f"Part 24 added from page {first}; the document now has {n} pages")
