"""
Part 26: the detection lab: simulated attacks over real traffic, mapped to MITRE ATT&CK. Appends to the v2 PDF.

    python docs/pdf/part26.py         (needs: pip install reportlab pypdf)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from style import BLUE, C, GREEN, PDF, YELLOW, Doc, append_part  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

d = Doc()
d.part("Part 26: The detection lab",
       "Every earlier part tested one detection at a time. This part asks the question a security team would: "
       "if real attacks happened during a normal evening, which would the monitor catch, how fast, and where are "
       "its limits? It answers with measurements, and the lab found four real problems on the way.")
d.note("Numbers in this part are current: <b>230</b> automated tests (Part 25 said 219).", BLUE)

# ---------------------------------------------------------------- 1
d.h2("1. Why a lab")
d.p("A detection that has never been seen to fire is a hope, not a control. Security teams therefore test their "
    "detections the way programmers test code: they run known attacks on purpose and check that the right alert "
    "comes, quickly and only once. This is called <b>detection engineering</b>; doing it with an attacker's and a "
    "defender's view together is called <b>purple teaming</b> (red attacks, blue defends). Tools like Atomic Red "
    "Team do it on real machines. Doing it on a home network for real is unsafe and hard to repeat, so the lab "
    "does it with recorded traffic.")
d.p("The attacks are described in the language the industry shares: <b>MITRE ATT&amp;CK</b>, a public catalogue of "
    "what attackers do, where each technique has an ID. A port scan is T1046 (Network Service Discovery), ARP "
    "spoofing T1557.002, data hidden in DNS T1071.004. Saying 'the monitor covers T1046 with a median detection time "
    "of 31 s' is how coverage is discussed in a security team.")

# ---------------------------------------------------------------- 2
d.h2("2. How it works")
d.bullets([
    "<b>Real background.</b> A real 19-minute capture of this PC: 162,408 packets of browsing, Discord, updates "
    "and large downloads. Real noise is the hard part: anything can be detected in silence.",
    "<b>Attacks as real packets.</b> Each attack is built packet by packet with Scapy (Part 3's library) and fed "
    "through the analyzer's own parser, exactly as if it had been captured. The rows are indistinguishable from "
    "captured ones, including program names (" + C("svch0st.exe") + " for the thief, " + C("updater.exe") + " for "
    "the beacon). Simulated internet servers use reserved documentation and benchmark address ranges, so no real "
    "address is ever named.",
    "<b>The real engine.</b> Background and attacks are merged in time order and replayed through the live "
    "monitor's engine (Part 12): the same rules, 5-minute window, 30-second checks, learning periods (devices, "
    "check-ins and uploads, 3 minutes here), cooldowns and alert keys as when it runs live.",
    "<b>Measured.</b> For each scenario: caught or not, by which alert, the <b>time to detect</b> (from the first "
    "attack packet to the alert) and how many alerts it caused. The background is first replayed alone to count "
    "false alarms on real traffic.",
    "<b>Evasion variants.</b> Five attacks are repeated the way a careful attacker would do them: slowly, with "
    "random timing, or spread out. They show where each detection stops working."])
d.code("python detectlab.py                     (netanalyzer lab)   about 4 minutes\n"
       "  -> reports/detectlab.md                the table below\n"
       "  -> reports/detectlab.json              every number, for scripts\n"
       "  -> reports/detectlab.png               the chart below\n"
       "  -> reports/attack_navigator_layer.json the coverage, for MITRE's ATT&CK Navigator")

# ---------------------------------------------------------------- 3
d.h2("3. Results")
d.table([["Scenario", "ATT&amp;CK", "Tactic", "Caught", "Time to detect"],
         ["Port scan of this PC (200 ports)", "T1046", "Discovery", "yes", "31 s"],
         ["ARP sweep of the LAN (40 hosts)", "T1018", "Discovery", "yes", "16 s"],
         ["ARP spoofing of the router", "T1557.002", "Credential Access", "yes", "16 s"],
         ["Unknown device joins the network", "T1200", "Initial Access", "yes", "106 s"],
         ["Data hidden in DNS lookups (80 names)", "T1071.004", "Command and Control", "yes", "16 s"],
         ["Malware checking in every 30 s", "T1071.001", "Command and Control", "yes", "150 s"],
         ["80 MB uploaded to an unknown server", "T1048", "Exfiltration", "yes", "61 s"],
         ["Connection to a known malicious server", "T1071", "Command and Control", "yes", "1 s"],
         ["SYN flood from 3 machines", "T1498", "Impact", "yes", "31 s"],
         ["<i>Evasion:</i> slow port scan, 1 port / 15 s", "T1046", "Discovery", "yes", "180 s"],
         ["<i>Evasion:</i> SYN flood from 500 machines", "T1498", "Impact", "yes", "16 s"],
         ["<i>Evasion:</i> slow ARP sweep, 1 host / 3 s", "T1018", "Discovery", "no", "-"],
         ["<i>Evasion:</i> beacon with 50% random jitter", "T1071.001", "Command and Control", "no", "-"],
         ["<i>Evasion:</i> DNS tunnel, 15 names in 5 min", "T1071.004", "Command and Control", "no", "-"],
         ["<i>Evasion:</i> exfiltration, 40 MB over 10 min", "T1048", "Exfiltration", "no", "-"]],
        [2.65, 0.85, 1.45, 0.65, 1.1])
d.p("<b>All 9 attacks were caught, median time to detect 31 seconds, and 2 of 6 evasion variants.</b> The "
    "background alone raised two alerts in 19 minutes, both true: a phone that really joined the Wi-Fi, and a "
    "connection that really got no answer. After the first fix below, no false security alarm.")
d.image(os.path.join(ROOT, "docs", "detectlab.png"), 4.5, 3.77)
d.h2("Reading the times")
d.bullets([
    "<b>About 15-30 s</b> for most: the monitor checks every 30 seconds and waits 5 seconds for late replies, so an "
    "attack is seen at the first check after it becomes visible. The blocklist hit took 1 s because the check "
    "happened to run just then.",
    "<b>106 s for a new device</b> is by design (Part 22): the monitor waits 90 seconds for the device to announce "
    "its name, so the alert can name the device, not just give an address.",
    "<b>150 s for the beacon</b> is the price of certainty: a rhythm needs 6 check-ins (Part 16), which at one per "
    "30 s takes 150 s.",
    "<b>61 s for the 80 MB theft:</b> it ran at 1.3 MB/s and crossed 50 MB after about 40 s."])

# ---------------------------------------------------------------- 4
d.h2("4. What the lab found")
d.p("The first runs did not look like the table above. Each problem was traced in the code, fixed, given a test, "
    "and the lab run again.")
d.table([["Found", "Cause", "Fix"],
         ["<b>False alarm</b> on real traffic: 'New regular check-in: NVIDIA Overlay.exe to 203.0.113.5:53 every "
          "163 s'",
          "A program resolving names on a timer sends them to the DNS server: to the beacon check, a rhythm to one "
          "address",
          "Lookups to the DNS server (ports 53, 853) are not check-ins with it; C2 hidden in DNS is the tunnel "
          "check's job"],
         ["<b>Missed theft</b> of 80 MB",
          "Its first 5-minute window (40 MB, under the 50 MB minimum) was learned as the new program's 'usual'; "
          "80 MB was then under 3x usual",
          "A program first seen after learning can no longer teach itself its normal (a form of what ML calls "
          "<i>poisoning</i>)"],
         ["<b>Muted DDoS</b>, then reported 4.5 min late",
          "Few- and many-sender floods shared one alert key, so the cooldown hid the second; and with two floods in "
          "the window, the first was reported",
          "Separate alerts for 'few' (block them) and 'many' (new public IP); the flood going on now is reported: "
          "16 s"],
         ["<b>Slow scan missed</b> (1 port / 15 s)",
          "The scan rule needs 20 ports within 10 s",
          "12+ ports on one host over at least a minute, 80%+ failing. My normal captures never have even 5"]],
        [1.9, 2.6, 2.5])
d.p("The fourth fix caused a fifth problem, and the lab caught that too. Re-running it, the 500-machine flood raised "
    "<b>501 alerts</b>: each sender hits a dozen random ports, so the new slow-scan rule saw 500 'scans'. Now, while "
    "a flood is going on, its senders belong to the flood alert. One alert again. The lab is a <b>regression "
    "test</b> as much as a measurement: every change to a detection can be re-checked against all fifteen "
    "scenarios in four minutes.")
d.note("One noise source remains, deliberately: in the first seconds of a flood from 3 machines, before 10 seconds "
       "of flooding have passed, each sender has already hit 20+ ports and looks exactly like a port scan. So that "
       "scenario raises 3 scan alerts and then the flood alert. Delaying scan alerts to rule this out would slow "
       "every real scan alert down; I chose fast scan alerts.", YELLOW)

# ---------------------------------------------------------------- 5
d.h2("5. The limits, honestly")
d.p("Four evasion variants still get through. Each has a reason, and closing it has a cost:")
d.bullets([
    "<b>Slow ARP sweep</b> (1 host every 3 s): the sweep rule needs 15 hosts in 10 s. A longer memory per device "
    "would catch it, but Windows itself asks for several neighbours now and then; that needs measuring first.",
    "<b>Beacon with 50% jitter</b>: the check scores how regular the timing is. Strong jitter is exactly how "
    "malware toolkits (Cobalt Strike's 'jitter' setting) hide from such checks. Catching it means looking at "
    "other regularities (same sizes, same destination for hours), at the price of more alerts on chat apps.",
    "<b>DNS tunnel at 15 names in 5 minutes</b>: under the 20-names threshold. A tunnel that slow carries only "
    "about 75 bytes a minute; still enough to send out a password or a key.",
    "<b>40 MB over 10 minutes</b>: never 50 MB in one 5-minute window. A per-day upload total per program would "
    "catch it."])
d.p("These match where commercial network monitors also struggle: 'low and slow' is the classic answer to "
    "threshold-based detection. Knowing them is part of using the tool, and each is a measured starting point for "
    "the next improvement rather than a guess.")

# ---------------------------------------------------------------- 6
d.h2("6. Coverage in the ATT&CK Navigator")
d.p("MITRE's <b>ATT&amp;CK Navigator</b> is a web page that colours the ATT&amp;CK matrix. The lab writes a layer "
    "file for it: green where every variant was caught, amber where the plain attack was caught but an evasion "
    "variant was not, red where nothing was caught. Each cell's comment holds the measured times.")
d.code("https://mitre-attack.github.io/attack-navigator/  ->  Open Existing Layer  ->  Upload from local\n"
       "    reports/attack_navigator_layer.json\n\n"
       "green  T1046 Network Service Discovery    (31 s; slow variant 180 s)\n"
       "green  T1498 Network Denial of Service    (31 s; 500 machines 16 s)\n"
       "green  T1557.002 ARP Cache Poisoning, T1200 Hardware Additions, T1071 known C2 address\n"
       "amber  T1018 Remote System Discovery, T1071.001 Web Protocols, T1071.004 DNS, T1048 Exfiltration")

# ---------------------------------------------------------------- 7
d.h2("7. Tests and files")
d.bullets([
    C("detectlab.py") + ": scenarios, packet generators, the replay, attribution of alerts to scenarios, the "
    "report, the chart and the Navigator layer. " + C("netanalyzer lab") + " runs it.",
    "<b>Tests</b>: 11 new, 230 in all. The lab's own: every scenario has an ATT&amp;CK ID and a generator, the "
    "generated attacks trip the real rules, rows carry program names and simulated-internet scope, flood alerts "
    "are matched by kind, and the Navigator layer scores amber when a variant is missed. And one per fix: DNS "
    "lookups are not beacons, a new program cannot teach itself its normal, a DDoS after a DoS is its own alert, "
    "the flood going on now is reported, a slow scan is found while working ports are not, and a flood does not "
    "also raise a scan alert per sender.",
    "The full lab is not part of the automated tests (it replays minutes of traffic); run it after changing a "
    "detection."])

d.h2("Summary")
d.bullets([
    "A detection lab replays simulated attacks, built as real packets and mapped to MITRE ATT&amp;CK, over 19 "
    "minutes of my real traffic, through the live monitor's own engine.",
    "9 of 9 attacks caught, median 31 seconds; 2 of 6 evasion variants caught; no false security alarm on the "
    "real background.",
    "It found a false alarm, a missed data theft (baseline poisoning), a muted and late DDoS, and missed slow "
    "scans; all fixed with tests. It then caught a regression in one of its own fixes.",
    "Four 'low and slow' evasions remain, each with a reason and a cost to close.",
    "A resume line that is true: <i>'Built a purple-team detection lab that replays ATT&amp;CK-mapped attack "
    "simulations over real captured traffic through the production detection engine, measuring coverage and "
    "time-to-detect (9/9 techniques, median 31 s); it exposed and drove fixes for a false positive, baseline "
    "poisoning in exfiltration detection, alert suppression of a DDoS, and slow-scan evasion.'</i>"])

d.h2("New words")
d.table([["Term", "Meaning"],
         ["ATT&amp;CK Navigator", "MITRE's web page that colours the ATT&amp;CK matrix to show coverage"],
         ["Baseline poisoning", "An attacker making their own activity look normal to a learning detector"],
         ["Detection engineering", "Building detections and testing them against known attacks, like code"],
         ["Evasion", "Doing an attack in a way meant to stay under a detector's thresholds"],
         ["Jitter", "Random variation added to a beacon's timing to hide its rhythm"],
         ["Low and slow", "Attacking slowly enough to stay under rate-based detection"],
         ["MITRE ATT&amp;CK", "A public catalogue of attacker techniques with IDs such as T1046"],
         ["Purple teaming", "Attack (red) and defence (blue) working together to test detections"],
         ["Regression test", "A test that checks a change has not broken something that worked"],
         ["Time to detect", "How long after an attack begins the alert arrives"]], [1.9, 5.1])

if __name__ == "__main__":
    from pypdf import PdfReader
    first = len(PdfReader(PDF).pages) + 1
    out = d.build(os.path.join(HERE, "part26.pdf"), first)
    n = append_part(out, "Part 26: The detection lab", "New words (Part 26)")
    os.remove(out)
    print(f"Part 26 added from page {first}; the document now has {n} pages")
