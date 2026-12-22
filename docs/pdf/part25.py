"""
Part 25: everyday use: digest, start with Windows, shareable report, drift check, fast capture.
Appends to the v2 PDF.

    python docs/pdf/part25.py         (needs: pip install reportlab pypdf)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from style import BLUE, C, PDF, YELLOW, Doc, append_part  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

d = Doc()
d.part("Part 25: Everyday use",
       "The five ideas that ended Part 24: a digest so you need not open the dashboard, starting with Windows, a "
       "report you can hand to someone else, a check that the models still fit, and a capture that keeps up with "
       "a fast line.")
d.note("Numbers in this part are current: <b>219</b> automated tests (Part 24 said 211).", BLUE)

# ---------------------------------------------------------------- 1
d.h2("1. The digest: one message a day")
d.p("A monitor that only speaks when something is wrong leaves you unsure whether it is running at all. "
    + C("digest.py") + " sums up the last day or week from the files the monitor already keeps: alerts per kind "
    "with the security ones listed (first sentence each), devices first seen in the period, responses (blocks done "
    "or recommended) and the share of 5-minute periods with connection problems, with the likely cause. It starts "
    "with a one-line verdict: <i>'All quiet'</i>, <i>'No security alerts; some connection problems'</i>, or the "
    "number of security alerts to look at.")
d.code("python digest.py                     the last day, printed\n"
       "python digest.py --days 7 --send     the last week, as a pop-up and to your Discord/Slack webhook\n"
       "python digest.py --html digest.html  also as a small web page")
d.p("On my files, for the last 30 days: <i>'11 security alert(s): have a look. Alerts: dns unanswered 7, new "
    "device 6, port scan 5 ... New devices: PPC Broadband Inc. (192.168.1.1) ... Connection: 3 of 17 five-minute "
    "periods had problems.'</i> The port scans and most new devices were my own tests. A half-written last line "
    "in the alert log (the monitor still writing) is skipped; test alerts and responses are not counted as "
    "alerts.")

# ---------------------------------------------------------------- 2
d.h2("2. Start with Windows")
d.p("A monitor you have to remember to start is not running when it matters. " + C("autostart.py install")
    + " arranges two things, and " + C("autostart.py remove") + " undoes both:")
d.bullets([
    "A shortcut in your <b>Startup folder</b> that runs the monitor at logon with " + C("pythonw.exe") + ", the "
    "Python without a console window. Its output goes to " + C("captures\\autostart.log") + ".",
    "A <b>Task Scheduler</b> task that sends the digest every morning (" + C("--digest 08:30") + ", or "
    + C("--weekly") + " for Mondays)."])
d.p("The first version used a Task Scheduler <i>logon</i> task for the monitor too. Tested, Windows answered "
    "<b>'Access is denied'</b>: only administrators may create logon tasks. A daily task is allowed for a normal "
    "user, and the Startup folder needs no rights at all, so that is the default. " + C("--admin") + ", run from an "
    "administrator terminal, uses a logon task with full rights instead; that is only needed for response mode "
    "'auto', which changes the firewall.")
d.p("<b>Tested:</b> the shortcut was created in a test folder and read back (windowless Python, the project folder, "
    "minimised). The logon entry point was run for real: it started the monitor without a window, wrote its log, "
    "and " + C("autostart.py stop") + " (which creates the monitor's stop file) stopped it after the "
    "current check, with no process left behind. Installing it into your own Startup folder is left to you: it is "
    "a lasting change to your PC.")

# ---------------------------------------------------------------- 3
d.h2("3. A report you can hand over")
d.p("The dashboard is for you. Your internet provider, an employer's IT team or the police need something they "
    "can open without installing anything. " + C("share.py capture.csv") + " (or the button on the dashboard's "
    "Overview) writes <b>one self-contained web page</b>: summary, a traffic chart, problems and alerts (security "
    "first), connection quality, programs, remote hosts, uploads, encrypted DNS and VPNs, unusual connections, "
    "devices, check-ins and TLS fingerprints. It is built from the same read-only lookups as Ask (Part 23), so it "
    "says nothing the tool cannot back up.")
d.bullets([
    "<b>Integrity:</b> the page includes the capture file's <b>SHA-256</b>, a fingerprint of the file's exact "
    "bytes. Anyone holding the capture can recompute it (" + C("certutil -hashfile cap.csv SHA256") + ") and see "
    "that the report belongs to that unchanged file.",
    "<b>Privacy:</b> " + C("--mask") + " (on by default in the dashboard) hides private addresses and MAC "
    "addresses. A test checks that none are left.",
    "<b>Self-contained:</b> the chart is embedded in the page and nothing is loaded from the internet (a test "
    "checks for links). Print to PDF from the browser if a PDF is wanted."])
d.image(os.path.join(ROOT, "docs", "share_report.png"), 4.5, 5.47)
d.p("The top of a real report (a 26-minute capture, addresses masked). The traffic peaks near the end were a "
    "large download.")

# ---------------------------------------------------------------- 4
d.h2("4. Do the models still fit?")
d.p("Traffic changes: new programs are installed, apps change how they talk, you move to a new router or provider. "
    "A model that fitted last month can quietly stop fitting, and nothing tells you. " + C("drift.py") + " checks "
    "each capture against both models:")
d.table([["Model", "What is measured", "Out of date when"],
         ["Learned normal (Part 24)", "Connections marked unusual; connections from programs it never saw",
          "Over 10% unusual or over 20% from new programs in the latest captures"],
         ["Trained classifier (Parts 6, 21)", "Connections with several features outside the range of its "
          "training data (the trust layer's test, Part 8)",
          "Three times more often than CIC-IDS2017's own benign traffic (2.4%)"]], [1.8, 2.8, 2.4])
d.p("Connections the rules flag are left out first. The first run did not do that and showed 82-97% 'unusual' for "
    "three captures: they were my own port-scan demos, which are attacks, not drift. Now, on my captures:")
d.code("Learned normal: still fits (2.0% unusual, 3% from new programs).\n"
       "Trained classifier: fits (3.3% unlike its training data; CIC's own benign traffic 2.4%).")
d.note("Most of these captures were also what the normal model learned from, so its low number is expected. The "
       "honest test is the newest capture, made after learning: 5.7% unusual, 9% from new programs. That is still "
       "within the limits, but it shows the direction. Run drift.py now and then; when it says 'out of date', "
       "learn again.", YELLOW)

# ---------------------------------------------------------------- 5
d.h2("5. A capture that keeps up with a fast line")
d.p("Part 24 found that the analyzer drops most packets on a fast transfer: it handles each packet in Python as "
    "it arrives. " + C("fastcap.py") + " splits the two jobs. <b>dumpcap</b>, the capture engine of Wireshark, "
    "written in C, writes every packet to a file at full speed. Meanwhile this program records, twice a second, "
    "which program owns each local port, and keeps that record after the connection closes. Afterwards the same "
    "analyzer reads the file at its own pace and writes the usual CSV, with program names, so every other part "
    "of the project works on it unchanged.")
d.p("<b>Tested</b> with the same 60 MB upload as Part 24, at about 100 Mbit/s:")
d.table([["Capture", "curl's packets caught", "Dropped", "Upload counted from the packets"],
         ["analyzer.py (Scapy, live)", "7,080", "most", "9.2 MB"],
         ["fastcap.py (dumpcap, then analysed)", "46,089", "0 of 51,679", "60.1 MB"]], [2.4, 1.6, 1.2, 1.8])
d.p("dumpcap reported <i>'received/dropped 51679/0 (100.0%)'</i>, and program names were found for 100% of this "
    "PC's packets. The price is time: the analysis happens after the capture, so fastcap is for tests, speed "
    "checks and evidence of a specific problem, while the live monitor stays the everyday tool. The sequence-number "
    "count from Part 24 remains useful for the live monitor, which still misses packets on fast transfers.")

# ---------------------------------------------------------------- 6
d.h2("6. Everywhere else")
d.bullets([
    "<b>One command:</b> " + C("netanalyzer digest | share | drift | fastcap | autostart") + ", listed in "
    + C("netanalyzer help") + ".",
    "<b>Dashboard:</b> the Overview has the shareable-report button (for saved captures), with 'hide private "
    "addresses' ticked by default.",
    "<b>Files:</b> check_setup.py, pyproject.toml and .gitignore (" + C("*.pcapng") + ", reports and digests: "
    "they describe your own network) were updated. The monitor's stop message no longer claims the stop came from "
    "the dashboard.",
    "<b>Tests:</b> 8 new ones, 219 in all: the digest's period and half-written lines, the Startup-folder and "
    "Task Scheduler commands (including quotes in paths), the report's masking, hash and lack of outside links, "
    "drift verdicts, and a saved .pcap turned into the usual CSV with recorded program names."])

d.h2("What could come next")
d.bullets([
    "<b>Live fast capture:</b> let the monitor read dumpcap's output while it is being written, so live alerts "
    "also see every packet on a fast line.",
    "<b>A tray icon</b> showing whether the monitor runs, with Pause and Open dashboard.",
    "<b>Calibrated probabilities</b> for the trained classifier, so '90% sure' means right nine times in ten.",
    "<b>Router logs:</b> many home routers can send their logs (syslog); adding them would show what happens on "
    "the other devices of the network, which this PC cannot see."])

d.h2("Summary")
d.bullets([
    "A daily or weekly digest says 'all quiet' or what to look at, without opening the dashboard.",
    "The monitor can start with Windows without admin rights; the test that found 'Access is denied' chose the "
    "design.",
    "A one-page report with a SHA-256 of the capture and masked addresses can be handed to a provider, IT team or "
    "the police.",
    "A drift check says when to re-learn; it first mistook my attack demos for drift, so flagged traffic is now "
    "left out.",
    "dumpcap plus later analysis caught all 46,089 packets of a 100 Mbit/s upload, where the live capture caught "
    "7,080.",
    "A resume line that is true: <i>'Built operational features for a home network monitor: scheduled digests, "
    "unprivileged autostart, integrity-hashed shareable reports, model-drift monitoring, and a zero-drop capture "
    "path (dumpcap + offline analysis; 46,089 of 46,089 packets at 100 Mbit/s versus 7,080 live).'</i>"])

d.h2("New words")
d.table([["Term", "Meaning"],
         ["Digest", "A periodic summary instead of one message per event"],
         ["dumpcap", "Wireshark's capture engine: writes packets to a file at full speed"],
         ["Drift", "Traffic changing over time so that a model no longer fits it"],
         ["pythonw", "The Python that runs without a console window"],
         ["SHA-256", "A fingerprint of a file's exact bytes; any change gives a different value"],
         ["Startup folder", "Programs in it start when you log on to Windows"],
         ["Task Scheduler", "The Windows service that runs programs at set times or events"]], [1.9, 5.1])

if __name__ == "__main__":
    from pypdf import PdfReader
    first = len(PdfReader(PDF).pages) + 1
    out = d.build(os.path.join(HERE, "part25.pdf"), first)
    n = append_part(out, "Part 25: Everyday use", "New words (Part 25)")
    os.remove(out)
    print(f"Part 25 added from page {first}; the document now has {n} pages")
