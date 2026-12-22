"""
Part 23: evidence packets, TLS fingerprints (JA4), and asking questions. Appends to the v2 PDF.

    python docs/pdf/part23.py         (needs: pip install reportlab pypdf)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from style import BLUE, C, GREEN, PDF, YELLOW, Doc, append_part  # noqa: E402

d = Doc()
d.part("Part 23: Evidence, fingerprints, and questions", "The last three ideas from the list: the real packets "
       "behind every incident, a fingerprint of the program behind every encrypted connection, and plain-English "
       "questions about a capture.")
d.note("Numbers in this part are current: <b>188</b> automated tests (Part 22 said 172).", BLUE)

d.h2("1. The packets themselves, as evidence")
d.p("Incident reports (Part 18) kept the packets as rows of a CSV file: a description of each packet. An "
    "investigator wants the packets themselves, to open in Wireshark. The monitor now keeps the most recent raw "
    "packets in memory, at most 64 MB (about five minutes of home traffic; " + C("pcap_megabytes") + " in "
    "monitor.toml), and every incident folder also gets " + C("evidence.pcap") + " with only the traffic "
    "between the parties. The .pcap format is simple (a small header, then each packet with its time), so it is "
    "written directly, without another library. " + C("analyzer.py --save-pcap file.pcap") + " saves a whole "
    "capture too.")
d.p("<b>Tested live:</b> with the monitor running, a port scan of your router produced an incident whose "
    "evidence.pcap held <b>729 packets</b>. Wireshark's own tools opened it, and its conversation list showed "
    "exactly one conversation: this PC and the router. The file is a snapshot taken when the alert fired (10 "
    "seconds into the 32-second scan), not the whole attack.")

d.h2("2. TLS fingerprints: JA4")
d.p("Encryption hides what is said, not who is speaking. The very first message of every encrypted (TLS) "
    "connection, the ClientHello, is sent in the clear and lists the cipher suites, extensions and signature "
    "algorithms the program offers. Chrome, Firefox, curl, Python and every malware toolkit each offer their own "
    "mix. <b>JA4</b>, an open method from FoxIO that Wireshark also computes, turns that mix into a short "
    "fingerprint:")
d.code("t13d1517h2_8daaf6152771_cb7bf5808d99      Chrome on your PC\n"
       "|||  | | |  |            +- the extensions and signature algorithms (hashed)\n"
       "|||  | | |  +-------------- the cipher suites (hashed)\n"
       "|||  | | +----------------- first protocol offered: h2 (HTTP/2)\n"
       "|||  | +------------------- 17 extensions;  15 cipher suites before it\n"
       "||+------------------------ d: a server name is present\n"
       "|+------------------------- TLS 1.3;  t: over TCP")
d.p("Lists are sorted before hashing, so the fingerprint stays the same even though Chrome shuffles its "
    "extensions on every connection, and the random 'GREASE' values browsers add on purpose are ignored.")
d.table([["Check", "Result"],
         ["Our JA4 against Wireshark 4.6.10 on the same live capture", "<b>34 of 34 identical</b>"],
         ["Programs on your PC", "Chrome t13d1517h2_8daaf6152771_..., curl t13d2013h1_..., Python t13d1813h1_..."],
         ["Chrome's middle part", "8daaf6152771, the value published for Chrome"]], [3.4, 3.6])
d.note("<b>A bug the comparison found.</b> The first check matched only 17 of Wireshark's 34. The missing ones "
       "were all Chrome: its ClientHello now carries a post-quantum key share and is about 1.9 KB, so it spans two "
       "packets. The analyzer stopped reading as soon as it had the server name, in the first packet, so the hello "
       "was never complete. It now reads on until the hello is complete. Without Wireshark to compare with, the "
       "missing half would have looked like 'no data'.", YELLOW)
d.p("The dashboard's Threat detection tab lists each fingerprint with the programs that used it. One program "
    "with an unusual fingerprint, or a familiar name with a fingerprint that does not belong to it (a program "
    "called chrome.exe that looks like a Python script), is worth a look. Known-bad fingerprints from threat "
    "reports go into " + C("intel/custom.txt") + " as " + C("ja4:&lt;fingerprint&gt;") + " and then raise a "
    "blocklist alert; the response blocks the addresses the fingerprint was used with. The big public JA4 database "
    "is no longer freely downloadable, so fingerprints are not named automatically.")

d.h2("3. Ask your capture")
d.p("A new <b>Ask</b> tab in the dashboard, and " + C('netanalyzer ask capture.csv "..."') + ", answer "
    "questions in plain English from a fixed set of read-only lookups: summary, top hosts, programs, DNS "
    "lookups, devices, findings, connections, beacons, TLS fingerprints, protocols.")
d.table([["Question (on your captures)", "Answer"],
         ["which program uploaded the most?", "chrome.exe moved the most data: 1,614,926 bytes."],
         ["anything suspicious? (the port-scan capture)", "1 security. Most important: Possible port scan: ... "
          "probed 1024 different ports on 192.168.1.1 ..."],
         ["which DNS lookups were not answered?", "3 names; most asked: google.com.bbrouter."],
         ["what did curl.exe connect to?", "2 connections; largest: ... -> 103.102.166.224:443."]], [2.8, 4.2])
d.p("Two modes, both safe by design:")
d.bullets(["<b>Built-in</b> (the default): words in the question choose the lookup. No AI, works offline, nothing "
           "leaves your PC.",
           "<b>AI</b> (Ollama or Claude, as for Explain): the AI only <i>chooses</i> one lookup from the list, and "
           "its choice is checked strictly. An unknown lookup, an argument that is not allowed, or a value out of "
           "range falls back to the built-in choice; a test tries " + C('{"lookup": "__import__"}') + ". Then the "
           "AI words the answer from the lookup's results only, so it cannot invent hosts or numbers. Private "
           "addresses are masked, and the dashboard shows exactly what was sent."])
d.p("Trying it showed one more thing to fix: 'anything suspicious?' first listed an informational beaconing "
    "note. Findings are now ordered by importance: security alerts, then connection problems, then information.")

d.h2("Mistakes in this part")
d.table([["Mistake", "How we found it", "Fix"],
         ["Chrome's two-packet ClientHello left half the fingerprints out", "Comparing with Wireshark: 17 of 34",
          "Read the whole hello"],
         ["The public JA4 database moved and is no longer freely downloadable", "The download returned 301, then 404",
          "Fingerprints are compared with your own list instead"],
         ["'Anything suspicious?' led with information, not alerts", "Asking it on a real capture",
          "Findings ordered by importance"],
         ["My own test code: a variable-scope slip in the PDF generator, a split point that did not reproduce the "
          "live case", "Errors and review", "Fixed the test to split after the server name"]], [2.8, 2.3, 1.9])

d.h2("Where the project stands now")
d.bullets(["<b>188</b> automated tests. New files: " + C("pcapfile.py") + ", " + C("ja4.py") + ", " + C("ask.py") +
          "; a real curl ClientHello is kept as a test case with Wireshark's fingerprint.",
          "Still not built from the original list of ideas: a large-upload (data theft) check, a model that "
          "learns your own normal traffic, probability calibration, host-level ML features, a drift monitor, a "
          "shareable report export and a socket-based round-trip tool; training a language model was judged not "
          "worth it. Yours to do: the firewall test, a Safe Browsing key and the first GitHub push.",
          "A resume line that is true: <i>'Implemented JA4 TLS fingerprinting, verified identical to Wireshark on "
          "34 live handshakes (finding and fixing a bug with Chrome's post-quantum ClientHello); incident evidence "
          "as Wireshark-ready pcap; a natural-language query interface constrained to validated read-only "
          "lookups.'</i>"])

d.h2("New words")
d.table([["Term", "Meaning"],
         ["ClientHello", "The first, unencrypted message of a TLS connection, listing what the client supports"],
         ["GREASE", "Random placeholder values browsers add so servers do not break on unknown ones"],
         ["JA4", "A fingerprint of the program behind a TLS connection, made from its ClientHello"],
         ["pcap", "The standard file format for captured packets, opened by Wireshark"],
         ["Post-quantum key share", "New key exchange data that resists future quantum computers; it makes "
          "Chrome's ClientHello larger"],
         ["Read-only lookup", "A query that can only read data, never change anything or run code"]], [1.9, 5.1])

if __name__ == "__main__":
    from pypdf import PdfReader
    first = len(PdfReader(PDF).pages) + 1
    out = d.build(os.path.join(os.path.dirname(os.path.abspath(__file__)), "part23.pdf"), first)
    n = append_part(out, "Part 23: Evidence, fingerprints, and questions", "New words (Part 23)")
    os.remove(out)
    print(f"Part 23 added from page {first}; the document now has {n} pages")
