"""
Builds Part 22 of 'AI-Powered Network Analyzer - the project from scratch' in the same style as Parts 9-21,
and appends it to Network_Analyzer_From_Scratch_v2.pdf (pages 1-36 are kept exactly as they are).

    python docs/pdf/part22.py            (needs: pip install reportlab pypdf)
"""
import os
import re
import sys

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import CondPageBreak, Image, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PDF = os.path.join(ROOT, "Network_Analyzer_From_Scratch_v2.pdf")
NAVY, GREY = colors.HexColor("#1F3A5F"), colors.HexColor("#5A6270")
ROW, GRID = colors.HexColor("#F2F5FA"), colors.HexColor("#C9D3E3")
YELLOW, GREEN, BLUE = colors.HexColor("#FFF6DD"), colors.HexColor("#E7F4EA"), colors.HexColor("#E8EEF8")
ss = {
    "part": ParagraphStyle("part", fontName="Helvetica-Bold", fontSize=26, leading=30, textColor=NAVY, spaceAfter=4),
    "sub": ParagraphStyle("sub", fontName="Helvetica", fontSize=12.5, leading=16, textColor=GREY, spaceAfter=12),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=NAVY, spaceBefore=12,
                         spaceAfter=5),
    "p": ParagraphStyle("p", fontName="Helvetica", fontSize=10, leading=14, spaceAfter=6),
    "b": ParagraphStyle("b", fontName="Helvetica", fontSize=10, leading=14, leftIndent=14, bulletIndent=4, spaceAfter=3),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.8, leading=11.5),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.8, leading=11.5),
    "head": ParagraphStyle("head", fontName="Helvetica-Bold", fontSize=9, leading=11.5, textColor=colors.white),
    "note": ParagraphStyle("note", fontName="Helvetica", fontSize=9.8, leading=13.5),
    "code": ParagraphStyle("code", fontName="Courier", fontSize=8.4, leading=10.6),
}
story = []
C = lambda t: f"<font name=Courier>{t}</font>"


def part(title, sub):
    story.append(Paragraph(title, ss["part"]))
    story.append(Paragraph(sub, ss["sub"]))


def h2(t):
    story.append(CondPageBreak(1.6 * inch))
    story.append(Paragraph(t, ss["h2"]))


def p(t):
    story.append(Paragraph(t, ss["p"]))


def bullets(items):
    for t in items:
        story.append(Paragraph(t, ss["b"], bulletText="•"))


def table(rows, widths):
    data = [[Paragraph(c, ss["head"]) for c in rows[0]]]
    data += [[Paragraph(c, ss["cellb"] if j == 0 else ss["cell"]) for j, c in enumerate(r)] for r in rows[1:]]
    t = Table(data, colWidths=[w * inch for w in widths], repeatRows=1)
    style = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("GRID", (0, 0), (-1, -1), 0.5, GRID), ("TOPPADDING", (0, 0), (-1, -1), 4),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("LEFTPADDING", (0, 0), (-1, -1), 5)]
    style += [("BACKGROUND", (0, i), (-1, i), ROW) for i in range(2, len(data), 2)]
    t.setStyle(TableStyle(style))
    story.extend([t, Spacer(1, 8)])


def note(t, color=YELLOW):
    box = Table([[Paragraph(t, ss["note"])]], colWidths=[7.0 * inch])
    box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), color), ("LEFTPADDING", (0, 0), (-1, -1), 9),
                             ("RIGHTPADDING", (0, 0), (-1, -1), 9), ("TOPPADDING", (0, 0), (-1, -1), 7),
                             ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    story.extend([Spacer(1, 2), box, Spacer(1, 8)])


def code(t):
    box = Table([[Preformatted(t, ss["code"])]], colWidths=[7.0 * inch])
    box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F4F4F4")),
                             ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 6),
                             ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    story.extend([box, Spacer(1, 8)])


# =====================================================================================================
part("Part 22: Names, floods, safer models, one command, speed", "Five improvements after the retraining, each "
     "tested on your network or measured on this PC, and the bugs they turned up.")
note("Parts 9 to 21 were written before this part. Where a number has changed since (the tests went from 160 to "
     "<b>172</b>; there is now a single <b>netanalyzer</b> command), the figures in this part are the current ones.",
     BLUE)

h2("1. Devices by name")
p("Part 13 named devices only by MAC address and maker, so a phone showed up as 'randomized address at "
  "192.168.1.7'. Devices also say who they are, in four ways your PC can overhear:")
table([["Source", "When", "Example"],
       ["DHCP", "A device joins the Wi-Fi and asks for an address", "Galaxy-S23, vendor android-dhcp-14 (Android)"],
       ["mDNS", "Phones, Macs, TVs and printers announce themselves", "Family-iPhone; 'Living Room TV' (Chromecast)"],
       ["NetBIOS", "A Windows PC registers its computer name", "DESKTOP-AB12CD"],
       ["SSDP", "Smart TVs, speakers and routers announce their type", "Roku, Samsung TV"]], [1.0, 3.0, 3.0])
p("Two things follow. A phone that changes its random 'private' MAC but keeps its name is recognised as the same "
  "phone, so it no longer raises a 'new device' alert: that was the noisiest alert in Part 13. And a new device "
  "without a name gets 90 seconds to announce one, so the alert can say <i>'Galaxy-S23'</i> instead of an address. "
  "The dashboard's LAN devices tab now has Name and Kind columns.")
note("<b>What the live test showed, honestly.</b> In three minutes none of your devices announced a name: they "
     "announce mainly when they join or wake up. So the monitor now also asks, once every 30 minutes, the standard "
     "question 'who offers services here?' that any phone asks when you open a cast or print dialog. The first "
     "try reached nobody: Windows sent it out of the Hyper-V virtual adapter, the same adapter mix-up as in Part 12. "
     "Sent through the Wi-Fi adapter, one phone answered, but only with a random service code: modern Android hides "
     "its name there. On your network names will come mainly from DHCP, when a device joins. Chromecasts, printers, "
     "smart TVs and Apple devices do answer with names.", YELLOW)
p("We also found an older bug on the way: mDNS announcements without a question section were recorded as plain "
  "UDP, so their names had always been lost.")

h2("2. Floods: your idea of changing the IP, where it helps")
p("Part 18 explained that a new IP address helps against one thing: a flood aimed at your public address. "
  + C("flood.py") + " now detects it. A flood shows up as <b>unsolicited</b> traffic: connection requests your PC "
  "never asked for, packets to ports it is not using, or a storm of pings. Replies to your own connections do not "
  "count. Measured on your captures: at most <b>2.8</b> unsolicited packets per second over 10 seconds. The rule "
  "needs <b>100 per second for 10 seconds</b>, about 35 times that.")
table([["Senders", "What it is", "What to do"],
       ["A few (up to 5)", "DoS: one attacker", "Block them; the response system does it, as for scans"],
       ["Many", "DDoS: thousands of hijacked machines", "Blocking cannot keep up. Restart the router: with a changing "
        "address from your provider you get a new public IP the attacker does not know. Tell the provider too."]],
      [1.3, 2.2, 3.5])
p("Tested with fabricated floods (a DDoS from 6,000 senders, a DoS from one, and bursts that are too short or too "
  "slow); none of your real captures triggers it. The short-burst test found a crash: a burst shorter than 10 "
  "seconds left the 10-second average empty. Fixed. A limit: a flood that only fills your line before the router "
  "never reaches the PC, so it shows up as packet loss and latency spikes (Part 15) instead.")

h2("3. Safer model files")
p("The model used to be saved as a <b>pickle</b>, a Python format that can contain instructions which run when "
  "the file is opened; that is why the README said to load only model files you made yourself. Models are now "
  "saved in XGBoost's own format (" + C(".xgb.ubj") + ", only numbers and trees) plus a readable " +
  C(".model.json") + " file with the classes, features and scores. Loading them cannot run anything. Every "
  "converted model gives <b>identical</b> predictions (checked on each), the project loads the safe one by "
  "default, and " + C("python detector.py convert file.joblib") + " converts others. The one Random Forest "
  "experiment cannot be stored this way and stays a pickle.")

h2("4. One command: netanalyzer")
p("About fifteen scripts became one command, installed with " + C("pip install -e .") + " (a standard " +
  C("pyproject.toml") + " file):")
code("netanalyzer check                 everything installed and up to date?\n"
     "netanalyzer dashboard             the dashboard (Start live monitor is in its sidebar)\n"
     "netanalyzer monitor -v            the live monitor in this terminal\n"
     "netanalyzer report capture.csv    text report of a capture\n"
     "netanalyzer devices               the devices the monitor knows, with names\n"
     "netanalyzer respond list          active blocks;  respond undo all  removes them\n"
     "netanalyzer intel update          refresh the blocklists\n"
     "netanalyzer train --install       retrain on both datasets (Part 21)\n"
     "netanalyzer bench | test          speed benchmark | the 172 tests\n"
     "netanalyzer demo beacon           the harmless demos: beacon, dns-tunnel, zero-window, portscan")
p("Trying the command found a real bug at once: " + C("netanalyzer report test2.csv") + " crashed. test2 is one "
  "of your first captures, made before payload sizes were recorded, and the beaconing check of Part 16 assumed "
  "they exist. The dashboard would have crashed on it too; its tests had used newer files. Old captures now get "
  "estimated payload sizes again, and all five old captures report correctly.")

h2("5. How fast is it?")
p(C("netanalyzer bench") + " measures two things on realistic synthetic traffic (TLS and HTTP connections, DNS, "
  "QUIC, ARP): how many packets per second the analyzer can decode and record, and how long one monitor check "
  "takes. The monitor checks every 30 seconds, so a check has to finish well inside that.")
table([["Measurement (this PC: 16 cores)", "Result"],
       ["Capture: decode with Scapy and analyse each packet", "5,574 packets per second (179 microseconds each)"],
       ["One check over 10,000 packets", "0.46 s"], ["One check over 100,000 packets", "3.05 s"],
       ["One check over 300,000 packets (the window's maximum)", "8.44 s: well inside 30 s"],
       ["Peak memory", "547 MB"]], [3.8, 3.2])
img = os.path.join(ROOT, "docs", "benchmark.png")
if os.path.exists(img):
    story.extend([Image(img, width=5.6 * inch, height=2.88 * inch), Spacer(1, 6)])
p("Profiling first showed that the analyzer's own work cost as much as Scapy's decoding: every " + C("pkt[IP]") +
  " searched the packet again (about 13 times per packet), the same few addresses were parsed for every packet, "
  "and the packet was rebuilt just to measure its length. Looking each layer up once, remembering parsed "
  "addresses, and using the captured bytes' length made capture <b>29% faster</b> (4,799 to 6,212 packets per "
  "second on the same 20,000 frames) with <b>byte-for-byte identical</b> output, which was checked by comparing "
  "the two CSV files.")
note("<b>The honest limit:</b> Python is the ceiling. A fast download at 100 Mbit/s is about 8,500 packets per "
     "second, more than the capture can decode, so during big downloads some packets would be missed. Ordinary use "
     "stays well below it; a very busy network would need sampling or a capture tool written in a compiled "
     "language.", YELLOW)

h2("Mistakes in this part")
table([["Mistake", "How we found it", "Fix"],
       ["mDNS announcements recorded as plain UDP, names lost", "Building device names", "Recognised and parsed"],
       ["The name query left through the Hyper-V adapter", "Live test: nobody answered, not even our own packet "
        "was captured", "Sent through the internet-facing adapter"],
       ["Reports crashed on captures without payload sizes", "The new netanalyzer command, on test2.csv",
        "Payload sizes estimated for old captures"],
       ["Flood check crashed on bursts under 10 s", "The flood tests", "Treated as 'no flood'"],
       ["My own edits: a quoting slip wrote a real null byte into lan.py; some test packets were built wrongly",
        "The file would not load; tests failed", "Fixed the file and the tests, not the rules"]], [2.6, 2.4, 2.0])

h2("Where the project stands now")
bullets(["<b>172</b> automated tests; new files " + C("flood.py") + ", " + C("cli.py") + " with " +
         C("pyproject.toml") + ", " + C("bench.py") + ", and models in the safe format.",
         "Still not done: a real firewall block in an Administrator terminal, a Google Safe Browsing key, the "
         "first push to GitHub (with the dashboard screenshot), and from the list of ideas: packets saved as "
         ".pcap with each incident, TLS fingerprints (JA4) and an 'ask your capture' chat.",
         "A new resume line that is true: <i>'Profiled and optimised the packet path by 29% with byte-identical "
         "output; 300,000-packet analysis windows in 8.4 s; models stored in a non-executable format; device "
         "identification from DHCP/mDNS/NetBIOS/SSDP and flood detection with a safe response.'</i>"])

h2("New words")
table([["Term", "Meaning"],
       ["DHCP", "How a device gets its address when it joins a network; the request often includes its name"],
       ["mDNS", "Devices on a home network announcing and finding each other by name, without a server"],
       ["Multicast", "One packet sent to every interested device on the local network"],
       ["NetBIOS", "An old Windows way of naming computers on a local network"],
       ["Pickle", "A Python file format that can contain code which runs when the file is opened"],
       ["Profiling", "Measuring where a program spends its time, before speeding it up"],
       ["Unsolicited traffic", "Packets this PC never asked for, which a flood consists of"]], [1.8, 5.2])


# =====================================================================================================
def build(first_page):
    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8.5)
        canvas.setFillColor(GREY)
        canvas.drawString(0.75 * inch, 0.5 * inch, "AI-Powered Network Analyzer - the project from scratch")
        canvas.drawRightString(7.75 * inch, 0.5 * inch, f"Page {doc.page + first_page - 1}")
        canvas.restoreState()
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "part22.pdf")
    SimpleDocTemplate(out, pagesize=letter, leftMargin=0.75 * inch, rightMargin=0.75 * inch, topMargin=0.75 * inch,
                      bottomMargin=0.8 * inch, title="Part 22").build(story, onFirstPage=footer, onLaterPages=footer)
    return out


def merge(base_pdf, part_pdf, base_pages):
    from pypdf import PdfReader, PdfWriter
    base, part_r = PdfReader(base_pdf), PdfReader(part_pdf)
    w = PdfWriter()
    for pg in list(base.pages)[:base_pages] + list(part_r.pages):
        w.add_page(pg)
    titles = {}
    for item in base.outline:                                  # keep the existing bookmarks
        if not isinstance(item, list):
            titles[base.get_destination_page_number(item)] = titles.get(base.get_destination_page_number(item), []) + [item.title]
    marks = [(i, t) for i, ts in titles.items() for t in ts if i < base_pages]
    marks.append((base_pages, "Part 22: Names, floods, safer models, one command, speed"))
    for i in range(base_pages, len(w.pages)):
        if re.search(r"^New words", w.pages[i].extract_text() or "", re.MULTILINE):
            marks.append((i, "New words (Part 22)"))
            break
    for i, t in sorted(marks, key=lambda x: x[0]):
        w.add_outline_item(title=t, page_number=i)
    w.add_metadata({"/Title": "AI-Powered Network Analyzer - the project from scratch (updated December 2026)",
                    "/Author": "Network Analyzer project"})
    tmp = base_pdf + ".tmp"
    with open(tmp, "wb") as f:
        w.write(f)
    os.replace(tmp, base_pdf)
    return len(w.pages)


if __name__ == "__main__":
    from pypdf import PdfReader
    base_pages = int(sys.argv[1]) if len(sys.argv) > 1 else 36   # Parts 1-21: kept exactly as they are
    if len(PdfReader(PDF).pages) < base_pages:
        sys.exit(f"{PDF} has fewer than {base_pages} pages")
    part_pdf = build(base_pages + 1)
    print(f"Part 22: {len(PdfReader(part_pdf).pages)} pages; merged document: {merge(PDF, part_pdf, base_pages)} pages")
