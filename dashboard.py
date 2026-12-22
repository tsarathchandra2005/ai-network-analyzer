"""
Network Analyzer dashboard (Streamlit)

Run it from the project folder:
    streamlit run dashboard.py

Live view: press "Start live monitor" in the sidebar. It runs monitor.py in the background (settings from
monitor.toml) and the page follows its newest capture file, refreshing on its own. "Stop live monitor" shuts
it down cleanly. A CSV that analyzer.py is writing can also be followed with "Auto-refresh".
"""
import glob
import hashlib
import io
import json
import os
import time
import tomllib
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st

import detector  # applies the trained flow classifier
import feedback  # your corrections (false positive / real attack)
import explain  # optional AI explanations (Claude API or local Ollama)
import flows as flowlib  # per-flow feature extraction
import trust  # says when and why the classifier may be wrong
import ask  # plain-English questions about a capture
import beacon  # regular check-ins
import ja4  # TLS client fingerprints
import intel  # blocklists of known-malicious addresses
import tcphealth  # retransmissions, zero window
import lan  # devices on the local network, ARP conflicts
import livecontrol  # start/stop the live monitor in the background
import report  # all analysis logic lives in report.py; the dashboard only displays it

st.set_page_config(page_title="Network Analyzer", page_icon="📡", layout="wide")

NEAR, FAR = "#2a9d8f", "#e76f51"
MONITOR_DIR, ALERTS_LOG, DEVICES_FILE = "captures", "alerts.jsonl", "devices.json"     # written by monitor.py
LAYER_NAMES = {"L2": "L2 Data link", "L3": "L3 Network", "L4": "L4 Transport",
               "L7": "L7 Application", "?": "Other"}


# --------------------------------------------------------------------------
# Analysis (cached so widget clicks do not recompute everything)
# --------------------------------------------------------------------------
def compute(df):
    flows = report.build_tcp_flows(df)
    dns = dict(report.analyze_dns(df))
    ping = dict(report.analyze_ping(df))
    return {
        "df": df, "dns": dns, "ping": ping,
        "groups": report.group_by_server(flows),
        "flow_table": flowlib.build_flows(df),
        "scans": report.find_port_scans(flows),
        "findings": report.find_problems(flows, dns, ping, df),
        "devices": lan.lan_devices(df),
        "arp_conflicts": lan.find_arp_conflicts(df),
        "tcp_health": tcphealth.analyze(df),
        "beacons": beacon.analyze(df, min_score=0.6),
    }


@st.cache_data(show_spinner=False, max_entries=3)
def analyze_live(path, mtime, size, minutes):   # the live view: only the last few minutes of the file
    return compute(report.load_tail(path, minutes))


VIRTUAL = ("hyper-v", "vethernet", "virtual", "vmware", "virtualbox", "wsl", "loopback", "vpn", "tap-")


@st.cache_resource(show_spinner=False)
def list_adapters():
    """[(number, label, carries_internet)] for adapters with a real IPv4 address; the one Windows uses for the
    internet comes first. Virtual adapters (Hyper-V, WSL, VMware...) carry almost no real traffic."""
    try:
        from scapy.all import conf
        internet = conf.route.route("8.8.8.8")[0]
    except Exception:
        return []
    out = []
    for i in sorted(conf.ifaces.values(), key=lambda x: x.index or 0):
        v4 = [ip for ip in i.ips.get(4, []) if not ip.startswith(("169.254.", "127."))]
        if not v4:
            continue
        uses_internet = i.network_name == internet or i == conf.iface
        virtual = any(v in f"{i.name} {i.description}".lower() for v in VIRTUAL)
        tag = " - recommended" if uses_internet else " - virtual, little traffic" if virtual else ""
        out.append((str(i.index), f"{i.name} ({v4[0]}){tag}", uses_internet))
    return sorted(out, key=lambda a: not a[2])


def default_adapter(adapters):
    """The adapter set in monitor.toml, else the one that carries the internet."""
    try:
        with open("monitor.toml", "rb") as f:
            wanted = str(tomllib.load(f).get("capture", {}).get("iface", ""))
    except (OSError, ValueError):
        wanted = ""
    for k, (number, _, is_default) in enumerate(adapters):
        if number == wanted:
            return k
    return next((k for k, a in enumerate(adapters) if a[2]), 0)


@st.cache_data(show_spinner=False)
def analyze_file(path, mtime, size):          # mtime/size make the cache refresh when the file grows
    return compute(report.load(path))


@st.cache_data(show_spinner=False)
def analyze_upload(content):
    return compute(report.load(io.BytesIO(content)))


@st.cache_resource(show_spinner=False)
def _load_bundle(path, mtime):             # mtime makes it reload after you retrain
    return detector.load_model(path)


def load_bundle(path=detector.MODEL_PATH):
    if not os.path.exists(path):
        return None
    try:
        return _load_bundle(path, os.path.getmtime(path))
    except Exception as e:
        st.warning(f"Found {path} but could not load it ({type(e).__name__}). Retrain with train_model.py.")
        return None


def list_csvs():
    """CSV files in this folder (and the live monitor's captures/ folder) that look like analyzer.py output,
    newest first."""
    found = []
    candidates = glob.glob("*.csv") + glob.glob(os.path.join(MONITOR_DIR, "live-*.csv"))
    for f in sorted(candidates, key=os.path.getmtime, reverse=True):
        try:
            cols = set(pd.read_csv(f, nrows=0).columns)
        except Exception:
            continue
        if {"proto", "src", "dst", "size"} <= cols:
            found.append(f)
    return found


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def load_known_devices(path):
    """The live monitor's device memory (devices.json), or {} if it has not run yet."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def load_alerts(path):
    """monitor.py's alert log, newest first (bad lines skipped)."""
    if not os.path.exists(path):
        return pd.DataFrame()
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return pd.DataFrame(rows).sort_values("time", ascending=False).reset_index(drop=True) if rows else pd.DataFrame()


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def human(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024


def endpoint(ip, port):
    return ip if pd.isna(port) else f"{ip}:{int(port)}"


def tidy(fig, height=320):
    fig.update_layout(margin=dict(l=0, r=0, t=30, b=0), height=height, legend_title_text="")
    return fig


def throughput(df):
    """Download/upload rate over time, in KB/s."""
    d = df[df["dir"].isin(["IN", "OUT"])]
    t0 = df["t"].min()
    span = df["t"].max() - t0
    step = 1 if span <= 120 else max(1, round(span / 120))
    bins = ((d["t"] - t0) // step * step).astype(int)
    g = d.groupby([bins, d["dir"]])["size"].sum().unstack(fill_value=0)
    g = g.reindex(range(0, int(span // step) * step + 1, step), fill_value=0)
    for c in ("IN", "OUT"):
        if c not in g:
            g[c] = 0
    g = (g[["IN", "OUT"]] / step / 1024).rename(columns={"IN": "Download", "OUT": "Upload"})
    g.index.name = "seconds"
    return g.reset_index(), step


def program_traffic(df):
    """Bytes per program on this PC (live captures record the owning program of each packet)."""
    d = df[df["dir"].isin(["IN", "OUT"]) & (df["process"] != "")]
    if d.empty:
        return pd.DataFrame()
    t = d.pivot_table(index="process", columns="dir", values="size", aggfunc="sum", fill_value=0)
    t = t.reindex(columns=["IN", "OUT"], fill_value=0).rename(columns={"IN": "Downloaded", "OUT": "Uploaded"})
    t["Total"] = t["Downloaded"] + t["Uploaded"]
    return t.sort_values("Total", ascending=False).rename_axis("Program").reset_index()


def remote_traffic(df, names):
    down = df[df["dir"] == "IN"].groupby("src")["size"].sum().rename("Downloaded")
    up = df[df["dir"] == "OUT"].groupby("dst")["size"].sum().rename("Uploaded")
    t = pd.concat([down, up], axis=1).fillna(0)
    t["Total"] = t["Downloaded"] + t["Uploaded"]
    t = t.sort_values("Total", ascending=False)
    t["Host"] = [f"{names[ip]} ({ip})" if ip in names else ip for ip in t.index]
    return t


# --------------------------------------------------------------------------
# Sidebar: choose the data
# --------------------------------------------------------------------------
st.sidebar.title("📡 Network Analyzer")

# ---- Live monitor: one click starts capturing (monitor.py in the background) ----
monitor_info = livecontrol.status()
live_minutes = None
with st.sidebar.container(border=True):
    st.markdown("**Live monitor**")
    if monitor_info:
        since = datetime.fromtimestamp(monitor_info["started"]).strftime("%H:%M:%S")
        st.success(f"Capturing since {since}"
                   + (f" on adapter {monitor_info['iface']}" if monitor_info.get("iface") else "")
                   + (" (keeps running when this page is closed)" if monitor_info.get("keep_running") else ""))
        if st.button("Stop live monitor", type="primary", width="stretch"):
            with st.spinner("Stopping: closing the capture file and removing any blocks..."):
                how = livecontrol.stop()
            st.toast(f"Live monitor {how}.")
            st.rerun()
    else:
        adapters = list_adapters()
        labels = [a[1] for a in adapters]
        pick = None
        if adapters:
            pick = st.selectbox("Network adapter", labels, index=default_adapter(adapters))
        else:
            st.caption("No adapter with a network address found.")
        keep = st.checkbox("Keep monitoring after this page is closed", value=False,
                           help="Off: the monitor stops by itself about 3 minutes after you close this page, or "
                                "when you stop the dashboard. On: it runs until you press Stop.")
        if st.button("Start live monitor", type="primary", width="stretch"):
            livecontrol.start(iface=adapters[labels.index(pick)][0] if pick else None, keep_running=keep)
            with st.spinner("Starting the capture..."):
                time.sleep(3)
            st.rerun()
        tail = livecontrol.log_tail()
        if tail.strip():
            with st.expander("Last monitor output"):
                st.code(tail, language="text")
    st.caption("Captures in the background, checks the traffic every 30 s and alerts (pop-ups only for "
               "security alerts). It stops when you close this page, unless you tick 'Keep monitoring'. "
               "Settings: monitor.toml.")

if monitor_info:
    mode, uploaded, live = "Live monitor", None, True
    chosen = livecontrol.newest_live_file(since=monitor_info["started"])
    every = st.sidebar.slider("Refresh every (seconds)", 2, 30, 5)
    live_minutes = st.sidebar.slider("Show the last (minutes)", 1, 60, 5,
                                     help="Only the end of the live file is read, so the page stays fast.")
    with st.sidebar.expander("Monitor output"):
        st.code(livecontrol.log_tail() or "(nothing yet)", language="text")
else:
    mode = st.sidebar.radio("Data source", ["Capture file in this folder", "Upload a CSV"])
    chosen, uploaded = None, None
    if mode == "Upload a CSV":
        uploaded = st.sidebar.file_uploader("CSV from analyzer.py", type="csv")
    else:
        files = list_csvs()
        if files:
            chosen = st.sidebar.selectbox("File (newest first)", files)
        else:
            st.sidebar.info("No capture CSVs found in this folder yet.")
    live = st.sidebar.checkbox("Auto-refresh (live view)", value=False)
    every = st.sidebar.slider("Refresh every (seconds)", 1, 10, 2, disabled=not live)
    st.sidebar.button("Reload file")
@st.cache_data(ttl=10, show_spinner=False)
def installed_models():
    return explain.ollama_models()


with st.sidebar.expander("AI explanations (optional)"):
    backend = st.selectbox("Backend", ["Auto", "Claude API", "Local Ollama"], index=2,
                           help="Local Ollama runs offline on your computer. Auto uses Claude if a key is set, "
                                "otherwise a running local Ollama.")
    models = installed_models()
    ollama_model = None
    if models:
        default = explain.default_ollama_model()
        ollama_model = st.selectbox("Local model", models, index=models.index(default) if default in models else 0,
                                    help="'net-analyzer' is the custom model built from the Modelfile.")
        if not any(m.split(":")[0] == explain.CUSTOM_OLLAMA_MODEL for m in models):
            st.caption("Tip: `ollama create net-analyzer -f Modelfile` builds the custom model.")
    else:
        st.caption("Ollama not detected. Install it from ollama.com, then run `ollama pull llama3.2`.")
    api_key_input = st.text_input("Anthropic API key (only for the Claude backend)", type="password",
                                  help="Or set the ANTHROPIC_API_KEY environment variable. "
                                       "The key is kept only in this browser session.")
    st.caption("Nothing is sent until you press Explain. With the local backend nothing leaves your computer. "
               "Private LAN addresses are masked; public IPs and server names are not (with Claude they are sent to "
               "Anthropic). Preview the exact text first.")
PROVIDERS = {"Auto": "auto", "Claude API": "claude", "Local Ollama": "ollama"}


def get_result():
    try:
        if mode == "Upload a CSV":
            return analyze_upload(uploaded.getvalue()) if uploaded else None
        if chosen:
            s = os.stat(chosen)
            if live_minutes:
                return analyze_live(chosen, s.st_mtime, s.st_size, live_minutes)
            return analyze_file(chosen, s.st_mtime, s.st_size)
    except pd.errors.EmptyDataError:  # a live file that was just created: nothing written yet
        return None
    except Exception as e:  # a live file can be caught mid-write; try again on the next refresh
        st.warning(f"Could not read the file just now ({type(e).__name__}: {e}). Retrying on next refresh. "
                   "If this keeps happening after the project files changed, restart the dashboard.")
    return None


# --------------------------------------------------------------------------
# Main view
# --------------------------------------------------------------------------
@st.fragment(run_every=f"{every}s" if live else None)
def main_view():
    if monitor_info and not monitor_info.get("keep_running"):
        livecontrol.heartbeat()                  # this page is open: keep the monitor running
    st.title("Network Analyzer" + ("  🔴 LIVE" if monitor_info else ""))
    result = get_result()
    if result is None and monitor_info:
        waited = time.time() - monitor_info["started"]
        if waited > 20:
            st.warning(f"No packets for {waited:.0f} s on adapter {monitor_info.get('iface') or '(default)'}. "
                       "If that is a virtual adapter (Hyper-V, WSL, VMware), stop the monitor and pick the one "
                       "marked 'recommended' (your Wi-Fi or Ethernet).")
        else:
            st.info("The live monitor is starting: waiting for the first packets...")
        return
    if result is None:
        st.info("Pick a capture CSV in the sidebar. To create one, run "
                "`python analyzer.py --iface 3 --timeout 60 --quiet --csv test.csv` "
                "in an Administrator terminal.")
        return
    df = result["df"]
    if df.empty:
        st.info("The file has no packets yet. Waiting for traffic...")
        return

    findings = result["findings"]
    names = {ip: g["name"] for (ip, _), g in result["groups"].items() if g["name"]}
    span = df["t"].max() - df["t"].min()
    down = df[df["dir"] == "IN"]["size"].sum()
    up = df[df["dir"] == "OUT"]["size"].sum()
    remote = remote_traffic(df, names)
    problems = sum(1 for lvl, _ in findings if lvl in ("ERROR", "WARN"))

    st.caption(f"{len(df):,} packets over {span:.1f} s. All figures use packet capture timestamps.")
    cols = st.columns(6)
    cols[0].metric("Packets", f"{len(df):,}")
    cols[1].metric("Duration", f"{span:.1f} s")
    cols[2].metric("Downloaded", human(down))
    cols[3].metric("Uploaded", human(up))
    cols[4].metric("Remote hosts", f"{len(remote):,}")
    cols[5].metric("Problems found", problems)

    tab_over, tab_lat, tab_ml, tab_pkt, tab_find, tab_lan, tab_alerts, tab_ask = st.tabs(
        ["Overview", "Latency & DNS", "Threat detection (ML)", "Packet inspector", "Findings", "LAN devices",
         "Live alerts", "Ask"])

    # ---------------- Overview ----------------
    with tab_over:
        source_id = chosen or (uploaded.name if uploaded else "upload")
        okey = f"overview::{source_id}"
        if st.button("Explain this capture (AI)", key="overview-btn"):
            with st.spinner("Asking the AI backend... (the first local request loads the model and can take a minute)"):
                try:
                    answer, used = explain.explain(
                        explain.build_overview_prompt(result), api_key=api_key_input,
                        provider=PROVIDERS[backend], model=ollama_model, system=explain.SYSTEM_OVERVIEW)
                    st.session_state[okey] = (answer, used, len(df))
                except explain.ExplainError as e:
                    st.session_state[okey] = (f"Could not get an explanation: {e}", None, len(df))
        if okey in st.session_state:
            answer, used, n = st.session_state[okey]
            with st.container(border=True):
                st.markdown(answer)
                if used:
                    st.caption(f"Generated by {used}, from the {n:,}-packet summary. AI can be wrong: "
                               "use it to decide what to check, not as proof.")
        with st.expander("Preview exactly what would be sent for the capture explanation"):
            st.code(explain.build_overview_prompt(result), language="text")
        if chosen and os.path.exists(chosen):           # a saved capture: one web page to send to others
            c_mask, c_make = st.columns([1, 2])
            masked = c_mask.checkbox("Hide private addresses", value=True, key="share-mask")
            skey = f"share::{chosen}::{masked}"
            if c_make.button("Make a shareable report (one web page)", key="share-btn"):
                import share
                with st.spinner("Building the report..."):
                    st.session_state[skey] = share.build(chosen, masked=masked)
            if skey in st.session_state:
                st.download_button("Download the report", st.session_state[skey],
                                   file_name=os.path.splitext(os.path.basename(chosen))[0] + ".report.html",
                                   mime="text/html", key="share-dl")
                st.caption("For your provider, an IT team or the police. Opens in any browser; print to PDF from "
                           "there. It includes the capture's SHA-256 so anyone can check it is unchanged.")

        if findings:
            for lvl, msg in sorted(findings, key=lambda x: ["ERROR", "WARN", "INFO"].index(x[0]))[:3]:
                {"ERROR": st.error, "WARN": st.warning, "INFO": st.info}[lvl](msg)
            if len(findings) > 3:
                st.caption(f"{len(findings) - 3} more in the Findings tab.")
        else:
            st.success("No problems detected in this capture.")

        rate, step = throughput(df)
        fig = px.area(rate, x="seconds", y=["Download", "Upload"],
                      title=f"Traffic over time (KB/s, {step}-second bins)",
                      labels={"value": "KB/s", "seconds": "seconds since capture start"})
        fig.update_traces(stackgroup=None, fill="tozeroy")      # overlay, so each line shows its true rate
        st.plotly_chart(tidy(fig, 300))

        c1, c2, c3 = st.columns(3)
        mix = df.groupby("proto")["size"].agg(packets="count", bytes="sum").reset_index()
        pie = px.pie(mix, values="bytes", names="proto", hole=0.55, title="Protocols (by bytes)")
        pie.update_traces(textinfo="percent", textposition="inside")
        pie.update_layout(uniformtext_minsize=11, uniformtext_mode="hide")   # no overlapping tiny labels
        c1.plotly_chart(tidy(pie))
        layers = df.assign(layer=df["layer"].fillna("?").map(lambda x: LAYER_NAMES.get(x, x)))
        layers = layers.groupby("layer")["size"].sum().reset_index()
        c2.plotly_chart(tidy(px.bar(layers, x="layer", y="size", title="OSI layer (by bytes)",
                                    labels={"size": "bytes", "layer": ""})))
        scope = df.assign(scope=df["scope"].fillna("none")).groupby("scope")["size"].sum().reset_index()
        c3.plotly_chart(tidy(px.bar(scope, x="scope", y="size", title="Remote address type (by bytes)",
                                    labels={"size": "bytes", "scope": ""})))

        top = remote.head(10).iloc[::-1]
        fig = px.bar(top, x=["Downloaded", "Uploaded"], y="Host", orientation="h",
                     title="Top remote hosts (bytes)", labels={"value": "bytes", "Host": ""})
        st.plotly_chart(tidy(fig, 380))

        progs = program_traffic(df)
        if not progs.empty:
            fig = px.bar(progs.head(10).iloc[::-1], x=["Downloaded", "Uploaded"], y="Program", orientation="h",
                         title="Programs on this PC (bytes)", labels={"value": "bytes", "Program": ""})
            st.plotly_chart(tidy(fig, 380))
            st.caption("Which program owns each connection is read from Windows while capturing live "
                       "(not available for .pcap files or older captures).")

    # ---------------- Latency & DNS ----------------
    with tab_lat:
        rows = []
        for (ip, port), g in result["groups"].items():
            if g["hs"]:
                hs = report.mean(g["hs"])
                rows.append({"Server": (f"{g['name']} ({ip})" if g["name"] else ip) + f":{port}",
                             "Port": port, "Connections": g["n"], "Handshake ms": round(hs),
                             "First byte ms": None if not g["ttfb"] else round(report.mean(g["ttfb"])),
                             "Bytes": g["bytes"], "Request": g["request"] or "",
                             "Distance": "distant" if hs > report.HIGH_RTT_MS else "near"})
        st.subheader("TCP handshake latency per server")
        if rows:
            lat = pd.DataFrame(rows).sort_values("Bytes", ascending=False)
            fig = px.bar(lat.head(15), x="Handshake ms", y="Server", orientation="h", color="Distance",
                         color_discrete_map={"near": NEAR, "distant": FAR},
                         title="Average SYN to SYN-ACK time (top 15 servers by bytes)")
            fig.add_vline(x=report.HIGH_RTT_MS, line_dash="dash",
                          annotation_text=f"{report.HIGH_RTT_MS} ms")
            fig.update_layout(yaxis={"categoryorder": "total ascending"})
            st.plotly_chart(tidy(fig, 380))
            shown = lat.drop(columns="Distance").assign(
                **{"First byte ms": lat["First byte ms"].map(lambda v: "-" if pd.isna(v) else str(int(v)))})
            st.dataframe(shown, hide_index=True)
        else:
            st.caption("No completed TCP handshakes in this capture.")

        st.subheader("DNS lookups")
        drows = []
        for (domain, server), s in result["dns"].items():
            drows.append({"Domain": domain, "Server": server, "Sent": s["sent"],
                          "Answered": s["answered"],
                          "Avg ms": round(report.mean(s["lat"])) if s["lat"] else None,
                          "Status": "ok" if s["answered"] else "NO ANSWER"})
        if drows:
            d = pd.DataFrame(drows).sort_values(["Status", "Domain"], ascending=[False, True])
            st.dataframe(d, hide_index=True)
        else:
            st.caption("No DNS traffic visible (browsers often hide it with DNS-over-HTTPS). "
                       "Try `nslookup github.com` while capturing.")

        st.subheader("Ping (ICMP echo)")
        prow = []
        for target, s in result["ping"].items():
            r = s["rtt"]
            prow.append({"Target": target, "Sent": s["sent"], "Received": len(r),
                         "Loss %": round(100 * (s["sent"] - len(r)) / s["sent"]) if s["sent"] else 0,
                         "Min ms": round(min(r)) if r else None,
                         "Avg ms": round(sum(r) / len(r)) if r else None,
                         "Max ms": round(max(r)) if r else None})
        if prow:
            st.dataframe(pd.DataFrame(prow), hide_index=True)
        else:
            st.caption("No pings in this capture. Try `ping google.com` while capturing.")

        st.subheader("TCP health")
        conns = result["tcp_health"]
        if not conns:
            st.caption("This capture has no TCP sequence numbers (it was made before TCP health was added).")
        else:
            tot = tcphealth.totals(conns)
            c = st.columns(4)
            c[0].metric("Data packets", f"{tot['data']:,}")
            c[1].metric("Retransmitted", f"{100 * tot['retrans_rate']:.2f}%",
                        help="Sent again because the first copy was lost. Under 1% is normal; 2-3% or more hurts.")
            c[2].metric("Zero window (this PC)", f"{tot['out_zerowin']:,}",
                        help="This PC asked the sender to pause: a program not reading fast enough, not the network.")
            c[3].metric("Duplicate frames", f"{tot['up_dup'] + tot['down_dup']:,}",
                        help="The same frame delivered twice within a round trip (Wi-Fi drivers do this). "
                             "Not counted as loss.")
            rows = [r for r in tcphealth.by_server(conns) if r["data segments"]]
            if rows:
                st.dataframe(pd.DataFrame(rows).head(25), hide_index=True, width="stretch")
            st.caption("Retransmissions are counted only when the copy came at least about a round trip after "
                       "the original; keep-alive probes are left out, as in Wireshark's TCP analysis.")

        st.subheader("Connection-quality history")
        import quality
        if os.path.exists(quality.DB_FILE):
            store = quality.Store(quality.DB_FILE)
            hist = store.frame()
            store.close()
            if hist.empty:
                st.caption("No periods recorded yet.")
            else:
                bad = quality.bad_periods(hist)
                st.line_chart(hist.set_index("time")[["handshake_ms", "handshake_p95"]], height=220)
                st.line_chart(hist.set_index("time")[["handshake_fail_pct", "dns_fail_pct", "retrans_pct"]],
                              height=220)
                if bad:
                    st.dataframe(pd.DataFrame([{"When": b["time"].strftime("%Y-%m-%d %H:%M"),
                                                "Problems": ", ".join(b["problems"]), "Likely cause": b["cause"]}
                                               for b in bad]), hide_index=True, width="stretch")
                st.text(quality.provider_summary(hist, bad))
        else:
            st.caption("No history yet: the live monitor records one row every 5 minutes in quality.db, or add older "
                       "captures with `python quality.py backfill`.")
        st.caption("Evidence for your internet provider: when connections and DNS failed, how often, and the likely "
                   "cause. Full report: `python quality.py report --days 30 --png quality.png`.")

    # ---------------- ML threat detection ----------------
    with tab_ml:
        st.subheader("Regular check-ins (beaconing)")
        found = result["beacons"]
        known = load_json("beacons.json", {})
        if found:
            st.dataframe(pd.DataFrame([{
                "Program": b["process"] or "?", "Destination": b["name"] or f"{b['ip']}:{b['port']}",
                "Every (s)": round(b["interval"], 1), "Check-ins": b["events"],
                "Bytes each": int(b["bytes_median"]), "Score": b["score"],
                "Beacon": "yes" if b["score"] >= beacon.BEACON_SCORE else "maybe",
                "Monitor knows it": ("yes" if beacon.Memory.key(b) in known else "no") if known else "-"}
                for b in found]), hide_index=True, width="stretch")
        else:
            st.caption("No regular check-ins in this capture (a rhythm needs at least 6 check-ins over a minute).")
        st.caption("A program contacting the same destination on a timer. Malware does this to fetch commands; "
                   "chat, sync and update apps do it to stay connected. Score 0.8 or more counts as a beacon. The "
                   "live monitor learns your usual ones and alerts only on new ones.")

        import ask
        for lookup, empty, note in (
                ("unusual", "Nothing unusual (or no learned model yet: `python normal.py learn`).",
                 "Compared with what this PC normally does (learned from your own captures): a program on a port it "
                 "never used, far more data sent than ever, or a rare mix of size and timing. First-time apps and big "
                 "downloads appear here too."),
                ("uploads", "No uploads to the internet in this capture.",
                 "Data theft means uploading: a program sending a lot and receiving little is worth a look. Counted "
                 "from TCP sequence numbers, so packets the capture missed still count."),
                ("blind_spots", "No encrypted DNS or VPNs seen.",
                 "Encrypted DNS (DNS over HTTPS/TLS) and VPNs hide traffic from the DNS, tunnel and blocklist name "
                 "checks. Browsers use DoH for privacy; an unknown program doing it is worth a look.")):
            title, table = ask.LOOKUPS[lookup](df)
            st.subheader(title)
            if len(table):
                st.dataframe(table, hide_index=True, width="stretch")
            else:
                st.caption(empty)
            st.caption(note)

        st.subheader("TLS fingerprints (JA4)")
        fps = ja4.fingerprints(df)
        if fps:
            st.dataframe(pd.DataFrame([{"JA4": f["ja4"], "Programs": ", ".join(f["programs"]) or "not recorded",
                                        "Example servers": ", ".join(f["servers"]), "Connections": f["connections"]}
                                       for f in fps]), hide_index=True, width="stretch")
        else:
            st.caption("No complete TLS ClientHellos in this capture (older captures have no fingerprints).")
        st.caption("Each TLS client (Chrome, curl, Python, a malware toolkit) has its own fingerprint, read from the "
                   "unencrypted start of the connection. One program with several fingerprints, or a familiar program "
                   "name with an unusual fingerprint, is worth a look. Put known-bad ones in intel/custom.txt as "
                   "ja4:<fingerprint>.")

        st.subheader("Flow classifier trained on CIC-IDS2017")
        safe = sorted(glob.glob(os.path.join("models", "*.model.json")))      # cannot run code when loaded
        legacy = [f for f in sorted(glob.glob(os.path.join("models", "*.joblib")))   # pickles without a safe copy
                  if f[:-len(".joblib")] + ".model.json" not in safe]
        model_files = safe + legacy
        if not model_files:
            st.info("No trained model yet. Download the CIC-IDS2017 'MachineLearningCVE' CSV files "
                    "(unb.ca/cic/datasets/ids-2017.html), then run:\n\n"
                    "`python train_model.py cic path\\to\\MachineLearningCVE`\n\n"
                    "It saves a model in the models folder and this tab picks it up.")
        else:
            if st.session_state.get("ml_model") not in model_files:
                st.session_state["ml_model"] = next(
                    (m for m in model_files if m == detector.MODEL_PATH), model_files[0])
            model_path = st.selectbox("Model", model_files, key="ml_model",
                                      help="Models you trained with train_model.py. Use --tag to keep several.")
            bundle = load_bundle(model_path)
        if model_files and bundle is not None:
            profile = trust.load_profile()
            m = bundle["metrics"]
            c = st.columns(4)
            c[0].metric("Model", bundle["model_name"])
            c[1].metric("Test macro-F1", f"{m['macro_f1']:.3f}")
            c[2].metric("Attack detection rate", f"{m['attack_detection_rate']:.4f}")
            c[3].metric("False positive rate", f"{m['false_positive_rate']:.4f}")
            st.caption(f"Trained {bundle['created']} on {bundle['trained_flows']:,} flows. "
                       f"{bundle.get('note', '')} Scores come from held-out flows of the training datasets, so "
                       "they are optimistic: a model trained on one lab network caught only 30-44% of attacks on "
                       "another (train_multi.py, cross-dataset test), and your own traffic can look different.")
            scored = detector.score(result["flow_table"], bundle)
            assessed = trust.assess(scored, bundle, profile)
            usable = assessed[assessed["scorable"]]
            ignore_fragments = st.checkbox("Ignore flows cut off at the start or end of the capture (recommended)",
                                           value=True,
                                           help="A TCP flow counts only if it was seen from the opening SYN to its close. "
                                                "Fragments of connections that were already open look unlike the training data.")
            if ignore_fragments:
                usable = usable[usable["complete"]]
            min_conf = st.slider("Only flag when confidence is at least", 0.5, 0.99, 0.80, 0.01)
            flagged = usable[usable["flagged"] & (usable["confidence"] >= min_conf)]
            k = st.columns(3)
            k[0].metric("Flows in capture", f"{len(assessed):,}")
            k[1].metric("Scored", f"{len(usable):,}",
                        help="Flows with fewer than 2 packets or zero duration cannot be scored.")
            k[2].metric("Flagged", f"{len(flagged):,}")

            # ---- where this analysis may be wrong ----
            health = trust.health_report(assessed, result["scans"], result["df"], profile, model_files,
                                         ignoring_fragments=ignore_fragments)
            st.markdown("#### Where this analysis may be wrong")
            if not health["issues"]:
                st.success("No reliability problems found in this capture.")
            for n, issue in enumerate(health["issues"]):
                with st.container(border=True):
                    badge = {"handled": "✅ handled automatically", "covered by a rule": "🛡️ covered by a rule"}.get(
                        issue["status"], "⚠️ needs your attention")
                    st.markdown(f"**{issue['title']}** · {issue['side']} · {badge}")
                    st.write(issue["evidence"])
                    st.caption("Fix: " + issue["fix"])
                    action = issue.get("action")
                    if action and action[0] == "switch_model" and action[1] and action[1] != model_path:
                        st.button(f"Switch to {os.path.basename(action[1])}", key=f"switch-{n}",
                                  on_click=lambda p=action[1]: st.session_state.update(ml_model=p))

            # ---- the alerts, with reasons to doubt them ----
            if len(flagged):
                st.warning("Flagged flows are suspicions, not proof. Check the reliability column, and mark the "
                           "ones you have verified below.")
                view = flagged.sort_values("confidence", ascending=False)
                st.dataframe(pd.DataFrame({
                    "Time": pd.to_datetime(view["start"], unit="s").dt.strftime("%H:%M:%S"),
                    "Client": view["client_ip"], "Server": view["server_ip"], "Port": view["server_port"],
                    "App / server name": view["sni"].where(view["sni"] != "", view["app"]),
                    "Packets": view["packets"], "Predicted": view["prediction"],
                    "Confidence": view["confidence"].round(3), "Reliability": view["reliability"],
                    "Why it may be wrong": view["reasons"], "What drove the alert": view["drivers"]}),
                    hide_index=True)
                labels = {f"#{i} {r.client_ip} -> {r.server_ip}:{r.server_port} [{r.prediction} {r.confidence:.2f}]": i
                          for i, r in view.iterrows()}
                picked = st.multiselect("Alerts you have checked", list(labels), key="fb-pick")
                b1, b2 = st.columns(2)
                for col, verdict, text, key in ((b1, "false_positive", "It was normal traffic (false positive)", "fb-fp"),
                                                (b2, "true_positive", "It was a real attack", "fb-tp")):
                    if col.button(text, disabled=not picked, key=key):
                        feedback.record(view.loc[[labels[p] for p in picked]], verdict, source_id,
                                        os.path.basename(model_path), bundle["features"])
                        st.success(f"Saved {len(picked)} review(s) to {feedback.PATH}.")
            elif len(usable):
                st.success("No flows flagged at this confidence level.")
            fb = feedback.summary(feedback.load())
            if fb["reviewed"]:
                st.caption(f"Your reviews so far: {fb['reviewed']} alerts, {fb['false_positive']} normal traffic, "
                           f"{fb['true_positive']} real attacks. That is a measured precision on alerts you checked, "
                           "not on all traffic.")
            if len(usable):
                counts = usable["prediction"].value_counts().rename_axis("Predicted").reset_index(name="Flows")
                st.plotly_chart(tidy(px.bar(counts, x="Predicted", y="Flows", title="Predicted class per scored flow"), 280))

    # ---------------- Packet inspector ----------------
    with tab_pkt:
        f1, f2, f3, f4 = st.columns([2, 2, 3, 1])
        protos = f1.multiselect("Protocol", sorted(df["proto"].unique()))
        dirs = f2.multiselect("Direction", ["IN", "OUT", "FWD"])
        text = f3.text_input("Search IP, domain or info")
        limit = f4.selectbox("Rows", [200, 500, 2000])
        view = df
        if protos:
            view = view[view["proto"].isin(protos)]
        if dirs:
            view = view[view["dir"].isin(dirs)]
        if text:
            hit = pd.Series(False, index=view.index)
            for col in ("src", "dst", "info"):
                hit |= view[col].astype(str).str.contains(text, case=False, regex=False, na=False)
            view = view[hit]
        view = view.iloc[::-1].head(limit)
        table = pd.DataFrame({
            "Time": view["time"], "Proto": view["proto"], "Layer": view["layer"], "Dir": view["dir"],
            "Source": [endpoint(i, p) for i, p in zip(view["src"], view["sport"])],
            "Destination": [endpoint(i, p) for i, p in zip(view["dst"], view["dport"])],
            "Bytes": view["size"].astype(int), "Flags": view["flags"], "Info": view["info"],
        })
        st.caption(f"Showing {len(table):,} packets, newest first.")
        st.dataframe(table, hide_index=True)
        st.download_button("Download these rows as CSV", table.to_csv(index=False), "packets.csv")

    # ---------------- Findings ----------------
    with tab_find:
        if not findings:
            st.success("No problems detected.")
        for n, finding in enumerate(sorted(findings, key=lambda x: ["ERROR", "WARN", "INFO"].index(x[0]))):
            lvl, msg = finding
            {"ERROR": st.error, "WARN": st.warning, "INFO": st.info}[lvl](msg)
            key = f"explain-{n}-" + hashlib.md5(msg.encode()).hexdigest()[:10]   # n: identical texts are possible
            prompt = explain.build_prompt(finding, result)
            if st.button("Explain this finding", key=key + "-btn"):
                with st.spinner("Asking the AI backend..."):
                    try:
                        st.session_state[key] = explain.explain(
                            prompt, api_key=api_key_input, provider=PROVIDERS[backend], model=ollama_model)
                    except explain.ExplainError as e:
                        st.session_state[key] = (f"Could not get an explanation: {e}", None)
            if key in st.session_state:
                answer, used = st.session_state[key]
                st.markdown(answer)
                if used:
                    st.caption(f"Generated by {used}. AI can be wrong: use it to decide what to test, "
                               "not as proof.")
            with st.expander("Preview exactly what would be sent"):
                st.code(prompt, language="text")
        with st.expander("What the rules look for"):
            st.markdown(
                "- **SYN with no SYN-ACK** (2+ attempts): the host is down, unreachable or filtered.\n"
                "- **DNS name never answered** by any server: blocked or dropped on the path.\n"
                "- **Slow handshakes**: servers above the latency threshold, usually far away.\n"
                "- **Ping loss**: unstable link, or a host that blocks ICMP.\n"
                "- **Many resets (RST)**: 5+ connections, and 20%+ of all, reset by the other side: a firewall "
                "or an unstable link (resets your own PC sends are normal and not counted).\n"
                "- **Port scan**: one host contacting 20+ different ports on another within 10 seconds.\n"
                "- **LAN sweep**: one device probing 15+ local addresses within 10 seconds.\n"
                "- **ARP conflict**: one IP claimed by two devices (possible ARP spoofing).\n"
                "- **Blocklist**: this PC exchanged packets with, looked up, or opened TLS to an address on a "
                "list of known-malicious IPs and domains.")
            lists = intel.default()
            if lists.loaded:
                st.caption("Blocklists loaded: " + ", ".join(
                    f"{intel.SOURCES.get(s, {}).get('name', 'your custom list')} ({i['entries']:,}, "
                    f"{i['age_hours']:.0f} h old)" for s, i in lists.loaded.items()))
            else:
                st.caption("No blocklists downloaded yet: run `python intel.py update`.")

    # ---------------- LAN devices ----------------
    with tab_lan:
        devices = result["devices"]
        known = load_known_devices(DEVICES_FILE)
        for ip, macs, t0, t1 in result["arp_conflicts"]:
            st.error(f"**{ip} was claimed by {len(macs)} devices**: "
                     + ", ".join(f"{lan.describe(m)} ({n} times)" for m, n in macs)
                     + ". If this is your router, another device may be impersonating it (ARP spoofing).")
        if not devices:
            st.info("No local devices in this capture. Captures made before device addresses were recorded "
                    "only show devices that answered ARP requests.")
        else:
            rows = []
            for mac, d in sorted(devices.items(), key=lambda kv: -kv[1]["packets"]):
                k = known.get(mac)
                rows.append({"Name": ", ".join(d.get("names", [])[:2]) or (k.get("name", "") if k else ""),
                             "Kind": d.get("kind", "") or (k.get("kind", "") if k else ""),
                             "MAC": mac, "Vendor": lan.vendor(mac), "IP addresses": ", ".join(sorted(d["ips"])),
                             "Packets": d["packets"],
                             "Monitor knows it": ("yes" + (f" ({k['name']})" if k.get("name") else "")) if k
                             else ("no" if known else "-")})
            c = st.columns(3)
            c[0].metric("Devices in this capture", len(devices))
            c[1].metric("Randomized addresses", sum(lan.randomized(m) for m in devices))
            c[2].metric("Not yet known to the monitor", sum(r["Monitor knows it"] == "no" for r in rows) if known else "-")
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        st.caption("On Wi-Fi this PC sees its own traffic plus broadcasts from everyone else. Every device sends "
                   "ARP broadcasts within minutes of joining, so devices appear here, but not their internet "
                   "traffic. The live monitor remembers devices in devices.json and alerts on new ones.")

    # ---------------- Ask your capture (ask.py) ----------------
    with tab_ask:
        st.caption("Ask in plain English, e.g. 'which program uploaded the most?', 'what devices are on my "
                   "network?', 'anything suspicious?', 'what did chrome.exe connect to?'. The answer comes from "
                   "read-only lookups of this capture.")
        question = st.text_input("Your question", key="ask_q")
        use_ai = st.checkbox("Let the AI choose the lookup and word the answer (uses the backend set in the "
                             "sidebar)", value=False)
        if question:
            r = ask.ask(df, question, use_ai=use_ai, api_key=api_key_input, provider=PROVIDERS[backend],
                        model=ollama_model) if use_ai else ask.ask(df, question)
            st.markdown(f"**{r['answer']}**")
            st.caption(f"Lookup: {r['lookup']} {r['args'] or ''}  |  answered by: {r['by']}")
            st.dataframe(r["table"], hide_index=True, width="stretch")
            if r["sent"]:
                with st.expander("Exactly what was sent to the AI"):
                    st.code(r["sent"], language="text")

    # ---------------- Live alerts (monitor.py) ----------------
    with tab_alerts:
        alerts = load_alerts(ALERTS_LOG)
        if alerts.empty:
            st.info("No alerts yet. Start the live monitor in an Administrator terminal: "
                    "`python monitor.py --iface 3` (see monitor.example.toml for settings and webhooks).")
        else:
            day = alerts[alerts["time"] >= alerts["time"].max() - 86400]
            c = st.columns(3)
            c[0].metric("Alerts, all time", f"{len(alerts):,}")
            c[1].metric("Last 24 h of activity", f"{len(day):,}")
            c[2].metric("Most recent", alerts["when"].iloc[0])
            st.bar_chart(alerts.groupby("rule").size().sort_values(ascending=False), horizontal=True)
            st.dataframe(alerts[["when", "level", "rule", "text"]].head(500), hide_index=True,
                         width="stretch")
            st.caption("Each problem alerts once per cooldown period. To silence a known-good host, name or rule, "
                       "add it to the [allowlist] in your monitor.toml.")

        st.subheader("Response")
        state = load_json(os.path.join(".", "responses.json"), {"actions": []})
        active = [a for a in state.get("actions", []) if a.get("status") == "active"]
        if active:
            st.dataframe(pd.DataFrame([{
                "#": a["id"], "Action": a["kind"], "Target": a["target"], "Reason": a.get("reason", ""),
                "Until": pd.to_datetime(a["expires"], unit="s").strftime("%Y-%m-%d %H:%M") if a.get("expires")
                else "reboot"} for a in active]), hide_index=True, width="stretch")
            st.caption("Undo one with `python respond.py undo <#>`, or all with `python respond.py undo all` "
                       "(Administrator terminal).")
        else:
            st.caption("No active blocks or pins.")
        incidents = sorted(glob.glob(os.path.join("incidents", "*", "report.md")), reverse=True)[:20]
        for path in incidents:
            with st.expander(os.path.basename(os.path.dirname(path))):
                st.markdown(open(path, encoding="utf-8").read())


main_view()
