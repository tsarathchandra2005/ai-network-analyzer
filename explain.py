"""
LLM explainer: turns a finding from the analyzer into a plain-English diagnosis.

Two backends, chosen automatically:
  1. Claude API       - needs an API key (ANTHROPIC_API_KEY environment variable, or typed in the dashboard)
  2. Local Ollama     - free and fully offline; needs Ollama running with a model pulled

Nothing is sent anywhere until you click "Explain". Private LAN addresses are masked first; public IPs,
server names (DNS, TLS SNI) and ports are NOT masked, so with the Claude backend they leave your PC. The
dashboard can show you the exact text that would be sent.

Local model: a custom Ollama model called "net-analyzer" (built from the Modelfile in this project) is used
if it exists, otherwise llama3.2.

Optional environment variables: CLAUDE_MODEL, OLLAMA_MODEL, OLLAMA_URL
"""
import json
import os
import re
import urllib.error
import urllib.request

DEFAULT_CLAUDE_MODEL = "claude-haiku-5-5"      # small and cheap; set CLAUDE_MODEL=claude-sonnet-5-5 for more depth
DEFAULT_OLLAMA_MODEL = "llama3.2"
CUSTOM_OLLAMA_MODEL = "net-analyzer"           # created with: ollama create net-analyzer -f Modelfile
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")

SYSTEM = (
    "You are a careful network troubleshooting assistant helping a student read the output of a passive "
    "packet analyzer. You get one finding plus a compact summary of the capture. Reply in plain English, "
    "under 220 words, using exactly these headings: **What it means**, **Likely causes** (ranked, most "
    "likely first), **What to try next** (2 to 4 concrete tests, using Windows commands where useful). "
    "A passive capture shows symptoms, not proof of cause: say what is uncertain, and never invent "
    "facts that are not in the data."
)


SYSTEM_OVERVIEW = (
    "You are explaining a network capture to a student. You get a compact summary produced by a passive "
    "packet analyzer. Use only that summary. Reply in plain English, under 250 words, with exactly these "
    "headings: **What happened** (2 to 3 sentences on what the computer was doing, judging from the server "
    "names), **Who it talked to** (3 to 5 bullets: server name or IP and what it most likely is; say 'unknown' "
    "when there is no name), **Health check** (are there problems? use the findings), **What to look at next** "
    "(2 suggestions). Never invent servers, numbers or causes that are not in the summary."
)


class ExplainError(Exception):
    """A problem the user can act on (shown in the dashboard as-is)."""


# --------------------------------------------------------------------------
# Building the prompt
# --------------------------------------------------------------------------
_PRIVATE_V4 = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
                         r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b")
_LINK_LOCAL_V6 = re.compile(r"\bfe80:[0-9a-fA-F:]*", re.IGNORECASE)


def sanitize(text):
    """Mask private LAN addresses so they never leave the machine."""
    return _LINK_LOCAL_V6.sub("<LAN-IPv6>", _PRIVATE_V4.sub("<LAN-IP>", text))


def _mean(values):
    return sum(values) / len(values) if values else None


def capture_context(result):
    """A compact, anonymised summary of the capture (kept small on purpose)."""
    df = result["df"]
    span = df["t"].max() - df["t"].min()
    lines = [f"Capture: {len(df)} packets over {span:.0f} s.",
             "Protocols (packets): " + ", ".join(f"{p} {n}" for p, n in df["proto"].value_counts().head(8).items())]

    if result["dns"]:
        lines.append("DNS lookups (domain | server | queries sent | answered | avg ms):")
        rows = sorted(result["dns"].items(), key=lambda kv: (kv[1]["answered"] > 0, kv[0][0]))[:12]
        for (domain, server), s in rows:
            avg = _mean(s["lat"])
            lines.append(f"  {domain} | {server} | {s['sent']} | {s['answered']} | "
                         f"{'-' if avg is None else round(avg)}")

    if result["ping"]:
        lines.append("Ping (target | sent | received | avg ms):")
        for target, s in result["ping"].items():
            avg = _mean(s["rtt"])
            lines.append(f"  {target} | {s['sent']} | {len(s['rtt'])} | {'-' if avg is None else round(avg)}")

    shaken = [(ip, port, g) for (ip, port), g in result["groups"].items() if g["hs"]]
    shaken.sort(key=lambda x: x[2]["bytes"], reverse=True)
    if shaken:
        lines.append("TCP handshake time per server (top 8 by bytes):")
        for ip, port, g in shaken[:8]:
            lines.append(f"  {g['name'] or ip}:{port} | {round(_mean(g['hs']))} ms | {g['n']} connections")

    lines.append("All findings from the analyzer:")
    lines += [f"  [{lvl}] {msg}" for lvl, msg in result["findings"]]
    return "\n".join(lines)


def overview_context(result):
    """Capture summary plus traffic volumes and the busiest remote hosts."""
    df = result["df"]
    names = {ip: g["name"] for (ip, _), g in result["groups"].items() if g["name"]}
    down = int(df[df["dir"] == "IN"]["size"].sum())
    up = int(df[df["dir"] == "OUT"]["size"].sum())
    inn = df[df["dir"] == "IN"].groupby("src")["size"].sum()
    out = df[df["dir"] == "OUT"].groupby("dst")["size"].sum()
    total = inn.add(out, fill_value=0).sort_values(ascending=False).head(8)
    lines = [capture_context(result), f"Downloaded {down:,} bytes, uploaded {up:,} bytes.",
             "Busiest remote hosts (name or IP | bytes):"]
    lines += [f"  {names.get(ip, ip)} | {int(b):,}" for ip, b in total.items()]
    return "\n".join(lines)


def build_overview_prompt(result):
    return sanitize("Capture summary:\n" + overview_context(result))


def build_prompt(finding, result):
    return sanitize(f"Finding to explain:\n[{finding[0]}] {finding[1]}\n\nCapture summary:\n{capture_context(result)}")


# --------------------------------------------------------------------------
# Backends
# --------------------------------------------------------------------------
def ollama_available():
    try:
        with urllib.request.urlopen(f"{OLLAMA_URL}/api/tags", timeout=1.5):
            return True
    except (urllib.error.URLError, OSError, ValueError):
        return False


def ollama_models():
    """Names of the models installed in Ollama (empty list if Ollama is not running)."""
    try:
        with urllib.request.urlopen(f"{OLLAMA_URL}/api/tags", timeout=1.5) as r:
            return [m["name"] for m in json.load(r).get("models", [])]
    except (urllib.error.URLError, OSError, ValueError, KeyError):
        return []


def default_ollama_model():
    """Prefer the custom model, then llama3.2, then whatever is installed."""
    env = os.environ.get("OLLAMA_MODEL")
    if env:
        return env
    installed = ollama_models()
    for wanted in (CUSTOM_OLLAMA_MODEL, DEFAULT_OLLAMA_MODEL):
        for name in installed:
            if name.split(":")[0] == wanted:
                return name
    return installed[0] if installed else DEFAULT_OLLAMA_MODEL


def _ask_claude(prompt, api_key, system):
    try:
        import anthropic
    except ImportError:
        raise ExplainError("The 'anthropic' package is missing. Run: pip install anthropic")
    model = os.environ.get("CLAUDE_MODEL", DEFAULT_CLAUDE_MODEL)
    try:
        client = anthropic.Anthropic(api_key=api_key, timeout=30)
        msg = client.messages.create(model=model, max_tokens=600, system=system,
                                     messages=[{"role": "user", "content": prompt}])
    except anthropic.AuthenticationError:
        raise ExplainError("The Claude API rejected the API key. Check it at console.anthropic.com.")
    except anthropic.NotFoundError:
        raise ExplainError(f"Model '{model}' was not found. Set CLAUDE_MODEL to a model your account can use.")
    except anthropic.RateLimitError:
        raise ExplainError("Rate limit or credit problem on the Claude API. Wait a moment and try again, "
                           "and check your credit balance in the console.")
    except anthropic.APIConnectionError:
        raise ExplainError("Could not reach the Claude API. Check your internet connection.")
    except anthropic.APIError as e:
        raise ExplainError(f"The Claude API returned an error ({type(e).__name__}).")
    text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text").strip()
    if not text:
        raise ExplainError("The Claude API returned an empty answer. Try again.")
    return text, f"Claude ({model})"


def _ask_ollama(prompt, model, system):
    model = model or default_ollama_model()
    body = json.dumps({"model": model, "stream": False,
                       "options": {"temperature": 0.3, "num_ctx": 4096},
                       "messages": [{"role": "system", "content": system},
                                    {"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(f"{OLLAMA_URL}/api/chat", body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:     # first call loads the model: can take a minute
            text = json.load(r)["message"]["content"].strip()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise ExplainError(f"Ollama does not have the model '{model}'. Run: ollama pull {model}")
        raise ExplainError(f"Ollama returned an error (HTTP {e.code}).")
    except (urllib.error.URLError, OSError):
        raise ExplainError("Could not reach Ollama. Is it running? (start the Ollama app, then retry)")
    except (KeyError, ValueError):
        raise ExplainError("Ollama returned an unexpected answer.")
    if not text:
        raise ExplainError("The local model returned an empty answer. Try again.")
    return text, f"{model} (local model via Ollama, nothing left your computer)"


def explain(prompt, api_key=None, provider="auto", model=None, system=SYSTEM):
    """Return (answer, backend_label). provider: 'auto', 'claude' or 'ollama'.
    model applies to Ollama; system is the instruction prompt (SYSTEM or SYSTEM_OVERVIEW)."""
    key = (api_key or os.environ.get("ANTHROPIC_API_KEY") or "").strip()
    if provider == "claude":
        if not key:
            raise ExplainError("No API key. Paste one in the sidebar, or set the ANTHROPIC_API_KEY "
                               "environment variable.")
        return _ask_claude(prompt, key, system)
    if provider == "ollama":
        return _ask_ollama(prompt, model, system)
    if key:
        return _ask_claude(prompt, key, system)
    if ollama_available():
        return _ask_ollama(prompt, model, system)
    raise ExplainError("No AI backend available. Install Ollama from ollama.com and run: "
                       "ollama pull llama3.2   (or paste an Anthropic API key in the sidebar)")