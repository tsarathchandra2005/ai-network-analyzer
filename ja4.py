"""
JA4: a fingerprint of the program that opened a TLS connection, from its ClientHello (sent unencrypted).

Every TLS client (Chrome, Firefox, curl, Python, a malware toolkit) offers its own mix of cipher suites,
extensions and signature algorithms. JA4 (FoxIO; the method is open source under the BSD licence, and Wireshark
computes it too) turns that mix into a short, stable fingerprint:

    t13d1516h2_8daaf6152771_02713d6af862
    |||  | | |  |             +- c: SHA-256 (first 12 hex) of the sorted extensions (without SNI and ALPN),
    |||  | | |  |                   then "_" and the signature algorithms in their original order
    |||  | | |  +--------------- b: SHA-256 (first 12 hex) of the sorted cipher suites
    |||  | | +------------------ ALPN: first and last character of the first offered protocol (h2), or 00
    |||  | +-------------------- number of extensions (GREASE values are ignored everywhere)
    |||  +---------------------- number of cipher suites
    ||+------------------------- d = a server name (SNI) is present, i = none (connecting to an IP)
    |+-------------------------- TLS version: 13, 12, 11, 10 (highest in supported_versions, else the hello's)
    +--------------------------- t = TCP (QUIC hellos are encrypted at this point and are not fingerprinted)

Sorting makes the fingerprint stable even though Chrome shuffles its extension order on every connection.
"""
import hashlib

VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2",
            0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3"}


def is_grease(v):
    """GREASE values (0x0a0a, 0x1a1a, ... 0xfafa): random placeholders browsers add on purpose."""
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def _sha12(text):
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "000000000000"


def _alpn_code(alpn):
    if not alpn:
        return "00"
    first, last = alpn[0], alpn[-1]
    if first.isascii() and first.isalnum() and last.isascii() and last.isalnum():
        return first + last
    h = alpn.encode("latin-1", "replace").hex()                 # not printable: first and last hex digit
    return h[0] + h[-1]


def ja4(hello, transport="t"):
    """hello: dict from analyzer.parse_client_hello (complete). Returns the JA4 string, or None."""
    if not hello.get("complete") or hello.get("ciphers") is None:
        return None
    ciphers = [c for c in hello["ciphers"] if not is_grease(c)]
    exts = [e for e in hello["extensions"] if not is_grease(e)]
    versions = [v for v in hello.get("supported_versions") or [] if not is_grease(v)]
    version = VERSIONS.get(max(versions) if versions else hello.get("legacy_version"), "00")
    a = (f"{transport}{version}{'d' if 0 in exts else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}"
         f"{_alpn_code(hello.get('alpn') or '')}")
    b = _sha12(",".join(sorted(f"{c:04x}" for c in ciphers)))
    ext_text = ",".join(sorted(f"{e:04x}" for e in exts if e not in (0x0000, 0x0010)))
    sigs = ",".join(f"{s:04x}" for s in hello.get("sig_algs") or [] if not is_grease(s))
    c = _sha12(f"{ext_text}_{sigs}" if sigs else ext_text)
    return f"{a}_{b}_{c}"


def fingerprints(df):
    """[{ja4, programs, servers, connections}] for the TLS fingerprints in a capture (report.load DataFrame)."""
    from collections import Counter, defaultdict
    rows = df[df["info"].str.contains("JA4=", regex=False)]
    seen = defaultdict(lambda: {"programs": Counter(), "servers": Counter(), "connections": 0})
    for info, proc in zip(rows["info"], rows["process"] if "process" in rows else [""] * len(rows)):
        fp = info.split("JA4=")[1].split()[0]
        sni = info.split("SNI=")[1].split()[0] if "SNI=" in info else ""
        s = seen[fp]
        s["connections"] += 1
        if proc:
            s["programs"][proc] += 1
        if sni:
            s["servers"][sni] += 1
    return sorted(({"ja4": fp, "programs": [p for p, _ in s["programs"].most_common(3)],
                    "servers": [x for x, _ in s["servers"].most_common(3)], "connections": s["connections"]}
                   for fp, s in seen.items()), key=lambda d: -d["connections"])
