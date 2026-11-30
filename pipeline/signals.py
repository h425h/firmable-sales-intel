"""Signal detection on a single scan record.

Each detector looks at one parsed record and returns zero or more Findings. A Finding is
one piece of evidence a salesperson can quote, tied to the exact service it came from.
Scoring (scoring/) aggregates findings per company; this module never sees companies.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

NOISE_TAGS = {"cdn", "cloud", "honeypot"}


@dataclass(frozen=True)
class Finding:
    signal: str        # signal id from notes/SIGNALS.md
    detail: str        # short human-readable evidence, e.g. "RDP open on 3389"
    certainty: str     # "observed" (seen directly) or "inferred" (from a version string)
    kind: str = ""     # sub-type used for weighting, e.g. "RDP", "exchange", "php"


def _txt(*parts) -> str:
    return " ".join(str(p) for p in parts if p)


# --- E1 remote access -------------------------------------------------------
REMOTE_PORTS = {3389: "RDP", 5900: "VNC", 5901: "VNC", 23: "Telnet", 445: "SMB", 5985: "WinRM", 5986: "WinRM"}

def remote_access(d: dict) -> list[Finding]:
    port = d.get("port")
    has_data = bool(d.get("data")) or any(k in d for k in ("rdp_encryption", "ntlm", "smb", "vnc", "telnet"))
    if port in REMOTE_PORTS and has_data:
        return [Finding("E1_remote_access", f"{REMOTE_PORTS[port]} open on port {port}", "observed", REMOTE_PORTS[port])]
    if "rdp_encryption" in d:
        return [Finding("E1_remote_access", f"RDP open on port {port}", "observed", "RDP")]
    return []


# --- E2 exposed data stores and file shares --------------------------------
DB_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 27017: "MongoDB", 6379: "Redis",
            9200: "Elasticsearch", 8086: "InfluxDB", 9000: "ClickHouse", 1521: "Oracle"}
DB_MODULES = ("mongodb", "redis", "elastic", "influxdb", "clickhouse", "mysql", "oracle_tnslsnr",
              "kubernetes", "consul", "vault", "node_exporter", "cassandra")

def data_exposure(d: dict) -> list[Finding]:
    out = []
    for k in DB_MODULES:
        if d.get(k):
            out.append(Finding("E2_data_exposure", f"{k} service exposed on port {d.get('port')}", "observed"))
    port = d.get("port")
    prod = str(d.get("product") or "").lower()
    if (not out and port in DB_PORTS and port not in (9000, 8086) and d.get("data")
            and (not prod or DB_PORTS[port].lower()[:5] in prod)):
        out.append(Finding("E2_data_exposure", f"{DB_PORTS[port]} reachable on port {port}", "observed"))
    ftp = d.get("ftp")
    if ftp and ftp.get("anonymous"):
        out.append(Finding("E2_data_exposure", "anonymous FTP login allowed", "observed"))
    title = ((d.get("http") or {}).get("title") or "")
    if d.get("open_dir") or re.match(r"index of /", title, re.I):
        out.append(Finding("E2_data_exposure", "public directory listing", "observed"))
    return out


# --- E3 edge device admin/VPN pages ----------------------------------------
EDGE = re.compile(r"(fortigate|fortinet|citrix gateway|netscaler|vigor|draytek|big-?ip|globalprotect|"
                  r"sonicwall|watchguard|pulse secure|ivanti|routeros|mikrotik|sophos|anyconnect|vpn portal|"
                  r"palo alto)", re.I)

def edge_device(d: dict) -> list[Finding]:
    h = d.get("http") or {}
    cert = (d.get("ssl") or {}).get("cert") or {}
    blob = _txt(h.get("title"), d.get("product"), (cert.get("issuer") or {}).get("O"), (cert.get("subject") or {}).get("O"))
    m = EDGE.search(blob)
    if d.get("port") in (161, 162, 123, 53):   # SNMP/NTP/DNS: vendor named, but no admin interface
        return []
    if m or any(k in d for k in ("fortinet", "draytek_vigor", "mikrotik_routeros", "mikrotik_winbox", "cisco_anyconnect")):
        name = m.group(1) if m else next(k for k in ("fortinet", "draytek_vigor", "mikrotik_routeros", "mikrotik_winbox", "cisco_anyconnect") if k in d)
        return [Finding("E3_edge_device", f"{name} admin/VPN interface on the internet (port {d.get('port')})", "observed")]
    return []


# --- E4 end-of-life software -----------------------------------------------
EOL_EXCHANGE = re.compile(r"Exchange Server (2007|2010|2013|2016|2019)")
OLD_WINDOWS = re.compile(r"Windows (Server )?(2003|2008|2012|XP|Vista)\b|Windows 7(?! or 8)", re.I)

def eol_software(d: dict) -> list[Finding]:
    out = []
    ex = d.get("microsoft_exchange") or {}
    m = EOL_EXCHANGE.search(str(ex.get("name") or ""))
    if m:
        out.append(Finding("E4_eol_software", f"Microsoft Exchange {m.group(1)} (out of support)", "observed", "exchange"))
    osn = _txt(d.get("os"), *((d.get("ntlm") or {}).get("os") or []))
    if OLD_WINDOWS.search(osn):
        out.append(Finding("E4_eol_software", f"unsupported Windows ({OLD_WINDOWS.search(osn).group(0)})", "inferred", "windows"))
    hdr = {k.lower(): v for k, v in ((d.get("http") or {}).get("headers") or {}).items()}
    pm = re.search(r"PHP/(\d+)\.(\d+)", _txt(hdr.get("server"), hdr.get("x-powered-by")))
    if pm and (int(pm.group(1)), int(pm.group(2))) < (8, 1):
        out.append(Finding("E4_eol_software", f"PHP {pm.group(1)}.{pm.group(2)} (out of support)", "observed", "php"))
    if "eol-product" in (d.get("tags") or []) and not out:
        out.append(Finding("E4_eol_software", f"end-of-life {d.get('product') or 'product'} {d.get('version') or ''}".strip(), "inferred", "generic"))
    return out


# --- E5 weak crypto / VPN config --------------------------------------------
def weak_crypto(d: dict) -> list[Finding]:
    out = []
    s = d.get("ssl") or {}
    legacy = [v for v in (s.get("versions") or []) if v in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")]
    if legacy:
        out.append(Finding("E5_weak_crypto", f"supports legacy {', '.join(legacy)}", "observed"))
    cert = s.get("cert") or {}
    sig = str(cert.get("sig_alg") or "")
    bits = (cert.get("pubkey") or {}).get("bits") or 0
    if sig.startswith(("sha1", "md5")) or (str((cert.get("pubkey") or {}).get("type")) == "rsa" and 0 < bits < 2048):
        out.append(Finding("E5_weak_crypto", f"weak certificate ({sig}, {bits}-bit)", "observed"))
    kex = (d.get("ssh") or {}).get("kex") or {}
    if re.search(r"diffie-hellman-group1-sha1|3des|arcfour|-cbc", _txt(*(kex.get("kex_algorithms") or []), *(kex.get("encryption_algorithms") or []))):
        out.append(Finding("E5_weak_crypto", "SSH offers outdated algorithms", "observed"))
    if (d.get("isakmp") or {}).get("aggressive"):
        out.append(Finding("E5_weak_crypto", "VPN allows IKE aggressive mode", "observed"))
    return out


# --- E6 certificate hygiene ---------------------------------------------------
def cert_hygiene(d: dict) -> list[Finding]:
    cert = (d.get("ssl") or {}).get("cert") or {}
    if not cert:
        return []
    if cert.get("expired"):
        return [Finding("E6_cert_hygiene", f"expired TLS certificate (expired {str(cert.get('expires'))[:8]})", "observed")]
    if (cert.get("subject") or {}).get("O") in ("MyCompany", "NA", "none", "Acme Co", "XX"):
        return [Finding("E6_cert_hygiene", "default placeholder certificate", "observed")]
    return []


# --- E7 curated, specific CVEs ------------------------------------------------
CURATED_CVES = {
    "CVE-2014-0160": "Heartbleed (OpenSSL)", "CVE-2014-3566": "POODLE (SSLv3)",
    "CVE-2015-4000": "Logjam (weak DH)", "CVE-2023-44487": "HTTP/2 Rapid Reset",
    "CVE-2024-3400": "PAN-OS GlobalProtect", "CVE-2023-4966": "Citrix Bleed",
    "CVE-2018-13379": "FortiOS SSL-VPN path traversal", "CVE-2019-19781": "Citrix ADC traversal",
    "CVE-2021-26855": "Exchange ProxyLogon", "CVE-2021-34473": "Exchange ProxyShell",
}

def curated_cve(d: dict) -> list[Finding]:
    out = []
    for cve, info in (d.get("vulns") or {}).items():
        if cve in CURATED_CVES and cve != "CVE-2023-44487":   # Rapid Reset is bulk-matched to most HTTP/2 servers
            cert = "observed" if info.get("verified") else "inferred"
            out.append(Finding("E7_known_cve", f"{cve} {CURATED_CVES.get(cve, '')}".strip(), cert))
    return out


# --- E8 OT / IoT / NAS ----------------------------------------------------------
OT_MODULES = ("siemens_s7", "modbus", "bacnet", "dnp3", "ethernetip", "dahua", "dahua_dvr_web", "hikvision",
              "synology_dsm", "qnap", "hp_ilo", "reolink_baichuan", "ip_camera")

def ot_iot(d: dict) -> list[Finding]:
    hits = [k for k in OT_MODULES if d.get(k)]
    if "ics" in (d.get("tags") or []):
        hits.append("industrial control system")
    if hits:
        return [Finding("E8_ot_iot", f"{hits[0].replace('_', ' ')} exposed on port {d.get('port')}", "observed")]
    return []


# --- E9 information leaks ------------------------------------------------------
NONPROD = re.compile(r"(^|[.-])(dev|uat|test|staging|stage|qa|sandbox)\d*[.-]", re.I)

def info_leak(d: dict) -> list[Finding]:
    out = []
    n = d.get("ntlm") or {}
    dom = n.get("dns_domain_name") or n.get("netbios_domain")
    if dom:
        out.append(Finding("E9_info_leak", f"leaks internal Windows domain '{dom}'", "observed"))
    names = _txt(*(d.get("hostnames") or []), ((d.get("ssl") or {}).get("cert") or {}).get("subject", {}).get("CN"))
    if NONPROD.search(names):
        out.append(Finding("E9_info_leak", f"non-production system exposed ({NONPROD.search(names).group(0).strip('.-')})", "observed"))
    return out


# --- V1 value at risk ----------------------------------------------------------
SENSITIVE = re.compile(r"(patient|client (portal|login)|member login|payment|checkout|invoice|webmail|"
                       r"outlook web|\bowa\b|remote desktop web|rd web|citrix gateway|vpn portal|globalprotect|"
                       r"intranet|staff portal|student portal)", re.I)

def value_at_risk(d: dict) -> list[Finding]:
    h = d.get("http") or {}
    if d.get("microsoft_exchange"):
        return [Finding("V1_value_at_risk", "email server (Exchange)", "observed")]
    m = SENSITIVE.search(_txt(h.get("title"), (h.get("html") or "")[:5000]))
    if m:
        return [Finding("V1_value_at_risk", f"sensitive access page ('{m.group(0).lower()}')", "observed")]
    return []


# --- M1 maturity (negative) ------------------------------------------------------
def maturity(d: dict) -> list[Finding]:
    h = d.get("http") or {}
    out = []
    if h.get("waf"):
        out.append(Finding("M1_maturity", f"behind WAF ({str(h['waf']).split(' (')[0]})", "observed"))
    if h.get("securitytxt"):
        out.append(Finding("M1_maturity", "publishes security.txt", "observed"))
    hdr = {k.lower() for k in (h.get("headers") or {})}
    if {"strict-transport-security", "content-security-policy"} <= hdr:
        out.append(Finding("M1_maturity", "HSTS and CSP headers set", "observed"))
    return out


DETECTORS = [remote_access, data_exposure, edge_device, eol_software, weak_crypto, cert_hygiene,
             curated_cve, ot_iot, info_leak, value_at_risk, maturity]


def detect(d: dict) -> list[Finding]:
    """All findings for one record (noise records return nothing)."""
    if NOISE_TAGS & set(d.get("tags") or []):
        return []
    out: list[Finding] = []
    for fn in DETECTORS:
        out.extend(fn(d))
    return out
