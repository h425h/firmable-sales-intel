# Signal catalogue (Step 22)

Code: `pipeline/signals.py` (one detector per signal, per record). Examples and counts: `python scripts/signal_examples.py data/sample/au_records.jsonl`.
Counts below are **unique services** (deduplicated by IP:port:transport) in the 92,281 Australian records (67,098 unique services), **after removing tagged noise only** (CDN, cloud, honeypot tags), before provider-domain/empty filtering, company matching and ICP. So they include, for example, Cloudflare-fronted and ServiceNow services. The recount after the full filter and by owner type is at the end of this file.

Each finding records the exact service it came from (IP:port) and whether it was **observed** directly or **inferred** from a version string, so every reason in the app links back to raw evidence.

## Exposure signals (raise the score)

| ID | Signal | Rule (fields) | AU count | Draft weight | Reason a rep can quote |
|---|---|---|---|---|---|
| E1 | Remote access exposed | RDP/VNC/Telnet/SMB/WinRM ports with a real response, or `rdp_encryption` | 379 | 25 | "Remote desktop (RDP) is open to the internet on port 3389" |
| E2 | Data store / files exposed | DB/infra modules (MongoDB, Redis, Elastic, InfluxDB, ClickHouse, MySQL, Kubernetes, Vault...), anonymous FTP, directory listings | 212 | 25 | "A MySQL database is reachable from the internet" |
| E3 | Edge device admin/VPN page | Title/product/cert matches FortiGate, Citrix, DrayTek, F5, MikroTik, SonicWall, Palo Alto...; vendor modules | 1,111 | 20 | "Your FortiGate admin/VPN login is on the internet" |
| E4 | End-of-life software | Exchange 2007–2019, Windows ≤2012/7, PHP < 8.1, `eol-product` tag | 675 | 20 (Exchange 30) | "Microsoft Exchange 2016 is out of support" |
| E5 | Weak crypto / VPN config | TLS ≤ 1.1 or SSL, SHA-1/MD5 or < 2048-bit RSA cert, weak SSH algorithms, IKE aggressive mode | 2,149 | 10 | "Your VPN allows IKE aggressive mode" |
| E6 | Certificate hygiene | Expired cert, placeholder subject ("MyCompany") | 660 | 5 | "Your TLS certificate expired in June 2026" |
| E7 | Known high-impact CVE | Curated list: Heartbleed, POODLE, Logjam, Citrix Bleed, FortiOS SSL-VPN, PAN-OS, Exchange ProxyLogon/ProxyShell... | 47 | 30 (×0.5 if inferred) | "Version matches Exchange ProxyShell (CVE-2021-34473)" |
| E8 | OT / IoT / NAS exposed | S7/Modbus/BACnet, `ics` tag, Dahua/Hikvision cameras, Synology/QNAP, HP iLO | 808 | 15 | "A Hikvision camera system is reachable from the internet" |
| E9 | Information leak | NTLM internal domain name; dev/uat/test/staging hostnames or cert names | 315 | 10 | "Leaks internal Windows domain 'corp.example.local'" |

## Value at risk (multiplier)

| ID | Signal | Rule | AU count | Effect |
|---|---|---|---|---|
| V1 | Sensitive access exposed | Exchange; patient/client/staff/student portals, payment/checkout/invoice, webmail/OWA, RD Web, Citrix Gateway, VPN portal | 422 | ×1.5 on the company's exposure score |

## Maturity (penalty, shown as a label)

| ID | Signal | Rule | AU count | Effect |
|---|---|---|---|---|
| M1 | Security maturity | WAF present, security.txt, HSTS + CSP both set | 2,284 | −15% each, capped at −30%; shown as a label |

## Company-level (defined in Steps 23–24)

| ID | Signal | Effect |
|---|---|---|
| F1 | ICP fit: country, not government/education/ISP/host/enterprise/security vendor | Filter toggles (tag, don't delete) |
| F2 | Size proxy: number of unique IPs/services attributed | Display + mid-market band filter |
| C1 | Confidence: attribution method + observed vs inferred findings | Separate column (high/medium/low), never in the score |

## Draft score (to refine in Step 25)

```
exposure  = Σ weight(signal) over the company's distinct signals (each signal counted once per company,
            plus a small bonus per extra affected service, capped)
priority  = exposure × (1.5 if V1) × (1 − maturity_penalty)
```

## Spot-check (5 real examples per signal) and fixes

First run, then fixes, then counts above:

| Signal | Problem found by reading examples | Fix |
|---|---|---|
| E2 | ClickHouse "found" on port 9000 behind TPG home lines: port 9000 is used by many things | Port-only matches require a matching product; ports 9000/8086 need the protocol module. 266 → 212 |
| E3 | MikroTik "admin interface" on port 161: that's SNMP naming the vendor, not an admin page | Exclude SNMP/NTP/DNS ports. 1,186 → 1,111 |
| E4 | "Windows 7" from a TCP fingerprint guess ("Windows 7 or 8") on a VMware port | Only trust explicit OS strings. 1,262 → 675 |
| E7 | HTTP/2 Rapid Reset inferred on most HTTP/2 servers (bulk version match) | Removed from the curated list. 501 → 47 |
| V1 | "login" matched routers, libraries and hosting panels: too generic | Only specific sensitive pages. 2,142 → 422 |

Still to check by hand: E1 includes foreign-owned VPS ranges geolocated to AU (handled by ICP/attribution); E3 includes university and Catholic Education networks (excluded by ICP); nginx 1.24 tagged EOL by the scanner is weak evidence (inferred, low weight).

## Review of my own spot-check (seed 3) and weights v2

**What I found reading 55 random lines:** the *facts* mostly hold (open ports, expired certs, legacy TLS are observed), but the *owners* are weak: most `org` values are ISPs, hosts, government or universities; only ~5 of 55 lines name a plausible business. Doubtful: E4/E7 are mostly inferred, E8 samples were all home cameras, M1 fired on Google and Cloudflare, E3/V1 flag login pages that are public by design.

**Fixes:** keep observed and inferred separate in every score, and tag owner type (Step 24) before anything is ranked.

| Signal | v1 | v2 (`scoring/weights.yaml`) | Why |
|---|---|---|---|
| E1 remote access | 25 flat | RDP 25, SMB 25, VNC 20, Telnet 15, WinRM 10 | Directly attackable, but not equally |
| E3 edge page | 20 | **10**, +10 only with a version/CVE match on the same service | A VPN login page is public by design; the scan can't see patch level or MFA |
| E4 Exchange | 30 | 30, counted once per service | Was able to score three times (E4 + V1 + E7) |
| E4 generic | 20 | Windows 20, PHP 15, generic 10, all ×0.5 when inferred | Inferred evidence (e.g. nginx 1.24) is weak |
| E7 CVE | 30 ×0.5 | unchanged | Effectively 15, since samples were inferred |
| E2 data store | 25 | 25, **0 on hosting-provider owners** | Shared hosts expose MySQL on purpose |
| E5 / E6 / E9 | 10 / 5 / 10 | unchanged | E5 is the most common signal, so kept low |
| E8 OT/IoT | 15 | 15, **business owners only** | Samples were home cameras |
| V1 value at risk | ×1.5 | **×1.25**, only with E1/E2/E4/E7 present | Fired on the same public login pages as E3 (double counting) |
| M1 maturity | −15% per signal | −10%, max −30%, **only if most web services show it** | One WAF on one service isn't company-wide maturity |

**Scoring rules added:** one service, one headline (strongest finding + 25% of the rest); extra affected services add 20% each, capped at 3.

**How I'll defend the weights**
1. **Principles:** observed beats inferred; directly attackable beats hygiene; rarer signals discriminate better.
2. **They are hypotheses, so I test them:** a sensitivity run shifts every weight by ±50% and measures how much the top 50 changes (overlap). A stable top 50 means exact weights matter less.
3. **Outside evidence:** check against public breach data (Step 37) and the initial-access vectors in ASD's threat reporting (remote access, edge devices, unpatched internet-facing software).

## Recount after the full filter and owner type (Step 24 review)

`python scripts/rank_preview.py data/sample/au_records.jsonl`: full Step 23 filter (tags + provider domains + empty responses), then attribution.

| Signal | After full filter (all owners) | Business-owned only |
|---|---|---|
| E1 remote access | 368 | 130 |
| E2 data exposure | 206 | 58 |
| E3 edge device | 1,111 | 277 |
| E4 end-of-life software | 631 | 311 |
| E5 weak crypto | 2,071 | 689 |
| E6 cert hygiene | 646 | 383 |
| E7 curated CVE | 23 | 17 |
| E8 OT/IoT | 808 | 63 |
| E9 information leak | 296 | 91 |
| M1 maturity | 2,203 | 578 |
| V1 value at risk | 421 | 172 |

The tables earlier in this file overstated what reaches the ranking: e.g. E8 is 808 services but only 63 business-owned (most are home cameras on ISP lines), and M1's 2,203 shrinks to 578.

**E3 narrative, corrected:** the field sweep's "2,073 edge devices" was a loose match before deduplication (it included SNMP). The detector keeps 1,111; the weight is 10 because a login page is public by design. ASD lists edge devices among frequently attacked targets ([ASD Annual Cyber Threat Report 2024–25](https://www.cyber.gov.au/about-us/view-all-content/reports-and-statistics/annual-cyber-threat-report-2024-2025): 120+ incidents, 96% successful) and names valid accounts and external remote services as the top initial-access routes in ransomware incidents, which is why E1 (RDP/SMB 25) outweighs E3.
