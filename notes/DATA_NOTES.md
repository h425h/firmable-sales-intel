# Data notes

My understanding of the dataset, written before pointing coding agents at it.

> Numbers marked **(head-20k)** come from the first 20,000 records, which cover only about 10 minutes of scanning on 27 Nov 2026. They are **not** a random sample. Re-check every one on the 1-in-1000 random sample (Step 10) before relying on it.

## 1. The file

| Fact | Value | How I know |
|---|---|---|
| Format | JSON Lines, compressed with zstd. One line = one service seen on one IP + port | `file` magic bytes, then read the first records |
| Compressed size | 14,076,758,953 bytes (14.1 GB) | `zstd -lv` |
| Decompressed size | 138,206,202,844 bytes (138 GB), ratio 9.8 | `zstd -lv` |
| Structure | 65 independent zstd frames, 128 MB window, XXH64 checksums | `zstd -lv` |
| Average record size | ~7.9 KB (head-20k) | 158.7 MB / 20,000 records |
| Records | **16,901,680** (exact) | `wc -l` over the full stream |
| Australian records | **92,281 (0.55%)** (exact) | `grep -c '"country_code": "AU"'` over the full stream |
| Scan date | 27 Nov 2026 | `timestamp` field |

**Implications**
- Only ~17 GB free on my laptop, so the file can never be decompressed to disk. Everything streams through `zstd -dc`.
- Frames can be decompressed independently, so one file can be split across parallel workers.

## 1b. Baseline throughput (naive shell pipeline)

One pass of `zstd -dc | tee awk | tee grep | wc -l` on my MacBook Air took **1 h 44 min** (6,242 s):
- **~22 MB/s, ~2,700 records/s.**
- zstd itself used only **~100 s of CPU** for the whole 138 GB (~1.4 GB/s): decompression is not the bottleneck.
- The slow parts were the single-threaded text tools (BSD `awk`/`grep`) behind `tee`, which makes every stage wait for the slowest.
- At this speed: 6,242 s × 1,000 files = 6,242,000 s ≈ **1,734 machine-hours per 1,000 files**. **A naive pipeline cannot keep up**, which motivates parallel-by-frame processing, fast JSON parsing (orjson) and extracting only needed fields.

**Second benchmark: Python + orjson (single core, sandbox VM):** parsing the 16,771-record sample and extracting core fields ran at **~13,100 records/s (~104 MB/s)**. Full file ≈ 21 min on one core (+ ~2 min decompression CPU); with 4–8 parallel workers across the 65 frames ≈ 5–10 min. ~5× faster than the shell baseline before parallelism. Per 1,000 files: 21.5 min × 1,000 ≈ **358 single-core hours**.

**Third benchmark: parallel frame reader (`scripts/extract_country.py`, 6 processes, my Mac):** full file in **179 s**: 16,901,680 records (exact match with the `wc -l` count), **~94,000 records/s, ~770 MB/s uncompressed**. **35× faster than the shell baseline** (6,242 s ÷ 179 s). Indexing the 65 frames took 63 s the first time (cached afterwards). At this speed: 179 s × 1,000 ≈ **50 machine-hours per 1,000 files**.

**Like-for-like caveat:** both runs decompressed every line and applied a text test to it, but the work differed: the baseline also drew a random sample through single-threaded `awk` and counted with `grep`, while the extractor ran a byte search and wrote matches. So 35× compares *the naive tooling* with *the parallel reader* on the same full pass, not identical code. The fairer single-core comparison is 22 MB/s (shell) vs 104 MB/s (Python + orjson).

**Fourth benchmark: the full pipeline (`python -m pipeline.run`, 6 processes, MacBook Air):** pass A (provider orgs) **348 s** (395 s on a second run), pass B (filter, attribution, signals, Parquet) **719 s**. One file end to end ≈ **1,067 s (~18 min)**: 16,901,680 records (exact) → 880,991 findings, ~15,800 records/s, ~130 MB/s uncompressed. Output: ~600 MB of Parquet. It is only ~6× faster than the naive baseline because it does far more work per record (attribution and 11 detectors instead of one text test). See `SCALING.md`.

## 2. What one record looks like

| Field | Meaning (my reading) | Coverage (head-20k) |
|---|---|---|
| `ip_str`, `port`, `transport` | The service that was scanned | ~99% |
| `data` | Raw banner or response (HTTP headers, SSH/SMTP greeting). Present on every record but **empty in 30.5% of non-noise records** (port answered, said nothing); often headers only or an error string | key 100%, non-empty ~70% of non-noise |
| `hostnames`, `domains` | Reverse-DNS names and their registered domains | domains non-empty in 72% |
| `org`, `isp`, `asn` | Who owns the IP block (often the host or ISP, **not** the customer). They often differ: OVH Australia vs OVH SAS, Servers Australia vs "Wholesale Services Provider", HostPapa vs Hostwinds, "NCC" vs Telefonica Germany. `org` looks like the more specific entity and `isp` the parent/upstream (a guess from a few records) | ~100% |
| `location` | Country, city, coordinates | 100% |
| `_shodan.module` | Which scanner module produced the record (http, ssh, smtp, auto...) | 100% |
| `tags` | Labels such as `cdn`, `cloud`, `honeypot`, `eol-product`, `self-signed`, `vpn` | 68% |
| `product`, `version`, `cpe23` | Detected software and version | product 16%, cpe 21% |
| `vulns` | CVEs matched to the software, each with CVSS, EPSS, `verified` flag, summary | 3.0% |
| `http` | Status, title, headers, HTML, detected components with versions, `securitytxt`, robots, sitemap | 25% |
| `ssl` | TLS versions, cipher, certificate (subject, issuer, issued, expires, `expired`) | 7.2% |
| `cloud` | Cloud provider and region | 31% |
| `link` | Connection type guess, e.g. "DSL" | ~87% (head-20k) |
| `cloud.provider`, `cloud.region`, `cloud.service` | Cloud platform details | 31% |
| `http.waf` | Web application firewall in front of the site | subset of http |
| `http.identifiers` | IDs found in the page (e.g. analytics IDs). **Worth watching:** a shared ID can link several IPs to one owner | subset of http |
| `os`, `uptime`, `info` | OS guess, uptime, extra product info | low |
| `ssh`, `snmp`, `ftp`, `dns`, ... | Protocol-specific details | small |

## 3. Noise

- **CDN and cloud dominate (head-20k):** `cdn` tag 6,713, `cloud` tag 6,106. Only 7,228 records (36%) are not CDN, cloud or honeypot. Top orgs: Incapsula 5,801, Google 5,193.
- **Honeypots:** 387 records (1.9%) tagged `honeypot`. They look extremely vulnerable on purpose and must be dropped.
- **Hosting domains look like companies:** after removing CDN/cloud, the most common domains are still hosts and ISPs (googleusercontent.com, flyio.net, your-server.de, scw.cloud, spectrum.com, contaboserver.net). A domain is **not** the customer.
- **Certificate organisation names are often defaults:** Microsoft Corporation, "Acme Co", "XX", Plesk, BT-PANEL.

## 4. Security-relevant fields (head-20k)

- `vulns`: 602 records. Each CVE has `cvss`, `epss` (probability of exploitation), `ranking_epss`, `verified`. Many have `verified: false`, meaning matched from the version string, not confirmed.
- Tags: `eol-product` 164, `self-signed` 173, `vpn` 202, `iot` 27, `database` 21, `eol-os` 4.
- Expired certificates: 103.
- Risky exposed services by port: FTP 45, MySQL 26, RDP 16, Redis 13, Modbus 10, VNC 8, MongoDB 8, SMB 6, MSSQL 6, Elasticsearch 5, Postgres 3, Telnet 3.
- OT/IoT scanner modules: `omron-tcp` 354, `dahua-dvr` 54, `rtsp-tcp` 56.
- Maturity hints: `http.securitytxt`, security headers in `http.headers`.

## 5. Geography (head-20k)

US 7,987 · SG 5,720 · CN 1,207 · GB 470 · DE 414 · HK 384 · ... · **AU 108 (0.5%)**.
Exact full-file count: **92,281 Australian records (0.55%)**, close to the head-20k share.

## 6. Open questions

- [x] Is head-20k representative? Mostly yes: see section 9.
- [x] Exact record count? 16,901,680.
- [ ] What share of records can be tied to a real company?
- [ ] How many Australian records survive noise filtering?
- [ ] How reliable are `verified: false` CVEs?
- [ ] Can industry be inferred from `http.title` / `http.html`?
- [ ] What are the busy odd ports (5560, 12284, 9197) on the `auto` module?

## 7. Candidate signals (hypotheses, to test in Step 22)

| Signal | Category | Field(s) | Checked on examples? | Verdict |
|---|---|---|---|---|
| | | | | |

## 8. Surprises and gotchas

- The first lines of the file cover only ~10 minutes of scanning, so `head` is a biased sample.
- A few new CVE IDs (e.g. CVE-2026-123158) appear on hundreds of records each. Worth finding out what software they hit.

## 9. Random 1-in-1000 sample vs head-20k

Sample: `data/sample/sample_1in1000.jsonl`, **16,771 records** drawn across the whole file (seed 42).

| Measure | head-20k | Random sample |
|---|---|---|
| CDN / cloud / honeypot share | 64% | **65.2%** |
| Honeypot tag | 1.9% | 1.6% |
| Records with CVEs | 3.0% | 2.7% |
| ...of which have a CVE with EPSS ≥ 0.1 | n/a | 422 of 456 (93%) |
| ...of which have any `verified: true` CVE | n/a | **3 of 456** |
| Has `http` | 25% | 27% |
| Has `ssl` | 7.2% | 8.4% |
| Expired certificates | 103 | 77 |
| Australian records | 108 | 99 |

Risky exposed services (random sample): MSSQL 50, FTP 45, Elasticsearch 26, RDP 16, MySQL 14, MongoDB 14, Redis 10, Modbus 6, Postgres 5, SMB 4, Telnet 4, VNC 2.

**What this tells me**
- The head of the file was a fair guide; the noise share (~65%) holds across the file.
- **Almost no CVEs are verified** (3 of 456 records). Nearly all are inferred from version strings, so CVEs are "probably vulnerable", never proof.
- **93% of CVE records have EPSS ≥ 0.1**, so a 0.1 cut-off doesn't separate anything. Need to look at the EPSS distribution and which CVEs dominate before using it.
- **Only 99 Australian records in the sample (67 after removing noise)**: far too few to study Australia from this sample. Need a dedicated AU extract (all 92,281 records).
- Australian non-noise records' domains are mostly **ISPs** (TPG, Telstra, Superloop, Dodo): a lot of AU records are home or small-office broadband, not companies. Company attribution will cut the AU list hard.

## 10. Exploration counts on the random sample (Steps 15–17)

Queries: `scripts/load_sample.sql`, then DuckDB on table `s` (16,771 records).

### What's in it
- **Country:** US 44.6%, Singapore 25.5%, China 6.2%; top three = 76%. Singapore is **93.9% noise** (CDN/cloud edges), US 77.7%. Australia: 99 records in the sample (exact full-file count 92,281).
- **Port:** long tail; the top 15 ports cover only ~26%. 443 (6.9%), 80 (5.6%), 22 (3.8%) lead; 2086, 500 (IKE/VPN) and 7547 (TR-069 home-router management) are unusually high.
- **Module:** `auto` is 56.3%, more than all web modules together (27.5%); `ssh` 3.4%. My reading: `auto` = port not matched to a specific module, so `product` is often missing.
- **Product:** OpenSSH 621, nginx 577; ~400 of the top-20 counts are CDN/edge products. Consumer gear is common (Huawei Home Gateway, TR-069, Chromecast, SOCKS/Ncat proxies). Business products (IIS 53, WinRM 18, VNC 15, Cisco 17) are a small slice.
- **Tags:** `cdn` 34.2% and `cloud` 32.2% overlap (CloudFront has both). `honeypot` 266 (1.6%) > `eol-product` 115 (0.7%). `database` 17, `eol-os` 9, `ics` 1: the "evidence" tags are rare.

### Noise
- **CDN/cloud/honeypot tags:** 10,931 (65.2%); 5,840 (34.8%) left. Tags add to 11,404, so ~473 records have more than one.
- **Empty responses:** 1,783 of the 5,840 (30.5%) have `data` = "".
- **ISP-style hostnames** (`dynamic|pool|dsl|broadband|cust|dhcp`): 323 of 5,840 (5.5%). A floor: the regex misses many ISP naming styles.
- **The tags miss a lot of cloud:** 269 non-noise records are on `googleusercontent.com` (Google Cloud VMs) with no `cloud` tag; Scaleway, Fly.io, Hetzner etc. also get through. **Noise rules need a domain/ASN list, not just tags.**
- **Australia:** 32 of 99 (32.3%) are noise, so 67 survive. Lower noise than the file overall, but the survivors are mostly Australian ISPs (TPG, Telstra, Dodo, Superloop, Exetel, iiNet).

### Can I tell who owns a record? (non-noise, 5,840)
| Clue | Present | Useful? |
|---|---|---|
| Hostname | 48.2% | Mostly host/ISP names (googleusercontent, Hetzner, Comcast...) |
| Page title | 22.8% | Top 20 titles (822 records) are all error/default pages; none names a business |
| Certificate organisation | 4.6% | Mostly vendors/devices (Salesforce, Huawei, Fortinet, DrayTek, Plesk); UnitedHealth Group the one clear end customer |
| Any of the three | 59.4% | Upper bound only |

- 1,568 distinct domains in non-noise records; the tail is flat (rank 50 still has 6 mentions), so **classification needs rules, not a hand-made list**.
- In the top-40 domains only Walmart, Salesforce, ServiceNow and Optum are businesses: all large enterprises (excluded by Step 6).
- **First attempt at a "maybe business" rule** (domain not in the top-50 list and not matching host/ISP keywords): 1,381 of 5,840 (23.6%). This is an **upper bound**: of 10 random hits only ~3 were real businesses (e.g. a German cleaning company, a US records site), others were ISPs, government, cloud.
- **Australia:** 30 of 67 non-noise records pass that rule, but most are ISPs the keyword list missed (tpgi.com.au, telstra.net, dodo.net.au, superloop.au). Only ~1–2 look like a real business (e.g. anytimeinterview.com.au) plus government (nt.gov.au).
- ~~Working estimate: ~5–8% of non-noise records point to a nameable business~~ (from only 10 random matches; superseded). **Measured in Steps 23–24 on all AU records:** 36,374 services kept after filtering → 3,762 business owners → **1,146 businesses scored** (≈ 3% of kept services). Attribution precision from hand-checks: 79% (v1, my labels, 46 rows), 88% (v2, fresh 30 rows, Claude-labelled). See `ATTRIBUTION.md`.

### Implications
1. Company attribution, not scoring, is the bottleneck: scoring can only re-rank companies I can name.
2. Noise filtering needs three layers: tags → host/cloud/ISP domain and ASN lists → empty or default responses.
3. Australian default view will be thin; the Step 6 fallback (drop industry filter, then widen to ANZ) is likely needed.

## 11. CVE fields (Step 18)

Random sample (16,771) and all Australian records (92,281).

| | Sample | Australia |
|---|---|---|
| Records with CVEs | 456 (2.7%) | 5,311 (5.8%) |
| ...with any `verified: true` CVE | 3 | 45 |
| ...that are CDN/cloud/honeypot | 153 (34%) | 2,989 (56%) |
| CVEs per record: median / p90 / max | 35 / 134 / 508 | 31 / 126 / 628 |
| Records whose highest-EPSS CVE is ≥ 0.9 | 324 (71%) | 3,267 (62%) |
| Per-CVE EPSS median / p90 | 0.015 / 0.46 | 0.027 / 0.35 |

**What this tells me**
- **CVEs are matched from version strings in bulk.** The four most common CVEs (each on 1,399 AU records) are the same OpenSSH set on every OpenSSH banner, including CVE-2008-3844 (2008 RHEL packages) and a DRAM row-hammer CVE. Many are obviously false positives for a given server.
- **"Highest EPSS" is useless as a signal.** With ~30 CVEs per record, almost every record has at least one with EPSS ≥ 0.9, so the max doesn't separate anything. Most individual CVEs have low EPSS (median ~0.02).
- **Top software with CVEs:** OpenSSH (7.4, 8.0, 9.9...), nginx 1.18/1.24, Apache httpd 2.4.65; 1,383 AU CVE records have no product name at all.
- **Many CVE records are noise:** 56% of AU CVE records are CDN, cloud or honeypot.
- **Implication for scoring:** never count CVEs or take the max EPSS. Use a short list of CVEs that are both high-EPSS *and* specific to the product (e.g. Heartbleed CVE-2014-0160, POODLE CVE-2014-3566, HTTP/2 Rapid Reset CVE-2023-44487 all appear in AU), weight `verified` far above inferred, and treat the rest as "outdated software" rather than "vulnerable".

## 12. Australian records (Step 19)

All 92,281 AU records (`data/sample/au_records.jsonl`, 1.5 GB: AU records average ~16 KB, twice the global average).

**Noise and ownership**
- **Noise is lower than global:** 26,236 (28.4%) tagged CDN/cloud/honeypot → **66,045 non-noise**.
- **ISP-owned:** 17,428 of those (26.4%) are on Telstra, TPG, Optus, iiNet, Aussie Broadband, Superloop etc. (home and small-business lines).
- **Organisations that own their own IP space** show up directly in `org`: Ausgrid (6,513; electricity distributor), NSW Department of Education (2,463), University of Queensland, UWA, AAP (933), plus vendors (ServiceNow, Zscaler, Apple, Meraki) and domain-parking (ParkLogic 4,416).
- **Location:** NSW 64%, VIC 15%, QLD 10%, WA 4% (Sydney dominates because of data centres).
- **Empty responses:** 9,484 of the non-ISP, non-noise records.

**Exposure**
- Risky services with a real response: SNMP 524, FTP 287, SMB 217, MySQL 108, RDP 47, Telnet 14, Postgres 10, Siemens S7 9, Redis 7, BACnet 4, Modbus 3.
- Tags: `eol-product` 660, `self-signed` 1,404, expired certs 622, `database` 127, `ics` 8. Only **51** records have a `security.txt`.
- **Edge devices are the most common exposed admin surface:** a loose first match found 2,073 firewall/VPN/router records (MikroTik, DrayTek, FortiGate, F5, Citrix, SonicWall); after deduplication and removing SNMP/NTP matches, the E3 detector keeps **1,111 services** (277 business-owned). Only 32 carry CVEs, because these products rarely report versions. ASD counts edge devices among frequently attacked targets (more than 120 incidents on edge devices in 2024–25, 96% successful; [ASD Annual Cyber Threat Report 2024–25](https://www.cyber.gov.au/about-us/view-all-content/reports-and-statistics/annual-cyber-threat-report-2024-2025)), but a login page alone is not a vulnerability, so E3 is weighted low (10) unless a version or CVE matches.
- Other notable exposures: 304 WHM and 132 cPanel logins, **286 self-hosted n8n** workflow-automation instances, Dahua DVR/NVR cameras (~375), Synology NAS.

**Attribution: certificates are the best route to a company**
- `cert_o` names real Australian organisations (Australian Criminal Intelligence Commission, Departments of Health QLD/WA/federal, HealthShare NSW, Department of Justice), but mostly **government**, plus device-default values (DrayTek, Fortinet, "MyCompany" ×52).
- **Certificate CNs ending in .com.au/.net.au/.org.au: 2,017 non-noise records, 1,345 distinct names.** A mix of hosts (smartservers, servercontrol, vodien) and **real businesses**: citychic.com.au (retail), proserpinemachinery.com.au, towersystems.com.au, vpn.cibis.com.au, patrick.com.au, westernpower.com.au, devserver.medicmall.com.au.
- **283 edge devices have a real-looking certificate CN**, e.g. `vpn.cibis.com.au`, `*.patrick.com.au`. That links an anonymous ISP IP to the company behind the firewall.

## 13. Surprises and new signal ideas (Step 20)

1. **The most vulnerable-looking records are the least trustworthy.** A honeypot advertising ~30 technologies carries 234 CVEs; CVE lists are bulk-matched (OpenSSH set on every banner).
2. **Max EPSS doesn't discriminate:** ~62–71% of CVE records have a CVE with EPSS ≥ 0.9.
3. **Exposed edge devices are a cleaner signal than bulk CVEs, but weaker than first thought.** 1,111 AU services after deduplication, nearly all without CVE data. ASD reports edge devices as a frequent target ([ASD Annual Cyber Threat Report 2024–25](https://www.cyber.gov.au/about-us/view-all-content/reports-and-statistics/annual-cyber-threat-report-2024-2025)), but phishing and stolen credentials are more common entry routes, and a public login page is designed to be reachable. Hence weight 10, raised only with a version/CVE match.
4. **Certificate names unlock attribution:** a .com.au CN on an ISP IP is often the only clue to the company behind it. This is likely the main route from "machine" to "account".
5. **Non-production systems are exposed:** CNs such as `devserver.`, `uat.`, `development.` point to dev/test environments on the internet, a classic security gap.
6. **Australia is cleaner but different:** 28% noise (vs 65% globally), but a quarter of the rest is ISP lines, and much of the nameable remainder is government or universities (excluded by the default ICP).
7. **Data-quality gotcha:** 8 AU records contain invalid Unicode (lone surrogates) that `orjson` rejects; the pipeline must fall back to a tolerant parser instead of crashing.
8. **Default/placeholder certificates** ("MyCompany", "NA", "none") are themselves a hygiene signal.
9. **27% of AU records are duplicates** of the same IP:port; counts must be deduplicated.
10. **The best leads came from rare protocol fields**, not the common ones: on-prem Exchange versions and NTLM leaks name real mid-market companies with concrete gaps.
11. **A medical practice's internal domain leaked over exposed RDP** (`underwoodfamilydoctors.local`): value-at-risk + exposure + attribution in a single record.
12. **35% of VPN endpoints allow IKE aggressive mode.**
13. **Certificate "issued recently" is mostly auto-renewal noise**, not a change event.

## 14. Full field sweep (all 6,748 field paths, Australian records)

Method: walked every nested field (to depth 3) in all 92,281 AU records (and the global sample: 3,168 paths), ranked by coverage, then profiled every field that could carry a signal on the **66,045 non-noise AU records**. Full coverage lists were generated with a one-off script (to be added to `scripts/`).

**Coverage worth knowing:** `http` 57.8% (vs ~27% globally), `ssl` 17.6%, `uptime` 51.5%, `os` 19.7%, `ssh` 9.9%, `vulns` 5.8%. More than 100 protocol-specific modules exist (`ntlm`, `microsoft_exchange`, `isakmp`, `smb`, `rdp_encryption`, `mongodb`, `kubernetes`, `ollama`...), most very rare.

### Strong new signals (named, specific, verifiable)
| Signal | Field(s) | AU non-noise count | Why it matters |
|---|---|---|---|
| **On-prem Microsoft Exchange, with version** | `microsoft_exchange.name` + cert CN | 32 | Versions like Exchange 2013 CU23 / 2016 CU22 are out of support; cert CN names the company (e.g. a motor dealer, a disability charity, a design studio). Exactly a mid-market buyer with a concrete, quotable gap |
| **NTLM info leak** | `ntlm.dns_domain_name`, `netbios_computer_name`, `os` | 146 (100 distinct names) | Leaks internal Windows domain and host names from RDP/WinRM/SMTP. e.g. `underwoodfamilydoctors.local` on RDP 3389 over Telstra: a medical practice exposing remote desktop, and the leak names it |
| **IKE aggressive mode on VPNs** | `isakmp.aggressive` | 692 of 1,965 VPN endpoints (35%) | Weak VPN configuration that can expose a crackable pre-shared-key hash |
| **Exposed edge/admin devices** | titles, products, cert issuer (DrayTek, Fortinet, Dahua...) | ~2,000 | See section 12 |
| **Legacy TLS** | `ssl.versions` | TLS 1.0: 940, 1.1: 1,043, SSLv3: 61, SSLv2: 8 (of 11,978 with version data) | Fails basic compliance/insurer checks |
| **Weak certificates** | `ssl.cert.sig_alg`, `pubkey.bits`, `trust.revoked` | SHA-1: 63, MD5: 11, 1024-bit: 90, revoked: 3 | Clear hygiene failures |
| **Weak SSH crypto** | `ssh.kex.*` | 584 of 5,116 (11%) use group1-sha1 / 3DES / CBC / arcfour | Old, unpatched SSH stacks |
| **Old Windows** | `os` / `eol-os` tag / `ntlm.os` | Server 2012 R2 ×17+, 2008 R2 ×3, "Windows 7 or 8" fingerprints 646 | Out of support |
| **EOL PHP** | `x-powered-by`, `Server` headers | 101 of 202 with a version are on PHP 5.x/7.x | Unpatched web stacks; PHP 5.2–5.6 still present |
| **Open DNS resolvers** | `dns.recursive` | 284 | Abuse/amplification risk, misconfiguration |
| **Anonymous FTP** | `ftp.anonymous` | 19 | Possible data exposure |
| **SMBv1** | `smb.smb_version` | 6 | WannaCry-era protocol |
| **Open directories** | `open_dir`, title "Index of /" | 33–42 | Files listed publicly, sometimes on dev hosts (e.g. `dev2.` hostnames) |
| **Exposed data/infra services** | `elastic`, `redis`, `influxdb`, `mongodb`, `kubernetes`, `consul`, `vault`, `node_exporter` | ~30 | Direct data or control-plane exposure |
| **Self-hosted AI tools** | `ollama`, `localai`, `comfyui`, n8n | ollama 5, n8n 286 | New "AI adoption without security" angle; n8n is also tagged end-of-life 108× |

### Maturity signals (lower the score; the company may already have security)
- WAF present on 18% of web records (Cloudflare 5,819, F5 BIG-IP ~360, Akamai, Zscaler, Citrix, FortiWeb).
- HSTS on 9%, CSP on 7.7%, `security.txt` on 51 records.
- `pqc` tag (post-quantum TLS) on 4,077 AU records. **Not a maturity signal:** it mostly comes from CDN/TLS defaults (Cloudflare, Akamai, modern OpenSSL), not a company's own choice. Not used in scoring.

### Context signals (industry, size, value at risk)
- HTML/title keywords on non-noise web records: login 3,072, admin 1,868, clinic/medical/dental/health 130, WordPress 129, legal 75, payment 65, accounting 32, patient 24, client portal 14, real estate 12. **Industry from HTML is possible but sparse**; an LLM classifier on titles + HTML snippets is a sensible narrow use (Step 32).
- Analytics IDs (`http.identifiers`: GA 110, GTM 70, Meta pixel 19): only one ID shared across two IPs, so **weak for linking IPs to one owner**.
- `ssl.cert.subject.O/L/ST` gives organisation and city for ~7% of records.

### Things that look like signals but aren't (yet)
- **"Recently issued certificate" as a change trigger:** 29% of AU certs were issued in the last 30 days, mostly 90-day Let's Encrypt auto-renewals (3,465 certs have ≤90-day lifetimes). Issue date ≠ change. Change needs month-to-month comparison of *what* is exposed.
- **Uptime:** 60% of records with `uptime` were up < 30 days, 49 more than a year. Too noisy to mean "unpatched" on its own.
- **Max EPSS / CVE counts:** see section 11.

## 15. Data problems the pipeline must handle

1. **Duplicates:** 25,183 of 92,281 AU records (27%) repeat an IP:port:transport already seen. **Deduplicate before counting anything.** Only 45,914 unique AU IPs.
2. **IPv6 records:** 4,186 AU records have no `ip_str` (address in `ipv6`). Code that assumes `ip_str` crashes (it did, once).
3. **Anonymised orgs:** 351 AU records have `org` like "Company 65b37b600Ckqg4YI".
4. **Geolocation ≠ ownership:** "Australian" records include Indonesian government, Vietnamese, Indian, Pakistani and Romanian orgs (VPS ranges geolocated to AU).
5. **Invalid Unicode:** 8 AU records break `orjson`; use a tolerant fallback.
6. **Record size:** AU records average ~16 KB (twice global) because of HTML; keep only needed fields early.
7. **Default/placeholder values:** cert O "MyCompany", "NA", "none"; NTLM hostnames like `WIN-E48K5VHDTGT` (default Windows names) carry no attribution.
8. **Hosting-provider names inside "company" fields:** NTLM and cert names such as `VMH18448.hosting24.com.au` or `SAU-...servercontrol` belong to hosts.
