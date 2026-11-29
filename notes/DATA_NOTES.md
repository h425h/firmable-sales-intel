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
| Estimated records | ~17 million (138 GB / 7.9 KB). **Not yet counted** | estimate |
| Scan date | 27 Nov 2026 | `timestamp` field |

**Implications**
- Only ~17 GB free on my laptop, so the file can never be decompressed to disk. Everything streams through `zstd -dc`.
- Frames can be decompressed independently, so one file can be split across parallel workers.

## 2. What one record looks like

| Field | Meaning (my reading) | Coverage (head-20k) |
|---|---|---|
| `ip_str`, `port`, `transport` | The service that was scanned | ~99% |
| `data` | Raw banner or response (HTTP headers, SSH/SMTP greeting) | 100% |
| `hostnames`, `domains` | Reverse-DNS names and their registered domains | domains non-empty in 72% |
| `org`, `isp`, `asn` | Who owns the IP block (often the host or ISP, **not** the customer) | ~100% |
| `location` | Country, city, coordinates | 100% |
| `_shodan.module` | Which scanner module produced the record (http, ssh, smtp, auto...) | 100% |
| `tags` | Labels such as `cdn`, `cloud`, `honeypot`, `eol-product`, `self-signed`, `vpn` | 68% |
| `product`, `version`, `cpe23` | Detected software and version | product 16%, cpe 21% |
| `vulns` | CVEs matched to the software, each with CVSS, EPSS, `verified` flag, summary | 3.0% |
| `http` | Status, title, headers, HTML, detected components with versions, `securitytxt`, robots, sitemap | 25% |
| `ssl` | TLS versions, cipher, certificate (subject, issuer, issued, expires, `expired`) | 7.2% |
| `cloud` | Cloud provider and region | 31% |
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
If that share held across ~17M records, that would be roughly 90k Australian records (unverified).

## 6. Open questions

- [ ] Is head-20k representative? (Step 10 random sample)
- [ ] Exact record count?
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
