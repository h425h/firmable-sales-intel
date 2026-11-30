# Problem framing

Written **before** exploring the data in depth (Steps 6–8), then revised after (Step 21).
Keep the first version as it is: the changes between versions are part of the story.

---

## 1. Default market and ideal customer (Step 6)

> The brief doesn't ask me to pick one. The pipeline processes and scores every record in every country; this is only the app's **default view**, and it can be changed.

- **Default market:** Australia (a filter on the default view).
- **Vendor I'm building for:** one selling external attack surface management or managed security to mid-sized companies.
- **Ideal customer:** mid-market organisations in regulated sectors: healthcare, legal, accounting, real estate, financial services and education. **Size definition (single, observable):** a proxy, the number of attributed internet-facing services, since neither headcount nor turnover is in the scan. The A$3M ransomware-reporting threshold explains *why* mid-market matters (legal obligations start there); it is not a filter.
- **Known gap:** the scan doesn't record company size, so I'll estimate it from proxies like how many IPs, domains or services a company has. Industry may also need to be inferred.

**Why each choice**
- **Australia:** Firmable is ANZ-first, the scan includes country and city, and several of my triggers (section 4) are Australian regulations. A salesperson works a territory, so a default territory makes the demo realistic.
- **Vendor type:** the scan only sees a company from the outside, which is exactly what an attack-surface or managed-security vendor sells against. The data fits that vendor.
- **Mid-market:** big enough to pay, too small to have its own security operations team.

**Excluded by default (and why)**
- **Government:** buys through slow formal tenders and panels, so cold outreach rarely starts a sale.
- **Large enterprises:** in-house security teams and existing vendors, and their size would dominate the rankings.
- **Hosting providers and ISPs:** own IP blocks used by customers, so findings aren't theirs and they'd swamp the rankings.
- **CDN and cloud records:** the IP belongs to the platform, but the exposed service belongs to a different company.
- **Security companies:** competitors, and their test systems look falsely risky.
- **Honeypots:** fake systems built to look vulnerable; they'd score as very risky but aren't real buyers.

**Design rule: tag, don't delete.** Each record keeps a reason it's excluded (e.g. "hosting provider"). Market, size range and each exclusion are **separate toggles**, so a reviewer can switch any of them off. When exclusions are removed, hosting providers and CDNs will jump to the top, which shows why the defaults exist; the app says so on screen.

**Fallback rule (written before seeing the counts):**
1. If the Australian mid-market list is too thin to browse, drop the industry filter first.
2. If it's still thin, widen to ANZ.
3. Keep the scale claim separate: it comes from processing the whole file, not from the demo view.

## 2. How B2B sales teams prospect (research for Step 7)

Sources I looked at: Firmable, Apollo and ZoomInfo product pages; security vendors' free exposure reports.

Three things I learned:
1. **Reps work from a short list, not a big database.** The job is to pick the 10 or so accounts worth attention this week out of thousands, so the ranking matters more than search.
2. **A score is not enough on its own.** Reps need the "why now" reason and the evidence behind it, because that reason becomes their opening line. Firmable, Apollo and ZoomInfo all pair a score with a signal.
3. **Security vendors already sell with a per-company exposure report.** The app should produce that same artifact for every company, so a rep can lead with something useful. Because new files arrive every month, "what changed since last time" also works as a trigger.

## 3. User stories (Step 7)

1. **Pick this week's accounts.** As an SDR with a territory of thousands of companies, I want a ranked list I can filter by state, industry and company size, so I can choose the 10 accounts to work this week without scanning everything.
   → Ranked account list with filters and a priority score.
2. **Know why now.** As an SDR, I want each account to show the top two or three signals behind its score, with the underlying evidence from the data, so I can open my first email with a specific, true reason.
   → Score breakdown on each account (signal tags plus supporting data).
3. **Lead with an exposure report.** As an account executive, I want a one-page exposure summary for a company, with a risk score, the main findings and how it compares to similar companies, so I can lead with something useful instead of a pitch.
   → Account page with an exposure snapshot and peer benchmark.
4. **Split the territory.** As a sales manager, I want to save a filtered list (e.g. high-scoring healthcare companies in NSW) and export it to CSV, so I can hand each rep a clear set of accounts.
   → Saved lists, tiering (Tier 1 or 2) and CSV export.
5. **See what changed.** As a rep, I want to see which companies moved up or down since the last data load, and how fresh each signal is, so I don't chase a problem that's already fixed and I catch new trigger events early.
   → "Changes since last load" view and signal freshness dates, built on the monthly ingestion pipeline.

## 4. Purchase triggers: first guesses (Step 8)

Written from my own reasoning, with no research. The ✅ / ⚠️ / ❌ marks are guesses about what an outside-in scan can show; section 5 tests them.

| # | Category | Trigger (what happened just before they bought) | Visible in scan? | How I'd approximate it if not |
|---|---|---|---|---|
| 1 | Fear | The company itself was breached or had a scare (ransomware, email compromise) | ❌ | Outside evidence for testing the score later (Step 37), e.g. public breach reports |
| 2 | Fear | A peer, competitor or key supplier in the same sector was breached | ⚠️ | Sector and size: sectors that get breached more feel more pressure |
| 3 | Force | A regulation newly applies to them (AML/CTF for lawyers, accountants, real estate; APRA for finance; critical infrastructure rules) | ⚠️ | Industry classification as a stand-in for "this rule applies" |
| 4 | Force | An insurer, auditor or large customer demands proof of basic security | ⚠️ | Basic hygiene gaps (expired certificates, missing email protection), which insurers and auditors tend to check from outside |
| 5 | Change | New infrastructure appeared: cloud move, new sites, new subdomains | ⚠️ | Recently issued certificates or new hosts; comparing monthly scans (one file is only a snapshot) |
| 6 | Change | Growth, merger, or a new IT or security leader | ❌ | Probably not in this data; needs another source |
| 7 | Evidence | A risky service is open to the internet (remote desktop, databases, admin panels) | ✅ | Direct |
| 8 | Evidence | Outdated or high-risk software on internet-facing systems (end-of-life versions, vulnerabilities likely to be exploited) | ✅ | Direct |

**What this tells me**
- Only the evidence rows (7, 8) are directly visible. The scan gives evidence, plus some change.
- Most of what drives a purchase is invisible: breaches, audits and leadership changes aren't in a scan. The interesting question is how to approximate them.
- **Hypothesis to test: evidence × context.** Weight the same weakness more heavily for a sector under regulatory pressure (row 3) or one that gets breached often (row 2). An exposed database at a law firm should rank above the same one at a company with no pressure to act.
- Row 4 may be a *visible* force trigger: if "looks bad to an insurer" can be seen from outside, it's in the data.

---

## 5. Revised after exploring the data (Step 21)

Evidence: `DATA_NOTES.md` sections 9–15 (random sample of 16,771 records + all 92,281 Australian records; counts below are AU non-noise unless stated).

### 5.1 My eight guesses, tested

| # | Trigger | First guess | Verdict | What the data showed |
|---|---|---|---|---|
| 1 | Company was breached | ❌ | **Confirmed not visible** | No breach data in a scan. Stays an outside source for evaluation (Step 37) |
| 2 | Peer in same sector breached | ⚠️ sector proxy | **Weak, deprioritised** | Sector is rarely visible: HTML keywords found clinic/medical 130, legal 75, accounting 32 in ~35k web records. Can only be a small boost where industry is known |
| 3 | Regulation newly applies | ⚠️ industry proxy | **Kept as context, not a signal** | Same industry problem as #2. Most nameable regulated organisations are government (excluded). Used as a weight when an LLM classifies industry (Step 32) |
| 4 | Insurer/auditor demands basic security | ⚠️ hygiene gaps | **Upgraded: visible** | Hygiene failures insurers check from outside are in the data: legacy TLS (1.0: 940, 1.1: 1,043, SSLv3/2: 69), expired certs 621, SHA-1/MD5 certs 74, 1024-bit keys 90, exposed RDP 47. **Email protection (SPF/DMARC) is not visible**: no DNS records in the scan |
| 5 | New infrastructure appeared | ⚠️ cert dates / monthly diff | **Dropped for one file; kept as a design** | 29% of certs were issued in the last 30 days, mostly 90-day auto-renewals, so issue date ≠ change. Real change detection needs comparing monthly files (design only) |
| 6 | Growth, merger, new IT leader | ❌ | **Confirmed not visible** | Nothing in the scan. Named as an extension (needs another data source) |
| 7 | Risky service open to the internet | ✅ | **Kept: strongest signal family** | RDP 47, SMB 217, FTP 287 (19 anonymous), MySQL 108, SNMP 524, exposed Elastic/Redis/InfluxDB/MongoDB/Kubernetes ~30, open directories ~40, open DNS resolvers 284, Siemens S7/Modbus/BACnet 16 |
| 8 | Outdated or high-risk software | ✅ | **Kept, but redefined** | CVEs are bulk-matched from versions (median ~30 per record, almost all unverified), and max EPSS is ≥ 0.9 for 62% of CVE records, so **CVE counts are useless**. Kept as: end-of-life products (Exchange 2013/2016/2019, Windows Server 2008/2012, PHP 5/7, EOL nginx/n8n) + a short curated CVE list |

### 5.2 New triggers I didn't predict

| New trigger | Category | Evidence | Why it's useful to sales |
|---|---|---|---|
| **Exposed edge devices** (firewall/VPN/router admin pages) | Evidence | 1,111 services after dedup (277 business-owned); only 32 have CVE data | ASD reports 120+ edge-device incidents in 2024–25, 96% successful ([ASD Annual Cyber Threat Report 2024–25](https://www.cyber.gov.au/about-us/view-all-content/reports-and-statistics/annual-cyber-threat-report-2024-2025)); but the page is public by design, so weighted low unless versioned |
| **Weak VPN configuration** (IKE aggressive mode) | Evidence | 692 of 1,965 VPN endpoints (35%) | Specific, technical, easy to verify |
| **On-prem Exchange out of support** | Evidence | 32, with version and company name in the cert | Names a mid-market company and a concrete gap |
| **Internal names leaking** (NTLM) | Evidence + attribution | 146 records, 100 distinct names, e.g. a medical practice over RDP | Shows exposure *and* identifies the company |
| **Exposed test/dev systems** | Evidence | Cert names with dev/uat/staging; open dirs on `dev2.` hosts | Classic forgotten-asset gap |
| **Self-hosted AI/automation** | Evidence (new angle) | n8n 286 (108 tagged EOL), Ollama 5 | "Adopting AI without security" story |
| **Security maturity** (negative signal) | Fit | WAF on 18% of web records, HSTS 9%, CSP 7.7%, security.txt 51 | Mature companies are harder sales: lowers priority |

### 5.3 The "evidence × context" hypothesis

- **Partly testable.** Evidence is plentiful; context (industry, size) is thin, because most records can't be named and industry is rarely on the page.
- **Revised approach:** score **evidence first**, multiply by **value at risk** where visible (login/patient/payment pages, OT devices, Exchange = email), and apply **industry/regulation as a boost** only where an LLM can classify the company with confidence.
- **Confidence becomes its own dimension:** how sure we are of the owner and of the finding (verified vs inferred) is shown next to the score, not hidden in it.

### What surprised me
- The best leads came from **rare protocol fields** (Exchange, NTLM, IKE), not the common ones.
- The most vulnerable-looking records (honeypots, bulk CVE lists) are the **least trustworthy**.
- Insurer-style hygiene (trigger 4) turned out to be **visible**, which makes it a real "force" signal rather than a guess.
- Australia is cleaner than the global file (28% noise vs 65%), but **27% of records are duplicates** and a quarter of the rest is ISP lines.

### 5.4 Decisions (Step 21, final)

1. **Change detection (trigger 5): out of the score for now, supported by design.** Every row carries `scan_date`; the README shows the month-over-month diff query. I won't fake a "previous scan" by splitting this file's frames: they are the same day, so a diff would show sampling, not change.
2. **Security maturity: shown as a label *and* a small visible penalty.** Reps see why an account ranks lower ("behind Cloudflare WAF, −15%"). The ablation (Step 35) tests whether the penalty improves precision; if not, it stays a label only.
3. **Confidence: its own column (high / medium / low), never multiplied into the score.** Based on how the owner was identified and whether findings are verified or inferred. The app can filter out low-confidence accounts.
