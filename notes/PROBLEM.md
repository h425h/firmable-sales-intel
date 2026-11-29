# Problem framing

Written **before** exploring the data in depth (Steps 6–8), then revised after (Step 21).
Keep the first version as it is: the changes between versions are part of the story.

---

## 1. Default market and ideal customer (Step 6)

> The brief doesn't ask me to pick one. The pipeline processes and scores every record in every country; this is only the app's **default view**, and it can be changed.

- **Default market:** Australia (a filter on the default view).
- **Vendor I'm building for:** one selling external attack surface management or managed security to mid-sized companies.
- **Ideal customer:** mid-market (roughly 20–1,000 staff) in regulated sectors: healthcare, legal, accounting, real estate, financial services and education.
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

| Trigger | Kept / dropped / new | What the data showed (with numbers) |
|---|---|---|
| | | |

What surprised me:
-
