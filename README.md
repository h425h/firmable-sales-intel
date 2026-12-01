# Security sales intelligence from internet-scan data

This is a tool that helps a cybersecurity vendor's sales rep decide which Australian companies to contact this week, and gives them a specific reason and the evidence to back it up. It is built from one 138 GB internet-scan file, and the pipeline is designed so it could run on thousands of these files a month.

- **Live app:** https://sales-intel-harsh.fly.dev (I've sent the access token separately). Accounts are split into three tiers (Call this week, Next up, Monitor). You can filter by state, industry, size, signal and confidence, open a call brief for each account, and star accounts into a shortlist that exports to CSV.
- **Scale:** 16.9M records, 880,991 findings and 93,565 scored companies in about 18 minutes on my laptop.
- **Ranking quality:** in my blind hand labels, 75% of the top 20 were accounts I'd call this week (precision@20). The top 20 probably holds only about a third of all hot accounts, so recall is the weak side (section 5).
- **LLM use:** two small classification tasks, each better than the non-LLM version I tried first. Running both over every Australian account cost $2.23.

## Contents
1. [The problem I picked](#1-the-problem-i-picked)
2. [How it works](#2-how-it-works)
3. [Signals](#3-signals)
4. [Scoring](#4-scoring)
5. [How I measured whether it works](#5-how-i-measured-whether-it-works)
6. [LLMs: accuracy and cost](#6-llms-accuracy-and-cost)
7. [Scaling to thousands of files a month](#7-scaling-to-thousands-of-files-a-month)
8. [How I built it](#8-how-i-built-it)

---

## 1. The problem I picked

**Who it's for:** an SDR at a company that sells external attack-surface monitoring or managed security to mid-sized businesses. From what I read about how B2B reps prospect, they usually work from a short list of around 10 accounts a week, and they need a specific, true reason to open the conversation.

**Default view:** Australian businesses. Firmable is ANZ-focused and a few of the triggers I looked at are Australian regulations. Government, education, hosting providers, ISPs, CDNs, large enterprises, honeypots and security vendors are tagged and hidden by default rather than deleted. Each one has a toggle in the app, so you can switch an exclusion off and see why I added it.

The pipeline processes and scores every record in every country.

## 2. How it works

```mermaid
flowchart LR
    A[".jsonl.zst scan file<br/>138 GB, 65 zstd frames"] -->|"index frames<br/>(cached)"| B["Worker pool<br/>one task = one frame"]
    B --> P["Pass A<br/>org → domains<br/>find provider orgs"]
    P --> C["Pass B per record:<br/>tag noise · attribute owner ·<br/>11 detectors"]
    C --> D[("Parquet lake<br/>scan_date=YYYY-MM-DD<br/>services + findings")]
    D --> E["DuckDB scoring<br/>dedupe · weights.yaml"]
    L["LLM (Bedrock, cached)<br/>industry · provider vs customer"] --> E
    E --> F[("companies.parquet<br/>score · confidence · top 3 reasons")]
    F --> G["FastAPI app<br/>token-protected"]
    H["Hand labels (blind)"] -.-> V["eval/: precision@k, AUC,<br/>ablations, LLM accuracy"]
    F -.-> V
```

- Read the 65 zstd frames in parallel without decompressing the file to disk.
- Check the record count matches the exact line count (16,901,680) every run.
- Tag noise like CDNs, cloud and honeypots instead of deleting it (77% of records).
- Work out each service's owner from NTLM domain, certificate, IP block or hostname.
- Find the owner first, then decide if it's a business, provider or government.
- Treat an org hosting certificates for 3+ unrelated owners as a hosting provider.
- Run 11 detectors; mark each finding as observed or inferred from a version.
- Score companies in DuckDB and keep the top 3 reasons with their ip:port.

## 3. Signals

| ID | Signal | Example reason a rep can use | Weight |
|---|---|---|---|
| E1 | Remote access exposed | "Remote desktop (RDP) is open on port 3389" | RDP/SMB 25, VNC 20, Telnet 15, WinRM 10 |
| E2 | Data store / files exposed | "A MySQL database is reachable from the internet" | 25 (0 on hosting providers) |
| E3 | Edge device admin/VPN page | "Your FortiGate login is on the internet" | 10, +10 with a version/CVE match |
| E4 | End-of-life software | "Microsoft Exchange 2016 is out of support" | Exchange 30, Windows 20, PHP 15 |
| E5 | Weak crypto / VPN config | "Your VPN allows IKE aggressive mode" | 10 |
| E6 | Certificate hygiene | "Your TLS certificate expired in April" | 5 |
| E7 | Curated high-impact CVE | "Version matches Heartbleed (CVE-2014-0160)" | 30 |
| E8 | OT / IoT / NAS exposed | "A Siemens S7 controller is reachable" | 15 (businesses only) |
| E9 | Information leak | "Leaks internal Windows domain 'corp.local'" | 10 |
| V1 | Value at risk | Webmail, patient/payment portals, RD Web next to a real exposure | ×1.25 |
| M1 | Security maturity | WAF / HSTS+CSP on most web services | −10% each, max −30% |

Inferred findings count half. The full rules and counts are in `notes/SIGNALS.md` and the code is in `pipeline/signals.py`.

**Hidden signals: things I found by reading rare fields**
- NTLM handshakes leak internal domain names, which also tells me who owns the server.
- Example: an Adelaide RDP server announcing `QACNS01.queenadelaideclub.com`.
- Out-of-support Exchange servers often have the company name in their certificate.
- 35% of Australian VPN endpoints (692 of 1,965) allow IKE aggressive mode.
- 286 self-hosted n8n instances, 108 end-of-life, plus some exposed Ollama servers.
- dev, uat and staging names in certificates point to forgotten test systems.
- CVE fields are bulk-matched from versions, so I used end-of-life detection instead.
- Honeypots and huge CVE lists look the most vulnerable but are least trustworthy.

## 4. Scoring

```
service score  = strongest finding + 25% of the rest
exposure       = best service + 20% of each of the next 3 services
priority       = exposure × 1.25 if value at risk × (1 − maturity penalty)
confidence     = high / medium / low from how the owner was identified (shown next to the score)
reasons        = top 3 findings by points, each with its ip:port
```

Worked example (checked in `tests/test_scoring.py`): an Exchange 2016 server with OWA and an inferred ProxyShell match scores 30 + 25% × 15 = 33.75. RDP on another server adds 25 and legacy TLS on the website adds 10, so exposure is 33.75 + 0.2 × 35 = 40.75. With the ×1.25 value-at-risk multiplier the priority is 50.9.

I wanted a company with three different problems to rank above one badly configured server, but I also didn't want ten copies of the same expired certificate to add up. That's why each service only gets a fraction of its extra findings, and each company only gets a fraction of its extra services. Confidence is kept as a separate column because a sure owner with a small gap and an unsure owner with a big gap are different decisions for a rep.

The weights are in `scoring/weights.yaml`, so the whole dataset can be re-scored in seconds. I started from a few rules of thumb (observed beats inferred, directly attackable beats hygiene, rarer signals say more) and then tested the weights in section 5.

## 5. How I measured whether it works

I hand-labelled 60 Australian companies as hot, warm or cold without seeing their scores or ranks. Scripts are in `eval/`, details in `notes/EVALUATION.md`.

| Measure | Result |
|---|---|
| Precision@20: hot in the top 20 | 75% (15/20, 95% CI 53–89%) |
| Hot rate in ranks 21–300 / 301+ | 10% (2/20) / 0% (0/15) |
| Estimated recall of the top 20 | about a third of all hot accounts (very uncertain, see below) |
| AUC, hot vs rest (secondary) | 0.95 rules only, 0.98 with the LLM provider filter |

**Recall.** 10% of ranks 21–300 being hot means roughly 28 more hot accounts below the 15 in the top 20 (95% range 8–84). So "Call this week" probably finds about a third of the hot accounts. Both hot accounts I found in that band were at ranks 33 and 36, so most of them may sit in "Next up", but 20 labels can't show that.

**Why the AUC looks high.** Two reasons. My definition of "hot" in `notes/LABELLING.md` (unsupported Exchange, exposed RDP/SMB/database) overlaps with the signals the score weights most, so part of the result is built in. That includes the "AUC 0.53 without end-of-life detection" ablation. The sample is also drawn from the top 20 and from deep ranks, so easy cases at both ends are over-represented. I treat AUC as a sanity check, not the headline.

- Removing data exposure (E2) helped slightly, but I didn't retune on the same labels.
- Attribution was 97% on the rows I tuned on, but 88% on a fresh sample.
- The labels judge the evidence, not whether companies actually buy.
- Next test: 30–40 new blind labels from ranks 21–300 (`eval/labels_round2.csv`, ready to fill in). That tightens recall and is a clean test of retuning E2.

**An idea I didn't build.** 3 of the 15 hot accounts in the top 20 are IT services companies (nawalogic, azra, computerwerx). They are awkward to sell to directly, but a managed IT provider's exposure likely points to its clients' exposure. Flagging them as channel-partner leads, rather than direct prospects, could be worth more than the account itself.

## 6. LLMs: accuracy and cost

I used Claude on Bedrock for two tasks where rules were weak. Replies are cached, so re-scoring is free.

| Task | Baseline | Chosen model | Accuracy | Cost / 1,000 |
|---|---|---|---|---|
| Industry | keywords 27% | Sonnet 4.6 | 73% (96% when confident) | $1.68 |
| Customer or provider | rules 77% | Haiku 4.5 | 94% | $0.58 |

- The provider check removed 197 providers my rules missed (AUC 0.95 to 0.98).
- A boost for regulated industries made the ranking worse, so I turned it off.
- Running both tasks on every Australian account cost $2.23.

## 7. Scaling to thousands of files a month

| Approach | One file | 1,000 files |
|---|---|---|
| Simple shell pipeline | 6,242 s | about 1,734 hours |
| Full pipeline, 6 processes | 1,067 s | about 2.5 cores busy all month |

- Each zstd frame is one task, about 1–2 minutes, so failures are cheap to retry.
- Parquet parts are written atomically and tracked in a manifest, so reruns skip finished work.
- Bad records are counted and skipped instead of stopping the run.
- Every row has a `scan_date`, so monthly changes are a simple join.

More detail is in `notes/SCALING.md`.

## 8. How I built it

I used Claude Code as the coding agent. `notes/DATA_NOTES.md` came before any pipeline code, and `CLAUDE.md` turned it into rules for the agent, such as never decompressing to disk and never adding a signal without checking real records.

Cases where the agent got something wrong, and how I caught it:

| What went wrong | How I caught it | Fix |
|---|---|---|
| Records near zstd frame boundaries were counted twice: the reader didn't stop at the end of its frame | A test comparing the parallel count to the exact line count | A bounded reader per frame (`pipeline/frames.py`) |
| The full run crashed on one record with a broken Unicode character | The 18-minute run died at one frame | Clean strings before writing Parquet, and skip bad records per frame instead of failing |
| Detectors matched things that weren't there: "ClickHouse" on port 9000 behind home broadband, "Windows 7" guessed from a TCP fingerprint, HTTP/2 Rapid Reset on almost every server | Reading 5 real records per signal | Require a product match for shared ports, only trust explicit OS strings, drop bulk-matched CVEs (`notes/SIGNALS.md`) |
| "Login" pages counted as value at risk, so routers and library catalogues looked sensitive | Same spot check | Only specific pages like webmail, patient or payment portals |
| Generic domains like `com.pg` and `my.id` were treated as company names | Hand-checking 46 attributions | Handle generic second-level domains |
| Attribution scored 97% after tuning, which looked too good | I re-checked on 30 untouched rows: 88% | Quote 88% and keep the tuned set separate |

The "external review" commit came from asking a second reviewer to check phases 1–3. It found that 18 government and education orgs were wrongly flagged as hosting providers, ISPs and hosts were leaking into the top of the ranking, and the maturity penalty was hitting one-service companies (Webb Legal lost 10% for a single HSTS header). I fixed all three and recounted the signals.

The tests in `tests/` (12) use hand-checked records and cover the bugs above, plus the app's token, rate limit, tiers and shortlist export.
