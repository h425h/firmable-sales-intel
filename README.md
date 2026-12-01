# Security sales intelligence from internet-scan data

This is a tool that helps a cybersecurity vendor's sales rep decide which Australian companies to contact this week, and gives them a specific reason and the evidence to back it up. It is built from one 138 GB internet-scan file, and the pipeline is designed so it could run on thousands of these files a month.

- **Live app:** https://firmable-sales-intel-harsh.fly.dev (I've sent the access token separately). Accounts are split into three tiers (Call this week, Next up, Monitor). You can filter by state, industry, size, signal and confidence, open a call brief for each account, and star accounts into a shortlist that exports to CSV.
- **Scale:** 16.9M records, 880,991 findings and 93,565 scored companies in about 18 minutes on my laptop.
- **Ranking quality:** in my blind hand labels, 75% of the top 20 were accounts I'd call this week (AUC 0.98).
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
    P --> C["Pass B per record:<br/>dedupe · tag noise ·<br/>attribute owner · 11 detectors"]
    C --> D[("Parquet lake<br/>scan_date=YYYY-MM-DD<br/>services + findings")]
    D --> E["DuckDB scoring<br/>weights.yaml"]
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

All the numbers here come from scripts in `eval/`. More detail and confidence intervals are in `notes/EVALUATION.md`.

**Labels.** I hand-labelled 60 Australian companies without seeing their scores or ranks (those were kept in a separate key file until I'd finished). The sample was the actual top 20, 20 random companies from ranks 21–300, 15 from 301 onwards, and 5 with lots of services. Each one got hot / warm / cold ("would a rep call them this week?"), an industry, and whether it was a customer or a provider.

**Ranking** (`eval/ranking_eval.py`)

| Measure | Result |
|---|---|
| Hot in the actual top 20 | 75% (15/20, 95% CI 53–89%) |
| Hot or warm in the top 20 | 90% |
| Hot rate by band | top 20: 75%, ranks 21–300: 10%, ranks 301+: 0% |
| AUC, hot vs rest | 0.95 with rules only, 0.98 with the LLM provider filter |

**Ablations and sensitivity** (`eval/ablation.py`). Each run re-scores the whole dataset.
- Without end-of-life detection (E4) the AUC drops to 0.53, which is basically random. So most of the ranking comes from that one signal family. That's good because those gaps are concrete, but it's also the biggest risk.
- Removing value at risk (−0.030), the LLM provider filter (−0.025), remote access or curated CVEs (−0.011 each) all made it worse, so I kept them.
- Removing data exposure (E2) actually improved AUC by 0.014. I didn't change its weight, because tuning on the same 60 labels I test on would be overfitting. I'd already seen that happen with attribution (below). E2 is the first thing I'd revisit with new labels.
- I tried every weight at ×0.5 and ×1.5, plus five runs where all weights were randomly scaled between ×0.5 and ×1.5. AUC stayed between 0.94 and 0.99 every time. The exact companies in the top 50 moved around, but the quality of the ranking didn't change much.

**Attribution** (`notes/ATTRIBUTION.md`). My first rules were 79% precise on 46 hand-checked rows. After tuning on those same rows I got 97%, which was too optimistic, so I checked a new sample of 30 rows and got 88%. I think 88% is the honest number.

**What this doesn't show:** I labelled using the same evidence the score uses, so this measures whether the ranking agrees with someone looking at that evidence. It doesn't measure whether these companies actually buy. With only 60 labels, AUC differences smaller than about 0.02 are noise.

## 6. LLMs: accuracy and cost

I only used an LLM for two tasks where my rules were weak. Each call sends about 285 tokens of evidence (company key, org, hostnames, certificate names, page titles), not the raw scan record. I used Claude through Amazon Bedrock, and every reply is cached on disk with its token count, so re-scoring doesn't cost anything.

| Task | Baseline | Haiku 4.5 | Sonnet 4.6 | What I used | Cost / 1,000 companies |
|---|---|---|---|---|---|
| Industry (18 labels + unknown) | keywords 27% | 48% | 73%, 96% when confidence ≥ 0.7 | Sonnet, keeping only answers ≥ 0.7 | $1.68 |
| Customer or provider | rules 77% | 94% | 96% | Haiku (one row behind Sonnet at a third of the cost) | $0.58 |

Accuracy is measured against my 60 blind labels (48 had a definite answer for each task). The prices are a bit conservative: Bedrock's list price plus about 10% for US cross-region inference.

**What it changed:** the provider check found 197 hosting/IT providers my rules had missed and moved them out of the default view (1,016 down to 819 companies). That raised AUC from 0.95 to 0.98.

**What didn't work:** I expected regulated industries (healthcare, legal, finance, real estate) to be better prospects, so I tried a ×1.1 boost for them. When only the 60 labelled companies had industry labels, it added 0.002 AUC, which is noise. After every Australian account had an industry label, it lowered AUC to 0.968 (−0.009). So the data didn't support my idea, and I turned the boost off. Industry is still available as a label and a filter.

**Weak spot:** for the 12 companies I couldn't decide on myself, both models still gave a confident answer for 10 of them. So confidence doesn't help much for genuinely unclear providers.

**Full Australian run:** $1.66 (industry) + $0.57 (role) = $2.23, with no invalid replies. For about 270,000 business owners worldwide, the same two calls would cost roughly $610 per full refresh before batch discounts, and after that only new or changed companies would need a call each month.

## 7. Scaling to thousands of files a month

Measured on one file (MacBook Air, 6 processes; details in `notes/SCALING.md`):

| Approach | One file | 1,000 files |
|---|---|---|
| Simple shell pipeline (one text test per line) | 6,242 s | about 1,734 hours |
| Parallel frame reader (read + filter only) | 179 s | about 50 hours |
| Full pipeline (attribution + 11 detectors + Parquet) | 1,067 s | about 1,780 process-hours, or 2.5 cores busy all month |

So 1,000 files a month would fit on one 8-core machine at about a third of its capacity, and 10,000 files would need around 25 cores. It scales roughly linearly with the number of cores.

**How I'd run it in production:** when a new file lands in object storage, a queue message is created. An indexer splits the file into its 65 frames, each taking about 1–2 minutes of one core, so a failed task is cheap to retry. A worker pool writes Parquet parts to a `.tmp` file and renames them when they're complete. A manifest records each file, frame, record count and timing. DuckDB then re-scores and the app reloads. Reruns skip frames that are already done. I hit this for real: one frame crashed on a broken Unicode record, the other 64 were fine, and the rerun only redid that one. Bad records get counted and skipped so one bad line can't stop a whole run.

**Speed-ups I haven't built yet:** reusing last month's provider list so pass A can be skipped (about 33% faster), skipping tagged noise before parsing the full JSON (65% of records), parsing only the fields I need, and moving the hot loops to a compiled language if one worker pool isn't enough.

**Changes over time:** every row has a `scan_date`, so "what changed since last month" is a join on `(ip, port, transport)` between two months. I only have one file, so I've described this rather than faking a second month.

## 8. How I built it

- I wrote `notes/DATA_NOTES.md` before writing pipeline code: file structure, exact counts, benchmarks, what each field means, noise patterns, and a pass over all the Australian records. `CLAUDE.md` turns that into rules for the coding agent, for example: don't decompress to disk, treat records as machines rather than companies, don't add a signal without checking real examples, and don't put a number in the write-up that a script didn't produce.
- I wrote down my guesses about purchase triggers before exploring the data, and kept them in `notes/PROBLEM.md` next to the revised version. One guess turned out better than I thought (insurer-style hygiene is visible in the scan), two were dropped or deprioritised, one was redefined, and I added seven new triggers.
- I checked every signal against 5 real examples before trusting it. That caught a "ClickHouse" on port 9000 that was really home broadband, a "Windows 7" guessed from a TCP fingerprint, and HTTP/2 Rapid Reset matching almost every server (`notes/SIGNALS.md`).
- I tried to measure on data I hadn't tuned on: attribution dropped from 97% to 88% on fresh rows, the company labels were done blind, and I left E2 alone instead of tuning it on the same labels.
- I benchmarked against a simple baseline so each speed number has something to compare to.
- The tests use hand-checked records. They cover the frame-boundary bug (records were being counted twice across frames), the Unicode record that crashed the full run, and the app's security and sales features (token, rate limit, tiers, shortlist export). There are 12 tests in `tests/`.
- I used Claude Code as a coding agent throughout. The notes, rules, labels and evaluation were how I checked its output.
