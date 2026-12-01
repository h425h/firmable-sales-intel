# Evaluation (Steps 32–35)

All numbers come from scripts in `eval/` run against **my blind hand labels** of 60 Australian companies (`eval/labels_companies.csv`; scores and ranks hidden in `eval/labels_companies_key.csv` until labelling was done). Sample: the real top 20 of the 1,016-company AU view, 20 random from ranks 21–300, 15 random from ranks 301+, and 5 companies with many services. 95% confidence intervals (Wilson) in brackets: with n ≈ 48–60 they are wide, and I quote them.

## Does the ranking work? (`eval/ranking_eval.py`)

Labels: 17 hot, 13 warm, 30 cold.

| Measure | Result |
|---|---|
| Hot in the **actual top 20** | **75%** (15/20) [53–89%] |
| Hot in top 10 (labelled set) | 80% |
| Hot rate by score band | top 20: 75% · ranks 21–300: 10% · ranks 301+: 0% · many-services: 0% (all providers) |
| AUC, hot vs rest | **0.95** (0.98 with the LLM role filter, below) |

**Caveat:** I labelled from the same evidence the score uses (findings, hostnames, certificates), so this measures agreement with a human judging that evidence, not real-world buying. Validation against outcomes (replies, meetings, public breach data) is the next step.

## LLM step A: industry (`eval/llm_eval.py`)

48 companies with a definite industry (12 I marked unknown). Labels are a fixed list of 18 with an `unknown` escape; my free-text labels were mapped onto it (e.g. "IT services" → it_technology, "automotive" → retail_ecommerce; raw text kept in `notes`).

| Method | Accuracy | Coverage | Accuracy when confidence ≥ 0.7 | Invented an answer on my 12 "unknown" rows | Cost / 1,000 companies |
|---|---|---|---|---|---|
| Keyword baseline | 27% [17–41%] | 40% | – | – | $0 |
| Haiku 4.5 | 48% [34–62%] | 60% | 81% (26 rows) | 6 | $0.57 |
| **Sonnet 4.6** | **73% [59–83%]** | **88%** | **96% (27 rows) [82–99%]** | **1** | **$1.68** |

**Decision:** Sonnet, keeping a label only when confidence ≥ 0.7 (96% precision on ~56% of companies; the rest stay `unknown`). Haiku is cheaper but abstains where the evidence is clear and invents where it isn't. Sonnet's main errors: manufacturing → retail (×2), finance → legal (×1).

## LLM step B: provider or customer (`eval/llm_eval.py`)

48 companies with a definite role (12 I marked unclear).

| Method | Accuracy | Cost / 1,000 companies |
|---|---|---|
| Rules (everything typed "business" is a customer) | 77% [63–87%] | $0 |
| **Haiku 4.5** | **94% [83–98%]** | **$0.58** |
| Sonnet 4.6 | 96% [86–99%] | $1.63 |

**Decision:** Haiku (one row behind Sonnet at a third of the cost). Providers with confidence ≥ 0.7 leave the default view (tagged, not deleted). **Weakness:** both models gave a definite answer on 10 of the 12 rows I couldn't decide, so neither abstains well on role; confidence doesn't separate those cases.

## Does the LLM improve the ranking?

| Setup | AUC (hot vs rest) | Hot in top 20 (labelled) | Providers removed |
|---|---|---|---|
| Rules only | 0.952 | 75% | 0 |
| + LLM role filter | **0.977** | **80%** | 16 |
| + regulated-industry boost ×1.1 | 0.979 (industry labels for the labelled set only); **0.968** once all 1,016 AU-view companies had industry labels | 80% | 16 |

The role filter helps; the **industry boost adds 0.002 at best (within noise) and costs 0.009 once every company has an industry label**, so the "evidence × context" hypothesis from `PROBLEM.md` is **not supported** by this data. Industry stays as a label and filter for reps; the boost is set to ×1.0.

## Cost of running it for real

Per company: ~285 input + ~45 output tokens per task. For the AU view (1,016 companies): Sonnet industry ≈ $1.71 + Haiku role ≈ $0.59 ≈ **$2.30 one-off**; every result is cached, so re-scoring is free. At 270,000 business owners worldwide the same two calls would cost ≈ $610 per full refresh, before batch discounts. Prices used: Haiku 4.5 $1.10/$5.50 and Sonnet 4.6 $3.30/$16.50 per million tokens (Bedrock's $1/$5 and $3/$15 plus ~10% for US cross-region profiles, to stay conservative).

## Full AU run

Industry (Sonnet) and role (Haiku) for all 1,016 AU-view companies: **$1.66 + $0.57 = $2.23**, 0 invalid replies, ~18 min each (Bedrock throttled to a few calls per second; results cached). The role filter moved **197 providers** the rules had missed out of the default view, leaving **819 companies**; the top of the ranking is unchanged.

## Ablations and weight sensitivity (`eval/ablation.py`)

Baseline (with the LLM role filter): AUC 0.977 on the 60 labels. Each line re-scores the whole lake.

| Removed | AUC | Change | Top-50 kept |
|---|---|---|---|
| E4 end-of-life software | 0.529 | **−0.448** | 35/50 |
| Value-at-risk multiplier | 0.947 | −0.030 | 49/50 |
| LLM role filter | 0.952 | −0.025 | 41/50 |
| E1 remote access | 0.966 | −0.011 | 43/50 |
| E7 curated CVEs | 0.966 | −0.011 | 45/50 |
| E5 weak crypto | 0.973 | −0.004 | 47/50 |
| E9 information leak | 0.975 | −0.001 | 46/50 |
| E3 edge device, E6 cert hygiene, E8 OT/IoT, maturity, industry boost | 0.977–0.979 | ≈ 0 | 48–50/50 |
| Inferred findings counted fully (no ×0.5) | 0.982 | +0.005 | 45/50 |
| E2 data exposure | 0.991 | **+0.014** | 31/50 |

**What it says**
- **E4 carries the ranking.** Without it the AUC is no better than random. That is the strength of the approach (unsupported Exchange and similar are concrete, quotable gaps) and its main risk: one signal family dominates.
- **Value at risk, the LLM role filter, remote access and curated CVEs earn their place.**
- **Several signals don't move the ranking on these labels** (edge devices, cert hygiene, OT/IoT, maturity). They still matter as quotable reasons on the account page.
- **E2 (data exposure) hurts here**: removing it raises AUC, and ×1.5 drops it to 0.906. I'm **not** retuning it on the same 60 labels (that would repeat the overfitting mistake from attribution); it's the first weight to revisit with a fresh label set. Likely cause: directory listings and DB ports on IT/hosting-like companies I labelled cold.
- With 60 labels, AUC differences under ~0.02 are within noise.

**Sensitivity (each weight ×0.5 and ×1.5):** most weights keep 43–50 of the top 50; the two that matter (E2, E4) keep 34–40. **Five random joint perturbations** (every weight ×0.5–1.5) kept 30–47 of the top 50 with **AUC between 0.94 and 0.99 in every run**. Which companies make the top 50 shifts with the weights; how good the ranking is barely does.

## Summary for the write-up
- 75% of the real top 20 are companies I'd call this week; AUC 0.95, 0.98 with the LLM role filter.
- Two narrow LLM uses, each beating its non-LLM baseline on hand labels, for **$2.23** across the AU view.
- One hypothesis (regulated-industry boost) tested and rejected; one weight (E2) flagged for retuning on fresh labels.
