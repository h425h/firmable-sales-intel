# Scoring sketch (Step 25)

Weights and rules: `scoring/weights.yaml` (v2). Implementation in DuckDB SQL over the pipeline's Parquet output (Step 31).

## The formula

For each **service** (IP:port):
```
finding_points = weight(signal, kind) × (0.5 if inferred else 1)
service_score  = max(finding_points) + 0.25 × sum(other finding_points)         # one headline per service
```
For each **company** (owner key, owner type = business by default):
```
exposure   = best service_score + 0.2 × next services' scores (at most 3 more)
value      = 1.25 if the company has V1 and any of E1/E2/E4/E7, else 1.0
maturity   = 1 − min(0.30, 0.10 × maturity signals)   only if the company has ≥ 3 web services and ≥ 50% show them
priority   = exposure × value × maturity
confidence = high / medium / low from the attribution method (shown separately, not multiplied in)
reasons    = the top 3 findings by points, each linked to its IP:port evidence
```

## Worked example (illustrative, using the weights)

A company with: RDP observed on one server; on-prem Exchange 2016 with an OWA login on another; that same Exchange box also matches ProxyShell (inferred); legacy TLS on its website.

| Service | Findings (points) | Service score |
|---|---|---|
| Exchange box | E4 Exchange 30, E7 ProxyShell 30 × 0.5 = 15, V1 page | 30 + 0.25 × 15 = **33.75** |
| RDP server | E1 RDP 25 | **25** |
| Website | E5 legacy TLS 10 | **10** |

exposure = 33.75 + 0.2 × (25 + 10) = **40.75**; value ×1.25 (OWA + E4) → **50.9**; no WAF → priority **50.9**.
Reasons shown: "Microsoft Exchange 2016 (out of support)", "Remote desktop open on port 3389", "Exchange version matches ProxyShell CVE-2021-34473 (inferred)".

## What gets tested later
- **Precision@10/@25/@50** against hand labels (Step 34).
- **Ablations:** drop each signal family, re-measure (Step 35).
- **Sensitivity:** every weight ±50%, top-50 overlap (Step 35).
- **Inferred multiplier** 0.5 vs 1.0 and **maturity penalty** on vs off: kept only if they improve precision.
