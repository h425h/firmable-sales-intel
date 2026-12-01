#!/usr/bin/env python3
"""Ablations and weight sensitivity, re-scoring the whole lake with modified weights.

  ablation:    drop one signal family (weight 0) and measure AUC on hand labels + top-50 overlap
  sensitivity: each weight x0.5 and x1.5, plus 5 random joint perturbations within +/-50%
Usage: python eval/ablation.py [--features data/features]
"""
import argparse, copy, csv, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import duckdb, yaml  # noqa: E402
from scoring.score import build_sql  # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument("--features", default="data/features"); a = ap.parse_args()
W0 = yaml.safe_load(open("scoring/weights.yaml"))
lab = {r["company"]: r["priority_label"].strip().lower() for r in csv.DictReader(open("eval/labels_companies.csv")) if r["priority_label"].strip()}
con = duckdb.connect(); con.sql("SET memory_limit='4GB'")
VIEW = "owner_type = 'business' AND au_share >= 0.5 AND NOT foreign_org AND NOT llm_provider"

def run(W):
    rows = con.sql(f"SELECT owner_key, priority FROM ({build_sql(W, a.features)}) WHERE {VIEW} ORDER BY priority DESC, owner_key").fetchall()
    pri = dict(rows)
    pos = [pri.get(k, 0) for k, v in lab.items() if v == "hot"]; neg = [pri.get(k, 0) for k, v in lab.items() if v != "hot"]
    auc = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg) / max(1, len(pos) * len(neg)) if lab else float("nan")
    return [k for k, _ in rows[:50]], auc

base_top, base_auc = run(W0)
print(f"baseline: AUC {base_auc:.3f}\n\nABLATION (signal family weight -> 0)")
fams = [s for s in W0["signals"] if s.startswith("E") and "bonus" not in s]
for s in fams + ["value_at_risk", "maturity", "inferred_x1", "industry_boost", "llm_role_filter"]:
    W = copy.deepcopy(W0)
    if s == "value_at_risk": W["value_at_risk"]["multiplier"] = 1.0
    elif s == "maturity": W["maturity"]["penalty_per_signal"] = 0.0
    elif s == "inferred_x1": W["inferred_multiplier"] = 1.0
    elif s == "industry_boost": W["llm"]["industry"]["regulated_boost"] = 1.0
    elif s == "llm_role_filter": W["llm"]["role"]["exclude_provider_min_conf"] = 1.01
    else: W["signals"][s] = {k: 0 for k in W["signals"][s]} if isinstance(W["signals"][s], dict) else 0
    top, auc = run(W)
    print(f"  without {s:<20} AUC {auc:.3f} ({auc - base_auc:+.3f})   top-50 overlap {len(set(top) & set(base_top)):>2}/50")
print("\nSENSITIVITY (one weight at a time)")
worst = 50
for s in fams:
    for f in (0.5, 1.5):
        W = copy.deepcopy(W0)
        W["signals"][s] = {k: v * f for k, v in W["signals"][s].items()} if isinstance(W["signals"][s], dict) else W["signals"][s] * f
        top, auc = run(W); ov = len(set(top) & set(base_top)); worst = min(worst, ov)
        print(f"  {s:<20} x{f}   top-50 overlap {ov:>2}/50   AUC {auc:.3f}")
random.seed(7)
print("\nJOINT random perturbations (every weight x U[0.5, 1.5])")
for i in range(5):
    W = copy.deepcopy(W0)
    for s in fams:
        W["signals"][s] = {k: v * random.uniform(0.5, 1.5) for k, v in W["signals"][s].items()} if isinstance(W["signals"][s], dict) else W["signals"][s] * random.uniform(0.5, 1.5)
    top, auc = run(W); print(f"  run {i + 1}: top-50 overlap {len(set(top) & set(base_top)):>2}/50   AUC {auc:.3f}")
print(f"\nworst single-weight top-50 overlap: {worst}/50")
