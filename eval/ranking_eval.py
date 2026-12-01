#!/usr/bin/env python3
"""Does the ranking work? Precision@k and label rates by score band, from blind hand labels.

hot = 1, warm = 0.5, cold = 0 for 'graded' precision; 'hot-or-warm' counts both as relevant.
Usage: python eval/ranking_eval.py [--scores data/scores/companies.parquet]
"""
import argparse, csv
import duckdb

ap = argparse.ArgumentParser(); ap.add_argument("--scores", default="data/scores/companies.parquet"); a = ap.parse_args()
lab = {r["company"]: r["priority_label"].strip().lower() for r in csv.DictReader(open("eval/labels_companies.csv")) if r["priority_label"].strip()}
key = {r["company"]: r for r in csv.DictReader(open("eval/labels_companies_key.csv"))}
if not lab:
    raise SystemExit("no priority labels yet")
pri = dict(duckdb.sql(f"SELECT owner_key, priority FROM '{a.scores}'").fetchall())
rows = sorted(((pri.get(k, 0.0), k, v) for k, v in lab.items()), key=lambda x: -x[0])
g = {"hot": 1.0, "warm": 0.5, "cold": 0.0}
print(f"{len(rows)} labelled companies; overall: hot {sum(v=='hot' for *_, v in rows)}, warm {sum(v=='warm' for *_, v in rows)}, cold {sum(v=='cold' for *_, v in rows)}")
print("\nprecision@k over the labelled set, ranked by current score:")
for k in (5, 10, 20, 30):
    top = rows[:k]
    print(f"  @{k:<3} hot {sum(v=='hot' for *_, v in top)/k:5.1%}   hot-or-warm {sum(v!='cold' for *_, v in top)/k:5.1%}   graded {sum(g[v] for *_, v in top)/k:5.2f}")
print("\nby score band (stratum from the blind key):")
for s in ("top20", "rank21_300", "rank301_plus", "many_services"):
    vs = [v for k, v in lab.items() if key[k]["stratum"] == s]
    if vs:
        print(f"  {s:<14} n={len(vs):<3} hot {sum(v=='hot' for v in vs)/len(vs):5.1%}   hot-or-warm {sum(v!='cold' for v in vs)/len(vs):5.1%}")
# ROC-AUC of score for hot vs not-hot (probability a random hot company outranks a random non-hot one)
pos = [p for p, _, v in rows if v == "hot"]; neg = [p for p, _, v in rows if v != "hot"]
if pos and neg:
    auc = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg) / (len(pos) * len(neg))
    print(f"\nAUC (hot vs rest) = {auc:.2f}   (0.5 = random, 1.0 = perfect)")
