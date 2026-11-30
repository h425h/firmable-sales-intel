#!/usr/bin/env python3
"""Re-run current attribution on the hand-labelled services and compare with v1 labels.

Usage: python eval/recheck_attribution.py data/sample/au_records.jsonl eval/attribution_labels_v1.csv
"""
import collections, csv, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import orjson  # noqa: E402
from pipeline.attribution import attribute, find_provider_orgs  # noqa: E402

src, lab = sys.argv[1], sys.argv[2]
rows = list(csv.DictReader(open(lab)))
want = {r["ip_port"] for r in rows}
def recs():
    for line in open(src, "rb"):
        try: yield orjson.loads(line)
        except orjson.JSONDecodeError: yield json.loads(line)
prov = find_provider_orgs(recs())
found = {}
for d in recs():
    k = f"{d.get('ip_str') or d.get('ipv6')}:{d.get('port')}"
    if k in want and k not in found: found[k] = attribute(d, prov)
by = collections.defaultdict(collections.Counter); out = collections.Counter()
for r in rows:
    o = found[r["ip_port"]]
    same = o.key == r["owner_key"]
    if r["correct"] == "y":   res = "kept (correct)" if same else ("lost (was correct)" if o.key is None else "changed (was correct)")
    elif r["correct"] == "n": res = "dropped (was wrong)" if o.key is None else ("still wrong" if same else "changed (was wrong)")
    else:                     res = "unsure: dropped" if o.key is None else "unsure: kept"
    out[res] += 1; by[r["method"]][res] += 1
    if res not in ("kept (correct)", "unsure: kept"): print(f"  {r['ip_port']:<22} {r['correct']} {r['method']:<18} {r['owner_key']:<26} -> {o.key} ({o.method}, {o.owner_type})")
print("\nOutcome on the 46 labelled services:"); [print(f"   {k:<24} {v}") for k, v in out.most_common()]
y = sum(1 for r in rows if r["correct"] == "y"); n = sum(1 for r in rows if r["correct"] == "n"); q = len(rows) - y - n
print(f"\nv1 precision: {y}/{y+n} = {y/(y+n):.0%} excluding '?'; {y}/{len(rows)} = {y/len(rows):.0%} counting '?' as wrong")
kept_y = out["kept (correct)"]; kept_n = out["still wrong"] + out["changed (was wrong)"]
print(f"v2 on the same rows: keeps {kept_y} correct, {kept_n} wrong, {out['unsure: kept']} unsure -> precision {kept_y}/{kept_y+kept_n} = {kept_y/max(1,kept_y+kept_n):.0%} (excl. unsure); recall of correct keys {kept_y}/{y}")
