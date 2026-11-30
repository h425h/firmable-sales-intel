#!/usr/bin/env python3
"""Run filters + signals + attribution over a JSONL extract; report owner coverage and write a
hand-check sample (Step 24).

Usage: python scripts/attribution_report.py data/sample/au_records.jsonl --check 50
Writes eval/attribution_check.csv: fill the `correct` column with y / n / ? by hand.
"""
import argparse, collections, csv, json, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import orjson  # noqa: E402
from pipeline.filters import noise_reason  # noqa: E402
from pipeline.attribution import attribute, find_provider_orgs  # noqa: E402
from pipeline.signals import detect  # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument("path"); ap.add_argument("--check", type=int, default=50); ap.add_argument("--seed", type=int, default=11); ap.add_argument("--out", default="eval/attribution_check.csv")
a = ap.parse_args(); random.seed(a.seed)
C = collections.Counter
seen = set(); noise = C(); method = C(); otype = C(); conf = C(); comp_sig = collections.defaultdict(C); comp_type = {}
pool = []
def records():
    for line in open(a.path, "rb"):
        try: yield orjson.loads(line)
        except orjson.JSONDecodeError: yield json.loads(line)
providers = find_provider_orgs(records())
print(f"pass 1: {len(providers):,} orgs host >=3 different owners -> treated as providers")
for d in records():
    k = (d.get("ip_str") or d.get("ipv6"), d.get("port"), d.get("transport"))
    if k in seen: noise["duplicate"] += 1; continue
    seen.add(k)
    r = noise_reason(d)
    if r: noise[r] += 1; continue
    noise["kept"] += 1
    o = attribute(d, providers); f = detect(d)
    method[o.method] += 1; otype[o.owner_type] += 1; conf[o.confidence] += 1
    if o.key:
        comp_type[o.key] = o.owner_type
        for x in f: comp_sig[o.key][x.signal] += 1
        if o.method != "none":
            cert = ((d.get("ssl") or {}).get("cert") or {}).get("subject") or {}
            pool.append({"ip_port": f"{k[0]}:{k[1]}", "owner_key": o.key, "method": o.method, "owner_type": o.owner_type,
                         "confidence": o.confidence, "org": d.get("org"), "cert_cn": cert.get("CN"), "cert_o": cert.get("O"),
                         "ntlm_domain": (d.get("ntlm") or {}).get("dns_domain_name"), "hostname": (d.get("hostnames") or [None])[0],
                         "title": ((d.get("http") or {}).get("title") or "")[:60], "signals": ";".join(sorted({x.signal for x in f})),
                         "correct": ""})
tot = sum(noise.values())
print("== Filtering (Step 23)"); [print(f"   {r:<18} {n:>7,}  {100*n/tot:5.1f}%") for r, n in noise.most_common()]
kept = noise["kept"]
print("\n== Attribution method (kept services)"); [print(f"   {m:<20} {n:>7,}  {100*n/kept:5.1f}%") for m, n in method.most_common()]
print("\n== Owner type"); [print(f"   {m:<16} {n:>7,}  {100*n/kept:5.1f}%") for m, n in otype.most_common()]
print("\n== Confidence"); [print(f"   {m:<8} {n:>7,}") for m, n in conf.most_common()]
biz = [c for c, t in comp_type.items() if t == "business"]
withsig = [c for c in biz if sum(v for s, v in comp_sig[c].items() if s.startswith("E"))]
print(f"\n== Companies: {len(comp_type):,} owner keys; business {len(biz):,}; business with ≥1 exposure signal {len(withsig):,}")
top = sorted(withsig, key=lambda c: -len([s for s in comp_sig[c] if s.startswith('E')]))[:15]
for c in top: print(f"   {c:<38} {dict(comp_sig[c])}")
os.makedirs("eval", exist_ok=True)
# stratified by method so every clue type gets checked
bym = collections.defaultdict(list)
for p in pool: bym[p["method"]].append(p)
sample = []
per = max(1, a.check // max(1, len(bym)))
for m, items in bym.items(): sample += random.sample(items, min(per, len(items)))
sample = sample[: a.check]
if os.path.exists(a.out) and any(r.get("correct") for r in csv.DictReader(open(a.out))):
    sys.exit(f"{a.out} already has labels; pass a different --out")
with open(a.out, "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(sample[0].keys())); w.writeheader(); w.writerows(sample)
print(f"\nwrote {a.out} ({len(sample)} rows, stratified by method)")
