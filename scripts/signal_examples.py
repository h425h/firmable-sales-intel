#!/usr/bin/env python3
"""Count each signal and print a few real examples, for hand-checking (Step 22).

Usage: python scripts/signal_examples.py data/sample/au_records.jsonl [--n 5] [--seed 1]
Deduplicates by ip:port:transport first, so counts are per service, not per scan record.
"""
import argparse, collections, json, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import orjson  # noqa: E402
from pipeline.signals import detect  # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument("path"); ap.add_argument("--n", type=int, default=5); ap.add_argument("--seed", type=int, default=1)
a = ap.parse_args(); random.seed(a.seed)
seen, counts, examples, records = set(), collections.Counter(), collections.defaultdict(list), 0
for line in open(a.path, "rb"):
    try: d = orjson.loads(line)
    except orjson.JSONDecodeError: d = json.loads(line)
    key = (d.get("ip_str") or d.get("ipv6"), d.get("port"), d.get("transport"))
    if key in seen: continue
    seen.add(key); records += 1
    for f in detect(d):
        counts[f.signal] += 1
        ex = examples[f.signal]
        item = (f"{key[0]}:{key[1]}", f.detail, f.certainty, d.get("org"), ((d.get("ssl") or {}).get("cert") or {}).get("subject", {}).get("CN") or (d.get("hostnames") or [None])[0])
        if len(ex) < a.n: ex.append(item)
        elif random.random() < a.n / counts[f.signal]: ex[random.randrange(a.n)] = item
print(f"{records:,} unique services\n")
for sig in sorted(counts):
    print(f"== {sig}: {counts[sig]:,}")
    for ip, det, cert, org, name in examples[sig]:
        print(f"   {ip:<22} {det:<55} [{cert}]  org={org}  name={name}")
