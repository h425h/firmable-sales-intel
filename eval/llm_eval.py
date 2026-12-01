#!/usr/bin/env python3
"""How do we know the LLM is right, and what does it cost? Compares LLM labels with hand labels and with
non-LLM baselines on the same 60 companies.

Usage: python eval/llm_eval.py            (after llm.classify has run on --scope labelled)
"""
import collections, csv, glob, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm.tasks import keyword_industry  # noqa: E402
from llm.bedrock import PRICE_PER_MTOK  # noqa: E402

labels = {r["company"]: r for r in csv.DictReader(open("eval/labels_companies.csv"))}
if not any(r["industry_label"] for r in labels.values()):
    sys.exit("eval/labels_companies.csv has no labels yet")

def report(task, gold_field, unknown, baseline_name, baseline):
    gold = {k: r[gold_field].strip().lower() for k, r in labels.items() if r[gold_field].strip()}
    scorable = {k: v for k, v in gold.items() if v != unknown}
    print(f"\n=== {task}: {len(gold)} labelled, {len(scorable)} with a definite label (not '{unknown}')")
    b = {k: baseline(labels[k]) for k in scorable}
    acc = sum(b[k] == v for k, v in scorable.items()) / len(scorable)
    cov = sum(b[k] != unknown for k in scorable) / len(scorable)
    print(f"  {baseline_name:<22} accuracy {acc:5.1%}   coverage {cov:5.1%}   cost $0")
    for path in sorted(glob.glob(f"data/llm/{task}_*_labelled.csv")):
        model = path.split("_")[1]
        out = {r["company"]: r for r in csv.DictReader(open(path))}
        rows = [(v, out[k]) for k, v in scorable.items() if k in out]
        acc = sum(o["label"] == v for v, o in rows) / len(rows)
        cov = sum(o["label"] != unknown for _, o in rows) / len(rows)
        conf = [(v, o) for v, o in rows if float(o["confidence"]) >= 0.7]
        acc_c = sum(o["label"] == v for v, o in conf) / max(1, len(conf))
        abst = [(v, o) for v, o in rows if o["label"] == unknown]
        tin = sum(int(r["input_tokens"]) for r in out.values()); tout = sum(int(r["output_tokens"]) for r in out.values())
        pi, po = PRICE_PER_MTOK[model]; cost = tin / 1e6 * pi + tout / 1e6 * po
        print(f"  LLM {model:<18} accuracy {acc:5.1%}   coverage {cov:5.1%}   "
              f"accuracy when confidence>=0.7: {acc_c:5.1%} on {len(conf)}   abstained {len(abst)}   "
              f"${cost / len(out) * 1000:.2f} per 1,000 companies")
        errs = collections.Counter((v, o["label"]) for v, o in rows if o["label"] != v)
        if errs:
            print("     most common errors (gold -> llm):", ", ".join(f"{g}->{p} x{n}" for (g, p), n in errs.most_common(5)))
    # agreement on the labelled-unknown rows: did the model invent an answer?
    unk = [k for k, v in gold.items() if v == unknown]
    if unk:
        for path in sorted(glob.glob(f"data/llm/{task}_*_labelled.csv")):
            out = {r["company"]: r for r in csv.DictReader(open(path))}
            invented = sum(out[k]["label"] != unknown for k in unk if k in out)
            print(f"  {path.split('_')[1]}: on {len(unk)} rows I marked '{unknown}', it gave a definite answer {invented} times")

report("industry", "industry_label", "unknown", "keyword baseline", keyword_industry)
report("role", "role_label", "unclear", "rules baseline (all customer)", lambda r: "customer")
