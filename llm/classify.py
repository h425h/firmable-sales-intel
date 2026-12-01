#!/usr/bin/env python3
"""Run an LLM task over companies and record labels, tokens and cost.

Usage (on the Mac; needs AWS_BEARER_TOKEN_BEDROCK in .env):
  python -m llm.classify --task industry --model haiku --scope labelled     # the 60 hand-labelled companies
  python -m llm.classify --task role     --model haiku --scope labelled
  python -m llm.classify --task industry --model haiku --scope au_view      # all ~1,000 AU-view companies

Writes data/llm/<task>_<model>_<scope>.csv and prints calls, tokens, cost and cost per 1,000 companies.
Results are cached, so re-runs and evaluation cost nothing.
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm.bedrock import Bedrock  # noqa: E402
from llm.tasks import SYSTEM, parse, prompt_for  # noqa: E402


def companies(scope: str, features: str, scores: str) -> list[dict]:
    if scope == "labelled":
        return list(csv.DictReader(open("eval/labels_companies.csv")))
    import duckdb
    con = duckdb.connect()
    F = f"{features}/scan_date=*"
    rows = con.sql(f"""
      WITH v AS (SELECT owner_key, services, ips, city FROM '{scores}' WHERE owner_type='business' AND au_share >= 0.5 AND NOT foreign_org),
      s AS (SELECT * FROM read_parquet('{F}/services/*.parquet', hive_partitioning=true)
            WHERE noise_reason IS NULL AND owner_key IN (SELECT owner_key FROM v))
      SELECT v.owner_key, any_value(s.org), v.city, v.services, v.ips,
             array_to_string(list(DISTINCT s.hostname) FILTER (WHERE s.hostname IS NOT NULL)[1:3], ' | '),
             array_to_string(list(DISTINCT s.cert_cn) FILTER (WHERE s.cert_cn IS NOT NULL)[1:3], ' | '),
             array_to_string(list(DISTINCT left(s.title, 60)) FILTER (WHERE s.title IS NOT NULL)[1:3], ' | ')
      FROM v JOIN s USING (owner_key) GROUP BY v.owner_key, v.city, v.services, v.ips""").fetchall()
    return [dict(company=r[0], org=r[1], city=r[2], services=r[3], ips=r[4], hostnames=r[5], cert_names=r[6], page_titles=r[7]) for r in rows]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--task", choices=["industry", "role"], required=True)
    ap.add_argument("--model", choices=["haiku", "sonnet"], default="haiku")
    ap.add_argument("--scope", choices=["labelled", "au_view"], default="labelled")
    ap.add_argument("--features", default="data/features")
    ap.add_argument("--scores", default="data/scores/companies.parquet")
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    rows = companies(a.scope, a.features, a.scores)
    llm = Bedrock(a.model)
    t0 = time.time()

    def run(c):
        r = llm.complete(SYSTEM, prompt_for(a.task, c), max_tokens=120)
        p = parse(a.task, r["text"])
        return {"company": c["company"], "label": p["label"], "confidence": p["confidence"], "valid": p["valid"],
                "reason": p["reason"], "input_tokens": r["input_tokens"], "output_tokens": r["output_tokens"],
                "cached": r["cached"]}

    with ThreadPoolExecutor(a.workers) as ex:
        out = list(ex.map(run, rows))
    os.makedirs("data/llm", exist_ok=True)
    path = f"data/llm/{a.task}_{a.model}_{a.scope}.csv"
    w = csv.DictWriter(open(path, "w", newline=""), fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
    tin = sum(r["input_tokens"] for r in out); tout = sum(r["output_tokens"] for r in out)
    cost = llm.cost(tin, tout)
    print(f"{a.task} / {a.model} / {a.scope}: {len(out)} companies in {time.time() - t0:.0f}s "
          f"({llm.usage['calls']} new calls, {llm.usage['cached']} cached, {sum(not r['valid'] for r in out)} invalid replies)")
    print(f"tokens: {tin:,} in / {tout:,} out (avg {tin / len(out):.0f} / {tout / len(out):.0f} per company)")
    print(f"cost of this set: ${cost:.4f}  ->  ${cost / len(out) * 1000:.2f} per 1,000 companies")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
