#!/usr/bin/env python3
"""Make a blind labelling sheet: random companies from a rank band of the AU view, scores hidden in a key file.

Round 2 targets ranks 21-300 (the band that decides recall) and skips companies already labelled.
Usage: python scripts/make_label_sheet.py [--n 35] [--lo 21] [--hi 300] [--out eval/labels_round2.csv]
"""
import argparse, csv, os, random
import duckdb

ap = argparse.ArgumentParser()
ap.add_argument("--n", type=int, default=35); ap.add_argument("--lo", type=int, default=21); ap.add_argument("--hi", type=int, default=300)
ap.add_argument("--data", default="app/data"); ap.add_argument("--out", default="eval/labels_round2.csv"); ap.add_argument("--seed", type=int, default=11)
a = ap.parse_args()
done = {r["company"] for r in csv.DictReader(open("eval/labels_companies.csv"))}
con = duckdb.connect()
ranked = con.sql(f"""SELECT owner_key, priority, row_number() OVER (ORDER BY priority DESC, owner_key) AS rank, org_city
  FROM (SELECT owner_key, priority, city AS org_city FROM '{a.data}/companies.parquet'
        WHERE owner_type = 'business' AND au_share >= 0.5 AND NOT foreign_org AND NOT llm_provider)""").fetchall()
pool = [r for r in ranked if a.lo <= r[2] <= a.hi and r[0] not in done]
random.seed(a.seed); pick = random.sample(pool, min(a.n, len(pool))); random.shuffle(pick)
cols = ["id", "company", "org", "city", "services", "ips", "hostnames", "cert_names", "page_titles", "findings",
        "priority_label", "industry_label", "role_label", "notes"]
with open(a.out, "w", newline="") as fh, open(a.out.replace(".csv", "_key.csv"), "w", newline="") as fk:
    w = csv.writer(fh); w.writerow(cols); k = csv.writer(fk); k.writerow(["id", "company", "stratum", "rank", "priority"])
    for i, (key, pri, rank, city) in enumerate(pick, 1):
        s = con.execute(f"""SELECT string_agg(DISTINCT org, '; '), count(DISTINCT ip || ':' || port), count(DISTINCT ip),
                                   string_agg(DISTINCT hostname, '; '), string_agg(DISTINCT cert_cn, '; '), string_agg(DISTINCT title, '; ')
                            FROM '{a.data}/services.parquet' WHERE owner_key = ?""", [key]).fetchall()[0]
        f = con.execute(f"""SELECT string_agg(detail || ' [' || certainty || ', ' || ip || ':' || port || ']', '; ')
                            FROM '{a.data}/findings.parquet' WHERE owner_key = ? AND points > 0""", [key]).fetchall()[0][0]
        w.writerow([i, key, s[0], city, s[1], s[2], s[3] or "", s[4] or "", s[5] or "", f or "", "", "", "", ""])
        k.writerow([i, key, f"rank{a.lo}_{a.hi}", rank, f"{pri:.2f}"])
print(f"wrote {a.out} ({len(pick)} companies) and its key; label using notes/LABELLING.md, don't open the key until done")
