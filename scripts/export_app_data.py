#!/usr/bin/env python3
"""Export the small data bundle the app serves (a few MB instead of the 600 MB lake).

Companies: every AU-majority company (all owner types and flags, so the app's "show excluded" toggles work)
plus the global top 5,000 businesses. For each: its services (deduplicated) and findings.
Usage: python scripts/export_app_data.py [--features data/features] [--scores data/scores/companies.parquet]
"""
import argparse, csv, os, sys
import duckdb, yaml
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scoring.score import points_sql  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--features", default="data/features"); ap.add_argument("--scores", default="data/scores/companies.parquet")
ap.add_argument("--out", default="app/data"); ap.add_argument("--global-top", type=int, default=5000)
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
con = duckdb.connect(); con.sql("SET memory_limit='3GB'")
F = f"{a.features}/scan_date=*"
def llm(path, cols):
    return f"(SELECT company AS owner_key, {cols} FROM read_csv('{path}', header=true))" if os.path.exists(path) else None
ind = llm("data/llm/industry_sonnet_au_view.csv", "reason AS industry_reason")
rol = llm("data/llm/role_haiku_au_view.csv", "reason AS role_reason")
con.sql(f"""CREATE TABLE companies AS
  WITH c AS (SELECT * FROM '{a.scores}'),
  pick AS (SELECT owner_key FROM c WHERE au_share >= 0.5
           UNION SELECT owner_key FROM (SELECT owner_key FROM c WHERE owner_type='business' AND NOT llm_provider ORDER BY priority DESC LIMIT {a.global_top}))
  SELECT c.* {', i.industry_reason' if ind else ", NULL AS industry_reason"} {', r.role_reason' if rol else ", NULL AS role_reason"}
  FROM c JOIN pick USING (owner_key)
  {f'LEFT JOIN {ind} i USING (owner_key)' if ind else ''} {f'LEFT JOIN {rol} r USING (owner_key)' if rol else ''}""")
con.sql(f"""CREATE TABLE services AS
  SELECT * EXCLUDE (rn) FROM (
    SELECT ip, port, transport, scan_date, ts, country, region, city, org, isp, asn, module, product, version, title,
           cert_cn, cert_o, hostname, tags, owner_key, owner_method, owner_type, confidence,
           row_number() OVER (PARTITION BY ip, port, transport ORDER BY ts DESC) rn
    FROM read_parquet('{F}/services/*.parquet', hive_partitioning=true)
    WHERE noise_reason IS NULL AND owner_key IN (SELECT owner_key FROM companies)) WHERE rn = 1""")
W = yaml.safe_load(open("scoring/weights.yaml"))
# points_raw: a finding's points before the inferred x0.5 (same rules as scoring/score.py), so the app can
# show how each score was built and the weights playground can re-score in the browser.
con.sql(f"""CREATE TABLE findings AS
  WITH f AS (SELECT DISTINCT f.ip, f.port, f.transport, f.signal, f.kind, f.detail, f.certainty, s.owner_key, s.owner_type
             FROM read_parquet('{F}/findings/*.parquet', hive_partitioning=true) f JOIN services s USING (ip, port, transport)),
  sv AS (SELECT ip, port, transport, list(DISTINCT signal) AS sigs FROM f GROUP BY ALL)
  SELECT f.* EXCLUDE (owner_type),
    (({points_sql(W)})
      + CASE WHEN signal = 'E3_edge_device' AND list_has_any(sigs, ['E4_eol_software', 'E7_known_cve']) THEN {W['signals'].get('E3_edge_with_version_bonus', 0)} ELSE 0 END)
    * CASE WHEN signal = 'E2_data_exposure' AND owner_type = 'host' THEN 0 ELSE 1 END
    * CASE WHEN signal = 'E8_ot_iot' AND owner_type <> 'business' THEN 0 ELSE 1 END
    * CASE WHEN signal IN ('V1_value_at_risk', 'M1_maturity') THEN 0 ELSE 1 END AS points_raw,
    points_raw * CASE WHEN certainty = 'inferred' THEN {W['inferred_multiplier']} ELSE 1 END AS points
  FROM f JOIN sv USING (ip, port, transport)""")
# keep only services that carry findings (the evidence); total service counts live in the companies table
con.sql("CREATE TABLE ev AS SELECT s.* FROM services s WHERE EXISTS (SELECT 1 FROM findings f WHERE f.ip = s.ip AND f.port = s.port AND f.transport = s.transport)")
con.sql("DROP TABLE services"); con.sql("ALTER TABLE ev RENAME TO services")
# blind hand labels (hot / warm / cold) so the playground can show how a weight change moves the evaluation
if os.path.exists("eval/labels_companies.csv"):
    with open(f"{a.out}/labels.csv", "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(["company", "label"])
        for r in csv.DictReader(open("eval/labels_companies.csv")):
            if r["priority_label"].strip():
                w.writerow([r["company"], r["priority_label"].strip().lower()])
for t in ("companies", "services", "findings"):
    con.sql(f"COPY {t} TO '{a.out}/{t}.parquet' (FORMAT parquet, COMPRESSION zstd)")
    n = con.sql(f"SELECT count(*) FROM {t}").fetchall()[0][0]
    print(f"{t:<10} {n:>8,} rows  {os.path.getsize(f'{a.out}/{t}.parquet') / 1e6:6.1f} MB")
