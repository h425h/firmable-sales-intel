#!/usr/bin/env python3
"""Step 31: score companies in DuckDB SQL from the pipeline's Parquet output.

Weights and rules come from scoring/weights.yaml (or --weights), so ablations and sensitivity runs
reuse the same SQL with different settings. Mirrors scripts/rank_preview.py (the Python reference).

  services (deduplicated by ip:port:transport, noise removed)
    -> findings with points (inferred x0.5, owner-type rules, E3 version bonus)
    -> service score  = best finding + 25% of the rest
    -> company score  = best service + 20% of the next 3, x1.25 value at risk, - maturity penalty
    -> top 3 reasons, each with its ip:port evidence

Usage:
  python -m scoring.score [--features data/features] [--out data/scores] [--weights scoring/weights.yaml]
"""
from __future__ import annotations

import argparse
import os

import duckdb
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))


def points_sql(W: dict) -> str:
    """CASE expression giving a finding's base points from the weights file."""
    parts = []
    for sig, w in W["signals"].items():
        if sig == "E3_edge_with_version_bonus":
            continue
        if isinstance(w, dict):
            inner = " ".join(f"WHEN kind = '{k}' THEN {v}" for k, v in w.items())
            parts.append(f"WHEN signal = '{sig}' THEN CASE {inner} ELSE {min(w.values())} END")
        else:
            parts.append(f"WHEN signal = '{sig}' THEN {w}")
    return "CASE " + " ".join(parts) + " ELSE 0 END"


def _llm_source(files: list[str]) -> str | None:
    """First existing CSV of LLM labels (company,label,confidence), or None."""
    for f in files:
        if os.path.exists(f):
            return f"(SELECT company AS owner_key, label, confidence::DOUBLE AS confidence FROM read_csv('{f}', header=true))"
    return None


def build_sql(W: dict, features: str) -> str:
    inf = W["inferred_multiplier"]
    frac = W["per_service"]["fraction_of_others"]
    bonus, cap = W["per_company"]["extra_service_bonus"], W["per_company"]["extra_service_cap"]
    v = W["value_at_risk"]; m = W["maturity"]
    req = ", ".join(f"'{s}'" for s in v["requires_any_of"])
    e3b = W["signals"].get("E3_edge_with_version_bonus", 0)
    L = W.get("llm", {})
    ind = _llm_source(L.get("industry", {}).get("files", [])) if L.get("industry") else None
    rol = _llm_source(L.get("role", {}).get("files", [])) if L.get("role") else None
    llm_joins = (f"LEFT JOIN {ind} ind USING (owner_key)\n" if ind else "") + (f"LEFT JOIN {rol} rol USING (owner_key)" if rol else "")
    if ind:
        I = L["industry"]; regs = ", ".join(f"'{x}'" for x in I["regulated"])
        ind_cols = (f"CASE WHEN ind.confidence >= {I['min_conf']} THEN ind.label ELSE 'unknown' END AS industry, ind.confidence AS industry_conf, "
                    f"CASE WHEN ind.confidence >= {I['min_conf']} AND ind.label IN ({regs}) THEN {I['regulated_boost']} ELSE 1.0 END::DOUBLE AS industry_multiplier,")
    else:
        ind_cols = "NULL AS industry, NULL::DOUBLE AS industry_conf, 1.0::DOUBLE AS industry_multiplier,"
    if rol:
        role_cols = (f"rol.label AS llm_role, rol.confidence AS llm_role_conf, "
                     f"coalesce(rol.label = 'provider' AND rol.confidence >= {L['role']['exclude_provider_min_conf']}, false) AS llm_provider,")
    else:
        role_cols = "NULL AS llm_role, NULL::DOUBLE AS llm_role_conf, false AS llm_provider,"
    llm_ctes = ""
    svc = f"read_parquet('{features}/scan_date=*/services/*.parquet', hive_partitioning = true)"
    fnd = f"read_parquet('{features}/scan_date=*/findings/*.parquet', hive_partitioning = true)"
    return f"""
WITH services AS (           -- one row per service: the latest scan record of each ip:port:transport
  SELECT * EXCLUDE (rn) FROM (
    SELECT *, row_number() OVER (PARTITION BY ip, port, transport ORDER BY scan_date DESC, ts DESC) AS rn
    FROM {svc} WHERE noise_reason IS NULL AND owner_key IS NOT NULL)
  WHERE rn = 1),
findings AS (
  SELECT DISTINCT f.ip, f.port, f.transport, f.signal, f.kind, f.detail, f.certainty,
         s.owner_key, s.owner_type
  FROM {fnd} f JOIN services s USING (ip, port, transport)),
svc_signals AS (
  SELECT ip, port, transport, list(DISTINCT signal) AS sigs FROM findings GROUP BY ALL),
scored AS (
  SELECT f.*,
    ( {points_sql(W)}
      + CASE WHEN signal = 'E3_edge_device' AND list_has_any(sigs, ['E4_eol_software', 'E7_known_cve']) THEN {e3b} ELSE 0 END )
    * CASE WHEN signal = 'E2_data_exposure' AND owner_type = 'host' THEN 0 ELSE 1 END
    * CASE WHEN signal = 'E8_ot_iot' AND owner_type <> 'business' THEN 0 ELSE 1 END
    * CASE WHEN certainty = 'inferred' THEN {inf} ELSE 1 END
    * CASE WHEN signal IN ('V1_value_at_risk', 'M1_maturity') THEN 0 ELSE 1 END AS points
  FROM findings f JOIN svc_signals USING (ip, port, transport)),
service_score AS (
  SELECT owner_key, ip, port, transport,
         max(points) + {frac} * (sum(points) - max(points)) AS score
  FROM scored WHERE points > 0 GROUP BY ALL),
ranked AS (
  SELECT *, row_number() OVER (PARTITION BY owner_key ORDER BY score DESC, ip, port) AS r FROM service_score),
exposure AS (
  SELECT owner_key,
         max(score) FILTER (WHERE r = 1) + {bonus} * coalesce(sum(score) FILTER (WHERE r BETWEEN 2 AND {cap + 1}), 0) AS exposure,
         count(*) AS exposed_services
  FROM ranked GROUP BY owner_key),
company_sigs AS (
  SELECT owner_key, list(DISTINCT signal) AS sigs FROM findings GROUP BY owner_key),
web AS (                      -- maturity: share of the company's web services showing M1, and how many M1 signals
  SELECT s.owner_key, count(*) AS web_services,
         count(*) FILTER (WHERE m.n > 0) AS mature_web, coalesce(max(m.n), 0) AS max_m1
  FROM services s
  LEFT JOIN (SELECT ip, port, transport, count(*) AS n FROM findings WHERE signal = 'M1_maturity' GROUP BY ALL) m
    USING (ip, port, transport)
  WHERE s.is_web GROUP BY s.owner_key),
company AS (
  SELECT owner_key,
         any_value(owner_type) AS owner_type,
         mode(country) AS country, mode(city) AS city, mode(region) AS region,
         count(*) AS services, count(DISTINCT ip) AS ips,
         bool_or(foreign_org) AS foreign_org,
         CASE max(CASE confidence WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)
              WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' ELSE 'none' END AS confidence,
         avg(CASE WHEN country = 'AU' THEN 1 ELSE 0 END) AS au_share   -- market views use the majority country
  FROM services GROUP BY owner_key),
reasons AS (
  SELECT owner_key,
         list({{'detail': detail, 'signal': signal, 'certainty': certainty, 'points': points,
                'evidence': ip || ':' || port}} ORDER BY points DESC, detail)[1:3] AS reasons
  FROM (SELECT DISTINCT ON (owner_key, detail) * FROM scored WHERE points > 0 ORDER BY owner_key, detail, points DESC)
  GROUP BY owner_key)
{llm_ctes}
SELECT c.*, e.exposed_services,
       round(e.exposure, 2)::DOUBLE AS exposure,
       CASE WHEN list_contains(cs.sigs, 'V1_value_at_risk') AND list_has_any(cs.sigs, [{req}]) THEN {v['multiplier']} ELSE 1.0 END::DOUBLE AS value_multiplier,
       CASE WHEN coalesce(w.web_services, 0) >= {m['min_web_services']}
                 AND w.mature_web::DOUBLE / w.web_services >= {m['min_share_of_web_services']}
            THEN 1 - least({m['max_penalty']}, {m['penalty_per_signal']} * w.max_m1) ELSE 1.0 END::DOUBLE AS maturity_multiplier,
       {ind_cols}
       {role_cols}
       round(e.exposure * value_multiplier * maturity_multiplier * industry_multiplier, 2)::DOUBLE AS priority,
       r.reasons
FROM exposure e
JOIN company c USING (owner_key)
LEFT JOIN company_sigs cs USING (owner_key)
LEFT JOIN web w USING (owner_key)
LEFT JOIN reasons r USING (owner_key)
{llm_joins}
"""


def score(features: str, weights: dict, con=None):
    con = con or duckdb.connect()
    return con.sql(build_sql(weights, features))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default="data/features")
    ap.add_argument("--out", default="data/scores")
    ap.add_argument("--weights", default=os.path.join(HERE, "weights.yaml"))
    ap.add_argument("--memory", default="2GB")
    a = ap.parse_args()
    W = yaml.safe_load(open(a.weights))
    os.makedirs(a.out, exist_ok=True)
    con = duckdb.connect()
    con.sql(f"SET memory_limit = '{a.memory}'")
    out = os.path.join(a.out, "companies.parquet")
    con.sql(f"COPY ({build_sql(W, a.features)}) TO '{out}' (FORMAT parquet, COMPRESSION zstd)")
    top = con.sql(f"""SELECT priority, owner_key, services, confidence, reasons[1].detail AS top_reason
                      FROM '{out}' WHERE owner_type = 'business' AND au_share >= 0.5 AND NOT foreign_org AND NOT llm_provider
                      ORDER BY priority DESC, owner_key LIMIT 15""").fetchall()
    n = con.sql(f"SELECT count(*), count(*) FILTER (WHERE owner_type='business'), count(*) FILTER (WHERE owner_type='business' AND au_share >= 0.5 AND NOT foreign_org AND NOT llm_provider) FROM '{out}'").fetchall()[0]
    print(f"wrote {out}: {n[0]:,} companies with exposure ({n[1]:,} business, {n[2]:,} in the AU default view)")
    for p, k, s, c, r in top:
        print(f"  {p:6.2f}  {k:<34} {s:>4} svc  {c:<6}  {r}")


if __name__ == "__main__":
    main()
