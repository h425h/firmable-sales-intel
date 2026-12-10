#!/usr/bin/env python3
"""Build a static GitHub Pages site from the app's Parquet data.

Run:  python scripts/build_static.py
Reads: app/data/{companies,services,findings}.parquet
Writes: docs/data/companies.json, docs/data/detail/*.json
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from collections import OrderedDict, defaultdict
from decimal import Decimal
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parent.parent
APP_DATA = ROOT / "app" / "data"
DOCS = ROOT / "docs"
CHUNK = 100


def _float(x: object) -> float | None:
    if x is None:
        return None
    return float(x)


def _reason(r: dict) -> dict:
    return {
        "detail": r["detail"],
        "signal": r["signal"],
        "certainty": r["certainty"],
        "points": _float(r["points"]) or 0,
        "evidence": r["evidence"],
    }


def build() -> None:
    con = duckdb.connect()
    for t in ("companies", "services", "findings"):
        p = APP_DATA / f"{t}.parquet"
        if not p.exists():
            sys.exit(f"Missing {p}")
        con.sql(f"CREATE TABLE {t} AS SELECT * FROM read_parquet('{p}')")

    AU_VIEW = "owner_type = 'business' AND au_share >= 0.5 AND NOT foreign_org AND NOT llm_provider"

    prio = [float(r[0]) for r in con.sql(
        f"SELECT priority FROM companies WHERE {AU_VIEW} ORDER BY priority DESC"
    ).fetchall()]
    tier1 = prio[min(19, len(prio) - 1)] if prio else 0
    tier2 = prio[min(99, len(prio) - 1)] if prio else 0

    con.sql(f"""CREATE TABLE au_rank AS SELECT owner_key,
                  row_number() OVER (ORDER BY priority DESC, owner_key) AS rank_au,
                  row_number() OVER (PARTITION BY region ORDER BY priority DESC, owner_key) AS rank_state
                FROM companies WHERE {AU_VIEW}""")
    n_au = con.sql("SELECT count(*) FROM au_rank").fetchall()[0][0]

    scan_date = str(con.sql("SELECT max(scan_date) FROM services").fetchall()[0][0])
    states = [r[0] for r in con.sql(
        "SELECT DISTINCT region FROM companies WHERE au_share >= 0.5 AND region IS NOT NULL ORDER BY 1"
    ).fetchall()]

    sig_map: dict[str, list[str]] = {}
    for row in con.sql("SELECT owner_key, list(DISTINCT signal) FROM findings GROUP BY 1").fetchall():
        sig_map[row[0]] = row[1]

    obs_set = {r[0] for r in con.sql(
        "SELECT DISTINCT owner_key FROM findings WHERE certainty = 'observed' AND points > 0"
    ).fetchall()}

    cols = [d[0] for d in con.sql("SELECT * FROM companies LIMIT 0").description]
    companies: list[dict] = []
    for i, row in enumerate(con.sql("SELECT * FROM companies ORDER BY owner_key").fetchall()):
        c = dict(zip(cols, row))
        companies.append({
            "id": i,
            "owner_key": c["owner_key"],
            "priority": round(_float(c["priority"]) or 0, 2),
            "confidence": c["confidence"],
            "industry": c["industry"],
            "region": c["region"],
            "city": c["city"],
            "services": int(c["services"] or 0),
            "exposed_services": int(c["exposed_services"] or 0),
            "owner_type": c["owner_type"],
            "llm_provider": bool(c["llm_provider"]),
            "foreign_org": bool(c["foreign_org"]),
            "au_share": round(_float(c["au_share"]) or 0, 2),
            "reasons": [_reason(r) for r in (c["reasons"] or [])],
            "signals": sig_map.get(c["owner_key"], []),
            "has_observed": c["owner_key"] in obs_set,
        })
    id_map = {c["owner_key"]: c["id"] for c in companies}

    # --- output dirs ---
    DOCS.mkdir(exist_ok=True)
    data_dir = DOCS / "data"
    data_dir.mkdir(exist_ok=True)
    detail_dir = data_dir / "detail"
    if detail_dir.exists():
        shutil.rmtree(detail_dir)
    detail_dir.mkdir()

    with open(data_dir / "companies.json", "w") as f:
        json.dump({
            "scan_date": scan_date,
            "tier1": round(tier1, 2),
            "tier2": round(tier2, 2),
            "states": states,
            "n_au": n_au,
            "companies": companies,
        }, f, separators=(",", ":"), default=float)
    sz = os.path.getsize(data_dir / "companies.json")
    print(f"companies.json: {len(companies)} companies, {sz / 1024:.0f} KB")

    # --- evidence per company (services + findings joined) ---
    evidence_rows = con.sql("""
        SELECT s.owner_key, s.ip, s.port, s.transport, s.product, s.version, s.title,
               s.cert_cn, s.hostname, s.module, s.org, s.city, s.owner_method,
               f.signal, f.detail, f.certainty, f.points
        FROM services s JOIN findings f USING (ip, port, transport)
        ORDER BY s.owner_key, s.ip, s.port, f.points DESC
    """).fetchall()

    company_evidence: dict[str, OrderedDict] = defaultdict(OrderedDict)
    for row in evidence_rows:
        key = row[0]
        svc_id = f"{row[1]}:{row[2]}:{row[3]}"
        if svc_id not in company_evidence[key]:
            company_evidence[key][svc_id] = {
                "ip": row[1], "port": int(row[2]), "transport": row[3],
                "product": row[4], "version": row[5], "title": row[6],
                "cert_cn": row[7], "hostname": row[8], "module": row[9],
                "org": row[10], "city": row[11], "owner_method": row[12],
                "findings": [],
            }
        company_evidence[key][svc_id]["findings"].append({
            "signal": row[13], "detail": row[14], "certainty": row[15],
            "points": _float(row[16]) or 0,
        })

    # --- chunked detail files ---
    detail_cols = cols + ["rank_au", "rank_state"]
    detail_rows = con.sql("""
        SELECT c.*, ar.rank_au, ar.rank_state
        FROM companies c LEFT JOIN au_rank ar USING (owner_key)
        ORDER BY c.owner_key
    """).fetchall()

    chunks: dict[int, dict] = defaultdict(dict)
    for row in detail_rows:
        c = dict(zip(detail_cols, row))
        cid = id_map.get(c["owner_key"])
        if cid is None:
            continue

        evidence = []
        for svc in company_evidence.get(c["owner_key"], {}).values():
            pts = sorted([f["points"] for f in svc["findings"] if f["points"] > 0], reverse=True)
            svc_copy = dict(svc)
            svc_copy["score"] = round(pts[0] + 0.25 * sum(pts[1:]), 2) if pts else 0.0
            evidence.append(svc_copy)
        evidence.sort(key=lambda e: (-e["score"], e["ip"], e["port"]))

        detail = {
            "owner_key": c["owner_key"],
            "priority": round(_float(c["priority"]) or 0, 2),
            "confidence": c["confidence"],
            "industry": c["industry"],
            "region": c["region"],
            "city": c["city"],
            "services": int(c["services"] or 0),
            "exposed_services": int(c["exposed_services"] or 0),
            "ips": int(c["ips"] or 0),
            "owner_type": c["owner_type"],
            "llm_provider": bool(c["llm_provider"]),
            "foreign_org": bool(c["foreign_org"]),
            "exposure": round(_float(c["exposure"]) or 0, 2),
            "value_multiplier": _float(c["value_multiplier"]) or 1,
            "maturity_multiplier": _float(c["maturity_multiplier"]) or 1,
            "industry_reason": c["industry_reason"],
            "industry_conf": _float(c["industry_conf"]),
            "role_reason": c["role_reason"],
            "llm_role": c["llm_role"],
            "llm_role_conf": _float(c["llm_role_conf"]),
            "owner_method": evidence[0]["owner_method"] if evidence else None,
            "rank_au": int(c["rank_au"]) if c["rank_au"] else None,
            "rank_state": int(c["rank_state"]) if c["rank_state"] else None,
            "n_au": n_au,
            "reasons": [_reason(r) for r in (c["reasons"] or [])],
            "evidence": evidence,
        }
        chunks[cid // CHUNK][str(cid)] = detail

    for chunk_idx, data in chunks.items():
        with open(detail_dir / f"{chunk_idx}.json", "w") as f:
            json.dump(data, f, separators=(",", ":"), default=float)

    total_detail = sum(f.stat().st_size for f in detail_dir.glob("*.json"))
    print(f"detail/: {len(chunks)} chunks, {total_detail / 1024 / 1024:.1f} MB total")
    print(f"scan_date={scan_date}  tier1={tier1:.2f}  tier2={tier2:.2f}  n_au={n_au}")


if __name__ == "__main__":
    build()
