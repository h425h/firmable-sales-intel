"""Sales intelligence app: ranked accounts, filters, account pages with evidence, and a JSON API.

Every page and API call needs the access token (APP_ACCESS_TOKEN): either `Authorization: Bearer <token>`
or a session cookie set by /login. Per-IP rate limiting protects the token and the server.

Run:  APP_ACCESS_TOKEN=... uvicorn app.main:app --port 8000
"""
from __future__ import annotations

import csv
import hmac
import io
import os
import time
from collections import defaultdict, deque
from urllib.parse import urlencode

import duckdb
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("APP_DATA_DIR", os.path.join(HERE, "data"))
TOKEN = os.environ.get("APP_ACCESS_TOKEN", "")
if len(TOKEN) < 16:
    raise RuntimeError("Set APP_ACCESS_TOKEN (at least 16 characters) before starting the app")
COOKIE = "fsi_session"
PAGE = 50

SIGNALS = {
    "E1_remote_access": "Remote access exposed", "E2_data_exposure": "Data store or files exposed",
    "E3_edge_device": "Edge device admin/VPN page", "E4_eol_software": "End-of-life software",
    "E5_weak_crypto": "Weak encryption or VPN config", "E6_cert_hygiene": "Certificate hygiene",
    "E7_known_cve": "Known high-impact CVE", "E8_ot_iot": "OT / IoT / NAS exposed", "E9_info_leak": "Information leak",
    "V1_value_at_risk": "Sensitive access (value at risk)", "M1_maturity": "Security maturity (lowers priority)",
}
INDUSTRIES = ["healthcare", "legal", "accounting_finance", "real_estate", "education", "government",
              "manufacturing_industrial", "retail_ecommerce", "hospitality_travel", "it_technology", "telecom_hosting",
              "construction_engineering", "nonprofit_community", "media_marketing", "transport_logistics",
              "energy_utilities", "other", "unknown"]

con = duckdb.connect()
for t in ("companies", "services", "findings"):
    con.sql(f"CREATE TABLE {t} AS SELECT * FROM read_parquet('{DATA}/{t}.parquet')")
VIEW = "owner_type = 'business' AND au_share >= 0.5 AND NOT foreign_org"
AU_VIEW = VIEW + " AND NOT llm_provider"
con.sql(f"""CREATE TABLE au_rank AS SELECT owner_key,
              row_number() OVER (ORDER BY priority DESC, owner_key) AS rank_au,
              row_number() OVER (PARTITION BY region ORDER BY priority DESC, owner_key) AS rank_state
            FROM companies WHERE {AU_VIEW}""")
# Priority tiers for reps, anchored to the evaluation: in my blind labels 75% of the AU top 20 were "call this
# week" and only 10% of ranks 21-300 were. Thresholds are the priorities at AU ranks 20 and 100, so a tier means
# the same thing whatever filters are applied.
_p = [r[0] for r in con.sql(f"SELECT priority FROM companies WHERE {AU_VIEW} ORDER BY priority DESC").fetchall()]
TIER1 = _p[min(19, len(_p) - 1)] if _p else 0
TIER2 = _p[min(99, len(_p) - 1)] if _p else 0
TIERS = {1: "Call this week", 2: "Next up", 3: "Monitor"}
TIER_SQL = f"CASE WHEN priority >= {TIER1} THEN 1 WHEN priority >= {TIER2} THEN 2 ELSE 3 END"
SIZES = {"1": ("1 service", "services = 1"), "2-5": ("2-5 services", "services BETWEEN 2 AND 5"),
         "6+": ("6+ services", "services >= 6")}
SORTS = {"priority": "priority DESC, owner_key", "size": "services DESC, priority DESC, owner_key",
         "exposed": "exposed_services DESC, priority DESC, owner_key", "name": "owner_key"}
SCAN_DATE = str(con.sql("SELECT max(scan_date) FROM services").fetchall()[0][0])
STATES = [r[0] for r in con.sql("SELECT DISTINCT region FROM companies WHERE au_share >= 0.5 AND region IS NOT NULL ORDER BY 1").fetchall()]

app = FastAPI(title="Firmable take-home: security sales intelligence", docs_url=None, redoc_url=None)
templates = Jinja2Templates(directory=os.path.join(HERE, "templates"))


# ---------------------------------------------------------------- security: rate limit + token
HITS: dict[str, deque] = defaultdict(deque)
LIMITS = {"default": (120, 60), "login": (10, 60)}   # requests per window (seconds)


def rate_limited(ip: str, bucket: str) -> bool:
    n, window = LIMITS[bucket]
    q, now = HITS[f"{bucket}:{ip}"], time.monotonic()
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= n:
        return True
    q.append(now)
    return False


def authorised(request: Request) -> bool:
    given = request.cookies.get(COOKIE, "")
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        given = auth[7:].strip()
    return bool(given) and hmac.compare_digest(given.encode(), TOKEN.encode())


@app.middleware("http")
async def guard(request: Request, call_next):
    # Fly-Client-IP is set by the platform edge and can't be forged by the caller; a raw X-Forwarded-For can.
    ip = request.headers.get("fly-client-ip") or (request.client.host if request.client else "?")
    path = request.url.path
    if rate_limited(ip, "login" if path == "/login" and request.method == "POST" else "default"):
        return JSONResponse({"detail": "Too many requests"}, status_code=429)
    if path in ("/login", "/healthz") or authorised(request):
        resp = await call_next(request)
        resp.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                             "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        return resp
    if path.startswith("/api/") or path.endswith(".csv"):
        return JSONResponse({"detail": "Missing or invalid token"}, status_code=401)
    return RedirectResponse("/login", status_code=303)


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: str = ""):
    return templates.TemplateResponse(request, "login.html", {"error": error})


@app.post("/login")
def login(request: Request, token: str = Form(...)):
    if not hmac.compare_digest(token.strip().encode(), TOKEN.encode()):
        return RedirectResponse("/login?error=1", status_code=303)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(COOKIE, TOKEN, httponly=True, secure=request.url.scheme == "https", samesite="lax", max_age=7 * 86400)
    return resp


@app.get("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


# ---------------------------------------------------------------- queries
def filters(market="au", state="", industry="", signal="", confidence="", q="", tier="", size="", observed=False,
            show_providers=False, show_foreign=False, show_nonbusiness=False, keys=None, sort="priority"):
    where, params = [], []
    if keys is not None:                      # a rep's shortlist: exactly these companies, no other filters
        if not keys:
            return " WHERE false", []
        return " WHERE owner_key IN (" + ",".join("?" * len(keys)) + ")", list(keys)
    if market == "au":
        where.append("au_share >= 0.5")
        if not show_foreign:
            where.append("NOT foreign_org")
    if not show_nonbusiness:
        where.append("owner_type = 'business'")
    if not show_providers:
        where.append("NOT llm_provider")
    if state:
        where.append("region = ?"); params.append(state)
    if industry:
        where.append("coalesce(industry, 'unknown') = ?"); params.append(industry)
    if confidence == "high":
        where.append("confidence = 'high'")
    elif confidence == "medium":
        where.append("confidence IN ('high', 'medium')")
    if tier in ("1", "2", "3"):
        where.append(f"{TIER_SQL} = {int(tier)}")
    if size in SIZES:
        where.append(SIZES[size][1])
    if observed:
        where.append("owner_key IN (SELECT owner_key FROM findings WHERE certainty = 'observed' AND points > 0)")
    if signal:
        where.append("owner_key IN (SELECT owner_key FROM findings WHERE signal = ?)"); params.append(signal)
    if q:
        where.append("(owner_key ILIKE ? OR coalesce(city, '') ILIKE ?)"); params += [f"%{q}%", f"%{q}%"]
    return (" WHERE " + " AND ".join(where)) if where else "", params


COLS = ["company", "priority", "tier", "confidence", "industry", "state", "city", "services", "exposed_services",
        "owner_type", "llm_provider", "foreign_org", "reasons"]


def list_companies(args: dict, page: int = 1, limit: int = PAGE):
    sort = SORTS.get(args.get("sort") or "priority", SORTS["priority"])
    w, p = filters(**args)
    total = con.execute(f"SELECT count(*) FROM companies{w}", p).fetchall()[0][0]
    rows = con.execute(f"""SELECT owner_key, priority, {TIER_SQL}, confidence, coalesce(industry, 'unknown'), region, city,
                                  services, exposed_services, owner_type, llm_provider, foreign_org, reasons
                           FROM companies{w} ORDER BY {sort} LIMIT ? OFFSET ?""", p + [limit, (page - 1) * limit]).fetchall()
    return total, [dict(zip(COLS, r)) for r in rows]


def tier_counts(args: dict) -> dict:
    a = dict(args, tier="")
    w, p = filters(**a)
    return dict(con.execute(f"SELECT {TIER_SQL} AS t, count(*) FROM companies{w} GROUP BY t", p).fetchall())


def get_company(key: str):
    r = con.execute(f"SELECT *, {TIER_SQL} AS tier FROM companies WHERE owner_key = ?", [key]).fetchall()
    if not r:
        return None
    cols = [d[0] for d in con.execute(f"SELECT *, {TIER_SQL} AS tier FROM companies LIMIT 0").description]
    c = dict(zip(cols, r[0]))
    svc = con.execute("""SELECT s.ip, s.port, s.transport, s.product, s.version, s.title, s.cert_cn, s.hostname, s.module,
                                s.org, s.city, s.owner_method,
                                list({'signal': f.signal, 'detail': f.detail, 'certainty': f.certainty, 'points': f.points}
                                     ORDER BY f.points DESC, f.signal) AS findings
                         FROM services s JOIN findings f USING (ip, port, transport)
                         WHERE s.owner_key = ? GROUP BY ALL""", [key]).fetchall()
    scols = ["ip", "port", "transport", "product", "version", "title", "cert_cn", "hostname", "module", "org", "city",
             "owner_method", "findings"]
    ev = [dict(zip(scols, s)) for s in svc]
    for e in ev:  # service score = strongest finding + 25% of the rest (scoring/weights.yaml)
        pts = sorted((float(f["points"] or 0) for f in e["findings"] if (f["points"] or 0) > 0), reverse=True)
        e["score"] = round(pts[0] + 0.25 * sum(pts[1:]), 2) if pts else 0.0
    ev.sort(key=lambda e: (-e["score"], e["ip"], e["port"]))
    c["evidence"] = ev
    rk = con.execute("SELECT rank_au, rank_state FROM au_rank WHERE owner_key = ?", [key]).fetchall()
    c["rank_au"], c["rank_state"] = rk[0] if rk else (None, None)
    c["owner_method"] = ev[0]["owner_method"] if ev else None
    return c


def _soft(d: str) -> str:
    """Make a finding read naturally mid-sentence ("we noticed ..."); acronyms and product names are left alone."""
    w = d.split(" ", 1)[0]
    lw = w.lower()
    if lw in {"supports", "leaks", "allows"}:
        return "that it " + d[0].lower() + d[1:]
    if lw in {"expired", "public", "anonymous", "self-signed", "placeholder", "open", "weak", "directory"} and w[1:].islower():
        return ("an " if lw[0] in "aeiou" else "a ") + d[0].lower() + d[1:]
    return d


def brief(c: dict) -> dict:
    """A call brief from the observed evidence only (no LLM): one-line summary, talking points, an opener."""
    rs = c.get("reasons") or []
    obs = [r for r in rs if r["certainty"] == "observed"] or rs
    who = " · ".join(x for x in [(c.get("industry") or "unknown").replace("_", " ") if c.get("industry") not in (None, "unknown") else "",
                                 ", ".join(x for x in [c.get("city"), c.get("region")] if x)] if x)
    summary = (f"{obs[0]['detail']}" + (f", plus {len(rs) - 1} more issue{'s' if len(rs) > 2 else ''}" if len(rs) > 1 else "")
               + f" across {c['exposed_services']} exposed service{'s' if c['exposed_services'] != 1 else ''}.") if obs else ""
    opener = ""
    if obs:
        opener = (f"Hi, in a routine look at {c['owner_key']}'s internet-facing systems we noticed "
                  f"{_soft(obs[0]['detail'])} on {obs[0]['evidence']}.")
        if len(obs) > 1:
            opener += f" We also saw {_soft(obs[1]['detail'])}."
        opener += " Happy to share the full external exposure report if it's useful."
    return {"who": who, "summary": summary, "points": rs[:3], "opener": opener}


def args_from(request: Request) -> dict:
    g = request.query_params
    return dict(market=g.get("market", "au"), state=g.get("state", ""), industry=g.get("industry", ""),
                signal=g.get("signal", ""), confidence=g.get("confidence", ""), q=g.get("q", "")[:80],
                tier=g.get("tier", ""), size=g.get("size", ""), observed=g.get("observed") == "1",
                sort=g.get("sort", "priority") if g.get("sort") in SORTS else "priority",
                show_providers=g.get("show_providers") == "1", show_foreign=g.get("show_foreign") == "1",
                show_nonbusiness=g.get("show_nonbusiness") == "1")


def keys_from(request: Request) -> list[str]:
    return [k for k in request.query_params.get("keys", "").split(",") if k][:200]


def qs_of(args: dict, **drop) -> str:
    return urlencode({k: (("1" if v else "") if isinstance(v, bool) else v) for k, v in args.items()
                      if v and k not in drop and not (k == "market" and v == "au") and not (k == "sort" and v == "priority")})


# ---------------------------------------------------------------- pages
@app.get("/", response_class=HTMLResponse)
def index(request: Request, page: int = 1):
    args = args_from(request)
    total, rows = list_companies(args, max(1, page))
    return templates.TemplateResponse(request, "list.html", {
        "rows": rows, "total": total, "page": max(1, page), "pages": max(1, -(-total // PAGE)), "args": args,
        "qs": qs_of(args), "qs_notier": qs_of(args, tier=1), "tiers": TIERS, "tier_counts": tier_counts(args),
        "states": STATES, "industries": INDUSTRIES, "signals": SIGNALS, "sizes": SIZES, "scan_date": SCAN_DATE,
        "offset": (max(1, page) - 1) * PAGE})


@app.get("/company/{key}", response_class=HTMLResponse)
def company(request: Request, key: str):
    c = get_company(key)
    if not c:
        raise HTTPException(404, "Unknown company")
    n_au = con.execute("SELECT count(*) FROM au_rank").fetchall()[0][0]
    return templates.TemplateResponse(request, "company.html", {"c": c, "b": brief(c), "signals": SIGNALS, "tiers": TIERS,
                                                                "scan_date": SCAN_DATE, "n_au": n_au})


@app.get("/shortlist", response_class=HTMLResponse)
def shortlist(request: Request):
    return templates.TemplateResponse(request, "shortlist.html", {"scan_date": SCAN_DATE, "tiers": TIERS})


@app.get("/method", response_class=HTMLResponse)
def method(request: Request):
    return templates.TemplateResponse(request, "method.html", {"scan_date": SCAN_DATE, "tier1": TIER1, "tier2": TIER2})


@app.get("/export.csv")
def export(request: Request):
    keys = keys_from(request) if "keys" in request.query_params else None
    args = {"keys": keys} if keys is not None else args_from(request)
    total, rows = list_companies(args, 1, limit=5000)
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["rank", "company", "tier", "priority", "confidence", "industry", "state", "city", "reason_1", "evidence_1",
                "reason_2", "evidence_2", "reason_3", "evidence_3", "opener"])
    for i, r in enumerate(rows, 1):
        rs = (r["reasons"] or []) + [None, None, None]
        b = brief({**r, "owner_key": r["company"], "region": r["state"]})
        w.writerow([i, r["company"], TIERS[r["tier"]], r["priority"], r["confidence"], r["industry"], r["state"], r["city"]]
                   + sum(([x["detail"], x["evidence"]] if x else ["", ""] for x in rs[:3]), []) + [b["opener"]])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=accounts.csv"})


# ---------------------------------------------------------------- JSON API
@app.get("/api/companies")
def api_companies(request: Request, page: int = 1, limit: int = PAGE):
    args = {"keys": keys_from(request)} if "keys" in request.query_params else args_from(request)
    total, rows = list_companies(args, max(1, page), min(max(1, limit), 500))
    for r in rows:
        r["tier_name"] = TIERS[r["tier"]]
    return {"scan_date": SCAN_DATE, "total": total, "page": page, "companies": rows}


@app.get("/api/companies/{key}")
def api_company(key: str):
    c = get_company(key)
    if not c:
        raise HTTPException(404, "Unknown company")
    return c
