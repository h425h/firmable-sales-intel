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
def filters(market="au", state="", industry="", signal="", confidence="", q="", show_providers=False,
            show_foreign=False, show_nonbusiness=False):
    where, params = [], []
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
    if signal:
        where.append("owner_key IN (SELECT owner_key FROM findings WHERE signal = ?)"); params.append(signal)
    if q:
        where.append("(owner_key ILIKE ? OR coalesce(city, '') ILIKE ?)"); params += [f"%{q}%", f"%{q}%"]
    return (" WHERE " + " AND ".join(where)) if where else "", params


def list_companies(args: dict, page: int = 1, limit: int = PAGE):
    w, p = filters(**args)
    total = con.execute(f"SELECT count(*) FROM companies{w}", p).fetchall()[0][0]
    rows = con.execute(f"""SELECT owner_key, priority, confidence, coalesce(industry, 'unknown') AS industry, region, city,
                                  services, exposed_services, owner_type, llm_provider, foreign_org, reasons
                           FROM companies{w} ORDER BY priority DESC, owner_key LIMIT ? OFFSET ?""",
                       p + [limit, (page - 1) * limit]).fetchall()
    cols = ["company", "priority", "confidence", "industry", "state", "city", "services", "exposed_services",
            "owner_type", "llm_provider", "foreign_org", "reasons"]
    return total, [dict(zip(cols, r)) for r in rows]


def get_company(key: str):
    r = con.execute("SELECT * FROM companies WHERE owner_key = ?", [key]).fetchall()
    if not r:
        return None
    cols = [d[0] for d in con.execute("SELECT * FROM companies LIMIT 0").description]
    c = dict(zip(cols, r[0]))
    svc = con.execute("""SELECT s.ip, s.port, s.transport, s.product, s.version, s.title, s.cert_cn, s.hostname, s.module,
                                s.org, s.city, s.owner_method,
                                list({'signal': f.signal, 'detail': f.detail, 'certainty': f.certainty} ORDER BY f.signal) AS findings
                         FROM services s JOIN findings f USING (ip, port, transport)
                         WHERE s.owner_key = ? GROUP BY ALL ORDER BY s.ip, s.port""", [key]).fetchall()
    scols = ["ip", "port", "transport", "product", "version", "title", "cert_cn", "hostname", "module", "org", "city",
             "owner_method", "findings"]
    c["evidence"] = [dict(zip(scols, s)) for s in svc]
    return c


def args_from(request: Request) -> dict:
    g = request.query_params
    return dict(market=g.get("market", "au"), state=g.get("state", ""), industry=g.get("industry", ""),
                signal=g.get("signal", ""), confidence=g.get("confidence", ""), q=g.get("q", "")[:80],
                show_providers=g.get("show_providers") == "1", show_foreign=g.get("show_foreign") == "1",
                show_nonbusiness=g.get("show_nonbusiness") == "1")


# ---------------------------------------------------------------- pages
@app.get("/", response_class=HTMLResponse)
def index(request: Request, page: int = 1):
    args = args_from(request)
    total, rows = list_companies(args, max(1, page))
    qs = urlencode({k: (("1" if v else "") if isinstance(v, bool) else v) for k, v in args.items() if v})
    return templates.TemplateResponse(request, "list.html", {
        "rows": rows, "total": total, "page": max(1, page), "pages": max(1, -(-total // PAGE)), "args": args, "qs": qs,
        "states": STATES, "industries": INDUSTRIES, "signals": SIGNALS, "scan_date": SCAN_DATE, "offset": (max(1, page) - 1) * PAGE})


@app.get("/company/{key}", response_class=HTMLResponse)
def company(request: Request, key: str):
    c = get_company(key)
    if not c:
        raise HTTPException(404, "Unknown company")
    return templates.TemplateResponse(request, "company.html", {"c": c, "signals": SIGNALS, "scan_date": SCAN_DATE})


@app.get("/method", response_class=HTMLResponse)
def method(request: Request):
    return templates.TemplateResponse(request, "method.html", {"scan_date": SCAN_DATE})


@app.get("/export.csv")
def export(request: Request):
    total, rows = list_companies(args_from(request), 1, limit=5000)
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["rank", "company", "priority", "confidence", "industry", "state", "city", "reason_1", "evidence_1", "reason_2", "reason_3"])
    for i, r in enumerate(rows, 1):
        rs = r["reasons"] or []
        w.writerow([i, r["company"], r["priority"], r["confidence"], r["industry"], r["state"], r["city"],
                    rs[0]["detail"] if rs else "", rs[0]["evidence"] if rs else "",
                    rs[1]["detail"] if len(rs) > 1 else "", rs[2]["detail"] if len(rs) > 2 else ""])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=accounts.csv"})


# ---------------------------------------------------------------- JSON API
@app.get("/api/companies")
def api_companies(request: Request, page: int = 1, limit: int = PAGE):
    total, rows = list_companies(args_from(request), max(1, page), min(max(1, limit), 500))
    return {"scan_date": SCAN_DATE, "total": total, "page": page, "companies": rows}


@app.get("/api/companies/{key}")
def api_company(key: str):
    c = get_company(key)
    if not c:
        raise HTTPException(404, "Unknown company")
    return c
