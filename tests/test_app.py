"""App security and pages: token on every route, cookie login, rate limiting, evidence on account pages."""
import os, sys, importlib
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TOKEN = "test-token-0123456789abcdef"
pytestmark = pytest.mark.skipif(not os.path.exists(os.path.join(ROOT, "app", "data", "companies.parquet")),
                                reason="app/data not exported (python scripts/export_app_data.py)")

@pytest.fixture(scope="module")
def client():
    os.environ["APP_ACCESS_TOKEN"] = TOKEN
    from fastapi.testclient import TestClient
    import app.main as m
    importlib.reload(m)
    return TestClient(m.app), m

def test_everything_needs_the_token(client):
    c, _ = client
    assert c.get("/", follow_redirects=False).status_code == 303
    assert c.get("/api/companies").status_code == 401
    assert c.get("/export.csv").status_code == 401
    assert c.get("/api/companies", headers={"Authorization": "Bearer wrong-token-xxxxxxxx"}).status_code == 401
    assert c.get("/healthz").status_code == 200

def test_bearer_and_cookie(client):
    c, _ = client
    r = c.get("/api/companies?limit=3", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200 and len(r.json()["companies"]) == 3
    first = r.json()["companies"][0]
    assert first["reasons"][0]["evidence"]          # every reason carries ip:port evidence
    c2 = c.__class__(c.app)
    r = c2.post("/login", data={"token": TOKEN}, follow_redirects=False)
    assert r.status_code == 303 and "fsi_session" in r.headers.get("set-cookie", "")
    assert c2.get("/").status_code == 200
    page = c2.get(f"/company/{first['company']}")
    assert page.status_code == 200 and "Evidence" in page.text
    assert c2.get("/export.csv").text.startswith("rank,company")

def test_filters_and_sql_safety(client):
    c, _ = client
    h = {"Authorization": f"Bearer {TOKEN}"}
    assert c.get("/api/companies?state=NSW", headers=h).status_code == 200
    r = c.get("/api/companies?q=' OR 1=1 --", headers=h)     # parameterised: no error, no injection
    assert r.status_code == 200 and r.json()["total"] == 0

def test_login_rate_limit(client):
    c, m = client
    m.HITS.clear()
    codes = [c.post("/login", data={"token": "nope"}, follow_redirects=False).status_code for _ in range(12)]
    assert codes[:10] == [303] * 10 and codes[-1] == 429



def test_sales_workflow(client):
    """Tiers, rep filters, call brief and shortlist export."""
    c, m = client
    h = {"Authorization": f"Bearer {TOKEN}"}
    t1 = c.get("/api/companies?tier=1&limit=500", headers=h).json()
    assert t1["total"] >= 15 and all(r["tier"] == 1 for r in t1["companies"])
    obs = c.get("/api/companies?observed=1&size=1&sort=exposed", headers=h)
    assert obs.status_code == 200 and all(r["services"] == 1 for r in obs.json()["companies"])
    top = [r["company"] for r in t1["companies"][:3]]
    page = c.get(f"/company/{top[0]}", headers=h).text
    assert "Call brief" in page and "Suggested opener" in page
    csv_text = c.get("/export.csv?keys=" + ",".join(top), headers=h).text.splitlines()
    assert len(csv_text) == 4 and csv_text[0].endswith("opener")
    assert c.get("/export.csv?keys=", headers=h).text.count("\n") == 1      # empty shortlist exports only the header
    assert c.get("/shortlist", headers=h).status_code == 200
