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
