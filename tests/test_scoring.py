"""Scoring arithmetic on hand-built Parquet: the worked example from notes/SCORING.md."""
import os, sys
import duckdb, pyarrow as pa, pyarrow.parquet as pq, yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pipeline.run import SERVICE_SCHEMA, FINDING_SCHEMA  # noqa: E402
from scoring.score import score  # noqa: E402

def svc(ip, port, web, owner="acme.com.au"):
    return dict(ip=ip, port=port, transport="tcp", ts="2026-11-27T00:00:00", country="AU", region="NSW", city="Sydney",
                org="Telstra", isp="Telstra", asn="AS1", module="https", product=None, version=None, title="x" if web else None,
                cert_cn=None, cert_o=None, hostname=None, tags=[], is_web=web, noise_reason=None, foreign_org=False,
                owner_key=owner, owner_method="cert_name", owner_type="business", confidence="high")

def fnd(ip, port, signal, kind="", certainty="observed"):
    return dict(ip=ip, port=port, transport="tcp", signal=signal, kind=kind, detail=f"{signal} {kind}", certainty=certainty)

def test_worked_example(tmp_path):
    base = tmp_path / "scan_date=2026-11-27"
    (base / "services").mkdir(parents=True); (base / "findings").mkdir()
    services = [svc("1.1.1.1", 443, True), svc("1.1.1.2", 3389, False), svc("1.1.1.3", 443, True)]
    findings = [fnd("1.1.1.1", 443, "E4_eol_software", "exchange"),                 # 30
                fnd("1.1.1.1", 443, "E7_known_cve", certainty="inferred"),          # 30 x 0.5 = 15
                fnd("1.1.1.1", 443, "V1_value_at_risk"),                            # multiplier only
                fnd("1.1.1.2", 3389, "E1_remote_access", "RDP"),                    # 25
                fnd("1.1.1.3", 443, "E5_weak_crypto")]                              # 10
    pq.write_table(pa.Table.from_pylist(services, schema=SERVICE_SCHEMA), base / "services" / "part-000.parquet")
    pq.write_table(pa.Table.from_pylist(findings, schema=FINDING_SCHEMA), base / "findings" / "part-000.parquet")
    W = yaml.safe_load(open(os.path.join(ROOT, "scoring", "weights.yaml")))
    rows = score(str(tmp_path), W).fetchall()
    cols = score(str(tmp_path), W).columns
    r = dict(zip(cols, rows[0]))
    # exchange box 30 + 0.25*15 = 33.75; exposure = 33.75 + 0.2*(25 + 10) = 40.75; x1.25 (V1 + E4) = 50.94
    assert r["exposure"] == 40.75
    assert r["value_multiplier"] == 1.25
    assert r["maturity_multiplier"] == 1.0          # fewer than 3 web services: no maturity penalty
    assert round(r["priority"], 2) == 50.94
    assert r["reasons"][0]["detail"].startswith("E4_eol_software")
    assert r["reasons"][0]["evidence"] == "1.1.1.1:443"
