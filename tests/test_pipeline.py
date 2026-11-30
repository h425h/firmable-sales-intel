"""End-to-end: a small multi-frame file (split mid-line) through pipeline.run -> Parquet."""
import json, os, subprocess, sys
import duckdb, zstandard

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REC = lambda i, cc, tags: {"ip_str": f"10.0.{i // 250}.{i % 250}", "port": 3389 if i % 5 == 0 else 443, "transport": "tcp",
                           "timestamp": "2026-11-27T00:00:00", "location": {"country_code": cc}, "org": "Acme Pty Ltd",
                           "tags": tags, "data": "x", "rdp_encryption": {} if i % 5 == 0 else None,
                           "ssl": {"cert": {"subject": {"CN": "vpn.acme.com.au"}}}}

def test_pipeline_end_to_end(tmp_path):
    recs = [REC(i, "AU" if i % 2 else "US", ["cdn"] if i % 7 == 0 else []) for i in range(2000)]
    recs[13]["org"] = "Bad \udf7a Org Pty Ltd"     # lone surrogate: orjson rejects it, Parquet can't store it
    raw = ("\n".join(json.dumps({k: v for k, v in r.items() if v is not None}) for r in recs) + "\n").encode()
    cuts = [0, len(raw) // 3 + 7, 2 * len(raw) // 3 + 3, len(raw)]
    path = tmp_path / "scan_2026-11-27.jsonl.zst"
    c = zstandard.ZstdCompressor()
    with open(path, "wb") as f:
        for a, b in zip(cuts, cuts[1:]): f.write(c.compress(raw[a:b]))
    out = tmp_path / "features"
    subprocess.run([sys.executable, "-m", "pipeline.run", str(path), "--out", str(out), "--processes", "2"],
                   cwd=ROOT, check=True, capture_output=True)
    base = out / "scan_date=2026-11-27"
    con = duckdb.connect()
    n = con.sql(f"select count(*) from read_parquet('{base}/services/*.parquet')").fetchall()[0][0]
    assert n == 2000                                   # every line once, including those split across frames
    noise = con.sql(f"select count(*) from read_parquet('{base}/services/*.parquet') where noise_reason = 'cdn_tag'").fetchall()[0][0]
    assert noise == len([i for i in range(2000) if i % 7 == 0])
    owner = con.sql(f"select distinct owner_key from read_parquet('{base}/services/*.parquet') where noise_reason is null").fetchall()
    assert owner == [("acme.com.au",)]
    rdp = con.sql(f"select count(*) from read_parquet('{base}/findings/*.parquet') where signal='E1_remote_access'").fetchall()[0][0]
    assert rdp == len([i for i in range(2000) if i % 5 == 0 and i % 7 != 0])
    assert json.load(open(out / "manifest.json"))["scan_2026-11-27.jsonl.zst"]["status"] == "done"
    # re-run skips the finished file
    r = subprocess.run([sys.executable, "-m", "pipeline.run", str(path), "--out", str(out)], cwd=ROOT, capture_output=True, text=True)
    assert "already processed" in r.stdout
