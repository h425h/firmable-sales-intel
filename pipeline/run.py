#!/usr/bin/env python3
"""Step 26-28: raw scan file(s) -> Parquet features, in parallel by zstd frame.

  pass A  (per frame, parallel): org -> set of certificate/hostname domains   -> provider orgs
  pass B  (per frame, parallel): parse, noise reason, owner, signals          -> Parquet parts

Outputs under data/features/scan_date=<YYYY-MM-DD>/:
  services/part-<frame>.parquet   one row per scan record (duplicates kept; dedup happens in DuckDB)
  findings/part-<frame>.parquet   one row per finding, keyed by ip/port/transport
  providers.json                  provider orgs found in pass A
A manifest (data/features/manifest.json) records finished files; parts that already exist are
skipped, so an interrupted run resumes where it stopped.

Usage:
  python -m pipeline.run data/raw/firmable_scan_2026-11-27.jsonl.zst --processes 6
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import orjson  # noqa: E402
import pyarrow as pa  # noqa: E402
import pyarrow.parquet as pq  # noqa: E402

from pipeline.frames import index_frames, iter_frame_lines, run_parallel  # noqa: E402
from pipeline.filters import noise_reason  # noqa: E402
from pipeline import attribution as A  # noqa: E402
from pipeline.signals import detect  # noqa: E402

BATCH = 50_000


def _clean(o):
    """Replace lone UTF-16 surrogates (invalid in UTF-8, so Parquet can't store them) with U+FFFD."""
    if isinstance(o, str):
        return o.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    if isinstance(o, list):
        return [_clean(x) for x in o]
    if isinstance(o, dict):
        return {k: _clean(v) for k, v in o.items()}
    return o


def parse(line: bytes):
    try:
        return orjson.loads(line)
    except orjson.JSONDecodeError:
        # a few records carry lone surrogates ("\udf7a") that orjson rejects; the stdlib parser accepts
        # them but they can't be written to Parquet, so clean the whole record (rare: ~1 in 10,000)
        try:
            return _clean(json.loads(line))
        except ValueError:
            return None


def _lines(path, frame, stitched):
    head, lines, tail = iter_frame_lines(path, frame)
    yield from lines
    for extra in stitched:
        yield extra


# ---------------------------------------------------------------- pass A
class ProviderPass:
    def __call__(self, path, frame):
        owners = defaultdict(set)
        head, lines, tail = iter_frame_lines(path, frame)
        n = 0
        for ln in lines:
            n += 1
            d = parse(ln)
            if not d:
                continue
            org = d.get("org")
            if not org or A.GOV.search(org) or A.EDU.search(org) or A.ENTERPRISE.search(org):
                continue
            tokens = {t for t in re.findall(r"[a-z]{4,}", org.lower())
                      if t not in ("services", "group", "holdings", "australia", "limited", "technologies", "technology", "solutions")}
            cn = (((d.get("ssl") or {}).get("cert") or {}).get("subject") or {}).get("CN")
            for name in [cn] + list(d.get("hostnames") or []):
                rd = A.registered_domain(name)
                if rd and not A.PROVIDER_DOMAINS.search(rd) and not any(t in rd for t in tokens):
                    owners[org].add(rd)
        return frame.index, {o: sorted(s) for o, s in owners.items()}, n, head, tail[0]


# ---------------------------------------------------------------- pass B
SERVICE_SCHEMA = pa.schema([
    ("ip", pa.string()), ("port", pa.int32()), ("transport", pa.string()), ("ts", pa.string()),
    ("country", pa.string()), ("region", pa.string()), ("city", pa.string()),
    ("org", pa.string()), ("isp", pa.string()), ("asn", pa.string()),
    ("module", pa.string()), ("product", pa.string()), ("version", pa.string()),
    ("title", pa.string()), ("cert_cn", pa.string()), ("cert_o", pa.string()), ("hostname", pa.string()),
    ("tags", pa.list_(pa.string())), ("is_web", pa.bool_()),
    ("noise_reason", pa.string()), ("foreign_org", pa.bool_()),
    ("owner_key", pa.string()), ("owner_method", pa.string()), ("owner_type", pa.string()), ("confidence", pa.string()),
])
FINDING_SCHEMA = pa.schema([
    ("ip", pa.string()), ("port", pa.int32()), ("transport", pa.string()),
    ("signal", pa.string()), ("kind", pa.string()), ("detail", pa.string()), ("certainty", pa.string()),
])


class FeaturePass:
    def __init__(self, out_dir: str, providers: frozenset, stitched: dict):
        self.out_dir, self.providers, self.stitched = out_dir, providers, stitched

    def build(self, d: dict):
        """One record -> (service row, list of finding rows). Built fully before anything is appended,
        so a failure can never leave the columns misaligned."""
        ip = d.get("ip_str") or d.get("ipv6")
        port, tr = d.get("port"), d.get("transport")
        loc = d.get("location") or {}
        h = d.get("http") or {}
        cert = ((d.get("ssl") or {}).get("cert") or {}).get("subject") or {}
        reason = noise_reason(d)
        if reason:
            o, findings = A.Owner(None, "none", "noise", "none"), []
        else:
            o, findings = A.attribute(d, self.providers), detect(d)
        title = h.get("title")
        row = dict(ip=ip, port=port, transport=tr, ts=d.get("timestamp"), country=loc.get("country_code"),
                   region=loc.get("region_code"), city=loc.get("city"), org=d.get("org"), isp=d.get("isp"),
                   asn=d.get("asn"), module=(d.get("_shodan") or {}).get("module"), product=d.get("product"),
                   version=d.get("version"), title=title[:200] if title else None,
                   cert_cn=cert.get("CN"), cert_o=cert.get("O"), hostname=(d.get("hostnames") or [None])[0],
                   tags=d.get("tags") or [], is_web=bool(h), noise_reason=reason,
                   foreign_org=A.is_foreign_org(d.get("org")), owner_key=o.key,
                   owner_method=o.method, owner_type=o.owner_type, confidence=o.confidence)
        frows = [dict(ip=ip, port=port, transport=tr, signal=f.signal, kind=f.kind, detail=f.detail,
                      certainty=f.certainty) for f in findings]
        return row, frows

    def __call__(self, path, frame):
        sp = os.path.join(self.out_dir, "services", f"part-{frame.index:03d}.parquet")
        fp = os.path.join(self.out_dir, "findings", f"part-{frame.index:03d}.parquet")
        if os.path.exists(sp) and os.path.exists(fp):
            return frame.index, -1, -1, "skipped"
        svc, fnd = defaultdict(list), defaultdict(list)
        sw = pq.ParquetWriter(sp + ".tmp", SERVICE_SCHEMA, compression="zstd")
        fw = pq.ParquetWriter(fp + ".tmp", FINDING_SCHEMA, compression="zstd")
        n = nf = errors = 0

        def flush():
            if svc["ip"]:
                sw.write_table(pa.table(svc, schema=SERVICE_SCHEMA)); svc.clear()
            if fnd["ip"]:
                fw.write_table(pa.table(fnd, schema=FINDING_SCHEMA)); fnd.clear()

        for ln in _lines(path, frame, self.stitched.get(frame.index, [])):
            d = parse(ln)
            if not d:
                errors += 1
                continue
            try:
                row, frows = self.build(d)
            except Exception:   # one malformed record must not kill a frame of ~260,000
                errors += 1
                continue
            n += 1
            for k, v in row.items():
                svc[k].append(v)
            for fr in frows:
                for k, v in fr.items():
                    fnd[k].append(v)
            nf += len(frows)
            if len(svc["ip"]) >= BATCH:
                flush()
        flush(); sw.close(); fw.close()
        os.replace(sp + ".tmp", sp); os.replace(fp + ".tmp", fp)   # atomic: a part exists only when complete
        return frame.index, n, nf, f"done, {errors} skipped" if errors else "done"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--out", default="data/features")
    ap.add_argument("--processes", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--frames", type=int, default=0, help="only the first N frames (testing)")
    a = ap.parse_args()
    manifest_path = os.path.join(a.out, "manifest.json")
    manifest = json.load(open(manifest_path)) if os.path.exists(manifest_path) else {}

    for path in a.paths:
        st = os.stat(path)
        key = os.path.basename(path)
        if manifest.get(key, {}).get("size") == st.st_size and manifest[key].get("status") == "done" and not a.frames:
            print(f"{key}: already processed, skipping"); continue
        m = re.search(r"(\d{4}-\d{2}-\d{2})", key)
        scan_date = m.group(1) if m else time.strftime("%Y-%m-%d")
        out_dir = os.path.join(a.out, f"scan_date={scan_date}")
        os.makedirs(os.path.join(out_dir, "services"), exist_ok=True)
        os.makedirs(os.path.join(out_dir, "findings"), exist_ok=True)
        t0 = time.time()
        frames = index_frames(path)
        if a.frames:
            frames = frames[: a.frames]

        # pass A: provider orgs + frame boundary fragments (cached, so a resumed run skips it)
        import base64
        cache = os.path.join(out_dir, "pass_a.json")
        if os.path.exists(cache) and json.load(open(cache)).get("frames") == len(frames):
            c = json.load(open(cache))
            providers = frozenset(c["providers"])
            stitched = {int(i): [base64.b64decode(b)] for i, b in c["stitched"].items()}
            ta = time.time() - t0
            print(f"{key}: pass A cached, {len(providers):,} provider orgs")
        else:
            merged, heads, tails, total_a = defaultdict(set), {}, {}, 0
            for idx, owners, n, head, tail in run_parallel(path, ProviderPass(), frames, a.processes):
                total_a += n; heads[idx] = head; tails[idx] = tail
                for o, ds in owners.items():
                    merged[o].update(ds)
            providers = frozenset(o for o, ds in merged.items() if len(ds) >= 3)
            # lines split across frame boundaries: tail of frame i + head of frame i+1, handled by frame i
            stitched = {}
            for i in sorted(tails):
                joined = tails[i] + heads.get(i + 1, b"")
                if joined.strip():
                    stitched[i] = [joined]
            json.dump({"frames": len(frames), "providers": sorted(providers),
                       "stitched": {str(i): base64.b64encode(v[0]).decode() for i, v in stitched.items()}},
                      open(cache, "w"))
            ta = time.time() - t0
            print(f"{key}: pass A {ta:.0f}s, {total_a + len(stitched):,} records, {len(providers):,} provider orgs")

        # pass B: features
        t1 = time.time(); total_b = total_f = 0
        for idx, n, nf, status in run_parallel(path, FeaturePass(out_dir, providers, stitched), frames, a.processes):
            if n >= 0:
                total_b += n; total_f += nf
            print(f"  frame {idx:>2}: {status} {max(n, 0):>9,} records {max(nf, 0):>8,} findings", flush=True)
        tb = time.time() - t1
        gb = sum(fr.size for fr in frames) / 1e9
        print(f"{key}: pass B {tb:.0f}s, {total_b:,} records, {total_f:,} findings; total {ta + tb:.0f}s "
              f"({gb / (ta + tb) * 1000:.0f} MB/s compressed)")
        if not a.frames:
            # count from the parts on disk, not from this run: parts finished by an earlier run are skipped
            import glob
            rows = lambda kind: sum(pq.ParquetFile(f).metadata.num_rows
                                    for f in glob.glob(os.path.join(out_dir, kind, "part-*.parquet")))
            manifest[key] = {"size": st.st_size, "scan_date": scan_date, "status": "done",
                             "records": rows("services"), "findings": rows("findings"),
                             "seconds_this_run": round(ta + tb), "providers": len(providers)}
            json.dump(manifest, open(manifest_path, "w"), indent=2)


if __name__ == "__main__":
    main()
