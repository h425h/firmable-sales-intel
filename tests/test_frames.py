"""Frame indexing and line stitching on a small multi-frame file split mid-line."""
import json
import os
import subprocess
import sys

import zstandard

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pipeline.frames import index_frames  # noqa: E402


def _make_file(tmp_path, n=3000):
    lines = [json.dumps({"i": i, "location": {"country_code": "AU" if i % 7 == 0 else "US"},
                         "pad": "x" * (i % 500)}) for i in range(n)]
    raw = ("\n".join(lines) + "\n").encode()
    cuts = [0, len(raw) // 3 + 11, 2 * len(raw) // 3 + 5, len(raw)]  # deliberately mid-line
    path = tmp_path / "multi.jsonl.zst"
    cctx = zstandard.ZstdCompressor(write_checksum=True)
    with open(path, "wb") as f:
        for a, b in zip(cuts, cuts[1:]):
            f.write(cctx.compress(raw[a:b]))
    return str(path), n, sum(1 for i in range(n) if i % 7 == 0)


def test_index_finds_all_frames(tmp_path):
    path, _, _ = _make_file(tmp_path)
    frames = index_frames(path, cache=False)
    assert len(frames) == 3
    assert frames[0].offset == 0
    assert frames[-1].offset + frames[-1].size == os.path.getsize(path)


def test_extract_country_counts_every_line_once(tmp_path):
    path, n, n_au = _make_file(tmp_path)
    out = tmp_path / "au.jsonl"
    res = subprocess.run([sys.executable, os.path.join(ROOT, "scripts/extract_country.py"), path,
                          "--country", "AU", "--out", str(out), "--processes", "2"],
                         capture_output=True, text=True, check=True)
    assert f"{n:,} records scanned, {n_au:,} matched" in res.stdout
    got = [json.loads(l) for l in open(out)]
    assert len(got) == n_au
    assert sorted(d["i"] for d in got) == [i for i in range(n) if i % 7 == 0]
