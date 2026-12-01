#!/usr/bin/env python3
"""Extract every record for one country from a raw scan file, in parallel by zstd frame.

Usage:
  python scripts/extract_country.py data/raw/firmable_scan_2026-11-27.jsonl.zst --country AU \
      --out data/sample/au_records.jsonl [--processes 6] [--frames 2]

A cheap byte search on each line skips JSON parsing for the ~99% of records from other
countries. Prints records scanned, records matched and throughput.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pipeline.frames import index_frames, iter_frame_lines, run_parallel  # noqa: E402


def make_worker(needle: bytes, tmpdir: str):
    return _Worker(needle, tmpdir)


class _Worker:
    def __init__(self, needle: bytes, tmpdir: str):
        self.needle, self.tmpdir = needle, tmpdir

    def __call__(self, path, frame):
        head, lines, tail = iter_frame_lines(path, frame)
        n = m = 0
        out = os.path.join(self.tmpdir, f"part-{frame.index:03d}.jsonl")
        with open(out, "wb") as w:
            for ln in lines:
                n += 1
                if self.needle in ln:
                    m += 1
                    w.write(ln + b"\n")
        return frame.index, head, tail[0], n, m, out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--country", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--processes", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--frames", type=int, default=0, help="only the first N frames (for testing)")
    a = ap.parse_args()

    t0 = time.time()
    frames = index_frames(a.path)
    print(f"indexed {len(frames)} frames in {time.time() - t0:.1f}s")
    if a.frames:
        frames = frames[: a.frames]
    needle = f'"country_code": "{a.country}"'.encode()

    tmpdir = tempfile.mkdtemp(dir=os.path.dirname(os.path.abspath(a.out)))
    t1 = time.time()
    results = {}
    worker = make_worker(needle, tmpdir)
    for r in run_parallel(a.path, worker, frames, a.processes):
        results[r[0]] = r
        print(f"  frame {r[0]:>2}: {r[3]:>9,} records, {r[4]:>6,} matched", flush=True)

    idx = sorted(results)
    total = sum(results[i][3] for i in idx)
    matched = sum(results[i][4] for i in idx)
    with open(a.out, "wb") as out:
        for i in idx:
            with open(results[i][5], "rb") as part:
                shutil.copyfileobj(part, out)
        # stitch lines that were split across frame boundaries
        for i in idx:
            nxt = results.get(i + 1)
            if nxt is not None or i == len(frames) - 1:
                joined = results[i][2] + (nxt[1] if nxt else b"")
                if joined.strip():
                    total += 1
                    if needle in joined:
                        matched += 1
                        out.write(joined + b"\n")
    shutil.rmtree(tmpdir)

    dt = time.time() - t1
    gb = sum(fr.size for fr in frames) / 1e9
    print(f"\n{total:,} records scanned, {matched:,} matched ({100 * matched / max(total, 1):.2f}%)")
    print(f"{dt:.0f}s with {a.processes} processes: {total / dt:,.0f} records/s, {gb / dt * 1000:.0f} MB/s compressed")


if __name__ == "__main__":
    main()
