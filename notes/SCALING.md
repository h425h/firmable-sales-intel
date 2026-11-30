# Scaling to hundreds or thousands of files a month (Steps 29–30)

## Measured on one file (MacBook Air, 6 worker processes)

| Stage | Work | Time |
|---|---|---|
| Frame index | read 65 zstd frame headers (cached per file) | 63 s first time, then 0 |
| Pass A | parse every record; collect org → certificate/hostname domains; find provider orgs | 348 s (395 s on a rerun) |
| Pass B | parse, noise reason, owner attribution, 11 detectors, write Parquet | 719 s |
| **Total** | 16,901,680 records → 3.8M kept → 880,991 findings | **≈ 1,067 s (~18 min)** |

Throughput ≈ 15,800 records/s ≈ 130 MB/s uncompressed (13 MB/s compressed). Output ≈ 600 MB of Parquet per 138 GB file (~0.4%).

**Baselines for comparison** (same file):

| Approach | Per file | Per 1,000 files |
|---|---|---|
| Naive shell pipeline, one text test per line | 6,242 s | 6,242,000 s ≈ **1,734 h** wall-clock |
| Full pipeline, 6 processes on one laptop | 1,067 s | 1,067,000 s ≈ **296 h** wall-clock |
| Full pipeline, in process-hours | 1,067 s × 6 ≈ 1.8 h | ≈ **1,780 process-hours** |

## What 1,000 files a month needs

- 1,780 process-hours ÷ 720 hours in a month ≈ **2.5 cores busy all month**. A single 8-core machine keeps up at roughly a third of its capacity; the 296 wall-clock hours on the laptop are ~12 days of a 30-day month.
- Hundreds to thousands of files therefore scale **linearly with cores**, not with cleverness: 10,000 files/month ≈ 25 cores, still a small worker pool.
- Storage: ~0.6 GB of Parquet per file → ~0.6 TB/month at 1,000 files; raw files stay in object storage and are read once.

## Production design

```
object storage (raw .jsonl.zst lands)  ──event──▶  queue: one message per file
      │                                                   │
      │                                     indexer: frame boundaries → 65 frame tasks
      ▼                                                   │
worker pool (containers / batch jobs), one task = (file, frame)
      pass A tasks → org→domain sets → reduce → provider list (per month)
      pass B tasks → services + findings Parquet parts (atomic writes)
      │
      ▼
Parquet lake partitioned by scan_date  ──▶  DuckDB scoring (company table, reasons)  ──▶  app
manifest table: file, size, frames done, record counts, timings
```

- **Unit of work = one frame** (~260,000 records, ~1–2 min of one core). Small enough to retry cheaply; 65,000 tasks a month at 1,000 files.
- **Idempotent and restartable:** a part is written to `.tmp` and renamed only when complete; the manifest marks a file done; reruns skip finished frames (already exercised: a crash on one frame left the other 64 intact and the rerun redid only that one).
- **Correctness check per file:** records written must equal the frame index's line count (16,901,680 matched exactly on every run).
- **Bad records don't stop the run:** unparseable records are counted and skipped per frame.

## Where the next speed-ups are (not built)

1. **Reuse last month's provider list** so pass A becomes optional: provider orgs change slowly, so one pass per file instead of two (~−33%).
2. **Skip noise before parsing:** 65% of records carry `cdn`/`cloud`/`honeypot` tags; a byte-level check on the tags field can skip full JSON parsing for most of them.
3. **Parse only the fields used** (e.g. simdjson-style lazy parsing) instead of whole ~8 KB records.
4. **Hot loops in a compiled language** (Rust, or Polars/DuckDB native readers) if volume grows past a single pool.

## Change detection across months (designed, not demonstrated)

Every row carries `scan_date`. With two monthly partitions, "what changed" is a join on `(ip, port, transport)`: new services, closed services, and findings that appeared or disappeared, per company. This file is one scan, so the app does not fake a "previous" month.
