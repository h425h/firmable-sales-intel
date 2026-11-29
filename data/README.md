# data/ (not committed)

- `raw/`      the monthly scan files (`*.jsonl.zst`), e.g. `firmable_scan_2026-11-27.jsonl.zst` (14.1 GB compressed, 138 GB raw, 65 zstd frames, ~17M records)
- `sample/`   random samples for exploration (e.g. 1-in-1000)
- `features/` per-company feature Parquet written by the pipeline

Never decompress a raw file to disk: always stream it with `zstd -dc`.
