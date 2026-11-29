# CLAUDE.md: rules for coding agents in this repo

## The project
A small sales intelligence platform for a **cybersecurity software vendor**: find, rank and target the businesses most likely to buy security software. Firmable take-home task. Judged on **signals, scoring, evaluation and how it was built**, not UI or outreach emails.

Read `notes/DATA_NOTES.md` before writing any code that touches the data.

## The data
- `data/raw/*.jsonl.zst`: internet-scan banners, one JSON object per line, one record = one service on one IP + port.
- One file: 14 GB compressed, **138 GB uncompressed**, ~17M records, 65 independent zstd frames.
- Production: hundreds to thousands of these files per month.

## Hard rules
1. **Never decompress a raw file to disk.** Stream with `zstd -dc` or the `zstandard` library.
2. **Never load a whole file into memory.** Process line by line or in bounded batches.
3. **Never commit data or secrets.** No `.jsonl`, `.zst`, `.parquet`, `.duckdb`, `.env`. Check `git status` before committing.
4. **Records are machines, not companies.** Never treat `org`, `isp` or a hosting domain as the customer. Drop CDN, cloud-edge and `honeypot`-tagged records unless a step says otherwise.
5. **No signal without evidence.** A new signal needs real example records checked in `DATA_NOTES.md` before it goes into scoring.
6. **Ask before big changes.** Propose a short plan before changing the pipeline structure or the scoring model.
7. **Don't fabricate numbers.** Every figure in the README or write-up must come from a script in this repo.

## Conventions
- Python 3.11+, type hints, small pure functions; `orjson` for parsing.
- Pipeline output: partitioned **Parquet** in `data/features/`.
- Scoring: **DuckDB SQL** in `scoring/`, so weights can change and re-run in seconds.
- Every score must come with its **top 3 human-readable reasons**.
- Tests in `tests/` use small hand-checked records as fixtures. Run `pytest` before declaring work done.

## LLM usage inside the product
- Use LLMs only for narrow tasks (e.g. industry classification from title/HTML).
- Send the minimum fields needed; cache every result; log tokens and cost.
- Measure accuracy against hand labels in `eval/` and report cost per 1,000 companies.

## Workflow
- After any scoring change: run the evaluation (`eval/`) and record the result.
- Append notable decisions, agent mistakes and fixes to `notes/BUILD_LOG.md` using its template.

## Commands
```bash
./scripts/check_env.sh                                        # check tools
zstd -dc data/raw/<file>.jsonl.zst | head -n 1 | jq .          # read one record
pytest -q                                                     # tests
```
