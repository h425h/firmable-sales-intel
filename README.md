# Firmable take-home: AI sales intelligence for a cybersecurity vendor

Find, rank and target the businesses most likely to buy cybersecurity software, from raw internet-scan data.

> Work in progress. Sections below are filled in as the project develops.

## Repo layout

| Folder | What lives there |
|---|---|
| `notes/` | `DATA_NOTES.md` (my understanding of the data), plus problem framing, signals, attribution and scoring notes |
| `pipeline/` | Streaming ingestion: raw `.jsonl.zst` files to per-company features (Parquet) |
| `scoring/` | Signal definitions and the scoring model (DuckDB SQL) |
| `eval/` | Hand labels and evaluation (precision@k, ablations, LLM accuracy and cost) |
| `app/` | The hosted, token-protected app for salespeople |
| `tests/` | Tests built from hand-checked records |
| `scripts/` | Helper scripts (`check_env.sh`, sampling) |
| `data/` | Local data only, git-ignored |

## Setup

```bash
brew install zstd jq duckdb
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
./scripts/check_env.sh
```

## Approach
_TBD_

## Signals
_TBD_

## Key decisions
_TBD_

## How I measured it works
_TBD_

## Cost and scale
_TBD_

## Limitations and next steps
_TBD_
