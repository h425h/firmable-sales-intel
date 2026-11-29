#!/usr/bin/env bash
# Step 2 check: confirms the CLI tools and Python packages the project needs are installed.
ok=1
for t in zstd jq duckdb python3; do
  if command -v "$t" >/dev/null 2>&1; then echo "OK   $t ($($t --version 2>&1 | head -1))"; else echo "MISS $t"; ok=0; fi
done
python3 - <<'PY' || ok=0
import importlib,sys
miss=[m for m in ("duckdb","zstandard","orjson","pyarrow","polars","pytest") if importlib.util.find_spec(m) is None]
print("OK   python packages" if not miss else "MISS python packages: "+", ".join(miss))
sys.exit(1 if miss else 0)
PY
[ $ok = 1 ] && echo "Environment ready." || echo "Something is missing: see above."
