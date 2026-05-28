#!/usr/bin/env bash
set -euo pipefail

echo "=== act smoke test: build-fst-full ==="
make act-build-fst

BUNDLE="bundle.tar.gz"
if [ ! -f "$BUNDLE" ]; then
    echo "ERROR: $BUNDLE not found after act run"
    exit 1
fi

TMPDIR_LOCAL=$(mktemp -d)
trap "rm -rf $TMPDIR_LOCAL" EXIT

tar -xzf "$BUNDLE" -C "$TMPDIR_LOCAL"

# Verify manifest
MANIFEST="$TMPDIR_LOCAL/manifest.json"
if [ ! -f "$MANIFEST" ]; then
    echo "ERROR: manifest.json missing from bundle"
    exit 1
fi

python3 - <<PYEOF
import json, sys
with open("$MANIFEST") as f:
    m = json.load(f)
assert m["format_version"] == 2, f"bad format_version: {m['format_version']}"
npm = m["shard_meta"]["npm"]
assert npm["range_count"] > 0, f"range_count is 0"
assert npm["coverage_pct"] >= 99.0, f"coverage_pct {npm['coverage_pct']} < 99.0"
print(f"manifest OK: range_count={npm['range_count']}, coverage_pct={npm['coverage_pct']:.1f}%")
PYEOF

for f in npm/fst.bin npm/ranges.bin; do
    if [ ! -s "$TMPDIR_LOCAL/$f" ]; then
        echo "ERROR: $f is missing or empty"
        exit 1
    fi
    echo "OK: $f non-empty"
done

echo "=== smoke test PASSED ==="
