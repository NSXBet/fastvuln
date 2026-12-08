#!/usr/bin/env bash
set -euo pipefail
# Extract the markdown table (the contiguous run of `|`-prefixed lines starting
# at the "Representation" header) from RAMCOMPARE.md.
table=$(awk '/^\| Representation/{found=1} found && /^\|/{print} found && !/^\|/{exit}' packages/fastvuln/bench/RAMCOMPARE.md)
# Substitute the bench table block in README.md
python3 -c "
import sys, re
content = open('README.md').read()
table = sys.stdin.read()
result = re.sub(
    r'<!-- BENCH_TABLE_START -->.*?<!-- BENCH_TABLE_END -->',
    '<!-- BENCH_TABLE_START -->\n' + table + '<!-- BENCH_TABLE_END -->',
    content,
    flags=re.DOTALL
)
open('README.md', 'w').write(result)
print('embed-bench-table: updated README.md')
" <<< "$table"
