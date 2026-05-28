#!/usr/bin/env bash
set -euo pipefail
# Extract the markdown table lines from RAMCOMPARE.md (Mode header through last data row)
table=$(awk '/^\| Mode/{found=1} found{print} /^\| raw/{exit}' bench/RAMCOMPARE.md)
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
