#!/bin/sh
# public-check: fails when the tracked tree holds something that must not be
# published. CI runs it on every push and pull request; AGENTS.md says why.
#
#   scripts/public-check.sh
set -eu
cd "$(git rev-parse --show-toplevel)"
fail=0
report() { printf 'public-check: %s\n' "$1" >&2; printf '%s\n' "$2" | sed 's/^/  /' >&2; fail=1; }

# Text only. A small binary fixture may live under a testdata/ directory;
# build outputs and anything larger stay untracked.
binaries=$(git ls-files -z | xargs -0 file -N --mime-encoding | awk -F': ' '$2 == "binary" {print $1}' |
  while IFS= read -r f; do
    case "$f" in
      */testdata/*) [ "$(wc -c <"$f")" -le 65536 ] || echo "$f (over 64 KiB)" ;;
      *) echo "$f" ;;
    esac
  done)
[ -z "$binaries" ] || report "binary files are tracked; keep build outputs untracked, fixtures under testdata/ and at most 64 KiB" "$binaries"

# bun.lock resolves against the default npm registry, so it holds no URLs.
urls=$(grep -n 'https\{0,1\}://' bun.lock || true)
[ -z "$urls" ] || report "bun.lock names a registry; reinstall with NPM_CONFIG_REGISTRY=https://registry.npmjs.org/ BUN_CONFIG_REGISTRY=https://registry.npmjs.org/ bun install" "$urls"

# E-mail addresses: only GitHub noreply and reserved example domains
# (RFC 2606: example.*, .example, .test, .invalid, .localhost).
mails=$(git grep -n -I -E '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}' -- . ':!*.svg' ':!bun.lock' |
  grep -v -E '@users\.noreply\.github\.com|noreply@github\.com|@([A-Za-z0-9-]+\.)*(example\.(com|org|net)|[A-Za-z0-9-]+\.(example|test|invalid|localhost))\b' || true)
[ -z "$mails" ] || report "e-mail addresses in tracked files" "$mails"

# Paths from someone's machine. Placeholder homes (u, me, user, runner) and
# elided paths (/var/folders/...) are examples, not a machine.
paths=$(git grep -n -I -E '/Users/[A-Za-z]|/home/[a-z]|[A-Z]:\\Users\\|/private/tmp/|/var/folders/' -- . ':!scripts/public-check.sh' |
  grep -v -E '/home/(u|me|user|runner|linuxbrew)(/|"|$)|/Users/(u|me|user|runner)(/|"|$)|[A-Z]:\\Users\\u\\|/var/folders/\.\.\.' || true)
[ -z "$paths" ] || report "local machine paths in tracked files" "$paths"

[ "$fail" -eq 0 ] && echo "public-check: ok"
exit "$fail"
