#!/usr/bin/env bash
# Manual smoke test: boot osv-proxy in the background and hit it with curl.
#
# Two modes:
#   FASTVULN_MODE=static  → use the checked-in fixtures (instant, offline)
#   FASTVULN_MODE=real    → use the real OSV bucket + real api.osv.dev (default)
#
# Other knobs:
#   PORT=18088        (default)
#   SHARDS=npm,Hex,crates.io  (real mode)
#
# Usage:
#   ./scripts/smoke.sh
#   ./scripts/smoke.sh        # default: real OSV
#   FASTVULN_MODE=static ./scripts/smoke.sh
#
# What it does:
#   1. Builds tmp/osv-proxy
#   2. Starts it on $PORT, captures logs to tmp/proxy.log
#   3. Waits for /healthz
#   4. Runs 4 representative curl queries (fast / slow / unsupported)
#   5. Prints /stats
#   6. Shuts the proxy down cleanly
#   7. Exits 0 if every assertion passed
#
# For interactive testing, run `make run` and open http://localhost:8088/docs.

set -euo pipefail

# Pick up mise-managed tools when run outside of mise's shell hook.
if ! command -v go >/dev/null 2>&1; then
  if command -v mise >/dev/null 2>&1; then
    eval "$(mise env -s bash 2>/dev/null || true)"
  fi
fi
command -v go >/dev/null 2>&1 || { echo "go not found; run 'mise install' first" >&2; exit 2; }

PORT="${PORT:-18088}"
MODE="${FASTVULN_MODE:-real}"
SHARDS="${SHARDS:-npm,Hex,crates.io}"
BASE="http://localhost:${PORT}"
LOG="tmp/proxy.log"

mkdir -p tmp
echo "==> building osv-proxy"
go build -o tmp/osv-proxy ./examples/osv-proxy

ARGS=(--addr ":${PORT}" --snapshot "tmp/smoke-snap-${MODE}.bin" --refresh 0s)
case "$MODE" in
  static)
    ARGS+=(--static --shards "npm,PyPI,Go")
    READY_DEADLINE=15
    ;;
  real)
    ARGS+=(--shards "$SHARDS")
    READY_DEADLINE=120
    ;;
  *)
    echo "unknown FASTVULN_MODE=$MODE (want static|real)" >&2
    exit 2
    ;;
esac

echo "==> starting osv-proxy (mode=$MODE, shards=$SHARDS, port=$PORT)"
echo "    logs → $LOG"
: > "$LOG"
tmp/osv-proxy "${ARGS[@]}" >> "$LOG" 2>&1 &
PROXY_PID=$!
trap 'kill $PROXY_PID 2>/dev/null || true; wait $PROXY_PID 2>/dev/null || true' EXIT

echo "==> waiting for /healthz (up to ${READY_DEADLINE}s)"
for i in $(seq 1 "$READY_DEADLINE"); do
  if curl -fs -o /dev/null "$BASE/healthz"; then
    echo "    ready after ${i}s"
    break
  fi
  sleep 1
done
if ! curl -fs -o /dev/null "$BASE/healthz"; then
  echo "FAIL: proxy never became ready"
  echo "--- last 30 log lines ---"
  tail -30 "$LOG"
  exit 1
fi

fail=0
check_path() {
  local name="$1" payload="$2" want_path="$3" want_status="$4"
  local resp_headers resp_body status path
  resp_headers=$(mktemp); resp_body=$(mktemp)
  status=$(curl -sS -o "$resp_body" -D "$resp_headers" -w "%{http_code}" \
    -X POST "$BASE/v1/query" \
    -H 'Content-Type: application/json' \
    -d "$payload" || echo "000")
  path=$(grep -i '^X-Fastvuln-Path:' "$resp_headers" | awk '{print $2}' | tr -d '\r')
  echo "  $name → status=$status X-Fastvuln-Path=$path"
  if [[ "$status" != "$want_status" || "$path" != "$want_path" ]]; then
    echo "    FAIL: want status=$want_status path=$want_path"
    echo "    body: $(head -c 200 < "$resp_body")"
    fail=1
  fi
  rm -f "$resp_headers" "$resp_body"
}

echo "==> running 4 scenarios"

if [[ "$MODE" == "static" ]]; then
  # Static fixtures: lodash and zzz-not-real are in npm; PyPI is loaded; crates.io is not.
  check_path "known-vuln (lodash, slow)"          '{"package":{"name":"lodash","ecosystem":"npm"}}'             slow 200
  check_path "likely-clean (random npm, fast)"    '{"package":{"name":"fastvuln-smoke-no-pkg-zzz","ecosystem":"npm"}}' fast 200
  check_path "likely-clean (random PyPI, fast)"   '{"package":{"name":"fastvuln-smoke-no-py-zzz","ecosystem":"PyPI"}}' fast 200
  check_path "unsupported shard (crates.io)"      '{"package":{"name":"serde","ecosystem":"crates.io"}}'        unsupported 404
else
  # Real OSV: lodash is real-vulnerable; zzz-... is a random crate that shouldn't match.
  check_path "known-vuln (npm/lodash, slow)"       '{"package":{"name":"lodash","ecosystem":"npm"}}'              slow 200
  check_path "likely-clean (random crate, fast)"   '{"package":{"name":"fastvuln-smoke-no-crate-zzz","ecosystem":"crates.io"}}' fast 200
  check_path "likely-clean (random hex, fast)"     '{"package":{"name":"fastvuln-smoke-no-hex-zzz","ecosystem":"Hex"}}' fast 200
  check_path "unsupported shard (PyPI)"            '{"package":{"name":"requests","ecosystem":"PyPI"}}'           unsupported 404
fi

echo "==> /stats"
curl -fs "$BASE/stats" | head -40

echo "==> recent logs"
tail -10 "$LOG"

if [[ "$fail" -ne 0 ]]; then
  echo "SMOKE FAILED"
  exit 1
fi
echo "SMOKE OK"
