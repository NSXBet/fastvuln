#!/bin/sh
# Environment:
#   CACHE_DIR     the database directory
#   RESTORED      "true" for an exact cache hit
#   GITHUB_ENV    the later steps use the same directory
#   GITHUB_OUTPUT synced=true when the database is current
set -eu

dir=${CACHE_DIR:?}
fail() {
  rm -rf "$dir"
  printf '::error title=fastvuln::%s; no verdict was produced\n' "$1"
  printf 'synced=false\n' >>"${GITHUB_OUTPUT:?}"
  exit 2
}

if [ "${RESTORED:-}" != true ]; then
  # The cache service can return a prefix match even without restore-keys.
  rm -rf "$dir"
elif ! unusual=$(find "$dir" ! -type f ! -type d -print) || [ -n "$unusual" ]; then
  fail "restored database cache has non-regular or unreadable entries"
fi
mkdir -p "$dir"
FASTVULN_CACHE_DIR=$dir
export FASTVULN_CACHE_DIR

if [ "${RESTORED:-}" = true ]; then
  fastvuln sync --verify || fail "restored database failed verification"
fi

# A restored state can claim that the origin's pointer is unchanged. Require
# the origin manifest and rehash any reused files against it instead.
result=$(fastvuln sync --revalidate --json --trigger ci) ||
  fail "database sync failed"
outcome=$(jq -er '.outcome' <<EOF_JSON
$result
EOF_JSON
) || fail "could not read database sync outcome"
case $outcome in
  unchanged | verified | installed) ;;
  *) fail "database sync did not confirm the origin" ;;
esac

printf 'FASTVULN_CACHE_DIR=%s\n' "$dir" >>"${GITHUB_ENV:?}"
printf 'synced=true\n' >>"${GITHUB_OUTPUT:?}"
