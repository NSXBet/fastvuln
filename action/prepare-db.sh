#!/bin/sh
# Environment:
#   CACHE_DIR     the database directory
#   RESTORED      "true" for an exact cache hit
#   GITHUB_ENV    the later steps use the same directory
#   GITHUB_OUTPUT synced=true when the database is current
set -eu

dir=${CACHE_DIR:?}
if [ "${RESTORED:-}" != true ]; then
  # The cache service can return a prefix match even without restore-keys.
  rm -rf "$dir"
elif ! unusual=$(find "$dir" ! -type f ! -type d -print) || [ -n "$unusual" ]; then
  printf '::warning title=fastvuln::discarding database cache with non-regular entries\n'
  rm -rf "$dir"
fi
mkdir -p "$dir"
FASTVULN_CACHE_DIR=$dir
export FASTVULN_CACHE_DIR

# A restored state can claim that the origin's pointer is unchanged. Require
# the origin manifest and rehash any reused files against it instead.
if ! fastvuln sync --revalidate --trigger ci; then
  printf '::error title=fastvuln::database sync failed; no verdict was produced\n'
  printf 'synced=false\n' >>"${GITHUB_OUTPUT:?}"
  exit 1
fi
printf 'FASTVULN_CACHE_DIR=%s\n' "$dir" >>"${GITHUB_ENV:?}"
printf 'synced=true\n' >>"${GITHUB_OUTPUT:?}"
