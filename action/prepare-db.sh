#!/bin/sh
# Brings the database directory up to date: after a cache restore it
# rehashes every file against the manifest, then it syncs from the origin.
#
# Environment:
#   CACHE_DIR     the database directory
#   RESTORED      "true" when the directory came back from the cache
#   GITHUB_ENV    the later steps use the same directory
#   GITHUB_OUTPUT synced=true when the database is current
set -eu

dir=${CACHE_DIR:?}
mkdir -p "$dir"
FASTVULN_CACHE_DIR=$dir
export FASTVULN_CACHE_DIR

if [ "${RESTORED:-}" = true ]; then
  # A cache is only as trustworthy as the jobs that wrote it. A mismatch is
  # corruption or a write by someone else: throw the directory away and take
  # the database from the origin.
  if ! fastvuln sync --verify; then
    printf '::warning title=fastvuln::the cached database does not match its manifest; discarding it and syncing from the origin\n'
    rm -rf "$dir"
    mkdir -p "$dir"
  fi
fi

# --min-interval 0: ask the origin even when the last sync was recent, so the
# cache cannot stand in for a current database.
if ! fastvuln sync --min-interval 0 --trigger ci; then
  printf '::error title=fastvuln::database sync failed; no verdict was produced\n'
  printf 'synced=false\n' >>"${GITHUB_OUTPUT:?}"
  exit 1
fi
printf 'FASTVULN_CACHE_DIR=%s\n' "$dir" >>"${GITHUB_ENV:?}"
printf 'synced=true\n' >>"${GITHUB_OUTPUT:?}"
