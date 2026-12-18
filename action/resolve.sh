#!/bin/sh
# Validate inputs before any other step consumes them.
set -eu
MIN_CLI_VERSION=v0.1.1

fail() {
  printf '::error title=fastvuln::%s\n' "$*"
  exit 1
}

cr=$(printf '\r')
lf='
'
single_line() {
  case $2 in
    *"$cr"* | *"$lf"*) fail "$1 must not contain CR or LF" ;;
  esac
}
single_line version "${INPUT_VERSION:-}"
single_line release-origin "${INPUT_RELEASE_ORIGIN:-}"
single_line path "${INPUT_PATH:-}"
single_line lockfiles "${INPUT_LOCKFILES:-}"
single_line scan "${INPUT_SCAN:-}"
single_line strict "${INPUT_STRICT:-}"
single_line max-age "${INPUT_MAX_AGE:-}"
single_line shims "${INPUT_SHIMS:-}"
single_line fatal-severity "${INPUT_FATAL_SEVERITY:-}"
single_line cache "${INPUT_CACHE:-}"
case ${INPUT_EXCEPTIONS-off} in
  off | base) ;;
  *) fail "exceptions must be off or base" ;;
esac

boolean() {
  case $2 in
    true | false) ;;
    *) fail "$1 must be true or false" ;;
  esac
}
boolean scan "${INPUT_SCAN-true}"
boolean strict "${INPUT_STRICT-true}"
boolean shims "${INPUT_SHIMS-false}"
boolean cache "${INPUT_CACHE-true}"

# github.action_ref does not distinguish branches from tags.
version=${INPUT_VERSION:-}
[ -n "$version" ] || fail "set the version input (for example version: v1.2.3)"
case $version in v*) ;; *) version=v$version ;; esac
if ! printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'; then
  fail "version must name a release tag such as v1.2.3"
fi

if [ "${INPUT_SCAN-true}" = true ] || [ "${INPUT_SHIMS-false}" = true ]; then
  release=${version%%+*}
  prerelease=0
  case $release in *-*) prerelease=1 ;; esac
  core=${release%%-*}
  if ! awk -v ver="${core#v}" -v min="${MIN_CLI_VERSION#v}" -v pre="$prerelease" 'BEGIN {
    split(ver, a, "."); split(min, b, ".");
    for (i = 1; i <= 3; i++) {
      if (a[i]+0 < b[i]+0) exit 1;
      if (a[i]+0 > b[i]+0) exit 0;
    }
    exit pre;
  }'; then
    fail "this action requires fastvuln $MIN_CLI_VERSION or newer to scan or install shims"
  fi
fi

if [ "${INPUT_SCAN-true}" = false ]; then
  if [ "${INPUT_SHIMS-false}" = true ]; then
    detail='Setup mode: database sync and shims are enabled.'
  else
    detail='Setup mode: database sync and shims are skipped.'
  fi
  printf '## fastvuln: setup only\n\nNo verdict was produced (scan: false).\n%s\n' "$detail" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
fi

printf 'version=%s\n' "$version" >>"${GITHUB_OUTPUT:?}"
printf 'day=%s\n' "$(date -u +%Y-%m-%d)" >>"${GITHUB_OUTPUT:?}"

# Git refs are case-sensitive, unlike Actions expression comparisons.
[ "${INPUT_CACHE-true}" = true ] || exit 0
if [ "${INPUT_SCAN-true}" = false ] && [ "${INPUT_SHIMS-false}" = false ]; then
  exit 0
fi
if [ -n "${GITHUB_BASE_REF:-}" ] && [ "$GITHUB_BASE_REF" != "${DEFAULT_BRANCH:-}" ]; then
  exit 0
fi

# Only fixed or hashed fields go into the cache key. NUL separates fields
# unambiguously even when a workflow name or origin contains whitespace.
cache_fields() {
  printf '%s\000%s\000%s' "${GITHUB_WORKFLOW:-}" "$version" "${FASTVULN_OCI_REPO:-}"
}
if command -v sha256sum >/dev/null 2>&1; then
  scope=$(cache_fields | sha256sum)
else
  scope=$(cache_fields | shasum -a 256)
fi
printf 'cache-scope=%s\n' "${scope%% *}" >>"${GITHUB_OUTPUT:?}"
