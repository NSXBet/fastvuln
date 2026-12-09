#!/bin/sh
# Decides which fastvuln release the action installs, and names the day of
# the cache key.
#
# Environment:
#   INPUT_VERSION  the `version` input; empty to follow the action's own ref
#   ACTION_REF     github.action_ref: the tag, branch or commit of NSXBet/fastvuln
#                  that the workflow named in `uses:`
#   GITHUB_OUTPUT  where the outputs go (version, day)
set -eu

fail() {
  printf '::error title=fastvuln::%s\n' "$*"
  exit 1
}

is_release() {
  printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
}

version=${INPUT_VERSION:-}
if [ -z "$version" ]; then
  # Only a release tag names a release. A commit, a branch or a floating tag
  # such as v1 does not, and "the latest release" would change the binary
  # under a pinned action.
  if is_release "${ACTION_REF:-}"; then
    version=$ACTION_REF
  fi
  if [ -z "$version" ]; then
    fail "the action is pinned to ${ACTION_REF:-a local path}, which is not a release tag, so it cannot tell which release to install: set the version input (for example version: v1.2.3)"
  fi
fi
case $version in v*) ;; *) version=v$version ;; esac
if ! is_release "$version"; then
  fail "\"$version\" is not a release tag such as v1.2.3"
fi

printf 'version=%s\n' "$version" >>"${GITHUB_OUTPUT:?}"
printf 'day=%s\n' "$(date -u +%Y-%m-%d)" >>"${GITHUB_OUTPUT:?}"
