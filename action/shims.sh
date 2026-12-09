#!/bin/sh
# Installs the npm, pip and uv shims and puts their directory first on the
# PATH of the steps that follow, so that every install in the job is checked.
#
# Environment:
#   RUNNER_TEMP            where the shim directory goes
#   INPUT_FATAL_SEVERITY   the severity at which an install is refused
#                          (none, low, medium, high or critical); empty keeps
#                          the default, high
#   GITHUB_PATH, GITHUB_ENV
set -eu

fail() {
  printf '::error title=fastvuln::%s\n' "$*"
  exit 1
}

severity=${INPUT_FATAL_SEVERITY:-}
case $severity in
  "" | none | low | medium | high | critical) ;;
  *) fail "fatal-severity must be none, low, medium, high or critical, not \"$severity\"" ;;
esac

dir=${RUNNER_TEMP:?}/fastvuln-shims
fastvuln shims install --dir "$dir"
# GITHUB_PATH puts the newest entry first, ahead of the fastvuln binary
# directory and of everything the runner image has.
printf '%s\n' "$dir" >>"${GITHUB_PATH:?}"
if [ -n "$severity" ]; then
  printf 'FASTVULN_FATAL_SEVERITY=%s\n' "$severity" >>"${GITHUB_ENV:?}"
fi
