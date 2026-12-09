#!/bin/sh
# Installs the npm, pip and uv shims and puts their directory first on the
# PATH of the steps that follow for supported package-manager commands.
#
# Environment:
#   RUNNER_TEMP            where the shim directory goes
#   INPUT_FATAL_SEVERITY   the severity at which an install is refused
#                          (none, low, medium, high or critical); empty keeps
#                          the default, high
#   INPUT_MAX_AGE          empty keeps the CLI default
#   GITHUB_PATH, GITHUB_ENV
set -eu

# shellcheck source=/dev/null
. "${0%/*}/policy.sh"

dir=${RUNNER_TEMP:?}/fastvuln-shims
fastvuln shims install --dir "$dir"
# GITHUB_PATH puts the newest entry first, ahead of the fastvuln binary
# directory and of everything the runner image has.
printf '%s\n' "$dir" >>"${GITHUB_PATH:?}"
# Empty values clear any inherited overrides for the job's later steps.
{
  printf '%s\n' 'FASTVULN_HOOK=' 'FASTVULN_ALLOW_STALE='
  printf 'FASTVULN_FATAL_SEVERITY=%s\n' "$FASTVULN_FATAL_SEVERITY"
  printf 'FASTVULN_MAX_AGE=%s\n' "$FASTVULN_MAX_AGE"
} >>"${GITHUB_ENV:?}"
