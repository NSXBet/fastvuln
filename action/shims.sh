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
#   INPUT_EXCEPTIONS       off (default) or base, as for the gate
#   INPUT_STRICT           "true" (default) refuses unknown verdicts
#   GITHUB_PATH, GITHUB_ENV
set -eu

# shellcheck source=/dev/null
. "${0%/*}/policy.sh"

case ${INPUT_STRICT-true} in
  true) strict=1 ;;
  false) strict= ;;
  *) printf '::error title=fastvuln::strict must be true or false\n'; exit 1 ;;
esac

dir=${RUNNER_TEMP:?}/fastvuln-shims
shim_policy=$(mktemp "${RUNNER_TEMP:?}/fastvuln-policy.XXXXXX") || exit 2
trap 'rm -f "$shim_policy"' EXIT
exception_note=
if ! prepare_exception_policy "$shim_policy"; then
  printf 'fastvuln: could not read a regular .fastvuln.toml from the base commit\n' >&2
  exit 2
fi
fastvuln shims install --dir "$dir"
# A private sidecar binds the policy to these shims, not to the checkout.
mkdir -p "$dir/.fastvuln-policy-required"
mv -f "$shim_policy" "$dir/.fastvuln-policy.toml"
if [ "${INPUT_SCAN-true}" = false ]; then
  printf '\n%s\n' "$exception_note" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
fi
# GITHUB_PATH puts the newest entry first, ahead of the fastvuln binary
# directory and of everything the runner image has.
printf '%s\n' "$dir" >>"${GITHUB_PATH:?}"
# Empty values clear any inherited overrides for the job's later steps.
{
  printf '%s\n' 'FASTVULN_HOOK=' 'FASTVULN_ALLOW_STALE='
  printf 'FASTVULN_FATAL_SEVERITY=%s\n' "$FASTVULN_FATAL_SEVERITY"
  printf 'FASTVULN_MAX_AGE=%s\n' "$FASTVULN_MAX_AGE"
  printf 'FASTVULN_STRICT=%s\n' "$strict"
} >>"${GITHUB_ENV:?}"
