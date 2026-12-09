#!/bin/sh
# Sourced by the action steps so ambient hook settings cannot relax policy.
unset FASTVULN_HOOK FASTVULN_ALLOW_STALE
FASTVULN_FATAL_SEVERITY=${INPUT_FATAL_SEVERITY:-high}
FASTVULN_MAX_AGE=${INPUT_MAX_AGE:-}
case $FASTVULN_FATAL_SEVERITY in
  none | low | medium | high | critical) ;;
  *)
    printf '::error title=fastvuln::fatal-severity must be none, low, medium, high or critical\n'
    exit 1
    ;;
esac
export FASTVULN_FATAL_SEVERITY FASTVULN_MAX_AGE
