#!/bin/sh
# Sourced by the action steps so ambient hook settings cannot relax policy.
unset FASTVULN_HOOK FASTVULN_ALLOW_STALE FASTVULN_POLICY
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

# Match maxPolicyBytes in the CLI. Check the object before copying it.
MAX_POLICY_BYTES=65536

# Both the gate and its shims derive policy from the event, never a caller SHA.
# The caller supplies an empty, private destination file.
prepare_exception_policy() {
  exception_base=
  exception_note='No exceptions applied (disabled).'
  case ${INPUT_EXCEPTIONS-off} in
    off) return 0 ;;
    base) ;;
    *) printf 'fastvuln: exceptions must be off or base\n' >&2; return 2 ;;
  esac
  exception_note='No exceptions applied (not a default-branch push or pull request).'
  case ${GITHUB_EVENT_NAME:-} in
    pull_request | push) ;;
    *) return 0 ;;
  esac
  event=${GITHUB_EVENT_PATH:-}
  default_branch=$(jq -er '.repository.default_branch | strings | select(length > 0)' "$event") || return 2
  case $GITHUB_EVENT_NAME in
    pull_request)
      base_ref=$(jq -er '.pull_request.base.ref | strings | select(length > 0)' "$event") || return 2
      [ "$base_ref" = "$default_branch" ] || return 0
      exception_base=$(jq -er '.pull_request.base.sha | strings' "$event") || return 2
      ;;
    push)
      [ "${GITHUB_REF:-}" = "refs/heads/$default_branch" ] || return 0
      exception_base=$(jq -er '.before | if . == null then "" else strings end' "$event") || return 2
      case $exception_base in
        '' | 0000000000000000000000000000000000000000)
          exception_base=
          exception_note='No exceptions applied (push has no pre-push revision).'
          return 0
          ;;
      esac
      ;;
  esac
  case $exception_base in
    *[!0123456789abcdef]*) return 2 ;;
  esac
  [ "${#exception_base}" -eq 40 ] || return 2
  workspace=${GITHUB_WORKSPACE:-.}
  if ! policy_git cat-file -e "$exception_base^{commit}" 2>/dev/null; then
    policy_git fetch --no-tags --depth=1 origin "$exception_base" || return 2
  fi
  entry=$(policy_git ls-tree "$exception_base^{commit}" -- .fastvuln.toml) || return 2
  case $entry in
    "100644 blob "*|"100755 blob "*) ;;
    *) return 2 ;;
  esac
  blob="$exception_base^{commit}:.fastvuln.toml"
  bytes=$(policy_git cat-file -s "$blob") || return 2
  if ! [ "$bytes" -le "$MAX_POLICY_BYTES" ]; then
    printf 'fastvuln: base policy exceeds %s bytes\n' "$MAX_POLICY_BYTES" >&2
    return 2
  fi
  policy_git cat-file blob "$blob" >"$1" || return 2
  exception_note="Exception policy loaded from base revision $exception_base."
  printf 'fastvuln: %s\n' "$exception_note" >&2
}

policy_git() {
  git --no-replace-objects -C "$workspace" "$@"
}
