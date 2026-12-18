#!/bin/sh
# The gate: fastvuln scan over the lockfiles of the repository. It writes the
# JSON report to a file, sets the outputs, writes the job summary and exits
# with the exit code of the scan (0 clean, 1 a finding, 2 no answer).
#
# Environment:
#   INPUT_PATH     a directory or a lockfile (default .)
#   INPUT_LOCKFILES comma-separated exact lockfiles; overrides INPUT_PATH
#   INPUT_STRICT   "true" (default) adds --strict
#   INPUT_MAX_AGE  --max-age, such as 2h; empty keeps the default
#   INPUT_EXCEPTIONS  off (default) or base
#   REPORT         where the JSON report goes
#                  (default $RUNNER_TEMP/fastvuln-report.json)
#   GITHUB_OUTPUT, GITHUB_STEP_SUMMARY
# Needs jq (on every GitHub-hosted Linux and macOS runner) for the summary.
set -eu

# shellcheck source=/dev/null
. "${0%/*}/policy.sh"

report=${REPORT:-${RUNNER_TEMP:?}/fastvuln-report.json}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
path=${INPUT_PATH:-.}
case $path in -*) path=./$path ;; esac

set -- scan --json --schema-version 2 --trigger ci --no-project-policy
case ${INPUT_STRICT-true} in
  true) set -- "$@" --strict ;;
  false) ;;
  *) printf '::error title=fastvuln::strict must be true or false\n'; exit 1 ;;
esac
if [ -n "${INPUT_MAX_AGE:-}" ]; then
  set -- "$@" --max-age "$INPUT_MAX_AGE"
fi

# An empty explicit file also excludes machine policy on shared runners.
code=0
exception_note='Exception policy could not be loaded.'
exception_base=
if gate_policy=$(mktemp "${RUNNER_TEMP:?}/fastvuln-policy.XXXXXX"); then
  trap 'rm -f "$gate_policy"' EXIT
  if ! prepare_exception_policy "$gate_policy"; then
    exception_note='Exception policy could not be loaded.'
    printf 'fastvuln: could not read a regular .fastvuln.toml from the base commit\n' >&2
    code=2
  fi
else
  code=2
fi
set -- "$@" --policy "$gate_policy"

files=${INPUT_LOCKFILES:-}
if [ -n "$files" ]; then
  while :; do
    file=${files%%,*}
    if [ -z "$file" ]; then
      printf '::error title=fastvuln::lockfiles contains an empty path\n'
      exit 2
    fi
    set -- "$@" --lockfile "$file"
    case $files in
      *,*) files=${files#*,} ;;
      *) break ;;
    esac
  done
else
  set -- "$@" "$path"
fi

if [ "$code" -eq 0 ]; then
  fastvuln "$@" >"$report" || code=$?
else
  : >"$report"
fi

out() { printf '%s=%s\n' "$1" "$2" >>"${GITHUB_OUTPUT:?}"; }
out report "$report"
out exit-code "$code"

have_report=false
if command -v jq >/dev/null 2>&1 && jq -e '.summary' "$report" >/dev/null 2>&1; then
  have_report=true
  out packages "$(jq -r '.summary.queries' "$report")"
  out vulnerable "$(jq -r '.summary.vulnerable' "$report")"
  out malware "$(jq -r '.summary.malware' "$report")"
  out unknown "$(jq -r '.summary.unknown' "$report")"
fi

case $code in
  0) verdict=clean; detail="No unsuppressed vulnerability or malware report matches." ;;
  1) verdict=refused; detail="A dependency matches an advisory or a malware report." ;;
  2) verdict="no answer"; detail="The policy, database or a lockfile could not be read, or a package is unknown." ;;
  *) verdict="failed (exit $code)"; detail="The scan did not finish." ;;
esac

{
  printf '## fastvuln: %s\n\n%s\n\n' "$verdict" "$detail"
  printf '%s\n\n' "$exception_note"
  if [ "$have_report" = true ]; then
    jq -r --arg policy_base "$exception_base" '
      def rank: {"critical": 0, "high": 1, "medium": 2, "low": 3}[.] // 4;
      def cell: tostring | gsub("\\|"; "\\|");
      def audit_cell: "<code>" + (tostring | @json | .[1:-1] | @html
        | gsub("(?<mark>\\||\\[|\\]|\\*|_|~|\u0060)"; "&#\(.mark | explode[0]);")) + "</code>";
      [.results[] | select(.verdict == "vulnerable") as $r
        | $r.findings[] | {kind, severity, ids, pkg: "\($r.ecosystem)/\($r.name)@\($r.version)"}] as $f
      | "Scanned \(.summary.queries) packages: \(.summary.vulnerable) vulnerable (\(.summary.malware) malware), \(.summary.unknown) unknown.",
        "",
        "Database: \(.database.status)" + (if .database.age_seconds != null then ", confirmed by the publisher \(.database.age_seconds) s before the check" else "" end) + ".",
        ((.sync.error // .database.last_error) as $err
          | if $err then "", "Last database sync error: \($err)" else empty end),
        (if ($f | length) > 0 then
          "",
          "Findings by severity: " + ([$f | group_by(.severity)[] | "\(length) \(.[0].severity)"] | join(", ")),
          "",
          "| Severity | Kind | Package | Advisories |",
          "|---|---|---|---|",
          ($f | sort_by([(if .kind == "malware" then 0 else 1 end), (.severity | rank), .pkg])[]
            | "| \(.severity) | \(.kind) | `\(.pkg | cell)` | \(.ids | map("`\(cell)`") | join(", ")) |")
         else empty end),
        (if ((.suppressed // []) | length) > 0 then
          "",
          "Applied exceptions (\(.suppressed | length)):",
          (if $policy_base != "" then
            "Policy revision: \($policy_base | audit_cell) (.fastvuln.toml)"
           else empty end),
          "",
          "| Advisory | Kind | Package | Exception scope | Reason | Expires (UTC) | Policy file |",
          "|---|---|---|---|---|---|---|",
          (.suppressed[] | .query as $q | .exception as $e
            | "| \($e.id | audit_cell) | \(.finding.kind | audit_cell) | \("\($q.ecosystem)/\($q.name)@\($q.version)" | audit_cell) | \("\($e.ecosystem // "*")/\($e.package // "*")@\($e.version // "*")" | audit_cell) | \($e.reason | audit_cell) | \($e.expires | audit_cell) | \($e.source | audit_cell) |")
         else empty end),
        (if (.skipped // []) | length > 0 then
          "",
          "Not checked (\(.skipped | length)):",
          "",
          (.skipped[:20][] | "- `\(.source)`" + (if .entry then " `\(.entry)`" else "" end) + ": \(.reason)" + (if .detail then " (\(.detail))" else "" end))
         else empty end)
    ' "$report"
    if jq -e '.summary.malware > 0' "$report" >/dev/null 2>&1; then
      cat <<'EOF'

### A malware report: do not treat this as a routine upgrade

- If a teammate pushed this, check whether a developer or CI machine installed dependencies when the lockfile changed or after the package entered it. Check build logs, shell history, `fastvuln stats --events --since 168h` (times and exit codes of past checks) and `fastvuln status`. Isolate any machine that may have run the package and rotate credentials it could access.
- If the author is someone you do not know, assume it is deliberate: do not merge, do not run the branch with secrets, and report the package to its registry.
- The advisory publication date does not rule out exposure.
EOF
    fi
  else
    printf 'No report was written; the log of the step has the error.\n'
  fi
} >>"$summary"

if [ "$code" -ne 0 ]; then
  printf '::error title=fastvuln::%s: %s\n' "$verdict" "$detail"
fi
exit "$code"
