# ADR-0020: Scoped advisory exceptions with expiry

**Status:** Proposed

## Context

A false positive should not require disabling an install check. Accepting
one finding needs a reason, a deadline and an audit trail. The v1 report in
[ADR-0012](0012-advisory-metadata-and-lookup.md) is closed to new fields and
is consumed by existing install hooks and the TypeScript client.

## Decision

Use the existing TOML parser for `.fastvuln.toml` at the Git root and
`fastvuln/policy.toml` in the user config directory. Start from the working
directory, or from the target of a scan. Outside Git, use the nearest
ancestor with a policy file. Load both defaults, project first, with the
first active matching entry winning. Explicit `--policy FILE` replaces
both defaults, and `--no-project-policy` skips project discovery.
`FASTVULN_POLICY` is ignored, including when set but empty. Missing
defaults are allowed. If the OS cannot identify a user config directory,
there is no machine policy. Policy files must be regular, at most 64 KiB,
and are opened without following policy file symlinks.
Each explicit lockfile starts discovery from its parent. A batch loads
project policy only if every lockfile resolves to the same policy path.
Otherwise deduplicated queries could inherit another project's exceptions.
Machine policy or an explicit `--policy` still applies.

Require an advisory ID, a non-blank reason and a quoted `YYYY-MM-DD`
expiry date. Record the optional free-text author. An exception expires
at the start of that date in UTC, at most 180 calendar days ahead when
loaded. The SDK reads the policy when it opens a checker and reevaluates
expiry on every check, keeping the highest UTC date observed by a
checker so a clock rollback cannot reactivate an exception.
Unknown keys, invalid entries and unreadable files fail the check
without a report. The CLI exits 2 for such errors.

Match advisory IDs before grouping aliases. Ecosystem and version match
literally. Package names use the engine's lookup normalization. Malware
requires the exact advisory ID, ecosystem, package and version.
An exception never suppresses a separate
advisory by alias or kind. Group remaining matches as in ADR-0012.
Exit codes and active summary counts consider only remaining findings.
Suppression does not override a missing or stale database, unknown
queries under strict mode, or other no-answer conditions. If every hit is
suppressed but a range could not be evaluated, the verdict is unknown.

Keep the audit lists and suppressed count in the Go report. JSON v1 keeps
its shape and carries the effective verdicts and remaining findings. JSON
v2, selected with `CheckOptions.SchemaVersion` or `--schema-version 2`,
adds `suppressed`, `summary.suppressed`, and `expired_policy`. The
default CLI report stays on v1. Both versions expose suppression notices
on stderr with scope, reason, expiry and source. The wrappers print the
same notices and use the SDK's remaining findings for severity decisions.
The TypeScript client and existing hook protocols do not need a schema
upgrade.

The CI gate opts into v2 to list applied exceptions in its job summary.
The gate and its shims disable both default policies. `exceptions: base`
loads a regular `.fastvuln.toml` from the runner event's pull request base
or pre-push revision, for the default branch only. Other events and
pushes without a previous revision use no exceptions. Action-installed
shims refuse to run if their explicit policy file goes missing.
The action trusts default branch protection and does not accept an
explicit commit. It checks the blob size before copying the policy.
A merged exception can apply to later dependency changes, even if the
version was not pinned when approved.

The standalone Bun scanner reads the checked-out project policy even in
CI. The action's gate and shims do not configure it. A trusted CI job can
run `FASTVULN_NO_PROJECT_POLICY=1 bun install` to skip project policy but
keep machine policy. The scanner maps affirmative values to the disable
flag only and does not accept a policy path from the environment.

## Alternatives considered

- Extending v1 would violate its closed JSON Schema and break strict
  consumers. Switching the default to v2 would require upgrading those
  consumers together with the binary.
- Suppressing an alias group or an entire package could hide another
  matching advisory the reviewer did not accept.
- A new parser is unnecessary. The pinned TOML parser is already used by
  lockfile extraction. Making it a direct SDK dependency keeps the same
  module version and lets misspelled keys be rejected.

## Consequences

- Project policy is a security decision that belongs in code review.
  Machine policy is local and can produce a different result from CI.
- A CLI consumer that needs structured audit details must request v2.
  The v1 metrics contract does not record suppressed findings.
