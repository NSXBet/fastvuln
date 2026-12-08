---
title: Security guide
description: How to adopt fastvuln so that it protects you, and where it stops.
group: Guides
order: 1
---

# Security guide

fastvuln answers one question: does this exact package version match a known vulnerability or a reported malicious package in the database you synced? A gate built on it is as strong as three things: the exit codes you act on, how fresh the database is, and who you trust to publish it. This guide is the adoption checklist, in the order the risks bite.

> **What a green check means.** With `--strict`, every package was looked up in a database confirmed current within `--max-age`, and none matched a known advisory. Without `--strict`, some unknowns still pass (section 2). It does not mean the package is safe: malware nobody has reported yet, and vulnerabilities without an advisory, are invisible to any advisory database.

## 1. Fail on every non-zero exit

`check` and `scan` exit with one of three codes, and only `0` is a pass.

| Exit | Meaning | What to do |
|---|---|---|
| `0` | every query answered, nothing found | pass |
| `1` | a vulnerable or malicious package | fail; reported even from a stale database, and it wins over every no-answer case |
| `2` | no answer: no database, a stale one, one without an ecosystem you queried, an unreadable lockfile | fail; this is not clean |

A wrapper that only checks for `1` turns every "no answer" into a pass. In shell, let the step fail on any non-zero status; in Go, use `Report.ExitCode()`; in TypeScript, `exitCode(report)` and `requireDatabase(report)`.

## 2. Run gates with `--strict`

Without `--strict`, a few unknowns still exit `0`: an ecosystem fastvuln does not support, a version it cannot parse, a range it cannot evaluate, and `requirements.txt` lines that are ranges (`flask>=2.0`) rather than pins. They are listed in the report, but nothing fails.

```sh
fastvuln scan --strict --max-age 4h .
```

With `--strict`, any unknown verdict and any skipped entry exits `2` (a finding still exits `1`: fix it first, then the unknowns show). Start with it on in CI; if a dependency you cannot pin blocks the build, pin it rather than drop the flag.

## 3. Sync in the same job, and tighten `--max-age`

`check` and `scan` never touch the network: they read the database `fastvuln sync` last installed. Freshness is the age of `verified_at`, the last time the publisher confirmed the bundle is current, not when your machine downloaded it. (A database built locally with `sync --from-osv` stamps the time the build started.) The default `--max-age` is 48 hours, generous on purpose for laptops that go offline.

Every new bundle stamps `verified_at`; on a quiet feed, when nothing changed, every publisher run (every 10 minutes, later when GitHub's scheduler lags) renews it. A gate should allow a few hours, not minutes:

```sh
fastvuln sync                      # at most one request an hour; --min-interval 0 always asks
fastvuln scan --strict --max-age 4h .
```

A failed sync exits non-zero, keeps the previous database answering and records the failure in the database state (`failed_at` and `last_error`, reported by `check --json` and `scan --json`); for five minutes after a failure, `sync` returns the error without contacting the origin again. Alert on sync failures; the `--max-age` gate catches the rest.

## 4. Sync every ecosystem you install

A query for an ecosystem the database does not hold is never looked at. Since this release it exits `2` (reason `no_database`) with or without `--strict`, and the Bun scanner stops the install. Make sure the stream you sync carries every ecosystem your lockfiles use: `fastvuln sync` prints the shards it installed.

> **Gap:** the public stream's contents are decided by its publisher (`FASTVULN_ECOSYSTEMS`, npm by default in the workflows). Check the shard list before you rely on it for PyPI or Go, or run your own publisher.

## 5. Put the Bun scanner in front of installs, and set a severity

The [Bun scanner](bun.md) checks every package before `bun install` writes it. Malware (OpenSSF `MAL-*` records) is always fatal. Vulnerabilities only warn until you set a threshold:

```sh
export FASTVULN_FATAL_SEVERITY=high   # high and critical cancel the install
export FASTVULN_FAIL_ON_STALE=1       # a stale database stops the install
export FASTVULN_MAX_AGE=4h
```

It stops the install when it gets no answer at all: a missing database, a database without npm data, a missing `fastvuln` binary, or a check slower than `FASTVULN_TIMEOUT_MS` (30 seconds). It is not `--strict`: a stale database only warns unless `FASTVULN_FAIL_ON_STALE` is set, and a version whose range cannot be evaluated passes silently. It does not sync: run `fastvuln sync` from cron or CI.

Git, tarball, `file:` and `link:` dependencies resolve to specifiers no database can look up, so the scanner skips them. Keep the CI gate alongside it; the scanner protects installs, the gate protects merges.

## 6. Pin the binary the hooks run

The Bun scanner and `fastvuln-client` spawn `fastvuln`. Whoever controls `PATH` or the binary controls the answer. Give them an absolute path you installed and verified (`FASTVULN_BIN` for the scanner, `new Client({ bin })` in TypeScript), and keep the database directory (`FASTVULN_CACHE_DIR`) writable only by the user that syncs it.

Files are hashed when a bundle is installed; a check opens them without rehashing, which is what keeps it fast. When the database directory comes back from a CI cache, run `fastvuln sync --verify`: it rehashes every file against the manifest and exits non-zero on a mismatch. The manifest and the freshness state live in the same directory, so this catches corruption, not a writer who replaced both. Restore only caches your own trusted jobs wrote; anything else, sync from the origin with `--min-interval 0`.

> **Gap:** release archives come with `checksums.txt` but no signature and no SLSA provenance yet. Verify the checksum against the release page you trust, or build from source.

## 7. Decide who may publish the database you trust

`fastvuln sync` reads `ghcr.io/nsxbet/fastvuln-bundle:current` unless you point it elsewhere with `--oci` or `FASTVULN_OCI_REPO` (credentials in `FASTVULN_OCI_USERNAME` and `FASTVULN_OCI_PASSWORD`). Every download is checked against the pointer's SHA-256 and size, and every file against the manifest; a bundle that fails is never installed, and the previous one keeps answering. A database from a different origin is replaced, not merged.

> **Gap:** consumers do not verify a signature on the bundle. Integrity comes from the digest in the pointer, so trust reduces to the registry and its write access. If that is not enough, [run your own publisher](publish.md) into a registry only your team can write.

## 8. Embed without treating unknown as clean

In Go, the report carries the same decision as the CLI:

```go
report, err := db.Check(ctx, found.Queries(), fastvuln.CheckOptions{Strict: true, MaxAge: 4 * time.Hour})
if err != nil {
    return err // the check did not run: fail
}
report.Skipped = found.Skipped // an unreadable lockfile is exit 2
if report.ExitCode() != fastvuln.ExitClean {
    return fmt.Errorf("fastvuln: exit %d", report.ExitCode())
}
```

`VerdictUnknown` is not `VerdictNotVulnerable`. A long-running service that opens the engine with `vulndb.Open` keeps serving its last good snapshot when a refresh fails: enforce your own limit on `Snapshot().VerifiedAt`, and alert when refreshes stop.

## 9. If the database is a control, run the publisher

Self-hosting the [publisher](publish.md) puts the trust boundary inside your organisation. Keep its guards on:

- Give the publisher write access and consumers read-only access; on S3 use a role scoped to the prefix (`FASTVULN_AWS_ROLE_ARN`).
- Keep one writer per stream (the workflows share the `fastvuln-publish` concurrency group): an OCI tag write is not a conditional update.
- Keep `--max-shrink` at its default (`0.02`): a delta or a full build that drops more than 2% of a shard's ranges is refused. `--force` skips that check and the cursor check; use it only for a deliberate rollback.
- Dispatch `build-full` once before the 10-minute delta runs, and again after a bundle format change.
- Alert when `verified_at` stops moving (it should advance every 10 to 25 minutes).

## 10. Know what is not checked

- **Only lockfiles.** `scan` reads `package-lock.json`, `bun.lock`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `uv.lock`, `poetry.lock` and pinned `requirements.txt`. It skips `node_modules`, `vendor`, virtualenvs, VCS metadata and lockfiles that are symlinks. No container images, no source, no Git dependencies, and OSV ranges given as Git commits are not evaluated.
- **Ten ecosystems.** Versions are compared for npm, PyPI, Go, crates.io, Maven, NuGet, RubyGems, Packagist, Pub and Hex. Anything else, Linux distributions included, is `unknown` (exit `0` without `--strict`), even when the database holds a shard for it.
- **Not the Go standard library.** `scan` reads `go.mod` dependencies; the `go` directive is the language version, not the toolchain you build with. Pair it with `govulncheck` for the standard library and for reachability in Go.
- **No suppression.** There is no ignore file and no VEX; a finding you accept has to be fixed or handled outside fastvuln.
- **No reachability.** A vulnerable version is reported whether or not your code calls the affected function.
- **Severity comes from CVSS v3 or the advisory's own label.** A CVSS v4-only advisory without a label has severity `unknown`, which ranks below every `FASTVULN_FATAL_SEVERITY` threshold: the Bun scanner warns instead of blocking. The CI gate is not affected; any finding exits `1`.
- **Withdrawn advisories are skipped**, as OSV intends: they stay in the dumps with their ranges intact.

> **Gap:** until the first tagged release, the Go API is v0 and the npm packages are not published.
