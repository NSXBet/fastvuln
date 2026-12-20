---
title: Security guide
description: How to adopt fastvuln so that it protects you, and where it stops.
group: How-to guides
order: 1
icon: shield-check
---

# Security guide

fastvuln answers one question: does this exact package version match a known vulnerability or a reported malicious package in the database you synced? A gate built on it is as strong as three things: the exit codes you act on, how fresh the database is, and who you trust to publish it. This guide is the adoption checklist, in the order the risks bite.

> **What a green check means.** With `--strict`, the check found no active advisory, unknown verdict or reported skip in the inputs it read. It used OSV data confirmed current within `--max-age`. This does not prove the install will use only those inputs. Without `--strict`, some unknowns still pass (section 2). It does not mean the package is safe: malware nobody has reported yet, and vulnerabilities without an advisory, are invisible to any advisory database.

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
fastvuln scan --strict --sync .
```

With `--strict`, any unknown verdict and any skipped entry exits `2` (a finding still exits `1`: fix it first, then the unknowns show). Start with it on in CI; if a dependency you cannot pin blocks the build, pin it rather than drop the flag.

## 3. Keep the database fresh, and keep `--max-age` tight

`check` and `scan` read the database `fastvuln sync` last installed. Freshness is the age of `verified_at`, the last time the publisher confirmed the bundle is current, not when your machine downloaded it. (A database built locally with `sync --from osv` stamps the time the build started.) The publisher renews `verified_at` on every run, every 10 minutes (later when GitHub's scheduler lags), and the default `--max-age` is 2 hours: room for a slow scheduler or a missed run, not for a publisher that stopped.

Nobody has to remember to sync. The [install hooks](install-hooks.md) sync in front of their check when the database is due, `check --sync` and `scan --sync` do the same in CI, and `fastvuln service install` keeps a machine current in the background. See [Keep the database fresh](freshness.md).

```sh
fastvuln scan --strict --sync .
```

A failed sync keeps the previous database answering and records the failure in the database state (`failed_at` and `last_error`, reported by `fastvuln status` and by `check --json` and `scan --json`); for five minutes after a failure, a `sync` that is not forced returns the error without contacting the origin again, unless the last successful check is more recent than `--min-interval`, in which case it reports the database as up to date. Do not raise `--max-age` to get past a stale database: find out why the sync or the publisher stopped. `fastvuln stats` shows failed syncs, by error code, and the data age of past checks; the [metrics log](freshness.md#metrics) stays on the machine.

## 4. Sync every ecosystem you install

A query for an ecosystem the database does not hold is never looked at. It exits `2` (reason `no_database`) with or without `--strict`, and every install hook refuses the install. Make sure the stream you sync carries every ecosystem your lockfiles use: `fastvuln sync` prints the shards it installed.

::: warning Gap
The default stream's contents are decided by its publisher (`FASTVULN_ECOSYSTEMS`, npm, PyPI, Go and Packagist by default in the workflows). Check the shard list before you rely on another ecosystem, or run your own publisher.
:::

## 5. Put a hook in front of every install

Package code can run during resolution as well as installation. Put a
[local integration](install-hooks.md) in front of supported commands and
keep a lockfile gate before CI installs. The
[protection contract](protection-contract.md) distinguishes those checks.
Local install decisions use these rules when a check runs:

- malware is refused unless an [exact, active exception](install-hooks.md#exceptions) applies;
- vulnerabilities at or above `FASTVULN_FATAL_SEVERITY` (default `high`) are refused, lower ones printed;
- a missing database, one without the ecosystem, a stale one, a missing `fastvuln` or one that fails or hangs refuse the install: the hooks fail closed. `FASTVULN_ALLOW_STALE=1` is the break-glass for a publisher outage.

They sync first when the database is due. Without a proxy, wrappers,
Bun and Composer warn on unknown verdicts unless strict is enabled. Other local inputs
may be skipped, even under strict mode. pnpm and Poetry do not enforce
that switch. The strict CI scan is a separate check on its selected inputs.

The npm, pip and uv wrappers check what a command says it will install. With `FASTVULN_PROXY=1` they, and the `npx` and `uvx` wrappers, also run the tool behind the [install proxy](install-hooks.md#the-install-proxy). The proxy checks recognized URL paths it receives for listed registries, and refuses blocked requests before forwarding them. Treat it as one more layer for the cases the pre-install check cannot reach. A clean install behind it does not mean every download was judged.

::: warning Gap
The install proxy judges only what is downloaded, through it, from a registry on its list. It does not see: a version already in the tool's cache (a warm cache); a private registry or mirror that is not in `FASTVULN_PROXY_HOSTS`; a host named in `NO_PROXY` by a script, or a program that ignores or unsets the proxy variables; a tool started without the wrapper or the shim; `fetch` in a Node script on a Node too old for `NODE_USE_ENV_PROXY`. See [what the proxy does not see](install-hooks.md#what-the-proxy-does-not-see).
:::

::: warning Gap
Behind the install proxy the command, and every program it starts, trusts one more certificate authority: the one made for that command. Its keys exist only in the memory of the wrapper, and the root key is dropped before the command starts. The key that remains signs certificates for the registries on the list and for nothing else, and its certificate says so in X.509 name constraints, which npm, Node, pip and uv were each checked to enforce. The constraints are what would hold if that key were ever misused; a program that does not enforce them has only the wrapper's word.
:::

## 6. Pin the binary the hooks run

The Bun scanner, the pnpm, Poetry and Composer hooks and `fastvuln-client` spawn `fastvuln`. Whoever controls `PATH` or the binary controls the answer. Give them an absolute path you installed and verified: `fastvuln hook install` writes the path of the binary that ran it, `FASTVULN_BIN` overrides it for the scanner and the hooks, and `new Client({ bin })` sets it in TypeScript, and keep the database directory (`FASTVULN_CACHE_DIR`) writable only by the user that syncs it.

Files are hashed when a bundle is installed; a check opens them without rehashing, which is what keeps it fast. When the database directory comes back from a CI cache, run `fastvuln sync --verify`: it rehashes every file against the manifest and exits non-zero on a mismatch. The manifest and the freshness state live in the same directory, so this catches corruption, not a writer who replaced both. Restore only caches your own trusted jobs wrote; anything else, sync from the origin with `--min-interval 0`.

Every release file has SLSA build provenance signed through Sigstore: the archives, `checksums.txt`, an SPDX and a CycloneDX SBOM per archive, and the npm tarballs. The release also carries the bundle, `fastvuln_X.Y.Z_provenance.sigstore.json`. Check a file before you install it:

```sh
gh attestation verify fastvuln_X.Y.Z_linux_amd64.tar.gz \
  --repo NSXBet/fastvuln
```

Add `--bundle fastvuln_X.Y.Z_provenance.sigstore.json` to check it against that file instead of fetching the attestation from GitHub; a fully offline check also needs `--custom-trusted-root` with the output of `gh attestation trusted-root`. The GitHub Action runs this check before it runs the binary. While the repository is private, npm packages carry no npm provenance; the GitHub attestation covers the same tarballs.

## 7. Decide who may publish the database you trust

`fastvuln sync` reads `ghcr.io/nsxbet/fastvuln-bundle:current` unless you point it elsewhere with `--oci` or `FASTVULN_OCI_REPO` (credentials in `FASTVULN_OCI_USERNAME` and `FASTVULN_OCI_PASSWORD`). When a ghcr.io stream refuses an anonymous pull, it retries once with `GH_TOKEN`, `GITHUB_TOKEN` or `gh auth token`, and sends that token to ghcr.io only. Every downloaded file is checked against the SHA-256 and size the pointer names, before and after decompression, and against the manifest. A file kept from the previous database is hashed again first. A bundle with a file that fails is never installed, and the previous one keeps answering. A database from a different origin is replaced, not merged.

::: warning Gap
Consumers do not verify a signature on the bundle. Integrity comes from the digest in the pointer, so trust reduces to the registry and its write access. If that is not enough, [run your own publisher](publish.md) into a registry only your team can write.
:::

## 8. Embed without treating unknown as clean

In Go, the report carries the same decision as the CLI:

```go
// MaxAge is 2 hours unless the options set it.
opts := fastvuln.CheckOptions{Strict: true}
report, err := db.Check(ctx, found.Queries(), opts)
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
- Dispatch `Database - Full build` once before the 10-minute delta runs, and again after a bundle format change.
- Alert when `verified_at` stops moving: it should advance on every run, every 10 minutes, and a consumer refuses a database it has not seen move for 2 hours.

## 10. Know what is not checked

- **Only lockfiles.** `scan` reads `package-lock.json`, `bun.lock`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `uv.lock`, `poetry.lock`, pinned `requirements.txt` and `composer.lock`. It skips `node_modules`, `vendor`, virtualenvs, VCS metadata and lockfiles that are symlinks. No container images, no source, no Git dependencies, and OSV ranges given as Git commits are not evaluated.
- **Ten ecosystems.** Versions are compared for npm, PyPI, Go, crates.io, Maven, NuGet, RubyGems, Packagist, Pub and Hex. Anything else, Linux distributions included, is `unknown` (exit `0` without `--strict`), even when the database holds a shard for it.
- **Not the Go standard library.** `scan` reads `go.mod` dependencies; the `go` directive is the language version, not the toolchain you build with. Pair it with `govulncheck` for the standard library and for reachability in Go.
- **The npm, uv and pip wrappers check a list of commands.** The [runner wrappers](install-hooks.md#package-runners) check supported `npx`, `npm exec`, registry initializer and `uvx` invocations before execution. `npm audit fix` has no pre-check, but its wrapped downloads can use the opt-in proxy. `python -m pip` bypasses the wrapper. Checked Python installs [restrict source builds](install-hooks.md#python-source-builds) by default. See [what a wrapper checks](install-hooks.md#what-a-wrapper-checks-and-what-it-lets-through).
- **The install proxy sees only what goes through it.** When it is on, it judges package files downloaded from the registries on its list, by the name in the URL. Not a cached version, not a registry off the list (the same one by IP address included), not a path that is not a package file name, not the bytes of the file, not a program that goes around the proxy. See [what the proxy does not see](install-hooks.md#what-the-proxy-does-not-see).
- **Scoped exceptions, not VEX.** An advisory exception needs a reason and expiry. It only suppresses matches in its scope and cannot override a missing database or an unknown verdict under strict mode. See [advisory exceptions](install-hooks.md#exceptions).
- **No reachability.** A vulnerable version is reported whether or not your code calls the affected function.
- **Severity comes from CVSS v3 or the advisory's own label.** A CVSS v4-only advisory without a label has severity `unknown`, which ranks below every `FASTVULN_FATAL_SEVERITY` threshold: the install hooks warn instead of refusing. The CI gate does not use severity. Any unsuppressed finding exits `1`.
- **Withdrawn advisories are skipped**, as OSV intends: they stay in the dumps with their ranges intact.
