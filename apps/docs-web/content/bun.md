---
title: Bun scanner
description: Check the registry versions Bun supplies to its security scanner.
group: How-to guides
order: 4
icon: brand:bun
---

# Bun scanner

`@nsxbet/fastvuln-bun-scanner` implements Bun's security scanner API. It checks the exact npm registry versions Bun supplies. The check reads
the local database, after a sync when one is due.

## Setup

::: warning Not on npm yet
`@nsxbet/fastvuln-bun-scanner` is not published to the npm registry yet, so step 2 cannot install it from there.
:::

1. Install `fastvuln` and sync the database once. The scanner keeps it current from then on: it syncs in front of each check when the database is due. For installs that never wait on a download, add the [background sync](freshness.md#sync-in-the-background) too.

   ```sh
   fastvuln sync
   fastvuln service install   # optional: sync every 10 minutes
   ```

2. Add the scanner to the project's dev dependencies, **then** point `bunfig.toml` at it. Bun refuses every install while the configured scanner is not installed, so the order matters.

   ```toml
   [install.security]
   scanner = "@nsxbet/fastvuln-bun-scanner"
   ```

## What stops an install

The scanner applies the [install policy](install-hooks.md#the-policy)
to the versions it can check. See the [protection contract](protection-contract.md)
for the scanner boundary.

| Finding | Level | Effect |
|---|---|---|
| Reported malicious package (OpenSSF `MAL-*`) without an [exact exception](install-hooks.md#exceptions) | fatal | install cancelled |
| Vulnerability at or above `FASTVULN_FATAL_SEVERITY` (default `high`) | fatal | install cancelled |
| Any other vulnerability | warn | in a terminal, Bun asks; without one (CI), it is printed and the install goes on |
| No database, or one without npm data | error | install stopped |
| Database older than its max age (2 hours), after the sync | error | install stopped; `FASTVULN_ALLOW_STALE=1` turns it into a warning |
| `fastvuln` missing, or a check slower than `FASTVULN_TIMEOUT_MS` | error | install stopped |

When the scanner gets no usable OSV answer, it stops the covered install.
Bun can already have downloaded and extracted packages into its cache.
Unknown verdicts warn by default, including Git, tarball and local inputs
without a registry version. Set `FASTVULN_STRICT=1` to refuse them.

An [active exception](install-hooks.md#exceptions) removes only its matching finding. The scanner prints a warning with the exception details instead of returning that finding to Bun.

### Exceptions in CI

The standalone scanner reads the checked-out `.fastvuln.toml` by default. A pull request can change that file and its dependencies together. The GitHub Action's scan and shims use their own policy, but they do not set the Bun scanner's policy. For a CI install that must ignore checkout exceptions, set the switch in the trusted job configuration:

```sh
FASTVULN_NO_PROJECT_POLICY=1 bun install
```

This keeps machine policy. Use a runner without machine policy if no exceptions should apply.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `FASTVULN_FATAL_SEVERITY` | `high` | vulnerabilities at or above it cancel the install; `none` makes every vulnerability warn |
| `FASTVULN_ALLOW_STALE` | off | `1`: a stale database warns instead of stopping the install |
| `FASTVULN_MAX_AGE` | `2h` | how old the publisher's `verified_at` may be |
| `FASTVULN_STRICT` | off | `1`: refuse unknown verdicts, including after a suppression |
| `FASTVULN_NO_PROJECT_POLICY` | off | `1`: ignore project exceptions while keeping machine policy |
| `FASTVULN_SCHEMA_VERSION` | `1` | `2`: use the source-aware report with a fastvuln binary that supports it |
| `FASTVULN_SYNC` | on | `0` skips the sync in front of the check |
| `FASTVULN_SYNC_TIMEOUT` | `20s` | give up a slow sync and answer from the installed database |
| `FASTVULN_BIN` | `fastvuln` on `PATH` | the binary the scanner runs; use an absolute path |
| `FASTVULN_CACHE_DIR` | user cache dir | where the database lives |
| `FASTVULN_TIMEOUT_MS` | `30000` | stop a check (and its sync) that hangs |

## What it does not check

- Git, tarball, `file:` and `link:` dependencies resolve to specifiers the database cannot look up.
- The scanner only queries versions in `MAJOR.MINOR.PATCH` form, with an optional pre-release or build suffix. Other specifiers warn by default and stop the install in strict mode. All-version Aikido findings do not cover skipped dependencies.
- Unknown verdicts can mean fastvuln cannot parse a version or evaluate an advisory range. Enable `FASTVULN_STRICT=1` to stop these installs. The [CI gate](ci.md) uses `--strict` by default.
- A vulnerability whose advisory has no CVSS v3 score and no severity label ranks as `unknown`, below every threshold, so it warns.
