# fastvuln Bun security scanner

Checks every package `bun install` / `bun add` resolves against the local
[fastvuln](../../README.md) database, offline, before anything is installed.
It implements Bun's
[security scanner API](https://bun.sh/docs/install/security-scanner-api)
version 1 on top of [fastvuln-client](../client), which runs
`fastvuln check --stdin --json`.

## Setup

1. Install `fastvuln` and download the database (repeat it from cron or CI;
   it does nothing if it checked less than an hour ago):

   ```sh
   fastvuln sync
   ```

2. Add the scanner to the project's dev dependencies, then point
   `bunfig.toml` at it. The order matters: Bun refuses every install while
   the configured scanner is not installed.

   ```toml
   [install.security]
   scanner = "fastvuln-bun-scanner"
   ```

Checked end to end with Bun 1.4.5: `bun add lodash@4.17.20` with
`FASTVULN_FATAL_SEVERITY=high` is cancelled (2 fatal, 2 warnings), a clean
package installs, and an empty cache stops the install with "run
`fastvuln sync`".

## What blocks an install

| Finding | Advisory level | Effect |
|---|---|---|
| Malicious package (OpenSSF `MAL-*`) | `fatal` | install cancelled |
| Vulnerability at or above `FASTVULN_FATAL_SEVERITY` | `fatal` | install cancelled |
| Any other vulnerability | `warn` | prompt in a terminal; **exits non-zero in CI** |
| No local database, or one without npm data | error | install stopped: run `fastvuln sync` (from a stream that publishes npm) |
| `fastvuln` not installed, or a check past `FASTVULN_TIMEOUT_MS` | error | install stopped (the scanner fails closed) |
| Database older than its max age | console warning | findings still reported; with `FASTVULN_FAIL_ON_STALE=1`, install stopped |

Only registry versions are checked. Git, tarball, `file:` and `link:`
dependencies resolve to specifiers the database cannot look up and are
skipped. Advisories that alias each other are reported once, with every id.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `FASTVULN_BIN` | `fastvuln` on `PATH` | the fastvuln binary |
| `FASTVULN_CACHE_DIR` | user cache dir + `/fastvuln` | where `fastvuln sync` keeps the database |
| `FASTVULN_MAX_AGE` | fastvuln's (48h) | `--max-age` for `check` |
| `FASTVULN_FATAL_SEVERITY` | `none` | `critical`, `high`, `medium` or `low`: vulnerabilities at or above it are fatal |
| `FASTVULN_TIMEOUT_MS` | `30000` | stop a `check` that runs longer (it reads a local file and takes milliseconds) |
| `FASTVULN_FAIL_ON_STALE` | off | `1` stops the install when the database is stale |

## Development

This package is part of the repository Bun workspace. From the repository
root:

```sh
bun install --frozen-lockfile
bunx turbo run test typecheck --filter=fastvuln-bun-scanner
```

The tests run without `fastvuln`: a fake runner answers with fixed reports,
the client's tests read the Go golden report, and one test spawns a
stand-in script to exercise the process path.
