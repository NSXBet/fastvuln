# fastvuln Bun security scanner

Checks every package `bun install` / `bun add` resolves against the local
[fastvuln](../../README.md) database, offline, before anything is installed.
It implements Bun's
[security scanner API](https://bun.sh/docs/install/security-scanner-api)
version 1 on top of [fastvuln-client](../client), which runs
`fastvuln check --stdin --json`.

## Setup

1. Install `fastvuln`. The scanner syncs the database itself before each
   check when it is due (none yet, older than the max age, or last polled
   more than 10 minutes ago), within 20 seconds. A background sync keeps
   installs from waiting on it (see the docs site, "Keep it fresh").

2. Add the scanner to the project's dev dependencies, then point
   `bunfig.toml` at it. The order matters: Bun refuses every install while
   the configured scanner is not installed.

   ```toml
   [install.security]
   scanner = "@nsxbet/fastvuln-bun-scanner"
   ```

Checked end to end with Bun 1.4.5: `bun add lodash@4.17.20` is cancelled (2 fatal, 2 warnings), a clean
package installs, and an empty cache stops the install with "run
`fastvuln sync`".

## What blocks an install

| Finding | Advisory level | Effect |
|---|---|---|
| Malicious package (OpenSSF `MAL-*`) without an active exact exception | `fatal` | install cancelled |
| Unsuppressed vulnerability at or above `FASTVULN_FATAL_SEVERITY` (default `high`) | `fatal` | install cancelled |
| Any other vulnerability | `warn` | prompt in a terminal; without one (CI), printed and the install goes on, as with the other hooks (`FASTVULN_FATAL_SEVERITY=low` stops it) |
| No local database, or one without npm data | error | install stopped: run `fastvuln sync` (from a stream that publishes npm) |
| `fastvuln` not installed, or a check past `FASTVULN_TIMEOUT_MS` | error | install stopped (the scanner fails closed) |
| Database older than its max age, after the sync in front of the check | error | install stopped; with `FASTVULN_ALLOW_STALE=1`, a warning and findings still reported |

An active exception removes only its matching finding. The scanner prints
its scope, reason, expiry, and source as a warning instead of sending
that finding to Bun.

Only registry versions are checked. Git, tarball, `file:` and `link:`
dependencies resolve to specifiers the database cannot look up and are
skipped. Advisories that alias each other are reported once, with every id.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `FASTVULN_BIN` | `fastvuln` on `PATH` | the fastvuln binary |
| `FASTVULN_CACHE_DIR` | user cache dir + `/fastvuln` | where `fastvuln sync` keeps the database |
| `FASTVULN_MAX_AGE` | fastvuln's (2h) | `--max-age` for `check` |
| `FASTVULN_STRICT` | off | `1` refuses unknown verdicts, including after a suppression |
| `FASTVULN_FATAL_SEVERITY` | `high` | `critical`, `high`, `medium`, `low`, or `none` (every vulnerability only warns): vulnerabilities at or above it are fatal |
| `FASTVULN_TIMEOUT_MS` | `30000` | stop a `check` that runs longer (it reads a local file and takes milliseconds) |
| `FASTVULN_SYNC` | on | `0` turns off the sync in front of the check |
| `FASTVULN_SYNC_TIMEOUT` | `20s` | give up that sync after this and check against the installed database |
| `FASTVULN_ALLOW_STALE` | off | `1` is the break-glass: a stale database warns instead of stopping the install |

## Development

This package is part of the repository Bun workspace. From the repository
root:

```sh
bun install --frozen-lockfile
bunx turbo run test typecheck --filter=@nsxbet/fastvuln-bun-scanner
```

The tests run without `fastvuln`: a fake runner answers with fixed reports,
the client's tests read the Go golden report, and one test spawns a
stand-in script to exercise the process path.
