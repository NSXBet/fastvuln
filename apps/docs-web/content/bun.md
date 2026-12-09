---
title: Bun scanner
description: Stop bun install before it writes a malicious or vulnerable package.
group: Guides
order: 4
icon: package
---

# Bun scanner

`@nsxbet/fastvuln-bun-scanner` implements Bun's security scanner API. Bun hands it every package it is about to install; it answers from the local database in one `fastvuln check` call, after a sync when the database is due.

## Setup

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

::: warning Gap
The package is not on npm until the first release. Until then, use it from a checkout of this repository as a workspace or `file:` dependency.
:::

## What stops an install

The policy is the one every [install hook](install-hooks.md#the-policy) applies.

| Finding | Level | Effect |
|---|---|---|
| Reported malicious package (OpenSSF `MAL-*`) | fatal | install cancelled, always |
| Vulnerability at or above `FASTVULN_FATAL_SEVERITY` (default `high`) | fatal | install cancelled |
| Any other vulnerability | warn | in a terminal, Bun asks; without one (CI), it is printed and the install goes on |
| No database, or one without npm data | error | install stopped |
| Database older than its max age (2 hours), after the sync | error | install stopped; `FASTVULN_ALLOW_STALE=1` turns it into a warning |
| `fastvuln` missing, or a check slower than `FASTVULN_TIMEOUT_MS` | error | install stopped |

When the scanner gets no answer, nothing is installed. It is not a `--strict` gate: an unknown verdict passes.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `FASTVULN_FATAL_SEVERITY` | `high` | vulnerabilities at or above it cancel the install; `none` makes every vulnerability warn |
| `FASTVULN_ALLOW_STALE` | off | `1`: a stale database warns instead of stopping the install |
| `FASTVULN_MAX_AGE` | `2h` | how old the publisher's `verified_at` may be |
| `FASTVULN_SYNC` | on | `0` skips the sync in front of the check |
| `FASTVULN_SYNC_TIMEOUT` | `20s` | give up a slow sync and answer from the installed database |
| `FASTVULN_BIN` | `fastvuln` on `PATH` | the binary the scanner runs; use an absolute path |
| `FASTVULN_CACHE_DIR` | user cache dir | where the database lives |
| `FASTVULN_TIMEOUT_MS` | `30000` | stop a check (and its sync) that hangs |

## What it does not check

- Git, tarball, `file:` and `link:` dependencies: they resolve to specifiers no database can look up, so they are skipped.
- Unknown verdicts pass: a version fastvuln cannot parse, or one whose advisory range cannot be evaluated, is not blocked. The [CI gate](ci.md) with `--strict` catches those.
- A vulnerability whose advisory has no CVSS v3 score and no severity label ranks as `unknown`, below every threshold, so it warns.
