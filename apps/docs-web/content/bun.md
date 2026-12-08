---
title: Bun scanner
description: Stop bun install before it writes a malicious or vulnerable package.
group: Guides
order: 3
---

# Bun scanner

`fastvuln-bun-scanner` implements Bun's security scanner API. Bun hands it every package it is about to install; it answers from the local database, offline, in one `fastvuln check` call.

## Setup

1. Install `fastvuln` and sync the database. Repeat the sync from cron or CI; it does nothing if it asked the stream less than an hour ago.

   ```sh
   fastvuln sync
   ```

2. Add the scanner to the project's dev dependencies, **then** point `bunfig.toml` at it. Bun refuses every install while the configured scanner is not installed, so the order matters.

   ```toml
   [install.security]
   scanner = "fastvuln-bun-scanner"
   ```

> **Gap:** the package is not on npm until the first release. Until then, use it from a checkout of this repository as a workspace or `file:` dependency.

## What stops an install

| Finding | Level | Effect |
|---|---|---|
| Reported malicious package (OpenSSF `MAL-*`) | fatal | install cancelled, always |
| Vulnerability at or above `FASTVULN_FATAL_SEVERITY` | fatal | install cancelled |
| Any other vulnerability | warn | prompt in a terminal; exits non-zero in CI |
| No database, or one without npm data | error | install stopped |
| `fastvuln` missing, or a check slower than `FASTVULN_TIMEOUT_MS` | error | install stopped |
| Database older than its max age | warning | with `FASTVULN_FAIL_ON_STALE=1`, install stopped |

When the scanner gets no answer at all, nothing is installed. It is not a `--strict` gate: an unknown verdict passes, and a stale database only warns until you set `FASTVULN_FAIL_ON_STALE`.

## Configuration

| Variable | Default | Recommended | Meaning |
|---|---|---|---|
| `FASTVULN_FATAL_SEVERITY` | `none` | `high` | vulnerabilities at or above it cancel the install |
| `FASTVULN_FAIL_ON_STALE` | off | `1` | a stale database stops the install |
| `FASTVULN_MAX_AGE` | `48h` | `12h` on laptops, `4h` in CI | how old `verified_at` may be |
| `FASTVULN_BIN` | `fastvuln` on `PATH` | an absolute path | the binary the scanner runs |
| `FASTVULN_CACHE_DIR` | user cache dir | | where `fastvuln sync` keeps the database |
| `FASTVULN_TIMEOUT_MS` | `30000` | | stop a check that hangs |

## What it does not check

- Git, tarball, `file:` and `link:` dependencies: they resolve to specifiers no database can look up, so they are skipped.
- Unknown verdicts pass: a version fastvuln cannot parse, or one whose advisory range cannot be evaluated, is not blocked. The [CI gate](ci.md) with `--strict` catches those.
- A vulnerability whose advisory has no CVSS v3 score and no severity label ranks as `unknown`, below every threshold, so it warns.
