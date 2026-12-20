---
title: How it works
description: From the OSV dumps to a lookup in memory, and what each step guarantees.
group: Explanation
order: 1
icon: cog
---

# How it works

fastvuln answers `vulnerable / not vulnerable / unknown` for an exact package version, from databases that live on your disk. The publisher builds the mandatory OSV database upstream. Your machine builds the optional Aikido database locally.

## The data path

<Diagram name="data-path" title="The data path, from OSV to a check" />

1. **OSV.** The publisher downloads the [OSV](https://osv.dev) dumps for the ecosystems it is configured for, then follows OSV's change feed every 10 minutes. OSV aggregates the GitHub Advisory Database, PyPA, the Go vulnerability database and the OpenSSF malicious packages list (the `MAL-*` records), among others.
2. **Build.** Each ecosystem becomes a shard: package names in a finite state transducer, the affected version ranges packed next to it, advisory metadata (ids, aliases, severity, malware or vulnerability) in a table. Withdrawn advisories are skipped.
3. **Publish.** Each file of the bundle is written to the stream (an OCI registry tag or an S3 prefix) compressed, as an immutable, content-addressed object. A file that did not change since the last publish is not uploaded again. Then a small pointer names every file with its SHA-256 and size, and the per-shard cursors.
4. **Sync.** `fastvuln sync` reads the pointer with a conditional request. When it changed, only the files the local database does not already hold are downloaded: after one of the publisher's 10-minute updates that is a few kilobytes. Every file, downloaded or kept, is checked against the manifest, and the database is built in a new directory that replaces the old one in a single rename. A check never sees a half-written database.
5. **Check.** `check` and `scan` map the relevant shards and look each version up. A check without sync uses no network and takes no writer lock.

## Aikido malware feed

`fastvuln sync` fetches the npm and PyPI [Aikido malware lists](https://malware-list.aikido.dev/) directly and builds them into a separate local database. It accepts only `MALWARE` rows. A row covers one exact version or all versions. Each file has its own cache validator. If either file fails, the last verified pair stays in use and a change in the other file waits for a successful sync.

Aikido is enabled by default. See [Sources](sources.md) for how to disable
it and what terms apply to each database.

## What a verdict means

- **vulnerable**: the version falls in a range of at least one advisory, or is listed explicitly. Advisories that alias each other (a GHSA and its CVE) are grouped into one finding. An Aikido match is a separate malware finding with ID `AIKIDO-MALWARE`, even if OSV also reports the same version.
- **not_vulnerable**: the database holds the package's ecosystem, the version parsed, and no range matched. A package name with advisories against other versions is not a finding.
- **unknown**: no honest answer. The ecosystem is missing from the database or unsupported, the version does not parse, or a range could not be evaluated. A missing ecosystem always fails a check (exit `2`); the other unknowns fail it only under `--strict`, so run gates with it. See the [exit codes](reference.md#exit-codes).

Within the snapshot the answer is deterministic: the same database and query always give the same verdict. The snapshot itself trails OSV by the publisher's schedule (10 minutes for changes) plus how often your machine syncs: every 10 minutes with the background sync, and before an install whose last poll is older than that.

## Freshness

Two timestamps tell different stories:

| Field | Set by | Stops moving when |
|---|---|---|
| `verified_at` | the publisher, when it confirms the live bundle is current (every run, every 10 minutes) | the publisher stopped |
| `checked_at` | your machine, when it last reached the stream | your machine cannot reach the stream |

`--max-age` (2 hours by default) compares against `verified_at`, so a laptop that synced an hour ago from a healthy publisher is fresh, and a CI runner that synced a minute ago from a publisher stalled since yesterday is not. How the database stays inside that window, at install and in the background, is in [Keep the database fresh](freshness.md).

## Size

Measured on 2026-12-20 with the published stream: npm, PyPI, Go and Packagist (about 1.8 million version ranges), bundle format 5, in a Linux container on an Apple M-series machine. The Aikido malware list was synced too, so each check also opens it:

| What | Result |
|---|---|
| Database on disk | 28 MB |
| First sync, download | 9.6 MB |
| `fastvuln check`, one package | ~12 ms per process, open included (median of 100 runs, p95 15.3 ms), ~20 MiB peak resident |
| `fastvuln check --stdin`, 10,000 queries | ~31 ms per process, open included (median of 20 runs) |

Opening a shard checks its package trie, so no query on it can panic or loop. For npm, PyPI and Go that check took opening from 0.7 ms to 6.6 ms on an Apple M-series machine. A long-running service pays it once.

Measured earlier, with npm, PyPI and Go and bundle format 4, on one Linux x86-64 machine:

| What | Result |
|---|---|
| Sync after an update that touches 5 packages per ecosystem, download | 3.5 kB |
| Open into the heap (a service) | ~25 ms, ~31 MiB Go heap |

The method and the raw numbers are in the repository's [benchmarks](https://github.com/NSXBet/fastvuln/blob/main/docs/benchmarks.md#the-cli-on-the-published-stream-format-5-four-ecosystems).

Building npm, PyPI, Go and Packagist straight from the OSV dumps takes about 20 seconds on a laptop. The design decisions behind all of this are recorded in the repository's [ADRs](https://github.com/NSXBet/fastvuln/tree/main/docs/adr).
