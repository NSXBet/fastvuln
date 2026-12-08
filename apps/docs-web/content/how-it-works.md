---
title: How it works
description: From the OSV dumps to a lookup in memory, and what each step guarantees.
group: Reference
order: 2
---

# How it works

fastvuln answers `vulnerable / not vulnerable / unknown` for an exact package version, from a database that lives on your disk. Everything expensive happens once, upstream, in the publisher.

## The data path

1. **OSV.** The publisher downloads the [OSV](https://osv.dev) dumps for the ecosystems it is configured for, then follows OSV's change feed every 10 minutes.
2. **Build.** Each ecosystem becomes a shard: package names in a finite state transducer, the affected version ranges packed next to it, advisory metadata (ids, aliases, severity, malware or vulnerability) in a table. Withdrawn advisories are skipped.
3. **Publish.** The bundle is written to the stream (an OCI registry tag or an S3 prefix) as an immutable, content-addressed object, then a small pointer names it with its SHA-256, size and per-shard cursors.
4. **Sync.** `fastvuln sync` reads the pointer with a conditional request. When it changed, the bundle is downloaded, checked against the pointer, every file checked against the manifest, and installed into a new directory that replaces the old one in a single rename. A check never sees a half-written database.
5. **Check.** `check` and `scan` map the shards into memory and look each version up: no network, no lock, microseconds per query.

## What a verdict means

- **vulnerable**: the version falls in a range of at least one advisory, or is listed explicitly. Advisories that alias each other (a GHSA and its CVE) are grouped into one finding. A malicious-package report (OpenSSF `MAL-*`) is its own kind, never folded into a vulnerability.
- **not_vulnerable**: the database holds the package's ecosystem, the version parsed, and no range matched. A package name with advisories against other versions is not a finding.
- **unknown**: no honest answer. The ecosystem is missing from the database or unsupported, the version does not parse, or a range could not be evaluated. Unknown is never reported as clean; see the [exit codes](reference.md#exit-codes).

Within the snapshot the answer is deterministic: the same database and query always give the same verdict. The snapshot itself trails OSV by the publisher's schedule (10 minutes for changes) plus your sync interval (an hour by default).

## Freshness

Two timestamps tell different stories:

| Field | Set by | Stops moving when |
|---|---|---|
| `verified_at` | the publisher, when it confirms the live bundle is current (at most hourly) | the publisher stopped |
| `checked_at` | your machine, when it last reached the stream | your machine cannot reach the stream |

`--max-age` compares against `verified_at`, so a laptop that synced yesterday from a healthy publisher is fresh, and a CI runner that synced a minute ago from a stalled one is not.

## Size

Measured on the full public catalog, in memory for the lookup structure:

| Ecosystems | Ranges | Heap |
|---|---|---|
| npm | 247,147 | 8.45 MB |
| npm + PyPI + Go | 1,013,170 | 17.55 MB |
| all 18 language ecosystems | 2,666,611 | 43.6 MB |

Building npm, PyPI and Go straight from the OSV dumps takes about 20 seconds on a laptop. The design decisions behind all of this are recorded in the repository's [ADRs](https://github.com/NSXBet/fastvuln/tree/main/docs/adr).
