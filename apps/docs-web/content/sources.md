---
title: Sources
description: Where fastvuln gets advisories and how to check each source's health.
group: Reference
order: 3
icon: database
---

# Sources

fastvuln checks packages against two separate local databases. The CLI uses
both by default. Checks use the data already on disk unless they sync first.

| Source | What fastvuln indexes | Required? |
|---|---|---|
| `osv` | Vulnerability and malware advisories from OSV | Yes |
| `aikido` | npm and PyPI rows marked `MALWARE` | No |

## Data and terms

[OSV](https://osv.dev/) aggregates advisories from sources such as the
GitHub Advisory Database, PyPA, the Go vulnerability database, and the
OpenSSF malicious packages list. fastvuln builds its published bundle from
the OSV dumps and change feed. The advisory data retains the terms of its
upstream sources. The fastvuln code licence does not cover that data.

Each machine downloads the npm and PyPI lists from [Aikido's own feed
address](https://malware-list.aikido.dev/). The data has been described as
commercially licensed, but no written licence is recorded. fastvuln treats
the feed as non-redistributable and does not redistribute the database it
builds from it. Check Aikido's terms to see whether they allow your use.

Aikido rows cover one exact version or all versions of a package. fastvuln
drops rows that are not marked `MALWARE`. It installs the two lists as one
snapshot. If either list fails to refresh, the previous pair stays installed.

## Freshness and opt-out

The default age limit is 2 hours. OSV age comes from the publisher's last
confirmation, or the build time for a database built locally from OSV.
Aikido age comes from the last sync that verified the pair on this machine.

OSV is mandatory. Without an active finding, `check` and `scan` exit `2`
if the OSV database is stale or missing, or if it lacks a shard for a
supported ecosystem you query. An active finding from either source exits
`1`, even if OSV has no shard for that ecosystem.

If Aikido is stale, missing, or fails to refresh, the CLI warns. A verified
last-good Aikido snapshot can still report malware. It cannot fill a gap in
OSV coverage. A corrupt or mismatched Aikido snapshot contributes nothing.
See [Keep the database fresh](freshness.md) for the age limit and install
gate settings.

Set this in the environment of fastvuln and its hooks to skip both fetching
and checking Aikido. It does not remove the existing snapshot.

```sh
export FASTVULN_SOURCES=osv
```

For background sync, set it when you install the [sync service](freshness.md#sync-in-the-background).

## Source health

`fastvuln status` and `fastvuln stats` show OSV and Aikido separately.
Each row shows the state (`fresh`, `stale`, `missing`, `failed`, or `off`),
the age, the last sync time, and the last error class when known. Aikido's
row also shows how many rows were dropped from its installed pair. It
still appears as `off` when disabled.

With `--json`, these rows are in `sources`. `verified_at` is the timestamp
used to calculate `age_seconds`. `checked_at` is the last successful local
confirmation. `last_sync` can be the time of a failed attempt. `last_error_code`
is a fixed class, not the raw error message. `stats` adds logged sync
totals and failures over its selected time window. Its JSON includes
counts by trigger and outcome, bytes, files, and reused files per source.

## Sources in reports

Select schema v2 to get a `source` field on each finding, including
suppressed findings. The value is `osv` or `aikido`.

```sh
fastvuln scan --schema-version 2 .
```

Aikido findings use the ID `AIKIDO-MALWARE`. They stay separate from OSV
findings even when both sources flag the same version. The v2 report's
`sources` array shows source health, age when known, whether the source
answered at least one lookup before exceptions, and whether coverage was
reduced. See the [JSON report reference](reference.md#json-report).

For contributors, see [How to add a source](add-a-source.md).
