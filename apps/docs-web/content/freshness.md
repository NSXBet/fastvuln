---
title: Keep the database fresh
description: How old the database may be, how it stays current without anyone running sync, and how to watch it.
group: Operate
order: 1
icon: refresh-cw
---

# Keep the database fresh

A check is only as good as the database behind it. fastvuln keeps it current in three places, so nobody has to remember `fastvuln sync`: the publisher confirms the bundle every few minutes, a background job pulls it, and every install syncs first when the database is due.

## Two clocks

| Clock | Field | Who moves it | Decides |
|---|---|---|---|
| The publisher's | `verified_at` | every publisher run that confirms the bundle is current (every 10 minutes, later when GitHub's scheduler lags) | freshness: a database whose `verified_at` is older than `--max-age` is stale |
| This machine's | `checked_at` | every sync that reached the stream | whether a sync is due |

Freshness is the publisher's clock on purpose: a machine that synced a minute ago from a publisher that stopped a day ago holds day-old data. `fastvuln status` shows both:

```text
$ fastvuln status
database   /home/me/.cache/fastvuln/osv
status     fresh (max age 2h0m0s)
origin     osv, shards Go,PyPI,npm
data       verified by the publisher 7m12s ago (2026-12-08 18:41:44)
local      last reached the stream 3m2s ago (2026-12-08 18:45:54)
last sync  3m2s ago (2026-12-08 18:45:54) by timer, unchanged, 41.0 ms
```

For a script, `fastvuln status --json` prints the same state:

```sh
fastvuln status --json | jq -r '.database.status'
```

```text
fresh
```

<Diagram name="freshness" title="The states of the local database" />

## The max age is 2 hours

`check`, `scan`, the install hooks and the Bun scanner treat a database whose `verified_at` is older than 2 hours as stale: no finding exits `2`, and an install is refused. With the publisher stamping every 10 minutes, 2 hours leaves room for a slow scheduler and a missed run, and no more. `--max-age` (or `FASTVULN_MAX_AGE` for the hooks) changes it.

`FASTVULN_ALLOW_STALE=1` is the break-glass when the publisher is down and you must install anyway: the hooks warn instead of refusing, and still refuse malware and fatal vulnerabilities found in the old data.

## Sync at install

The install hooks, the wrappers and the Bun scanner sync in front of their check when the database is due; `check` and `scan` do the same with `--sync` (or `FASTVULN_SYNC=1`).

| Database | The sync asks the stream |
|---|---|
| missing | always |
| stale | at most once a minute, so a broken stream does not slow every install |
| fresh | when the last poll is older than 10 minutes (`--sync-after`) |

The request is conditional: an unchanged bundle costs one small round trip. A changed one downloads only the files that changed: a few kilobytes after one of the publisher's 10-minute updates, and the files of an ecosystem again, compressed, when the publisher rebuilds them (megabytes; the full build runs once a day). A sync that takes longer than 20 seconds (`--sync-timeout`, `FASTVULN_SYNC_TIMEOUT`) or fails is abandoned, and the check answers from the database already installed, whose freshness then decides. Concurrent installs share one sync through a lock in the database directory; the others wait for it instead of downloading the same bundle.

A sync never moves the database backwards: a bundle from the same origin that was built earlier than the installed one, or that moves any ecosystem's cursor back (an older delta of the same build), is refused, and `verified_at` never goes back. `fastvuln sync --force` installs it anyway.

## Sync in the background

```sh
fastvuln service install   # every 10 minutes; --interval 5m changes it
```

On Linux this writes a systemd user timer (`fastvuln-sync.timer`), on macOS a launchd agent (`dev.fastvuln.sync`), that runs `fastvuln sync` on the interval and catches up after boot or sleep; on Linux a random delay of up to a fifth of the interval keeps a fleet from hitting the stream at once. `fastvuln service print` shows the files without installing them, and `fastvuln service uninstall` removes them. With it, installs almost never wait for a download: the database is current before they start.

## Metrics

Every sync and every check appends one line to `events.jsonl` in the database directory: when, who ran it (`--trigger`: `cli`, `timer`, `install:bun`, `install:pnpm`, …), how long it took, the outcome, how many packages were checked, how many were vulnerable or malicious, the exit code, the data age and the ids of the advisories found. Package names are never written. The file is readable only by you and rotates at 4 MiB; `FASTVULN_NO_EVENTS=1` turns it off.

`fastvuln stats` summarises it, per trigger, over `--since` (24 hours by default):

| Table | Columns |
|---|---|
| syncs | count; skipped, unchanged, verified, installed and failed; files downloaded and files reused from the previous database; bytes downloaded; p50, p95 and max duration |
| checks | count; packages checked; p50 and p95 duration; microseconds per package; how many synced first (and the p95 of that sync); how many syncs failed; exits `0`/`1`/`2`; p95 of the data age |
| findings | the advisory ids found, by how many checks found them |

It answers: did syncs run and how long did they take, did any happen in the middle of an install, how long a check takes per install and per package, what was blocked and how old the data was when it answered. `--json` prints the same summary for a dashboard, `--events` the raw lines.
