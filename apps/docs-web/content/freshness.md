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

fastvuln keeps a log of what it did on this machine, for you to read. Nothing is sent anywhere: the log is a file, and only `fastvuln stats` and `fastvuln trace` read it.

Every sync, check and scan writes one line, once its answer is out: when, who ran it (`--trigger`: `cli`, `timer`, `install:bun`, `install:pnpm`, …), how long the command and the whole process took, the CPU time and peak memory, the outcome, how many packages were checked, how many were vulnerable or malicious, the exit code, the data age, the ids of the advisories found, and the phases the time went to. A command that fails before it has an answer writes its line too, with an `error_code`: `timeout`, `dns`, `network`, `http_4xx`, `http_5xx`, `checksum`, `rollback`, `backoff`, `disk`, `lock`, `canceled`, `usage` or `other`.

Package names, versions and paths are never written. Phases carry only numbers, true or false, and a fixed set of words (`fresh`, `stale`, `installed`, `failed`, …); the one free text, the error message of a failure, is cut to 200 characters, with your home directory written `~` and the cache directory left out, and it never leaves the file: `stats`, `trace` and `status --json` show the error code instead.

### Where it is

The log is a file per day, by UTC date, in your user state directory, shared by every database you use. It is not in the cache: a CI job that saves and restores the cache does not carry the log with it, and clearing the cache keeps it.

| System | Directory |
|---|---|
| Linux, BSD | `$XDG_STATE_HOME/fastvuln/logs`, else `~/.local/state/fastvuln/logs` |
| macOS | `~/Library/Logs/fastvuln` |
| Windows | `%LOCALAPPDATA%\fastvuln\logs` |

```text
~/.local/state/fastvuln/logs/events-2026-12-09.jsonl
```

`FASTVULN_LOG_DIR` puts it elsewhere. The directory is readable only by you, the files too. A sync deletes the files older than 30 days (`FASTVULN_LOG_DAYS` changes it), and the oldest ones first while the directory holds more than 32 MiB; never the files of today and yesterday, which a running command may still be writing. `FASTVULN_NO_EVENTS=1` turns the log off.

### A line

One line is one command, as JSON. This one, spread over several lines here, is a check that found lodash 4.17.20 vulnerable:

```json
{"v": 2, "kind": "check", "at": "2026-12-09T03:45:11.331548135Z",
 "trigger": "cli", "duration_us": 228,
 "trace_id": "306f64fa20224427bc25cb89dc3b1c8e",
 "span_id": "db5c1ecfd553cd7d",
 "process_us": 240, "cpu_user_us": 1121, "cpu_sys_us": 1123,
 "max_rss_kb": 14296, "fastvuln_version": "1.0.0",
 "os": "linux", "arch": "amd64",
 "queries": 1, "vulnerable": 1, "exit": 1, "database": "fresh",
 "age_seconds": 5915,
 "advisories": ["GHSA-35jh-r3h4-6jhm", "GHSA-r5fr-rjxr-66jc"],
 "severities": {"high": 2},
 "spans": [
  {"name": "flags", "start_us": 2, "dur_us": 7, "parent": -1},
  {"name": "db.locate", "start_us": 9, "dur_us": 0, "parent": -1},
  {"name": "check", "start_us": 11, "dur_us": 209, "parent": -1,
   "attrs": {"status": "fresh"}},
  {"name": "db.open", "start_us": 11, "dur_us": 161, "parent": 2,
   "attrs": {"ecosystems": 1}},
  {"name": "check.lookup", "start_us": 172, "dur_us": 24,
   "parent": 2,
   "attrs": {"queries": 1, "vulnerable": 1, "unknown": 0}},
  {"name": "db.close", "start_us": 197, "dur_us": 22, "parent": 2},
  {"name": "report.render", "start_us": 221, "dur_us": 7,
   "parent": -1, "attrs": {"json": false}}]}
```

`spans` are the phases, in the order they started: `start_us` counts from the start of the command, `parent` is the index of the enclosing phase (`-1` for none). A check goes through `flags`, `db.locate`, `refresh` (the sync of `--sync`), `check` with `db.open`, `check.lookup` and `db.close` inside, and `report.render`; a scan reads its lockfiles in `lockfile.parse` first. `process_us` counts from the start of the program, `duration_us` from the start of the command; the CPU time and the peak memory are not recorded on Windows.

`trace_id` and `span_id` follow [W3C trace context](https://www.w3.org/TR/trace-context/). Started with a `TRACEPARENT` in its environment, fastvuln joins that trace (`parent_span_id`), and it passes its own `TRACEPARENT` to what it starts: the package manager behind a wrapper, and so the check a hook runs during that install, land in one trace.

### Reading it

`fastvuln stats` summarises it, per trigger, over `--since` (24 hours by default):

| Table | Columns |
|---|---|
| syncs | count; skipped, unchanged, verified, installed and failed; files downloaded and files reused from the previous database; bytes downloaded; p50, p95 and max duration. The sync in front of a check (`--sync`) counts here too, once |
| checks | count; packages checked; p50 and p95 duration; microseconds per package; how many synced first (and the p95 of that sync); how many syncs failed; exits `0`/`1`/`2`; p95 of the data age |
| process | per kind of command: count; how many failed before an answer; p50, p95 and max of the whole process; p50 of the command itself and of the CPU time; p95 of the peak memory |
| phases | per kind of command and phase: count; p50, p95 and max; its share of the commands' time |
| findings | the advisory ids found, by how many checks found them |

It answers: did syncs run and how long did they take, did any happen in the middle of an install, how long a check takes per install and per package and where that time goes, what was blocked and how old the data was when it answered. `--json` prints the same summary for a dashboard, with the format version of the lines it read and how many it skipped; `--events` prints the lines, without the error messages.

`fastvuln trace` prints the phases of the last command, `--last 5` of the last five, `--kind sync` only syncs, and `--json` the lines themselves:

```text
$ fastvuln trace
check 2026-12-09 00:45:11.331 by cli, exit 1: command 0.228 ms, ...
  trace 306f64fa20224427bc25cb89dc3b1c8e span db5c1ecfd553cd7d
  phase            start ms         ms
  flags               0.002      0.007
  db.locate           0.009      0.000
  check               0.011      0.209  status=fresh
    db.open           0.011      0.161  ecosystems=1
    check.lookup      0.172      0.024  queries=1  vulnerable=1  unknown=0
    db.close          0.197      0.022
  report.render       0.221      0.007  json=false
```

`FASTVULN_TIMINGS=1` prints the same tree to stderr after any check, scan or sync.

Writing the line costs about a tenth of a millisecond of a 2 ms check, as much as the log cost before it had phases: the phases are kept in memory while the command runs, and the line is written in one write once the answer is printed. A disk that does not take it within 10 ms loses the line, not the install's time.
