---
title: Keep the database fresh
description: How old the database may be, how it stays current without anyone running sync, and how to watch it.
group: How-to guides
order: 7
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
origin     osv-dumps
shards     Go,PyPI,npm
max age    2h0m0s
osv: fresh, age 8m12s, last sync 3m2s ago …, last error none, …
aikido: fresh, age 3m2s, last sync 3m2s ago …, last error none, …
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

`check`, `scan`, the install hooks and the Bun scanner treat the OSV database whose `verified_at` is older than 2 hours as stale: no finding exits `2`, and an install is refused. With the publisher stamping every 10 minutes, 2 hours leaves room for a slow scheduler and a missed run, and no more. `--max-age` (or `FASTVULN_MAX_AGE` for the hooks) changes it.

`FASTVULN_ALLOW_STALE=1` is the break-glass when the publisher is down and you must install anyway. Install gates warn instead of rejecting stale OSV data. Standalone `check` and `scan` still reject stale OSV data. Findings still count. A missing OSV database or ecosystem still blocks.

A stale, missing or failed Aikido feed warns but does not block on its own. A verified last-good feed still contributes malware findings. A corrupt or mismatched feed contributes none. See [Sources](sources.md) for the two databases and how to disable Aikido.

`status` and `stats` show one row per source, including when Aikido is
off. Their JSON `sources` entries include `age_seconds` and `last_sync`
when known. An error appears as `last_error_code`, never as raw error
text. The last successful local confirmation is still `checked_at`.
Status omits custom origins, which may contain private paths or tokens.

## Sync at install

When a local install integration runs a check, it syncs first if due.
`check` and `scan` do the same with `--sync` (or `FASTVULN_SYNC=1`).
The Action requires origin revalidation even with a fresh cache. See
the [protection contract](protection-contract.md#when-a-check-cannot-answer).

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

Manual and scheduled syncs refresh both sources by default. To keep
Aikido off for scheduled syncs, install the service with
`FASTVULN_SOURCES=osv`. Reinstalling with the variable unset keeps that
choice. Set `FASTVULN_SOURCES=osv,aikido` to turn the feed back on.

## Metrics

fastvuln keeps a log of what it did on this machine, for you to read. Nothing is sent anywhere. `fastvuln stats` and `fastvuln trace` read the log. `status` and `stats` read source health from the selected cache, even when metrics are disabled.

Every sync, check, scan, and package-manager wrapper records one best-effort line after it has an answer. The line shows when it started, its trigger, command and process durations, CPU time, peak memory, outcome, OSV finding counts, exit code, data age, and phases. The exit code reflects the full verdict, including optional feed findings. Early failures record an `error_code` from a fixed set.

The log never records package names, versions, paths, URLs, advisory IDs, or error messages. Recognized triggers are `cli`, `ci`, `timer`, `install:bun`, `install:composer`, `install:npm`, `install:npx`, `install:pip`, `install:pnpm`, `install:poetry`, `install:uv`, and `install:uvx`. Unknown values become `other`.

On Unix without the install proxy, a wrapper records its decision before handing off to the package manager and cannot report the tool's exit code. With the proxy on, `exit` records what the wrapper returned and `child_exit` records the tool's status when available. `proxy_verdict` is separate: `refused`, `no_answer`, or `no_refusal`. No refusal does not mean the proxy saw every download.

An Aikido sync adds a source entry to the same line. It contains only the source name, outcome, counts, and a fixed error code on failure. An optional feed failure does not change the OSV sync outcome.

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

`FASTVULN_LOG_DIR` puts it elsewhere. The log directory must belong to you and cannot be writable by group or other users on Unix. Symlinked directories and files are refused, as are daily files that are not private regular files. The daily file is selected when the record is written, not when the command starts.

The first logging command each UTC day attempts cleanup. If it fails or is interrupted, the next can retry. Cleanup deletes files older than 30 days (`FASTVULN_LOG_DAYS` changes this), then the oldest files if the total exceeds 32 MiB. It spares yesterday's, today's, and future-dated files. `FASTVULN_NO_EVENTS=1` disables metrics I/O, including cleanup.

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

`spans` are the phases. `start_us` counts from the start of the command, and `parent` is the index of the enclosing phase (`-1` for none). Concurrent phases can be added in completion order. A check records `flags`, `db.locate`, `refresh` (with `--sync`), `check` with `db.open`, `check.lookup` and `db.close` inside, and `report.render`. A scan also records `lockfile.parse`. `process_us` counts from the start of the program and `duration_us` from the start of the command. Windows does not report CPU time or peak memory.

Each sync attempt has a `sync.source` phase with its source and outcome. A stream sync records `sync.query` for the pointer, `sync.manifest` for the manifest, `sync.download` for staging files, `sync.verify` for opening the staged database, and `sync.install` for making it live. The manifest counts compressed bytes. Staging counts decoded bytes and files fetched, and files reused. Hashes checked while streaming are part of staging. An unchanged pointer does not download or install files.

An Aikido sync records `sync.fetch` for each feed request, with the ecosystem, body size, and status `"200"` or `"304"` when available. A 304 has zero bytes and files. When the pair changes, `sync.build` includes `build.read` for parsing the feeds, `build.fst` for each ecosystem, and `build.pack`. The two feeds are installed in one `sync.install` phase after verification. `sync --from osv` also records `build.download` for each ecosystem's dump.

With the install proxy enabled, `proxy.requests` counts all completed judgments by verdict. At most 16 `proxy.request` phases record a verdict (`allowed`, `refused`, or `no_answer`), upstream response bytes read, judgment time, and time spent getting upstream headers and reading the body. These policy verdicts do not report whether a download succeeded. Metadata and blind tunnels are not judged. No request URLs, hosts, package names, or versions appear in these phases.

`trace_id` and `span_id` follow [W3C trace context](https://www.w3.org/TR/trace-context/). fastvuln reserves `FASTVULN_TRACEPARENT` for a direct fastvuln parent. It never adopts generic `TRACEPARENT`, but preserves any value supplied by the caller for downstream tools. It does not forward `FASTVULN_TRACEPARENT` with metrics enabled. With metrics disabled it leaves both variables untouched.

### Reading it

`fastvuln stats` summarises it, per trigger, over `--since` (24 hours by default):

| Table | Columns |
|---|---|
| syncs | count; skipped, unchanged, verified, installed and failed; files downloaded and files reused from the previous database; bytes downloaded; p50, p95 and max duration. Actual sync attempts count, including the sync in front of a check (`--sync`). Help, invalid options, and local `sync --verify` do not count here or replace the last sync in `status` |
| checks | count; packages checked; p50 and p95 duration; microseconds per package; how many synced first (and the p95 of that sync); how many syncs failed; exits `0`/`1`/`2`; p95 of the data age |
| process | per kind of command: count; how many failed before an answer; p50, p95 and max of the whole process; p50 of the command itself and of the CPU time; p95 of the peak memory |
| phases | per kind of command and phase: count; p50, p95 and max; its share of the commands' time |

It answers: did syncs run and how long did they take, did any happen in the middle of an install, how long a check takes per install and per package and where that time goes, what was blocked and how old the data was when it answered. `--json` prints the same summary for a dashboard, with the format version of the lines it read and how many it skipped; `--events` streams the logged records as JSON lines. The summary uses fixed-size histograms for p50 and p95. Values below 128 in the reported units are exact. Larger estimates round down by less than 1.6%. Maxima and counts stay exact.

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

`--otlp` writes an OTLP JSON trace payload to stdout. It keeps the command and phase timing, trace relationships, and allowlisted attributes. It does not upload anything and cannot be combined with `--json`. With `--otlp`, `--last` must be at most 100 commands.

```sh
fastvuln trace --otlp --kind sync --last 20 > sync-traces.json
```

`FASTVULN_TIMINGS=1` prints the same tree to stderr after any check, scan or sync.

After the answer is ready, fastvuln encodes the metrics line. It waits up to 100 ms for the storage worker, then up to 10 ms for the optional timings worker. These budgets start when each worker runs. They are not a total cap on time after the answer. A write already in progress may finish after the wait. A log failure does not alter the answer or exit code.
