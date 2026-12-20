# ADR-0018: The local metrics log records each command's phases, at no measurable cost

**Status:** Proposed

## Context

fastvuln keeps a local metrics log, read by `fastvuln stats`. Before this
decision it appended one JSON line per sync and per check to `events.jsonl`
inside the database directory. A review of that log found:

1. One number per command. A sync was one duration; nothing told the poll
   from the download, the verification or the install, nor a check's
   database open from its lookup.
2. The duration missed most of the process. `check` started its clock after
   opening the database: a check recorded about 200 µs of a process that
   lives about 2 ms.
3. A command that failed before it had a report (the database would not
   open) recorded nothing.
4. The log lived in one database's directory, while a check is about to read
   several databases, one per data source.
5. Rotation was by size, renamed the file, and ran only inside `DB.Sync`
   under the sync lock.
6. A check with `--sync` wrote two lines from one process: the sync's and
   the check's.
7. Nothing linked a wrapper to the check or the tool it starts.
8. `error` held free text, which can carry a home directory or a URL.

What logging cost was measured before deciding anything: the synchronous
append was 35 µs of a 2.03 ms check (medians of 400 interleaved runs of
`fastvuln check npm lodash 4.17.20` with and without `FASTVULN_NO_EVENTS=1`).
A process that lives 2 ms has no room for a background writer to pay off;
what matters is no syscall while the work runs and one write at the end.

## Decision

**A. Phases inside the line.** One process writes one line, with one
`write`. The line carries a flat `spans` array: `name`, `start_us` (from the
command's start), `dur_us`, `parent` (index in the array, `-1` for a root)
and optional `attrs`. The format version is 2. `kind` identifies the
invocation. `sync_attempt` says whether it entered SDK sync work, even if
the SDK decided to skip the poll. Help, invalid options and local
`sync --verify` still record the invocation but are not sync attempts.
`stats` and the last-sync field in `status` only count flagged attempts.
Records without the flag are not used to infer past sync attempts.

An inline sync is part of the check's `refresh` phase, with its outcome
also in the line's `outcome`, `error_code` and `sync_us`. It doesn't write
a line of its own, so `stats` counts it once under the check's trigger.

**B. A recorder.** `events.Recorder` collects spans in memory: `Start` and
`End` read the monotonic clock, take an uncontended mutex and append to a
slice made ahead, no syscall and no allocation (a test holds a span to zero
allocations). Spans started with `Start` nest by what is open; it is safe
for concurrent use, and goroutines that record side by side (a later
stage's per-request spans) name their parent with `StartIn` (a `-race`
test runs them). Methods on a nil `*Recorder` do nothing; it travels in a
`context.Context` (`events.WithRecorder`, `events.FromContext`), so the SDK's
`DB.Check` records `check`, `db.open`, `check.lookup` and `db.close` for a
caller that gives it one and costs a nil check otherwise. Span names are
constants, dot-separated and lowercase, declared in one place
(`events/span.go`): `flags`, `db.locate`, `refresh`, `lockfile.parse`,
`check`, `db.open`, `check.lookup`, `db.close`, `report.render`, plus the
sync, build and proxy phases below. Concurrent proxy details are appended
only once complete, using `RecordIn`. A parent precedes its children, but
concurrent spans may be listed in completion order.

**C. Privacy by construction.** The log records counts, durations, and
outcomes, never package names, versions, paths, advisory IDs, or error
messages. The trigger is one of `cli`, `ci`, `timer`, `install:bun`,
`install:npm`, `install:pip`, `install:pnpm`, `install:poetry`, `install:composer`, or
`install:uv`. Anything else is recorded as `other`. The recorder accepts
only declared phase names and attribute keys. Each key has a fixed type
and string attributes accept only the enum values for that key. A failure carries an
`error_code` from a closed set derived from typed errors: `timeout`, `dns`,
`network`, `http_4xx`, `http_5xx`, `checksum`, `rollback`, `backoff`, `disk`,
`lock`, `canceled`, `usage`, or `other`.

Finding and severity counts reflect OSV results only, including in the
lookup phase. The exit code still reports the full command's decision.

**D. Whole-process numbers.** Every line has `process_us` (from the main
package's initialisation to just before the write), CPU user and system time
and peak RSS from `getrusage` (unix; absent on Windows, behind a build tag),
the fastvuln version, OS and architecture. Counts and timing remain available to `stats`. The wrapper's line counts from the
process's start.

**E. Trace identity.** Each line has a `trace_id` (32 hex) and a `span_id`
(16 hex) from `math/rand`. Only `FASTVULN_TRACEPARENT`, reserved for a
direct fastvuln parent, can supply a trace and `parent_span_id`. This is
an unauthenticated hint for the user's local log. fastvuln never adopts
generic `TRACEPARENT` and never injects either value into package managers
or their install scripts. With metrics on, it removes the reserved
`FASTVULN_TRACEPARENT` from their environment and leaves any caller-provided
`TRACEPARENT` unchanged. With metrics off, it leaves both untouched.

**F. Where the log lives.** `events-YYYY-MM-DD.jsonl`, by UTC date, files
0600 in a 0700 directory, in the user's state directory, shared by every
database of the user: `$XDG_STATE_HOME/fastvuln/logs` (else
`~/.local/state/fastvuln/logs`) on Linux and the BSDs,
`~/Library/Logs/fastvuln` on macOS, `%LOCALAPPDATA%\fastvuln\logs` on
Windows. `FASTVULN_LOG_DIR` moves it; `events.Dir` and `DB.LogDir` name it.
It is not under the cache root: CI jobs save and restore
`FASTVULN_CACHE_DIR` (the GitHub Action does), which would carry logs from
machine to machine, and cache cleaners wipe it.

On Unix, new directories are 0700 and files 0600. The final log directory
and each daily file are opened with `O_NOFOLLOW`. The opened directory
must belong to the effective user and not be writable by group or others.
Daily files and the retention marker must be private, single-link regular
files owned by that user. Existing unsafe entries are refused, not
changed. On Windows, handle-relative operations refuse reparse points and
unsafe ownership or ACLs. The user, SYSTEM, and Administrators may have
write access. Reads and removals are relative to the checked directory
handle. Only private regular files with valid daily names are pruned.
The configured path's ancestors are not checked.

The CLI completes retention at most once per UTC day per log directory.
A private marker lock serializes attempts. The CLI marks the day only
after pruning succeeds, so an interrupted or failed prune can retry.
It removes
files older than 30 days (`FASTVULN_LOG_DAYS`, with out-of-range values
ignored), then the oldest while the directory holds more than
`MaxLogBytes` (32 MiB). Yesterday, today, and future dates are spared. The
append selects the daily file at write time, so a long `check --serve`
does not recreate the day its session began. There is no migration of
`events.jsonl`.

**G. Writing.** A shared finalizer writes one best-effort record after the
answer. It uses the command's exit code, including help, invalid flags,
`sync --verify`, and wrapper resolution or policy failures. A panic on
the command goroutine gets a best-effort record before the panic resumes.
On Unix an exec handoff records the wrapper's decision to proceed (0)
before replacement. A subsequent exec failure or the tool's eventual exit
cannot be reflected in that record. On Windows the wrapper waits for the
tool and records its returned exit.

After the verdict, the CLI prepares and encodes the event. It waits up to
100 ms for the storage and retention worker, then up to 10 ms for the
optional timings worker to render and write stderr. These are per-worker
budgets, not a total post-verdict cap. Each starts when its worker runs.
Metadata, encoding and worker dispatch are outside both budgets.
Workers check their deadline before appending, changing retention state,
or starting a timings write. A write already in progress cannot be
canceled and may finish after the wait. In-process callers that supply a
custom timings writer must allow for this before reusing it.
There is no fsync. Logging failures are silent
and do not change stdout or the verdict. A broken timings pipe is ignored.
`FASTVULN_NO_EVENTS=1` disables all metrics I/O, including retention.

A lock serializes the tail check and the append. One write call sends the
complete buffer with a trailing newline and, only after a torn tail, a
leading newline to separate the next record. A partial write is not
retried, and readers skip and count malformed or oversized lines.

Caps: `MaxSpans` (64) phases per recorder, `MaxLineBytes` (64 KiB) per
line, and `MaxLogBytes` (32 MiB) for retention. Encoding drops spans when
needed to fit a line and refuses the line if it still exceeds the cap.

The line is encoded by hand, not with `encoding/json`: on the first call in
a process `encoding/json` builds its reflection encoders for `Event`, about
80 µs, more than everything else the log does. A test holds the hand-written
output byte for byte to `encoding/json`'s, and readers decode with
`encoding/json`.

**H. Instrumented.** `check` and `scan` are instrumented end to end.
Each OSV or Aikido sync attempt has a `sync.source` parent reporting the
source and outcome, including a skipped or failed attempt. In an inline
sync these parents sit under `refresh`.

- Stream sync records pointer polling (`sync.query`), fetching and
  checking the manifest (`sync.manifest`), staging (`sync.download`),
  opening the staged database (`sync.verify`), and publishing the
  snapshot locally (`sync.install`). Manifest bytes are compressed.
  Staging counts decoded bytes, files fetched, and files reused. File
  hashes checked in flight remain part of staging. The final verification
  times the staged database's open check. Install includes the atomic
  update of `CURRENT`.
- Aikido records each `sync.fetch` with a closed `"200"` or `"304"`
  enum when available, plus byte and file counts. An unchanged pair
  does not rebuild. When the pair changes, one local build and one
  atomic swap cover both feeds.
- Local `sync.build` includes `build.download` and `build.read` for
  OSV dumps, or `build.read` for parsing Aikido feeds. Both record
  `build.fst` per ecosystem and `build.pack` for packing the bundle.
- With the install proxy enabled, `proxy.requests` counts all judgments
  completed by shutdown, by policy verdict. At most 16 request details
  (`proxy.request`) record the policy verdict, upstream response bytes
  read, judging time, and time spent in upstream round trips and body
  reads. Time writing to the client is not part of upstream time. A
  request still forwarding at shutdown may lack a detail. Metadata and
  opaque traffic do not produce judgment phases.

Wrappers record the SDK check and any inline refresh. Separate pip and uv
wrapper phases come after the wrapper changes land. `check --serve`
reports whole-session timing, not individual requests.

**I. Reading.** `stats` adds a table of the whole process per kind of command
(count, failed, p50/p95/max wall, command p50, CPU p50, RSS p95) and one per
phase (count, p50, p95, max, share of the commands' time), in text and in
`--json`, which also states the `format_version` it read and the
`skipped_lines` of another version or torn. `FASTVULN_TIMINGS=1` prints the
phase tree of the command that just ran to stderr. `fastvuln trace` prints
the trees of the most recent lines. It accepts `--last N`, `--kind
check|sync`, and either `--json` or `--otlp`. The latter writes an
[OTLP JSON trace payload](https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding)
to stdout. A command becomes a span with its recorded IDs and parent.
Phase span IDs are derived from the command identity and phase index.
The export preserves nesting and types and rechecks names and attributes
against the allowlist. It has no exporter transport and sends nothing.
`trace --otlp` rejects `--last` above 100 before reading the log. This
bounds the number of records and spans buffered for JSON encoding.
The trace reader retains at most the requested matches while scanning.
Both readers escape terminal controls in rendered strings.
`stats --events` streams every matching record. The summary keeps
counters and bounded histograms
per fixed group. p50 and p95 are exact below 128 in their reported units,
and otherwise use a bucket lower bound less than 1/64 below the exact
value. Maxima and counts stay exact.

**J. No new dependency.** Secure handle operations use the SDK's existing
`golang.org/x/sys` dependency. OTLP conversion uses the Go standard
library only. `trace` reads existing records, with no change to the
command's write path or log format.

## Alternatives considered

- **A background writer, or a write per span.** A check lives 2 ms and its
  append cost 35 µs; a writer thread cannot beat one write at the end, and a
  line per span multiplies the writes and needs a reader to join them.
- **OpenTelemetry's SDK and exporters.** A dependency tree for a process that
  lives 2 ms, and an exporter is a way out of the machine, which the log must
  not have. The line borrows trace context's ids so it can be joined with a
  caller's trace later, by the caller.
- **`encoding/json` for the line.** Measured with it: the log cost 91 and
  98 µs in two runs of 400 (against 31 and 41 µs for the old line), and the
  first `Marshal` of an `Event` alone took 70 to 114 µs in a fresh process.
- **The log under the cache root** (`<cache root>/logs`), the first
  version of this decision: CI caches and cache cleaners treat the cache as
  disposable and portable, which a log is not.
- **Pruning on every command.** A directory walk would put retention on
  every check's exit path. The marker limits that cost to the first
  logging command of the day.
- **A synchronous append on the main goroutine.** Measured no cheaper than
  the goroutine (19 to 36 µs against 26 to 33 µs for a cold write); the
  goroutine keeps a hung disk from holding an install for longer than the
  cap.
- **Keeping the sync line of `check --sync`.** Two lines from one process,
  two writes, and a sync counted from two places.

## Consequences

Cost: `fastvuln check --cache-dir <dir> --max-age 100000h npm lodash
4.17.20` on a synced database, built from this change and from its base,
with the four configurations interleaved in every round, medians. The log's
cost is the median with it minus the median with `FASTVULN_NO_EVENTS=1`.

| Run | Before: on / off | Cost | After: on / off | Cost |
|---|---|---|---|---|
| 1, 600 rounds, load ~14 | 2.067 / 2.016 ms | 52 µs | 2.074 / 2.032 ms | 42 µs |
| 2, 600 rounds, load ~13 | 2.158 / 2.073 ms | 85 µs | 2.135 / 2.083 ms | 52 µs |
| 3, 600 rounds, load ~6 (*) | 2.520 / 2.427 ms | 94 µs | 2.529 / 2.391 ms | 139 µs |
| 4, 600 rounds, load ~6 (*) | 2.581 / 2.492 ms | 88 µs | 2.595 / 2.511 ms | 83 µs |
| 5, 800 rounds, load ~7 (*) | 2.430 / 2.324 ms | 105 µs | 2.399 / 2.316 ms | 83 µs |

Runs 1 and 2 are on base `00cfa05`, before the log moved to the state
directory and the recorder took its mutex; runs 3 to 5 (*) are on the final
tree, base `5a80c7e`, while other jobs kept six cores busy, which raised the
old log's own cost from 52 to 85 µs to 88 to 105 µs. Across the runs the new
line costs what the old one did; it stayed within the 100 µs budget in four
runs of five, and run 3 missed it by 39 µs in the same noise that put the
old line at 94 µs. Builds were plain `go build`, so the version comes from
`debug.ReadBuildInfo`, some 10 µs a release build (`-X main.version`) does
not pay.

The review re-ran the same interleaved check benchmark against `d1346c2`.
In an initial 800-round run, the baseline was 2.103 / 2.059 ms with metrics
on/off (44 µs), and the hardened log was 2.114 / 2.068 ms (45 µs before
rounding). On the final tree, another 800 rounds measured 2.112 / 2.062 ms
(50 µs) against 2.129 / 2.067 ms (62 µs).

### Cost of the sync, build and proxy phases

The measurement compared stage 14 with `c3c8f85`, the parent of the
stage-14 commits at measurement time. That comparison isolates stage 14.
It does not measure the later rebased branch. The run used Linux/amd64
and Go 1.25.0.
Both binaries used `go build -buildvcs=false -tags fastvuln_e2e` with
the same fixed build version. OSV and both Aikido feeds came from the
loopback E2E fixture server. Both binaries read the same warm database
and wrote to the same warm log directory per workload. A Python runner
measured each child from spawn to exit with stdout and stderr discarded.
After 24 warm-up rounds, 600 rounds rotated all four configurations
(base and stage 14, each with metrics on and off) and all three workloads.
Off means `FASTVULN_NO_EVENTS=1`. One-minute system load stayed near 3–4.

| Workload | Base on / off | Stage 14 on / off | Added with metrics on | 95% bootstrap interval for added cost |
|---|---:|---:|---:|---:|
| Check a vulnerable npm package, no inline sync | 2176.68 / 2131.34 µs | 2175.22 / 2111.59 µs | −1.46 µs | −28.62 to +42.45 µs |
| Unchanged sync, poll forced by `--min-interval 0` | 6687.34 / 6609.34 µs | 6691.89 / 6613.33 µs | +4.55 µs | −40.52 to +49.72 µs |
| No-change sync within the usual minimum interval | 2157.79 / 2075.63 µs | 2149.60 / 2098.07 µs | −8.18 µs | −36.90 to +36.97 µs |

Values are wall-clock medians. The percentile bootstrap resampled the
600 paired rounds with replacement 20,000 times per workload and
recomputed the difference of medians each time. All intervals include
zero. The observed check overhead and its interval were below the
100 µs added-median budget in this run. They do not guarantee it on other runs or
machines. The check's metrics-on minus metrics-off gap increased by
18.29 µs (95% interval −21.83 to +70.28 µs). Installing syncs and
install proxy requests were not benchmarked.

- `stats` and `trace` show where a check's time goes without sharing trace
  identity with package managers or their scripts.
- A failed command is visible, by cause, without reading free text.
- `process_us` starts at the main package's initialisation: the exec and the
  Go runtime's start before it are not in it (the CPU time from `getrusage`
  is). On a 2 ms check that is most of what remains unmeasured.
- A reader of format 1 lines finds none: they were never released.
- The log does not record individual requests in a `check --serve` session.
