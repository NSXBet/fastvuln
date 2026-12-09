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
and optional `attrs`. The format version is 2. The sync of `check --sync` is
the line's `refresh` phase, its outcome an attribute and the line's
`outcome`, `error_code` and `sync_us`; it no longer writes a sync line of
its own. `stats` counts it as a sync of the check's trigger, from the check's
line, so it is counted once.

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
`check`, `db.open`, `check.lookup`, `db.close`, `report.render`.

**C. Privacy by construction.** The log records counts, durations, outcomes
and advisory ids, never package names, versions or paths. A span attribute is
an integer, a boolean or an `events.Value`, a string type whose values are
declared constants; no constructor takes a free string. `advisories` stays a
top-level field, as before. A failure carries an `error_code` from a closed
set derived from the errors the code returns: `timeout`, `dns`, `network`,
`http_4xx`, `http_5xx`, `checksum`, `rollback`, `backoff`, `disk`, `lock`,
`canceled`, `usage`, `other`. The `error` text stays, clipped to 200 bytes,
with the cache root and a scanned directory replaced by `<dir>` and the home
directory by `~`; a usage error keeps no text at all, since it may quote
input. The text never leaves the local line: `stats --events`, `trace
--json`, `status --json` and the printed trees carry the code only.

**D. Whole-process numbers.** Every line has `process_us` (from the main
package's initialisation to just before the write), CPU user and system time
and peak RSS from `getrusage` (unix; absent on Windows, behind a build tag),
the fastvuln version, OS and architecture. The existing fields stay, so
`stats` reads old columns from new lines. The wrapper's line counts from the
process's start.

**E. Trace identity.** Each line has a `trace_id` (32 hex) and a `span_id`
(16 hex), from `math/rand` (unique enough to join lines, and no syscall). A
valid W3C `TRACEPARENT` in the environment gives the line its trace id and
`parent_span_id`; the CLI sets `TRACEPARENT` to its own span before anything
else, shims included, so the tool a wrapper or a shim execs, and the check a
hook starts during that install, join the trace.

**F. Where the log lives.** `events-YYYY-MM-DD.jsonl`, by UTC date, files
0600 in a 0700 directory, in the user's state directory, shared by every
database of the user: `$XDG_STATE_HOME/fastvuln/logs` (else
`~/.local/state/fastvuln/logs`) on Linux and the BSDs,
`~/Library/Logs/fastvuln` on macOS, `%LOCALAPPDATA%\fastvuln\logs` on
Windows. `FASTVULN_LOG_DIR` moves it; `events.Dir` and `DB.LogDir` name it.
It is not under the cache root: CI jobs save and restore
`FASTVULN_CACHE_DIR` (the GitHub Action does), which would carry logs from
machine to machine, and cache cleaners wipe it.

Retention replaces rotation, from the call that rotated before (one line in
`DB.Sync`): files older than 30 days go (`FASTVULN_LOG_DAYS`), then the
oldest while the directory holds more than `MaxLogBytes` (32 MiB). Today's
and yesterday's files are never deleted nor truncated, a day of margin for
a process writing across midnight UTC. Pruning takes no lock (two
databases' syncs may prune at once): both list the same files and delete
them in the same order, so together they delete what one would, and never
a file of those two days. There is no migration of `events.jsonl`: fastvuln
had no release that wrote it.

**G. Writing.** The answer is printed first; then one function, `emit`,
encodes the line and writes it, on every exit path: a command's return to
`os.Exit`, `fail`'s `os.Exit`, before a wrapper execs the real tool, and an
early failure. The write runs in a goroutine that the main goroutine waits
for at most 10 ms, some 300 times the 35 µs a write takes; past that the
line is dropped and the exit code is the same. No fsync. A test runs each
exit as a real process and counts exactly one line. `FASTVULN_NO_EVENTS=1`
disables everything, the `TRACEPARENT` export included.

Caps, as named constants: `MaxSpans` (64) spans per line, past which a span
is counted in `dropped_spans`; `MaxLineBytes` (64 KiB) per line, past which
the spans go, then advisories from the end (`truncated`); `MaxLogBytes`
(32 MiB) for the directory.

The line is encoded by hand, not with `encoding/json`: on the first call in
a process `encoding/json` builds its reflection encoders for `Event`, about
80 µs, more than everything else the log does. A test holds the hand-written
output byte for byte to `encoding/json`'s, and readers decode with
`encoding/json`.

**H. Instrumented.** `check` and `scan` end to end (flags, database,
lockfiles, refresh, the SDK's check, rendering). `sync`, `check --serve` and
the wrappers write the new format with whole-command numbers; their phases
come later, with the sync and wrapper changes they depend on. Judging (the
exit code, the wrappers' policy) is a few comparisons and is not a phase.

**I. Reading.** `stats` adds a table of the whole process per kind of command
(count, failed, p50/p95/max wall, command p50, CPU p50, RSS p95) and one per
phase (count, p50, p95, max, share of the commands' time), in text and in
`--json`, which also states the `format_version` it read and the
`skipped_lines` of another version or torn. `FASTVULN_TIMINGS=1` prints the
phase tree of the command that just ran to stderr; `fastvuln trace [--last N]
[--kind check|sync] [--json]` prints the trees of the most recent lines.

**J. No dependency.** The standard library only.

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
- **A lock around pruning.** A lock file in the log directory, shared by
  every database, for a deletion that is idempotent and ordered; the day of
  margin keeps the files being written out of reach without it.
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

- `stats` and `trace` say where a check's time goes; a slow install can be
  traced across the wrapper, the tool and the hook.
- A failed command is visible, by cause, without reading free text.
- `process_us` starts at the main package's initialisation: the exec and the
  Go runtime's start before it are not in it (the CPU time from `getrusage`
  is). On a 2 ms check that is most of what remains unmeasured.
- A reader of format 1 lines finds none: they were never released.
- The sync's phases (poll, download, verify, install), the wrappers' and
  `check --serve`'s per-request phases are left to the changes that rewrite
  those paths; `MaxSpans` bounds what they can add.
