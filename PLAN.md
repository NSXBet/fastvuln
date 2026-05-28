# fastvuln — v1 implementation plan

> **Status: historical.** This file is the phased plan that drove v1, preserved
> as a record of *what was built, in what order, and why*. It is not a live
> to-do list. For current state and open follow-ups read [HANDOFF.md](./HANDOFF.md);
> for ongoing design rationale read [IDEA.md](./IDEA.md).

Companion to [IDEA.md](./IDEA.md). The design doc says *what* and *why*; this doc says
*in what order* and *how do we know each step is done*. Out of scope: deploy, packaging,
release pipeline beyond CI (those happen after v1 functionally lands).

**Definition of done for v1**: every phase below merged on `main`, with every CI check
green, every exit-criterion test passing, and a developer able to clone the repo, run
`mise install && make bootstrap && make ci`, and get a green run on a clean laptop.

---

## Sequencing principles

- **Every phase ends green.** No "stack of WIP". Each phase is mergeable and useful
  even if the next phase never lands.
- **Tests come with the code that produces them**, not in a "testing phase" at the end.
- **Make CI hard early.** The lint + test job lands in Phase 0; new phases add jobs but
  never weaken existing ones.
- **Fixtures, not the internet.** Every phase that touches data uses checked-in OSV
  fixtures. Real OSV is exercised only in a single, opt-in nightly job (Phase 11).
- **No phase introduces a public API it doesn't immediately use.** No speculative
  surface area.

---

## Phase 0 — Repo skeleton + dev loop (≈0.5 day)

**Deliverable**: a repo where `make ci` runs lint + a trivial test and goes green
locally and in GitHub Actions.

Files:
- `.tool-versions` (go, golangci-lint, gofumpt, benchstat, syft, cosign)
- `Makefile` with `bootstrap`, `lint`, `fmt`, `test`, `ci` targets
- `.golangci.yml` (start strict: `errcheck`, `gosimple`, `staticcheck`, `govet`,
  `ineffassign`, `unused`, `gofumpt`, `revive`, `gocritic`, `bodyclose`, `errorlint`,
  `gocyclo`)
- `go.mod` at `github.com/NSXBet/fastvuln`
- `LICENSE` (Apache-2.0), `CONTRIBUTING.md` (stub), `CODE_OF_CONDUCT.md`
- `.github/workflows/ci.yml` with `lint` + `test` jobs, both calling `make`
- `.editorconfig`, `.gitattributes`, `.gitignore`
- `doc.go` with package comment (so `go test ./...` has something to chew on)

**Exit criteria**:
- `mise install && make bootstrap && make ci` green on a clean checkout
- CI green on a PR
- Branch protection on `main` requires `lint` and `test`

---

## Phase 1 — Generic filter engine (`fastvuln/filter`) (≈1.5 days)

**Deliverable**: a reusable, sharded probabilistic set library with no OSV knowledge.

Scope:
- `Filter`, `Snapshot`, `Builder`, `Stats`, `ShardStats` types
- `MayContain(shard, key) (bool, error)`, `HasShard`, `Shards`, `Stats`
- `ErrShardNotLoaded` typed error
- Per-shard `bits-and-blooms/bloom/v3` wrapped behind an internal interface
- Builder accepts a stream of `Entry{Shard, Key}` and configurable per-shard FPR
- Deterministic build: same entries → byte-identical bitset (sorted insertion order)
- Zero allocations on `MayContain` (verified by `testing.AllocsPerRun`)

Tests:
- Unit: known-positive, known-negative, FPR within configured × 1.5 over 100k entries
- Unit: `ErrShardNotLoaded` on unknown shard
- Unit: deterministic build (build twice, `bytes.Equal` the bitsets)
- Property test: zero false negatives over 1M random entries
- Microbench: `MayContain` < 100 ns/op, 0 allocs/op

**Exit criteria**: `go doc ./filter` reads as a finished package; `make test` and
`make test-property` green; `make bench` shows hot-path within budget.

---

## Phase 2 — Snapshot codec (≈0.5 day)

**Deliverable**: stable on-disk format for a `Snapshot`, with a versioned header and
per-shard provenance.

Scope:
- Header: magic `"FVLN"` + format version + hash-family ID + length-prefixed metadata
  (JSON) + per-shard sections (each: shard name + bitset bytes + CRC32C)
- `Snapshot.WriteTo(io.Writer)` / `ReadFrom(io.Reader)`
- Per-shard provenance row: `{generation, crc, last_modified_cursor, built_at}`
- Refuses to load on magic mismatch, version mismatch, or CRC failure
- Optional zstd framing behind a flag (default off in Phase 2; flipped on in Phase 9)

Tests:
- Round-trip: build → write → read → byte-equal `Stats`
- Corruption: flip a bit → read fails with a typed error
- Forward-compat: an unknown trailing section is tolerated; unknown core section is rejected
- Microbench: cold-start (file read + parse) of the OSV fixture < 50 ms

**Exit criteria**: snapshot files written by tests are committed to `testdata/` and
read by later phases.

---

## Phase 3 — Static source + builder integration (≈0.5 day)

**Deliverable**: `fastvuln.StaticSource` reads OSV JSON files from a directory; builder
turns it into a snapshot.

Scope:
- `Source` interface as in IDEA §2.3 (`Name`, `Shards(ctx)`, `Fetch(ctx, shards)`)
- `StaticSource{Root: "testdata/osv-fixtures"}` walks `<ecosystem>/*.json`
- Minimal OSV parser: extract `affected[].package.ecosystem` and `affected[].package.name`
  — that's all v0.1 needs
- `testdata/osv-fixtures/` with curated samples: npm (≥20 records), PyPI (≥10), Go (≥10),
  one record that affects multiple ecosystems

Tests:
- Unit: known vulnerable packages return `MayContain == true`; random non-listed
  packages mostly return `false` (within FPR)
- Unit: `Shards()` reflects fixture directories
- Unit: shard-selection — request only `npm`, assert builder never opens PyPI files
  (use a counting `os.DirFS` wrapper)

**Exit criteria**: end-to-end pipeline (`StaticSource → Builder → Snapshot → Filter`)
demonstrably works in tests.

---

## Phase 4 — OSV HTTP source (≈1 day)

**Deliverable**: `OSVHTTPSource` fetches per-ecosystem `all.zip` from
`storage.googleapis.com/osv-vulnerabilities/`, validates CRC32C, parses on the fly.

Scope:
- `OSVHTTPSource{BaseURL, HTTPClient, MirrorURL}`
- `Shards(ctx)`: fixed list (compile-time constant of supported OSV ecosystems)
- `Fetch(ctx, shards)`:
    - `HEAD <shard>/all.zip` to grab `x-goog-generation` and `x-goog-hash`
    - `GET`, stream-unzip, stream-parse, emit `Entry`s
    - verify CRC32C against header at the end of the stream
- Respects `context.Context` for timeouts/cancellation
- Retries with exponential backoff on 5xx/timeout (cap configurable)

Tests:
- Integration using `httptest.Server` serving fixture ZIPs
- 5xx then 200: retry succeeds
- Truncated body: CRC mismatch → typed error, no entries emitted
- Cancel mid-stream: returns promptly, no goroutine leaks (verified with `goleak`)

**Exit criteria**: same pipeline as Phase 3, swap `StaticSource` for `OSVHTTPSource`
backed by `httptest`, identical results.

---

## Phase 5 — Manager, refresh loop, hot-swap (≈1 day)

**Deliverable**: `fastvuln.Manager` with `atomic.Pointer[snapshot]` swap, periodic
refresh, on-disk snapshot persistence.

Scope:
- `New(ctx, Config) (*Manager, error)` per IDEA §2.2
- `Manager.Filter()` returns the current `*Filter` (no lock, no atomic on the hot path
  by caching a local pointer)
- `Manager.Refresh(ctx)`: build → swap → persist (best-effort)
- Background refresh loop driven by `RefreshInterval`
- Failure handling: refresh error is logged + metric'd, **old snapshot stays live**
- Per-shard errgroup with partial-success semantics
- `Close()` stops the loop, flushes the snapshot

Tests:
- Concurrent reads during refresh: no torn reads (race detector + parallel goroutines
  reading while Refresh runs)
- Failing source: previous snapshot still serves; `Stats().BuiltAt` unchanged
- Persistence: kill the manager, restart with same `SnapshotPath`, assert warm start
  serves the same data (and `cold-start < 50ms`)

**Exit criteria**: a Go example program (used in `examples/`) loads, queries, and
refreshes happily.

---

## Phase 6 — Incremental refresh via `modified_id.csv` (≈1 day)

**Deliverable**: refreshes are bandwidth-cheap in steady state.

Scope:
- `OSVHTTPSource.Delta(ctx, shard, cursor)`: streams `<shard>/modified_id.csv` until it
  hits `cursor`, returns the IDs above
- Builder patch path: given a base snapshot + a list of new IDs for a shard, fetch only
  those JSONs (`<shard>/<id>.json`), add to a clone of the shard's bitset, swap
- Threshold heuristic: if delta > 5% of shard size, fall back to a cold rebuild of that
  shard
- Cursor (per-shard last-seen timestamp) persisted in snapshot metadata

Tests:
- Fixture with a base + a delta CSV: incremental refresh adds exactly the new IDs
- Cursor advances after a successful patch; reverts on failure
- Large delta → falls back to cold rebuild (verified via a spy source counting full vs
  per-ID fetches)

**Exit criteria**: integration test exercises a full → delta → delta cycle and asserts
the network call count for delta phases is proportional to churn.

---

## Phase 7 — Config + hot reload (≈1 day)

**Deliverable**: edit a YAML, observe the running process pick up the change without
restart.

Scope:
- `config.go`: YAML schema (IDEA §4.2), parser, validator
- `Manager.Reload(ctx)`: read `ConfigPath`, validate, swap config, trigger `Refresh`
- `fsnotify` watcher + SIGHUP fallback
- Validation: refuse to reload if a requested shard has no serving source
- Reload metrics: `fastvuln_config_reload_total{result}`, `active_revision`

Tests:
- Unit: parser round-trip + invalid configs rejected
- Integration: spin a `Manager`, mutate YAML on disk, assert `Stats().ConfigRevision`
  increments and `MayBeVulnerable` reflects the new shard set
- Integration: invalid YAML reload keeps the previous config (and logs a warning)

**Exit criteria**: hot reload is provable in a non-e2e integration test (full e2e
covers it again in Phase 10).

---

## Phase 8 — Fallback chain + resilience hardening (≈1 day)

**Deliverable**: the chain in IDEA §4.4 is real and tested.

Scope:
- `OSVHTTPSource.MirrorURL` second-chance fetch
- Embedded baseline snapshot via `go:embed` (build tag `fastvuln_embed`)
- Circuit breaker on the upstream (`gobreaker` or hand-rolled)
- Per-shard timeouts
- Verify: on cold boot with no disk + no network, `MayBeVulnerable` returns `true`
  for every query (fail-closed), service stays up

Tests:
- Fault-injection: primary 500s → mirror serves → success
- Primary + mirror both down → previously-persisted snapshot still serves
- No disk, no network, embedded enabled → embedded snapshot serves
- No disk, no network, no embed → fail-closed
- Circuit breaker opens after N consecutive failures; recovers after cooldown
  (deterministic test using a fake clock)

**Exit criteria**: a "chaos" test runs the manager while a fault-injecting transport
flaps endpoints; the manager never panics, never blocks, never loses the in-memory
filter.

---

## Phase 9 — Performance hardening + RAM proof (≈1 day)

**Deliverable**: every claim in IDEA §5 and §5.1 has a CI-enforced test.

Scope:
- Optional zstd for snapshot bodies (flag, default on)
- `Stats.TotalBytes` measured (not estimated) by walking the per-shard structs
- `bench/ram-harness.go`: builds a snapshot of the OSV fixture, samples
  `runtime.MemStats.HeapInuse` before/after, plus 10 refresh cycles to prove no leak
- Writes `bench/ram-report.json`
- Microbench suite for `MayContain`, `Refresh`, cold-start
- `make bench`, `make bench-compare` (benchstat vs `bench/main.txt`),
  `make ram-proof` Makefile targets
- CI `bench` job: posts `benchstat` PR comment, fails on >20% hot-path regression
- CI `ram-proof` job: uploads JSON artifact, fails on >10% growth vs `main`

Tests:
- Unit: `Stats.TotalBytes == sum(shard.Bytes)` (asserted, not estimated)
- Unit: `MayContain` < 100 ns/op, 0 allocs (via `testing.B`)
- RAM regression test: built fixture snapshot occupies < 2 × predicted bytes

**Exit criteria**: a PR that adds a wasteful allocation on the hot path is rejected by
CI without human review.

---

## Phase 10 — End-to-end suite (≈1.5 days)

**Deliverable**: a single `make e2e` that spins everything in Docker and exercises the
real user journeys.

Layout:
- `e2e/compose.yml`: `mock-osv` (nginx serving fixture `all.zip` + `modified_id.csv`),
  `fastvuln` (the binary), `runner` (Go test container)
- `e2e/scenarios/*.go`: each scenario is one `t.Run` that talks to `fastvuln`'s HTTP
  stats endpoint (`/healthz`, `/stats`, `/query`) and asserts behavior

Scenarios (all in CI):
1. **Cold start → query**: build snapshot from `all.zip`, assert known-vulnerable and
   known-clean lookups
2. **Hot reload**: edit YAML in the shared volume, assert `active_revision` increments
   and shard set changes — no container restart
3. **Graceful degradation**: kill `mock-osv`, trigger refresh, assert old snapshot
   still serves and `refresh_total{result="error"}` increments
4. **SIGHUP reload**: docker kill -s HUP, assert reload completes
5. **Warm restart**: stop the `fastvuln` container, start it back, assert cold-start
   timing < 50 ms (read from a log line or `/stats`)
6. **Mirror fallback**: point primary at an unreachable host, mirror at `mock-osv`,
   assert refresh succeeds via mirror
7. **Partial dataset**: config requests only `npm`, assert `Stats().Shards == ["npm"]`
   and a PyPI query returns `ErrShardNotLoaded`
8. **Incremental refresh**: serve a delta `modified_id.csv`, assert only the new IDs
   are fetched (count requests to `mock-osv`)

**Exit criteria**: `make e2e` green locally and in CI. Each scenario fails loudly with
a useful message when broken.

---

## Phase 11 — Functional proof + examples + docs (≈1 day)

**Deliverable**: someone who has never seen the repo can read the README, run two
example apps, and convince themselves it works.

Scope:
- `examples/registry-proxy/`: small HTTP server that uses `fastvuln` to short-circuit
  90%+ of requests; comes with a load test (`make example-proxy-load`) that prints
  speedup numbers
- `examples/ci-gate/`: a CLI that takes a `package.json`, queries `fastvuln`, exits 0
  on clean (using only the npm shard). Uses `Config.Shards = []string{"npm"}` to prove
  partial-dataset support
- `README.md` rewrite: quick-start, the two examples, the table of guarantees
- Per-package `doc.go` examples that show up on `pkg.go.dev`
- Nightly CI job (`real-osv`, opt-in via `workflow_dispatch` only initially): hit real
  `storage.googleapis.com` once, build a real snapshot, run a smoke query. Gated so it
  never blocks PRs but provides an early warning if OSV's layout changes

**Exit criteria**: a contributor running `mise install && make bootstrap && make ci`
gets green; `make example-proxy-load` prints a believable speedup; `pkg.go.dev` preview
of the docs looks clean.

---

## Cross-cutting tracks (run in parallel with phases above)

These don't get their own phase — they accrete:

- **Observability**: a `MetricsSink` interface is defined in Phase 5 and stubbed; the
  `prom/` sub-module (separate `go.mod`) is filled in alongside Phase 9 once we know
  every metric name we want. Names locked before v1 ships.
- **Logger**: `*slog.Logger` from day 1; default discard. Every error path that's
  caught also gets a log.
- **Linting**: rules tightened as phases land. Adding a new lint rule is a separate PR
  (so the diff is reviewable) but never deferred past the phase that introduced the
  violation.
- **`CHANGELOG.md`**: append entries per merged PR. No "release notes" scramble at the
  end.

---

## What CI looks like at v1

Required checks on `main` (set up incrementally; all required by the end of Phase 10):

| Check | First introduced | Gate |
|---|---|---|
| `lint` | Phase 0 | clean |
| `test` | Phase 0 | green, race, matrix ubuntu+macos |
| `test-property` | Phase 1 | 1M queries, FPR ≤ configured × 1.5 |
| `cli-smoke` | Phase 5 | `make snapshot && make inspect` succeeds |
| `bench` | Phase 9 | >20% hot-path regression → fail |
| `ram-proof` | Phase 9 | >10% growth vs `main` → fail |
| `e2e` | Phase 10 | all scenarios green |

Optional / advisory:
- `real-osv` (manual trigger, nightly cron): exercises real OSV; warns, never blocks.

---

## What "v1 is done" feels like

- `git clone && mise install && make bootstrap && make ci` on a clean machine — green.
- `make e2e` exercises hot reload, fallback, partial datasets, incremental refresh,
  warm restart — all green.
- `make bench` prints numbers; `make bench-compare` runs against the committed baseline.
- A reader of `README.md` understands what the library does, what it doesn't, and how
  to use it for an npm-only dataset.
- An operator reading `IDEA.md` understands the refresh, fallback, and resilience model
  and can find the test that proves each claim.
- A contributor opens a PR and sees lint, test, property, bench, ram-proof, e2e all
  required and passing — no special access needed.

Out of scope for v1 (deferred): release pipeline (goreleaser, SBOM, cosign), Prometheus
sub-module polish, FX adapter, `ModePackageVersion`, GHSA source, cuckoo backend,
v0.3 multi-source aggregation.

---

## Phase 12 (post-v1) — Near-real-time overlay

Implements [IDEA.md §4.6](./IDEA.md). Cuts the operational false-negative window
from "refresh interval" (hours) to **~5–10 seconds**, at near-zero bandwidth.

The data plane already exists (Phase 6 shipped `osvhttp.Source.Delta` and
`FetchRecord`). What's left is the orchestration.

### Deliverables

- `internal/pkg/overlay/`:
    - `Overlay` struct: `map[shard]map[key]struct{}`, guarded by `sync.RWMutex`.
    - `Start(ctx)`: spawns one goroutine per configured shard; each ticker calls
      `Delta(ctx, shard, cursor)` with `If-Modified-Since` + `Range` headers
      (validated bandwidth pattern from IDEA.md §4.6), then `FetchRecord` in
      parallel for new IDs, then adds to the exact set.
    - Eviction loop: drops entries older than `HistoryWindow` (default 24h).
    - Per-shard `LastPoll`, `LastErr`, `ConsecutiveFailures` exposed for
      observability.
- `filter.Filter.WithOverlay(o *overlay.Overlay) *Filter`: wraps `MayContain`
  so the overlay is consulted first. Zero allocations on hot path (overlay
  miss → bloom is the existing fast path).
- `manager.Config.Overlay`: optional `OverlayConfig{PollInterval, PerShardInterval,
  HistoryWindow, TTLGuard}`.
- TTL guard wired into the `MayContain` path: if both `Filter.Stats().BuiltAt`
  is older than `TTLGuard` *and* overlay's last successful poll is too stale,
  force `MayContain` to return `true` (slow path) for safety.
- `cmd/fastvuln serve` exposes `overlay_size`, `overlay_last_poll_seconds_ago`,
  `overlay_consecutive_failures` per shard in `/stats`.

### Tests

- Unit: overlay add/lookup, TTL eviction at 24h boundary, `WithOverlay` wrapper
  short-circuits on hit.
- Property: 0 false negatives across overlay+bloom union for the same dataset.
- Integration: stub `Source.Delta` that emits N new IDs → assert overlay grows
  → assert `MayContain` returns true even when bloom would say false.
- E2E (`make e2e`): mock OSV adds a new advisory mid-test; assert proxy sees
  it via the overlay within `2 × PollInterval` (e.g. ≤ 20 s).
- E2E-real (`make e2e-real`): no need to fake — real OSV publishes constantly;
  observe `overlay_size` growing across a 5-minute run.

### Success criteria

- A test simulates "advisory added at T+0, queried at T+15s" and the proxy
  reports `MayContain == true` via the overlay.
- Overlay bandwidth (steady state) measured ≤ 10 KB/s for default config.
- `make ram-proof` confirms overlay RAM ≤ 100 KB per shard.
- Failure injection: kill the upstream → TTL guard kicks in within 5 min,
  proxy starts forcing slow path instead of serving stale `false`.

Estimate: ~200 lines code + ~150 lines tests + 1 e2e scenario. Half a day.

Out of scope: push subscriptions to OSV (not available); GHSA git-events
listener (separate `internal/pkg/ghsahook`, Phase 13 if demand emerges).
