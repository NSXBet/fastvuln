# fastvuln — design draft

This document refines the original `cvebloom` spec. It tracks what we kept, what we
changed, and the open questions before v0.1. Treat it as living — every decision should
be defensible against "would a senior engineer say this is overcomplicated?".

---

## 0. Positioning

**This is an open-source library first; an NSX-internal tool second.** Concretely:

- **License**: Apache-2.0. No CLA. PRs accepted from anyone.
- **Core has zero NSX-specific dependencies.** No internal logging, no internal metrics,
  no internal config service. Everything NSF-flavored lives in optional sub-modules
  (separate `go.mod`s) that depend on the core, never the other way around.
- **Generic by construction.** The vulnerability use case is the *first* application of
  a more general primitive: a **sharded, hot-swappable, probabilistic set-membership
  filter**. The same engine should work for any "fast negative lookup over a labeled
  dataset" problem (deny-lists, license blocklists, internal CVE feeds, abuse lists,
  IP/domain reputation, etc.). `fastvuln` ships an OSV-specialized facade on top.
- **No vendor lock-in on data.** OSV is one `Source`; users can plug their own. A tool
  that only has npm data must be a first-class citizen, not a degenerate case.

The split, concretely:

```
github.com/NSXBet/fastvuln/         ← OSV-flavored facade, CLI, examples (Apache-2.0)
github.com/NSXBet/fastvuln/filter   ← generic sharded filter engine, reusable (Apache-2.0)
github.com/NSXBet/fastvuln/prom     ← Prometheus adapter         (separate go.mod)
github.com/NSXBet/fastvuln/fastvulnfx ← NSF FX adapter           (separate go.mod)
```

A non-NSX user importing `filter` pulls **only** `bits-and-blooms/bloom` and the stdlib.

---

## 1. What changed vs the original spec

| Decision | Original | Now | Rationale |
|---|---|---|---|
| **Name** | `cvebloom` | `fastvuln` | "CVE" is narrower than what OSV publishes (OSV covers GHSA-only and ecosystem-only advisories without a CVE ID). "bloom" leaks impl — the filter could be a cuckoo or a perfect hash later; the contract shouldn't care. `fastvuln` echoes NSX's `fastflags`. |
| **Method names** | `Has` / `HasVersion` | `MayBeVulnerable` (single) | `Has` reads positively but the semantics are "may be". Renaming makes the misuse-case ("treating `true` as 'is vulnerable'") harder. Single method takes optional `version`; ignored in `ModePackage`. |
| **Mode enum** | `ModePackage` + `ModePackageVersion` in v0.1 | Only `ModePackage` in v0.1 | `ModePackageVersion` requires a `VersionLister` and OSV range expansion. That's a different beast — defer to v0.2 once we have a real user asking for it. YAGNI. |
| **Bloom lib** | `bits-and-blooms/bloom/v3` | Same, but wrapped | Wrap it behind an internal interface so v0.x can swap to a cuckoo filter (better delete + smaller for the same FPR) without breaking the public API. |
| **Snapshot format** | Raw `BitSet.WriteTo` + JSON metadata | Versioned framed format | Magic bytes + version byte + length-prefixed metadata + bitset. Lets us evolve the layout without silent corruption. Cost: 8 bytes. Worth it. |
| **`Source` shape** | `Fetch(ctx) (<-chan Entry, error)` | `Name()` + `Shards(ctx)` + `Fetch(ctx, shards)`; `Entry{Shard, Key}` | Sources declare which shards they carry. A tool with npm-only data is a first-class case, not a degenerate full-source. Builder never asks a source for data it doesn't have. |
| **Filter shape** | One filter over `(ecosystem, pkg)` | **Sharded**: one sub-filter per shard, bundled in a snapshot, selectable at load time | Operators load only the shards they need (RAM is paid per shard). Querying an unloaded shard returns a typed error so misconfiguration is visible. Also makes the engine reusable for non-vuln contexts (deny-lists, etc.). |
| **Engine vs facade** | Single package | `fastvuln/filter` generic engine + `fastvuln` OSV facade | Open-source users get a reusable primitive; OSV stays a thin specialization. |
| **Config source** | Go struct only | Go struct **or** YAML at `ConfigPath` with hot reload via `fsnotify`/SIGHUP | Operators change shards/FPR/sources without a pod restart. |
| **CLI** | Not mentioned | `cmd/fastvuln` for ops | Inspect snapshots, build offline, ad-hoc query. Helps debugging in prod ("did the pod load the latest dump?"). |
| **FX adapter** | Not mentioned | `fastvulnfx` sub-package (separate go.mod, optional) | NSF-style. Optional dep on `go.uber.org/fx`, kept out of the core go.mod so non-NSF users don't pay the cost. |

---

## 2. Public API (v0.1 draft)

The API is **shard-aware from day one.** A snapshot is a *bundle of named sub-filters*,
not one big filter. Callers select which shards to load (RAM is paid per shard) and which
shard each query targets. Asking about a shard that isn't loaded is an explicit, observable
condition — not silent overhead.

### 2.1 Generic engine (`fastvuln/filter`)

```go
package filter

// Filter is the read-side. Safe for concurrent reads. Zero allocations on the hot path.
type Filter interface {
    // MayContain reports whether key may be in the named shard.
    //   false  → definitely not in the loaded shard. Skip the slow path.
    //   true   → maybe in the shard (or a false positive). Call the real check.
    //   error  → shard is not loaded in this snapshot. Caller decides fail-open/closed.
    MayContain(shard, key string) (bool, error)

    HasShard(shard string) bool
    Shards() []string
    Stats() Stats
}

type Stats struct {
    Shards          map[string]ShardStats
    BuiltAt         time.Time
    SourceDigest    string
    TotalBytes      uint64 // measured, not estimated
}

type ShardStats struct {
    EntryCount       uint64
    BitSize          uint64
    HashFunctions    uint
    EstimatedFPRate  float64
    Bytes            uint64
}
```

### 2.2 OSV facade (`fastvuln`)

```go
package fastvuln

// MayBeVulnerable is sugar over filter.MayContain with shard = ecosystem.
// Returns false if the ecosystem shard isn't loaded (fail-open is wrong for a vuln
// pre-filter — the user explicitly opted into a partial dataset, so non-loaded
// ecosystems are "we don't know" and should hit the slow path).
func (f *Filter) MayBeVulnerable(ecosystem, pkg string) bool

type Config struct {
    // Shards selects which ecosystems to load. Empty = load every shard present in
    // the source. A tool that only ships npm data sets Shards: []string{"npm"} and
    // pays npm-only RAM. Querying "PyPI" then returns ErrShardNotLoaded.
    Shards            []string

    // PerShardFPR allows overriding the FPR for specific shards (e.g. a noisy
    // ecosystem like npm can tolerate 0.01 while a small one like crates.io gets 0.0001
    // without ballooning total RAM).
    FalsePositiveRate float64                 // default 0.001
    PerShardFPR       map[string]float64      // optional per-shard override

    Sources           []Source                // multiple sources allowed; merged into shards
    RefreshInterval   time.Duration           // 0 disables auto-refresh
    SnapshotPath      string                  // warm-start
    ConfigPath        string                  // optional YAML; enables hot config reload (§4.2)
    Metrics           MetricsSink             // default noop
    Logger            *slog.Logger            // default discard
}

type Manager struct{ /* ... */ }

func New(ctx context.Context, cfg Config) (*Manager, error)
func (m *Manager) Filter() *Filter                       // freshest snapshot, lock-free
func (m *Manager) Refresh(ctx context.Context) error     // manual refresh
func (m *Manager) Reload(ctx context.Context) error      // re-read ConfigPath + Refresh
func (m *Manager) Close() error
```

### 2.3 Source contract — supports partial datasets natively

```go
type Source interface {
    // Name is the source's stable identifier (e.g. "osv.dev", "ghsa", "internal-deny").
    // Used in metrics and snapshot provenance.
    Name() string

    // Shards reports the shards this source can provide entries for.
    // A source that only carries npm data returns []string{"npm"}. The builder
    // will not attempt to query it for other shards.
    Shards(ctx context.Context) ([]string, error)

    // Fetch yields entries for the requested shards only. The builder calls Fetch
    // once per refresh with the intersection of cfg.Shards and source.Shards().
    Fetch(ctx context.Context, shards []string) (<-chan Entry, error)
}

type Entry struct {
    Shard string // e.g. "npm"
    Key   string // e.g. "lodash"
}
```

This shape lets a user write a `NPMOnlyAuditSource{}` that returns
`Shards() = ["npm"]` and never gets asked for anything else.

### Why `Manager` and `Filter` are separate

- `Manager` owns refresh, snapshot, lifecycle. Lives at process scope.
- `Filter()` returns the current snapshot — callers can hold the reference for a tight loop
  and avoid the atomic load per call. Common pattern for hot paths.

### Why `MayBeVulnerable` and not `IsClean`/`IsSafe`

A positive name ("safe") would lie about what a bloom filter can prove. The filter can
prove "not in the set" but it cannot prove "safe". `MayBeVulnerable == false` is the only
honest assertion. Callers who want a positive read can wrap it themselves.

---

## 3. What `ModePackageVersion` would need (deferred to v0.2)

OSV publishes affected ranges (`introduced: 4.0.0`, `fixed: 4.17.21`). To put `(pkg, version)`
in the filter we'd need to enumerate concrete versions. Three strategies, none free:

1. **Use `affected[].versions` when OSV inlines it.** Cheap but incomplete coverage.
2. **Caller-supplied `VersionLister`.** Builder queries each registry for concrete versions
   and expands ranges. Expensive build, requires network during refresh.
3. **Stay in `ModePackage`.** Treat any version of an affected package as "maybe vulnerable".
   Slow-path runs more often but never misses.

For v0.1 we ship #3. Most users won't need anything else. We revisit only with a real
workload showing the FP rate is too high in practice.

---

## 4. Data freshness, fallback, and resilience

### 4.0 OSV.dev distribution — validated facts

Confirmed against <https://google.github.io/osv.dev/data/>:

- **Bucket**: `gs://osv-vulnerabilities/` mirrored over HTTP at
  `https://storage.googleapis.com/osv-vulnerabilities/`. No auth required.
- **Layout**: `all.zip` (full corpus) **and** `<ECOSYSTEM>/all.zip` (per-ecosystem
  bundle). The per-ecosystem zip is **exactly** what our sharded design needs — fetching
  only npm data means downloading `npm/all.zip`, nothing else. We do not have to filter
  a giant blob.
- **Change feed**: `modified_id.csv` at top level **and** `<ECOSYSTEM>/modified_id.csv`,
  sorted in reverse-chronological order with `<iso-timestamp>,<ecosystem>/<id>` rows.
  Consumers stream until they hit a timestamp they've already processed.
- **Update cadence**: "continuously" (automated pipeline). No fixed interval. No SLA.
- **Integrity**: not advertised by OSV; GCS provides object generation numbers and
  CRC32C/MD5 headers per object (`x-goog-hash`). We use those (§4.3).
- **Ecosystems** (48+): npm, PyPI, Go, Maven, NuGet, RubyGems, crates.io, Packagist,
  Hex, Pub, Debian, Alpine, Ubuntu, Rocky, AlmaLinux, etc.

This validates the central hypothesis: per-shard fetching is *natively supported by the
upstream*, not something we have to bolt on.

### 4.1 Snapshot hot-swap (data)

Standard `atomic.Pointer[snapshot]` pattern (same as `flags/internal/fastflags`):

- `Refresh` builds a new snapshot off the read path
- A single `Store` swaps it in
- Readers see either the previous or new snapshot, never a partial build
- If `Refresh` fails (network, parse error, corrupt dump): log + metric, keep the old
  snapshot. **Graceful degradation > correctness theater.**
- Snapshot to disk after each successful refresh (best-effort; failure is logged but
  doesn't fail the refresh)

### 4.2 Config hot-reload (no pod restart)

Operators must be able to change `Shards`, `FalsePositiveRate`, `RefreshInterval`,
`Sources` (URLs/auth) **without** restarting the process. Mechanism:

- `ConfigPath` points at a YAML file. `Manager` watches it via `fsnotify` (cross-platform)
  and re-runs `Reload` on change. `SIGHUP` is wired as a manual fallback.
- `Reload` parses the new config, validates it (refuse the swap if a referenced shard has
  no source that can serve it — surface the error, keep the old config), then triggers
  `Refresh` which rebuilds the snapshot using the new config and hot-swaps.
- A reload that *adds* a shard incurs a normal refresh latency. A reload that *removes*
  a shard is essentially free (drop the sub-filter from the bundle on next build, or
  immediately via a dedicated fast path if memory pressure is acute).
- Reloads are observable: `fastvuln_config_reload_total{result=...}`,
  `fastvuln_config_active_revision` (counter of successful reloads, exposed in `Stats`).

Example YAML:

```yaml
shards: [npm, PyPI]
false_positive_rate: 0.001
per_shard_fpr:
  npm: 0.005    # tolerate more FPs on the noisy shard
refresh_interval: 6h
sources:
  - kind: osv-https
    url: https://osv-vulnerabilities.storage.googleapis.com/
  - kind: static-file
    path: /etc/fastvuln/internal-deny.json
    shards: [npm, PyPI]      # what this source covers
```

The same YAML is the CLI's input (`fastvuln build --config ...`) and the library's input,
so ops and code stay in lockstep.

### 4.3 Refresh strategy — incremental, addressable, verifiable

OSV's per-ecosystem `all.zip` + `modified_id.csv` lets us be surgical:

**Cold refresh** (first run, or `modified_id.csv` says we missed too much):
1. For each requested shard `s`, `HEAD` `<s>/all.zip` — record `x-goog-generation`
   and `x-goog-hash` (CRC32C).
2. `GET <s>/all.zip`, stream-decode, verify CRC32C against header, build the shard's
   bloom filter on the fly. No full file in RAM.
3. Record `(shard, generation, crc, last_modified_csv_cursor, built_at)` in snapshot
   metadata. This is the **provenance row** for that shard.

**Incremental refresh** (steady state):
1. `GET <s>/modified_id.csv`. Stream until we see `last_modified_csv_cursor` from the
   previous refresh — everything above that line is new/changed.
2. If the delta is small (< N% of shard size, default 5%): patch in place by adding the
   new IDs to a copy of the shard's bitset. Bloom filters don't support delete; since
   our entries are package *names* and OSV rarely *removes* a package from the affected
   set, false positives from staleness are acceptable and bounded by the next cold
   rebuild.
3. If the delta is large or `modified_id.csv` is unreachable: fall back to a cold
   refresh of just that shard. Other shards untouched.

This gives us three nice properties:
- **Bandwidth scales with churn**, not corpus size.
- **Each shard refreshes independently.** A flaky npm fetch doesn't block PyPI.
- **The snapshot is self-describing.** `fastvuln inspect` prints per-shard generation
  and `built_at`, so "is this pod up to date?" is answerable.

### 4.4 Fallback chain (when the primary source fails)

Refresh is a pipeline; each stage can fail. The order is:

1. **Primary**: `https://storage.googleapis.com/osv-vulnerabilities/...` (HTTP).
2. **Configured mirror** (optional `Source.MirrorURL`): a self-hosted copy of the bucket
   (e.g. an internal CDN or a `gsutil rsync` cron'd into the org's own bucket).
   Operators who need an SLA on freshness should run this; it costs cents/month.
3. **Snapshot on disk**: if both upstream and mirror fail, the previously-persisted
   `SnapshotPath` is **still serving**. `Refresh` failing does not invalidate the
   in-memory filter (§4.1).
4. **Embedded last-known-good** (optional, off by default): the binary can be built
   with `go:embed` of a baseline snapshot for cold starts on a fresh node with no disk
   cache and no network. Trade-off: ~260 KB of binary growth. Off by default; turn it
   on for air-gapped or first-boot scenarios.

A failure at any stage emits a metric and a structured log; **none of them takes the
service down.** The only fatal state is "no disk snapshot, no embedded snapshot, no
upstream, first-ever boot" — and even that fails *closed* (the filter says
`MayBeVulnerable=true` for everything, forcing the slow path; the app keeps running).

### 4.5 Resilience under partial failure

- **Per-shard isolation**: refresh runs shards in parallel with a bounded errgroup.
  One shard's failure produces a per-shard error in `RefreshResult`; other shards still
  swap in. The snapshot is the union of (new shards that succeeded) ∪ (old shards we
  kept).
- **Circuit breaker** on the upstream: after N consecutive failures, back off
  exponentially (cap 1h). Avoids hammering GCS during an outage.
- **Per-shard timeout** = `min(global_refresh_timeout, shard_size_heuristic)`. A small
  shard cannot be starved by a slow large one.
- **Deterministic builds**: given the same `(shard, generation, crc)` inputs and the
  same bloom params, the resulting bitset is byte-identical. Lets us cache
  pre-built shards across nodes (a future v0.3 optimization) and lets CI reproduce
  any reported snapshot from its provenance row.
- **Refresh is idempotent**: calling `Refresh` twice in a row with no upstream changes
  is a no-op (generation numbers unchanged → skip download → no swap).

### 4.6 Near-real-time overlay (the staleness mitigation)

A bloom filter has **zero mathematical false negatives** for the data inside it.
The only way the pre-filter ever misses a real vuln is **operational staleness**:
OSV publishes a new advisory at T+0, our snapshot was built at T-1h, so for up
to one hour the bloom reports "clean" on a package that just became unsafe.

This is **not** a problem the data structure solves. It's a freshness problem
solved by polling. The architecture below cuts the staleness window from
"refresh interval" (hours) to **seconds**, at near-zero cost — because the
underlying mechanics on the OSV side already support it.

#### The three layers

```
                   query (shard, key)
                          │
                          ▼
   ┌──────────────────────────────────────────────────┐
   │  1. Recent-additions overlay (exact set)         │
   │     Swiss table set                              │
   │     Polled every 5–10s from <shard>/modified_id.csv │
   │     Window: last 24h of advisories               │
   │     RAM: ~1–2k entries × 40 B ≈ 60–80 KB         │
   │     Lookup: <10 ns, zero FP                      │
   └──────────┬───────────────────────────────────────┘
              │ miss
              ▼
   ┌──────────────────────────────────────────────────┐
   │  2. Main bloom filter (probabilistic, large)    │
   │     ~200k entries / FPR 0.001 / ~260 KB         │
   │     Rebuilt from <shard>/all.zip every 1h        │
   │     Lookup: ~27 ns hit, ~17 ns miss              │
   └──────────┬───────────────────────────────────────┘
              │ false (proves not in snapshot)
              ▼
   ┌──────────────────────────────────────────────────┐
   │  3. TTL guard                                    │
   │     if time.Since(BuiltAt) > 5m and overlay      │
   │       last-poll > 30s ago → force slow path      │
   └──────────┬───────────────────────────────────────┘
              ▼
        fast path (no upstream call)
```

Each layer covers a hole in the one below:

- The **bloom** misses new advisories until the next full rebuild.
- The **overlay** catches those — exact set of IDs added in the last 24h,
  polled every few seconds, so the operational FN window collapses to the
  poll interval.
- The **TTL guard** is the safety net: if either layer is silently broken
  (network partition, upstream change), queries automatically degrade to
  the slow path instead of serving stale "clean" answers.

#### Why this is cheap (measured against real GCS)

OSV's `<shard>/modified_id.csv` is small (a few KB to ~8 MB depending on shard
and history) and supports every HTTP primitive needed for cheap incremental
polling. Measured live against `storage.googleapis.com`:

| Request | Status | Body | Latency |
|---|---|---|---|
| `GET` full (npm modified_id.csv) | 200 | 8.2 MB | ~330 ms |
| `HEAD` | 200 | 0 | ~110 ms |
| `If-Modified-Since` (nothing changed) | **304** | 0 | **~115 ms** |
| `Range: bytes=0-32767` | 206 | 32 KB | ~135 ms |
| `Range + If-Modified-Since` (no change) | **304** | 0 | **~107 ms** |
| `Range: bytes=0-127` | 206 | 128 B | ~114 ms |

The ~110 ms baseline is **almost entirely TCP/TLS + 1 RTT**. With HTTP
keep-alive (default in `net/http`) it drops to ~10–20 ms per poll. The body
itself adds only ~20 ms for 32 KB.

**Steady-state polling cost**, 7 shards × every 5s × 95% of polls return 304:

- Bandwidth: **~zero** (304 has no body)
- Latency overhead to user queries: **zero** (polling runs in a background goroutine)
- Worst-case bandwidth (every poll has new data): ~30 KB × 7 / 5s ≈ 40 KB/s,
  a few MB/hour

This is well below "I should monitor this" territory. We can poll more
aggressively if needed.

#### HTTP-level tricks the overlay exploits

1. **`Range: bytes=0-32767`** — OSV CSV is reverse-chronologically sorted, so
   the first 32 KB always contains the newest ~200 entries. Past the cursor
   we don't care. Discard the trailing partial line.
2. **`If-Modified-Since: <last-Last-Modified>`** — empty 304 when nothing
   changed. The 95% path.
3. **`If-Range: <ETag>`** — atomic guard against the file being rewritten
   mid-request. If the ETag still matches → 206 with our range. If it
   changed → 200 with the **full** new file (because our byte offsets may
   no longer be valid). Race-free incremental polling.
4. **GCS quirk**: multi-range (`bytes=0-49,500-549`) returns **400**, not
   `multipart/byteranges`. Stick to single-range requests.

#### Per-shard cadence (one knob per ecosystem)

Different ecosystems publish at very different rates. Measured 24h of
modifications in real OSV (live demo, this session):

| Ecosystem | Advisories / 24h | Suggested poll |
|---|---|---|
| npm | ~29 | 5–10 s |
| PyPI | ~26 | 5–10 s |
| Go | ~17 | 10–30 s |
| Hex | ~30 (but tiny corpus) | 30 s |
| crates.io | ~2 | 60 s |
| Maven | ~2 | 60 s |
| RubyGems | ~0 | 5 min |

Operators configure this per shard:

```yaml
overlay:
  enabled: true
  default_poll_interval: 10s
  per_shard_poll_interval:
    npm: 5s
    crates.io: 60s
  history_window: 24h         # how far back the overlay caches
  ttl_guard: 5m               # force slow path if overlay+bloom both this stale
```

#### Result: staleness budget

| Configuration | Worst-case FN window | Bandwidth |
|---|---|---|
| Daily rebuild (status quo OSV consumers) | up to 24h | 1× full dump/day |
| `RefreshInterval: 2m` only | up to 2 min | KB/min |
| **+ overlay polling 5s** | **up to 5–10 s** | **~zero in steady state** |
| **+ TTL guard** | same 5–10 s, **degrades to slow path** on failure | idem |
| Random 0.1% slow-path sampling | same, plus active divergence detection | +0.1% upstream traffic |

The bottom row is essentially as good as you can get with a pull-based
public feed. Going below ~5 s would require OSV to expose Pub/Sub or a
webhook (they don't, as of v1) — see §8 open questions.

#### Implementation hooks (already in place)

The data plane needed for the overlay is **already implemented** as of v1
(§7 plan, Phase 6). What remains is the orchestration:

- `osvhttp.Source.Delta(ctx, shard, cursor) (ids, newCursor, err)` —
  parses `modified_id.csv` and returns IDs added since cursor.
- `osvhttp.Source.FetchRecord(ctx, shard, id) ([]source.Entry, error)` —
  fetches a single `<shard>/<id>.json` and returns its affected packages.

Missing (next phase):

- `internal/pkg/overlay/` — a per-shard goroutine that runs `Delta` on a
  ticker, calls `FetchRecord` in parallel for new IDs, and maintains a
  `sync.Map[shard]map[key]struct{}` exact set.
- `filter.Filter.WithOverlay(o *Overlay)` — wraps `MayContain` so the
  overlay is consulted first.
- `Manager.OverlayStats()` — surfaces `last_poll`, `entries`,
  `consecutive_failures` per shard for `/stats` and metrics.

This adds ~200 lines + tests; cost is well-justified by the staleness
collapse.

---

## 5. Sizing (carried over from spec, for reference)

| Mode | n (entries) | p (FPR) | m (bits) | k (hashes) | RAM |
|------|-------------|---------|----------|------------|-----|
| Package, all eco | ~150k | 0.01 | 1.4 Mbit | 7 | ~180 KB |
| Package, all eco | ~150k | 0.001 | 2.1 Mbit | 10 | ~260 KB |
| PackageVersion (future) | ~8M | 0.001 | 115 Mbit | 10 | ~14 MB |

Default: `ModePackage` + `p = 0.001` → ~260 KB. Cheap enough that we don't even expose
sizing knobs unless `FalsePositiveRate` is the wrong default.

### 5.1 Predictable RAM — proof, not promises

Estimates above are useless to operators without measurement. We commit to **measured,
reproducible** numbers, gated in CI:

- **Per-shard byte accounting.** `Stats.Shards[name].Bytes` is the exact bitset+metadata
  allocation, not an estimate. Sum equals `Stats.TotalBytes`. Asserted in unit tests.
- **`make ram-proof`** target: spins a `Manager` with the full OSV fixture, samples
  `runtime.MemStats.HeapInuse` before and after `Refresh`, writes a JSON report to
  `bench/ram-report.json`. Includes growth under continuous refresh (10 cycles) to prove
  no leak.
- **CI publishes the JSON** as a workflow artifact on every push to `main`. PRs that
  change RAM by >10% vs `main` are flagged by a CI check.
- **A regression test** asserts `HeapInuse` after building a snapshot of the fixture is
  within an absolute bound (e.g. `< 2 × predicted_bytes`). Build fails otherwise.
- **`fastvuln inspect <snapshot>`** prints the per-shard breakdown so operators in prod
  can `kubectl exec` and confirm what their pod actually loaded.

This is what "predictable RAM" means: every claim in the table above has a test that
fails when reality drifts.

---

## 6. Repo layout (target)

```
github.com/NSXBet/fastvuln/
├── filter/                 // GENERIC engine, no NSX deps, no OSV knowledge
│   ├── filter.go           //   Filter, Snapshot, MayContain, sharded bundle
│   ├── builder.go          //   Source → Snapshot
│   ├── snapshot.go         //   versioned codec (header + per-shard sections)
│   └── source.go           //   Source/Entry contract
├── fastvuln.go             // OSV facade: Config, Manager, New, hot reload
├── source_osv.go           // OSVHTTPSource (shards itself by ecosystem)
├── source_static.go        // StaticSource (file-backed, declares its shards)
├── config.go               // YAML config + fsnotify/SIGHUP watcher
├── metrics.go              // MetricsSink interface + noop
├── cmd/fastvuln/           // ops CLI (build, inspect, query, serve)
├── prom/                   // Prometheus adapter (own go.mod)
├── fastvulnfx/             // NSF FX adapter (own go.mod, optional)
├── e2e/                    // docker-compose harness, mock OSV server, scenarios
├── bench/                  // RAM proof + perf baselines (JSON, checked in)
├── .github/workflows/      // ci.yml, release.yml
├── examples/
│   ├── registry-proxy/     // proxy-style pre-filter (all shards)
│   └── ci-gate/            // partial dataset (npm-only) showing shard selection
└── testdata/
    └── osv-fixtures/       // small reproducible OSV slices, multiple shards
```

Sub-modules (`prom/`, `fastvulnfx/`) get their own `go.mod` so the core stays
dependency-light. Same pattern NSF uses for `mcpx`-style optional integrations.

---

## 7. Testing

Five layers. Every layer runs in CI on every PR.

- **Unit**: `StaticSource` with fixtures → builder → assert membership / non-membership.
  Deterministic, no network.
- **Property** (`testing/quick` or `rapid`): generate N random entries, assert (a) zero
  false negatives, (b) observed FP rate ≤ configured × 1.5, per shard.
- **Integration**: `OSVHTTPSource` against a local HTTP server (`httptest`) serving
  fixture ZIPs (subset of real OSV data, checked in under `testdata/osv-fixtures/`).
  Never hit osv.dev in CI.
- **End-to-end** (`make e2e`): spins the `cmd/fastvuln` binary under
  `docker compose` with a mock OSV server, exercises the full lifecycle:
    1. cold start → build snapshot → query (assert known-vulnerable and known-clean keys)
    2. modify YAML on disk → assert hot-reload picks it up (poll `/stats` HTTP endpoint
       for `active_revision` increment), no process restart
    3. kill the upstream OSV server → trigger refresh → assert old snapshot still serves
       (graceful degradation)
    4. SIGHUP → reload → assert success
    5. restart binary with same `SnapshotPath` → assert cold-start < 50 ms (timing test)
- **Bench** (`make bench`, gated in CI):
    - `MayContain` < 100ns/op, 0 allocs/op (`benchstat` vs `main` baseline)
    - `Refresh` of full fixture < 5 s
    - RAM proof (§5.1)

The e2e suite is **the** primary acceptance test. If it doesn't pass on a clean machine,
the release doesn't ship.

### 7.1 Local dev: Makefile + mise

The Makefile is the **single source of truth** for every developer action. CI calls the
same targets a contributor runs on their laptop — no shell snippets duplicated between
`README` and `.github/workflows/`.

**Tooling** is pinned via [`mise`](https://mise.jdx.dev/) with `.tool-versions`:

```
# .tool-versions
go              1.23.4
golangci-lint   1.62.2
goreleaser      2.4.5
gofumpt         0.7.0
benchstat       0.0.0-20240916180605-39e16800bd1e
syft            1.18.1
cosign          2.4.1
```

A fresh checkout is `mise install && make bootstrap` and a contributor is productive.
CI does the same: `- uses: jdx/mise-action@v2` then `make ci`. No `setup-go`, no
per-tool installer steps littered through `ci.yml`.

**Makefile targets** (the contract; flesh out as implemented):

| Target | What it does |
|---|---|
| `make bootstrap` | `mise install`, `go mod download`, fetch test fixtures |
| `make lint` | `golangci-lint run`, `gofumpt -d`, `go vet`, YAML lint |
| `make fmt` | `gofumpt -w`, `go mod tidy` |
| `make test` | `go test -race -count=1 ./...` |
| `make test-property` | `go test -tags=property -run=Property -count=20 ./...` |
| `make e2e` | `docker compose -f e2e/compose.yml up --abort-on-container-exit --exit-code-from runner` |
| `make bench` | `go test -bench=. -benchmem -count=10 ./... | tee bench/latest.txt` |
| `make bench-compare` | `benchstat bench/main.txt bench/latest.txt` (fails on >20% hot-path regression) |
| `make ram-proof` | runs the RAM harness; writes `bench/ram-report.json` |
| `make snapshot` | builds a snapshot from the fixture into `./tmp/snapshot.bin` |
| `make inspect` | runs `cmd/fastvuln inspect ./tmp/snapshot.bin` |
| `make ci` | `lint test test-property e2e bench-compare ram-proof` — exactly what CI runs |
| `make release` | guarded; runs `goreleaser release --clean` |

Running benchmarks locally is therefore just `make bench` (or `make bench-compare` for
a regression check vs the checked-in baseline). No memorized go-test invocations.

### 7.2 Benchmarks in CI

Benchmarks aren't a vanity number; they're a regression gate.

- **Baseline** lives at `bench/main.txt`, regenerated on every push to `main` by the
  `bench` job and committed back (via a bot PR) when it changes. PRs always compare
  against the current `main` baseline.
- **Gate**: a hot-path slowdown > 20% (or any allocation on `MayContain`) fails the PR.
- **RAM gate**: the `ram-proof` job compares `bench/ram-report.json` to `main`'s and
  fails on > 10% growth (§5.1).
- **Visibility**: `benchstat` output is posted as a sticky PR comment so the diff is
  visible without digging into the Actions log.
- **Reproducibility**: CI pins CPU governor + sets `GOMAXPROCS` consistently; runs are
  on `ubuntu-latest` with `-count=10`. Not perfect, but stable enough that a 20% gate
  has signal.

### 7.3 GitHub Actions pipeline

`.github/workflows/ci.yml`. Every job starts with `jdx/mise-action@v2` and then calls
the corresponding `make` target. CI is a thin shell over the Makefile.

| Job | Triggers | Calls |
|---|---|---|
| `lint` | PR, push | `make lint` |
| `test` | PR, push | matrix `os: [ubuntu, macos]`, `make test` (Go version comes from `.tool-versions`) |
| `test-property` | PR, push | `make test-property` |
| `e2e` | PR, push | `make e2e` (docker-compose, mock OSV server with both `all.zip` and `modified_id.csv` fixtures, hot-reload scenario, fallback chain scenario) |
| `bench` | PR, push (main) | `make bench-compare`; posts `benchstat` PR comment; fails on >20% hot-path regression |
| `ram-proof` | PR, push | `make ram-proof`; uploads `bench/ram-report.json` artifact; fails on >10% growth vs `main` |
| `cli-smoke` | PR, push | `make snapshot && make inspect`; assert exit codes and JSON shape |
| `update-baseline` | push to `main` | regenerate `bench/main.txt` and `bench/ram-report.main.json`, open bot PR if changed |
| `release` | tag `v*` | `make ci && make release` (goreleaser, SBOM via syft, sigs via cosign) |

Branch protection on `main`: `lint`, `test`, `test-property`, `e2e`, `bench`,
`ram-proof`, `cli-smoke` are required. No merges without green.

---

## 8. Open questions

1. **Hash stability.** `bits-and-blooms` uses murmur3. Should we pin the hash so snapshots
   are portable across library versions? Probably yes — bake the hash family into the
   snapshot header so we can detect mismatches.
2. **Snapshot compression.** zstd compresses the bitset well (~3-4x for typical density).
   Worth the dep? Verdict: yes for v0.1, behind a flag, default on. Cuts cold-start I/O.
3. **GHSA as an extra source.** Some advisories land in GHSA before OSV. Add a
   `GHSASource` in v0.3 once OSV-only is shaken out.
4. **Multi-tenant filters.** A custom deny-list per tenant is a different problem.
   Out of scope — compose `fastvuln.Filter` with your own check; don't push it into the lib.
5. **Cuckoo filter for v0.x.** Better FPR at the same memory, supports deletes. The wrapper
   in §1 keeps this door open without a breaking change.
6. **Incremental patch staleness.** OSV does not announce *removals*. If a package leaves
   an advisory's affected set, our incrementally-patched bitset will hold a stale `1`
   until the next cold rebuild. Mitigation: run a full cold rebuild on a slower cadence
   (e.g. 24h) in addition to incremental refreshes. Verdict: acceptable for a *pre-filter*
   (FPs hit the slow path, which has truth); revisit if observed FPR drifts above target.
7. **Sub-second freshness.** §4.6 collapses the operational FN window to ~5–10 s using
   `modified_id.csv` polling. Going below that would require push notifications from OSV
   (Pub/Sub on `osv-vulnerabilities`, webhook, SSE). None exist as of v1; opened upstream
   as a feature request. Alternative path: subscribe to `github.com/github/advisory-database`
   commit events for ~seconds-latency on GHSA-sourced ecosystems. Out of scope for v1 core;
   could ship as `internal/pkg/ghsahook` later.

---

## 9. Roadmap

- **v0.1** — `ModePackage`, `OSVHTTPSource`, snapshot codec, refresh loop, Prom adapter,
  CLI, FX adapter
- **v0.2** — `ModePackageVersion` with pluggable `VersionLister`
- **v0.3** — `GHSASource`, multi-source aggregation
- **v0.4** — Cuckoo backend (only if v0.1–v0.3 surface a real need)

---

## 10. Success criteria

Before declaring v0.1 done — **every item below is verified in CI, not on a developer's
laptop.**

Performance & correctness:
- `MayContain` benchmarked < 100 ns/op, 0 allocs/op (bench job, `benchstat` gate)
- Full OSV fixture refresh < 5 s (bench job)
- Cold start from snapshot < 50 ms for the default config (e2e timing test)
- Property test: observed FPR ≤ configured FPR × 1.5 over 1M random queries, per shard
- Zero false negatives (property test, every shard)

Genericity & open-source readiness:
- `filter` package compiles and tests pass with **zero** NSX-owned imports
- A user can construct a `Source` that only carries one shard (e.g. npm) and the rest
  of the library treats this as a first-class case — covered by an e2e scenario
- Querying an unloaded shard returns a typed error, not a silent `true`
- Public API has `pkg.go.dev` examples for: full load, per-shard load, custom Source,
  YAML config + hot reload

Operability:
- Hot config reload demonstrated in e2e: edit YAML → observe `active_revision` increment
  → query reflects new shard set, **no process restart**
- RAM proof artifact published per CI run; regression gate active
- `fastvuln inspect` prints per-shard byte breakdown that matches `Stats.TotalBytes`

Release hygiene:
- `go test ./...` passes without network on every supported Go/OS combo
- `make lint` clean
- LICENSE (Apache-2.0), CONTRIBUTING.md, CODE_OF_CONDUCT.md present
- `goreleaser` produces signed checksums + SBOM
- README + IDEA.md current
- Two real integrations build and run against fixtures:
    - `examples/registry-proxy/` — proxy-style pre-filter
    - `examples/ci-gate/` — generic CI usage with a partial (npm-only) dataset
