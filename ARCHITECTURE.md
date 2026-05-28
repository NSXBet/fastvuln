# Architecture

A walkthrough for someone who's never seen the code. Read top to bottom; each
section refines the picture from the one above.

If you want the *why*, see [IDEA.md](./IDEA.md). The *what to build and in what
order* is [PLAN.md](./PLAN.md). This doc explains *how the pieces fit*.

---

## 1. The big picture in one diagram

```mermaid
flowchart LR
  classDef hot fill:#e7f6e7,stroke:#2e7d32,color:#1b5e20
  classDef cold fill:#fff3e0,stroke:#e65100,color:#bf360c
  classDef data fill:#e3f2fd,stroke:#1565c0,color:#0d47a1
  classDef ops fill:#f3e5f5,stroke:#6a1b9a,color:#4a148c

  subgraph HOT["Hot path (every query)"]
    direction LR
    Q[/"MayContain(shard, key)"/]:::hot
    Q --> O{overlay<br/>has key?}:::hot
    O -- yes --> T1["true (slow)"]:::hot
    O -- no  --> B{bloom shard<br/>contains key?}:::hot
    B -- yes --> T2["true (slow)"]:::hot
    B -- no  --> F1["false (fast)"]:::hot
    B -- shard<br/>not loaded --> E1["ErrShardNotLoaded"]:::hot
  end

  subgraph COLD["Background"]
    direction TB
    R["Manager.Refresh loop<br/>every RefreshInterval"]:::cold
    OV["overlay.PollLoop<br/>every PollInterval"]:::cold
    RL["reloader watcher<br/>fsnotify + SIGHUP"]:::cold
  end

  subgraph DATA["Data sources"]
    direction TB
    OSV[("OSV.dev GCS bucket<br/>storage.googleapis.com")]:::data
    DISK[("Disk snapshot<br/>SnapshotPath")]:::data
    YML[("YAML config<br/>ConfigPath")]:::data
  end

  R -- "&lt;shard&gt;/all.zip" --> OSV
  OV -- "&lt;shard&gt;/modified_id.csv<br/>+ &lt;shard&gt;/&lt;id&gt;.json" --> OSV
  R --> DISK
  RL --> YML

  R -- "atomic store" --> HOT
  OV -- "shared map" --> HOT
  RL -- "SwapConfig" --> R
```

Five things to keep in your head:

1. **Hot path is just two map lookups** (overlay `sync.Map`, bloom `map[shard]→bitset`).
   No locks, no I/O.
2. **Three background loops** keep the data fresh: Manager refresh (slow, full),
   overlay poll (fast, incremental), reloader watcher (rare, control plane).
3. **Atomic pointer swap** is the only synchronization between hot and cold paths.
4. **Data comes from OSV.dev** (public, pull-only) plus optional disk
   warm-start and YAML config.
5. **Failure of any cold path leaves the hot path running** on the previous
   snapshot. Never crashes the host service.

---

## 2. The packages

```mermaid
flowchart TB
  classDef public fill:#e7f6e7,stroke:#2e7d32
  classDef internal fill:#fff3e0,stroke:#e65100
  classDef cmd fill:#e3f2fd,stroke:#1565c0
  classDef thirdparty fill:#eee,stroke:#888

  ROOT["fastvuln<br/>(thin facade)"]:::public
  FILTER["filter/<br/>(generic engine)"]:::public

  ROOT -. type alias .-> FILTER
  ROOT -. type alias .-> SRC
  ROOT -. wraps .-> MGR

  subgraph INTERNAL["internal/pkg (private)"]
    SRC["source/<br/>Source contract"]:::internal
    BUILD["build/<br/>Source → Filter"]:::internal
    OSV["osvhttp/<br/>OSV HTTP source"]:::internal
    STATIC["static/<br/>Directory source"]:::internal
    OSVS["osv/<br/>OSV JSON parser"]:::internal
    MGR["manager/<br/>lifecycle + refresh"]:::internal
    CFG["config/<br/>YAML schema"]:::internal
    RL["reloader/<br/>fsnotify + SIGHUP"]:::internal
    OVL["overlay/<br/>modified_id.csv poll"]:::internal
  end

  subgraph CMD["cmd/ and examples/"]
    FV["cmd/fastvuln<br/>(build/inspect/query/serve)"]:::cmd
    PROXY["examples/osv-proxy<br/>(OSV-compatible API + Swagger)"]:::cmd
    GATE["examples/ci-gate<br/>(partial dataset demo)"]:::cmd
  end

  BUILD --> SRC
  BUILD --> FILTER
  OSV --> SRC
  OSV --> OSVS
  STATIC --> SRC
  STATIC --> OSVS
  MGR --> BUILD
  MGR --> FILTER
  MGR --> SRC
  CFG --> OSV
  CFG --> STATIC
  CFG --> BUILD
  CFG --> MGR
  RL --> MGR
  RL --> CFG
  OVL --> SRC
  MGR -.uses.-> OVL

  FV --> ROOT
  PROXY --> ROOT
  GATE --> ROOT

  BLOOM[("bits-and-blooms<br/>/bloom/v3")]:::thirdparty
  FILTER --> BLOOM
```

**Rules the layout enforces:**

- `filter/` has zero OSV knowledge — it's a generic sharded membership data
  structure. You could reuse it for any "labeled set with false-positive-tolerant
  lookups" use case.
- `internal/pkg/` is private to this module. Reorg-friendly without API breakage.
- `fastvuln` (root) is a **thin re-export layer**: type aliases (`type Source = source.Source`)
  and one-line wrappers (`func New = manager.New`). Public surface lives here.
- Optional integrations (Prometheus adapter, FX adapter) live in sibling
  sub-modules with their own `go.mod` — they depend on the core, never the other
  way around.

---

## 3. The data structures

### 3.1 Filter (snapshot)

```mermaid
classDiagram
  class Filter {
    +map~string,shardEntry~ shards
    +[]string names
    +Stats stats
    +OverlayFunc overlay
    +MayContain(shard, key) (bool, error)
    +Stats() Stats
    +WithOverlay(fn) *Filter
    +WriteTo(w) (n, err)
  }
  class shardEntry {
    +bloom *BloomFilter
    +ShardStats stats
  }
  class Stats {
    +map~string,ShardStats~ Shards
    +map~string,ShardProvenance~ Provenance
    +time BuiltAt
    +string SourceDigest
    +uint64 TotalBytes
  }
  class ShardStats {
    +uint64 EntryCount
    +uint64 BitSize
    +uint HashFunctions
    +float64 EstimatedFPRate
    +uint64 Bytes
  }
  class ShardProvenance {
    +uint64 Generation
    +string Cursor
  }
  Filter "1" o-- "N" shardEntry
  Filter "1" *-- "1" Stats
  Stats "1" o-- "N" ShardStats
  Stats "1" o-- "N" ShardProvenance
```

Invariants:

- A `Filter` is **immutable after Build**. Hot-swap replaces the pointer, never
  mutates fields.
- `shards` map is never written after construction, so concurrent reads need
  no synchronization.
- `bloom == nil` is the fail-closed sentinel (see `AlwaysContain`): `MayContain`
  returns `true` for that shard.
- `overlay` is an optional pointer-sized hook. Nil → zero overhead.

### 3.2 Overlay

```mermaid
classDiagram
  class Overlay {
    +DeltaSource src
    +Config cfg
    +map~string,shardState~ shards
    +Contains(shard, key) bool
    +PollOnce(ctx, shard) error
    +Start(ctx)
    +Close()
    +Stats() map
  }
  class shardState {
    +map~string,time.Time~ keys
    +string cursor
    +atomic Int64 lastPoll
    +atomic Int32 consecutiveErrs
    +atomic Pointer~string~ lastErr
    +sync.RWMutex mu
  }
  class DeltaSource {
    <<interface>>
    +Delta(ctx, shard, cursor) (ids, cursor, err)
    +FetchRecord(ctx, shard, id) ([]Entry, err)
  }
  Overlay "1" o-- "N" shardState
  Overlay --> DeltaSource
```

The overlay is the **near-real-time staleness mitigation** from IDEA §4.6.
Per-shard goroutine, exact set, polled every few seconds.

### 3.3 Manager

```mermaid
classDiagram
  class Manager {
    -atomic.Pointer~Filter~ current
    -atomic.Uint64 revision
    -Config cfg
    -sync.Mutex refreshMu
    -context cancel
    +Filter() *Filter
    +Refresh(ctx) error
    +SwapConfig(ctx, cfg) error
    +Revision() uint64
    +Close() error
  }
  class Config {
    +[]Source Sources
    +BuildConfig Build
    +Duration RefreshInterval
    +string SnapshotPath
    +OverlayHook Overlay
    +Logger
  }
  Manager "1" *-- "1" Config
  Manager "1" --> "1" Filter
```

The Manager owns the lifecycle. **Everything mutable lives here**, behind
either `atomic.*` (hot path) or `sync.Mutex` (control plane).

---

## 4. Request lifecycle

### 4.1 The 4-step hot path

```mermaid
sequenceDiagram
  autonumber
  participant App as App code
  participant Mgr as Manager
  participant F as *Filter
  participant Ov as Overlay
  participant Bl as Bloom

  App->>Mgr: Filter()
  Mgr-->>App: *Filter (atomic.Load)
  Note over App,F: Cache locally if in a tight loop
  App->>F: MayContain("npm", "lodash")
  F->>Ov: Contains("npm", "lodash")?
  alt overlay hit
    Ov-->>F: true
    F-->>App: (true, nil)
  else overlay miss
    Ov-->>F: false
    F->>Bl: TestString("lodash")
    Bl-->>F: bit-vector check
    alt bit set → maybe
      F-->>App: (true, nil)
    else bit clear → definitely not
      F-->>App: (false, nil)
    end
  end
```

This is the entire fast path. ~3 ns for the overlay miss check, ~13 ns for
the bloom lookup. **Zero allocations.**

### 4.2 The proxy in front of it

```mermaid
sequenceDiagram
  autonumber
  participant C as Client (curl, app)
  participant P as osv-proxy
  participant M as Manager
  participant U as OSV upstream

  C->>P: POST /v1/query {package: {name, ecosystem}}
  P->>M: Filter().MayContain(eco, pkg)
  alt ErrShardNotLoaded
    M-->>P: error
    P-->>C: 404 + X-Fastvuln-Path: unsupported
  else MayContain == false (FAST path, ~95% of traffic)
    M-->>P: (false, nil)
    P-->>C: 200 + X-Fastvuln-Path: fast + {"vulns":[]}
  else MayContain == true (SLOW path)
    M-->>P: (true, nil)
    P->>U: POST /v1/query (forwarded)
    U-->>P: real OSV response
    P-->>C: 200 + X-Fastvuln-Path: slow + upstream body
  end
```

Three outcomes, three distinct response headers, three counters. The e2e tests
assert all three are reachable and behave correctly.

---

## 5. Refresh & hot-swap

This is the heart of the cold path: how a snapshot becomes the new live snapshot.

```mermaid
sequenceDiagram
  autonumber
  participant T as Refresh ticker
  participant M as Manager
  participant B as builder.Run
  participant S as Source (osvhttp / static / ...)
  participant F as filter.Builder
  participant Disk as SnapshotPath
  participant Cur as current (atomic.Pointer)

  T->>M: Refresh()
  M->>M: refreshMu.Lock (serialize)
  M->>S: Shards(ctx) — what can you serve?
  S-->>M: ["npm", "PyPI", ...]
  M->>S: Fetch(ctx, shards, emit)
  loop streamed entries
    S-->>F: Add("npm", "lodash")
    S-->>F: Add("npm", "minimist")
    S-->>F: ...
  end
  M->>F: Build()
  F-->>M: *Filter (new, isolated)
  M->>M: f.WithOverlay(...) if configured
  M->>Cur: Store(*Filter)   ← single atomic operation
  Note over Cur: Readers see old or new, never partial
  M->>M: revision++
  M->>Disk: WriteTo (best effort)
  M->>M: refreshMu.Unlock
```

**Key guarantees:**

- Build happens entirely **off the read path**. Existing readers continue using
  the previous snapshot pointer.
- The swap is a **single `atomic.Pointer.Store`**. No write barriers needed
  beyond what `atomic` already provides.
- If any step fails (network, parse, disk), the swap **doesn't happen**.
  Readers keep serving the old snapshot. `revision` doesn't advance.
- Disk persist is **best-effort**, separate from the live swap.

---

## 6. The three concurrent loops

```mermaid
flowchart LR
  classDef green fill:#e7f6e7,stroke:#2e7d32
  classDef orange fill:#fff3e0,stroke:#e65100
  classDef purple fill:#f3e5f5,stroke:#6a1b9a

  subgraph LOOPS["Background goroutines"]
    R["Refresh loop<br/>1 goroutine<br/>interval: hours"]:::orange
    OV["Overlay loops<br/>N goroutines (1/shard)<br/>interval: seconds"]:::green
    W["Watcher loop<br/>1 goroutine<br/>event-driven"]:::purple
  end

  subgraph STATE["Shared state"]
    direction TB
    F["atomic.Pointer[Filter]"]:::orange
    OV_MAP["Overlay map[shard]map[key]"]:::green
    CFG["Manager.cfg (RWMutex)"]:::purple
  end

  R --> F
  OV --> OV_MAP
  W --> CFG
  W -. triggers .-> R
```

**Why three separate loops:**

- **Different cadences** — refresh is hours, overlay is seconds, watcher is
  event-driven.
- **Failure isolation** — overlay polling failing doesn't block the refresh
  loop, and vice versa.
- **Different concurrency primitives** — refresh uses atomic pointer swap,
  overlay uses per-shard `sync.RWMutex`, config swap uses `Manager.cfgMu`.

---

## 7. Configuration & hot reload

```mermaid
sequenceDiagram
  autonumber
  participant U as Operator
  participant FS as filesystem
  participant W as fsnotify watcher
  participant RL as Reloader
  participant M as Manager

  U->>FS: edit /etc/fastvuln/config.yaml
  FS-->>W: WRITE / CREATE / RENAME event
  W->>RL: debounce 100ms → trigger
  RL->>FS: Load(path)
  alt YAML parse / validate failure
    RL->>RL: failures++, log warning
    Note over M: previous config still active
  else OK
    RL->>RL: ToManagerConfig() build sources
    RL->>M: SwapConfig(ctx, newCfg)
    M->>M: refreshMu lock
    M->>M: cfgMu.Lock; cfg = new; Unlock
    M->>M: Refresh() with new config
    alt refresh failure
      M->>M: cfg = previous (rollback)
      M-->>RL: error
      RL->>RL: failures++
    else refresh OK
      M->>M: revision++
      RL->>RL: successes++
    end
  end
```

Equivalent trigger: **SIGHUP**. Same code path, just a different signal source.

**Validation rules** (any failure keeps the previous config):

- YAML must parse.
- Every `shards: [...]` entry must be coverable by at least one source.
- `false_positive_rate` ∈ `(0, 1)`.
- `refresh_interval` must `time.ParseDuration`.
- Source `kind`s must be known (`osv-http`, `static`).

---

## 8. Fallback & resilience chain

This is what saves the service when any layer fails.

```mermaid
flowchart TB
  classDef ok fill:#e7f6e7,stroke:#2e7d32
  classDef warn fill:#fff3e0,stroke:#e65100
  classDef bad fill:#ffebee,stroke:#c62828

  START(["Need filter to answer MayContain"]) --> L1
  L1{"Primary OSV URL<br/>reachable?"} -- yes --> OK1["✓ Build new snapshot"]:::ok
  L1 -- no/5xx --> L2{"Mirror URL configured<br/>and reachable?"}:::warn
  L2 -- yes --> OK2["✓ Build from mirror"]:::ok
  L2 -- no --> L3{"In-memory snapshot<br/>still loaded?"}:::warn
  L3 -- yes --> OK3["✓ Keep serving old snapshot<br/>(revision stays)"]:::warn
  L3 -- no --> L4{"On-disk SnapshotPath<br/>exists and valid?"}:::warn
  L4 -- yes --> OK4["✓ Warm-start from disk"]:::warn
  L4 -- no --> L5{"Embedded baseline<br/>compiled in?"}:::warn
  L5 -- yes --> OK5["✓ Serve embedded baseline"]:::warn
  L5 -- no --> SENT["⚠ Install fail-closed sentinel<br/>MayContain always returns true<br/>→ every query goes slow path"]:::bad
```

**Reading this**: each layer is *additive*. Adding `MirrorURL` to your config
inserts L2. Adding `SnapshotPath` inserts L4. The sentinel (L5+) is the final
guarantee that the service **does not crash** even if every upstream is down on
a fresh node.

---

## 9. Near-real-time overlay (the staleness story)

```mermaid
sequenceDiagram
  autonumber
  participant OSV as OSV.dev (GCS)
  participant Loop as overlay.pollLoop (per shard)
  participant S as Overlay.shardState
  participant F as Filter (hot path)
  participant App as App query

  Note over OSV: 13:42:00 — new advisory<br/>GHSA-xxxx affects npm/foo
  loop every PollInterval (e.g. 5s)
    Loop->>OSV: GET /npm/modified_id.csv<br/>If-Modified-Since: lastModified
    alt 304 Not Modified (95% of polls)
      OSV-->>Loop: 304, body=0
    else 206 Partial Content
      OSV-->>Loop: 206, new rows since cursor
      loop for each new id
        Loop->>OSV: GET /npm/<id>.json
        OSV-->>Loop: OSV record
        Loop->>S: add("foo")
      end
      Loop->>S: cursor = newest timestamp
      Loop->>S: evict entries older than HistoryWindow
    end
  end

  Note over Loop: ~150-200ms after OSV publish
  App->>F: MayContain("npm", "foo")
  F->>S: Contains("npm", "foo")?
  S-->>F: true  ← caught it
  F-->>App: (true, nil)  ← slow path, correct answer
```

This is the difference between "operational false negatives" (a vuln exists
but our bloom doesn't know yet) and **mathematical** false negatives (which a
bloom filter never has). The overlay collapses the window from "refresh
interval" (hours) to **seconds**.

---

## 10. The big four invariants

If you remember nothing else, remember these. They drive every design choice:

1. **Zero false negatives**, mathematically, for what's in the loaded
   snapshot. Bloom filter guarantee. The overlay extends this to "for what's
   in the upstream within the last N seconds" too.
2. **Zero allocations on `MayContain`**. Verified by
   `testing.AllocsPerRun(1000)` in CI. Anything that would add an allocation
   is rejected by the bench gate.
3. **Concurrent reads need no synchronization**. The Filter pointer is
   atomic; everything it points to is immutable. Overlay reads take a
   per-shard `RWMutex.RLock`.
4. **No failure path takes the service down**. Every cold path that fails
   leaves the previous hot path running. The worst case is the fail-closed
   sentinel that forces 100% slow path while logging the underlying issue.

---

## 11. Pluggable backends (Store + Fetcher)

Two pieces of the system are deliberately behind interfaces so anyone can swap
them. Both follow the same shape: an exported interface in a non-internal
package, a default implementation included, and a re-export at the root.

### 11.1 `SnapshotStore` — persistence

```mermaid
classDiagram
  class Store {
    <<interface>>
    +Load(ctx) (*Filter, error)
    +Save(ctx, *Filter) error
  }
  class LocalFile {
    +Path string
  }
  class Memory {
    -data []byte
  }
  class PostgresStore {
    +Pool *pgxpool.Pool
  }
  class S3Store {
    +Bucket string
  }
  Store <|.. LocalFile
  Store <|.. Memory
  Store <|.. PostgresStore : user-defined
  Store <|.. S3Store : user-defined
```

`store.Store` lives in [`store/store.go`](./store/store.go). Built-in
implementations: `LocalFile` (default when `Config.SnapshotPath` is set) and
`Memory` (tests). Anything that can serialize/deserialize bytes works:
Postgres BLOB columns, S3 objects, Redis, an HTTP service. See
`store.Encode` / `store.Decode` for backends that work on raw bytes.

### 11.2 `OSVFetcher` — data ingest transport

```mermaid
classDiagram
  class Fetcher {
    <<interface>>
    +FetchAllZip(ctx, shard) ([]byte, error)
    +FetchModified(ctx, shard) ([]byte, error)
    +FetchRecord(ctx, shard, id) ([]byte, error)
  }
  class HTTPFetcher {
    +BaseURL string
    +MirrorURL string
    +Client *http.Client
    +MaxRetries int
  }
  class S3Fetcher {
    +Bucket string
    +Region string
  }
  class FilesystemFetcher {
    +Root string
  }
  Fetcher <|.. HTTPFetcher
  Fetcher <|.. S3Fetcher : user-defined
  Fetcher <|.. FilesystemFetcher : user-defined
```

`osvfetch.Fetcher` lives in [`osvfetch/osvfetch.go`](./osvfetch/osvfetch.go).
The default `HTTPFetcher` targets the public OSV.dev GCS bucket. To swap
transport (e.g. an internal S3 mirror with native SDK auth), implement the
three methods on any type and pass it as `osvhttp.Source.Fetcher`. The
OSV-format parsing (zip unpack, `modified_id.csv` rows, JSON records) stays
in `osvhttp.Source` and is reused regardless of where the bytes came from.

### 11.3 Re-export pattern

Both packages expose their types at the root via type aliases:

```go
// In fastvuln.go
type SnapshotStore = store.Store
type LocalFileStore = store.LocalFile
type OSVFetcher = osvfetch.Fetcher
type HTTPFetcher = osvfetch.HTTPFetcher
```

So users only need `import "github.com/NSXBet/fastvuln"` for normal usage,
and can drop into the sub-packages when they need to read the interface
documentation or use helpers like `store.Encode`.

---

## 12. Where to look in the code

| Concept | File |
|---|---|
| `MayContain` hot path | [`filter/filter.go`](./filter/filter.go) |
| Persistence interface + LocalFile/Memory impls | [`store/store.go`](./store/store.go) |
| OSV transport interface + HTTP impl | [`osvfetch/osvfetch.go`](./osvfetch/osvfetch.go) |
| Snapshot codec (magic, CRC, versioning) | [`filter/snapshot.go`](./filter/snapshot.go) |
| Fail-closed sentinel | [`filter/failclosed.go`](./filter/failclosed.go) |
| Source contract | [`internal/pkg/source/source.go`](./internal/pkg/source/source.go) |
| OSV HTTP source (incl. `Delta`, `FetchRecord`) | [`internal/pkg/osvhttp/`](./internal/pkg/osvhttp/) |
| Static directory source | [`internal/pkg/static/static.go`](./internal/pkg/static/static.go) |
| Minimal OSV JSON parser | [`internal/pkg/osv/record.go`](./internal/pkg/osv/record.go) |
| Build pipeline (Source → Filter) | [`internal/pkg/build/build.go`](./internal/pkg/build/build.go) |
| Manager lifecycle | [`internal/pkg/manager/manager.go`](./internal/pkg/manager/manager.go) |
| YAML config | [`internal/pkg/config/config.go`](./internal/pkg/config/config.go) |
| fsnotify + SIGHUP reload | [`internal/pkg/reloader/reloader.go`](./internal/pkg/reloader/reloader.go) |
| Near-real-time overlay | [`internal/pkg/overlay/overlay.go`](./internal/pkg/overlay/overlay.go) |
| Public API (re-exports) | [`fastvuln.go`](./fastvuln.go) |
| CLI (`build`, `inspect`, `query`, `serve`) | [`cmd/fastvuln/main.go`](./cmd/fastvuln/main.go) |
| Working example proxy + Swagger UI | [`examples/osv-proxy/main.go`](./examples/osv-proxy/main.go) |
| End-to-end tests | [`e2e/`](./e2e/) |

For *what* and *why* see [IDEA.md](./IDEA.md); for *when and how* (the build
order) see [PLAN.md](./PLAN.md); for *how to validate it* see
[TESTING.md](./TESTING.md).
