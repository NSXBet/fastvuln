# fastvuln — Bloom Engine (name-only)

> One of fastvuln's two engines. The bloom answers
> **"is this package definitely free of known vulnerabilities?"** in nanoseconds
> from a sharded probabilistic filter over package names, built from the public
> [OSV.dev](https://osv.dev/data) dump. For the version-precise question
> (*is this exact version vulnerable?*), see the [FST engine](fst.md). The two
> are co-equal options — pick by the question you're asking
> ([ADR-0001](adr/0001-two-engines.md)).

**When to reach for the bloom:** you want the smallest, fastest possible
"definitely-clean" pre-filter, and a rare false "maybe" is acceptable because a
real scanner (or the FST) sits behind it. ~0.4 MB for npm, ~20 ns per probe; a
`false` is a hard proof of "not in this snapshot". It does **not** know about
versions — that's the FST's job.

Build and ship it with the `cmd/fastvuln-bloom` worker and the
`build-bloom-full` / `build-bloom-delta` workflows (artifact
`fastvuln-bloom-snapshot`); see the top-level README's "Run your own worker".

---

## What you get

- **`MayContain(shard, key) (bool, error)`** — zero allocations, ~17 ns/op on a miss
  (the fast-path case this lib is built for), ~28 ns/op on a hit. M4 Pro, see `bench/main.txt`.
- **Zero false negatives.** A `false` is a hard proof of "not in the loaded shard".
  A `true` means "maybe — go ask the real scanner".
- **Per-shard loading.** A tool that only ships npm data sets `Shards: ["npm"]` and
  pays npm-only RAM. Querying an unloaded shard returns `ErrShardNotLoaded` — a typed,
  observable mistake instead of a silent fail.
- **Atomic hot-swap.** Refresh builds a new snapshot off the read path and swaps with
  one atomic store. Concurrent readers never see a torn snapshot.
- **YAML config + hot reload.** Edit a file, send SIGHUP (or let fsnotify catch it),
  shard set changes without a process restart.
- **Graceful degradation.** Source down? Old snapshot keeps serving. No snapshot on
  first boot? Fail-closed sentinel forces every query to the slow path; the *process*
  stays up. Wire `/ready` (not `/healthz`) to the K8s readiness probe so degraded
  pods get pulled from the Service instead of amplifying load on the upstream.

---

## Try it now

The fastest way to see the lib in action is the **example proxy** in
[`examples/osv-proxy`](../examples/osv-proxy) — a thin HTTP shim that speaks the
public OSV `/v1/query` API but skips upstream calls when the bloom says "definitely
clean". This is *not* the same binary as `cmd/fastvuln` (the ops CLI); it just
imports the library to demonstrate the proxy pattern.

```bash
mise install
make bootstrap
make run-static   # offline; uses checked-in OSV fixtures (instant boot)
# Or:
make run          # real OSV data, downloads npm + Hex + crates.io (~30s first run)
```

Then open **http://localhost:8088/docs** for a Swagger UI you can `Try it out` from.
Quick smoke from the shell:

```bash
# Cache hit (fast path, no upstream call)
curl -i -X POST localhost:8088/v1/query \
  -H 'Content-Type: application/json' \
  -d '{"package":{"name":"zzz-not-a-real-pkg","ecosystem":"npm"}}'
# HTTP/1.1 200 OK
# X-Fastvuln-Path: fast
# {"vulns":[]}

# Cache miss → proxied to api.osv.dev
curl -i -X POST localhost:8088/v1/query \
  -H 'Content-Type: application/json' \
  -d '{"package":{"name":"lodash","ecosystem":"npm"}}'
# HTTP/1.1 200 OK
# X-Fastvuln-Path: slow
# {"vulns":[{"id":"GHSA-...","summary":"..."}, ...]}

# See live counters
curl -s localhost:8088/stats | jq
```

The `X-Fastvuln-Path` header on every response tells you which path served the
request (`fast`, `slow`, or `unsupported`).

---

## Install

Library:

```bash
go get github.com/NSXBet/fastvuln
```

CLI (`cmd/fastvuln`):

```bash
go install github.com/NSXBet/fastvuln/cmd/fastvuln@latest
```

---

## How data is loaded

A `Source` is a stream of `(shard, key)` pairs. Two sources ship in the box:

| Source | Backed by | When to use |
|---|---|---|
| `OSVHTTPSource` | `https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip` | Default. Pulls the per-ecosystem zip, streams it, verifies the GCS `x-goog-hash` CRC32C. |
| `StaticSource` | A directory of `<ecosystem>/*.json` files | Tests, CI fixtures, air-gapped builds. |

You can write your own — the [`Source`](../internal/pkg/source/source.go) contract is
three methods.

**Bandwidth & RAM, measured (`make ram-proof` artifact):**

| Loaded shards | Refresh download | RAM (filter only) |
|---|---|---|
| npm only | ~10–20 MB | ~25 KB |
| npm + PyPI + Go | ~30 MB | ~70 KB |
| All 10 default ecosystems | ~80 MB | ~260 KB |

(Indicative numbers from a real OSV pull at `false_positive_rate: 0.001` — the
shape, not a contract. The `make ram-proof` artifact in `bench/ram-report.json`
runs against fixtures, not the live bucket; re-run with your shard set to get
production-shaped numbers.)

> **Transient memory during refresh** is much higher than the steady-state filter
> size. Building all 10 ecosystems pulls ~80 MB of zip into memory and decodes it
> before the filter is materialized. Size your pod `requests.memory` for the *peak*,
> not the resting filter bytes, or move the build out of the request-serving pod
> (see [Deploying on Kubernetes](#deploying-on-kubernetes)).

---

## How refresh works

Two layers:

1. **Snapshot hot-swap** (data plane). `Manager.Refresh(ctx)` builds a new
   `*filter.Filter` from every configured source, then atomically stores it via
   `atomic.Pointer`. Readers always see *some* fully-built snapshot — never a
   half-built one.
2. **Config hot reload** (control plane). `Reloader` watches the YAML file via
   fsnotify and also responds to SIGHUP. On change, it re-parses, re-builds the
   `Manager.Config`, and calls `SwapConfig` which triggers a refresh.

You drive refresh in one of three ways:

- **Periodic** — set `RefreshInterval: 6 * time.Hour` (or any duration). A goroutine
  ticks; if it fires while a refresh is in progress, the next tick is skipped (not queued).
- **Manual** — call `mgr.Refresh(ctx)`. Useful from a `/admin/refresh` handler or a
  cron job that triggers via HTTP.
- **Config-driven** — a config reload (SIGHUP / fsnotify) implicitly refreshes,
  because the new shard set or source list needs to be materialized.

Cold start order on `manager.New`:

```
1. If SnapshotPath set and the file parses → load it (warm start).
2. Else run Refresh() once. Success → store. Failure → see "What if refresh fails?"
3. If RefreshInterval > 0 → start the background loop.
```

---

## How hot reload works

```yaml
# /etc/fastvuln/config.yaml
shards: [npm, PyPI]
false_positive_rate: 0.001
per_shard_fpr:
  npm: 0.005      # noisier shard tolerates higher FPR; saves RAM
refresh_interval: 6h
snapshot_path: /var/cache/fastvuln/snap.bin
sources:
  - kind: osv-http
    url: https://storage.googleapis.com/osv-vulnerabilities
    mirror_url: https://my-internal-mirror.example.com/osv
    shards: [npm, PyPI]
```

To change shards/FPR/sources in a running process:

```bash
# Edit the file
$EDITOR /etc/fastvuln/config.yaml

# Either: fsnotify picks it up automatically.
# Or: be explicit:
kill -HUP $(pgrep fastvuln)
```

Observe the result:

```bash
# osv-proxy example listens on :8088; cmd/fastvuln serve defaults to :8080.
curl localhost:8088/stats | jq '{revision, reload_successes, reload_failures, shards}'
```

`revision` increments on every successful refresh (initial + each reload + each
periodic tick). `reload_failures` counts reloads where parse/validate/refresh failed
and the **previous config is still serving**.

**Reload validation rules** (failure keeps the old config):

- YAML must parse.
- Every `shards: [...]` entry must be coverable by at least one source.
- `false_positive_rate` must be in `(0, 1)`.
- `refresh_interval` must be a valid `time.ParseDuration` string.
- Unknown source `kind`s are rejected.

---

## What if refresh or reload fails?

The library never crashes the host service on a transient data problem. The exact
behavior depends on **when** the failure happens:

| Phase | Failure | What happens |
|---|---|---|
| `manager.New`, warm start | `SnapshotPath` doesn't exist | Proceeds to initial refresh. |
| `manager.New`, warm start | Snapshot file corrupt (CRC mismatch, bad magic) | Logs a warning, proceeds to initial refresh. |
| `manager.New`, initial refresh | All sources fail and `Build.Shards` is set | Installs a **fail-closed sentinel** Filter: every `MayContain` returns `true`, all queries hit the slow path. Service stays up. |
| `manager.New`, initial refresh | All sources fail and `Build.Shards` is empty | Returns an error — we don't know which shards to fail-closed for. Caller decides whether to crash. |
| Background refresh | Network error / 5xx | Retries within `OSVHTTPSource.MaxRetries`, falls over to `MirrorURL` if configured. If all bases fail, the **previous in-memory snapshot keeps serving**. `Revision()` does NOT advance. Old `built_at` is preserved. |
| Background refresh | Snapshot persist fails (disk full, EROFS) | Logs a warning. The in-memory swap still happened — the *next* successful refresh tries to persist again. |
| Hot reload | YAML parse / validate error | `reload_failures++`, log + warn, **previous config remains active**. `revision` unchanged. |
| Hot reload | Validates but refresh fails | Config swap is **rolled back** to the previous one. Same outcome as above from the caller's POV. |

**Detection**: monitor `reload_failures` and `revision` deltas. A `revision` that
hasn't moved across multiple `refresh_interval`s while `reload_failures` climbs is a
clear signal that fresh data isn't landing.

**Fallback chain when fetching from upstream**:

```
primary URL ──5xx/timeout──▶ mirror URL ──fail──▶ existing in-memory snapshot
                                                    └─▶ on-disk snapshot (cold restart)
                                                          └─▶ fail-closed sentinel
```

The mirror is recommended for production — set up a `gsutil rsync` cron into your
own bucket. Cost: pennies/month. Benefit: SLA on freshness independent of Google.

---

## Production wiring

### Embedding in a Go service

```go
mgr, err := fastvuln.New(ctx, fastvuln.Config{
    Sources: []fastvuln.Source{
        &fastvuln.OSVHTTPSource{
            BaseURL:    "https://storage.googleapis.com/osv-vulnerabilities",
            MirrorURL:  "https://my-mirror.example.com/osv",
            MaxRetries: 3,
        },
    },
    Build: fastvuln.BuildConfig{
        Shards:            []string{"npm", "PyPI"}, // ONLY these — bandwidth and RAM scope
        FalsePositiveRate: 0.001,
    },
    RefreshInterval: 6 * time.Hour,
    SnapshotPath:    "/var/cache/fastvuln/snap.bin",
    Logger:          slog.Default(),
})
if err != nil { return err }
defer mgr.Close()

// Hot path. Cache mgr.Filter() locally for tight loops.
f := mgr.Filter()
got, err := f.MayContain("npm", "lodash")
switch {
case errors.Is(err, filter.ErrShardNotLoaded):
    // Operator hasn't loaded this shard; treat as "unknown" → slow path.
    return slowPath()
case err != nil:
    return err
case !got:
    return AllowFast() // 99% of calls land here
default:
    return slowPath()
}
```

### Running as a sidecar (`cmd/fastvuln serve`)

`cmd/fastvuln serve` is the **ops CLI** — Manager + hot reload + a minimal HTTP
surface for probing a single shard/key. It does **not** speak the OSV `/v1/query`
JSON API; for that, see `examples/osv-proxy` or wire the library into your own
HTTP server.

```bash
fastvuln serve --config /etc/fastvuln/config.yaml --addr :8080
```

HTTP API:

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | **Liveness.** 200 once a Filter is loaded (real or sentinel). 503 if neither. |
| `GET /ready` | **Readiness.** 200 only when a real snapshot is loaded. 503 on sentinel. |
| `GET /stats` | `revision`, `reload_successes`, `reload_failures`, per-shard `stats`, `shards`. |
| `GET /query?shard=X&key=Y` | 200 `{"may_contain": bool}`. 404 if shard not loaded. |
| `POST /admin/refresh` | Force a refresh. Returns `{"revision": N}`. **No built-in auth** — bind to a non-routable interface or front with a sidecar. |

Wire `/healthz` to liveness and `/ready` to readiness. **They are different on
purpose**: a sentinel filter is a healthy *process* (don't restart it) but should
**not** receive traffic — every request would fall through to the slow path, and
if all replicas degrade at once you become an amplifier for the upstream outage.
Readiness=503 on sentinel lets K8s pull degraded pods out of the Service.

---

## Deploying on Kubernetes

The library was designed long-lived-daemon first; running it as N replicas of a
stateless pod is supported but a few choices in this README's defaults don't fit
that shape well. This section calls them out and recommends a more cluster-native
layout that uses the **plug points the lib already exposes** (`SnapshotStore`,
`OSVFetcher`) — no fork required.

### The mismatch with naive defaults

| Default | Why it's awkward in K8s | What to do instead |
|---|---|---|
| `SnapshotPath: /var/cache/fastvuln/snap.bin` | Each replica downloads ~80 MB on cold start. RWO PVCs don't share; RWM PVCs (EFS/NFS) defeat the latency win. Replicas drift on `revision`/`built_at` → painful debug. | Build the snapshot **once**, in a CronJob, and have pods load it read-only from a shared `SnapshotStore` (S3, OCI artifact, internal HTTP). |
| Background refresh (`RefreshInterval: 6h`) inside the serving pod | ~80 MB transient + zip decode competes with request latency. Expect p99 spikes every cycle. | Move the build to a separate Job. App pods set `RefreshInterval: 0` and only call `Store.Load()` to pick up new snapshots. |
| SIGHUP / fsnotify for config reload | Not GitOps-native. `kubectl exec kill -HUP` doesn't scale, has no audit trail. ConfigMap propagation through kubelet is minutes-late, and `subPath` mounts don't propagate at all. | Use `POST /admin/refresh` (added in `cmd/fastvuln serve`) triggered by a Job/CronJob/Argo hook. Roll the Deployment for actual config changes. |
| `/healthz` wired to readiness | A sentinel filter returns 200 → K8s keeps sending traffic → every pod amplifies the slow path → cascade DoS on the upstream during an OSV outage. | Use `/healthz` for liveness only. Wire `/ready` (sentinel-aware, 503 when degraded) to the readinessProbe. |

### Recommended layout

```
┌─────────────────────────┐         ┌──────────────────────────────┐
│  CronJob (every 6h)     │ writes  │  Remote Store                │
│  fastvuln build         │────────▶│  (S3 / OCI / ConfigMap blob) │
│  + push to Store        │         └──────────────┬───────────────┘
└─────────────────────────┘                        │ Load()
                                                   ▼
                                  ┌──────────────────────────────────┐
                                  │  Deployment: app pods (N replicas) │
                                  │  RefreshInterval: 0                │
                                  │  Store: <RemoteStore>              │
                                  │  /ready → 503 on sentinel          │
                                  └──────────────────────────────────┘
```

Sketch for an S3-backed Store (plugs into the existing `SnapshotStore`
interface — see `store.LocalFile` for the contract):

```go
type S3Store struct{ Bucket, Key string; S3 *s3.Client }

func (s S3Store) Load(ctx context.Context) (*fastvuln.Filter, error) {
    out, err := s.S3.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.Bucket, Key: &s.Key})
    if err != nil { /* map NoSuchKey → fastvuln.ErrNoSnapshot */ }
    defer out.Body.Close()
    return filter.ReadFrom(out.Body)
}

func (s S3Store) Save(ctx context.Context, f *fastvuln.Filter) error { /* PutObject */ }

mgr, _ := fastvuln.New(ctx, fastvuln.Config{
    SnapshotStore:   S3Store{Bucket: "internal-osv", Key: "fastvuln/snap.bin"},
    Sources:         nil,  // app pods don't fetch from OSV — the CronJob does
    RefreshInterval: 0,    // disable background refresh in the pod
})
```

The CronJob runs `fastvuln build` (or your own binary that calls `fastvuln.Build`)
with `Sources = [&fastvuln.OSVHTTPSource{...}]` and writes to the same Store. Pods
poll the Store via `/admin/refresh` triggered by a post-build hook, or by a short
periodic loop you wire up.

### Probes

```yaml
livenessProbe:
  httpGet: { path: /healthz, port: 8080 }
  periodSeconds: 10
readinessProbe:
  httpGet: { path: /ready, port: 8080 }
  periodSeconds: 5
  failureThreshold: 2
```

`/ready` returning 503 on sentinel is the load-shedding mechanism. If *all*
replicas hit sentinel at once (a real upstream outage), the Service goes
NotReady — fail loud rather than DoS the upstream. Pair with an alert on
`reload_failures` climbing.

### Resources

The advertised filter footprint (~25–260 KB) is the **resting** size. Refresh
transiently allocates the per-shard zip body (~80 MB combined for all 10
ecosystems) plus parse buffers. Either:

- Set `requests.memory` for the **peak**, not the filter size, if pods refresh
  inline; or
- Move refresh to the CronJob and size app pods for the filter + Go runtime
  (~30–50 Mi is comfortable).

---

## Operations runbook

Inspect a snapshot file:

```bash
fastvuln inspect /var/cache/fastvuln/snap.bin
# JSON: BuiltAt, SourceDigest, per-shard EntryCount/BitSize/Bytes
```

Probe without a running service:

```bash
fastvuln query --snapshot /var/cache/fastvuln/snap.bin --shard npm --key lodash
# true | false
```

Force a refresh:

```bash
# From inside a serve'd process:
kill -HUP $(pgrep fastvuln)

# Or trigger an admin endpoint you exposed yourself; the library doesn't include
# /admin/refresh because access control is yours to design.
```

Common diagnostic recipe — "is my pod up to date?":

```bash
curl -s localhost:8080/stats | jq '{
  revision,
  reload_failures,
  built_at: .stats.BuiltAt,
  source_digest: .stats.SourceDigest,
  total_bytes: .stats.TotalBytes,
  shards
}'
```

If `built_at` is older than expected and `reload_failures` is climbing → your sources
are failing. Inspect logs (`slog.LevelInfo` is enough).

---

## Goals / non-goals

**Goals**
- Idiomatic Go, **zero allocations** on the hot path (verified in CI).
- Works offline after first refresh (snapshot persisted to disk).
- Background refresh with atomic hot-swap (no torn reads).
- YAML config + hot reload — no pod restart on shard changes.
- Per-shard loading: explicitly opt into ecosystems you care about.
- Pluggable sources (OSV HTTP, static fixtures, write your own).
- Testable: data sources are injectable; `make ci` runs without internet.

**Non-goals**
- Not a replacement for a real scanner — this is the **pre-filter** in front of one.
- No severity, no advisory metadata, no version-range resolution.
- No mutable state — read-mostly, snapshot-only persistence.

---

## Dev loop

```bash
mise install
make bootstrap
make ci          # lint + race tests
make e2e         # deterministic e2e against a mock OSV (every PR)
make e2e-real    # real OSV.dev (nightly; opt-in locally)
make smoke       # one-shot manual curl driver — prints PASS/FAIL
make run         # boot osv-proxy with real data + Swagger UI on :8088
make run-static  # boot osv-proxy with offline fixtures
make bench       # benchmark hot path
make ram-proof   # JSON report of RAM footprint
```

**Reading map** (start here if you're new):

- **[HANDOFF.md](../HANDOFF.md)** — *live* current state + open follow-ups (read this first if you're picking up the project)
- [ARCHITECTURE.md](../ARCHITECTURE.md) — how the pieces fit (mermaid diagrams + walkthrough)
- [IDEA.md](../IDEA.md) — the *why* (design rationale, every decision)
- [PLAN.md](../PLAN.md) — *historical* phased plan that drove v1 (frozen, not a to-do)
- [TESTING.md](../TESTING.md) — how to validate (Swagger UI, curl, CI)
- [CONTRIBUTING.md](../CONTRIBUTING.md) — dev loop

## Pluggable backends

Both data ingest and snapshot persistence are behind public interfaces. Plug
your own without forking the lib:

```go
// Use any persistence backend — Postgres, S3, Redis, HTTP, whatever:
type MyPostgresStore struct{ Pool *pgxpool.Pool }
func (s MyPostgresStore) Load(ctx context.Context) (*fastvuln.Filter, error) { ... }
func (s MyPostgresStore) Save(ctx context.Context, f *fastvuln.Filter) error { ... }

fastvuln.New(ctx, fastvuln.Config{
    SnapshotStore: MyPostgresStore{Pool: pool},   // ← swap LocalFile for anything
    Sources: []fastvuln.Source{...},
})
```

```go
// Use any OSV-format transport — S3 SDK, internal mirror, etc:
type MyS3Fetcher struct{ Bucket string }
func (f MyS3Fetcher) FetchAllZip(ctx, shard string) ([]byte, error)   { ... }
func (f MyS3Fetcher) FetchModified(ctx, shard string) ([]byte, error) { ... }
func (f MyS3Fetcher) FetchRecord(ctx, shard, id string) ([]byte, error) { ... }

src := &fastvuln.OSVHTTPSource{
    Fetcher: MyS3Fetcher{Bucket: "internal-osv"},   // ← swap HTTP for S3
    Ecosystems: []string{"npm", "PyPI"},
}
```

See `store.LocalFile` / `store.Memory` for example Store impls;
`osvfetch.HTTPFetcher` for the default Fetcher.

---

## Inspiration

- [google/osv.dev](https://github.com/google/osv.dev) — the data source.

## License

Apache-2.0. See [LICENSE](../LICENSE).
