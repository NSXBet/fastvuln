# fastvuln

> Fast negative lookup for package vulnerabilities. Answers
> **"is this package definitely free of known vulnerabilities?"** in nanoseconds,
> using a sharded probabilistic filter built from the public
> [OSV.dev](https://osv.dev/data) dump.

Status: **v1**. See [IDEA.md](./IDEA.md) for the design and [PLAN.md](./PLAN.md) for
the phased implementation history.

---

## What you get

- **`MayContain(shard, key) (bool, error)`** — zero allocations, ~27 ns/op on M-class.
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
  first boot? Fail-closed sentinel forces every query to the slow path; service stays up.

---

## Try it now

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

You can write your own — the [`Source`](./internal/pkg/source/source.go) contract is
three methods.

**Bandwidth & RAM, measured (`make ram-proof` artifact):**

| Loaded shards | Refresh download | RAM (filter only) |
|---|---|---|
| npm only | ~10–20 MB | ~25 KB |
| npm + PyPI + Go | ~30 MB | ~70 KB |
| All 10 default ecosystems | ~80 MB | ~260 KB |

(Numbers come from a real OSV pull at `false_positive_rate: 0.001`. Verify against
your own with `make ram-proof`.)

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
curl localhost:8080/stats | jq '{revision, reload_successes, reload_failures, shards}'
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

```bash
fastvuln serve --config /etc/fastvuln/config.yaml --addr :8080
```

HTTP API:

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | 200 once a Filter is loaded (real or fail-closed sentinel). 503 if neither. |
| `GET /stats` | `revision`, `reload_successes`, `reload_failures`, per-shard `stats`, `shards`. |
| `GET /query?shard=X&key=Y` | 200 `{"may_contain": bool}`. 404 if shard not loaded. |

Wire `/healthz` to your readiness probe. **Don't** wire it to liveness — a degraded
sentinel filter is still a healthy *process* that should not be restarted.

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

- **[HANDOFF.md](./HANDOFF.md)** — current state + what to do next (read this first if you're picking up the project)
- [ARCHITECTURE.md](./ARCHITECTURE.md) — how the pieces fit (mermaid diagrams + walkthrough)
- [IDEA.md](./IDEA.md) — the *why* (design rationale, every decision)
- [PLAN.md](./PLAN.md) — phased implementation order
- [TESTING.md](./TESTING.md) — how to validate (Swagger UI, curl, CI)
- [CONTRIBUTING.md](./CONTRIBUTING.md) — dev loop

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

Apache-2.0. See [LICENSE](./LICENSE).
