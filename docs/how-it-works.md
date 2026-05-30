# How it works

Mechanics of the **range-aware FST engine** — the one that answers
`IsKnownVulnerable(shard, pkg, version)`. The name-only [bloom engine](bloom.md)
is the simpler sibling (one bitset probe per query); this document is about the
FST. For *why* it's built this way, see [`why.md`](why.md) and the
[ADRs](adr/). For numbers, see [`benchmarks.md`](benchmarks.md).

## 1. The question being answered

```
IsKnownVulnerable(shard, package, version) bool
```

- `shard` — an OSV ecosystem (`npm`, `PyPI`, `Maven`, …).
- `package` — package name as OSV uses it.
- `version` — the exact version the caller is about to install.

Deterministic: no false positives, no false negatives within the snapshot's
cursor. The answer is a function of (snapshot, query).

## 2. The data structure (per shard)

Each shard is one mmap-able bundle:

```
┌─────────────────────────────────────────────────────────────────┐
│  manifest.json   small header: cursor, sizes, checksums         │
│  fst.bin         vellum FST: pkg_name → uint64                  │
│                  value = (offset:40 | len:24) into ranges.bin   │
│  ranges.bin      per-pkg list of vulnerable ranges              │
│  versions.dict   front-coded unique version strings             │
│  advisories.dict front-coded advisory IDs                       │
└─────────────────────────────────────────────────────────────────┘
```

Each range carries: kind (symbolic interval / enumerated point), boundary IDs
into `versions.dict`, and the advisory ID into `advisories.dict`.

## 3. Lookup path

```go
rowid, ok := fst.Get(pkg)        // O(|pkg|), ~20 ns
if !ok { return false }          // pkg has no advisories — done
off, n := unpack(rowid)
ranges := decode(ranges.bin[off:off+n])
for r := range ranges {
    if compareSemver(version, r) { return true }
}
return false
```

End-to-end: sub-µs per query. No I/O. No locks on the hot path.

## 4. How a snapshot gets built

Two workflows, both publishing to the same GitHub Actions artifact
`fastvuln-fst-bundle`:

| Workflow | Cadence | Input | Output |
|---|---|---|---|
| `build-fst-full` | weekly + manual | OSV `all.zip` | full rebuild |
| `build-fst-delta` | hourly | OSV `modified_id.csv` since last cursor | delta applied to base + republish |

Both extract `affected[].ranges[].events[]` (symbolic) **and**
`affected[].versions[]` (enumerated points) into the per-pkg range blob — so
all OSV advisories are covered, not just those with enumerated versions.

## 5. How a consumer loads a snapshot

`fst.Open` is the entry point. It takes a `BundleSource` (today: file on disk
or — once Phase 3 lands — GitHub Actions artifact) and produces a ready-to-query
`*Engine`. Code path: [`internal/fst/engine.go`](../internal/fst/engine.go).

```go
engine, _ := fst.Open(ctx, fst.Config{
    Shards:          []string{"npm"},
    RefreshInterval: 5 * time.Minute,
}, &fst.FileBundleSource{Path: "/var/cache/fastvuln/bundle.tar"})
defer engine.Close()
ok := engine.IsKnownVulnerable("npm", "lodash", "4.17.20")
```

Under the hood (`engine.go:62-83`):

1. `Fetch` the tarball via the `BundleSource`.
2. `UnpackBundle` → manifest + per-shard `fst.bin`, `ranges.bin`,
   `versions.dict`, `advisories.dict`, optional secondary delta layer.
3. `vellum.Load` each shard's FST (mmap-friendly, zero-copy).
4. Verify the manifest references the shards the caller asked for.
5. Install via `atomic.Pointer[engineState].Store`. Readers never block; the
   old snapshot is GC'd once no goroutine still references it.
6. Spawn the **refresh goroutine** (see §6.1).

## 6. Refresh (auto-update on the consumer side)

### 6.1 The scheduler

A single goroutine, started by `Open`, ticks on `Config.RefreshInterval`
(default **5 minutes**) and calls `loadOnce` again — same path as the cold
load. Implementation:
[`internal/fst/engine.go:272-286`](../internal/fst/engine.go#L272-L286).

```
for {
  select {
  case <-ctx.Done():      return
  case <-ticker.C:        loadOnce(ctx)   // re-fetch + atomic swap
  }
}
```

On error, the previous snapshot stays live; the loop logs and tries again next
tick. `Engine.Close` cancels the context and waits for the goroutine to drain
(`refreshDone` channel).

### 6.2 What the goroutine actually does at each tick

Re-fetches the **entire bundle** through the `BundleSource` and re-installs.
The `BundleSource` is the swappable piece — for a file source this is cheap
(local read); for an HTTP/GH-Releases source the source should honor
`If-None-Match`/`ETag` to skip the body when nothing changed.

The engine itself does *not* poll OSV. It only consumes pre-built bundles.
Building those bundles (and producing deltas) is the orc's job — see
[`deployment.md`](deployment.md).

## 7. Incremental refresh on the build side (LSM)



Vellum FSTs are immutable, so writes can't mutate the base. The build-side
layering is LSM-style:

```
query → secondary (mutable, dirty pkgs since last compaction)
      → base FST (immutable, mmap'd)
```

The secondary holds the full range list for any pkg that changed since the
last full rebuild. On compaction (default: ≥ 2 000 dirty pkgs) a new base FST
is built and the secondary is drained.

Tombstones are ignored in the POC; the weekly full rebuild handles state
drift.

## 8. Repo layout

```
internal/fst/        FST engine (builder, bundle, engine, ranges, delta, version)
cmd/fastvuln-fst/    FST worker CLI (build-full / apply-delta)
filter/              bloom engine (name-only, see docs/bloom.md)
cmd/fastvuln-bloom/  bloom worker CLI (build-full / apply-delta)
examples/fst-consumer/  minimal library consumer
bench/               benchmarks + validation harness + auto-generated outputs
```
